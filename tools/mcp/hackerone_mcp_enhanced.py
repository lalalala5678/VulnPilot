#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from hackerone_api import (
    API_BASE,
    HackerOneApiError,
    default_client,
    has_h1_credentials,
    priority_boost_from_program_summary,
    resolve_repo_to_program,
    summarize_program_bundle,
    target_score,
)

JsonDict = Dict[str, Any]
ToolHandler = Callable[[JsonDict], JsonDict]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: JsonDict
    handler: ToolHandler


RAW_SCHEMA: JsonDict = {
    "api_base": API_BASE,
    "resources": [
        {"method": "GET", "path": "/programs"},
        {"method": "GET", "path": "/programs/{handle}"},
        {"method": "GET", "path": "/programs/{handle}/structured_scopes"},
        {"method": "GET", "path": "/programs/{handle}/scope_exclusions"},
        {"method": "GET", "path": "/programs/{handle}/weaknesses"},
        {"method": "GET", "path": "/hacktivity"},
        {"method": "GET", "path": "/me/reports"},
        {"method": "GET", "path": "/reports/{id}"},
        {"method": "GET", "path": "/reports/{id}/activities", "note": "Current token may not be authorized"},
        {"method": "GET", "path": "/payments/balance"},
        {"method": "GET", "path": "/payments/earnings"},
        {"method": "GET", "path": "/payments/payouts"},
        {"method": "GET", "path": "/report_intents"},
        {"method": "POST", "path": "/report_intents"},
        {"method": "GET", "path": "/report_intents/{id}"},
        {"method": "PATCH", "path": "/report_intents/{id}"},
        {"method": "DELETE", "path": "/report_intents/{id}"},
        {"method": "POST", "path": "/report_intents/{id}/submit"},
        {"method": "GET", "path": "/report_intents/{id}/attachments"},
        {"method": "POST", "path": "/report_intents/{id}/attachments"},
        {"method": "DELETE", "path": "/report_intents/{id}/attachments/{attachmentId}"},
    ],
}



def _emit(payload: JsonDict, *, exit_code: int = 0) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    raise SystemExit(exit_code)



def _require(arguments: JsonDict, *names: str) -> Any:
    for name in names:
        if name in arguments and arguments[name] not in (None, ""):
            return arguments[name]
    joined = " / ".join(names)
    raise HackerOneApiError(f"Missing required argument: {joined}", error_type="validation_error")



def _get(arguments: JsonDict, *names: str, default: Any = None) -> Any:
    for name in names:
        if name in arguments and arguments[name] not in (None, ""):
            return arguments[name]
    return default



def _as_int(arguments: JsonDict, *names: str, default: int) -> int:
    value = _get(arguments, *names, default=default)
    return int(value if value not in (None, "") else default)



def _as_bool(arguments: JsonDict, *names: str, default: Optional[bool] = None) -> Optional[bool]:
    value = _get(arguments, *names, default=default)
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "y", "on"}:
        return True
    if text in {"0", "false", "no", "n", "off"}:
        return False
    return default



def _as_list(arguments: JsonDict, *names: str) -> List[str]:
    value = _get(arguments, *names, default=[])
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    return [str(value)]



def _parse_cli_value(text: str) -> Any:
    lower = text.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower == "null":
        return None
    if text and text[0] in "[{\"":
        try:
            return json.loads(text)
        except Exception:
            pass
    try:
        if text.startswith("0") and text not in {"0", "0.0"} and not text.startswith("0."):
            raise ValueError
        return int(text)
    except Exception:
        pass
    try:
        return float(text)
    except Exception:
        return text



def _parse_cli_pairs(pairs: List[str]) -> JsonDict:
    out: JsonDict = {}
    for pair in pairs:
        if "=" not in pair:
            raise HackerOneApiError(f"Expected key=value argument, got: {pair}", error_type="validation_error")
        key, raw_value = pair.split("=", 1)
        key = key.strip()
        if not key:
            raise HackerOneApiError(f"Missing key in argument: {pair}", error_type="validation_error")
        value = _parse_cli_value(raw_value)
        if key in out:
            if not isinstance(out[key], list):
                out[key] = [out[key]]
            out[key].append(value)
        else:
            out[key] = value
    return out



def _tool_auth_status(_arguments: JsonDict) -> JsonDict:
    return default_client().auth_status()



def _tool_auth_validate(arguments: JsonDict) -> JsonDict:
    return default_client().auth_validate(lightweight=_as_bool(arguments, "lightweight", default=True) is not False)



def _tool_programs_list(arguments: JsonDict) -> JsonDict:
    return default_client().programs_list(
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
        query=str(_get(arguments, "query", default="")),
        state=str(_get(arguments, "state", default="")),
        offers_bounties=_as_bool(arguments, "offersBounties", "offers_bounties", default=None),
        open_scope=_as_bool(arguments, "openScope", "open_scope", default=None),
    )



def _tool_programs_get(arguments: JsonDict) -> JsonDict:
    return default_client().program_get(str(_require(arguments, "handle")))



def _tool_programs_search(arguments: JsonDict) -> JsonDict:
    return default_client().program_search(
        str(_require(arguments, "query")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=20),
    )



def _tool_programs_resolve_from_repo(arguments: JsonDict) -> JsonDict:
    return resolve_repo_to_program(
        str(_require(arguments, "repo")),
        official_urls=_as_list(arguments, "officialUrls", "official_urls"),
        security_policy_url=str(_get(arguments, "securityPolicyUrl", "security_policy_url", default="")),
        candidate_handles=_as_list(arguments, "candidateHandles", "candidate_handles"),
    )



def _tool_programs_score_for_targeting(arguments: JsonDict) -> JsonDict:
    return target_score(str(_require(arguments, "handle")))



def _tool_scopes_list(arguments: JsonDict) -> JsonDict:
    return default_client().scopes_list(
        str(_require(arguments, "handle")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=100),
        eligible_for_bounty=_as_bool(arguments, "eligibleForBounty", "eligible_for_bounty", default=None),
        eligible_for_submission=_as_bool(arguments, "eligibleForSubmission", "eligible_for_submission", default=None),
        asset_type=str(_get(arguments, "assetType", "asset_type", default="")),
    )



def _tool_scopes_exclusions(arguments: JsonDict) -> JsonDict:
    return default_client().scope_exclusions(
        str(_require(arguments, "handle")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=100),
    )



def _tool_scopes_summary(arguments: JsonDict) -> JsonDict:
    return default_client().scopes_summary(str(_require(arguments, "handle")))



def _tool_weaknesses_list(arguments: JsonDict) -> JsonDict:
    return default_client().weaknesses_list(
        str(_require(arguments, "handle")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=100),
    )



def _tool_hacktivity_list(arguments: JsonDict) -> JsonDict:
    severity = _as_list(arguments, "severity")
    result = default_client().hacktivity_list(
        query_string=str(_get(arguments, "queryString", "query_string", default="")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
    )
    if severity:
        allowed = {item.lower() for item in severity}
        result["items"] = [item for item in result.get("items", []) if str(item.get("severity_rating", "")).lower() in allowed]
    return result



def _tool_hacktivity_by_program(arguments: JsonDict) -> JsonDict:
    return default_client().hacktivity_by_program(
        str(_require(arguments, "handle")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
        severity=_as_list(arguments, "severity"),
    )



def _tool_hacktivity_summary(arguments: JsonDict) -> JsonDict:
    return default_client().hacktivity_summary(
        str(_require(arguments, "handle")),
        page_size=_as_int(arguments, "pageSize", "page_size", default=50),
    )



def _tool_reports_list(arguments: JsonDict) -> JsonDict:
    return default_client().reports_list(
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
        state=str(_get(arguments, "state", default="")),
        query=str(_get(arguments, "query", default="")),
    )



def _tool_reports_get(arguments: JsonDict) -> JsonDict:
    return default_client().reports_get(str(_require(arguments, "reportId", "report_id", "id")))



def _tool_reports_search(arguments: JsonDict) -> JsonDict:
    return default_client().reports_search(
        str(_require(arguments, "query")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
        state=str(_get(arguments, "state", default="")),
    )



def _tool_reports_timeline(arguments: JsonDict) -> JsonDict:
    return default_client().reports_timeline(str(_require(arguments, "reportId", "report_id", "id")))



def _tool_payments_balance(_arguments: JsonDict) -> JsonDict:
    return default_client().payments_balance()



def _tool_payments_earnings(arguments: JsonDict) -> JsonDict:
    return default_client().payments_earnings(
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
    )



def _tool_payments_payouts(arguments: JsonDict) -> JsonDict:
    return default_client().payments_payouts(
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
    )



def _tool_payments_summary(_arguments: JsonDict) -> JsonDict:
    return default_client().payments_summary()



def _tool_report_intents_list(arguments: JsonDict) -> JsonDict:
    return default_client().report_intents_list(
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
        query=str(_get(arguments, "query", default="")),
    )



def _tool_report_intents_get(arguments: JsonDict) -> JsonDict:
    return default_client().report_intents_get(str(_require(arguments, "reportIntentId", "report_intent_id", "id")))



def _tool_report_intents_create(arguments: JsonDict) -> JsonDict:
    return default_client().report_intents_create(
        team_handle=str(_require(arguments, "teamHandle", "team_handle")),
        description=str(_require(arguments, "description")),
    )



def _tool_report_intents_update(arguments: JsonDict) -> JsonDict:
    return default_client().report_intents_update(
        str(_require(arguments, "reportIntentId", "report_intent_id", "id")),
        description=str(_get(arguments, "description", default="")),
        title=str(_get(arguments, "title", default="")),
    )



def _tool_report_intents_delete(arguments: JsonDict) -> JsonDict:
    return default_client().report_intents_delete(str(_require(arguments, "reportIntentId", "report_intent_id", "id")))



def _tool_report_intents_submit(arguments: JsonDict) -> JsonDict:
    return default_client().report_intents_submit(str(_require(arguments, "reportIntentId", "report_intent_id", "id")))



def _tool_report_intent_attachments_list(arguments: JsonDict) -> JsonDict:
    return default_client().report_intent_attachments_list(
        str(_require(arguments, "reportIntentId", "report_intent_id")),
        page=_as_int(arguments, "page", default=1),
        page_size=_as_int(arguments, "pageSize", "page_size", default=25),
    )



def _tool_report_intent_attachments_upload(arguments: JsonDict) -> JsonDict:
    return default_client().report_intent_attachments_upload(
        str(_require(arguments, "reportIntentId", "report_intent_id")),
        _as_list(arguments, "filePaths", "file_paths", "files"),
    )



def _tool_report_intent_attachments_delete(arguments: JsonDict) -> JsonDict:
    return default_client().report_intent_attachments_delete(
        str(_require(arguments, "reportIntentId", "report_intent_id")),
        str(_require(arguments, "attachmentId", "attachment_id")),
    )



def _tool_raw_get(arguments: JsonDict) -> JsonDict:
    return default_client().raw_request(
        "GET",
        str(_require(arguments, "path")),
        params=_get(arguments, "params", default={}),
    )



def _tool_raw_request(arguments: JsonDict) -> JsonDict:
    file_paths = _as_list(arguments, "filePaths", "file_paths", "files")
    return default_client().raw_request(
        str(_require(arguments, "method")).upper(),
        str(_require(arguments, "path")),
        params=_get(arguments, "params", default={}),
        json_body=_get(arguments, "jsonBody", "json_body", default=None),
        form_fields=_get(arguments, "formFields", "form_fields", default=None),
        file_paths=file_paths or None,
    )



def _tool_raw_schema(_arguments: JsonDict) -> JsonDict:
    return {"ok": True, "schema": RAW_SCHEMA}


TOOLS: Dict[str, ToolSpec] = {
    "auth.status": ToolSpec(
        "auth.status",
        "Show whether HackerOne API credentials are present and which capability groups are expected to work.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        _tool_auth_status,
    ),
    "auth.validate": ToolSpec(
        "auth.validate",
        "Run a live low-cost validation call against the HackerOne API.",
        {
            "type": "object",
            "properties": {"lightweight": {"type": "boolean", "default": True}},
            "additionalProperties": False,
        },
        _tool_auth_validate,
    ),
    "programs.list": ToolSpec(
        "programs.list",
        "List accessible HackerOne programs with optional filtering.",
        {
            "type": "object",
            "properties": {
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
                "query": {"type": "string", "default": ""},
                "state": {"type": "string", "default": ""},
                "offersBounties": {"type": "boolean"},
                "openScope": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        _tool_programs_list,
    ),
    "programs.get": ToolSpec(
        "programs.get",
        "Fetch one HackerOne program by handle.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {"handle": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_programs_get,
    ),
    "programs.search": ToolSpec(
        "programs.search",
        "Search programs by free-text query.",
        {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 20},
            },
            "additionalProperties": False,
        },
        _tool_programs_search,
    ),
    "programs.resolve_from_repo": ToolSpec(
        "programs.resolve_from_repo",
        "Resolve a GitHub repo to the most likely HackerOne program using official URLs and handle candidates.",
        {
            "type": "object",
            "required": ["repo"],
            "properties": {
                "repo": {"type": "string"},
                "securityPolicyUrl": {"type": "string"},
                "officialUrls": {"type": "array", "items": {"type": "string"}},
                "candidateHandles": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        _tool_programs_resolve_from_repo,
    ),
    "programs.score_for_targeting": ToolSpec(
        "programs.score_for_targeting",
        "Score a confirmed program for target selection.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {"handle": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_programs_score_for_targeting,
    ),
    "scopes.list": ToolSpec(
        "scopes.list",
        "List structured scopes for a HackerOne program.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {
                "handle": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 100},
                "eligibleForBounty": {"type": "boolean"},
                "eligibleForSubmission": {"type": "boolean"},
                "assetType": {"type": "string", "default": ""},
            },
            "additionalProperties": False,
        },
        _tool_scopes_list,
    ),
    "scopes.exclusions": ToolSpec(
        "scopes.exclusions",
        "List scope exclusions for a program.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {
                "handle": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 100},
            },
            "additionalProperties": False,
        },
        _tool_scopes_exclusions,
    ),
    "scopes.summary": ToolSpec(
        "scopes.summary",
        "Return a combined scope/exclusion summary for a program.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {"handle": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_scopes_summary,
    ),
    "weaknesses.list": ToolSpec(
        "weaknesses.list",
        "List weaknesses exposed by a program.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {
                "handle": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 100},
            },
            "additionalProperties": False,
        },
        _tool_weaknesses_list,
    ),
    "hacktivity.list": ToolSpec(
        "hacktivity.list",
        "List public hacktivity with optional query filtering.",
        {
            "type": "object",
            "properties": {
                "queryString": {"type": "string", "default": ""},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
                "severity": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        _tool_hacktivity_list,
    ),
    "hacktivity.by_program": ToolSpec(
        "hacktivity.by_program",
        "List public hacktivity for one program.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {
                "handle": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
                "severity": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        _tool_hacktivity_by_program,
    ),
    "hacktivity.summary": ToolSpec(
        "hacktivity.summary",
        "Summarize public hacktivity for one program.",
        {
            "type": "object",
            "required": ["handle"],
            "properties": {
                "handle": {"type": "string"},
                "pageSize": {"type": "integer", "default": 50},
            },
            "additionalProperties": False,
        },
        _tool_hacktivity_summary,
    ),
    "reports.list": ToolSpec(
        "reports.list",
        "List reports visible to the authenticated hacker account.",
        {
            "type": "object",
            "properties": {
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
                "state": {"type": "string", "default": ""},
                "query": {"type": "string", "default": ""},
            },
            "additionalProperties": False,
        },
        _tool_reports_list,
    ),
    "reports.get": ToolSpec(
        "reports.get",
        "Fetch one report by report id.",
        {
            "type": "object",
            "required": ["reportId"],
            "properties": {"reportId": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_reports_get,
    ),
    "reports.search": ToolSpec(
        "reports.search",
        "Search visible reports by free-text query.",
        {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
                "state": {"type": "string", "default": ""},
            },
            "additionalProperties": False,
        },
        _tool_reports_search,
    ),
    "reports.timeline": ToolSpec(
        "reports.timeline",
        "Fetch report activities if the current token is authorized.",
        {
            "type": "object",
            "required": ["reportId"],
            "properties": {"reportId": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_reports_timeline,
    ),
    "payments.balance": ToolSpec(
        "payments.balance",
        "Fetch current HackerOne payments balance.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        _tool_payments_balance,
    ),
    "payments.earnings": ToolSpec(
        "payments.earnings",
        "List earnings entries visible to the current hacker account.",
        {
            "type": "object",
            "properties": {
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
            },
            "additionalProperties": False,
        },
        _tool_payments_earnings,
    ),
    "payments.payouts": ToolSpec(
        "payments.payouts",
        "List payout entries visible to the current hacker account.",
        {
            "type": "object",
            "properties": {
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
            },
            "additionalProperties": False,
        },
        _tool_payments_payouts,
    ),
    "payments.summary": ToolSpec(
        "payments.summary",
        "Summarize balance, earnings, and payouts for the current account.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        _tool_payments_summary,
    ),
    "report_intents.list": ToolSpec(
        "report_intents.list",
        "List report intents / drafts owned by the current hacker account.",
        {
            "type": "object",
            "properties": {
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
                "query": {"type": "string", "default": ""},
            },
            "additionalProperties": False,
        },
        _tool_report_intents_list,
    ),
    "report_intents.get": ToolSpec(
        "report_intents.get",
        "Fetch one report intent by id.",
        {
            "type": "object",
            "required": ["reportIntentId"],
            "properties": {"reportIntentId": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_report_intents_get,
    ),
    "report_intents.create": ToolSpec(
        "report_intents.create",
        "Create a new HackerOne report intent draft.",
        {
            "type": "object",
            "required": ["teamHandle", "description"],
            "properties": {
                "teamHandle": {"type": "string"},
                "description": {"type": "string"},
            },
            "additionalProperties": False,
        },
        _tool_report_intents_create,
    ),
    "report_intents.update": ToolSpec(
        "report_intents.update",
        "Update an existing report intent draft.",
        {
            "type": "object",
            "required": ["reportIntentId"],
            "properties": {
                "reportIntentId": {"type": "string"},
                "title": {"type": "string"},
                "description": {"type": "string"},
            },
            "additionalProperties": False,
        },
        _tool_report_intents_update,
    ),
    "report_intents.delete": ToolSpec(
        "report_intents.delete",
        "Delete a report intent draft.",
        {
            "type": "object",
            "required": ["reportIntentId"],
            "properties": {"reportIntentId": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_report_intents_delete,
    ),
    "report_intents.submit": ToolSpec(
        "report_intents.submit",
        "Submit a report intent draft to create a real report.",
        {
            "type": "object",
            "required": ["reportIntentId"],
            "properties": {"reportIntentId": {"type": "string"}},
            "additionalProperties": False,
        },
        _tool_report_intents_submit,
    ),
    "report_intent_attachments.list": ToolSpec(
        "report_intent_attachments.list",
        "List attachments for a report intent draft.",
        {
            "type": "object",
            "required": ["reportIntentId"],
            "properties": {
                "reportIntentId": {"type": "string"},
                "page": {"type": "integer", "default": 1},
                "pageSize": {"type": "integer", "default": 25},
            },
            "additionalProperties": False,
        },
        _tool_report_intent_attachments_list,
    ),
    "report_intent_attachments.upload": ToolSpec(
        "report_intent_attachments.upload",
        "Upload one or more attachments to a report intent draft.",
        {
            "type": "object",
            "required": ["reportIntentId", "filePaths"],
            "properties": {
                "reportIntentId": {"type": "string"},
                "filePaths": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        _tool_report_intent_attachments_upload,
    ),
    "report_intent_attachments.delete": ToolSpec(
        "report_intent_attachments.delete",
        "Delete an attachment from a report intent draft.",
        {
            "type": "object",
            "required": ["reportIntentId", "attachmentId"],
            "properties": {
                "reportIntentId": {"type": "string"},
                "attachmentId": {"type": "string"},
            },
            "additionalProperties": False,
        },
        _tool_report_intent_attachments_delete,
    ),
    "raw.get": ToolSpec(
        "raw.get",
        "Perform a raw authenticated GET request against the HackerOne Hacker API.",
        {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string"},
                "params": {"type": "object"},
            },
            "additionalProperties": False,
        },
        _tool_raw_get,
    ),
    "raw.request": ToolSpec(
        "raw.request",
        "Perform a raw authenticated request against the HackerOne Hacker API, including JSON or multipart upload bodies.",
        {
            "type": "object",
            "required": ["method", "path"],
            "properties": {
                "method": {"type": "string"},
                "path": {"type": "string"},
                "params": {"type": "object"},
                "jsonBody": {"type": "object"},
                "formFields": {"type": "object"},
                "filePaths": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
        _tool_raw_request,
    ),
    "raw.schema": ToolSpec(
        "raw.schema",
        "Show the known HackerOne REST surface wrapped by this MCP layer.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        _tool_raw_schema,
    ),
}



def list_tools() -> List[JsonDict]:
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "inputSchema": spec.input_schema,
        }
        for spec in sorted(TOOLS.values(), key=lambda item: item.name)
    ]



def schema_for(tool_name: Optional[str] = None) -> JsonDict:
    if tool_name:
        spec = TOOLS.get(tool_name)
        if not spec:
            raise HackerOneApiError(f"Unknown tool: {tool_name}", error_type="validation_error")
        return {"ok": True, "tool": {"name": spec.name, "description": spec.description, "inputSchema": spec.input_schema}}
    return {"ok": True, "tools": list_tools()}



def call_tool(tool_name: str, arguments: Optional[JsonDict] = None) -> JsonDict:
    spec = TOOLS.get(tool_name)
    if not spec:
        raise HackerOneApiError(f"Unknown tool: {tool_name}", error_type="validation_error")
    return spec.handler(arguments or {})



def doctor() -> JsonDict:
    payload = default_client().doctor()
    payload["tool_count"] = len(TOOLS)
    payload["tool_names"] = sorted(TOOLS)
    payload["authenticated"] = has_h1_credentials()
    return payload



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="HackerOne MCP backend wrapper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    list_parser = sub.add_parser("list-tools")
    list_parser.add_argument("--json", action="store_true")

    schema_parser = sub.add_parser("schema")
    schema_parser.add_argument("tool", nargs="?")

    call_parser = sub.add_parser("call")
    call_parser.add_argument("tool")
    call_parser.add_argument("pairs", nargs="*")

    sub.add_parser("doctor")
    return parser



def main(argv: Optional[List[str]] = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "list-tools":
            payload = {"ok": True, "tools": list_tools()}
            _emit(payload)
        if args.cmd == "schema":
            _emit(schema_for(args.tool))
        if args.cmd == "call":
            _emit(call_tool(args.tool, _parse_cli_pairs(args.pairs)))
        if args.cmd == "doctor":
            _emit(doctor())
        _emit({"ok": False, "error": {"type": "usage_error", "message": f"Unsupported command: {args.cmd}"}}, exit_code=2)
    except HackerOneApiError as exc:
        _emit({"ok": False, "error": exc.to_dict()}, exit_code=1)
    except Exception as exc:
        _emit({"ok": False, "error": {"type": "internal_error", "message": str(exc)}}, exit_code=1)


if __name__ == "__main__":
    main(sys.argv[1:])
