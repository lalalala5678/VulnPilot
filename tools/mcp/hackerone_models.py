#!/usr/bin/env python3
from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional

_GITHUB_REPO_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.IGNORECASE)
_H1_HANDLE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,80}")


def clean_str(value: Any) -> str:
    return str(value or "").strip()



def parse_bool(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = clean_str(value).lower()
    if text in {"1", "true", "yes", "y", "on"}:
        return True
    if text in {"0", "false", "no", "n", "off"}:
        return False
    return None



def parse_number(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except Exception:
        return None



def distinct_nonempty(values: Iterable[Any]) -> List[str]:
    out: List[str] = []
    seen = set()
    for value in values:
        text = clean_str(value)
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out



def extract_handle_from_url(url: str) -> str:
    text = clean_str(url).rstrip("/").lower()
    if not text or "hackerone.com/" not in text:
        return ""
    tail = text.split("hackerone.com/", 1)[1]
    handle = tail.split("/", 1)[0].strip()
    return handle if _H1_HANDLE_RE.fullmatch(handle or "") else ""



def extract_github_repos(text: str) -> List[str]:
    return distinct_nonempty(match.group(1).rstrip("/.)]}").lower() for match in _GITHUB_REPO_RE.finditer(clean_str(text)))



def relationship_handle(item: Dict[str, Any], *relationship_names: str) -> str:
    relationships = item.get("relationships") or {}
    for relationship_name in relationship_names:
        data = (relationships.get(relationship_name) or {}).get("data") or {}
        attrs = data.get("attributes") or {}
        handle = clean_str(attrs.get("handle"))
        if handle:
            return handle.lower()
    attrs = item.get("attributes") or {}
    return clean_str(attrs.get("handle")).lower()



def _first_text(item: Dict[str, Any], *names: str) -> str:
    attrs = item.get("attributes") or {}
    for name in names:
        text = clean_str(attrs.get(name))
        if text:
            return text
    return ""



def normalize_program(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    handle = clean_str(attrs.get("handle")).lower()
    policy = clean_str(attrs.get("policy"))
    return {
        "id": clean_str(item.get("id")),
        "handle": handle,
        "name": clean_str(attrs.get("name")),
        "url": f"https://hackerone.com/{handle}" if handle else "",
        "state": clean_str(attrs.get("state")).lower(),
        "submission_state": clean_str(attrs.get("submission_state")).lower(),
        "offers_bounties": attrs.get("offers_bounties"),
        "open_scope": attrs.get("open_scope"),
        "currency": clean_str(attrs.get("currency")),
        "policy_markdown": policy,
        "policy_excerpt": policy[:600],
        "policy_github_repos": extract_github_repos(policy),
    }



def normalize_scope(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    asset_identifier = clean_str(attrs.get("asset_identifier"))
    instruction = clean_str(attrs.get("instruction"))
    return {
        "id": clean_str(item.get("id")),
        "asset_identifier": asset_identifier,
        "asset_type": clean_str(attrs.get("asset_type")),
        "instruction": instruction,
        "eligible_for_bounty": attrs.get("eligible_for_bounty"),
        "eligible_for_submission": attrs.get("eligible_for_submission"),
        "max_severity": clean_str(attrs.get("max_severity")).lower(),
        "github_repos": extract_github_repos(asset_identifier) + extract_github_repos(instruction),
    }



def normalize_scope_exclusion(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    title = clean_str(attrs.get("title") or attrs.get("name") or attrs.get("label"))
    description = clean_str(attrs.get("description") or attrs.get("instruction") or attrs.get("requirement"))
    return {
        "id": clean_str(item.get("id")),
        "category": clean_str(attrs.get("category") or attrs.get("scope_type")).lower(),
        "title": title,
        "description": description,
    }



def normalize_weakness(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    return {
        "id": clean_str(item.get("id")),
        "name": clean_str(attrs.get("name")),
        "description": clean_str(attrs.get("description")),
        "external_id": clean_str(attrs.get("external_id")),
        "created_at": clean_str(attrs.get("created_at")),
    }



def normalize_hacktivity(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    report_id = clean_str(item.get("id"))
    awarded_amount = parse_number(attrs.get("total_awarded_amount")) or 0.0
    return {
        "id": report_id,
        "title": clean_str(attrs.get("title")),
        "program_handle": relationship_handle(item, "program", "team"),
        "severity_rating": clean_str(attrs.get("severity_rating")).lower(),
        "cwe": clean_str(attrs.get("cwe")),
        "total_awarded_amount": awarded_amount,
        "url": f"https://hackerone.com/reports/{report_id}" if report_id else "",
        "submitted_at": clean_str(attrs.get("submitted_at")),
        "disclosed_at": clean_str(attrs.get("disclosed_at")),
    }



def normalize_report(item: Dict[str, Any], *, include_body: bool = False) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    report_id = clean_str(item.get("id"))
    report = {
        "id": report_id,
        "title": clean_str(attrs.get("title")),
        "state": clean_str(attrs.get("state")).lower(),
        "substate": clean_str(attrs.get("substate")).lower(),
        "severity_rating": clean_str(attrs.get("severity_rating")).lower(),
        "created_at": clean_str(attrs.get("created_at")),
        "submitted_at": clean_str(attrs.get("submitted_at")),
        "disclosed_at": clean_str(attrs.get("disclosed_at")),
        "last_reporter_activity_at": clean_str(attrs.get("last_reporter_activity_at")),
        "last_program_activity_at": clean_str(attrs.get("last_program_activity_at")),
        "total_awarded_amount": parse_number(attrs.get("total_awarded_amount")) or 0.0,
        "team_handle": relationship_handle(item, "team", "program"),
        "url": f"https://hackerone.com/reports/{report_id}" if report_id else "",
    }
    if include_body:
        report["vulnerability_information"] = clean_str(attrs.get("vulnerability_information"))
    return report



def normalize_payment_entry(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    amount = parse_number(attrs.get("amount")) or 0.0
    return {
        "id": clean_str(item.get("id")),
        "type": clean_str(item.get("type") or attrs.get("type")).lower(),
        "amount": amount,
        "currency": clean_str(attrs.get("currency") or attrs.get("currency_code") or "usd").lower(),
        "state": clean_str(attrs.get("state")).lower(),
        "created_at": clean_str(attrs.get("created_at") or attrs.get("date")),
        "paid_at": clean_str(attrs.get("paid_at")),
        "program_handle": relationship_handle(item, "program", "team"),
        "report_id": clean_str(attrs.get("report_id") or attrs.get("report_number")),
        "description": _first_text(item, "description", "title", "reference"),
    }



def normalize_report_intent(item: Dict[str, Any], *, include_body: bool = True) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    out = {
        "id": clean_str(item.get("id")),
        "title": clean_str(attrs.get("title")),
        "state": clean_str(attrs.get("state")).lower(),
        "created_at": clean_str(attrs.get("created_at")),
        "updated_at": clean_str(attrs.get("updated_at")),
        "team_handle": relationship_handle(item, "team", "program") or clean_str(attrs.get("team_handle")).lower(),
    }
    if include_body:
        out["description"] = clean_str(attrs.get("description"))
    return out



def normalize_report_intent_attachment(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    return {
        "id": clean_str(item.get("id")),
        "file_name": clean_str(attrs.get("file_name") or attrs.get("filename") or attrs.get("name")),
        "content_type": clean_str(attrs.get("content_type") or attrs.get("mime_type")),
        "size": int(parse_number(attrs.get("size")) or 0),
        "created_at": clean_str(attrs.get("created_at")),
        "download_url": clean_str(attrs.get("download_url") or attrs.get("url")),
    }



def parse_page(data: Dict[str, Any], page: int, page_size: int) -> Dict[str, Any]:
    links = data.get("links") or {}
    next_number = None
    next_link = clean_str(links.get("next"))
    if next_link:
        parsed = urllib.parse.urlparse(next_link)
        next_number_text = urllib.parse.parse_qs(parsed.query).get("page[number]", [""])[0]
        try:
            next_number = int(next_number_text)
        except Exception:
            next_number = None
    return {
        "number": page,
        "size": page_size,
        "next": next_number,
        "hasMore": bool(next_link),
    }



def severity_counts(items: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        severity = clean_str(item.get("severity_rating")).lower() or "unknown"
        counts[severity] = counts.get(severity, 0) + 1
    return counts
