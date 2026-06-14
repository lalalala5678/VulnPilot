#!/usr/bin/env python3
from __future__ import annotations

import base64
import contextlib
import json
import mimetypes
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from hackerone_models import (
    clean_str,
    distinct_nonempty,
    extract_github_repos,
    extract_handle_from_url,
    normalize_hacktivity,
    normalize_payment_entry,
    normalize_program,
    normalize_report,
    normalize_report_intent,
    normalize_report_intent_attachment,
    normalize_scope,
    normalize_scope_exclusion,
    normalize_weakness,
    parse_bool,
    parse_number,
    parse_page,
    severity_counts,
)

def _workspace_root() -> Path:
    configured = os.getenv("VULNPILOT_WORKSPACE") or os.getenv("OPENCLAW_WORKSPACE")
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


WORKSPACE = _workspace_root()
CONFIG = WORKSPACE / "state" / "vuln_pipeline" / "config.json"
API_BASE = "https://api.hackerone.com/v1/hackers"
USER_AGENT = "OpenClaw-HackerOne-MCP/2.0"
JSON_ACCEPT = "application/json, application/vnd.api+json"
JSON_CONTENT_TYPE = "application/vnd.api+json"


class HackerOneApiError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        error_type: str = "request_error",
        status: Optional[int] = None,
        hint: Optional[str] = None,
        body: str = "",
    ) -> None:
        super().__init__(message)
        self.error_type = error_type
        self.status = status
        self.hint = hint
        self.body = body

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"type": self.error_type, "message": str(self)}
        if self.status is not None:
            payload["status"] = self.status
        if self.hint:
            payload["hint"] = self.hint
        if self.body:
            payload["body_excerpt"] = self.body[:800]
        return payload



def _load_config() -> Dict[str, Any]:
    if not CONFIG.exists():
        return {}
    try:
        data = json.loads(CONFIG.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}



def get_h1_credentials() -> Tuple[str, str]:
    cfg = _load_config()
    username = (
        clean_str(os.getenv("HACKERONE_API_USERNAME"))
        or clean_str(os.getenv("H1_API_USERNAME"))
        or clean_str(cfg.get("hackerone_api_username"))
        or clean_str(cfg.get("h1_api_username"))
        or clean_str(cfg.get("hackerone_api_identifier"))
        or clean_str(cfg.get("h1_api_identifier"))
    )
    token = (
        clean_str(os.getenv("HACKERONE_API_TOKEN"))
        or clean_str(os.getenv("H1_API_TOKEN"))
        or clean_str(cfg.get("hackerone_api_token"))
        or clean_str(cfg.get("h1_api_token"))
        or clean_str(cfg.get("hackerone_apikey"))
        or clean_str(cfg.get("h1_apikey"))
    )
    return username, token



def has_h1_credentials() -> bool:
    username, token = get_h1_credentials()
    return bool(username and token)


def _first_nonempty(*values: Optional[str]) -> str:
    for value in values:
        cleaned = clean_str(value)
        if cleaned:
            return cleaned
    return ""


def _proxy_url_display(raw: str) -> str:
    value = clean_str(raw)
    if not value:
        return ""
    try:
        parsed = urllib.parse.urlsplit(value)
    except Exception:
        return value
    if not parsed.scheme or not parsed.hostname:
        return value
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _proxy_snapshot() -> Dict[str, Any]:
    cfg = _load_config()
    explicit_http = _first_nonempty(
        os.getenv("HACKERONE_HTTP_PROXY"),
        os.getenv("H1_HTTP_PROXY"),
        cfg.get("hackerone_http_proxy"),
        cfg.get("h1_http_proxy"),
    )
    explicit_https = _first_nonempty(
        os.getenv("HACKERONE_HTTPS_PROXY"),
        os.getenv("H1_HTTPS_PROXY"),
        cfg.get("hackerone_https_proxy"),
        cfg.get("h1_https_proxy"),
    )
    explicit_no_proxy = _first_nonempty(
        os.getenv("HACKERONE_NO_PROXY"),
        os.getenv("H1_NO_PROXY"),
        cfg.get("hackerone_no_proxy"),
        cfg.get("h1_no_proxy"),
    )
    standard_http = _first_nonempty(os.getenv("HTTP_PROXY"), os.getenv("http_proxy"))
    standard_https = _first_nonempty(os.getenv("HTTPS_PROXY"), os.getenv("https_proxy"))
    standard_no_proxy = _first_nonempty(os.getenv("NO_PROXY"), os.getenv("no_proxy"))
    return {
        "inherits_standard_env": True,
        "explicit_overrides_present": bool(explicit_http or explicit_https or explicit_no_proxy),
        "explicit_overrides": {
            "http": _proxy_url_display(explicit_http),
            "https": _proxy_url_display(explicit_https),
            "no_proxy": explicit_no_proxy,
        },
        "standard_env": {
            "http": _proxy_url_display(standard_http),
            "https": _proxy_url_display(standard_https),
            "no_proxy": standard_no_proxy,
        },
    }


def _explicit_proxy_env_overrides() -> Dict[str, str]:
    cfg = _load_config()
    explicit_http = _first_nonempty(
        os.getenv("HACKERONE_HTTP_PROXY"),
        os.getenv("H1_HTTP_PROXY"),
        cfg.get("hackerone_http_proxy"),
        cfg.get("h1_http_proxy"),
    )
    explicit_https = _first_nonempty(
        os.getenv("HACKERONE_HTTPS_PROXY"),
        os.getenv("H1_HTTPS_PROXY"),
        cfg.get("hackerone_https_proxy"),
        cfg.get("h1_https_proxy"),
    )
    explicit_no_proxy = _first_nonempty(
        os.getenv("HACKERONE_NO_PROXY"),
        os.getenv("H1_NO_PROXY"),
        cfg.get("hackerone_no_proxy"),
        cfg.get("h1_no_proxy"),
    )
    overrides: Dict[str, str] = {}
    if explicit_http:
        overrides["HTTP_PROXY"] = explicit_http
        overrides["http_proxy"] = explicit_http
    if explicit_https:
        overrides["HTTPS_PROXY"] = explicit_https
        overrides["https_proxy"] = explicit_https
    if explicit_no_proxy:
        overrides["NO_PROXY"] = explicit_no_proxy
        overrides["no_proxy"] = explicit_no_proxy
    return overrides


@contextlib.contextmanager
def _temporary_env(overrides: Dict[str, str]):
    sentinel = object()
    previous: Dict[str, object] = {}
    for key, value in overrides.items():
        previous[key] = os.environ.get(key, sentinel)
        os.environ[key] = value
    try:
        yield
    finally:
        for key, old_value in previous.items():
            if old_value is sentinel:
                os.environ.pop(key, None)
            else:
                os.environ[key] = str(old_value)



def _guess_error_type(status: Optional[int]) -> str:
    if status == 400:
        return "validation_error"
    if status == 401:
        return "auth_error"
    if status == 403:
        return "permission_error"
    if status == 404:
        return "not_found"
    if status == 409:
        return "conflict_error"
    if status == 429:
        return "rate_limited"
    if status is not None:
        return "http_error"
    return "request_error"



def _guess_hint(status: Optional[int]) -> Optional[str]:
    if status == 401:
        return "Check HackerOne API identifier/username and token value"
    if status == 403:
        return "The token exists but this operation is not permitted for the current hacker account"
    if status == 404:
        return "Check the handle/id/path, or use search/resolve tools to discover the right resource"
    if status == 409:
        return "The requested write operation conflicts with current HackerOne resource state"
    if status == 429:
        return "Back off and retry later; HackerOne rate limited the request"
    return None



def _coerce_page(page: int, page_size: int) -> Dict[str, int]:
    return {
        "page[number]": max(int(page or 1), 1),
        "page[size]": max(int(page_size or 25), 1),
    }



def _json_api_payload(payload_type: str, attributes: Dict[str, Any]) -> Dict[str, Any]:
    clean_attributes = {key: value for key, value in attributes.items() if value not in (None, "", [], {})}
    return {"data": {"type": payload_type, "attributes": clean_attributes}}


def _extract_jsonapi_primary_resource(payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    data = payload.get("data")
    if isinstance(data, dict):
        return data
    # Some HackerOne endpoints return the primary resource at the top level
    # instead of wrapping it under a top-level "data" object.
    if isinstance(payload.get("attributes"), dict):
        return payload
    return {}



def _encode_multipart(fields: Dict[str, Any], file_paths: Sequence[str]) -> Tuple[bytes, str]:
    boundary = f"openclaw-h1-{int(time.time() * 1000)}"
    chunks: List[bytes] = []

    def add_bytes(data: bytes) -> None:
        chunks.append(data)

    for name, value in fields.items():
        values = value if isinstance(value, list) else [value]
        for entry in values:
            add_bytes(f"--{boundary}\r\n".encode())
            add_bytes(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
            add_bytes(str(entry).encode())
            add_bytes(b"\r\n")

    for file_path in file_paths:
        path = Path(file_path).expanduser()
        if not path.exists() or not path.is_file():
            raise HackerOneApiError(
                f"Attachment file does not exist: {path}",
                error_type="validation_error",
            )
        mime_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        add_bytes(f"--{boundary}\r\n".encode())
        add_bytes(
            (
                f'Content-Disposition: form-data; name="files[]"; filename="{path.name}"\r\n'
                f"Content-Type: {mime_type}\r\n\r\n"
            ).encode()
        )
        add_bytes(path.read_bytes())
        add_bytes(b"\r\n")

    add_bytes(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


class HackerOneApiClient:
    def __init__(self, *, api_base: str = API_BASE, timeout: int = 20) -> None:
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        form_fields: Optional[Dict[str, Any]] = None,
        file_paths: Optional[Sequence[str]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Any:
        username, token = get_h1_credentials()
        if not username or not token:
            raise HackerOneApiError(
                "HackerOne API credentials incomplete: missing token identifier/username or token value",
                error_type="auth_error",
                hint="Set HACKERONE_API_USERNAME and HACKERONE_API_TOKEN, or populate state/vuln_pipeline/config.json",
            )
        if not path.startswith("/"):
            raise HackerOneApiError(
                f"HackerOne API path must start with '/': {path}",
                error_type="validation_error",
            )

        url = f"{self.api_base}{path}"
        query_params = {
            key: value
            for key, value in (params or {}).items()
            if value not in (None, "", [], {})
        }
        if query_params:
            query = urllib.parse.urlencode(query_params, doseq=True)
            if query:
                url = f"{url}?{query}"

        auth = base64.b64encode(f"{username}:{token}".encode()).decode()
        request_headers = {
            "Authorization": f"Basic {auth}",
            "Accept": JSON_ACCEPT,
            "User-Agent": USER_AGENT,
        }
        if headers:
            request_headers.update({key: value for key, value in headers.items() if value not in (None, "")})

        data: Optional[bytes] = None
        if file_paths:
            data, content_type = _encode_multipart(form_fields or {}, file_paths)
            request_headers["Content-Type"] = content_type
        elif json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            request_headers["Content-Type"] = JSON_CONTENT_TYPE

        req = urllib.request.Request(url, data=data, headers=request_headers, method=method.upper())
        proxy_env_overrides = _explicit_proxy_env_overrides()
        try:
            with _temporary_env(proxy_env_overrides):
                with urllib.request.urlopen(req, timeout=self.timeout) as response:
                    body = response.read().decode("utf-8", errors="ignore")
                    if not body:
                        return {}
                    try:
                        return json.loads(body)
                    except json.JSONDecodeError:
                        return {"raw_text": body}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore") if hasattr(exc, "read") else ""
            raise HackerOneApiError(
                f"HackerOne API HTTP {exc.code}",
                error_type=_guess_error_type(exc.code),
                status=exc.code,
                hint=_guess_hint(exc.code),
                body=body,
            ) from exc
        except urllib.error.URLError as exc:
            raise HackerOneApiError(
                f"HackerOne API request failed: {exc.reason}",
                error_type="network_error",
            ) from exc

    def request_json(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        response = self.request("GET", path, params=params)
        if not isinstance(response, dict):
            raise HackerOneApiError(
                f"Expected JSON object response from {path}",
                error_type="decode_error",
            )
        return response

    def auth_status(self) -> Dict[str, Any]:
        username, _token = get_h1_credentials()
        authenticated = has_h1_credentials()
        return {
            "ok": True,
            "authenticated": authenticated,
            "username": username,
            "api_base": self.api_base,
            "proxy": _proxy_snapshot(),
            "capabilities": {
                "programs_read": authenticated,
                "reports_read": authenticated,
                "report_intents_write": authenticated,
                "attachments_write": authenticated,
                "payments_read": authenticated,
            },
        }

    def auth_validate(self, *, lightweight: bool = True) -> Dict[str, Any]:
        start = time.monotonic()
        endpoint = "/programs"
        params = _coerce_page(1, 1 if lightweight else 3)
        self.request_json(endpoint, params)
        latency_ms = round((time.monotonic() - start) * 1000, 2)
        return {"ok": True, "validated": True, "endpoint": endpoint, "latency_ms": latency_ms}

    def programs_list(
        self,
        *,
        page: int = 1,
        page_size: int = 25,
        query: str = "",
        state: str = "",
        offers_bounties: Optional[bool] = None,
        open_scope: Optional[bool] = None,
    ) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 25), 1)
        data = self.request_json("/programs", _coerce_page(page, page_size))
        items = [normalize_program(item) for item in (data.get("data") or [])]
        query_text = clean_str(query).lower()
        if query_text:
            items = [
                item
                for item in items
                if query_text in clean_str(item.get("handle")).lower()
                or query_text in clean_str(item.get("name")).lower()
                or query_text in clean_str(item.get("policy_markdown")).lower()
            ]
        if state:
            state_text = clean_str(state).lower()
            items = [item for item in items if clean_str(item.get("state")).lower() == state_text]
        if offers_bounties is not None:
            items = [item for item in items if item.get("offers_bounties") is offers_bounties]
        if open_scope is not None:
            items = [item for item in items if item.get("open_scope") is open_scope]
        return {
            "ok": True,
            "items": items,
            "page": parse_page(data, page, page_size),
            "raw": {"returned": len(items)},
        }

    def program_get_raw(self, handle: str) -> Dict[str, Any]:
        return self.request_json(f"/programs/{clean_str(handle).lower()}")

    def program_get(self, handle: str) -> Dict[str, Any]:
        data = self.program_get_raw(handle)
        return {"ok": True, "program": normalize_program(_extract_jsonapi_primary_resource(data))}

    def program_search(self, query: str, *, page: int = 1, page_size: int = 20) -> Dict[str, Any]:
        return self.programs_list(page=page, page_size=page_size, query=query)

    def scopes_list(
        self,
        handle: str,
        *,
        page: int = 1,
        page_size: int = 100,
        eligible_for_bounty: Optional[bool] = None,
        eligible_for_submission: Optional[bool] = None,
        asset_type: str = "",
    ) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 100), 1)
        data = self.request_json(
            f"/programs/{clean_str(handle).lower()}/structured_scopes",
            _coerce_page(page, page_size),
        )
        items = [normalize_scope(item) for item in (data.get("data") or [])]
        if eligible_for_bounty is not None:
            items = [item for item in items if item.get("eligible_for_bounty") is eligible_for_bounty]
        if eligible_for_submission is not None:
            items = [item for item in items if item.get("eligible_for_submission") is eligible_for_submission]
        if asset_type:
            target_type = clean_str(asset_type).lower()
            items = [item for item in items if clean_str(item.get("asset_type")).lower() == target_type]
        return {
            "ok": True,
            "handle": clean_str(handle).lower(),
            "items": items,
            "page": parse_page(data, page, page_size),
        }

    def scope_exclusions(self, handle: str, *, page: int = 1, page_size: int = 100) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 100), 1)
        data = self.request_json(
            f"/programs/{clean_str(handle).lower()}/scope_exclusions",
            _coerce_page(page, page_size),
        )
        items = [normalize_scope_exclusion(item) for item in (data.get("data") or [])]
        return {
            "ok": True,
            "handle": clean_str(handle).lower(),
            "items": items,
            "page": parse_page(data, page, page_size),
        }

    def scopes_summary(self, handle: str) -> Dict[str, Any]:
        program = self.program_get(handle)["program"]
        scopes = self.scopes_list(handle, page_size=100)["items"]
        exclusions = self.scope_exclusions(handle, page_size=100)["items"]
        eligible_submission = sum(1 for item in scopes if item.get("eligible_for_submission") is True)
        eligible_bounty = sum(1 for item in scopes if item.get("eligible_for_bounty") is True)
        github_repos = distinct_nonempty(repo for item in scopes for repo in (item.get("github_repos") or []))
        return {
            "ok": True,
            "handle": clean_str(handle).lower(),
            "program": program,
            "summary": {
                "scope_count": len(scopes),
                "eligible_submission_count": eligible_submission,
                "eligible_bounty_count": eligible_bounty,
                "exclusion_count": len(exclusions),
                "github_repo_hints": github_repos,
                "max_severity_values": distinct_nonempty(item.get("max_severity") for item in scopes),
            },
            "scopes": scopes,
            "exclusions": exclusions,
        }

    def weaknesses_list(self, handle: str, *, page: int = 1, page_size: int = 100) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 100), 1)
        data = self.request_json(
            f"/programs/{clean_str(handle).lower()}/weaknesses",
            _coerce_page(page, page_size),
        )
        items = [normalize_weakness(item) for item in (data.get("data") or [])]
        return {
            "ok": True,
            "handle": clean_str(handle).lower(),
            "items": items,
            "page": parse_page(data, page, page_size),
        }

    def hacktivity_list(self, *, query_string: str = "", page: int = 1, page_size: int = 25) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 25), 1)
        data = self.request_json(
            "/hacktivity",
            {
                "queryString": clean_str(query_string),
                **_coerce_page(page, page_size),
            },
        )
        items = [normalize_hacktivity(item) for item in (data.get("data") or [])]
        return {
            "ok": True,
            "query_string": clean_str(query_string),
            "items": items,
            "page": parse_page(data, page, page_size),
        }

    def hacktivity_by_program(
        self,
        handle: str,
        *,
        page: int = 1,
        page_size: int = 25,
        severity: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        data = self.hacktivity_list(
            query_string=f"team:{clean_str(handle).lower()}",
            page=page,
            page_size=page_size,
        )
        items = data["items"]
        severity_filter = {clean_str(item).lower() for item in (severity or []) if clean_str(item)}
        if severity_filter:
            items = [item for item in items if clean_str(item.get("severity_rating")).lower() in severity_filter]
        return {"ok": True, "handle": clean_str(handle).lower(), "items": items, "page": data["page"]}

    def hacktivity_summary(self, handle: str, *, page_size: int = 50) -> Dict[str, Any]:
        items = self.hacktivity_by_program(handle, page_size=page_size)["items"]
        severity = severity_counts(items)
        total_awarded_amount = round(sum(float(item.get("total_awarded_amount") or 0.0) for item in items), 2)
        latest = items[0] if items else {}
        return {
            "ok": True,
            "handle": clean_str(handle).lower(),
            "summary": {
                "count": len(items),
                "severity": severity,
                "total_awarded_amount": total_awarded_amount,
                "latest": latest,
            },
            "items": items,
        }

    def reports_list(
        self,
        *,
        page: int = 1,
        page_size: int = 25,
        state: str = "",
        query: str = "",
    ) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 25), 1)
        data = self.request_json("/me/reports", _coerce_page(page, page_size))
        items = [normalize_report(item) for item in (data.get("data") or [])]
        if state:
            wanted_state = clean_str(state).lower()
            items = [item for item in items if clean_str(item.get("state")).lower() == wanted_state]
        query_text = clean_str(query).lower()
        if query_text:
            items = [
                item
                for item in items
                if query_text in clean_str(item.get("title")).lower()
                or query_text in clean_str(item.get("team_handle")).lower()
                or query_text in clean_str(item.get("severity_rating")).lower()
            ]
        return {"ok": True, "items": items, "page": parse_page(data, page, page_size)}

    def reports_get(self, report_id: str) -> Dict[str, Any]:
        data = self.request_json(f"/reports/{clean_str(report_id)}")
        return {"ok": True, "report": normalize_report(data.get("data") or {}, include_body=True)}

    def reports_search(
        self,
        query: str,
        *,
        page: int = 1,
        page_size: int = 25,
        state: str = "",
    ) -> Dict[str, Any]:
        return self.reports_list(page=page, page_size=page_size, state=state, query=query)

    def reports_timeline(self, report_id: str) -> Dict[str, Any]:
        data = self.request_json(f"/reports/{clean_str(report_id)}/activities")
        return {"ok": True, "report_id": clean_str(report_id), "activities": data.get("data") or []}

    def payments_balance(self) -> Dict[str, Any]:
        data = self.request_json("/payments/balance")
        balance = parse_number((data.get("data") or {}).get("balance")) or 0.0
        return {"ok": True, "balance": balance}

    def payments_earnings(self, *, page: int = 1, page_size: int = 25) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 25), 1)
        data = self.request_json("/payments/earnings", _coerce_page(page, page_size))
        items = [normalize_payment_entry(item) for item in (data.get("data") or [])]
        return {"ok": True, "items": items, "page": parse_page(data, page, page_size)}

    def payments_payouts(self, *, page: int = 1, page_size: int = 25) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 25), 1)
        data = self.request_json("/payments/payouts", _coerce_page(page, page_size))
        items = [normalize_payment_entry(item) for item in (data.get("data") or [])]
        return {"ok": True, "items": items, "page": parse_page(data, page, page_size)}

    def payments_summary(self) -> Dict[str, Any]:
        balance = self.payments_balance()["balance"]
        earnings = self.payments_earnings(page_size=100)["items"]
        payouts = self.payments_payouts(page_size=100)["items"]
        total_earnings = round(sum(float(item.get("amount") or 0.0) for item in earnings), 2)
        total_payouts = round(sum(float(item.get("amount") or 0.0) for item in payouts), 2)
        return {
            "ok": True,
            "summary": {
                "balance": balance,
                "earnings_count": len(earnings),
                "payouts_count": len(payouts),
                "total_earnings": total_earnings,
                "total_payouts": total_payouts,
            },
            "earnings": earnings,
            "payouts": payouts,
        }

    def report_intents_list(self, *, page: int = 1, page_size: int = 25, query: str = "") -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 25), 1)
        data = self.request_json("/report_intents", _coerce_page(page, page_size))
        items = [normalize_report_intent(item) for item in (data.get("data") or [])]
        query_text = clean_str(query).lower()
        if query_text:
            items = [
                item
                for item in items
                if query_text in clean_str(item.get("title")).lower()
                or query_text in clean_str(item.get("description")).lower()
                or query_text in clean_str(item.get("team_handle")).lower()
            ]
        return {"ok": True, "items": items, "page": parse_page(data, page, page_size)}

    def report_intents_get(self, report_intent_id: str) -> Dict[str, Any]:
        data = self.request_json(f"/report_intents/{clean_str(report_intent_id)}")
        return {"ok": True, "report_intent": normalize_report_intent(data.get("data") or {})}

    def report_intents_create(self, *, team_handle: str, description: str) -> Dict[str, Any]:
        data = self.request(
            "POST",
            "/report_intents",
            json_body=_json_api_payload(
                "report-intent",
                {"team_handle": clean_str(team_handle), "description": clean_str(description)},
            ),
        )
        if not isinstance(data, dict):
            raise HackerOneApiError("Unexpected response while creating report intent", error_type="decode_error")
        return {"ok": True, "report_intent": normalize_report_intent(data.get("data") or {})}

    def report_intents_update(
        self,
        report_intent_id: str,
        *,
        description: str = "",
        title: str = "",
    ) -> Dict[str, Any]:
        data = self.request(
            "PATCH",
            f"/report_intents/{clean_str(report_intent_id)}",
            json_body=_json_api_payload(
                "report-intent",
                {
                    "description": clean_str(description),
                    "title": clean_str(title),
                },
            ),
        )
        if not isinstance(data, dict):
            raise HackerOneApiError("Unexpected response while updating report intent", error_type="decode_error")
        return {"ok": True, "report_intent": normalize_report_intent(data.get("data") or {})}

    def report_intents_delete(self, report_intent_id: str) -> Dict[str, Any]:
        data = self.request("DELETE", f"/report_intents/{clean_str(report_intent_id)}")
        return {"ok": True, "report_intent_id": clean_str(report_intent_id), "raw": data}

    def report_intents_submit(self, report_intent_id: str) -> Dict[str, Any]:
        data = self.request("POST", f"/report_intents/{clean_str(report_intent_id)}/submit")
        if isinstance(data, dict) and data.get("data"):
            return {"ok": True, "report": normalize_report(data.get("data") or {}, include_body=True)}
        return {"ok": True, "report_intent_id": clean_str(report_intent_id), "raw": data}

    def report_intent_attachments_list(self, report_intent_id: str, *, page: int = 1, page_size: int = 25) -> Dict[str, Any]:
        page = max(int(page or 1), 1)
        page_size = max(int(page_size or 25), 1)
        data = self.request_json(
            f"/report_intents/{clean_str(report_intent_id)}/attachments",
            _coerce_page(page, page_size),
        )
        items = [normalize_report_intent_attachment(item) for item in (data.get("data") or [])]
        return {
            "ok": True,
            "report_intent_id": clean_str(report_intent_id),
            "items": items,
            "page": parse_page(data, page, page_size),
        }

    def report_intent_attachments_upload(self, report_intent_id: str, file_paths: Sequence[str]) -> Dict[str, Any]:
        files = [clean_str(path) for path in file_paths if clean_str(path)]
        if not files:
            raise HackerOneApiError("At least one file path is required", error_type="validation_error")
        data = self.request(
            "POST",
            f"/report_intents/{clean_str(report_intent_id)}/attachments",
            form_fields={},
            file_paths=files,
        )
        if not isinstance(data, dict):
            raise HackerOneApiError("Unexpected response while uploading attachments", error_type="decode_error")
        items = [normalize_report_intent_attachment(item) for item in (data.get("data") or [])]
        return {"ok": True, "report_intent_id": clean_str(report_intent_id), "items": items}

    def report_intent_attachments_delete(self, report_intent_id: str, attachment_id: str) -> Dict[str, Any]:
        data = self.request(
            "DELETE",
            f"/report_intents/{clean_str(report_intent_id)}/attachments/{clean_str(attachment_id)}",
        )
        return {
            "ok": True,
            "report_intent_id": clean_str(report_intent_id),
            "attachment_id": clean_str(attachment_id),
            "raw": data,
        }

    def raw_request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        form_fields: Optional[Dict[str, Any]] = None,
        file_paths: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        return {
            "ok": True,
            "method": method.upper(),
            "path": path,
            "response": self.request(
                method,
                path,
                params=params,
                json_body=json_body,
                form_fields=form_fields,
                file_paths=file_paths,
            ),
        }

    def doctor(self) -> Dict[str, Any]:
        cfg = _load_config()
        present_keys = [
            key
            for key in (
                "hackerone_api_username",
                "h1_api_username",
                "hackerone_api_identifier",
                "h1_api_identifier",
                "hackerone_api_token",
                "h1_api_token",
                "hackerone_apikey",
                "h1_apikey",
            )
            if key in cfg and clean_str(cfg.get(key))
        ]
        status = self.auth_status()
        try:
            validation = self.auth_validate()
        except HackerOneApiError as exc:
            validation = {"ok": False, "validated": False, "error": exc.to_dict()}
        tool_probes: Dict[str, Any] = {}
        for probe_name, func in (
            ("programs.list", lambda: self.programs_list(page_size=1)),
            ("report_intents.list", lambda: self.report_intents_list(page_size=1)),
            ("payments.balance", self.payments_balance),
        ):
            try:
                tool_probes[probe_name] = {"ok": True, "probe": func()}
            except HackerOneApiError as exc:
                tool_probes[probe_name] = {"ok": False, "error": exc.to_dict()}
        return {
            "ok": status.get("authenticated", False) and validation.get("ok", False),
            "auth_status": status,
            "auth_validate": validation,
            "probes": tool_probes,
            "proxy": _proxy_snapshot(),
            "config": {
                "config_path": str(CONFIG),
                "present_keys": present_keys,
                "env_username_present": bool(clean_str(os.getenv("HACKERONE_API_USERNAME")) or clean_str(os.getenv("H1_API_USERNAME"))),
                "env_token_present": bool(clean_str(os.getenv("HACKERONE_API_TOKEN")) or clean_str(os.getenv("H1_API_TOKEN"))),
            },
        }



def default_client() -> HackerOneApiClient:
    return HackerOneApiClient()



def request_json(path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return default_client().request_json(path, params)



def guess_handle_candidates(
    repo: str,
    *,
    official_urls: Optional[Sequence[str]] = None,
    candidate_handles: Optional[Sequence[str]] = None,
) -> List[str]:
    repo_text = clean_str(repo).lower()
    owner, _, name = repo_text.partition("/")
    raw_candidates: List[str] = []
    raw_candidates.extend(candidate_handles or [])
    for url in official_urls or []:
        handle = extract_handle_from_url(url)
        if handle:
            raw_candidates.append(handle)
    for candidate in (
        name,
        owner,
        name.replace(".", ""),
        name.replace("-", ""),
        owner.replace("-", ""),
        repo_text.replace("/", "-"),
    ):
        if candidate:
            raw_candidates.append(candidate)
    return distinct_nonempty(item.lower() for item in raw_candidates)[:12]



def resolve_repo_to_program(
    repo: str,
    *,
    official_urls: Optional[Sequence[str]] = None,
    security_policy_url: str = "",
    candidate_handles: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    client = default_client()
    repo_text = clean_str(repo).lower()
    owner, _, name = repo_text.partition("/")
    candidates = guess_handle_candidates(
        repo_text,
        official_urls=official_urls,
        candidate_handles=candidate_handles,
    )
    checked_handles: List[str] = []
    auth_skipped_handles: List[str] = []
    matches: List[Dict[str, Any]] = []
    official_handle_set = {
        extract_handle_from_url(url)
        for url in (official_urls or [])
        if extract_handle_from_url(url)
    }
    for handle in candidates:
        try:
            raw = client.program_get_raw(handle)
        except HackerOneApiError as exc:
            checked_handles.append(handle)
            if exc.status in {401, 403}:
                # Public program probes can return 401/403 for a bad guessed handle; keep searching.
                auth_skipped_handles.append(handle)
                continue
            continue
        checked_handles.append(handle)
        program = normalize_program(_extract_jsonapi_primary_resource(raw))
        reasons: List[str] = []
        confidence = 0.35
        if handle in official_handle_set or program.get("handle") in official_handle_set:
            confidence += 0.45
            reasons.append(f"official URL mentions hackerone.com/{program.get('handle') or handle}")
        else:
            reasons.append("program exists via API")
        policy_text = clean_str(program.get("policy_markdown")).lower()
        name_text = clean_str(program.get("name")).lower()
        policy_repo_hints = extract_github_repos(policy_text)
        if name and (name in policy_text or name in name_text):
            confidence += 0.12
            reasons.append("program scope/policy matches repo name")
        if owner and (owner in policy_text or owner in name_text):
            confidence += 0.08
            reasons.append("program scope/policy matches repo owner")
        if repo_text in policy_repo_hints:
            confidence += 0.18
            reasons.append("program policy explicitly references the repo")
        if program.get("offers_bounties"):
            confidence += 0.03
            reasons.append("program offers bounties")
        if program.get("open_scope"):
            confidence += 0.02
            reasons.append("program has open scope")
        matches.append(
            {
                "handle": program.get("handle") or handle,
                "confidence": round(min(confidence, 0.99), 2),
                "reasons": reasons,
                "program": program,
            }
        )
    matches.sort(key=lambda item: item.get("confidence", 0.0), reverse=True)
    best = matches[0] if matches else None
    return {
        "ok": bool(best),
        "repo": repo_text,
        "security_policy_url": clean_str(security_policy_url),
        "checked_handles": checked_handles,
        "match": (
            {
                "handle": best.get("handle"),
                "confidence": best.get("confidence"),
                "reasons": best.get("reasons"),
            }
            if best
            else None
        ),
        "alternatives": [
            {"handle": item.get("handle"), "confidence": item.get("confidence")}
            for item in matches[1:6]
        ],
        "program": best.get("program") if best else None,
        "auth_skipped_handles": auth_skipped_handles,
    }



def fetch_program_bundle(handle: str) -> Dict[str, Any]:
    client = default_client()
    handle_text = clean_str(handle).lower()
    return {
        "ok": True,
        "handle": handle_text,
        "program": client.program_get_raw(handle_text),
        "structured_scopes": client.request_json(f"/programs/{handle_text}/structured_scopes", _coerce_page(1, 100)),
        "scope_exclusions": client.request_json(f"/programs/{handle_text}/scope_exclusions", _coerce_page(1, 100)),
        "weaknesses": client.request_json(f"/programs/{handle_text}/weaknesses", _coerce_page(1, 100)),
        "hacktivity": client.request_json("/hacktivity", {"queryString": f"team:{handle_text}", **_coerce_page(1, 25)}),
    }



def fetch_program_bundle_for_summary(summary: Dict[str, Any], official_h1_urls: Sequence[str]) -> Dict[str, Any]:
    resolution = resolve_repo_to_program(
        summary.get("repo", ""),
        official_urls=official_h1_urls,
        security_policy_url=summary.get("security_policy_url", ""),
    )
    match = resolution.get("match") or {}
    handle = clean_str(match.get("handle")).lower()
    if not handle:
        return {"ok": False, "checked_handles": resolution.get("checked_handles") or [], "resolution": resolution}
    bundle = fetch_program_bundle(handle)
    bundle["checked_handles"] = resolution.get("checked_handles") or []
    bundle["resolution"] = resolution
    return bundle



def summarize_program_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    if not bundle.get("ok"):
        return {
            "ok": False,
            "notes": ["HackerOne API 未找到匹配 program"],
            "checked_handles": bundle.get("checked_handles") or [],
        }
    program = normalize_program(_extract_jsonapi_primary_resource(bundle.get("program") or {}))
    scopes = [normalize_scope(item) for item in ((bundle.get("structured_scopes") or {}).get("data") or [])]
    exclusions = [normalize_scope_exclusion(item) for item in ((bundle.get("scope_exclusions") or {}).get("data") or [])]
    weaknesses = [normalize_weakness(item) for item in ((bundle.get("weaknesses") or {}).get("data") or [])]
    hacktivity = [normalize_hacktivity(item) for item in ((bundle.get("hacktivity") or {}).get("data") or [])]
    eligible_scope_count = sum(
        1
        for item in scopes
        if item.get("eligible_for_bounty") is True or item.get("eligible_for_submission") is True
    )
    severity = severity_counts(hacktivity)
    github_repo_hints = distinct_nonempty(
        [repo for repo in program.get("policy_github_repos") or []]
        + [repo for item in scopes for repo in (item.get("github_repos") or [])]
    )
    return {
        "ok": True,
        "handle": program.get("handle"),
        "name": program.get("name"),
        "policy": program.get("policy_markdown"),
        "structured_scope_count": len(scopes),
        "eligible_scope_count": eligible_scope_count,
        "scope_exclusion_count": len(exclusions),
        "weakness_count": len(weaknesses),
        "hacktivity_count": len(hacktivity),
        "critical_public_count": severity.get("critical", 0),
        "high_public_count": severity.get("high", 0),
        "offers_bounties": program.get("offers_bounties"),
        "open_scope": program.get("open_scope"),
        "state": program.get("state"),
        "submission_state": program.get("submission_state"),
        "url": program.get("url"),
        "checked_handles": bundle.get("checked_handles") or [],
        "github_repo_hints": github_repo_hints,
    }



def is_high_confidence_program_summary(summary: Dict[str, Any]) -> bool:
    if not summary.get("ok"):
        return False
    handle = clean_str(summary.get("handle"))
    state = clean_str(summary.get("state")).lower()
    submission_state = clean_str(summary.get("submission_state")).lower()
    scope_count = int(summary.get("structured_scope_count") or 0)
    eligible_scope_count = int(summary.get("eligible_scope_count") or 0)
    if not handle:
        return False
    if state and state not in {"public_mode", "soft_launched", "sandboxed", "disabled", "private_mode", "open"}:
        return False
    if submission_state and submission_state in {"disabled", "closed", "inactive"}:
        return False
    return scope_count > 0 or eligible_scope_count > 0 or bool(summary.get("offers_bounties"))



def priority_boost_from_program_summary(summary: Dict[str, Any]) -> int:
    if not summary.get("ok"):
        return 0
    boost = 0
    boost += min(int(summary.get("eligible_scope_count") or 0), 20) * 5
    boost += min(int(summary.get("hacktivity_count") or 0), 20) * 2
    boost += min(int(summary.get("critical_public_count") or 0), 10) * 6
    boost += min(int(summary.get("high_public_count") or 0), 10) * 3
    boost += min(int(summary.get("weakness_count") or 0), 25)
    if summary.get("offers_bounties"):
        boost += 25
    if summary.get("open_scope"):
        boost += 10
    return boost



def target_score(handle: str) -> Dict[str, Any]:
    bundle = fetch_program_bundle(handle)
    summary = summarize_program_bundle(bundle)
    if not summary.get("ok"):
        return {"ok": False, "handle": clean_str(handle).lower(), "error": summary}
    factors = {
        "offers_bounties": 25 if summary.get("offers_bounties") else 0,
        "eligible_scope_count": min(int(summary.get("eligible_scope_count") or 0), 20) * 5,
        "hacktivity_activity": min(int(summary.get("hacktivity_count") or 0), 20) * 2,
        "critical_public_count": min(int(summary.get("critical_public_count") or 0), 10) * 6,
        "high_public_count": min(int(summary.get("high_public_count") or 0), 10) * 3,
        "open_scope": 10 if summary.get("open_scope") else 0,
        "weakness_catalog": min(int(summary.get("weakness_count") or 0), 25),
        "submission_state": 3 if clean_str(summary.get("submission_state")).lower() not in {"", "closed", "disabled", "inactive"} else 0,
    }
    score = sum(factors.values())
    summary_text = "high-value active program with broad scope and visible historical signal"
    if score < 40:
        summary_text = "limited signal or narrow scope compared to stronger public programs"
    elif score < 70:
        summary_text = "moderately attractive program with usable scope and some public signal"
    return {
        "ok": True,
        "handle": clean_str(handle).lower(),
        "score": score,
        "factors": factors,
        "summary": summary_text,
        "program_summary": summary,
    }



def programs_list(**kwargs: Any) -> Dict[str, Any]:
    return default_client().programs_list(**kwargs)



def program_get(handle: str) -> Dict[str, Any]:
    return default_client().program_get(handle)



def program_search(query: str, **kwargs: Any) -> Dict[str, Any]:
    return default_client().program_search(query, **kwargs)



def scopes_list(handle: str, **kwargs: Any) -> Dict[str, Any]:
    return default_client().scopes_list(handle, **kwargs)



def scope_exclusions(handle: str, **kwargs: Any) -> Dict[str, Any]:
    return default_client().scope_exclusions(handle, **kwargs)



def hacktivity_list(**kwargs: Any) -> Dict[str, Any]:
    return default_client().hacktivity_list(**kwargs)



def hacktivity_by_program(handle: str, **kwargs: Any) -> Dict[str, Any]:
    return default_client().hacktivity_by_program(handle, **kwargs)
