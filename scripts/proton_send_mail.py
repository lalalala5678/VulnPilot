#!/opt/homebrew/bin/python3
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

OPENCLAW_CONFIG = Path.home() / ".openclaw" / "openclaw.json"
OPENCLAW_GATEWAY_LABEL = "ai.openclaw.gateway"
OPENCLAW_NODE_LABEL = "ai.openclaw.node"
OPENCLAW_BROWSER_CDP_URL = os.environ.get("OPENCLAW_BROWSER_CDP_URL", "http://127.0.0.1:18800").strip() or "http://127.0.0.1:18800"


def load_openclaw_config_data() -> Dict[str, Any]:
    if not OPENCLAW_CONFIG.exists():
        return {}
    with OPENCLAW_CONFIG.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def load_openclaw_token() -> str:
    cfg = load_openclaw_config_data()
    return cfg.get("gateway", {}).get("auth", {}).get("token", "")


def run(cmd: List[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def fetch_json(url: str, timeout: int = 10) -> Any:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def cdp_list_targets(timeout: int = 10) -> List[Dict[str, Any]]:
    payload = fetch_json(f"{OPENCLAW_BROWSER_CDP_URL}/json/list", timeout=timeout)
    return payload if isinstance(payload, list) else []


def cdp_open_target(url: str, timeout: int = 15) -> Dict[str, Any]:
    request = urllib.request.Request(
        f"{OPENCLAW_BROWSER_CDP_URL}/json/new?{urllib.parse.quote(url, safe='')}",
        method="PUT",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def cdp_browser_ready(timeout: int = 5) -> bool:
    try:
        payload = fetch_json(f"{OPENCLAW_BROWSER_CDP_URL}/json/version", timeout=timeout)
    except Exception:
        return False
    return isinstance(payload, dict) and bool(str(payload.get("Browser", "")).strip())


def wait_for_cdp_browser_ready(total_seconds: int = 12) -> bool:
    deadline = time.time() + max(int(total_seconds or 0), 0)
    while time.time() < deadline:
        if cdp_browser_ready(timeout=2):
            return True
        time.sleep(1)
    return cdp_browser_ready(timeout=2)


def resolve_gateway_http_url(gateway_url: str) -> str:
    raw = (gateway_url or "").strip()
    if not raw:
        cfg = load_openclaw_config_data()
        raw = str(cfg.get("gateway", {}).get("url", "") or "").strip()
    if not raw:
        raw = "ws://127.0.0.1:18789"
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme in {"ws", "http"}:
        scheme = "http"
    elif parsed.scheme in {"wss", "https"}:
        scheme = "https"
    else:
        scheme = "http"
    netloc = parsed.netloc or parsed.path or "127.0.0.1:18789"
    return urllib.parse.urlunparse((scheme, netloc, "/", "", "", ""))


def gateway_runtime_ready(gateway_url: str, timeout: int = 5) -> bool:
    try:
        with urllib.request.urlopen(resolve_gateway_http_url(gateway_url), timeout=timeout) as response:
            status = int(getattr(response, "status", 0) or 0)
            return 200 <= status < 500
    except Exception:
        return False


def list_browser_tabs(token: str, gateway_url: str, profile: str) -> Dict[str, Any]:
    _ = (token, gateway_url)
    try:
        return {"tabs": cdp_list_targets(timeout=5)}
    except Exception:
        restart_browser_runtime(profile, gateway_url)
        return {"tabs": cdp_list_targets(timeout=10)}


def browser_json(
    token: str,
    gateway_url: str,
    profile: str,
    subcmd: str,
    args: List[str],
    timeout: int = 60,
) -> Dict[str, Any]:
    cmd = [
        "openclaw",
        "browser",
        "--url",
        gateway_url,
        "--token",
        token,
        "--browser-profile",
        profile,
        subcmd,
        *args,
        "--json",
    ]
    p = run(cmd, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"browser {subcmd} failed: {p.stderr or p.stdout}")
    try:
        return json.loads(p.stdout or "{}")
    except json.JSONDecodeError as e:
        raise RuntimeError(f"browser {subcmd} json parse failed: {e}; raw={p.stdout[:400]}")


def browser_nojson(
    token: str,
    gateway_url: str,
    profile: str,
    subcmd: str,
    args: List[str],
    timeout: int = 60,
) -> subprocess.CompletedProcess:
    cmd = [
        "openclaw",
        "browser",
        "--url",
        gateway_url,
        "--token",
        token,
        "--browser-profile",
        profile,
        subcmd,
        *args,
        "--json",
    ]
    return run(cmd, timeout=timeout)


def is_recoverable_browser_runtime_error(text: str) -> bool:
    normalized = str(text or "")
    lowered = normalized.lower()
    return (
        "browser not running" in lowered
        or "gateway timeout" in lowered
        or "node invoke timed out" in lowered
        or "econnrefused" in lowered
        or "handshake timeout" in lowered
        or "closed before connect" in lowered
    )


def restart_browser_runtime(profile: str, gateway_url: str = "", timeout: int = 60) -> None:
    uid = str(os.getuid())
    recovery_cmds: List[List[str]] = []
    if not gateway_runtime_ready(gateway_url, timeout=min(timeout, 5)):
        recovery_cmds.append(["launchctl", "kickstart", "-k", f"gui/{uid}/{OPENCLAW_GATEWAY_LABEL}"])
    recovery_cmds.append(["launchctl", "kickstart", "-k", f"gui/{uid}/{OPENCLAW_NODE_LABEL}"])
    for cmd in recovery_cmds:
        run(cmd, timeout=timeout)
        time.sleep(2)
    if not wait_for_cdp_browser_ready(total_seconds=10):
        try:
            proc = run(["openclaw", "browser", "start", "--browser-profile", profile], timeout=timeout)
            if proc.returncode != 0 and not wait_for_cdp_browser_ready(total_seconds=10):
                raise RuntimeError(f"browser start failed: {proc.stderr or proc.stdout}")
        except subprocess.TimeoutExpired:
            if not wait_for_cdp_browser_ready(total_seconds=10):
                raise
    time.sleep(4)


def browser_json_with_runtime_recovery(
    token: str,
    gateway_url: str,
    profile: str,
    subcmd: str,
    args: List[str],
    timeout: int = 60,
) -> Dict[str, Any]:
    try:
        return browser_json(token, gateway_url, profile, subcmd, args, timeout=timeout)
    except Exception as exc:
        if not is_recoverable_browser_runtime_error(str(exc)):
            raise
    restart_browser_runtime(profile, gateway_url)
    return browser_json(token, gateway_url, profile, subcmd, args, timeout=timeout)


def get_mail_page_target(token: str, gateway_url: str, profile: str) -> str:
    try:
        tabs = {"tabs": cdp_list_targets(timeout=5)}
    except Exception:
        restart_browser_runtime(profile, gateway_url)
        tabs = {"tabs": cdp_list_targets(timeout=10)}
    for t in tabs.get("tabs", []):
        if t.get("type") == "page" and "mail.proton.me" in (t.get("url") or ""):
            return t.get("targetId", "") or t.get("id", "")

    return open_mail_page(token, gateway_url, profile)


def open_mail_page(token: str, gateway_url: str, profile: str) -> str:
    _ = (token, gateway_url)
    try:
        opened = cdp_open_target("https://mail.proton.me/u/0/inbox", timeout=15)
    except Exception:
        restart_browser_runtime(profile, gateway_url)
        opened = cdp_open_target("https://mail.proton.me/u/0/inbox", timeout=20)
    tid = opened.get("targetId", "") or opened.get("id", "")
    if not tid:
        raise RuntimeError("无法打开 Proton Mail 标签页")
    return tid


def is_recoverable_mail_navigation_error(text: str) -> bool:
    normalized = str(text or "")
    lowered = normalized.lower()
    return (
        "frame was detached" in lowered
        or "target closed" in lowered
        or "session closed" in lowered
        or "net::err_aborted" in lowered
        or "err_aborted" in lowered
    )


def prepare_mail_target(token: str, gateway_url: str, profile: str) -> str:
    target_id = get_mail_page_target(token, gateway_url, profile)
    try:
        probe = evaluate(
            token,
            gateway_url,
            profile,
            target_id,
            "() => ({ url: location.href || '', title: document.title || '' })",
            timeout=30,
        )
        result = probe.get("result") if isinstance(probe, dict) else {}
        current_url = str((result or {}).get("url", "")).strip()
        current_title = str((result or {}).get("title", "")).strip()
        if "proton.me" in current_url or "Proton" in current_title:
            return target_id
        browser_json_with_runtime_recovery(
            token,
            gateway_url,
            profile,
            "navigate",
            ["https://mail.proton.me/u/0/inbox", "--target-id", target_id],
            timeout=60,
        )
        return target_id
    except Exception as exc:
        text = str(exc)
        if not (is_recoverable_mail_navigation_error(text) or is_recoverable_browser_runtime_error(text)):
            raise
        if is_recoverable_browser_runtime_error(text):
            restart_browser_runtime(profile, gateway_url)
    target_id = open_mail_page(token, gateway_url, profile)
    return target_id


def wait_ms(token: str, gateway_url: str, profile: str, target_id: str, ms: int) -> None:
    _ = (token, gateway_url, profile, target_id)
    time.sleep(max(int(ms or 0), 0) / 1000.0)


def evaluate(token: str, gateway_url: str, profile: str, target_id: str, fn: str, timeout: int = 60) -> Dict[str, Any]:
    return browser_json(
        token,
        gateway_url,
        profile,
        "evaluate",
        ["--target-id", target_id, "--fn", fn],
        timeout=timeout,
    )


def summarize_text(value: str, limit: int = 120) -> str:
    normalized = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(normalized) <= limit:
        return normalized
    return normalized[: max(limit - 1, 0)] + "…"


def summarize_draft_input(draft: Dict[str, Any]) -> Dict[str, Any]:
    recipient = str(draft.get("to", "")).strip()
    attachments = [Path(x).expanduser() for x in draft.get("attachments", []) if str(x).strip()]
    attachment_names = [path.name for path in attachments]
    missing_attachments = [str(path) for path in attachments if not path.exists()]
    subject = str(draft.get("subject", "")).strip()
    body = str(draft.get("body", "")).strip()
    return {
        "recipient": recipient,
        "recipient_domain": recipient.partition("@")[2].lower().strip(),
        "subject_length": len(subject),
        "subject_preview": summarize_text(subject, limit=80),
        "body_length": len(body),
        "body_line_count": len(body.splitlines()) if body else 0,
        "body_preview": summarize_text(body, limit=160),
        "attachment_count": len(attachments),
        "attachment_names": attachment_names,
        "missing_attachment_paths": missing_attachments,
    }


def browser_config_snapshot(gateway_url: str, profile: str, token: str) -> Dict[str, Any]:
    return {
        "gateway_url": str(gateway_url or "").strip(),
        "gateway_url_source": "arg.gateway_url",
        "browser_profile": str(profile or "").strip(),
        "browser_profile_source": "arg.browser_profile",
        "openclaw_config_path": str(OPENCLAW_CONFIG),
        "token_source": "openclaw_config.gateway.auth.token",
        "token_present": bool(token),
    }


def snapshot_text(token: str, gateway_url: str, profile: str, target_id: str) -> str:
    out = Path("/tmp/proton_send_snapshot.txt")
    browser_json(
        token,
        gateway_url,
        profile,
        "snapshot",
        ["--target-id", target_id, "--format", "ai", "--limit", "600", "--out", str(out)],
        timeout=90,
    )
    return out.read_text(encoding="utf-8", errors="ignore")


def _line_contains_label(line: str, labels: List[str]) -> bool:
    lowered = line.lower()
    for label in labels:
        normalized = str(label or "").strip().lower()
        if not normalized:
            continue
        if f'"{normalized}"' in lowered:
            return True
        if re.search(rf"(?<![a-z0-9]){re.escape(normalized)}(?![a-z0-9])", lowered):
            return True
    return False


def extract_ref(snapshot: str, kind: str, labels: List[str]) -> Optional[str]:
    for line in snapshot.splitlines():
        if kind not in line:
            continue
        if not _line_contains_label(line, labels):
            continue
        m = re.search(r"\[ref=([A-Za-z0-9]+)\]", line)
        if m:
            return m.group(1)
        m = re.match(r"\s*(?:-\s+)?\[([A-Za-z0-9]+)\](?=\s)", line)
        if m:
            return m.group(1)
    return None


def extract_compose_refs(snapshot: str) -> Dict[str, Optional[str]]:
    return {
        "to": extract_ref(snapshot, "textbox", ["到", "To", "Recipient", "收件"]),
        "subject": extract_ref(snapshot, "textbox", ["主题", "Subject"]),
        "send": extract_ref(snapshot, "button", ["发送", "Send"]),
        "attach": extract_ref(snapshot, "button", ["附件", "Attachment"]),
    }


def compose_ref_debug_lines(snapshot: str, limit: int = 12) -> str:
    hits: List[str] = []
    for line in snapshot.splitlines():
        lowered = line.lower()
        if any(token in lowered for token in ("撰写", "to", "收件", "recipient", "subject", "主题", "send", "发送", "attach", "附件")):
            hits.append(line.strip())
        if len(hits) >= limit:
            break
    return " | ".join(hits)


def probe_compose_dom_controls(
    token: str,
    gateway_url: str,
    profile: str,
    target_id: str,
) -> Dict[str, Any]:
    fn = """
() => {
  const isVisible = (el) => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.visibility === 'hidden' || style.display === 'none') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const firstVisible = (selector) => [...document.querySelectorAll(selector)].find(isVisible) || null;
  const visibleCount = (selector) => [...document.querySelectorAll(selector)].filter(isVisible).length;
  const editables = [...document.querySelectorAll('[contenteditable="true"]')].filter((el) => {
    if (!isVisible(el)) return false;
    const label = `${el.getAttribute('aria-label') || ''} ${el.getAttribute('placeholder') || ''}`.toLowerCase();
    if (/(subject|主题|to|收件|recipient|search|搜索)/i.test(label)) return false;
    if (el.closest('[data-testid="composer:to-field"]')) return false;
    return true;
  });
  let iframeEditorCount = 0;
  for (const ifr of [...document.querySelectorAll('iframe')]) {
    try {
      if (isVisible(ifr) && ifr.contentDocument && ifr.contentDocument.body) {
        iframeEditorCount += 1;
      }
    } catch (err) {
      continue;
    }
  }
  return {
    url: location.href || '',
    title: document.title || '',
    compose_dialog_visible: Boolean(
      firstVisible('[data-testid="composer:to"]') ||
      firstVisible('[data-testid="composer:subject"]') ||
      firstVisible('[data-testid="composer:send-button"]') ||
      visibleCount('[data-testid="composer:close-button"]')
    ),
    visible_close_buttons: visibleCount('[data-testid="composer:close-button"]'),
    dom_controls: {
      to: Boolean(firstVisible('[data-testid="composer:to"]')),
      subject: Boolean(firstVisible('[data-testid="composer:subject"]')),
      send: Boolean(firstVisible('[data-testid="composer:send-button"]')),
      attach: Boolean(
        firstVisible(
          '[data-testid="composer:attachment-button"],[data-testid="composer:attach-button"],[data-testid="composer:attachments-button"]'
        )
      ),
      body: Boolean(iframeEditorCount || editables.length),
    },
    body_editor_source: iframeEditorCount ? 'iframe' : editables.length ? 'contenteditable' : '',
    iframe_editor_count: iframeEditorCount,
    contenteditable_editor_count: editables.length,
  };
}
""".strip()
    return evaluate(token, gateway_url, profile, target_id, fn).get("result", {}) or {}


def probe_compose_readiness(
    token: str,
    gateway_url: str,
    profile: str,
    target_id: str,
    *,
    attachments_required: bool = False,
) -> Dict[str, Any]:
    dom_probe = probe_compose_dom_controls(token, gateway_url, profile, target_id)
    dom_controls = dict(dom_probe.get("dom_controls") or {})
    snapshot = ""
    snapshot_error = ""
    try:
        snapshot = snapshot_text(token, gateway_url, profile, target_id)
    except Exception as exc:
        snapshot_error = str(exc)
    refs = extract_compose_refs(snapshot) if snapshot else {"to": None, "subject": None, "send": None, "attach": None}
    key_control_probe = {
        "recipient": {
            "required": True,
            "dom_testid": "composer:to",
            "dom_available": bool(dom_controls.get("to")),
            "fallback_ref": str(refs.get("to") or "").strip(),
        },
        "subject": {
            "required": True,
            "dom_testid": "composer:subject",
            "dom_available": bool(dom_controls.get("subject")),
            "fallback_ref": str(refs.get("subject") or "").strip(),
        },
        "send": {
            "required": True,
            "dom_testid": "composer:send-button",
            "dom_available": bool(dom_controls.get("send")),
            "fallback_ref": str(refs.get("send") or "").strip(),
        },
        "body": {
            "required": True,
            "dom_testid": "",
            "dom_available": bool(dom_controls.get("body")),
            "fallback_ref": "",
        },
        "attachment": {
            "required": bool(attachments_required),
            "dom_testid": "",
            "dom_available": bool(dom_controls.get("attach")),
            "fallback_ref": str(refs.get("attach") or "").strip(),
        },
    }
    missing_required_controls: List[str] = []
    for name, item in key_control_probe.items():
        item["available"] = bool(item.get("dom_available") or item.get("fallback_ref"))
        if item.get("required") and not item["available"]:
            missing_required_controls.append(name)
    readiness = {
        "recipient_ready": bool(key_control_probe["recipient"]["available"]),
        "subject_ready": bool(key_control_probe["subject"]["available"]),
        "send_ready": bool(key_control_probe["send"]["available"]),
        "body_ready": bool(key_control_probe["body"]["available"]),
        "attachments_required": bool(attachments_required),
        "attachment_ready": bool(key_control_probe["attachment"]["available"]),
        "compose_ready": not missing_required_controls,
    }
    return {
        "dom_probe": dom_probe,
        "snapshot_available": bool(snapshot),
        "snapshot_error": snapshot_error,
        "snapshot_excerpt": compose_ref_debug_lines(snapshot, limit=16),
        "snapshot_refs": {key: str(value or "").strip() for key, value in refs.items()},
        "key_control_probe": key_control_probe,
        "missing_required_controls": missing_required_controls,
        "readiness": readiness,
    }


def resolve_compose_refs(
    token: str,
    gateway_url: str,
    profile: str,
    target_id: str,
    *,
    max_attempts: int = 3,
) -> Dict[str, Optional[str]]:
    last_snapshot = ""
    for attempt in range(max_attempts):
        if attempt:
            close_existing_composers(token, gateway_url, profile, target_id)
            wait_ms(token, gateway_url, profile, target_id, 400)
            open_compose(token, gateway_url, profile, target_id)
            wait_ms(token, gateway_url, profile, target_id, 800 + attempt * 400)
        last_snapshot = snapshot_text(token, gateway_url, profile, target_id)
        refs = extract_compose_refs(last_snapshot)
        if refs["to"] and refs["subject"] and refs["send"]:
            return refs
    debug_lines = compose_ref_debug_lines(last_snapshot)
    if debug_lines:
        raise RuntimeError(f"未能解析 Proton 撰写区域关键控件 ref: {debug_lines}")
    raise RuntimeError("未能解析 Proton 撰写区域关键控件 ref")


def click_ref(token: str, gateway_url: str, profile: str, target_id: str, ref: str, timeout: int = 60) -> None:
    p = browser_nojson(
        token,
        gateway_url,
        profile,
        "click",
        [ref, "--target-id", target_id],
        timeout=timeout,
    )
    if p.returncode != 0:
        raise RuntimeError(f"click {ref} failed: {p.stderr or p.stdout}")


def type_ref(token: str, gateway_url: str, profile: str, target_id: str, ref: str, text: str, submit: bool = False) -> None:
    args = [ref, text, "--target-id", target_id]
    if submit:
        args.append("--submit")
    p = browser_nojson(token, gateway_url, profile, "type", args, timeout=120)
    if p.returncode != 0:
        raise RuntimeError(f"type {ref} failed: {p.stderr or p.stdout}")


def close_existing_composers(token: str, gateway_url: str, profile: str, target_id: str) -> None:
    fn = """
() => {
  const closes = [...document.querySelectorAll('[data-testid="composer:close-button"]')];
  closes.forEach(b => b.click());
  const discardBtn = [...document.querySelectorAll('button')].find(
    b => /丢弃|discard|确定|ok|确认|关闭/i.test((b.textContent||'').trim())
  );
  if (discardBtn) discardBtn.click();
  return {closed: closes.length};
}
""".strip()
    evaluate(token, gateway_url, profile, target_id, fn)


def open_compose(token: str, gateway_url: str, profile: str, target_id: str) -> None:
    fn = """
() => {
  const btn = document.querySelector('[data-testid="sidebar:compose"]');
  if (!btn) return {ok:false};
  btn.click();
  return {ok:true};
}
""".strip()
    res = evaluate(token, gateway_url, profile, target_id, fn)
    if not res.get("result", {}).get("ok"):
        raise RuntimeError("未找到撰写按钮 sidebar:compose")


def wait_for_compose_ready(
    token: str,
    gateway_url: str,
    profile: str,
    target_id: str,
    *,
    attachments_required: bool = False,
    total_seconds: int = 120,
    poll_seconds: float = 3.0,
) -> Dict[str, Any]:
    last_probe: Dict[str, Any] = {}
    deadline = time.time() + max(int(total_seconds or 0), 1)
    while time.time() < deadline:
        try:
            last_probe = probe_compose_readiness(
                token,
                gateway_url,
                profile,
                target_id,
                attachments_required=attachments_required,
            )
            readiness = dict(last_probe.get("readiness") or {})
            if readiness.get("compose_ready"):
                return last_probe
            dom_probe = dict(last_probe.get("dom_probe") or {})
            if not dom_probe.get("compose_dialog_visible"):
                try:
                    close_existing_composers(token, gateway_url, profile, target_id)
                except Exception:
                    pass
                try:
                    open_compose(token, gateway_url, profile, target_id)
                except Exception:
                    pass
        except Exception as exc:
            last_probe = {"error": str(exc)}
        time.sleep(max(float(poll_seconds or 0), 0.5))
    return last_probe


def set_compose_input_by_testid(
    token: str,
    gateway_url: str,
    profile: str,
    target_id: str,
    *,
    testid: str,
    value: str,
    submit: bool = False,
) -> bool:
    if not value:
        return True
    fn = f"""
() => {{
  const testid = {json.dumps(testid)};
  const value = {json.dumps(value)};
  const submit = {json.dumps(submit)};
  const isVisible = (el) => {{
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.visibility === 'hidden' || style.display === 'none') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }};
  const setNativeValue = (el, nextValue) => {{
    const proto = el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
    if (descriptor && typeof descriptor.set === 'function') {{
      descriptor.set.call(el, nextValue);
    }} else {{
      el.value = nextValue;
    }}
  }};
  const input = [...document.querySelectorAll(`[data-testid="${{testid}}"]`)].find(isVisible);
  if (!input) {{
    return {{ok:false, reason:'input-not-found', testid}};
  }}
  input.focus();
  setNativeValue(input, value);
  input.dispatchEvent(new InputEvent('input', {{bubbles:true, data:value, inputType:'insertText'}}));
  input.dispatchEvent(new Event('change', {{bubbles:true}}));
  if (submit) {{
    const enterDown = new KeyboardEvent('keydown', {{key:'Enter', code:'Enter', which:13, keyCode:13, bubbles:true}});
    const enterUp = new KeyboardEvent('keyup', {{key:'Enter', code:'Enter', which:13, keyCode:13, bubbles:true}});
    input.dispatchEvent(enterDown);
    input.dispatchEvent(enterUp);
  }}
  return {{
    ok:true,
    value:(input.value || input.textContent || '').trim(),
    testid,
  }};
}}
""".strip()
    res = evaluate(token, gateway_url, profile, target_id, fn)
    return bool(res.get("result", {}).get("ok"))


def set_recipient(token: str, gateway_url: str, profile: str, target_id: str, recipient: str) -> bool:
    return set_compose_input_by_testid(
        token,
        gateway_url,
        profile,
        target_id,
        testid="composer:to",
        value=recipient,
        submit=True,
    )


def set_subject(token: str, gateway_url: str, profile: str, target_id: str, subject: str) -> bool:
    return set_compose_input_by_testid(
        token,
        gateway_url,
        profile,
        target_id,
        testid="composer:subject",
        value=subject,
        submit=False,
    )


def click_compose_button_by_testid(
    token: str,
    gateway_url: str,
    profile: str,
    target_id: str,
    *,
    testid: str,
) -> bool:
    fn = f"""
() => {{
  const testid = {json.dumps(testid)};
  const isVisible = (el) => {{
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.visibility === 'hidden' || style.display === 'none') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }};
  const button = [...document.querySelectorAll(`[data-testid="${{testid}}"]`)].find(isVisible);
  if (!button) {{
    return {{ok:false, reason:'button-not-found', testid}};
  }}
  button.click();
  return {{ok:true, testid}};
}}
""".strip()
    res = evaluate(token, gateway_url, profile, target_id, fn)
    return bool(res.get("result", {}).get("ok"))


def click_send_button(token: str, gateway_url: str, profile: str, target_id: str) -> bool:
    return click_compose_button_by_testid(
        token,
        gateway_url,
        profile,
        target_id,
        testid="composer:send-button",
    )


def ensure_logged_in(token: str, gateway_url: str, profile: str, target_id: str) -> None:
    fn = """
() => {
  const hasLoginInput = !!(document.querySelector('input[type="password"]') || document.querySelector('input[name="username"]'));
  const onAccountHost = /account\\.proton\\.me/.test(location.href);
  const onMailHost = /mail\\.proton\\.me/.test(location.href);
  const loading = document.readyState !== 'complete';
  return {loginRequired: hasLoginInput, onAccountHost, onMailHost, loading, url: location.href, title: document.title};
}
""".strip()
    deadline = time.time() + 180
    last = {}
    while time.time() < deadline:
        res = evaluate(token, gateway_url, profile, target_id, fn)
        last = dict(res.get("result", {}) or {})
        if last.get("loginRequired"):
            raise RuntimeError("Proton 登录态失效，请先在浏览器登录")
        if last.get("onMailHost") and not last.get("loading"):
            return
        time.sleep(3)
    if last.get("loginRequired"):
        raise RuntimeError("Proton 登录态失效，请先在浏览器登录")
    raise RuntimeError(f"Proton 邮箱加载超时: {last.get('url', '')}")


def set_body(token: str, gateway_url: str, profile: str, target_id: str, body: str) -> None:
    body_js = json.dumps(body)
    fn = f"""
() => {{
  const text = {body_js};
  const isVisible = (el) => {{
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.visibility === 'hidden' || style.display === 'none') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }};
  const escapeHtml = (value) => value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\"/g, '&quot;')
    .replace(/'/g, '&#39;');
  const htmlFromText = (value) => value
    .split(/\\n/)
    .map((line) => line ? `<div>${{escapeHtml(line)}}</div>` : '<div><br></div>')
    .join('');
  const htmlToText = (html) => {{
    const probe = document.createElement('div');
    probe.innerHTML = html || '';
    return (probe.innerText || probe.textContent || '').slice(0, 800);
  }};
  const findEditorApi = () => {{
    for (const ifr of [...document.querySelectorAll('iframe')]) {{
      const fiberKey = Object.keys(ifr).find((key) => key.startsWith('__reactFiber$'));
      if (!fiberKey) continue;
      for (let fiber = ifr[fiberKey], depth = 0; fiber && depth < 12; depth++, fiber = fiber.return) {{
        for (let hook = fiber.memoizedState, idx = 0; hook && idx < 24; idx++, hook = hook.next) {{
          const current = hook.memoizedState && hook.memoizedState.current;
          if (
            current &&
            typeof current === 'object' &&
            typeof current.setContent === 'function' &&
            typeof current.getContent === 'function'
          ) {{
            return current;
          }}
        }}
      }}
    }}
    return null;
  }};
  const editorApi = findEditorApi();
  if (editorApi) {{
    const html = htmlFromText(text);
    editorApi.setContent(html);
    if (typeof editorApi.focus === 'function') {{
      editorApi.focus();
    }}
    const preview = htmlToText(editorApi.getContent());
    if (preview.trim()) return {{ok:true, mode:'editor-api', preview}};
  }}
  const writeThroughEditorApi = (doc, target) => {{
    try {{
      target.focus();
      if (typeof doc.createRange === 'function' && typeof doc.getSelection === 'function') {{
        const range = doc.createRange();
        range.selectNodeContents(target);
        const selection = doc.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
      }}
      if (typeof doc.execCommand === 'function') {{
        doc.execCommand('delete', false);
        const inserted = doc.execCommand('insertText', false, text);
        if (inserted) {{
          target.dispatchEvent(new InputEvent('input', {{bubbles:true, data:text, inputType:'insertText'}}));
          target.dispatchEvent(new Event('change', {{bubbles:true}}));
          return (target.innerText || target.textContent || '').slice(0, 800);
        }}
      }}
    }} catch (err) {{
      return '';
    }}
    return '';
  }};
  const writeLines = (doc, target) => {{
    target.innerHTML = '';
    for (const line of text.split(/\\n/)) {{
      const block = doc.createElement('div');
      if (line) {{
        block.textContent = line;
      }} else {{
        block.appendChild(doc.createElement('br'));
      }}
      target.appendChild(block);
    }}
    target.dispatchEvent(new InputEvent('input', {{bubbles:true, data:text, inputType:'insertText'}}));
    target.dispatchEvent(new Event('change', {{bubbles:true}}));
    target.dispatchEvent(new KeyboardEvent('keyup', {{key:'Enter', bubbles:true}}));
    return (target.innerText || target.textContent || '').slice(0, 800);
  }};

  for (const ifr of [...document.querySelectorAll('iframe')]) {{
    try {{
      if (!isVisible(ifr) || !ifr.contentDocument || !ifr.contentDocument.body) continue;
      const preview =
        writeThroughEditorApi(ifr.contentDocument, ifr.contentDocument.body) ||
        writeLines(ifr.contentDocument, ifr.contentDocument.body);
      if (preview.trim()) return {{ok:true, mode:'iframe', preview}};
    }} catch (err) {{
      continue;
    }}
  }}

  const editables = [...document.querySelectorAll('[contenteditable=\"true\"]')].filter((el) => {{
    if (!isVisible(el)) return false;
    const label = `${{el.getAttribute('aria-label') || ''}} ${{el.getAttribute('placeholder') || ''}}`.toLowerCase();
    if (/(subject|主题|to|收件|recipient|search|搜索)/i.test(label)) return false;
    if (el.closest('[data-testid=\"composer:to-field\"]')) return false;
    return true;
  }});
  for (const editable of editables) {{
    const preview = writeThroughEditorApi(document, editable) || writeLines(document, editable);
    if (preview.trim()) return {{ok:true, mode:'contenteditable', preview}};
  }}
  return {{ok:false, reason:'editor-not-found', iframeCount:document.querySelectorAll('iframe').length, editableCount:editables.length}};
}}
""".strip()
    res = evaluate(token, gateway_url, profile, target_id, fn)
    if not res.get("result", {}).get("ok"):
        raise RuntimeError(f"写入邮件正文失败: {res}")


def verify_body(token: str, gateway_url: str, profile: str, target_id: str, expected: str) -> bool:
    expected_prefix = re.sub(r"\s+", " ", expected or "").strip()[:120]
    if not expected_prefix:
        return True
    expected_prefix_json = json.dumps(expected_prefix)
    fn = """
() => {{
  const expectedPrefix = {expected_prefix_json};
  const isVisible = (el) => {{
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.visibility === 'hidden' || style.display === 'none') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }};
  const htmlToText = (html) => {{
    const probe = document.createElement('div');
    probe.innerHTML = html || '';
    return (probe.innerText || probe.textContent || '').trim();
  }};
  const findEditorApi = () => {{
    for (const ifr of [...document.querySelectorAll('iframe')]) {{
      const fiberKey = Object.keys(ifr).find((key) => key.startsWith('__reactFiber$'));
      if (!fiberKey) continue;
      for (let fiber = ifr[fiberKey], depth = 0; fiber && depth < 12; depth++, fiber = fiber.return) {{
        for (let hook = fiber.memoizedState, idx = 0; hook && idx < 24; idx++, hook = hook.next) {{
          const current = hook.memoizedState && hook.memoizedState.current;
          if (
            current &&
            typeof current === 'object' &&
            typeof current.getContent === 'function'
          ) {{
            return current;
          }}
        }}
      }}
    }}
    return null;
  }};
  const texts = [];
  const normalizedExpected = (expectedPrefix || '').toLowerCase().trim();
  const editorApi = findEditorApi();
  if (editorApi) {{
    const text = htmlToText(editorApi.getContent());
    if (text) texts.push(text);
  }}
  for (const ifr of [...document.querySelectorAll('iframe')]) {{
    try {{
      if (!isVisible(ifr) || !ifr.contentDocument || !ifr.contentDocument.body) continue;
      const text = (ifr.contentDocument.body.innerText || '').trim();
      if (text) texts.push(text);
    }} catch (err) {{
      continue;
    }}
  }}
  for (const el of [...document.querySelectorAll('[contenteditable="true"]')]) {{
    if (!isVisible(el)) continue;
    const label = `${{el.getAttribute('aria-label') || ''}} ${{el.getAttribute('placeholder') || ''}}`.toLowerCase();
    if (/(subject|主题|to|收件|recipient|search|搜索)/i.test(label)) continue;
    if (el.closest('[data-testid="composer:to-field"]')) continue;
    const text = (el.innerText || '').trim();
    if (text) texts.push(text);
  }}
  const normalizedTexts = texts
    .map((text) => String(text || '').replace(/\\s+/g, ' ').trim().toLowerCase())
    .filter(Boolean);
  const matchingPreview = normalizedTexts.find((text) => normalizedExpected && text.includes(normalizedExpected)) || '';
  return {{
    ok: Boolean(matchingPreview),
    text_count: normalizedTexts.length,
    matching_preview: matchingPreview ? matchingPreview.slice(0, 160) : '',
  }};
}}
""".format(expected_prefix_json=expected_prefix_json).strip()
    res = evaluate(token, gateway_url, profile, target_id, fn)
    return bool(res.get("result", {}).get("ok"))


def verify_recipient(token: str, gateway_url: str, profile: str, target_id: str, recipient: str) -> bool:
    fn = f"""
() => {{
  const txt = document.querySelector('[data-testid="composer:to-field"]')?.innerText || '';
  return {{ok: txt.includes({json.dumps(recipient)})}};
}}
""".strip()
    res = evaluate(token, gateway_url, profile, target_id, fn)
    return bool(res.get("result", {}).get("ok"))


def attach_files(
    token: str,
    gateway_url: str,
    profile: str,
    target_id: str,
    attach_ref: str,
    files: List[Path],
) -> None:
    upload_root = Path("/tmp/openclaw/uploads")
    upload_root.mkdir(parents=True, exist_ok=True)

    for i, fp in enumerate(files, 1):
        if not fp.exists():
            continue
        upload_dir = upload_root / f"vp_{int(time.time())}_{os.getpid()}_{i}"
        upload_dir.mkdir(parents=True, exist_ok=True)
        staged = upload_dir / fp.name
        shutil.copy2(fp, staged)

        cmd = [
            "openclaw",
            "browser",
            "--url",
            gateway_url,
            "--token",
            token,
            "--browser-profile",
            profile,
            "upload",
            str(staged),
            "--target-id",
            target_id,
            "--json",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.4)
        click_ref(token, gateway_url, profile, target_id, attach_ref)
        out, err = proc.communicate(timeout=90)
        if proc.returncode != 0:
            raise RuntimeError(f"上传附件失败 {fp.name}: {err or out}")
        time.sleep(0.4)


def send_mail(draft: Dict[str, Any], gateway_url: str, profile: str, dry_run: bool = False) -> Dict[str, Any]:
    token = load_openclaw_token()
    if not token:
        raise RuntimeError("无法读取 OpenClaw gateway token")

    target_id = prepare_mail_target(token, gateway_url, profile)
    wait_ms(token, gateway_url, profile, target_id, 1200)
    ensure_logged_in(token, gateway_url, profile, target_id)

    close_existing_composers(token, gateway_url, profile, target_id)
    wait_ms(token, gateway_url, profile, target_id, 500)
    open_compose(token, gateway_url, profile, target_id)
    wait_ms(token, gateway_url, profile, target_id, 800)
    compose_probe = wait_for_compose_ready(
        token,
        gateway_url,
        profile,
        target_id,
        attachments_required=bool(draft.get("attachments")),
        total_seconds=180,
    )
    if not dict(compose_probe.get("readiness") or {}).get("compose_ready"):
        detail = str(compose_probe.get("snapshot_excerpt", "")).strip() or str(compose_probe.get("error", "")).strip()
        missing = ",".join(compose_probe.get("missing_required_controls") or [])
        reason = f"未通过 Proton 撰写区适配器预检: 缺少 {missing}" if missing else "未通过 Proton 撰写区适配器预检"
        if detail:
            reason = f"{reason}: {detail}"
        raise RuntimeError(reason)

    recipient = str(draft.get("to", "")).strip()
    subject = str(draft.get("subject", "")).strip()
    body = str(draft.get("body", "")).strip()
    attachments = [Path(x).expanduser() for x in draft.get("attachments", []) if str(x).strip()]
    refs: Optional[Dict[str, Optional[str]]] = None

    def ensure_refs() -> Dict[str, Optional[str]]:
        nonlocal refs
        if refs is None:
            refs = resolve_compose_refs(token, gateway_url, profile, target_id)
        return refs

    if not recipient:
        raise RuntimeError("draft.to 为空")

    recipient_written = set_recipient(token, gateway_url, profile, target_id, recipient)
    if not recipient_written:
        type_ref(token, gateway_url, profile, target_id, ensure_refs()["to"], recipient, submit=True)
    wait_ms(token, gateway_url, profile, target_id, 300)
    if not verify_recipient(token, gateway_url, profile, target_id, recipient):
        raise RuntimeError("收件人写入失败")

    subject_written = set_subject(token, gateway_url, profile, target_id, subject)
    if not subject_written:
        type_ref(token, gateway_url, profile, target_id, ensure_refs()["subject"], subject, submit=False)
    set_body(token, gateway_url, profile, target_id, body)
    wait_ms(token, gateway_url, profile, target_id, 300)
    if not verify_body(token, gateway_url, profile, target_id, body):
        set_body(token, gateway_url, profile, target_id, body)
        wait_ms(token, gateway_url, profile, target_id, 300)
        if not verify_body(token, gateway_url, profile, target_id, body):
            raise RuntimeError("邮件正文写入后校验失败")

    if attachments and not dry_run:
        attach_ref = ensure_refs().get("attach")
        if attach_ref:
            attach_files(token, gateway_url, profile, target_id, attach_ref, attachments)

    if dry_run:
        return {
            "ok": True,
            "dryRun": True,
            "targetId": target_id,
            "refs": {
                "to": ensure_refs().get("to") if refs is not None else "",
                "subject": ensure_refs().get("subject") if refs is not None else "",
                "send": ensure_refs().get("send") if refs is not None else "",
                "attach": ensure_refs().get("attach") if refs is not None else "",
            },
        }

    if not click_send_button(token, gateway_url, profile, target_id):
        click_ref(token, gateway_url, profile, target_id, ensure_refs()["send"])
    wait_ms(token, gateway_url, profile, target_id, 1200)

    post = evaluate(
        token,
        gateway_url,
        profile,
        target_id,
        "() => ({ok:true, title:document.title, hasUndo:[...document.querySelectorAll('button,span,div')].some(x=>/撤销|Undo/i.test((x.textContent||'').trim()))})",
    )
    return {
        "ok": True,
        "targetId": target_id,
        "post": post.get("result", {}),
    }


def build_send_mail_preflight_package(
    draft: Dict[str, Any],
    gateway_url: str,
    profile: str,
    *,
    dry_run: bool = False,
) -> Dict[str, Any]:
    input_summary = summarize_draft_input(draft)
    token = load_openclaw_token()
    package: Dict[str, Any] = {
        "schema_version": 1,
        "receipt_kind": "send_mail_adapter_preflight",
        "snapshot_kind": "send_mail_adapter_preflight",
        "adapter_type": "proton_mail_ui_adapter",
        "adapter_entrypoint": str(Path(__file__).resolve()),
        "dry_run": bool(dry_run),
        "browser": browser_config_snapshot(gateway_url, profile, token),
        "input_summary": input_summary,
        "expected_artifacts": [
            "mail_send_receipt",
            "mail_item_receipt",
            "stage_receipt",
            "failure_receipt",
        ],
    }
    try:
        if not token:
            raise RuntimeError("无法读取 OpenClaw gateway token")
        target_id = prepare_mail_target(token, gateway_url, profile)
        package["browser"]["target_id"] = target_id
        wait_ms(token, gateway_url, profile, target_id, 1200)
        ensure_logged_in(token, gateway_url, profile, target_id)
        close_existing_composers(token, gateway_url, profile, target_id)
        wait_ms(token, gateway_url, profile, target_id, 500)
        open_compose(token, gateway_url, profile, target_id)
        wait_ms(token, gateway_url, profile, target_id, 800)
        compose_probe = wait_for_compose_ready(
            token,
            gateway_url,
            profile,
            target_id,
            attachments_required=bool(input_summary.get("attachment_count")),
            total_seconds=180,
        )
        package["compose_probe"] = compose_probe
        package["compose_readiness"] = dict(compose_probe.get("readiness") or {})
        package["key_control_probe"] = dict(compose_probe.get("key_control_probe") or {})

        failure_reason = ""
        reason_code = ""
        blocking_key = ""
        missing_required = list(compose_probe.get("missing_required_controls") or [])
        if not str(input_summary.get("recipient", "")).strip():
            reason_code = "send_mail_recipient_missing"
            failure_reason = "draft.to 为空"
            blocking_key = "send_mail:recipient_missing"
        elif any(name in {"recipient", "subject", "send"} for name in missing_required):
            reason_code = "send_mail_compose_ref_parse_failure"
            detail = (
                str(compose_probe.get("snapshot_excerpt", "")).strip()
                or str(compose_probe.get("snapshot_error", "")).strip()
                or ",".join(missing_required)
            )
            failure_reason = "未能解析 Proton 撰写区域关键控件 ref"
            if detail:
                failure_reason = f"{failure_reason}: {detail}"
            blocking_key = "send_mail:compose_ref_parse_failure"
        elif missing_required:
            reason_code = "send_mail_adapter_preflight_failed"
            missing_text = ",".join(missing_required)
            failure_reason = f"未通过 Proton 撰写区适配器预检: 缺少 {missing_text}"
            blocking_key = "send_mail:adapter_preflight_failed"

        if failure_reason:
            package["ok"] = False
            package["adapter_failure"] = {
                "issue_key": reason_code,
                "reason_code": reason_code,
                "failure_class": "configuration_error" if reason_code == "send_mail_recipient_missing" else "ui_adapter_failure",
                "failure_family": "configuration_error" if reason_code == "send_mail_recipient_missing" else "ui_adapter_failure",
                "failure_reason": failure_reason,
                "repairable": reason_code != "send_mail_recipient_missing",
                "restart_stage": "" if reason_code == "send_mail_recipient_missing" else "SEND_MAIL",
                "watchdog_repair_policy": "" if reason_code == "send_mail_recipient_missing" else "requeue_same_stage_for_watchdog_repair",
                "next_action": "abort:SEND_MAIL" if reason_code == "send_mail_recipient_missing" else "restart:SEND_MAIL",
                "blocking_key": blocking_key,
            }
            return package

        package["ok"] = True
        return package
    except Exception as exc:
        package["ok"] = False
        error_message = str(exc)
        package["error"] = {
            "type": exc.__class__.__name__,
            "message": error_message,
        }
        if "Proton 登录态失效" in error_message:
            package["adapter_failure"] = {
                "issue_key": "send_mail_browser_auth_expired",
                "reason_code": "send_mail_browser_auth_expired",
                "failure_class": "external_session_auth",
                "failure_family": "external_session_auth",
                "failure_reason": error_message,
                "repairable": False,
                "restart_stage": "SEND_MAIL",
                "watchdog_repair_policy": "record_failure_receipt_only",
                "local_verdict": "stage_failure_recorded",
                "next_action": "manual_restart:SEND_MAIL",
                "blocking_key": "send_mail:browser_auth_expired",
            }
            return package
        if is_recoverable_mail_navigation_error(error_message):
            package["adapter_failure"] = {
                "issue_key": "send_mail_navigation_aborted",
                "reason_code": "send_mail_navigation_aborted",
                "failure_class": "ui_adapter_failure",
                "failure_family": "ui_adapter_failure",
                "failure_reason": error_message,
                "repairable": True,
                "restart_stage": "SEND_MAIL",
                "watchdog_repair_policy": "requeue_same_stage_for_watchdog_repair",
                "next_action": "restart:SEND_MAIL",
                "blocking_key": "send_mail:navigation_aborted",
            }
        return package


def main() -> int:
    ap = argparse.ArgumentParser(description="Send Proton mail via OpenClaw browser")
    ap.add_argument("--draft-json", required=True)
    ap.add_argument("--gateway-url", default="ws://127.0.0.1:18789")
    ap.add_argument("--browser-profile", default="openclaw")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--preflight-only", action="store_true")
    args = ap.parse_args()

    draft_path = Path(args.draft_json)
    if not draft_path.exists():
        print(f"draft not found: {draft_path}", file=sys.stderr)
        return 1

    draft = json.loads(draft_path.read_text(encoding="utf-8"))
    if args.preflight_only:
        package = build_send_mail_preflight_package(
            draft,
            args.gateway_url,
            args.browser_profile,
            dry_run=args.dry_run,
        )
        print(json.dumps(package, ensure_ascii=False))
        return 0 if package.get("ok") else 2
    try:
        res = send_mail(draft, args.gateway_url, args.browser_profile, dry_run=args.dry_run)
        print(json.dumps(res, ensure_ascii=False))
        return 0
    except Exception as e:
        print(str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
