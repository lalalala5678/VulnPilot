#!/opt/homebrew/bin/python3
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

def _workspace_root() -> Path:
    configured = os.getenv("VULNPILOT_WORKSPACE") or os.getenv("OPENCLAW_WORKSPACE")
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[1]


WORKSPACE = _workspace_root()
OPENCLAW_HOME = Path(os.getenv("OPENCLAW_HOME", str(Path.home() / ".openclaw"))).expanduser()
CRON_JOBS_FILE = OPENCLAW_HOME / "cron" / "jobs.json"
SESSIONS_DIR = OPENCLAW_HOME / "agents" / "main" / "sessions"
RUNTIME_DIR = WORKSPACE / "state" / "watchdog" / "runtime"
CURSORS_DIR = RUNTIME_DIR / "cursors"
LATEST_FILE = RUNTIME_DIR / "latest.json"
MONITOR_STATE_FILE = RUNTIME_DIR / "monitor_state.json"
WATCHDOG_JOB_NAME = "vuln-pipeline-watchdog-main-v2"
WATCHDOG_JOB_ID = os.getenv("VULNPILOT_WATCHDOG_JOB_ID", "")
MAX_SESSION_SCAN = 80


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def ensure_dirs() -> None:
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    CURSORS_DIR.mkdir(parents=True, exist_ok=True)


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def append_jsonl(path: Path, event: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False) + "\n")


def load_cron_job() -> Dict[str, Any]:
    jobs = load_json(CRON_JOBS_FILE, {})
    for job in jobs.get("jobs", []):
        if str(job.get("id", "")).strip() == WATCHDOG_JOB_ID or str(job.get("name", "")).strip() == WATCHDOG_JOB_NAME:
            return job
    return {}


def watchdog_session_markers() -> List[str]:
    markers = [WATCHDOG_JOB_NAME]
    job = load_cron_job()
    for job_id in [str(job.get("id", "")).strip(), WATCHDOG_JOB_ID]:
        if job_id:
            markers.append(f"[cron:{job_id}")
    seen = set()
    ordered: List[str] = []
    for item in markers:
        if item and item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def extract_user_text(event: Dict[str, Any]) -> str:
    message = event.get("message") if isinstance(event.get("message"), dict) else {}
    content = message.get("content") if isinstance(message.get("content"), list) else []
    parts: List[str] = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text", "")))
    return "\n".join(parts)


def session_matches_watchdog(path: Path) -> Tuple[bool, str, str]:
    markers = watchdog_session_markers()
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for _ in range(12):
                line = fh.readline()
                if not line:
                    break
                try:
                    event = json.loads(line)
                except Exception:
                    continue
                if event.get("type") != "message":
                    continue
                message = event.get("message") if isinstance(event.get("message"), dict) else {}
                if message.get("role") != "user":
                    continue
                text = extract_user_text(event)
                if any(marker in text for marker in markers):
                    return True, str(event.get("timestamp", "") or event.get("ts", "")), text
    except Exception:
        return False, "", ""
    return False, "", ""


def discover_watchdog_session() -> Dict[str, Any]:
    candidates: List[Dict[str, Any]] = []
    if not SESSIONS_DIR.exists():
        return {}
    files = sorted(SESSIONS_DIR.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)[:MAX_SESSION_SCAN]
    for path in files:
        matched, first_ts, text = session_matches_watchdog(path)
        if not matched:
            continue
        candidates.append(
            {
                "session_id": path.stem,
                "path": str(path),
                "mtime": path.stat().st_mtime,
                "first_timestamp": first_ts,
                "marker_excerpt": text[:400],
            }
        )
    if not candidates:
        return {}
    candidates.sort(key=lambda item: item.get("mtime", 0), reverse=True)
    return candidates[0]


def load_lines(path: Path) -> List[str]:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return []


def cursor_path(session_id: str) -> Path:
    return CURSORS_DIR / f"{session_id}.json"


def load_cursor(session_id: str) -> Dict[str, Any]:
    return load_json(cursor_path(session_id), {"line_index": 0, "event_fingerprints": []})


def save_cursor(session_id: str, payload: Dict[str, Any]) -> None:
    save_json(cursor_path(session_id), payload)


def fingerprint_event(event: Dict[str, Any]) -> str:
    basis = json.dumps(
        {
            "ts": event.get("ts"),
            "event": event.get("event"),
            "command": event.get("command"),
            "tool": event.get("tool"),
            "summary": event.get("summary"),
            "session_event_id": event.get("session_event_id"),
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return str(abs(hash(basis)))


def build_command_string(tool_name: str, args: Dict[str, Any]) -> str:
    if tool_name == "exec":
        return str(args.get("command", "")).strip()
    if tool_name == "cron":
        action = str(args.get("action", "")).strip()
        job_id = str(args.get("jobId", args.get("id", ""))).strip()
        run_mode = str(args.get("runMode", "")).strip()
        parts = [f"cron.{action}"]
        if job_id:
            parts.append(job_id)
        if run_mode:
            parts.append(f"runMode={run_mode}")
        return " ".join(parts)
    if tool_name == "read":
        path = str(args.get("file_path", args.get("path", ""))).strip()
        return f"read {path}".strip()
    if tool_name == "write":
        path = str(args.get("file_path", args.get("path", ""))).strip()
        return f"write {path}".strip()
    if tool_name == "edit":
        path = str(args.get("file_path", args.get("path", ""))).strip()
        return f"edit {path}".strip()
    return f"{tool_name} {json.dumps(args, ensure_ascii=False, sort_keys=True)[:400]}".strip()


def translate_session_event(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    translated: List[Dict[str, Any]] = []
    if event.get("type") != "message":
        return translated
    message = event.get("message") if isinstance(event.get("message"), dict) else {}
    role = str(message.get("role", "")).strip()
    ts = str(event.get("timestamp", "") or event.get("ts", "") or now_iso())
    if role == "assistant":
        content = message.get("content") if isinstance(message.get("content"), list) else []
        for item in content:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "toolCall":
                tool_name = str(item.get("name", "")).strip()
                args = item.get("arguments") if isinstance(item.get("arguments"), dict) else {}
                translated.append(
                    {
                        "ts": ts,
                        "event": "command",
                        "tool": tool_name,
                        "command": build_command_string(tool_name, args),
                        "arguments": args,
                        "session_event_id": str(event.get("id", "")).strip(),
                        "tool_call_id": str(item.get("id", "")).strip(),
                    }
                )
            elif item.get("type") == "text":
                text = str(item.get("text", "")).strip()
                if text:
                    translated.append(
                        {
                            "ts": ts,
                            "event": "assistant_text",
                            "summary": text[:1000],
                            "session_event_id": str(event.get("id", "")).strip(),
                        }
                    )
    elif role == "tool":
        translated.append(
            {
                "ts": ts,
                "event": "tool_result",
                "summary": str(message.get("toolName", "")).strip(),
                "session_event_id": str(event.get("id", "")).strip(),
                "tool_call_id": str(message.get("toolCallId", "")).strip(),
            }
        )
    return translated


def consume_session_events(session_path: Path, session_id: str) -> List[Dict[str, Any]]:
    cursor = load_cursor(session_id)
    lines = load_lines(session_path)
    start = max(int(cursor.get("line_index", 0) or 0), 0)
    events: List[Dict[str, Any]] = []
    fingerprints = list(cursor.get("event_fingerprints") or [])[-200:]
    for line in lines[start:]:
        try:
            raw = json.loads(line)
        except Exception:
            continue
        for event in translate_session_event(raw):
            fp = fingerprint_event(event)
            if fp in fingerprints:
                continue
            fingerprints.append(fp)
            events.append(event)
    save_cursor(session_id, {"line_index": len(lines), "event_fingerprints": fingerprints[-200:]})
    return events


def build_run_key(job_state: Dict[str, Any], session: Dict[str, Any]) -> str:
    running_ms = str(job_state.get("runningAtMs", "")).strip()
    if running_ms:
        return f"watchdog-{running_ms}"
    return f"watchdog-session-{session.get('session_id','unknown')}"


def status_file_for(run_key: str) -> Path:
    return RUNTIME_DIR / f"{run_key}.json"


def events_file_for(run_key: str) -> Path:
    return RUNTIME_DIR / f"{run_key}.jsonl"


def update_runtime_files(job: Dict[str, Any], session: Dict[str, Any], new_events: List[Dict[str, Any]]) -> Dict[str, Any]:
    job_state = job.get("state") if isinstance(job.get("state"), dict) else {}
    run_key = build_run_key(job_state, session)
    status_path = status_file_for(run_key)
    events_path = events_file_for(run_key)
    current = load_json(status_path, {})
    status = {
        **current,
        "run_key": run_key,
        "job_id": WATCHDOG_JOB_ID,
        "job_name": str(job.get("name", WATCHDOG_JOB_NAME)).strip() or WATCHDOG_JOB_NAME,
        "heartbeat_at": now_iso(),
        "status": "running" if job_state.get("runningAtMs") else "idle",
        "running_at_ms": job_state.get("runningAtMs"),
        "last_run_at_ms": job_state.get("lastRunAtMs"),
        "last_status": job_state.get("lastStatus"),
        "session_id": session.get("session_id", ""),
        "session_path": session.get("path", ""),
        "session_marker_excerpt": session.get("marker_excerpt", ""),
    }
    if not status.get("started_at"):
        if session.get("first_timestamp"):
            status["started_at"] = session.get("first_timestamp")
        else:
            status["started_at"] = now_iso()
    if status.get("running_at_ms"):
        try:
            started_dt = dt.datetime.fromtimestamp(int(status["running_at_ms"]) / 1000, tz=dt.timezone.utc)
            status["elapsed_seconds"] = max(int((dt.datetime.now(dt.timezone.utc) - started_dt).total_seconds()), 0)
        except Exception:
            status["elapsed_seconds"] = current.get("elapsed_seconds", 0)
    else:
        status["elapsed_seconds"] = current.get("elapsed_seconds", 0)
    for event in new_events:
        append_jsonl(events_path, event)
        if event.get("event") == "command":
            status["last_command"] = event.get("command", "")
            status["last_command_at"] = event.get("ts", "")
        status["last_event"] = event.get("event", "")
        status["last_event_at"] = event.get("ts", "")
        if event.get("event") == "assistant_text":
            status["last_summary"] = event.get("summary", "")
    if not new_events and events_path.exists():
        try:
            last_line = events_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-1]
            last_event = json.loads(last_line)
            status.setdefault("last_event", last_event.get("event", ""))
            status.setdefault("last_event_at", last_event.get("ts", ""))
            if last_event.get("event") == "command":
                status.setdefault("last_command", last_event.get("command", ""))
                status.setdefault("last_command_at", last_event.get("ts", ""))
        except Exception:
            pass
    save_json(status_path, status)
    save_json(LATEST_FILE, status)
    return status


def mark_idle(job: Dict[str, Any], previous: Dict[str, Any]) -> Dict[str, Any]:
    payload = {
        **previous,
        "heartbeat_at": now_iso(),
        "status": "idle",
        "job_id": WATCHDOG_JOB_ID,
        "job_name": str(job.get("name", WATCHDOG_JOB_NAME)).strip() or WATCHDOG_JOB_NAME,
        "running_at_ms": None,
        "last_run_at_ms": (job.get("state") or {}).get("lastRunAtMs") if isinstance(job.get("state"), dict) else None,
        "last_status": (job.get("state") or {}).get("lastStatus") if isinstance(job.get("state"), dict) else None,
    }
    save_json(LATEST_FILE, payload)
    return payload


def sample_once() -> Dict[str, Any]:
    ensure_dirs()
    job = load_cron_job()
    state = job.get("state") if isinstance(job.get("state"), dict) else {}
    previous = load_json(LATEST_FILE, {})
    if not state.get("runningAtMs"):
        payload = mark_idle(job, previous if isinstance(previous, dict) else {})
        save_json(MONITOR_STATE_FILE, payload)
        return payload
    session = discover_watchdog_session()
    if not session:
        payload = {
            **(previous if isinstance(previous, dict) else {}),
            "heartbeat_at": now_iso(),
            "status": "running",
            "job_id": WATCHDOG_JOB_ID,
            "job_name": str(job.get("name", WATCHDOG_JOB_NAME)).strip() or WATCHDOG_JOB_NAME,
            "running_at_ms": state.get("runningAtMs"),
            "warning": "running watchdog session file not found yet",
        }
        save_json(LATEST_FILE, payload)
        save_json(MONITOR_STATE_FILE, payload)
        return payload
    new_events = consume_session_events(Path(session["path"]), session["session_id"])
    payload = update_runtime_files(job, session, new_events)
    save_json(MONITOR_STATE_FILE, payload)
    return payload


def cmd_once(_: argparse.Namespace) -> int:
    payload = sample_once()
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_loop(args: argparse.Namespace) -> int:
    ensure_dirs()
    while True:
        sample_once()
        time.sleep(max(float(args.interval), 1.0))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Watchdog runtime sidecar monitor")
    sub = parser.add_subparsers(dest="cmd", required=True)
    once = sub.add_parser("once")
    once.set_defaults(func=cmd_once)
    loop = sub.add_parser("loop")
    loop.add_argument("--interval", type=float, default=5.0)
    loop.set_defaults(func=cmd_loop)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
