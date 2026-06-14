#!/usr/bin/env python3
from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional


def _workspace_root() -> Path:
    configured = os.getenv("VULNPILOT_WORKSPACE") or os.getenv("OPENCLAW_WORKSPACE")
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[1]


WORKSPACE = _workspace_root()
STATE_ROOT = WORKSPACE / "state" / "vuln_pipeline"
LOG_PATH = STATE_ROOT / "queue_guard.log"
LOCK_PATH = STATE_ROOT / ".queue_guard.lock"
HEARTBEAT_PATH = STATE_ROOT / "tick_heartbeat.json"
TICK_LABEL = "com.silas.vuln.pipeline.tick"
RUN_FOREVER_HEARTBEAT_MAX_AGE_SECONDS = 120
MAX_LOG_BYTES = 512 * 1024


def trim_log_to_tail(path: Path, keep_bytes: int) -> None:
    if keep_bytes <= 0 or not path.exists():
        return
    try:
        size = path.stat().st_size
    except OSError:
        return
    if size <= keep_bytes:
        return
    data = b""
    try:
        with path.open("rb") as fh:
            fh.seek(max(size - keep_bytes, 0))
            data = fh.read()
    except OSError:
        return
    try:
        with path.open("wb") as fh:
            fh.write(data)
    except OSError:
        return


def log(message: str, **context: object) -> None:
    payload = {"message": message, **context}
    line = json.dumps(payload, ensure_ascii=False)
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    trim_log_to_tail(LOG_PATH, MAX_LOG_BYTES // 2)
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    if os.environ.get("QUEUE_GUARD_ECHO_STDOUT") == "1" or sys.stdout.isatty():
        print(line)


def kickstart_tick() -> None:
    uid = subprocess.run(["id", "-u"], capture_output=True, text=True, check=True).stdout.strip()
    subprocess.run(
        ["launchctl", "kickstart", "-k", f"gui/{uid}/{TICK_LABEL}"],
        cwd=str(WORKSPACE),
        check=True,
        capture_output=True,
        text=True,
    )


def live_tick_owner_context(vp: object) -> dict:
    snapshot = vp.tick_lock_health_snapshot()
    payload = snapshot.get("payload") if isinstance(snapshot.get("payload"), dict) else {}
    return {
        "owner_live": bool(snapshot.get("owner_pid_alive")),
        "lock_state": str(snapshot.get("lock_state", "")).strip(),
        "owner_pid": snapshot.get("owner_pid"),
        "owner_task": str(payload.get("owner_task", "")).strip(),
        "owner_run_id": str(payload.get("run_id", "")).strip(),
        "owner_stage": str(payload.get("stage", "")).strip(),
    }


def parse_iso(raw: object) -> Optional[dt.datetime]:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def pid_alive(pid: object) -> bool:
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_int <= 0:
        return False
    try:
        os.kill(pid_int, 0)
    except OSError:
        return False
    return True


def run_forever_heartbeat_context() -> dict:
    try:
        payload = json.loads(HEARTBEAT_PATH.read_text(encoding="utf-8"))
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    heartbeat_at_raw = str(payload.get("heartbeat_at", "")).strip()
    heartbeat_at = parse_iso(heartbeat_at_raw)
    heartbeat_age_seconds = None
    if heartbeat_at is not None:
        heartbeat_age_seconds = max((now_utc() - heartbeat_at).total_seconds(), 0.0)
    pid = payload.get("pid")
    context = {
        "heartbeat_status": str(payload.get("status", "")).strip(),
        "heartbeat_pid": pid,
        "heartbeat_pid_alive": pid_alive(pid),
        "heartbeat_at": heartbeat_at_raw,
        "heartbeat_age_seconds": heartbeat_age_seconds,
    }
    context["healthy"] = bool(
        context["heartbeat_status"] == "running"
        and context["heartbeat_pid_alive"]
        and heartbeat_age_seconds is not None
        and heartbeat_age_seconds <= RUN_FOREVER_HEARTBEAT_MAX_AGE_SECONDS
    )
    return context


def target_scout_context(vp: object) -> dict:
    latest_path = STATE_ROOT / "target_scout" / "latest.json"
    latest_payload: dict = {}
    try:
        raw_payload = json.loads(latest_path.read_text(encoding="utf-8"))
        if isinstance(raw_payload, dict):
            latest_payload = raw_payload
    except Exception:
        latest_payload = {}
    latest_ts_raw = str(latest_payload.get("ts", "")).strip()
    latest_ts = parse_iso(latest_ts_raw)
    latest_age_seconds = None
    if latest_ts is not None:
        latest_age_seconds = max((now_utc() - latest_ts).total_seconds(), 0.0)
    active = False
    detector = getattr(vp, "target_scout_process_active", None)
    if callable(detector):
        try:
            active = bool(detector())
        except Exception:
            active = False
    return {
        "target_scout_active": active,
        "latest_run_id": str(latest_payload.get("run_id", "")).strip(),
        "latest_phase": str(latest_payload.get("phase", "")).strip(),
        "latest_ts": latest_ts_raw,
        "latest_age_seconds": latest_age_seconds,
    }


def main() -> int:
    sys.path.insert(0, str(WORKSPACE / "scripts"))
    import vuln_pipeline as vp  # noqa: WPS433

    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("w", encoding="utf-8") as lock_fh:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("queue_guard skipped: lock busy")
            return 0

        tick_context = live_tick_owner_context(vp)
        if tick_context["owner_live"]:
            log("queue_guard noop: live tick owner present", **tick_context)
            return 0

        heartbeat_context = run_forever_heartbeat_context()
        if heartbeat_context["healthy"]:
            log("queue_guard noop: run-forever heartbeat healthy", **heartbeat_context)
            return 0

        scout_context = target_scout_context(vp)
        if scout_context["target_scout_active"]:
            log("queue_guard noop: target scout already running", **scout_context)
            return 0

        state = vp.load_state()
        cfg = vp.load_config()

        active = vp.active_runs(state)
        if active:
            log(
                "queue_guard noop: active runs present",
                active_count=len(active),
                active=[{k: item.get(k) for k in ("run_id", "repo", "stage", "status")} for item in active[:5]],
            )
            if state.get("_state_dirty"):
                vp.save_state(state)
            return 0

        if scout_context.get("latest_phase") == "selected":
            try:
                run_id = vp.maybe_auto_approve_latest_scout_target(state, cfg)
            except Exception as exc:
                log("queue_guard target scout handoff failed", error=str(exc), **scout_context)
                run_id = ""
            if run_id:
                vp.save_state(state)
                kickstart_tick()
                log("queue_guard handed off selected target and kickstarted tick", run_id=run_id, **scout_context)
                return 0
            if state.get("_state_dirty"):
                vp.save_state(state)
            log("queue_guard observed selected target without new run", **scout_context)
            return 0

        if state.get("_state_dirty"):
            vp.save_state(state)

        kickstart_tick()
        log("queue_guard kickstarted tick: no active runs and no legacy scout automation remains")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
