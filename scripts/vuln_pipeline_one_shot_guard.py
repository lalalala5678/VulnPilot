#!/usr/bin/env python3
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, Sequence


def _workspace_root() -> Path:
    configured = os.getenv("VULNPILOT_WORKSPACE") or os.getenv("OPENCLAW_WORKSPACE")
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parents[1]


WORKSPACE = _workspace_root()
STATE_DIR = WORKSPACE / "state" / "vuln_pipeline"
STATE_FILE = STATE_DIR / "state.json"
HEARTBEAT_FILE = STATE_DIR / "tick_heartbeat.json"
LOG_FILE = STATE_DIR / "one_shot_guard.log"
PIPELINE_SCRIPT = WORKSPACE / "scripts" / "vuln_pipeline.py"
TICK_LABEL = "com.silas.vuln.pipeline.tick"
ONESHOT_LABEL = os.environ.get("ONESHOT_LABEL", "com.silas.vuln.pipeline.oneshot.guard").strip() or "com.silas.vuln.pipeline.oneshot.guard"


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def log(message: str) -> None:
    timestamp = now_utc().isoformat()
    line = f"[{timestamp}] {message}"
    print(line)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def run_cmd(
    args: Sequence[str],
    *,
    check: bool = False,
    capture: bool = True,
    timeout: int = 120,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        args,
        cwd=str(WORKSPACE),
        text=True,
        capture_output=capture,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed rc={proc.returncode}: {' '.join(args)}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def parse_iso(value: str) -> Optional[dt.datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return dt.datetime.fromisoformat(text)
    except Exception:
        return None


def tick_running() -> bool:
    proc = run_cmd(["launchctl", "print", f"gui/{os_uid()}/{TICK_LABEL}"], capture=True, timeout=30)
    return proc.returncode == 0 and "state = running" in (proc.stdout or "")


def os_uid() -> str:
    return str(run_cmd(["id", "-u"], capture=True, timeout=10).stdout.strip())


def tick_heartbeat_age_seconds() -> Optional[float]:
    payload = load_json(HEARTBEAT_FILE)
    heartbeat = parse_iso(str(payload.get("heartbeat_at", "")))
    if heartbeat is None:
        return None
    return max((now_utc() - heartbeat).total_seconds(), 0.0)


def backup_file(path: Path, suffix_prefix: str) -> Path | None:
    if not path.exists():
        return None
    ts = int(now_utc().timestamp())
    backup = path.with_name(f"{path.name}.{suffix_prefix}.{ts}")
    shutil.move(str(path), str(backup))
    return backup


def load_vuln_pipeline_module():
    spec = importlib.util.spec_from_file_location("vuln_pipeline_one_shot_guard_helper", PIPELINE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load vuln_pipeline from {PIPELINE_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reconcile_run_from_pipeline_receipts(run: dict, vuln_pipeline_module) -> tuple[bool, str]:
    if vuln_pipeline_module is None or not hasattr(vuln_pipeline_module, "recover_run_stage_from_completed_receipts"):
        return False, ""
    before_stage = str(run.get("stage", "")).strip()
    before_status = str(run.get("status", "")).strip()
    before_failed_stage = str(run.get("failed_stage", "")).strip()
    recovered = vuln_pipeline_module.recover_run_stage_from_completed_receipts(run)
    if not recovered:
        return False, ""
    run_id = str(run.get("run_id", "")).strip()
    after_stage = str(run.get("stage", "")).strip()
    after_status = str(run.get("status", "")).strip()
    receipt_chain = " -> ".join(
        f"{step.get('from_stage', '')}->{step.get('to_stage', '')}" for step in recovered if isinstance(step, dict)
    )
    note = f"{run_id} receipt-recover {before_stage}/{before_status}"
    if before_failed_stage:
        note += f" failed_stage={before_failed_stage}"
    note += f" => {after_stage}/{after_status}"
    if receipt_chain:
        note += f" via {receipt_chain}"
    return True, note


def reconcile_run_from_shared_verdict(run: dict) -> tuple[bool, str]:
    run_id = str(run.get("run_id", "")).strip()
    run_dir = Path(str((run.get("artifacts") or {}).get("run_dir", "")).strip() or (STATE_DIR / "runs" / run_id))
    current_stage = str(run.get("stage", "")).strip()
    if not run_id or not current_stage or current_stage.startswith("SELF_ITERATE_"):
        return False, ""
    shared_path = run_dir / f"{current_stage.lower()}_shared_verdict_receipt.json"
    if not shared_path.exists():
        return False, ""
    shared = load_json(shared_path)
    next_stage = str(shared.get("next_stage") or shared.get("stage_transition_target") or "").strip()
    if not next_stage or not bool(shared.get("stage_transition_ready")):
        return False, ""
    if next_stage == current_stage:
        return False, ""
    stage_runtime = run.setdefault("stage_runtime", {})
    previous_completion = str(stage_runtime.get("completion_token", "") or "")
    now = now_utc().isoformat()
    run["stage"] = next_stage
    run["status"] = "queued"
    run["last_error"] = ""
    run["failed_stage"] = ""
    run["next_retry_at"] = ""
    retry = run.setdefault("retry", {})
    retry.pop(current_stage, None)
    retry.pop(next_stage, None)
    run["updated_at"] = now
    stage_runtime.update(
        {
            "stage": next_stage,
            "attempt_number": 0,
            "attempt_id": f"{next_stage.lower()}-oneshot-reconcile",
            "lease_id": "oneshotguard",
            "entered_at": now,
            "heartbeat_at": now,
            "progress_seq": 0,
            "trigger_source": "one_shot_guard",
            "lease_status": "completed",
            "completion_token": f"oneshot-{next_stage.lower()}-reconcile",
            "previous_completion_token": previous_completion,
            "last_transition": f"{current_stage}->{next_stage}:one_shot_guard",
            "owner_pid": "",
            "subprocess_pid": "",
        }
    )
    run.setdefault("events", []).append(
        {
            "ts": now,
            "level": "warn",
            "message": f"one-shot guard：基于 {shared_path.name} 已确认 {current_stage} 成功，自动推进到 {next_stage}",
        }
    )
    failure_receipt = run_dir / f"{current_stage.lower()}_failure_receipt.json"
    backup = backup_file(failure_receipt, "oneshotbak")
    note = f"{run_id} {current_stage}->{next_stage}"
    if backup is not None:
        note += f" backup={backup.name}"
    return True, note


def reconcile_failed_run_from_failure_receipt(run: dict) -> tuple[bool, str]:
    run_id = str(run.get("run_id", "")).strip()
    failed_stage = str(run.get("failed_stage", "")).strip()
    run_dir = Path(str((run.get("artifacts") or {}).get("run_dir", "")).strip() or (STATE_DIR / "runs" / run_id))
    if not run_id or not failed_stage:
        return False, ""
    failure_receipt_path = run_dir / f"{failed_stage.lower()}_failure_receipt.json"
    receipt = load_json(failure_receipt_path)
    if not receipt:
        return False, ""
    restart_stage = str(receipt.get("restart_stage", "") or "").strip()
    next_action = str(receipt.get("next_action", "") or "").strip()
    if not restart_stage and next_action.startswith("restart:"):
        restart_stage = next_action.split(":", 1)[1].strip()
    if not restart_stage:
        return False, ""
    watchdog_repair_policy = str(receipt.get("watchdog_repair_policy", "") or "").strip()
    repairable = bool(receipt.get("repairable"))
    if watchdog_repair_policy not in {"", "requeue_same_stage_for_watchdog_repair"} and not next_action.startswith("restart:"):
        return False, ""
    if not repairable and not next_action.startswith("restart:"):
        return False, ""

    now = now_utc().isoformat()
    retry = run.setdefault("retry", {})
    retry.pop(restart_stage, None)
    run["stage"] = restart_stage
    run["status"] = "queued"
    run["last_error"] = ""
    run["failed_stage"] = ""
    run["next_retry_at"] = ""
    run["updated_at"] = now
    stage_runtime = run.setdefault("stage_runtime", {})
    previous_completion = str(stage_runtime.get("completion_token", "") or "")
    stage_runtime.update(
        {
            "stage": restart_stage,
            "attempt_number": int(stage_runtime.get("attempt_number", 0) or 0),
            "attempt_id": f"{restart_stage.lower()}-oneshot-repair",
            "lease_id": "oneshotguard-repair",
            "entered_at": now,
            "heartbeat_at": now,
            "progress_seq": 0,
            "trigger_source": "one_shot_guard",
            "lease_status": "queued",
            "completion_token": "",
            "previous_completion_token": previous_completion,
            "last_transition": f"FAILED->{restart_stage}:one_shot_guard",
            "owner_pid": "",
            "subprocess_pid": "",
        }
    )
    run.setdefault("events", []).append(
        {
            "ts": now,
            "level": "warn",
            "message": (
                f"one-shot guard：基于 {failure_receipt_path.name} 判定 {failed_stage} 可恢复，"
                f"已重新排队到 {restart_stage}"
            ),
        }
    )
    backup = backup_file(failure_receipt_path, "oneshotbak")
    note = f"{run_id} FAILED->{restart_stage}"
    if backup is not None:
        note += f" backup={backup.name}"
    return True, note


def save_state(state: dict) -> None:
    state["updated_at"] = now_utc().isoformat()
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def kickstart_tick() -> None:
    run_cmd(["launchctl", "kickstart", "-k", f"gui/{os_uid()}/{TICK_LABEL}"], check=True, capture=True, timeout=60)
    log(f"kickstart {TICK_LABEL}")


def maybe_repair() -> None:
    heartbeat_age = tick_heartbeat_age_seconds()
    if not tick_running() or heartbeat_age is None or heartbeat_age > 180:
        log(f"tick unhealthy: running={tick_running()} heartbeat_age={heartbeat_age}")
        kickstart_tick()
        time.sleep(3)
    vuln_pipeline_module = load_vuln_pipeline_module()
    state = load_json(STATE_FILE)
    runs = state.get("runs", [])
    changed = False
    repair_notes: list[str] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        repaired, note = reconcile_run_from_pipeline_receipts(run, vuln_pipeline_module)
        if repaired:
            changed = True
            repair_notes.append(note)
        stage = str(run.get("stage", "")).strip()
        status = str(run.get("status", "")).strip()
        if stage in {"DONE", "CANCELLED"}:
            continue
        if stage == "FAILED" or status == "failed":
            repaired, note = reconcile_failed_run_from_failure_receipt(run)
            if repaired:
                changed = True
                repair_notes.append(note)
            continue
        repaired, note = reconcile_run_from_shared_verdict(run)
        if repaired:
            changed = True
            repair_notes.append(note)
    if changed:
        save_state(state)
        log("reconciled runs: " + "; ".join(repair_notes))
    tick_result = run_cmd([sys.executable, str(PIPELINE_SCRIPT), "tick"], capture=True, timeout=600)
    log(f"manual tick rc={tick_result.returncode} stdout={tick_result.stdout.strip()} stderr={tick_result.stderr.strip()}")


def unload_self() -> None:
    plist = Path.home() / "Library" / "LaunchAgents" / f"{ONESHOT_LABEL}.plist"
    if plist.exists():
        run_cmd(["launchctl", "bootout", f"gui/{os_uid()}", str(plist)], capture=True, timeout=60)
        try:
            plist.unlink()
        except OSError:
            pass
        log(f"unloaded one-shot agent {ONESHOT_LABEL}")


def main() -> int:
    try:
        log("one-shot guard started")
        maybe_repair()
        log("one-shot guard finished")
        return 0
    except Exception as exc:
        log(f"one-shot guard failed: {exc}")
        return 1
    finally:
        try:
            unload_self()
        except Exception as exc:
            log(f"one-shot unload failed: {exc}")


if __name__ == "__main__":
    sys.exit(main())
