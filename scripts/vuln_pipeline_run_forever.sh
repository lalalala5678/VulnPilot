#!/bin/zsh
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

if [[ "${OPENCLAW_LOAD_SHELL_ENV:-0}" == "1" ]]; then
  set +u
  [[ -f "$HOME/.zprofile" ]] && source "$HOME/.zprofile"
  [[ -f "$HOME/.zshrc" ]] && source "$HOME/.zshrc"
  set -u
fi

WORKSPACE="${VULNPILOT_WORKSPACE:-${OPENCLAW_WORKSPACE:-$(cd "$(dirname "$0")/.." && pwd)}}"
PYTHON_BIN="${OPENCLAW_RUN_FOREVER_PYTHON_BIN:-python3}"
PIPELINE_SCRIPT="${OPENCLAW_VULN_PIPELINE_SCRIPT:-$WORKSPACE/scripts/vuln_pipeline.py}"
LOG_PATH="${OPENCLAW_VULN_PIPELINE_RUN_FOREVER_LOG_PATH:-$WORKSPACE/state/vuln_pipeline/run_forever.out}"
HEARTBEAT_PATH="${OPENCLAW_VULN_PIPELINE_TICK_HEARTBEAT_PATH:-$WORKSPACE/state/vuln_pipeline/tick_heartbeat.json}"
HEARTBEAT_INTERVAL_SECONDS="${OPENCLAW_VULN_PIPELINE_TICK_HEARTBEAT_INTERVAL_SECONDS:-30}"

write_heartbeat() {
  local heartbeat_status="$1"
  local exit_code="${2:-}"
  "$PYTHON_BIN" - "$HEARTBEAT_PATH" "$heartbeat_status" "$STARTED_AT" "$exit_code" "$$" <<'PY'
import datetime as dt
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
status = sys.argv[2].strip()
started_at = sys.argv[3].strip()
exit_code_raw = sys.argv[4].strip()
pid_raw = sys.argv[5].strip()
now = dt.datetime.now(dt.timezone.utc).isoformat()
payload = {
    "ok": status not in {"failed"},
    "status": status,
    "started_at": started_at,
    "heartbeat_at": now,
}
if pid_raw:
    try:
        payload["pid"] = int(pid_raw)
    except ValueError:
        payload["pid"] = pid_raw
if status in {"finished", "failed"}:
    payload["finished_at"] = now
if exit_code_raw:
    try:
        payload["exit_code"] = int(exit_code_raw)
    except ValueError:
        payload["exit_code"] = exit_code_raw
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
}

start_heartbeat_loop() {
  "$PYTHON_BIN" - "$HEARTBEAT_PATH" "$STARTED_AT" "$HEARTBEAT_INTERVAL_SECONDS" "$$" <<'PY' &
import datetime as dt
import json
import pathlib
import sys
import time

path = pathlib.Path(sys.argv[1])
started_at = sys.argv[2].strip()
interval = max(1, int(sys.argv[3]))
pid_raw = sys.argv[4].strip()

while True:
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    payload = {
        "ok": True,
        "status": "running",
        "started_at": started_at,
        "heartbeat_at": now,
    }
    if pid_raw:
        try:
            payload["pid"] = int(pid_raw)
        except ValueError:
            payload["pid"] = pid_raw
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    time.sleep(interval)
PY
  HEARTBEAT_PID=$!
}

stop_heartbeat_loop() {
  if [[ -n "${HEARTBEAT_PID:-}" ]]; then
    kill "${HEARTBEAT_PID}" >/dev/null 2>&1 || true
    wait "${HEARTBEAT_PID}" 2>/dev/null || true
    HEARTBEAT_PID=""
  fi
}

STARTED_AT="$("$PYTHON_BIN" - <<'PY'
import datetime as dt
print(dt.datetime.now(dt.timezone.utc).isoformat())
PY
)"

mkdir -p "$(dirname "$LOG_PATH")"
write_heartbeat "running"
start_heartbeat_loop

trap 'stop_heartbeat_loop' EXIT INT TERM

if "$PYTHON_BIN" "$PIPELINE_SCRIPT" run-forever >> "$LOG_PATH" 2>&1; then
  stop_heartbeat_loop
  trap - EXIT INT TERM
  write_heartbeat "finished"
else
  rc=$?
  stop_heartbeat_loop
  trap - EXIT INT TERM
  write_heartbeat "failed" "$rc"
  exit "$rc"
fi
