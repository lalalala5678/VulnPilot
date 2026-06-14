#!/bin/zsh
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

WORKSPACE="${VULNPILOT_WORKSPACE:-${OPENCLAW_WORKSPACE:-$(cd "$(dirname "$0")/.." && pwd)}}"
PYTHON_BIN="${OPENCLAW_TICK_PYTHON_BIN:-python3}"
PIPELINE_SCRIPT="${OPENCLAW_VULN_PIPELINE_SCRIPT:-$WORKSPACE/scripts/vuln_pipeline.py}"
TICK_LOG_PATH="${OPENCLAW_VULN_PIPELINE_TICK_LOG_PATH:-$WORKSPACE/state/vuln_pipeline/tick.log}"
HEARTBEAT_PATH="${OPENCLAW_VULN_PIPELINE_TICK_HEARTBEAT_PATH:-$WORKSPACE/state/vuln_pipeline/tick_heartbeat.json}"
HEARTBEAT_INTERVAL_SECONDS="${OPENCLAW_VULN_PIPELINE_TICK_HEARTBEAT_INTERVAL_SECONDS:-30}"

write_heartbeat() {
  local heartbeat_status="$1"
  local exit_code="${2:-}"
  "$PYTHON_BIN" - "$HEARTBEAT_PATH" "$heartbeat_status" "$STARTED_AT" "$exit_code" <<'PY'
import datetime as dt
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
status = sys.argv[2].strip()
started_at = sys.argv[3].strip()
exit_code_raw = sys.argv[4].strip()
now = dt.datetime.now(dt.timezone.utc).isoformat()
payload = {
    "ok": status not in {"failed"},
    "status": status,
    "started_at": started_at,
    "heartbeat_at": now,
}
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

write_heartbeat "running"
(
  while true; do
    sleep "$HEARTBEAT_INTERVAL_SECONDS"
    write_heartbeat "running"
  done
) &
HEARTBEAT_PID=$!

trap 'stop_heartbeat_loop' EXIT INT TERM

if "$PYTHON_BIN" "$PIPELINE_SCRIPT" tick >> "$TICK_LOG_PATH" 2>&1; then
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
