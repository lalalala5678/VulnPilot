#!/bin/zsh
set -euo pipefail

WORKSPACE="${VULNPILOT_WORKSPACE:-${OPENCLAW_WORKSPACE:-$(cd "$(dirname "$0")/.." && pwd)}}"
INTERVAL_SECONDS="${TASK_WATCHDOG_INTERVAL_SECONDS:-300}"

cd "$WORKSPACE"
while true; do
  /opt/homebrew/bin/python3 scripts/vuln_pipeline_queue_guard.py || true
  sleep "$INTERVAL_SECONDS"
done
