#!/bin/zsh
set -euo pipefail
WORKSPACE="${VULNPILOT_WORKSPACE:-${OPENCLAW_WORKSPACE:-$(cd "$(dirname "$0")/.." && pwd)}}"
cd "$WORKSPACE"
exec /opt/homebrew/bin/python3 scripts/watchdog_runtime_monitor.py loop --interval 5
