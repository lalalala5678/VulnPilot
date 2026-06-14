#!/usr/bin/env bash
set -euo pipefail
WORKSPACE="${VULNPILOT_WORKSPACE:-${OPENCLAW_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}}"
cd "$WORKSPACE"
SUMMARY_PATH="${1:-state/vuln_pipeline/latest_target_scout_summary.txt}"
WAIT_SECONDS="${TARGET_SCOUT_AUTO_CONTINUE_WAIT_SECONDS:-60}"
if [[ ! -f "$SUMMARY_PATH" ]]; then
  echo "missing summary: $SUMMARY_PATH" >&2
  exit 1
fi
REPO="$(python3 - <<'PY' "$SUMMARY_PATH"
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding='utf-8', errors='ignore')
patterns = [
    r'同意部署\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)',
    r'今日目标(?:（[^）]*）)?[\s:：`*_-]*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)',
    r'"repo"\s*:\s*"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"',
]
for pat in patterns:
    m = re.search(pat, text)
    if m:
        print(m.group(1).strip())
        raise SystemExit(0)
raise SystemExit(1)
PY
)"
if [[ -z "$REPO" ]]; then
  echo "no repo found in summary" >&2
  exit 1
fi
LOG_DIR="state/vuln_pipeline/target_scout"
mkdir -p "$LOG_DIR"
AUTO_LOG="$LOG_DIR/auto_continue.log"
echo "[$(date -Iseconds)] scheduled auto-continue repo=$REPO wait=${WAIT_SECONDS}s summary=$SUMMARY_PATH" >> "$AUTO_LOG"
sleep "$WAIT_SECONDS"
set +e
APPROVE_OUTPUT="$(python3 scripts/vuln_pipeline.py approve-deploy "$REPO" 2>>"$AUTO_LOG")"
APPROVE_RC=$?
set -e
RUN_ID="$(printf '%s\n' "$APPROVE_OUTPUT" | tail -n 1 | tr -d '\r')"
if [[ $APPROVE_RC -eq 0 && -n "$RUN_ID" ]]; then
  echo "[$(date -Iseconds)] auto-continued repo=$REPO run_id=$RUN_ID" >> "$AUTO_LOG"
  printf '%s\n' "$RUN_ID"
else
  echo "[$(date -Iseconds)] auto-continue-failed repo=$REPO rc=$APPROVE_RC output=$(printf '%s' "$APPROVE_OUTPUT" | tail -c 1000)" >> "$AUTO_LOG"
  exit ${APPROVE_RC:-1}
fi
