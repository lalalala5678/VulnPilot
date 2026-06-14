#!/usr/bin/env bash
set -euo pipefail
WORKSPACE="${VULNPILOT_WORKSPACE:-${OPENCLAW_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}}"
cd "$WORKSPACE"
LOG_DIR="state/vuln_pipeline/target_scout"
LOCK_DIR="$LOG_DIR/.runner.lock"
AUTOLAUNCH_LOG="$LOG_DIR/autolaunch_after_done.log"
AUTOLAUNCH_LOG_MAX_BYTES="${TARGET_SCOUT_AUTOLAUNCH_LOG_MAX_BYTES:-524288}"
append_bounded_log() {
  local path="$1"
  local line="$2"
  local max_bytes="${3:-$AUTOLAUNCH_LOG_MAX_BYTES}"
  mkdir -p "$(dirname "$path")"
  if [[ -f "$path" ]]; then
    local current_size keep_bytes tmp_file
    current_size="$(wc -c < "$path" | tr -d ' ')"
    if [[ "${current_size:-0}" -gt "$max_bytes" ]]; then
      keep_bytes=$(( max_bytes / 2 ))
      [[ "$keep_bytes" -lt 1 ]] && keep_bytes=1
      tmp_file="$(mktemp "$(dirname "$path")/.trim.XXXXXX")"
      tail -c "$keep_bytes" "$path" > "$tmp_file" 2>/dev/null || true
      mv "$tmp_file" "$path"
    fi
  fi
  printf '%s\n' "$line" >> "$path"
}
mkdir -p "$LOG_DIR"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  if [[ -f "$LOCK_DIR/pid" ]]; then
    LOCK_PID="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
    if [[ -n "${LOCK_PID:-}" ]] && kill -0 "$LOCK_PID" 2>/dev/null; then
      append_bounded_log "$AUTOLAUNCH_LOG" "[$(date -Iseconds)] scout already running pid=$LOCK_PID; skip duplicate launch"
      exit 0
    fi
  fi
  rm -rf "$LOCK_DIR"
  mkdir "$LOCK_DIR"
fi
echo "$$" > "$LOCK_DIR/pid"
cleanup() {
  rm -rf "$LOCK_DIR"
}
trap cleanup EXIT
RUN_TS="$(date +%Y%m%d-%H%M%S)"
STDOUT_LOG="$LOG_DIR/runner-${RUN_TS}.stdout.log"
STDERR_LOG="$LOG_DIR/runner-${RUN_TS}.stderr.log"
SUMMARY_PATH="state/vuln_pipeline/latest_target_scout_summary.txt"
python3 tools/mcp/target_scout_runner.py --out "$SUMMARY_PATH" >"$STDOUT_LOG" 2>"$STDERR_LOG"
echo "[$(date -Iseconds)] h1_api_username_present=${HACKERONE_API_USERNAME:+1}${H1_API_USERNAME:+1}" >> "$LOG_DIR/runner-${RUN_TS}.meta.log"
echo "[$(date -Iseconds)] launch auto-continue summary=$SUMMARY_PATH" >> "$LOG_DIR/auto_continue.launch.log"
nohup bash scripts/auto_continue_target_scout.sh "$SUMMARY_PATH" >> "$LOG_DIR/auto_continue.launch.log" 2>&1 &
