#!/bin/zsh
set -euo pipefail

# Daily Proton digest task:
# 1. Read Proton inbox state through the local Chrome CDP endpoint.
# 2. If unread mail exists, open the first unread message and extract body text.
# 3. Capture a screenshot of the resulting page state.
# 4. Sync vulnerability-related mail into Notion when message details are available.
# 5. Send the text summary and screenshot to Feishu.

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

FEISHU_TARGET="${VULNPILOT_FEISHU_TARGET:-}"
FEISHU_ACCOUNT="${VULNPILOT_FEISHU_ACCOUNT:-default}"
WORKSPACE="${VULNPILOT_WORKSPACE:-${OPENCLAW_WORKSPACE:-$HOME/.openclaw/workspace}}"
RUNTIME_LOG_HELPER="$WORKSPACE/runtime_logging.py"
export OPENCLAW_WORKSPACE="$WORKSPACE"
export OPENCLAW_RUNTIME_LOG_ROOT="$WORKSPACE/state/runtime_logs"
STATE_DIR="$WORKSPACE/state"
SUCCESS_MARKER="$STATE_DIR/proton_mail_digest_success.json"
FAILURE_NOTICE_STATE="$STATE_DIR/proton_mail_digest_failure_notice.json"
TMP_DIR="/tmp/proton_mail_digest"
LOCK_DIR="/tmp/proton_mail_digest.lock"
CDP_HELPER="$WORKSPACE/scripts/proton_mail_digest_cdp.mjs"
FEISHU_SEND_HELPER="$WORKSPACE/scripts/feishu_direct_send.py"

mkdir -p "$STATE_DIR" "$TMP_DIR"
mkdir -p "$WORKSPACE/tmp"

timestamp_now() {
  date '+%Y-%m-%d %H:%M'
}

run_cdp_helper() {
  PROTON_DIGEST_SCREENSHOT="$SCREENSHOT_OUTPUT" node "$CDP_HELPER" > "$DIGEST_JSON" 2> "$DIGEST_ERR"
}

gateway_http_healthy() {
  curl -fsS --max-time 5 http://127.0.0.1:18789/ >/dev/null 2>&1
}

restart_openclaw_browser_service() {
  local uid
  uid="$(id -u)"
  runtime_log_event "warn" "Proton CDP 不可达，尝试恢复 ai.openclaw.node 与 openclaw 浏览器；仅在 gateway 真不可达时才重启 ai.openclaw.gateway"
  if ! gateway_http_healthy; then
    runtime_log_event "warn" "检测到 ai.openclaw.gateway 不可达，执行 gateway 重启"
    launchctl kickstart -k "gui/${uid}/ai.openclaw.gateway" >/dev/null 2>&1 || true
    sleep 2
  else
    runtime_log_event "info" "ai.openclaw.gateway 探活正常，跳过 gateway 重启"
  fi
  launchctl kickstart -k "gui/${uid}/ai.openclaw.node" >/dev/null 2>&1 || return 1
  sleep 4
  /opt/homebrew/bin/openclaw browser start --browser-profile openclaw >/dev/null 2>&1 || return 1
  sleep 4
  return 0
}

should_retry_cdp_helper_failure() {
  local err_text="$1"
  [[ "$err_text" == *"fetch failed"* ]] || [[ "$err_text" == *"ECONNREFUSED"* ]] || [[ "$err_text" == *"127.0.0.1:18800"* ]]
}

RUNTIME_LOG_SESSION=""

runtime_log_start() {
  if [[ ! -f "$RUNTIME_LOG_HELPER" ]]; then
    return 0
  fi
  RUNTIME_LOG_SESSION="$(python3 "$RUNTIME_LOG_HELPER" start --task proton_mail_digest --run-id "$(date '+%Y%m%d-%H%M%S')" 2>/dev/null || true)"
}

runtime_log_event() {
  local level="$1"
  local message="$2"
  if [[ -z "${RUNTIME_LOG_SESSION:-}" || ! -f "$RUNTIME_LOG_HELPER" ]]; then
    return 0
  fi
  python3 "$RUNTIME_LOG_HELPER" event --session "$RUNTIME_LOG_SESSION" --level "$level" --message "$message" >/dev/null 2>&1 || true
}

runtime_log_finalize() {
  local final_status="$1"
  local summary="$2"
  if [[ -z "${RUNTIME_LOG_SESSION:-}" || ! -f "$RUNTIME_LOG_HELPER" ]]; then
    return 0
  fi
  python3 "$RUNTIME_LOG_HELPER" finalize --session "$RUNTIME_LOG_SESSION" --status "$final_status" --summary "$summary" >/dev/null 2>&1 &
}

send_message_retry() {
  local out_file="$1"
  shift
  local attempt err_file err_text
  local retry_count="${MESSAGE_SEND_RETRY_COUNT:-1}"
  local timeout_seconds="${MESSAGE_SEND_TIMEOUT_SECONDS:-15}"
  err_file="$TMP_DIR/message_send.err"
  for attempt in $(seq 1 "$retry_count"); do
    : > "$err_file"
    if python3 - "$out_file" "$err_file" "$timeout_seconds" "$FEISHU_SEND_HELPER" "$@" <<'PY'
import pathlib
import os
import signal
import subprocess
import sys

out_path = pathlib.Path(sys.argv[1])
err_path = pathlib.Path(sys.argv[2])
timeout_seconds = int(sys.argv[3])
cmd = [sys.executable, sys.argv[4], *sys.argv[5:]]

with out_path.open("w", encoding="utf-8") as out_f, err_path.open("w", encoding="utf-8") as err_f:
    proc = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=out_f,
            stderr=err_f,
            text=True,
            start_new_session=True,
        )
        returncode = proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        err_f.write(f"openclaw message send timed out after {timeout_seconds}s\n")
        raise SystemExit(124)
    raise SystemExit(returncode)
PY
    then
      return 0
    fi
    sleep $((attempt * 2))
  done
  err_text="$(cat "$err_file" 2>/dev/null || true)"
  FAILED_REASON="消息发送失败：${err_text:-unknown error}"
  return 1
}

cleanup_lock() {
  rm -f "$LOCK_DIR/pid" >/dev/null 2>&1 || true
  rmdir "$LOCK_DIR" >/dev/null 2>&1 || true
}

acquire_lock() {
  local existing_pid=""
  if mkdir "$LOCK_DIR" 2>/dev/null; then
    echo "$$" > "$LOCK_DIR/pid"
    return 0
  fi
  if [[ -f "$LOCK_DIR/pid" ]]; then
    existing_pid="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
  fi
  if [[ -n "$existing_pid" ]] && ! kill -0 "$existing_pid" 2>/dev/null; then
    rm -f "$LOCK_DIR/pid" >/dev/null 2>&1 || true
    rmdir "$LOCK_DIR" >/dev/null 2>&1 || true
    if mkdir "$LOCK_DIR" 2>/dev/null; then
      echo "$$" > "$LOCK_DIR/pid"
      return 0
    fi
  fi
  return 1
}

send_failure_notice() {
  local exit_code="$1"
  if [[ "$exit_code" -eq 0 ]]; then
    return
  fi
  if [[ "${FAILURE_NOTICE_SENT:-0}" == "1" ]]; then
    return
  fi
  FAILURE_NOTICE_SENT=1
  if [[ -z "${FEISHU_TARGET:-}" ]]; then
    return
  fi
  if [[ "${FAILED_REASON:-}" == 消息发送失败：* ]]; then
    return
  fi
  local msg
  msg="$(timestamp_now) Proton 邮件检查失败：${FAILED_REASON:-任务异常退出（exit=${exit_code}）}"
  if python3 - "$FAILURE_NOTICE_STATE" "$msg" <<'PY'
import datetime as dt
import hashlib
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
message = sys.argv[2]
fingerprint = hashlib.sha1(message.encode("utf-8")).hexdigest()
now = dt.datetime.now(dt.timezone.utc)
window_seconds = 2 * 60 * 60

if path.exists():
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        payload = {}
    last_fp = str(payload.get("fingerprint", "") or "").strip()
    last_sent_at = str(payload.get("sent_at", "") or "").strip()
    if last_fp == fingerprint and last_sent_at:
        try:
            sent_at = dt.datetime.fromisoformat(last_sent_at)
        except Exception:
            sent_at = None
        if sent_at is not None and (now - sent_at).total_seconds() < window_seconds:
            raise SystemExit(10)

path.write_text(
    json.dumps(
        {
            "fingerprint": fingerprint,
            "sent_at": now.isoformat(),
            "message": message,
        },
        ensure_ascii=False,
        indent=2,
    )
    + "\n",
    encoding="utf-8",
)
PY
  then
    :
  else
    local dedup_exit="$?"
    if [[ "$dedup_exit" -eq 10 ]]; then
      runtime_log_event "warn" "Proton 邮件检查失败通知命中同原因去重窗口，已抑制重复发送"
      return
    fi
  fi
  runtime_log_event "error" "$msg"
  send_message_retry "$TMP_DIR/failure_send.json" \
    --account "$FEISHU_ACCOUNT" \
    --target "$FEISHU_TARGET" \
    --message "$msg" >/dev/null 2>&1 || true
}

runtime_log_start

if ! acquire_lock; then
  runtime_log_event "info" "上一轮 Proton 邮件检查仍在运行，跳过本轮"
  runtime_log_finalize "ok" "上一轮 Proton 邮件检查仍在运行，跳过本轮"
  echo "$(timestamp_now) Proton 邮件检查：上一轮仍在运行，跳过本轮。" > "$TMP_DIR/skip.txt"
  exit 0
fi

trap 'exit_code=$?; send_failure_notice "$exit_code"; if [[ "$exit_code" -eq 0 ]]; then runtime_log_finalize "ok" "Proton 邮件检查成功完成"; else runtime_log_finalize "failed" "${FAILED_REASON:-任务异常退出（exit=${exit_code}）}"; fi; cleanup_lock' EXIT

if [[ -z "$FEISHU_TARGET" ]]; then
  FAILED_REASON="缺少 Feishu 目标配置"
  runtime_log_event "error" "$FAILED_REASON"
  exit 1
fi
if [[ ! -f "$CDP_HELPER" ]]; then
  FAILED_REASON="缺少 Proton CDP helper：$CDP_HELPER"
  runtime_log_event "error" "$FAILED_REASON"
  exit 1
fi
if [[ ! -f "$FEISHU_SEND_HELPER" ]]; then
  FAILED_REASON="缺少 Feishu send helper：$FEISHU_SEND_HELPER"
  runtime_log_event "error" "$FAILED_REASON"
  exit 1
fi

DIGEST_JSON="$TMP_DIR/digest.json"
DIGEST_ERR="$TMP_DIR/digest.err"
MSG_TXT="$TMP_DIR/message.txt"
META_JSON="$TMP_DIR/meta.json"
MAIL_MESSAGES_JSON="$TMP_DIR/mail_messages.json"
MAIL_SCREENSHOTS_JSON="$TMP_DIR/mail_screenshots.json"
SEND_JSON="$TMP_DIR/send.json"
PHOTO_SEND_JSON="$TMP_DIR/send_photo.json"
SCREENSHOT_OUTPUT="$WORKSPACE/tmp/proton_mail_digest-$(date '+%Y%m%d-%H%M%S').png"

rm -f \
  "$DIGEST_JSON" \
  "$DIGEST_ERR" \
  "$MSG_TXT" \
  "$META_JSON" \
  "$MAIL_MESSAGES_JSON" \
  "$MAIL_SCREENSHOTS_JSON" \
  "$SEND_JSON" \
  "$PHOTO_SEND_JSON"

runtime_log_event "info" "开始执行 Proton 收件箱摘要抓取"
if ! run_cdp_helper; then
  FAILED_REASON="$(python3 - "$DIGEST_ERR" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
if not path.exists():
    print("CDP helper 执行失败")
    raise SystemExit
text = path.read_text(encoding="utf-8", errors="ignore").strip()
if not text:
    print("CDP helper 执行失败")
else:
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    print((first or "CDP helper 执行失败")[:240])
PY
)"
  if should_retry_cdp_helper_failure "$FAILED_REASON" && restart_openclaw_browser_service && run_cdp_helper; then
    runtime_log_event "warn" "Proton CDP helper 首次失败后已通过重启 ai.openclaw.node 自愈"
  else
    runtime_log_event "error" "CDP helper 执行失败：${FAILED_REASON}"
    exit 1
  fi
fi
runtime_log_event "info" "CDP helper 执行成功，开始解析邮件摘要"

python3 - "$DIGEST_JSON" "$MSG_TXT" "$MAIL_MESSAGES_JSON" "$MAIL_SCREENSHOTS_JSON" "$META_JSON" "$WORKSPACE/scripts/notion_vuln_sync.py" "$TMP_DIR" <<'PY'
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile
import os

digest_path = pathlib.Path(sys.argv[1])
msg_path = pathlib.Path(sys.argv[2])
messages_path = pathlib.Path(sys.argv[3])
screenshots_path = pathlib.Path(sys.argv[4])
meta_path = pathlib.Path(sys.argv[5])
notion_helper = pathlib.Path(sys.argv[6])
tmp_dir = pathlib.Path(sys.argv[7])

obj = json.loads(digest_path.read_text(encoding="utf-8"))
summary = obj.get("summary") or {}
items = summary.get("items") or []
details = obj.get("details") or []
now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
messages = []

def trim(text: str, limit: int) -> str:
    text = (text or "").replace("\n", " ").strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."

def format_sender(sender: str) -> str:
    parts = [part.strip() for part in (sender or "").split(",") if part.strip()]
    if len(parts) > 1:
        parts = [part for part in parts if part.lower() != "jihang_yu@proton.me"]
    if not parts:
        return "未知发件人"
    first = parts[0]
    rendered = f"[{first}](mailto:{first})" if "@" in first and " " not in first else first
    if len(parts) == 1:
        return rendered
    return ",".join([rendered, *parts[1:]])

def format_reason(reason: str) -> str:
    normalized = (reason or "").strip()
    mapping = {
        "not-vulnerability-related": "普通沟通邮件，未涉及漏洞受理或编号。",
        "notion-helper-missing": "同步组件缺失，未执行后续研判。",
        "notion-sync-failed": "自动研判失败，本轮未完成后续同步。",
        "empty-notion-sync-output": "自动研判未返回有效结果。",
        "no-candidates": "未找到可对应的已发送漏洞记录。",
        "agent-none": "未能判断该邮件对应哪条漏洞记录。",
        "agent-returned-unknown-artifact": "智能体返回了无效的漏洞归属结果。",
        "no-cve": "邮件中未出现有效的 CVE 编号。",
        "already-updated": "该邮件对应的编号状态已更新，无需重复处理。",
        "unchanged": "该邮件未带来新的状态变化。",
        "lower-quality-duplicate": "该邮件与已有记录重复，且信息量更低。",
    }
    return mapping.get(normalized, normalized)

def suggestion_for_assessment(assessment: dict) -> str:
    action = (assessment.get("action") or "").strip()
    cve = (assessment.get("cve") or "").strip()
    if action == "accepted_with_cve":
        if cve:
            return f"记录 {cve}，继续跟进修复、披露时间点和对外同步。"
        return "记录对方已受理，继续跟进修复进度和公开披露安排。"
    if action == "advisory_requested":
        return "按对方要求改走 GitHub Advisory / Security Advisory 流程继续提交。"
    if action == "rejected":
        return "记录拒绝理由；如需争取，可补充威胁模型、默认部署边界和实际影响后再回复。"
    return ""

def heuristic_assessment(subject: str, sender: str, body: str) -> dict:
    combined = "\n".join(part for part in (subject, sender, body) if part).lower()
    if (
        "github advisory" in combined or "security advisory" in combined
    ) and (
        "not a confirmation nor validation" in combined
        or "not a confirmation or validation" in combined
        or "does not confirm or validate" in combined
    ):
        return {
            "action": "advisory_requested",
            "summary_zh": "对方要求改走 GitHub Advisory 或安全通告流程，当前邮件不视为漏洞确认。",
            "reason": "heuristic-advisory-request",
        }
    if (
        "do not currently believe these reports are best handled as security vulnerabilities" in combined
        or "do not think they are a fit for asf security handling or cve issuance" in combined
        or "hardening or deployment concerns" in combined
        or "rather than issues that cross a security boundary" in combined
    ):
        return {
            "action": "rejected",
            "summary_zh": "对方认为这些问题属于管理面加固或部署问题，暂不按安全漏洞或 CVE 流程处理。",
            "reason": "heuristic-rejected-management-surface",
        }
    return {"action": "none", "summary_zh": "", "reason": ""}

def fallback_mail_summary(subject: str, sender: str, body: str, assessment: dict) -> str:
    assessment_summary = trim(assessment.get("summary_zh") or "", 88)
    if assessment_summary:
        return assessment_summary
    subject_text = trim(subject or "无主题", 48)
    sender_text = trim(sender.split(",")[0] if sender else "未知发件人", 24)
    if body.strip():
        return trim(f"收到来自 {sender_text} 的邮件，主题与 {subject_text} 相关，建议查看正文确认具体结论。", 88)
    return trim(f"收到来自 {sender_text} 的邮件：{subject_text}。", 88)

def run_notion_sync(subject: str, sender: str, body: str) -> dict:
    if not notion_helper.exists():
        return {"ok": False, "reason": "notion-helper-missing"}
    sync_timeout_seconds = int(os.environ.get("PROTON_NOTION_SYNC_TIMEOUT_SECONDS", "90") or "90")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=tmp_dir, suffix=".txt", delete=False) as f:
        f.write(body or "")
        body_path = pathlib.Path(f.name)
    try:
        proc = subprocess.run(
            [
                sys.executable,
                str(notion_helper),
                "--source",
                "email",
                "--subject",
                subject,
                "--sender",
                sender,
                "--body-file",
                str(body_path),
            ],
            text=True,
            capture_output=True,
            timeout=sync_timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "reason": f"notion-sync-timeout-{sync_timeout_seconds}s"}
    finally:
        body_path.unlink(missing_ok=True)
    if proc.returncode != 0:
        return {
            "ok": False,
            "reason": trim((proc.stderr or proc.stdout or "").strip(), 240) or "notion-sync-failed",
        }
    raw = (proc.stdout or "").strip()
    if not raw:
        return {"ok": False, "reason": "empty-notion-sync-output"}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"ok": False, "reason": trim(raw, 240)}

if summary.get("loginRequired"):
    messages.append({"message": f"{now} Proton 邮件检查：需要重新登录 Proton（当前会话失效），请先在浏览器登录。", "path": ""})
elif not items and not details:
    messages.append({"message": f"{now} Proton 邮件检查：当前没有检测到未读邮件。", "path": ""})
else:
    for idx, item in enumerate(details or items, 1):
        sender = trim(item.get("sender") or "未知发件人", 80)
        subject = trim(item.get("subject") or item.get("raw") or "无主题", 72)
        body = (item.get("text") or "").strip()
        sync_result = run_notion_sync(subject, sender, body)
        ai_summary = trim(sync_result.get("mail_summary") or "", 88)
        assessment = sync_result.get("mail_assessment") or {}
        if not assessment.get("summary_zh"):
            heuristic = heuristic_assessment(subject, sender, body)
            if heuristic.get("summary_zh"):
                assessment = {**heuristic, **assessment}
        assessment_summary = trim(assessment.get("summary_zh") or "", 88)
        excerpt = assessment_summary or ai_summary or fallback_mail_summary(subject, sender, body, assessment)
        promoted = sync_result.get("pipeline_cve_promoted") or {}
        todo_update = sync_result.get("mail_todo_update") or {}
        lines = [
            f"邮件 {idx}/{len(details or items)}",
            f"发件人：{trim(format_sender(sender), 80)}",
            f"主题：{subject}",
            f"简述：{excerpt or '（无可提取正文）'}",
        ]
        if item.get("fallbackMode") == "latest_visible_message":
            lines.append("状态：当前无未读，以下为最近一封可见邮件")
        todo_summary = trim(todo_update.get("summary_zh") or "", 80)
        if todo_update.get("updated"):
            lines.append(f"待办：{todo_summary or '已更新长期待办记忆。'}")
        suggestion = trim(suggestion_for_assessment(assessment), 72)
        if suggestion:
            lines.append(f"建议：{suggestion}")
        raw_reason = sync_result.get("reason") or sync_result.get("pipeline_cve_promotion_skipped", {}).get("reason") or ""
        if raw_reason and "notion-sync-timeout" in str(raw_reason) and assessment.get("summary_zh"):
            raw_reason = ""
        reason = trim(format_reason(raw_reason), 120)
        if reason and not promoted.get("cve"):
            lines.append(f"备注：{trim(reason, 48)}")
        messages.append({"message": "\n".join(lines), "path": (item.get("screenshotPath") or "").strip()})

first = items[0] if items else {}
meta = {
    "screenshot_mode": obj.get("screenshotMode")
    or ("login" if summary.get("loginRequired") else ("detail" if items else "inbox")),
    "first_sender": summary.get("firstSender") or first.get("sender") or "",
    "first_subject": summary.get("firstSubject") or first.get("subject") or "",
    "screenshot_path": obj.get("screenshotPath") or "",
}

messages_path.write_text(json.dumps(messages, ensure_ascii=False), encoding="utf-8")
screenshots_path.write_text("[]", encoding="utf-8")
meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
PY

runtime_log_event "info" "邮件摘要已解析，开始发送文本和截图"

MESSAGES_B64="$(python3 - "$MAIL_MESSAGES_JSON" <<'PY'
import base64
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
if not path.exists():
    raise SystemExit
for item in json.loads(path.read_text(encoding='utf-8') or "[]"):
    print(base64.b64encode(json.dumps(item, ensure_ascii=False).encode('utf-8')).decode('ascii'))
PY
)"
SCREENSHOT_MODE="$(python3 - "$META_JSON" <<'PY'
import json, sys
print((json.load(open(sys.argv[1], 'r', encoding='utf-8')).get('screenshot_mode') or '').strip())
PY
)"
FIRST_SENDER="$(python3 - "$META_JSON" <<'PY'
import json, sys
print((json.load(open(sys.argv[1], 'r', encoding='utf-8')).get('first_sender') or '').strip())
PY
)"
FIRST_SUBJECT="$(python3 - "$META_JSON" <<'PY'
import json, sys
print((json.load(open(sys.argv[1], 'r', encoding='utf-8')).get('first_subject') or '').strip())
PY
)"
SCREENSHOT_PATH="$(python3 - "$META_JSON" <<'PY'
import json, sys
print((json.load(open(sys.argv[1], 'r', encoding='utf-8')).get('screenshot_path') or '').strip())
PY
)"

SCREENSHOT_CAPTION="$(python3 - "$SCREENSHOT_MODE" "$FIRST_SENDER" "$FIRST_SUBJECT" <<'PY'
import sys

mode = sys.argv[1]
sender = sys.argv[2].strip()
subject = sys.argv[3].strip()

def trim(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."

if mode == "login":
    print("Proton 邮件截图：当前会话需要重新登录")
elif mode == "detail":
    print(f"Proton 邮件截图：{trim(sender or '未知发件人', 40)}｜{trim(subject or '无主题', 80)}")
else:
    print("Proton 邮件截图：当前收件箱视图")
PY
)"

if [[ -n "$MESSAGES_B64" ]]; then
  while IFS= read -r encoded; do
    [[ -z "$encoded" ]] && continue
    CURRENT_META="$(python3 - "$encoded" <<'PY'
import base64
import sys
print(base64.b64decode(sys.argv[1]).decode("utf-8"))
PY
)"
    CURRENT_MSG="$(python3 - "$CURRENT_META" <<'PY'
import json
import sys
print((json.loads(sys.argv[1]).get("message") or "").strip())
PY
)"
    CURRENT_SCREENSHOT_PATH="$(python3 - "$CURRENT_META" <<'PY'
import json
import sys
print((json.loads(sys.argv[1]).get("path") or "").strip())
PY
)"
    if [[ -n "$CURRENT_MSG" ]]; then
      runtime_log_event "info" "发送单封邮件摘要到飞书"
      if ! send_message_retry "$SEND_JSON" \
        --account "$FEISHU_ACCOUNT" \
        --target "$FEISHU_TARGET" \
        --message "$CURRENT_MSG"; then
        exit 1
      fi
    fi
    if [[ -n "$CURRENT_SCREENSHOT_PATH" && -f "$CURRENT_SCREENSHOT_PATH" ]]; then
      runtime_log_event "info" "发送单封邮件截图到飞书"
      MESSAGE_SEND_TIMEOUT_SECONDS=10 MESSAGE_SEND_RETRY_COUNT=1 send_message_retry "$PHOTO_SEND_JSON" \
        --account "$FEISHU_ACCOUNT" \
        --target "$FEISHU_TARGET" \
        --media "$CURRENT_SCREENSHOT_PATH" \
        || true
    fi
  done <<< "$MESSAGES_B64"
elif [[ -n "$SCREENSHOT_PATH" && -f "$SCREENSHOT_PATH" ]]; then
  runtime_log_event "info" "发送收件箱截图到飞书"
  MESSAGE_SEND_TIMEOUT_SECONDS=10 MESSAGE_SEND_RETRY_COUNT=1 send_message_retry "$PHOTO_SEND_JSON" \
    --account "$FEISHU_ACCOUNT" \
    --target "$FEISHU_TARGET" \
    --media "$SCREENSHOT_PATH" \
    --message "$SCREENSHOT_CAPTION" \
    || true
fi

python3 - "$SUCCESS_MARKER" "$DIGEST_JSON" <<'PY'
import datetime as dt
import json
import pathlib
import sys

marker_path = pathlib.Path(sys.argv[1])
digest_path = pathlib.Path(sys.argv[2])
payload = {
    "ok": True,
    "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    "digest_path": str(digest_path),
}
if digest_path.exists():
    try:
        digest = json.loads(digest_path.read_text(encoding="utf-8"))
    except Exception:
        digest = {}
    summary = digest.get("summary") or {}
    items = summary.get("items") or []
    payload["unread_count"] = len(items)
    payload["login_required"] = bool(summary.get("loginRequired"))
marker_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
runtime_log_event "info" "已写入 Proton 成功心跳"
