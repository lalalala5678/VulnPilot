#!/bin/zsh
set -euo pipefail

/usr/bin/osascript <<'APPLESCRIPT'
display notification "筛使用 Decap CMS 的二开产品和企业部署站点，继续找赏金目标。" with title "Decap CMS Reminder" subtitle "每 3 小时提醒一次"
APPLESCRIPT
