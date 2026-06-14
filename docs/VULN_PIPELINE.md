# VULN_PIPELINE.md

独立漏洞流水线已升级为硬约束状态机，核心目标是把“目标筛选、部署、验活、审计、实操复验、Notion 同步、披露路由、邮件发送”全部程序化串起来。

另外，状态机现在补上了可靠性约束：

- 允许多个 run 排队，但同一仓库不会重复创建第二个 active run。
- transient 失败不会立即狂刷重试，而是进入指数退避后再重跑。
- 非 transient 失败会直接终止并告警，避免无意义空转。
- `SEND_MAIL` 带发送回执，tick 崩溃或保存状态失败后不会重复发同一封邮件。
- `REPROVE` 会过滤未通过的候选漏洞，只把 `verified_vuln` 送入后续阶段。

## 组件

- 状态机主程序：`scripts/vuln_pipeline.py`
- 实操复验执行器：`scripts/vuln_reprove.py`
- 披露邮箱路由器：`scripts/disclosure_route.py`
- Notion 漏洞同步器：`scripts/notion_vuln_sync.py`
- 邮件发送器（Proton 自动化）：`scripts/proton_send_mail.py`
- 守护 tick：`scripts/vuln_pipeline_tick.sh`
- LaunchAgent：`~/Library/LaunchAgents/com.silas.vuln.pipeline.tick.plist`
- 状态目录：`state/vuln_pipeline/`

## 运行边界

- `ai.openclaw.gateway` 和 `ai.openclaw.node` 属于 OpenClaw 主消息服务，不属于漏洞流水线守护对象。
- 漏洞流水线 / target scout / watchdog 任务默认 **不得** 重启、停止或 kickstart `ai.openclaw.gateway` / `ai.openclaw.node`。
- 只有当任务目标本身就是修复 OpenClaw 主服务，且已经拿到“gateway 本身坏了”的直接证据时，才允许动这两个 LaunchAgent。
- 对漏洞流水线任务而言，“重启流水线”只指：
  - `launchctl kickstart -k gui/$(id -u)/com.silas.vuln.pipeline.tick`
- 不要把“修流水线”误扩展成“重启聊天主服务”，否则会打断 Feishu/Telegram 等消息收发并导致用户看到“偶尔不回”。

## 守护关系图

- `ai.openclaw.gateway` / `ai.openclaw.node`
  - OpenClaw 主消息服务层，负责 Feishu/Telegram/WebSocket/browser tool 等消息与工具入口。
  - 这层不属于漏洞流水线的自修复范围。
- `com.silas.vuln.pipeline.tick`
  - 漏洞流水线唯一常驻 LaunchAgent 真源。
  - 它拉起的是 `scripts/vuln_pipeline_run_forever.sh`，后者再持续执行 `vuln_pipeline.py run-forever`。
- `vuln_pipeline.py run-forever`
  - 常驻驱动循环，负责不断发起 `tick`、维持 heartbeat、回收卡死 tick、推进状态机。
- `vuln_pipeline.py tick`
  - 一次性推进器，只推进一轮。
  - 它会读取 `state.json`、`status_summary.json`、`tick_index`、`failure_receipt`、`schedulable_contract` 等信息，决定本轮推进哪个 run。
- `daily-github-vuln-target-scout`
  - 独立 scout cron job，不是主漏洞披露 run。
  - 它只负责挑选目标，不负责部署/审计主状态机。
- `vuln_pipeline_queue_guard.py`
  - 队列守护，只在“没有 active run 且没有活的 tick owner”时 kickstart `com.silas.vuln.pipeline.tick`。
- `vuln_pipeline_one_shot_guard.py`
  - 一次性修复守护，用来回收卡死 tick、基于共享回执推进阶段，但它修的是流水线状态，不是 OpenClaw 主消息服务。
- `watchdog_runtime_monitor.py`
  - 只是侧写/观察 watchdog 会话，不负责推进和修复。

## 看门狗决策顺序

- 第一步：先判定故障发生在哪一层。
  - 如果是 `ai.openclaw.gateway` / `ai.openclaw.node`，这是主消息服务故障，不是漏洞流水线故障。
  - 如果是 `com.silas.vuln.pipeline.tick` / `run-forever` / `tick lock` / `state.json` / `failure_receipt` / `schedulable_contract`，这是流水线故障。
- 第二步：先看真源，再看摘要。
  - 真源优先级：
    - `state/vuln_pipeline/state.json`
    - `runs/<run_id>/*_failure_receipt.json`
    - `runs/<run_id>/*_stage_receipt.json`
    - `stage_runtime_contract`
    - `schedulable_contract`
    - `dependency_capacity_block`
  - `status_summary.json` 只是摘要，不能单独作为修复依据。
- 第三步：判断是“暂停/等待/卡死/不可修复”哪一种。
  - 暂停/等待：
    - `status=queued/running/recovered_queued`
    - 且 `next_retry_at` / `next_eligible_at` / `wake_source` / `resume_token` 指向后续恢复动作
  - 卡死：
    - `tick_heartbeat` 过久不更新
    - `tick lock` owner 不再存活
    - `run-forever` 不在跑
  - 不可修复：
    - `reason_code` / `failure_class` 明确指向本机环境不适配、架构不支持、磁盘/内存硬不足等
- 第四步：按类型选择动作。
  - 网络/外部依赖 transient：
    - 优先保留当前 run
    - 依赖 `restart_stage` / `schedulable_contract` / `next_retry_at` 恢复同阶段
    - 必要时只重启 `com.silas.vuln.pipeline.tick`
  - 明显内部逻辑 bug：
    - 读取失败回执、运行日志、对应脚本/测试
    - 做最小代码修复
    - 跑定向验证
    - 让同一 run 从 `restart_stage` 继续
  - 明显本机环境不适配：
    - 这里的判断应基于整体证据推理，不要把某几个错误词当成硬编码规则。
    - 下面列出的只是不完全示例，不是固定枚举表：
    - 不继续无意义重试
    - 废弃当前 run
    - 释放回目标筛选

## 看门狗应掌握的三类关键能力

- 暂停恢复：
  - 通过 `failure_receipt` 的 `reason_code`、`watchdog_repair_policy`、`restart_stage`、`next_retry_at` 判断当前 run 是否只是被网络/依赖故障暂停。
  - 若只是暂停，应恢复到对应阶段，而不是新建 run，也不是从头乱跑。
- 逻辑自修复：
  - 通过 `missing_symbol`、`bad_stage_contract`、解析器/适配器错误、相同 failure fingerprint 重复出现等信号识别“这是我们自己的逻辑问题”。
  - 这类场景应优先修代码并验证，然后让当前 run 从正确阶段继续。
- 放弃判断：
  - 如果错误表明本机环境明显不适合当前目标，例如：
    - 这些只是典型样例，不是穷举清单；看门狗应结合失败回执、日志、阶段上下文和用户目标自主判断。
    - 磁盘空间不足
    - 内存硬不足
    - 架构不支持
    - 平台不支持
    - 虚拟化能力缺失
  - 应放弃当前 run，而不是把同一个目标无限重试。

## 状态机

`PRE_CLEAN -> DEPLOY -> HEALTHCHECK -> AUDIT -> REPROVE -> NOTION_SYNC -> DISCLOSURE_ROUTE -> REPORT -> WAIT_MAIL_APPROVAL -> SEND_MAIL -> DONE`

## 各阶段要求

### `PRE_CLEAN`

- 每次进入该阶段都先自动清理磁盘。
- 日志只保留近期内容：运行日志按保留期删除，`~/.openclaw/logs` 等日志文件只保留最近一段 tail。
- 运行态大文件也会被收紧：`state/runtime_logs/_boards`、`_suggestions`、`_briefs` 会按“保留最近少量 + 删除多余文件”策略自动收缩。
- 部署残留按“保留最近少量 + 删除旧目录”策略回收：旧 run、report、runtime、service、target、`src/`、`deployments/`、`runtimes/`、`tmp/` 残留都会被自动删除。
- 自动清理后若可用空间仍低于最低阈值，流水线会直接阻断，不再硬闯到 `DEPLOY`。
- 然后再强制清理上一次部署残留：旧进程、旧容器、旧端口占用、旧临时目录。
- 清理后会再次检查端口占用；仍有残留则直接失败。

### `DEPLOY`

- 继续使用 `codex exec --dangerously-bypass-approvals-and-sandbox`。
- 不锁模型，不校验 `codex_model`，也不限制 `codex_base_url`。
- 部署成功后必须写出 `deploy_receipt.json`，至少包含：
  - `service_urls`
  - `health_urls`
  - `ports`
  - `cleanup_cmds`
  - `success`
- 没有部署回执或回执字段不完整，直接失败。

### `HEALTHCHECK`

- 不再看固定 URL。
- 只校验本次部署回执里返回的 URL。
- 程序会执行两层验活：
  - 浏览器访问成功
  - HTTP 请求成功
- 若部署回执附带 `success_markers`，还会做关键文本/接口特征校验，避免误命中旧服务或错误页面。

### `AUDIT`

- 继续使用 Codex 高权限自动模式。
- 审计输出不只写 `VULN-*.md`，还必须为每个漏洞生成 `VULN-*.proof.json`。
- proof 文件至少要包含：
  - `severity`
  - `validation_type`
  - `commands`
  - `expected_matchers`
  - `evidence_files`
- 若 `AUDIT` 因异常退出、Codex 子进程非正常结束、或同类运行时故障中断，状态机必须优先尝试**修复当前 run**，而不是直接把失败 run 留在地上不管。
- 当前策略是：
  - 先把当前 `AUDIT` run 重新排队，优先重试同一阶段；
  - 若已达到修复上限，或明确属于不可修复的非 transient 故障，则自动**废弃当前 run**；
  - 废弃后必须释放流水线，让系统继续回到**目标筛选**并启动新流水线，而不是停在僵尸失败态。
- 只有明确属于 dependency-capacity / 配额 / 外部依赖限流这类等待窗口问题时，才允许进入 observe / backoff，而不是立即废弃。

### `REPROVE`

- 由 `scripts/vuln_reprove.py` 执行 proof。
- 只认程序化实操验证，不认“审计推测”。
- 高危/临界漏洞必须 `validation_type=live`。
- 任一条件失败即阻断：
  - 命令执行失败
  - 没命中预期结果
  - 没产出证据文件
- 复验结果会写成 `VULN-*.proof.result.json`。
- 未通过 proof 的候选会被标记并过滤，不再拖死整条 run。
- 只有 `verified_vuln` 才能进入后续阶段。

### `NOTION_SYNC`

- 从附带动作改为独立硬阶段。
- 只同步 `REPROVE` 通过的漏洞。
- Notion 页面必须强制包含：
  - 复现命令 / 代码
  - 执行结果
  - 影响确认结果
  - 关键证据摘录
- 缺任何一项就拒绝同步。
- 同步失败直接阻断，不再只是告警。

### `DISCLOSURE_ROUTE`

- 独立硬阶段。
- 自动确认漏洞披露或申请 CVE 协调的目标邮箱。
- 优先找项目/框架自己的披露邮箱。
- 如果项目没有独立维护邮箱，可以回退到统一 CVE 邮箱配置。
- 结果写入 `disclosure_route.json`，包括：
  - `recipient_email`
  - `recipient_name`
  - `source_type`
  - `source_location`
  - `confidence`
  - `notes`
- 找不到正确邮箱时，不能进入 `REPORT`。

### `REPORT`

- 邮件草稿只基于 `REPROVE` 通过的漏洞生成。
- 正文必须包含：
  - 执行代码 / 命令
  - 实际结果
  - 关键证据摘要
  - 披露对象
  - 披露依据来源
  - 为什么判定该邮箱是正确接收方
- 不允许只挂附件、不写正文验证信息。

### `WAIT_MAIL_APPROVAL`

- 保持人工确认门槛。
- 只有通过 `REPROVE`、`NOTION_SYNC`、`DISCLOSURE_ROUTE`、`REPORT` 的 run 才能停在这里等待发信。

### `SEND_MAIL`

- 由 `scripts/proton_send_mail.py` 调用 Proton Web 发信。
- 只能发送 `REPORT` 阶段已经准备好的草稿。
- 发送成功后会写出 `mail_send_receipt.json`；后续若因 tick 异常再次进入 `SEND_MAIL`，会直接跳过重复发送。

## 调度与重试

- 早上 `09:00` 的 OpenClaw cron `daily-github-vuln-target-scout` 只负责筛选当天目标并发出 `同意部署 <owner/repo>` 指令。
- `09:00` 目标筛选必须把 **GitHub MCP** 与 **HackerOne MCP** 当作同级证据源使用，不预设先后顺序。
- 候选发现允许来自两侧任一来源：
  - GitHub 侧负责仓库活跃度、项目规模、官方文档与目标类型。
  - HackerOne 侧负责 program 存在性、scope、weakness catalog、hacktivity、draft/report 状态与变现路线。
- 目标筛选的最终排序不再使用“单边硬压倒”的 GitHub-first 或 HackerOne-only 逻辑，而是采用两条证据链的等权综合评估：
  - `github_signal_score`：仓库规模、活跃度、官方主页/文档信号。
  - `route_signal_score`：官方 HackerOne / 官方 bounty / ZDI / Advisory / 邮箱等披露路线强度。
  - `selection_score = (github_signal_score + route_signal_score) / 2`。
- `priority_tier` 仍然必须输出，但它是**披露路线分类字段**，不是唯一排序依据：
  - `official_hackerone_or_bounty`
  - `strong_zdi_precedent`
  - `advisory_or_email`
- 路由分类的判定必须证据驱动：
  - 官方 HackerOne / 官方 bounty：需要官方文档或官方 URL 与 HackerOne API/页面高置信互证。
  - 强 ZDI 先例：需要清晰、近期、可核验的 ZDI 路线证据。
  - Advisory / email：无法高置信确认前两类时保守降级。
- 如果某个候选只有强 GitHub 信号但披露路线弱，它不能因为仓库热门就自动压过另一个 GitHub 信号略弱但路线显著更强的候选；反之也一样。
- 目标筛选输出里，除 `repo`、`target_kind`、`为什么选它` 外，必须显式给出：
  - `priority_tier`
  - `submission_preference`
  - `submission_preference_rationale`
  - `bounty_preference_level`
  - `github_signal_score`
  - `route_signal_score`
  - `selection_score`
- 若推荐结果不是 `official_hackerone_or_bounty`，摘要中必须说明：为什么本轮没有更强的第一档路线候选在等权综合评分后胜出。
- 若该筛选任务成功结束后 1 小时内没有创建对应 repo 的 deploy run，且该次筛选结果晚于配置里的生效时间，`vuln_pipeline.py tick` 会自动代替人工执行下一步，为该目标创建 run 并继续推进。
- 默认闭环顺序为：`目标筛选（1 分钟未回复） -> 漏洞挖掘 -> 发邮件（1 分钟未回复） -> 目标筛选`。
- 当 `SEND_MAIL` 把当前批次邮件全部发完并收口到 `DONE` 后，若此时没有其他活动漏洞 run，当前 tick 会立即尝试拉起下一轮自主目标筛选，而不是再空转等待下一轮 tick。
- tick 只会推进一个“当前可运行”的 run。
- `waiting` run 不会被执行。
- 处于退避窗口内的 run 也不会被执行，直到 `next_retry_at` 到达。
- 典型 transient 场景：
  - 网络抖动
  - HTTP 502/503/504
  - timeout
  - OpenClaw / Notion / Proton 临时不可用
- 典型非 transient 场景：
  - proof 本身未通过
  - 部署回执缺字段
  - 登录态失效
  - 邮件草稿缺关键字段
  - Codex 权限/配额/模型配置错误

## 运行产物

- `state/vuln_pipeline/runs/<run_id>/deploy_receipt.json`
- `state/vuln_pipeline/runs/<run_id>/disclosure_route.json`
- `state/vuln_pipeline/runs/<run_id>/reprove_summary.json`
- `state/vuln_pipeline/runs/<run_id>/mail_draft.json`
- `reports/.../vulns/VULN-*.proof.json`
- `reports/.../vulns/VULN-*.proof.result.json`

## 日常命令

- 初始化：
  - `python3 scripts/vuln_pipeline.py init`
- 创建并启动 run：
  - `python3 scripts/vuln_pipeline.py approve-deploy <owner/repo>`
- 推进一个阶段：
  - `python3 scripts/vuln_pipeline.py tick`
- 查看状态：
  - `python3 scripts/vuln_pipeline.py status -v`
- 确认发送邮件：
  - `python3 scripts/vuln_pipeline.py approve-mail --run-id <run_id>`

## 注意

- Proton 必须保持登录态，否则 `SEND_MAIL` 会失败。
- `DISCLOSURE_ROUTE` 优先使用项目自己的披露邮箱；若项目无独立邮箱，可使用统一 CVE 邮箱配置。
- `HEALTHCHECK` 与 `REPROVE` 都是硬门槛；任何失败都不会继续向后推进。
