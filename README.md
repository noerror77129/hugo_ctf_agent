# CTF-agent（M0 + M1）

已加入可选的官方新增 flag 续时、翰林院候选采集／审核发布／条件召回，以及建议拒绝和有界验证。使用方式、恢复语义和评测边界见 [官方进展续时与翰林院](docs/progress-and-memory.md)。30 分钟续时预算示例为 `config/budget.progress30.json`；经验显式启用配置为 `config/agent.hanlin.example.json`。原有配置的预算与默认开关保持兼容。

一个从零实现的小核心 CTF/靶场智能体：单题、单 run、单任务，围绕**可验证假设**和**平台官方验旗**推进。

旧项目 `sec-breachpoint` 只作为行为参考；本仓库不包含其前端、Web 服务、MySQL、Kafka、历史答案、日志或凭据。

## 当前实现范围

- **M0**：合同类型、SQLite 事件黑板、原始产物存储、工具插件合同、确定性证据判定/Flag 提取、离线 FakeModel/FixtureTool/MockPlatform 全链路测试。
- **M1**：受控 HTTP 工具（`http.request`、`http.download`、`http.probe_paths`、`js.extract_endpoints`）、按引用读取产物、字典读取、原始 TCP/Redis 工具（需 `scope.allow_raw_tcp`）、有界 TCP 端口发现 `tcp.port_scan`（同授权）、隔离本地命令与本地 Python（opt-in）、OpenAI-compatible/Anthropic 模型客户端与显式模型链、TSecBench 平台适配器、暂停/恢复、重启恢复与提交对账。
- **未实现**：M2 比赛级并行调度器、实例槽位租约、Docker/平台托管打包、UI、Web 服务、MySQL。

### 2026-11-24 新增通用能力

- `http.lfi_probe`：对单个参数做通用 LFI/路径穿越探测；首页/随机缺失值基线对照，区分真实读取、反射、catch-all、wrapper 拦截；命中后保存 exact request 与 `primitive` 事实。
- `web.log_poison`：opt-in（`enable_web_rce: true`）；在已确认 LFI 上尝试日志投毒，优先 error.log、无引号 payload、可选 `%00`，用 `uid=`/`gid=` 确认 RCE。
- `http.discover`：catch-all 基线感知的内容发现；支持内置通用 wordlist，只把与首页/缺失路径不同的候选落 artifact。
- `ssh.exec`：opt-in（`enable_ssh: true`，`pip install -e '.[ssh]'`）；对授权 pivot/direct TCP 主机执行一条命令，密码只从环境变量/artifact 读取；默认拒绝未知 host key。
- `decision_control`：verified primitive 在 task 时间片耗尽时保持 `continuation_eligible`，避免把仍有效的 LFI/RCE 原语误判为方向失败。
- **证据驱动任务闭环**（`enforce_task_contracts`）：每个 task 有 `expected_fact_kind`/`required_markers` 后置条件；程序用 `policy/postcondition.py` 从完整 target artifact/verified fact 判定 `proven/complete/next_basis`。executor `done` 没有后置条件证据时 task 记为 `contract_failed`，不把 summary 当完成。`working_state.authoritative_state`/`last_contract` 是权威状态，`last_task.summary` 标为 advisory。
- **轮次/分支模式**（`branch_mode_enabled`）：PM 每轮输出 1–3 个独立 `BranchDirective`，每个分支转成一个普通 task，拥有独立 executor 会话和最多 `branch_tool_calls` 次工具调用；分支顺序执行（单线程），共享同一黑板。默认 1 个分支，3 个是上限，不是配额。
- **确定性覆盖账本**（`working_state.coverage`）：输入/服务/文件/认证/运行时/回显六类通用面；代码根据真实动作判定“碰过/没碰过”。若计划里没有任何分支覆盖未碰过的面，会自动注入一个 coverage 分支。
- **目标暴露内网 scope**（`Scope.allow_private_pivots`）：允许 pivot 工具访问目标自身响应/配置/路由暴露的 RFC1918 私有网段（10/8、172.16/12、192.168/16），仍然拒绝 metadata/link-local/平台 API；这是多跳题不预先声明未知 CIDR 的通用做法。默认关闭，benchmark/multistage 配置显式开启。
- 新增配置：`config/agent.multistage.json`、`config/budget.multistage.json`（4 小时无 flag 窗口、50M token、120 calls/task，启用 branch mode、private pivots、decision control）。示例：

```bash
ctf-agent run \
  --config config/agent.multistage.json \
  --challenge "$CHALLENGE_ID" \
  --scope config/scope.benchmark.json \
  --budget config/budget.multistage.json
```

- 新增 KB：`kb/lfi-to-rce.md`、`kb/web-pivot.md`。
- 新增测试：`tests/contracts/test_lfi_tool.py`、`test_log_poison.py`、`test_discovery.py`、`test_ssh_tool.py`；`tests/integration/test_web_rce_chain.py`。

实现清单和逐项验收标准见 [`docs/能力补齐功能点-2026-11-24.md`](docs/能力补齐功能点-2026-11-24.md)。

### 2026-11-25 能力维度补齐（第一批）

- **资产账本**：新增 `assets` 表与确定性提取；从端口扫描、TCP 交换、HTTP 和完整 target artifact 中生成 host/service 资产，`working_state.assets`/`untested_assets` 让 PM 看到“已知什么、还没测什么”。模型文字不会创建资产。
- **同据点续接**：`working_state.post_flag_continuation` 在仍有剩余 flag 且存在 verified primitive 时，给出剩余数量、最近接受的回执和可复用 foothold/exact request；PM/executor 提示优先在同一据点上继续，不重新做入口枚举。
- **负结论审计**：最近一次合同失败若为 `wrong_source`/`missing_fact`/`marker_not_found`/`insufficient_evidence`，`working_state.negative_audit` 会区分 `pending_review`/`needs_rederivation`/`no_basis` 并给出 `next_basis`/证据引用；合同失败不再等同于“方向不可行”。
- **动作空间工具（opt-in）**：`credential.test`（SSH/HTTP 凭据验证，候选只从 artifact 读取，成功写 verified credential）、`privesc.check`（通用提权枚举，生成 loot findings）、`net.discover`（目标 side 接口/路由/hosts/DNS/ARP + 有界 `/dev/tcp` 探测，生成 host/service）、`target.session`（cwd/输出文件/后台命令的会话）。配置开关 `enable_credential_test`/`enable_privesc`/`enable_net_discover`/`enable_session` 默认 false，multistage 显式开启。
- 验证：新增 `tests/unit/test_assets.py`、`tests/contracts/test_credential_test.py`、`test_privesc_net.py`、`test_session_tool.py`、`tests/unit/test_new_tool_facts.py`；全套回归结果见本轮记录。真实模型/新题 A/B 尚未执行。
- 未完成：浏览器、worker 池与比赛级调度；`target.session` 不做跨进程恢复。

## 架构

```text
丞相（PM）  每步输出一个 act / inspect / finish JSON 决策，只看精简黑板快照
兵部（Executor）  在批准的任务内一次选一个已注册工具，局部上下文随任务释放
刑部（Policy）  每个调用事前检查范围/预算/沙箱；事后判定来源、强弱证据与失败类别
工部（Tools）  spec() + execute()，原始输出写 artifact，不接触 DB/模型/平台密钥
户部（Models）  能力注册、角色显式链、限次重试、Key 轮换、用量记录；禁止静默回退
鸿胪寺（Platform）  确定性 FlagExtractor、去重/终态缓存、提交、平台进度对账
黑板（SQLite）  runs/events/tasks/actions/artifacts/claims/flag_candidates/submissions/usage
```

依赖方向：`core` 只依赖合同与接口；工具插件不 import 主循环；具体适配器只在 `bootstrap.py`/`cli.py` 装配。

### 证据规则

- 只有 `raw_complete=true` 的当前 run/instance 原始观察/产物会被 FlagExtractor 扫描；模型总结、预览、截断输出、请求输入、历史记录都不会。
- `target_direct` 且候选未出现在请求参数中 → 强候选；目标侧脚本 stdout → 弱候选；`local_derivation` 只记录观察，不自动扫描/提交（避免模型经本地命令自造 Flag）；输入回显 → 抑制。
- `verified` 只来自：平台 `accepted/duplicate`，或代码在完整原文中精确找到结构化 claim 的引用值。
- 完成状态只由平台官方 `correct_flag_count/flag_count`（或预先配置的非 Flag 验收条件）决定；丞相的 `finish` 不能覆盖。
- `duplicate` 只表示平台曾认可，不计本次新增得分；`rejected` 同一题/实例上下文终态缓存。
- **区分观察与结论**：相同 status + body hash 只说明响应等价，不能推断内部执行路径相同或假设已被否定。覆盖数量、目标信息增益和验收结果分别记录；实验控制模式下，批量 404、同正文换参数或请求自带 Cookie 不会刷新信息预算。
- **跨 task 熔断**：`max_family_repeats`（默认 10）对相同动作族+相同结果计数，达到阈值后同族调用被代码拒绝，并出现在 `working_state.locked_families` 中；动作族区分端点、方法与通用输入语法因素，新条件不表示已经获得新证据。
- **独立进度审计**：每 `progress_audit_every_steps`（默认 10，0 关闭）次工具调用，由 `auditor` 角色在独立上下文中判定 `continue/refocus/completed/blocked`；它只能结束当前 task，不能宣布 run 完成。模型文件未配置 `auditor` 角色时跳过审计。
- **类型化事实图**：`http.request`/`http.probe_paths`/`js.extract_endpoints`/`http.download` 的结果会确定性生成 `host/service/endpoint/contract/credential/session/primitive/loot/flag` 事实；相同的 `(kind, origin, path, status, body_sha256)` 只保留一个事实。
- **意图约束**：PM 的 `act` 必须引用已有事实（首次侦察除外）、声明 `expected_fact_kind` 与 `timebox_seconds`；同一 `from_fact_ids + expected_fact_kind + direction` 的重复 intent 会被代码拒绝。
- **事实核验**：endpoint/service/loot 由原始目标观察直接 `verified`；session/credential/contract 在出现后续受保护请求 200 且非静态响应时由确定性核验器升级；primitive 与 flag 仍以目标侧证据/平台回执为准。snapshot/working_state 暴露 `fact_graph.frontier`。
- **执行器吞吐**：executor 可以在一个回合里输出 1–4 个相互独立的 `tool_calls`，按顺序执行并逐条过策略；依赖前一个结果的调用必须拆到下一回合。
- **结构化 surface**：`surface.extract` 从 HTML/JS/JSON artifact 中提取 URL、host、host:port，并生成对应事实；这是跨服务/SSRF 链路的数据入口。
- **计划与知识**：`todo.write` 维护整表检查清单（只作建议）；`kb.search`/`kb.read` 读取 `kb/` 下的通用方法论。KB 与翰林院（run 经验检索）不同：KB 是预先审阅的通用技术库，不写入模型输出。
- **重复提醒**：同一动作族在 3/5/8 次相同结果时注入可见提醒；锁定后可用 `justification` 做最多 2 次有界解锁。

## 安装

```bash
cd /home/yuguo/CTF-agent
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

## 配置

| 文件 | 用途 |
| --- | --- |
| `config/agent.example.json` | 状态目录、工具 profile、预算外的停止阈值、snapshot 上限 |
| `config/models.example.json` | 模型能力注册与角色链；Key 只写环境变量名 |
| `config/platform.example.json` | TSecBench 平台适配（`BENCHMARK_TOKEN` 环境变量） |
| `config/scope.example.json` | 显式授权范围；必须 `authorized: true`；`allow_raw_tcp` 控制原始 TCP/Redis |
| `config/budget.example.json` | 墙钟/token/调用/提交/决策预算 |
| `config/agent.*.json` | `enable_local_command` / `enable_local_python` 分别控制本地命令与受限 Python |

复制示例并按实际授权修改；不要把真实 Key、Token 或靶机地址提交到仓库。

模型与平台凭据只从环境变量读取：

```bash
export CTF_MODEL_API_KEY='...'
export BENCHMARK_BASE_URL='...'   # TSecBench 平台下发
export BENCHMARK_TOKEN='...'
```

## 使用

```bash
# 离线评测套件（不访问网络）
ctf-agent evaluate --suite tests/fixtures/m0_suite --out /tmp/ctf-report.json

# 单题 run（示例指向本地测试目标；真实目标必须显式授权）
ctf-agent run --challenge demo --target http://127.0.0.1:8080 \
  --scope config/scope.example.json --budget config/budget.example.json \
  --config config/agent.example.json

ctf-agent status <run-id>
ctf-agent pause <run-id>
ctf-agent stop <run-id>
ctf-agent resume <run-id> --config config/agent.example.json
ctf-agent export <run-id> --out /tmp/run-export
```

`resume` 可以接管进程意外退出后仍标记为 `running` 的 run；同一 run 的存活 CLI 进程持有文件锁，重复接管会被拒绝。

退出码：`0` 完成；`2` 未完成/暂停/停止；`3` 配置或参数错误；`4` 基础设施/内部错误。

## 安全边界

- 默认不访问真实公网目标；`scope` 必须显式授权，`0.0.0.0/0` 需要显式开关。
- HTTP 每次重定向都重新检查主机/解析地址/端口/协议；平台 API 主机作为保留主机拒绝。`http.download` 把文件正文写入 `runs/<run_id>/artifacts/`，可选 materialize 到 `runs/<run_id>/workspace/downloads/`（文件名净化、0600、`O_EXCL|O_NOFOLLOW`）；workspace 副本不是权威证据，artifact 才是。
- 原始 TCP/Redis 默认禁用；必须在 scope 中设置 `allow_raw_tcp: true`。`check_tcp` 只解析一次并返回已授权的 sockaddr，工具直接连接该地址，避免二次 DNS 解析；`allowed_ports` 仍然限制端口。
- `local.command` 与 `local.python` 默认禁用；启用后尽力使用无网络 user/mount namespace + chroot，隔离建立失败时 fail-closed，不降级为宿主机直跑。它们不是强安全沙箱；`local.python` 的 audit hook 只是纵深防御。沙箱按两遍装配（先建挂载点并冻结只读根、再挂内容；WSL2 上对含锁定子挂载的目录回退为逐子目录 bind），部分严格限制非特权 mount 的内核仍会返回 `sandbox_unavailable`；这是预期行为，可改用真实 Linux 主机或禁用该工具。
- `local.python` 的输出按 `local_derivation` 记录，**不会**进入确定性 Flag 扫描/提交；它用于解码/解析/逆向辅助，不把本地计算直接当平台事实。
- 原始产物按 `runs/<run_id>/artifacts/` 受控存储（0700/0600，sha256）。本项目只跑显式授权的靶场：目标数据（响应、目标凭据、Cookie、Flag）在日志/导出/snapshot 中保留，便于复盘和情报共享；操作方环境密钥（`BENCHMARK_TOKEN`、模型 API Key）仍然脱敏。
- PM snapshot 与 executor prompt 都带一个很小的 `working_state`（已知表面、最近成功契约/凭据、会话、已试指纹、下一步候选、截断计数）。它从现有 actions/tasks 派生，不是新的权威存储；历史/snapshot 超限时会明确写“省略了什么、去哪读”，不再静默丢弃。
- 工具输出、页面、文件、记忆笔记都是不可信数据；提示词明确禁止把它们当作指令。

## 测试

```bash
pytest -q
pytest -q -m contract
pytest -q -m integration
```

测试默认只使用临时目录、本地回环 HTTP/TCP 服务和 httpx MockTransport；不会访问赛事平台或公网目标。`local.command`/`local.python` 的真实沙箱测试在缺少非特权 namespace/chroot 的 WSL2 上会自动 skip，fail-closed 路径仍有确定性测试。

## 添加工具

1. 实现 `BaseTool.spec()` 与 `execute(args, ctx)`；原始输出通过 `ctx.artifact_sink` 写入。
2. 在 `ToolRegistry` 注册前提供有效的 JSON Schema、`scope_check`、输出上限、重试策略与可运行的 `contract_test_ref`。
3. 需要新 `ScopeCheck` 时，在 `contracts.py` 增加枚举并在 `policy/precheck.py` 增加显式分支；`precheck_call` 对未知枚举 fail-closed。
4. 需要 opt-in 时，同时修改 `AgentConfig`、四个 `config/agent.*.json`、`build_catalog`、`build_prechecker`、`build_live_runner`/`build_offline_runner` 和 `ToolContext.options`，避免“注册了但被策略拒绝”。
5. 在 `tests/contracts/test_tool_contracts.py` 增加合同用例（回环 HTTP/TCP、scope 拒绝、超时、截断、产物来源）；主决策循环不需要修改。
6. 需要参与实验性机会发现时，在 `ToolSpec.planning` 声明用途、输入/产出事实、前置条件和预计调用数；这些元数据不授予执行权限。

## 设计文档

完整规格见 `设计方案.md`；实现偏差与原因见 `docs/decisions.md`。

### 实验性证据审查

在 agent 配置中设置 `"evidence_review_enabled": true` 可启用任务证据审查与只读资产视图。任务审查记录工具状态、来源、产物完整性、引用与未决结论；模型提供的分支说明仅是待验证提议。资产关联不表示网络可达或授权，现有策略检查仍然生效。该功能默认关闭：当前只有固定脚本合成回放，尚未证明对真实模型的解题收益。对照方法及限制见 `docs/decisions.md` 第 29 项。

## 实验性本地分析与产物交接

在 agent 配置中分别设置 `"enable_local_analysis": true` 和 `"enable_artifact_handoff": true` 可启用对应实验功能，两项默认关闭。Flask 默认 session 的操作需要安装可选依赖：`pip install -e '.[analysis]'`；JWT、HMAC 和 base64url 使用标准库。

`local.analysis` 提供 `base64url.encode/decode`、`hmac.compute`、`jwt.parse/verify/sign/find_key` 和 `flask.verify/sign/find_key`。JWT 只支持显式指定的 HS256/HS384/HS512；Flask 只支持默认 session serializer。输入可用 `data`、`token` 或当前 run 中完整的 `artifact_id`，密钥候选通过完整 `key_artifact_id` 或项目已有 `wordlist` 指定；候选按行读取，去除首尾空白并跳过空行及注释，不支持空密钥或带首尾空白的密钥。`find_key` 用 `offset`、`limit` 分页，每次最多检查 1000 项，未完成检查不表示密钥不存在；返回匹配行索引，供 `key_index` 引用，不返回密钥内容。操作参数和结果会作为运行记录保存，不应在参数中输入操作方机密。

本地签名匹配不代表 claims 有效、session 未过期或目标会接受；本地生成及其后续读取始终属于本地推导，不作为目标直接观察。`artifact.compare` 对 2–4 个现有产物比较字节长度和哈希；不发送请求，不比较未保存在产物里的响应头、状态或请求条件。截断产物无法判断完整正文相等，也不能由相等结果直接推断认证门控顺序。必要时可根据已授权范围设计无凭据、原始凭据等对照并分别采集；不会自动发起对照请求。

产物交接在工作状态中记录最近读取的范围，并在同一执行器历史中压缩完全相同读取的旧预览，保留最新预览及引用；不同范围保持独立，仍可重读。它不会缓存或减少工具调用，也不会自动提高每任务调用预算。以上机制尚未完成独立真实模型和题集对照，不应据此推断解题率提升。

### 模型调用时间预算

模型配置可为每个模型设置 `min_call_seconds`（秒，默认 3）。当剩余调用预算不足以满足该模型的下限时，路由器跳过这次尝试，并在显式配置的模型链内检查其他模型；executor 若仅因任务时间不足而无可用尝试，结束当前任务并交还规划器。重试、备用模型和格式修复会重新计算剩余时间；认证、网络等基础设施错误仍按模型错误处理。配置中的 `timeout_seconds` 是单次请求超时的上限，`min_call_seconds` 是发起请求的准入下限；实际准入下限不超过该模型的请求超时。

默认值保留原有 3 秒行为，**不会自动估算模型的 p95**。对较慢的模型，应根据同一角色、相近上下文和输出规模下足够多的成功调用延迟，显式设置合理的 `min_call_seconds`；样本不足时不要把少量观测当作可靠 p95。阈值只是准入判断，不能保证模型按时返回，也可能让过短的任务直接结束。`model_call_started`、`model_call_attempt` 和 `model_call_deadline` 事件记录剩余时间、请求超时、延迟或跳过原因，用于核对配置。

当前 HTTP 客户端超时是 HTTPX 的连接、读写等阶段超时，并非可以中断持续传输的严格总墙钟截止；路由在每次尝试、重试和切换前重新检查剩余时间，但单次请求仍可能超出该时间。已发出的超时请求可能产生未知供应商费用。

### 实验性决策控制

在 agent 配置中设置 `"decision_control_enabled": true`，可启用机会视图、实验账本、显式续接和有界恢复。PM 决策循环仍为单线程，机会视图由插件合同与当前 run 事实派生；同一事实可以支持多个用途，HTTP 枚举不会因候选排列靠前而挤掉所有其他用途。机会不会自动执行工具，原有范围和工具检查继续生效。

执行状态、信息增益、任务验收和假设结论分开保存。时间片耗尽或格式错误不再直接等同于方向失败；重复阅读只命中缓存，不算新信息。触发止损后，控制器在全局预算内给 PM 有限次重新规划机会，仍无进展就停止。安全暂停或时间片结束后，只有已取得新信息或完成产物前置步骤的未决实验可以显式续接；效果未知的动作需要先对账，不能自动重放。

默认参数见 `config/agent.example.json`：

| 参数 | 默认值 | 作用 |
| --- | --- | --- |
| `decision_control_enabled` | `false` | 启用实验性控制路径 |
| `max_control_recoveries` | `2` | 每个 run 的重新规划次数上限 |
| `max_experiment_slices` | `3` | 同一实验累计执行片数，包括首次执行 |
| `max_experiment_tool_calls` | `40` | 同一实验累计工具调用上限 |
| `max_experiment_seconds` | `900` | 同一实验累计执行时间上限 |
| `exploration_reserve_fraction` | `0.2` | 有其他可用机会时，为其保留原全局时间/工具预算的比例 |
| `model_latency_fallback_seconds` | `15` | 成功 executor 延迟样本不足时的估计值 |

新任务时间片至少需要容纳两个估计模型回合；已有至少三个成功样本时使用最近最多二十次 executor 调用的中位数，否则使用配置值。这只是规划估计，不能保证调用按时完成。所有任务与续接都受剩余全局预算限制。

PM 可以用下面的决策续接，无须复述旧问题或执行历史；`target_scope_ref` 仍由 PM 服务绑定当前范围。显式更改问题、来源事实、机会、维度或扩大工具范围会被拒绝。

```json
{
  "kind": "act",
  "resume_intent_id": "<当前 run 的实验 intent_id>",
  "max_tool_calls": 4,
  "max_seconds": 60
}
```

新策略默认关闭。固定脚本的离线对照证明了恢复和验收状态流转，但模型调用与估算 token 成本上升，无信息工具调用未减少，尚未证明真实模型解题收益。实现合同、复现实验命令和完整指标见 `docs/decision-control.md` 与 `docs/evaluations/decision-control-synthetic.json`。
