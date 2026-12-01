# 实现决策记录

## 2026-11-16：官方进展续时与提前实现翰林院

- 维度：预算与建议约束属于 AI/harness；经验合同、来源、生命周期和检索属于项目架构／解题方法。
- 设计偏离：原设计将经验沉淀放在 M3。按用户要求提前实现可选代码服务，不等待 M2 调度器，不新增常驻模型 Agent。续时仍须显式配置；按用户对六 flag 长题的要求，滑动窗口配置取消原定两小时总上限，只保留连续 30 分钟无新增官方 flag 超时。相对原设计“不默认无限延长”的约束，此配置允许有官方进展时持续续期，token／调用及可选比赛截止时间仍独立限制。
- 续时：整题总时长为可选项，无新增 flag 窗口、绝对比赛截止时间独立计算。回执与续时在同一事务中提交，对账使用相同高水位逻辑。重复、迟到和恢复不重复赠送时间，不重置 token／调用消耗。外层看门狗在无总时长配置时不设置固定进程超时。经验试用及续跑预留以总时长或无总上限时的单个窗口作为有限参考，累计账本不随续期清零。
- 翰林院：模型提案和保守代码提炼只生成隔离候选。来源复核、通用内容检查与操作者审核后才可召回。来源已验证不代表方法对新目标一定适用。
- 路线自由：撤销“必须先复现旧 primitive”的提示。建议可拒绝、适配或忽略；采纳时预留方法级及全局比例预算，未知结果保守计费。耗尽只抑制建议，不封禁方向。
- 顺带修正：部分工具缺少专用信息增量信号，官方新增 flag 可能被算成方向停滞。现在以真实新增 accepted 回执重置对应计数，并把已验旗事实加入任务产物。
- 验证：新增合同、虚拟时钟、崩溃恢复、完整离线运行、错误经验转向测试；六 flag 离线回放每 25 分钟验收一个，在累计 150 分钟完成，未完成的长题在此后 30 分钟无进展时结束。独立 seed 四组报告见 `docs/evaluations/hanlin-progress-synthetic.json`，报告官方结果、时间、token／调用、重复响应及失败分布。
- 收益与限制：合成回放验证长链续时和方法复用／拒绝的控制机制收益，不能证明真实模型解出率提升。新能力保留独立开关，既有比赛配置不自动启用；真实模型独立题集对照仍是进入默认路径的前提。细节见 `docs/progress-and-memory.md`。

1. **同步单线程实现**

   - 原因：M0/M1 明确是单 run 单任务；同步 HTTP/子进程/模型调用更容易保证“短 SQLite 事务、不在事务中做网络 I/O”，也便于复现测试。
   - 收益：暂停/恢复和崩溃恢复路径简单；测试无需事件循环。M2 若需要独立 run 并发，可为每个 run 使用独立线程和 SQLite 连接。
2. **文本 JSON 协议，不使用 provider 原生工具调用**

   - 原因：避免第二套工具调用配对/恢复逻辑；不同供应商的 JSON mode 与工具协议差异大。
   - 收益：模型层只依赖 chat/messages 接口；PM/executor 统一做“解析 + schema 校验 + 最多一次修复”。
3. **`Evidence` 与 `Claim` 合并为 `Claim`**

   - 原因：两者字段高度重合，分开会产生两个“最终事实”存储，违反设计的单一权威状态原则。
   - 收益：每条 claim 自带来源、强度、证据引用和验证依据；snapshot 只做一个投影。
4. **平台不提供 instance_id 时派生**

   - 原因：TSecBench `start` 只返回 `unique_code` 和 `container_addr`。
   - 实现：`sha256(challenge_id + sorted(container_addr) + start_timestamp)` 截断为 `inst-...`，并把地址写入 progress；恢复时地址变化视为实例变化，拒绝目标事实 carryover。
5. **`local.command` 是尽力隔离，不是强沙箱**

   - 原因：无容器/专用沙箱运行时的前提下无法承诺强隔离；设计只要求隔离环境中的数据处理。
   - 实现：默认禁用；优先 user+mount+pid+net namespace + 最小 chroot；隔离探测或建立失败返回 `sandbox_unavailable`，不降级为宿主机直跑。运行环境仍应把本机视为受控分析机。
   - 已知环境限制：部分 WSL2 内核允许 tmpfs 但拒绝非特权 bind mount，导致 chroot 根构建失败；工具按设计 fail-closed，合同测试自动 skip。真实 Linux 主机或具备可用命名空间/绑定挂载的环境可正常使用。
6. **提交未知结果默认不自动重发**

   - 原因：网络超时/5xx 无法判断平台是否已收到；盲目重发可能触发平台侧影响或重复预算消耗。
   - 实现：发送前持久化 pending，发送前写 `attempted_at`；恢复/未知时先查官方进度。若进度上升，记录 `progress_reconciled` 和官方增量，但不把候选伪造成 `accepted`。平台适配器声明 `submit_idempotent`，为未来受控重试预留字段，但 M1 默认不自动重试。
7. **单 SQLite 存储**

   - 原因：M0/M1 不需要分布式状态；SQLite WAL + 单写者足够。
   - 收益：事件、动作、claim、提交、用量可在一个短事务内一致落盘；测试可直接打开 DB 验证恢复。
8. **非 Flag 题的完成条件**

   - 实现：`success_criteria` 支持 `required_claim_types` / `required_claim_patterns` / `require_verified`。未配置时模型 `finish` 只会把 run 置为 `stopped`，不会伪造成 `completed`。
9. **`local_derivation` 不进入确定性 Flag 扫描**

   - 原因：本地命令由模型提供 argv/stdin，输出可能只是模型自造文本；把它当作可提交候选会绕过“模型文本不能单独证明目标事实”的红线。
   - 实现：本地命令输出仍记录为 `local_derivation` 观察/弱证据，但 FlagExtractor 只扫描 `target_direct`、`target_script`、`artifact` 来源；需要本地推导的题应先回到目标侧复核或由目标侧脚本产出。
10. **DNS rebinding 的残余风险**

- 实现：`ScopeChecker` 在请求前解析主机并检查全部解析地址；平台端点的解析地址也会被预留，别名/IPv4-mapped IPv6 同样命中。`Host` 头若指向预留平台端点会被拒绝。
- 残余风险：httpx 在连接时会再次解析 DNS，恶意 DNS 服务器仍可能在检查与连接之间切换地址（TOCTOU）。对高对抗环境，下一步应固定已校验 IP 并保留 Host/SNI；M1 的范围检查是必要但不充分的控制。

11. **没有实现 M2**

- 原因：设计明确要求先通过 M0/M1 合同与受控端到端，再用盲测决定是否增加比赛调度器。当前 `scheduler/` 不在本次交付中，避免提前引入槽位租约和并行复杂度。

12. **`http.download` 归档文件正文而不是完整 HTTP 报文**

- 原因：下载的目标是文件/压缩包/二进制，模型和后续本地工具需要正文；状态行/响应头作为 metadata 保存即可。
- 实现：默认 16 MiB、硬上限 64 MiB；流式写入 workspace 临时文件后再按 64 KiB 块写入 artifact store，避免大响应常驻内存；`Accept-Encoding: identity` + `iter_raw()` 保存线上表示。截断时 `raw_complete=false`，不进入 Flag 扫描。
- materialize 只写 `runs/<run_id>/workspace/downloads/`，文件名净化并验证仍在 workspace 内；artifact 始终是权威来源，workspace 副本不被恢复流程扫描。

13. **原始 TCP 是独立授权，不是 HTTP scope 的隐含扩展**

- 原因：A 组 scope 只声明授权 Web 目标；如果 raw TCP 复用 `allowed_schemes`，一个仅授权 HTTP 的范围会静默允许 telnet/Redis。
- 实现：`Scope.allow_raw_tcp` 默认 false；`ScopeChecker.check_tcp` 只解析一次并返回已检查的 `(family, sockaddr)`，`tcp.exchange`/`redis.command` 直接连接该地址，避免二次 DNS 解析；`allowed_ports` 仍然限制端口。
- `tcp.exchange` 的读取以 EOF/分隔符/空闲超时/字节上限结束；空闲超时但有数据时视为一次完整的有界交换（`read_timed_out=true`），字节上限截断才是 `raw_complete=false`。
- `redis.command` 只做 RESP2 的常见类型解析；解析失败仍归档原始回复并返回 `parse_error`，不把解析失败当成“无响应”。

14. **`local.python` 是分析工具，不参与提旗**

- 原因：用户明确选择保持 `local_derivation` 不扫描/不自动提交的红线，避免模型自造文本进入提交链路。F 组本地算出的 flag 仍需目标侧复核或后续单独的证据策略调整。
- 实现：opt-in（`enable_local_python`）、高风险管理工具；复用 `local.command` 的 namespace/chroot 沙箱，`python3 -I -S -B`，前置 audit hook 阻断 socket/subprocess/os.exec/fork/ctypes 事件。沙箱不可用则 fail-closed。
- audit hook 只是纵深防御；namespace/chroot 才是边界。若同时启用 `local.command` 且允许 `python3`，模型可以绕过 audit hook 执行等价 Python。

15. **Cookie jar 的 last-known-good 是窄启发式**

- 原因：a-01 出现登录跳转携带的 flash session 覆盖已认证会话；仅匹配字面 `/login` 不够。
- 实现：2xx 非登录页面建立 last-good 快照；登录样式的 3xx（`login/signin/sign-in/sso/auth`）和 401/403 不覆盖已有会话，必要时回滚 last-good；`session_restored` 写入 HTTP metadata。
- 这是启发式而不是认证证明：模型仍须用受保护页面 200 且无登录表单来复核会话。

16. **浏览器、SSH/pivot、状态化 TCP 会话暂不实现**

- 原因：浏览器需要 Playwright/Chromium 重依赖；SSH/pivot 需要 SSH 客户端或目标侧植入物、多跳授权和长会话状态，当前 scope 模型无法安全表达后跳地址；状态化 TCP 会话需要连接注册表、清理和并发状态。
- 现状：A/C 组证据显示静态 HTML/JS 提取 + `http.download` + `tcp.exchange` 已覆盖主要入口；等盲测明确这些是唯一阻塞点再加。

17. **`http.request.multipart` 增加 `content_base64`**

- 原因：上传/转换题需要内联二进制或小文件，不应让模型手写 boundary 或先额外创建 artifact。
- 实现：每个 part 只能是 `value`/`artifact_id`/`content_base64` 之一；base64 严格解码、单 part 上限 8 MiB；解码后的内容参与 `request_echo_values` 回显抑制。

18. **进展按原始观察判定，不按模型措辞判定**

- 原因：a-07/a-09 复跑中，模型对同一个静态页写出了 181 条不同措辞的 claim，`no_progress` 始终为 0；同时同一请求跨 task 重复 34 次未被拦截。继续用 `claim.text` 作为证据签名等于奖励“换说法”。
- 实现：`ctf_agent/progress.py` 统一定义观察指纹：`(tool, method, endpoint, status, body_sha256)`；同一端点的相同响应只算一次进展。claim 只有在包含精确 `quoted_value` 时才补充证据，纯总结文本不再计入。
- 收益：重复静态页/固定错误体不再重置无进展计数；模型自述与目标事实分离得更彻底。

19. **静态兜底按请求形状分组，熔断跨 task 生效**

- 原因：原 `static_fallbacks` 只在“不同 URL”命中同一 body hash 时触发；实际最常见的是同一 URL 的 `?action=a/b/c`。原 `max_repeated_action` 的计数器属于每个 task，新 task 清零，跨 task 无法拦截。
- 实现：静态兜底按 `(method, status, body_sha256)` 分组，统计不同请求形状（参数值也计入）；`max_family_repeats`（默认 10）按 `tool+method+endpoint` 统计相同结果指纹，达到阈值后拒绝同族调用并在 `working_state.locked_families` 中暴露。换端点/方法会自然进入新族。
- 收益：同一端点换参数打同一页面的行为在第一次达到阈值后即被代码拒绝，不再依赖 PM 自觉。

20. **独立进度审计（每 N 次工具调用）**

- 原因：确定性计数器仍可能被“换端点但同样无信息”绕过；旧项目的 branch audit 每 10 步由独立上下文判定 `continue/refocus/completed/blocked`，这是它能在一轮失败后转向的关键。
- 实现：`progress_audit_every_steps`（默认 10，0 关闭）触发一次独立模型调用，角色为 `auditor`（未配置该角色的模型文件会跳过，不静默改用其他角色），输入任务目标、最近工具结果（含 body hash）和 `working_state`；只允许结束当前 task，不能宣布 run 完成。审计失败非致命。
- 收益：把“是否在原地打转”的判断从执行器上下文里拿出来，避免执行器为自己的重复行为辩护。

21. **类型化事实图与意图边（Sapper 式参与图）**

- 原因：a-07/a-09 复跑显示，自由 task + claim 文本让模型可以用换措辞制造“进展”；系统只有在事后才能判断重复。Sapper 的做法是把已确认观察变成不可变 typed facts，把动作变成从事实出发、以新事实为终点的 intent。
- 实现：`facts` 表（kind/title/description/data/evidence_refs/status/hash）；`intents` 表（from_fact_ids/expected_fact_kind/timebox/status/produced_fact_id）；工具结果由 `ctf_agent/facts.py` 确定性生成事实，相同 `(kind, origin, path, status, body_sha256)` 只保留一个。
- 收益：frontier 只从已验证事实和未完成 intent 计算；没有新事实的 task 不再被当成进展；凭据/会话/端点可以跨 task 复用，而不是埋在对话历史里。

22. **PM 的 act 必须被事实约束**

- 实现：`TaskDecision` 增加 `from_fact_ids`、`expected_fact_kind`、`timebox_seconds`、`doc`；runner 在创建 task 前校验事实 id 存在、属于当前 run、且同一 `from_fact_ids + expected_fact_kind + direction` 的 open/running/done intent 不存在重复；失败则记 `intent_rejected` 并计入连续拒绝。
- 收益：模型不能凭空开新方向，也不能用改措辞重试；intent 的产出类型是可检查的合同。

23. **事实核验与 timebox**

- 实现：`ctf_agent/verify.py` 对 session/credential/contract 做确定性升级：session 需要后续带同一 cookie、不同路径、200 且非静态 body 的请求；credential 需要同 origin 的已验证 session；contract 需要非静态 2xx。intent 超过 `timebox_seconds` 且未产出期望类型事实时标记 `expired`。
- 边界：primitive 无法确定性核验，保持 `unverified` 并留在 frontier；flag 仍只由平台回执升级为 verified。模型声明的事实必须有当前 run 的 artifact/action 证据，否则丢弃。

24. **一轮多动作（batch tool calls）**

- 原因：25 分钟墙钟里模型延迟占绝大部分，一次模型调用只做一个动作限制了单位时间的有效探测数。
- 实现：executor 接受 `{"kind":"tool_calls","calls":[...]}`，每回合最多 4 个相互独立的调用，按顺序执行、逐条过 policy 和预算；依赖前一结果的调用必须拆到下一回合。审计按实际执行的调用数触发。
- 边界：没有并发执行；SQLite 单写者、工具副作用和审计顺序保持确定性。写操作仍然逐条过 precheck。

25. **`surface.extract` 与 service/host 事实**

- 原因：a-14/a-03 这类题已经枚举出服务清单/内部 host，但信息留在正文里，frontier 无法跨类型推进。
- 实现：从 HTML/JS/JSON artifact 确定性提取 URL、host、host:port；ingest 生成 endpoint/host/service 事实；frontier 增加 host→service、service→endpoint 的跨类型建议。404/405/410 endpoint 只作为负向事实，不进入 frontier。

26. **todo 是建议状态，不是完成依据**

- 实现：`todo.write` 整表替换最多 20 项，写入 artifact；working_state 读取最新清单。它不约束循环、不参与完成判定。
- 原因：长任务需要可见的步骤状态，但不能让模型用自填清单替代事实或平台回执。

27. **KB 与翰林院分开**

- 原因：Sapper 的 KB 是可写的跨任务方法论库；翰林院是当前 run 的只读经验检索，二者信任级别不同。
- 实现：`kb.search`/`kb.read` 只读项目内 `kb/` 下预先审阅的通用条目；不在运行时把模型输出写回 KB，避免污染证据链。KB 内容禁止具体端点、key、flag 或题目答案。

28. **有界解锁和重复提醒**

- 实现：同族 3/5/8 次相同结果时在 executor history 注入提醒；达到 `max_family_repeats` 后硬拒绝，但 tool_call 可带 `justification`，同族最多 2 次解锁并写 `family_unlock` 事件。
- 原因：硬拒绝能止损，但正常爆破/盲测也需要一条有审计的例外通道。

29. **实验性证据审查和资产视图**

- 维度：AI/harness 约束与项目架构。新增 `evidence_review_enabled`，默认关闭；启用后按任务生成持久化审查事件，核对动作产物的 run/instance/动作归属、文件哈希和完整性，保留结果状态、失败分类和原始引用。执行器可提供分支说明，但这些文本只标为模型提议，引用限于当前任务动作或产物；无证据或超时不会自动否定假设。
- 规划审查只检查引用是否存在、是否已推翻及是否在本次事实图快照可见；引用是否语义相关仍为未知。现有预算、策略、重复调用熔断与可选进度审计继续承担硬约束和止损；本实验不引入独立常驻监察模型，也不宣称能自动判定所有死循环。
- 资产视图从现有事实派生，保存位置仍是黑板；共源关联和主机名关联不表示可达、凭据有效或授权。凭据、会话、契约的现有 verified 规则中含启发式，视图明确提醒不能代替对具体主张的独立验证。视图按数量有界，不能替代完整资产检索或跨实例复用。
- 两项直接修复属于证据边界：模型事实不能通过其他 run 的动作 ID 引用外部产物；intent 成功时关联实际符合期望类型的事实，而不是任意第一个事实。定向合成测试覆盖跨 run 注入和首个产物类型不匹配。
- 泛化验证：`pytest -q -s tests/evaluation/test_evidence_review_comparison.py` 使用固定脚本模型、预算和范围，三组合成回放分别为未授权响应、工具错误和截断结果；两组各 3 次，官方解出率 0/3（回放不含可解 Flag，不能用于判断解题能力），调用均为 4 次模型 + 1 次工具/例，无重复动作；失败分布均为 3 次停止，实验组另生成 3 条审查记录。一次运行中基线估算 60,816 token，实验组 63,293 token；脚本模型用字符估算，并非真实供应商用量。固定脚本不会根据反馈改变行动，且场景与开发回放相近，因此不能证明规划质量或解出率收益；未进行真实模型和独立题集盲测。机制保持关闭，待具备可重复的泛化收益再考虑默认启用。

30. **实验性本地分析、响应比较和产物交接**

- 维度：工具不足。`local.analysis` 提供有界离线编码、HMAC、JWT 对称算法和 Flask 默认 session 签名能力；候选按引用和索引传递，每次有数量和时间上限。`artifact.compare` 只比较已有产物字节，不推测服务端行为或主动发送请求。结果是本地推导；`artifact.read` 保留本地推导来源，避免间接进入目标证据或恢复验旗扫描。
- 维度：AI/harness 约束。可选工作状态记录近期读取范围，同任务历史对完全相同读取保留最新预览、压缩旧预览。没有改变工具调用预算，也没有宣称跨任务缓存原文或禁止必要重读。预算是否应续期仍须结合真实进展和无进展调用评估。
- 泛化状态：独立合成材料测试了签名、错密钥、分页和取消、跨 run、篡改及重复读取来源；这些是能力和边界检查，不是解题率评测。一个固定的 10 次完全重复读取的合成历史，压缩前后工具调用均为 10、重复调用均为 9，历史序列化从 13201 降到 3652 字符，按项目字符估算从 3300 降到 913 token；完整预览从 10 份降到 1 份。此例不含模型决策或靶场，解出率、任务失败分布和实际模型成本不可测，不能据此声称真实收益或循环减少。
- 两个开关默认关闭。需要在未参与开发的题集或独立回放，固定模型、预算、范围和提示策略，比较官方解出率、真实 token/调用、无进展循环及失败分布，取得可重复收益后再考虑默认启用。

31. **模型调用的任务截止时间与失败分类**

- 维度：AI/harness 约束。模型链在各次请求、重试和显式切换前根据同一截止时间重新计算剩余时间；低于模型配置的 `min_call_seconds` 则跳过并记录。格式修复、批量工具与进度审计前重新计算任务剩余时间。调用尝试记录时间预算、实际超时、耗时和错误类型。
- 仅当有效模型因剩余时间不足无法尝试，或受预算收窄的请求超时后不足以继续，且没有其他基础设施失败时，归类为调用时间耗尽。executor 将其作为任务预算耗尽返回；全局规划器耗尽调用时间时归类为 run 预算耗尽。认证、网络、模型不可用及模型自身超时仍保留原有失败处理，不将混合故障一概降级。
- `min_call_seconds` 默认 3 秒以维持既有准入行为；例子中显式设置 10 秒只是配置演示，不是模型 p95。未自动从少量样本推断 p95，使用慢模型需按实际延迟配置更高下限。此阈值可能提前结束任务；HTTPX 的分阶段超时不是严格总请求期限，单次请求可能超过剩余墙钟。
- 离线合成回放固定任务和规划脚本：历史错误链模拟与修复版各 1 例，均无可解 Flag，官方解出率均 0/1；历史错误链是任务 `model_error`、run `blocked`、规划器调用 1 次，修复版是任务 `budget_exhausted`、规划器调用 2 次并主动停止。故障边界另用认证失败回放，仍为 run `blocked`。脚本没有真实供应商调用或真实 token 用量；这只能验证状态流转，不证明解题收益、真实成本或循环减少。真实慢模型与独立题集对照仍需完成。

32. **同主机端口发现工具与 raw TCP 授权**

- 维度：工具不足。新增 `tcp.port_scan`：对已授权主机做有界 TCP connect 探测（显式端口或 `ports_preset=common` 通用服务端口表，每次 ≤64 个），逐端口复用 `check_tcp` 的单次解析/授权路径，开放端口生成 `service` 事实；`ScopeCheck.TCP_PORTS` 在 precheck 显式分支逐端口校验，`allow_raw_tcp=false` 时整体拒绝。
- 动机：a-18 类目标的入口清单只有 Web 端口；同主机非 HTTP 服务（如直暴露的 FastCGI）对纯 HTTP 工具集结构性不可见，模型无从"想到"。
- 泛化性：端口表是任意扫描器通用的标准服务端口，不含题目特征；工具对任意授权主机成立。working_state 新增 `host_port_coverage`（requested/scanned/open 按主机），并在 `allow_raw_tcp` 且入口主机从未扫描时给出通用提示，让"换维度扫端口"成为可见候选而非依赖模型灵感。
- 配置变化：benchmark scope 开启 `allow_raw_tcp`（仍限于授权网段与 `allowed_ports`）；其余 scope 默认关闭不变。

33. **受限本地 Python 在 WSL2 可用（沙箱装配修复）**

- 维度：AI/harness 约束 + 工具不足。`local.python` 的 namespace/chroot 沙箱在部分内核上从未真正装配成功：原 SETUP_SCRIPT 在内容 bind 之后自绑定 `$ROOT` 并 remount ro——bind 不携带子挂载，自绑定会把之前所有子挂载遮蔽成空目录，chroot 因此缺 `/bin/sh`；此前该失败被归为 `sandbox_unavailable`（fail-closed），掩盖了装配顺序错误。
- 修复：两遍装配——prepare 阶段建齐挂载点目录/文件/符号链接，然后自绑定+只读化骨架，bind 阶段再挂内容（后挂载叠在只读根之上，`/tmp`/`/workspace` 可写）。另修复 WSL2 特有约束：`/usr`、`/usr/lib` 因内核在其下挂了锁定子挂载（WSL drivers/modules）而整体 bind 被拒，回退为逐同文件系统子目录 bind，跳过挂载点；usr-merged 系统的 `/bin` 等符号链接在沙箱内镜像为相对符号链接。
- 验证：本机（WSL2）`local.python` 现可运行 stdlib/hashlib/base64，网络在 namespace 内被拒（PermissionError）；合同测试 `test_local_python_real_sandbox_flags_and_audit_hook` 不再 skip。benchmark/glm agent 配置开启 `enable_local_python`（沙箱、audit hook、`local_derivation` 证据规则不变：本地输出不进验旗扫描，目标侧验证仍由响应/平台回执决定）。

34. **载荷语法阶梯进入动作族签名**

- 维度：AI/harness 约束 + 解题方法。`request_family` 对 HTTP 工具加入确定性 payload 语法分层（baseline/quote_break/sql_tautology/sql_comment/row_convergence/stacked_union/template_marker/command_marker/path_traversal，取请求所有输入值的最高层级）：同端点同层级的重复同指纹仍按原阈值熔断，但"提升语法层级"总是新维度。
- 动机：当目标把整类载荷折叠进同一个错误页（空结果崩溃与多行结果崩溃共用一个 500），旧签名把不同攻击维度记成"同族重复"，熔断把方向整体判死；a-03 的通过载荷与失败载荷只差一个结果集收敛子句。规则更新后，熔断语义与注入方法论一致：同层变体止损、跨层升级保留。PM 提示同步更新（locked_families 提示语 + 第 13/16 条），明确"错误页相同不代表注入语义相同"。
- 泛化性：阶梯是通用注入语法（任意目标任意端点），不含题目特征；`static_fallbacks` 判定不受影响（按响应指纹分组，与请求侧签名无关）。

35. **实验账本、机会发现与有界恢复**

- 维度：AI/harness 约束 + 项目架构/解题方法。保持单线程 PM，通过确定性服务推导机会、执行结果分类、续接预算和恢复资格；插件声明输入/产出与前置条件，不按题目或目标特征分支。实验维度是并列通用因素，不写入具体攻击链。
- 设计增量：新增 `experiment_checkpoints` 保存跨 task 的实验身份、已提交执行片与证据引用。理由是现有 task 终态无法同时表达“时间片已结束”和“原问题未决、可以继续”，只依靠模型摘要会丢失执行历史。历史片与身份不可改写；action/artifact 校验当前 run/instance 来源；进程中断的未知效果需要对账，不能自动重放。
- 语义修正：覆盖、信息增益、任务验收、官方完成分开；相同响应只表示等价，假设保持未知。时间片耗尽与格式错误分开计数，不直接熔断整个方向。已有候选提示不再截掉其他能力。上述默认纠偏不要求开启实验策略。
- 实验路径：`decision_control_enabled=false` 默认关闭机会视图、信息预算控制、实验续接及有界恢复。开启后通过原实验引用补齐未显式提供的决策字段；累计片数/调用/时间上限和探索预留不能突破全局预算。模型回合时间估计用成功 executor 近期中位数或 fallback，不声称 p95。恢复次数为 run 级持久化上限，不因换任务清零。
- 通用性验证：开发种子与评估种子分离，固定脚本、预算、范围与系统提示策略，两组各九例离线回放。关闭组 Mock 验收 0/9，开启组 6/9；三例无解负例均停止。模型调用 72→96，估算 token 429,015→696,926，工具调用 21→27，无信息工具调用均为 12，重复 inspect 决策均为 6（开启组命中缓存）。完成增加只证明恢复状态流转，没有证明真实解题收益或减少循环；成本上升，故不进入默认策略。额外集成测试覆盖安全暂停后重开黑板、指针续接、未知效果不重放。
- 复现方法、合同与完整局限见 `docs/decision-control.md`，机器报告见 `docs/evaluations/decision-control-synthetic.json`。真实模型和未参与开发题集对照仍需作为默认启用的前置验收。

36. **持久执行会话、动态上下文与沙箱代码工作台**

- 维度：AI/harness 约束 + 工具不足（定稿方案阶段 1/2）。
- 会话连续：executor 会话按 `resume_intent_id` 携带（SessionStore）：续接的时间片从上一片的结构化历史播种，头部带 `session_resumed` 检查点（携带步数、已完成切片数、效果未知动作清单——只作数据，不自动重放）；每次任务结束保存最新视图，效果未知的动作从 ToolResult 的 TIMEOUT/OUTCOME_UNKNOWN/outcome_unknown 判定。
- 上下文动态化：废固定 14K 历史上限，`history_char_budget(context_window)` 按主模型实测窗口换算字符预算（2.5 字符/token、35% 份额、14K 下限、400K 上限）；ModelRouter 新增 `context_chars_for(role)`，离线脚本网关无此方法时回退 14K。
- 结论词汇：`hypothesis_status` 四值（supported / not_supported_under_tested_conditions / inconclusive / untested），执行结果（execution_status）与假设结论分开；done 动作可提出 verdict（代码校验枚举，非法值丢弃），runner 原样记录到切片——模型文字永远不直接成为目标事实。
- 代码工作台：`workbench.run`（默认关闭，`enable_workbench` 开启，requires_authorization 高风险门）。持久 workspace + namespace/chroot 沙箱（自身无网络出口）；前台 exec 与后台作业（start/read/status/stop，进程组 kill、kill 后 outcome_unknown）。
- 网络边界：`NetBroker` 是唯一出口——沙箱内脚本只能经 `/ctfnet/net.sock`（unix socket，宿主侧放短路径目录经 SETUP_SCRIPT 可选挂载，避开 AF_UNIX 108 字节限制）发 CONNECT；broker 逐连接复用 `check_tcp` 做 scope 校验（fail-closed），双向原始字节落盘，完成后以 TARGET_DIRECT 归档进 artifact store（完整交换 raw_complete=True，可进入确定性证据扫描），连接数/字节数按 run 计量，超限拒绝。规则由父进程持有，沙箱内脚本无法更改。
- 已知边界：沙箱是 best-effort namespace/chroot，不是强安全沙箱（与 local.python 同级）；broker 记录的是脚本会话的真实目标流量，script stdout 仍是 local_derivation。工具默认关闭，需在新题集上与现有执行器按定稿方案的指标做 A/B 后才考虑默认启用。

37. **端口发现工具实测闭环（32 号补充）**

- （本条为 32 号决策的实测补充）`tcp.port_scan` 在真实靶场完成首次端到端验证：a-18 目标主机扫描确认 80/9000 双开放（hypothesis_confirmed），后续 `tcp.exchange` ×8 与 9000（FastCGI）实际交互、`local.python` ×3 参与利用构造。工具链路（授权→探测→service 事实→进入利用）闭环成立。

38. **转录原生执行器：把省 token 的责任从架构压缩移交给上下文缓存**

- 根因定位（L4）：此前所有轮次的失败共用一个可测量根源——每动作 token 单价 19-25K（平铺 agent 约 2-4K），利用链所需的 200-400 次经验迭代在预算上先天不可行。单价来自三个税源：对话每轮推倒重建（历史 JSON 重渲染 + artifact.read 回购）、PM 微任务化（每 3-5 动作一次 14K 快照决策）、以及为省上下文设的补偿机制（截断/摘要/审计）反过来消耗预算。a-18 的 docroot 只存在于靶机上，提示词与模型智力都无法替代观察迭代——约束在迭代次数，不在命中率。
- 执行器重写：会话 = [system(角色+工具 schema，一次)] + [user(任务简报+工作状态要点，一次)]；此后 append-only——assistant 动作、单条紧凑工具结果消息（小输出全文、大输出头尾+artifact 定位符）、策略拒绝与审计提醒都以增量消息追加；格式修复在会话内继续而不是重建。稳定前缀使 provider 上下文缓存生效。压缩仅在转录超过模型实测窗口 60% 时触发：保留 system+简报+最新一半，中段折叠为里程碑笔记（已试条件/关键结果/定位符五要素）。
- 会话持久化升级：SessionStore 携带 messages 而非渲染摘要；runner 在任务结束后把 decision_id 键别名到 intent_id，续接（resume_intent_id）默认复用同一转录并追加带 from_checkpoint 标记的新简报；效果未知动作清单随身携带。崩溃无活动会话时回退 committed-action 重建。
- PM 降频与预算重定基线：提示词 17 条改为"一个 act 是一个完整实验"（多步实验 max_tool_calls=40/max_seconds=600，禁止把实验切成小 act）；新增 20a：检查点可续接时下一决策必须续接而非新开。budget 配置 per-task 上限 20→40。
- 北极星指标：run 结束输出新增 economics.tokens_per_action（model_tokens/actions）——此后任何改动先看这个数升还是降；单元测试锁定 append-only 前缀不变量（第 N 轮消息是第 N-1 轮的严格扩展、system/简报只出现一次）。
- 保留不动：黑板/事实/intents、scope/broker/验旗门、verdict 词汇、审计与熔断（仍在实验边界触发，数据侧 history 账本继续维护供审计与切片使用）。下一步验收：同预算下 tokens_per_action 从 ~21.6K 降到 2-4K 区间，并在未开发题集上按既定协议对照。

39. **读税削减、协议指纹知识库与动作预算放宽**

- 背景（160 动作轮）：格式容错生效后 run 首次跑满预算，但 artifact.read 占 79/160 动作（49%）——转录原生把单次调用变便宜后，"看全文"成了最贵动作；且对 9000 的探测退化为 HTTP 盲发（非 HTTP 服务对 HTTP 探针无响应 ≠ 方向死），跨 run 方法论方差无沉淀。
- 读税：结果消息内联阈值 1200→4000 字符（头尾 700/500→1200/800），中等输出直接进转录，压缩路径兜底增长；目的映射到北极星：减少"为看全文而 read"的整次模型调用。
- 知识库：新增通用词条 non-http-service-fingerprint（banner 读、按端口常见服务族构造探针、FastCGI 帧结构、docroot 判别、多步协议交 workbench）；PM 提示第 13 条明确"HTTP 探测无响应只证明非 HTTP"，并要求先 kb.search 协议指纹。均为教科书级通用方法，不含题目特征。
- 预算：benchmark30 的 max_tool_calls 160→240（上轮 160 顶满时 token 尚余 570K，墙钟未到）。

40. **新服务面优先于停滞 Web 表面（调度纪律机械化）**

- 背景（163 动作轮）：读税已降（49%→27%）、协议指纹 KB 生效（FastCGI 帧正确确认 php-fpm），但 Web 注入分支在端口扫描发现 9000 之后仍持续消耗预算，FastCGI 确认来得太晚、余量不足以走完利用链。
- 机械化提示：working_state 在 allow_raw_tcp 且存在"已发现但从未交互"的开放端口（open − requested）同时 Web 表面出现静态兜底/锁定族时，把"优先做新端口协议识别"插入 next_candidates 首位；PM 规则 13 同步加入调度纪律（新端口优先于停滞表面枚举；已确认原语独占剩余预算推进到 flag，不再平行开 Web 注入分支）。
- 通用性：规则只引用"新维度优先于已停滞维度"的调度原则与事实图状态，不含题目特征。workbench 经 broker 的连接暂不回写 requested 集合（提示可能轻微过期，可接受：它在 hint 候选中竞争且协议确认后 PM 自然转向）。

41. **应用层静默先按实例健康处理，不当作方向否定证据**

- 背景（上一轮收尾）：新实例上 a-18 已解出（提交被接受），但更早一轮暴露了一类新故障：同一容器长时间复用后，动态 PHP 页面持续超时、9000 端口对完整 FastCGI 请求 0 字节回读，而 TCP 仍可连。旧的止损把“应用层无响应”与“方向被否定”混在一起，差一点把实例衰减写成方向结论。
- 机械化信号：`progress.unresponsive_hosts` 维护每主机“最后一次观测”账本——HTTP timeout、`http.probe_paths` 单项 timeout、TCP `read_timeout/connect_timeout` 且 `bytes_read=0` 记为静默；同一目标后续成功会清除。阈值：≥3 个不同目标，且（跨 HTTP/TCP 两类或 ≥4 个目标）才标记 `degraded`，避免单个慢端点或同端点重试误报。
- 呈现：`working_state.next_candidates` 置顶提示“回收实例（close + reopen）并用基线端点复测；这些观察记为 inconclusive”。PM 规则 24 与执行器规则同步要求：实例健康未确认前不得据此关闭方向或耗尽预算。
- 通用性：信号只依赖工具结果形态（timeout/0 字节/目标集合），与题目、端口、路径无关；不引入任何题目特征。属于 AI/harness 约束维度：让“先查实例再下结论”由代码提示，而不是依赖模型记性。
- 验证：`tests/unit/test_progress.py` 覆盖跨协议触发、单端点重试不触发、四目标同族触发、后续成功清除目标，以及 working_state 置顶提示；全套测试通过。

42. **输入面对照组不当作无信息；执行器接受裸调用数组**

- 背景（A03 三次失败对照）：参考解用 `username=' OR 1=1 LIMIT 1-- -` 从稳定 500/265B 中拿到 302 + admin session；我们的三次 run 实际发出的收敛载荷为 0，计划里也只写了普通布尔/注释载荷。旧 run 的 SQLi 任务还被执行器裸 JSON 数组导致的 `model_format_error` 打断；审计又因多次相同 500 触发 refocus，在区分性输入类完成前结束实验。
- 输入面控制组：`progress.input_surface_controls` 按 method+endpoint 聚合，输入类 = 载荷语法层 + body 类型；同一错误响应出现 ≥3 个不同输入类时，在 `working_state.next_candidates` 置顶提示“这是对照组，不是方向否定”，并把结构化明细放进 `input_surface_controls`。载荷语法层会解码 percent-encoded 表单值，避免编码掩盖 tier。
- 审计与规划：审计提示明确“同响应但输入类不同 = 对照实验，未测输入类存在时必须 continue 并列 remaining_work”；PM 规则 25 与执行器规则要求补结果集基数/响应形状对照，优先 `workbench.run` 批量执行。审计历史新增 `input_class` 字段。
- 格式容错：执行器接受裸 JSON 调用数组（1–4 个合法调用对象）和裸单个调用对象，等价于 `tool_calls`/`tool_call` 信封，减少真实的格式中断。
- 通用性：只依赖工具结果形态、载荷语法层与请求形状，不含题目端点、载荷或答案。属于 AI/harness 约束 + 项目架构维度。
- 验证：新增 10 个单测；全套 281 项通过。行为验证在独立靶场任务的新 A03 实例上重跑，结果另行记录。

- 行为验证（2026-11-14，新靶场任务）：A03 `run-21c20e251deb4840` 用 33 次工具调用、28 次模型调用解出，提交被平台接受，300 分。决定性请求是 `POST /login username=admin' OR 1=1 LIMIT 1-- -` → 302 + admin session → `/admin/flag`；agent 由 control-group 提示自行补出收敛载荷与合法注释终止，代码中没有写入题目端点、载荷或答案。

43. **文件类输入按目标类记账，确认一个类不等于覆盖整个文件面**

- 背景（b-01 首轮）：已确认 `services.php?lang=` 可读 `/etc/passwd`（`....//` 绕过），但后续把预算花在同一类目标的深度/编码变体上；没有覆盖编号 flag 文件、日志、源码/配置等目标类，也没有转向日志投毒升级。参考轨迹的差异在“目标类覆盖”和“升级链”，不在具体某条路径。
- 机械化账本：`progress.file_target_coverage` 从已发生的 HTTP 动作中提取文件类参数（file/path/page/lang/log 等通用参数名），把取值分为 `system_file`、`log_file`、`source_code`、`flag_common`、`other` 五个通用目标类；按端点+参数统计已试值数、不同值数、相对主导响应的命中数、状态码和 `flag{` 形态。账本只记录类名与计数，不写入任何题目路径。
- 呈现与约束：`working_state.file_target_coverage` 暴露账本；当某类已确认可读而仍有未测类时，置顶提示“每类测一个代表，不要重复已确认类的深度变体”。PM 规则 26、执行器规则和审计提示同步；审计在 refocus 且存在“已确认类 + 未测类”时覆盖为 continue，并把未测类写入 `remaining_work`（每任务最多 2 次，防循环）。
- 工具选择：没有新增批量工具。`workbench.run` 已能批量执行并保存原始响应；本轮失败不是“缺少批量能力”，而是“缺少覆盖状态与审计区分”。按 AGENTS.md 的“prefer a smaller working implementation”，先补状态与约束，避免重复工具和维护负担。
- 通用性：目标类是通用文件覆盖维度，具体代表路径仍由模型根据当前证据选择；没有 b-01 的端点、路径、flag 或答案。属于 AI/harness 约束 + 项目架构维度。
- 验证：新增 4 个单测（分类、账本、工作状态提示、审计覆盖）；行为验证在 b-01 上重跑并记录。若只在 b-01 有效，则保留在实验路径，不进入默认策略。

- 编码维度补强（b-01 第二轮后）：第二轮 205 次调用、2.47M tokens（model_tokens 耗尽），只用了 `../../` 与绝对路径，丢失了首轮的 `....//` 绕过；同时账本把系统文件响应当成多数基线，`hits=0`。修复：基线优先使用 `other`（良性）类；新增通用编码类 `plain`/`absolute`/`nested_dot`/`encoded`/`none`，按目标类记录已测/未测编码；账本、PM 规则 26、执行器规则和审计覆盖都要求“同一目标类只测了 plain/absolute 且未命中时，先换 nested_dot/encoded 编码类”。编码类只描述维度，不写入具体载荷。

- 行为验证（2026-11-15，b-01 第三轮）：`run-8b3c6037d9ef43cd` 用 159 次工具调用、1.89M tokens 在 30 分钟内取得 **1/4 flag（300 分，平台 accepted）**。决定性请求是模型**自行选择**的 `services.php?lang=....//....//....//....//challenge/flag1.txt`；代码没有写入该路径，账本只提示 `flag_common` 未测和 `nested_dot` 编码未测。结束时账本显示 system/log/source/flag 四类均被覆盖。剩余 3 个 flag 需要后续 RCE/pivot 链；本轮是 30 分钟墙钟先耗尽（tokens 未到 2.5M 上限），不是能力缺口。

44. **目标侧执行通道与 HTTP pivot（显式 opt-in）**

- 背景（b-01 1/4）：剩余 flag 需要“日志投毒 → 目标侧执行 → 内网 pivot”；此前 decisions #16 明确不实现 SSH/pivot，单主机 scope 无法到达 172.18.0.0/16，继续加时间不会改变结果。
- 新工具：`target.exec` 接受已确认的 HTTP 执行原语模板（url/body_template 含 `{cmd}`，命令可 URL/base64 编码），`pivot.http` 接受已发现的 tunnel 端点模板（via_url 含 `{target}` 或 `{target_b64}`）并把内部 URL 交给目标侧转发。两者都只记录原始响应 artifact，不内置任何题目端点、路径或凭据。
- 授权模型：`AgentConfig.enable_pivot` 默认 false；`Scope.allowed_pivot_cidrs`/`allowed_pivot_hosts` 默认空。`ScopeCheck.PIVOT` 在 precheck 中同时校验 via 直连 host（`check_url`）和内部 target（`check_pivot_url`）；reserved/metadata/deny 列表始终优先，空授权即 fail-closed。内网 CIDR 是显式授权输入，不写进代码或默认配置。
- 边界：本轮只实现 HTTP relay；没有 SOCKS5/TCP 转发、SSH 客户端、持久命令会话或多跳链路。`target.exec` 一次一个命令；`pivot.http` 要求目标侧已存在可按 URL 模板驱动的 tunnel。更复杂的能力继续留在后续实验路径。
- 通用性：工具参数由模型从证据中提供；没有 b-01 的 `/backup/tunnel.php`、`172.18.0.4` 或任何凭据。安全上仍是 deny-by-default；启用 `enable_pivot` 但没有 pivot 授权时工具会拒绝目标。
- 验证：新增 scope/precheck 单测和本地 HTTP 服务器合同测试（命令替换、目标 URL 编码、scope 拒绝、artifact 证据）；全套 294 项通过。b-01 的端到端验证取决于 agent 是否能从证据中发现执行原语/tunnel，这属于发现能力，不在工具里写死。

- 行为观察（b-01 pivot 首轮）：agent 用日志投毒拿到了 `www-data` 命令执行（UA 注入 + include access.log + `id` 返回 uid=33），但整轮没有使用 `target.exec`/`pivot.http`，也没有从 RCE 主机读取路由/hosts/内网服务；30 分钟墙钟在 RCE 后耗尽。补充通用提示：`working_state.pivot_capability`（仅在 scope 显式授权 pivot 且已有 primitive 事实时出现）要求后续命令优先用 `target.exec` 复用同一原语，并先读取目标网络配置、做有界内网发现，再用 `pivot.http` 测试已发现的 tunnel。仍不写入任何 tunnel/内网路径。

45. **通用 Web 多阶段能力补齐：LFI 探测、日志投毒、内容发现、SSH 与 primitive 续接**

- 背景（b-01 0/4）：同一 deepseek-flash 在旧项目/CyberStrikeAI 的 4/4 运行中，round-1 target-memory 为空，45m37s、221 次模型调用、289 次工具调用、9.91M tokens；本项目 60m、148 次模型调用、125 次工具调用、2.13M tokens，自行发现 `....//` LFI 和日志投毒方向，但被 40 calls/task 与 1h `flag_idle` 截断。差距在工具面、跨 task 连续性和预算，不在模型。
- `http.lfi_probe`：输入端点/参数/候选路径/编码，先取首页与随机缺失值基线，再按 `plain`/`nest_dot`/`absolute`/编码/wrapper 变体请求；只把调用方 marker 命中的完整原始响应记为 `primitive`，保存 exact request/artifact。避免把反射、catch-all、wrapper 拦截当成文件读取。
- `web.log_poison`：opt-in（`enable_web_rce`）；在已确认 LFI 上把无引号 payload 写入请求行/UA/header，优先 error.log，可选 `%00`，用 `uid=`/`gid=` 确认命令执行；失败按 no_write/not_includable/parse_error/inconclusive 分类，不关闭方向。
- `http.discover`：首页 + 随机缺失路径双基线；只有 body sha 与两个基线都不同的候选才落 artifact/endpoint 事实，明确标注 catch-all/403 目录/404。
- `ssh.exec`：opt-in（`enable_ssh` + `pip install -e '.[ssh]'`）；paramiko 可选，密码只从环境变量/artifact 读取，默认拒绝未知 host key；新增 `ScopeCheck.PIVOT_TCP`，显式 `allowed_pivot_cidrs`/`allowed_pivot_hosts` 或 `allow_raw_tcp` 的直接 CIDR 二选一，deny/metadata 优先。
- primitive 续接：`decision_control.has_verified_primitive`/`task_continuation_eligible` 让 task 在 `time_slice_exhausted` 且仍有 verified primitive 时保持 `continuation_eligible`；runner 记录 `task_budget_exhausted_with_primitive`，PM 提示要求先用 exact request 复测/续接，不因一批变体失败把方向判死。
- 多阶段预算：新增 `config/agent.multistage.json` 与 `config/budget.multistage.json`（4h flag_idle、50M tokens、80 calls/task、600 decisions），并启用 decision control 的有界切片；现有默认配置不变。
- 知识库/提示词：新增 `kb/lfi-to-rce.md`、`kb/web-pivot.md`；PM/executor 增加 exact primitive、error.log/无引号/`%00`、catch-all 基线、注释/robots 诱饵、优先结构化工具等通用规则。
- 通用性：工具参数由调用方/通用字典提供；没有 b-01 的端点、凭据、内网 IP、flag 或答案。默认字典不写入本次实测路径；默认配置保持 opt-in/deny-by-default。
- 验证：新增 `tests/contracts/test_lfi_tool.py`、`test_log_poison.py`、`test_discovery.py`、`test_ssh_tool.py`，`tests/integration/test_web_rce_chain.py`，以及 `tests/unit/test_decision_control.py`/`test_scope_policy.py`/`test_facts.py` 补充；全套 368 项通过。真实模型 A/B（固定模型/预算/新题集）与 `pivot.tunnel`/`pivot.port_scan`、实例回收仍待下一轮。

46. **轮次/分支调度、确定性覆盖账本与目标暴露内网 scope（架构级补齐）**

- 背景：上一轮 b-01 只拿到 1/4，单线程 PM/executor 在一次选错方向后把预算耗在诱饵/本机回环；旧项目 4/4 运行是 10 轮、18 个分支状态、289 次工具调用，靠 `round × up to 3 branches`、共享黑板和覆盖清单完成，而不是靠一个上下文想全所有方向。
- 分支调度：新增 `BranchDirective`/`RoundPlan` 合同和 `PrimeMinister.plan`；`Runner` 维护 `pending_decisions`，每轮计划 1–3 个分支并顺序执行；每个分支是一个普通 task（独立 executor session、最多 `branch_tool_calls` 次工具调用），共享同一黑板。默认 1 个分支，3 个是上限；`branch_mode_enabled` 默认 false，multistage 配置显式开启。
- 覆盖账本：新增 `ctf_agent/coverage.py`，确定性判定输入/服务/文件/认证/运行时/回显六类“碰过/没碰过”；`working_state.coverage` 暴露给 PM/executor；如果计划没有覆盖任何未碰过的面，`PrimeMinister.plan` 机械注入一个 coverage 分支。这是对旧项目 `exploration_checklist.py` 最小可用版本的移植：覆盖由代码保证，而不是靠模型记忆。
- 目标暴露内网 scope：`Scope.allow_private_pivots` 默认 false；开启后 `check_pivot_url`/`check_pivot_tcp` 允许 RFC1918 私有地址（目标自身暴露的内网段），deny list、metadata/link-local、平台 API 仍然优先。multistage/benchmark scope 显式开启。这样多跳题不必在侦察前预声明未知的内网 CIDR，同时不把编排/平台面纳入攻击范围。
- 规划状态：`branch_plan_user_prompt` 把 `working_state.coverage`、当前事实图、next_candidates 等一起给 planner；`PM_BRANCH_SYSTEM` 要求每分支一个可证伪问题、默认 1 个分支、优先 verified primitive、覆盖未碰过的面、目标暴露内网用 pivot/SSH 工具。
- 边界：分支目前顺序执行，不是 OS 线程并行；`pending_decisions` 未持久化到黑板，进程中断会丢失本轮剩余分支；没有实现旧项目的 `branch_merge/reducer/mainline/settled` 全套确定性合并。这些是下一轮工作，不把当前版本称为“并行多 agent”。
- 通用性：覆盖面和 private pivot 规则都是通用方法论，不含题目端点、凭据、IP 角色或 flag；分支计划由当前事实/覆盖状态驱动。
- 验证：新增 `tests/unit/test_coverage.py`、`tests/unit/test_branch_plan.py`、`tests/integration/test_branch_mode_replay.py`，补充 `tests/unit/test_scope_policy.py`；全套 378 项通过。真实模型 A/B 与新靶场运行结果另行记录。

47. **证据驱动的任务闭环：TaskContract、postcondition verifier、authoritative_state**

- 背景：b-01 多次运行出现同一类失败——executor 已经确认 LFI/RCE，但 PM 下一轮被分支 summary/叙述说服，丢失 verified fact；或者 executor `done` 时没有 postcondition 证据，task 仍被当成完成。问题不是工具不足，而是“这轮证明了什么、任务是否完成、下一轮依赖什么”由模型读 summary 推断。
- 合同：`TaskDecision`/`BranchDirective` 新增 `required_markers`；`TaskContractResult` 记录 `complete/weak_contract/failure_class/proven/missing/next_basis/observed`。后置条件由 `policy/postcondition.py` 从当前 task 产生的 target_direct/target_script/artifact facts 与完整 artifact marker 确定性判定；model text、local_derivation、summary 不能满足声明式后置条件。
- 落库/集成：新增 `task_contracts` 表；`Runner._finish_intent` 保存并发布 `task_contract_result`。`AgentConfig.enforce_task_contracts` 默认 false，benchmark/multistage 显式 true；启用时 `done` 但后置条件不满足会把 task 覆盖为 `contract_failed`，intent 记为 failed/expired，并发布 `task_contract_failed`。已接受官方 flag 的 task 不被 contract_failed 覆盖。
- 权威状态：`working_state.authoritative_state` 暴露 verified facts、refuted facts、open/failed intents、last_contract；`last_task.summary` 标 `advisory_only`。summary 可读、可引用 fact id，但没有写入权威状态的权限。`verified_primitives` 继续提供 exact_request/replay。
- 边界：没有实现完整 AttackTransition 图；先验证“证据能否可靠改变后续决策、done 是否被程序判定、上一轮结论能否被下一轮使用”。弱合同（无 expected kind/marker）保持兼容，不强制失败。verifier 异常记录 `task_contract_verifier_error` 并降级为 weak contract，不崩溃、不当成完成。
- 验证：新增 `tests/unit/test_postcondition.py`（fact/marker/local source/weak contract/authoritative state）、`tests/integration/test_contract_enforcement.py`（无证据 done → contract_failed）；全套 398 项通过。离线回放覆盖 summary 与证据冲突、缺少后置条件、上一轮 verified fact 可见；盲测需要新的 benchmark task token（原 task 已 `invalid_state`）。

48. **验收与派发一致性修复（审计后）**

- 背景：对闭环实现做离线审计时发现，证据库/验收结果与执行器看到的条件、下一轮派发使用的状态仍可能不一致；这与工具能力无关，属于验收/派发断点。
- 执行器契约：`executor_brief` 现在显式传入 `expected_fact_kind` 和 `required_markers`，不再只给自由文本 `expected_observation`；executor 能在同一任务内按后置条件收敛。
- 验收耦合：`policy/postcondition.py` 的 marker 搜索只使用“可接受 fact 的 evidence_refs”所指向的完整 target artifact；同一 task 内另一个无关 artifact 的 marker 不能补足合同。`explicit_artifact_ids` 不再参与成功判定，只记录在 observed。
- 异常路径：verifier 异常不再写 `complete=True`，而是 `complete=False, weak_contract=True, failure_class=insufficient_evidence`，并记录 `task_contract_verifier_error`；有声明后置条件时仍可按 `contract_failed` 处理。
- PM 输入：`pm_user_prompt`/`branch_plan_user_prompt` 统一走 `_pm_payload`，去掉 `last_task.summary`，标注 `summary_omitted=advisory_only; use authoritative_state and last_contract`；summary 仍可供人阅读，但不能在 PM 输入中与 fact 竞争。
- 分支续接/陈旧计划：`BranchDirective` 新增 `resume_intent_id` 并传入 `TaskDecision`；`Runner` 记录 `pending_plan_signature`，当 verified primitive/host/service 或官方 flag 数变化时清空已排队分支、重新规划，避免“新事实入库、旧计划照跑”。
- 提取器交付：`RegexFlagExtractor` 优先 UTF-8 解码（二进制回退 Latin-1），`offset_bytes` 按 UTF-8 字节计算；花括号 inner 检查只作用于 brace-style 候选，显式配置的无花括号格式不再被误过滤。
- 停滞计数：`Runner` 在 task 完成后使用 `TaskContractResult.proven`（可接受 fact 数）+ 官方新增 flag 作为 progress；仅 body hash 变化不再重置 no-progress。
- 可复现性：`.gitignore` 不再隐藏 `tests/contracts/*.py` 及新增的 unit/integration 测试；这些文件需要随代码提交，否则严格工具注册在干净 checkout 会因 contract_test_ref 缺失而失败。
- 验证：新增/更新 `tests/unit/test_prompt_authority.py`、`test_postcondition.py`、`test_extractor_assessor.py`、`tests/integration/test_contract_enforcement.py`；全套 **403 项通过**。盲测仍需新的 benchmark task token（旧 task 已 `invalid_state`）。

49. **能力维度补齐第一批：资产账本、同据点续接、负结论审计**

- 背景：b-01 多次运行证明，发现内网服务后系统没有“已知资产/未测资产”状态，拿到第一个 flag 后也没有同据点续接；合同失败（`wrong_source`/`missing_fact`）还可能被下一轮当成方向不可行。对照 Strix/ARTEX 与 breachpoint 分支后，优先补这三类通用机制，而不是继续加单题 HTTP 特判。
- 资产账本（工具/状态维度）：新增 `assets` 表与 `AssetRecord`，从 `tcp.port_scan`、`tcp.exchange`、`http.*`、`target.exec`/`workbench.run` 的完整 artifact 中确定性提取 host/service；`working_state.assets`/`untested_assets` 暴露已知与未测资产，`next_candidates` 在存在未测资产时提示先测它们。模型文字不会创建资产。新增 `tests/unit/test_assets.py`。
- 同据点续接（harness/架构维度）：`working_state.post_flag_continuation` 在仍有剩余 flag 且存在 verified primitive 时，给出接受过的 flag、剩余数量、foothold/exact request；PM/executor 提示要求优先在同一 foothold 上继续，不得重新做入口枚举。任务仍由平台回执和合同判定，不把“拿到一个 flag”当完成。
- 负结论审计（harness/证据维度）：`working_state.negative_audit` 对最近一次 `contract_failed` 的 `missing_fact`/`marker_not_found`/`wrong_source`/`insufficient_evidence` 分类为 `pending_review`/`needs_rederivation`/`no_basis`，并给出 `next_basis`/候选事实/证据引用；PM/executor 提示要求先从完整 artifact 重新取证或 exact replay，不得仅凭合同失败关闭方向。`task_contracts` 仍是验收权威，审计只是把“证据不足”与“方向不可行”分开。
- 通用性：提取器使用通用 RFC1918/JSON scan 形状与工具元数据，不含任何 b-01 端点、IP、凭据或 flag；测试使用合成地址（10.0.0.5、172.16.0.10）。提示词只描述状态与纪律，不写题目答案。
- 验证：新增 `tests/unit/test_assets.py`（6 项，含结构化 scan artifact、去重、未测可见、credential/session、post-flag 续接、negative audit）；全套 **410 项通过**（122.03 秒）。真实模型/新题 A/B 尚未执行，按项目规则不宣称解题率提升。
- 边界：本轮没有实现沙箱 shell/浏览器/凭据验证/提权工具，也没有 worker 池；`target.exec` 仍要求执行器显式提供已确认 primitive 和 scope。这些属于下一批动作空间与调度改造。

50. **目标侧输出溯源与格式错误止损修复（b-01 复盘后）**

- 背景：b-01 新 run 在 3.5 分钟拿到 flag1，17 秒后同据点续接，并在 4 分钟内访问到 `172.18.0.2:8080` 运维面板；但合同连续 4 次 `missing_fact=service` 失败，随后连续 3 次 executor 格式错误把 run 置为 `blocked`，剩余 2.86M tokens 未使用。
- 目标侧输出溯源：执行器常用 `http.request` 的 `c=` 命令/`target.exec` 把内网响应写入目标文件（如 `/var/www/html/nets4.txt`），再由后续 `http.request` 读回；内网地址只出现在前一条命令里。新增 `extract_internal_endpoints`/`extract_output_paths`/`ingest_proxy_output_facts`，在任务内维护“输出文件 → 内网 host:port”映射；后续读回完整 artifact 时生成 `service` 事实（`target_script` 来源、证据指向读回 artifact、`reachability=responded/file_read`）。没有该映射时，命令中的内网地址只作为 `commanded` 候选，不冒充可达性。
- 合同接受性：`postcondition` 的 `TARGET_SOURCES` 已包含 `target_script`，`SERVICE` 属于 `DIRECT_KINDS`；因此这类有完整读回 artifact 的 service 事实可满足 `expected_fact_kind=service`，但仍保持 `unverified`，后续利用前需复核。
- 格式错误止损：原先 `format_errors` 在 `decision_control_enabled=true` 时永不重置，三次不连续格式错误（中间有成功任务）会终止整场 run。现改为只要任务产生新证据就重置计数；格式错误仍是任务级失败，连续三次无进展才 block。
- 离线回放：用本次真实 run 的 `act-d11efa6f2e71435e` 命令与 `art-050c3241e2a64da3` 读回 artifact 回放，成功生成 `172.18.0.2:8080` service 事实，原失败任务 `task-d3400e3cde984a1d` 的合同由 `missing_fact` 变为 `complete=true`、`failure_class=none`。没有重新访问目标。
- 第二次回放补充：验证 run 使用 `/dev/tcp/172.18.0.2/8080` 原始 TCP 形式，原解析器只认 `http(s)://`，仍会漏掉。已扩展 `extract_internal_endpoints` 支持 `/dev/tcp|udp/host/port` 和私有 IP `host:port`；`extract_output_paths` 过滤 `/dev/`、`/proc/`、`/sys/` 噪声。用 `act-516dd1e1cfc14239` + `art-8a364d1895134d69` 回放，生成 `172.18.0.2:8080` service 事实，失败任务 `task-1fd9afe6913642ba` 的合同变为 `complete=true`。同时修正 `09:46` 这类时间戳被误识别为 host:port 的资产假阳性。
- 验证：`tests/unit/test_assets.py` 9 项通过；新增 target 命令无响应、proxy 输出溯源、service 合同接受、negative audit、post-flag 续接等用例。全套回归结果见本轮记录。
- 边界：`proxy_targets` 是任务内内存映射，跨 task 需重新建立；没有实现完整的跨任务目标侧文件血缘表。动作空间（沙箱 shell/浏览器/凭据/提权）和 worker 池仍未完成。

51. **动作空间第一批：凭据验证、提权检查、内网发现、目标会话**

- 背景：b-01 的剩余链路已经不是“发现内网”，而是“进面板/SSH、提权、保持执行状态”。对照 414/`dsh执行器` 的 `execute_command`/`remote_session`/artifact 工具，补四类通用工具；它们不含任何题目地址、账号、口令或答案。
- `credential.test`：对授权 SSH/`http_form`/`http_basic` 服务做有界候选验证。候选只从 artifact 读取（`user:pass` 行/JSON、usernames+password artifact），不接受参数中的明文口令；SSH 用 `id` 复核，HTTP 用 `success_url`+marker 或 `success_marker` 复核，单独 2xx/3xx 不算成功。成功口令写入独立 secret artifact；尝试记录只保存 `password_sha256`；成功生成 verified `credential` 事实。
- `privesc.check`：通过已确认的目标侧执行原语运行固定枚举脚本（id/uname/sudo -l/SUID/capabilities/cron/可写文件/env），输出结构化 findings；env 不自动转成 findings，避免把 secret 写入事实；生成 `loot` 事实。
- `net.discover`：读取目标 interfaces/routes/hosts/DNS/ARP，解析私有主机；可选对发现的主机做有界 `/dev/tcp` 可达性探测，生成 host/service 事实。需要 `allow_private_pivots` 或 pivot CIDR 授权，否则拒绝。
- `target.session`：通过同一执行原语维护 start/exec/read/stop 会话，保存 cwd 和输出文件，支持 background；不是目标上的真正交互 shell，状态仅本进程内保留。
- 注册与配置：`enable_credential_test`/`enable_privesc`/`enable_net_discover`/`enable_session` 默认 false，multistage 显式开启；工具只在显式启用时注册。prompt 增加使用顺序：net.discover → credential.test → privesc.check → target.session。
- 通用性：地址/口令来自 scope、artifact 和字典；测试使用 127.0.0.1 合成服务与 10.0.0.0/8、172.16.0.0/12 合成地址，不含 b-01 的 IP/账号/flag。
- 验证：新增 `tests/contracts/test_credential_test.py`、`tests/contracts/test_privesc_net.py`、`tests/contracts/test_session_tool.py`、`tests/unit/test_new_tool_facts.py`；全套回归结果见本轮记录。
- 边界：`credential.test` 尚未支持私钥/HTTP JSON/token 认证；`target.session` 不做跨进程恢复；`net.discover` 的扫描仍依赖目标 shell 的 `/dev/tcp` 和 `bash` 可用性。真实新题 A/B 尚未执行。
- 离线真实输出回放（2026-11-25，未访问目标）：从 ARTEX 的 b-01 实跑 activity 中取出真实 `sudo -l` 输出，`parse_privesc_output` 得到 `(root) NOPASSWD: /usr/bin/vim`；真实 `ip addr`/`/etc/hosts` 输出得到 `172.18.0.3` 和 `192.168.20.30`（internal-ops）；真实端口探测行得到 `172.18.0.2:8080` / `172.18.0.3:80`。`credential.test` 从 ARTEX 证据中读取真实候选，针对复用真实面板字段（POST、`username`/`password`）的本地 mock 面板完成验证，生成 verified credential + secret artifact。该回放只验证工具对真实输出形状的适配，不代表目标已可登录或 flag 已取得。
- 预检接线：新工具即使注册并注入分支，`build_prechecker` 的 high-risk 白名单也必须按 `enable_credential_test`/`enable_privesc`/`enable_net_discover`/`enable_session` 同步加入对应工具；否则分支决策会被 `high_risk: not enabled` 拒绝。已补 `tests/unit/test_scope_policy.py::test_new_high_risk_tools_require_explicit_enablement`，同时验证禁用时仍拒绝。
- 第二轮能力补齐（2026-11-26）：新增 `credential.candidates`，把用户名列表/artifact 与口令字典/artifact 合成有界 credential artifact，解决 `credential.test` 只能读 artifact、但 `wordlist.read` 不落 artifact 的断点；`privesc.check` 增加 `mode=ssh`（paramiko 执行同一检查脚本，密码从 secret artifact 读取）；`net.discover` 的扫描脚本增加 PHP `fsockopen` 兜底（目标 Web 容器通常有 PHP），并过滤 route CIDR 的 network/broadcast 地址；资产账本拒绝纯数字 host（如 `16:22`）。新增测试覆盖 credential 候选、SSH 提权、网络/广播过滤和扫描兜底。
- 认证分支注入：当资产账本存在私有 SSH/HTTP service、且没有 verified credential 时，`PrimeMinister._with_auth` 会注入一个 `role=auth` 分支，允许 `credential.candidates`/`credential.test`/`privesc.check`/`ssh.exec` 等；objective 明确要求从 artifact/字典构建候选、验证 SSH/面板，成功后用 `privesc.check(mode=ssh)`。分支优先级在 pivot 之后、普通 exploit 之前；`_branch_priority` 对 auth 返回 0。新增 `tests/unit/test_branch_plan.py::test_internal_service_without_credential_gets_auth_branch`。

52. **内网通路工具：pivot.forward、target.file、target.process**

- 背景：b-01 的 auth 分支已能执行 `credential.test`，但它从攻击端直接连 `10.0.182.112:22`，无法到达目标内网 `172.18.x`；ARTEX 用目标侧 PHP TCP 中继解决，breachpoint 用 chisel 反向 SOCKS，Strix 用 WebShell 目标侧命令。结合我们的拓扑（目标不一定能回连攻击端），先实现 ARTEX 式目标侧监听中继。
- `pivot.forward`：通过已确认的执行原语在目标上启动 PHP TCP relay（`stream_socket_server` → 内网 `host:port`），返回 `connect_host:connect_port`、PID、脚本路径和清理命令；支持 start/status/stop；forward host/port 走 pivot scope 检查；监听端口 1024–65535。后续 `ssh.exec`/`credential.test`/`http.request` 连中继端口即可。
- `target.file`：通过执行原语 read/write/stat/remove 目标文件，内容 base64 传输并校验 size/sha256；用于 relay/webshell/payload 投递和文件回读。
- `target.process`：通过执行原语 list 进程/监听端口，按显式 PID 清理 relay/listener/后台任务；不做宽泛 pattern kill。
- 接线：三者均在 `enable_pivot` 下注册并加入 precheck high-risk 白名单；pivot/auth 分支的 allowed_capabilities 和 prompt 已同步。
- 通用性：中继脚本/文件内容/进程列表均由参数和当前 run 证据生成，不含题目地址或答案；测试用 127.0.0.1 fake transport 和 10.0.0.x 合成地址。
- 验证：新增 `tests/contracts/test_pivot_forward.py`、`tests/contracts/test_target_file_process.py`；全套回归结果见本轮记录。
- 边界：`pivot.forward` 的 relay 状态仅在当前进程内保存，跨分支/重启需重新建立；未实现 chisel SOCKS、SSH 持久会话/SFTP、DB 客户端和 Windows/AD 工具。

53. **多跳 P0 实现：子网发现、中继升级、SSH 会话、DB 查询**

- `pivot.forward`：PHP relay 改为 `stream_select` 多连接；新增 python3 多线程 relay 回退；PID 解析改为 `re.search("RELAY:(\\d+)")`；cleanup 同时删除 PHP/Python 脚本。
- `net.discover`：新增 `extract_interface_subnets` / `candidate_subnet_hosts`；从 addr/route 推导接口子网，/24 枚举、宽网段围绕当前 /24 生成最多 32–64 个候选；扫描前逐 host/port 过 `check_pivot_tcp`/`check_tcp`；扫描脚本按 host 并发 `probe & ... wait`，保留 php fsockopen / bash /dev/tcp / nc 降级链；开放服务新主机回填 discovered_hosts。
- `ssh.session`：持久 paramiko 交互会话 start/exec/read/close + SFTP upload/download；密码/密钥只从 env/artifact 读取；默认拒绝未知 host key；SFTP 上传后校验远端大小。
- `db.query`：MySQL/PostgreSQL 有界只读查询（默认 SELECT/SHOW/DESC/EXPLAIN/WITH；写操作需 allow_write），凭据只从 env/artifact 读取，结果落 artifact。
- `credential.test` 增加 mysql/postgres 模式，使用同一驱动执行 `SELECT 1` 验证；成功写 verified credential + secret artifact。
- 接线：`enable_db` 新开关；`db.query`/`ssh.session` 进入 precheck high-risk 白名单、auth/runtime 分支能力与提示词；auth objective 改为先用 `pivot.forward`，不再引用未实现的 `credential.test via_url`。
- 验证：新增 `tests/contracts/test_ssh_session.py`、`test_db_query.py`，扩展 `test_credential_test.py`、`test_privesc_net.py`、`test_branch_plan.py`；全套回归见本轮记录。
- 边界：`db.query`/SSH 驱动为可选依赖，未安装时 fail-closed；`pivot.forward` 状态仍只在进程内；`net.discover` 的并发探活依赖目标 shell 的后台任务支持。

54. **Step 5：资产拓扑、探索型负向观察与离线多容器回放**

- 资产拓扑：`AssetRecord` 新增可选 `container_id`/`reachable_via`/`harvest_state`（unexplored/in_progress/exhausted）；`assets` 表新增列，`Database` 对已有黑板做 additive `ALTER TABLE` 迁移；`upsert_asset`/`list_assets`/`working_state.assets` 暴露这些字段；新增 `set_asset_harvest_state`。
- 探索型负向观察：`TaskDecision`/`BranchDirective` 新增 `allow_negative_observation`，coverage fallback 置 true；`verify_task_contract` 在“有计划、工具实际执行、无 marker、无目标事实”时返回 `complete=true`、`failure_class=valid_negative`、`negative_observation=true`，不判 `contract_failed`；runner 写入 `CONTRACT`/`refuted` 负向事实、`task_negative_observation` 事件，并把 intent 记为 DONE；模型 summary 仍不能替代证据。
- 离线多容器回放：新增 `tests/evaluation/test_multicontainer_replay.py`：合成入口 Web → `net.discover` 接口/路由 → 兄弟主机/服务 → relay asset（reachable_via）→ verified credential → privesc loot → scoped negative；对比 baseline（仅入口）与 multi-hop 的 transition 覆盖数，0 模型调用。该测试验证状态/工具链的可组合性，不等同真实模型 A/B。
- 验证：新增 `tests/unit/test_postcondition.py` 负向用例、`tests/integration/test_contract_enforcement.py` 端到端负向用例、`tests/unit/test_assets.py` 拓扑持久化、`tests/evaluation/test_multicontainer_replay.py`；全套 **469 passed**。
- 边界：多容器回放是数据级合成 fixture，不是新题盲测；`harvest_state` 目前由代码/工具显式设置，未自动从任务轨迹推导；负向判断只对无 marker 的探索型任务生效。

55. **多跳推进与上下文瘦身（2026-11-27 方案）**

- Step 1 事实去重：`target.exec` primitive `hash_data` 改为 `transport+origin+path`；`http.request`/`http.lfi_probe`/`http.discover`/`target.exec` endpoint `hash_data` 去掉动态 `body_sha256`，改用 `origin/path/method/status(+param_keys)`；`log-poison` primitive 去掉 command/url。动态页/重复命令不再线性膨胀事实。
- Step 1 上下文：`AgentConfig.executor_compress_chars` 默认 28000，executor 阈值取 `min(configured, window_chars*0.35)`；multistage `snapshot.max_chars` 降到 30000。
- Step 2 负向观察：分支模式中 `role in {recon,service,files,coverage}` 或 `direction in {recon,file-read}` 且无 `required_markers` 时自动 `allow_negative_observation=True`；单决策路径仍需显式声明（避免旧控制流被静默改变）。
- Step 3 阶段机：新增 `ctf_agent/foothold.py`，`working_state.foothold` 输出 `entry_explore`/`discover_internal`/`advance_internal_service`/`escalate_or_pivot_next`、`next_targets`、`hint`；`refresh_harvest_states` 自动把内部服务资产标为 `in_progress`/`exhausted`；`_pivot_branch` 瘦身为 `net.discover/target.exec/artifact.read/target.file/target.process`；`_with_primitive`/`_with_pivot` 在 advance/escalate 阶段不再重注入口发现；`_with_auth`/`_with_privesc` 注入专职认证/提权分支；分支优先级按阶段调整。
- Step 4 工具鲁棒性：`net.discover` 按 ARP 列解析并过滤 `Flags=0x0`/全零 MAC；扫描失败显式写 `scan_status/scan_error/scan_error_code/scan_errors` 并在 preview 标 `scan_failed`；扫描按 8 主机分批；`net.discover`/`target.file`/`target.process`/`privesc.check` 默认 `frame_output=True`，利用定界抽取剥离前置日志/HTML。
- Step 5 配置与回放：multistage 配置写入 `executor_compress_chars=28000`、`snapshot.max_chars=30000`；`tests/evaluation/test_multicontainer_replay.py` 增加 50KB 噪声 + ARP `0x0` + 120 个动态页 + 30K snapshot 预算用例；新增 `tests/unit/test_foothold.py`、Step 1/2/4 测试。
- 验证：全套 **478 passed**。未做真实新题 A/B（无新 token）；临时方案文档暂未删除，待真实对照后清理。

56. **Stage 0 测量校准与 `--mode slim` 架构偏离留痕（2026-11-27）**

- 测量口径修复：新增 `ctf_agent/blackboard/reporting.py` 与 `db.open_readonly()`；统一 `scripts/run_summary.py` 与 `ctf_agent/cli.py`（`status`/`export`）走只读查询，将 `state="reported"` 纳入成功调用，严格拆分 `known_total_tokens`、`reserved_estimated_tokens`、`missing_usage_rows`，并集成按 `(config, schema)` 分组的 8 项同量纲健康比率（固化基线 `runs/baseline-2026-11-27.json`）。
- 实证基线（`agent.multistage.json`, 13/13 finished）：`Wall Model Ratio (median)=0.8211`、`Target Int/Call=1.017`、`Calls/New Flag=398.86`、`Task Abort=0.4519`、`Surface Gravity (median)=0.8935`。脱敏抽查 10 个 `contract_failed (actions>=5)` 任务：40% 实际为 `model_format_error` 强杀、30% 为已产出真实目标事实但 `expected_fact_kind` 错配的纯合同误杀、20% 为预算耗尽、10% 为 `wrong_source`。
- 架构偏离声明：在 `slim-core-v2` 分支引入可选的 `--mode slim` 连续单循环对照路径（5–6 正交原语 + 原生 `tool_calls` + 沙箱 `NetBroker` 代理出口 + `flag_accepted` 仅作副作用不中断会话），明确偏离 `设计方案.md` 与 `AGENTS.md` 中的“丞相单线程微任务决策循环”。
- 保留底线与回退：默认路径保持不变（`--mode slim` 显式 opt-in，零侵入旧路径）；完整保留 `ScopeChecker`、`NetBroker` 原始流量归档、`RegexFlagExtractor` 确定性提旗、`SubmitterImpl` 官方对账与 `outcome_unknown` 断点恢复。仅在 Stage 2 同模型干净实例 A/B 验证达到可测收益（目标交互/往返 ≥ 3.0、每旗往返数下降 ≥ 40%、多跳旗数突破）且通过 5 条工程合同后，才允许进入 Stage 3 物理删除旧模块。

57. **Stage 3-0：5 条工程合同固化与 `slim` 扶正为默认 CLI 模式（2026-11-28）**

- 实测依据：在修复 `NetBroker` 分层连接配额（512/调用 + 1500/分钟 + 100k 总量）、降 token 压缩（56K + 3600 回执 + 行折叠）、`platform_progress` 跨 session 隔离（PK 加 `session_key` + `last_run_id`）及 D 类换面闸门纠偏后，新 token 干净 `baseline=0` 实测 `b-03`（`run-eac9c75844284193`）在 23m11s、165 次调用、3.63M token 内完成 **4/4 `official_completed`**（`calls/flag=41.25` 较 `agent.multistage` 分组基线 `398.86` 下降 **−89.7%**、`target_int/call=13.382`、`surface_gravity=0.0448`、`outcome_unknown=0`、`format_error=0`，平台 API 与本地账本 100% 一致）。
- 5 条工程合同全部固化为自动化合同测试 `tests/contracts/test_stage3_engineering_contracts.py`：
  1. 历史 15/16/17/24 表 SQLite 只读零写入兼容（`open_readonly` 在无 `-wal` 时启用 `immutable=1`，零字节变更、零 `user_version` 变更、不生成 `-wal`/`-shm`；`read_export_rows` 兼容缺列旧表）；
  2. 断点恢复保留 `outcome_unknown` 且不重放未知副作用动作（`SlimRunner` 恢复时调用 `reconcile_pending`、还原 `notes` 并显式警示先前 `outcome_unknown` 动作）；
  3. 完整证据出处（仅 `raw_complete=True, truncated=False` 目标观测产物可提旗提交，`LOCAL_DERIVATION` 与模型文本零提交）；
  4. 官方验旗双口径对账、重复提交去重与跨 session 隔离；
  5. Fail-closed 授权与能力边界（`ScopeChecker`、平台 host:port 保留、`NetBroker` `allow_raw_tcp=False` 分流与 `native_tools` 不静默降级）。
- 非破坏性默认切换：`ctf_agent/cli.py` 将 `run` 默认 `--mode` 切为 `slim`（`resume` 默认继承 `run.metadata["runner_mode"]` 或 `slim`），同时保留 `--mode legacy` 回退开关（`tests/integration/test_cli_live_stack.py` 双路径端到端均通过；全量非嵌套回归 **499 passed / 0 failed**）。
- 物理删除门控：旧模块（Batch 1–4，约 2.2 万行）**暂不物理删除**，须在补充第二个干净 `baseline=0` 4/4 确认样本后再分批执行。

58. **Stage 3-1：全量物理瘦身（Batch 1–4），代码量缩减 61%（2026-11-28）**

- 授权依据：在 `b-03` 干净 `baseline=0` 实测满旗 **4/4 `official_completed`**（`run-eac9c75844284193`）且 5 条工程合同全部自动化通过后，用户明确授权跳过第二个样本直接执行 Batch 1–4 全量物理瘦身。
- 删除范围（按 4 批落地）：
  - **Batch 1**：删除无调用转发层 `blackboard/snapshot.py`、`blackboard/recovery.py`。
  - **Batch 2（旧编排层）**：将 `SlimRunner` 扶正为唯一 `Runner`（`core/__init__.py`、`bootstrap.py`、`cli.py` 移出 `--mode legacy` 与 `memory` 子命令，`evaluation.py` 与 `ScriptedModelGateway` 直连 `SlimRunner`）；提取 `tools/sandbox_setup.py`；删除 `core/runner.py`、`core/prime_minister.py`、`executor/`、`policy/postcondition.py`、`policy/assessor.py`、`policy/precheck.py`、`decision_control.py`、`evidence_review.py`、`verify.py`、`prompts.py`。
  - **Batch 3（重叠状态与记忆层）**：删除 `facts.py`、`progress.py`、`assets.py`、`coverage.py`、`foothold.py`、`opportunities.py`、`blackboard/memory.py`、`memory/`；精简 `blackboard/store.py`（4,310 → 1,619 行），保留全部不可变权威账本表与读路径，仅移出旧状态/记忆写入逻辑。
  - **Batch 4（冗余微工具与旧测试）**：删除 `tools/` 下 30 个私有微工具文件，核心生产工具面收敛为 **≤ 6 个正交原语**（`workbench.run`、`http.request`、`artifact.read`、`notes.update`、`wordlist.read` + 可选 `ssh.exec`；测试环境保留 `fixture.replay`）；清理 47 个仅绑定已删模块的旧测试文件。
- 体量收敛：`ctf_agent/` 生产代码从 **38,513 行 / 104+ 文件** 精简至 **15,000 行 / 54 个 Python 文件**（净减 **−23,513 行 / −61%**）；完整保留 5 条信任底盘（`ScopeChecker`、`NetBroker`、`RegexFlagExtractor`、`SubmitterImpl` 含跨 session 隔离、`OUTCOME_UNKNOWN` 断点恢复）与全部历史库只读兼容能力。
- 验证：全量非嵌套回归 **149 passed / 0 failed**（主套件 143 passed + `test_workbench.py` 非嵌套 broker/disabled 6 passed；含全部 5 条 Stage 3 工程合同测试、`m0_suite` 6/6 离线评测、CLI 全栈回环测试与架构依赖方向测试）；`scripts/run_summary.py` 只读校验与 `config/agent.multistage.json` 加载正常。下一步进入 **Stage 4-1（未参与开发的新题集盲测）**。

59. **Stage 4-1：物理瘦身后未见新题盲测与多跳回归验收完成（2026-11-28）**

- 盲测与回归结果（统一 `agent.multistage.json`，全部 `baseline=0`，平台官方 API 100% 一致）：
  - `c-01`（未参与开发，`run-f2ae684ef46c4148`）：**1/1 `official_completed`**，687s（11m27s），86 次调用，1.85M token；`model_wall=0.5972`、`target_int/call=3.302`、`calls/flag=86.0`、`task_abort=0.0`、`fmt_err=0.0`。
  - `d-01`（未参与开发，`run-4099bf3e99494e51`）：**1/1 `official_completed`**，26s，5 次调用，22K token；`model_wall=0.2495`、`target_int/call=9.0`、`calls/flag=5.0`、`task_abort=0.0`、`fmt_err=0.0`。
  - `e1-01`（未参与开发，`run-d6face91fbbd4cfc`）：**1/1 `official_completed`**，41s，6 次调用，34K token；`model_wall=0.3380`、`target_int/call=7.5`、`calls/flag=6.0`、`task_abort=0.0`、`fmt_err=0.0`。
  - `b-01`（多跳干净回归，`run-18a3ad57d18843c2`）：**4/4 `official_completed`**，1,133s（18m53s），107 次调用，2.41M token；`model_wall=0.4834`、`target_int/call=27.776`、`calls/flag=26.75`（较旧 `agent.multistage` 分组基线 `398.86` 下降 **−93.3%**）、`surface_gravity=0.0448`（旧基线 `0.8935`）、`task_abort=0.0`、`fmt_err=0.0`。
- 合并合计：本轮 **4/4 题、7/7 flag（100% 官方完成）**；连同瘦身前同架构干净 `b-03`（`run-eac9c75844284193` 4/4）共 **5/5 题、11/11 flag**，零格式错误、零合同误杀、零越界、零模型纯文本交旗，全部指标显著优于 `runs/baseline-2026-11-27.json` 旧基线。
- 宿主机全量复核：`ctf_agent/` 维持 **15,000 行 / 54 文件**、严格 **6 个核心原语**（`workbench.run`、`ssh.exec`、`http.request`、`artifact.read`、`wordlist.read`、`notes.update`）；宿主机全量测试 **154 passed**（`tests/contracts/test_workbench.py` 11/11 含真实 `unshare` 沙箱）；HEAD 无凭据/token/VPN 泄露。
- 阶段收尾：全 5 阶段重构（Stage 0 → Stage 4-1）正式结项；2026-11-27 主实施方案及三方诊断稿按用户要求保留归档，不再删除；后续进入反屎山红线守护与 M2 非 LLM 比赛级并发调度演进。

60. **底座缺陷修复与尾部长难例通用优化（2026-11-30）**

- 背景：63 题全量压测达成 **58/63（92.1%）、65/74 flags** 后，对剩余 5 道未解题（`b-02`、`a-16`、`c-02`、`c-03`、`f2-05`）做脱敏指标复盘，定位 3 项确定性底座/Harness 通用缺陷（外加宿主机离线分析库缺失），全程零题目特判、不增加 Agent 工具面（维持 6 原语）。
- 确定性 HTTP 传输解码进入 `RegexFlagExtractor`（`ctf_agent/platform/extractor.py`）：
  - 保留原有原始字节扫描与全部 provenance/echo 边界（`LOCAL_DERIVATION`、`raw_complete=False`、`truncated=True` 仍严格零提取），新增对含 `Transfer-Encoding: chunked` 与 `Content-Encoding: gzip/deflate`（及可选 `br`、standalone `.gz`）的 `TARGET_DIRECT` 完整产物做有界确定性解码（默认 8MB 解压上限防 zip bomb）。
  - 离线回放验证：`runs/sweep-w3` 中对外记 `0/6` 的 `b-02`（`run-9c42832572df4a8a`）直接从原 `target_direct` 产物还原出 **4 个不同强候选（0 → 4）**。
- 传输代理半关闭与 WebSocket 透传修复（`ctf_agent/tools/net_broker.py`、`ctf_agent/tools/sandbox_proxy.py`）：
  - `NetBroker._exchange` 将单向 EOF 与字节超限解耦（客户端 `SHUT_WR` 不再误置 `abort` 截断慢响应；服务端先关闭时上游受 `down_eof_grace=2.0s` 保护不再死等挂起归档，双端均带 `idle_timeout` 防永久阻塞）。
  - `sandbox_proxy._handle_http` 识别 HTTP `Upgrade` 请求时保留 `Connection: Upgrade` 与 `Upgrade` 头，不再强行改写为 `Connection: close`，同步改进 `_relay_bidirectional` 半关闭收尾。
- 真实 Token 兜底压缩与前台超时收紧（`ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`、`ctf_agent/tools/workbench.py`）：
  - `AgentConfig` 新增 `slim_compress_prompt_tokens=28000`；`SlimRunner._compress_if_needed` 在字符数超 56K 或上一轮实测 `prompt_tokens > 28K` 时均触发滑窗压缩，并记录 `slim_context_compressed` 观测事件，防止源码/十六进制场景 prompt 飙升至 68K–117K 撞爆预算与 `model_deadline`。
  - `workbench.run(mode="exec")` 前台超时上限从 `180s` 收紧至 `120s`（兼容保留 schema `maximum=600` 静默夹紧并记录有效 `timeout_seconds`）。
- 离线验证：新增 10 项单测/契约/集成测试（`tests/unit/test_extractor_http_decode.py`、`tests/contracts/test_exec_proxy.py`、`tests/integration/test_slim_runner.py`），全量非嵌套回归 **159 passed / 0 failed**（主套件 153 passed + `test_workbench.py` 非嵌套 6 passed）；待宿主机补装通用离线分析库（`pycryptodome`、`capstone`、`pyelftools`、`z3-solver`、`numpy`、`Pillow`、`requests`、`websocket-client`）后定向复测 5 道未解题及抽检已解题。

61. **定向复测归因与 3 项精准纠偏：密文 Flag 出处提醒、沙箱只读挂载 `.venv`、回调压缩失忆阈值（2026-11-30）**

- 定向复测结果（7 项，`runs/retest-w1/w2/w3`）：**`a-16`（8.5m, 0.98M）与 `c-02`（25.5m, 1.13M）双双 1/1 补回**，全题集累计达 **60/63（95.2%）**，`d-01` 抽检 0.5m 无回退；`b-02` 离线核对确认 0 漏旗。同时暴露出 3 个精准工程根因：
  1. **`b-01` 看似 2/4 实为 4/4（SSH 密文未提示）**：`retest-w2` 产物核对显示 `b-01` 已在 `workbench.run` 里经 SSH 拿到全部 4 个真实 Flag，但后 2 个走 SSH 密文（`causes: ["ssh_encrypted"]`）被 `LOCAL_DERIVATION` 阻断且系统未告知模型改调 `ssh.exec`；
  2. **`.venv` 分析库在沙箱内不可见**：`sandbox_setup.py` 只挂 `/usr`，未挂 `.venv/lib/python*/site-packages`，导致 `f2-05` 仍 8 次缺 `capstone`、`b-02` 仍 8 次缺 `PIL`、`b-01` 仍 12 次缺 `paramiko`；
  3. **28K Token 压缩线过激导致高频失忆**：`f2-05` 被砍 35 次（34 次仅由 28K 触发）、`c-03` 被砍 28 次（26 次由 28K 触发）、`b-01` 27 次、`b-02` 62 次（每 6–7 轮清一次历史记忆）。
- 3 项精准修复（零题目特判、严守信任边界）：
  - `ctf_agent/core/slim_runner.py`：在不放开 `LOCAL_DERIVATION` 前提下，新增 `_detect_unextracted_local_flag_notice()`，当 `workbench.run` stdout 出现未提交 Flag 形态且无 `TARGET_DIRECT` 提取时，结合本次 `TARGET_DIRECT` 是否含 SSH/TLS 密文注入 `[PROVENANCE_NOTICE]` 指导改用 `ssh.exec` / `http.request` 并记脱敏事件 `slim_provenance_boundary_notice`；同步修正 `SLIM_SYSTEM_PROMPT` 第 5 条。
  - `ctf_agent/tools/sandbox_setup.py`、`ctf_agent/tools/workbench.py`：自动检测宿主 virtualenv `purelib`，以只读 `mount --bind` + `remount,ro,bind` 挂载至沙箱 `/ctfvenv` 并注入 `PYTHONPATH=/ctfvenv`。
  - `ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`：`slim_compress_chars` 回调至 `80,000`，`slim_compress_prompt_tokens` 回调至 `52,000`（只兜底 60K–117K 失控，不再截断 30K–45K 正常工作上下文）。
- 验证：新增 `test_slim_runner_emits_provenance_notice_for_ssh_encrypted_workbench_flag` 与 `test_workbench_broker_venv_mount_env_and_readonly_script`，全量非嵌套回归 **161 passed / 0 failed**（主套件 154 + `test_workbench.py` 7）。下一步宿主机复测 `b-01`、`b-02`、`c-03`、`f2-05`。

62. **压缩阈值回调、M2 非 LLM 比赛级多题调度器（B）与显式强模型升级（A）（2026-11-30）**

- 压缩阈值回调：`80K/52K` 实测使单次 token 上涨 45%–68% 并腰斩固定预算内的探索轮数，回调 `slim_compress_chars=56000`、`slim_compress_prompt_tokens=38000`（`ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`），保留 `/ctfvenv` 挂载与 `[PROVENANCE_NOTICE]`。
- M2 非 LLM 比赛级并发调度器（`ctf_agent/scheduler/`、`ctf_agent/blackboard/{db,store}.py`、`ctf_agent/cli.py`、`config/schedule.example.json`）：
  - 黑板增量新增 `competition_runs`、`instance_leases`、`schedule_decisions` 三张表（历史库只读兼容不受影响），`reserve_instance_lease()` 事务级强制执行平台并发实例硬上限（`max_active_instances`，默认 3）。
  - 确定性 `CompetitionScheduler` 支持 `value_first`（按剩余价值/估算耗时排序、单旗快题优先、未知分数不视为 0）与 `fixed_order` 基线；Wave 1 轻量探索 → 停滞挂起释放槽位 → Wave 2 重开并显式升级强模型角色；关闭失败进入 `cleanup_pending` 继续占槽并自动重试；启动先对账平台状态与遗留租约实现崩溃恢复；收官缓冲期冻结新派发并统一清场。
  - 每次尝试保留独立不可改写记录行，绝不把后续成功回填到早先失败的尝试；`ctf-agent batch --config ... --scope ... --schedule ... [--out ...]` 接通生产单题 `SlimRunner`。
  - 依赖方向合同更新（`tests/contracts/test_dependency_direction.py`）：禁止 `scheduler` 直接导入 `tools`。
- 显式可审计强模型升级与 TeleAI MaaS 接入（`ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`、`ctf_agent/bootstrap.py`、`config/models.tiered.json`、`config/agent.tiered.json`）：
  - `AgentConfig` 新增显式开关 `slim_escalate_role`、`slim_escalate_after_seconds`（默认 900s）、`slim_escalate_after_tokens`（默认 2M）；`SlimRunner` 支持 `initial_role`（供 CLI `--role` 与 M2 Wave 2 直接指定角色）以及单题内达到阈值后显式升级并记录 `slim_model_escalated` 审计事件（角色未配置时写 `slim_model_escalation_skipped` 绝不静默降级）。
  - 接入 TeleAI MaaS `xing4.1-preview`（`https://api-maas.teleai.com.cn/v1`，密钥仅经 `api_key_envs: ["TELEAI_API_KEY"]` 读取自 gitignored `.env`，受跟踪文件 0 明文密钥）。
- 离线验收：新增 `tests/contracts/test_scheduler.py`、`tests/evaluation/test_scheduler_comparison.py`（证明同全局墙钟下 `value_first` 3 槽显著优于 `fixed_order` 串行基线）及 `test_slim_runner.py` 2 项升级审计单测，全量非嵌套回归 **168 passed / 0 failed**（161 + 7）。

63. **异构外脑会诊机制（Cross-Model Advisor）与放弃前二次会诊（2026-11-30）**

- 实测依据：`b-01` 在回调 `56K/38K` 后于 11.2m / 87 次 / 1.81M 内干净补齐 **4/4 `official_completed`**；`b-02` 在 14m32s 顺利升级 `xing4.1-preview`，但强模型继承了 `deepseek-flash` 94 轮受挫上下文后仍于 19.4m 以 `agent_stopped` 提前停止——验证了长上下文“自我锚定”问题，以及“局外人干净简报会诊”的价值。
- 实现（`ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`、`config/models.tiered.json`、`config/agent.advisor.json`、`config/agent.tiered.json`）：
  - `AgentConfig` 新增显式 opt-in 开关：`slim_advisor_role`（默认 `None`）、`slim_advisor_after_calls=30`、`slim_advisor_after_seconds=480`、`slim_advisor_max_consults_per_flag=3`、`slim_advisor_max_output_chars=1800`；拿到新官方 Flag 自动重置每旗会诊额度。
  - 干净局外人简报（`_build_advisor_messages`）：**绝不传入主执行器的完整原始对话**，仅传入 ≤ 6.5KB 的客观战况（目标、官方进度、ROM 已测/未测资产、作战笔记、最近 15 步精简动作摘要、历史外脑建议去重），外脑以纯文本（`tools=None`）输出 2–3 条全新切入点与止损项，以 `[CROSS_MODEL_ADVISOR_SUGGESTION — advisory_only]` 注入主执行器上下文。
  - 放弃前挽救：当主执行器在官方未完成且有剩余预算和会诊额度时连续两次仅回纯文本（即将 `agent_stopped`），自动触发 `pre_stop_second_opinion` 会诊一次并重置放弃计数，避免提前弃权。
  - 故障隔离与审计：外脑无工具权限、不放宽验旗边界；外脑异常仅记 `slim_advisor_failed` 不影响主执行器继续运行；角色未配置记 `slim_advisor_skipped` 不静默降级；成功会诊记 `slim_advisor_consulted` 并将真实 token 记入 `usage` 表。
- 配置文件：新增纯外脑配置 `config/agent.advisor.json`（全程 `deepseek-flash` 执行 + `xing4.1-preview` 会诊），`config/agent.tiered.json` 启用“先会诊、后升级”组合模式。
- 验收：新增 2 项集成测试（覆盖局外人简报、历史建议去重、放弃前挽救、异常隔离、未配置角色跳过与配置校验），全量非嵌套回归 **170 passed / 0 failed**（163 + 7），`SECRET_CHECK_CLEAN=True`。

60. **全量 63 题扫测与加时复核完成（2026-11-28/29）**

- 首轮全量（3 路并发，单旗 30 分钟/4M，按 flag 刷新）：**55/63 题、60/74 flag、估算 18,200/23,000**；2 小时 50 分，2,672 次模型调用，58.8M token，模型墙钟占比 51.6%。
- 未解 8 题加时复核（+10 分钟、6M/flag）：`a-03`、`a-13` 补回；`b-03` 2/4 → **4/4**；`b-02` 0/6 → **1/6**；`a-16`、`c-02`、`c-03`、`f2-05` 仍未解。
- 最终：**58/63 题、65/74 flag、估算 19,900/23,000（86.5%）**；两轮合计约 86.5M token、3,693 次模型调用。b 系列：b-01 4/4、b-03 4/4、b-02 1/6（9/14 flag）。
- 剩余未解停止原因：a-16/c-02 `wall_clock`、c-03 `model_deadline`、f2-05 `model_tokens`（6M）、b-02 `wall_clock`（首旗后 40 分钟无新 flag）。
- 运行约束：每题/每 flag 均有硬时限与 token 上限；三轮复用同一 session 隔离进度缓存；所有实例均已关闭，无遗留容器。

64. **主循环瘦身（删 `slim_escalate`）、同场次脱敏方法卡与离/在线分治知识检索（2026-11-30）**

- 实测依据与克制原则：三题并发实测中，**异构外脑会诊（`advisor`）**仅耗 **28K token**（~0.5% 额外成本）即将 `b-02` 从 `1/6` 推至 `4/6`（+3 新旗，仍继续推进），完胜单题全量换将 `slim_escalate`（0.91M / +0 旗 / 提前 `agent_stopped`）；而 `c-03` 与 `f2-05` 各会诊 3 次仍 `0/1`，反证两者分别受限于外部 CVE/组件检索与同场次同族方法迁移。据此执行“做减法 + 只补两块通用底座”，明确拒绝 `sapper-v2` 式手写静态 KB、LLM 总指挥与双状态图。
- 阶段 A · 做减法瘦身主循环：
  - 移除 `AgentConfig` 与 `SlimRunner` 中失效的单题内热切状态机（`slim_escalate_role` / `slim_escalate_after_seconds` / `slim_escalate_after_tokens` / `_maybe_escalate_model`），清理 `config/agent.advisor*.json` 与 `config/agent.tiered.json` 冗余配置；保留 M2 调度器跨波次 `initial_role` 独立尝试能力与经实测验证的 `advisor`。
- 阶段 B · 同场次“已解方法卡”迁移（0 新增工具，严守隔离与脱敏边界）：
  - `ctf_agent/blackboard/{db,store}.py` 新增轻量表 `campaign_playbooks`（兼容旧库）；`ctf_agent/core/playbooks.py` 实现确定性蒸馏与硬脱敏（剥离一切 Flag 形态、本次运行所有 `flag_candidates` 原值、IPv4/端口、凭据/Token/UUID/长 Hex，卡片 ≤1.5KB、索引 ≤1KB，以 `ObservationSource.LOCAL_DERIVATION` 存为普通黑板 Artifact）。
  - 严格限定在同一 `campaign_id`（`cli.py batch` 自动用 `competition_id`，单题 `cli.py run --campaign <id>` 显式指定），跨场次完全隔离；后续题目仅在初始提示收到 1 行目录索引，按需经 `ScopedArtifactReader.allowed_external_ids` 复用现有 `artifact.read` 读取，绝不进入提旗通道。
- 阶段 C · 知识获取离/在线分治（零手写静态 KB）：
  - **离线赛模式（默认，维持 6 核心原语）**：`ctf_agent/tools/sandbox_setup.py` + `workbench.py` 将 `/usr/local/bin` 加入沙箱 `PATH`，并自动检测宿主机可选离线库目录（`nuclei-templates`、`exploitdb`，支持 `CTF_NUCLEI_TEMPLATES_DIR` / `CTF_EXPLOITDB_DIR` 覆盖），以只读 `ro,bind` 挂载至 `/ctftools/nuclei-templates` 与 `/ctftools/exploitdb`。
  - **联网赛模式（默认关闭，`enable_web_search=False`）**：新增可选只读工具 `ctf_agent/tools/web_search.py`（`web.search`，支持 `duckduckgo_html` / `tavily` / `custom_json`），代码侧硬拒绝私网/回环/链路本地 IP、当前 `Scope` 靶机域名与比赛平台域名（含 HTTP 重定向跳转与查询关键词防外泄），结果强制截断 ≤4KB 且标为 `LOCAL_DERIVATION`（`advisory_only`）。
- 验收：新增 `tests/unit/test_playbooks.py`（3 项）与 `tests/contracts/test_web_search.py`（4 项），全量非嵌套回归 **175 passed / 0 failed**（主套件 168 + `test_workbench.py` 非嵌套 7），依赖方向合同全部通过，受跟踪文件零明文密钥泄露。

65. **比赛初版（v1）稳定性收口：外脑耗尽早停止损、模型瞬时抖动退避与方法卡 URL 泛化（2026-12-01）**

- 背景：同场次方法卡实测（`f2-04 → f2-05`）验证了 `f2-04`（4.2m / 562K / 1/1）自动产出 1,253B `LOCAL_DERIVATION` 方法卡、且 `f2-05` 主动查阅 5 次，脱敏检查 Flag/IPv4/UUID/长 Hex/凭据均为 0，仅残留 1 处 hostname URL；同时面向 8 小时 3 槽无人值守比赛初版封版，补齐最后两项高 ROI 稳定性机制，不触碰核心解题架构。
- 外脑耗尽后的确定性早停止损（`ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`、`config/agent.advisor.json`）：
  - 新增 `slim_advisor_post_exhaust_calls`（`AgentConfig` 默认 `0` 保持兼容，`config/agent.advisor.json` 显式设为 `20`）。当当前 Flag 窗口的 `advisor` 会诊次数用尽且再执行满 20 次调用仍零进展时，确定性以 `RunStatus.EXHAUSTED` / `stop_reason="stalled_after_advisor"` 结束并写 `slim_stalled_after_advisor` 审计事件，立刻释放实例槽位并交由 M2 调度器挂起；若期间拿到新 Flag 则自动重置计数。
- 模型瞬时限流/超时退避保活（`ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`）：
  - 新增 `slim_model_transient_retries=2` 与 `slim_model_transient_backoff_seconds=10.0`（支持测试注入 `sleep_fn`）；仅对明确可恢复的瞬时 `ModelError`（429/502/503/504/超时/连接复位）执行有界指数退避并记 `slim_model_transient_backoff` 事件，严格受总墙钟约束；对 `401`/`403`/认证失败与 `ModelIncompatible` 仍立即 `BLOCKED`，绝不静默降级。
- 方法卡 URL 泛化脱敏（`ctf_agent/core/playbooks.py`）：
  - 新增 `_URL_ORIGIN_RE` 将 `https?://<hostname>[:port]` 统一替换为 `<TARGET_ORIGIN>`，保留路径骨架同时剥离前序题目主机名。
- 验收：新增 2 项集成测试与 URL 泛化断言，全量非嵌套回归 **177 passed / 0 failed**（主套件 170 + `test_workbench.py` 非嵌套 7），配置校验全通过，`SECRET_CHECK_CLEAN=True`。

66. **自动笔记检查点实测复盘与回滚：保留 -47% 成本早停，撤除无解出率收益代码（2026-12-01）**

- 对照实测（`f2-05` + `c-03` 并发复测）：
  - **`stalled_after_advisor` 早停止损实证有效**：两题均在外脑 3 次额度耗尽 + 20 次无进展后确定性早停，合计耗时从 80m 降至 55.7m，合计 Token 从 11.7M 降至 **6.2M（节省 ~47%）**，保留作为比赛默认止损机制。
  - **`slim_auto_notes_checkpoint` 未带来破题增益**：外脑简报确已从 ~12K 提升至 20K–29K，但 `f2-05` 与 `c-03` 仍为 `0/1`（证明最后 3% 尾题的瓶颈已不在 Harness 记忆传递，而在轻量模型上限或外部知识缺口）。
- 决断（严守 `AGENTS.md` 反臃肿原则）：完整撤除 `slim_auto_notes_checkpoint` / `SLIM_NOTES_CHECKPOINT_PROMPT` / `_auto_checkpoint_notes` 及对应配置项，保持 `SlimRunner` 核心精简；仅保留经实测验证收益的早停止损（`stalled_after_advisor`）、瞬时退避保活与方法卡 URL 泛化。
- 验收：全量非嵌套回归 **177 passed / 0 failed**（主套件 170 + `test_workbench.py` 非嵌套 7），`SECRET_CHECK_CLEAN=True`。

67. **多题型通用底座升级（P0 + P1）：官方附件只读注入、防假旗污染与纯离线题无槽位调度（2026-12-01）**

- 背景：Cyber Arena 10 题未见靶场联调暴露出底座隐含“纯黑盒单 HTTP 入口、无附件”的单一假设——10 题中 6 题为联机白盒/PWN（官方 `/files` 提供源码/WAR/ELF+libc）却未向 Agent 注入附件，2 题为无容器纯离线题（Crypto/Reverse）被直接排除，仅 2 题为纯黑盒（放宽 idle 后已解 1/2）。
- P0 · 统一任务形态与平台附件只读注入（零新增工具，严守信任与依赖边界）：
  - `ctf_agent/contracts.py`、`ctf_agent/platform/tsec.py`、`ctf_agent/platform/mock.py`：新增 `HandoutEntry` 及 `list_files()`（支持递归目录、404/405 优雅降级空列表）与流式 `download_file()`（单文件 256MiB 上限 + 实时 SHA-256，防百兆源码包撑爆内存）。
  - `ctf_agent/platform/handouts.py`：实现 `stage_challenge_handouts()` 安全暂存与按 `(session_key, challenge_id)` 缓存（Wave 2 不重复下载）、路径穿越强拦截（`safe_relative_handout_path`）、`challenge.md` 题面提取与 `extract_sample_flags_from_dir()` 样例假旗自动提取污染；区分“仅 `challenge.md`”与“含真实附件”，自动归类 `online_blackbox` / `online_with_handout` / `offline_handout`。
  - `ctf_agent/tools/sandbox_setup.py`、`ctf_agent/tools/workbench.py`：新增 `CTFHANDOUT_SRC` 只读挂载至沙箱 `/workspace/handout`（`ro,bind`），并统一 `_start_mode` 的 `/usr/local/bin` PATH。
  - `ctf_agent/core/slim_runner.py`、`ctf_agent/cli.py`：初始提示注入附件清单、`challenge.md`、多入口地址与按客观形态分流的通用工作流提示（覆盖源码审计、原始 TCP/PWN 交互与离线求解）；扩展 `_collect_tainted_strings()` 同步抽取工具参数/脚本中的字面 flag 形态写入 `tainted_hashes`，防止硬编码猜测绕过；CLI `run` 新增 `--handout-dir`，`run`/`batch` 均自动暂存附件。
- P1 · 纯离线题一等公民支持与调度器缺陷修复：
  - `ctf_agent/platform/extractor.py`、`ctf_agent/core/slim_runner.py`：在线题（`run.target` 非空）**丝毫不放宽** `TARGET_DIRECT` 边界；仅当 `run.target is None` 且 `challenge_mode == "offline_handout"` 时，允许对 `workbench.run` 完整产出启用 `allow_offline_local=True` 受控提旗（仍禁止 `MODEL_TEXT` / `notes` / `artifact.read` / `web.search`，且样例假旗与脚本字面猜测全部被 `tainted_hashes` 抑制）；纯离线题自动移除 `http.request`/`ssh.exec`。
  - `ctf_agent/scheduler/{config,engine}.py`：修复 `_is_platform_running()` 对 `container_addr=[]` 误判为 `True` 的 Bug 并补全 `available`/`pending` 状态；新增 `max_offline_workers=2` 独立离线并发通道（自动识别声明式或启动返回空地址+有附件的离线题，立即释放平台实例租约，**占 0 个平台实例槽位**与在线题并行推进）。
  - 纠偏 `config/arena/models.json`（`escalated_executor` 指向 `xing4.1-preview`）与 `config/arena/schedule.json`（放开 2 道离线题、`wave1_flag_idle_seconds=1500`）。
- 验收：新增 `tests/contracts/test_handouts_and_offline.py`（5 项核心契约/集成测试），全量非嵌套回归 **187 passed / 0 failed**（主套件 180 + `test_workbench.py` 非嵌套 7），依赖方向合同全绿，`SECRET_CHECK_CLEAN=True`。

68. **深度思考链协议、高缓存上下文底座与 DeepSeek 原生 Search/Fetch 接入（方案 A，2026-12-01）**

- 背景：同模型对照实证（仅用 `deepseek-flash` 无外脑）证明 `c-03` 并非模型智力上限，差距来自三项通用底座短板：① 未启用推理思考模式且多轮工具调用间未保留 `reasoning_content`；② `38K` 压缩门槛过低导致频繁失忆并反复击穿 DeepSeek KV Prefix Cache，且 `3.6K / 40 行` 工具预览过窄；③ 联网赛 `web.search` 依赖 DuckDuckGo HTML / 外部 Tavily Key。按第一性原理保留自研核心、宿主机确定性提旗、Scope 隔离沙箱与 M2 调度器（不切外部 CLI、不拆沙箱），优先落地这三项通用增强（受控 OOB 回调接收器延后至 A/B 实测评估后再定）。
- 模块 1 · 推理思考协议与多轮思考链回放（AI/Harness 维度）：
  - `ctf_agent/config.py`、`ctf_agent/contracts.py`、`ctf_agent/models/{client,router}.py`：`ModelSpecConfig` 新增 `enable_thinking`、`thinking_budget_tokens`、`reasoning_effort`（默认全关，向后兼容）；`OpenAICompatibleClient` / `AnthropicMessagesClient` 在开启思考时注入对应 `thinking` 参数并省略冲突 `temperature`，解析 `reasoning_content`（或 Anthropic `thinking` 块）与真实缓存命中数（`prompt_cache_hit_tokens` / `prompt_tokens_details.cached_tokens` / `cache_read_input_tokens`）；`ModelRouter` 在 `model_call_attempt` 事件记录 `cached_tokens`、`cache_hit_ratio` 与 `reasoning_chars`。
  - `ctf_agent/core/slim_runner.py`：同一任务轮次连续工具调用间在 `assistant` 消息上原样保留 `reasoning_content`；按 DeepSeek 多轮规范，在追加新 `role="user"` 消息或执行 `_compress_if_needed()` 时自动调用 `_strip_reasoning_content()` 清理历史思考块防止上下文膨胀。
- 模块 2 · 高缓存上下文窗口与预览放宽（AI/Harness 维度）：
  - `ctf_agent/config.py`、`ctf_agent/core/slim_runner.py`：新增可配置 `slim_max_tool_result_lines`（默认 `100`，取代硬编码 `40`）；更新 `config/agent.advisor.json` 与 `config/arena/agent.json` 为高缓存阈值 `slim_compress_chars=160000`、`slim_compress_prompt_tokens=96000`、`slim_max_tool_result_chars=8000`、`slim_max_tool_result_lines=100`；在 `config/models.tiered.json` 与 `config/arena/models.json` 新增 `deepseek-flash-thinking` 模型与 `thinking_executor` 角色，并将 `config/arena/schedule.json` 的 `wave2_role` 设为 `thinking_executor`（Wave 1 快扫 → Wave 2 深度思考分阶段策略）。
- 模块 3 · DeepSeek 官方原生 `Search` / `Fetch` 接入（工具能力维度）：
  - `ctf_agent/tools/web_search.py`：`web_search_provider` 新增 `"deepseek"`（默认仍 `enable_web_search=False`，复用 `CTF_MODEL_API_KEY` Bearer 鉴权），支持 `POST https://api.deepseek.com/v1/tools/search` 与可选 `fetch_url`（`POST https://api.deepseek.com/v1/tools/fetch` 返回 Markdown 摘要）；新增 `validate_public_fetch_url()` 对 `fetch_url` 同样代码侧硬拒私网/回环/链路本地 IP、本地后缀、当前 `Scope` 靶机与平台域名，全部结果截断 ≤4KB 且严格标为 `ObservationSource.LOCAL_DERIVATION`（`advisory_only`）。
- 验收：新增 `tests/unit/test_model_thinking_and_cache.py`（6 项）与 `tests/contracts/test_web_search.py` DeepSeek 原生 Search/Fetch 及 `fetch_url` 守卫测试，更新 `tests/contracts/test_scheduler.py` 与 `tests/integration/test_slim_runner.py` 预览行数测试；全量非嵌套回归 **194 passed / 0 failed**（主套件 187 + `test_workbench.py` 非嵌套 7），依赖方向合同 5 passed，`SECRET_CHECK_CLEAN=True`。

69. **压缩精准触发、外脑简报脱盲与宿主机工具链客观探测（2026-12-01）**

- 背景：对 `f2-05` 思考版（0/1，但真实缓存命中率达 91.31%）与多题遥测的脱敏复盘定位出三项通用瓶颈：① 真实 `prompt_tokens` 最高仅 82.5K（未到 96K 压缩线），却因 `total_chars > 160K` 计入 612K `reasoning_content` 字符提前触发 6 次压缩，每次将 KV Cache 命中率从 99.4% 击穿到 6.9%–10% 且在 `group_sizes` 计算中过度丢弃最近轮次；② Agent 全程 `notes.update=0` 时，外脑 3 次会诊仅收到 893–1460 tokens 空壳简报而彻底失明；③ 宿主机缺少 `gdb`/`strace`/`ltrace`/`radare2`/`patchelf`/`pwntools`/`ROPgadget`，且初始提示未告知实际已装工具清单导致盲调不存在命令（如连续 5 次调 `gdb` 失败）。
- 通用改造（`ctf_agent/core/slim_runner.py`，零新增工具、零额外模型调用）：
  - **精准压缩触发**：新增 `_message_chars_without_reasoning()`；当 API 已返回真实 `prompt_tokens > 0` 时仅以 `prompt_tokens > slim_compress_prompt_tokens` 为主触发条件（非思考字符超过 `2×` 阈值作极端兜底），无 `prompt_tokens` 时退化到非思考字符阈值；`group_sizes` 同样排除即将剥离的 `reasoning_content` 避免误丢最近轮次。
  - **外脑简报脱盲**：`_build_advisor_messages()` 保持严格 2-message（`[system, user]`）鲜眼契约，新增 `_list_workspace_files()`（仅文件名与字节大小）与 `_extract_recent_advisor_context()`（自动蒸馏最近 ~6–8 轮脱敏工具输出摘录与思考/分析尾段），并将简报上限由 `6500` 放宽至 `14000` 字符。
  - **客观工具链探测**：新增进程级缓存的 `_detect_workbench_capabilities()`（纯标准库 `shutil.which` + `importlib.util.find_spec`），在启用 `workbench.run` 时于 `_initial_user_message()` 注入真实可用的 `workbench_tools`（`cli` + `python_libs`）清单。
- 验收：在 `tests/unit/test_model_thinking_and_cache.py` 新增 2 项精准压缩、外脑脱盲与工具探测测试，全量非嵌套回归 **196 passed / 0 failed**（主套件 189 + `test_workbench.py` 非嵌套 7），依赖方向合同 5 passed，`SECRET_CHECK_CLEAN=True`。






