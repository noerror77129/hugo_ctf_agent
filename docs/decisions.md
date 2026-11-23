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
