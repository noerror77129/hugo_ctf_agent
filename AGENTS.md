# Implementation guidance

Read `设计方案.md` in full before implementing this project. It defines the module responsibilities, data contracts, trust boundaries, milestones, and acceptance criteria.

- Implement M0 before M1; do not build the full organization as separate model agents.
- Keep the prime-minister decision loop single-threaded initially. Modules for execution, tools, model routing, policy, platform, memory, and storage are services with explicit contracts.
- M0 includes deterministic extraction from complete raw observations, structured evidence provenance, plugin contract tests, and official-verdict reconciliation. Never submit a flag solely from model text.
- M1 includes an explicit model capability registry and compatible, audited failover; never silently fall back to another model.
- M2 adds a non-LLM competition scheduler across independent single-task runs. Enforce the platform's instance-slot limit and compare scheduling against a simple baseline.
- Use the old project at `/home/yuguo/sec-breachpoint` only as a source of behavioral examples and regression cases. Do not copy its large solver, runner, logs, historical answers, or credentials.
- Default to offline mocks and explicitly authorized local test targets. Do not run against a live target or competition platform without clear authorization and configuration.
- Add focused contract and end-to-end tests for each milestone. Never equate a model's claim with platform-verified completion.
- When deviating from the design, record the reason and the measurable benefit; prefer a smaller working implementation.

## 通用能力原则（硬规则）

能力提升必须从可迁移的通用能力出发。禁止针对具体题目写死端点、参数、key、凭据、路径、攻击链、flag 或答案，也禁止按题目 ID/目标特征/域名/端口分支。用某道题的失败做分析是允许的，但只能从中提炼通用机制（工具能力、harness 约束、架构与解题方法）；把“这题应该打 `/xxx`”或“这题的 key 是 yyy”写进代码、提示词、字典、测试或配置，等同于内置答案/作弊——即使能提高单题分数也不接受。

每次能力变更必须说明属于哪个维度，并给出通用性验证：

1. **工具不足**：缺少获取某类证据/信息的工具接口（例如结构化表面提取、响应对比、通用枚举、会话验证、非 HTTP 服务）。工具必须对任意授权目标成立，不包含题目特征。
2. **AI/harness 约束**：上下文传递、脱敏边界、提示约束、止损/换方向、任务预算、证据可见性等。不得靠“让模型更聪明”掩盖 harness 缺陷；应让正确行为容易发生、错误行为被代码约束。
3. **项目架构/解题方法**：黑板状态模型、工作状态/表面/契约/尝试记录、任务分解、方向级预算、策略层、可观测性与评测。优先修通用状态传递与进展判定，而不是加题集特判。

每项变更需在**未参与开发的新题集**（或等价的合成/回放 fixture）上做对照：固定模型、预算、范围与提示策略，报告解出率、token/调用成本、无进展循环和失败分布。没有可重复的通用收益，或引入明显维护负担的改动，不进入默认路径。

## 多步骤方案执行与交接规范

- **超过 3 步先写文档再执行**：凡方案设计或实施流程超过 3 步的任务，动工前必须先在 `docs/` 下编写详细的执行方案文档（命名采用中文 + 日期，如 `docs/<主题>-YYYY-MM-DD.md`）。
- **文档内容尽量详细、可无缝交接**：文档须写清设计目标、关键方案细节、涉及文件清单、分步执行项、验收方式，并维护明确的进度追踪表/复选框（`[x]` 已完成、`[-]` 进行中、`[ ]` 未开始）与“当前接手入口”。
- **每完成一步即时回写进度**：每完成一个步骤（或关键子项），立刻更新文档中的完成度标记、已修改文件、测试验证结果及下一步起点，确保即使中途异常中断，后续接手的 AI 也能准确知道已完成什么、下一步从哪里继续。
- **全部完成后删除文档**：当所有步骤执行并验收完毕后，删除该临时方案执行文档（若用户明确要求保留归档则除外）。

## 靶场运行复盘与上下文卫生规范

在分析 `runs/` 中的基准/比赛运行记录以优化框架通用能力时，遵循“结构化聚合优先、最小脱敏片段、按模块拆分上下文”的原则（既减少 Token 消耗和单题过拟合，也能避免上下文堆积原始靶场内容导致误判中断）：

- **优先做结构化指标聚合，不整段读原始日志**：复盘 `blackboard.sqlite3` 或 `runs/logs/` 时，先通过 SQL/Python 脚本提取**去载荷、去原始命令与目标原文**的指标摘要——包括运行状态与 `stop_reason`、各 `tool_id` 成功/失败/超时分布、token 与耗时、`round_plan` 与 `round_plan_invalidated` 次数、`task_contract_failed` / `action_rejected` / `decision_rejected` 的原因码分布、事实类型统计与事件状态机流转。
- **按需抽取最小结构特征**：排查解析、截断或契约问题时，仅查看字段名、字节长度、HTTP 状态码、错误码、脱敏后的结构骨架或短样本，不把整份靶机请求日志、响应全文或具体利用载荷直接读入对话。
- **复盘与实现解耦、按模块分短会话**：完成日志指标复盘后，将结论与分步改造计划写入 `docs/` 文档，再在聚焦的短会话中按模块逐项落地（如编排调度、策略校验、解析清洗、传输抽象、离线 mock 单测分别推进）；不要在已堆积大量运行日志的长会话里直接连续改造多个底层工具。
- **聚焦通用工程契约**：代码实现、注释与测试只关注通用状态机、Schema、`ScopeChecker` 授权校验、脱敏边界与离线 mock 合同测试，避免在对话、文档或测试中保留具体靶场载荷细节。
