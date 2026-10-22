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
