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
