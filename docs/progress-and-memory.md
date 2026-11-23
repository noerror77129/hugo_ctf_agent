# 官方进展续时与翰林院

能力维度：续时与建议约束属于 AI/harness；经验合同、来源、生命周期和检索属于项目架构／解题方法。没有新增常驻 Agent、隐式模型回退或比赛调度器。

## 配置

旧预算文件继续使用固定总时长。选择 `config/budget.progress30.json` 开启 30 分钟无新增 flag 窗口，不设整题累计时长上限。即使六个 flag 累计需要超过两小时，只要每次新增官方 flag 都在当前窗口内，就可以继续。所有 token、费用、模型调用、工具调用、提交和决策额度保持独立，不随 flag 重置。

可以在完整预算文件中配置下列时间字段：

```json
{
  "max_wall_seconds": null,
  "flag_idle_seconds": 1800,
  "competition_deadline": "2026-12-01T12:00:00+08:00"
}
```

`max_wall_seconds` 为 `null` 或省略时不限制整题总时长，此时必须配置 `flag_idle_seconds`。旧的固定总时长模式仍受支持，也可显式同时设置两种约束。`competition_deadline` 可省略；配置时必须包含时区。绝对比赛截止时间不受暂停影响。flag 窗口及可选总时长沿用现有活动时间语义：暂停时冻结，未暂停的进程中断时间照常计费。首个 flag 或两个 flag 之间本来就需要超过窗口时间时，应显式增大窗口。

在已配置模型、平台与授权范围的环境中使用：

```sh
ctf-agent run --config config/agent.hanlin.example.json \
  --challenge "$CHALLENGE_ID" --scope "$AUTHORIZED_SCOPE_FILE" \
  --budget config/budget.progress30.json
```

`agent.hanlin.example.json` 显式启用召回和候选采集。也可以在现有 agent 配置中加入：

```json
{
  "memory": {
    "enabled": true,
    "capture_enabled": true,
    "max_suggestions": 3,
    "max_trial_calls": 4,
    "max_trial_seconds": 60,
    "trial_budget_fraction": 0.15
  }
}
```

两个开关互相独立。默认关闭，既有比赛配置不自动启用：真实模型在独立题集上的收益仍需验证，合成回放不能替代这个条件。

## 续时、对账和恢复

初始窗口从 run 启动开始。官方累计数量超过本 run 基线和已记账高水位时，从该次官方进展的观察时刻重置窗口。一次回执包含多个新 flag 时只重置一次，不累加多个窗口。

`accepted` 回执与续时在同一个 SQLite 事务中提交；官方进度对账走同一入口。接受但未返回累计计数时，使用已审计提交前计数及本次新增数量。重复回执、重复候选、模型文字、拒绝和未确认提交不能单独续时。对账明确确认累计增加时可以续时，但不会把未知候选强行标为 accepted。

原始开始时间和资源消耗不变。恢复使用持久化的 `run_flag_clock`，不会赠送新窗口。进程在保存回执后、更新累计进度前退出，原验收时间仍存在。历史回执补应用时按暂停事件还原当时活动时间。

窗口过期后才出现的新进展会更新官方成绩，但不会复活运行；有原始时间的期限内回执可恢复其已经获得的窗口。最终可用时间取已配置时间约束的最小值；没有总时长上限时，`hard_wall_seconds_remaining` 显示为 `null`。模型与工具统一使用有限的 `wall_seconds_remaining`。外层基准看门狗仅在显式配置总时长时设置固定进程超时；无总上限时依赖运行内的无进展窗口与比赛截止检查，不另加累计时长上限。

官方新增 flag 也计入对应任务方向的进展，避免续时后被旧停滞计数误停；重复回执不计。`status`、`export` 和模型 snapshot 显示独立剩余时间及 `last_flag_progress_at`。事件包括 `flag_window_renewed`、`flag_window_not_renewed`；超时原因区分 `wall_clock`、`flag_idle`、`competition_deadline`。

## 候选生成与审核

翰林院与 run 共用黑板。不同 run 使用同一个 `state_dir` 才能共享发布方法。跨题召回不输出旧题目／实例、原始响应、会话、凭据或请求参数；原始来源引用保留在操作者可审计的 `memory_sources` 表中。

方法的严格合同包含摘要、适用前提、最小验证步骤、反证、不适用条件、替代方向、通用标签和实际验证过的工具能力。

采集入口：

1. 开启采集时，兵部可在已有 `done` 响应中附最多三项 `method_proposals`，不增加模型调用。引用当前可见的 action/artifact，或已验证 fact/claim；前两者必须由代码关联到当前 run 的已验证记录。
2. 运行退出时，从已验证来源生成保守的验证方法候选。最终 flag 导致任务直接退出、没有下一轮模型总结时，也能保留来源。这个兜底描述证据验证过程，不宣称自动理解完整解题机制；具体方法仍需有来源的提案和审核。

来源必须有同 run/instance 的完整原始目标产物、成功采集动作和正确哈希。flag 或仅脚本来源还需匹配的官方回执及其原始产物。模型文字、截断片段、错误工具结果或其他实例资料不能作为发布依据。一次成功 flag 不会自动证明之前所有动作有效。

候选入库前移除已知目标值、flag、操作方密钥以及可识别的地址、路径和长令牌。发生移除，或存在代码／字面配方、越权指令、无依据能力时，记录错误并阻止发布；修正后重新提案。正则检查与人工审核配合使用，不宣称自动识别任意隐藏秘密或证明自然语言方法的普适性。

```text
quarantined -> published -> retired
            -> rejected
```

自动候选不直接进入召回库。发布前重新验证来源、哈希与通用内容，并要求审核者和审核说明。方法按指纹去重，来源独立记录；状态变化增加 revision 并写审计事件。修改方法内容需要新候选，旧版本可退役。

## 操作者命令

命令只操作本地黑板，不连接比赛平台；发布接口没有注册成模型工具。

```sh
ctf-agent memory list --status quarantined --state-dir runs
ctf-agent memory show "$MEMORY_ID" --state-dir runs
ctf-agent memory capture "$RUN_ID" --state-dir runs
ctf-agent memory propose "$RUN_ID" --file "$METHOD_PROPOSAL_JSON" --state-dir runs
ctf-agent memory publish "$MEMORY_ID" --reviewer "$REVIEWER" \
  --note "Reviewed generic premises and original evidence." --state-dir runs
ctf-agent memory search --query "response comparison" --state-dir runs
ctf-agent memory retire "$MEMORY_ID" --reviewer "$REVIEWER" \
  --note "Retired after the supported capability contract changed." --state-dir runs
```

也支持 `memory reject`，审核参数同发布。各子命令支持 `--config`，使用其中的 `state_dir`。`search --run-id` 额外应用该 run 的拒绝记录与试用预算。

提案 JSON 为 `{"method": {...}, "evidence_ids": [...]}`，完整 Schema 见 `ctf_agent/memory/contracts.py`。证据 ID 必须来自实际运行，不能伪造来源。

## 经验可拒绝，独立路线可继续

只对已发布方法做有界关键词／中文双字召回。查询结合目标与最近事实，按当前工具集合过滤，每次最多五条、默认三条。没有知识时返回空列表。这个版本没有向量库、经验代码执行或自动生成工具。

召回条目固定 `advisory_only=true`、`is_current_fact=false`。`validated` 表示来源经过审核；`validation_scope` 明确当前适用性仍需验证。来源输出方法 ID 与 revision，不注入旧实例事实。

丞相可以忽略建议。引用时可声明 `memory_id`、`memory_disposition`（`use/adapt/defer/reject`）和原因。拒绝／暂缓只在当前 run 抑制该条建议，其他 run 不受影响。当前证据可以直接否定前提，无须先完整复现旧路线；旧 primitive carryover 提示也采用这个原则。

采纳／适配时，代码限制每方法累计验证调用与时间，以及整个 run 的试用预算比例。默认每方法 4 次调用、60 秒，全部方法合计不超过整题工具预算与时间参考值的 15%；有总时长上限时以总时长为参考，无总上限时以一个无进展窗口为参考。比例不能超过 50%，为独立探索保留资源。这只限制经验试用，不限制整题累计时间；续期不会清零经验试用的累计消耗。

任务执行前预留预算，完成后按实际结算；崩溃或结果未知时保守保留预留消耗，重启不能清空账本。耗尽只停止召回建议，不封禁其工具或整个技术方向。没有经验归因的新方案仍可按普通约束执行；原有重复动作／停滞限制继续有效。

反馈只记录观察到信息、无信息、执行不确定，不把超时当成方法反例，也不因为字节变化就自动发布经验或标记方法已证实。

## 通用性评测

```sh
HANLIN_PROGRESS_REPORT=docs/evaluations/hanlin-progress-synthetic.json \
  .venv/bin/pytest -q tests/evaluation/test_hanlin_progress_comparison.py
```

报告对三组未用于开发的 seed、三类场景进行四组配对：固定总时长／可续期窗口，分别关闭／开启经验。模型实现、范围、提示策略及资源额度固定；经验在测试前冻结。覆盖适用迁移、表面相似但旧方法失效、无解负例。

报告官方解出率、flag 增量、token 估计、模型／工具调用、活动时间、重复原始响应及失败分布。经验只在相同时间策略内比较；额外时间带来的收益单独报告。

这是固定合成策略的控制机制回放，不能证明真实 LLM 解题收益。零账单成本也不表示部署免费。默认开关保持关闭，待真实模型在独立题集上重复对照后决定是否开启；合同和端到端测试不替代该实测。
