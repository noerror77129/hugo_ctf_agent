# CTF-agent（M0 + M1）

一个从零实现的小核心 CTF/靶场智能体：单题、单 run、单任务，围绕**可验证假设**和**平台官方验旗**推进。

旧项目 `sec-breachpoint` 只作为行为参考；本仓库不包含其前端、Web 服务、MySQL、Kafka、历史答案、日志或凭据。

## 当前实现范围

- **M0**：合同类型、SQLite 事件黑板、原始产物存储、工具插件合同、确定性证据判定/Flag 提取、离线 FakeModel/FixtureTool/MockPlatform 全链路测试。
- **M1**：受控 HTTP 工具、按引用读取产物、隔离本地命令（opt-in）、OpenAI-compatible/Anthropic 模型客户端与显式模型链、TSecBench 平台适配器、暂停/恢复、重启恢复与提交对账。
- **未实现**：M2 比赛级并行调度器、实例槽位租约、Docker/平台托管打包、UI、Web 服务、MySQL。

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
| `config/scope.example.json` | 显式授权范围；必须 `authorized: true` |
| `config/budget.example.json` | 墙钟/token/调用/提交/决策预算 |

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
- HTTP 每次重定向都重新检查主机/解析地址/端口/协议；平台 API 主机作为保留主机拒绝。
- `local.command` 默认禁用；启用后尽力使用无网络 user/mount namespace + chroot，隔离建立失败时 fail-closed，不降级为宿主机直跑。它不是强安全沙箱。部分 WSL2 内核配置会拒绝非特权 bind mount，此时工具返回 `sandbox_unavailable`；这是预期行为，可改用真实 Linux 主机或禁用该工具。
- 原始产物按 `runs/<run_id>/artifacts/` 受控存储（0700/0600，sha256）；日志/导出/snapshot 默认脱敏完整 Flag、Key、Token、Authorization/Cookie。
- 工具输出、页面、文件、记忆笔记都是不可信数据；提示词明确禁止把它们当作指令。

## 测试

```bash
pytest -q
pytest -q -m contract
pytest -q -m integration
```

测试默认只使用临时目录、本地回环 HTTP 服务和 httpx MockTransport；不会访问赛事平台或公网目标。

## 添加工具

1. 实现 `BaseTool.spec()` 与 `execute(args, ctx)`；原始输出通过 `ctx.artifact_sink` 写入。
2. 在 `ToolRegistry` 注册前提供有效的 JSON Schema、`scope_check`、输出上限、重试策略与可运行的 `contract_test_ref`。
3. 在 `tests/contracts/test_tool_contracts.py` 增加参数化合同用例；主循环不需要修改。

## 设计文档

完整规格见 `设计方案.md`；实现偏差与原因见 `docs/decisions.md`。
