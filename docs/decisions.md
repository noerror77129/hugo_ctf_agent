# 实现决策记录

本文件记录与 `设计方案.md` 的实现细节偏差、原因和可测收益。设计中的职责边界和证据规则不变。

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
