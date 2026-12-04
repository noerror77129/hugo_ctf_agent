# Hosted image

该镜像用于 TSecBench 托管评测：启动后自动读取平台注入的
`BENCHMARK_TOKEN` / `BENCHMARK_BASE_URL`，生成网关模型配置，然后用 M2 调度器
（默认 3 槽、Wave 1 快扫 / Wave 2 深度思考）跑完全部题目。

## 必填环境变量

| 变量 | 说明 |
| --- | --- |
| `CTF_MODEL_API_KEY` | DeepSeek API Key（主执行 / 深度思考） |
| `ADVISOR_API_KEY` | CloudRouter API Key（外脑，默认 `glm-5.3`） |
| `BENCHMARK_TOKEN` / `BENCHMARK_BASE_URL` | 平台创建任务后自动注入，无需填写 |

## 可选环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `CTF_MODEL_BASE_URL` | `https://api.deepseek.com/v1` | 自动改写为 `http://api.deepseek.com.tsecbench.gw/v1` |
| `CTF_MODEL_NAME` | `deepseek-flash` | Wave 1 快速模型 |
| `THINKING_MODEL_NAME` | `deepseek-flash` | Wave 2 深度思考模型 |
| `ADVISOR_BASE_URL` | `https://console.cloudrouter.com.cn/v1` | 外脑地址，自动改写为 `http://console.cloudrouter.com.cn.tsecbench.gw/v1` |
| `ADVISOR_MODEL_NAME` | `glm-5.3` | 外脑模型名 |
| `TELEAI_API_KEY` / `TELEAI_BASE_URL` / `TELEAI_MODEL_NAME` | 空 | `ADVISOR_*` 的兼容别名 |
| `TELEAI_BASE_URL` | `https://api-maas.teleai.com.cn/v1` | 同样自动改写为网关地址 |
| `TELEAI_MODEL_NAME` | `xing4.1-preview` | 星辰模型名 |
| `THINKING_BUDGET_TOKENS` / `REASONING_EFFORT` | 空 | 思考预算 / 推理强度 |
| `HOSTED_TOOL_PROTOCOL` | `auto` | `auto` = 先试原生 tool_calls，网关不支持时自动切文本 fenced JSON；`native` = 只用原生；`text` = 只用文本 |
| `HOSTED_SLOTS` | `3` | 平台并发实例上限 |
| `HOSTED_TOTAL_WALL_SECONDS` | `28800` | 总墙钟（秒） |
| `HOSTED_WAVE1_ROLE` / `HOSTED_WAVE2_ROLE` | `executor` / `thinking_executor` | 两波模型角色；网关不支持 thinking 时可把第二波改成 `executor` |
| `HOSTED_INCLUDE_CHALLENGES` | 内置 7 题：`tch3-11,tch3-13,tch3-27,tch3-18,tch3-41,tch3-47,tch3-21` | 逗号分隔只跑指定题；设为 `all` 或 `*` 跑全部并清空内置白名单 |
| `HOSTED_EXCLUDE_CHALLENGES` | 空 | 逗号分隔，排除指定题 |
| `HOSTED_DRY_RUN` | `0` | 设为 `1` 只生成配置并退出 |
| `HOSTED_SKIP_PREFLIGHT` | `0` | 设为 `1` 跳过平台连通性预检（本地 dry-run 用） |

## 构建 / 导出

```bash
docker build -f deploy/hosted/Dockerfile -t ctf-agent-hosted:latest .
docker save ctf-agent-hosted:latest | gzip > dist/ctf-agent-hosted.tar.gz
```

镜像包统一输出到仓库内的 `dist/`（已加入 `.gitignore`，不会误提交）。

镜像内不包含 `.env`、`runs/`、`vpn/`、`tests/`、`docs/`，不含历史答题记录或密钥。

托管容器通常禁止嵌套 user namespace（`unshare`）。镜像默认开启
`slim_workbench_allow_unsandboxed`：沙箱不可用时直接在容器内执行脚本（容器本身
即隔离边界），目标流量仍经 NetBroker 代理转发并归档为 `target_direct` 证据。
本地运行默认仍 fail-closed，不受影响。
启动日志会输出 `SANDBOX_OK` / `SANDBOX_FAILED` 以及平台题目统计；若宿主容器禁止
嵌套 user namespace，`workbench.run` 将不可用，需要平台放开该限制。
