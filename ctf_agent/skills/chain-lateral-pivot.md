---
name: chain-lateral-pivot
description: 多跳链题：内网拓扑发现、凭据复用、SOCKS/端口转发与会话保活的稳定打法。
triggers: pivot, lateral, internal, network, ssh, tunnel, socks, proxy, 内网, 横向, 跳板, 多跳
tech: linux, ssh, socat, proxychains, nmap, docker
stages: chain, exploit
priority: 88
---

# 横向 / 多跳链手册

## 何时用
已拿到第一个 Flag 或一个目标侧执行原语，但剩余 Flag 在另一台内网主机、另一个容器、或更高权限账户上。

## 启动检查
1. 确认当前据点：命令执行/文件读取/SSH/数据库/WebShell 的稳定性与可复现脚本。
2. 目标侧网络信息：`ip addr`、`ip route`、`/etc/hosts`、`/etc/resolv.conf`、`/proc/net/arp`、环境变量、容器挂载。
3. 把发现的内网 host:port 写入状态/笔记；只访问授权范围内地址。

## 最小区分性差分检测表

| 检测 | 操作 | 支持信号 | 否定信号 |
|---|---|---|---|
| 内网可达 | 从据点访问内网 host:port | 连接/响应 | 超时/拒绝 |
| 凭据复用 | 用已获凭据试 SSH/DB/HTTP | 登录成功 | 失败/锁定 |
| 端口转发 | `socat`/SSH `-L`/`-D`/PHP relay | 本地端口可达 | 转发失败 |
| 容器逃逸 | Docker socket/挂载/特权 | 宿主文件/命令 | 隔离正常 |
| 会话保活 | 持久 PTY/后台进程 | 跨轮可用 | 进程被杀 |

## 操作步骤
1. 先做**只读**内网盘点：接口/路由/ARP/hosts/DNS，不盲扫宽网段。
2. 对每个内网服务做最小指纹：HTTP 头/标题、SSH banner、数据库握手；记录证据。
3. 凭据复用：用已获得的用户名/口令/token 试同协议/相邻服务；从配置/环境/日志中找候选。
4. 建立稳定跳板：优先 SSH `-L`/`-D`、`socat`、目标侧 PHP/Python relay；把转发命令落盘脚本。
5. 使用 `session.pty` 保持 SSH/交互会话；`workbench.run` 做有界内网探测。
6. 每跳都确认授权范围；新内网主机不等于自动获准，必须符合 scope/pivot 配置。
7. 拿旗后继续盘点新据点的凭据/配置，形成下一跳。

## 工具配方
- `session.pty`：持久 SSH、nc、socat、gdb、交互式 shell。
- `workbench.run`：`ip`/`route`/`arp`/有界端口探测、脚本化转发。
- `oob.listen`：验证反向连接/外带。
- `ssh.exec`：已授权 SSH 会话的明文证据。

## 止损/换轨
- 内网服务全部不可达且无新凭据 → 回到入口面找 SSRF/文件读取/配置泄露。
- 转发不稳定/进程被回收 → 改用 `session.pty` 保活或换协议。
- 目标侧命令执行被限制 → 先用文件读取/数据库/日志找下一跳。

## 常见误区
- 盲目扫描大网段，慢且越界。
- 拿到一个低权 shell 就停下，不盘点凭据/配置。
- 每次重连丢失状态；不落盘脚本/不使用持久会话。
