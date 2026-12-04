---
name: chain-privesc
description: Linux/容器提权：SUID/Capabilities/Cron/Docker/环境变量/挂载逃逸与只读验证。
triggers: privesc, sudo, suid, capabilities, cron, docker, container, root, privilege, 提权, 逃逸
tech: linux, docker, systemd, sudo, suid
stages: chain, exploit
priority: 86
---

# 提权 / 容器逃逸手册

## 何时用
已有低权命令执行/Shell，剩余 Flag 在 root、宿主、其他容器或受保护目录。

## 启动检查
1. 身份与环境：`id`、`sudo -l`、`uname -a`、`cat /etc/os-release`、容器标记（`/.dockerenv`、cgroup）。
2. 可写路径：`/tmp`、工作区、上传目录、日志、cron、systemd。
3. 不要一上来跑重型枚举脚本；按“高信号、低噪声”顺序检查。

## 最小区分性差分检测表

| 检测 | 操作 | 支持信号 | 否定信号 |
|---|---|---|---|
| sudo | `sudo -l` 看 NOPASSWD/可执行命令 | 可提权命令 | 需密码/无权限 |
| SUID/SGID | 查 unusual SUID，核对 GTFOBins | 可执行逃逸 | 仅标准程序 |
| Capabilities | `getcap -r /` | cap_setuid/dac_read_search 等 | 无 |
| Cron | 可写 cron/脚本/目录 | 以高权执行 | 只读 |
| Docker | socket/挂载/特权 | 宿主控制 | 无 socket |
| 环境/配置 | root 进程读取的配置/凭据 | 可写/可读敏感文件 | 无 |
| 内核 | 版本与已知漏洞 | 可利用 | 已修补 |

## 操作步骤
1. `sudo -l`：对允许的命令查 GTFOBins 等价逃逸；优先只读命令（`cat /flag`）。
2. SUID/Capabilities：用 `find / -perm -4000`/`getcap` 找异常项；不要盲目执行未知二进制。
3. Cron/systemd：找可写脚本/目录/服务文件；确认执行用户与周期。
4. Docker：检查 `/var/run/docker.sock`、特权容器、宿主挂载、`--privileged`；只在授权环境验证。
5. 配置/凭据：读 root 进程可读的配置、环境、日志、备份；找明文口令/密钥。
6. 内核/提权 exploit：先核对版本与补丁，再选最小利用；落盘脚本、保留回滚。
7. 拿到 root 后先读目标 Flag/凭据，再继续链式盘点。

## 工具配方
- `workbench.run`：`id`/`sudo -l`/`find`/`getcap`/`crontab`/`docker` 只读检查。
- `session.pty`：持久 shell、交互式提权、gdb。
- `ssh.exec`：授权 SSH 会话的明文输出。

## 止损/换轨
- sudo/SUID/Capabilities/Cron/Docker 均无可写/可利用项 → 转向配置/凭据/内核。
- 利用需要破坏性操作且无回滚 → 停止，记录边界。

## 常见误区
- 直接跑大型枚举脚本，噪声大/超时。
- 看到 SUID 就执行，不核对 GTFOBins 与参数。
- 忽略容器标记与宿主挂载。
