---
name: web-proxy-smuggling
description: 反代/网关路径归一化、Host 注入、请求走私、缓存投毒与访问控制绕过。
triggers: proxy, gateway, nginx, ingress, cache, host, x-forwarded, path, normalize, smuggling, 网关, 反代
tech: nginx, apache, envoy, haproxy, traefik, caddy, nodejs, java, python
stages: hypothesis, exploit
priority: 80
---

# 反代 / 网关 / 走私手册

## 触发指纹
- 响应头 `Via`、`X-Cache`、`Server: nginx`，或网关返回统一 403/404。
- 路径被“关键字”拦截，但后端路由可能按不同规则归一化。
- `X-Forwarded-*`、`X-Original-URL`、`X-Rewrite-URL`、`Host` 可影响路由。

## 最小区分性差分检测表

| 检测 | 操作 | 支持信号 | 否定信号 |
|---|---|---|---|
| 路径归一化 | `/..;/`、`//`、`%2f`、`%252f`、尾斜杠、大小写 | 绕过网关命中后端 | 统一拒绝 |
| 覆盖头 | `X-Original-URL`/`X-Rewrite-URL`/`X-Forwarded-Prefix` | 路由变化 | 忽略 |
| Host 注入 | 改 `Host`/`X-Forwarded-Host` | 绝对 URL/缓存/密码重置变化 | 固定校验 |
| 请求走私 | CL/TE 冲突、双 CL、TE 变体 | 前后端解析差异 | 一致拒绝 |
| 缓存投毒 | 不可缓存头/参数/键混淆 | 缓存了攻击者响应 | 按用户隔离 |
| 方法绕过 | GET/POST/HEAD/OPTIONS/override 头 | 绕过方法级鉴权 | 统一拒绝 |

## 操作步骤
1. 先建立网关基线：直接访问、带/不带 Cookie、已知不存在路径；识别网关错误页与后端错误页差异。
2. 路径归一化矩阵：对同一后端路由尝试编码、`/..;/`、`//`、尾斜杠、大小写、点段；只改变路径形状。
3. 覆盖头：逐个加 `X-Original-URL`、`X-Rewrite-URL`、`X-Forwarded-Prefix`、`X-Forwarded-Host`，对比状态/长度/正文哈希。
4. Host 注入：改 Host 观察绝对 URL、重定向、缓存键、邮件链接；只在授权目标上验证。
5. 走私：用受控后端/回连验证 CL/TE 差异；不要对生产网关做破坏性长连接。
6. 缓存：检查 `Cache-Control`/`Vary`/`Age`；尝试参数/头/路径键混淆，确认是否缓存了敏感响应。
7. 所有绕过都要回到“是否真的触达后端并拿到不同数据”的验证。

## 工具配方
- `http.compare`：同一路径的不同归一化/覆盖头成对对比。
- `http.probe`：有界探测网关/后端差异路径。
- `workbench.run`：原始 socket 构造 CL/TE 变体、观察响应。

## 止损/换轨
- 所有归一化/覆盖头/Host 变体均返回统一网关错误，且无长度/哈希差异 → 转向应用层参数。
- 走私测试可能影响连接池/其他用户；没有隔离环境时停止。

## 常见误区
- 只改一个编码就放弃。
- 把网关 403 当接口不存在。
- 在生产网关上做无界走私/缓存投毒。
