---
name: web-jwt-oauth
description: JWT/OIDC/OAuth/Session 深度验证：算法混淆、kid/jku 注入、弱密钥、重定向与令牌可塑性。
triggers: jwt, oauth, oidc, token, bearer, session, cookie, authorization, 登录, 会话
tech: java, python, nodejs, php, go, jwt, jose, spring, django, flask, express
stages: hypothesis, exploit
priority: 86
---

# JWT / OAuth / Session 深度手册

## 触发指纹
- `Authorization: Bearer eyJ...`、Cookie 中出现三段式 Base64URL。
- `/oauth/authorize`、`/oauth/token`、`/callback`、`redirect_uri`、`state`、`code`。
- 前端 `localStorage` 存 token；网关按 JWT 中的角色/租户字段授权。

## 最小区分性差分检测表

| 检测 | 操作 | 支持信号 | 否定信号 |
|---|---|---|---|
| 算法混淆 | 改 `alg` 为 `none`/`HS256`，保留或改签名 | 服务端接受 | 401/签名错误 |
| 空签名 | 删除第三段，保留尾部点 | 接受 | 拒绝 |
| kid 注入 | `kid` 指向已知文件/路径/空/`../../` | 服务端按路径取密钥 | 固定密钥 |
| jku/jwk 注入 | `jku`/`jwk` 指向可控 URL/密钥 | 服务端拉取密钥 | 忽略头 |
| 弱密钥 | 离线用通用弱密钥字典验证 HS256 | 验证成功 | 无命中 |
| 过期/撤销 | 改 `exp`、注销后重放 | 仍接受 | 正确失效 |
| 身份字段 | 改 `sub`/`role`/`tenant` 后重签 | 横向/纵向越权 | 服务端二次校验 |

## 操作步骤
1. 解析 header/payload，记录 `alg`、`kid`、`jku`、`iss`、`aud`、`exp`、角色、用户/租户 ID；不要只 Base64 解码就宣称漏洞。
2. 先建立合法基线：正常 token、删除签名、改一个非关键字段；确认服务端到底校验什么。
3. 算法混淆：`alg=none`、RS256→HS256、大小写变体、空签名；只有服务端接受才继续。
4. kid/jku：检查是否按 kid 取密钥、是否允许外部 URL、是否路径穿越；用受控密钥/URL 验证。
5. 弱密钥：从 `jwt_weak_secrets.txt` 离线验证；不要在线爆破。
6. OAuth/OIDC：检查 `redirect_uri` 白名单（前缀/子域/路径穿越/开放重定向）、`state` 缺失、code 重放、PKCE 缺失、scope 提升。
7. 会话：登录/注销/改密后 token 是否失效；Cookie 的 `HttpOnly/SameSite/Path/Domain` 是否可绕过。

## 工具配方
- `http.compare`：合法 token vs 改动 token，对比状态/长度/正文哈希。
- `workbench.run`：Python `jwt`/`PyJWT` 离线解码、重签、弱密钥验证。
- `browser.act`：观察 SPA 如何存 token、刷新 token、跳转 OAuth。

## 止损/换轨
- 算法、kid/jku、弱密钥均被拒绝，且改 payload 后签名校验失败 → 转向授权逻辑/IDOR。
- 只看到 Base64 可解码、没有“服务端接受改动后 token”的证据 → 不算 confirmed。

## 常见误区
- 只改 payload 不重签，看到 401 就放弃。
- 把前端路由守卫当服务端鉴权。
- 忽略 token 在 Header/Cookie/Query 多处传递的差异。
