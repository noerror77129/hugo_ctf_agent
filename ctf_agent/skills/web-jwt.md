---
name: web-jwt
description: 检查 JWT/session 的算法、密钥、kid/jku 注入、过期与角色字段，先验证令牌可塑性再提权。
triggers: jwt, token, session, cookie, authorization, bearer, 登录, 会话
tech: java, python, nodejs, php, go, jwt, jose
stages: hypothesis, exploit
priority: 78
---

# JWT 与会话安全

## 何时用
登录后拿到 JWT、Bearer token、签名 Cookie，或页面/接口按 token 中的角色/用户 ID 授权时。

## 步骤
1. 解析 token 结构（header/payload/signature），记录算法、kid、jku、iss、aud、角色、用户 ID、过期时间；不要直接改业务字段就提交。
2. 先做基线：合法 token、去掉签名、修改一个非关键字段，观察是否仍被接受；确认服务端校验强度。
3. 检查算法混淆：`alg=none`、RS256→HS256、空签名、大小写变体；仅在服务端接受时继续。
4. 检查 kid/jku/jwk 注入：路径穿越、外部 URL、可控密钥；确认服务端是否按 kid 取密钥。
5. 检查弱密钥：用常见字典离线验证签名；不要在线暴力。
6. 检查会话固定/续期/注销：token 是否在改密/注销后失效；Cookie 的 HttpOnly/SameSite/Path 是否可绕过。
7. 只在拿到“另一角色/另一用户”的数据或动作时判定 confirmed；仅仅 token 可解析不算。

## 验证动作
- 修改后的 token 被服务端接受并返回不同身份的数据。
- `alg=none`/算法混淆后签名校验被跳过。
- 弱密钥离线验证成功，且用该密钥签出的 token 被接受。

## 停止条件
- 算法、kid、jku、弱密钥均被拒绝，且修改 payload 后签名校验失败。
- 会话在敏感操作后正确失效。

## 常见误区
- 只改 payload 不重签，看到 401 就放弃。
- 把 Base64 可解码当成漏洞。
- 忽略 token 在 Cookie/Header/Query 多处传递的差异。
