---
name: web-bot-review
description: 系统化排查异步审阅/管理员 Bot 触发链、CSP/同源边界，以及无公网环境下通过站内存储回读或同网段回调取数。
triggers: bot, admin bot, xss, csp, report, review, headless, puppeteer, playwright, dom, cookie, csrf
tech: html, javascript, chrome, puppeteer, playwright, nginx
stages: recon, hypothesis, exploit
priority: 82
---

# 异步审阅、Bot 触发与无公网结果回传

## 何时用
业务存在“举报/提交审阅/分享链接/富文本预览/管理员查看工单/服务端截图或导出 PDF”功能，或存在 XSS/CSRF/XS-Leak 需要从高权限浏览器会话取数时使用。

## 步骤
1. **确认审阅机制与执行上下文**：
   - 通过响应耗时、状态变化、阅读计数或源码确认后台是否存在 Headless 浏览器访问，以及访问时的域名、端口、Origin 和初始 Cookie。
   - 采集目标页面的 `Content-Security-Policy`、Cookie 属性（`HttpOnly`、`SameSite`、`Path`）、前端消毒配置（如 DOMPurify / Markdown 选项）与全局 JS 配置对象。
2. **无公网环境下的结果回传方案（切勿依赖外部公网域名）**：
   - **方案 A — 站内存储回读（首选，最稳）**：在审阅会话中利用其同源高权限身份 `fetch()` 受保护接口或管理页面，直接调用站内合法的写接口（发笔记、改个人简介、发表评论、上传草稿或发私信）把结果写回当前普通账号可读的位置，随后再用普通账号读回。
   - **方案 B — 同网段直连回调**：在直连网络模式下检查 `$CALLBACK_IP`，用 `workbench.run` 在 `0.0.0.0:<空闲端口>` 起一个短时监听服务，先发最小静态资源请求确认靶机 Bot 能否连通本机，再进行数据回传。
3. **绕过消毒与 CSP 的结构化核查**：
   - 区分 HTML 注入、属性上下文、JS 字符串上下文与 DOM 槽位（`innerHTML`、`location`、`postMessage`、`eval`）。
   - 对照解析差分：SVG/MathML 命名空间差异、DOM Clobbering（覆盖全局对象或表单属性）、CSP 中允许的同源 JSONP/脚本上传点、`base-uri` 缺失或 `script-src` 宽泛配置。
   - 若为服务端导出 PDF/截图组件，核查是否加载本地或回环地址资源（结合 `web-ssrf` 验证）。

## 验证动作
- 先验证“Bot 确实访问了目标页面且脚本/请求被触发”（站内留痕或本机收到 1 次请求），再构造完整取数链，不要把“无回显”直接判成“没漏洞”。

## 停止条件
- 确认提交内容经严格编码且无任何执行/同源交互通道（且非服务端渲染 SSRF）时，转回服务端逻辑与认证面。

## 常见误区
- 在断公网的托管容器里把回调地址写成外部公网域名，导致脚本其实已执行但永远收不到回传。
- 看到 Cookie 带 `HttpOnly` 就放弃 XSS，忽略了直接同源 `fetch` 管理接口并站内写回即可绕过 `HttpOnly`。
