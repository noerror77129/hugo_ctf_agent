---
name: web-spa-dom-graphql
description: SPA/前端源码、DOM XSS、GraphQL、WebSocket 与隐藏 XHR 路由的深度测绘与验证。
triggers: spa, react, vue, angular, next, graphql, websocket, xhr, fetch, dom, xss, javascript
tech: react, vue, angular, nextjs, nuxt, express, graphql, nodejs
stages: recon, hypothesis, exploit
priority: 82
---

# SPA / DOM / GraphQL 手册

## 触发指纹
- 首屏 HTML 很薄、大量 `<script>`、`__NEXT_DATA__`、`ng-version`、`data-reactroot`。
- 源码映射 `.map`、打包 chunk、GraphQL 端点、WebSocket。
- 前端路由守卫隐藏管理页；XHR 中出现未在页面展示的 API。

## 最小区分性差分检测表

| 检测 | 操作 | 支持信号 | 否定信号 |
|---|---|---|---|
| JS 路由 | 下载 chunk，提取 fetch/axios/route/baseURL | 发现隐藏 API | 只有静态资源 |
| source map | 请求 `.map` | 可还原源码 | 404/统一页 |
| GraphQL | 内省/`__typename`/错误提示 | schema 暴露 | 禁用内省 |
| 批量查询 | alias/批量节点查询 | 绕过限流/越权 | 拒绝 |
| DOM XSS | 受控 payload 进入 `innerHTML`/`eval`/`location` | 执行/回连 | 转义 |
| WebSocket | 握手 + 消息结构 | 未授权订阅/命令 | 拒绝 |

## 操作步骤
1. 用 `browser.act(action="goto")` + `network_log` 抓首屏 XHR/Fetch/WS；`dom_summary` 提取表单/链接/脚本/输入。
2. 下载并检索 JS chunk：`fetch`、`axios`、`XMLHttpRequest`、`baseURL`、`/api/`、路由表、权限判断。
3. 请求 source map；还原路由与隐藏页面；注意前端守卫不等于服务端鉴权。
4. GraphQL：先内省；再枚举 query/mutation；尝试批量 alias、变量注入、字段级越权。
5. DOM XSS：找 `innerHTML`、`outerHTML`、`eval`、`setTimeout(string)`、`location` 赋值；用受控回连/DOM 变化验证。
6. WebSocket：记录握手头、消息格式；尝试未授权订阅、命令注入、跨用户消息。
7. 把发现的端点/参数交给 `http.compare` 做成对差异验证。

## 工具配方
- `browser.act`：`goto`/`click`/`fill`/`eval_js`/`network_log`/`storage`。
- `http.probe`：批量验证 JS 中提取的候选路径。
- `workbench.run`：下载/解析 chunk、source map、GraphQL 批处理脚本。

## 止损/换轨
- JS 中无新端点、source map 不可达、GraphQL 内省关闭且无错误差异 → 转向服务端参数/授权面。
- 只有前端转义/路由守卫，没有服务端执行证据 → 不算 confirmed。

## 常见误区
- 只看首屏 HTML，不读 JS chunk。
- 把前端隐藏路由当成“已删除”。
- 忽略 WebSocket 与 GraphQL 的批量/别名绕过。
