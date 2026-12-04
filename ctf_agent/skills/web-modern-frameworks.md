---
name: web-modern-frameworks
description: 现代 Web 框架（FastAPI、Django/DRF、Next.js、NestJS）的路由、依赖注入、序列化、中间件与认证边界专项排查提纲。
triggers: fastapi, django, drf, nextjs, next.js, nestjs, pydantic, middleware, server action, graphql
tech: python, fastapi, django, nodejs, typescript, nextjs, nestjs, react
stages: recon, hypothesis, exploit
priority: 80
---

# 现代 Web 框架专项排查（FastAPI / Django / Next.js / NestJS）

## 何时用
识别到目标使用 FastAPI、Django/DRF、Next.js 或 NestJS（通过响应头、`/openapi.json`、`/_next/`、报错堆栈或源码依赖）时使用。

## 步骤
1. **FastAPI / Starlette（Python）**：
   - 优先检查自动文档端点（`/openapi.json`、`/docs`、`/redoc`）是否暴露隐藏路由、内部模型字段与调试参数。
   - 审计依赖注入（`Depends`）覆盖范围：是否遗漏路由级鉴权、是否在 `BackgroundTasks`/WebSocket/文件上传接口缺少同级校验。
   - 检查 Pydantic 模型赋值（质量赋值/额外字段 `extra="allow"`）、`FileResponse`/`StaticFiles` 路径拼接、以及 Jinja2/模板或同步子进程调用。
2. **Django / DRF（Python）**：
   - 审计 ORM 查询：用户可控字段名进入 `.filter(**kwargs)`（跨表关联 `__` 泄露敏感关联字段）、`.extra()` / `RawSQL`、以及 `OrderBy` 注入。
   - 检查 DRF `Serializer` 的 `fields = "__all__"` / `read_only_fields` 遗漏、自定义 `Permission` 与 `get_queryset()` 是否只防列表未防单对象接口（BOLA/IDOR）。
   - 排查 `DEBUG=True` 报错泄露、`SECRET_KEY` 弱密钥（Cookie/SignedSession 伪造）、模板加载与自定义 filter/tag。
3. **Next.js（Node.js / React）**：
   - 检查构建清单与路由暴露（`/_next/data/`、`/_next/static/` 中的客户端 bundle、API Routes、App Router Server Actions）。
   - 重点排查 **Middleware 鉴权边界**：核对 `middleware.ts` 的 `matcher` 路径是否与实际路由规范化存在差异（尾斜杠、大小写、编码或特殊内部请求头绕过），以及是否仅在中间件做鉴权而后端 API/Server Action 自身未再次验权。
   - 排查 `next/image` 远程域配置导致的 SSRF、SSR 数据注入与客户端泄露的内部接口/环境变量（`NEXT_PUBLIC_*`）。
4. **NestJS（Node.js / TypeScript）**：
   - 检查 `Guard`、`Interceptor`、`Pipe` 的绑定层级（全局 vs Controller vs 单个 Handler），核对是否遗漏公开装饰器或某个方法未挂鉴权 Guard。
   - 检查 `ValidationPipe` 是否开启 `whitelist: true` 与 `forbidNonWhitelisted`；未开启时 DTO 质量赋值可能直接透传到 TypeORM/Prisma 更新语句（如覆盖角色或关联外键）。
   - 排查 TypeORM/Prisma 原始查询、查询对象直接透传（操作符注入）及文件下载/静态资源路径处理。

## 验证动作
- 有源码时先用 `workspace.inspect(mode="search")` 搜框架关键声明（`Depends`、`permission_classes`、`matcher`、`@UseGuards`），画出完整的“路由 → 鉴权 → 数据操作”对照表再发请求。

## 停止条件
- 所有路由的鉴权链、输入绑定与数据层调用均核对完毕后，转向反序列化、代理差分或业务逻辑竞态面。

## 常见误区
- 看到现代框架默认带 ORM/DTO 校验，就误以为没有注入或质量赋值，忽略了 `filter(**data)`、未开 `whitelist` 或中间件/路由鉴权不一致问题。
