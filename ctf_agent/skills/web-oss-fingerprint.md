---
name: web-oss-fingerprint
description: 剥离表层重命名干扰，通过静态资源特征、协议命名与依赖线索反推真实开源组件与版本区间。
triggers: fingerprint, oss, open source, version, cve, cms, component, favicon, webpack, generator
tech: nginx, apache, php, java, python, nodejs, go, ruby
stages: recon, hypothesis
priority: 82
---

# 定制化与改名开源系统组件指纹识别

## 何时用
靶场站点表面看起来像普通自研业务（如通用英文笔记站、书架、工单面板、仪表盘），但结构复杂或存在现成前后端框架痕迹，需要确认是否为换皮/魔改开源项目时使用。

## 步骤
1. **剥离表层文案，拒绝只看标题下结论**：
   - 评测环境常将开源自托管应用的标题、Logo 与提示文案改成通用业务名；不要仅凭页面外观就当作小型自研应用盲目 fuzz 参数。
2. **多维提取不易被改名抹除的不变特征**：
   - **前端与静态资源**：JS/CSS bundle 路径与命名规律、webpack/vite chunk 文件名、图标字体、i18n 语言包键名、HTML `meta generator`、注释头与默认 `favicon.ico` 哈希。
   - **协议与接口惯例**：专属 Cookie 名称、CSRF Header/隐藏字段名、REST/GraphQL 路由前缀、分页与排序参数命名、以及标准报错 JSON 结构。
   - **专有数据与元信息接口**：健康检查/版本接口、OpenAPI/Swagger 定义、导入导出专有格式或默认 robots/manifest 内容。
3. **结合本地工具与知识库核对版本缺陷**：
   - 有附件/源码或容器读文件能力时，直接用 `workspace.inspect` 核对依赖锁文件（`package.json`、`composer.json`、`requirements.txt`、`go.mod`、`pom.xml`）中的精确版本与补丁状态。
   - 锁定疑似组件名与版本后，用 `knowledge(action="search", query=...)` 查阅相关技术模式，或在 `workbench.run` 中按需核对容器内已安装的离线安全工具/模板（如受控定向扫描）。
4. **单次无损实测确认**：
   - 用最小无损请求验证目标组件的真实版本行为与前置条件，确认命中后再推进利用。

## 验证动作
- 至少由 2 个独立维度特征（如静态资源结构 + 专属 Cookie/报错格式）交叉印证组件身份，避免单特征误判。

## 停止条件
- 确认确为轻量自研代码且无第三方组件脆弱入口时，立刻转入 `web-surface` 与 `source-audit` 审计业务逻辑。

## 常见误区
- 看到陌生中文/英文站点名就直接跑大字典盲扫，忽略了页面源码和静态资源里明晃晃的开源框架/产品指纹。
- 盲目套用已知组件高危漏洞却未核对目标版本号和前置配置条件（例如是否开启注册/特定插件）。
