---
name: ai-app-security
description: 系统化排查 AI/LLM 应用、自定义推理端点、MCP/Function Calling 工具权限、RAG 检索隔离与上下文边界。
triggers: llm, prompt, agent, mcp, rag, embedding, chat, completion, tool call, openai, ollama, inference
tech: python, fastapi, langchain, openai, mcp, ollama
stages: recon, hypothesis, exploit
priority: 70
---

# AI 应用与工具调用安全排查

## 何时用
目标提供对话/补全接口、RAG 知识库检索、模型推理网关、MCP Server 或带工具调用（Function Calling）的智能体服务时使用。

## 步骤
1. **先区分“传统代码层”和“模型交互层”**：
   - 不要一上来只和聊天框对话。先用 `http.request` 与 `workspace.inspect`（如有源码）摸清接口路由、推理后端框架、鉴权机制、文件上传/向量库导入接口和配置加载路径。
   - 许多 AI 应用的高危突破口在工程外围：模型文件反序列化、自定义工具参数未校验导致的命令/路径/SQL 注入、RAG 抓取 URL 导致的 SSRF、或推理服务未授权管理端点。
2. **测绘工具面与权限边界（Tool / MCP / RAG）**：
   - 确认后端暴露给模型的工具列表、参数约束、只读/写权限以及工具执行身份。
   - 检查是否存在多租户/多文档检索隔离缺陷（RAG 元数据过滤缺失、越权文档召回）或用户可控输入被拼接进下游工具参数。
3. **验证上下文与输出渲染链**：
   - 观察模型输出是否被直接渲染为 HTML/Markdown（触发前端脚本执行）、拼入模板引擎、或传入后端 `eval`/SQL/Shell 解析器。
   - 若存在间接提示注入面（读取外部网页、上传文档、工单或知识库条目），构造最小无害探针验证不可信数据是否能影响工具调用参数或外带渠道。
4. **控制探测成本与确定性**：
   - 推理接口通常耗时较长，保持单次探测短小明确，先确认底层 API 行为和回执结构，再做针对性多轮验证。

## 验证动作
- 以真实工具副作用、后端状态变化或受保护数据回显为准，不把模型的文字自述当成已执行事实。

## 停止条件
- 推理端点与工具层均确认严格隔离且无外围工程缺陷时，回到常规 Web/系统攻击面复查。

## 常见误区
- 只反复改写自然语言话术，忽略了后端 API 的常规越权、文件解析漏洞或工具参数注入。
- 忽略模型返回内容在前端页面或下游服务中的二次解析风险。
