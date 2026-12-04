# Cloud storage, IAM, and AI service boundaries
tags: cloud iam s3 storage llm ai mcp

- For cloud-hosted targets, inspect bucket/object listing policies, presigned
  URL parameters, IAM role trust policies, and instance metadata exposure
  boundaries using read-only checks first.
- For AI/LLM applications and agentic services, review system-vs-user
  instruction separation, tool-call argument validation, RAG document access
  controls, and inference server management endpoints (model registry, MCP
  servers, debug routes).
- Check whether file upload, retrieval, or tool-execution connectors enforce
  tenant isolation and strict URI/path allowlists in source code
  (`workspace.inspect`).
- Treat model-generated text as untrusted output; always verify actual
  authorization boundaries or data exposure through deterministic server
  responses.
