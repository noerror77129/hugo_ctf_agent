---
name: cloud-iam-storage
description: 系统化排查对象存储（S3/MinIO）、IAM 角色链、无服务器函数环境变量、签名令牌与云元数据服务。
triggers: s3, minio, bucket, iam, sts, metadata, cloud, aws, oss, cos, sas, presigned, lambda
tech: aws, minio, s3, kubernetes, docker, terraform
stages: recon, hypothesis, exploit, chain
priority: 72
---

# 云基础设施、对象存储与身份链排查

## 何时用
目标涉及对象存储（S3/MinIO/OSS）、云函数、元数据接口、预签名 URL、临时凭证（STS/SAS）或容器集群身份链时使用。

## 步骤
1. **识别存储与身份端点**：
   - 从响应头（如 `x-amz-*`、`x-oss-*`、`Server: MinIO`）、前端配置、报错 XML 或源码中提取存储桶名称、Endpoint、Region 与认证方式。
   - 检查存储桶是否允许匿名列举（`GET /<bucket>?list-type=2`）、历史版本读取（`?versions`）、ACL/策略查询或任意上传覆盖。
2. **排查预签名 URL 与临时凭证**：
   - 解析预签名参数中的签名字段、过期时间、允许的 HTTP 方法与路径前缀，检查是否存在路径穿越、未签名参数篡改或 `PUT` 覆盖静态/配置文件风险。
   - 拿到临时密钥或环境变量凭证后，先用只读身份查询确认当前主体的角色、权限边界与可切换目标角色（AssumeRole 链）。
3. **元数据服务与 SSRF/RCE 联动**：
   - 仅在已获得目标侧可控请求或执行原语时，按授权范围检查容器/云元数据端点（区分 IMDSv1 直取与 IMDSv2 需先换取 Token 头）、环境变量中的云密钥、挂载的 ServiceAccount Token 与配置文件。
4. **最小权限推进**：
   - 先用 `workbench.run` 编写轻量脚本列举可见资源（桶列表、对象清单、角色策略、函数配置），筛选高价值目标后再定向读取，不盲目下载海量无关对象。

## 验证动作
- 凭证与令牌必须在真实接口上返回有效身份或资源清单，不能只看格式相似就当作有效凭据。
- 记录每个凭证对应的最小权限范围，避免在多个身份之间混淆。

## 停止条件
- 确认所有可见存储桶、角色权限与元数据接口均已核对且无越权或新入口时，转向业务应用层或网络其他服务。

## 常见误区
- 看到存储桶根路径返回 403 就放弃，忽略已知对象路径直读、子路径匿名访问或历史对象版本。
- 忽视预签名上传接口可能同时允许覆盖前端脚本、模板或后端配置。
