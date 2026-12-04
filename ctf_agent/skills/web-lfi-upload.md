---
name: web-lfi-upload
description: 文件读取/包含/上传解析链：路径穿越、PHP 伪协议、日志投毒、上传绕过与 Zip Slip。
triggers: file, path, include, download, upload, read, lang, template, archive, zip, 文件, 包含, 上传
tech: php, java, python, nodejs, nginx, apache, spring, flask, django
stages: hypothesis, exploit
priority: 84
---

# LFI / 文件上传深度手册

## 触发指纹
- `file=`、`page=`、`lang=`、`template=`、`download=`、`view=`、`filename=`。
- 上传接口、导出/导入、压缩包解压、头像/附件、模板主题。
- 错误页泄露绝对路径或 `include_path`。

## 最小区分性差分检测表

| 检测 | 操作 | 支持信号 | 否定信号 |
|---|---|---|---|
| 路径穿越 | `../`、`..%2f`、`..%252f`、绝对路径 | 读到已知文件 | 统一错误/清洗 |
| 伪协议 | `php://filter`、`php://input`、`data://`、`expect://` | 源码/执行 | 协议被禁 |
| 日志投毒 | 把 PHP/命令写入可访问日志，再 include | 执行副作用 | 日志不可达 |
| 上传解析 | 改扩展名/Content-Type/魔术字节/`.htaccess` | 可执行/可解析 | 重编码/白名单 |
| Zip Slip | 压缩包内 `../` 条目 | 写出工作区 | 安全解压 |
| 下载路径 | `Content-Disposition`/文件名参数 | 任意文件读 | 固定映射 |

## 操作步骤
1. 建立基线：正常文件名、空值、不存在文件、目录；记录状态/长度/错误。
2. 用最小穿越探针确认归一化：`../`、编码、绝对路径、尾随点/空格、大小写、Windows 分隔符。
3. 读取顺序：应用配置/日志/模板 → 系统只读文件 → 凭据/密钥；只读必要范围。
4. 包含型：区分“读取”与“执行”；尝试伪协议、日志投毒、上传文件包含、session/临时文件。
5. 上传：检查前端过滤 vs 服务端过滤；尝试双扩展、大小写、`;`、NUL、Content-Type、魔术字节、图片马、`.htaccess`/`web.config`。
6. 压缩包：检查 Zip Slip、符号链接、解压目录穿越、解压炸弹；只在小范围验证。
7. 若被过滤：检查二次解码、路径拼接、白名单后缀、`/proc/self/cwd`、符号链接、软链。

## 工具配方
- `http.probe`：有界探测常见备份/临时文件与上传目录。
- `http.request`：读取候选文件，保留完整原始响应。
- `workbench.run`：生成/解析压缩包、构造 multipart、验证魔术字节。

## 止损/换轨
- 多种编码/路径均统一错误，且无内容差异 → 转向其他参数/入口。
- 只能读公开静态文件，无法触达应用/系统文件 → 记录边界，换面。

## 常见误区
- 只试 `../../etc/passwd`，不试绝对路径、编码、日志包含。
- 把上传成功（200）当成可执行；必须验证解析/执行副作用。
- 读取大文件导致超时；用偏移/小范围读取。
