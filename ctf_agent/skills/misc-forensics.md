---
name: misc-forensics
description: 取证/Misc：流量、日志、镜像、压缩包、隐写与编码的确定性分析流程。
triggers: forensics, pcap, stego, image, log, archive, memory, 取证, 流量, 隐写, 日志
tech: wireshark, tshark, binwalk, foremost, exiftool, zsteg
stages: recon, exploit
priority: 80
---

# 取证与 Misc

## 何时用
附件是 pcap、日志、磁盘/内存镜像、图片、音频、压缩包、二维码，或题面强调“隐藏/恢复/分析”。

## 步骤
1. 先做类型与结构识别：`file`、`binwalk`、`exiftool`、`strings`；记录文件系统/容器/压缩/嵌套。
2. 流量：先看协议层级与会话，再过滤可疑流；提取文件、HTTP 对象、DNS/ICMP 隧道、TLS 元数据。
3. 镜像/压缩包：列目录、看时间线、找删除/隐藏/加密文件；不要直接全量解压大文件。
4. 图片/音频/文档：检查元数据、附加数据、LSB、颜色通道、频谱、二维码/条码、文档宏/嵌入对象。
5. 编码链：base 系列、hex、URL、压缩、加密；按可逆顺序逐层解码，保留中间结果。
6. 找到候选后验证格式与上下文，避免把随机字节当 flag。

## 验证动作
- 提取出的文件可打开且内容与题面相关。
- 解码链可重复，且中间结果稳定。
- 候选 flag 符合题目/平台格式，并能被官方接受。

## 停止条件
- 主要结构/协议/编码层已覆盖，无隐藏数据。
- 需要大规模计算/字典且无明确线索；评估预算。

## 常见误区
- 只用 `strings` 找 flag。
- 忽略文件元数据、时间线、嵌套压缩。
- 把本地样例/测试 flag 当答案。
