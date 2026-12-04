---
name: pwn-remote
description: 远程二进制利用：保护检查、崩溃偏移、信息泄露、ROP/堆利用与稳定交互。
triggers: pwn, binary, overflow, heap, libc, rop, shellcode, 二进制, 溢出
tech: elf, linux, libc, pwntools
stages: recon, exploit
priority: 86
---

# 远程 Pwn

## 何时用
入口是原始 TCP/UDP 服务，附件是 ELF/`.so`/libc，或题面提到溢出、堆、格式化字符串、ROP。

## 步骤
1. 静态检查：`file`、`checksec`、`strings`、`readelf`、反编译；记录架构、位数、保护（NX/PIE/Canary/RELRO）、libc 版本。
2. 找输入路径与崩溃点：用 `pwntools`/脚本发送有界模式，定位偏移；记录崩溃寄存器/栈。
3. 判断利用原语：栈溢出、格式化字符串、UAF、堆溢出、整数溢出、命令注入；先找信息泄露，再找控制流。
4. 泄露：GOT/栈/堆/libc 地址；确认 ASLR 下的稳定性。
5. 构造：ROP/JOP/ret2libc/one_gadget/堆布局；每次只改一个变量，保留可复现脚本。
6. 远程交互：处理菜单、换行、编码、超时、回连；用持久会话避免每次重连丢状态。
7. 拿到 shell/文件读取后，先证明命令执行，再读取目标 flag。

## 验证动作
- 本地/远程同一脚本稳定复现崩溃偏移与控制流。
- 泄露地址在多次运行中符合预期。
- 远程拿到命令执行/文件读取，且输出可重复。

## 停止条件
- 保护组合（Full RELRO + Canary + PIE + 无泄露）使当前原语不可利用，且没有新入口。
- 远程交互持续超时/被重置；检查协议/网络/反调试。

## 常见误区
- 不看 libc 版本就用偏移。
- 每次手工交互，不落盘脚本。
- 把本地 flag 当成远端答案。
