---
name: blockchain-contract
description: 系统化分析智能合约源码与字节码、存储槽位、权限控制、记账不变量，并在本地分叉环境复现交易链。
triggers: solidity, evm, contract, blockchain, web3, foundry, forge, anvil, hardhat, rpc, abi, eth
tech: solidity, evm, foundry, python, web3
stages: recon, hypothesis, exploit
priority: 70
---

# 智能合约与链上状态排查

## 何时用
目标提供 EVM/智能合约源码、ABI、字节码、JSON-RPC 节点或链上交互题目时使用。

## 步骤
1. **源码与链上拓扑梳理**：
   - 有源码时优先用 `workspace.inspect` 通读所有合约（特别关注 Setup/Factory 合约的通关判定函数 `isSolved()`、代币合约、代理合约与权限修饰符）。
   - 无源码仅有链上地址时，用 `workbench.run` 通过 JSON-RPC（`eth_getCode`、`eth_getStorageAt`）拉取字节码、读取关键存储槽位与事件日志，还原函数选择子。
2. **高发不变量与逻辑面检查**：
   - **权限与初始化**：`initialize()` 未保护、代理/实现合约存储槽冲突（`delegatecall`）、`tx.origin` 误用、签名重放或缺少域隔离（EIP-712 / nonce）。
   - **记账与状态更新顺序**：重入（外部回调/ERC777/ERC721 hook 前未更新余额）、先乘后除精度截断、首次存款份额通胀（Vault donation）、价格预言机瞬时操纵（现货池余额/闪电贷）。
   - **底层特性**：`selfdestruct`/强制转账破坏 `address(this).balance` 严格等式、未检查低级 `call` 返回值、区块时间戳/伪随机数可预测、`private` 存储变量链上明文可读。
3. **本地分叉复现再上目标链**：
   - 优先用 `workbench.run` 编写最小 Python (`web3`) 或 Foundry (`cast`/`forge`/`anvil`) 脚本在本地模拟完整交易序列，确认 `isSolved()` 返回真或目标状态达成后，再向目标 RPC 广播。

## 验证动作
- 每次交易后核对交易回执状态（`status == 1`）、事件日志与链上最新状态值，不能把构造交易成功等同于链上状态达成。

## 停止条件
- 合约核心不变量全部验证无偏差时，复查多合约交互、跨调用顺序或链下签名/后端中继服务。

## 常见误区
- 漏读代理合约（Proxy）与逻辑合约之间的存储布局对齐，直接按实现合约的槽位号读取导致读错数据。
- 只盯单个函数，忽略多笔交易组合或闪电贷在同一区块内改变共享状态。
