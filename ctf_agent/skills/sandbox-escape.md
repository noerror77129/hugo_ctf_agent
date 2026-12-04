---
name: sandbox-escape
description: 系统化排查受限执行环境（pyjail、bash/rbash jail、JS/vm2 沙箱、容器与运行时隔离边界）并构造合规突破原语。
triggers: jail, pyjail, rbash, sandbox, restricted, ast, audit hook, vm2, seccomp, escape
tech: python, bash, nodejs, docker, kubernetes, seccomp
stages: recon, hypothesis, exploit
priority: 72
---

# 受限环境与沙箱逃逸

## 何时用
面对受限解释器（Python/Node.js/Bash 沙箱）、自定义 AST/关键字过滤、或受限容器/运行时边界时使用。

## 步骤
1. **先摸清约束模型（不要盲试长 payload）**：
   - 有源码时优先用 `workspace.inspect` 精读过滤规则、白名单/黑名单、`__builtins__` 裁剪方式、AST 检查器与审计钩子（`sys.addaudithook`）。
   - 黑盒交互时先用 3–5 条极短探针确认：允许哪些字符集、是否拦截下划线/点号/引号/括号、是否过滤关键字或长度、是否有异常回显。
2. **语言级逃逸面逐层核查**：
   - **Python（pyjail）**：核对对象继承链（`().__class__.__mro__[-1].__subclasses__()`）、异常帧与回溯（`tb_frame.f_globals`）、生成器/协程帧（`gi_frame` / `cr_frame`）、Unicode 标识符归一化（NFKC）、装饰器与属性访问替代（`getattr` / 格式化字符串 / 下标）。
   - **JS / Node.js 沙箱**：核对宿主机对象泄漏（`this.constructor.constructor`、Error/Promise 原型链、`Proxy` 捕获器异常对象跨上下文泄漏、`process.mainModule` / `child_process`）。
   - **受限 Shell（rbash / 命令白名单）**：核对允许执行的命令是否具备子命令/文件读/代码执行原语（编辑器、解释器、分页器、打包工具）、环境变量与 `PATH`/函数导出、`IFS`/通配符/变量拼接绕过。
3. **运行时与容器边界核查**：
   - 检查能力集（`CapEff`）、挂载表（`/proc/self/mountinfo`）、特权设备、暴露的容器控制套接字或宿主机目录挂载、以及只读权限与命名空间隔离状态。
4. **本地先验证再打远端**：用 `workbench.run` 在本地复现相同的约束逻辑并验证最小可读原语，再对远端目标发起单次精确验证。

## 验证动作
- 明确区分“语法被拦”、“运行时审计钩子触发”和“回显被吞（需改用盲测或文件/状态观察）”。
- 先验证最小能力原语（读取系统标识或列出当前环境对象），再读取目标资产。

## 停止条件
- 约束逻辑已确认无对象泄漏且无可读/可执行外部原语时，切回检查外层服务、容器配置或其他接口。

## 常见误区
- 遇到审计钩子（audit hook）还反复尝试常规 `os.system`，忽略未挂钩的低层原语或已有打开的文件描述符。
- 黑盒环境下一次塞入复杂 payload，触发拦截后无法判断具体被哪个规则挡住。
