---
name: web-deser-proto
description: 反序列化与原型链：Pickle/Java/PHP/PHP phar、JS prototype pollution 的识别、链构造与安全验证。
triggers: deserialize, unserialize, pickle, java, objectinputstream, phar, prototype, pollution, json, yaml
tech: python, java, php, nodejs, ruby, rails, spring, django, flask, express
stages: hypothesis, exploit
priority: 79
---

# 反序列化 / 原型链手册

## 触发指纹
- 参数/ Cookie/ 文件内容出现 `rO0AB`（Java）、`gASV`/`cos\n`（Pickle）、`O:8:`（PHP）、`__proto__`/`constructor`（JS）。
- 上传/导入/缓存/会话/消息队列接受序列化数据；错误栈出现 `ObjectInputStream`、`unserialize()`、`pickle.loads`。
- YAML/JSON 反序列化到任意类、模板/表达式引擎。

## 最小区分性差分检测表

| 检测 | 操作 | 支持信号 | 否定信号 |
|---|---|---|---|
| Pickle | 受控 `__reduce__` 只读命令 | 执行/回连 | 拒绝/白名单 |
| Java | 已知 gadget 只读链 / DNS 回连 | 反序列化触发 | 过滤/类白名单 |
| PHP | `unserialize` 对象注入 / phar 元数据 | 魔术方法副作用 | 禁止对象 |
| JS 原型链 | `__proto__`/`constructor.prototype` 污染 | 全局属性变化 | 深拷贝/白名单 |
| YAML | 自定义 tag / 对象构造 | 执行/对象注入 | safe_load |
| 二次反序列化 | 存储后再读取/队列消费 | 异步触发 | 不消费 |

## 操作步骤
1. 先确认“数据是否被反序列化”：错误差异、回连、时间差、对象字段变化；不要只看 Base64。
2. 构造最小只读 gadget：命令 `id`/`hostname`、DNS/HTTP 回连；避免写文件/破坏状态。
3. Java：确认 classpath/gadget 可用性；优先 DNS/URL 回连证明，再考虑命令执行。
4. PHP：检查 `unserialize` 入口、`phar://` 元数据、魔术方法链；上传 phar 后通过文件函数触发。
5. JS：找 `merge`/`clone`/`extend`/查询参数解析；用 `__proto__` 污染验证全局行为变化。
6. 盲场景：用 `oob.listen` 接收回连；把 payload 放入会被异步消费的字段（队列、缓存、导入）。
7. 只在拿到目标侧执行/回连/敏感对象字段时判定 confirmed。

## 工具配方
- `workbench.run`：Python/Java/PHP 构造 gadget，生成序列化字节。
- `http.request`/`http.compare`：把 payload 放入参数/ Cookie/ body，做成对差异。
- `oob.listen`：接收 DNS/HTTP 回连，归档为 TARGET_DIRECT。

## 止损/换轨
- 多类 gadget 均被类白名单/签名/加密拒绝，且无错误差异 → 转向其他输入面。
- 只能造成本地异常、没有目标侧副作用 → 不算 confirmed。

## 常见误区
- 把 Base64 字符串当反序列化入口。
- 直接上破坏性 gadget，导致服务崩溃。
- 忽略二次反序列化（存储/队列/缓存）。
