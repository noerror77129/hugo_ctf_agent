---
name: android-reverse
description: Android APK/协议逆向：清单、DEX、原生库、证书校验、加密协议与运行环境检测。
triggers: android, apk, mobile, frida, jadx, smali, 安卓, 逆向
tech: android, java, kotlin, native, jni
stages: recon, hypothesis, exploit
priority: 88
---

# Android 逆向

## 何时用
附件是 APK、AAB、DEX、原生 `.so`，或题目要求复现移动端协议/绕过环境检测时。

## 步骤
1. 先做静态三件套：`unzip` 看结构、`AndroidManifest.xml` 看组件/权限/exported/deep link、`jadx`/`apktool` 反编译 DEX。
2. 找入口：Activity/Service/Receiver/Provider、deep link、启动页、网络请求封装、加密工具类、原生库加载点。
3. 找敏感逻辑：字符串常量、密钥、URL、签名算法、证书校验、root/模拟器/调试检测、flag 拼接。
4. 对原生库：`file`/`checksec`/`strings`/反编译；关注 JNI 边界、字符串混淆、动态注册。
5. 动态验证：在受控环境安装运行，抓包/日志/`frida` hook 关键函数；如果目标禁止动态，优先复现协议。
6. 复现协议：提取请求参数、签名、加密、时间戳/随机数；用 Python 独立实现并对比服务端响应。
7. 注意样例 flag：APK 内出现的本地 flag 通常不是目标答案；必须从远端服务获取。

## 验证动作
- 反编译出的算法能用独立脚本复现，且请求被服务端接受。
- 绕过检测后能拿到服务端返回的敏感数据/flag。
- deep link/组件能触发预期页面并显示目标内容。

## 停止条件
- 关键逻辑已复现，但服务端仍拒绝；检查环境/设备/时间/随机数。
- 附件只有壳/混淆且无动态执行条件；记录阻塞点，转向其他线索。

## 常见误区
- 只 `strings` 找 flag，不做协议分析。
- 忽略 `AndroidManifest.xml` 的 exported 组件与 deep link。
- 把本地测试 flag 当成远端答案。
