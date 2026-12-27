# 产品定位与约束导航

本目录维护跨版本持久有效的产品定位与已确认基础原则，不存放阶段性构建规格、排期流水账或底层实现参数。

## 产品定位

Sakamoto 是面向 **Linux 与 Android** 双端同等推进的个人本机防火墙，核心目标是让用户真正掌握自己设备的网络行为：**看得见、能决定、可验证**。

- **应用优先（Application-first）**：围绕用户熟悉的真实应用呈现连接活动、域名／协议事实、控制安排与实际执行结果，不要求普通用户先理解底层网络机制。
- **使用方式分层演进**：面向大多数日常场景提供低打扰、免维护的**标准模式**后台守护与低成本误伤恢复，并按维护责任与控制深度向**增强**与**自定义／高级**分层扩展。
- **原生双端界面**：采用 Rust 原生跨平台框架 **`NSH`** 作为双端产品 UI 架构（废除 WebView／Tauri），与后台持久防护服务生命周期解耦；Android 正式 Release 包以 `MainActivity` 承载 4-Tab `NSH` 界面并彻底剥离 `DebugControlActivity`。

## 核心入口与职责边界

- **持久产品约束**：[PRODUCT_CONSTRAINTS.md](PRODUCT_CONSTRAINTS.md) —— 仅收录双方已明确确认的凝练产品原则（当前包含标准模式 7 条基础原则）。
- **Android v1 发布门禁**：[ANDROID_V1_RELEASE_GATE.md](ANDROID_V1_RELEASE_GATE.md) —— Android v1 零调试后门构建与签名门禁、Pixel 6a 双模式真机验收记录、生产 keystore 注入步骤与已知 v1 边界。
- **领域统一词汇**：[../../GLOSSARY.md](../../GLOSSARY.md) —— 项目核心领域概念定义及避免用来指代对应概念的混淆词（`_Avoid_`）。
- **不可逆架构决策**：[../adr/](../adr/) —— 数据面、控制面、DNS 过滤、平台边界与原生 UI 架构决策记录。
- **阶段规格与工单跟踪**：所有阶段性功能与性能构建规格（`/to-spec`）及拆票（`/to-tickets`）统一发布并托管于 Cartographer（`SKM` 团队，见 [../agents/issue-tracker.md](../agents/issue-tracker.md)），不再落盘至本目录。

## 历史资料归档

早期交互探索、阶段计划与旧版发布门禁已封存至 [../archived/product/](../archived/product/)；已完成或已被 ADR 吸收的历史构建规格已封存至 [../archived/specs/](../archived/specs/)。归档内容仅供历史溯源，不作为现行产品合同。
