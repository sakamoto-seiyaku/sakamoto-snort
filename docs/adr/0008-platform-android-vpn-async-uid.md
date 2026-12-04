---
status: accepted
---

# Android VPN 异步应用 UID 归因与流实例印记绑定

因 Android VPN 三层 TUN 不携带逐包内核 UID，VPN 模式仅在报文获准建立 `FlowEntry` 后触发有界、限定运行代次的异步 `getConnectionOwnerUid` 查询，未知归属首包按 `Unknown Application` 立即评估而不扣包等待或回溯改判，查询失败或超时仅使当前包按未知应用处理而不清除已有流身份。该权衡明确接受异步查询与缓存窗口内同一活跃 UDP 五元组被跨应用复用时可能产生双向归属误差（错误 `ALLOW` 或 `DROP`）且不存在单包上限，发现已解析 UID 冲突时立即退役旧流实例且严禁宣称 VPN 具备严格逐包跨应用隔离。用户态传输栈将 64-bit `FlowEntry` 实例印记（incarnation）带回合成返回报文并在完成前核验，以约束流记录归因（仅更新仍存活的原流实例，绝不因迟到返回误建或污染替代流；旧流退役后的迟到返回报文仍可能按正常策略写回 TUN，印记不构成报文交付门槛）。
