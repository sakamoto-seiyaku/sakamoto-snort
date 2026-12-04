---
status: accepted
---

# 单 Worker 私有流运行时、有界重组与 OVS 状态跟踪

Root 与 VPN 捕获适配器将报文单次直写进 VPP 所有缓冲区，在共享包图完成单次解析与独立有界分片重组（以零偏移首片平台事实为准），并经零整包拷贝的索引交接送往配置化 `N >= 1` 个等权 `FlowOwner`，各 `FlowOwner` 独占无锁私有 `FlowRuntime` 与启动预分配池且严禁二次纠偏分流。新流遇容量耗尽时执行有界 processing bypass（保留已完成无状态判决，不驱逐存量活跃流，也不将满池伪造为策略 `DROP`），TCP/UDP/ICMP Echo 状态跟踪适配固定基线 Open vSwitch（OVS `v3.1.0`）语义并保留其 TCP 跟踪器的 `BSD-2-Clause` 许可声明。正常入口直写、仅指定节点改包、原通道恰好一次终结、事件合并唤醒及先停收再有界排空的不变量见 [运行时包所有权与停机契约](../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md)。
