---
status: accepted
---

# Android VPN 专用 TUN I/O 收包线程与 Owner 内嵌 lwIP 直连出站

Android `VpnService` 仅提供三层 TUN 描述符而无法将放行报文交回内核栈转发，因此 VPP-native C 插件采用独立专用的 TUN I/O worker（`tun_io`）负责单一描述符的入站收包（RX）与初始流哈希分流，并由各 `FlowOwner` 以 owner-inline 方式私有驱动内嵌 vendored HEV/lwIP 协议栈通过受 `VpnService.protect()` 保护的底层 socket 执行本地 `Direct Egress`。VPP 与内嵌 lwIP 交界处的入站与合成返回报文优先使用受 VPP 原生 `ref_count` 与有界借用配额保护的零拷贝缓冲区（受限场景自动回退显式拷贝），以严格隔离两个异步生命周期域并避免停机死锁。合成返回报文携带反环回标记重入共享包图完成策略、流状态与统计核算后，低并发/单流场景默认回投 `tun_io` 写回以保持双核流水与低功耗收敛；高并发拥塞（返还信用压力触发滞回阈值）或平台拓扑许可时，允许产生该返回报文的 `FlowOwner` 本地单次非阻塞直写 `tun_fd`（不跨流迁移 owner、同流保持有界顺序），其单次结清、不跨代与先停收再有界排空红线受 [运行时包所有权与停机契约](../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) 约束。
