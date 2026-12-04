---
status: accepted
---

# Android VPN 专用 TUN I/O 线程与 Owner 内嵌 lwIP 直连出站

Android `VpnService` 仅提供三层 TUN 描述符而无法将放行报文交回内核栈转发，因此 VPP-native C 插件采用独立专用的 TUN I/O worker 负责单一描述符收发与初始分流，并由各 `FlowOwner` 以 owner-inline 方式私有驱动内嵌 vendored HEV/lwIP 协议栈通过受 `VpnService.protect()` 保护的底层 socket 执行本地 `Direct Egress`。作为零拷贝包图的限定边界例外，VPP 与内嵌 lwIP 交界处的入站与合成返回报文采用双侧显式独立拷贝缓冲区，以彻底隔离两个异步生命周期域并避免跨模块引用计数与停机死锁。合成返回报文携带反环回标记重入共享包图完成策略与统计后再由原 TUN 通道单次非阻塞写回，其单次结清、不跨代与先停收再有界排空红线受 [运行时包所有权与停机契约](../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) 约束。
