---
status: accepted
supersedes: 0001-arch-vpp-c-datapath-no-cpp.md
---

# VPP 26.10 C 调度壳、4-Slab 64B 按需流布局与 Safe Rust `no_std` SVI 批验证数据面

为摆脱旧 9.2 KiB 胖流表带来的缓存抖动、消除 `libprotoident` 的 20 包猜测模式及 C++ 依赖风险，同时在 Linux（含隔离测试环境与后续网关拓展）与 Android（Root NFQUEUE / 热点 `FORWARD` / VPN `VpnService`）双端保持商业防火墙级全协议同步可见性，本仓库在保留 [ADR-0001](0001-arch-vpp-c-datapath-no-cpp.md)“严禁恢复或引入任何 C++ 路径”与 [ADR-0002](0002-arch-nsh-ui-and-service-boundary.md)–[ADR-0008](0008-platform-android-vpn-async-uid.md) 全部既有产品边界的前提下，确立 V3 数据面核心架构：

1. **官方 VPP `v26.10` GA 基线**：锁定官方 FD.io VPP `v26.10`（`4acb320269bc4f3533e35c80afedac38853b2f60`），迁移至 `vlib_handoff_*` 保留式跨线程交接（单槽 32 元素，队列按 2048/4096 规格配齐并修复 Android 1000 ms 空闲休眠下的每发布即唤醒路径），Android 产物全段满足 16 KiB（`0x4000`）页对齐，不引入 DPDK。
2. **VPP-native C 调度壳 + Safe Rust `no_std` SVI 识别内核**：
   - VPP 节点、缓冲区所有权、4-wide 软件预取、同流有序分波、OVS `v3.1.0`（BSD-2-Clause）连接跟踪、Android VPN 专用 TUN I/O 与内嵌 HEV/lwIP（[ADR-0006](0006-datapath-vpn-lwip-direct-egress.md)）及 VPP 原生 DNS 过滤/加密代理（[ADR-0007](0007-dns-application-filtering-and-proxy.md)）继续由 VPP-native C 实现，Rust 不持有 `vlib_buffer_t` 或接管收发循环。
   - 彻底移除 `third_party/libprotoident` 依赖，以自研 **SVI（Sakamoto Vector Identify Engine）** 替代：发现层采用 **S4 Hybrid**（前 2–5 高频槽廉价直通入口 + 14.125 KiB AVX2/NEON 256-bit Nibble 多维剪枝表，第 6 键取包尾字节 `tail`）；核心验证层采用独立 `svi-core`（强制 `#![no_std]` 与 `#![forbid(unsafe_code)]`，零通用堆分配，双端优化构建 `panic=unwind` 零 panic 符号引用）与极薄 `svi-ffi` 批验证边界（`R1` Batch Verifier，ABI 为 16 B `sk_verify_job` / 8 B `sk_verify_result`），同步覆盖全部既定协议目录（`1001–1020` 及扩展结构协议）与 TLS/QUIC v1&v2/ECH 外层分类。
   - 遵循实测微架构拐点：默认剪枝直通，`N ≤ 4` 不分桶，绝不为凑批主动攒帧；仅在单帧混合多类独立解析函数且待识别包数达到阈值时按同流有序分波执行；不采用字节码解释器（`R2`），紧凑模板（`R3`）仅作为未来超百条冷门长尾规则的代码体积压缩候选而不替代热路径。
3. **4-Slab 64B 连接表、64B 按需识别槽与统一主体/路径模型**：
   - 将原 9.2 KiB 单体流槽拆分为按冷热分离的 4 组 64 B Slab（Hot / Warm / Identity / Cold，合计 256 B/连接）加有界 64 B 按需识别槽池；连接定型后立即归还识别槽（稳态大象流额外识别内存为 `0 B`），遇满池执行显式有界降级而不驱逐存量活跃流或伪造 `DROP`。
   - 修复多 Worker 归属哈希低位偏斜（改用完整雪崩终结混合函数），并在连接身份与包视图中显式解耦 `Deployment`（Endpoint / Hotspot / Gateway）× `Subject`（Application / ClientDevice / Unresolved）× `Path`（LocalIn / LocalOut / Transit `FORWARD`），不再对 `FORWARD` 链路做人工硬拒绝，同时完整保留 Android Root/VPN 既有行为与 64-bit 流实例印记（[ADR-0008](0008-platform-android-vpn-async-uid.md)）。

> **跨平台演进修订（2026-12-25）**：本 VPP `v26.10` 核心包图与数据面主线由 Linux、Android 扩展为全平台统一主线（涵盖 Windows 及后续扩展的 macOS、iOS 等平台，见 [ADR-0013](0013-platform-windows-wintun-baseline-and-windivert-extension.md)）；允许非 Linux 平台维护受控的最小 OS 宿主适配补丁层，同时保持与 Linux/Android 一致的多 Worker（`N >= 1` 等权 `FlowOwner` 与 `vlib_handoff_*` 跨线程交接）并发模型，不退化为单 Worker。
