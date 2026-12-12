---
status: superseded
superseded_by: 0009-datapath-vpp2610-svi-rust-batch-and-4slab.md
---

# VPP-native C 作为唯一包处理数据面并彻底移除 C++ 路径

> **演进说明**：本决策中“彻底移除旧 C++ 守护进程与严禁引入任何 C++ 回退路径”的约束永久保留；数据面语言与协议识别执行模型已由 [ADR-0009](0009-datapath-vpp2610-svi-rust-batch-and-4slab.md) 正式演进为“VPP `v26.10` C 调度壳 + Safe Rust `#![no_std]` `#![forbid(unsafe_code)]` Batch Verifier（SVI）”并移除 `libprotoident`。

为消除多套包处理引擎并存带来的所有权冲突、跨语言逐包桥接开销与语义分叉，Linux 与 Android 双端统一以 VPP-native C 插件作为唯一包处理数据面主线，Rust 仅承担控制面、生命周期编排与外部兼容职责而不介入逐包收发或持有实时报文缓冲区。历史 Snort C++ 守护进程、宿主模型、测试集、构建产物与兼容封装已彻底移除，后续开发严禁恢复、移植、参考旧 C++ 实现或引入任何 C++ 回退路径。早期 C/VPP 原型（POC）仅作为架构可行性与机制验证证据保留归档，正式产品模块须按主线边界独立实现，不得直接导入实验源码。
