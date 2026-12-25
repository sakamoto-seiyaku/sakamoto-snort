---
status: accepted
---

# 不可变 `.skimg` 只读快照 `mmap` 原子热切与单一权威 `Resource Scope` 限速

在延续 [ADR-0003](0003-control-unified-rule-priority-and-ownership.md) 单一持久化策略权威与 [ADR-0004](0004-control-sqlite-bounded-observation.md) 异步有界 SQLite 观测的前提下，为消除 VPP 进程内大规模指针树堆重建峰值、满足移动端内存回收与热更新原子性，并为跨连接限速与动态防护建立不依赖有损观测通道的数据面闭环，确立以下两项 V3 基础设施契约：

1. **离线编译、只读文件 `mmap` 原子发布（`.skimg`）**：
   - 由 Rust 控制面离线将规则、域名/地址集合与协议服务表编译为版本化、带固定魔数、节区边界校验、对齐校验与 `CRC32C` 完整性校验的不可变只读二进制镜像（`.skimg`），写入原子落盘文件并通过本地 UDS/控制通道将只读句柄发布给 VPP。
   - VPP 以 `PROT_READ` + `MAP_PRIVATE` 映射只读文件（干净可回收文件页，避免不可丢弃匿名脏页峰值），校验全部头与节区边界后通过原子指针一次性切换当前生效版本，拒绝任何篡改或截断镜像并保留旧有效版本继续运行；老版本待所有工作线程完成代次切换后安全 `munmap`。
2. **R02 单一权威 `Resource Scope` 与数据面实时限速**：
   - 跨连接限速、并发配额与动态保护在数据面维护单一权威 `Resource Scope`（固定 128 B 共享作用域 + 64 B 本地状态，零堆分配，热更新按代次隔离零旧配额复用），严禁经有损异步 `Observation` 通道回流执行执法。
   - Phase 1 NFQUEUE 路径采用共享原子 CAS 令牌桶保证硬上限与过载确定性，保留批量租约（adaptive lease）供缓冲型 VPN/网关路径按需启用。

> **跨平台演进修订（2026-12-25）**：在 Windows 平台上，`.skimg` 只读文件映射采用按修订版本号独立命名的镜像文件执行只读映射，待旧版本全线程完成代次切换并解除映射后再清理旧文件（规避 Windows 文件映射期间同名路径覆盖锁），并以受控目录 ACL 替代 Unix `0400`/`0444` 权限（见 [ADR-0013](0013-platform-windows-wintun-baseline-and-windivert-extension.md)）。
