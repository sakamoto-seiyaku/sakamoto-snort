---
status: accepted
---

# 特权 Rust 控制面唯一源配置权威、`SKIMG002` 单一生产策略引擎与 DNS Proxy 解耦

本决策演进修订 [ADR-0003](0003-control-unified-rule-priority-and-ownership.md) 中“VPP 独占持久化源配置”的归属条款，并在 [ADR-0010](0010-control-immutable-skimg-mmap-and-resource-scope.md) 之上完成唯一生产策略引擎的全面切流与旧双轨清退：

1. **特权 Rust 控制面持有唯一 Canonical 源配置权威（支持离线编辑与启动即生效）**：
   - 特权 Rust 控制面（Linux `sakamoto-control.service` / `product-host` 与 Android `RuntimeService` 内嵌 `product-runtime-ffi` / `product-core`）独占唯一的 canonical 策略源配置文件（`schema: 3`，原子 JSON 落盘：`tmp + sync_all + rename`），承载纯结构化规则谓词（`CanonicalRuleSpec` / `CanonicalPredExpr`，零旧 16 字段空格文本持久化）、独立域名列表（`lists`）与独立 IP CIDR 集合表（`ip_lists` -> `SKIMG002` `SrcIpSet`/`DstIpSet`）、规则组 DAG 与主体绑定（`enforce` / `observe`）、一等 `network_gates`、`Resource Scope`（含 `quota_bytes`）、完整 DNS 路由配置、64-bit 规则版本账本与单调递增 `saved_revision`（配合 `expected_saved_revision` 乐观并发校验及 `rules.export` → `rules.import` 无损往返）。
   - 控制面严格执行单提交点事务化“先内存校验并预编译（**transactional compile-before-commit**）→ 预写 `current.dns`（`SKDNS001`，权限 `0444`）→ 最后以 `canonical-policy.json` 原子写盘作为唯一最终提交点 → 在线热发布”：所有变更先在内存中构造候选配置、经同源 C 校验器验证 DNS 路由契约并离线编译不可变只读 `SKIMG002`（`.skimg`，权限 `0400`/`0444`，镜像上限 `20 MiB`），再原子预写 `current.dns`（失败则清理新 `.skimg` 而不触碰 `canonical-policy.json`），最后原子提交 `canonical-policy.json`（失败则尽力回滚 `current.dns` 并清理新 `.skimg`），在线时再经轻量 VAPI 发布给 VPP。编译或校验失败直接返回错误且**绝不提交**新的 `canonical-policy.json` 或覆盖旧有效 `.skimg`/`current.dns`（保留上一版 `saved_revision`，避免坏配置锁死守护进程重启）；首次启动若源文件缺失自动初始化空默认放行配置并预编译 `.skimg` 与 `current.dns`，源文件损坏或为符号链接则 Fail-Closed 拒绝覆盖或启动。
   - **离线能力与启动即生效**：当 VPP 处于停止或暂停态时，用户仍可通过 UDS 控制面完成规则查看、编辑、导入、清空、网络门控与 DNS 配置保存及 `.skimg`/`current.dns` 预编译（此时 `active_revision = 0`）；VPP 随后启动或建连时，于 `product_core_init` 零空窗加载当前预编译 `.skimg` 与 `current.dns`（`SKDNS001`）并在建连时同步校验，实现启动即生效。
2. **`SKIMG002` 唯一生产策略引擎与完整能力闭环**：
   - 移除 VPP 进程内旧 256 规则 / 256 域名固定数组规则配置、双银行 `l4_policy_banks[2]`、`product_policy_cache`、`product_domains`/`rax` 及 `200+ KiB` 单体 VAPI `product_core_rule_config`，无向前兼容双轨或旧 `SKRULE08` 二进制迁移器。
   - 统一 `SKIMG002` 默认与强制上限为 `20 MiB`，补齐 `skimg_scope_entry_t.quota_bytes` 与 `SKIMG2_MODE_SHADOW`（`observe` 模式）完整规则归因及 `RULE_NAMES` 回显至 `Activity Store`；`product_core_status` 与诊断指标全面以 `skimg2_slot` 为唯一权威。
   - VPP 退化为纯无状态 `mmap` 策略执行器，通过轻量 VAPI `product_core_skimg2_publish` / `product_core_skimg2_clear` 与启动环境变量 `SAKAMOTO_PRODUCT_SKIMG2_DIR` / `SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH` 完成原子只读映射与热切，支持万级域名与规则集无缝在线热更新。
3. **独立 `dns_route_slot` 与内置 DNS Proxy 解耦**：
   - 新增独立 VAPI `product_core_dns_config` 与原子双缓冲 `dns_route_slot`，将内置 DNS 路由配置（Plain/DoT/DoH 多端点、路由与域名例外）与策略镜像 `skimg2_slot` 彻底解耦。
   - `src/product/core/dns/` 保持纯 ISO C11 无平台/VPP 依赖，通过纯 C11 策略求值回调接入 `skimg2`，移除此前 DNS Proxy 与 `skimg2` 的互斥门控，支持在开启内置 DNS Proxy 的同时无缝热切万级域名 `.skimg` 并完整保留 [ADR-0007](0007-dns-application-filtering-and-proxy.md) 的 QName/CNAME 链策略检查。

> **跨平台演进修订（2026-12-25）**：Windows 端对标 Android 单服务内嵌部署模型，将特权 Rust 控制面与 VPP 运行时合并在同一 Windows 系统服务（SCM）进程内直接调用（无需移植 Linux `/dev/shm` 共享内存版 VAPI）；`.skimg` 按版本号使用独立文件名只读映射、待 VPP 全线程解绑旧版后再清理磁盘文件（`current.dns` 读取后不长期占用文件句柄），并以受控目录 ACL 与本地 SDDL Named Pipe 替代 Unix `0400`/`0444` 文件权限与 UDS 控制通道；同时将 Canonical 策略源配置、控制协议、VPP 流表/观测、`Activity Store` 与 `Product UI` 的主体键由单一整数 `u32 uid` 一步到位泛化为跨平台可读 `Application Subject` 字符串与 64-bit 主体标识（见 [ADR-0013](0013-platform-windows-wintun-baseline-and-windivert-extension.md)）。

> **V3 能力对齐演进修订（2026-12-26）**：依据 [ADR-0014](0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md)，特权 Rust 控制面的唯一 Canonical 策略源配置与导出/导入格式单轨升级为结构化 `sakamoto-config-v2`（`CANONICAL_POLICY_SCHEMA = 4`，支持启动期与交互式导入从 `schema = 3`/v1 无损自动升级，跨平台导入异构平台 `Application Subject` 时保留为未激活项不丢弃）；`SKIMG002` 保持格式版本不变并复用 `SKIMG2_SUBJECT_APP = 1`（原 `SKIMG2_SUBJECT_UID`）承载跨语言确定性 64-bit FNV-1a `subject_id`，编译与观测贯通全部 46-bit SVI 协议与扩展握手位图（`1001..1020`、`2001..2023`、`ECH_SEEN`/`QUIC_V2_SEEN`/`GRPC_SEEN`）及 `FORWARD` 方向、`Resource Scope` 丢包归因；`current.dns`（`SKDNS001`）与 VAPI `product_dns_config` 精确复用 `sakamoto_product_dns_config_t.reserved2`（偏移 `44`，位于 `exception_count` 之后）作为位掩码 `flags`（`bit 0 = SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT`，默认关闭 `false`，校验器拒绝未知非零位；`sakamoto_product_dns_config_t.reserved` 偏移 `12` 与文件头 `product_dns_boot_header_t.reserved` 恒为 `0`），继续严格保持单提交点事务化 `transactional compile-before-commit` 不变量。
