---
status: accepted
---

# 跨平台统一 `Application Subject`、`sakamoto-config-v2` 与 V3 全栈能力对齐

在 `master`（`e5d26cc6`）已落地 VPP `v26.10` + Safe Rust `no_std` SVI 识别内核（[ADR-0009](0009-datapath-vpp2610-svi-rust-batch-and-4slab.md)）、不可变 `SKIMG002` + `Resource Scope`（[ADR-0010](0010-control-immutable-skimg-mmap-and-resource-scope.md)）、特权 Rust Canonical 策略权威（[ADR-0011](0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md)）及 Root 动态 `ct-fastpath` + 双路径本地 `REJECT`（[ADR-0012](0012-datapath-root-ct-fastpath-and-local-reject.md)）底座之上，为彻底消除上层控制面、目录、观测存储与 `Product UI` 仍停留在旧 V1 裸 `u32 uid`、16 字段表单与 20 协议截断上的代差，同时保持 [ADR-0001](0001-arch-vpp-c-datapath-no-cpp.md) 零 C++ 红线、[ADR-0002](0002-arch-nsh-ui-and-service-boundary.md) 解耦原生 `NSH` 服务边界及与 [ADR-0013](0013-platform-windows-wintun-baseline-and-windivert-extension.md) 一致的跨平台身份模型，确立以下五项架构契约：

1. **跨平台统一可读 `Application Subject`、`SKIMG2_SUBJECT_APP` 二进制兼容与确定性 64-bit `subject_id`**：
   - 端到端替换上层配置、`Local Control Endpoint` 协议、`VPP Packet Runtime` 流表/观测、SQLite `Activity Store` 与 `Product UI` 中的硬编码单一整数 `u32 uid`，统一采用跨平台可读 `Application Subject` 字符串与确定性 64-bit `subject_id`：
     - `android.app:<pkg>`（历史迁移或未解析回退使用 `android.uid:<uid>`；Android Root/VPN 数据面通过双槽原子 `uid -> subject_id` 映射表 O(1) 归并，天然兼容 `sharedUserId` 与系统 UID）；
     - `linux.app:<id>`、`linux.svc:<unit>` 与回退主体 `linux.uid:<uid>`；
     - `device.ip:<ip>` 与 `subnet:<cidr>`（用于可选热点/网关转发场景的下游局域网设备与子网归属）；
     - `win.*` 预留命名空间（与 [ADR-0013](0013-platform-windows-wintun-baseline-and-windivert-extension.md) Windows 端主体模型对齐）。
   - **`SKIMG002` 主体枚举兼容性**：`SKIMG2_SUBJECT_APP` 直接复用并语义泛化现有 `SKIMG002` 枚举值 `1`（与原 `SKIMG2_SUBJECT_UID = 1` 二进制兼容），保持 `SKIMG2_SUBJECT_ANY = 0`、`SKIMG2_SUBJECT_GROUP = 2`、`SKIMG2_SUBJECT_DEVICE = 3`、`SKIMG2_SUBJECT_SUBNET = 4` 及 `SKIMG002` 二进制格式版本不变。
   - **跨语言（Rust / Java / C11）确定性 64-bit `subject_id` 编码规则**：`0` 保留给未解析主体（`SUBJECT_ID_UNRESOLVED = 0`）；规范化 UTF-8 应用主体字符串（`android.app:<pkg>`、`android.uid:<uid>`、`linux.app:<id>`、`linux.svc:<unit>`、`linux.uid:<uid>` 及后续 `win.*` 应用主体）统一采用标准 **64-bit FNV-1a**（`offset_basis = 0xcbf29ce484222325`，`prime = 0x100000001b3`；若计算结果为 `0` 则折叠为 `1`）编码为 `SKIMG2_SUBJECT_APP (1)` 的 `subject_id`；`device.ip:<ip>` 与 `subnet:<cidr>` 分别走 `SKIMG2_SUBJECT_DEVICE (3)` 与 `SKIMG2_SUBJECT_SUBNET (4)` 的 IP/前缀匹配路径。
   - 流表保持 `product_flow_entry_t` `256B` 固定布局预算不变，流表与 `Flow & DNS Observation` 携带主体类型与 64-bit `subject_id`，原始底层 `uid` 仅保留作诊断辅助；`Activity Store` 平滑迁移至 `schema = 2` 并以可读 `Application Subject` 作为聚合主键。

2. **单轨结构化 `sakamoto-config-v2` 规则配置模型（`CANONICAL_POLICY_SCHEMA = 4`）**：
   - 以纯结构化 `sakamoto-config-v2` JSON Schema（`CANONICAL_POLICY_SCHEMA = 4`）作为控制面唯一持久化 Canonical 策略源配置及导入/导出格式，全面替代旧 16 字段原始表单假设，继续严格遵守 [ADR-0011](0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md) 的单提交点事务化“先内存校验与预编译（transactional compile-before-commit）、再原子提交源配置、最后在线发布”不变量。
   - 单条策略与文档原生支持：可读 `Application Subject`、JSON 方向枚举 `Inbound` / `Outbound` / `Forward`（分别映射至 `Device Packet Direction` 的 `INPUT` / `OUTPUT` / `FORWARD`）、命名或内联 `Domain List`（含精确匹配、后缀通配与 `SniAbsent` 无 SNI 条件）、命名或内联 IP/CIDR 列表、端口范围、全部 43 项 SVI L7 `Application Protocol` 与 `ECH` 条件、动作（`ALLOW` / `DROP`（UI 展示为 `Block`） / `REJECT` 及 `observe` 观察绑定）、可选 `Resource Scope`（限速 `rate_bps` / 流量配额 `quota_bytes` / 最大并发连接数 `max_conns`）绑定、订阅包开关，以及持久化 DNS 关联与转发防护开关。
   - **旧配置无损自动升级与异构平台主体保留**：控制面启动时自动将既有持久化 `v1` / `CANONICAL_POLICY_SCHEMA = 3` 策略无损升级至 `schema = 4`，交互式导入旧 `v1` 配置文件时亦支持无损自动转换为 `sakamoto-config-v2`；跨平台导入包含非本机平台前缀（如 Linux 端导入 `android.app:*` 或 `win.*`）的规则时，完整保留于文档并标记为未激活项（`foreign_platform_inactive = true`），编译本机 `.skimg` 时跳过而不丢弃用户配置。

3. **46-bit SVI 协议与扩展握手位图贯通及 `Resource Scope` 丢包观测**：
   - 解除策略编译与双端协议目录中 `1001..=1020` 的 20 协议截断，复用现有 64-bit `uint64_t protocol_set`（保持二进制观测结构零膨胀）端到端贯通 `SKIMG002`、Android/Linux 协议目录、`Activity Store` 与 `Product UI`：
     - 位 `0..19`：既有 `1001..1020` 基础协议（100% 保持原位序兼容）；
     - 位 `20..42`：`2001..2023` SVI 扩展 23 项协议（合计 43 项 SVI L7 协议）；
     - 位 `43..45`：扩展握手/特征标记位——位 `43` 为 `ECH_SEEN`、位 `44` 为 `QUIC_V2_SEEN`、位 `45` 为 `GRPC_SEEN`。
   - 将 `Resource Scope`（限速 / 配额 / 并发连接上限）触发的丢包原因码与作用域标识随流观测写入 `Flow & DNS Observation`，由 `Activity Store` 持久化并呈现至活动审计视图。

4. **加密 DNS 上游长连接复用（无 HTTP/2）与默认关闭的跨多 Worker `Domain-IP Association` 执法**：
   - 演进修订 [ADR-0007](0007-dns-application-filtering-and-proxy.md)：内置 `DNS Proxy` 的 `DoT` 与 `DoH` 上游均实现 TLS 会话与 TCP 连接池复用；`DoH` 采用 `HTTP/1.1 Keep-Alive` 配合 `Content-Length` / 分块帧定界复用单连接承载连续查询，**不引入 HTTP/2**（不引入 HPACK/多路复用状态机）。空闲连接遵循有界空闲超时、单连接请求上限与对端 EOF/`Connection: close` 回收策略（首字节写失败且未收到响应时透明重连重试一次），路由或配置代次热切换时立即排空旧代次空闲连接。
   - **ABI 零膨胀运行时开关**：移除编译期死开关，精确复用 **`sakamoto_product_dns_config_t.reserved2`**（结构体偏移 `44`，位于 `exception_count` 之后，同步 VAPI `product_dns_config`）作为位掩码 `flags`（`bit 0 = SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT`，出厂默认 `0` 关闭；校验器放行已知掩码位并拒绝任何未知非零位），同时保持 `sakamoto_product_dns_config_t.reserved`（偏移 `12`）与 `SKDNS001` 文件头 `product_dns_boot_header_t.reserved` 恒为 `0`，并通过 Tab 4 设置页暴露控制开关。
   - **视图隔离与跨应用共享消费裁定**：将 `Domain-IP Association` 升级为跨多 Worker（`N >= 2`）安全的进程级共享无锁 `seqlock` 有界组相联表（按 `(family, address)` 哈希分桶、固定静态预算，热路径仅无锁读），并强制保持 **`network/route-view scoped`** 不变量——每条记录绑定 `(network_revision, route_revision)`，网络切换或 DNS 路由代次变更后旧关联记录立即失效，防止跨网络或 split-horizon 私网 IP 污染。同时显式收口 [ADR-0007](0007-dns-application-filtering-and-proxy.md) 原延后未决的跨应用/Profile 适用范围：鉴于 Android（`netd`）与 Linux（`systemd-resolved`/本地 stub）普遍由系统解析器代应用发起 DNS 查询，经内置 `DNS Proxy` 准入的关联记录在**同一活跃 `(network_revision, route_revision)` 视图内跨本机应用主体共享消费**（适用于 Root 与 VPN/TUN Profile），但严格受限于：① 运行时开关显式开启（出厂默认 `false`）；② 目标流缺失直接协议域名（无 SNI/可见 HTTP/SOCKS 目标）；③ `ONE_CANDIDATE` 唯一候选命中（`MANY_CANDIDATES` 共享 IP 绝不误杀）。

5. **Linux 零 eBPF 桌面应用归属与双端默认关闭的可选热点/网关 `FORWARD` 防护**：
   - **Linux 零 eBPF 桌面应用识别**：在保持零内核模块、零 eBPF 依赖约束下，Linux 守护进程通过独立有界异步解析器调用 `NETLINK_SOCK_DIAG`（`INET_DIAG_REQ_V2` 五元组查询获取 `cookie`/`inode`）结合 `/proc/<pid>/{fd,exe,cgroup}`（识别 systemd user scope、Flatpak、Snap 与 `*.service`）映射至 `linux.app:<id>` / `linux.svc:<unit>`，维护 `(pid, starttime_ticks)` 与 socket `cookie` 进程生命周期双层有界缓存，严禁在 VPP worker 热路径同步扫描 `/proc`；短连接竞态优雅回退至 `linux.uid:<uid>`，零扣包、零阻塞。同步升级 Linux `apps.catalog` 扫描受控 `.desktop`/Flatpak/Snap/systemd 目录入口（严格校验无符号链接越界与大小上限）。
   - **双端显式可选「热点/网关转发防护」（默认关闭 `false`）**：Linux `sakamoto-nfqueue-hooks` 与 Android `RootNfqueueFirewallController` 受持久化开关 `forward_protection_enabled` 控制并在 Tab 4 暴露，**默认关闭（`false`）**以保护 Linux 宿主机 Docker 与虚拟网桥零干扰；用户显式开启后挂载 `FORWARD` 钩子（`FORWARD` 链豁免回环接口与本地 `REJECT` 重注标记，且不参与本机 `OUTPUT`/`INPUT` `ct-fastpath` 旁路，遵循 [ADR-0012](0012-datapath-root-ct-fastpath-and-local-reject.md) 作用域 Fail-Closed 门控），数据面将转发流量方向标为 `FORWARD` 并按内网对端 IP/网段归属为 `device.ip:<ip>` / `subnet:<cidr>`，支持对下游设备施加域名、L7 协议与 `Resource Scope` 策略执法。
