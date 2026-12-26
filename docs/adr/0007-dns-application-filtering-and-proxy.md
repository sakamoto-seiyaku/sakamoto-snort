---
status: accepted
---

# Root 与 VPN 统一应用级 DNS 过滤、可选加密代理与连接域名归因

Root 与 VPN 共用同一套全序统一优先级的应用级 DNS 过滤与可选内置代理（支持普通 DNS / DoT / DoH 与局域网解析例外），默认保留系统原有解析器路径，仅在用户显式启用替换时切入代理且已配置加密上游全失败无缓存时返回 `SERVFAIL` 不静默降级明文；策略拒绝在原报文路径执行包级 `DROP`，在具备完整消息边界的内置代理路径返回 `REFUSED`。针对系统解析进程代发或未知归属的 DNS 查询在查询期直接放行而不猜测或阻塞等待，后续连接评估依据直接协议目标域名（TLS/QUIC/DTLS SNI、可见 HTTP 与 SOCKS 目标）执行且全程严禁扣包或重放等待识别。当前实现仅采集有界 `Domain-IP Association` 候选证据，关联执法尚未启用且跨应用/Profile 适用范围延后未决；未来若启用关联兜底，仅限直接域名不可得且有效关联候选唯一时生效。

> **演进修订（2026-12-26）**：依据 [ADR-0014](0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md)，加密 DNS 上游升级为 `DoT` TLS 会话/连接池复用与 `DoH` `HTTP/1.1 Keep-Alive` 帧定界复用（不引入 HTTP/2，具备有界空闲超时回收与配置切换排空）；同时移除关联执法的编译期死开关，改为跨多 Worker 无锁 `seqlock` 共享且强制按 `(network_revision, route_revision)` 视图隔离（`network/route-view scoped`，网络切换或 DNS 路由代次变更后旧记录立即失效，防跨网络或 split-horizon 私网 IP 污染）的 `Domain-IP Association` 表与经 `sakamoto_product_dns_config_t.reserved2`（`SKDNS001` / VAPI）下发的运行时开关（**出厂默认关闭 `false`**）。本文原“跨应用/Profile 适用范围延后未决”由此显式收口：鉴于 Android（`netd`）与 Linux（`systemd-resolved`/本地 stub）普遍由系统解析器代发 DNS 查询，经内置代理准入的关联记录在同一活跃 `(network_revision, route_revision)` 视图内跨本机应用主体共享消费（适用于 Root 与 VPN/TUN Profile），并严格受限于：① 运行时开关显式开启；② 目标流缺失直接协议域名；③ `ONE_CANDIDATE` 唯一候选命中（`MANY_CANDIDATES` 共享 IP 绝不误杀）。
