# Current mainline

Checked: 2026-11-02, source HEAD `a02c74021f92ddd5db8d99edc895a13906e16757` (aligned to current ADR/glossary layout and S332 debug-query state on 2026-12-04).
This is an implementation map. Dated reports retain their own source/artifact identities;
this documentation update adds no build, device or release qualification. Plane owns work state.

## Capabilities and evidence

| Area | Current implementation and qualification |
| --- | --- |
| Shared packet runtime | VPP-native C, Root NFQUEUE and VPN TUN with owner-local HEV/lwIP Direct Egress; configurable FlowOwners and dedicated VPN TUN I/O ([ADR-0005](../adr/0005-datapath-per-worker-flow-and-conntrack.md), [ADR-0006](../adr/0006-datapath-vpn-lwip-direct-egress.md), [ownership contract](../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md)). Controlled Pixel Root/VPN N1/N3 function: [S303](../testing/2026-10-22_S303_ANDROID_CONFIGURABLE_TOPOLOGY.md). Earlier Linux/Pixel foundation: [scoped joint report](../testing/2026-09-13_FOUNDATION_JOINT_ACCEPTANCE.md). Linux `systemd` service and packaging are not yet delivered. |
| Rules and configuration | VPP-owned persistent configuration, unified whole-rule priority, groups/bindings, Boolean/static/CT/protocol/domain conditions, bounded compilation and result caches ([ADR-0003](../adr/0003-control-unified-rule-priority-and-ownership.md), [T01](../interfaces/T01_RULE_CONFIGURATION.md)). T01–T19/R1–R4 records are indexed in [testing](../testing/README.md); durable product boundaries live in [product constraints](../product/PRODUCT_CONSTRAINTS.md). |
| Original-path DNS | Root/VPN UDP/TCP, IPv4/IPv6, QName/CNAME policy and normal query/reply observations ([ADR-0007](../adr/0007-dns-application-filtering-and-proxy.md)). [S314](../testing/2026-10-23_S314_VPN_TCP_DNS.md) composes the first-stage qualification; S310–S313 retain individual scopes. |
| Optional DNS proxy | Root/VPN client UDP/TCP replacement, current policy, ordinary upstreams and bounded cancellation/return paths. S315–S318 records in [testing](../testing/README.md) retain each Adapter's qualification. Original-path denial is DROP; complete-message proxy denial is REFUSED, resolution failure SERVFAIL. |
| DNS data and routing | Owner-local answer cache, independent policy for coalesced queries, ordered primary/backup resolvers, resolution views and local exceptions: [S319](../testing/2026-10-27_S319_DNS_ANSWER_CACHE.md), [S320](../testing/2026-10-27_S320_DNS_COALESCING.md), [S321](../testing/2026-10-29_S321_ORDERED_DNS_ROUTING.md). |
| Encrypted DNS upstreams | Authenticated [DoT/bootstrap](../testing/2026-10-29_S322_DOT_BOOTSTRAP.md) and [DoH](../testing/2026-10-31_S323_DOH.md) through the shared owner. DoH uses HTTP/1.1 POST and ALPN `http/1.1`; H2/H3-only endpoints are outside qualified scope. |
| Connection domain facts | TLS/QUIC/DTLS SNI, visible HTTP request targets and SOCKS CONNECT targets feed policy. DNS association pairs are collected with an independent two-hour life; association enforcement is disabled and cross-App/profile use remains deferred. See [S324](../testing/2026-10-31_S324_ASSOCIATION.md) and [S325–S328](../testing/2026-11-01_S328_DNS_COMBINED.md). |
| Observation and debug queries | VPP exports bounded observations; Rust maintains SQLite history, windows and current-flow queries ([ADR-0004](../adr/0004-control-sqlite-bounded-observation.md), [E02](../interfaces/E02_SQLITE_OBSERVATION.md); T21–T28 in [testing](../testing/README.md)). `DebugControlActivity` reads observations through the [shared debug queries](../testing/2026-11-02_S332_DEBUG_QUERY.md). The retired Java AppDetail models are gone. Formal `NSH` Product UI ([ADR-0002](../adr/0002-arch-nsh-ui-and-service-boundary.md)) is selected as target architecture and not yet implemented. |
| Android lifecycle and identity | Java `RuntimeService` supervises one active Root/VPN runtime under [Android lifecycle contract](../interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md). Ordinary VPN Start: [S289](../testing/2026-09-28_S289_VPN_NORMAL_START.md). Asynchronous VPN UID/incarnation ownership ([ADR-0008](../adr/0008-platform-android-vpn-async-uid.md)): [S290](../testing/2026-11-01_S290_VPN_UID_RESOLVER.md); its report distinguishes device-tested code from later review fixes and Host coverage. |

The user accepted [S328 DNS combined qualification](../testing/2026-11-01_S328_DNS_COMBINED.md)
on 2026-11-01: one artifact, Root/VPN × N1/N3, two generations and scoped per-capability
runs. Observation backpressure, handover and the N>1 view/semantics/capacity matrices remain
explicitly uncovered. The result does not qualify association enforcement, which remains deferred in Plane.
S290's subsequent refactor and fixes have their own narrower qualification above.

## Code responsibilities

All filenames below are in [`src/product/vpp/`](../../src/product/vpp/) unless a directory is given.
Root/VPN ingress enters the shared packet graph and canonical FlowOwner, then policy/Flow processing
and Adapter completion; VPN ALLOW uses the owner-local transport stack and the shared return path.

| Responsibility | Source entry |
| --- | --- |
| Graph, ownership, completion, reassembly | `product_packet_graph.c`, `product_packet*.h`, `product_fragment.*` and private graph includes |
| Rule management and matching | `product_rule_config.*`, `product_l4_policy.*`, `product_domains*` |
| Flow lifetime and protocol/domain facts | `product_flow_entry.*`, `product_flow_expiry.*`, `product_flow_{tcp,udp,icmp,lpi,sni,quic,dtls,http}.c`, `product_{http,socks}_target.*` |
| Shared DNS semantics and proxy state | `product_dns.*`, `product_dns_tcp.*`, `product_dns_proxy.*`, `product_dns_cache.inc`, `product_dns_route.h`, `product_dns_assoc.*` |
| Encrypted upstream transport | `product_dns_tls.*`, `product_dns_bootstrap.*`, `product_dns_http.*`; pinned Mbed TLS in [`third_party/`](../../third_party/) |
| Root capture and DNS I/O | `product_root_nfqueue_adapter.*`, `product_root_dns_adapter.inc`, `product_root_dns_{io,tcp_io}.*` |
| VPN capture, forwarding and App identity | `product_vpn_tun_adapter.*`, `product_vpn_flow_stack*`, `product_vpn_socket_broker.*`, `product_vpn_uid_resolver.*`; [`third_party/hev/`](../../third_party/hev/) |
| Typed ABI and native control/observation transport | [`src/product/include/`](../../src/product/include/), [`src/product/native/`](../../src/product/native/), [interface map](../INTERFACE_SPECIFICATION.md) |
| Rust control, queries and observation storage | [`crates/product-core/src/`](../../crates/product-core/src/): `session.rs`, `rule_config.rs`, `rule_import.rs`, `observation_service.rs`, `observation_store.rs`, `dns_observation.rs`, `ffi.rs` |
| Android supervision and validation UI | [`app/android-runtime/`](../../app/android-runtime/): production supervision, control/broker classes and JNI in `src/main`; the Activity and probes in [`src/debug`](../../app/android-runtime/src/debug/) ship only in Debug APKs |
| Host fixtures | [`tests/host/fixtures/`](../../tests/host/fixtures/): packet-free ABI fixture and retained historical packet-graph evidence sources |
| Builds and verification | [`tools/product/`](../../tools/product/), [APK builder](../../app/android-runtime/scripts/build-debug-apk.sh), [test layout](../../tests/README.md), [tooling](../tooling/README.md) |

The observation path is VPP producer → native transport → Rust observation service/SQLite → shared query API (exposed in `DebugControlActivity` per [S332](../testing/2026-11-02_S332_DEBUG_QUERY.md); the historical channel-gap note is in [reviews](../reviews/2026-11-01_ACTIVITY_CHANNEL_GAP.md)).
POCs and the removed Snort C++ implementation are not product code or compatibility fallbacks
([ADR-0001](../adr/0001-arch-vpp-c-datapath-no-cpp.md)).

## Runtime defaults and limits

Root uses batch+packed, 128 ordinary receive/pending slots, 48 primary credits, a 16-datagram
callback budget, a 1 MiB socket request and NFQUEUE maxlen4096. The scoped
[October 13 record](../testing/2026-10-13_ROOT_COMPOSITE_DEFAULTS.md) retains the 16kpps
primary rejections and does not establish a whole-path CPU gain.

VPN defaults include MTU10000/MSS9940, 2048 ordinary-page VPP buffers with 10240-byte data,
a 65,528-byte TCP send profile, 48 primary credits and 64-packet shared windows. See
[ADR-0005](../adr/0005-datapath-per-worker-flow-and-conntrack.md),
[ADR-0006](../adr/0006-datapath-vpn-lwip-direct-egress.md) and
[adopted-window qualification](../testing/2026-10-22_S308_ADOPTED_UNIFIED_WINDOWS.md).
TCP batch/readiness experiments remain opt-in; dated throughput results do not promise a current rate.

- VPN App identity is asynchronous: early packets can precede a known UID. A system resolver UID
  is not the original App; system/App cache hits that never reach ingress are not query decisions.
- The real 24-hour TCP ESTABLISHED expiry/reuse test remains user-deferred and unverified.
- Pixel cellular handover and real Linux physical Wi-Fi/Wired/Mobile coverage remain unproved.
- Signed releases, supported-device coverage, formal `NSH` Product UI, Linux `systemd`/package delivery,
  power/thermal budgets and formal performance gates remain separate from the scoped functional results.

## Work and further reading

Active work items, `/to-spec` specifications, priorities and acceptance decisions are tracked exclusively in Plane (`SAKAMOTO`)—see the [issue tracker guide](../agents/issue-tracker.md).

Read the [documentation map](../README.md), [domain glossary](../../GLOSSARY.md), [accepted ADRs](../adr/),
[typed interfaces](../INTERFACE_SPECIFICATION.md), [product overview](../product/README.md)
and [dated evidence](../testing/README.md) as needed.
