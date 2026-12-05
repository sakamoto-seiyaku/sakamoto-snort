# Current mainline

Checked: 2026-12-05, binary qualification commit `6a901f7205ee143b9efbaee67523a0b9a3a86d98` (aligned with `SAKAMOTO-339` joint acceptance and `SAKAMOTO-340` preview release docs at `a5f4c2bd282f4fc4da9c81690ffbffc4dba6613e`).
This is an implementation map. Dated reports retain their own source/artifact identities;
Plane owns active work state.

## Capabilities and evidence

| Area | Current implementation and qualification |
| --- | --- |
| Shared packet runtime | VPP-native C `VPP Packet Runtime`, Root NFQUEUE and VPN TUN with owner-local HEV/lwIP Direct Egress; configurable FlowOwners and dedicated VPN TUN I/O ([ADR-0005](../adr/0005-datapath-per-worker-flow-and-conntrack.md), [ADR-0006](../adr/0006-datapath-vpn-lwip-direct-egress.md), [ownership contract](../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md)). Controlled Pixel Root/VPN N1/N3: [S303](../testing/2026-10-22_S303_ANDROID_CONFIGURABLE_TOPOLOGY.md). V1 cross-platform joint acceptance (Debian 13 & Ubuntu 26.04 `.deb` + `sakamoto-control.service` + Pixel 6a `root`/`vpn`): [S339](../testing/2026-12-05_S339_V1_JOINT_ACCEPTANCE.md). |
| Rules and configuration | VPP-owned persistent configuration, unified whole-rule priority, groups/bindings, Boolean/static/CT/protocol/domain conditions, bounded compilation and result caches ([ADR-0003](../adr/0003-control-unified-rule-priority-and-ownership.md), [T01](../interfaces/T01_RULE_CONFIGURATION.md)). T01–T19/R1–R4 records are indexed in [testing](../testing/README.md); durable product boundaries live in [product constraints](../product/PRODUCT_CONSTRAINTS.md). |
| Original-path DNS | Root/VPN UDP/TCP, IPv4/IPv6, QName/CNAME policy and normal query/reply observations ([ADR-0007](../adr/0007-dns-application-filtering-and-proxy.md)). [S314](../testing/2026-10-23_S314_VPN_TCP_DNS.md) composes the first-stage qualification; S310–S313 retain individual scopes. |
| Optional DNS proxy | Root/VPN client UDP/TCP replacement, current policy, ordinary upstreams and bounded cancellation/return paths. S315–S318 records in [testing](../testing/README.md) retain each Adapter's qualification. Original-path denial is DROP; complete-message proxy denial is REFUSED, resolution failure SERVFAIL. |
| DNS data and routing | Owner-local answer cache, independent policy for coalesced queries, ordered primary/backup resolvers, resolution views and local exceptions: [S319](../testing/2026-10-27_S319_DNS_ANSWER_CACHE.md), [S320](../testing/2026-10-27_S320_DNS_COALESCING.md), [S321](../testing/2026-10-29_S321_ORDERED_DNS_ROUTING.md). |
| Encrypted DNS upstreams | Authenticated [DoT/bootstrap](../testing/2026-10-29_S322_DOT_BOOTSTRAP.md) and [DoH](../testing/2026-10-31_S323_DOH.md) through the shared owner. DoH uses HTTP/1.1 POST and ALPN `http/1.1`; H2/H3-only endpoints are outside qualified scope. |
| Connection domain facts | TLS/QUIC/DTLS SNI, visible HTTP request targets and SOCKS CONNECT targets feed policy. DNS association pairs are collected with an independent two-hour life; association enforcement is disabled and cross-App/profile use remains deferred. See [S324](../testing/2026-10-31_S324_ASSOCIATION.md) and [S325–S328](../testing/2026-11-01_S328_DNS_COMBINED.md). |
| Observation, `NSH` UI & packaging | VPP exports bounded observations; Rust maintains SQLite `Activity Store` and local UDS IPC ([ADR-0004](../adr/0004-control-sqlite-bounded-observation.md), [control IPC](../interfaces/CONTROL_IPC_CONTRACT.md)). Pure-Rust `NSH` 4-Tab `Product UI` ships decoupled from background services on Android (`RuntimeService`) and Linux (`sakamoto-control.service`, Debian 13 & Ubuntu 26.04 `.deb`; [ADR-0002](../adr/0002-arch-nsh-ui-and-service-boundary.md), [S339](../testing/2026-12-05_S339_V1_JOINT_ACCEPTANCE.md), [preview release notes](../release/RELEASE_NOTES_v0.1.0-preview.md)). `DebugControlActivity` stays Debug-APK only. |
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
| Rust control, IPC, `NSH` UI & storage | [`crates/product-core/src/`](../../crates/product-core/src/) (`control_server.rs`, `session.rs`, `rule_config.rs`, `rule_import.rs`, `observation_store.rs`, `ffi.rs`), [`crates/control-ipc/`](../../crates/control-ipc/), [`crates/sakamoto-ui/`](../../crates/sakamoto-ui/), [`crates/sakamoto-ui-linux/`](../../crates/sakamoto-ui-linux/), [`crates/sakamoto-ui-android/`](../../crates/sakamoto-ui-android/) |
| Linux service & DEB packaging | [`packaging/systemd/`](../../packaging/systemd/) (`sakamoto-control.service`), [`packaging/linux/`](../../packaging/linux/) (`sakamoto-nfqueue-hooks`, `sakamoto-control-launch`), [`packaging/deb/docker-build-and-verify.sh`](../../packaging/deb/docker-build-and-verify.sh) |
| Android supervision & release gate | [`app/android-runtime/`](../../app/android-runtime/): production `RuntimeService`/`VpnService` and `NSH` Activity in `src/main`; `DebugControlActivity` in [`src/debug`](../../app/android-runtime/src/debug/) ships only in Debug APKs ([release gate](../product/ANDROID_V1_RELEASE_GATE.md)) |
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
- Pixel cellular handover, bare-metal Linux PID 1 / physical NIC switching, broader Android OEM coverage,
  offline Android production keystore cutover, power/thermal budgets and formal throughput release gates remain separate ([S339 limits](../testing/2026-12-05_S339_V1_JOINT_ACCEPTANCE.md#6-explicit-qualification-limits)).

## Work and further reading

Active work items, `/to-spec` specifications, priorities and acceptance decisions are tracked exclusively in Plane (`SAKAMOTO`)—see the [issue tracker guide](../agents/issue-tracker.md).

Read the [documentation map](../README.md), [domain glossary](../../GLOSSARY.md), [accepted ADRs](../adr/),
[typed interfaces](../INTERFACE_SPECIFICATION.md), [product overview](../product/README.md)
and [dated evidence](../testing/README.md) as needed.
