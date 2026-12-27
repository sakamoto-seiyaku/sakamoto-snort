# Current mainline

Code map: 2026-12-19. Earlier V1 binary qualification (2026-12-05): commit `6a901f7205ee143b9efbaee67523a0b9a3a86d98` (aligned with `SAKAMOTO-339` joint acceptance and `SAKAMOTO-340` preview release docs at `a5f4c2bd282f4fc4da9c81690ffbffc4dba6613e`); V3 datapath & control foundations ([ADR-0009](../adr/0009-datapath-vpp2610-svi-rust-batch-and-4slab.md), [ADR-0010](../adr/0010-control-immutable-skimg-mmap-and-resource-scope.md)) are now landed on `master`.
This is an implementation map. Dated reports retain their own source/artifact identities;
Cartographer (`SKM` team) owns active work state.

## Capabilities and evidence

| Area | Current implementation and qualification |
| --- | --- |
| Shared packet runtime | VPP `v26.10` (`4acb320269bc4f3533e35c80afedac38853b2f60`) C `VPP Packet Runtime`, 4-Slab 64B flow layout, Safe Rust `no_std` SVI (`svi-core`/`svi-ffi`, zero C++), Root NFQUEUE (dynamic `ct-fastpath` + local `REJECT`) and VPN TUN (owner-local HEV/lwIP Direct Egress + zero-copy TUN `REJECT`); configurable FlowOwners and dedicated VPN TUN I/O ([ADR-0005](../adr/0005-datapath-per-worker-flow-and-conntrack.md), [ADR-0006](../adr/0006-datapath-vpn-lwip-direct-egress.md), [ADR-0009](../adr/0009-datapath-vpp2610-svi-rust-batch-and-4slab.md), [ADR-0012](../adr/0012-datapath-root-ct-fastpath-and-local-reject.md), [ownership contract](../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md)). Controlled Pixel Root/VPN N1/N3: [S303](../testing/2026-10-22_S303_ANDROID_CONFIGURABLE_TOPOLOGY.md). V1 cross-platform joint acceptance: [S339](../testing/2026-12-05_S339_V1_JOINT_ACCEPTANCE.md). |
| Rules and configuration | Privileged Rust canonical policy store, offline-editable unified whole-rule priority, groups/bindings (`enforce`/`observe`), built-in low-FP `sakamoto-standard` rule pack (~18.8k domains, `REJECT`/`DROP`/`SHADOW`), first-class `network_gates`, `Resource Scope` (rate/burst/quota/conns), and stateless VPP `SKIMG002` `.skimg` `mmap` cutover with decoupled `dns_route_slot` ([ADR-0003](../adr/0003-control-unified-rule-priority-and-ownership.md), [ADR-0010](../adr/0010-control-immutable-skimg-mmap-and-resource-scope.md), [ADR-0011](../adr/0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md), [T01](../interfaces/T01_RULE_CONFIGURATION.md)). |
| Original-path DNS | Root/VPN UDP/TCP, IPv4/IPv6, QName/CNAME policy and normal query/reply observations ([ADR-0007](../adr/0007-dns-application-filtering-and-proxy.md)). [S314](../testing/2026-10-23_S314_VPN_TCP_DNS.md) composes the first-stage qualification; S310–S313 retain individual scopes. |
| Optional DNS proxy | Root/VPN client UDP/TCP replacement, current policy, ordinary upstreams and bounded cancellation/return paths. S315–S318 records in [testing](../testing/README.md) retain each Adapter's qualification. Original-path denial is DROP; complete-message proxy denial is REFUSED, resolution failure SERVFAIL. |
| DNS data and routing | Owner-local answer cache, independent policy for coalesced queries, ordered primary/backup resolvers, resolution views and local exceptions: [S319](../testing/2026-10-27_S319_DNS_ANSWER_CACHE.md), [S320](../testing/2026-10-27_S320_DNS_COALESCING.md), [S321](../testing/2026-10-29_S321_ORDERED_DNS_ROUTING.md). |
| Encrypted DNS upstreams | Authenticated [DoT/bootstrap](../testing/2026-10-29_S322_DOT_BOOTSTRAP.md) and [DoH](../testing/2026-10-31_S323_DOH.md) through the shared owner, surfaced end-to-end in Tab 4 NSH UI with built-in Cloudflare/Google/Quad9/AdGuard presets (`DoT`, `DoH`, `DoH+DoT` fallback), advanced `config_spec` validation, and runtime `dns_spec_applied`/`dns_spec_digest` readback. DoH uses HTTP/1.1 POST and ALPN `http/1.1`; H2/H3-only endpoints are outside qualified scope. |
| Connection domain facts | TLS/QUIC/DTLS SNI, visible HTTP request targets and SOCKS CONNECT targets feed policy. DNS association pairs are collected with an independent two-hour life; association enforcement is disabled and cross-App/profile use remains deferred. See [S324](../testing/2026-10-31_S324_ASSOCIATION.md) and [S325–S328](../testing/2026-11-01_S328_DNS_COMBINED.md). |
| Observation, `NSH` UI & packaging | VPP exports bounded observations; Rust maintains SQLite `Activity Store`, `apps.catalog` UID directory (Linux `/etc/passwd` + Android `PackageManager`), and local UDS IPC ([ADR-0004](../adr/0004-control-sqlite-bounded-observation.md), [control IPC](../interfaces/CONTROL_IPC_CONTRACT.md)). Pure-Rust `NSH` 4-Tab `Product UI` (Standard Mode card, 4-action `ALLOW`/`REJECT`/`DROP`/`SHADOW` rules & Activity quick actions, App Directory picker, encrypted DNS presets) ships decoupled from background services on Android (`RuntimeService`) and Linux (`sakamoto-control.service`, Debian 13 & Ubuntu 26.04 `.deb`; [ADR-0002](../adr/0002-arch-nsh-ui-and-service-boundary.md), [S339](../testing/2026-12-05_S339_V1_JOINT_ACCEPTANCE.md), [preview release notes](../release/RELEASE_NOTES_v0.1.0-preview.md)). `DebugControlActivity` stays Debug-APK only. |
| Android lifecycle and identity | Java `RuntimeService` supervises one active Root/VPN runtime under [Android lifecycle contract](../interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md). Ordinary VPN Start: [S289](../testing/2026-09-28_S289_VPN_NORMAL_START.md). Asynchronous VPN UID/incarnation ownership ([ADR-0008](../adr/0008-platform-android-vpn-async-uid.md)) uses a 1024-slot 4-way cache, `FlowEntry->uid` fallback, per-owner burst token bucket, and Wire Protocol v2 micro-batch `SEQPACKET` (`VpnUidBroker`, up to 16 tuples/frame): [S290](../testing/2026-11-01_S290_VPN_UID_RESOLVER.md). |

The user accepted [S328 DNS combined qualification](../testing/2026-11-01_S328_DNS_COMBINED.md)
on 2026-11-01: one artifact, Root/VPN × N1/N3, two generations and scoped per-capability
runs. Observation backpressure, handover and the N>1 view/semantics/capacity matrices remain
explicitly uncovered. The result does not qualify association enforcement, which remains deferred in Plane.
S290's subsequent refactor and fixes have their own narrower qualification above.

## Code responsibilities

Root/VPN ingress enters the shared packet graph and canonical FlowOwner, then policy/Flow processing
and Adapter completion; VPN ALLOW uses the owner-local transport stack and the shared return path.
The seven C areas under [`src/product/`](../../src/product/) share one
[production source list](../../src/product/cmake/ProductSources.cmake).

| Area | Responsibility |
| --- | --- |
| [core](../../src/product/core/) | Packet parsing and fragments, CT, policy, domain and protocol matching, DNS semantics and stateless graph projections |
| [runtime](../../src/product/runtime/) | Configuration encoding and compilation, Flow state, DNS, observation and topology |
| [adapters](../../src/product/adapters/) | Root NFQUEUE and DNS I/O, VPN TUN, [HEV](../../third_party/hev/) and UID lookup, Linux networking, resolver, crypto, recognition, memory and storage backends |
| [bridge](../../src/product/bridge/) | Shared packet contracts and DNS handoff between adapters and the owner |
| [native](../../src/product/native/) | Generated-VAPI client and observation transport |
| [vpp](../../src/product/vpp/) | Product plugin, packet graph, Flow expiry, DNS owner, observation and diagnostics |
| [include](../../src/product/include/) | Public typed ABI and headers ([interface map](../INTERFACE_SPECIFICATION.md)) |

The [14-crate Rust workspace](../../Cargo.toml) uses one root [Cargo.lock](../../Cargo.lock).
Under [`crates/`](../../crates/):

- `control-ipc` owns the protocol, client and transport; `product-core` dispatches requests and
  manages sessions/rules; `product-native-sys` binds the native transport; `skimg` owns the
  immutable `.skimg` binary policy image format ([ADR-0010](../adr/0010-control-immutable-skimg-mmap-and-resource-scope.md)).
- `svi-core` (`#![no_std]`, `#![forbid(unsafe_code)]`) and `svi-ffi` implement SVI batch protocol
  verification statically linked into `product_core_plugin.so` ([ADR-0009](../adr/0009-datapath-vpp2610-svi-rust-batch-and-4slab.md)).
- `product-observation` defines observation data and `product-store` owns SQLite persistence;
  `product-host` builds `sakamoto-product-core-host`; `product-runtime-ffi` exports the runtime ABI.
- `sakamoto-ui` shares NSH features across `sakamoto-ui-linux` and `sakamoto-ui-android`;
  `product-e2e` exercises the integrated UI and service.

| Platform and verification | Entry |
| --- | --- |
| Linux service & DEB packaging | [`packaging/systemd/`](../../packaging/systemd/) (`sakamoto-control.service`), [`packaging/linux/`](../../packaging/linux/) (`sakamoto-nfqueue-hooks`, `sakamoto-control-launch`), [`packaging/deb/docker-build-and-verify.sh`](../../packaging/deb/docker-build-and-verify.sh) |
| Android supervision & release gate | [`app/android-runtime/`](../../app/android-runtime/): production `RuntimeService`/`VpnService` and `NSH` Activity in `src/main`; `DebugControlActivity` in [`src/debug`](../../app/android-runtime/src/debug/) ships only in Debug APKs ([release gate](../product/ANDROID_V1_RELEASE_GATE.md)) |
| Host gate | [`tests/run-core-regression.sh --host`](../../tests/run-core-regression.sh) builds [fixtures](../../tests/host/fixture-build/) before [Host tests](../../tests/host/README.md) run them. |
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

Active work items, `/to-spec` specifications, priorities and acceptance decisions are tracked exclusively in Cartographer (`SKM` team)—see the [issue tracker guide](../agents/issue-tracker.md).

Read the [documentation map](../README.md), [domain glossary](../../GLOSSARY.md), [accepted ADRs](../adr/),
[typed interfaces](../INTERFACE_SPECIFICATION.md), [product overview](../product/README.md)
and [dated evidence](../testing/README.md) as needed.
