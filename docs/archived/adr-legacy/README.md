# Legacy ADR & Decision Archive Map

This directory preserves the pre-2026-12-04 ADR set (`adr-v1/0001..0012`) verbatim from `HEAD e3bc465d` alongside historical working decision memos (`decisions/`) for provenance only.

- **Status notice**: `Status: accepted` headers inside `adr-v1/` files record their historical status at archive time, not current authority. Relative links inside `adr-v1/` files reflect their original pre-archive locations and are left unmodified to preserve byte-for-byte provenance. Under `decisions/`, `ANDROID_VPP_POC_DECISION_MEMO.md` has its line-3 header updated to `Status: archived.` to prevent confusion with active decisions; all other archived files match `HEAD e3bc465d` verbatim.
- **Current authority**: Use [`docs/adr/0001..0008`](../../adr/) and the active runtime contracts under [`docs/interfaces/`](../../interfaces/).

## Legacy-to-Current ADR Mapping

| Legacy ADR (`adr-v1/`) | Current Authority | Disposition |
| --- | --- | --- |
| `0001-policy-bundle-staged-enforcement` | [ADR-0005](../../adr/0005-datapath-per-worker-flow-and-conntrack.md), [ADR-0003](../../adr/0003-control-unified-rule-priority-and-ownership.md) | Superseded (unified single-app priority and per-worker private FlowRuntime without corrective handoff) |
| `0002-tauri-android-runtime-service-boundary` | [ADR-0002](../../adr/0002-arch-nsh-ui-and-service-boundary.md), [Android lifecycle contract](../../interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md) | Partially superseded (Tauri/WebView replaced by target `NSH` UI; service decoupling & Android lifecycle/permission boundaries retained) |
| `0003-vpp-owned-packet-parsing` | [ADR-0005](../../adr/0005-datapath-per-worker-flow-and-conntrack.md), [packet ownership contract](../../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) | Carried forward into current datapath ADR and ownership contract |
| `0004-rust-linear-vpp-packet-ownership` | [ADR-0001](../../adr/0001-arch-vpp-c-datapath-no-cpp.md) | Superseded (Rust no longer holds live VPP packet buffers) |
| `0005-rust-vpp-rust-packet-ownership-boundary` | [ADR-0001](../../adr/0001-arch-vpp-c-datapath-no-cpp.md), [packet ownership contract](../../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) | Partially superseded (Rust packet adapters retired; exactly-once origin completion & generation isolation retained in VPP-native C) |
| `0006-vpp-native-packet-io-adapters` | [ADR-0005](../../adr/0005-datapath-per-worker-flow-and-conntrack.md), [packet ownership contract](../../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) | Carried forward (native adapters, canonical FlowOwner, zero-copy handoff, coalesced eventfd wake) |
| `0007-owner-local-lwip-direct-egress` | [ADR-0006](../../adr/0006-datapath-vpn-lwip-direct-egress.md), [packet ownership contract](../../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) | Carried forward (owner-inline HEV/lwIP Direct Egress and dual-side boundary copies) |
| `0008-remove-snort-cpp-mainline` | [ADR-0001](../../adr/0001-arch-vpp-c-datapath-no-cpp.md) | Carried forward (Snort C++ permanently removed; note bare `ADR-0008` in older logs refers to this legacy record, not current ADR-0008) |
| `0009-unified-rules-and-vpp-owned-configuration` | [ADR-0003](../../adr/0003-control-unified-rule-priority-and-ownership.md), [T01](../../interfaces/T01_RULE_CONFIGURATION.md) | Carried forward (unified priority, VPP config ownership, save→compile→publish semantics) |
| `0010-sqlite-observation-storage` | [ADR-0004](../../adr/0004-control-sqlite-bounded-observation.md), [E02](../../interfaces/E02_SQLITE_OBSERVATION.md) | Carried forward (embedded SQLite, bounded non-blocking observation, `FULL` retry/checkpoint semantics) |
| `0011-application-dns-filtering-root-and-vpn` | [ADR-0007](../../adr/0007-dns-application-filtering-and-proxy.md) | Carried forward (unified DNS filtering/proxy, DROP vs REFUSED, association collection only with enforcement disabled) |
| `0012-configurable-flow-owners-and-dedicated-vpn-tun-io` | [ADR-0005](../../adr/0005-datapath-per-worker-flow-and-conntrack.md), [ADR-0006](../../adr/0006-datapath-vpn-lwip-direct-egress.md), [packet ownership contract](../../interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) | Carried forward (configurable `N >= 1` FlowOwners, dedicated VPN TUN I/O worker, quiesce drain) |
