# Current interface map

Accepted [ADR-0003](adr/0003-control-unified-rule-priority-and-ownership.md)
and [ADR-0004](adr/0004-control-sqlite-bounded-observation.md) define
rule-management, compilation and observation boundaries, while
[ADR-0007](adr/0007-dns-application-filtering-and-proxy.md) defines application DNS
filtering and proxy semantics.
Implementation and qualification are mapped by the [current mainline](current/README.md);
the typed sources and active runtime contracts below own the actual fields, invariants and versions.

The former v3.10 vNext/netstring daemon interface is
[archived intact](archived/pre-vpp/INTERFACE_SPECIFICATION.md). It is not the
current Product API and must not be restored as a C++ compatibility surface.

Current contracts are owned at their respective boundaries:

| Boundary | Authoritative source |
| --- | --- |
| VPP generated API | [`product_core.api`](../src/product/vpp/product_core.api) |
| Native Product ABI and status | [`sakamoto_product_abi.h`](../src/product/include/sakamoto_product_abi.h) |
| Rust/native control calls | [`sakamoto_product_core_ffi.h`](../src/product/include/sakamoto_product_core_ffi.h), [Rust Product Core](../crates/product-core/src/lib.rs) |
| Online rules (`SKIMG002`) and DNS configuration | [`product_skimg2.h`](../src/product/vpp/product_skimg2.h), [`sakamoto_product_dns_config.h`](../src/product/include/sakamoto_product_dns_config.h), [`product_dns_proxy.h`](../src/product/core/dns/product_dns_proxy.h), [ADR-0011](adr/0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md) |
| DNS messages, upstreams and association qualification | [`product_dns.h`](../src/product/core/dns/product_dns.h), [`product_dns_proxy.h`](../src/product/core/dns/product_dns_proxy.h), [`product_dns_assoc.h`](../src/product/core/dns/product_dns_assoc.h); association enforcement remains disabled |
| Flow/DNS observation records and storage | [`sakamoto_product_observation.h`](../src/product/include/sakamoto_product_observation.h), [Rust decoding](../crates/product-observation/src/dns_observation.rs), [E02 SQLite contract](interfaces/E02_SQLITE_OBSERVATION.md) |
| Current-flow and observation queries | [`sakamoto_product_flow_query.h`](../src/product/include/sakamoto_product_flow_query.h), [`sakamoto_product_core_ffi.h`](../src/product/include/sakamoto_product_core_ffi.h) |
| Packet ownership, completion, and quiesce invariants | [Runtime packet ownership contract](interfaces/RUNTIME_PACKET_OWNERSHIP_CONTRACT.md) |
| Platform network facts | [`sakamoto_product_network.h`](../src/product/include/sakamoto_product_network.h) |
| Android lifecycle, initialization, and permission boundary | [Android runtime lifecycle contract](interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md) |
| Local Unix control protocol and Rust client | [Local control IPC v1](interfaces/CONTROL_IPC_CONTRACT.md) |
| Android request protocol | [`RuntimeControlProtocol.java`](../app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeControlProtocol.java) |
| Android adapter readiness | [`ProductPacketAdapterContract.java`](../app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ProductPacketAdapterContract.java) |

This is navigation, not a duplicated wire schema. Check the owning source and its
tests before changing a field. For lifecycle, ownership and acceptance limits,
read [current mainline](current/README.md) and [testing](testing/README.md).
Product intent remains in [product docs](product/README.md).
