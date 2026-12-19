# T01 online rule configuration

SAKAMOTO-252 implements the first slice of [ADR-0003](../adr/0003-control-unified-rule-priority-and-ownership.md) (legacy [ADR-0009](../archived/adr-legacy/adr-v1/0009-unified-rules-and-vpp-owned-configuration.md)).
The archived source specification is [SAKAMOTO-251](../archived/specs/UNIFIED_RULE_ENGINE_SPEC.md).

Under [ADR-0011](../adr/0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md),
the privileged Rust control plane (`PolicyAuthority` in `sakamoto-control.service`
and Android `RuntimeService`) owns the canonical persistent rule source
(`canonical-policy.json`, `schema: 3`, storing structured rule predicates
`CanonicalRuleSpec` / `CanonicalPredExpr`, independent `lists` and `ip_lists`,
first-class `network_gates`, `scopes`, and `dns` with lossless `rules.export`
↔ `rules.import` round-trip) and compiles immutable read-only `SKIMG002` policy
images plus `SKDNS001` DNS boot snapshots (`current.dns`) for VPP. VPP acts as a
stateless `mmap` policy executor fed via lightweight VAPI
(`product_core_skimg2_publish`, `product_core_skimg2_clear`, and
`product_core_dns_config`); rule viewing, editing, and precompilation also work
offline while VPP is stopped or paused.

Operations support full document export/import (`rules.export`, `rules.import`),
clear (`rules.clear`), DNS routing updates (`rules.set_dns`, `rules.set_dns_spec`),
and first-class network gates (`rules.set_network_gate`) guarded by optimistic
concurrency (`expected_saved_revision`). `PolicyAuthority` assigns monotonically
increasing configuration revisions and 64-bit rule versions (48-bit logical
identity slot + 16-bit edit counter; unchanged edits preserve the version,
substantive edits advance the low 16 bits, and clearing preserves the high
watermark so prior rule versions are never reused). Revision exhaustion rejects
the request; it never wraps.

The reply carries saved and active configuration revisions, saved and active rule
versions, the saved source fields, save/load and compile/publication error tags,
and the current generation. A returned transport success does not imply apply
success: callers inspect the operation result and both identities. A lost mutation
reply has unknown outcome; clients query a fresh session and do not auto-replay.

VPP originally owned one source file in the initial T01 slice; under
[ADR-0011](../adr/0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md),
canonical source ownership moved to the privileged Rust control plane
(`PolicyAuthority`), which uses **transactional compile-before-commit**:
every mutation validates DNS routing (via the shared C validator), compiles a
fresh read-only `SKIMG002` (`.skimg`, `<= 20 MiB`), stages `current.dns`
(`SKDNS001`), and then atomically commits `canonical-policy.json`
(`tmp + sync_all + rename`) as the single final commit point. Validation or
compilation failures return `compile_error` / `result` without mutating
`canonical-policy.json`, `saved_revision`, or the active `.skimg` / `current.dns`,
preventing invalid edits from locking out subsequent restarts. Fresh absence
creates and compiles an explicit empty source; invalid or symlinked existing
files fail closed. Startup loads the precompiled `.skimg` and `current.dns`
before Adapter packet admission. The source and image directories remain trusted
and readable by the VPP runtime across Root and VPN profiles.

The old Rust/Java authoring and snapshot persistence entrypoints are retired from
the running product. They cannot silently create another saved policy. Existing
diagnostic packet/status APIs remain useful, with the full rule-version value in
their existing winner field. The new request/status contract is tested at its
public C module, Rust session, and Android control boundaries; packet acceptance
uses actual Linux NFQUEUE and Pixel traffic.

The complete multi-rule/dual-stack source and identity failure matrix belongs to
[SAKAMOTO-253](http://192.168.4.22:2080/work/projects/f55a54bf-1693-42a3-9e38-50128f4b3a7e/issues/ecec1e20-41de-478a-a12d-69fcbdc18c9b).
The Android management-only startup/repair lifecycle belongs to
[SAKAMOTO-254](http://192.168.4.22:2080/work/projects/f55a54bf-1693-42a3-9e38-50128f4b3a7e/issues/d7c2eaa5-324a-4c45-8e8b-2315c1eae77c).
T01 fails capture on an invalid startup source but does not claim that later
management-only Android lifecycle is delivered.
