# Documentation Map

Implementation facts, accepted architecture decisions, durable product boundaries, and historical archives carry distinct authority. Read only the entry needed for the current task.

| Concern | Entry | Scope |
| --- | --- | --- |
| Domain vocabulary | [`GLOSSARY.md`](../GLOSSARY.md) | Canonical domain terms and terms to avoid using for each concept |
| Architecture decisions | [`docs/adr/`](adr/) | Accepted module-scoped ADRs (`arch-*`, `control-*`, `datapath-*`, `dns-*`, `platform-*`) |
| Product boundaries | [`docs/product/`](product/README.md), [`PRODUCT_CONSTRAINTS.md`](product/PRODUCT_CONSTRAINTS.md) | Durable Linux & Android product principles (not stage build specs) |
| Release & user docs | [`docs/release/`](release/README.md) | `v0.1.0-preview` bilingual quickstart, direct-download verification, release notes, and diagnostics/feedback entry |
| Current implementation | [`docs/current/README.md`](current/README.md) | Short baseline, source map, and explicit acceptance limits |
| Control, source & runtime contracts | [`INTERFACE_SPECIFICATION.md`](INTERFACE_SPECIFICATION.md) | Routes to typed source contracts and active runtime invariants |
| Agent configuration | [`docs/agents/`](agents/domain.md) | Domain routing, [Cartographer tracker rules](agents/issue-tracker.md), [triage labels](agents/triage-labels.md), [build cache rules](agents/build-cache.md), and [verification tiers](agents/verification-tiers.md) |
| Testing & evidence | [`docs/testing/`](testing/README.md), [`tests/README.md`](../tests/README.md) | Runbooks and dated verification evidence |
| Build & device helpers | [`docs/tooling/`](tooling/README.md), [`dev/README.md`](../dev/README.md) | Product builders and Android `./dev/adb` operations |
| Historical archive | [`docs/archived/`](archived/README.md) | Retired specs, legacy ADRs/handoffs (with [old-to-new ADR map](archived/adr-legacy/README.md)), Plane `SAKAMOTO` export, and historical records (excluded from default reading) |

## Preservation & Tracking Notes

- Open work, `/to-spec` specifications, and `/to-tickets` tasks belong exclusively to Cartographer team `SKM` (see [`docs/agents/issue-tracker.md`](agents/issue-tracker.md)).
- Do not move or reformat Product sources, active collectors, or hashed verifier dependencies as cosmetic cleanup; their paths and bytes are part of acceptance provenance.
- Reference studies ([`docs/reference/`](reference/)), reviews ([`docs/reviews/`](reviews/)), POCs ([`experiments/README.md`](../experiments/README.md)), and archives ([`docs/archived/`](archived/README.md)) are supporting provenance, not active specifications or code templates.
