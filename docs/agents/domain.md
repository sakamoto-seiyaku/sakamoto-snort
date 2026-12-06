# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Before exploring, read these

- **[`GLOSSARY.md`](../../GLOSSARY.md)** at the repo root: canonical domain terms and avoided synonyms.
- **[`docs/adr/`](../adr/)**: accepted architecture decisions organized by module prefix (`arch-*`, `control-*`, `datapath-*`, `dns-*`, `platform-*`). Read the ADRs that touch the area you are about to work in.

If a concept or decision isn't covered yet, proceed without inventing competing doc directories; `/domain-modeling` (via `/grill-with-docs` or `/improve-codebase-architecture`) updates `GLOSSARY.md` and `docs/adr/` when terms or hard-to-reverse decisions are settled.

## File structure

Single-context repo:

```text
/
├── GLOSSARY.md
└── docs/
    └── adr/
        ├── 0001-arch-vpp-c-datapath-no-cpp.md
        ├── 0002-arch-nsh-ui-and-service-boundary.md
        ├── 0003-control-...
        ├── ...
        └── 0008-platform-...
```

## Archive boundary

[`docs/archived/`](../archived/) and root `archive/` hold historical records, retired specifications, and legacy artifacts. **Exclude them from default reading**; inspect them only when the user explicitly requests historical provenance.

## Use the glossary's vocabulary

When your output names a domain concept (in an issue title, spec, refactor proposal, hypothesis, or test name), use the term as defined in [`GLOSSARY.md`](../../GLOSSARY.md). Don't drift to synonyms the glossary explicitly avoids.

If the concept you need isn't in the glossary yet, that's a signal: either you're inventing language the project doesn't use (reconsider) or there's a real gap (note it for `/domain-modeling`).

## Module-scoped ADR revision rule

ADRs in [`docs/adr/`](../adr/) are scoped by architectural module (`arch-*`, `control-*`, `datapath-*`, `dns-*`, `platform-*`).

- **Amend in place within a module's scope**: when refining, tightening, or recording landed follow-up design details that belong to an existing module ADR's boundary (for example, extending the [`Local Control Endpoint`](../../GLOSSARY.md) or UI/service boundary in [ADR-0002](../adr/0002-arch-nsh-ui-and-service-boundary.md)), update that existing ADR in place with a dated revision note instead of minting redundant sequential ADRs.
- **Mint a new ADR only for a new boundary**: create a new numbered ADR only when introducing a new module or a distinct cross-cutting architectural boundary not owned by any existing ADR.
- **Keep vocabulary aligned**: update [`GLOSSARY.md`](../../GLOSSARY.md) whenever a revision introduces or refines a canonical domain term (such as `Local Control Endpoint`).

## Flag ADR conflicts

If your output contradicts an existing ADR in [`docs/adr/`](../adr/), surface it explicitly rather than silently overriding:

> _Contradicts ADR-0001 (VPP-native C datapath mainline), but worth reopening because…_
