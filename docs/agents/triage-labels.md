# Triage & Workflow Labels

Sakamoto uses the workspace label groups defined in Cartographer (`cg` / vault `main`). Label UUIDs are resolved dynamically via `cartographer-ops label list`; do not hardcode UUIDs in repo docs.

## Canonical triage roles (`交接`, single-select)

| Label in skills | Label in Cartographer | Meaning |
| --- | --- | --- |
| `needs-triage` | `needs-triage` | Maintainer needs to evaluate this item |
| `needs-info` | `needs-info` | Waiting on reporter or human decision for more information |
| `ready-for-agent` | `ready-for-agent` | Fully specified, ready for an agent to execute |
| `ready-for-human` | `ready-for-human` | Requires human implementation, review, or judgment |
| `wontfix` | `wontfix` | Will not be actioned |

## Additional workspace label groups

- **`类型` (single-select)**: `bug`, `enhancement`, `maintenance`
- **`探索` (single-select)**: `wayfinder:map`, `wayfinder:grilling`, `wayfinder:prototype`, `wayfinder:research`, `wayfinder:task`
- **`自动化` (multi-select)**: `afk`, `external-pr`, `runner-error`
- **`实测` (multi-select)**: `device-required` (e.g., Pixel 6a / OnePlus 13 L3), `cdp-required`

When a skill mentions a triage role, apply the matching `交接` label in Cartographer.
