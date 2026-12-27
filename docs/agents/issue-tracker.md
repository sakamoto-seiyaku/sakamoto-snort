# Issue tracker: Cartographer via cartographer-ops

Issues, Projects/Milestones, PRDs, `/to-spec` build specs, and `/to-tickets` implementation tasks for this repo live in **Cartographer** (`https://cg.hive.jasper1024.com`, vault `main`, team **`SKM`** / `Sakamoto`). Use the global `cartographer-ops` skill for all tracker operations.

## Team, Project, and Milestone boundaries

- **Team (`SKM` / `Sakamoto`)**: permanent product container; owns `SKM-*` numbering, workflow states (`Backlog` / `Todo` / `In Progress` / `Done` / `Canceled`), ad-hoc bugs, and long-term backlog items.
- **Project**: major release or delivery milestone with a clear completion boundary (e.g., `v0.1 技术预览发售`, future `Windows 版本支持`, `v2 UI 重构`). Mark `Completed` when shipped; do not create a perpetual catch-all "Sakamoto" project.
- **Milestone**: phase gate inside a Project (e.g., `V3 安全与稳定性加固` → `首批试用与反馈收敛`).
- **Backlog / unscheduled items**: attach directly to team `SKM` without inventing placeholder projects.

## Conventions

- Always read `issue timeline <SKM-N>` / `project timeline <PROJECT_ID>` before acting so human Daily Note mentions (`[[SKM-N]]`) and indented annotations under embedded comments are never missed.
- Follow `cartographer-ops/references/recording-protocol.md`: write concise 1–5 line human journal comments (with `[Agent/sakamoto]` at the end of line 1), update a single living workpad comment in place instead of flooding, and pass `--embed-daily` on meaningful milestone/delivery/blocker updates.
- Do not call Plane or `plane-ops` for active Sakamoto work.

## Historical Plane provenance (`SAKAMOTO-1..380`)

On 2026-12-27, active tracking migrated from self-hosted Plane Plus (`SAKAMOTO`) to Cartographer (`SKM`).

- The complete offline read-only snapshot (all 380 work items, open-item comments, 25 early POC pages, and `migration-map.json`) is preserved in [`docs/archived/plane-sakamoto-export/`](../archived/plane-sakamoto-export/).
- Historical `SAKAMOTO-N` identifiers in dated test reports and ADRs remain valid read-only provenance pointers; never write new tickets or comments back to Plane.

## When a skill says "publish to the issue tracker"

Create or update Cartographer work items in team `SKM` through `cartographer-ops`. Outputs from `/to-spec` and `/to-tickets` publish exclusively to Cartographer — do not write stage build specs into `docs/product/` (e.g. `*_SPEC.md`) or other repository directories, do not create GitHub/GitLab/Plane issues, and do not use `.scratch/` as the primary issue tracker unless the user explicitly asks for a temporary local draft.

## Docs are not the tracker

Repository docs may keep durable product constraints, architecture decisions, reproduction steps, dated measurements, and links to Cartographer (`SKM-*`) or historical Plane (`SAKAMOTO-*`) work items. They must not maintain open-work ledgers such as `Open`, `TODO`, unchecked bug lists, or backlog queues as the source of truth.

When a doc exposes unresolved work, create or update the corresponding `SKM-*` Issue in Cartographer first, then keep the doc strictly as durable reference or dated evidence linking to it.
