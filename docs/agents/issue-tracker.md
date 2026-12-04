# Issue tracker: Plane REST via plane-ops

Issues, PRDs, epics, `/to-spec` build specs, and `/to-tickets` implementation tasks for this repo live in Plane. Use the global `plane-ops` skill for all tracker operations; do not use Plane MCP.

## Default project

Use the `plane-ops` skill defaults unless the user explicitly names a different Plane project. Non-sensitive Plane defaults live in `~/.agents/skills/plane-ops/defaults.json`; the API key lives in the system keyring.

The current default Plane project is `Sakamoto`, with tracker identifier `SAKAMOTO`. The repository slug remains `sakamoto-snort`.

## Conventions

- Use `plane-ops project list|resolve` only when validating project existence or resolving a user-named project.
- Use `plane-ops work-item list|get|create|update|move|comment|archive|bulk-archive` for work item operations.
- Use `plane-ops label list|create|resolve` for triage labels.
- Use `plane-ops state list|resolve` and `plane-ops work-item move` for workflow state transitions.
- Use `plane-ops type list|schema|resolve` only when the backend reports type support; this self-hosted Plane may return `supported: false`.
- If the runtime sandbox blocks keyring or network access, rerun the same `plane-ops` command with sandbox escalation.

## When a skill says "publish to the issue tracker"

Create or update Plane work items in `SAKAMOTO` through `plane-ops`. Outputs from `/to-spec` and `/to-tickets` publish exclusively to Plane — do not write stage build specs into `docs/product/` (e.g. `*_SPEC.md`) or other repository directories, do not create GitHub/GitLab issues, and do not use `.scratch/` as the primary issue tracker unless the user explicitly asks for a temporary local draft.

## Docs are not the tracker

Repository docs may keep durable product constraints, architecture decisions, reproduction steps, dated measurements, and links to Plane work items. They must not maintain open-work ledgers such as `Open`, `TODO`, unchecked bug lists, or backlog queues as the source of truth.

When a doc exposes unresolved work, create or update the corresponding Plane work item first, then keep the doc strictly as durable reference or dated evidence linking to Plane.
