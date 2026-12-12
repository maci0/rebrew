# ADR-004: Intake re-discovery prunes only exact auto-stubs

- **Status**: Amended by [ADR-030](030-address-only-source.md) (the auto-stub pattern is now an ADDRESS anchor plus the generated body; the prune invariant is unchanged)
- **Date**: 2026-08

> Intake skips pruning when the prior inventory is unreadable or discovery
> returns fewer entries than the prior inventory. Rows with `status_history` or
> `binding_history` are retained.

## Context

`rebrew intake` re-runs on an existing project (re-discovery) when the
function list changes: a rizin update, an NE enumeration fix, a discovery
backend swap. Previously, old stubs stayed: a broken first enumeration
produced 233 `fcn_0000XXXX.c` stubs, the fixed re-run 137
`fcn_0001XXXX.c` stubs, and both coexisted, inflating `rebrew status`
totals (348 "functions" in a 137-function target) and cluttering the
source tree.

## Decision

On re-discovery, intake prunes stale stubs after documenting the new list:

- A file is pruned only when its content **exactly matches the auto-stub
  pattern** (at acceptance `// STUB: <marker> 0x<va>` + `void fcn_<va>(void) { ... }`;
  the current pattern is one ADDRESS anchor, a blank line, the generated
  `void fcn_<va>(void)` signature and body comment, and the closing brace)
  and its VA is absent from the new function list. Edited, renamed, or
  user-written sources survive untouched.
- A pruned VA's metadata entry is deleted with the file, so a progressed
  function (source renamed/edited, thus not pruned) never loses metadata.
- Pruning runs only on an existing project (fresh onboarding has nothing
  stale) and reports the count as an intake note.

## Consequences

- `rebrew status`/`todo`/`verify` counts reflect the actual function list;
  phantom functions no longer accumulate across discovery changes.
- Rerunning intake applies discovery changes (NE fixes, rizin upgrades)
  while retaining edited sources.
