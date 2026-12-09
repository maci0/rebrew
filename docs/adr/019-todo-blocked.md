# ADR-019: Todo blocked category

- **Status**: Superseded by [ADR-025](025-remove-todo-blocked-lens.md)
  (the `blocked` category below was removed from `rebrew todo`; read the
  Decision as history, not as the current rule)
- **Date**: 2026-09

## Context

Functions with a `BLOCKER` (structural mismatch, GA ceiling, naked body, non-target) appear beside plain near-misses in `improve-match`: their mutations list is parsed from the blocker text, but the blocked set cannot be listed alone ("what is stuck and why"). Triage on a large project needs that view first: it names work that flag sweeps and plain iteration cannot unstick.

## Decision

- New `blocked` category in `rebrew todo` (`-c blocked`): every function with non-empty `BLOCKER` text, regardless of verify status. The item keeps its score/cmd; `desc` leads with the blocker class (`STRUCTURAL`/`GA_CEILING`/naked/non-target) so the list scans.
- Blocked items stay in their existing categories too (a STRUCTURAL near-miss is both `improve-match` and `blocked`): the category is a lens, not a move. Header counts reflect this (an item can appear under two categories; the total stays deduplicated).
- `todo --json` exposes the same items with no schema change (see Consequences for `category`).

## Consequences

- Per-item `category` is single-valued; a blocked improve-match item reports one of the two. `-c blocked` matches on blocker presence, not the category field, so JSON consumers filter the same way (`items[?blocker]`). A multi-category schema is out of scope.
- No new writers: the category derives from existing BLOCKER text at read time. No migration, no backfill.
