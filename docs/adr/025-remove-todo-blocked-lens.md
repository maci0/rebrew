# ADR-025: Remove the todo blocked lens

- **Status**: Accepted. Supersedes [ADR-019](019-todo-blocked.md).
- **Date**: 2026-09

## Context

ADR-019 added `rebrew todo -c blocked`, and `rebrew status` reported "N blocked" (JSON `unresolved_blockers`): unmatched functions with BLOCKER text. The label was ambiguous: every unmatched function is blocked until someone unblocks it, and one without a BLOCKER note (a 5-byte near-miss nobody wrote up) is no less stuck than one with a note. The lens was also not a category: `-c blocked` sat beside the categories in the table's `Cat` column but matched a different field, and in guild-rebrew listed 4 of 5 unmatched functions under a heading implying the fifth was unblocked.

## Decision

- Remove the `blocked` lens from `rebrew todo`, the blocked count from `rebrew status` (terminal line and JSON `unresolved_blockers`), and the "blocked" wording for NEAR_MATCHING in `rebrew binary analyze`.
- A row keeps its BLOCKER text in the description (`— Blocked: <text>`) and JSON (`blocker`), so the note stays visible where the work is.
- `todo -c` accepts only real categories and fails on anything else, `blocked` included, instead of filtering to an empty list.

## Consequences

- Consumers of `status --json` `unresolved_blockers` or `todo -c blocked` break loudly; JSON consumers wanting noted rows filter `items[?blocker]`.
- No metadata change: BLOCKER stays a field, written by the same tools.
