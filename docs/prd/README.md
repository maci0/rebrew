# Rebrew Product Requirements Documents

These PRDs cover the core reversing loop. For current commands and options, see the
[CLI reference](../CLI.md) or
`rebrew --help`.

| # | PRD | Status | Scope |
|---|---|---|---|
| 01 | [Project Onboarding](01-project-onboarding.md) | Shipped | `init`, `intake`, `doctor`, `cfg`, multi-target setup |
| 02 | [Function Catalog](02-function-catalog.md) | Shipped | `coverage catalog/export`, `binary functions`, `library scan-signatures/crt-match/match` |
| 03 | [Skeleton & Iteration](03-skeleton-and-iteration.md) | Shipped | `skeleton`, `test`, `diff`, `lint`, `source register`, `source split`/`merge`/`rename`, `todo` |
| 04 | [Byte-Matching Engine](04-byte-matching-engine.md) | Shipped | `match` (GA), flag sweeps, `prove` |
| 05 | [Verification & Progress](05-verification-and-progress.md) | Shipped | `verify`, `status`, `source graph`, `cache`, `matching round-trip` |
| 06 | [Data Section Analysis](06-data-section-analysis.md) | Shipped | `data list/resolve/status/dispatch/bss/header/layout` |
| 07 | [Ghidra Sync](07-ghidra-sync.md) | Shipped | `sync` (BinSync state-dir field sync and ReVa MCP structural ops) |
| 08 | [Agent Skills](08-agent-skills.md) | Shipped | The six `agent-skills/*/SKILL.md` workflows |
| 09 | [Full BinSync Integration](09-binsync-full.md) | Partial (umbrella + declib I/O shipped; divergent git merge remains open) | Bidirectional sync with declib, Git-backed state, locals, enums and typedefs |

The [source-gap report](00-source-gap-report.md) records the August and
September 2026 audits that closed the 33 gaps observed at the time.
