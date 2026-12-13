# Rebrew Product Requirements Documents

PRDs for the core reversing loop. Current commands and options: [CLI reference](../CLI.md) or `rebrew --help`.

| # | PRD | Status | Scope |
|---|---|---|---|
| 01 | [Project Onboarding](01-project-onboarding.md) | Shipped | `init`, `intake`, `doctor`, `cfg`, multi-target setup |
| 02 | [Function Catalog](02-function-catalog.md) | Shipped | `coverage catalog/export`, `binary functions`, `binary extract`, `library scan-signatures/crt-match/match` |
| 03 | [Skeleton & Iteration](03-skeleton-and-iteration.md) | Shipped | `skeleton`, `test`, `diff`, `lint`, `blocker`, `source register`, `source split`/`merge`/`rename`, `todo` |
| 04 | [Byte-Matching Engine](04-byte-matching-engine.md) | Shipped | `match run/flags/batch/toolchains/climb/partitions/qualifiers`, `prove` |
| 05 | [Verification & Progress](05-verification-and-progress.md) | Shipped | `verify`, `status`, `source graph`, `cache`, `build round-trip` |
| 06 | [Data Section Analysis](06-data-section-analysis.md) | Shipped | `data list/resolve/status/set/move/pair/audit-literals/mark-literals/dispatch/bss/fix-bss/header/annotate/layout`, `build check-data-placement/check-text-placement` |
| 07 | [Ghidra Sync](07-ghidra-sync.md) | Shipped | `sync` (field sync via BinSync state dir; structural ops via ReVa MCP) |
| 08 | [Agent Skills](08-agent-skills.md) | Shipped | The six `agent-skills/*/SKILL.md` workflows |
| 09 | [Full BinSync Integration](09-binsync-full.md) | Partial (umbrella + declib I/O shipped; divergent git merge remains open) | Bidirectional sync with declib, Git-backed state, locals, enums and typedefs |

The [source-gap report](00-source-gap-report.md) records the August and September 2026 audits that closed the 33 gaps then observed.
