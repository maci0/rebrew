# Project tooling consolidation

The October 2026 audit covered Guild, Holidaydecomp, and `rebrew-test-projects`
using sibling `rebrew`, `recoverage`, and `recompile-toolchains` under
`relumea/repos`. `Holiday` paths below are in the Holidaydecomp checkout,
not this repo's `tools/`. This ledger includes Guild's December 6.97.1 migration.
Keep project-specific reconstruction facts and acceptance checks in their
projects, and reusable operations in Rebrew. See [Guild findings](IDEAS-GUILD.md)
for follow-up.

## Audit and migration ledger

| Operation | Evidence | Disposition |
| --- | --- | --- |
| Select a target's linked image | Guild status compared both clients with `build/server.dll` | Fixed; no cross-target fallback |
| Check known data operand bindings | Guild's normalized shared-import checks accepted a contradictory known global | Implemented target `check_known_bindings`; diagnostics keep unresolved/IAT scopes explicit |
| Rename one shared definition | Guild's client wrapper rename also selected an independent server twin with `--all-modules` | Implemented `source rename --shared-definition` with independent-twin regressions |
| Recover source-unit evidence | Guild's native source-path strings identify units more precisely than inferred CU clusters | Implemented `source units`; bounded owners, conflicts and unattributed references stay separate |
| Find prior address-keyed findings | Guild `scripts/whathas.py` | Implemented `source findings`; Guild callers migrated and script retired |
| Build a Pascal program and its map | Holiday `tools/dcc16.py`, `with_rebrew.sh`, compiler compatibility probes and shims | Implemented `build delphi`; Holiday compiler callers migrated and shims/driver retired; full EXE parity proven |
| Compare NE segments and content overlap | Holiday `tools/ne_compare.py` | Implemented `binary ne-compare` and validated `formats.ne_analysis`; Holiday callers migrated; approximate gap experiment retained |
| Decode and encode Delphi form streams | Holiday `tools/dfm_extract.py` | Implemented `formats.dfm` and `binary forms`; all 23 Holiday streams/text reproduce exactly; local output policy retained |
| Discover and analyze Delphi procedures | Holiday `tools/decompile.py` | Lifted physical segments/fixup inventories; project decompiler consumes them; curated body/discovery semantics remain local |
| Inspect DCU string candidates | Holiday `tools/dcu_symbols.py` | Exploratory string heuristic, not a proven DCU symbol parser; retain and label scope |
| Generate recovered Pascal units, data, strings and tables | Holiday `gen_*`, `lift.py`, `place_global.py` | Retain target-specific source reconstruction and curated evidence |
| Run reachability, arity and switch experiments | Holiday `reach_*`, `arity_probe.py`, `switch_sweep.py`, `byte_match.py` | Migrate compiler/parser dependencies; retain experiment policy and measured receipts |
| Audit generated documents and reconstruction | Holiday `audit_*`, `converge.py`, `verify.sh`, `progress.sh` | Retain project-specific acceptance and generation orchestration |
| Generate linker game anchors | Guild `scripts/gen_game_includes.py` | Implemented `build anchors`; exact 251-function/34-data response-file parity; old generator retired |
| Force native import ordering | Guild `scripts/gen_import_includes.py` | Retained local load-order recipe. Rebrew 5.4.0 exposed `hint_name_rva`. Caller patch was byte-identical. |
| Emit exact BSS layout | Guild `scripts/gen_bss_layout.py` | Retained in the project. Use Rebrew's ownership and span APIs for general layout work. Stock CRT objects keep established ownership. |
| Read native link/archive timestamps | Guild `scripts/native_timestamps.py` | CMake consumes `binary pe` JSON; independent configure passes; old parser retired |
| Gate and summarize project objectives | Guild `gate.sh`, `verify_objective.py`, `update_state_table.py` | Retain independent acceptance and project-specific orchestration |
| Bind installed packages and checkout paths | Editable installs and legacy tool links in all projects | Verified canonical editable origins; installed canonical Recoverage+Rebrew; repaired Docker settings and removed 23 obsolete links across 44 projects |
| Keep workflow guidance current | AGENTS template, packaged skills, generated project copies | Updated packaged sources and regenerated all 46 projects. All scaffold checks passed with local rules preserved. |

## Guild tooling shipped in 6.97.1

Guild adopted the published wheel, switched its gate and documentation to
the commands below, and removed 13 scripts.

| Previous scripts | Rebrew commands |
| --- | --- |
| `check_symbol_rewrites.py` | [`source check-symbol-rewrites`](CLI.md#rebrew-source-check-symbol-rewrites) |
| `name_code_addresses.py`, `name_import_calls.py` | [`source symbolize`](CLI.md#rebrew-source-symbolize) with `--kind code` or `--kind imports` |
| `inline_raw_strings.py` | [`source inline-strings --raw-addresses`](CLI.md#rebrew-source-inline-strings) |
| `de_callee_pairs.py`, `de_gap_align.py`, `de_lookalike_pairs.py` | [`source import-related --pair-evidence`](CLI.md#rebrew-source-import-related) |
| `de_inventory_plan.py`, `de_inventory_apply.py` | [`binary preview-extents`](CLI.md#rebrew-binary-preview-extents) followed by reviewed [`binary repair-extents`](CLI.md#rebrew-binary-repair-extents) |
| `de_compare_objects.py` | [`build compare-objects`](CLI.md#rebrew-build-compare-objects) |
| `stubs/linked_manifest.py` | [`build link-providers`](CLI.md#rebrew-build-link-providers) |
| `wine_load_check.sh` | [`build wine-load`](CLI.md#rebrew-build-wine-load) |
| `progress_svg.py` | [`coverage progress-svg`](CLI.md#rebrew-coverage-progress-svg) |

Both Guild clients linked with the published wheel. The server gate matched
316 functions and 652 data comparisons, the raw DLL was byte-identical, and
Wine resolved both required exports. All five targets passed lint without
warnings. [Guild migration](https://github.com/maci0/guild-rebrew/commit/40d4acde9f2ab6f96371df81e4ede01386c4caa6)

## Holidaydecomp follow-up

- `binary ne-compare --range SEG:OFFSET:SIZE` measures procedure-sized content
  overlap from plain stored bytes. It reuses the whole-image window index.
- `binary forms --pack-res OUT.RES` preserves verified form stream bytes.
  The Win16 resource writer also accepts explicit names, ordinal identifiers
  and flags. Holiday's icon and form-model policy stays in its generator.
- `binary xrefs` reports internal NE calls proven by typed fixups, including
  chained call sites. Shared readers expose one-based segment numbers.

## Existing Guild proposals

`IDEAS-GUILD.md` records historical evidence as well as outstanding proposals.
Verify current code and tests before treating an unchecked box as missing.
CMake pins, target defines, strict relocation comparison, library callee
resolution, source split, source-only assembly provenance, type bindings, and
staged include search already have upstream implementations. Their remaining
local scripts should be retired only after callers and supported replacements
are checked. Historical scratch receipts remain evidence.

Do not generalize hardcoded addresses, copied reference bytes, inferred
ownership, or compiler-specific accidents into default policy. A feature must
preserve the distinction between a byte comparison, relocation-masked source
agreement, native operand proof, and a linked provider.

## Validation and scope

In October 2026, an independent Guild CMake build reproduced all 286,720
reference bytes. The final Holiday Docker build and map preserved the 482,560-byte
program. Native import anchors survived the LIEF/ordinal repair. Six installed
or project interpreters imported the canonical Rebrew checkout. Both Recoverage
interpreters imported the canonical sibling.

Holiday's parent project passed 416 Python tests; its broader `make check` failed
at the unrelated GELD.HIS web smoke assertion (251×251 versus expected 128×192).
No game-data repair is included in this tooling consolidation. Historical
content-overlap receipts retain the former counter's scope; current reports
count complete matching-window spans, including the tail, once per byte.

The project-only BSS generator truncates overlapping metadata rows into a
server-specific storage recipe. The audit left its emitted storage intact.

At that October 2026 validation, Rebrew passed its full suite plus lint, types,
cycles/layering, CLI contracts and fixture drift; the coverage floor then
was 88% (`COV_FLOOR` is now 85 in the Makefile). Wheel/sdist equivalence,
isolated wheel smoke, and distribution provenance passed then, with a
122-component SBOM. For the current release checks, see
[`make build-repro` and package CI](CI.md#package-ci-this-repo).
