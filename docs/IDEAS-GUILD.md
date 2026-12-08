# Rebrew ideas: features the guild-rebrew effort needed but lacked

Guild `server.dll` byte-matching proposals, shipped fixes, and evidence.
Dates and statuses record dispositions. Evidence paths name files in the
sibling `guild-rebrew` checkout, not this repository. See the
[CLI reference](CLI.md).

- [October 24 follow-up audit](#october-24-follow-up-audit) summarizes the
  confirmed fixes and open library-provider work as of that pass.
- [October 2026 consolidation audit](#october-2026-consolidation-audit)
  records earlier dispositions and migrations.
- [Tooling follow-up](#source-consolidation-tooling-follow-up-2026-11-05)
  tracks source-consolidation findings and subsequent work.
- [November 12 alignment findings](#november-12-shifted-instruction-streams)
  and [batch status writes](#batch-status-writes-for-multi-function-test-promotion)
  record later comparison and verification changes.

## October 24 follow-up audit

- Already implemented: native archive matching via `library match --va`,
  all-target data inventories, source binding retirement, library adoption,
  and calling-convention-aware stub generation.
- Implemented in Rebrew 6.0.4: explicit inventory retirement/enclosing replacement,
  `source clear-cflags`, CMake executable re-selection on configure, and
  conservative handling of Claripy comparison failures. Details and replay
  commands appear in their entries below.
- Still open: complete native operand/provider proof for unresolved library
  helper graphs. Name/size-only and unchecked-operand shortcuts are rejected.
- Research and project-specific experiments retain their existing disposition
  in the earlier consolidation audit; an old unchecked box is not evidence that
  its feature is missing.

## Shared CMake driver files for multiple profiles (2026-12-06)

Generating the SP5 and SP5 Processor Pack toolchains into one directory used
to duplicate the Windows setup and the compiler, linker, and librarian rules.
The generator now emits shared driver files and keeps the profile name and
compiler version in each entry point. Guild uses both profiles in one checkout.

Replay with `uv run --frozen pytest tests/test_cmake_tc.py -k generated_toolchain`.

## Inventory retirement and enclosing replacements — implemented (2026-10-24)

Status: implemented in Rebrew 6.0.4. `binary repair-extents --retire 0xVA` removes
an explicitly reviewed erroneous native inventory row. Preview with
`--dry-run --json`; apply requires that preview's `--expected-digest`. The JSON
receipt retains the complete removed row and its extent history. Save it.

Combine retirement with `0xNEW=SIZE --add-missing` to replace a discovery
artifact with an enclosing function in one locked write. Retained extents still
cannot overlap. Metadata identities and earned verdicts are unchanged: retire
incorrect source claims through `source binding`, not the inventory writer.

Evidence: Guild `.scratch/lead/missing-rows.json`,
`.scratch/lead/coverage-gap.json`, and `.scratch/gold-d/task130`. The latter
identified GoldTL `0x41ebca` as interior blocks of the 1488-byte routine at
`0x41e680`. The former found redundant inventory additions for existing library
metadata rows. These are reviewed inventory repairs, not automatic deletion
rules based on classification.

Replay: `pytest tests/test_inventory_repair.py::TestReviewedRetirement`.

## Record a proved library identity over an existing FUNCTION row (2026-10-23)

Status: implemented as `rebrew library adopt` (2026-10-24), extended in
6.2.0 to unclaimed inventory functions and mangled symbols. Since 6.4.0 the
discovery extent participates in the preview digest.

Guild's client campaigns keep finding functions whose stored identity is wrong:
the row says FUNCTION/STUB, but the bytes are stock library code.
`library match --va` proves this from the stock archives. In the 2026-10-23
round, Gold `0x005dfb95` matched `_strtok` in
`msvc-6.0-sp5-pp_libc_stock.lib:build\intel\st_obj\strtok.obj`, and Gold
`0x004637c0` / `0x00465590` matched zlib 1.1.3
`_inflate_blocks_new` (`infblock.c.obj`) and `_inflate_trees_bits`
(`inftrees.c.obj`). The project already compiles `references/zlib/*.c` for 113
LIBRARY rows, so the zlib bodies are already accounted for by the library.

At the time (before `library adopt`), no supported writer applied that evidence
to a row that already contained a FUNCTION binding. `library identify` never touches annotated functions, and
both `library review-native` and `library bind-source` require an existing
LIBRARY declaration. The row thus stays misclassified: a local FUNCTION
body for the same code duplicates a linked library member, and leaving it STUB
means the link has no bytes for that VA.

Original proposal (2026-10-23; the shipped command takes the VA as a
positional argument and derives the member from the match, see
`rebrew library adopt --help`): `library adopt --va 0x... --object
<archive>:<member> --symbol <symbol> --reason <reviewed evidence>`. It would preview and then
retire the existing FUNCTION claim, record `kind = LIBRARY` with the archive,
member and symbol, keep the previous binding in `binding_history`, and bind the
preview digest to the operation. Verification should locate the proved member
exactly as `library match` does, so the row's evidence is the same observation
that earned the match. A regression test should cover: a unique match converts,
an ambiguous match refuses, and the digest rejects a changed inventory or
binary.

Guild replay/evidence: `.scratch/lead/library-stubs.json` (per-VA stock match
sweep) and the 2026-10-23 entries in guild-rebrew `docs/provenance.md`.

## Retired import claims and library sources — implemented in 6.2.0

`binary imports mark --rebind-retired` replaces retired claims through the
binding-history writer. `library bind-source` accepts unclaimed and retired
rows while refusing active non-library claims. Retired orphan anchors warn
without aborting unrelated scans. Postlink todo comparisons require identical
`.text` address and virtual size, preventing shifted-layout false positives.
Since 6.4.0, `imports mark`, `library bind-source` and a no-row `library adopt`
refuse to write when metadata changed after their scan.

Replay: `tests/test_imports.py::TestImportsMarkRebindRetired`,
`tests/test_function_providers.py::TestBindSourceWithoutPriorClaim`,
`tests/test_library_adopt.py::TestLibraryAdoptNoClaim`, and
`tests/test_todo.py::TestCollectors::test_postlink_lane_silent_when_text_layouts_differ`.

## PE import hint/name positions — released in 5.4.0, caller migration pending (2026-10-20)

Guild's `scripts/gen_import_includes.py` needs physical hint/name positions as
inputs to a reviewed server-specific import-retention recipe. Existing
`binary imports list` and `formats.import_table.parse_imports` already enumerate
imports through LIEF, but discarded that RVA. The script thus repeated the
PE import traversal. `build layout` emits an IAT-order seed; it cannot replace
the measured recipe or infer linker load order from table positions.

The existing API now returns nullable integer `hint_name_rva`; existing JSON
output formats it as a hex RVA. It identifies the two-byte hint plus name entry,
not the hint value or IAT slot. Ordinal and non-PE imports carry null. No new
command, linker policy, ordinal-name inference or storage claim is introduced.

Replay without a native compiler:

```
pytest tests/test_imports.py::TestParseImportTable tests/test_imports.py::TestElfImports tests/test_imports.py::TestNeImports tests/test_imports.py::TestImportsCli
```

The reordered-table regression checks both PE32 and PE32+, independently reading
the string at each reported RVA while preserving IAT enumeration order. Ordinal
controls cover both widths; ELF and NE controls require null positions.

Guild's prepared caller patch reproduces its tracked response file exactly.
`hint_name_rva` shipped in Rebrew 5.4.0 and is present in 6.0.3.
The native cutoffs, DLL recipe and ordinal spellings stay in Guild; changing
its package environment or publishing a release is outside this migration.

## Nested include casing tracked the wrong search root — fixed (2026-10-19)

Guild's cache review reproduced a shared header resolver bug without compiling:
with `#include "dir/api.h"`, source-directory `DIR/api.h` and a later `/I`
directory containing exact `dir/api.h`, `_find_in_dirs` skipped the earlier
header because only leaf filenames had a case-insensitive fallback. Wine reads
the earlier header, but editing it left `header_dependency_hash` unchanged and
could reuse a stale test/verify object.

The resolver now walks each relative path component with exact spelling first,
then the existing NFC/casefold matching, finishing one search root before moving
to the next. The compile-cache schema is bumped to invalidate old entries.
Traversal rejection and the caller's separate escaping-include policy stay
unchanged. No new resolver API or cache feature is needed.

Replay without a native compiler:

```
pytest tests/test_compile_cache.py::TestIncludePathResolution
```

Six of the twelve regression cases fail before the repair. They cover earlier
casefolded paths versus later exact paths, multiple directory components,
component exact-spelling priority, normalized Unicode, first-header edits versus
unreached shadow edits, missing/non-directory paths, an unreadable directory,
and unchanged traversal rejection. The rest of `test_compile_cache.py` exercises
unreadable reached-header fallback and escaping-include tracking.

## Source evidence consolidation — implemented in 5.0

The separate `rebrew-source.toml` repeated the metadata ownership boundary for
61 Guild assembly receipts and 14 support purposes. Fold these addressless
file/symbol/module records into `[source]` in format-3 `rebrew-functions.toml`,
sharing its lock and atomic writes without inventing VAs or duplicating comments.
Replay: `rebrew source consolidate --dry-run --json`, review its digest/counts,
then apply with `--expected-digest`. Data remains format 2; verdicts and stale
source hashes survive unchanged.

## October 2026 consolidation audit

The historical proposals below retain their campaign evidence. Current reusable
operations and project migrations are tracked in [PROJECT_TOOLING.md](PROJECT_TOOLING.md).

Implemented here: target-correct linked-image selection; configured
`check_known_bindings` with resolved/conflicting/unresolved operand diagnostics;
`source rename --shared-definition`; `source units` with authenticated body
extents and explicit unattributed references; `source findings`; `build anchors`;
and separate COFF/export timestamps in `binary pe`. These replace Guild's
notebook lookup, game-anchor generator and timestamp parser.

Existing supported replacements include `build residue` (measure an existing
link and postlink it in memory), `diagnose gap`, `diagnose near`, `diagnose probe`
(separate COMDAT/body rulers), qualifier/climb experiments, data verification,
managed type bindings, scoped AST renames, source split/merge, library adoption
and native-callee resolution. Their scopes are described in CLI.md; they do not
implicitly relink candidate projects or prove complete operands/providers.

Retain the following as evidence-dependent research, rather than default policy:
slot-coloring sentinel generation; linked volatile sweeps and composition-band
ranking; broad optimization-flag inference; allocator/use-site advice; whole-member
text/data graph identity for tiny math dispatch wrappers; and linker reservation
models derived from one MSVC campaign. Their current receipts establish a local
case, not a cross-project algorithm. The math-member proposal still explicitly
lacks complete data/provider verification. Existing public object/archive APIs
remain appropriate for those proof experiments.

Do not add an automatic commit helper, agent scheduler, live-sync loop, or
external finding router for this consolidation. Explicit file ownership, named
paths, existing metadata writers and project checks cover the demonstrated
workflow failures without an additional authority or storage system.

## Measure truth, not proxies

- [x] **Link-residue as first-class metric (`rebrew build residue --json`).**
  Pain: object metrics (`matched`, `aligned`) pointed the wrong way ≥6 times;
  only `scripts/linktest.sh` + `split_link.sh` + `postlink_residual.py` told
  the truth, all out-of-tree. The original proposal included relinking.
  The shipped command measures per-function linked deltas from an existing
  built image and applies postlink fixers in memory when a layout package is
  available. Evidence: measure-traps §1–2.
- [ ] **Relocation-ceiling report (`rebrew test --show-ceiling`).**
  Pain: `matched` shortfall that is pure accounting (one-sided HIGHLOW,
  per-call REL32) looks like codegen work. Feature: compute ceiling from
  reference HIGHLOW count per window, show `matched / matched-reloc /
  ceiling` side by side; flag windows at ceiling as done. Evidence:
  measure-traps §3 (`cm_ExProdObjekt` 980/980, PCQ 624/624 at ceiling).
- [x] **Gap-curve view built in (`diagnose gap`).**
  Pain: residue number ≠ error size; only curve shape discriminates cascade
  vs frame-value vs distributed. Shipped as `rebrew diagnose gap <VA>`, which
  derives the window itself when `--size` is omitted.
  Evidence: measure-traps §4.
- [ ] **Two-ruler readout (`--ruler probe|test`).**
  Pain: probe reports padded COMDAT span, test reports real body; same object,
  different numbers, endless confusion. Feature: every size/match number
  labelled with its ruler; warn when comparing across rulers. Evidence:
  measure-traps §8.
- [ ] **COMDAT composition band check (`rebrew test --composition`).**
  Pain: wrong "real body must equal reference" rule discarded good candidates
  for rounds; true constraint is padded-COMDAT neutrality (or real-length
  binding when tables follow code). Feature: report real body, padded span,
  table-follows flag, and pass/fail per branch. Evidence: measure-traps §7.

## Allocate and steer

- [ ] **Slot-map probe generator (`rebrew slotmap <VA>`).**
  Pain: slot transpositions are colourer ties; only the sentinel-initial
  probe reads the map, hand-built each time. Feature: auto-generate the
  probe TU, compile, report reference-vs-object slot assignment per local.
  Evidence: codegen-walls §1, allocator Finding 60.
- [ ] **Volatile fixed-point sweep (`rebrew match run --volatile-sweep`).**
  Pain: volatile is per-variable fixed point, per-site wall; manual sweeps
  (1/8/17 sites) cost rounds. Feature: systematic per-variable qualify/
  dequalify sweep with link-residue ranking, respecting composition band.
  Evidence: codegen-walls §3.
- [ ] **Epilogue-merge detector.**
  Pain: reference keeps N epilogues, `/O2` folds to one; 8 spellings tried,
  all inert; recognised late as compiler wall. Feature: detect "N ref rets
  vs 1 obj ret with byte-identical bodies" in diff output, label as wall,
  stop the loop early. Evidence: codegen-walls §2, shapes §74.
- [ ] **Strength-reduction use-site hint.**
  Pain: `add R,R` vs `lea R,[R+R]` follows value uses, not spelling; probed
  blind. Feature: when diff shows add/lea mismatch, point at the value's
  use sites, not the emission site. Evidence: codegen-walls §4.

## Data round support

- [x] **All-target data inventory and conflict reports — already implemented.**
  `data list --all-targets --json` repeats the existing inventory/conflict audit
  with target-keyed results and failure isolation. Shipped in Rebrew 4.1.0;
  the historical rejection in `.scratch/goal38/data-{server,tl,gold}-final.json`
  predates that release. No additional batch command is needed.

- [ ] **`rebrew data list` composition awareness.**
  Pain: data edits move `.text` cost unpredictably (AcceptConnections:
  local 0 diffs, gate `.text` +180 via COMDAT literal emission). Feature:
  data verify that also reports `.text` delta of the change, warning when a
  data-only edit churns code. Evidence: goal.md data-round notes (518/520).
- [ ] **Shared-type lift assistant.**
  Pain: manual promotion from `types.h` (Ghidra-pulled) to `rebrew_types.h` /
  `game_structs.h`, duplicate-definition LNK4006 as signal. Feature: flag
  identical layouts across TUs, propose lift target header, detect dupes
  pre-link. Evidence: goal.md types section.
- [ ] **String-to-owner attribution with push verification.**
  Pain: RevEng attribution wrong twice; manual `asm | grep push` confirmation
  each time. Feature: `rebrew binary strings --verify-push`; attribute `"<name>():
  ..."` strings, confirm each by disassembling the owner for the literal
  push, report unverified ones. Evidence: naming_conventions.md attested
  table method.

## Workflow safety

- [ ] **Pre-link provider audit for target-selected translation units.**
  Guild's TL audit compiled all 4,840 selected TUs, then found 46 duplicate
  definitions and 3,005 unresolved symbols, including `_WinMain@16`. A TU
  with a valid target binding can still emit other targets' or superseded
  definitions. Extend the existing source/provider and object inventories to
  report these whole-link conflicts before linking, separating functions,
  storage owners, import libraries and unresolved native aliases. Do not choose
  duplicate bodies, invent storage, or suppress errors with `/FORCE:MULTIPLE`.
  Replay/evidence in guild-rebrew: `.scratch/text-accounting-20261016/` contains
  `duplicate-definitions.json`, `duplicate-provider-review.json`, and
  `link-probe/link.log`. The diagnostic probe explicitly omits the absent
  `LUA50.lib`; it is not a successful or verified build.

- [ ] **Serialized link-test queue.**
  Pain: agents cannot link-test (measurement serialised); object-metric
  ranking mispredicts; coordinator bottleneck. Feature: `rebrew linktest
  --queue` accepting candidate files, running one by one, reporting
  deltas. Evidence: workflow-traps §1.
- [ ] **Agent file-ownership guard.**
  Pain: fan-out without ownership check broke two rounds. Feature: `rebrew
  agents --claim <files>` / pre-launch collision check, or at minimum a
  documented protocol in `rebrew-workflow` skill. Evidence: workflow-traps
  §1.
- [ ] **`src/` glob guard for probes.**
  Pain: probe dropped in `src/` compiled via GLOB_RECURSE, moved every
  symbol. Partially fixed (leading-`_` exclusion). Feature: refuse to test
  files matching probe patterns inside `src/`, or keep all probes in
  `.scratch/` by construction. Evidence: workflow-traps §1.
- [ ] **Named-paths commit helper.**
  Pain: `git add -A` swept unmeasured edits once. Feature: `rebrew commit
  --measured` staging only link-tested files. Evidence: workflow-traps §1.

- [ ] **`rebrew verify` must honour the CMake per-file toolchain pin.**
  Current: `rebrew test` reads the build-tree pin via
  `target_file_pin` (`_cmake_pin_for` in `src/rebrew/verify/test.py`, from
  the CMake File API, `compile_commands.json`, or legacy `flags.make`).
  It uses the pinned toolchain when no override supplies one, and the
  pinned flags when no explicit or metadata flags are supplied.
  `rebrew verify` (`verify_entry` in `src/rebrew/verify/cli.py`) resolves
  toolchain/flags via `resolve_compile_overrides_cached` only and never
  reads the pin, so its numbers for a pinned file still describe the
  default compile.
  Original Guild report: `CMakeLists.txt` pins three files to `/REBREW_TOOLCHAIN:msvc-6.0-sp5-pp`
  and the real link applies it (confirmed in `build.make`), but `rebrew test`
  and `rebrew verify` compile those files with the project default (sp6) and
  never read the pin. So every per-function number for a pinned file in
  `rebrew-functions.toml` and in `verify` output describes a compile that does
  not ship: `gm_FindNextFilteredEntity` reads `obj 342`, SIZE_MISMATCH,
  delta 186 under verify, against `obj 346` (the reference's exact size),
  `match` 171/346 when compiled the way the link does. The whole-tree residue
  is unaffected (measured on the shipped bytes), but per-function claims are
  not. Feature: parse the `set_source_files_properties(... COMPILE_OPTIONS
  "/REBREW_TOOLCHAIN:...")` entries, or record the producing toolchain on the
  metadata entry so a stale number is detectable. Evidence: guild-rebrew
  `docs/TODO.md` round 842.

- [ ] **`test`/`verify` must read the CMake per-file flags, not just the metadata.**
  Current: `rebrew test` copies the pin's flags when metadata `cflags` are
  empty. A promoting run with explicit `--cflags` refuses to persist them if
  the CMake pin differs from the resolved metadata flags. Edit the CMake pin
  in that case. `rebrew verify` still resolves flags without the CMake pin.
  Original Guild report: `CMakeLists.txt` sets per-file options for pinned files
  (`set_source_files_properties(... COMPILE_OPTIONS ...)`) and the real link honours
  them, but `rebrew test`/`verify` compile with the metadata's `cflags` only. For
  `ls_LoadBuildingEntityState` (`0x100128f0`) `build.make` shows
  `/O2 /Gd /Oa /Ow /REBREW_TOOLCHAIN:msvc-6.0-sp5-pp` while the metadata carries **no
  `cflags` field at all**, so every `test`/`verify` figure for that file describes a
  compile the build never performs. Round 842 found the same for the toolchain pin;
  round 877 confirmed it extends to the flags.
  **Persisting the flags broke the Guild build.** At the time, running
  `rebrew test <file> --cflags "/O2 /Gd /Oa /Ow"` wrote the field into
  `rebrew-functions.toml`, after which
  `scripts/gate.sh` failed with **`fatal error C1001: INTERNAL COMPILER ERROR`**
  plus a C1083. The identical flag pair appended to the identical defaults compiles
  fine through the CMake path, so the two paths do not construct the same command
  line and only one works. That is a trap for anyone following the documented rule
  that the metadata is the source of truth for flags.
  Remaining request: read CMake per-file options during `verify`. Evidence: guild-rebrew `docs/measure-traps.md` §6e,
  guild-rebrew `docs/TODO.md` rounds 842 / 877.

## Build hygiene

- [ ] **`postlink_residual.py` should refuse a build whose split state is stale
  instead of printing a number.** Pain: `cmake --build` deletes the deliverable
  and leaves `build/split_poc/` from the previous run, so residue reads 58,614
  or 116,814 when the truth is 8,634 -- a 13x error that looks like a
  catastrophic regression and survives a `git checkout` of the sources.
  `split_link.sh` already computes the tell, `exactly at their reference VA: N`,
  and `linktest.sh` already refuses to measure when it is 0, but
  `postlink_residual.py` has no such guard. Feature: have it compare the build
  artifact's mtime against the newest source, and if the artifact is missing or
  older, exit non-zero with "residue not measured" rather than printing a
  number. Evidence: guild-rebrew round 889, `docs/measure-traps.md` section 9.
- [ ] **`gate.sh` should print the split-alignment count next to the residue.**
  Pain: the residue line and the composition-collapse signal are produced by
  different tools, so a collapsed run reads as a normal regression line.
  Evidence: guild-rebrew round 889 -- the false readings above were only
  diagnosed after `linktest.sh` printed the collapse warning.

## Data

- [ ] **`lint --fix` W016 writes `section` but not `name`, so `verify --data`
  then reports the marker as unattributed.**
  Pain: a `DATA:` marker gains `section = ".data"` in `src/rebrew-data.toml`
  and stays `unknown` forever after. `scan_globals` needs `name` (or `type`)
  to attribute a marker -- the next source line is a *definition*, which
  tree-sitter returns only when it parses as a declaration-with-initialiser,
  so `char s_x[] = "..."` under the marker is not always picked up. The
  resulting warning reads like a source defect ("has no declaration on the
  following line") and sends the reader to the wrong file. Feature: W016's
  `--fix` should write `name`/`type`/`size` from the binary's data-symbol map
  the way `import-splat`'s `_write_data` does (`splat_config.py`), or the
  warning should name the missing *metadata* field explicitly.
  Evidence: guild-rebrew `src/rebrew-data.toml` `0x1002944c` / `0x100294a4`
  (section only, from TODO round 559), `docs/measure-traps.md` §9, round 882.

- [x] **`todo`'s `start-data` lane should exclude link-produced data.**
  Pain: a fresh project opens with the lane dominated by `__imp__*` IAT
  slots, which are linker output and can never be attributed to a source
  symbol no matter how much naming is done, so the lane can never empty and
  its size stops meaning "data work remaining". Feature: tag metadata
  entries whose VA falls in a linker-owned section (`.idata`) as
  `status = "SYNTHETIC"` (written by `verify --data`), and have
  `_collect_start_data` skip them. Evidence: guild-rebrew `rebrew todo` --
  224 of 226 remaining items are `start-data`, 18 of them `__imp__*`;
  IAT bytes confirmed identical to the reference at
  `0x10024000..0x10024044`; `docs/measure-traps.md` section 9, round 883.
  Applied (round 1078): `_collect_start_data` skips `__imp_` names,
  `section = ".idata"`, `section = ".bss"`, and any symbol whose extent runs
  past its section's `raw_size`. The lane went from 123 items to 0 on
  guild-rebrew, leaving only its 2 real `.text` carriers. Measured there:
  207 UNCHECKED entries, all 207 un-clearable, and all 207 independently
  confirmed already byte-correct (5 with file bytes identical, 111 in the
  zero-fill tail, 84 import slots, 7 sizeless).

- [x] **`verify --data` reports a pass over a subset and does not say so.**
  Pain: `rebrew verify --data` printed "data: 122 matched, 0 mismatched,
  0 missing" while the metadata held 329 symbols -- it had compared 122, or
  37%, and reported no coverage figure, so the summary read as "all data
  verified". Everything it cannot compare is invisible by design:
  `section_symbol_bytes` skips any symbol running past its section's
  `raw_size` (the zero-fill tail, no file bytes) and any symbol outside
  `.data`/`.rdata`. Those VAs never enter `ref_sizes`, so they can never be
  written back as VERIFIED, and they are exactly the entries that pile up in
  the `start-data` lane. Feature: report the denominator -- "122 of 329
  symbols compared (207 not comparable: N in the zero-fill tail, M outside
  .data/.rdata)" -- and either mark non-comparable entries with a distinct
  terminal status (`SYNTHETIC` / `NO_FILE_BYTES`) or list them as such, so
  the lane and the summary agree. Evidence: guild-rebrew round 1078 --
  `verify --data --json`'s `data` block carries `matched`/`mismatched`/
  `missing` but no total and no per-symbol list; `ref_sizes` was measured at
  exactly 122 across both images.
  Applied (round 1079, commit `3f7cefea`): the report now carries `total`,
  `compared`, `not_comparable` and `coverage`; the human summary prints
  "(122 of 329 symbols compared, 37%)" plus a line naming why the rest are
  not comparable, and `--json` passes all four fields through.

- [ ] **`function_extent_from_disasm` stops at the first `jmp`, so it cannot
  bound a function that branches internally.**
  Current behaviour: the x86 walk continues past a return whose address is
  below an already-observed forward conditional-branch target (an early exit,
  not the end), but it still stops at the first unconditional `jmp` and
  reports kind `"jmp"` with no tail-vs-inner distinction. The reverted
  round-1085 follow-the-jump walk (below) is still the evidence that simply
  continuing past `jmp` breaks the callers.
  Pain: the walk is conservative by design -- it stops at `ret`/`jmp`/`int3` --
  and that is correct for a thunk, but a large `switch`-heavy function ends on
  an inner `jmp` long before its real epilogue. On guild-rebrew,
  `CrashDumpUnhandledExceptionFilter` (`0x10002770`) is 2115 bytes and returns
  with `ret 4` at `0x10002e99`, but the walk stops at `0x10002a56` -- 742 bytes
  in, 35% of the function -- so callers that prefer the walk over the declared
  size (added in round 1084 to stop the dump swallowing `0x09` padding) cannot
  use it here and still over-report 724 instructions against the real 673.
  Feature: when the walk ends on `jmp`, follow the branch target and continue,
  or fall back to "keep walking until a `ret` in the same basic-block region",
  and return the extent with a distinct kind (`jmp-tail` vs `jmp-inner`) so
  callers can decide. A cheaper option: report both bounds and let the caller
  choose the smaller *credible* one.
  Evidence: guild-rebrew `docs/measure-traps.md` section 52, round 1084.
  **Attempted and reverted (round 1085).** A worklist walk that follows a
  forward `jmp` target and keeps going fixes this carrier (742 -> 1836) but
  breaks the contract the other five callers depend on, in three ways measured
  with the suite: a thunk that legitimately IS a tail jump is now followed out
  of the function (10 -> 3988), an unterminated buffer returns 4 instead of
  `None` because "walked some bytes" was conflated with "found an end", and the
  MIPS/16-bit walkers inherit both. It also overshoots this very function: the
  real epilogue is `ret 4` at `0x10002e99` (extent 1835) and the walk reported
  1836, having decoded a jump table as code. The distinguishing signal a fix
  needs is "is this `jmp` a tail call or an intra-function branch", which is
  exactly what the current conservative walk refuses to guess at -- and the six
  callers were written against that refusal. Fixing it means auditing all six
  and deciding the answer per caller, not changing the shared walker.

## Knowledge capture

- [ ] **Jev as a typed decision layer over `todo` / `diagnose near` (out of tree).**
  Pain: agents pick the wrong next tool, reread 167 MSVC6 shapes, and spend
  codegen-LLM budget on library leftovers, stale blockers, and inverted
  briefs. Feature: a guild-rebrew script that sends `todo --json` +
  `diagnose near --json` + blocker prose to TypeSafe Jev (Choice / Score /
  Noul) and confidence-gates the next command; no C generation, no
  rebrew package change. Keep only if it beats `todo` on a labeled
  NEAR_MATCHING slice. Evidence: [JEV.md](JEV.md); workflow-traps §1
  (inverted `volatile` brief); shapes / allocator catalogs.
- [ ] **Finding router (`rebrew note --finding`).**
  Pain: one finding, one home (shapes / allocator / codegen-walls /
  measure-traps / workflow-traps / TODO) enforced by discipline only.
  Feature: prompt for category on note capture, append with call-site and
  delta template, lint for missing evidence fields. Evidence: goal.md
  codegen section.

- **Build-tree integrity check belongs in rebrew, not in every consumer.**
  Pain: `build/` is gitignored, so a hand-edited `build.make` (or `flags.make`)
  is invisible to `git status`, to `rebrew lint`, to `rebrew verify --no-cache`, and
  to `cmake --build`, while silently redefining what any consumer's measurement
  means. `rebrew build postlink` and `rebrew build cmake-flags` both read that tree. A round
  sweeping per-file toolchain pins hit this and left a tree reporting 58% residue
  with a 290,816-byte deliverable against the correct 286,720 / 8628.
  `cmake --build` still reported success.
  Feature: `rebrew build check` (and a `rebrew doctor` clause) comparing
  `build.make`'s compile lines against CMake's own `flags.make` records;
  shipped as `src/rebrew/buildsys/check.py`.
  Evidence: guild-rebrew `docs/workflow-traps.md` §20.

- **Post-link failure messages should report the measurement, not one hypothesis.**
  Pain: `postlink._fix_imports` refused a build with "built .rdata prefix size
  does not match the reference; check the debug directory: builds with /debug
  carry an extra 0x1c-byte directory". The real discrepancy was +64 bytes with
  `DataDirectory[6] == 0` in both images. The message cost a wrong lead on a
  check every composition round hits.
  Feature: state *measured* vs *expected*, and give the test that separates the
  candidate causes (`== 0x1c` means /debug; anything else means the section
  length itself). Applied: see the diff to `src/rebrew/buildsys/postlink.py`.
  Evidence: guild-rebrew `docs/workflow-traps.md` §21.

- **`rebrew verify`'s denominator should not be the annotation count alone.**
  Pain: `function_structure.json` (the discoverer's partition) is coarser than the
  annotations (543 entries against 283 annotated functions) and its entry sizes
  are gaps to the *next inventory entry*. Reading a size divergence as "missing
  functions" produced a four-round false lead in guild-rebrew, including a
  proposed tool fix for a defect that is absent.
  Feature: have `verify` report the annotation count beside the inventory count
  (shipped: the text summary prints both and JSON carries `inventory_count`),
  and label a size divergence as an inventory-coarseness fact rather than a
  coverage gap.
  Evidence: guild-rebrew `docs/workflow-traps.md` §17.

- **Data verdict write acknowledgment (shipped).**
  Current behavior: `verify --data` reports comparisons but suppresses stored
  verdict/evidence writes unless `--raw-link` or configured `raw_link` acknowledges
  the image. See [CLI.md](CLI.md#rebrew-verify). Original observation:
  Pain: running `rebrew verify --data --built build/split_poc.dll` (the raw link) to escape the
  "tautological" warning flipped 30 symbols' `status` from `VERIFIED` to `DRIFT` in the tool-owned
  `rebrew-data.toml`. The raw link's `.data` divergence is postlink-supplied (AMBIGUOUS-by-design), so the
  statuses it wrote were wrong and persistent; recovery needed `git checkout` plus a deliverable re-run.
  Feature: detect a raw-link artifact (e.g. `.data` differing above a threshold it can already measure, or
  an explicit `--raw-link` ack write-gate) and suppress both the status write-back and the DRIFT flips:
  report `mismatched` only.
  Evidence: guild-rebrew `docs/measure-traps.md` §56, round 1102.

- **`rebrew prove` should stub import thunks instead of failing with "No terminal states reached".**
  Pain: any function that calls an import thunk (GetTickCount, Sleep and friends via
  `call dword ptr [0x10024xxxx]`) cannot reach a terminal state in angr, because the thunk slot has
  no resolvable target in the loaded image. Measured in guild-rebrew on `ServerMainThread`
  (0x100093a0, 2434 B, 55 calls, 9 indirect): full function and every slice return "No terminal
  states reached" at timeouts 60/600/900 and loop-bounds 1/2, while the call-free control
  0x1001bdd0 proves in seconds and a 162-byte single-call function fails the same way despite
  being 15x smaller. The blocker is the harness, not the C.
  Feature: seed each import-thunk address with an unconstrained stub (return-symbolic or
  skip-and-continue) so calls through `[0x10024xxx]` do not dead-end the CFG; expose a
  `--stub-thunks` flag so runs that need real semantics can opt out. (Shipped as the
  opt-in `rebrew prove --stub-thunks`; seeding every import slot by default is still open.)
  Evidence: guild-rebrew `src/server.dll/DieGildeAddOnServer/server_c/ServerMainThread.c` header,
  "PROVEN is NOT reachable for this function" block (rounds 6-9 probes).

- **`rebrew orphans prune` deleted metadata for block-comment `/* DATA: SERVER 0x... */` markers (2026-10 observation).**
  Current: `find_orphans` decides from source bindings, the function inventory and
  `.idata`/`.edata`, not from comment markers, and inline markers are retired.
  Pain: pruned 260 lines from `rebrew-data.toml` + 3 GOLDTL function entries, orphaning live source
  DATA markers (vfs4.c `0x1002944c..0x100294a0` range form, vfs_OpenStream.c `0x100294a4`) and
  tripping W016 ("DATA marker missing // SECTION") + W022. The orphan detector appears to match only
  the `// DATA:` line form, so a `/* DATA: ... */` block marker does not register as a live
  annotation and its metadata looks orphaned. Measured in guild-rebrew round 1282 (had to
  `git checkout` both TOMLs to recover).
  Feature: parse `/* DATA: ... */` and range `0x..0x` markers as live annotations before pruning;
  report (not delete) any entry whose marker form the detector did not recognize.
  Evidence: guild-rebrew `src/Develop/Units/vfs/vfs4.c` line 17 range marker.

- [x] **Data extent correction (`rebrew data set --size`).**
  Pain: a stale `size` on a data symbol could not be corrected by any CLI;
  `--set-type` wrote only `type` (and preserved existing `size`), the
  annotation importer only ever grew size, and `--fix-bss` wrote sizes only
  for new gaps. A range marker that overstated an extent
  (`0x1002944c..0x100294a0` = 84 parsed onto a 4-byte `char s_rb[4]`) then
  failed the extent gate, and the only fix was calling
  `rebrew.metadata.data.set_data_field(dir, va, "size", n, module)` by hand.
  `rebrew data set --size 0xVA=BYTES` now does it through the sanctioned
  atomic writer.
  Evidence: guild-rebrew `src/rebrew-data.toml` s_rb_1002944c size 84 vs binary 4 (round 1282).

## Optimization level

- [ ] **Byte heuristics for opt flags other than MSVC `/O1` and `/O2`.**
  Pain: `detect_toolchain` seeds project `cflags` from wrapper-call counts, and that vote only
  separates `/O1` from `/O2` (three sites, two-to-one, else `mixed` or empty). `/Od`, `/Os`,
  `/Ot`, `/Og`, and `/Ox` stay on the flag sweep, and so do GCC/Clang/MinGW `-O`, Watcom
  `-od`/`-os`/`-ot`/`-ox`, Borland `-O`, and IDO `-O`.
  Feature: extend the codegen corpus (`docs/codegen/`, today `/O1` and `/O2` for MSVC) with the
  missing flag rows, then add a detector only for a pattern the matrix actually separates. No
  signature database covers this: Detect It Easy, RetDec, capa, IDA FLIRT, and Ghidra's Rich
  header name the compiler, not the flag. GCC/Clang classifiers (o-glassesX, Pizzolotto) emit a
  coarse `-O` class and are not an MSVC `cflags` source. When the record exists, read the command
  line instead: PDB `LF_BUILDINFO` argument 4, or GCC/Clang `.GCC.command.line` /
  `DW_AT_producer`. `S_COMPILE3` has no `/O` bits, and a VC 6 PDB was not shown to carry
  `LF_BUILDINFO`.
  Hold these until a compile shows them: do not score `/Ox` as `/O2` (`/Ox` is `/Ob2 /Oi /Ot /Oy`
  and drops `/GF` and `/Gy`); `/Os` and `/Ot` alone leave codegen debug-like; a missing GCC frame
  pointer means "not `-O0`" and does not separate `-O1`/`-O2`/`-O3`; a missing Watcom stack check
  means `-s` or `-ox`, not `-os` versus `-ot`; ReC98's Borland rules apply only once the compiler
  is Turbo C++ 4.0J; an IDO loop that did not unroll is not a lower `-O`. The verdict stays per
  function, and two styles clearing the bar stays `mixed`.
  Evidence: the guild-rebrew "Compiler opt level heuristics" report (not in this repo).

## Calling-convention evidence

- [ ] **Infer caller-cleaned stack arguments before generating skeleton signatures.**
  Pain: correcting local ECX definition tracking identifies server `m_pool_free`
  as cdecl, but a cdecl skeleton still defaults to `int f(void)` despite two
  observed arguments. A plain `ret` does not establish zero stack arguments.
  Feature: track ESP bias through saves and local allocation, report supported
  incoming stack slots, and corroborate arity with caller pushes/cleanup. Keep
  unknown counts and types explicit; do not manufacture a `self` parameter.
  Evidence: guild-rebrew `docs/msvc6-c-shapes.md` section 257, callee
  `0x10006e30` and callers `0x10008e2a` / `0x10009220` with `add esp,8`.

## Relocation evidence in shared-client checks

- [ ] **Expose unresolved relocation targets separately from validated RELOC slots.**
  Pain: the shared GOLD/TL `fcn_00401180` source calls the numeric GOLD symbol
  `fcn_00430bd0`; TL's original helper calls `vfs_ReadData` at `0x004306b0`.
  Both ordinary checks report RELOC because an uncatalogued REL32 target is
  deliberately masked in `coff_reloc._validate_rel32`. Those checks establish
  instruction agreement but do not establish the destination callee binding.
  Feature: report masked-unresolved and validated counts separately, with an
  optional strict catalog/linked-address check for shared-source promotion.
  Evidence: guild-rebrew `src/GOLD.fcn_00401180.c`, original helpers at
  `0x00401180`, `.scratch/goal-client-loop/test-gold-helper.json`,
  `.scratch/goal-client-loop/test-tl-return-in-loop.json`, and the target-scoped
  TL annotation in `src/Develop/Units/vfs/GOLDTL.vfs_ReadData.c`.


## References inside mixed-target translation units

- [ ] **Bind rename references to their annotated function/data owner inside a shared file.**
  Pain: target-aware rename can isolate independent same-name target functions,
  but a file containing both targets may place an unrelated reference in a
  common prototype, table initializer, or a different target's function body.
  Whole-file text replacement cannot decide which binding is meant. It now
  fails before writing rather than renaming both symbols.
  Feature: use C AST reference spans and target-scoped function/data identities,
  with explicit treatment of common declarations; keep unresolved references
  visible instead of inferring ownership from a filename or proximity.
  Evidence: guild-rebrew TL `0x00406510` rename dry run names `command7.c` and
  `alchemistry_logic3.c`; `.scratch/goal-rename/project-builder-preview.json`.
  `tests/test_rename.py::TestRenameTargetIsolation` covers the safe boundary.


## Skeleton append should offer reference-VA insertion

Pain: todo recommends `skeleton <VA> --append <neighbor.c>`, which appends a
lower-VA function after its higher-VA neighbor. W030 then reports that source
order disagrees with reference linker order. Literal append works as named;
the missing feature is ordered insertion with declarations left above both
functions. Proposed `--insert-by-va` (or a todo recommendation that requests
it), respecting each target's shared marker order and rejecting conflicting
multi-target order. Evidence: guild `.scratch/goal-character/lint-final.json`,
three W030 hits for TL 0x40df00, 0x40e110 and 0x405540. Source definitions are
reordered directly as ordinary source-tree repair; no warning is suppressed.


## Retire an erroneously reversed game body after a stock-library match

**Current workflow:** `rebrew source binding retire` can retire the source claim and retain historical evidence. Archive attribution and build-provider selection are separate steps.

Pain: library identify deliberately never touches annotated functions; a later
whole-body archive hit thus leaves an erroneous Game C implementation
and its failed verification history in the tree. Correcting classification
requires a manual source/header move, with separate accounting checks.
Proposed library adopt/retire command: accept an exact archive-match receipt,
preview incoming references and source/header changes, retain provenance and
failed prior measurements as history, retire the local body and annotate library
origin through locked writers. Do not infer a prebuilt build provider from an
archive hit alone, manufacture EXACT, or patch the archive.
Evidence: guild-rebrew GOLD0x5e3d3d, stock ___sbh_find_block in sbheap.obj;
.scratch/goal-crt-retirement/retirement.json and
.scratch/goal-shared-sound/gold-crt-recheck.json.

## Explicit related-import donor for evidenced structural twins (2026-10-04)

**Implemented:** `rebrew source import-related --source-va` selects a matched donor while retaining the ordinary score, gap and verification checks.

At the time, source import-related could restrict a destination (--va) but could not name an
evidenced donor. TL mouse4117c0 and keyboard4117f0 share the same 42-byte structural
shape. Native GUID/CreateDevice output proof identified Gold410710 and 410740, but
the default gap refused both and gap0 chose the same source for both. Lowering a
threshold cannot communicate the proven identity.
Proposal: --source-va filters the EXACT/RELOC donor set before ordinary score/gap
matching and verification; invalid/unmatched donor addresses must be errors. Keep
thresholds, library exclusion, preview, and verification unchanged.
Evidence: guild-rebrew .scratch/goal-input-types/ambiguous-donors.json, bindings.json;
.scratch/goal-forward-ret/input-guid-cross-build.json and gold-input-init-asm.json.

### Consolidate an already-matched related destination

**Still proposed:** Donor selection alone does not combine two already-matched definitions. Keep the original evidence and use reviewed binding operations where appropriate.

Pain: import-related --shared only considers unmatched destination functions. Native-proven TL420b70/Gold4247e0 reset has duplicate existing implementations; Gold EXACT37 is excluded before source-va matching, so normal import refuses with no unmatched functions. Proposed feature: explicit --consolidate-matched, preview both source owners and native binding proof, verify the shared replacement in both targets, and retire the superseded file atomically while preserving managed VA metadata/history. Existing unmatched import default should remain conservative. Evidence: guild-rebrew/.scratch/goal-net-stats/import-dryrun.json, native-bindings.json, before-GOLD.fcn_004247e0.c.

### Report native comparison scope in library-match output

**Current behavior:** The explicit-VA path requires a native extent from inventory or metadata. The short-prefix comparison described below is historical.

At the time, library match --va chose managed SIZE or a 32-byte prefix instead of the native inventory span. Un-sized LIBRARY markers for TL66080a/Gold5eaad6 thus produced both strlwr/strupr candidates, while complete native 308/158-byte comparisons uniquely identified strupr.obj (strlwr had 7/4 fixed mismatches). Current JSON does not expose compared byte count or prefix-vs-complete provenance. Future request: report explicit `compared_bytes` and `comparison_scope` fields in library-match JSON. The original proposal also requested `--size` and a previewed inventory-size fallback. Keep prefix hits visibly provisional; report whole-body only after proving the extent. Evidence guild-rebrew/.scratch/goal-vfs-casefold/full-runtime-attribution.json and .scratch/goal-net-stats/next-helper*-library.json.

### 2026-10-04 — Native bindings for declaration-only game callees across targets

Pain: shared TL442c00/442cb0 and Gold4471b0/447260 callers refer to fcn_00450a00, but its body exists only for TL450a00. Gold calls a different native body at453890. FUNCTION parsing deliberately skips prototypes; the declaration alone cannot supply a target-scoped function binding. Unknown REL32 fallback can thus mask a wrong or unmapped legacy callee name (TL40ec60 currently names Gold453890 while actually calling TL450a00). Adding a fake DATA owner or an empty C definition would misrepresent the tree. Proposed feature: a declaration-only native function binding, stored target-scoped through a supported CLI/API and attached to a canonical prototype, resolved for call validation/link planning without adding a reversed-function body or storage owner. Preview collisions and preserve distinction between build-specific bodies, DLL imports, and data. Evidence: guild-rebrew/.scratch/goal-client-call-api/jobs.json and helper-import-preview.json; .scratch/goal-small-extents/next-tl-40ec60-native.json; src/GOLDTL.fcn_00450a00.c and shared442c00/442cb0 callers. Independently bind native call operands until available; do not claim an unchanged Gold helper import.

### Batch function-extent reconciliation from native boundaries and padding

Pain: TL full gate57178 reports322 shorter SIZE_MISMATCH bodies with zero common-prefix differences;309 have native terminal ret/tailjmp and exclusively NOP tails. These discovery/alignment sizes make already recovered bodies appear unfinished. Existing `test --fix-sizes`, `verify --fix-sizes`, and catalog backfill address size repair; they do not provide the joint strict CFG, complete relocation/literal binding, negative-control, library-exclusion evidence preview described here. Proposed CLI preview/apply operation combining conservative native CFG/end evidence, retained padding/layout accounting, complete object/native binding validation, library exclusion, and target-scoped locked SIZE updates; never shorten solely from object length or a masked prefix score. Surface ambiguous branches/data separately and verify every affected/shared build. Evidence guild-rebrew/.scratch/goal-small-client-helpers/{zero-diff-candidates,native-extent-screen}.json. Current supported metadata APIs can apply individually evidenced repairs; no game-code padding or raw assembly workaround.


Additional evidence (2026-10-11): TL `ahm_SlotClearMatch` at `0x4ee9c0`
and GOLD at `0x4ecbc0` both have 110 reachable bytes plus two alignment NOPs,
but the managed `SIZE` of 112 makes the unchanged shared C appear mismatched. Complete
CFG, both call operands, numeric native helper identities, library exclusion
and wrong-target controls prove all 220 code bytes. The canonical client
callee names are still unbound, so operand evidence must remain explicit.
Evidence: `guild-rebrew/.scratch/goal20/ahm-slot-clear-extent/native-proof.json`.
This also exercises the declaration-only native function binding proposal above.

## Metadata-backed source split / extraction after marker migration

Landed: `rebrew source split` reads the function row when the file has no marker block. It slices that C definition, leaves file-scope storage in the original, refuses a static or preprocessor-wrapped dependency, and retargets every row that shares the definition. `--dry-run` writes nothing, and a failed retarget restores the source.

Observed 2026-10-04: `rebrew source split src/Develop/DieGildeAddOn/game/spiel622.c --va 0x1001a0d0 --dry-run --target server.dll --json` reported `No function block found` although the managed SERVER identity resolved to the existing gm_RandomMod definition. The CLI at that point only extracted inline marker blocks.

The landed path resolves the selected module and VA through the function store, identifies the C definition, and retargets every row that shares it. File-scope storage stays in the original. A static dependency or a definition inside a preprocessor conditional is refused. `--dry-run` writes nothing, and a failed retarget restores the source. The command does not write a marker line.

Evidence: guild-rebrew/.scratch/goal-random-helper/{split-server-preview.json,split-server-preview.log}. No legacy marker path is read; the function store is the only identity source.

### Preserve library ancestry when marker inventories overlap C-source identities

A migrated library inventory and an existing FUNCTION C body can share a
(module, VA). Header and source migration currently overwrite the single
marker_type/name identity in order-dependent ways: two Gold runtime wrappers
(5deaf3,5e3a71) remained compiled but disappeared from library accounting and
acquired header hint display names. Preserve library ancestry separately from
the provider decision, keep the actual C provider symbol/name, and normalize
compiled-library paths to the established project-root contract. Exercise
both migration orders, minimal config roots, existing explicit bindings,
and migrated catalog/verification views; dry runs and repeated runs must not
change identities. Do not infer archive ownership from names or repair it by
reversing CRT code. Evidence: guild-rebrew/.scratch/goal-migration-revalidation/
full-native-rejected-comparison.json and after-native-all.json (15645 CLOSED2;
48 intended Gold byte gains remain unaccepted until classification is repaired).

### Lint explicit compiled-library paths after marker migration

Pain: library source bindings are project-root relative, but markerless lint checks only metadata-root-relative paths. Gold src/GOLD.fcn_005deaf3.c and src/GOLD.fcn_005e3a71.c resolve as actual compiled providers yet each receives E001 in every target after ancestry recovery. Proposed fix: let the shared metadata-backed-file predicate resolve explicit LIBRARY bindings against cfg.root with exact paths, without blessing unrelated files or changing ordinary function/data path rules. Evidence: guild-rebrew/.scratch/goal-migration-revalidation/lint-ancestry-all.json and gold-library-actual-provider-check.json.

### Scope migrated compiled-library bodies in CMake source selection

Pain: project-root LIBRARY bindings are discovered by verification/lint but parse_c_file_multi's metadata-relative lookup cannot see them. cmake-sources classifies the pure-C body as unannotated and includes it in every target. After Gold ancestry recovery, server wrongly selected GOLD.fcn_005deaf3.c and GOLD.fcn_005e3a71.c; the raw link fails on foreign _fcn_005e899f. Proposed fix: incorporate actual bound-library file identities for every module before the unannotated fallback, using the public library-source binder and exact resolved paths; retain ordinary helpers and per-target/shared ownership. Evidence guild-rebrew/.scratch/goal-random-helper/server-link/build.log and regenerated build/rebrew-sources-server.cmake. No source filtering workaround or library patch.


### Keep verified inline jump tables out of instruction-only diff summaries

Pain: GOLDTL0x004c3a50 has a348-byte code region plus103 four-byte inline
jump-table entries (760-byte recorded extent). `rebrew diff --json` reports
207 structural instructions after decoding pointer data as x86 code, although
the typed byte comparison isolates eight differing code bytes: independent
MOV/LEA setup instructions emitted in reverse order. Every native table
target agrees with the candidate COFF label value plus addend and function
base; the dispatch operand names the same table. This differs from the older
function-end walker proposal: the extent is already correct.

Proposed feature: expose proven code/table ranges and classify inline pointer
entries as typed relocations in structured diff output. Require COFF symbol,
relocation, dispatch, and bounded entry evidence; preserve comparison of the
entire recorded extent and every table target. Do not remove table bytes or
mask unknown storage to lower structural scores.

Evidence: guild-rebrew/.scratch/goal-tl-training/4c3a50-diff.json,
command-table-audit.log, command-table-differences.json (zero differing
table targets), and probe-command.json (eight code-byte differences in the
baseline). No upstream implementation change or verdict promotion.


## Strict mapped DIR32 proof alongside tolerant source agreement (2026-10-04)

Implemented in the comparison API (2026-10-11): `smart_reloc_compare(..., strict=True)` requires exact mapped DIR32/REL32 operands, rejects unbound/unsupported/out-of-extent claims through `invalid_relocs`, disables symbol-free masks, and retains explicit IAT policy. Compiler-local labels are supplied from their owning COFF section, so switch-table and branch targets can be proved without catalog sentinels. Existing callers retain their documented tolerant agreement; this API change does not silently promote their results to strict proofs. Native switch evidence: `guild-rebrew/.scratch/goal20/entity-class-extent/`.

Pain: the current catalog-limited DIR32 contract masks a mapped-symbol mismatch when the derived native address is absent from the catalog. This can give a RELOC result to a cross-imported body with the wrong table and array bound. Gold 0x004d0a30 compiled from the TL 768-record scan: fixed bytes and all six relocation spans aligned, but native Gold scans 32 records at 0x00930600, while the selected slot-table binding is 0x00770b80. Its two table operands implied different bases (0x00930600 and 0x008cf580) under the incorrect 768-record addend. Neither implied base was catalogued, so the wrong body passed.

Proposed feature: an explicit strict operand-proof mode, distinct from the current tolerant agreement contract, that requires every supplied mapped DIR32 identity to satisfy native_word == bound_va + COFF_addend, even when the competing native address is not catalogued. Report unbound references separately so a fully bound proof cannot silently claim them. Preserve explicit IAT policy and compiler-local jump-table resolution; compare complete code/table extents. Include a regression where the wrong actual address is deliberately absent from the catalog, a wrong array-end addend, and positive compiler-local/IAT controls. Do not silently change the documented tolerant contract without reviewing existing callers and fixtures.

Evidence: guild-rebrew/.scratch/goal-tl-callee-identities/{resolver-binding-conflicts-before,Gold-list-audit,Gold-list-applied}.json. The game repair uses its genuine target-specific C body (32 records, correct array), binds all six operands independently, and rejects every wrong-plus-four control with a correct-native-address sentinel. This is source/data proof and does not establish whole-file equality.

## Translation-unit consolidation (2026-10-06)

- [ ] **`source merge` should keep data pieces in source order.**
  Pain: the merge emits every storage piece before every function. A tentative
  definition ahead of its first use changes how the compiler treats the object
  in the functions that follow, and `#pragma optimize` / `#pragma intrinsic`
  lines that sat beside one function end up in the shared preamble, where they
  apply to every function. Feature: keep pragma lines attached to the piece
  they precede and leave data where its input put it. Evidence: guild
  `game/spiel.c` (gm_AllocGebaeude, gm_CalculateProductionValue, intrinsic
  placement).
- [ ] **Report codegen that depends on the translation unit.**
  Pain: a function that matches alone can stop matching once its callee is
  defined earlier in the same file (VC6 uses the callee; the reference does
  not). The merge reports every function as fine until `test` runs per
  function. Feature: after a merge, re-test each moved function and list the
  ones that changed status. Evidence: guild `gm_Open` (calling
  `gm_InitObjektHersteller` through a pointer restores the bytes).
- [ ] **`build order-sources --exclude` matches a basename.**
  Pain: `--exclude gzio.c` meant the zlib reference file and also dropped a
  game file named `gzio.c` in another directory. Feature: match the path.
- **Historical migration issue:** `migrate-markers` refused a file for a comment that looked like a marker.
  Pain: `/* DATA: SERVER 0x1002944c..0x100294a0` inside a block comment counts
  as a marker line, so the file is skipped as `unrecorded-markers` with no line
  number. Feature: name the line, and ignore marker text inside comments.
- [ ] **Generated CMake should depend on the real store path.**
  Pain: `CMAKE_CONFIGURE_DEPENDS` named `src/rebrew-functions.toml` after the
  store moved to the project root, so a row change did not re-run the source
  selection. Feature: emit the path from the loaded config.
- [ ] **`/OPT:REF` reorders COMDATs, `/OPT:NOREF` keeps dead library code.**
  Pain: a position-aligned raw link needs every game function kept and every
  unreferenced library function dropped. Feature: generate the `/INCLUDE`
  list for all game rows in VA order (guild `layout/server.dll/game-includes.rsp`).
- [ ] **Reclassify a reversed function as stock library code.**
  Pain: a decompiled copy of a stock source (guild `gz_stream.c`, zlib 1.1.3
  `gzio.c` with game names) turned out to compile byte for byte from the stock
  file, but `library bind-source` refuses its FUNCTION rows ("No library
  declaration"), so renaming the symbols (`_vfs_GetByte` to `_get_byte`) and
  setting `marker_type = "LIBRARY"` and the new `file` took a script over
  `rebrew.metadata.functions.record_function_rows`. Feature: `library bind-source
  --adopt` (or `library adopt <va> <source> --symbol`) that converts a FUNCTION
  row in place, for every module that shares the file. Evidence: guild
  round 18, `.scratch/r18/rebind_zlib.py`.
- [ ] **Count the relocation records discarded code contributes.**
  Pain: LINK reserves `.reloc` space for every input DIR32 record, discarded
  COMDATs included, so closing the reservation means counting DIR32 per object
  and per discarded COMDAT from the `/VERBOSE` log; no command does it.
  Feature: `rebrew binary relocs --reservation` reporting kept, discarded and
  import-thunk records per input against the reference's `12 * N`. Evidence:
  guild `.scratch/measure/dir32_count.py`, `discarded_dir32.py`.
  Current evidence (2026-10-11): guild-rebrew/.scratch/goal21/server-header-fix/
  current-input-census.json counts 5,506 actual records against 5,535 required
  by the reference. All 3,499 runtime sites/types match. Census archive hashes match the pinned
  Docker libraries. Report this as discarded-input debt, not missing runtime fixups.

## Assembly provenance for definitions without a target VA (2026-10-09)

Pain: correcting W020 to use each definition's own target metadata exposes
assembly in unannotated helpers and discarded shared-TU functions. A helper
has no standalone target address at which to store a BLOCKER. A blocker on a
different function previously hid it, which also hid genuinely undocumented
assembly elsewhere in that file. A containing source file alone does not
establish that the definition contributes bytes to the selected target.

Implemented: `rebrew source document-assembly` manages provenance identified by
file and C symbol, separate from target-VA identity and byte-verification
rows. It records the target and current definition hash without fabricating
a VA or STATUS. W020 reports the affected C symbol and accepts only current
evidence for that file, symbol and target; W031 reports invalid/stale records.
Compiler/map reachability remains future work: a review record does not prove
that the helper participates in a target, and file membership or an unrelated
blocker never establishes that fact.

Evidence: guild-rebrew/.scratch/goal20/asm-context-audit.json and
names-integration-lint-{server,goldtl,gold}-scoped.json. SERVER findings are
vfs_AddFile and vfs_fwrite; neither has an identity row or appears in the
existing raw server map. GOLDTL also has fill helpers without standalone
identities. Existing block-fill evidence lives in guild-rebrew
`docs/msvc6-allocator.md` (Finding 19); source comments and historical matches
are evidence to review,
not fresh verification or permission to suppress a whole file.

## Explicit binding of unbound function references (2026-10-10)

Pain: TL 0x406510's restored animation builder has an unrelated health-command
name, while its callers use unbound `fcn_00406510`. Renaming either spelling to
the other's existing name rightly refuses the duplicate; neither rename order
can connect them. An ordinary rename must continue protecting independent
definitions, including the server's real health handler.

Implemented: `source rename PLACEHOLDER MODULE.0xVA` explicitly binds source
references to a unique existing external function. It does not change the
destination definition, managed identity or verification. Definitions, bound
identities, variables, statics, types, macros and ambiguous destinations refuse
before writes. Existing syntax-aware plans, dry runs and rollback apply.
Evidence: guild-rebrew/.scratch/goal20/animation-{rename,reference}-preview.json
and upstream `TestFunctionReferenceBinding`.

## Alignment padding biases cross-target signature scores (2026-10-10)

Pain: GOLD 0x405970 is the same 75-byte animation builder as TL 0x406510,
except for the allocator call and callback pointer relocations. Discovery gives
GOLD an 80-byte span containing five trailing NOPs, while the verified TL donor
owns 75 bytes. The default shared-import preview rejects it: full-span score
94.393546, actual-body score 100. Lowering the threshold hides the extent issue.

Implemented: the shared cross-import/BinSync signature helper uses the existing
bounded extent walker on the supplied bytes. Only a real return covering observed
forward targets followed entirely by NOP/int3 padding shortens the signature.
Reachable NOPs, multiple-return blocks, tail calls and unresolved extents keep
their bodies; int3 is no longer classified as a real return. The original
inventory span still reaches full-body compile verification and its existing
verified size retry. Default score/gap gates are unchanged.
Evidence: guild-rebrew/.scratch/goal20/animation-builder-original-evidence.json,
`animation_builder_evidence.py`, and `animation-gold-import-preview.json`.
Callback import preview at GOLD 0x405870 / TL 0x406410 independently passes
the default structural gate (98.087576); no GOLD row or verdict was written at
that checkpoint. Regression coverage: `TestPaddedSignatures` and
`TestMergedInventoryEntry.test_padded_signature_passes_default_gate_then_verifies_the_body`.

## Select an attested cross-target donor explicitly (2026-10-10)

Pain: after the extent repair, GOLD's builder 0x405970 and caller 0x40c870
both score 100 against their TL counterparts (0x406510 / 0x40d790), but the
automatic importer correctly refuses: unrelated histogram siblings score
96.325483 / 96.275310, inside the default five-point gap. Original instruction
and compiled-body evidence establish the intended pairs; lowering the global
gap would also admit genuinely ambiguous automatic matches.

Resolution: the CLI already supports `--source-va`, but its CLI reference omitted
the option. Document and use that selector with `--va` for a reviewed pair;
the donor's EXACT/RELOC requirement, score/gap gates and complete byte verification
still apply to the selected pool. Automatic selection keeps its runner-up gap.
Reuse the existing shared import path and locked writers rather than hand-editing
rows or copying C. No new option or matching algorithm is needed.
Evidence: guild-rebrew/.scratch/goal20/padded-signature-evidence.json and
`padded-{builder,caller}-gold-preview.json`; no imports were applied.

## Preserve requested identity in single-function diagnostics (2026-10-10)

Pain: `diagnose probe 0x499a50 --target Europa1400Gold_TL.exe` resolves the shared
alchemistry source, then silently measures its first function, TL47ddf0,
_ahm_ResetEntityState, yielding66/66 instead of checking the requested wrong-body
identity. Shared cli.select_annotation discards the positional VA. Explicit
`--va` absent from the file also pairs a new reference with the first symbol/size.
The same helper feeds diagnose gap and match qualifiers, which can edit C.

Resolution: select the active target's annotation at either positional VA or
`--va`; missing entries error before measurement/editing. Preserve direct-file
and decorated-symbol selection without a VA. Fix the shared helper, with inline
and managed/overlapping-target regressions and an actual probe CLI flow check;
no caller-specific workaround or new option. Evidence:
guild-rebrew/.scratch/goal20/ahm-chain-current-probe.json and
probe-selection-regressions-before.log. Separately, TL499a50 itself is falsely
bound to the chain processor; its native four-argument125-byte body is unlike
the true130-byte dispatcher at TL4c4d30/GOLD4c43c0/SERVER1000ca00. That source
identity cleanup must follow trustworthy diagnostics and native evidence.

### 2026-10-11: symbol rename leaves linker response references stale

Pain: renaming shared lb_SearchRecordTable to inferred plt_FindPlantInfo updates
four C sources and all three identity rows, but not the tracked
layout/server.dll/game-includes.rsp /INCLUDE:_lb_SearchRecordTable anchor.
The next raw link fails LNK2001/LNK1120 although all98 compiled function
measurements and whole-section relocation locations remain unchanged.

Resolution: include target-scoped linker response references in the existing
rename plan, preview and rollback path. Preserve native decoration, independent
target twins, paths and public export names. Explicit reference binding to an
existing identity must also repair a leftover linker anchor. No game alias,
manual managed-store edit, new CLI option or weakened gate. Evidence:
guild-rebrew/.scratch/goal20/plant-server-gate.log (failed) and
plant-callers-byte-preservation.json. Implement upstream before completing
the plant checkpoint and rerunning its raw-link gate.

## Shared import identity and measurement repair (2026-10-11)

Pain: importing SERVER10016f80 onto GOLDTL503e80 verifies the shared iterator
at341 bytes but leaves the previous gm_AddObjekt name beside its new
_gm_FindNextFilteredEntity symbol. The next GOLD501030 import inherits that
wrong name. Both341-byte records retain reference_size352 and the padded
reference hash from the rejected first comparison. The source flag helper
also selects another function's /DREBREW_ALLOW_NAKED flag from the same file.

Repair the shared import paths: choose flags by source module and VA, replace
the identity name after verification, and retain the successful retry's
comparison inputs. Keep marker migration's existing-name protection and
failed-retry evidence unchanged. No game source workaround or relaxed match
threshold. Evidence: guild-rebrew/.scratch/goal20/stat-iterator-{tl,gold}-import.json,
stat-shared-iterator-audit.json and stat-import-regressions-before-corrected.log.

Further replay checks reproduce a stale destination override surviving an
inherited flag selection, and a failed managed move between definitions in
one file overwriting the old verdict. Persist flags only after an accepted
measurement and recognize the managed destination symbol when previewing
or rejecting a move. This removes provisional store writes and their
rollback code. Evidence: shared-import-fields-reproduction.json and
stat-import-additional-before.log in the same guild-rebrew scratch directory.

## Shared-import source retirement must honor remaining owners (2026-10-11)

Pain: the numeric slot helper guild-rebrew/src/GOLDTL.fcn_0050dac0.c owns both
GOLDTL50dac0 and GOLD50a640. `import_shared_function(..., dst_file=...)` unlinks
the entire old file after moving one identity, orphaning the other target.
It would also delete other functions and globals in a larger source file.
Preserve files with remaining managed or inline function/data identities, other
function definitions or storage. Remove only the superseded inline claim,
preserving other claims and line numbers. Retire a single-body stub when its
last owner moves. Reuse the annotation lexer and C storage-role inventory;
do not work around this with duplicated game code or manual store edits.

The cleanup also must use migration's existing file-borne comment policy:
SOURCE stays only when naked, while STRUCT/CALLERS stay in the source. A
follow-up regression catches ordinary SOURCE metadata incorrectly surviving
the retired claim; share the policy instead of cloning its rules.

## Preserve the original include search for a source in its workdir (2026-10-11)

Pain: a guild-rebrew helper call-order probe wrote its C candidate directly
in compile_to_obj's workdir. MSVC failed to find a valid parent-relative header:
the source runs at /work, but the original source directory was omitted when
it equaled the host workdir. Always retain an authorized original-path include
search in this case; the /work alias has different ancestors. Evidence:
guild-rebrew/.scratch/goal20/stat-helper-order-probe-variants.log and
compiler-source-in-workdir-before-corrected.log. The MSVC regression fails first;
the GCC case is a passing control. No game header or include-path workaround.

## Find definitions after an assembly prelude (2026-10-11)

Pain: the guild-rebrew statistic formatter preservation check omitted every
function after server.c's assembly fill. The shared definition finder stripped
calling conventions but fed inline assembly to the C grammar, which swallowed
later functions into the earlier body. Use the existing same-length MSVC syntax
mask before walking definitions. LF/CRLF fill regressions fail first; multiline
attributes also demonstrate shifted following line numbers. This fixes every
caller, including retirement, without a game-side parser workaround. Evidence:
guild-rebrew/.scratch/goal20/function-discovery-after-asm-before.log.

## Reject unsupported provenance at the common stamp (2026-10-11)

Pain: a guild-rebrew formatter identity note passed an unsupported tool tag
to update_field. The public field writer accepted it although the batch writer
refused the same input, and all-target lint then reported W031 against the
managed store. Validate against the existing provenance vocabulary in the
shared stamper, before changing an open entry. Five failing regressions cover
fresh and existing stores through single and grouped writes, plus the open
entry itself; no new tag or lint exception is needed. Evidence:
guild-rebrew/.scratch/goal20/provenance-field-writer-before.log.

## Validate recorded native data spellings (2026-10-11)

Pain: the shared name-to-VA catalog ignored data link_symbol although the
locked writer and ownership tools preserve it. A scalar year field shares
an address with a packed calendar view in the client; recording its verified
COFF spelling could not validate the shared formatter without replacing the
analysis label or inventing another allocation. Include the exact native
spelling in the common marker-scoped catalog alongside the label. Four
regressions fail first and cover test/verify catalog construction, another
target's conflicting spelling, compiler-literal spellings, symbol resolution,
and rejecting a wrong known target. Existing unknown-address policy remains.
Evidence: guild-rebrew/.scratch/goal20/native-data-catalog-final-before.log.

## Retire a fully superseded multi-body source unit (2026-10-11)

Pain: the shared importer deliberately retires only single-body sources. A
two-body office-query unit remains after all three target claims move to the
verified shared server.c definitions. Its conservative guard correctly avoids
deleting unannotated helpers, but completing this source consolidation requires
an explicit operator audit: every former claim, every definition, data and source
provenance ownership, remaining callers, and all native bytes/operands of both
old bodies and their shared replacements. An unowned leftover can also become
an unintended input to the unannotated-source build fallback.

Proposed feature: a previewable retirement operation accepting explicit complete
replacement evidence for every definition. Reject helpers, storage, remaining
claims/references, stale measurements or incomplete mappings. Keep the current
automatic single-body guard; do not generalize its definition-count condition.
Evidence: guild-rebrew/.scratch/goal20/retire_office_query_duplicates.py and
office-query-duplicate-retirement/receipt.json. This is a missing workflow
feature, not a reason to relax the existing import safety check.

## Nested compiler batches with single-file input parity (2026-10-11)

Nested sources currently fall back to individual compiles. VC6 emits an
861-byte `gm_Open` when invoked with `spiel.c`, but 859 bytes with
`Develop/DieGildeAddOn/game/spiel.c`, even with identical preprocessed C.
Adding the missing include paths or a basename `#line` does not restore parity.
Caching the nested batch object under the single-file key poisoned verification.

Proposed feature: batch nested units only when compiler-visible basenames,
include order and header resolution equal the single-file path, for example by
grouping sources by their original directory. Prove complete body and operand
parity before sharing object-cache keys; preserve the individual fallback.
Evidence: guild-rebrew/.scratch/goal20/pool-first-next-gm-open-cache/receipt.json,
pool-first-next-gm-open-batch/receipt.json and its empty preprocessed.diff.

## Distinguish library template hits from operand-supported identities (2026-10-11)

Pain: GOLD's 12-byte seed setter at 0x5de77a matches LIBCMT's
`___set_app_type` template. Stock LIBC reports both that template and `_srand`.
The setter writes the same native word at 0x62e108 that the independently
matched LIBC `_rand` reads; this supports the random binding, while a unique
template hit in the configured archive alone does not prove its identity.

Proposed feature: expose template-only scope and unresolved operand ownership
in library match results, and optionally compare typed data operands against
independently established native allocations and companion archive members.
Keep ambiguous candidates visible and require raw-link evidence before claiming
a configured storage provider. Do not infer a complete CRT selection from one
function or replace stock runtime bodies to satisfy a template.
Evidence: guild-rebrew/.scratch/goal20/random-unit-probe/GOLD-srand-provider.json,
GOLD-srand-libc-provider.json and runtime-providers.json. GOLD's `_rand` origin
was already recorded in guild-rebrew/.scratch/goal-crt-retirement/.

## Acknowledge the selected shared definition without renaming independent twins (2026-10-11)

Pain: GOLDTL40ce80/GOLD40bf60 share a sound wrapper falsely named
cm_ChkSetGebBesitzer; SERVER1000cfe0 independently defines the attested command
validator. Identity-selected CLI rename refuses the shared client rows without
--all-modules, whose preview also renames the unrelated SERVER definition,
its dispatch table and linker include. Neither preview is the intended repair.
The existing source-definition library entry point can preserve the independent
server twin while renaming both client rows. Expose acknowledgement limited to
rows bound to the selected definition, retaining --all-modules' current meaning
and the refusal of ambiguous references. Preview must name every included row
and excluded independent twin; test a shared two-client definition plus server
validator, attributed users and linker references.
Evidence: guild-rebrew .scratch/goal20/sound-wrapper-rename-preview.json,
sound-wrapper-rename-all-preview.json and sound-wrapper/rename-preview.json.

## Native source-unit evidence for organization (2026-10-11)

Pain: source graph --cu-map groups the TL inventory's6,335 functions into only
three broad clusters; that does not establish original unit ownership for3,871
loose root C files. A local read-only scan finds complete native source-path
strings and direct instruction operands referring to them:37 functions across
both clients, including TL420840 in Units/Msx/msx.c and GOLD438780 in
Units/d3/d3_d3d.c. Expose this evidence through a source-unit inventory command:
target, original path, string VA, function VA/extent, instruction VA, managed
source and all shared bindings. Keep direct evidence separate from inferred
caller/global clusters, refuse conflicts, and do not move or merge implicitly.
Use verified body extents so a merged discovery range cannot attribute the next
function's path. Evidence: guild-rebrew/.scratch/goal20/native-unit-map/
{direct-path-evidence,root-candidates}.json and source-cu-map.json.

## Configured target defines in CMake (2026-10-11)

Resolved: build cmake-flags now emits selected target defines as source
COMPILE_DEFINITIONS and reports them in JSON. Three regressions and native
CMake property checks pass; full11,582 passed/51 skipped.

Pain: compile_to_obj applies targets.<name>.defines, but build cmake-flags
emits only metadata code-generation flags and drops configured target defines.
A shared implementation can thus pass test/verify under its server/client
branch while the configured CMake link compiles a different branch. The
recursive object-list repair requires a genuine SERVER-only empty cleanup
versus the existing54-byte client cleanup; inventing compiler-sensitive game
workarounds would preserve the wrong program. Fix: emit target defines as
CMake COMPILE_DEFINITIONS for each annotated or explicitly listed source,
separately from metadata-only reconstruction guards. Verify selected-target
isolation and CMake's preservation of quoted values, backslashes and literal
semicolons. Evidence: guild-rebrew .scratch/goal20/recursive-object-list-{asm,
server-asm,gold-asm,diff}.json and tests/test_cmake_flags.py target-defines cases.


### Known-global conflicts in normalized cross-imports

A normalized DIR32 comparison deliberately permits a known symbol to resolve to an
uncatalogued native address. This hid a real existing source pairing error: imported
GOLD423b30 uses music-path buffer14611a0, but the existing g_14cc360 row names
GOLDf8aae0 from an unrelated copier. The import reported RELOC; a strict native
operand audit exposed the conflict. TL420760 belongs with GOLD4243d0, not GOLD478860.
Offer a known-binding check for cross-import/test/verify that rejects disagreements
for resolved names while permitting genuinely unresolved operands, and report the
conflicting source/data identities so the canonical declarations can be repaired.
This is hardening beyond the documented generous masking, not a change to its current
agreement-only contract. Evidence: guild-rebrew/.scratch/goal20/msx-start-volume/
start-GOLD-operand-audit.json and src/GOLD.fcn_00478860.c before the split.


## Managed type identities and compiler/native extent evidence (2026-10-11)

Pain: the character scene-node and dummy views live in C, but there is no local
managed type identity linking their per-target compiler sizes and native evidence
to the declaration. BinSync struct artifacts are synchronization interchange,
not a target-scoped source binding. `types check` merges declarations by name
and scans unpreprocessed source; it cannot establish complete heap allocation
extents. W007 was retired because a file-level SIZE comment validates nothing.
Requested repair: a supported locked type metadata writer/CLI with durable
identity, target, C definition, partial/complete extent, compiler layout evidence
and source/context fingerprints; stale claims must be surfaced, not silently
trusted. Native construction/allocation evidence must remain separate from the
size of an accessed C view. Human requests both metadata checks and full native
character layout recovery. Source: guild-rebrew/src/Develop/DieGildeAddOn/game/character.c;
prior proofs in .scratch/goal20/character-shared-pairs/; current work in
.scratch/goal20/type-identity-layouts/. Preserve the existing idea notes.

Implemented locally as main980a49b6: managed rebrew-types.toml, compiler-gated types bind, stale binding checks and conditional-layout parsing guard. Guild D3 native byte extents and target bindings are closed in .scratch/goal20/type-identity-layouts/scope-final.json. Unknown field semantics remain byte regions; no BinSync publication or client relink claimed.

### Rename must preserve source-only assembly provenance (2026-10-11)

Pain: source rename rewrites a reviewed definition and its callers, but leaves rebrew-source.toml under the old definition name with stale hashes in callers whose fill macros did not change. Guild allocator rename m_AllocTracked -> m_alloc affects three target identities and current m_PoolAlloc provenance. Proposed fix: move definition/file identities and refresh only provenance that was current before the mechanical rename; preserve stale evidence, target separation and locked/atomic writes. Evidence: guild-rebrew/.scratch/goal21/allocator-name/preview.json and rebrew rename_ops.apply_rename_plan.


## Resolve ambiguous stock-library wrappers through native callees

Pain: full relocation-masked matching leaves fread/fwrite wrappers ambiguous. A legacy TL header called 0x64ed28 fread; its native callee at0x64ed57 uniquely matches __fwrite_lk. Naming it correctly currently needs an ignored project experiment using archive/COFF APIs, following the same pattern as the earlier sprintf/swprintf proof.
Proposal: extend library match with conservative candidate resolution from native relocation edges. Retain ambiguity for aliases, cycles, out-of-image targets, unresolved data or non-unique callees; return the evidence behind a unique name and keep origin separate from actual linked provider. No automatic store writes or archive edits.
Evidence: guild-rebrew/.scratch/goal21/shared-vfs-freedirs/fwrite-wrapper-proof.json (47 bytes, three rejected shifted bindings, uniquely matched downstream body); fwrite-stock.json contains both original candidates. Public parse_archive, COFF relocation APIs and lib_match already provide the mechanics. Add synthetic wrapper/alias/cycle/unsupported-relocation regressions before implementation.

## Staged matching candidates retain source-relative headers (2026-10-14)

Resolved: climb preview at TL4033e0 failed to compile after character.c moved
to its canonical unit because staging lost local ch_motion.h and parent-relative
Units/d3 headers. Qualifier candidates used the same staging pattern. Both
now pass the original parent through compile_and_compare extra_include_dirs,
reusing the object compiler mounts and include-aware cache key. Evidence:
guild-rebrew/.scratch/goal22/tooling/climb-{before,after}.json; four failing-before
regressions cover both climb objectives, qualifier candidates and API forwarding.

### Member-level matching for dispatch-backed math intrinsics

Pain: TL64d4fa's __CIfmod entry appears as40 native bytes but COFF splits it
into a10-byte thunk plus30-byte local fFMOD implementation. The thunk has only
two fixed bytes, so the existing half-fixed-byte guard correctly rejects it.
library match returns a miss although all50 bytes of stock87fmod.obj's
_fmod/__CIfmod/fFMOD text, all six operands and rejecting controls agree.
Proposed feature: report whole-member text/data graph candidates, including
local-label implementation blocks and dispatch-table references; retain the
current tiny-wrapper guard and separate raw-link provider evidence.
Evidence: guild-rebrew .scratch/goal22/reconstruction/solar-stock-fmod-text-proof.json
and solar-stock-fmod-member-proof.json. Full80-byte dispatch data,16 pointers,
458-byte support text and44-byte support data now match with rejecting controls;
raw client link-map provider evidence remains pending.


Additional initialization-component case (2026-10-14): the standalone
__cinit45-byte entry has only17 fixed bytes after seven operands, so the
half-fixed-byte guard correctly misses it even with --resolve-callees.
Its two direct calls reach private STATIC __initterm26 in the same crt0dat.obj;
that helper is not an archive external and must not become a game-callable
extern. Both clients match the complete71-byte text component, all seven
operands and six rejecting symbol controls each. This supports component
matching with private callee edges while retaining the wrapper guard.
Evidence: guild-rebrew/.scratch/goal22/reconstruction/crt-init-stock-native-proof.json.
Actual selected client archive/link-map evidence remains unverified; compatible
stock bytes do not choose between CRT archive variants.


### Audit stale source names against managed function identities

Pain: restored legacy C can keep an inline identity and old function name while
its managed row names a canonical shared definition. Batch verification chooses
the legacy body (and sometimes a separate target copy) and lint reports clean,
so the canonical source reconstruction recorded in metadata is not exercised.

Proposed: expose this drift in the existing lint/catalog report, distinguishing
managed definition identity from the effective compiled source symbol. Account
for intentional target macros, aliases and library providers before warning;
show the conflicting file/symbol and the existing rename/rehome repair command.
Do not silently rewrite identity, promote a status or accept only masked bytes.

Evidence: guild-rebrew .scratch/goal23/pool-unification/reset-source-preview.json,
full-corpus-final.json in goal22/spiel-unification (TL4737c0/Gold476c60), and
upstream stale-row rename regression tests. Managed ResetDisplayCounters and
CountDisplayCounters pointed at C still defining their old fcn names; separate
Gold bodies masked the unexercised shared implementation.

## Ranked unassigned .text ranges with status reconciliation

The TL status report leaves 97,581 bytes in `no function`, but no CLI reports
the corresponding ranked ranges. `binary extract list` lists known functions
without source; `binary functions` reruns discovery and does not reconcile its
candidates against the status gap complement. The coverage grid also absorbs
heuristic tails/tables, so its cells are not an exact substitute for status spans.

Expose a read-only JSON gap report using the same span selection, clipping and
edge-fill rules as status. Return start/end, measured byte count, neighboring
identities and classification evidence; make counts reconcile with padding and
`no function`. Keep inferred function/table/thunk classifications explicit and
require reviewed evidence before inventory or extent changes.

Evidence: guild-rebrew TL contains 420 nonempty unassigned ranges totaling
97,581 bytes. The largest starts at 0x00571870 (3,815 bytes), with a 0x724-byte
stack allocation and ordinary direct calls; 0x00660ace starts a mixed range
with three six-byte indirect jump stubs. Replay `rebrew status --target
Europa1400Gold_TL.exe --json` and `rebrew binary asm show 0x571870 --size 96
--target Europa1400Gold_TL.exe --json`. Project-only composition and exact
reconciliation receipt: `.scratch/goal23/pool-unification/inspect-text-gaps.py`
and `text-gaps.json`; no new project inventory/parser or status edits.

Follow-up: provide an evidence-backed, atomic edit of selected inventory extents
without replacing the entire discovery catalog. `binary functions --output`
regenerates all rows; `source register` owns managed source sizes, not the
inventory. A stale discovery extent can thus block CU recommendations
even when the source's complete native size is already correct.

Guild TL0x4186c0 is a five-byte external tail jump followed by eleven NOPs;
its old47-byte inventory span included the following function. TL0x571720
ends with a return at0x57186e and one NOP before the production callback;
its verified335-byte body was recorded as4160 bytes. Curated repairs using
the existing atomic emitter preserve all6337 identities and unblock
`rebrew recommend --target Europa1400Gold_TL.exe --json`. Require reviewed
complete-body/next-entry evidence, preserve names and unrelated rows, and
report the changed bytes separately from source verification. Do not truncate
at an early return or blindly replace a curated inventory with a new scan.
Receipts: guild-rebrew `.scratch/goal37/inventory-*-repair.json`, native assembly
and `tl-discovered.json`; the full new scan has7503 rows and was not installed.

## Structured decompiler failures for native callback seeds

After repairing Rizin project persistence, the native TL production callback
0x00571870 still produces no pseudo-C: stderr reports `Ghidra Decompiler Error:
Symbol var_1h extends beyond the end of the address space`. The current function
variable inventory has no var_1h, so its origin is unresolved; do not delete
project types or invent a seed to hide it. Rizin successfully reloads a
32,878,102-byte database and the correct binary before this separate plugin
failure.

Expose a structured backend failure trace (backend, stage, command result and
diagnostic) alongside seed availability, and make optional fallback attempts
reviewable. Preserve accepted external type provenance and ordinary byte
verification; failed/error text must never become a C body. This is a diagnostic
capability gap, not evidence that this external plugin failure is repaired.

Project receipts: `.scratch/goal23/production-callback/rizin-live-project.json`,
`rizin-variables.json`, `rizin-decomp-without-var1.log` and the complete native
callback/switch-table inspection. Both blind variable-removal probes failed;
no game source, accepted types or inventory was changed by them.

## Separate full decompiler bodies from the GA seed character budget

**Implemented:** `rebrew skeleton --decomp-body` validates the complete definition outside the GA seed budget and reports why a body could not be embedded.

Kuna 1.160 successfully decompiles TL he_RunProduktion at 0x00571870 in
default, reliable and aggressive modes (21,684/21,685/22,166 characters).
Each output parses without recovery as one C function. Nevertheless,
`skeleton --decomp --decomp-body --decompiler kuna --dry-run` rejects it
because `valid_c_source` shares the 8,000-character GA seed budget; its
warning instead mentions function identity, directives or assembly.

Give complete decompiler skeleton bodies a separately defined size policy
and report the actual rejection reason. Keep the GA population budget and
structural C gate, identity checks, directive/assembly rejection and ordinary
compile/byte verification intact. This does not make pseudo-types or inferred
float/pointer casts trustworthy: source still needs native review and C89
reconstruction. User requested Kuna alongside other available backends.

Replay `rebrew skeleton 0x571870 --target Europa1400Gold_TL.exe --name
he_RunProduktion --decomp --decomp-body --decompiler kuna --dry-run --json`.
Receipts: guild-rebrew `.scratch/goal23/production-callback/kuna-review.json`,
`kuna-{reliable,aggressive}-seed.c` and `kuna-skeleton-preview.json`.

## Audit C return contracts even when object bytes match

Implemented: `types contracts` audits target-scoped source/include contexts,
including return/value, ABI, unmarked globals and context-specific typedefs.
`types reconcile --dry-run` previews one reviewed canonical-header signature,
caller argument conversions and all affected targets while preserving parameter
names, bodies and metadata verdicts. Unsupported/uncertain cases require explicit
source repair. The motivating project evidence follows.

The production callback at TL0x00571870 consumes EAX from packet wrappers
0x004c51f0 and0x004c5250, storing their returned queue ID in its state.
Existing shared C defines those wrappers as void and declares their queue
callee0x004c4330 as void, although the actual queue definition returns int.
MSVC preserves EAX across the wrapper epilogue, so their complete bodies can
byte-match while the C return contract is wrong. Existing caller0x00573a80
already declares the wrapper int and stores its result.

Add a target-scoped audit comparing definition-owned prototypes with referring
declarations, distinguishing opaque pointee views from return/value-width
contradictions. Report concrete declaration/definition sites and caller return
uses; byte-match status must not imply that the C contract is coherent. Do not
automatically infer original parameter types from narrowed packet field stores.
Existing source graph and types commands do not expose this contract audit.

Evidence: guild-rebrew `.scratch/goal24/production/callee-interface.json`,
`src/GOLDTL.fcn_004c4330.c`, `src/GOLDTL.fcn_004c51f0.c`,
`src/GOLDTL.fcn_004c5250.c`, and native callback instructions
0x005725c7..0x005725cf. Project repair must validate complete helper bodies,
existing callers and typed operands independently of the byte-match totals.

Repair follow-up: allow a reviewed signature to move into an existing subsystem
header, remove conflicting per-file prototypes, add the selected header to its
users and preview caller argument conversions through the MSVC-aware AST.
`types apply` edits one definition parameter; `source rename` preserves caller
types. Neither performs this reconciliation. Preserve target-specific provider
bindings and compiler-sensitive declaration order, and list every affected
target/source context for verification. Guild renderer wrapper TL442be0 /
Gold447190 needed one byte return and one D3_OBJECT pointer contract across
31 contexts; replay `.scratch/goal39/canonical_calls.py` and inspect
`scope-audit-current.json`, `wrapper-native-proof.json` and six type receipts.


Global-declaration follow-up: report incompatible unmarked users separately
from the marked reference description. The current data scanner deliberately
prefers marked types, so `data list --conflicts` can report zero while one
extern object is declared as both `int` and `char*` in active translation units.
Preserve reference/stand-in and incomplete-array policies, but expose a
source-contract diagnostic with declaration sites and target participation;
zero inventory conflicts must not imply compatible C declarations.

Evidence: guild-rebrew main3122f9dd, `g_6b8014` at TL0x006b8014 /
Gold0x00fc2dec; `.scratch/goal43/camera-declarations.txt` contains41 source
files,34 integer and seven pointer declarations. The native setter at
TL0x00439c60 / Gold0x0043cbe0 stores an art-3 object pointer. Replay
`rebrew data list --conflicts --target Europa1400Gold_TL.exe --json`
and compare `src/GOLDTL.fcn_00439b30.c` with
`src/GOLDTL.fcn_00439c60.c`. Include raw-address users and affected pointer
parameter/transport fields in the reviewed repair closure; declaration repair
must not hide stale integer interfaces behind pointer-to-integer casts.

## Verify compiler literal values and distinguish reviewed library bindings

Implemented: `data audit-literals` compares complete operand-selected compiler
constants; `library review-native` establishes explicit binary-bound exact native
names after strict full-object/operand/literal proof. Provider attribution remains
separate. Unknown literal extents and unsupported objects/fixups fail explicitly.
The original project evidence and motivation follow.

With `check_known_bindings=true`, guild-rebrew's all-target corpus correctly
rejects named data operands that reference the wrong offsets. Anonymous compiler
literals remain UNRESOLVED, however: replacing a double literal 1.0 with2.0 can
retain the same function bytes after relocation masking while changing behavior.
The shared transfer template had incorrectly grouped Gold0x004b6b10,
0x004b6d30 and0x004b6ef0: their native coefficients are respectively
(1.0,0.01),(2.0,0.01),(2.0,1/120). Those are distinct native formulas, even
though relocation-masked bodies have the same shape. Function RELOC does not
verify the referred literal bytes.

Expose an opt-in literal-content audit using the compiled COFF/LIEF sections,
typed relocations and complete native pool bytes. Report the literal symbol,
object value, native VA/value and rejecting mismatched-value evidence. Preserve
multiple equal-value pools and separate value agreement from raw-link placement
and storage ownership. Do not silently turn arbitrary data into compiler literals.
Replay `rebrew test src/GOLDTL.fcn_004b6f00.c --target Europa1400Gold.exe --json`
in guild-rebrew; inspect UNRESOLVED __real@ bindings and the native pools at
0x005eb8a8(1.0),0x005eb928(2.0),0x005ece60(0.01),0x005edbc0(1/120).

The binding resolver intentionally excludes LIBRARY rows because unreviewed
FLIRT/Ghidra names have been swapped. Add explicit trust/evidence for reviewed
native library identities so known callee operands can be checked without
promoting attribution guesses to providers. Header-owned TL __ftol at0x0064d228
and strlen at0x00654120 currently remain unresolved in these comparisons;
source/runtime member byte evidence should establish the binding, while a raw
map still establishes the linked provider. Preserve uncertainty for unreviewed
library names. Evidence: guild-rebrew `.scratch/goal26/production/corpus.json`,
`transfer-{tl,gold}.json`, `strict-binding-4ec780.json` and repaired native
literal values. Project-specific operand validation belongs in ignored scratch;
reusable value/trust policy should live upstream.

## Reorder existing definitions with all-target constraints

Implemented preflight: `source organize review` reports all-target definition
orders and cycles with original provider/TU/storage context; it does not rewrite
one target's order into shared source. `source organize check` compares independent
complete PE raw builds, including initialized data and placement. Actual automatic
definition reordering and ownership/outlier inference remain distinct proposals.

Pain: function-order lint now locates metadata-only definitions accurately.
A project with shared server/client source can consequently reveal ordering
inversions that were hidden by absent ADDRESS anchors. `build order-sources`
orders translation units, not definitions within one unit, and a single-target
VA sort can violate another target's native order.

Proposed capability: preview a metadata-driven definition reorder, retaining
attached comments, address anchors, file-scope declarations and preprocessor
boundaries. Check all target orders, show cycles explicitly, and require an
evidenced source-unit split when no common order exists. Do not duplicate shared
bodies or suppress W030 to manufacture a clean lint result.

Replay: guild-rebrew `rebrew lint --all-targets --json` with address-only source
bindings. `.scratch/goal27/lint-order-fixed.json` exposes 62 W030 findings in 11
units; a read-only graph using `find_c_function_definitions` and `load_metadata`
finds conflicting target orders in command.c, alchemistry_logic.c,
friedhof_logic.c, spiel.c and loadsave.c. Those cycles need reviewed source
organization rather than an automatic one-target sort.

Follow-up: monotonic definition order also misses an isolated first definition
far outside its inferred native unit. In guild-rebrew, ahm_ResetEntityState
is first in alchemistry_logic.c at TL0x47ddf0 / Gold0x47e930, while the other
client alchemy functions form a much later run. W030 alone cannot identify
this kind of binding or placement uncertainty. Source ownership remains
unproven; a prefix and a sorted file are insufficient evidence.

Reuse the existing `cu_map` / `recommend` cluster evidence in an optional
all-target lint audit, showing target-specific outliers and the evidence behind
them. Respect COMDAT, explicit order policies and genuine cross-target unit
differences; do not automatically split a source or treat every gap as an error.
Replay `rebrew recommend --target Europa1400Gold_TL.exe --json` alongside
`rebrew lint --all-targets --json`; compare native source-unit evidence and the
single shared chain dispatcher at SERVER0x1000ca00 / TL0x4c4d30 / Gold0x4c43c0.

## Resolve blocker commands through managed names and symbols

Pain: `blocker set cm_ExecCommand ... --target Europa1400Gold_TL.exe` cannot
resolve the function although its managed row names `cm_ExecCommand` and
binds `_cm_ExecCommand` to `GOLDTL.cm_ExecCommand.c`. The command's existing
symbol route resolves file stems; bare managed names are not file stems.
The same problem occurs for `d3_LoadObjectAnim`. Address selection succeeds.

Proposed capability: resolve managed names and native symbols under the selected
target, retain shared-definition binding, and reject ambiguous names with the
candidate identities. Keep explicit VA/file selection available. Evidence:
guild `.scratch/goal27/blocker-command.json` and `blocker-animation.json` now
contain the successful address-selected writes; the failed name-selected commands
returned code 2 with "Cannot resolve function" before those writes.

## Select eligible targets for a source-file comparison

**Implemented:** Use `--source-targets` with the source file for `rebrew test` or `rebrew verify` to limit the run to targets with bindings.

Pain: `test FILE --all-targets` tests every client definition in a shared client
unit but also reports a symbol-resolution error for server.dll, which has no
binding in that file. This makes the combined exit code unsuitable for checking
that file's actual target contexts.

Proposed capability: an explicit option to select only targets bound to the
requested source file, with skipped target reasons in JSON. Preserve the strict
meaning of an explicit target selection. Replay in guild-rebrew:
`rebrew test src/Develop/Units/Msx/msx.c --all-targets --json`. Both clients have
eleven RELOC results, while server.dll returns code 2 because it has no identity.
Receipts: `.scratch/goal27/order-msx-test.json`; the same occurs for character.c
and server_stats.c. `verify FILE --all-targets` has the same eligibility problem:
an absent server binding correctly rejects the empty scope. Add explicit eligible
target selection to both commands; preserve their ordinary empty-scope rejection.

## Validate translation-unit effects before splitting native source

Pain: a definition-only split can preserve all object matches while breaking the
raw image. Extracting guild cm_ExProdObjekt from attested command.c preserves its
993-byte server RELOC body, but moves literals and changes link layout: .text grows
16 bytes, 30,085 raw file bytes differ, and 32 data rows drift. Restoring the same
body to its original translation-unit position restores all 286,720 file bytes
and 652 data comparisons. Source-order cycles are not evidence for a separate TU.

Proposed capability: a rearrangement preview that keeps original TU composition
explicit, checks all target orders and raw-link consequences, and distinguishes
definition fragments from their compilation provider. Do not invent padding or
data owners to recover the link. Evidence: guild .scratch/goal28/server.dll,
gate-current.log, restore-command.json and gate-restored.log; existing all-target
definition-order proposal above supplies the conflicting-order examples.

## Use native operand evidence to scope a symbol rename

Pain: distinct functions share one placeholder name in the same target. Target
membership alone cannot attribute references. TL4dfba0 calls TL4937d0, but the
placeholder fcn_005049c0 also names TL5079f0/Gold5049c0. Gold5a5ec0's self pointer
and Gold5a60b0's callback instead collide with the independent Gold5af2f0 wrapper.
Rename correctly refuses these ambiguous files and existing destination names.

Proposed capability: an explicit, address-evidenced reference selection, including
function-pointer operands, within a rename transaction. Reject a contradictory
native target and preserve independent definitions. Existing CLI composition
works by assigning a temporary caller placeholder, renaming the selected body,
then binding that placeholder to MODULE.0xVA; avoid exposing intermediate names.
Evidence: guild .scratch/goal28/rename-*-preview.json, rename-*-isolated-preview.json
and bind-*-preview.json. Both inferred final names preserve independent twins.

## Symbolize evidenced views before a raw client link exists

Pain: source symbolize requires a raw link map. It cannot help repair a client
whose incorrect raw addresses currently prevent that link. Two shared guild
providers use TL addresses even for Gold; canonical declarations and native
operand/data evidence already identify the correct views in both images.

Proposed capability: a bounded preview mode using reviewed native operand and
managed data-view evidence, without inferring a storage owner or linked provider.
Keep unresolved aliases explicit and require complete-body checks afterward.
Replay: source symbolize src/GOLDTL.fcn_40ec60.c --target Europa1400Gold.exe
--dry-run --json returns no raw_link. The manual canonical VECTOR3/net-header
repairs validate all eight Gold data operands; receipts are guild
.scratch/goal28/symbolize-*-preview.json and *-gold-test.json.

## Expose per-library comparison outcomes in batch JSON

Pain: Guild's all-target batch reports fourteen of fifteen compiled Gold library
functions passing, but its `libraries` entries contain provider/file/symbol facts
without comparison status, byte delta, bindings or error details. Library results
are correctly separated from game progress, but finding the failed comparison
requires another managed-store query. The current failure is Gold5e3a71,
SIZE_MISMATCH; it is not a game compile error.

Proposed capability: separate address-keyed library comparison rows with the same
measurement diagnostics as game rows, retaining the distinction between origin,
compiled provider and raw-link provider evidence. Preserve summary reconciliation
and avoid treating unresolved archive providers as tested or passed.
Replay: `rebrew test --all --all-targets --jobs 4 --json` in guild-rebrew;
receipt `.scratch/goal29/corpus-current.json`, Gold's `summary`/`libraries` fields.

## Preview atomic multi-field declaration-view edits from the CLI

**Implemented:** `rebrew data set` accepts multiple non-verdict field options in one atomic patch. Use `--dry-run` to preview it and `--expected-digest` to guard the apply.

When reported, reconciling seven Guild lighting declaration views needed kind, section,
access size, alias role and evidence notes together. `data set` rejected multiple setter kinds in one call, so the CLI could not preview that atomic change.
The public `metadata.data.set_data_fields_batch` already performs the validated,
locked composition; Guild uses it instead of a separate metadata writer.

Proposed capability: a bounded batch input for non-verdict data fields, with
dry-run and atomic validation of the entire patch. Keep status/verification
exclusive to the verifier; never infer allocation ownership from declarations.
Replay: `data set --storage-kind 0x6b86d4=alias --size 0x6b86d4=4 --dry-run --json`
previously rejected multiple setters. Guild receipts:
`.scratch/goal31/lighting-data-tl-views-preview.json` and
`lighting-data-view-updates.json`.

## Compare modeled call inputs in semantic checks

Pain: Guild TL 0x00412d30 returns a simple success value but builds two 88-byte
object-animation records and passes twelve bytes of options by value. A proof
that stubs the callee and compares only EAX plus watched globals can miss wrong
position inputs. The documented current prover scope does not compare call
arguments or the pointed-to records, so it cannot validate this reconstruction.

Proposed capability: optional, explicit call contracts that compare call count,
order, typed scalar/by-value arguments and bounded pointed-to memory snapshots.
Keep unknown callees and unspecified effects explicit. Compare shared symbolic
inputs where possible; concrete fixtures remain bounded evidence and must not
earn exhaustive or byte-match claims. Include wrong-argument rejecting controls.

Evidence: Guild `.scratch/goal32/compare-transition-traces.py` uses the existing
COFF/relocation APIs and angr for this one native function. Its 96 concrete
cases compare complete call inputs, records, returns and three globals; a wrong
position control rejects. Replay with the Guild pinned environment:
`uv run --frozen python .scratch/goal32/compare-transition-traces.py`.
Receipt: `.scratch/goal32/transition-trace-proof.json`.

## Retire an incorrect target binding without losing native inventory or history

**Implemented:** `rebrew source binding retire` and `rebrew source binding rebind` provide reviewed retirement and rebinding while preserving native inventory and historical evidence.

Pain: three legacy Guild TL bindings passed coarse structural similarity but
identified unrelated routines as cm_ExDestroyBuilding, gm_AllocGebaeude and
InitNewDynastyEntity. Native argument use, calls, constants and allocation labels
establish the real counterparts; two already have matched numeric implementations.
When reported, the source CLI lacked a detach/rebind operation. The public locked
clear_identity_fields and record_function_identity APIs can perform the repair,
but callers must compose its history, collision and related-reference checks.

Proposed capability: preview and atomically retire a proved-wrong source binding,
with its reason and optional evidenced counterpart. Keep the native inventory,
extent and historical comparison receipts; make historical verdicts distinguishable
from current source claims. Adopting an existing counterpart must preserve its
verdict and refuse drifting duplicate definitions or guessed call bindings.

Evidence: Guild `.scratch/goal34/identity-retirement.json` and native Kuna/dossier
receipts. Coarse related-import scores were 95–97 for the false identities; replay
`rebrew source import-related --from server.dll --source-va 0x1000f680
--target Europa1400Gold_TL.exe --dry-run --candidates-only --json` and inspect the
reported TL0x57c7b0 against its one-argument daily-update body.

## Use the shared signature database in library identification

`library identify` currently scans only `<project>/flirt_sigs` independently by
file, while `library scan-signatures` merges that directory with the configured
shared recondb database and applies architecture selection. The difference is
not visible in identify's JSON summary. A project with millions of configured
signatures can thus run identify without using its shared DirectX/CRT
signatures. Reuse a common signature-source resolver, retain per-file provenance
and cross-file ambiguity, and report the actual directories/counts. Preserve
whole-body/callee validation and keep ambiguous short signatures as candidates;
never improve coverage by blindly assigning the first plausible library name.

Evidence: guild-rebrew `.scratch/goal43/library-identify-audit.json` reports790
candidates (mostly generic short patterns/import thunks) from local signatures;
`library scan-signatures` loads7,102,296 signatures from project plus shared
recondb. Existing TL accounting already credits1,008 D3DX8 functions and455
other library functions; references/dxsdk8/lib/d3dx8.lib is configured. Replay
`rebrew library identify --dry-run --json --target Europa1400Gold_TL.exe`
and `rebrew library scan-signatures --show-ambiguous --json --target
Europa1400Gold_TL.exe`. The full scan and direct archive comparison remain the
supported read-only audit; this request concerns discovery/composition parity.


## Implemented evidence workflow updates (Rebrew 4.1.0)

Local coverage views now read canonical inputs directly; portable coverage is an
explicit export. `test FILE --source-targets` and `verify FILE --source-targets`
select eligible target contexts with explicit skips and isolated errors. Data
inventories accept `--all-targets`; `data set` applies multi-field/row patches
atomically with strict previews and reviewed-input digests. Complete decompiler
bodies no longer inherit GA seed size limits.

Reviewed identity retirement/replacement is `source binding retire` / `rebind`.
Native sizes and previous measurements survive in managed history; counterparts
retain their valid verdicts, and replacements earn fresh ones. Old ADDRESS
comments cannot resurrect a retired claim. Ordinary registration and delayed
comparison writes cannot reactivate one; former-only TUs are inactive.

Selected native inventory repairs use `binary repair-extents`, retaining unrelated
rows and evidence while validating full executable spans and input digests. This
closes the selected extent-edit workflow above; it does not implement automatic
CFG-boundary inference or earn a source comparison verdict. Compiler literal
audits and reviewed native library identities are implemented. Declaration
contracts/header reconciliation and link-aware organization preflight/raw checks
are implemented. Automatic source reordering remains a separate proposal.

## Resolve references between independent same-named functions (2026-10-15)

Problem: imported target-local placeholders can give unrelated definitions the
same C symbol in one reconstructed target. The strict native-name resolver
correctly refuses a conflicting binding, but a reviewed rename cannot currently
identify which definition an otherwise ambiguous caller uses. Existing
`source rename PLACEHOLDER MODULE.0xVA` deliberately handles unbound names only;
`--all-modules` would rename both independent definitions and retain the collision.

Concrete case: guild-rebrew has `fcn_0047dd60` for TL47d220/Gold47dd60 (a 32-byte
kind predicate) and TL47dd60/Gold47e8a0 (a137-byte entity-link helper). Previewing
`rebrew source rename GOLD.0x0047dd60 gm_IsEntityKind2To5 --shared-definition
--dry-run --json` refuses the shared caller `src/GOLDTL.fcn_0047de50.c` as
ambiguous, without writes. Its native call must be checked against the137-byte
helper in each target before selecting that owner. Client verification currently
stops at `ambiguous native function name: _fcn_0047dd60`; other same-symbol groups
also require review. Receipts: guild-rebrew/.scratch/goal45/rename-kind-preview.json
and the two kind-native disassemblies. No ambiguous caller was renamed or hidden.

Proposed capability: accept explicit, reviewed reference ownership for selected
caller definitions or physical call/declaration sites, keyed by target identity.
Preview both selected and excluded references, require current-input digests,
reject contradictory cross-target ownership, and apply through existing syntax
and metadata writers atomically. Keep distinct bodies, native extents and verdict
history; affected definitions and callers must earn fresh comparisons. Do not
pick the first definition, weaken global validation, treat a byte match as a
declaration contract, or invent forwarding aliases to escape the collision.

Coordination update: main 319071e0 removes the target-wide catalog abort. Conflicting
callee spellings now fail only operands using them and report AMBIGUOUS in both
comparison modes; unrelated functions can still be tested. The concrete caller
at TL0x0047de50 calls the 137-byte TL0x0047dd60 helper; that caller source has no
Gold binding. Caller-ownership input for independent-bound-name rename remains
a separate open capability. The initial library-accounting suspicion was merged
native extents in the project, handled by reviewed `binary repair-extents`, not a
separate upstream library-accounting defect. No Guild caller/source edits were
made during this coordination.


## Expose the complete unstarted-function lane for byte-focused triage (2026-10-15)

Problem: `todo --category start-function --limit 3000 --json` still returns only
50 candidates. `_collect_new_functions` stops at 50 entries while traversing the
native inventory, before the global ROI sort and final display limit. On
Guild TL all 50 entries are below 0x41a000, while the target has 1,225 game
functions without source. Larger bodies elsewhere never enter this selection.
This is a candidate-discovery limit, not evidence of incorrect coverage accounting.

Replay from guild-rebrew: `uv run --frozen rebrew todo --target
Europa1400Gold_TL.exe --category start-function --limit 3000 --json`.
Receipt: guild-rebrew/.scratch/goal46/todo-start.json (total_items/count both 50).
`rebrew binary extract list --min-size 1024 --max-size 8192 --json` provides a
separate inventory path; its candidates still need library and boundary review.

Proposed capability: rank or page the complete eligible lane, and make any
performance budget explicit in JSON/help rather than silently discarding later
addresses. Support selection by potential new matched bytes as well as effort.
Keep existing filters for libraries, interior/pseudo-functions, IAT thunks and
other non-targets; a later large function or high-value candidate must remain
reachable when more than 50 lower-address entries precede it. Source placement
still requires evidence, and selecting a candidate earns no comparison verdict.

## Complete Docker SDK contexts for source-contract reconciliation (2026-10-15)

Problem: the shipped Docker-only MSVC workflow can compile the project, while
`types reconcile` refuses a selected function because host include-closure scans
cannot resolve CRT/SDK headers inside the pinned image. The guard correctly
keeps uncertain contexts explicit, but the supported workflow has no complete
context to review. Guild's office-helper preview reports incomplete contexts
including stdio.h, stdlib.h, windows.h and sys/types.h in unrelated translation
units. Do not remove the guard or infer declarations from equal x86 widths.

Additional Guild replay: `rebrew types reconcile cm_ChkCutsceneReady
src/Develop/DieGildeAddOn/command/command_internal.h --prototype 'int __cdecl
cm_ChkCutsceneReady(char* obj)' --dry-run --json` refuses incomplete contexts.
Both client scratch callers retain 136/136 RELOC with this prototype and
validated calls; receipts: `.scratch/counter-contract/caller-contract-{gold,tl}.json`.

Replay from guild-rebrew: `rebrew types reconcile fcn_004e8240
src/Develop/DieGildeAddOn/game/aemter.h --prototype 'int __cdecl
fcn_004e8240(unsigned char, unsigned char*, unsigned char*, int, int);'
--dry-run --json`. Earlier preview
receipt: `.scratch/goal46/office-message-reconcile-preview.json`; full unknown
contexts: `contracts-office-helper-all.json`. Follow-up all-caller measurements
in `.scratch/goal47` support an unsigned-char ID with integer flags: an integer
ID preserves the helper's 129 bytes but grows two TL callers from 414/65 to
430/67 bytes. Restoring the unsigned-char ID preserves both callers. DWORD
forwarding alone does not establish the C parameter width; the earlier rejection
of that ID type from push width alone was too strong.

Goal69 replay (2026-10-16), from guild-rebrew:
`uv run --frozen rebrew types reconcile fcn_00451840
src/client_scene_transform.h --prototype 'int __cdecl
fcn_00451840(float* a, float* b, float range);' --dry-run --json` also refuses
incomplete contexts. The full contract audit reports `findings: []`, alongside
122 SERVER, 915 GOLDTL and 625 GOLD unknown-context records; unrelated Docker
SDK include closures still prevent the writer from establishing the
complete affected source set. Receipt: `.scratch/goal69/bounds-contracts.json`.
Keep the incomplete-context guard. Explicit source repair and preservation checks
with each target's pinned compiler remain necessary; an empty findings list is
not a complete-context verdict or permission to rewrite uncertain sources.

Goal80 replay (2026-10-17): `types contracts --name fcn_00448360 --target
Europa1400Gold_TL.exe --json`, the Gold `fcn_0044be60` counterpart, and TL
`fcn_005222a0` all observe one consistent declaration key and no findings, but
exit1 with921 TL/639 Gold unknown contexts (include closure and C parsing).
Receipts: guild-rebrew `.scratch/goal80-scene/contracts-summary.json` and the
three full audit files. Fourteen scoped pinned-compiler comparisons and complete
object-preservation checks remain separate evidence; they do not close the
unpreprocessed corpus. The savegame receiver's explicit legacy `int f` still
crosses into the now pointer-typed scene bridge; signature-key agreement and a
recorded argument identifier are not argument-value/type-flow proof. Keep that
limit and the incomplete-context guard visible in any compiler-context workflow.

Goal82 replay (2026-10-17): `uv run --frozen rebrew types reconcile
CloseVfsStream src/Develop/Units/vfs/vfs.h --prototype 'int __cdecl
CloseVfsStream(void* stream);' --dry-run --json` still refuses incomplete
contexts. No source writes occur. The explicit stream repair instead captures
all 87 affected compile contexts / 140 bound definitions, including complete
server objects and discarded code/data. Receipt:
`.scratch/goal82-vfs/close-reconcile-preview.json`; preservation scope:
`.scratch/goal82-vfs/preservation-scope.json`. This does not close the SDK gap.

Proposed capability: obtain complete target-specific declaration/include
contexts from the pinned compiler image, with image/source/flag hashes and
missing or conditional inputs reported explicitly. Preserve per-target header
ownership and declaration order, enumerate every affected caller, and fail
closed on unresolved contexts. No reconciliation operation should earn a byte
verdict; validate source edits separately with the target compiler and raw link.

## Audit managed type layouts across all configured targets (2026-10-15)

Open. Problem: `rebrew types check --all-targets --json` exits 2 because the option is
not supported, although `types contracts` already supports it. Guild's shared
`amt.office_slot` layout has separate SERVER/GOLDTL/GOLD bindings and pinned
compilers. A default-target success does not check either client binding.
Replay/error: guild-rebrew/.scratch/goal48/types-check-all-targets-cli.stderr.

Proposed capability: add the existing all-target dispatch/output convention to
`types check`, including `--compile`, with independent per-target results and
explicit skips when no managed layouts participate. Preserve stale-input and
compiler-failure diagnostics, and never report unexecuted targets as checked.
Current composition uses the public `check_types` API once per configuration;
guild's three positive sizeof/offset binds and wrong-offset compiler rejection
remain separate evidence. Receipt: `.scratch/goal48/types-all-targets.json`.


## Add reviewed native entries when splitting coalesced discovery (2026-10-15)

Original problem: `binary repair-extents` could repair existing starts and
rejected starts absent from the native inventory. A reviewed split could
shorten the first function while leaving the second native function absent.
Source registration and byte comparisons establish source identity and
verdicts independently of the native discovery inventory.

Guild Gold example: discovery recorded0x00504e00 with size120. Complete native
instructions and compiled C prove a29-byte integer wrapper ending in a tail
jump at0x00504e18, three NOPs, then a distinct88-byte paired wrapper at0x00504e20
ending with RET0x00504e77. The former already had a29-byte RELOC source binding;
the latter now has its own shared-source identity. The reviewed existing extent
repair from 120 to 29 bytes preserved history. At the time, the native
inventory still lacked `0x00504e20`.

Shipped: `rebrew binary repair-extents --add-missing` can preview or apply
reviewed entries at missing starts. The inventory writer requires complete
file-backed executable spans and checks for overlap with existing extents.
Admission records native inventory evidence. Source ownership and byte
verdicts remain separate. See the [CLI option](../src/rebrew/binary/inventory_repair.py)
and the [inventory writer](../src/rebrew/catalog/inventory.py).

The original guild-rebrew preview, `rebrew binary repair-extents 0x504e20=88
--reason reviewed-split --target Europa1400Gold.exe --dry-run --json`, returned
`selected addresses are absent from inventory: [5262880]`. The current CLI
still refuses missing starts by default. Add `--add-missing` to preview
admission against the current inventory. Original evidence:
`.scratch/goal49/skill-wrappers-gold-native.json`, `wrapper-proof.json`,
`wrapper-extent-{preview,applied}.json` and `missing-native-entry-preview.stderr`.
The five complete wrapper/caller bodies agree across321 bytes, with18 rejecting
symbol controls and separate complete literal audits. Unknown operand bases
remain comparison hypotheses; this request does not bless linked providers.


## Explain two-stage MSVC switch selectors (2026-10-15)

Problem: `binary switches` finds physical dispatch tables but does not trace an
8-bit selector lookup back to its bounded input. Its cases0..5/0..2 and null
bounds describe table slots, not the original input values. Preserve that
uncertainty explicitly and expose the lookup/bias when native instructions
prove them; do not present physical slots as recovered source-case values.

Guild TL allocator502fe0 has two complete examples. At0x50319a, EDI is type minus0xb8;
the unsigned bound0xa6 precede zeroing EAX, loading AL from0x50360c+EDI and dispatching
through0x5035f4+EAX*4. Inputs0xb8,0x12c,0x12d,0x134/0x135/0x136,0x15e reach the five
nondefault handlers. The second uses type minus0x174, unsigned bound0xf2, lookup0x5036c0
and dispatch0x5036b4. Nondefaults are0x174/0x176 and0x24b/0x256/0x266. Six/three dispatch
slots are not those semantic input values. The nearby separately handled0x160
case must stay separate. Native map bytes and input/reference hashes are in
guild-rebrew/.scratch/goal50/switch-maps.json; CLI output is switches-cli-tl.json.

Proposed capability: report physical slots separately from bounded selector
inputs, recover supported byte-map/bias chains through existing loaders and
instruction analysis, and retain unresolved/unsupported chains explicitly.
Validate the complete lookup and target tables, range bounds, target addresses
and file-backed extents; do not decode lookup bytes as instructions or infer
source names. Cover rejecting changed-selector/bounds/table controls in tests.
Replay: `rebrew binary switches 0x502fe0 --window 2016 --json --target
Europa1400Gold_TL.exe` in guild-rebrew. Kuna also loses the indirect arms in this
case, so preserving the distinction materially helps ordinary-C reconstruction.

## Bound FLIRT progress output for large databases (2026-10-15)

Problem: `_parse_sig_files` prints one `Loaded ... signatures from ...` line per
file through the shared console, including JSON scans. Guild's 7,102,296-pattern
merged database makes this diagnostic stream dominate a single-address scan;
the machine-readable result can be only a zero-match summary. This obscures real
warnings and makes remote tool output unnecessarily expensive. Valid JSON on
stdout remains useful; the issue is the unbounded per-file progress on stderr.

Proposed capability: emit a bounded aggregate loading/progress summary normally,
make per-file successful loads available at debug verbosity, and preserve parse
warnings and failures. Respect CLI verbosity without coupling library parsing
to terminal rendering. Keep signature selection and match results unchanged.
Replay in guild-rebrew: `rebrew library scan-signatures --va 0x403880 --target
Europa1400Gold_TL.exe --json > result.json 2> progress.log`; compare stderr size
and verify the same signature count and zero matches. The native constructor is
separately identified by `ch_CreateMesh()` diagnostics, not by a signature miss.

## Review reference ownership when renaming independent same-target definitions (2026-10-15)

Problem: guild has two independent source definitions named
`gm_ResetAllEntities`, each with TL and Gold identities. The table walkers differ:
TL4297c0 walks 128 records at stride0xc98; TL5012b0 clears the logical entity
table and has the server counterpart. The existing city loader TL5392a0 calls
TL5012b0, but the shared spelling is ambiguous and correctly fails comparison.
`source rename GOLDTL.0x004297c0 fcn_004297c0 --shared-definition --dry-run --json`
correctly refuses to guess ownership of entity.h, loadsave.c, server.c and the
city loader. Module-only reference selection cannot distinguish two providers
present in the same target; renaming both would preserve the ambiguity.

Proposed capability: preview an explicit, reviewed reference-ownership plan for
a selected definition and its related-target identities. Use complete native
call operands and source context where available; allow a guarded review of
retained declarations/callers separately from rewritten ones. Keep unresolved
references explicit, preserve the other definition and its users, snapshot exact
source/store inputs, and apply through the existing rollback and metadata
writers. Test changed-input, wrong-callee, common-header and same-target controls.
Do not resolve this by a global text replacement or by weakening known bindings.

Replay in guild-rebrew: the rename command above with
`--target Europa1400Gold_TL.exe`; `rebrew test 0x5392a0 --no-promote --json
--target Europa1400Gold_TL.exe` reports `_gm_ResetAllEntities` as AMBIGUOUS at
operand +0x88. Receipts: `.scratch/goal52/reset-name-preview.json`,
`external-5392a0-test.json` and `external-5392a0-diff-fixed.json`. The repaired
diff diagnostic reports XX and exit1; this separate ownership capability remains
open. Neither native walker nor its byte-match history should be retired.

Implemented for reviewed file-level ownership through `source rename
--shared-definition --reference-owner FILE=MODULE.0xVA`, with a preview/apply digest.
The plan snapshots source/header inventory and bytes, metadata/configuration,
target images and linker inputs. Unassigned ambiguous files, unavailable owners,
changed inputs and ambiguous same-target linker symbols still refuse. Native
callee proof and subsequent comparisons remain project acceptance evidence;
files containing references to both owners require a finer repair.

## Review internal archive entry points within a complete function (2026-10-16)

Problem: stock VC6 LIBC strstr.obj jumps to `___from_strstr_to_strchr`, an
exported entry six bytes inside strchr. Both labels are marked as COFF functions.
Guild Gold's complete 128-byte strstr at 0x5de800 resolves that operand to
0x5df106; the complete 188-byte strchr at 0x5df100 equals its stock member.
`object_function` correctly refuses to cross the next function-marked symbol
without an explicit relationship, so selecting `_strchr` with the complete
188-byte extent currently refuses at the internal label. A separate fake
function/allocation or a guessed resolver alias would hide the relationship.

Proposed capability: preview and apply an explicit reviewed internal-entry
relationship, with a covering function, offset, exact archive/member hashes,
complete native/object extents and operand proof. Let strict native review use
that receipt without treating the entry as an independent body or double-counting
its bytes. Preserve current fail-closed behavior for unreviewed adjacent labels,
overlaps, changed inputs and ambiguous archive candidates. Keep native identity,
library origin and actual raw-map provider evidence separate.

Replay/evidence: guild-rebrew/.scratch/goal55/strstr-native-library-proof.json
checks all 128+188 bytes and rejects a +1 internal-entry operand. The unmodified
members are extracted through `formats.archives.parse_archive` from the pinned
Processor Pack LIBC.LIB. `library match --stock-lib LIBC.LIB --va 0x5de800
--resolve-callees --json --target Europa1400Gold.exe` reports the strstr member
but leaves its callee resolution unresolved. No resolver trust or byte verdict
was granted. The old 138-byte discovery extent also includes a separate 10-byte
stub; its reviewed native correction is independent of this capability.

## Distinguish logical callbacks sharing an indistinguishable native body (2026-10-16)

Problem: Guild's character command registration names PreloadSitMesh. TL points
to 0x40dac0, a three-byte return-zero body. Gold's corresponding registration
points to 0x49dee0, already identified as Lua default_panic. The registration
recipes otherwise agree. Identical tiny bodies cannot establish original source
ownership, a Lua provider for a game callback, or whether the linker folded
separate logical definitions. Replacing the library identity or creating a second
physical function would claim more than the native bytes show.

Proposed capability: represent reviewed logical callback/source relationships
separately from physical native identity, keeping folding/provider hypotheses
explicit until independent source or raw-map evidence resolves them. Permit an
acknowledged shared physical extent without double-counting bytes or silently
binding every identical stub to the same source name. Snapshot recipes, complete
native bodies and existing identity/history; refuse conflicting or changed inputs.
This is separate from internal entry-point offsets within one function.

Evidence: guild-rebrew/.scratch/goal56/kuna-gold-registration.json and
native-gold-registration.json show the PreloadSitMesh operand at Gold49dee0;
the TL native-40e1a0.json registration points to40dac0. native-40dac0.json shows
the complete three executable bytes before alignment. No Gold game identity,
library retirement or linked-provider claim should be inferred from this equality.

## Admit selected native functions omitted by discovery (2026-10-16)

Problem: Guild's TL40dac0 is a three-byte callback referenced by the character
command registrar. Complete source comparison is EXACT, but lint correctly emits
W028 because discovery's default minimum size of eight omitted the native entry.
A fresh `binary functions --min-size 1` scan finds the entry, but replacing the
whole reviewed inventory would discard unrelated extents/history. Existing
repair-extents refuses absent addresses; source registration deliberately does
not establish native inventory.

Proposed capability: explicit selected admission with executable-span and overlap
checks, reviewed reason, input/operation digest, unchanged metadata/verdicts and
one locked atomic publication. Preserve every unrelated row and its order; never
turn admission into an automatic byte match. Replay: guild's
`.scratch/goal56/native-40dac0.json`, stub-production-tl.json, lint-first.json and
discovered-min1.json. The separate Gold shared-body ownership remains unresolved.

Implemented through `binary repair-extents --add-missing`. Default missing-address
refusal remains. Admission rejects retained overlapping extents, permits a reviewed
predecessor shrink in the same batch, and records absence as old_size:null.
Preview/apply binds updates, reason and policy alongside the full binary/inventory.

## Resolve callback typedef parameters in source contracts (2026-10-16)

Problem: ordinary `typedef int (__cdecl* EVENT_CHECK)(char* event)` parameters
remain `unresolved context-specific typedef` in `types contracts`. The resolver
rejects every alias containing `(`. Substituting its abstract type as a word
would instead create invalid C, and nested callback parameter names currently
survive `prototype_type_key`, producing false differences against inline forms.

Proposed capability: compose supported callback parameter declarators through the
existing C AST, normalize nested parameter names, preserve callback ABI/return/
argument differences and per-TU meanings, and retain conditional, ambiguous or
unsupported uses as unknown. Do not erase callbacks to `void*` or bless a verdict.
Replay: in guild-rebrew, `rebrew types contracts --name fcn_004e7160 --all-targets
--json`; `src/Develop/DieGildeAddOn/game/event_callbacks.h` is the canonical
header. Native callback storage and full-EAX consumer evidence, complete paired
objects and rejecting controls are in `.scratch/goal57/native-proof.json`.

Implemented for ordinary named callback parameters: AST declarator composition,
chained/per-TU aliases and nested parameter-name normalization. Conditional,
qualified, object and other unsupported callback uses remain explicitly unknown;
this does not establish their compatibility or any native byte verdict.

Regression coverage also preserves pointer/function declarators when a typedef's
return/base type is a named record; replacing the entire type with its tag had
lost those declarators. Anonymous records remain unresolved.

Guild replay (2026-10-16): `uv run --frozen rebrew types contracts --name
g_1052c60 --all-targets --json`. Its canonical `src/client_timer.h` declares
`typedef struct { TIMER_CALLBACK funktion; unsigned int periode; int pausiert; }
TIMER_CALLBACK_SLOT;` and an extern array of 32 slots. Both target compilers
confirm sizeof12/offsets0,4,8; complete native controls match every bound operand.
The auditor intentionally returns `unresolved context-specific typedef` for the
anonymous record in eleven TL and six Gold contexts. This is an unsupported
identity form, not evidence of a declaration conflict or a compiler failure.

Proposed capability: preserve anonymous record identity from its canonical
definition and actual per-TU include context using the existing C AST. Recognize
the same physical definition through a shared header without equating unrelated
anonymous records by typedef spelling or layout alone. Keep conditional,
ambiguous and incompatible declarations explicit. Add same-header acceptance and
independent-record rejection tests; do not invent source tags, erase the type or
promote byte/data verdicts to bypass this gap. Guild receipts are retained in
`.scratch/goal61/timer-proof.json` and `contracts-current-all.json`.

## Bind non-record typedefs with compiler evidence (2026-10-16)

Guild's event runner establishes a first-slot callback contract represented by
`typedef void (__cdecl* EVENT_RUN)(char* event);`. The registry stores this
four-byte value at the start of records with a 20-byte native stride.
`types contracts` understands the callable typedef, but `types bind` accepts only
parseable struct definitions and cannot retain an identity for this declaration.

Replay in guild-rebrew:

```sh
uv run --frozen rebrew types bind event.run_callback \
  src/Develop/DieGildeAddOn/game/event_callbacks.h EVENT_RUN \
  --size 4 --native-size 20 --extent stride \
  --evidence 'First callback field, one event pointer, registry stride20; not an allocation' \
  --dry-run --json --target Europa1400Gold_TL.exe
```

Current rejection: `'EVENT_RUN' has no unique parseable struct definition`.
Source inspection confirms the limitation is in `type_metadata`'s record-only
lookup, rather than a target compiler failure. Do not introduce a wrapper struct
or manually write a type row merely to satisfy that lookup.

Proposed capability: select a unique scalar/pointer/callback typedef through the
existing C AST and source-context machinery, compiler-check `sizeof`, retain its
canonical ABI and input fingerprints through the locked type writer, and recheck
it after source/header/target changes. Reject field-offset requests for non-record
types. Keep C value size separate from enclosing native record stride, complete
allocation extent and ownership. Existing record binding/checking must retain its
current validation. Guild currently checks this callback width with a C89 compiler
assertion and audits its signatures; these do not create a managed type identity.

## Audit source contracts across reviewed native data aliases (2026-10-16)

Problem: per-name contracts can each be clean while two source names describe
one native object with incompatible types. Guild's current-universe slot is
TL `0x67a370` / Gold `0x5fb5b0`. The canonical `g_67a370` view is declared `int`
at 108 physical sites; four additional Gold declarations use `char* g_5fb5b0`.
Native iterator operand proofs bind both Gold views to `0x5fb5b0`. No source
storage owner is proven. The separate name audits report no conflict within
either name; that does not establish one compatible global contract. Fourteen
raw-address-only files add further users. Direct 129 files expand through
headers to 241 target bindings.

Replay from guild-rebrew: `uv run --frozen rebrew types contracts --name
g_67a370 --all-targets --json`, then the same command with `g_5fb5b0`. Current
receipts and public-AST participation are in `.scratch/goal69/universe-pointer/
{REPORT.md,contracts-tl-name.json,contracts-gold-name.json,participation.json,
scope.json}`; the native aliases are supported by the complete 288-byte iterator
operand proofs in `.scratch/goal69/iterator-contract`. Native debug formatters
also pass the selected record to `%s`. Incomplete SDK contexts remain explicit.

Proposed capability: extend the existing contracts audit to compare declarations
in a target data-identity/native-alias class, using explicit managed bindings
and current reviewed operand evidence. Report incompatible int/pointer views
and unresolved aliases without inferring addresses solely from numeric names,
automatically merging symbols, inventing backing allocations/storage owners or
earning comparison verdicts. Preserve unknown/include/target contexts and the
separate distinction between C linkage names and proven native destinations.

## Verify import-archive version evidence before linking (2026-10-16)

Problem: matching imported API names alone accepted the wrong Miles archive for
Guild TL. The local `MSS-6.0/mss32.lib` supplies 51/51 required names but matches
0/51 reference PE import hints. A directory labeled MSS-6.1 actually contains a
7.2g runtime. The Guild backup runtime identifies 6.1c and agrees with all 51
hints, but the exact original SDK archive has not been recovered. The project
now explicitly blocks the client link instead of substituting a compatible SDK.

Proposed capability: extend public archive inspection to expose full COFF import
members' hint/name/DLL evidence as it already does for short import members, and
compare the emitted import interface against a selected reference PE. Keep
interface agreement, SDK provenance and complete archive identity distinct.
After reviewing an archive, pin its hash and reject changed inputs before link.
Never infer exact original archive identity solely from a subset of names/hints.

Evidence in guild-rebrew: `references/mss-6.1c/README.md` and
`.scratch/text-accounting-20261016/{miles-version-requirement.json,
all-miles-library-fingerprints.json,re3-miles-fingerprint.json}`. Replay the
blocked client build with `cmake --build build-goldtl-audit --target
europa1400gold_tl`. Existing loaders used by the audit: LIEF PE imports/exports,
`formats.archives.parse_archive`, `formats.coff.load_coff` and
`lib_inspect.inspect_archive`; no alternative binary parser is needed.

## Verify a reviewed set of source files in one invocation (2026-10-17)

See also the [October 18 replay](#select-a-reviewed-set-of-source-files-in-one-verify-batch-2026-10-18).

Problem: a canonical placement-header change in Guild affects nine C files and
fourteen target bindings spread across `src/`. `test` and `verify` accept one
source file or a directory/all scan, but cannot accept this explicit file set.
Separate `test FILE --source-targets --json` processes repeat corpus/configuration
work; during this replay several were still live after six minutes with roughly
1.3 GB resident each. This observation is not a diagnosed performance bug.

Proposed capability: repeatable explicit file selection for existing batch
verification, sharing one project scan per target while retaining every binding,
target skip/error, compiler input hash, known-binding check and locked verdict
write. Do not select only filename-derived modules or broaden the verification
scope to the entire corpus silently.

Evidence: guild-rebrew `.scratch/goal75-placement/{scope-before.json,
scope-extra.json,preserve.py,preserve-extra.py}` records the complete source set
and the fourteen preserved objects. Replay the present limitation with
`uv run --frozen rebrew test src/GOLDTL.fcn_00598550.c --source-targets --json`
and equivalent invocations for the remaining files; `rebrew test --help` and
`rebrew verify --help` expose only one positional file and directory filters.
The scratch compiler proofs are independent change-preservation evidence, not a
replacement verification/metadata store.

Follow-up (Guild Goal79): `.scratch/goal79-gui/verify-scope.py` composes the public
`read_source_bindings`, `run_verification` and `apply_status_updates` APIs for
four Gold and two T&L bindings. Each target shares its normal symbol catalog,
known-binding checks, compiler input evidence and one locked batch verdict write.
This is a scoped scratch replay, not a new verifier. The same reviewed file set
still cannot be expressed through one CLI invocation; expose that selection in
the existing batch command rather than requiring each project to compose it.

## Review a copied source body's replacement by a library identity (2026-10-17)

Problem: Guild Gold5de784 is a copied naked assembly `rand` body. Pristine
Processor Pack LIBC rand.obj matches all30 bytes and both `_holdrand` operands,
with rejecting controls. `source binding rebind` requires a C definition, so it
cannot select an inventory-only library header. The public binding-history
writer supports this composition, but its whole-store expected digest repeatedly
rejects while unrelated function comparisons/imports update the large store.
The source/header/archive/native inputs and selected row need a guarded review;
unrelated rows should not require reviewing the native proof again.

Proposed capability: compose existing strict library evidence and binding-history
writers into one reviewed source-to-library replacement, preserving the old
source verdict only in history. Guard the selected identity and every reviewed
source/binary/object/binding dependency, while allowing unrelated atomic writes.
Keep classification and native symbol trust separate from an actually selected
raw-link archive provider. Do not infer a provider or carry the old C EXACT to
the replacement library row.

Evidence/replay: guild-rebrew `.scratch/goal76-assembly/{rand-proof.json,
rand-rebind.py,rand-rebind-preview.json}`. Two executions of `uv run --frozen
python .scratch/goal76-assembly/rand-rebind.py` rejected with `function metadata
changed while reading; retry`; neither applied a rebind or removed the source.
The current safety rejection is expected under its documented whole-store guard;
this requests a more precise composition, not removing that guard.

Follow-up: once the concurrent comparison writers finished, the same guarded
public API replacement succeeded. The copied source was removed and the sole
caller migrated through `source rename` to SDK `rand`, preserving all30 caller
bytes/fixups. Receipts: `.scratch/goal76-assembly/rand-rebind-apply.json` and
`.scratch/goal77-assembly/rand-caller-proof.json`. Strict `library review-native`
still rejects the private seed's unresolved project binding; no public seed
declaration or guessed backing allocation was added to bypass that rejection.

## Reference binding must distinguish disabled physical definitions (2026-10-17)

Problem: Guild's TL receiver calls `fcn_00522e30`, whose managed destination is
`GOLDTL.0x00522e30` / `ls_LoadEntities` in `loadsave.c`. A second physical copy
inside `#if 0` in `GOLDTL.loadsave2.c` made `source rename` reject the destination
as ambiguous. Conversely, a selected definition present only inside `#if 0`
was incorrectly accepted as the external provider.

Fixed upstream: preserve physical AST definition facts and mark definitions
proven inactive under literal-zero `#if`/`#elif` bodies. The reference-binding
provider guard excludes only those facts. Unknown conditions, malformed syntax,
live `#else`/`#elif` branches and static/variable collisions keep the existing
rejection. No preprocessor guess or project-local renamer is introduced.

Replay: in guild-rebrew, `uv run --frozen rebrew source rename fcn_00522e30
GOLDTL.0x00522e30 --dry-run --json`. The preview now selects two references in
one caller, no metadata edits or source moves. Regression tests in
`TestSelectedFunctionAliases` cover disabled copies, nested conditions, disabled
selected owners and live/unknown alternatives. Before the fix, four cases
failed; after it, both rename test files pass all 203 tests. The full suite also passes: 12,454 passed, 36 skipped. Receipts
and the reviewed caller COFF baseline are in `.scratch/goal81-vfs/`.


## Prototype replacement must mask preceding MSVC assembly (2026-10-17)

Problem: `replace_function_prototype` could not find `vfs_OpenStream` in Guild's
valid `vfs.c`, although the shared ParsedSource walker found it. A preceding
MSVC assembly copy loop made the raw C grammar swallow later definitions into
an error node. The prototype editor masked calling conventions but not assembly.

Fixed upstream: use the existing same-length `mask_msvc_syntax` before walking
prototype definitions. Replacements still splice only the reviewed signature
into the original bytes. Regressions cover a preceding assembly block, a
single-line statement, labeled assembly, UTF-8 comments and an unchanged assembly
body in the selected definition. The pre-fix regression receipt is
Guild `.scratch/goal82-vfs/upstream-regression-before.log`; project replay uses
`replace_function_prototype` on `src/Develop/Units/vfs/vfs.c`, selecting
`vfs_OpenStream`. No project-local parser or literal-edit fallback is added.


## Function rename treated unrelated `main` tokens as references (2026-10-17)

Problem: `rebrew source rename GOLD.0x0053cf50 WinMain` in guild-rebrew refused
before any write. The scan treated every whole-word `main` as a cross-target
reference, so a comment in `server.c`, the script string `"main"`, and a local
variable named `main` were ambiguous beside the independent `minigzip` `main`
and the other client's definition. Real direct calls, function-pointer and
address uses, and MSVC assembly operands have to move with the selected
definition. A header declaration, a macro body, or a call built into both
providers must still refuse. `--all-modules` is the wrong repair: it would
rename every provider.

Fixed upstream: function hits and rewrites use the existing declarator, scope,
and occurrence classifiers. Comments, literals, and shadowed variable or
parameter bindings are not references. Macro bodies and unsplit tokens,
including assembly operands at their original offsets, stay references because
their target is unknown. Provider ambiguity is unchanged. A new name already
used by another target's own file is not a duplicate; a use in the selected
target or in an unscoped header still refuses. `source register`
then refreshes a stored decoration when it is the same C name and the parsed
prototype implies a different one, so `int __stdcall main(void *, void *, char *, int)`
becomes `_main@16` and a later rename keeps `@16`.

Replay: `tests/test_rename.py::TestRenameTargetIsolation::test_unrelated_main_tokens_do_not_block_real_users`
and `test_unknown_and_cross_target_main_references_still_refuse`. Guild replay,
after this fix, is `uv run --frozen rebrew source rename GOLD.0x0053cf50 WinMain
--target Europa1400Gold.exe --dry-run --json` and the same command for
`GOLDTL.0x00544c50` on `Europa1400Gold_TL.exe`.

## Hex/CFG disassembly output ignored the requested file (2026-10-17)

Problem: `rebrew binary asm show 0x41c830 --target Europa1400Gold.exe
--output native.asm` printed its hex view and silently left the requested file
absent. Both hex and CFG dispatch omitted the shared output/preview arguments;
only NASM honored them. Replayed with an explicit 8-byte slice in Guild
`.scratch/goal82-vfs/asm-output-repro-*`: no file, 57 stdout bytes.

Fixed upstream: pass output/preview into both inspection modes, reuse their
existing rendered views and the atomic text writer. JSON files contain the same
payload as stdout; text files contain the listing without terminal colors.
Dry runs preserve existing or absent destinations, and failed writes emit a
structured CLI error without partial JSON stdout. Regression matrix before:
10 failed/8 passed; after:18 passed. Full suite and replay receipts live in
Guild `.scratch/goal82-vfs/`.


## Target context for documented-address findings (2026-10-17)

Request: a multi-target client workflow tried `rebrew source findings 0x41c830
--target Europa1400Gold.exe`; the command rejects `--target`. The current API
is intentionally root-scoped: choosing a binary does not establish ownership
of plain Markdown mentions, and `--doc` already selects reviewed documents.
A future target-aware lookup needs explicit module/address evidence in document
findings and must retain mixed/unattributed mentions, rather than silently
filtering by a selected binary. This is a capability request, not a broken
existing target option. No local target-filtering search was introduced.

## Bind partial interface views without claiming allocation extents (2026-10-17)

Request: Guild's Gold dialog uses the first three IUnknown vtable slots of
IDirectDraw4 and the first four IDirect3D3 slots. Its private declarations are
prefix views, not complete SDK interfaces or native allocations. `rebrew types
bind --help` currently requires `--native-size` and permits only allocation or
stride extents. Binding a 4-byte interface pointer shell or a 12/16-byte vtable
prefix as a complete allocation would overstate the evidence.

Support an explicit partial-view contract with compiler-checked member offsets
and a minimum accessed extent, retaining unknown complete extent and backing
owner. It must remain distinct from allocation/stride coverage and full SDK ABI
verification. Replay context: Guild `src/GOLD.fcn_0041c830.c`, `DD_VTABLE`,
`D3D_VTABLE`, and the private interface structs. Real DD_DEVICE/DD_DRIVER record
strides are separately compiler-checked at 0x338/0x214; no false interface extent
was bound to bypass the missing view capability.

## Distinguish static references from indexed-base and bound candidates (2026-10-17)

Request: Guild town reader0x524040 has `mov eax,[eax*4+0x14a5320]` and a
cursor comparison against0x868058. Exact-address xrefs report neither: the first
is an indexed memory base, while the second is an immediate used as a bound.
Treating either as an unconditional access to that exact address would also
overstate the evidence. Replay: `rebrew binary xrefs 0x14a5320 --target
Europa1400Gold_TL.exe --json`, versus full1478-byte disassembly of0x524040.
The base has one classified address load in txt_OpenText; its scaled town use
is separately visible at0x5245bf. The compare at0x524218 is not one of the20
actual dword accesses to0x868058.

Expose separate candidate roles for indexed displacements and address-like
bounds, preserving base/index/scale and unknown accessed extent. Retain exact
static-reference counts and numeric-constant ambiguity. Evidence/replay using
existing instruction APIs is in Guild
`.scratch/goal82-grok-towns/data-followup/REPORT.md` and `insns.py`; no second
permanent xref implementation was added locally.

Goal83 update: image-valued x86 `cmp` immediates now have the separate `cmp`
kind in the shared scanner and CLI, including the immediate side of
`cmp [absolute], immediate` without losing its `cmp_mem` reference. These are
possible pointer comparisons; an in-image numeric constant is still ambiguous.
Guild TL `0x1042024` previously had zero CLI references despite two comparisons,
and `0x1042340` had 7 instead of 36 static candidates. Regression tests cover
32/64-bit comparisons, scalar exclusion, both operand addresses, target/kind
filters, and all three shared scanning entry points. Indexed displacement roles
and register-relative dataflow remain open; this does not infer accessed extents.

Indexed displacement update (2026-10-19): Guild's T&L instruction at 0x545597,
`mov [eax*4+0x7d1d80],ecx`, was absent from `binary xrefs 0x7d1d80`.
The explorer now includes a separate `indexed_mem` candidate for a no-base
indexed operand whose encoded displacement lies in the image. Its instruction
retains index/scale; it establishes neither the runtime effective address nor
an API identity, even when the displacement equals an IAT slot. The three
shared scanning APIs keep exact references by default and accept
`include_indexed=True` for these candidates. Register-based expressions and
unknown accessed extents remain unresolved. Regression tests cover loads,
stores, LEA, push, indirect calls/jumps, immediate references, x86-64, target/kind
filters and rejection of register-relative/scalar displacements.

Guild replay (2026-12-04, lane 204): `rebrew data pair 0x00470820
0x00463d60 --from Europa1400Gold_TL.exe --target GildeGold_TL.exe
--dry-run --json` stops at `+0x48: displacement`: the native operands are
`[eax+0x67d268]` and `[eax+0x627a70]` in the two form loaders. The strict
refusal is appropriate for an unproved register-based access, but hides later
unambiguous absolute operands too. Consider a read-only candidate report that
retains base/index/scale, lists later absolute pairs, and keeps source rewrites
and metadata promotion blocked until the unresolved expressions are reviewed.
Native inputs and the bounded, function-specific operand-role experiment stay
in Guild `.scratch/fleet/204/form-{tl,de}-asm.json`,
`form-de-address-map.json`, and `form-data-pair.err`; no accessed extent or
storage owner is inferred from these indexed candidates.

## Surface matched assembly bodies in todo without relying on source metadata (2026-10-17)

Problem: `todo` only emits `naked-reconstruction` for matched functions whose
metadata says `source = "naked"`. Guild Gold `0x4ce1b0` is catalog EXACT but its
entire body is `_emit` assembly without that field. The repaired E023 lint finds
65 unsupported bodies, while todo's actionable assembly category misses such
rows. Replay: `rebrew todo --all-targets --category naked-reconstruction --json`
and `rebrew lint --all-targets --json` in Guild; inspect
`src/GOLD.fcn_004ce1b0.c`.

Proposed capability: reuse the shared MSVC assembly-span classification when
selecting actionable bodies, preserving metadata provenance and byte verdicts.
Do not manufacture source attribution or weaken EXACT to compensate. This is a
discovery gap; no change to the todo selection has been applied.

## Goal83: whole-function assembly lint coverage (implemented)

- Problem: E023 counted only lines repeating `__asm`/`_emit`, so a naked
  `__asm {` followed by bare `push`/`mov`/`ret` lines produced no error.
  Guild's Gold resource thunk at `0x45d9e0` and node release at `0x476850`
  exposed the missing accounting; byte agreement did not establish C recovery.
- Capability: reuse the compiler-extension token scan for complete MSVC assembly
  spans, then classify their instructions. Preserve the one/two padding-byte
  allowance and ignore C tails, labels, C comments and assembly comments.
  Both `_asm` and `__asm` block spellings are recognized.
- Regression: `uv run --frozen pytest -q tests/test_lint.py::TestE023NakedAsm`;
  seven new block cases failed before the repair, and two follow-up edge cases
  rejected an initial line-based patch. Production reproductions and full-suite
  receipts are in Guild `.scratch/goal83-upstream-lint/`. No lint policy or
  project gate was weakened.

## Goal83: absolute COFF archive definitions (implemented)

- Problem: inspecting stock LIBCMT `exsup.obj` reported `__except_list` as
  `section:None` and omitted its absolute value zero. It is an absolute COFF
  symbol, not an allocation or an unresolved section. Replay in Guild:
  `rebrew library inspect LIBCMT.LIB --defines __except_list --target
  Europa1400Gold_TL.exe --json`.
- Repair: retain the value for IMAGE_SYM_ABSOLUTE definitions; both full member
  output and `--defines` explicitly label it absolute. This changes inspection
  only; no resolver binding, global storage, native identity or library provider
  is inferred from a coincident value.
- Regression: zero and nonzero absolute-symbol fixtures fail before the repair;
  `tests/test_lib_inspect.py` now checks JSON member data, inverted definitions,
  terminal output, and that these are neither COMMON nor undefined symbols.
  Guild keeps before snapshots and test receipts in
  `.scratch/goal83-upstream-absolute/`.

## Qualify source-binding counterparts by target/module (2026-10-17)

Guild's TL string-reader source claim at `GOLDTL.0x4011a0` points at a file
with no definition, while `GOLD.0x4011a0` is a separate existing counterpart.
`source binding retire --counterpart GOLD.0x004011a0` rejects that key as an
invalid hex VA; the option only identifies another VA in the selected target.
The retirement safely proceeds without a counterpart option and leaves Gold
untouched, but the explicit relationship cannot be represented by this command.

Accept a target-qualified counterpart identity and verify that its complete
binding/verdict is preserved across the guarded mutation. Keep same-VA identities
in different modules distinct. Replay and the non-mutating rejected command are
recorded in Guild `.scratch/goal83-stream-primitives/`; no cross-target rebind or
provider merge was attempted as a workaround.

## Bind a placeholder to one target's independent same-name provider (2026-10-17)

Guild's `vfs_ReadData` has separate SERVER and TL source definitions. TL
`fcn_004306b0` is an unbound placeholder for the selected `GOLDTL.0x4306b0`
identity. `source rename fcn_004306b0 GOLDTL.0x004306b0 --target
Europa1400Gold_TL.exe --dry-run --json` rejects the binding because its lexical
destination search finds more than one external definition. The selected row
already identifies the TL source file; the SERVER provider must stay independent.
Likewise, renaming Gold's separate `GOLD.0x430bd0` to the reviewed canonical
name is rejected by the existing-name collision guard. These are conservative
refusals, and no source or provider was changed.

Add a reviewed target/provider-aware plan that selects definitions from complete
managed identity and compiler contexts, enumerates every rewritten caller in
every target, and rejects mixed or unknown owners. Require a guarded digest and
preserve independent source providers and verdicts; do not relax the generic
duplicate-symbol guard or equate providers based on their shared spelling.
The concrete preview commands and refusal observations are recorded in Guild
`.scratch/goal83-stream-primitives/binding-preview-observations.md`.

## Goal83: scope CMake flag resolution to the build inputs (implemented)

Guild requested one Gold source with `build cmake-flags --sources-file
.scratch/goal83-miles-candidates/gold-one-source.txt --target
Europa1400Gold.exe`. The command examined every bound TU instead, emitted
thousands of unrelated entries, and rejected the request because unselected
`zufall.c` has conflicting flags. An empty source list had the same problem.
`--sources-file` now scopes both checks and output to its resolved paths,
preserving the build's path spelling and unannotated-input defaults. Without
the option, every annotated TU is still checked and conflicting flags still fail.
The two new regression cases fail before the repair. Replay and suite receipts
are in Guild `.scratch/goal83-miles-candidates/`.

## Compare CMake compile context with pinned verification (2026-10-17)

Guild's Gold helper has identical 144-byte object `.text` under its old CMake
composition and pinned verification, but different default-library directives:
the project's generic client loop selects /MT and plain SP5, while Gold's
configured context is Processor Pack SP5 with /ML. The repaired per-file flag
include correctly emits /O2 /Gd and REBREW_GOLD; those do not override the
caller's runtime or compiler-image selection. This is a project composition
error, not a source byte-match failure. The client-only CMake branch is being
corrected and actual generated-rule verification is pending.

Extend build-context checks to compare actual generated CL arguments with the
selected verification context: image/profile, runtime/base flags, target macros
and header roots, separately from CMake's build.make/flags.make agreement.
Report conflicts rather than silently replacing caller flags. Keep separate
targets and per-file overrides explicit. Native probe and driver receipts:
Guild `.scratch/goal83-gold-cmake-context/REPORT.md`.

## Shared source root in contract/organization contexts (2026-10-17)

Concrete bug: `source organize review` on Guild's nested
`src/Develop/DieGildeAddOn/game/GOLDTL.fcn_0040df40.c` reports the existing
`Develop/DieGildeAddOn/game/ch_script.h` missing. Compilation implicitly adds
`shared_dir` when the TU lies within it; the contract scan rebuilt the explicit
flags and omitted that root. Receipt: Guild
`.scratch/goal83-gold-flag-getters/organization-review.json`.

Implemented the shared fix in `source_contracts.contract_contexts`: use the
compiler's effective flag composition before extracting include directories.
A nested-source regression fails before the fix; its no-shared-root control
retains the unresolved include. This closes local header discovery and
fingerprinting only. It does not provide Docker SDK headers, preprocess
conditional declarations or establish source organization/raw-link safety.

Guild's shared text creator supplies a concrete remaining conditional-type case
(2026-10-19): `types contracts --name d2_ShowTxt --all-targets --json` retains
both guarded header prototypes (`short, short` for Gold, `int, int` for TL) and
marks the definition's private `D2_TEXT_COORD` typedef unresolved. Both actual
compiler contexts pass complete body/operand checks, but this audit correctly
remains a review, not a zero finding. A future preprocessing-backed context
should resolve only the active branches, retain SDK/type uncertainty, and test
opposite-target definitions as rejecting controls. The report is Guild
`.scratch/gui-text-creator-integration/creator-contracts.json`. This is a
capability gap, not permission to suppress the finding or erase the native
coordinate-width difference.

## Repeated header extraction in source-contract audits (2026-10-18)

Guild's named `types contracts --name fcn_0046c1c0 --all-targets --json` audit
walked the declarations of a shared header once for every including unit.
The global-declaration lookup additionally walked the entire AST for every
global in each context. This is CPU work, independent of compiler execution
backends and object caches. Preserve separate per-TU typedef meanings and
unknown contexts; deduplicate physical extraction, not semantic contexts.

Implemented physical-file function/global extraction once, reusing the parsed
AST and a declaration-line index, then expanding immutable function sites into
each real context. A regression fails before the fix (two extractions for two
includers), checks once-per-file extraction and preserves function/global
contexts, contradictions and calls with full or name-scoped audits. Existing
typedef/linkage/input-change guards remain. Both-warm alternating runs on a
201-declaration header included by 12 units measured median 0.594s to 0.028s,
with complete reports equal; this fixture is not a whole-project speed claim.
Evidence/replay: Guild `.scratch/goal99-gui-center/benchmark-contracts.py`,
`contract-benchmark.json`, and upstream `tests/test_source_contracts.py`.

## Multi-target CMake compile throughput with a shared Wine prefix (2026-10-17)

Guild's first isolated full client builds select 4,840 TL and 4,482 Gold source
files. Each actual generated recipe goes through the pinned compiler driver.
The PP Wine-prefix lock serializes the two client builds even at two jobs each;
Gold reached about 164 objects near 2% after the initial run, with no compiler
error. Evidence: Guild `.scratch/goal83-gold-build-baseline/REPORT.md` and
`.scratch/goal83-tl-build-baseline/REPORT.md`. Keep prefix isolation and locks;
do not remove them to claim parallelism.

Proposed capability: reproducible batch compilation or safe isolated compiler
workers for generated CMake builds, preserving exact argv, runtime, target
macros, include roots, diagnostics and COFF bytes. Validate throughput and
complete-object equivalence against actual generated rules, rather than
reusing single-file cache entries from a different compile context. This is
build performance evidence, not a game/provider byte-match claim.

The generated Docker toolchain also calls `cmake_tc.driver_main` through
`_docker_run` unconditionally. Setting `compiler.execution_backend = "unshare"`
selects that backend for test/verify, not these CMake recipes. A backend-aware
CMake toolchain needs explicit target context so per-target overrides survive,
plus compile/link object-equivalence checks before reusing build caches. The
2026-10-17 Gold follow-up build confirms actual Docker invocations despite the
verification backend setting; this is a separate generated-toolchain capability,
not evidence that image-only `verify --data` invokes a compiler.

The 2026-10-18 API review also rules out replacing `_docker_run` with a bare
`run_toolchain(..., execution_backend="unshare")`: unshare binds `workdir`
read-write at `/work`, sets that as cwd, and makes additional `mounts`
read-only. Generated CMake commands need their actual build cwd, readable
project inputs, and writable `/Fo`, `/OUT`, `/MAP` and response-file paths,
which can be elsewhere under the project root. Preserve the clock wrapper,
include/library environment, last toolchain-pin precedence and immutable
image admission too. Extend the supported execution context before switching
generated recipes; compare real CL/LIB/LINK outputs and relative-path cases.
Replay surfaces: `cmake_tc._docker_run`, `compiler.toolchain.run_toolchain`,
`compiler.unshare._profile`, and Guild
`.scratch/goal94-slot-cleanup/{gold,tl}-build-restored.log`. Existing active
Docker recipes must retain their dispatch until a reviewed reconfigure.

2026-10-18 resolution: project-level backend dispatch and the required native
same-path execution context are implemented below. Existing builds were stopped
before this bridge change. Per-target backend identity and cross-context compile
cache reuse remain separate open capabilities.

Guild's server gate also exposed the danger of source-wide CMake pin greps:
adding a correct client-only PP branch made its legacy grep label that pin as
a server override. The project gate now scans only generated server compile,
flags and link rules; its before-failing case plus wrong-server-pin controls
pass. Native server codegen and entire raw bytes remain unchanged. A reusable
upstream context audit should scope by generated target, retain later-pin
precedence and report runtime/default-library directives separately. Do not
infer every target's compiler from all literal strings in CMakeLists.txt.

## Shared source flags in a combined CMake build (2026-10-17)

Concrete bug: two `build cmake-flags` tables use source-wide CMake properties.
When two build targets compile the same file, the last included table replaces
the other target's flags and definitions. An isolated fixture reproduces both
targets receiving `/O2` and `BUILD_B`, losing A's `/O1` and `BUILD_A`. Guild's
isolated client baseline builds do not combine targets and are unaffected.
Replay: Guild `.scratch/goal83-multitarget-cmake/replay.py`.

Implemented `--cmake-target <build-target-name>` to emit appended source
properties conditional on the actual consuming CMake target. The Rebrew
configuration target and CMake build target are separate arguments. Includes
require that build target to exist, and invalid target names are rejected before
writing. Actual CMake regression configurations check both inclusion orders,
quoted/semicolon definitions and an unrelated third target; the old unscoped
mode remains available for existing single-target builds. Guild adoption is
staged until its running client baselines finish so their inputs stay frozen.

## Replace one FUNCTION claim with a header LIBRARY identity (2026-10-17)

Status: implemented by `rebrew library adopt`; previous verdicts and identity
remain in binding history. This transition does not establish a native callee
provider, which still requires its own reviewed evidence.

Problem: ten Gold VAs (`0x5dea38`, `0x5dea49`, `0x5dea5a`, `0x5dedd8`,
`0x5dedf8`, `0x5defef`, `0x5e5157`, `0x5e4fe7`, `0x5e5269`, `0x5e533f`) have
whole-span matches in pinned PP `LIBC`, but their rows are `kind = FUNCTION`
on `src/GOLD.fcn_*.c` with symbols `_fcn_*`. `rebrew source binding rebind`
keeps the current kind and requires a C definition, so it cannot point the row
at a comment-only `library_*.h`. `record_function_rows` refuses a retired row
(`retired source bindings require an explicit reviewed rebind`). The rand
follow-up below already uses `metadata.binding_history.change_source_binding`
for one replacement; there is still no CLI that sets `kind = LIBRARY`,
preserves `size` and history, and clears the old game-byte verdict.

A second consequence: `build_name_to_va` skips `LIBRARY` annotations and admits
a library symbol only from a `native_identity` receipt. Reclassifying the
private callee `_doexit` does not put `_doexit` in the resolver, so
`library review-native` of the `_exit` wrapper still reports an unresolved
operand. Do not treat that as a failed byte compare. Data and import operands
of the callee remain a separate proof, and they are not ownership.

Proposed capability: one reviewed CLI transition from a current FUNCTION claim
to an existing header LIBRARY name/symbol. Guard the selected row, native
extent, history, and the header path. Preserve size. Clear status. Do not
require a C definition, do not rewrite other rows, and do not infer a raw-link
provider. State in the command help that a LIBRARY row without
`native_identity` is not a resolved callee.

Replay the CLI refusal from Guild:

```
uv run --frozen rebrew library review-native 0x5dea38 \
  .scratch/goal83-client-crt-providers/members/crt0dat.obj \
  --symbol _exit --reason "17-byte PP LIBC crt0dat.obj _exit" \
  --dry-run --json --target Europa1400Gold.exe
```

It exits 2 with `select a library metadata row with a complete positive SIZE`
while the row is FUNCTION and size 17. `rebrew source binding rebind --help`
has no kind argument. Evidence and the scratch selection copy are
`.scratch/goal83-client-crt-providers/`.

### Reviewed reuse of equivalent CMake compile inputs (2026-10-17)

Guild's target-scoped flag adoption changes per-source `COMPILE_FLAGS` from
`/O2 /Gd` to ` /O2 /Gd`. Adding client stub/zlib sources also changes comments
in `flags.make`. CMake makes every object depend on that file, so an otherwise
incremental client link starts recompiling more than 4,400 objects. A scratch
comparison found all 8,895 retained flag/define entries equal after argument
tokenization, with no changed effective arguments. Changed sources and newly
added inputs still need compilation.

Proposed capability: let build inspection export and compare complete normalized
compile commands plus dependency/input hashes, and produce an auditable reuse
plan for unchanged objects after CMake regeneration. Never reuse an object when
the compiler profile, argv, source or header inputs differ. Keep this separate
from byte-match or provider claims.

Evidence: Guild `.scratch/goal84-client-build/gold-flags-before.make` and
`gold-normalized-flag-proof.json`; replay `cmake --build
.scratch/goal83-gold-build-baseline/build --target europa1400gold --parallel 1`
after target-scoped flag regeneration. The reviewed scratch optimization invokes
the generated target makefile with `-o CMakeFiles/europa1400gold.dir/flags.make`
only after proving equivalent retained arguments; ordinary source/dependency
timestamps and new-object builds remain active.

### Stub parameter-name collisions — fixed (2026-10-17)

Gold's generated `fcn_004524e0` used `f` for an unnamed sixth parameter even
though its third parameter was already named `f`, producing MSVC C2040. The
same problem affects names declared later in a signature. `ensure_param_names`
now reserves identifiers from the complete parameter list and allocates an
unused suffixed name. Three regressions fail on the old implementation and
pass with the fix: `pytest tests/test_gen_stubs.py -k
generated_names_do_not_collide`. Native replay: generate the Gold scaffold
from Guild `.scratch/goal84-client-build/gold-stub-input.log` and compile
`stubs/gold/symbol_stubs.c` with the PP `/ML` profile.

### Naked assembly guard bypass in lint (2026-10-17)

Concrete failure: a `REBREW_ALLOW_NAKED` source token or metadata compile flag
suppressed E023 for an entire file, including an unrelated naked byte dump.
This is a compilation choice, not evidence that the original source used assembly.
Fixed in `lint.py`: neither source guards nor compiler flags exempt whole-function
reconstructions. Three regression cases cover metadata flags, a fenced body and
an unrelated guard; the existing minor-padding checks still apply.
Replay: `uv run --frozen pytest tests/test_lint.py -k E023`.

A future reviewed exception for a genuinely original naked routine should use
current definition-hashed, target-scoped `source document-assembly` evidence,
never a global build switch or merely a failed C matching search. Current
reviewed inline assembly already uses those receipts. Do not infer padding or
original source absence from a linked gap: compilation, selected link inputs,
archive-member extraction and linker-discarded contributions are separate facts.

### Imported IAT slots reported as missing built bytes (2026-10-17)

Gold and TL `verify --data` printed MISSING for
`__imp__LeaveCriticalSection@4` and `__imp__EnterCriticalSection@4`, although
both APIs were in each built PE and map. Metadata already correctly identifies
these as `storage_kind = import`, not C storage or static library bodies.
`parse_link_map` correctly excludes DLL records for ownership, but the data
placement caller reused that filtered result and lost their linked addresses.
Fixed with an opt-in import-inclusive map view for placement; ownership callers
keep the excluding default. The byte compare remains at reference VAs, while
terminal diagnostics name a known displaced slot and both addresses. It does
not treat import-name agreement as byte equality or credit native placement.
Replay: `uv run --frozen pytest tests/test_data_verify.py tests/test_data_ownership.py tests/test_verify_extended.py`.

### Image-only verify unnecessarily compiled the entire project (2026-10-17)

`rebrew verify --data` always called `run_batch`, walking thousands of sources,
validating each function's inputs/cache and compiling misses although the
requested result only needs an existing binary, data metadata and the link map.
It also initialized the compiler runner before reading the image. A faster
runner cannot eliminate that unrelated work, and a built CMake object is not
silently interchangeable with a separately fingerprinted verification object.

Fixed upstream: `--data` / `--whole-binary` select image-only verification unless
`--functions`, `--text`, or a function source/scope is explicitly selected.
A data-only run never calls `run_batch` or the runner preflight, never clears
function caches, and never replaces the whole-function `--compare` baseline.
JSON records `functions_checked = false`. Bare `verify` and text promotion
retain their function checks; `--data --functions` requests the old combined run.
Regression tests fail if the function pipeline, unshare preflight or function
cache/baseline writer is reached by a data-only check.

### Known-binding policy disabled warm verify result caches (2026-10-17)

`prepare_entries` skipped `load_verify_cache` whenever `check_known_bindings`
was true. All Guild targets enable that safety check, so every annotation
entered object extraction/comparison again even when the object cache hit.
The compile cache itself is healthy: the CLI reports 69,890 entries (~200 MiB).
Filesystem blob count is not cache-entry count because small objects live in
SQLite; no hit-rate estimate should be inferred from that blob count.

Fixed: load the result cache and admit a row only if its recorded relocation
bindings still resolve to their recorded addresses in the current catalog.
The public COFF API `binding_evidence_current` shares the operand resolver;
source/compiler/header/context/binary identity checks remain necessary. Legacy
or incomplete evidence misses, and changed, newly resolved or disappeared
symbols miss. Unchanged cached conflicts remain failures, not passes. Tests
exercise a warm hit and rejecting catalog controls; no global metadata hash
is used, so writing STATUS does not invalidate every function.

### Oversized MSVC batches fell back to per-file containers (2026-10-17)

A 4,002-file cohort produced a 36,030-character command, beyond Wine's
32,767-character CreateProcess limit. `compile_batch_objs` now moves overflow
source arguments into a response file, using MS C-runtime quoting and leaving
a readable source on argv because the pinned image wrapper requires one.
If flags themselves overflow, a separate flags response file preserves their
position before that source; no source/flag reordering is assumed harmless.
Small MSVC and POSIX batches retain their argv. Response-file write errors
remain explicit, with no compiler invocation against an absent file.

Mocked stress regressions cover large cohorts, quoting, leading @ filenames,
flag ordering and write failure. A bounded two-source PP probe produces
identical objects through direct argv and the response-file path. No library
was patched and no full client rebuild was used to claim this result.

### Retired providers block reference binding (2026-10-17)

After rebinding Gold's lookup to the shared client C translation unit,
`source rename fcn_005a8600 GOLD.0x005a8600 --dry-run --json` still rejected
the old, explicitly retired definition. Source selection already excludes
that historical-only translation unit, but reference binding scanned it as
an active provider. Ignore historical-only source files in this operation;
preserve headers and files retained by any function, data or support binding.
Do not rewrite the retired text. Regression tests exercise preview/apply and
a file retained by another target: `pytest tests/test_rename.py -k
reference_binding_leaves_retired_sources_unchanged`.

### Private static data placement through selected COFF operands (2026-10-17)

Guild's zlib `inflate_trees_fixed` matches 46 native bytes and references four
private static objects totalling 4,360 bytes on both clients. Those objects
also match the current raw builds, but MSVC's maps list the public helper and
omit `_fixed_bl`, `_fixed_bd`, `_fixed_tl` and `_fixed_td`. Image-only data
verification correctly finds no named placement and reports drift at the
reference addresses; it cannot show the actual displaced private objects.

A bounded experiment uses the existing COFF/map/PE APIs: require a unique
selected public helper, compare its complete encoding with all COFF operands
applied, derive the private DIR32 targets, check their source-defined extents
and complete payloads, and reject shifted data. Evidence and replay:
Guild `.scratch/goal90-fixed-trees/prove-raw-data.py` and `raw-data-proof.json`.

Proposed capability: an admitted source-object/link-input manifest can supply
these scoped private symbols to placement analysis. Preserve source/TU and
compile-input identity; reject conflicting sites, ambiguous providers, changed
encodings and missing objects. Do not scan for equal bytes, create public
replacement globals, fabricate map rows or start compilation from image-only
verification. The local proof does not record a data-verification verdict or
establish native placement/original archive selection.

### Relative metadata roots reused another project's path (2026-10-17)

Final-suite onboarding reruns redocumented two existing stubs when earlier
in-process commands had cached `load_metadata(Path("."))` under a different
working directory. `_resolved_metadata_path` keyed its memo by the raw directory
spelling, so a chdir could keep reading that previous project's store. This is
a correctness bug, not a reason to disable metadata caching.

Fixed by making the memo key absolute before the expensive, still-memoized
symlink resolution. Two deterministic regressions create different stores and
switch working directories using both `.` and a relative subdirectory. Both
read the previous project's value before the fix and the current one after it.
Replay: `uv run --frozen pytest tests/test_metadata_hotpaths.py tests/test_onboarding.py`.

## Extend comparison scaffolds from actual COFF references (2026-10-18)

Selecting an existing shared source provider can introduce a few undefined data
symbols after the saved unresolved-link log. `build symbol-stubs` accepts linker
logs but no explicit COFF/symbol input or preserving append. Regenerating the
whole existing scaffold can alter unrelated inferred signatures; inventing new
LNK2001 lines would falsify evidence. A reusable explicit-symbol/COFF input and
reviewed preserving refresh could consume real references and declarations while
keeping known library providers excluded. Current bounded use composes public
`generate_stubs` and `collect_extern_info` to append four generated definitions;
no custom parser or canonical owner store. Evidence and replay:
`guild-rebrew/stubs/gold/source-closure.json`, `stubs/README.md`, and
`.scratch/goal91-sound-wrapper/callee-proof.json`. These remain comparison
placeholders, never recovered allocations.

## Select a reviewed set of source files in one verify batch (2026-10-18)

This [follow-up to the October 17 request](#verify-a-reviewed-set-of-source-files-in-one-invocation-2026-10-17)
records a shared-signature/provider repair spanning seven files and 13 bound
client contexts.
CLI verify accepts one file or a whole directory; repeatedly invoking it pays a
full catalog scan per file. A repeatable selected-file option could scope cached
results, size audits and STATUS writes through the same batch pipeline, rejecting
empty or mistyped selections. Current bounded composition reuses public
prepare_entries, run_verification and apply_status_updates with exact expected VA
sets; it writes no parallel status store. Evidence/replay: guild-rebrew
`.scratch/goal93-shared-sound-control/verify-selected.py`. Keep unrelated cache
rows and library-provider filtering intact in any eventual CLI extension.

## Phase comparison-stub retirement with provider reconfiguration (2026-10-18)

Rebinding three Gold identities to existing shared C definitions changes the next
configured source list, but the active frozen Make tree still needs its three
comparison definitions. Removing those stubs immediately breaks the pending
link; retaining them after reconfigure creates duplicate providers. A preview
could compare selected COFF public definitions against comparison definitions,
then stage digest-guarded retirement together with an explicit configure/build
transition. Source or metadata presence alone must not establish an emitted
provider. Never mutate the inputs of a live build automatically.

Concrete evidence: guild-rebrew `.scratch/goal100-video-lookups/scaffold-cutover.json`,
`selection.json` and `baseline.json`; shared lookup/release C providers replace
Gold comparison names fcn_0041f5f0, fcn_0041f9b0 and fcn_0041f9d0. The current
manual phased operation uses the public C AST and hash guards, without adding a
second verifier or provider store.

The same phased preview should cover new COFF data references.
Goal105's recovered Gold initializer needs g_10405e0; its six writes require24
bytes in a comparison scaffold, while the native allocation extent and owner
remain unknown. Composition through public generate_stubs and the C AST stages
that explicit comparison capacity alongside Goal100's three omissions without
editing the live input. Keep comparison capacity separate from managed native
size/ownership. Replay: guild-rebrew `.scratch/goal105-color-init/stage-scaffold.py`.

## Honor sibling maps and missing text-placement failures (2026-10-18)

Problem: `rebrew build check-text-placement --built <isolated client.exe>`
ignored the nonempty sibling MSVC map and looked for objects under the default
project build directory, then fell back to PE exports. Guild's nonexporting
clients reported Gold4558 and TL4988 functions missing and exited 0. The maps
actually identify Gold4557 and TL4988 expected functions, all displaced.
`verify --text` already preferred maps, but also allowed missing functions to
pass its gate when no function was misplaced.

Fixed: sibling maps take precedence in the standalone command. Both placement
paths share parsed function-name conversion, preserving decorations and excluding
data rows. A present empty map remains authoritative. Missing expected functions
now fail both gates, including all-missing output. No layout, artifact bytes or
metadata verdict is inferred from the map change. The existing no-map object
walk remains an estimate; this repair does not prove linker retention from
compilation alone.

Evidence: guild-rebrew `.scratch/goal106-client-cutover/{UPSTREAM-GAP.md,
gold-before-text.json,tl-before-text.json}` and Goal107 regression/replay logs.
Seven assertions fail before the fix. Regression coverage includes a nonexporting
PE plus a sibling map in another directory, authoritative empty/drifted maps,
no-map all-missing failure, decorated names and verify's missing-function gate.
Final review also reproduced a corrupt image hidden by a valid map. Image
validation still precedes map lookup; that regression is covered separately.
Replay: `rebrew build check-text-placement --built .scratch/goal106-client-cutover/completed-before-configure/Europa1400Gold_TL.exe --json --target Europa1400Gold_TL.exe`.


### CMake ignored the selected native unshare runtime (2026-10-18)

Guild already selected `compiler.execution_backend = "unshare"`, but the
CMake CL/LINK/LIB bridge always launched Docker and serialized on its shared
Wine prefix. The project setting now dispatches all three tools through the
existing immutable-image native runner, retaining absolute source paths,
nested build cwd, rewritten response files, image INCLUDE/LIB and clock pinning.
The native helper accepts one same-path writable project mount while rejecting
runtime mount overlap; external include mounts remain read-only. Failure never
falls back to Docker. Explicit Docker/Podman selection also reaches prefix
initialization and timeout cleanup. Existing generated toolchains still work.

CMake carries profile pins, not Rebrew target identities. A future target-scoped
backend capability must carry that identity in generated compile/link rules;
this change honors the project-level setting and does not guess a target from
an ambiguous shared profile. Object-cache reuse is a separate capability.
Replay: `uv run --frozen pytest tests/test_cmake_tc.py tests/test_unshare.py`.
Project smoke evidence: Guild `.scratch/goal109-unshare-runtime/`.


### Native unshare repeated Wine first-time setup on every compile (2026-10-18)

The admitted MSVC images have an empty `/opt/wineprefix`. A private overlay is
correct for isolation, but it repeated wineboot/registry setup for every CL,
LINK and LIB invocation. Guild full builds exposed dozens of concurrent
`InstallHinfSection` processes and poor throughput. The old rootfs extractor
also replaced archive timestamps with extraction time.

Fixed: timestamp-preserving extraction and a versioned image cache with a Wine
prefix initialized once through the native namespace helper. Initialization
uses the existing writable `/work` mount and waits for wineserver shutdown;
the runtime-state bind guard remains unchanged. Each compiler still receives
its own writable overlay, and seed preparation rejects paths escaping the
owned prepared image. Old image-cache directories remain intact for active
runs. Failed preparation is not published and there is no Docker fallback.
The cached prefix is runtime setup, not a patched compiler or archive.

Regression coverage checks timestamp fidelity, native seed argv, failure
cleanup and an escaping symlink. Existing native isolation and explicit
one-second timeout/descendant tests remain. Normal success-fixture timeout is
20s: a traced static probe exited immediately, but host namespace teardown
waited more than 5s in `exit_group` under concurrent Wine loads.
Replay: `uv run --frozen pytest tests/test_unshare.py tests/test_cmake_tc.py`.
Guild `.scratch/goal110-full-runs/compile-equivalence.json` checks complete
Gold `/ML` and TL `/MT` COFF equality across Docker and the seeded native runner.


### Generated runtime guidance still claimed Docker-only execution (2026-10-18)

The MSVC init constraints and workflow skill still said Docker-only after native
unshare support, and the packaged principles still named retired external build
hooks. Its inventory note also hard-coded a path despite configured overrides.
Update the packaged owners, regenerate checked-in skills, and refresh
projects rather than patching generated copies. Compiler profiles still identify
immutable image filesystems; the configured supported backend selects execution.
Replay: `uv run --frozen pytest tests/test_init.py tests/test_skills_sync.py`, then
`rebrew init --refresh-agents` and `rebrew init --check` in the project.


### Verify no-cache help overstated compiler cache bypass (2026-10-18)

The flag bypasses saved verification verdicts in `prepare_entries`;
`run_verification` still obtains the compiler-object cache. Help and generated
guidance incorrectly promised recompiling every function. Clarify the two layers
without changing execution or clearing caches. A CLI contract regression rejects
the old wording and requires both cache layers to be explicit. Replay:
`uv run --frozen pytest tests/test_cli_contract.py -k no_cache_help_distinguishes`.


### README status graphic from canonical reports (2026-10-18)

Guild's retired progress renderer queried an obsolete coverage database and counted
PROVEN as a byte match. The current CLI has canonical multi-target status JSON
but no README SVG export (`coverage --help` and `coverage report --help`).
A reusable renderer should consume that report, separate EXACT/RELOC C and naked
assembly counts, exclude library/PROVEN verdicts from C recovery, and show raw-file
agreement separately with a snapshot date. Guild now uses only CLI JSON in its
small presentation script; it performs no metadata parsing or verification.
Replay: `rebrew status --all-targets --json | python3 scripts/progress_svg.py`.


### Consider consolidating source provenance stores (2026-10-18)

The Guild user questioned the extra `rebrew-source.toml` beside function/data/type
stores. Its current 61 target-scoped assembly records include addressless helpers,
and its support-file records include headers; moving everything onto VA-keyed
function rows would lose those identities. Consider whether a unified schema or
a coordinated file/definition section in an existing store can reduce maintenance
without duplicating evidence. Any migration must preserve hashes, target scopes,
rename behavior, support purposes, locked atomic writes and stale-evidence lint.
Current readers: `metadata/source_provenance.py`; inspect Guild source metadata
with `rebrew source document-assembly --help`. Implemented in 5.0 by format-3 function `[source]` sections and digest-guarded `source consolidate`.


### Preserve accepted toolchain inputs when upstream removes archives (2026-10-18)

`recompile-toolchains/base-dosemu/Dockerfile` pins two fd35 Debian packages
whose Launchpad files now return 404. Native smoke failed before this dependency
refresh (run `38723898730`) and still fails in run `39102305256`; changing the
version or hash would change the accepted native inputs, not repair availability.
Keep a durable content-addressed mirror for admitted inputs, verifying the
original hashes before recording another URL. Cache extraction may recover the
accepted bytes; rebuilding a similarly named package is not equivalent.

The missing files are `libfdldr35` (librarian `876268288`, SHA-256
`a250e93e6d323d208a7cc2a998bcd03e9510831bf670d2da94eb5f2b6820f49d`) and
`libfdpp35` (`876268289`,
`1baec8711043c75d1e29a4f260e926cb7343c9cc484f8c053970e0e0a7000a2a`), version
`1.11-10003-1714-6fc57bc+202609081621~ubuntu24.04.1`. Launchpad publications
`249343552` and `249343554` record removal on 2026-09-27. Replay the Dockerfile's
URLs with `curl -fIL`, then run `make smoke` in the toolchain repository.
The MSVC server walkthrough uses its separate base image.


### Generated project rules require editable tooling (2026-10-18)

Rebrew 5.0's `AGENTS.md.template` says to use editable canonical Rebrew/Recoverage
checkouts, contradicting normal project environments pinned to released wheels.
Refreshing instructions across 45 projects retained that generated requirement;
the projects must not acquire sibling development checkouts just to run tooling.
Default generated guidance to released packages in the project's pinned
environment and reserve editable checkouts for explicit tooling development.
The generated-output regression rejects the old requirement. Replay:
`make test-one T=tests/test_init.py::TestInit::test_creates_agents_md`.


### LIEF enum diagnostics for valid GNU SFrame ELF headers (2026-10-18)

Public Rebrew 5.1.0 with LIEF 1.0.0 loads a modern GNU-built `/bin/true`
successfully but emits two `RuntimeWarning`s from `_load_elf` in
`src/rebrew/formats/binary_loader.py`. The values are legitimate
`PT_GNU_SFRAME` (`1685382484`, `0x6474e554`) and `SHT_GNU_SFRAME`
(`1879048180`, `0x6ffffff4`), both recognized by the host's `readelf`;
`/usr/include/elf.h` also defines `PT_GNU_SFRAME`. LIEF's enum bindings omit these names; reading
`Segment.type` or `Section.type` returns the exact integer while warning that
it "is not a valid TYPE." The image base, sections and code region still load;
strict warnings-as-errors can instead make the binding raise `SystemError`
with the `RuntimeWarning` as its cause.

LIEF 1.0.0 is the latest published stable release in
[PyPI metadata](https://pypi.org/pypi/lief/json) at this observation. Its
[public ELF API](https://lief.re/doc/latest/formats/elf/python.html) exposes
no integer `raw_type` accessor for segments or sections. `TYPE.from_value`
warns and rejects these integers, and `lief.to_json` renders their type as
`UNKNOWN`, losing the numeric identity. Preserve the existing raw values;
do not add a parallel ELF parser, global warning filter or patched native
library to silence the diagnostics. An upstream LIEF enum addition, together
with a public raw integer accessor for future unknown types, would allow
Rebrew to classify headers without misleading warnings. When available in a
published dependency, cover both GNU SFrame types and another unknown numeric
type, preserve `PT_LOAD` selection and zero file size for `SHT_NOBITS`, and
assert that unrelated warnings remain visible.

Replay on an ELF containing GNU SFrame headers (`/bin/true` on the observed host;
SHA-256 `1573301c316fd6297e2352441a9fb42eca9c32f97b3bb7ae1d45d3362811234d`):

```sh
readelf -lW /bin/true
readelf -SW /bin/true
uv run --frozen python -W always::RuntimeWarning -c \
  'from rebrew.formats.binary_loader import load_binary; print(load_binary("/bin/true").format)'
```


### Lint help described both stores as format 2 — fixed (2026-10-18)

Public Rebrew 5.1.0's `lint --help` still said all identity/state used format-2
metadata after function metadata moved to format 3. The help now distinguishes
format-3 function metadata from format-2 data metadata. A rendered umbrella CLI
help regression checks both descriptions against the writers' schema constants;
the schemas and runtime behavior are unchanged. Replay:
`make test-one T=tests/test_cli_help_copy.py::TestHelpCopy::test_lint_help_names_current_function_and_data_formats`.


### Todo suggested unsupported unshare linked comparison — fixed on main (2026-10-18)

Released Rebrew 5.1.0 suggests `test --linked` for RELOC and postlink work even
when the selected target uses `execution_backend = "unshare"`; the compiler
explicitly rejects that linked runner. Main now preserves those work rows but
suggests `verify --text --raw-link` only when the configured raw image exists,
with an explicit quoted `--built` path and selected `--target`. Without that
image the row explains the prerequisite and carries no command. Docker and
Podman suggestions stay unchanged. This does not implement unshare linked
comparison or claim the raw image is identical; verification must establish it.
The 5.1.0 artifacts remain unchanged. Replay:
`make test-one T=tests/test_todo.py::TestCollectAllIntegration`.

### Generated principles described all metadata as format 2 (2026-10-18)

The packaged `PRINCIPLES.md` still claimed that identity and state use format-2
metadata after function/source metadata moved to format 3. A project with the
correct version-neutral wording thus received W033, and refreshing would
restore the false instruction. The template now refers to managed metadata
without conflating the two formats. A scaffold-refresh regression test rejects
the stale claim; existing drift checks remain unchanged. Replay:
`make test-one T=tests/test_init.py::TestRefreshAgents::test_refresh_writes_skills_and_principles`.

### Source fixtures could overwrite an ancestor project catalog (2026-10-19)

`write_source` preferred a discovered project over its pytest fixture boundary.
With a custom `--basetemp` beneath a real project, lint fixtures changed real
function identities and could retain unrelated earned verdicts. The fixture
helper now respects the session temporary root and rejects projects above its
fixture boundary, while accepting projects created inside it. Regression tests
cover default/custom temporary paths and an inner fixture project. Affected
catalog rows were restored from their prior records through the locked owner;
no replacement verdict was earned. Replay:
`make test-one T=tests/test_source_fixture_writes.py`.

### Temporary layout probes conflict with unshare's private /tmp (2026-10-19)

`rebrew types bind d3.animation-options ... --target Europa1400Gold_TL.exe`
failed with `unsupported/invalid extra mount overlaps runtime mount`. The
generated probe was compiled in place under `/tmp/rebrew-types-*`, making the
compiler request a same-path source mount beneath the runner's private `/tmp`.
Keep the generated source and object workdir separate; its absolute project
header remains served by the existing project mount. Preserve the runner's
mount restrictions. The type-probe regression checks this boundary, and the
real replay validates sizeof 12 and offsets 0/1/2/9 in both client profiles.

### Paging property model accepted non-API numeric syntax (2026-10-19)

The full suite found `raw='1\x85'`: Python `int` accepts the C1 whitespace,
while dashboard paging deliberately accepts only ASCII decimal syntax and
ASCII surrounding whitespace. Keep that API boundary and align the independent
integer model with its documented grammar, pinning C1 whitespace, plus signs,
underscores and Unicode digits as rejected examples. A long leading-zero
prefix then exposed a real bug: 100 zeros followed by 1 incorrectly clamped to
the page maximum. Strip leading zeros before the bounded integer conversion;
preserve fallback/clamping behavior for genuinely large or negative values.

## Ghidra MCP analysis and headless BinSync relay (2026-10-19)

Problem: Rebrew 5.1.0 accepts only `ghidra_backend = "reva" | "cli"`;
bethington/ghidra-mcp exposes a different live-analysis API. A BinSync export
is not itself an import into Ghidra, and a headless MCP process must not be
assumed to run the GUI BinSync integration. Users need a documented, tested
path without creating a competing metadata writer.

Proposed capability: document the separate analysis connection first; if a
structural adapter is needed, add an explicit backend with program/hash guards
and fixture tests for function creation, bookmarks and data-label queries.
Keep field exchange BinSync-primary. Document or implement a tested headless
state relay separately; never treat it as implicit in `sync push`.

Evidence: installed `config.py` restricts `ghidra_backend` to `reva`/`cli`.
Replay `rebrew sync --help` and `rebrew doctor --target Europa1400Gold_TL.exe
--json`; the Guild client has neither a program path nor a state directory.
The community Dockerfile at commit `181935f64a2a754c468420503ef7b57bbe27f64b`
checks out MCP `main`, pins Ghidra 12.1.3 and expects a locally built bridge
image. Do not transplant it as a reproducible supported deployment. Upstream
reference: https://github.com/bethington/ghidra-mcp .

Follow-up trial: both MCP 6.0.0 and REA 6.7.0 need a reviewed entry seed for
TL 0x4b6f00; both return 216 bytes after seeding, but their pseudocode drops the
x87 expression around __ftol. Preserve native ABI/operand checks. Rebrew's
BinSync preview also reports 159 ambiguous private struct names (first header/
source wins) and truncates D3_ANIMATION_OPTIONS before its bitfields despite a
managed, compiled 12-byte binding. Before a bulk headless relay, offer a
reviewed target/context-safe export using canonical type bindings and explicit
unresolved/ambiguous types; do not silently promote partial/first-wins layouts.
Reports: Guild .scratch/ghidra-mcp-trial and .scratch/rea-trial.

### Doctor reported Docker instead of the configured backend (2026-10-19)

The live Guild trial selected unshare but `doctor` reported a Docker runner
without checking namespace admission. All image checks also ignored an explicit
Podman override and inspected the default runtime's image store. Reuse the
configured frontend for image checks, label the selected runner, and run the
existing unshare namespace probe before reporting readiness. No host Wine
fallback is introduced. Replay `pytest tests/test_doctor.py::TestConfiguredRunner`.

### BinSync export repeatedly stats unrelated source files (2026-10-19)

The Gold TL export took about seven minutes with 7,246 C files. A bounded
100-function freshness profile spent 9.21 seconds in include lookup: each
unresolved host CRT include checked every directory entry's file type before
comparing its name. Filter names first using `os.scandir`; retain live lookup,
case folding, directory precedence and reached-header freshness. The same
profile's lookup time falls to 0.60 seconds. Export also built and discarded a
global projection before the canonical sync projection repeated its full scan;
remove that dead pass. Regressions verify unrelated files are never stat'ed,
late case-folded header creation and edits remain visible, and global export
uses one complete scan. Replay:
`make test-one T=tests/test_compile_cache.py::TestHeaderDependencyHash` and
`make test-one T=tests/test_binsync_export.py::TestBinsyncExportGlobals`.

### BinSync type export requires complete, unambiguous layouts (2026-10-19)

The Gold TL push preview selected the first of 159 conflicting private struct
names, and exported the known prefix as a complete struct when a bitfield or
unknown member stopped layout. `D3_ANIMATION_OPTIONS` is compiler-bound at 12
bytes, but the byte-member model stops before its bitfields: size evidence
cannot supply their bit positions. Export now refuses incomplete/conflicting
layouts, preserves incoming state and shared history, and keeps local typedef
widths in their defining file. Conditional/block scope is refused rather than
hoisted. Multiple field declarators no longer silently lose earlier members.
Enums/typedefs also refuse conflicting and unresolved-scope names; unknown
explicit enum values no longer become invented sequential values.
Replay: `make test-one T=tests/test_binsync_export.py::TestStructLayouts`.

Remaining capability: project/target/TU-aware type export should reuse the
configured compiler's preprocessing/layout evidence, retaining include packing,
conditional definitions, aliases and bitfield storage/positions. BinSync's
byte-offset member map cannot losslessly hold several bitfields at one offset;
choose a documented representation or decline that type rather than fabricate
members. Fresh managed bindings can constrain size and explicit non-bitfield
offsets, but do not establish the missing members or a namespace for colliding
private names. The present pure-source model does not follow includes and
continues to model 32-bit MSVC; no live compiler probe is run during a preview.


### Short blocker text asserted import origin without evidence (2026-10-19)

Guild's blocker-backfill review exposed a size-only provenance claim:
`blocker_reason("msvc", 6, "")` returned
`IAT import thunk / jump stub — not a decomp target`. The same helper handles
new intake functions and existing source-bound STUBs in
`rebrew source document-unmatched --backfill-blockers`; neither caller supplies
native import/jump evidence. `todo` treats `not a decomp target` as an explicit
exclusion, so this guessed reason also hid small game bodies from normal work.
An absent size (zero) took the same branch.

The size branch now records only a short body or unknown size awaiting native
review and decompilation. Actual import/library attribution still needs native
evidence; existing blockers are preserved rather than silently rewritten.
Regression replay, without a compiler or toolchain runner:

```
pytest tests/test_intake.py::TestBlockers \
  tests/test_intake.py::TestIntake::test_full_intake_writes_project \
  tests/test_document_unmatched.py::TestDocumentUnmatched::test_backfill_small_game_stub_does_not_claim_import_origin
```

The regression covers helper sizes zero/one/six/eight, an eight-byte intake
function and a six-byte existing game stub with no import evidence.

### Single-function test entered an unnecessary SIZE transaction (2026-10-19)

Guild's `test --source-targets` checks repeatedly entered two locked function
store transactions: `test.py` unconditionally called `update_field("size", ...)`
even when the selected binding already stored that size, then persisted the
comparison status/evidence separately. Its roughly 12 MB TOML store makes the
extra parse/validation expensive and delays other writers. A `--fix-sizes`
correction also wrote SIZE twice within the same single-function invocation.

The final size writer now runs only for a missing/different size or a different
explicit VA, and owns corrected-size persistence as well. Explicit `--size`
previously replaced the in-memory binding size during lint; validation now uses
a dataclass copy so the stored value remains available for this decision.
Missing/changed explicit sizes still persist, and the STATUS/verification
pipeline and its promotion policy are unchanged. Existing metadata writer APIs
are sufficient; no batching feature or storage-backend change is needed.

Replay without a native compiler:

```
pytest tests/test_test_helpers.py::TestSizePersistence \
  tests/test_test_helpers.py::TestFixSize
```

With compilation mocked but real metadata writes, the regression observes zero
SIZE writer calls for unchanged inferred/explicit sizes, one for missing/stale
explicit sizes and a new explicit VA, and one instead of two for an accepted
`--fix-sizes` correction. It also checks that the expected verdict persists.

### Reference-binding rename omitted its reviewed input digest (2026-10-19)

Guild's `rebrew source rename fcn_004ec960 GOLDTL.0x004ec960 --dry-run --json`
previewed caller edits without `input_digest`: `plan_function_reference_binding`
never populated `input_hashes`, and the CLI restricted `--expected-digest` to
reference-ownership renames. Review could not guard those exact inputs.

Reference bindings now reuse the existing rename context/source snapshot and
apply guard. The preview includes its digest, and optional guarded apply rejects
changed caller, header dependency, destination or managed store before writing.
The destination definition, identity and verdict remain unchanged. No additional
metadata or native-binding claim is introduced.

Replay without a native compiler:

```
pytest tests/test_rename.py::TestReferenceBindingDigest
```

### CMake CL driver bypassed the object cache (2026-10-19)

Guild admitted two shared Gold sources through per-source CMake flag export.
Unix Make lists target-wide flags.make as a prerequisite of every object, so
that table change requested 4,458 Gold and 4,847 TL compilations even where the
individual argv and source were unchanged. cmake_tc.driver_main dispatched the
native tool unconditionally, unlike test/verify's compile_to_obj cache path.
The staged test objects cannot replace real CMake outputs: paths, defines and
flags (including /MT versus /ML) can differ.

A narrow driver cache now reuses the existing cache backend, flag/dependency APIs
and C AST parser in a separate domain. It captures source and leaf-header bytes,
rejects unresolved/unsupported inputs and side effects, pins the immutable image
used by the actual unshare run, and replays exact successful object/diagnostic
receipts only while before/after inputs agree. Content guards cover preserved
mtime/size edits; the old stat-only header key is not presented as content proof.
Complex /D bodies also bypass: a macro can inject __pragma(include_alias(...))
before a literal include despite ordinary source/header bytes. Both joined and
split define payloads are restricted to simple identifiers/integer values.
Nested include search, image-only SDK reconstruction, response files, mutable
shared Wine prefixes and other compile modes remain uncached. The driver reads
cache configuration through the same extracted settings owner as full config,
without per-object binary layout analysis or its incidental diagnostics.

Replay without a native compiler:

```
pytest tests/test_cmake_cache.py tests/test_cmake_tc.py tests/test_compile_cache.py tests/test_config.py
```

Guild evidence: .scratch/cmake-driver-cache-audit/findings.md and key-costs.json.
The first regression dispatched the old mocked runner twice; the guarded path
restores a removed object and identical stdout/stderr with one dispatch. Serial
native controls on plain SP5 `/MT` and Processor Pack `/ML` preserve complete
COFF bytes, timestamps and diagnostics against uncached controls. Hot calls
dispatch no compiler; same-stat source/header edits and changed flags miss.
These bounded controls do not establish a whole-build speedup or raw-image match.
Cache bytes are staged privately and inputs rechecked before atomic publication.
Rejected candidates never touch the prior output; no rollback can fail or lose
it. Eight regressions cover input changes, staging/snapshot errors and failed
publication followed by failed compilation, with and without a prior object.


### Literal include resolver misses multicomponent case-insensitive precedence (2026-10-19)

The shared compiler/cache.py _find_in_dirs case-fold fallback handles only a
single filename. With source `#include "dir/api.h"`, an earlier quoted source
directory containing `DIR/api.h` is skipped on a case-sensitive host, while a
later /I directory's exact `dir/api.h` is selected. Wine may instead read the
earlier file. This can hash the wrong dependency bytes; matching a later exact
path does not establish the compiler's input closure.

Replay without a native compiler:

```
pytest tests/test_cmake_cache.py::test_multicomponent_casefold_ambiguity_bypasses_driver_cache
```

That driver regression failed before admission repair (one cached invocation
instead of two uncached invocations). The narrow driver adapter now bypasses
non-leaf literal spellings, including directory separators, absolute/drive and
traversal paths. The shared resolver repair is recorded under
[nested include casing](#nested-include-casing-tracked-the-wrong-search-root--fixed-2026-10-19).
Its broader path support does not widen the driver's deliberately limited
admission policy.

### Multi-target verify receipts and compare baselines evicted siblings (2026-10-19)

Guild's sequential Gold -> TL per-file verify reported that the shared
`.rebrew/verify_cache.toml` belonged to another target/compiler and preserved
none of 5,019 excluded VAs. The resulting TL cache had seven entries. The
identity guard correctly refused foreign results, but every target wrote the
same root-scoped file, making alternate-target verification cold and removing
status/todo's current cache view. `verify_baseline.toml` had the same collision:
a sibling's full verify made `--compare` skip a foreign-target baseline.

Existing path owners now isolate both files for multi-target configs under
`.rebrew/targets/<sha256-of-exact-target-name>/`. Untouched single-target projects retain
the root paths. Once created, a target namespace remains selected if siblings
are removed; dangling selected symlinks never revive a legacy file. Locks, cache
schema, compiler/binary checks and per-entry input checks remain unchanged. An absent isolated file may read an identity-matching
legacy file; the first actual writer preserves its selected target's rows in
the new file without moving/deleting legacy data. Existing isolated files are
authoritative even when stale/corrupt, so fallback cannot resurrect old results.
Coverage imports/freshness/invalidation use the selected target path as well.

Replay without a native compiler (all verification stages in these regressions
are mocked; cache/baseline readers and locked writers are real):

```
pytest tests/test_target_result_cache.py
```

The Gold -> TL -> Gold scoped-refresh and alternating-baseline cases both
failed before this repair. The compare CLI regression observes a Gold
regression after TL saves, rather than skipping its foreign baseline. Additional
controls cover legacy migration, same-VA verdicts, target-name path safety,
promotion patches, coverage inputs and unchanged identity rejection.

### VC6 Ninja builds need verified header dependency tracking (2026-10-19)

Ninja could avoid Make's target-wide `flags.make` rebuilds, but switching the
project generator is not yet safe. CMake 4.4.4 only enables MSVC `/showIncludes`
tracking above MSVC 1300; these projects use VC6. A real plain-SP5 probe reports
CL 12.00.8804 and D4002, ignoring `/showIncludes`. It compiles a nested-header
value correctly but emits no include paths. Processor Pack was not probed.

Establish a supported dependency source and Wine-to-host path mapping before
adding Ninja guidance. Prove direct/transitive header invalidation and a no-op
rebuild, then compare the isolated server's complete raw image. Do not fake the
compiler version or disable dependencies. Evidence: Guild's
`.scratch/vc6-showincludes-probe/`; no generator/configuration change was made.

### Metadata writer validation cloned the complete store twice (2026-10-19)

One Guild source-binding dry-run took 71.43 seconds under cProfile against its
12 MB, 11,774-row function store. `load_metadata_for_write` accounted for
70.29 seconds: tomlkit parsing took 26.17 seconds and two `parse_metadata_doc`
validation calls took 43.79 seconds, largely deep-copying syntax-preserving
rows into results the validators discard. Source discovery and parsing took
less than one second; this was not an O(N²) source-reference scan.

The shared parser now permits validation callers to avoid detached row copies,
while its default still returns detached rows. Writer validation retains every
per-fragment and merged schema/duplicate check, roundtrip documents, storage
owners, locks and atomic writes. The remaining syntax-preserving parse cost is
separate; no store cache or selected-row validation bypass was introduced.
Regression controls forbid validation row clones and retain malformed input,
fragment collision and ordinary-reader detachment checks.
The same profiled dry-run after this change took 29.16 seconds; both validation
passes still ran, now taking 0.57 seconds combined. These are instrumented
single-run observations, not an unprofiled performance guarantee.

Replay from Guild with the tooling-development checkout on PYTHONPATH:
`env -u PYTHONOPTIMIZE python -m cProfile -o .scratch/source-binding-profile/profile.pstats .venv/bin/rebrew source binding rebind 0x472380 src/Develop/Units/d2.v1/d2_SetElementValue.c --target Europa1400Gold_TL.exe --name d2_SetElementValue --symbol _d2_SetElementValue --reason 'Read-only profile of unchanged binding' --dry-run --json` (standard mode, `PYTHONOPTIMIZE` unset: the shipped interpreter; `python -O` strips asserts and measures a different program, so `-O` profiles cannot stand in for shipped-mode figures).
The already-current binding is refused after the measured loading path; no
identity/verdict/store edit is requested. Guild evidence and profile tables:
`.scratch/source-binding-profile/REPORT.md`, `profile.pstats`, `profile-top.txt`.

### Valid va_arg pointer types blocked guarded source rebinding (2026-10-19)

Guild's measured d2_SetElementValue definition could not be bound: the C parser
recognized its definition/signature, but function_definition_hashes returned no
hash because tree-sitter treats `va_arg(ap,char*)` as an ordinary expression
call and marks the type operand's star as ERROR. Relaxing all body parse errors
would admit malformed definitions and weaken binding guards.

The definition-hash parser view now recognizes actual va_arg call nodes,
validates their second operand separately as a C cast type, and substitutes a
same-coordinate expression only for structural validation. First-operand and
surrounding errors remain errors; original bytes still supply the body hash.
Nested va_arg calls are processed before containing type probes, using the
normalized bytes so valid sizeof expressions in pointer-to-array types pass.
Tests cover pointer/qualified/struct/typedef/function-pointer/array-pointer
variants, duplicate definitions, UTF-8 offsets, literal/comment text, malformed
syntax and real source binding CLI preview plus digest-guarded apply/refusal.
Replay: `pytest tests/test_source_provenance.py tests/test_source_binding.py`.
No compiler or target-specific type default is needed for this parser repair.

The adapter only visits call nodes exposed by tree-sitter. A valid nested call
hidden by its type interpretation still leaves a false-negative capability gap:
`function_definition_hashes("void f(int id, ...) { va_list ap; va_arg(ap, char (*)[sizeof((va_arg(ap, char*)))]); }")`
returns no hash. Supporting such grammar-invisible macro types needs a separate
parser capability improvement; this repair does not relax malformed-body
rejection or claim support for every valid C macro type expression.

### Canonical variadic contract reconciliation remains unsupported (2026-10-19)

The same measured Guild setter integration spans 62 caller contexts, seven
existing canonical-header users and two provider contexts. Existing
`types reconcile`/source_contracts.reconcile_contract explicitly rejects a
prototype containing `...`, so it cannot publish the reviewed canonical
`void __cdecl d2_SetElementValue(int id, ...);` declaration. This integration
thus requires explicit reviewed source edits rather than a supported
variadic reconciliation plan. Conditional payload count/type depends on native
widget kind/flags; inventing fixed arguments or defaults is not a valid substitute.

A future capability should preview/apply an explicitly reviewed variadic
signature with the existing source snapshot/digest and rollback writer, retain
per-context payload-type/arity uncertainty, and require caller verification.
The current parser bugfix does not implement that separate feature or claim
that accepting a variadic declaration proves any caller's va_arg contract.
Concrete reproduction: provide the above canonical prototype to
`types reconcile`; current response requires a non-variadic reviewed prototype.

### Extras preflights ignore the selected uv environment (2026-10-19)

A normal writer-validation commit in a fresh Guild upstream worktree failed
before mypy despite a complete existing `UV_PROJECT_ENVIRONMENT`. The Make
preflights checked only local `.venv` before choosing system Python, and
`tools/require_extras.py` independently hard-coded that same directory.
Both checks now honor the explicit environment, resolving relative paths
from the project root; diagnostics name that selection. Keep the probes
read-only: an absent selection is reported without calling `uv run`, creating
an environment, or accepting a different local `.venv`. Installed groups are
still checked, including the warning-only single-test path.

Regression replay: `pytest tests/test_ci_pins.py::TestRequireExtras`. Thirteen
new cases failed before the fix; all 23 focused cases pass after it. Real
`ensure-extras`, `ensure-test-extras`, and `warn-test-extras` also pass with
both absolute and relative selections of the existing complete environment,
`UV_NO_SYNC=1`, and `UV_OFFLINE=1`, without creating local `.venv`. This fix
does not install dependencies or change the extras required by the gates.


## MSVC scaffold calling-convention preservation (2026-10-22)

Status: calling-convention preservation is already implemented in `gen_stubs`;
conflicting fastcall signatures require separate translation units. The CMake
recipe-batching proposal below remains open. Replay: `pytest tests/test_gen_stubs.py`.

Guild's current GoldTL raw link exposed a symbol-stub generator defect:
`@Name@N` unresolved references were emitted as cdecl, causing both missing
fastcall exports and duplicate cdecl definitions. Some callers request two
fastcall byte counts for the same C name. A cdecl reference can also encounter
a stale fastcall declaration during the whole-source extern scan.

Repair: preserve the requested decoration, refuse conflicting fastcall
signatures in a single C translation unit with an actionable error, and let
the project generate those comparison placeholders in separate TUs. Add unit
controls for zero/odd byte counts, matching and conflicting declarations and
mixed decorations. No native ABI or recovered-body claim follows from a stub.
Guild replay/evidence: `.scratch/linkable-clients-20261021/`, especially
`build-final.log`, `build-linked.log`, `abi-split.json` and the two generated
stub TUs. This is a generic generator fix, not a project alias workaround.

CMake build throughput also needs a supported batch path: the existing driver
accepts multiple source inputs and response files, but generated Make recipes
launch CL once per TU. Guild's 9401 selected recipes compiled in 63 batches
with their unchanged per-file options and absolute source paths; 2229 controls
matched all non-CodeView sections and relocations. The one-shot experiment is
`batch_objects.py` in the same receipt directory. A reusable command should
preserve actual recipe contexts, handle duplicate basenames, validate inputs,
retain diagnostics and leave CMake's normal link in charge. This experiment
is not a new permanent project build tool.

## Clear a per-row CFLAGS override — implemented (2026-10-24)

Status: implemented in Rebrew 6.0.4 as `source clear-cflags FUNCTION`. Use `--va`
to disambiguate a multi-function file and `--dry-run --json` for a read-only
preview. The locked writer removes only CFLAGS, preserving identity, earned
verdicts and comparison history; repeating it is a no-op. Existing
`diagnose config SOURCE --json` explains the effective flags after removal.
No separate flags-resolution command or comparison run is needed.

Evidence: Guild round 8 reverted `/G6` overrides on `0x00509480`, `0x0043a720`
and `0x004fa750` through an internal API because the CLI lacked this operation.
Replay: `pytest tests/test_source_cflags.py`.

## Resolve calls to statically linked LIBRARY members (2026-10-24)

Status: open; the proposed name/size-only and unchecked-external-operand
shortcuts are rejected. Trusted callee resolution already accepts binary-bound
complete-object `library review-native` receipts. The remaining CRT-helper
graph requires complete native operand evidence, not a weaker acceptance rule.

**Problem.** A reconstructed game function that calls a statically linked CRT
member cannot reach EXACT in the object compare: the call's REL32 operand is
reported `UNRESOLVED` with `bound_va: null`, so the slot stays masked and the row
caps at RELOC. The metadata row for the callee exists and is correct
(`GOLDTL.0x0064fde9`, `kind = LIBRARY`, `symbol = _realloc`, file
`src/library_goldtl_libcmt.h`), and `rebrew library match --lib
LIBCMT.sp5.LIB --va 0x64fde9` proves a unique whole-object match against
`build/intel/mt_obj/realloc.obj`. The resolver's callee name-to-VA catalog
apparently only carries FUNCTION/STUB rows, so the LIBRARY row never binds.

`library review-native` cannot close the gap either: the strict complete-object
proof rejects `realloc.obj` with `unresolved strict native operand: $T17352`
because the member calls sibling CRT helpers, so a library member that is real,
proven and statically linked can never supply a bindable name.

**Proposed capability.** Include LIBRARY-kind rows that carry a complete native
size in the callee name-to-VA catalog used by `test`/`verify` relocation
validation (a `LIBRARY` row with `symbol` and `size` is enough to validate
`REL32` operands; no byte claim about the callee is implied). Alternatively let
`library review-native` accept a documented `--allow-external-operands` for
members whose callees are sibling library members, recording the same evidence
the `--resolve-callees` path already reports.

**Evidence.** guild-rebrew round 8: `0x0051ecf0` reaches 1145/1145 bytes with
48/49 relocs validated, exactly one `_realloc` -> 0x64fde9 unresolved; the twin
`0x00522510` sits RELOC for the same call. Setting the LIBRARY row's size to the
measured 815-byte extent (ret at 0x650117, next prologue at 0x650118) does not
change the resolution.

## Native archive matching without a source claim — already implemented (2026-10-24)

Status: already implemented as `library match --va 0xVA --lib archive.lib
--json`. Single-VA matching reads the native binary directly and uses a stored
size when available. It does not require a FUNCTION identity, source file or
project-owned body; `--stock-lib` and `--resolve-callees` remain available.
No additional `--native-only` selection mode is needed.

The result is relocation-masked candidate evidence. Ambiguous names remain
candidates, with no chosen symbol or metadata write; a candidate is not a
verified provider or trusted native callee. An unmatched address does not prove
that a source claim is required.

Evidence: Guild round 10 `.scratch/gold-f/tl-bind-band-report.txt` found no
matches at 20 D3DX8-band VAs. Identifying those bytes still requires the correct
archive/member evidence; existing source registration/rename rules should not
be weakened to manufacture a claim.
Replay: `pytest tests/test_lib_match.py::TestLibMatch::test_address_only_native_match_needs_no_source_claim`.

## Stale CMake Rebrew executable selection — implemented (2026-10-24)

Status: implemented in Rebrew 6.0.4. Generated toolchain files discard a previous
`_REBREW_EXECUTABLE` cache entry and resolve Rebrew again on configure. An
absolute `REBREW_EXECUTABLE` environment override selects an install explicitly;
a missing override path produces an actionable configuration error.

Regenerate older toolchain files and reconfigure after moving/removing a uv
environment. Existing build recipes retain their configured executable until
then; no silent switch of compiler installation happens midway through a build.

Evidence: Guild round 13 `build-goldtl-audit` retained a vanished Rebrew venv
path and failed compilation until its cache entry was repaired.
Replay: `pytest tests/test_cmake_tc.py -k generated_toolchain`.

## Mixed-width proof comparisons — implemented (2026-10-24)

Status: implemented in Rebrew 6.0.4. Claripy failures during state comparison or
satisfiability checks return `proven: false` with an explanation, instead of a
traceback. A four-byte watch returning incompatible symbolic widths is
inconclusive; zero-extending a shorter observed value would not establish the
unobserved bytes and could produce a false proof.

Evidence: Guild GoldTL `prove 0x57d0d0 --watch-va ...` with 43 watched addresses
raised `ClaripyError: Casting error: BV size mismatch` in `_compare_state_pairs`.
Replay: `pytest tests/test_prove_memory_watch.py::TestCompareStatePairsRealClaripy`.

## Server data placement without invented symbols (2026-10-25)

Problem: Guild's raw server image is byte-identical, but 138 of its 547 data
records remained VERIFIED-only: 123 inventory spans, 13 aliases, two other
records. Private CRT variables do not appear in the public linker map; spans
are intervals, not allocations. Replay: `rebrew verify --data --raw-link
--target server.dll --built build/server.dll --link-map build/server.map`.

Implemented: use map-selected COFF sections whose fixed bytes match the raw
link to read applied DIR32 bases; reject unsupported fixups, changed sections,
ambiguous names and conflicting bases. Explicit bounded backing relationships
locate interior views. Section-relative coordinates locate complete layout
intervals without adding storage or owners. A literal's name still requires
reviewed binding evidence. The complete raw image remains a separate check.

## Attribute identified library rows that carry no recorded extent

`rebrew status` reports `NO_FUNCTION` bytes for every identified LIBRARY row
whose metadata SIZE is 0. A 1,720-row project shows 96,985 unattributed `.text`
bytes concentrated in 39 gaps (45,554 bytes) between such rows and the next known
start; the declared library bands contain 1,585 of those rows. The rows identify
native D3DX8 and LIBCMT symbols from an audit link map, but no CLI writes an
extent for them, so their bytes fall through the accounting although the
native symbol boundary is known.

Proposed capability: when a LIBRARY row has no recorded SIZE, derive its span the
way annotated bodies already work, from its start to the next known start
(row or inventory) inside `.text`, and bucket those bytes as LIBRARY rather than
unattributed. Print the derived span count so the rule stays visible, and never
let a derived span overlap an inventory-backed row (a coarse inventory function
that already owns the bytes wins). Replay: `.scratch/gold-o/nofn/REPORT.md` in the
guild-rebrew project, `rebrew status --json` before and after.

Related gap: `rebrew binary repair-extents --add-missing` refuses a missing
library start whose span would overlap a coarse inventory extent
(`0x41e555+6 overlaps inventory extent 0x41e530`), which blocks 124 of 142
candidate starts. Splitting a coarse inventory function at native symbol
boundaries needs its own reviewed operation before those rows can own extents.

## .text data spans are not attributable

Rebrew 6.105.1 addressed status accounting, including verified bytes in
inventory gaps against the configured raw link. Rebrew 6.105.2 added the
live and exported section views. See the [implementation record](#account-for-evidenced-data-inside-executable-sections).

Discovery reports inline jump/dispatch tables inside `.text` as function entries. A
project can retire the erroneous function row and classify the bytes as a `DATA`
span, but `rebrew status` reported the span as NO_FUNCTION in this replay. Its code
accounting only accepted function entries, and re-adding the inventory entry while
removing the function row produced NO_SOURCE 1. Needed: an inventory entry kind (function vs
inline data/span) or status attribution for `.text` data rows, so reviewed inline
tables can be classified without a placeholder function row.

Replay: reconcile 0x61871f (171 bytes, entries 0x618461/0x618284/0x6181b4/0x618235,
preceded by `ret 4` at 0x61871c) as a data span in the guild-rebrew project and run
`rebrew status -t Europa1400Gold_TL.exe --json`.

## `rebrew diff` has no `--size` and compares a stale stored extent (2026-10-26)

`rebrew diff <file>` takes no `--size` and compares the compiled object against the
row's stored size. When a row's stored size is smaller than the native inventory extent
(a truncated claim, or a row that lost its size in an earlier repair) the diff silently
compares only that prefix and reports agreement the native function does not have.
Measured case: GOLDTL 0x4f8d90 has an inventory extent of 208 bytes but a stored size of
39, and `rebrew diff` compared 39 bytes while `rebrew test --size 208` reported the real
residual.

Proposed: accept `--size` on `rebrew diff` (same meaning as on `rebrew test`), and warn
when the stored size differs from the inventory extent so the stderr message names which
extent was compared. `rebrew test` already accepts `--size`.

## `data layout converge` can overshoot the byte match on a second cycle (2026-10-28)

`converge_layout` sizes each TU's `_dlead_` pad from where that TU's first
metadata symbol lands, which is a relative-offset objective, not the whole-image
byte match. In the guild-rebrew TL build the first cycle moved a 0x1456e pad to
0xf66e (delta -0x4f00); the rebuilt image's same-offset byte match fell from
161,511 to 157,424 while a second cycle then reported no adjustments. The fixed
point is real, the direction of the last step was not.

Proposed: let converge report the predicted direction and stop when the
measured whole-image match drops, or accept a `--check-bytes` that compares the
built image before/after a cycle. Until then, keep the previous pad sizes and
check the byte match between cycles.

## `build symbol-stubs` gives alias data rows their own storage (2026-10-29)

`rebrew build symbol-stubs` works from unresolved linker symbols and knows nothing
about the data store, so an alias row becomes a second definition. (Current: the
linker-error path still ignores alias rows; `--update-data-symbol` refuses alias
and span rows.) In the
guild-rebrew client store `GOLDTL.0x007f4c00` is `name = "g_7f4c00"`,
`storage_kind = "alias"`, `link_symbol = "_g_current_year"`, in a region the
reference reaches through `_g_current_year`. The generated stub TU defines both
`int g_7f4c00 = 0;` and `int g_current_year = 0;`, and the object's references to
`g_current_year` stay unresolved at compile time, so the diff engine prints
`mov edx, dword ptr [0]` against the reference `mov edx, dword ptr
[_g_current_year]`. The 332-byte stub `fcn_00558220` and the 299-byte
`fcn_00565980` are both blocked on that mismatch.

Proposed: consult the data metadata when emitting definitions. An alias row gets
no storage; the storage is spelled with the linked symbol name and the extent the
rows covering its address imply (here 14 bytes for `_g_current_year` plus the
0x7f4c04/08/0c views). Replay: `uv run rebrew build symbol-stubs -o <out>` for
the guild-rebrew `Europa1400Gold_TL.exe` target and check that `_g_7f4c00` and
`_g_current_year` cannot both be definitions.

## Linker control over archive member order (2026-10-29)

The guild-rebrew reference places its CRT and D3DX code as a 528 KB block whose
member order no project input can currently reproduce. `build order-sources`
sorts the project's own objects by first VA, and `/ORDER` only reorders
contributions inside a section (it put 0 of 5,180 functions at their reference
VA in a measured attempt). `/INCLUDE` forces a member in but does not set
extraction order: an ordered 279-symbol list left the library region at the same
10,437 matched bytes and the same median delta.

Feeding the used members as explicit `.obj` inputs works at the link level (an
explicit `d3dxmath.obj` landed 901 bytes from its reference VA), but the order
still depends on per-member reference VAs. Whole-object byte search located only
101 of 195 LIBCMT members because COMDAT members are not stored contiguously in
the reference, and 71 members could not be located at all.

Proposed: a `build library-order` command that, for the configured libraries,
locates each member's functions in the reference image (relocation-masked,
function granularity for COMDAT), emits the explicit member object list in
reference order, and reports members it cannot place or that the reference does
not link. Replay: extract the guild-rebrew LIBCMT members with
`rebrew build driver lib -- /EXTRACT:<member>` and run the locator against
`original/Europa1400Gold_TL.exe`.

## `diff` does not name the candidate relocation on unresolved calls (2026-10-29)

An unresolved relative call shows as `XX call 0xfffefd60 || call 0x2b3` with no
callee name, so a caller cannot tell which source call is unresolved without
compiling the TU and parsing the object relocations. Ten guild-rebrew NEAR rows
were blocked on exactly this: each called `gm_AddObjekt()` where the reference
calls `gm_FindNextFilteredEntity` (`0x503e80`), and the diff never said so.

Current: the JSON row carries `candidate.relocations[].symbol`; the text line can
still show a bare address. Proposed: for an `XX` call whose candidate operand is a
relocation, print the relocation's symbol name and target VA (or `unresolved`). Replay: run
`rebrew diff 0x00501d20 --json` on the guild-rebrew project and read the `XX`
instruction entry.

## Audit forced archive members against the reference image (2026-10-30)

A hand-written `/INCLUDE` list (guild-rebrew's `d3dx8-includes.rsp`) was filtered
against the reference import table, so it forced 13 archive members the
reference does not contain, adding about 190 KB of code and pushing every later
section off its offset. A byte-presence test (relocation-free 24-byte window, then
>=85% of the member's non-relocation bytes matching at the located VA) found the
13 absent and 2 present.

Proposed: `rebrew library audit-includes <rsp> --built <image>` that, for each
forced symbol, extracts or identifies its member and reports present, absent, or
unknown against the target image, with the located VA and match ratio. Replay:
run the lookup in `.scratch/organize/strong_presence.py` from guild-rebrew and
compare with `wide` membership.

## Measure and emit section-content alignment pads (2026-11-01)

guild-rebrew raised its same-offset score 244,344 -> 260,232 with two hand-tuned
prefix pads inside `.data` (0x28530 zero bytes) and `.rdata` (0x3000), found by
simulating candidate layouts and then sweeping builds. The existing `data layout`
group models symbol placement, not the section-content offset that the file
comparison actually sees, so the search was scratch-script work twice (text pads,
then data/rdata prefix pads).

Proposed: `rebrew data layout align-content --section .data --emit` that scores
candidate content offsets against the reference section, reports the best offset,
and can emit the prefix pad source (the `= {0}` to BSS trap included: a single
non-zero initializer is required to keep the raw bytes). Replay: the offline
simulation in guild-rebrew `.scratch/organize/sim_rdata_prefix2.py` and the
paired sweep that produced R 0x3000 / D 0x28530.

## Model a two-phase link order, objects after the archives (2026-11-03)

guild-rebrew found that the reference image's post-application region
(0x5E0060-0x660ACE, 1,490 inventory functions) mixes library bodies with
application code: 937 functions match extracted archive members, 117 match the
prebuilt DX8 supplementary objects, and 553 match nothing in the archives, the
supp set, or a 7.1M-signature FLIRT database. One of those functions pushes a
string that lives in the reference's own `.rdata`, and another initializes an
0x840-dword table, so the original link placed some application objects after the
libraries.

A single-order link (objects, then archives) cannot reproduce that region: moving
the affected objects after the archive scan moved them from too early to too
late (raw 271,694, informative 92,035 against 271,837 / 92,169), and splitting
them at five thresholds was worse still. Reproducing it needs the build pipeline
to accept a second object phase after the library phase, plus per-object expected
addresses and pads computed from those two phases. Proposed: a build-config
option that emits a second object list into the link line after the external
libraries, and a placement check that scores both phases.

## Report padded extents against the reference rounding (2026-11-03)

In guild-rebrew's server target, `gv_MoveSlotEntry` compiles 2 bytes short of its
reference extent (672 vs 674). The next function is 16-byte aligned, so it lands
16 bytes early, and 100 bodies that are EXACT or RELOC in their own objects miss
their reference addresses. `build check-text-placement` reports the resulting
per-function deltas but not where they start or what correcting one extent would
recover.

A three-step audit found the single deviation among 251 functions: linked extents
from the map, reference size rounded up to 16, and store the difference. The same
audit is useful whenever a target has multi-function translation units and a
small per-function size difference shifts everything after it.

Proposed: `build check-text-placement --rounding` prints, per deviating function,
linked extent minus rounded reference size, the earliest deviation in address
order, and the number of following functions whose addresses would match if that
extent were corrected. Read-only over the existing link map and metadata; no new
store.

## Distinguish extent-only differences from body differences (2026-11-03)

`verify --text --raw-link` reports SIZE_MISMATCH when a body matches the
reference instruction for instruction but the inventory extent includes trailing
alignment nops. In guild-rebrew's TL client, 17 rows are at 99.5 percent or better
match and four of them differ only by the target's trailing nops (0x461560 80 vs
72 bytes, 0x45DA70 128 vs 115, 0x4E32C0 224 vs 218, 0x4B6A00 240 vs 239). The
message already says "0 byte diffs in common prefix", but the status hides that
the body itself is solved and the row is placement or extent work, not reversing
work.

Proposed: classify those rows as a distinct reason, for example
`SIZE_MISMATCH (padding-only)` with the trailing byte count, while keeping the
status and byte accounting unchanged. Placement remains a separate question, so
this is a diagnostic suffix, not a promotion.

## Split an inventory extent when the tail is another function (2026-11-03)

`binary repair-extents` can trim linker fill (`--merge`, `--retire`,
`--add-missing`) but cannot split one inventory extent into two owners. In
guild-rebrew's TL client, 52 rows match every byte of their own body yet stay
SIZE_MISMATCH because the stored extent continues past the body with unrelated
code: `mov eax,1; ret` style constant-return stubs (`0x4C75E0` tail
`90 90 b8 01 00 00 00 c3`, `0x4B99E0` tail `b8 00 04 00 00 c3`), a single stray
`ret` (`0x5386E0`), or a `ret`-then-fill tail that the fill scan already
trimmed. None of these have a following inventory row at the split point, and
trimming them would leave the tail bytes unowned.

Workaround with today's flags: shrink the head with one digest-guarded repair,
then `--add-missing` the tail row, then align the head's stored SIZE through the
metadata writer. Five rows were split this way and promoted (`0x4B99E0` RELOC,
`0x4C75E0` EXACT, `0x4EDEC0` RELOC, `0x506DF0` RELOC, `0x5EAAD0` RELOC).

Proposed: `binary repair-extents --split 0xHEAD=0xTAIL@SIZE` to do that in one
digest-guarded operation, so a crash or a concurrent inventory edit cannot land
the shrink without its tail owner. The evidence is the same as the fill repair:
reachable code ends at a terminator; the remainder is separately reachable code,
not fill, so it needs its own owner rather than deletion.

## `source split --va` should pick the definition live for the target (2026-10-30)

`rebrew source split --va 0xVA file.c` fails with "Ambiguous C definition for VA
0x..." when a file defines the same function twice under mutually exclusive
preprocessor branches, for example guild-rebrew's `command.c`:

```c
#if defined(REBREW_SERVER)
int __cdecl cm_ExAllocGraveyardWorker(int cmd, char* result) { ... }
#else
int __cdecl cm_ExAllocGraveyardWorker(int cmd, char* result) { ... }
#endif
```

Only the branch active for the selected target ever compiles, so the extractor
could evaluate the file's conditionals against that target's defines and take the
live definition. Failing that, an `--ifdef NAME=VALUE` override or a positional
`--occurrence N` selector would let the caller disambiguate. The same failure
also hits `friedhof_logic.c` at 0x4F2FE0.

## Row SIZE never follows a repaired smaller native extent (2026-10-30)

`rebrew binary repair-extents 0xVA=SMALLER` updates the inventory, but the
managed function row keeps its old, larger `size`. `coverage catalog --fix-sizes`
and `grow_function_extent` only ever grow a row, so a repaired extent can never
reach the row and the comparison keeps reporting SIZE_MISMATCH/STUB against bytes
that now equal the shortened native span.

Concrete case from guild-rebrew: `GOLDTL.0x00572760` and `GOLDTL.0x005756f0` are
five-byte tail jumps (`jmp 0x546190`) followed by twelve `0x90` alignment bytes.
Repairing the inventory to 5 bytes is correct, but the rows still say 17 and the
five-byte C tail call can never match them. Proposed: let the repair writer push
the reviewed extent into the row (digest-guarded like `source binding rebind`),
or add a shrink mode to `--fix-sizes` that consumes repaired inventory extents.

## source split leaves helpers unlinked when the remaining file has no rows

Splitting a multi-function TU that also holds shared helpers removes its rows and
`build cmake-sources` then drops the file, so any helper still called from other
TUs becomes an unresolved external at link time. `source register FILE --support`
records the purpose but does not add the file to the CMake source list.

Repro: split `alchemistry_logic.c` (7 rows) on the T guild project; `command.c`
then fails with `error LNK2001: unresolved external symbol _ahm_ClampFloatValue`
and nine more from the same file. The file still defines those helpers.

Proposed: keep the remainder in the source list when a split leaves code behind
either by adding a residual file row or by having `cmake-sources` include support
files that carry code. Until then, splits must move every helper that other TUs
call.

## symbol-stubs output cannot be pruned to the current tree

`rebrew build symbol-stubs` writes definitions from a link error log. When the tree
later gains a real definition for a symbol that the generated file also defines,
the stale entry stays: the stub wins or the link reports LNK4006, and data bytes
can come from the zero stub instead of the reconstructed source. There is no
option to prune an existing stub file against definitions in the built source set.

Repro: the GOLDTL project's `stubs/goldtl/symbol_stubs.c` defined 32 globals
(g_67db50, g_67db54, SonnenstrahlenAktiv, ...) that the built TUs also define;
removing those lines dropped LNK4006 from 188 to 156 and raised the raw byte score
by 53 with the same clean link.

Proposed: a `--prune-existing FILE --sources DIR` mode (or an automatic check at
generation time) that omits definitions whose symbol the source set defines.

## parallel verify reports identical COMPILE_ERROR rows under the unshare backend

`rebrew verify --no-cache --text --raw-link` on the GOLDTL project reports the same
60 rows as `COMPILE_ERROR` in two consecutive runs, all with
`rebrew-unshare: mount target mkdir: Read-only file system` (row 0x4058D0, file
`src/Develop/Unassigned/GOLD.fcn_00404e40.c` among them). Running
`rebrew test <file> --va <va> --no-promote` on each of the 60 rows sequentially
succeeds (31 EXACT, 29 RELOC), so the sources and flags are fine and the failure is
specific to the verify fan-out.

The error comes from `unshare_runner.c` `do_mount` (`mkdirat` returns EROFS while
building a mount target). Deterministic per row set, so it looks like those rows'
profiles ask for a mount target under a path that an earlier mount in the same
profile made read-only, rather than a race. A single-file run builds a different
mount set.

Repro: in a project with the unshare backend selected, run
`rebrew verify --no-cache --text --raw-link --built build/<target>` and then run
`rebrew test` on the reported COMPILE_ERROR rows individually. Proposed: make
`do_mount` create all target directories before any `MS_RDONLY` mount is applied,
or report which mount entry made the parent read-only.

## Guard reviewed compiler override clears against selected-row changes (2026-10-31)

`rebrew source clear-cflags FUNCTION --dry-run --json` previews one row, and
`remove_fields_batch` performs a locked atomic write, but neither accepts a
reviewed selected-row digest or checks expected field values during that lock.
A reviewer cannot safely apply a multi-row flag cleanup after an intervening
flag edit without coordinating all flag writers. Support a scoped preview and
expected-digest apply that rejects changed selected identities and values while
preserving unrelated concurrent verification updates and historical evidence.
Guild replay: inspect `rebrew source clear-cflags --help` and the public
`rebrew.metadata.functions.remove_fields_batch` signature. Guild first-batch
receipts are `.scratch/terra-goal-20261031/flags/first-before.json` and
`rest-before.json`; the operation was coordinated without concurrent flag
writers and does not establish fresh compilation verdicts.

## Library prefix matches — fixed (2026-10-31)

`library match` retried a 32-byte prefix after a full extent mismatch and
could report a match even when the remainder differed. It now compares the
configured native inventory extent against the complete object span, permitting
at most 15 bytes of unrelocated NOP/INT3 alignment padding. Replay:
`rebrew library match --lib references/dxsdk8/lib/d3dx8.lib --target Europa1400Gold_TL.exe --json`.
The native inventory remains the authority; a reviewed extent is evidence, not
proof of archive provider identity.

## Repeated empty history checks in lint — fixed (2026-10-31)

For an unbound source, lint checked every function row for a historical source,
including rows without binding history, and repeatedly resolved the same input
path. In a read-only 5,452-file Guild profile this made 1,412,208 history
checks. Skip only empty histories and resolve the input path once; nonempty
histories are still validated and resolved on each check so filesystem changes
and malformed records remain visible. Replay profile and measured before/after:
`.scratch/terra-goal-20261031/lint-performance/sample-{all,after}.txt`.

## Bare stub declarations lost their return type — fixed (2026-10-31)

`build symbol-stubs` feeds file-scope declarations without `extern` to its
extern parser, which previously removed the first six characters of every
input. A declaration such as `char* __cdecl f(int);` thus lost its
return type. The parser now removes the `extern` keyword only when present;
focused tests cover both declaration forms and the emitted function.

Conditional macro aliases are now fail-closed: a target that may be a renamed
callable requires a reviewed `--specials` entry. Source-only scanning lacks the
active target defines and exact referring-object mapping, so the guard does not
infer a signature or select a conditional branch. Guild replay uses
`.scratch/terra-goal-20261031/gold-link/unresolved.txt`.


## Explicit test symbol override — fixed (2026-10-31)

`rebrew test` overwrote an explicit symbol with the function selected by `--va`.
Replay: `rebrew test src/Develop/DieGildeAddOn/command/command.c --va 0x4c75e0 --symbol _cm_RejectCommand --size 6 --target Europa1400Gold_TL.exe --no-promote --json` selected `_cm_MarkAndReturn`. The explicit symbol now wins; a comparison against a different selected function does not promote its metadata verdict.


## Test raw target slice ignored — fixed (2026-10-31)

`rebrew test 0x4c75f0 --target Europa1400Gold_TL.exe --target-bin .scratch/terra-goal-20261031/tl-dispatch-closure/window-4c75e0.bin --no-promote --json` compared against the configured binary instead of the supplied raw byte slice and incorrectly reported EXACT. The raw slice now takes precedence and never promotes a metadata verdict. Multi-function sources require an explicit selector; `--fix-sizes` cannot use a slice.

## Guarded removal of data metadata fields

`rebrew data set` and `patch_data_fields_batch` can assign a `file`, but cannot
remove an obsolete source claim while preserving formatting. In Guild, moving
partial definitions to comparison stubs requires dropping `file` from 24 data
rows without dropping verification history. `file=""` is a supported interim
value; `save_data_metadata` omits the key but rewrites the complete store.
Add digest-guarded, locked field removal to the existing data patch API and CLI,
with the same verdict invalidation and history preservation as changing `file`.
Replay: preview `rebrew data set --target Europa1400Gold_TL.exe --file 0x680bd4= --dry-run --json` and compare the resulting row with a key-removal operation.

## Review data-only storage changes

`rebrew source organize review` reports `safe_to_reorganize=false` for a
scaffold with storage definitions but no bounded C function definitions, even
when reviewing removal of duplicate data owners rather than merging functions.
In Guild, the review of `src/Develop/Unassigned/GOLDTL.fcn_004b3cb0.c` and
`stubs/goldtl/symbol_stubs.c` found no problems or order cycles but marked the
scaffold unknown solely because it has no bounded functions. Add an explicit
storage-only review mode that reports per-target storage providers, conflicts,
views and required raw-link checks without treating function absence as an
unknown. Replay: `rebrew source organize review src/Develop/Unassigned/GOLDTL.fcn_004b3cb0.c stubs/goldtl/symbol_stubs.c --json` in Guild; the pre-change receipt is `.scratch/duplicates-20261031/shared-data/organize-review.json`.

## Surface selected scaffold collisions during source rename (2026-10-31)

A guarded `rebrew source rename` can rename a selected real definition to a
COFF symbol already defined by an addressless comparison scaffold outside the
source tree. The preview reports the bound definitions and callers but does not
show that the selected target will gain a duplicate provider. The rename may
correctly restrict edits to metadata-owned sources; a scaffold occurrence alone
does not establish native identity or authorize its removal.

In guild-rebrew, the reviewed rename `fcn_00576750` to `fcn_0057ecf0` changed
`src/Develop/Unassigned/GOLD.fcn_00576750.c` and its callers for Gold and GoldTL.
The selected Gold `stubs/gold/symbol_stubs.c` already defined
`_fcn_0057ecf0`; a subsequent Gold link reported LNK2005. Native Gold callback
stores in bound callers `0x578830` and `0x579100` target Gold `0x576750`, so the
separate scaffold fallback was reviewed and retired; this is not a general rule
for same-spelled functions or data. Preserved evidence: guild-rebrew
`.scratch/duplicates-20261031/tl-pairs-late/rename-preview.json` and
`.scratch/terra-goal-20261031/gold-scaffold-cleanup/xrefs-576750.json`.

Add an optional target-aware collision review to rename preview that inspects
actual selected source/object providers, including configured addressless
scaffolds, and reports their COFF decoration, kind, selection, and provenance.
When a generated fallback is involved, preview a separately guarded retirement
and corresponding generator exception; require review of ABI, native identity,
and all affected target contexts. Do not silently delete a fallback or equate a
name collision with a native identity. Regression coverage should include an
unselected scaffold, a selected conflicting scaffold, and two distinct native
identities that happen to share a spelling.


## Review vendor storage-macro definitions — implemented (2026-10-31)

`source binding rebind` rejected the pristine minizip K&R helper at
`references/minizip/unzip.c:805`, because tree-sitter flags its conditional
`local` storage macro as a syntax error. Binding review now validates a
complete definition after blanking a simple `static` macro token, and treats
its linkage conservatively for collision checks. Assembly provenance hashing
remains strict. Replay in Guild: `rebrew source binding rebind 0x465160
references/minizip/unzip.c --name unzlocal_CheckCurrentFileCoherencyHeader
--symbol _unzlocal_CheckCurrentFileCoherencyHeader --reason proof --target
Europa1400Gold_TL.exe --dry-run --json`. Source-root and existing claim rules
still apply.

## Guard global renames and selected comparison scaffolds (2026-10-31)

Guild's reviewed `g_9b0820` to `cut_RandomSeed` rename has three source
users, two data identities and two selected comparison-stub definitions.
`source rename --data --all-modules --dry-run --json` previews the source
users and rows, but has no input digest; `--expected-digest` is rejected for
data renames. Separate command-reference globals also leave Gold rows whose
`file` is unset unchanged, despite independently established paired addresses.
An exclusive write window and external before/after hashes currently guard
these edits, with separately guarded `data set` updates for those Gold names.

Extend the existing reviewed rename path to data identities: report the exact
selected rows and source inputs, support the preview digest on apply, and
report selected scaffold collisions separately from storage ownership. Do not
infer an owner or a shared address from a matching C spelling. Reproduce in
Guild with `source rename g_9b0820 cut_RandomSeed --data --all-modules
--dry-run --json`; evidence is `.scratch/naming-20261031/globals/`.

The data path now previews a guarded digest and accepts explicit
`--include-data-row MODULE.0xVA` and `--include-scaffold FILE` selections.
Selected scaffolds must define the old name without a new-name collision;
their selection does not assert ownership. At the time of this entry, the checkout had the implementation and focused
tests had passed. Guild's installed release predated the change.

The ordinary single-definition function path also omits `input_digest` in
some `--shared-definition` previews (for example the reviewed video helpers
in Guild's `.scratch/naming-20261031/ui-list/`). Make guarded apply available
consistently rather than requiring callers to distinguish plan branches.
Preserve the existing target/definition selection and collision checks.


## Adopted library identities retain reviewed inventory extents — implemented (2026-10-31)

`library adopt` proved a complete archive body using discovery inventory, but
created or revived its LIBRARY row without storing that size. In Guild, a
scratch repair admitted GOLDTL `0x64e48f=44` and adoption left its retired
address-only row without SIZE, so `library review-native` could not inspect
the resulting identity. Adoption now carries the reviewed size atomically,
rejects conflicting stored sizes, and guards the inventory input through the
write. Replay evidence: Guild `.scratch/goal-next-20261031/minizip/crt-boundaries.md`.

## Reviewed rename: preserve unresolved references without asserting an owner

A shared translation unit can contain references to one independent definition
only in some target/function contexts, while other contexts link a different
provider. File-wide `--reference-owner` requires its selected provider to exist
in every target represented by the file; it cannot express “leave this file
unchanged, with ownership unresolved.” In Guild, previewing the rename of
`GOLDTL.0x004cef30` from `gm_LookupEntityRecordById` with `command.c` assigned
its evidenced SERVER provider fails because that TU also has GOLDTL rows.
An unbound support function has calls whose native owner is unknown as well.

The guarded `--preserve-reference` selection now leaves such files untouched
without asserting an owner. A complete split still needs reviewed per-function
or per-target ownership: preserved source text can bind to a different provider
after a definition is renamed. Keep checks for rewritten files and report
unresolved retained references. Replay and native/COFF evidence:
`uv run python .scratch/goal-next-20261031/gold-lookup-callers/preview_owners.py`
in the Guild checkout. Never infer owner from a name or suppress the existing
ambiguity guard.


## Guard compiled-library source binding reviews — implemented (2026-10-31)

A `library bind-source --dry-run` accepted a nonexistent C symbol and provided
no digest linking the review to apply. In Guild, both the real private K&R
`_unzlocal_CheckCurrentFileCoherencyHeader` and a fabricated symbol were
accepted after a scratch retirement at GOLDTL `0x465160`. The command now
validates a unique complete C definition and supported decoration, and pins the
source, target binary and metadata in a preview digest. It conservatively
refuses C++ and decorated by-value types with unknown layout. Source identity
alone does not prove the compiled object, native body or selected provider.
Evidence: Guild `.scratch/goal-next2-20261031/minizip-binding/REPORT.md`.

## K&R header macros dropped definition hashes (2026-10-31)

Guild `function_definition_hashes` on `references/minizip/unzip.c` returned no
names while `function_signatures` returned all 25. `source binding rebind`
for `unzStringFileNameCompare` exited 2 with `replacement must contain one
unambiguous definition; select --name` even with `--name` set. Tree-sitter
already builds a `function_definition` for these K&R bodies. The hash walk
treated the file as ambiguous because each definition carries one ERROR
identifier: `local` occupies the type slot (`local int name(...)`) or
`ZEXPORT` sits between the type and the name, sometimes as the declarator
identifier with the real name in that ERROR (`unzeof`).

The hash now keeps a unique definition when that header identifier is the
only grammar error and the parameter list, K&R declarations and body are
bounded. A `#define` of the header identifier, or of a type identifier in
that header, must be absent, empty, or a single identifier. `#define local
static +` stays unbounded. Original bytes are still the digest. A prototype,
a comment, a following bare block, a variable, a duplicate definition, or a
broken declarator or body still produces no hash. Rebind keeps the current kind;
this does not turn a FUNCTION row into LIBRARY. The released 6.9 wheel predated this repair.

Replay: `pytest tests/test_source_provenance.py::test_kr_header_macros_hash_the_definition_bytes tests/test_source_provenance.py::test_kr_hash_refuses_non_definitions tests/test_source_binding.py::test_kr_export_rebind_preview_accepts_the_named_definition tests/test_source_binding.py::test_kr_rebind_refuses_unbounded_or_mismatched_names`.

## Stable review snapshots during concurrent project work (2026-11-01)

Guild's `source organize review` and guarded `source rename --shared-definition`
repeatedly fail because unrelated source or function-store updates occur while
the commands scan the shared tree, or between preview and apply. The guards
correctly refuse stale input; repeated attempts cannot finish while normal
verification and builds keep updating the project. For example, review
`sim.c` with `GOLD.fcn_0047cec0.c`, or preview the scoped
`GOLDTL.0x004f6520` rename documented in Guild
`.scratch/sim-consolidation/rename-goal.json`; the reviewed apply returned
`rename inputs or ownership decisions changed`.

Provide a read-only, immutable project snapshot for review and an atomic guarded
apply that validates all inputs actually used for ambiguity, ownership, and
provider decisions against the live project. The operation must still reject a
relevant change or new competing reference; it must not bypass the
existing ownership guards. Report which inputs changed so callers can distinguish
an unrelated verification update from a source or binding conflict. Include a
concurrent-writer regression test and preserve locked metadata updates.

## Target-conditional signature reconciliation (2026-11-01)

Guild's `gm_LookupEntityRecordById` has an existing server definition returning
`int` and a T&L definition returning `char *`, with many caller declarations
using pointer views. Both are 32-bit return values, but their source contracts
and compiler-sensitive contexts differ. `types reconcile` accepts one
`--prototype` for every target, so its preview cannot express a reviewed header
with target-conditional prototypes while retaining the server contract.

Allow a reconciliation preview to accept reviewed per-target prototypes and
header guards, report each target's definitions, callers, conversions and
verification contexts, and apply atomically with the existing digest guard.
Do not infer type equivalence or change bodies from ABI width alone. Replay:
`rebrew types reconcile gm_LookupEntityRecordById src/Develop/DieGildeAddOn/game/spiel.h --prototype 'int __cdecl gm_LookupEntityRecordById(int entity_id)' --dry-run --json`.
The server definition is in `spiel.c`; T&L `0x508e40` is in
`GOLDTL.gm_LookupEntityRecordById.c`.

### Stable, scoped contract reconciliation review under concurrent edits (2026-11-02)

`rebrew types reconcile` audits every target and refuses if any project-wide
input changes during that audit. On guild-rebrew, unrelated source edits during
concurrent work repeatedly invalidate the preview even while function and data
metadata locks are held. Its name-filtered audits also report hundreds of
unrelated parse/include unknowns, which currently prevent reconciliation.
Provide a reviewable immutable snapshot of the relevant source/include closure
and target metadata, with explicit coverage for unresolved references, then
validate the reviewed digest against live affected inputs when applying. The
preview must still refuse when an unknown could affect the selected symbol; it
should distinguish those from proven unrelated contexts. Replay from
`guild-rebrew`: `rebrew types reconcile fcn_0042e520
src/Develop/Units/vfs/vfs.h --prototype 'char * __cdecl
fcn_0042e520(char *name)' --dry-run --json`. Evidence includes
`.scratch/counter-contract/vfs-normalize-locked-run.log` and the partial
`.scratch/counter-contract/vfs-normalize-contracts.json` report. This is a
proposed capability; it must not silently ignore unresolved relevant callers or
allow stale edits.

### Target-scoped reference binding when the old spelling is a live definition (2026-11-02)

Guild's T&L source `GOLDTL.fcn_005ba910.c` calls `fcn_005ba750` for native
T&L `0x005ba750`, whose bound definition is named `fcn_005af160`. The same
old spelling is also a live, independent Gold definition at Gold
`0x005ba750`, with different behavior and callers. `rebrew source rename
fcn_005ba750 GOLDTL.0x005ba750 --dry-run --json` correctly refuses because
the source name is not globally unbound. Provide a guarded, explicitly
file-and-target-scoped reference-binding plan that enumerates the selected
references and all target contexts, preserves the independent Gold definition
and its users, and rejects files compiled in contexts where ownership remains
ambiguous. Native targets and signatures still require separate review. Replay
and error: `guild-rebrew/.scratch/counter-contract/targeted-bind-5ba750-preview.err`.

### Guarded selected-symbol scaffold regeneration (2026-11-02)

Guild's client comparison scaffolds define `g_fb5760` at 0x20000 bytes, but
native queue initialization proves a 0x50000-byte extent in each client.
Gold also separately allocates `g_f31161`, an interior view at base +1.
`rebrew build symbol-stubs` accepts reviewed `--specials` for these symbols,
but regenerating from the historical Gold diagnostic log changes over 2,000
lines, including unrelated ABI and provider decisions. Add a guarded
selected-symbol update mode that parses the existing generated scaffold,
replaces or removes only explicitly named generated definitions from the
reviewed specials, previews exact edits and input digest, and preserves all
other definitions. Reject ambiguous/multiple definitions and stale inputs;
retain the distinction between comparison capacity and native storage owner.
Replay: Guild `.scratch/counter-contract/gold-queue-specials.toml`,
`gold-queue-generated.c`, and `diff -u stubs/gold/symbol_stubs.c
.scratch/counter-contract/gold-queue-generated.c`. A complete clean rebuild
and raw-link placement verification remain separate requirements.

Follow-up (2026-11-05): `--update-symbol` can also append an explicitly
reviewed function implementation marked `kind = "function"`, preserving the
old file bytes and requiring the preview digest. This does not infer or verify
providers, target selection, ABI, or macro context outside the output file.
Automatic incremental generation from selected linker errors and reviewed data
additions remain open: Guild's TL latest-only regeneration would drop 3,512
historical entries, while some unresolved data names are interior aliases whose
extent and owner cannot be inferred from the log. See
`.scratch/consolidation-2026-11-05/slot-1/tl-scaffold-review.txt` in Guild.

### Guarded, interleaved source organization (2026-11-02)

Guild's T&L queue removal and clearing routines share a source file, with the
clearing routine inside `#ifndef REBREW_GOLD`. Native order places the existing
`character.c` insertion routine between them. `rebrew source merge` rejects
the guarded definition and cannot interleave definitions from two files:
`rebrew source merge src/Develop/Unassigned/GOLDTL.fcn_00406120.c
src/Develop/DieGildeAddOn/game/character.c --output
.scratch/counter-contract/merge-queue-preview.c --consolidate --force
--dry-run --json`. Support a guarded plan with explicitly reviewed per-target
preprocessor contexts, native order, all affected source identities and exact
preamble/definition edits. Refuse ambiguous guards, stale inputs, duplicate
owners and order cycles; preserve target-specific compiler context and require
independent raw-link checks. This must not infer original source placement from
an object match alone.

The selected-symbol scaffold update prototype now also handles uniquely parsed
function definitions, so a reviewed empty special can remove a superseded
comparison stub without regenerating unrelated definitions. Guarded TU merging
and raw-link verification remain separate work.

## Target-aware contract audit for conditional prototypes (2026-11-02)

`rebrew types contracts` reports an incompatible return type when a shared header
has mutually exclusive `REBREW_SERVER` and client declarations, because the
current audit includes both conditional branches for each target. In guild-rebrew,
replay `rebrew types contracts --name ch_PlaceOnGround --all-targets --json`:
client contexts report both the server `void` declaration and client `int`
declaration although configured target compilation selects only one.
Add target-aware preprocessing or a conservative conditional evaluation mode
that records the exact macro/include context and leaves unresolvable branches
explicit. This would distinguish real per-target contract conflicts from
mutually exclusive declarations without discarding unknowns.

## check-data-placement cannot name the object that provides a row (2026-11-03)

`rebrew build check-data-placement --built build/Europa1400Gold_TL.exe --json`
returns `{"symbols":0,"matched":0,"correct":0,"misplaced":0,"misplaced_list":[],"per_object":[],"shift":null}`.
The TL image sits in `build/`, whose `CMakeFiles` tree belongs to the server
link: it holds `bss_late.dir` and `server_dll.dir`, and no `link.txt` names
`Europa1400Gold_TL.exe`. The command takes the first rsp directory,
`bss_late.dir`, and inventories an object with no `.data` symbols. The same
image in its own build tree reports symbols:
`rebrew build check-data-placement --built build-goldtl-audit/Europa1400Gold_TL.exe --json`
gives `symbols: 2085` and `toml-matched: 49`.

The pairing stays invisible and incomplete. The store holds 452 GOLDTL rows,
of which 220 declare `.data` and 173 declare `.bss`, and the check inventories
only `.data` object symbols. Scaffold definitions that COFF records in `.rdata` or `.bss` are
never paired; the `.bss` ones occupy the `.data` section's virtual tail.
`g_6628c8` is `const float` at `stubs/goldtl/symbol_stubs.c:870`, sits in
`.bss` in `symbol_stubs.c.obj`, and links at `0003:0020224c`. Rows also name a
game file while the map names the scaffold object: row `g_869480` records
`file = src/Develop/Unassigned/GOLDTL.fcn_0050f950.c` and links from
`symbol_stubs.c.obj`. Nothing in the output says which route paired a row, so a
zero cannot be told from a clean build.

Proposed capability: resolve the object list from the image's own link, choose
the rsp directory whose `link.txt` names its output, and fail (exit 2) when none
matches instead of taking the first. Pair each row to the object that defines
its link symbol: allow a row to name its actual provider, and match by
VA-in-section proximity when the row's `file` does not define the symbol.
Inventory `.rdata` and `.bss` symbols with `.data`. Report the route used for
each row and the object that provided it.

Replay: the first command returns `symbols 0` and `toml-matched 0`; the TL
build tree returns `symbols 2085` and `toml-matched 49` against 452 rows.

## data layout audit reads objects that are not on the target's link line (2026-11-03)

`rebrew data layout audit --section .data --json` returns one row,
`src/bss_layout/bss_late.c.obj`, with `dsize 0` and `bsize 24316304`, plus the
`g_*` names that object carries. `src/bss_layout/bss_late.c` is not on the TL
link line. The audit resolves objects through `build/CMakeFiles/*/objects*.rsp`
and, when no `link.txt` names the selected target's output, takes the first rsp
directory by name. `build/CMakeFiles` holds `bss_late.dir` and
`server_dll.dir`, so the TL target is audited against the server scaffold
translation unit. The TL link lives in `build-goldtl-audit`; its 5,215 objects
are never read.

Proposed capability: resolve the object set from the selected target's own
link, either by matching the image's `/out:` name in `link.txt` or by using the
target's configured CMake binary directory. Report the resolved directory, the
object count and whether the objects are on the selected target's link line.
Fail when no object set belongs to the selected target instead of auditing an
unrelated object.

Replay: the command returns `violations: 0` with one row. That row has an empty
`dsyms`, a populated `bsyms`, `min_addr` 0, `max_addr` 0 and empty `flags`.
`unowned` is populated and `duplicate_owned` is empty.

Follow-up (2026-12-06): target selection now fails closed, but still searches
only `build/CMakeFiles`. Guild's active client objects live under
`build/clients/CMakeFiles`, while `build/CMakeFiles` contains server targets.
`rebrew data layout audit --target Europa1400Gold_TL.exe --json` reports
`unresolved CMake link output`. Accept an explicit CMake binary directory or
resolve the selected image's build tree, and use `link_objects_in` to inspect
only its linked objects. The same selection applies to Gold.

## data layout converge measures an image it did not link (2026-11-03)

`rebrew data layout converge --dry-run --json` returns
`{"rounds":1,"adjustments":[]}`. The command accepts no image path and no build
command. It reads `build/<target>`, here `build/Europa1400Gold_TL.exe`, a
leftover TL image in the server build tree, while the TL link output is
`build-goldtl-audit/Europa1400Gold_TL.exe`. It also resolves its objects from
`build/`, so it measures `bss_late.c.obj` again. `--rounds` reuses the same
image: the flag help states the built binary is not re-linked between rounds,
so an extra round re-measures the same build. Pad sizes come from the reference
PE (`data_raw_from_binary`) and from the selected target's layout geometry, so
an adjustment computed from a stale or foreign image cannot reach a fixed
point.

Proposed capability: accept the round's build command or image path, relink
before each measurement, and refuse to converge when the image does not match
the objects that produced it or is older than the pads and sources it should
reflect. Report the measured `.data` start VA and first expected VA for each
object, the computed delta, and the pad each adjustment came from.

Replay: `rebrew data layout converge --dry-run --json` returns
`{"rounds":1,"adjustments":[]}`. `rebrew data layout converge --help` states
that "The built binary is not re-linked between them, so an extra round
re-measures the same build; rebuild and re-run for a new fixed point".

## Scope `orphans prune` to a store, module or VA

Original report: a mistaken `rebrew test <file> --va <VA> --force-status` for a VA the
target does not define creates a metadata row bound to that file, and the only
removal path is `orphans prune`, which acts on every orphan in every store at
once. In guild-rebrew that is 1340 rows, and most are legitimate identity-only
data rows whose definitions live in generated stub files outside `src/`, so
pruning everything would destroy them. There is no way to remove the one bogus
function row through the locked writer, and `rebrew --help` exposes no other
removal command.

Current: `rebrew orphans drop <VA> --dry-run` previews removal for a single
VA. Bulk prune selectors remain a separate request.

Proposed capability: accept repeatable `--store`, `--module` and `--va` filters
on `orphans list` and `orphans prune`, with the same digest-guarded
`--expected-digest` apply that other destructive writers use, and print the
count per filter before writing. A filter that matches nothing should be an
error rather than a silent no-op.

Replay: `rebrew orphans prune --help` lists only `--include-matched` and the
dry-run flag, and `rebrew orphans list --json` on the project returns
`{"pruned":0}` with 1340 entries, one of them
`{"module":"GOLDTL","va":"0x4f2720","store":"rebrew-functions.toml","status":"STUB"}`.

## Keep target tail padding in the compared slice, or report it separately

Problem: `rebrew test` right-strips object padding while the target slice keeps it, so a
function whose reference extent ends in alignment nops can never reach the stored size, and
its size verdict can never clear even when the code is byte-identical. In guild-rebrew the
row 0x004a9b20 has an exact 30-byte decomposition of its shortfall: 4 bytes from a known
conversion fold, 2 from a known switch preamble, 13 from a tail-merge of the return-zero
epilogue, 1 alignment nop, and 10 bytes of padding inside the 1440-byte slice. The last 11
cannot be emitted from C at all, so no source shape reaches 1440.

Proposed capability: compare over the stored extent and treat trailing object padding
separately, either by reporting a size verdict that distinguishes "code shorter" from
"trailing padding absent", or by padding the object slice to the extent before comparison and
saying so in the result. The same applies to functions whose extent ends in fill: a row that
is code-complete should be able to report that, rather than a permanent size mismatch.

Replay: `rebrew test src/Develop/DieGildeAddOn/game/GOLDTL.fcn_004a9b20.c --va 0x004a9b20 --json`
returns `obj_size` 1410 against `total` 1440 with the source unchanged, and the row has been at
SIZE_MISMATCH through every attempt because the last 11 bytes are padding.

## Gap diagnostic should disassemble the bound function, not a lead scaffold section

Problem: a source file can contain a padding or lead definition before the real body, and the
object then holds two text sections. `rebrew diagnose gap` disassembled the 320-byte `0x90`
scaffold section and reported an object end of 0x140 with a `nop` fault against the real
function's `sub esp,0x470`, before and after edits, so every window it reported was
unusable. Two rows in guild-rebrew hit this: 0x005d1790, whose source carries a
`_tlead_GOLDTL_fcn_005d1790` scaffold, and 0x0044e1e0, whose lead filler also made the
diagnostic read 112 NOP instructions as the body.

Proposed capability: resolve the disassembled section from the function symbol bound to the
row, and report which section was used. When more than one text contribution exists, say so
in the result instead of silently tracing the first.

Replay: `rebrew diagnose gap 0x005d1790 --json` reports `object_code_end` 0x140 for a
function whose real adjustment is `sub esp,0x470`; objdump of the same trace object shows the
bound symbol in a later section.

## Frame diagnostic reports peak stack depth, which is not the compiled frame

Problem: `rebrew diagnose stack` reports a frame that readers take as the function's
compiled frame, but `analyze_frame` returns peak esp depth. When a stream contains calls
whose arguments are not credited back (the model does not credit `add esp` after a call and
assumes stdcall callees pop through `ret N`), the depth keeps sinking and the number drifts
away from the prologue adjustment. On guild-rebrew row 0x00595330 the diagnostic reports a
target of 0x15c against a compiled 0x164 while both prologues are `sub esp,0xf0`, the peak
being 0x100 including the four saved registers on each side; the eight-byte difference is
code divergence in the stream amplified by the argument-push model, not a wrong section or a
different frame.

Proposed capability: make the reported name and the calculated value agree. Either rename
what it reports (peak depth including outgoing arguments) and document the model, or credit
argument pushes at each call so the reported number is the local frame, which is what a
reader comparing against a prologue expects. The second changes existing expectations in
`tests/test_stack_cmp.py` and touches the near-analysis caller, so it needs its own change
with updated tests.

Replay: `rebrew diagnose stack 0x00595330 --json` in guild-rebrew against
`objdump -d` of the compiled object in `.rebrew/gaptrace/`; both prologues are
`sub esp,0xf0` and the reported compiled value is 0x164.

## The gap diagnostic should say when its window comes from symbol spacing

Problem: `rebrew diagnose gap` derives its default window from the distance to the next
symbol rather than the metadata size, deliberately, because a function with an out-of-line
jump table or case map is longer than its metadata size and decoding only the metadata
window turns table bytes into phantom instructions. The cost is that on a row whose stored
extent was trimmed by a reviewed boundary repair the diagnostic reports a larger window than
the store holds, and the extra bytes are alignment fill decoded as code, which reads as an
insertion event. One guild-rebrew row prints 2144 while the store and inventory both say
2131 after a reviewed tail trim.

Proposed capability: keep the symbol-spacing default, but print the metadata size beside it
when the two differ, and name which one the window came from. A caller who wants the
reviewed window can already pass `--size`, so the missing piece is only the note that makes
the difference visible instead of silent. Preferring metadata outright is not proposed: it
would break the jump-table case the current default exists to handle.

Replay: `rebrew diagnose gap 0x0048cdb0 --json` in guild-rebrew, against the store row
`GOLDTL.0x0048cdb0` whose size is 2131 with a reviewed trim in its extent history.

## Orphan pruning needs a selector, and test should refuse a non-entry VA

Original report: `rebrew test <file> --va 0xADDR` accepts an address that is not an inventory
entry start. It compiles, writes a row for that address, and reports a comparison whose
window begins mid-instruction, so the numbers are meaningless. The row it writes has no
file, symbol or name, which makes it an orphan. Removing that one row is not possible:
`rebrew orphans prune` only has `--include-matched` and `--dry-run`, so on a project
with a long history it would remove over thirteen hundred rows at once instead of the
one just created.

Current: `rebrew orphans drop <VA> --dry-run` previews removal for a single
VA. The entry-start check and bulk prune selectors are separate requests.

Proposed capability, in two parts. First, `rebrew test --va` should warn or refuse when
the address is not an entry start in the configured inventory, naming the owning entry
and offset, and require an explicit override for a deliberate interior comparison.
Second, `orphans prune` should take a selector (`--va`, `--module`, or a store filter) so
a single mistaken row can be removed without touching reviewed history. Neither change
alters an existing verdict.

Replay: in guild-rebrew, `rebrew test src/Develop/DieGildeAddOn/game/GOLDTL.fcn_004994c0.c
--va 0x00499a80 --json` writes `GOLDTL.0x00499a80` with no file and status STUB;
`rebrew orphans list --json` then reports it among 1342 orphans, and `orphans prune`
offers no way to select only it.


## Source consolidation tooling follow-up (2026-11-05)

### Materialize optional ADDRESS anchors from canonical bindings

`source register` reads anchors into managed bindings; it does not add anchors
for existing metadata-only definitions. `metadata.anchors.add_address_anchor`
already supplies an idempotent AST-backed primitive, and `source merge` uses it
for moved definitions. Add a focused CLI preview/apply operation for selected
existing bindings, with all-target identity resolution, exact source edits and
an input digest. Refuse ambiguous declarations, conflicting anchors and retired
claims. Do not change verdicts or infer names. This is a missing convenience
operation, not evidence that metadata-only bindings are invalid. Evidence:
Guild consolidation `slot-5/register-help.txt`, merge `_compose_definitions`,
and the existing `metadata.anchors.add_address_anchor` public primitive.

### Include closure for image-provided headers

Guild `source organize review` of
`src/Develop/Units/vfs/GOLDTL.fcn_0042ed00.c` and
`src/Develop/Units/vfs/GOLDTL.fcn_00430870.c` has no reported structural problems
but remains unsafe because `string.h` is unresolved for both clients. The
Aemter consolidation similarly reports `stdio.h`. These headers are supplied
by the immutable compiler image during compilation; `contract_contexts` only
passes host include directories to `scan_include_closure`. The public
`image_msvc_env` describes image INCLUDE paths but does not expose a host
snapshot to the scanner. Do not suppress unresolved headers or treat them as
empty. Provide a read-only, image-ID-pinned header snapshot/resolver shared by
contract and organization audits, preserving include search order, transitive
closure, target toolchain overrides and snapshot hashes. Report unavailable
images and parse uncertainty explicitly. The Guild PP image is
`sha256:26514f1867f8ba011cf7d6dd664f77c9df52f3162f535a788e2219bd07ff4712`;
the experimental unshare rootfs is writable, so its cached headers are not
authenticated solely by `image.json`. Preserve ordered project and image include
search without a host fallback. Replay:
`rebrew source organize review src/Develop/Units/vfs/GOLDTL.fcn_0042ed00.c
src/Develop/Units/vfs/GOLDTL.fcn_00430870.c --destination
src/Develop/Units/vfs/vfs_paths_streams.c --json`; retained receipt is Guild
`.scratch/consolidation-2026-11-05/review-vfs-leaves.json`.

#### Reviewed override shipped (2026-11-05)

`rebrew source merge --accept-include NAME` (repeatable) now
tolerates a pure missing-header closure item when every name in its
`missing` list is explicitly accepted. Names must be bare header names or
relative include paths with no absolute path and no `..` traversal. The
sorted accepted set is mixed into the reviewed input digest and reported
in the JSON payload as `accepted_unresolved_includes` and
`tolerated_unresolved_includes`, so a different set needs a new preview.
Items with any other key, a different reason, or an unaccepted name still
refuse with the original message. This is a reviewed override for headers
known to live in the pinned toolchain image; it does not supply the real
image closure. The image-ID-pinned snapshot/resolver above remains open.

Image-backed VFS discovery also reaches `character.c` but conservatively scans
all SDK conditional branches and reports missing legacy headers including
`macwin32.h`, `rpcmac.h` and `macname1.h`. Add compiler-evidenced target macro
and branch modeling or a pinned compiler-produced include trace, retaining
unresolved branches instead of guessing `_MAC` or `_WIN32`. Replay Guild
`.scratch/consolidation-2026-11-05/slashes-planner/discover-image.py`.

### Additional guarded-merge replay

The existing “Guarded, interleaved source organization (2026-11-02)” proposal
also blocks `aemter.c` plus `Units/vfs/GOLDTL.fcn_004ec410.c`: a read-only
`source merge --shared --dry-run` refuses `amt_ValidateOfficeCandidate` inside
a conditional before collision analysis. Guild receipt:
`.scratch/consolidation-2026-11-05/slot-2/aemter-merge-dry-run.json`.
This explicit unsupported capability is a feature gap, not a confirmed bug;
retain guards and all-target storage/compiler contexts in any future plan.


### Implemented anchor generation and native-order refusal (2026-11-05)

`source anchors FILE... --dry-run --json` now materializes optional function
anchors from all canonical module bindings; guarded apply uses the preview's
`--expected-digest`. It reuses the AST anchor primitive and the existing
source/provenance transaction, preserves encoding/EOL, refuses ambiguous,
conflicting or retired claims, and does not change function verdicts. Data
anchors and image-header snapshots remain separate work.

A second confirmed safety defect: `_assemble_pieces` sorts whole files by
minimum VA, then emits every definition in each file before the next file.
Guild `.scratch/consolidation-2026-11-05/slot-3/ORDER-COUNTEREXAMPLE.md` shows
`msx.c` spanning TL 0x41fc10–0x420840 with loose 0x41fc80/0x420530 appended
last, contrary to the organization review's common native order. Merge now
refuses an assembled order that decreases VA in any bound module before
publication. It does not automatically interleave definitions or traverse
guards. Two regression tests fail on the original implementation and pass
with the refusal; the complete merge suite passes. Guarded/interleaved merge
support remains open. Slot 2's minimal guard specification is retained in
Guild `.scratch/consolidation-2026-11-05/slot-2/guard-fixture/`.


### Incremental scaffold additions and declaration-kind repair (2026-11-05)

Follow-up to reviewed selected-symbol scaffold updates: `_update_selected_stubs`
requires exactly one existing top-level declaration and the replacement node
kind must match it. It cannot add a reviewed missing definition or replace a
misclassified data stub with an evidenced callable. Regenerating only from a
new linker error log drops previously resolved scaffold definitions; combining
historical and fresh logs can expose aliases and stale duplicate owners that
must be reviewed rather than guessed around.

Guild's pre-existing `stubs/gold/symbol_stubs.c` defines `int fcn_0040c090 = 0`,
while selected character sources use it as a callback through a conditional
alias. Native GOLD 0x40c4f0 pushes code address 0x40c090 at 0x40c590; a linked
data address does not implement that callback. Slot 2 retained native/provider
research under `.scratch/consolidation-2026-11-05/slot-2/`; the fresh GOLD link
error corpus is `slot-5/build.log`. Extend digest-guarded selected scaffold
updates with explicit additions and reviewed declaration-to-function repair,
validating target selection, duplicate owners, aliases and ABI evidence. Never
infer a callable's signature from successful symbol resolution or silently
carry forward data scaffolds as real code. No production scaffold change was
made by the tooling repair slot.

The later TL failure also illustrates why unresolved names need address-aware
review before adding stubs: Slot 1 found 23 `_fcn_<VA>` names with active TL
metadata by address (22 selected source files and one CRT-header identity),
plus four address-matched data rows including aliases backed by `g_9b0e30`.
A name-only lookup previously missed those bindings. The reported `%i%%` and
`%i` literals cannot safely become generic zero-filled `char[1]` definitions.
See Guild `.scratch/consolidation-2026-11-05/slot-1/` and
`slot-5/tl-unresolved-providers.json`; that older provider report is name-only.
An incremental review should distinguish address identity, selected linker
symbol and storage owner, without treating any one of those as the others.


### Repaired merge target-participation expansion (2026-11-05)

Slot 2's `.scratch/consolidation-2026-11-05/slot-2/UPSTREAM-ORDER-REVIEW.md`
identified a second correctness defect: merging a SERVER-selected input with
a separate CLIENT-only input emits the client function into SERVER after the
metadata selects the merged output. A monotonic native-order check cannot
catch a definition with no row in the affected module.

Merge now obtains actual source selection for every configured target through
`organization_configs` and `collect_target_sources`. Each function, rowless
helper and file-scope object retains its original input provider set. Shared
identical definitions union those sets; publication refuses any definition's
expansion into a new target. Regression tests include non-dry `--force --delete`
refusal with an existing output and unchanged source/metadata snapshots, plus a
valid identical-body cross-target share. Both participation regressions fail on
the original implementation. This preserves supported sharing and explicitly
refuses unsupported foreign-provider merges without inventing target macros.
It does not prove header/ABI compatibility, static instance ownership or native
placement, and guarded/interleaved source assembly remains open.


The provider union includes storage-only inputs, not just function-bearing
pieces. A real ProjectConfig regression checks support storage selected for
SERVER+CLIENT alongside CLIENT-only functions, then verifies publication
refuses before deletes or metadata writes. Input scopes with no retained
piece are also refused rather than silently discarded. Final targeted suite:
138 passed, with clean changed-file Ruff and anchor/merge mypy checks.


### Guard context inspection and remaining assembly work (2026-11-05)

`source organize guards` now exposes original source and AST-derived exact
preprocessor directive/definition byte ranges, preserving nested if/elif/else
chains and original line endings. It compares parseable declarations and
function definitions, reports conflicting types and incomplete organization
inputs, and accepts `--expected-digest` from all-target review. It is a
read-only inspected plan; it does not evaluate guard macros or assemble, move,
apply, interleave, or verify any source. Headers are not directly checked by
this declaration scan. Unknown syntax is rejected. Regression cases cover
nested branches, CRLF, source preservation, unsigned/signed prototype and
prototype/definition conflicts, MSVC convention offsets and stale digests.

Slot 2's real `ch_script.c` case has conflicting `fcn_00425bf0` declarations
(`unsigned int` vs `int`) and its unguarded loose providers have distinct source
contexts. Slot 3's Msx candidate contains file-scope storage and unresolved
system-header closure; other native contributors interleave. An automatic
rewrite requires explicit all-target macro/branch context evaluation, exact
preamble/comment ownership, compatible declarations and storage/header
instances, a reviewed common ordering and a digest-guarded atomic apply.
Raw-link verification remains independent. Do not turn this inspection into an
implicit endorsement or suppress these issues.

### Coordinated reviewed local and contract changes (2026-11-05)

Guild slot 3 BIO caller `src/Develop/Units/m_alloc/GOLDTL.fcn_00447e30.c`
needs one `bio_rd_array_quick` declaration updated from `int(char*,int,int*)`
to `int(void*,int,void**)`, four local declarations changed to `void*`, and
four now-redundant casts removed together. Existing `types reconcile` requires
a canonical header and complete include contexts and does not edit caller
locals; `types apply` handles signature types. Its scratch-only candidate and
exact diff are `.scratch/consolidation-2026-11-05/slot-3/bio-contract-candidate/`;
source SHA-256 `fe6b63322fbc47ee6cd30ca472084a91534eb56fca0c0c70e571213ace04fe73`,
candidate SHA-256 `21a24ef55d4bf533583ff89eade58d5176096c986ae7cff8ec79ebbf3d138913`.

Provide a reviewed atomic AST edit plan for explicitly selected declaration,
local declarators and expressions, with exact before/after source, all-target
call/contract context, locked metadata/input snapshot and expected digest;
reject ambiguous scopes, changed inputs, aliases or conflicting declarations.
Preserve source encoding, comments and anchors, roll back all touched files on
failure, and require separate affected function verification. This must not
infer ABI, create a header, promote verdicts, or assume a source edit is a
native match. Tests must cover mixed declarators, shadowed locals, stale digest,
rollback and cross-target differences. No candidate was applied here.


Guard-inspection follow-up: declaration reports now include original byte
spans and exact guard chains; incompatible signatures mark branch overlap
`unassessed` rather than asserting simultaneous activity. AST comments are
masked only for prototype comparison, preserving original bytes in reports;
multiple declarators containing functions are rejected instead of silently
missing later declarators. Real candidate direct inspection retains three
scoped declarations of `fcn_00425bf0`. The related upstream suite passes
147 tests; guarded assembly/apply is still not implemented.

### Msx preprocessed declaration and binding review (2026-11-05)

The bounded guarded writer now supports a small scalar/prototype subset, but
not Guild's Msx candidate with SDK headers, locals, globals and storage. Pinned
MSVC preprocessing of a scratch-only candidate and its three inputs produced
equal unmasked expanded function spans for all 13 functions in each client.
An ordered syntax-only declaration inventory finds 19 changed preceding
declaration sequences and three unresolved classifications per client. SDK
header groups differ where five identical typedef declarations appear earlier
in the candidate. Receipts: Guild `.scratch/consolidation-2026-11-05/slot-5/`
`msx-full-tu-inventory.json`, `msx-api-declaration-scopes.json` and
`msx-expanded-header-comparison.json`.

`source_preprocessed` now exposes an offset-preserving parser view and ordered
declaration fragments, refusing unsupported syntax, unexpected definitions and
masked prefixes. It does not yet resolve lexical declarations, typedef/pragma
state, compiler macro tables, ABI, header-local storage or linked providers.
Implement a reviewed all-target scope/binding comparison and guarded writer
that preserves those contexts and rejects unresolved ownership. Raw pre-change
and fresh post-change PE comparisons remain independent requirements; neither
preprocessed span equality nor a missing linked baseline authorizes an apply.

### Reviewed placeholder binding with contract reconciliation (2026-11-05)

Guild TL `GOLDTL.fcn_00540020.c` declares `void __cdecl fcn_00406120(void*)` and calls it once; its native call 0x0054104d targets 0x00406120. The selected canonical definition `ch_CancelActionQueue` and owning `ch_queue.h` declare `int __cdecl(char*)`. Native callee 0x00406120 returns zero or one in EAX, and the native caller discards that result. A target-scoped `source rename fcn_00406120 GOLDTL.0x00406120 --target Europa1400Gold_TL.exe --dry-run --json` previews the two identifier edits, but does not change the incompatible prototype. `types reconcile` operates on a single name across targets and requires a selected definition, so the unbound placeholder and canonical identity cannot be reviewed as one coordinated rename plus declaration correction. Both relevant reconcile previews currently refuse `resolve incomplete source/include contexts before reconciliation`; the all-target contract audit reports unresolved image header closures. Guild receipts: `.scratch/consolidation-2026-11-05/slot-1/queue-bind-current.json`, `queue-{placeholder,canonical}-reconcile.stderr`, `queue-contracts.json`, `queue-callee-native.json`, and `tl-native-caller-00540020.json`.

Provide a digest-guarded reviewed binding plan that accepts an explicit placeholder identity and canonical header prototype, reports exact target-scoped declaration and call changes together, resolves or explicitly refuses every affected include/macro/ABI context, and atomically applies the reviewed changes without altering unrelated identities or fabricating proof. Preserve the existing refusal for genuinely unknown contexts; solve image-pinned header closure separately rather than assuming missing headers are empty. Verify affected definitions/callers independently after apply.

### Guarded pure-path source move (2026-11-05)

A path-only relocation of Guild's GOLD `0x0041c830` source needs to preserve its one function identity, thirteen data rows, two type bindings (`dd.device_record` and `dd.driver_record`), any support/provenance records, target participation, header resolution, six storage definitions and linker placement. No translation units are merged. From the Guild project root, `rebrew source rename GOLD.0x0041c830 fcn_0041c830 --file src/Develop/Units/dd_vesa/GOLD.fcn_0041c830.c --target Europa1400Gold.exe --dry-run --json` refuses because the unchanged definition name already exists. `rebrew source rehome --from src/Develop/Units/d3/GOLD.fcn_0041c830.c --to src/Develop/Units/dd_vesa/GOLD.fcn_0041c830.c --target Europa1400Gold.exe --dry-run --json` refuses while the destination does not yet exist and exposes no expected-digest option; previewing a scratch copy lists the function and data rows but not the two type bindings. The project has not moved the source. Review receipts are in Guild `.scratch/consolidation-2026-11-05/slot-2/gold-link-fresh-kcqK85/`.

Provide a reviewed, digest-guarded pure-path move that previews and atomically updates the source, affected function/data/type/support and current provenance records while preserving historical evidence, detects concurrent source and destination changes, and reports target selection and source-directory-sensitive include observations. Refuse unverified collisions or incomplete context, preserve concurrent edits on rollback, and require callers to verify compiler and linked placement separately; a path change can reorder externally visible storage even without merging TUs.

### Cross-target same-VA adopt without destination byte check (2026-11-05)

Guild pilot: four TL functions (0x0047a040, 0x00405180, 0x00469880, tail 0x0046b2b0) were classified as adoptable GOLD providers because each has an existing GOLDTL function source and no GOLD row. Direct GOLD disassembly shows GOLD bytes at all four VAs are different code (different sizes, first instructions and shapes; GOLD inventory has no rows at these VAs at all, so dumps used stale extents). Two tool gaps block a safe adopt:

1. `rebrew source import-related --from Europa1400Gold_TL.exe --target Europa1400Gold.exe --va 0x0047a040 --dry-run --json` (and the other three VAs) exits 2 with "no unmatched functions in target 'Europa1400Gold.exe' (or the function catalog is empty)". It only matches against destination inventory rows, so a destination VA absent from the GOLD inventory can never be considered, even for a same-VA byte comparison.
2. `rebrew source register <TL source file> --target Europa1400Gold.exe --dry-run --json` previews {"functions":1,"data":0,"dry_run":true} for all four files. It registers the ADDRESS anchor under GOLD without comparing GOLD binary bytes at that VA against the TL function, so applying it would create a GOLD claim the GOLD bytes contradict.

Provide a digest-guarded cross-target adopt preview that, per candidate, disassembles the destination binary at the VA (or at a structurally matched destination VA when the destination has no same-VA row), compares it with the source function body, and refuses or clearly warns on mismatch before any register/import apply. It should also be able to propose the destination VA for a source function when no same-VA destination row exists, using structural similarity plus byte evidence, and require independent re-verification after apply. Receipts: Guild `.scratch/consolidation-2026-11-05/slot-2/gold-pilot-progress.md`, `gold-0x*.json`, `tl-0x*.json`, `imp-0x*.json`.

### Interior entry point alias for a merged head function (2026-11-05)

Status: preview shipped; the writer and link resolution remain open.

The read-only preview shipped as `rebrew source import-related --interior-preview --va <VA>`: for each VA it reports the containing inventory head (greatest function start at or below the VA), head offset, head end, external call/jmp callers outside the head, whether the VA bytes open with a function prologue, and an inputs digest. It writes nothing and records no alias. The reviewed, digest-guarded writer that records an interior alias as head identity plus byte offset in metadata, and the build/link resolution of `_fcn_<VA>` to head plus offset, remain to be built.

In the Guild project, 112 of 114 unresolved GOLD `_fcn_<VA>` link references target retired rows whose VA lies strictly inside a merged head function, from a reviewed extent merge in a declared library band. Examples: 0x00402480 at offset 272 inside GOLDTL fcn_00402370, 0x00404c20 inside fcn_00404b60, and 0x00406c60 inside ch_DroppingObject. The retired row is no longer an inventory function start, so rename and rebind cannot resolve the reference: rebind of a retired row is refused by design, and binding the interior VA would contradict the reviewed merge. The link thus has no symbol for a real secondary entry point, although the head function bytes cover the target.

Proposed capability: a reviewed, digest-guarded way to record an interior entry-point alias as head identity plus byte offset in metadata, and have the build/link or stub generator resolve `_fcn_<VA>` to head plus offset. Verification should compare the call-site target in the raw link against the alias target, so resolution is proved at the linked image rather than assumed from source text. The record should preserve the retired row and its history, refuse an alias that falls outside the head extent or contradicts the reviewed merge, and require independent verification after apply.

Evidence: Guild `.scratch/consolidation-2026-11-05/slot-2/gold-114-summary.md` and `.scratch/consolidation-2026-11-05/slot-2/gold-114-retired.jsonl`. The summary classifies 112 rows as extent merge into a head in a declared library band, with the head strictly below the VA and a GOLDTL source file for every head; the 2 remaining rows are duplicate-symbol retire cases.

Replay, run in the guild-rebrew project (expect 112):

```
rg -c '"category": "a_extent_merge_library_band"' .scratch/consolidation-2026-11-05/slot-2/gold-114-retired.jsonl
```

### Data scaffold --update-data-symbol (2026-11-06)

Status: shipped. `rebrew build symbol-stubs --update-data-symbol NAME` (repeatable) appends a zero-init definition derived from the unique managed data row via `build_data_definition`; alias, literal, span and import rows refuse, and a name the scaffold already defines refuses ("already defined"). Preview is digest-bound (`--expected-digest` now also applies to this option); the digest covers the original bytes, specials spec, both symbol lists and the sorted (name, type, size, storage_kind) row tuples. Existing file bytes are preserved.

Remaining: rows whose name collides across modules with no file distinction still refuse as ambiguous (the refusal lists candidate keys); literal rows still have no scaffold path by design; data definitions are not yet generated in the default (non-selected) `symbol-stubs` flow. Rows bound to another stub file are ignored: `--update-data-symbol` skips any row whose `file` field resolves to a different scaffold than `--output`, while rows without a file remain candidates.

### inline-strings g_ literal rows (2026-11-06)

Status: shipped. `rebrew source inline-strings` now also inlines
`extern char g_<hex>[]` (or `char *g_<hex>`) uses when the name has exactly
one managed data row for the selected target with
`storage_kind = "literal"`. The literal is decoded from the reference binary
at the row VA, bounded to the row size, and the extern is removed once every
use is inlined. Rows bound to a different file are ignored; ambiguous
cross-module lookups and bytes not NUL-terminated within the row size are
skipped and named in the JSON `skipped` field. The selected target layout
package supplies the data base only when its `.data` raw size matches the
selected binary; otherwise the binary `.data` section supplies both the
base and raw bytes. Existence of a package alone does not prove it
describes the selected target.

Remaining: rows with no file distinction that collide across modules still
refuse as ambiguous; rows whose bytes are not a NUL-terminated printable or
escapable string still skip; the placeholder path still requires an
`s_<hint>_<ADDR>` name.

Extern removal now builds line offsets cumulatively, so leading blank lines
no longer shift extern spans; the previous per-extern sum omitted newline
bytes and corrupted the head. Regression tests cover a three-blank-line
head with three g_ externs plus a retained int extern, in LF and CRLF.

### source merge extern conflict detection (2026-11-06)

Status: shipped. `rebrew source merge` now reports `extern_conflicts` for
file-scope prototype declarations that name one symbol with different
prototype types, including forms with and without `extern`; parameter
names alone do not conflict, and object declarations are out of scope. The
dry run shows the conflict in `--json`; a plain (non-dry-run) apply
refuses to write when a conflict is present, since the plain output would
not compile, and names each symbol with its variants. Use `--consolidate`
for the hoisted conflict-resolving merge. Identical declarations stay
clean.

### types reconcile cannot resolve caller contexts for TL placeholders (2026-11-08)

Status: open. `rebrew types reconcile` refuses a reviewed canonical prototype
when the callers use their own local declaration, and offers no way to say
which source/include contexts to accept.

Replay in guild-rebrew:

```sh
rebrew types reconcile d3_DestroyObject src/Develop/Units/d3/d3_object.h \
  --prototype 'char __cdecl d3_DestroyObject(D3_OBJECT* object)' --dry-run --json
# {"error":{"kind":"failure","message":"resolve incomplete source/include contexts before reconciliation"}}
```

Binding the placeholder with `rebrew source rename fcn_00442be0 GOLDTL.0x00442be0`
previews cleanly, but the apply stops compiling the callers
(`GOLDTL.fcn_005744c0.c`, `GOLDTL.fcn_00586c10.c`) because their local
`void __cdecl d3_DestroyObject(int)` now conflicts with the header. Wanted: a
reconcile mode that rewrites a caller's local prototype to the canonical one
(or removes it and includes the header) and lists exactly which contexts are
incomplete and why. The same three callers were edited by hand in guild-rebrew.

### source split --force leaves .bak copies in src (2026-11-08)

Status: open. `rebrew source split FILE --force` writes `FILE.bak` beside the
source file. The copy is untracked noise under `src/` and never mentioned in the
JSON output.

```sh
rebrew source split src/Develop/DieGildeAddOn/game/aemter_c/aemter.c --force --json
ls src/Develop/DieGildeAddOn/game/aemter_c/aemter.c.bak
```

Wanted: no `.bak`, or list it in the JSON result and honor a `--no-backup` flag.

### source rename --data needs a store row; extern-only globals cannot be named (2026-11-08)

Status: open. Sources declare `extern int g_14ad0e8;` and use it, but the data
store has no row at that address (the nearest rows are `0x014ad0d8` and
`0x014ad0cc`). `rebrew source rename GOLDTL.0x014ad0e8 d2_X --data` has nothing to
rename, so 49 globals with literal names (`contact_<TAG>` strings) stay as
`g_<hex>`. Separately, a data rename whose preview rewrites
`stubs/goldtl/symbol_stubs.c` is refused by guild-rebrew's transaction driver,
because that generated file is outside `src/` and the metadata stores.

Wanted: an adopt step that creates a data row for an extern-only global from the
binary section, and a rename preview that regenerates or reports the generated
stub file as part of the plan.

### "function metadata changed while reading; retry" under concurrent tools (2026-11-08)

Status: open. While a transaction driver held the store lock and a second process
ran read-only previews, `rebrew source binding rebind --dry-run` and `rebrew
source rename ... --expected-digest` failed with
`{"error":{"kind":"failure","message":"function metadata changed while reading; retry"}}`
(exit 2). Five dup-bind pairs were skipped or rolled back by it in guild-rebrew
(`dupbind/driver/results-real7.jsonl`: `gm_SumProductPoints`, `gm_SumStoreCount`,
`gm_GetStoreItemField`, `gm_ResolveEntitySlot`, `gm_EntitySetField`).
Wanted: retry inside the tool with a bounded backoff, or take the store lock in
shared mode for reads, instead of surfacing the race to callers.

### transaction primitive for source plus stores (2026-11-08)

Status: open. Every multi-file change in guild-rebrew needed the same
hand-built wrapper: back up the touched sources and the three stores, apply,
compare the byte status of every function in the touched files against the
state before, run the canary, and restore on any difference
(`names/driver/rename_txn.py`, `dup_bind_txn.py`, `split_txn.py`,
`caller_edit_txn.py`; each had to learn the same failure cases, such as a rename
creating a new file that a naive restore leaves behind).
Wanted: `rebrew txn run -- <command>` that snapshots sources and stores, runs the
command, reports a before and after status map for the touched files, and rolls
back on a mismatch or a failed check.

### library bind-source on vendored zlib with conditional or K&R definitions (2026-11-09)

Status: open. In guild-rebrew eight loose zlib functions (`zError`, `zcfree`,
`deflate_fast`, `deflateCopy`, `inflate_blocks`, `inflate`,
`inflate_blocks_sync_point`, `inflate_set_dictionary`) match the compiled vendored
objects byte for byte, but `library bind-source` stops with "source must contain one
complete definition with matching C symbol". Probe (`rebrew.c_syntax.parser.function_signatures`, `rebrew.source.binding.has_unique_source_definition`)
on the pinned zlib 1.1.3 sources: `has_unique_source_definition` is false for every one of
`zError`, `zcfree`, `zcalloc`, `deflate_fast`, `deflateCopy`, `inflate_blocks` and `inflate`,
and `zError`, `inflate_set_dictionary` and `inflate_blocks_sync_point` are also missing from the
signature map. The definitions in 1.1.3 are K&R style (`deflateCopy (dest, source) z_streamp dest;
z_streamp source;`), often behind macros (`local`, `ZEXPORT`). `zcfree` and `zcalloc` additionally
have three conditional definitions each (`#ifdef __TURBOC__`, `#if defined(M_I86)`,
`#ifndef MY_ZCALLOC`).
Wanted: evaluate the target's preprocessor defines when counting definitions, or accept
the bind when the compiled object defines the symbol exactly once, and parse K&R
parameter lists. The vendored source is pinned, so editing it is not an option.

## Rebinding a row onto a twin's source leaves its callers on the old name

Status: implemented for `source binding rebind --retarget-references`.
Verification and remaining scope are recorded in Guild
`.scratch/review/rebrew-upstream/FEATURE-retarget.md`.
`import-related --shared` integration remains open.

`rebrew source import-related --shared` and `rebrew source binding rebind` move a Gold row onto
the GoldTL twin's file and rename the row to the twin's C name (`fcn_0040b2f0` becomes
`fcn_0040c120`), but Gold callers such as `GOLD.fcn_0040aaf0.c` keep calling `fcn_0040b2f0`, so
the next Gold link has unresolved externals that RELOC comparisons never notice (call targets
are masked). `rebrew source rename fcn_0040b2f0 GOLD.0x0040b2f0` repairs them, and resolves
ownership per target correctly, but only once the old definition is gone: while the old
`GOLD.fcn_*.c` file still defines the name it refuses ("cannot bind ...: it declares a
definition", "binding source must be an unbound placeholder").
Wanted: an option on rebind and `import-related --shared` to retarget references to the
previous name in the same write, and to retire the old single-body file when no other row or
data record names it. guild-rebrew replay: `.scratch/xbin/gold_twins_adopt.py` does the three
steps in sequence (rebind, delete orphaned file, rename) for 97 Gold rows.

## import-related --va is slow for a single pair

Shipped in 6.93.2: when both addresses are given, the preview sizes and reads
only the selected donor and destination. The masked-hash pre-pass remains a proposal.

`rebrew source import-related --from Europa1400Gold_TL.exe --target Europa1400Gold.exe --va
0x... --source-va 0x... --shared --dry-run` takes 5 to 20 minutes per call on guild-rebrew
(5,165 GoldTL and 2,180 Gold rows), because it scores the whole donor side each time; a
masked-byte hash of equal-size functions found 127 exact Gold/GoldTL twins in under a minute
(`.scratch/xbin/twin_hash.py`). Wanted: with `--va` and `--source-va` given, compare only that
pair; and an exact masked-hash pre-pass before similarity scoring.

## Per-invocation compile timeout for diagnostic test calls

Shipped in 6.93.2: `rebrew test` and `rebrew verify` accept
`--compile-timeout SECONDS` for one invocation.

2026-11-12, guild-rebrew cast review: a shell/slot budget of 900 seconds does not extend the configured compiler timeout, which defaults to 60 seconds. Repeated `rebrew test src/Develop/DieGildeAddOn/game/spiel.c --target server.dll --no-promote --json` calls fail inside the experimental unshare runner after 60 seconds under host load. Final artifacts are in `.scratch/review/src-globals/batch41-80/header10.final.stderr`. The existing public `verify_entry` API accepts a config with only `compile_timeout` replaced, so the verification experiment can extend the invocation without changing shared project configuration, compiler flags, metadata, or source. Wanted: a test/verify CLI timeout option or documented per-process setting that overrides only this runtime budget, including multi-function files, without changing shared configuration. No backend defect is established by the timeout alone.

## Completed compiles blocked by disposable overlay synchronization

2026-11-12, guild-rebrew cast review. A complete 1,666-byte COFF object existed while the namespace-init compiler had closed its descriptors and waited for an explorer.exe child in kernel sync_inodes_sb. Ordinary 60-second comparisons failed; extending the budget did not release cleanup. Replaying the same OCI profile and source with only the disposable root overlay set to volatile completed in under one second. Fixed unshare_runner.c; /work remains a normal host bind mount. The native fixture now requires volatile root mount options. Before: the native concurrency/cleanup test timed out after 20 seconds. After: all 61 tests/test_unshare.py tests pass in 6.31 seconds. Evidence: guild-rebrew .scratch/review/src-globals/cleanup-probe/ and unshare-test-before.log / unshare-test-after.log. No target compiler flags or image changed.

## Compiler-backed contract audit contexts

2026-11-12: guild-rebrew `types reconcile CompareVector3WithinTolerance src/client_scene_transform.h --prototype 'int __cdecl CompareVector3WithinTolerance(float* a, float* b, float range);' --image-headers --dry-run --json` refuses on project-wide SDK parse errors and incomplete conditional includes. Server alone has 1,731 parse-error contexts, 61 multi-declarator contexts and 33 incomplete closures before the scoped audit fix. Typedef uncertainty was already name-scoped. `capture_msvc_context` captures one explicit CMake output, with strict staging/flag/macro/path checks; it cannot transparently replace the lexical all-target audit. Wanted: compiler-backed contract contexts with physical source mapping, selected-name/type/macro dependency evidence, and reusable per-TU preprocessing inputs. Missing includes and parser recovery may hide the selected name, so raw-name absence must not bypass those gates. Replay evidence and profiles: guild-rebrew `.scratch/review/rebrew-upstream-2/`.

## November 12: shifted instruction streams

- Implemented: expose climb's normalized instruction alignment in test/diff JSON
  and persist the promoting measurement independently of byte STATUS. Positional
  `match_count` rewarded shifts: GoldTL 0x459870's behavior correction dropped
  97 to 7 positional bytes, while gm_AllocSpieler rose 859 to 909 positional
  matches as aligned pairs fell 740 to 728 (climb scorer evidence). Replay:
  `rebrew test src/Develop/Units/m_alloc/GOLDTL.fcn_00418bc0.c --target Europa1400Gold_TL.exe --no-promote --json`
  in guild-rebrew. The shared aligner measures full extracted object bytes
  without a second compile; the score remains diagnostic, never byte coverage.

## Batch status writes for multi-function test promotion

**Shipped in 6.78.0.** Multi-function `rebrew test` batches STATUS writes
per source and publishes verify-cache updates for accepted rows. See the
[release note](../CHANGELOG.md#6780---2026-11-25).

The 2026-11-12 Guild compiler-flag audit found that `test.py` rewrote a roughly
21 MB function store for each promoted verdict. The `references/minizip/unzip.c`
replay compared 31 functions across three targets. The audit asked to batch
promotions while preserving verdict guards, verification evidence, settings,
and cache-write ordering. Receipts are under `.scratch/sol/flags/` in Guild.
Replay from Guild with `rebrew test references/minizip/unzip.c --source-targets --json`.
The diagnostic control adds `--no-promote`.

Batch status write audit follow-up (2026-11-12): the minizip whole-file promoting run was interrupted after 23/31 durable verifications; it thus has no completed `014.recorded.run.json`. Exact completed timing control is `013.recorded.run.json`; recovery evidence is guild-rebrew `.scratch/sol/flags/014.recovery.json`, `014.resume.*.run.json` and explicitly assembled `014.recorded.json`. Diagnostic measurements finished intact. Final report: `.scratch/sol/flags/REPORT.md`; 16 overrides cleared, no new byte matches, 11 previously linked EXACT server library rows now object RELOC pending renewed raw-link evidence.

## December 4 readability tooling review

Guild landed five source maintenance tools in `e459f7061`, extended
record typing to 33 layouts across the tree in `4a9934bf0`, and reran
the address tools after more data was named in `b0dbcb554`. These scripts
still exercise cases beyond the Rebrew 6.104.0 commands.

1. **Consolidate declarations using reviewed header owners.** Build on
   `types contracts`, `types reconcile`, and `data header`. Report repeated
   declarations and their visible header equivalents by translation unit
   and target. Preview removal or a header include only when every active
   configuration resolves the same ABI and declaration. Leave conflicts,
   incomplete include closures, changed linkage, and uncertain K&R
   prototypes for review. Guild lane 201 counted 15,170 extern lines and
   about 23,300 function prototypes in C files. Its task and the lane
   202/203 type decisions provide fixtures. Header choice and type
   decisions belong to the project.
   `types contracts` now reports header duplicate candidates.
   `types reconcile --verify` can apply one reviewed prototype at a time.

2. **Share the native verification and rollback step.** Reuse
   `test --source-targets --no-promote`, the linked-image checks, and the
   existing source/provenance rollback writer. Compare baseline and
   candidate rows by target and VA. Reject missing rows or failed builds
   and restore the exact input bytes of refused edit groups, including
   generated headers. Keep object measurements and linked-image verdicts
   distinct. Use an explicit policy for reviewed relocation-only
   changes. Guild's first integration restored 17 files after cast
   cleanup and five after record typing. In the same pass it accepted
   109 equal-size, equal-match-count client EXACT to RELOC transitions
   for address naming. See Guild's provenance ledger and
   `.scratch/cross/verify_diff.py`.
   The initial shared gate compares strict object measurements and is
   available through `source drop-dead-casts --verify` and
   `types reconcile --verify`. Linked-image
   checks and an explicit relocation-only policy remain separate work.

3. **Extend the existing cast pass to typed subscripts.** Add the
   `*(T *)(p + K)` to `p[K]` case from `scripts/drop_dead_casts.py`
   when the original pointer already has the same complete element type
   and both forms preserve the address calculation in every active
   context. Use typed syntax and preserve qualifiers and macro boundaries.
   Replay `test_same_type_and_subscript` and
   `test_config_specific_function_like_macro_arg_not_deleted`.
   The typed subscript rewrite is implemented in `source drop-dead-casts`.

4. **Teach `source symbolize` to resolve edition address aliases.** Start
   with object-like aliases, including chains, from
   `scripts/replace_addr_macros.py` and `scripts/name_raw_addresses.py`.
   Use native operand evidence and `data resolve` to require one named
   storage object and a valid offset in every active target. Remove a
   definition or conditional block only after checking its remaining
   uses. Treat callback and bare bound rewrites from
   `scripts/name_literal_addresses.py` as separate evidence cases.
   Fixtures cover conflicting editions, hidden declarations, interior
   array offsets and one-past bounds.

5. **Apply reviewed record layouts to existing C.** Build on
   `types recover` for layout evidence and `types check` for
   verification. Begin with a reviewed layout and a table, producer or
   parameter whose type is known. Rewrite only accesses with proven
   offset, width, and alignment. Later work can collect cross-file
   type-flow evidence without silently changing public signatures or
   ABI. Guild's `scripts/type_records.py` tests cover overlapping
   fields, incompatible uses, protected definitions and target scoping.

The five Guild script test files passed 41 tests at `7f812777b`.
No source batch was applied during the review.

## Deterministic readability follow-up

The follow-up reviewed expressions, declarations, numeric values, control
flow, types and layout, and source organization. The first implementation
uses typed-expression rules that can apply outside Guild:

1. Recognize atomic parentheses, address/dereference pairs, and plain
   pointer subscripts through the parsed AST. Keep macro expansions,
   volatile pointer reads, comments, and mixed-operator grouping.
2. Preview one source file against its configured compiler contexts.
   Require native comparison evidence for every edited function in every
   affected target, and reuse grouped rollback on verification failure.
3. Replay the same source with PE and ELF contexts, include missing native
   evidence as a refusal case, and check that apply leaves an empty plan.

The implementation is `source simplify`. Guild's
`src/Develop/Units/Msx/msx_StartStream.c` provides a small read-only
replay: `*&msx_Initialized` becomes `msx_Initialized`.

| Candidate | Evidence required before a write |
| --- | --- |
| Named flags and enum constants | `source simplify --constant LINE:COLUMN=NAME` takes the reviewed name and checks the value, integer type, and native result across affected targets |
| Floating-point pool loads | Native operand identity, immutable backing storage, exact bit-pattern round trip, and unchanged compiler output |
| Unused temporaries or redundant copies | `source simplify --copies` reports single-read copies. Removal still needs def-use and alias proof, initializer and lifetime effects, and volatile access analysis |
| Fixed-array bounds | `source simplify --array-bound LINE:COLUMN=ARRAY` requires a complete declared array and the same integer bound in each affected target |
| Branch, loop, and guard-clause rewrites | Matching evaluation order and effects on every reachable path |
| Include trimming and declaration relocation | Every dependent translation unit, preprocessing order, and ABI agreement |
| Field and array view recovery | Reviewed layout with matching extents, alignment, types, and target ABI |
| Code and header moves | Binding and include ownership, source provenance, and unaffected link order |
| Formatting and comment cleanup | Stable source locations for macros and a project-owned style rule |

Keep review-only cases out of the automatic pass until those inputs have
an explicit source and validation step. Guild-specific names, types,
and authoring rules stay in the project.

## 2026-12-05: Bind a legacy C data spelling to an existing canonical identity

Problem: Guild data rows already name `gm_DynastySequenceCounter` in GoldTL, Gold and German Gold, while C declarations/users and the two client scaffold definitions still spell `g_773d68`. `source rename g_773d68 gm_DynastySequenceCounter --data --dry-run --json` rejects the existing destination identities as duplicates; including the reviewed data rows rejects them because they do not name the legacy spelling. Neither refusal is permission to rewrite managed metadata or temporarily rename its identities.

Proposed capability: a reviewed source-reference binding operation for data, analogous to binding function placeholders to an existing identity. Select explicit destination rows and source/scaffold owners, show every definition/declaration/user and target-specific macro, retain canonical metadata names, and reject ambiguous storage or target ownership. Keep linked-provider and storage-extent proof separate from spelling changes.

Evidence/replay: `/home/maci/Projects/guild-rebrew/.scratch/readability-named-paths/dynasty-rename-preview.json`; `uv run --frozen rebrew data resolve 0x773d68 --width 4 --json`; search C for `g_773d68`. GoldTL raw map places the current scaffold symbol at0x8843f4, while native counter/getter load uses0x773d68. The raw-address getter is object EXACT; replacing its operand with an extern produces a different comparison scope and cannot be presented as an unchanged EXACT result. No source rename or metadata workaround applied.

## Account for evidenced data inside executable sections

Guild's German server contains eight bytes of the stock LIBCMT exsup3.obj signature
at 0x1001ceb4, immediately before the handler at object offset eight. The archive,
original image and unmodified raw link all contain VC20XC00. A managed DATA span
records the extent. Status still presents the bytes as NO_FUNCTION.

Report embedded data separately from game code, archive functions and padding.
Use the verified intersection of a data span with gaps in the function inventory.
Preserve unresolved and overlapping spans and distinguish registration from a byte
comparison. Replay in guild-rebrew with `rebrew status --target server_de.dll --json`
and `rebrew library inspect LIBCMT --member exsup3.obj --target server_de.dll`.

Implemented in released Rebrew 6.105.1 (status) and 6.105.2 (live and exported
section grids). On this project the status comparison verifies all eight bytes,
and Recoverage serves one eight-byte data cell at the reference address.
