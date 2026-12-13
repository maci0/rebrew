# Source-Side Gap Report

- **Status**: All 33 distinct gaps are closed. The report records 30 fixes:
  29 closed directly, plus `rebrew binsync export` marked fixed in its
  heading; three sync issues were resolved by redesign (counted in the 30),
  and one issue was superseded by ADR 030, also counted in the 30.
  See the [audit summary](#summary) for the counts.
- **Date**: 2026-05-20 (audited 2026-08-22, re-audited 2026-09)
- **Owner**: rebrew team

> **Correction:** `rebrew coverage build` and its `db/coverage-<target>.toml`,
> named in the 2026-09 notes below, were later replaced by
> `rebrew coverage export --output <dir>` ([ADR 031](../adr/031-live-coverage-views.md)).
>
> **Correction (checked 2026-11-12 against `src/rebrew/ghidra/cli.py`):**
> field sync is `rebrew sync push` and `rebrew sync pull`, each with
> `--state-dir`. Pull takes `--accept-binsync` and `--accept-local`.
> `rebrew sync push` has no `--push` or `--pull` flag. The removed
> `--pull-signatures`, `--pull-structs`, `--pull-comments`, and
> `--accept-ghidra` flags referenced below are superseded (see
> `rebrew sync push --help` and `rebrew sync pull --help`).
> `rebrew sync pull-data` remains a ReVa MCP command
> (data labels → `rebrew_globals.h`). This report preserves the original audit.

This report records gaps where the source/CLI diverges from the PRDs in this
directory, or where user-facing docs / agent skills claim what the code does
not back. The PRDs were tuned to reality first; the items below record the original
code and documentation work. The round-trip command shipped in May 2026
([PRD 05](05-verification-and-progress.md#rebrew-build-round-trip)).

Severities:

- **blocker**: misleads users or causes wrong behaviour.
- **enhancement**: feature gap or rough edge the PRD already flags as a goal.
- **nit**: cosmetic / documentation only; safe to defer.

> The August and September 2026 audits checked each entry against the source
> and CLI help of the time; paths, line numbers and quoted help refer to those
> revisions. The [summary](#summary) accounts for duplicates and later
> disposition changes.

---

## Feature: 01: Project Onboarding

### Gap: PRD claims `cfg add-target` auto-detects format/arch from binary, but the binary may not exist at add time

- **Gap:** `rebrew cfg target add NAME --binary FILE` calls `_detect_format_and_arch`
  on the binary path. If the binary is not yet placed (common on fresh projects), the
  detector silently falls back to defaults, writing a wrong stanza.
- **Evidence:** `src/rebrew/binary/cfg.py:388` `_detect_format_and_arch`, `src/rebrew/binary/cfg.py:711` `add_target`.
- **Severity:** enhancement (fixed)
- **Fixed:** `add_target` now refuses a missing binary without `--force` (and warns
  with it); `src/rebrew/binary/cfg.py:746` `--force` option, `:855` refusal; the silent wrong-but-quiet stanza is gone.
- **Original proposal (high level):** Warn loudly (or refuse without `--force`) when the
  binary is missing at the configured `original/` path, avoiding a silently
  mis-formatted target stanza.

### Gap: PRD describes `rebrew toolchain install-wibo`, code accepts the flag but does not document scope clearly

- **Gap:** `rebrew toolchain install-wibo` downloads `tools/wibo` if missing; help text
  does not say whether rerunning it replaces the binary.
- **Evidence:** `uv run rebrew doctor --help` (original help capture), `src/rebrew/wibo.py`.
- **Severity:** nit (fixed)
- **Fixed:** `rebrew toolchain install-wibo` downloads `tools/wibo` only when
  that path is missing and leaves an existing file in place
  (`src/rebrew/toolchain_cli/__init__.py` `install_wibo`). The help line does not say
  "no-op if already installed"; the text path prints `wibo already installed`.
- **Original proposal:** Help text could clarify that `--install-wibo` only acts if
  `tools/wibo` is missing or executable bit unset (idempotent).

### Gap: Multi-target compiler override is undocumented

- **Gap:** PRD 01 notes multi-target projects share one compiler profile and
  per-target overrides need manual TOML edits; the CLI has no
  `cfg set targets.<name>.compiler` shorthand beyond dotted-key set.
- **Evidence:** `src/rebrew/binary/cfg.py:1063` `set_value` handles arbitrary dotted keys
  generically, but the `--help` text only shows scalar examples; no shortcut.
- **Severity:** enhancement (fixed)
- **Fixed:** dedicated `rebrew cfg target set-compiler TARGET PROFILE` ships
  (`src/rebrew/binary/cfg.py:1481` `set_compiler`; `:1534` `compiler_tbl["profile"] = profile`), and the `cfg` epilog now shows dotted-key examples
  (`cfg set compiler.timeout 120`, `cfg show targets.main.binary`).
- **Original proposal:** Add a worked example to `rebrew cfg set --help` for
  per-target compiler overrides, or a dedicated `cfg set-compiler TARGET PROFILE`
  helper.

---

## Feature: 02: Function Catalog

### Gap: `rebrew binary extract show` lacks a `--size` override, despite skeletons / asm needing one

- **Gap:** `rebrew binary extract show VA` accepts `--min-size`/`--max-size` only as filters,
  while `rebrew binary asm show VA --size N` accepts a `--size` override: inconsistent.
- **Evidence:** `uv run rebrew binary extract show --help` (no `--size`),
  `src/rebrew/binary/extract.py:422` `show_candidate`.
- **Severity:** enhancement (fixed)
- **Fixed:** `show_candidate` now accepts `--size N` ("Override catalog-recorded size
  for this extraction"); `src/rebrew/binary/extract.py:425`.
- **Original proposal:** Add `--size N` to `extract show` so it can extract a single
  function with a known size override.

### Gap: `rebrew library scan-signatures` lacks a documented `--sig-dir` flag

- **Gap:** Help text says "Requires .sig/.pat signature files in the project or passed
  via `--sig-dir`," but the actual option is the positional `[SIG_DIR]` argument.
- **Evidence:** `uv run rebrew library scan-signatures --help` shows `SIG_DIR` as positional; epilog
  references non-existent `--sig-dir`.
- **Severity:** nit (fixed)
- **Fixed:** epilog now says "or pass a SIG_DIR argument" and no longer
  mentions `--sig-dir` (`src/rebrew/library/flirt.py:1413`).
- **Original proposal:** Update the help epilog to refer to the positional argument, or
  add `--sig-dir` as an alias.

### Gap: `rebrew coverage build` schema is not auto-migrated

- **Gap:** (acknowledged in the PRD) The schema version is stamped in metadata; on
  mismatch the tool errors instead of recreating, and users may not know to delete the file.
- **Evidence:** `src/rebrew/coverage/build_db.py` writes portable snapshots via `src/rebrew/coverage/db.py` (schema version handling).
- **Severity:** enhancement (fixed)
- **Fixed:** `_check_db_version` tells the user to pass `--force`; `--force` deletes
  the DB and rebuilds, and schema-less debris is auto-rebuilt
  (`src/rebrew/coverage/build_db.py` delegates to `coverage/db.py`).
- **Original proposal:** When the version mismatches, prompt to drop+recreate the DB or
  auto-recreate when `--force` is passed.
- **Amended (2026-09):** the store this gap is about is gone. `rebrew coverage export --output <dir>`
  writes one clear-text document per target (`<dir>/coverage-<target>.toml`): no
  schema version, `--force` unlink or `_check_db_version`. The fix above applied
  to the SQLite store and stays as its record; the gap cannot arise. See
  [COVERAGE_DOCUMENT.md](../COVERAGE_DOCUMENT.md).

### Gap: `rebrew coverage catalog --csv` output path is implicit

- **Gap:** Help text says `--csv` "Generate reccmp-compatible CSV" but doesn't tell
  users where it lands. Code writes next to data JSON (`db/`).
- **Evidence:** `src/rebrew/catalog/cli.py` `--csv` handling.
- **Severity:** nit (fixed)
- **Fixed:** the help line named here is gone with the flag. `src/rebrew/catalog/cli.py`
  has no `--csv` option, so there is no destination text to quote.
- **Original proposal:** Help line should mention the output path.
- **Later:** moot; `--csv`, the grid JSON and `catalog/export.py` are deleted;
  `rebrew coverage export --output <dir>` writes `<dir>/coverage-<target>.toml` and
  `rebrew coverage catalog` with no export or fix flag writes no artifact.
- **Current:** [ADR 031](../adr/031-live-coverage-views.md) replaced the
  generated coverage store. To write a portable snapshot, run
  `rebrew coverage export --output <dir>`.

---

## Feature: 03: Skeleton & Iteration

### Gap: `rebrew skeleton --endpoint` default disagrees with the Ghidra-sync skill default

- **Gap:** `rebrew skeleton` defaults `--endpoint` to `http://localhost:8080/mcp/message`,
  but the `rebrew-ghidra-sync` skill documents `http://localhost:8089` as the default
  ReVa endpoint.
- **Evidence:** `src/rebrew/skeleton.py:1841` (8080 via `DEFAULT_MCP_ENDPOINT`), `src/rebrew/agent-skills/rebrew-ghidra-sync/SKILL.md:48` (8080).
- **Severity:** blocker (fixed)
- **Fixed:** code and skill now agree; `skeleton.py:1841` defaults
  `--endpoint` to `DEFAULT_MCP_ENDPOINT` (`http://localhost:8080/mcp/message`,
  `src/rebrew/ghidra/client.py:186`), and the ghidra-sync
  skill documents the same (SKILL.md:48).
- **Original proposal:** Pick one canonical default (the codebase uses 8080/mcp/message),
  update the skill text, and consider centralising the constant in
  `rebrew.config` or `rebrew.ghidra.client`.

### Gap: `rebrew diff` exits with code 1 on a structural diff, masking true build failures in CI scripts

- **Gap:** `rebrew diff` exit codes are 0 (no diff), 1 (structural diff), 2 (build
  failure). Scripts often read non-zero as "compile broken", and "1" also means
  NEAR_MATCHING in `rebrew test`, which can confuse pipelines.
- **Evidence:** `src/rebrew/compare/diff.py` and `src/rebrew/verify/test.py` epilogs.
- **Severity:** nit (fixed)
- **Fixed:** `docs/CLI.md` carries "Exit Code Alignment: `rebrew diff` vs
  `rebrew test`" (`docs/CLI.md:114`, before Entry Points). It states the `test` contract
  (0/1/2) against `diff`, and tells CI to check `.status` / `.results[].status`
  / `.summary.structural` alongside the exit code.
- **Original proposal:** Document the alignment between exit codes across `test` and
  `diff` in one place (e.g. `docs/CLI.md`).

### Gap: `rebrew lint --fix --dry-run` interaction not enforced in help text

- **Gap:** PRD says "`--fix --dry-run` is safe to suggest to humans." Help text
  describes `--fix` and `--dry-run` separately but doesn't show their combination.
- **Evidence:** `uv run rebrew lint --help`.
- **Severity:** nit (fixed)
- **Fixed:** `rebrew lint --help` shows `rebrew lint --fix --dry-run` and says
  to preview with `--dry-run` (`src/rebrew/lint/__init__.py:311` example, `:315` Fixes note). The
  earlier "inline-metadata migrations" sentence is not in that epilog.
- **Original proposal:** Add an example showing `--fix --dry-run` as the safe preview
  combination.

### Gap: `rebrew source rename` does not document its safety semantics for macros / strings

- **Gap:** PRD documents the limitation. CLI help text doesn't.
- **Evidence:** `uv run rebrew source rename --help` epilog only mentions FUNCTION markers,
  definitions, externs.
- **Severity:** nit (fixed)
- **Fixed:** the `rebrew source rename` epilog says string literals are never
  rewritten and comments are rewritten only with `--comments`
  (`src/rebrew/source/rename.py`). It does not tell the user to grep afterwards.
- **Original proposal:** Add a one-line note that macro/string references are not
  rewritten, and recommend a follow-up `grep` for safety.

### Gap: `rebrew test --no-promote` auto-skip condition is undocumented

- **Gap:** PRD and CLI help (briefly) note that promotion is skipped for files outside
  the project, but users on symlinked paths may not see why STATUS did not update.
- **Evidence:** `src/rebrew/verify/test.py` (auto-skip logic).
- **Severity:** nit (fixed)
- **Fixed:** the `--no-promote` option says "Measure without metadata writes"
  (`src/rebrew/verify/test.py`). The command epilog adds that files outside the
  project are not promoted, and a skipped promotion logs
  `STATUS update skipped (<reason>)`. The parenthetical quoted in the earlier
  note is not the option's help text.
- **Original proposal:** Log a one-line message when STATUS is auto-skipped so the user
  isn't left guessing.

---

## Feature: 04: Byte-Matching Engine

### Gap: `rebrew prove` only verifies EAX equivalence

- **Gap:** (acknowledged in the PRD) Functions returning a struct/longlong (EDX:EAX)
  or with relevant memory side effects may be wrongly promoted to PROVEN.
- **Evidence:** `src/rebrew/matching/prove.py` (EAX goal), and PRD 04 open
  questions section.
- **Severity:** enhancement (fixed)
- **Fixed:** `--check-edx` (forced on when the return type is 64-bit) and
  `--watch-va` (compare 4 bytes of memory at a VA, repeatable) extend the proof
  goal beyond EAX; `src/rebrew/matching/prove.py:1569`/`1574` options; `_compare_state_pairs`
  checks EAX+EDX+watched memory (`prove.py:589`).
- **Original proposal:** Extend proof goals to cover EDX:EAX pairs and selected memory
  locations referenced by the function, behind a flag.

### Gap: `rebrew match run --no-seeds` and `--seed-file` interact silently

- **Gap:** Passing both `--no-seeds` and `--seed-file PATH` is accepted but their
  precedence isn't documented; current behaviour is `--no-seeds` wins.
- **Evidence:** `src/rebrew/matching/cli.py` (typer option declarations).
- **Severity:** nit (fixed)
- **Fixed:** both flags still document the precedence (`src/rebrew/matching/cli.py`):
  `--seed-file` is "Ignored if --no-seeds is also passed" and `--no-seeds`
  "takes precedence over --seed-file".
- **Original proposal:** Either error when both are supplied, or document that
  `--seed-file` overrides `--no-seeds`.

### Gap: Flag-sweep tier descriptions are CLI-only

- **Gap:** `quick|targeted|normal|thorough|full` tiers exist (`flag_data.py:80`)
  but the meaning of each tier and the time/flag-count tradeoff is not surfaced.
- **Evidence:** `src/rebrew/flag_data.py:80` sweep tiers; help text only
  lists the tier names.
- **Severity:** enhancement (fixed)
- **Fixed:** `docs/FLAG_SWEEP_TIERS.md` exists and documents tier sizes / runtime
  expectations.
- **Original proposal:** Document tier sizes / runtime expectations either in
  `docs/CLI.md` or a new `docs/FLAG_SWEEP_TIERS.md`.

---

## Feature: 05: Verification & Progress

### Gap: `rebrew verify` does not detect shared-header changes

- **Gap:** (listed in the PRD) Users must run `rebrew verify --no-cache` after any
  header edit, or stale cache hits hide regressions.
- **Evidence:** `src/rebrew/verify/cli.py` cache lookup uses the per-file cache key
  derived from compile flags + source bytes; headers are not in the key.
- **Severity:** blocker (fixed)
- **Fixed:** `src/rebrew/verify/hash.py` `headers_hash` + per-entry
  reached-header fingerprints (`verify/hash.py` `entry_headers_fp`, carried per
  entry as `verify/cache.py` `VerifyCacheEntry.headers_fp` and compared in
  `src/rebrew/verify/cli.py`) invalidate exactly the entries whose source reaches
  an edited header; the
  compile cache tracks headers independently via `include_fingerprint`.
- **Original proposal:** Either hash the include-line fingerprint into the cache key, or
  invalidate the entire compile cache when any `.h` file under `reversed_dir`
  changes. Cheap option: add a watch/dependency file timestamp check on first run.

### Gap: `rebrew status` reads source files at runtime; no warning when annotations are stale relative to metadata

- **Gap:** Status reports STATUS from `rebrew-functions.toml`, but if a user has
  inline STATUS markers (legacy), they will not match the displayed value.
- **Evidence in original audit:** `src/rebrew/status/__init__.py` and `src/rebrew/lint/source_rules.py` W019 warning for
  inline metadata.
- **Severity:** enhancement (superseded by [ADR 030](../adr/030-address-only-source.md))
- **Interim finding (August 2026):** `src/rebrew/status/__init__.py`
  does not scan for inline STATUS comments, and `src/rebrew/lint/__init__.py` has no
  W019 finding. The gap (a status run that warns about leftover inline
  markers) was reopened at that point.
  Current lint reports inline state as E024.
- **Original proposal:** When `rebrew status` is invoked, run a quick lint
  (W019) and print a hint if inline metadata is present anywhere in the project.

### Gap: `rebrew source graph` does not surface function-pointer call edges

- **Gap:** (noted in the PRD) Indirect calls through vtables / dispatch tables are
  missing from the graph, limiting its value for C++-heavy code.
- **Evidence:** `src/rebrew/depgraph.py` (string-match call detection).
- **Severity:** enhancement (fixed)
- **Fixed:** `rebrew source graph --include-dispatch` folds dispatch-table edges in as
  virtual `dispatch_0x<VA>` nodes (`src/rebrew/depgraph.py:12`, `:758`).
- **Original proposal:** Cross-reference `rebrew data dispatch` results into the graph
  builder so dispatch-table edges appear (perhaps under a `--include-dispatch` flag).

### Gap: `rebrew cache` does not report hit rate

- **Gap:** `cache stats` prints size + entry count but no hit/miss telemetry.
- **Evidence:** `src/rebrew/cache_cli.py` (no hit-rate field).
- **Severity:** nit (fixed)
- **Fixed:** `cache stats` now prints "Session: N hits, M misses (X% hit rate)"
  (`src/rebrew/cache_cli.py:160`).
- **Original proposal:** Track a session-local hit/miss counter in `CompileCache` and
  print a 1-day rolling summary in `cache stats`.

---

## Feature: 06: Data Section Analysis

### Gap: `rebrew data fix-bss` writes to `rebrew-data.toml`, but the SKILL.md still mentions `rebrew-functions.toml`

- **Gap:** Help epilogue mentions metadata writes; both the workflow skill and PRD
  reference `rebrew-functions.toml`. The actual writes for DATA/GLOBAL metadata go to
  `rebrew-data.toml` (`DATA_METADATA_FILENAME` in `src/rebrew/metadata/data.py:225`).
- **Evidence:** `src/rebrew/metadata/data.py:3` says "All fields belong in
  `rebrew-data.toml` at `cfg.metadata_dir`"; `src/rebrew/agent-skills/rebrew-data-analysis/SKILL.md`
  references `rebrew-data.toml` correctly, but PRD 03 / 05 broadly say "metadata in
  rebrew-functions.toml" without distinguishing.
- **Severity:** nit (fixed)
- **Fixed:** both skills now make the split explicit; data metadata lives in
  `rebrew-data.toml` (`src/rebrew/metadata/data.py:3`); `rebrew data fix-bss`
  writes there (`src/rebrew/data/cli.py:1226` `fix_bss`).
- **Original proposal:** Audit the data-section docstrings + skill text to make the
  function-metadata vs data-metadata split explicit. (PRDs in this directory already
  call it out.)

### Gap: `rebrew data dispatch` heuristic is not configurable

- **Gap:** The pointer-alignment heuristic is hard-coded; minimum table length and
  pointer range are not tunable.
- **Evidence:** `src/rebrew/data/scan.py:1697` `find_dispatch_tables` constants.
- **Severity:** enhancement (fixed)
- **Fixed:** `rebrew data dispatch` takes `--min-table-len` and
  `--max-pointer-stride` directly (`src/rebrew/data/cli.py` `execute_data`). There is
  no `--dispatch` flag they depend on.
- **Original proposal:** Surface `--min-table-len` / `--max-pointer-stride` options.

### Gap: `rebrew data header` overwrites `rebrew_globals.h` without backup

- **Gap:** (noted in the PRD) No `--out PATH` override and no prompt before
  clobbering hand-edits.
- **Evidence:** `src/rebrew/data/annotate.py:427` `gen_globals_header`.
- **Severity:** enhancement (fixed)
- **Fixed:** `rebrew data header` takes `--output PATH` (default
  `{reversed_dir}/rebrew_globals.h`) and `--force` to overwrite an existing
  file (`src/rebrew/data/cli.py:1250` `header`). There is no `--gen-header-out` flag.
- **Original proposal:** Add `--out PATH` and a `--force` guard; warn if the destination
  exists and was modified after the last `--gen-header` run.

---

## Feature: 07: Ghidra Sync

### Gap: Default MCP endpoint differs between `rebrew sync push`/`rebrew skeleton --endpoint` and the skill

- **Gap:** See the [original endpoint finding](#gap-rebrew-skeleton---endpoint-default-disagrees-with-the-ghidra-sync-skill-default)
  under PRD 03.
- **Evidence:** `src/rebrew/ghidra/cli.py:449`, `src/rebrew/ghidra/client.py:186`,
  `src/rebrew/agent-skills/rebrew-ghidra-sync/SKILL.md:48`.
- **Severity:** blocker (fixed) (duplicated from PRD 03)
- **Fixed:** code and skill agree on `http://localhost:8080/mcp/message`
  (`src/rebrew/ghidra/client.py:186`, `ghidra/cli.py:449`, SKILL.md:48).
- **Original proposal:** Pick one default and align.

### Gap: `rebrew sync push --pull-structs` writes a single `types.h` regardless of source module

- **Gap:** Multi-module projects get one merged `types.h`. Users wanting per-module
  isolation must edit the file by hand.
- **Evidence:** the removed `src/rebrew/ghidra/commands.py` `pull_structs`, output path
  `cfg.reversed_dir / "types.h"`.
- **Severity:** enhancement (resolved by the BinSync redesign)
- **Resolution:** `--pull-structs` (and its `--types-out` / `--by-module` shape) no
  longer exists. Struct fields round-trip through a BinSync state directory:
  `rebrew sync push --state-dir PATH` exports and `rebrew sync pull --state-dir PATH`
  imports. `rebrew sync push` takes neither `--push` nor `--pull`. The BinSync
  Ghidra plugin relays the state. There is no per-module `types_*.h` split, and
  rebrew does not re-emit the merged `types.h`. See [PRD 07](07-ghidra-sync.md).

### Gap: Sync's offline fallback is partial

- **Gap:** PRD claims a fallback to cached JSON. In practice `--pull-signatures`,
  `--pull-structs`, `--pull-comments`, and `--pull-data` all require live MCP; only
  the `--pull` function-name path and `--summary` consult the cache.
- **Evidence:** `src/rebrew/ghidra/commands.py` (multiple pull functions assume live
  client).
- **Severity:** enhancement (resolved by the BinSync redesign)
- **Resolution:** three of the four flags named above no longer exist, and the
  remaining `--pull-data` is a live ReVa MCP op with no cache fallback. The
  `sync` epilog now states the split plainly: field sync (names, comments,
  prototypes, structs, globals) is BinSync-primary and travels through the
  state dir; MCP is for the structural ops. There is no offline mode to
  document.

### Gap: `rebrew binsync export` is one-way _(fixed)_

- **Previously:** PRD listed this as a known limitation. There was no `binsync-import` command.
- **Now:** `src/rebrew/binsync/importer.py` provides `rebrew binsync import <state-dir>` (reads
  `functions/*.toml` + `global_vars.toml` back into `rebrew-functions.toml` / `rebrew-data.toml`
  for names/prototypes/globals, with `--accept-binsync`/`--accept-local` conflict handling,
  `--module` filter, `--dry-run`/`--json`). The exporter also now writes real global types
  and struct fields, and supports `--module` + `--git` (opt-in commit). Full `libbs`/stack-var
  bidirectional sync remains in [PRD 09](09-binsync-full.md).
- **Evidence:** `src/rebrew/binsync/export.py`, `src/rebrew/binsync/importer.py`, `docs/BINSYNC_INTEGRATION.md`.
- **Severity:** enhancement (fixed)
- **Original proposal:** Done; keep `docs/BINSYNC_INTEGRATION.md` as the user-facing reference for the current scope.

### Gap: `rebrew sync push --refresh-cache` doesn't refresh data labels

- **Gap:** `--refresh-cache` is documented to "Fetch all functions" but
  `ghidra_data_labels.json` (used by `rebrew coverage catalog --export-ghidra-labels` and
  the data analysis skill) is not refreshed unless `--pull-data` is invoked.
- **Evidence:** `src/rebrew/ghidra/cli.py` `--refresh-cache` handling.
- **Severity:** enhancement (resolved by the BinSync redesign)
- **Resolution:** `rebrew sync push` has no `--refresh-cache` flag; the Ghidra-side caches it
  used to refresh are gone. `function_structure.json` is the external discovery export
  and `ghidra_data_labels.json` is now generated by `rebrew coverage catalog
  --export-ghidra-labels` from detected tables, so there is no MCP data-label cache to
  keep in step.

---

## Feature: 08: Agent Skills

### Gap: No `rebrew skills list` discovery command

- **Gap:** Agents must scan `src/rebrew/agent-skills/` manually. There's no CLI
  command to enumerate installed skills.
- **Evidence:** No subcommand registered for skills in `src/rebrew/app/builtins.py`.
- **Severity:** enhancement (fixed)
- **Fixed:** `rebrew skills list` / `rebrew skills show` ship
  (`src/rebrew/skills.py:272` `list_skills`/`321` `show_skill`).
- **Original proposal:** Either ship a `rebrew skills list/show` subcommand or add a
  `docs/SKILLS.md` index that the agent loader can fetch first.

### Gap: SKILL.md examples are not lint-validated against the live CLI

- **Gap:** PRD captures this. Renames or removed flags can drift undetected.
- **Evidence:** Manual review only; no test asserts SKILL.md commands.
- **Severity:** enhancement (fixed)
- **Fixed:** `tools/validate_skill_commands.py` extracts `rebrew` command lines from
  every SKILL.md bash block and runs `--help` on each, wired into pre-commit
  (`.pre-commit-config.yaml` `validate-skill-commands`).
- **Original proposal:** Add a pre-commit hook or pytest case that extracts command
  lines from SKILL.md (e.g. by fenced-block parsing) and runs `--help` on each to
  verify the flags resolve.

### Gap: `rebrew-intake` skill suggests `rebrew doctor` before catalog/FLIRT, but doesn't mandate `cfg detect-crt`

- **Gap:** Without `cfg detect-crt`, `rebrew library crt-match --all` returns zero matches.
  The intake skill should chain it explicitly.
- **Evidence:** `src/rebrew/agent-skills/rebrew-intake/SKILL.md` intake procedure
  (no `cfg detect-crt` step).
- **Severity:** nit (fixed)
- **Fixed:** intake procedure now chains `rebrew cfg detect-crt apply`
  between doctor and crt-match (SKILL.md:107-109).
- **Original proposal:** Add `rebrew cfg detect-crt show` between doctor and crt-match in the
  intake procedure.

### Gap: Skill descriptions claim default ReVa port that disagrees with code

- **Gap:** See the [original endpoint finding](#gap-rebrew-skeleton---endpoint-default-disagrees-with-the-ghidra-sync-skill-default)
  under PRD 03.
- **Severity:** blocker (fixed) (duplicated)
- **Fixed:** the skill now documents `http://localhost:8080/mcp/message`
  (SKILL.md:48), matching the code default (`src/rebrew/ghidra/client.py:186`).

---

## Project-wide / cross-feature

### Gap: Two copies of `PRINCIPLES.md` with divergent text

- **Gap:** `src/rebrew/PRINCIPLES.md` and `docs/PRINCIPLES.md` frame "the system must
  never make a function worse" differently: the in-tree copy is more conservative
  ("never make worse"); the docs copy cites an unimplemented `rebrew promote`
  command and an explicit 75% threshold.
- **Evidence:** `diff src/rebrew/PRINCIPLES.md docs/PRINCIPLES.md` shows divergence
  starting on line 15.
- **Severity:** blocker (fixed)
- **Fixed:** `docs/PRINCIPLES.md` is now a symlink to `src/rebrew/PRINCIPLES.md`;
  the `rebrew promote` / 75%-threshold text is gone.
- **Original proposal:** Pick one canonical location (probably `docs/PRINCIPLES.md`) and
  delete the other, or have `src/rebrew/PRINCIPLES.md` be a symlink. Resolve the
  factual divergence about `rebrew promote` (no such command exists today).

### Gap: `docs/metadata_format.md` exists but CLAUDE.md / external refs use `METADATA_FORMAT.md` casing

- **Gap:** CLAUDE.md and PRD scaffolding reference `docs/METADATA_FORMAT.md` (upper
  case); the on-disk file is `docs/metadata_format.md` (lower case).
- **Evidence:** `ls docs/` and CLAUDE.md "Existing user-facing docs" list.
- **Severity:** nit (fixed)
- **Fixed:** file renamed to `docs/METADATA_FORMAT.md` (upper case, matching refs).
- **Original proposal:** Rename the file to match the conventional casing
  (`docs/METADATA_FORMAT.md`) or update the references.

### Gap: `docs/CONFIG.md` references `compiler_command` (legacy snake_case)

- **Gap:** `docs/CONFIG.md:286` lists `compiler_command` in the "what each tool
  reads" matrix. The actual TOML key is `compiler.command` (dotted) and the
  ProjectConfig attribute is `compiler_command`. Newcomers reading CONFIG.md may
  try `rebrew cfg set compiler_command "wine CL.EXE"` and fail.
- **Evidence:** `docs/CONFIG.md` (now uses dotted `compiler.command`),
  `src/rebrew/config/project.py:225` (`compiler_command` attribute),
  `src/rebrew/binary/cfg.py` (uses dotted form in examples).
- **Severity:** nit (fixed)
- **Fixed:** CONFIG.md now uses the dotted key `compiler.command` throughout
  (no `compiler_command` TOML key remains).
- **Original proposal:** Re-emit CONFIG.md to use dotted keys consistently.

### Gap: `rebrew test` and `rebrew verify` overlap is documented inline but no high-level "which one to use" page

- **Gap:** The test-vs-verify-vs-match decision criteria live only in the top-level
  `rebrew` epilog; users who skip it miss the guidance.
- **Evidence:** `uv run rebrew --help` epilog includes the table; no companion in
  `docs/`.
- **Severity:** nit (fixed)
- **Fixed:** `docs/CLI.md` now has a dedicated "test vs verify vs match" section
  with a decision table (`docs/CLI.md:23`).
- **Original proposal:** Move the table into `docs/CLI.md` or `docs/WORKFLOW.md`.

---

## Summary

The report contains 35 entries. PRDs 03, 07 and 08 describe the same MCP
endpoint disagreement, giving 33 distinct gaps.

- All three distinct blockers were fixed (five entries, because the MCP
  endpoint disagreement appears three times).
- Of 16 enhancements, 11 carry a `Fixed` bullet. The five without one are
  closed otherwise: ADR 030 superseded the inline-status proposal (the
  stale-annotation entry); the BinSync redesign resolved the per-module
  `types.h` split, partial offline fallback and `--refresh-cache` issues;
  and `rebrew binsync export` is marked fixed in its heading.
- All 14 nits were marked fixed. Several quoted help strings have since changed.

Top blockers: all FIXED as of 2026-08-22:

1. **Verify cache key omits headers.** FIXED: the verify cache keys on a
   per-entry reached-header fingerprint (`entry_fingerprint` and
   `entry_headers_fp` in `src/rebrew/verify/hash.py`, stored per entry in
   `src/rebrew/verify/cache.py`). Editing a header re-verifies the entries
   whose source reaches it. *(PRD 05.)*
2. **MCP endpoint disagreement.** FIXED: the ghidra-sync skill and ReVa
   consumers such as `rebrew skeleton --xrefs` and structural `rebrew sync`
   operations use `http://localhost:8080/mcp/message`
   (`DEFAULT_MCP_ENDPOINT` in `src/rebrew/ghidra/client.py`). Field-only
   `rebrew sync push` uses the BinSync state directory. *(PRDs 03/07/08.)*
3. **Duplicate PRINCIPLES.md files.** FIXED: `docs/PRINCIPLES.md` is a symlink
   to `src/rebrew/PRINCIPLES.md`; the `rebrew promote` / 75%-threshold text is
   gone.
