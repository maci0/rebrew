# PRD 03: Skeleton & Iteration

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-12)
- **Owner**: rebrew team

**Feature:** Skeleton & Iteration Loop
**Value:** Cut the "write candidate C, compile, compare, fix" inner loop to
one keystroke per step, with auto-promoted STATUS and next actions ranked by
affected bytes.

## Problem It Solves

Without tooling, byte matching is brittle:

- Authoring a skeleton with the optional ADDRESS anchor, correct prototype,
  and metadata stub is tedious.
- Tracking each function's compile flags and whether it is exact or "close
  enough" (NEAR_MATCHING) needs bookkeeping that drifts.
- A non-matching candidate needs a diff that explains *why* (relocation?
  register choice? loop layout?), not a raw hex dump.
- Re-running the pipeline by hand on every save is slow; the user wants a
  tight test/diff/edit cycle.
- Reorganizing files (split, merge, rename with all cross-references) must be
  safe and idempotent or it corrupts in-progress work.

PRD 03 covers skeleton generation, test, diff, lint, split/merge/rename, and
the `todo` ranker that picks the next target.

## Users

- **Solo reverser** running `rebrew test` and `rebrew diff` thousands of
  times per project.
- **AI agent** (`rebrew-workflow` skill) looping `rebrew todo` → skeleton →
  edit → test.
- **Team lead** running `rebrew lint --summary` as a health check.

## Goals

- One-command skeleton from a VA, optionally embedding decompilation
  (r2dec/r2ghidra/Ghidra headless) and cross-references.
- A `test` command that:
  - Detects symbol, VA, size, and CFLAGS from source and metadata.
  - Compiles via MSVC6 (or the configured compiler).
  - Byte-compares against the target.
  - Auto-promotes STATUS (EXACT / RELOC / NEAR_MATCHING / STUB /
    SIZE_MISMATCH) in `rebrew-functions.toml`. (`MISSING_SIZE` is a
    `rebrew verify` verdict; `rebrew test` never writes it.)
- A `diff` command classifying mismatches as structural / relocation /
  register / invalid-relocation, optionally writing BLOCKER metadata.
- A `lint` command validating declaration bindings and dedicated metadata,
  rejecting inline state (no legacy migration reader).
- Dry-run-friendly `split`, `merge`, `rename` that never lose annotations.
- A `todo` ranker ordering actionable work by affected bytes, then estimated
  effort, across categories (compile-error, fix-delta, improve-match,
  start-function, identify-library, run-prover).

## Non-Goals

- `test` does not run the GA (PRD 04).
- `skeleton --decomp` does not promise a clean compile; the decompilation is
  a hint, not a working candidate.
- `lint` neither restructures code nor migrates old blocks; its fixes remove
  redundant flags and backfill resolvable section metadata.
- `merge` does not re-resolve forward references between functions; include
  ordering in the merged file is the user's job.

## Functional Requirements

### `rebrew skeleton`

- `rebrew skeleton 0x10003da0` writes `src/<target>/<name>.c` with an
  ADDRESS anchor and placeholder body, recording identity and missing SIZE in
  dedicated function metadata.
- `--name` overrides the derived function name; `--output` the destination path.
- `--batch N` generates the N smallest uncovered skeletons (`--min-size`,
  `--max-size` filter; `--skip-fragments` excludes entries whose first bytes
  look like data/fragments).
- `--force` overwrites an existing file.
- `--append PATH` appends the definition and its ADDRESS anchor to an
  existing multi-function `.c` file.
- `--decomp [--decompiler auto|r2ghidra|r2dec|ghidra|kuna|m2c|angr]` embeds a
  decompilation; `--decomp --decomp-body` writes the decompiled C as the body
  (a real GA seed) instead of a comment block.
- `--xrefs --endpoint URL` fetches Ghidra cross-references as comments.
- `skeleton` records identity and fills missing `SIZE` in the function store.
  Intake can seed `STUB`, comparisons record byte verdicts, and
  `rebrew blocker` records blocker evidence. Keep volatile state out of C.

### `rebrew test`

- Compiles one `.c` (or every `.c` with `--all`) with the target's compiler
  profile (default `msvc-6.0`) via its image (Docker default; Podman/unshare
  via ADR-032), extracts the named COFF symbol, and byte-compares it.
- Symbol and declaration come from C/metadata bindings; VA, STATUS, SIZE, and
  CFLAGS from dedicated metadata/configuration.
- `--va`, `--symbol`, `--size`, `--target-bin`, `--cflags`, `--toolchain` override.
- `--no-promote` suppresses metadata writes, including STATUS and explicit
  flag/toolchain/size overrides (auto-skipped for files outside the project).
- Batch: `--all` (+ optional `--dir`, `--module`, `--jobs JOBS`, `--dry-run`).
- Exit codes: 0=EXACT/RELOC, 1=NEAR_MATCHING/STUB/SIZE_MISMATCH,
  2=tooling error (compile failure, unextractable target bytes, VA-map scan
  failure, or usage error); 130 interrupted; 141 output pipe closed.
- A byte match (EXACT/RELOC) clears BLOCKER unless the source contains inline
  asm (`__asm`, `_asm`, or `__emit`). W020 accepts a blocker or current
  original-assembly evidence for the definition and target.

### `rebrew diff`

- Compiles, compares, and renders a hex diff with markers (`==` identical,
  `~~` relocation diff, `RR` register encoding diff with `--register-aware`,
  `**` structural, `XX` invalid relocation).
- `--mismatches-only` shows only `**` and `XX` lines.
- `--register-aware` normalizes register encodings.
- `--format csv` emits CSV.
- `--fix-blocker` writes the inferred BLOCKER/BLOCKER_DELTA to `rebrew-functions.toml`.
- `--ignore-lint` runs despite annotation lint errors.
- Exit codes: 0=no structural diff, 1=structural diff, 2=build failure;
  130 interrupted; 141 output pipe closed.

### `rebrew lint`

- Validates optional ADDRESS anchors, canonical function/data metadata,
  source declarations, compiler settings, and project conventions.
- E024 rejects inline state and obsolete marker blocks; no old schema or
  migration parser exists. Full diagnostics:
  [ANNOTATIONS.md](../ANNOTATIONS.md#lint-reference).
- `--fix` removes redundant flags and backfills resolvable data sections;
  `--dry-run` previews without writing.
- `--summary` prints a STATUS/origin breakdown.
- `--quiet` errors only; `--json` machine-readable.

### `rebrew source register`

- Registers current ADDRESS anchors bound to the next C declaration.
- Preserves stored fields and verdicts; `--dry-run` previews the validated plan.
- `--support REASON` records a target-scoped support file purpose.
- Rejects old inline blocks and store formats; no migration reader exists.

### `rebrew source split` / `rebrew source merge` / `rebrew source rename`

- `split SRC` writes one `<name>.c` per function; `--va` extracts one
  function and leaves the rest; `--output/-o` sets the output directory;
  `--dry-run`, `--force` available.
- `merge SRCS... -o OUTPUT` (files or directories) deduplicates preambles
  (includes, typedefs), preserves declaration-bound ADDRESS anchors, and
  retargets dedicated metadata rows. `--consolidate` hoists unique
  includes/externs/typedefs/intrinsics to the top of the merged TU;
  `--delete` removes the inputs on success.
- `rename TARGET NEW` takes a function name, file path, or VA and updates
  dedicated identities, definitions, extern declarations, and
  cross-references. `--file NAME` renames the file.

### `rebrew todo`

- Emits one interleaved list ranking actionable work by affected bytes, then
  estimated effort. Setup steps lead; audit-only items follow actionable work.
  Shared translation-unit compile errors collapse into one action covering
  the file's unfinished spans:
  - `setup`; fresh project steps.
  - `compile-error`; failed verify.
  - `extract-error`; symbol not found in `.obj`
    (binding/symbol/implementation issue).
  - `fix-delta`; known small deltas (≤20 B) ripe for flag sweep / GA.
  - `improve-match`; in progress without a small delta.
  - `start-function`; uncovered, ranked by size + difficulty.
  - `missing-annotation`; in Ghidra but no C body / SIZE metadata.
  - `identify-library`; uncovered library code: a library-module name, or
    bytes matching a cached stock archive with no LIBRARY metadata identity yet.
  - `run-prover`; near-matches eligible for `rebrew prove`: delta ≤ 8 B
    and function ≤ 500 B.
  - `exact-only`; a `RELOC` function, identical only with relocations
    masked; scored 0, below every eligible item.
  - `postlink-mangled`; a function whose bytes in `build/<target>` a postlink
    fixer rewrote, found by diffing the span against a configured `raw_link`;
    scored 0, absent without one.
  - `documented`; IAT thunks / non-reproducible code (audit only, hidden
    by default).
  - `naked-reconstruction`; byte-exact via a generated naked skeleton
    (`source = "naked"` in `rebrew-functions.toml`); reproduced, not
    decompiled, so it stays queued until the real C body matches.
  - `data-drift` / `start-data`; data symbols needing `rebrew verify --data`.
- `--limit N`, `--category C` filter.
- `--stats` adds a coverage stats header.

## User Stories / Workflows

### Story 1: From VA to first match

1. `rebrew todo --json` tops with `start-function 0x10003da0`.
2. `rebrew skeleton 0x10003da0 --decomp` writes `src/main/sub_10003da0.c`
   with embedded pseudocode.
3. User edits the body and saves.
4. `rebrew test src/main/sub_10003da0.c` reports `NEAR_MATCHING (delta 6)`.
5. `rebrew diff src/main/sub_10003da0.c --register-aware` shows three `RR`
   register-encoding lines.
6. User switches `/Os` to `/O1` via `rebrew cfg module set-cflags`; rerunning
   `rebrew test` promotes STATUS to EXACT.

### Story 2: Cleaning up a multi-function file

1. `rebrew source split src/main/crt_env.c` writes each function to its own
   `.c` under `src/main/`.
2. `rebrew source rename old_helper new_helper --file new_helper.c` renames
   the function across files.
3. `rebrew lint` checks retargeted identities and declarations;
   `rebrew lint --fix --dry-run` previews supported flag/section repairs.

### Story 3: Quick action triage

1. After a break, `rebrew todo --stats` shows 12 compile errors, 8 fix-delta
   candidates, 200 start-function items.
2. The user fixes compile errors first (`rebrew todo --category compile-error`),
   clears fix-delta with `rebrew test`/`rebrew diff` cycles, then starts new functions.

### Story 4: CI lint gate

1. CI runs `rebrew lint --json --quiet`; non-zero exit fails the build and
   prints `E001`/`E002` errors with file+line.

## CLI Surface

Command reference: [`rebrew skeleton`](../CLI.md#rebrew-skeleton),
[`rebrew test`](../CLI.md#rebrew-test),
[`rebrew diff`](../CLI.md#rebrew-diff),
[`rebrew lint`](../CLI.md#rebrew-lint),
[`rebrew source`](../CLI.md#rebrew-source),
[`rebrew todo`](../CLI.md#rebrew-todo).

## Success Metrics

- `rebrew test` round-trip (no cache) under 1 s on a 50-line C file.
- With cache hits, `rebrew test --all` over 500 functions runs under 5 s.
- STATUS updates in `rebrew-functions.toml` follow the promotion policy;
  tooling failures stay in the run report and preserve earned results. No
  out-of-band STATUS writes from the source file.
- `rebrew lint --fix --dry-run` reports proposed fixes without writing.
- `rebrew todo` breaks equal-impact, equal-effort ties by VA.

## Open Questions / Known Limitations

- `rebrew test` auto-promotes only for files inside the project root;
  external paths skip promotion and report why.
- `rebrew diff` classifies only systemic compiler differences (register
  allocation, branch layout, frame choice), not algorithmic or type-level ones.
- `rebrew skeleton --decomp` needs its selected backend; if unavailable it
  writes a bare skeleton with a warning.
- `rebrew source rename` updates cross-references best-effort by scanning the
  reversed directory and deliberately skips macros and string literals;
  `grep` for the old name afterwards if in doubt.
- `rebrew source split` and `rebrew source merge` use C definitions and
  dedicated identities, preserve file-scope storage and quoted header
  providers, and refuse ambiguous or incompatible input. Preview, and verify
  compiler-sensitive declaration order after reorganizing.
