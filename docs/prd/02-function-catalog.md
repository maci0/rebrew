# PRD 02: Function Catalog

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-10)
- **Owner**: rebrew team

**Feature:** Function Catalog & Triage
**Value:** A complete, queryable inventory of every function in the target
binary (covered, uncovered, library, stub), so the user always knows what is
left and where the easy wins are.

## Problem It Solves

Real projects have thousands of functions. Without one ground-truth catalog
the user:

- Cannot tell what is done, in progress, or untouched.
- Cannot separate first-party game code from third-party library code (CRT,
  zlib, DirectX) matchable from upstream sources.
- Has no machine-readable coverage data for dashboards (recoverage) or CI gates.
- Re-disassembles the same VA instead of extracting `.bin` files once.

The catalog merges **all** known function metadata (Ghidra exports, the
discovery inventory, FLIRT signatures, CRT source mirrors, canonical
function/data metadata, optional declaration-bound ADDRESS anchors) in
process; `rebrew coverage export --output snapshots/` writes it as
`snapshots/coverage-<target>.toml`. Function identity and state live in
`rebrew-functions.toml`, which `status`, `todo`, and the dashboard read directly.

## Users

- **Solo reverser** running `rebrew todo` to pick the next work.
- **AI agent** (`rebrew-intake`, `rebrew-workflow` skills) running catalog +
  FLIRT + CRT triage during onboarding.
- **Dashboard / CI** reading `snapshots/coverage-<target>.toml` for progress.
- **Team lead** sharing a high-level progress view (`rebrew status`, dashboard).

## Goals

- One catalog scan (`rebrew coverage catalog`) builds the grid in process and
  prints a summary; `--export-ghidra` prints Ghidra export instructions,
  `--export-ghidra-labels` writes detected labels.
- Bulk extraction of raw `.bin` slices of uncovered functions (`rebrew binary extract`).
- FLIRT scan flagging library functions (`rebrew library scan-signatures`).
- CRT matcher mapping `kind = "LIBRARY"` rows to a specific MSVC CRT source
  file (`rebrew library crt-match`).
- Clear-text coverage document (`rebrew coverage export --output snapshots/`).

## Non-Goals

- The catalog does not modify source files; it may write requested exports
  and derived caches, but `.c` files are read-only.
- `rebrew binary extract` writes `.bin` files only, never C skeletons (PRD 03).
- `rebrew library scan-signatures` is signature-driven; it infers no arguments or types.
- CRT matching identifies *which* CRT source likely produced a function; it
  does not compile or verify it (PRD 03/05).

## Functional Requirements

### `rebrew coverage catalog`

- Scans `reversed_dir` `.c` files and joins their C definitions with canonical
  `rebrew-functions.toml` rows via optional declaration-bound ADDRESS anchors
  (ADR-030; old reccmp-style inline marker blocks are rejected).
- Loads optional `function_structure.json` (discovery inventory / Ghidra export).
- Builds a registry from the target's function inventory
  (`function_structure.json`, written by `rebrew intake`, `rebrew binary
  functions` or a Ghidra export) and configured DLL exports, joined with the
  source-bound canonical rows (`rebrew-functions.toml`).
- Canonical size comes from the inventory (catalog beats annotation).
  `--summary` prints `Inventory functions: N, IAT thunks: M`.
- Output modes, combinable:
  - Default: scan + validate, print the summary table. `catalog` writes no
    coverage export (derived caches under `.rebrew/` may refresh) and leaves
    canonical metadata unchanged. `rebrew coverage export --output snapshots/`
    renders the document from the same in-process scan.
  - `--data-json` / `--csv` (removed): no replacement for the grid JSON or
    reccmp-compatible CSV. Readers use `snapshots/coverage-<target>.toml`
    (see [COVERAGE_DOCUMENT.md](../COVERAGE_DOCUMENT.md)).
  - `--summary` prints the summary table to stderr.
  - `--export-ghidra` prints interactive Ghidra MCP export instructions for
    `function_structure.json` / `ghidra_data_labels.json` (writes no cache;
    refuses `--json`).
  - `--export-ghidra-labels` writes `ghidra_data_labels.json` from detected
    jump/dispatch tables.
  - `--fix-sizes` rewrites `SIZE` in `rebrew-functions.toml` only when the
    canonical size exceeds it (never shrinks); `--force` skips the prompt and
    is required with `--json`.
- `--json` produces machine-readable output.

### `rebrew binary extract`

Three subcommands:

- `extract list`: enumerate un-reversed candidates from the function list.
- `extract show VA [--size N]`: disassemble one function (hex by default);
  `--size N` overrides the recorded size, also for VAs outside the candidate
  list (e.g. already reversed).
- `extract batch [N] [--start M]`: extract + disassemble the N (default 20)
  smallest un-reversed functions, optionally offset into the sorted list.

All three take `--binary` and `--json`; `list` and `batch` also take
`--min-size`/`--max-size`. `.bin` files land in the configured `bin_dir`.

### `rebrew library scan-signatures`

- Scans the target PE/ELF with FLIRT signatures (`.sig` or `.pat`).
- Emits matched VAs + likely library identities.
- `--min-size` drops tiny, likely-noise matches.
- `--va VA` checks one function VA (hex) instead of all of `.text`.
- `--show-ambiguous` also reports ambiguous matches (offsets with >3
  candidate names).
- `--binary PATH` overrides the binary; `--target` selects from `rebrew-project.toml`.
- `--json` emits structured matches.

### `rebrew library crt-match`

- Indexes the `crt_sources` target table (set via `cfg detect-crt` or by hand) by symbol.
- Ranks indexed candidates for `kind = "LIBRARY"` rows (or one VA).
- `--all` covers every LIBRARY row.
- `--fix-source` records `SOURCE` as `FILE:LINE` in the function's
  `rebrew-functions.toml` entry when confidence ≥ 0.85 and the line is
  nonzero. Filename-only matches are hints. The `.c` file is read-only.
- `--dry-run` previews `--fix-source` writes.
- `--index` prints the built CRT index.
- `--json` emits structured matches.

### `rebrew library match`

- Byte-compares reversed functions against linked static libraries (`.lib`/`.a`) to flag linker-supplied code (ADR-013).
- `--lib PATH` adds a specific static library (repeatable).
- `--stock-lib NAME` adds a stock archive from the toolchain docker image (e.g. `LIBCMT.LIB`).
- `--compile-commands PATH` indexes objects built from a source-vendored
  tree. Without archive flags, an existing `build/compile_commands.json` is
  used by default; with `--lib` or `--stock-lib`, pass `--compile-commands`
  explicitly to index objects too.
- Without `--lib`/`--stock-lib`, ingests `targets.<name>.external_libs` (path
  specs as libraries, bare names as stock archives); errors if the resulting
  archive and object set is empty (ADR-013).
- `--va VA` tests one function; it needs an extent from inventory or metadata.
- Since 6.10.0, batch matching requires the full native inventory extent.
- `--allow PATH` ignores known library VAs listed in a file.
- `--json` emits structured matches.

### `rebrew coverage export --output snapshots/`

- Scans in process and writes `snapshots/coverage-<target>.toml`, one
  clear-text document per target with functions, globals, sections and their
  cells, verify results, and status history. The reader derives every
  aggregate (per-section buckets, byte coverage, `function_stats`), so none
  can disagree with its rows.
- Replaces supported snapshots as whole files; refuses an unsupported version
  or unimported history. See [importing history](../COVERAGE_DOCUMENT.md)
  before retiring a snapshot.

## User Stories / Workflows

### Story 1: First intake of a new binary

1. After `rebrew init` + `rebrew doctor`, `rebrew library scan-signatures --json`
   finds 412 MSVCRT/MFC/DirectX functions.
2. `rebrew coverage catalog --json` reports the summary (the document itself
   comes from `rebrew coverage export --output snapshots/`).
3. With the inventory from `rebrew intake` or `rebrew binary functions`,
   `rebrew binary extract batch 20` writes up to 20 `.bin` files.
4. `rebrew coverage export --output snapshots/` writes
   `snapshots/coverage-<target>.toml` for offline Recoverage viewing.

### Story 2: Mapping library functions to upstream source

1. Dozens of `kind = "LIBRARY"` rows lack source provenance.
2. The user previews `rebrew cfg detect-crt show`, then registers missing
   MSVC source mirrors with `rebrew cfg detect-crt apply`.
3. `rebrew library crt-match --all --fix-source` records each writable
   match's `SOURCE` (e.g. `vcsrc/.../strcpy.c:1234`) in `rebrew-functions.toml`.
4. `rebrew test` on the candidates promotes many to EXACT/RELOC, since the
   CRT source already compiles to identical bytes.

### Story 3: Resolving an inventory/annotation size disagreement

1. `rebrew coverage export --output snapshots/` shows the function's
   `size_by_tool`: stored `SIZE` for `_my_func` is 42, the inventory says 47.
2. After confirming the catalog chose 47 as canonical,
   `rebrew coverage catalog --fix-sizes` updates `rebrew-functions.toml`.
3. `rebrew verify` checks the new extent against the target.

### Story 4: Dashboard refresh

1. CI runs `rebrew coverage export --output snapshots/ --json` on every push to main.
2. CI uploads `snapshots/coverage-<target>.toml` for offline Recoverage
   viewing via `RECOVERAGE_SNAPSHOTS`.

## CLI Surface

Command reference: [`rebrew coverage`](../CLI.md#rebrew-coverage),
[`rebrew binary extract`](../CLI.md#rebrew-binary-extract),
[`rebrew library`](../CLI.md#rebrew-library).

## Success Metrics

- `rebrew coverage catalog --json` runs under 10 s on a 5000-function binary
  on the reference machine in `docs/PERFORMANCE.md` (a measurement on that
  machine, not a host-independent guarantee).
- After FLIRT + catalog + CRT triage, LIBRARY-attributed uncovered functions
  in `rebrew todo` fall below 5% on the validation corpus (the rest become
  `identify-library` work).
- The `coverage-<target>.toml` format is stable across patch releases (its
  `version` field is the format version).
- `rebrew status` output is human-readable; metadata TOMLs diff cleanly in
  `git diff` (deterministic ordering).

## Open Questions / Known Limitations

- Rebrew ships no `.sig` files. `rebrew library init-signatures` copies the
  sibling `recondb` checkout into `flirt_sigs/` (`--matched-only` copies only
  sigs matching the target); `rebrew library signatures` builds `.pat` files
  from `.lib` archives. `.pat` → `.sig` still needs upstream `sigmake`.
- CRT matching uses symbol heuristics; ambiguous names yield multiple
  candidates needing manual disambiguation.
- The function list ingester reads `function_structure.json` (discovery /
  Ghidra export); `functions.txt` is gone.
- Discovery/intake supplies `function_structure.json`; the `_generated_by`
  filter excludes Rebrew-stamped inventories from external Ghidra evidence.
  `rebrew sync pull-data` fetches live Ghidra labels; `sync push` exports local fields.
- `rebrew binary extract show` disassembles for the configured target architecture.
