# PRD 05: Verification & Progress

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-12)
- **Owner**: rebrew team

**Feature:** Verification, Progress Reporting & Caching
**Value:** One cached, cheap source of truth for "what percentage of bytes
match today", guarding against regressions as changes ship.

> **Scope:** behavior spec (CLI contracts, goals, metrics) for `verify` /
> `status` / `source graph` / `cache` / `build round-trip`. Coverage document
> fields: [../COVERAGE_DOCUMENT.md](../COVERAGE_DOCUMENT.md).

## Problem It Solves

Beyond a handful of functions, the user needs:

- A bulk command confirming every reversed function still compiles to the
  expected bytes.
- An incremental cache so one edit does not recompile every file.
- A "where are we?" snapshot: counts per STATUS and percent coverage.
- A CI regression detector ("PR turns 3 EXACT → NEAR_MATCHING").
- A dependency graph of reversed functions.

Covered by `verify`, `status`, `source graph`, `cache`, and `build round-trip`.

## Users

- **Solo reverser** running `rebrew status` between sessions.
- **AI agent** (`rebrew-workflow` skill) running `rebrew verify --json` to
  catch regressions before promoting STATUS.
- **CI bot** running `rebrew verify --compare` to fail on regressions.
- **Team lead** generating `rebrew source graph --format mermaid` for design reviews.

## Goals

- Bulk verification (`rebrew verify`) with parallel compile, caching, and
  optional regression comparison.
- Read-only overview (`rebrew status`) of STATUS counts, source/target
  coverage, and progress against the canonical function list.
- Function dependency graph (`rebrew source graph`) as Mermaid / Graphviz /
  text, optionally focused on one function's neighbourhood.
- Persistent, inspectable, clearable compile cache (`rebrew cache`).
- Round-trip check (`rebrew build round-trip`) splicing eligible compiled
  functions into a copy of the original and checking the result.

## Non-Goals

- `verify` does not promote STATUS unconditionally: it writes through
  `update_statuses_batch` (gated by `should_promote_status`), recording the
  earned byte verdict (byte comparison updates status; PROVEN is not
  protected per ADR-024; SKIP stays parked; STUB is kept when no
  target size was available to measure against).
- `graph` runs no dataflow analysis; direct call edges come from identifiers
  in reversed sources, optionally plus binary-derived edges
  (`--include-dispatch` only; `--from-binary` adds binary xref edges to the
  source-derived ones).
- `cache` manages compiled objects in the configured backend; portable
  coverage exports belong to [PRD 02](02-function-catalog.md).
- `status` coverage comes from source bindings and dedicated metadata, not a
  live recompile (use `verify`).

## Functional Requirements

### `rebrew verify`

- Compiles each `.c` in `reversed_dir` with project CFLAGS and compares
  against the target DLL.
- Optional positional `file.c` limits the run to one source (ADR-018);
  `--dir` / `--module` compose with file scope.
- Reports byte verdicts such as EXACT, RELOC, NEAR_MATCHING (with delta),
  SIZE_MISMATCH, MISSING_SIZE; COMPILE_ERROR on compile failure.
- `--output` exports a report. `--compare` detects regressions against the
  local, gitignored `verify_baseline.toml` under `.rebrew/` or its target
  subdirectory, guarded by target, compiler and binary identity. A full plain
  run can establish the baseline; a passing full compare can advance it;
  scoped runs and failed compare gates leave it intact. Without a baseline,
  it warns and skips the regression diff.
- `--no-cache` bypasses saved verdicts and remeasures the selection, possibly
  reusing valid compiler objects. Edits to reached headers or include paths
  invalidate affected verdicts.
- `--summary` prints a STATUS breakdown.
- `--skip-libraries` excludes LIBRARY-marked functions; `--no-promote`
  measures without writing STATUS; `--prune-orphans` deletes metadata lacking
  a live source binding before verifying (earned results stay protected).
- `--data`, `--text`, `--whole-binary` compare linked artifacts with the
  reference. A configured `raw_link` is the default built artifact and counts
  as a raw link even when named via `--built`. `--raw-link` acknowledges a
  different raw artifact and enables linked verdict and evidence write-back.
  `--context PATH` compiles with extra declarations.
- `--jobs JOBS` parallel compiles; `--json` machine-readable.
- Exit codes: 0=all passed, 1=failures or regressions, 2=config or
  infrastructure error; 130 interrupted; 141 output pipe closed (ADR-018
  for the 0/1/2 gate semantics).
- Writes STATUS via `update_statuses_batch` (one read-modify-write, same
  promotion gate as `update_source_status`), keeping `rebrew-functions.toml`
  authoritative. `--dry-run` and `--no-promote` skip the write.

### `rebrew status`

- Reads `rebrew-functions.toml` (STATUS lives in per-function metadata via
  `rebrew.metadata`), source bindings, and function structure; no compile.
  Lint E024 rejects inline state in C; metadata is the only state source.
- Prints:
  - Counts per STATUS (PROVEN, EXACT, RELOC, NEAR_MATCHING, STUB, SKIP, …;
    per `workspace.status.KNOWN_STATUSES`; LIBRARY is a metadata
    classification, not a status).
  - Linked-file byte agreement, accounted virtual `.text`, sourced and
    matched function counts, and stored initialized-data verdict bytes.
  - A pointer to the next action (`rebrew todo`).
- `--json` machine-readable.

### `rebrew source graph`

- Scans reversed `.c` files for call targets; metadata labels each node's
  origin/status.
- `--format mermaid` (default) | `dot` | `summary`.
- `--focus FN [--depth N]` extracts a neighbourhood.
- `--cu-map` prints a compilation-unit report to stdout instead of building
  a graph; `-o/--output` with `--cu-map` is a hard error (redirect stdout).
- `--include-dispatch` adds a virtual `dispatch_0x<VA>` node per dispatch
  table detected in the binary, linked to its function-pointer targets
  (dashed edges in mermaid/dot).
- `--min-table-len N` / `--max-pointer-stride N` tune dispatch-table
  detection (with `--include-dispatch`).
- `--from-binary` adds call edges from the binary's xrefs to the
  source-derived edges (16-bit NE included).
- `--output PATH` writes to a file; `--json` emits a structured graph.

### `rebrew cache`

- `cache stats`: path, entry count, disk usage, size limit, and session
  hit/miss counts with hit rate.
- `cache clear`: deletes every cached `.obj` blob (`--force` skips the prompt).
- The default filesystem cache is `<project_root>/.rebrew/compile_cache/`;
  `[cache]` selects the backend.
- Keys include source, flags, reached-header fingerprints, and compiler
  execution identity (including the inspected image ID for image-backed
  builds). Remote recompile results bypass this cache.

### `rebrew build round-trip`

- Tries to compile and splice EXACT or RELOC functions into a copy of the
  original PE or ELF image; functions not spliced keep original bytes.
- Applies supported relocations from the compiled object. An unresolved
  catalog symbol skips that function; `--strict-catalog` makes catalog skips
  fail the run.
- `--fix-headers` header repair is PE only.
- Skips PROVEN functions (semantically equivalent, not byte-identical by design).
- Compares output and input SHA-256 and reports splice failures separately.
  Equal hashes alone do not prove every function was rebuilt.
- Writes the binary next to the target (suffix `.reasm`) or to `-o/--output`.
- `--dry-run` skips writing `.reasm`; the report is still emitted.
- `--filter SUBSTR` limits to symbols containing the substring.
- `--json` machine-readable report.
- Exit codes: 0=round-trip clean, 1=verification failure (including a
  catalog skip in strict mode), 2=usage or infrastructure error;
  130 interrupted; 141 output pipe closed.

## User Stories / Workflows

### Story 1: Pre-merge regression check

1. CI builds a baseline with a full verify on its reference revision, then
   runs `rebrew verify --compare --json` against it.
2. Any regression (EXACT → NEAR_MATCHING, etc.) fails the job.
3. The author runs the same command locally to find the offending file.

### Story 2: Fast incremental check after one edit

1. User edits one `.c` file and runs `rebrew verify`.
2. Unchanged files hit the cache and skip compiling; only the edited file
   (and dependents) recompile.
3. Wall-clock drops from minutes to seconds.

### Story 3: Visualising progress

1. `rebrew source graph --format mermaid --output docs/graph.md`.
2. Nodes are colored by STATUS from `rebrew.status_style.STATUS_HEX` (EXACT green,
   RELOC blue, NEAR_MATCHING amber, STUB slate, machine verdicts such as
   COMPILE_ERROR red) with call edges, making missing pieces obvious.
3. Focus a subtree: `rebrew source graph --focus _Init --depth 2`.

### Story 4: Cleaning a stale cache

1. To force fresh compiles while investigating, the user runs `rebrew cache clear`.
2. `rebrew verify --no-cache` bypasses saved comparison results and rebuilds
   the selection with the now-empty object cache.

### Story 5: End-to-end reassembly check before shipping

1. CI runs `rebrew build round-trip --json` after `rebrew verify` passes.
2. It tries to splice each eligible byte match, then compares the full
   binary hash. CI can require `--strict-catalog` and inspect splice counts
   to see how much of the image was rebuilt.
3. A compile or splice mismatch fails the job even when original bytes
   remain in the output; unresolved catalog symbols fail it only in strict
   mode. Inspect the per-function report.
4. This catches bugs per-function `verify` cannot (e.g. relocation errors
   across section boundaries).

## CLI Surface

Command reference: [`rebrew verify`](../CLI.md#rebrew-verify),
[`rebrew status`](../CLI.md#rebrew-status),
[`rebrew source graph`](../CLI.md#rebrew-source-graph),
[`rebrew cache`](../CLI.md#rebrew-cache),
[`rebrew build round-trip`](../CLI.md#rebrew-build-round-trip).

## Success Metrics

- Cached `rebrew verify` on 500 functions finishes in <10 s on a cold
  filesystem cache and <2 s warm (all hits).
- `rebrew verify --compare` flags every STATUS regression against the saved
  baseline and never reports a promotion as a regression.
- `rebrew status` runs in <1 s on 5000 functions.
- `rebrew source graph --format mermaid` output pastes cleanly into any
  GitHub/GitLab Markdown viewer.
- `rebrew cache clear` is always safe and leaves `rebrew-project.toml` and
  sources untouched.
- `rebrew build round-trip` on a warm cache finishes in <30 s for 2000
  functions (bottleneck: relocation application and binary write).
- `rebrew build round-trip --json` is valid JSON with all fields (target,
  binary, sha256 hashes, match status, spliced/skipped counts, mismatch list).

## Open Questions / Known Limitations

- Verify cache entries fingerprint reached headers in
  `VerifyCacheEntry.headers_fp` (`rebrew.verify.cache`), computed by
  `rebrew.verify.hash.entry_headers_fp` and `rebrew.compiler.cache.header_dependency_hash`.
  Editing a shared header re-verifies entries whose sources reach it; the
  cache-wide `headers_hash` is informational.
- CI must manage per-branch baseline artifacts when branches need different
  reference reports.
- Function percentages use the catalog inventory and exclude attributed
  library functions. Library and padding bytes can count toward accounted
  `.text`; BSS is virtual and contributes no file bytes. See
  [status accounting](../CLI.md#rebrew-status) for each denominator.
- `graph` direct call edges rely on identifier matching; macros and inline
  assembly are unresolved. (Partially fixed: opt-in `--include-dispatch`
  recovers function-pointer targets by scanning dispatch tables, and
  `--from-binary` adds xref-derived edges.)
- `cache stats` reports session hits, misses and hit rate, not persistent
  cross-process telemetry.
- With the default filesystem backend, preserve `.rebrew/compile_cache/` as
  a build artifact to reuse objects across CI runs.
- `round-trip` skips PROVEN functions (equivalent, not byte-identical) and
  leaves ineligible and filtered-out regions intact.
- `round-trip` does not verify inter-function padding: output keeps original
  padding and compares trimmed function spans, without testing whether a
  fresh link would regenerate it.
