# PRD 05: Verification & Progress

- **Status**: Shipped
- **Date**: 2026-05 (updated 2026-09)
- **Owner**: rebrew team

**Feature:** Verification, Progress Reporting & Caching
**Value:** Give the project a single source of truth for "what
percentage of bytes match today" with caching so it's cheap to ask, and
guard against regressions when changes ship.

> **Scope:** behavior spec (CLI contracts, goals, metrics) for `verify` /
> `status` / `source graph` / `cache` / `build round-trip`.  For the coverage document's
> fields see
> [../COVERAGE_DOCUMENT.md](../COVERAGE_DOCUMENT.md).

## Problem It Solves

Once a project has more than a handful of functions, the user needs:

- A bulk command that confirms every reversed function still compiles and
  still produces the expected bytes.
- An incremental cache so re-running the bulk check after one edit doesn't
  recompile every file.
- A high-level "where are we?" snapshot with counts per STATUS and
  percent coverage.
- A regression detector for CI ("PR turns 3 EXACT → NEAR_MATCHING").
- A dependency graph that shows how reversed functions connect.

These requirements cover `verify`, `status`, `source graph`, `cache`,
and `build round-trip`.

## Users

- **Solo reverser** running `rebrew status` between sessions to remember
  where they were.
- **AI agent** (`rebrew-workflow` skill) running `rebrew verify --json` to
  detect regressions before promoting STATUS.
- **CI bot** running `rebrew verify --compare` to fail on regressions.
- **Team lead** generating `rebrew source graph --format mermaid` for design
  reviews.

## Goals

- Bulk verification (`rebrew verify`) with parallel compile, caching, and
  optional regression comparison.
- Read-only project overview (`rebrew status`) that summarises STATUS
  counts, source/target coverage, and progress against the canonical
  function list.
- Function dependency graph (`rebrew source graph`) in Mermaid / Graphviz / text
  formats, optionally focused on a neighbourhood around one function.
- Persistent compile cache (`rebrew cache`) that the user can introspect
  and clear when needed.
- Round-trip check (`rebrew build round-trip`) that splices eligible
  compiled functions into a copy of the original and checks the result.

## Non-Goals

- `verify` does not promote STATUS unconditionally: it writes through
  `update_statuses_batch` (gated by `should_promote_status`), which records
  the earned byte verdict (STATUS is earned: byte comparison updates status;
  PROVEN is not protected per ADR-024; SKIP stays parked; STUB is protected
  against placeholder size-mismatch demotions).
- `graph` does not run dataflow analysis; direct call edges come from
  identifiers found in reversed source files, optionally augmented with
  binary-derived edges (`--include-dispatch` only; `--from-binary` adds
  binary xref edges to the source-derived edges).
- `cache` manages compiled objects in the configured cache backend.
  Portable coverage exports belong to [PRD 02](02-function-catalog.md).
- Coverage in `status` is computed from source bindings and dedicated metadata,
  not from a live recompile (use `verify` for that).

## Functional Requirements

### `rebrew verify`

- For each `.c` file in `reversed_dir`, compiles with project-configured
  CFLAGS and compares against the target DLL.
- Optional positional `file.c` restricts the run to one source (ADR-018);
  `--dir` / `--module` compose with file scope.
- Reports byte verdicts such as EXACT, RELOC, NEAR_MATCHING (with delta),
  SIZE_MISMATCH, and MISSING_SIZE. Reports COMPILE_ERROR on compile failure.
- `--output` explicitly exports a report. `--compare` detects regressions
  against the local, gitignored `verify_baseline.toml` under `.rebrew/` or
  its target subdirectory, with target, compiler and binary identity guards.
  A full plain verification
  can establish the baseline. A passing full compare can advance it.
  Scoped runs and failed compare gates leave it intact. With no baseline,
  the command warns and skips the regression diff.
- `--no-cache` bypasses saved verification verdicts and remeasures the
  selected functions. It can reuse valid compiler objects. Edits to
  reached headers or include paths invalidate affected verdicts.
- `--summary` prints a STATUS breakdown table.
- `--skip-libraries` excludes LIBRARY-marked functions; `--no-promote` measures
  without writing STATUS; `--prune-orphans` deletes metadata with no
  live source binding before verifying (earned results stay protected).
- `--data`, `--text`, and `--whole-binary` compare linked artifacts against
  the reference. A configured `raw_link` is the default built artifact
  and counts as a raw link even when named with `--built`. Use `--raw-link`
  to acknowledge a different raw artifact and enable linked verdict and
  evidence write-back. `--context PATH` compiles with extra declarations.
- `--jobs JOBS` parallel compile jobs.
- `--json` machine-readable.
- Exit codes: 0=all passed, 1=failures or regressions, 2=config or
  infrastructure error (ADR-018).
- Writes STATUS through `update_statuses_batch` (one read-modify-write;
  the same promotion gate as `update_source_status`) so
  `rebrew-functions.toml` stays authoritative. `--dry-run` and
  `--no-promote` skip the write.

### `rebrew status`

- Reads `rebrew-functions.toml` (STATUS lives in per-function metadata via
  `rebrew.metadata`), source bindings, and function structure; no
  compilation. Inline state in C is rejected by lint E024; the only state source is
  metadata.
- Prints:
  - Counts per STATUS (PROVEN, EXACT, RELOC, NEAR_MATCHING, STUB,
    SKIP, …; per `workspace.status.KNOWN_STATUSES`; LIBRARY is a metadata classification,
    not a status).
  - Linked-file byte agreement, accounted virtual `.text`, sourced and
    matched function counts, and stored initialized-data verdict bytes.
  - Pointer to next action (`rebrew todo`).
- `--json` machine-readable.

### `rebrew source graph`

- Scans reversed `.c` files for call targets; uses metadata to label
  origin/status of each node.
- `--format mermaid` (default) | `dot` | `summary`.
- `--focus FN [--depth N]` extracts a neighbourhood.
- `--cu-map` replaces the graph with a compilation-unit report printed to
  stdout; no graph is built, and `-o/--output` with `--cu-map` is a hard
  error (redirect stdout instead).
- `--include-dispatch` adds a virtual `dispatch_0x<VA>` node per dispatch
  table detected in the binary, connected to its function-pointer targets
  (dashed edges in mermaid/dot).
- `--min-table-len N` / `--max-pointer-stride N` tune dispatch-table
  detection (with `--include-dispatch`).
- `--from-binary` adds call edges from the target binary's xrefs to the
  source-derived edges (16-bit NE support included).
- `--output PATH` writes output to a file.
- `--json` emits a structured graph.

### `rebrew cache`

- `cache stats`: show the compile cache's path, entry count, disk usage,
  size limit, and session hit/miss counts with hit rate.
- `cache clear`: delete every cached `.obj` blob (`--force` skips the
  confirmation prompt).
- The default filesystem cache lives in `<project_root>/.rebrew/compile_cache/`.
  The `[cache]` section selects the backend.
- Cache keys include source, flags, reached-header fingerprints and the
  compiler execution identity, including the inspected image ID for
  image-backed builds. Remote recompile results bypass this cache.

### `rebrew build round-trip`

- Try to compile and splice functions marked EXACT or RELOC into a copy
  of the original PE or ELF image. Functions not successfully spliced
  leave the original bytes in place.
- Apply supported relocations from the compiled object. An unresolved catalog symbol
  skips that function. Use `--strict-catalog` to make catalog skips fail the run.
- Header repair with `--fix-headers` applies only to PE.
- Skip PROVEN functions (their bytes are semantically equivalent but not
  byte-identical by design).
- Compare the output and input SHA-256 hashes and report splice failures separately.
  Equal hashes alone do not establish that every function was rebuilt.
- Writes the reassembled binary to disk next to the target binary (suffix
  `.reasm`), or to a custom path with `-o/--output`.
- `--dry-run` skips writing the `.reasm` file; report still emitted.
- `--filter SUBSTR` restricts to functions whose symbol contains the
  substring.
- `--json` machine-readable report.
- Exit codes: 0=round-trip clean, 1=verification failure (including a catalog skip in strict mode),
  2=usage or infrastructure error.

## User Stories / Workflows

### Story 1: Pre-merge regression check

1. CI prepares a baseline with a full verify run on its reference revision,
   then runs `rebrew verify --compare --json` against the saved baseline.
2. If any function regressed (EXACT → NEAR_MATCHING, etc.) the job fails.
3. The author runs the same command locally to inspect the regression and
   pinpoint the offending file.

### Story 2: Fast incremental check after one edit

1. User edits one `.c` file, runs `rebrew verify`.
2. Cache hits skip the compile invocation entirely for unchanged files;
   only the edited file (and dependents) are recompiled.
3. Total wall-clock drops from minutes to seconds.

### Story 3: Visualising progress

1. User runs `rebrew source graph --format mermaid --output docs/graph.md`.
2. The Mermaid diagram colors nodes by STATUS from `status_style.STATUS_HEX`
   (EXACT green, RELOC blue, NEAR_MATCHING amber, STUB slate, machine
   verdicts such as COMPILE_ERROR red) and shows call edges, making the
   missing pieces visually obvious.
3. They focus on a specific subtree: `rebrew source graph --focus _Init --depth 2`.

### Story 4: Cleaning a stale cache

1. To force a fresh compile while investigating a comparison, the user
   runs `rebrew cache clear` to remove cached objects.
2. `rebrew verify --no-cache` bypasses the saved comparison results and
   rebuilds the selected functions with the now-empty object cache.

### Story 5: End-to-end reassembly check before shipping

1. CI bot runs `rebrew build round-trip --json` after `rebrew verify` passes.
2. The round-trip tries to splice each eligible byte match, then compares
   the full binary hash. CI can require `--strict-catalog` and inspect splice
   counts to see how much of the image was rebuilt.
3. A compilation or splice mismatch fails the job even when the original bytes
   remain in the output. Unresolved catalog symbols fail it only in strict
   mode. Inspect the per-function report.
4. This catches bugs that per-function `verify` cannot expose (e.g.
   relocation application errors across section boundaries).

## CLI Surface

See the current command reference for [`rebrew verify`](../CLI.md#rebrew-verify),
[`rebrew status`](../CLI.md#rebrew-status),
[`rebrew source graph`](../CLI.md#rebrew-source-graph),
[`rebrew cache`](../CLI.md#rebrew-cache),
[`rebrew build round-trip`](../CLI.md#rebrew-build-round-trip).

## Success Metrics

- Cached `rebrew verify` on a 500-function project completes in <10 s on a
  cold filesystem cache and <2 s on a warm cache (entirely cache hits).
- `rebrew verify --compare` correctly flags every STATUS regression against
  the saved baseline and never falsely reports a promotion as a
  regression.
- `rebrew status` runs in <1 s on a 5000-function project.
- `rebrew source graph --format mermaid` output pastes cleanly into any
  GitHub/GitLab Markdown viewer.
- `rebrew cache clear` is safe to run at any time and leaves
  `rebrew-project.toml` and source files untouched.
- `rebrew build round-trip` on a warm compile cache completes in <30 s for a
  2000-function project (bottleneck: relocation application and binary write).
- `rebrew build round-trip --json` output is valid JSON with all fields present
  (target, binary, sha256 hashes, match status, spliced/skipped counts,
  mismatch list).

## Open Questions / Known Limitations

- Verify cache entries fingerprint reached headers through
  `VerifyCacheEntry.headers_fp` (`rebrew.verify.cache`), computed by
  `rebrew.verify.hash.entry_headers_fp` and `compiler.cache.header_dependency_hash`.
  Editing a shared header re-verifies the entries whose sources reach it;
  the cache-wide `headers_hash` is informational.
- CI must manage per-branch baseline artifacts when branches need
  different reference reports.
- Function percentages use the catalog inventory and exclude attributed
  library functions. Library and padding bytes can contribute to
  accounted `.text`. BSS is virtual storage and contributes no file bytes.
  See [status accounting](../CLI.md#rebrew-status) for each denominator.
- `graph` direct call edges rely on identifier matching; macros and inline
  assembly are not resolved. (Partially fixed: function-pointer targets are
  now recoverable via `--include-dispatch` dispatch-table scanning of the
  binary, and `--from-binary` adds xref-derived edges, both opt-in.)
- `cache stats` reports session hits, misses and hit rate, not persistent
  cross-process telemetry.
- With the default filesystem backend, preserve `.rebrew/compile_cache/`
  as a build artifact to reuse objects across CI runs.
- `round-trip` skips PROVEN functions (semantically equivalent, not
  byte-identical). It also leaves ineligible and filtered-out regions intact.
- `round-trip` does not verify padding regions between functions; the
  output preserves original padding and compares the trimmed function spans.
  It does not test whether a fresh link would regenerate the same padding.
