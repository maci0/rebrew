# ADR-022: Shared single-file imports (`source import-related --shared`)

- **Status**: Amended by [ADR-030](030-address-only-source.md) (the shared import records a metadata row; address anchors replaced the stacked `// FUNCTION:` / `// SIZE:` block). Amends [ADR-009](009-cross-target-import.md) (adds the `--shared` single-file mode beside the copy import).
- **Date**: 2026-09

## Context

ADR-009 imports a matched function by COPYING its source into the destination's `reversed_dir` (binding rewritten to the destination module + VA). ADR-010 defines the alternative: one `src/shared` file serving every target with one address anchor per target. The copy path fights the shared tree: two files with one body drift apart, and guild-rebrew (three binaries sharing one game codebase) needs the one file to be the deliverable.

Two blockers kept the shared path from working. `rebrew lint` E012 rejected any address module not naming the linted target's own module, so a stacked `/* ADDRESS: V1 0xVA */` anchor in a file linted under V2 was an error, although each target's scan/verify already filters to its own row and metadata keys `(module, va)` already isolate per-target STATUS. And `source import-related` could not record the shared form; it only knew the copy.

## Decision

- `rebrew source import-related --shared` stages the destination `MODULE.0xVA` binding on the shared source and compiles and verifies it against the destination binary through the standard `verify_entry` + `apply_status_updates` flow before publishing a new or moved binding or promoting STATUS. A mismatch on a new claim, or on moving an existing claim onto a different body, reports `skipped-unverified` and records nothing; a mismatch on a claim already bound to that body reports `imported-unverified` and records the verify result. Neither is a false match. `--dry-run` previews as `would-import-shared`. A source still in the per-target tree is first moved under `src/shared` (preserving relative path); `--promote` does the move alone without importing. A matched import retires the destination's old stub only when no other target, function, or data owner remains; otherwise it blanks the superseded address claim and keeps the file (an unverified import leaves the stub). The copy path already replaced it by overwriting. Shared imports record no absolute source-dir `/I`: the file moves with its headers and compile.py adds src_parent itself, so the absolute path would only bake one checkout into metadata (the copy path keeps it, since its destination tree lacks the source headers).
- E012 accepts an address module naming any known project target (`cfg.target_modules`); a module naming NO target still fires E012. Another target's anchor is not a module mismatch. Stacked anchors for other targets are exempt from the linted target's W018: each row answers to its own target's CFLAGS defaults.
- `rebrew doctor` gains a Shared-sources check: skipped on single-target projects; on multi-target projects warns when `shared_dir` is disabled or the directory is missing (fix points at `mkdir` + `--shared`).
- Compiling a file under the shared root adds that root to the include path (docker path via `effective_compile_flags`, raw matcher path beside defines), so a nested shared file finds root-level shared headers by bare name. It joins the flags, so the compile-cache key tracks it.
- `rebrew build cmake-flags` collects shared sources via `iter_sources` (which also honours `source_ext`); the old `reversed_dir` rglob left every shared TU flagless in the CMake build.
- `--dir` (verify / test --all) resolves project-relative first, so `src/shared` scopes the shared tree; reversed-relative stays the fallback.

Some routes below keep their names at acceptance; see the [CLI migration guide](../CLI_MIGRATION.md) for current names.

- `rebrew cfg target add` creates the shared root when the project gains its 2nd target (unless `shared_dir` is disabled) and prints the `--shared` pointer: directory only, never config.
- `rebrew source split --va` matches any stacked address anchor on a definition, not just the first (the stacked-last anchor used to hide the others).
- `rebrew source merge --shared` collapses identical twin copies into one file with one address anchor per target (per-target SIZE preserved in metadata), refusing same-name divergent bodies by name: the bulk migration from per-target copies to `src/shared`. Its duplicate-VA guard keys `(module, va)` like E013, so same-VA twins across targets stack instead of erroring.
- DATA side: `data layout fill`, `--own`, `--fix-ownership`, and `source inline-strings` scan the shared tree (data metadata was already `(module, va)` keyed); `build symbol-stubs` already covered it via the whole-tree scan.
- Sync side: BinSync pull (`sync pull`, `binsync import`, overlay renames) writes shared files; the importer's containment guard covers the shared tree, not just `reversed_dir`, and type-dedup scans shared headers so `src/shared` structs are not re-imported as duplicates. Push/export was already shared-aware via cfg scans; Ghidra MCP ops create in-Ghidra or write the per-target globals header, unaffected.
- `rebrew build link-order` sorts a shared file by the requesting target's own address VA (`file_va` scopes to that target's module; another target's row cannot supply the order).

## Consequences

- One file serves N targets with per-target STATUS in the shared `rebrew-functions.toml`: no drift between copies. Guild-rebrew's `doctor` now warns (3 targets, no `src/shared`) instead of staying silent.
- The default copy path is unchanged; `--shared` is opt-in per import, so functions divergent beyond `#ifdef`-ability keep the copy flow.
- No auto-migration of existing per-target copies; they keep working.

## Coverage audit (2026-09-22)

Every other surface checked shared-correct, no change needed:

- Scan side (`iter_sources`/`scan_reversed_dir` with cfg): status, catalog, todo, rename, extract, context, binsync export, ghidra watch; shared files appear per target with only their own `MODULE.0xVA` row.
- Compile/verify/test/diff/prove/match: target-filtered bindings, per-target defines, shared root on the include path; compile + verify caches key on content+flags+defines+toolchain, so identical shared bodies share hits and `#ifdef` variants stay separate.
- Metadata: `rebrew-functions.toml` and `rebrew-data.toml` both key `(module, va)`; same-VA twins across targets stay isolated (proven live: V1 EXACT / V2 STUB on one `0x401000`).
- Creation tools (skeleton, new-file paths) correctly default per-target: sharing is a promotion decision (`--promote`, `merge --shared`), not a creation default.
- Remaining raw `*.c`/`*.h` rglobs are intentionally scoped: gen-stubs scans the whole tree (covers shared), inline-strings `--source-dir` is explicit, round-trip/types/binsync headers are per-target build state.
- Second audit (skeleton, diag tools, watch, graph, refactor): skeleton writes per-target by default with cfg-aware uncovered detection (no shared duplication); stack-cmp/gap-trace/climb/near-diag/prove resolve via `resolve_source_arg` + target filter; verify/test/match watch modes poll `iter_sources`; rename operates in place with shared-aware candidates; link-order fix above. No changes needed.
- Per-target `inventory_file`: the last blocker for a pure single tree. `reversed_dir` doubles as scan root and inventory home, so one shared `reversed_dir` collides all targets' `function_structure.json`. `[targets.<name>].inventory_file` (project-root-relative) overrides the home per target; `cfg.inventory_path` / `inventory_path_for` centralize every call site (mock-safe via getattr).
