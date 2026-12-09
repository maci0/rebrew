# ADR-010: Shared multi-version sources (`src/shared` + per-target defines)

- **Status**: Amended by [ADR-030](030-address-only-source.md) (address anchors and metadata-only state replace the `// FUNCTION:` marker)
- **Date**: 2026-08

## Context

A Rebrew project can hold several binary versions or a DLL+EXE pair. `rebrew source import-related` (ADR-009, originally `cross-import`) propagates **identical** code by copying the `.c` per target. Two scenarios need one *shared source file*, not a copy:

1. **Same code, different VAs**: per-target copies of one implementation can drift; isledecomp/LEGO Island keeps one file with one address anchor per target.
2. **Mostly-same code**: versions differ in a branch or call. isledecomp writes the delta as `#ifdef BETA10` blocks compiled with a per-target `-D` macro, and excludes hopelessly divergent functions from the secondary target.

rebrew already had per-target config (`reversed_dir = src/<TARGET>`), per-target compiler flags, and per-target metadata keyed by `module.va` in one `rebrew-functions.toml`. Missing: discovering and compiling one source for every target, and a per-target compile-time define. (At acceptance the source carried a `// FUNCTION: <target> <va>` block; [ADR-030](030-address-only-source.md) replaced it with an optional address anchor and moved every other field into the metadata store.)

## Decision

1. **`[project] shared_dir`** (default `src/shared`; empty string disables): a project-level source root scanned for **every** target. A file there may carry one optional `/* ADDRESS: <module> <va> */` anchor per target (comment form follows `address_comments`), binding exactly the next C definition; every other fact (STATUS, SIZE, flags, provenance) lives in metadata. Each target's binding read (`read_source_bindings`, filtered by `target_name`) sees only its own `MODULE.0xVA` row. The binding's `filepath` is relative to the scan root (e.g. `../shared/f.c`); compile and verify resolve it back to the shared source. An ordinary source binding's persisted `file` is relative to the metadata root. Metadata lives in the shared `rebrew-functions.toml` under per-target keys, so each target tracks its own status for the same source.
2. **`[targets.<name>] defines = ["V2"]`**: per-target defines, emitted as `/DV2` (MSVC) or `-DV2` (posix) on every compile for that target, enabling `#ifdef V2` deltas in shared sources. Defines join the flag list, so they shape the compile-cache key; the verify cache stores them per entry, so a defines edit invalidates cached results.
3. Discovery goes through the existing single choke point (`iter_sources`), so verify/status/todo/catalog and the rest pick up shared sources without per-tool changes.

## Consequences

- **Positive**: one implementation serves N versions; VAs stay per-target metadata; version deltas are ordinary `#ifdef` blocks driven by per-target defines; the isledecomp workflow (stacked anchors, `#ifdef` deltas, per-version status) maps onto per-target machinery with no schema changes to existing targets.
- **Negative**: a shared file compiles once per target (N compiles; the compile cache keeps it cheap). `#ifdef`-divergent functions must still compile under **all** targets' defines (a branch guarded out per target is fine; a function existing in only one version should stay in that target's `reversed_dir`). The `target_name` filter requires the stored module to match the target exactly: a shared file whose row names the wrong target is silently invisible to that target's scan (same contract as per-target files). Functions diverged beyond `#ifdef`-ability are left out of the secondary target (or handled by `source import-related`'s copy flow; see [ADR-022](022-shared-single-file-imports.md) for automated `source import-related --shared` import and lint support).
- **Contract notes**: existing projects with a `src/shared` directory also start scanning it under the default. Shared files use the same address-anchor and metadata format as per-target files.
