# ADR-023: Markers: TOML single source (pure-C sources)

- **Status**: Superseded by [ADR-030](030-address-only-source.md). Amends [ADR-012](012-metadata-store-tiers.md) (canonical tier: `.c`
  marker lines are no longer the identity source).
- **Date**: 2026-09

> The interop examples below record the original decision and later amendments. For current portable exports, see [ADR 031](031-live-coverage-views.md).

## Context

Rebrew originally used reccmp's inline function markers: every `.c` carried `// FUNCTION: MODULE 0xVA` blocks plus key-value comment lines (`// SIZE:`, `// CFLAGS:`, historically `// STATUS:` and friends). Rebrew had already moved volatile state (STATUS, BLOCKER, NOTE, GHIDRA, …) into `rebrew-functions.toml` (ADR 012) but kept identity fields inline as the "reccmp contract", so reccmp's parser and a recomp build could read the tree directly.

The dual layer cost:

- **Every `.c` parsed twice over**: `annotation.py` / `asm.py` maintained the marker block parser, lint (W019) reconciled inline values against TOML overrides, and `--fix-sizes` rewrote C source to keep both copies in step.
- **SIZE/CFLAGS in two places** (inline contract + TOML override), so disagreement was a whole warning class and a sync tool.
- **Marker set frozen at reccmp's grammar**: rebrew-specific markers (`VTABLE`, `STRING`) had to be rejected.
- **Exports shaped the registry**: `data.json`, the reccmp CSV, and `objdiff.json` read the same registry, but the inline marker was the de-facto input contract.

Community interop (LEGO-style projects, recomp builds reading the tree directly) was the one thing the inline contract bought, and it can be an *output* instead of an input constraint.

## Decision

**`rebrew-functions.toml` is the single source of truth for function identity and state. A migrated `.c` file is pure C.**

- **Per-file, flag-free migration.** `parse_c_file_multi` / `parse_c_file_text` fall back to metadata-synthesized Annotations when a file has no inline markers: any TOML entry whose `file` field matches the source contributes its `symbol`, `name`, `marker_type`, and volatile fields. Files still carrying markers parse as before, so a project migrates file-by-file (or never) and all consumers keep working.
- **`rebrew migrate-markers`** does the move: copies each function's `file` / `symbol` / `name` / `marker_type` into the TOML entry and strips the marker block (marker line, attached KV lines, bare name hints) from the `.c`. Idempotent; `--dry-run` previews.
- **SIZE/CFLAGS are metadata-owned.** An unmigrated file may still carry `// SIZE:` / `// CFLAGS:`, which the parser reads. `rebrew lint --fix` moves an equal copy into the store and strips it. A disagreement warns and the store wins; the inline text is left for the author. W019 is moot on a marker-less file. `--fix-sizes` rewrites the store.
- **Marker set unshackled.** `VTABLE` and `STRING` become legal markers (`VALID_MARKERS`, parser regexes, lint E001/E015 exemptions on par with `GLOBAL`/`DATA`).
- **Interop as output (original decision, kept for the record).** The reccmp CSV, `data.json`, and `objdiff.json` stay thin emitters over `build_function_registry`. A community recomp build needing inline markers reads the reccmp CSV (`rebrew catalog --csv`) instead of treating the source tree as the contract. The export amendment below retired these emitters; community builds needing inline markers read a reccmp-compatible source tree.

## Consequences

- New writers record `file` and a kind under `MODULE.0xVA` and emit pure C. Skeletons, library headers, import stubs, `asm --inline-c` (except `// SOURCE: naked`), intake stubs, BinSync stubs, data annotate, BSS gaps, layout comments, cross-import, and splat import do not write `// FUNCTION:`, `// LIBRARY:`, `// STUB:`, `// GLOBAL:`, `// DATA:`, `// VTABLE:`, or `// STRING:`. At acceptance `rebrew source merge` and `rebrew source split` still rearranged files already carrying those lines, and `rebrew migrate-markers` dropped them; ADR-030 retired the migration and the marker lines.
- At acceptance `rebrew migrate-markers` moved data identity into `rebrew-data.toml` in the same pass as function identity. A data row gained `file` and `marker_type` (`GLOBAL`, `DATA`, `VTABLE`, or `STRING`), plus `name`, `type`, `size`, and `section` when missing. The two stores stayed separate: function STATUS and data STATUS are different vocabularies, and a global is not compiled. The parser then still read an unmigrated data marker; ADR-030 removed that reader.
- `file` matches by metadata-root-relative path, stored display path, or bare filename; a moved metadata root keeps working through the trailing-suffix rule.
- Community round-trips (reccmp-based dashboards, PRs with markers) re-enter through the source tree or a re-annotated copy; inbound sources always re-verify through the pinned image anyway. (The CSV half was superseded by the export amendment below.)

*(Amended: the export half of this decision is superseded. `catalog/export.py`
is deleted, so `data.json`, the reccmp CSV and `rebrew catalog --csv` /
`--data-json` no longer exist; the registry feeds one writer,
`rebrew coverage export --output <dir>` → `coverage-<target>.toml` (see
[COVERAGE_DOCUMENT.md](../COVERAGE_DOCUMENT.md)).)*

*(Superseded by [ADR-030](030-address-only-source.md): the marker half does
not stand either. There is no marker parser and no `rebrew source
migrate-markers`. Readers reject inline state (lint E024) and an older
store format; the only migration is `source consolidate` over reviewed
format-2 inputs ([ADR-033](033-consolidated-source-evidence.md)). A `.c`
carries optional `/* ADDRESS: MODULE 0xVA */` anchors and nothing else.
`SIZE`, `CFLAGS`, and `source = "naked"` are metadata fields, not
file-borne comments.)*
