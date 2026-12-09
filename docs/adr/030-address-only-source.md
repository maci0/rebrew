# ADR-030: Address-only source bindings and dedicated metadata

- **Status**: Amended by [ADR-033](033-consolidated-source-evidence.md).
  Supersedes [ADR-023](023-markers-toml-single-source.md). Amends
  [ADR-004](004-intake-prunes-stale-stubs.md),
  [ADR-009](009-cross-target-import.md),
  [ADR-010](010-shared-multi-version-sources.md),
  [ADR-012](012-metadata-store-tiers.md), and
  [ADR-022](022-shared-single-file-imports.md).
- **Date**: 2026-10

> [ADR 033](033-consolidated-source-evidence.md) moves source evidence into
> the format-3 function store, keeps the data store at format 2, and
> provides explicit migration via
> `source consolidate`. The decision below records the original policy.

## Context

Inline identity blocks and partial metadata migration duplicate authority over source state. Keeping naked-reconstruction flags, structure hints and support purposes in source perpetuates that ambiguity. The workbench already has locked stores for identity, provenance and comparison evidence.

## Decision

All state lives in dedicated format-2 metadata stores. Optional ADDRESS comments bind exactly the next C declaration, one line per target; new source writers include them. Readers join syntax-bound addresses with canonical metadata; metadata-only identities stay valid. Comments never supply status, sizes, flags, provenance, reconstruction kind, or support purposes.

Replace the annotation transport with SourceBinding and metadata classification with `kind`. Provide `source register` for current address-bound declarations. Remove block parsers, inline writers and marker migration entirely. Reject older store formats; the product has no compatibility or migration reader.

## Consequences

Breaking API, CLI and data-format change. Existing projects must be converted from reviewed exported evidence before use; conversion is operational work, not a retained parser. Preserve code, storage ownership, physical line numbers where relevant, stored verification and external provenance. Registration cannot earn a comparison verdict. Assembly evidence and target-scoped support purposes belong in a separate `rebrew-source.toml` store (amended by [ADR-033](033-consolidated-source-evidence.md): they now live under `[source]` in format-3 `rebrew-functions.toml`).
