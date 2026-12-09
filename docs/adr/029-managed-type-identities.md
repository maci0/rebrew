# ADR-029: Managed type identities and target layout evidence

- **Status**: Accepted
- **Date**: 2026-10

> New type records use project-relative paths for compile-context digests. Reached-header freshness remains a separate check.

## Context

A C type has no unique VA. Function/data address rows identify instances or code; BinSync struct artifacts are external interchange. Neither binds local C definitions to durable type identities with per-target layouts. Raw preprocessor branches and partial accessed views cannot establish native allocation extents.

## Decision

Use `rebrew-types.toml`, format 1, with `types.ID.MODULE` records. IDs are stable across C name/file changes. The writer uses the existing locked atomic 0444 store contract. Store definition file/name, C size, member offsets, native size, allocation/stride extent kind, reviewed evidence and compile flags. Target-compiler C89 sizeof/offsetof assertions gate writes. Evidence binds to the whole owning file, reached-header fingerprint, target compiler context and native binary SHA-256. `types check` and lint W031 check freshness.

## Consequences

Full byte extents can contain unknown byte regions; no original field semantics are implied. A smaller C view stays distinct from a native allocation. No type VA or byte-match verdict is invented. Renames/moves and conservative whole-file/header invalidation require reviewing and rebinding the same ID. Header fingerprints reuse verification's stat-based dependency guard, so a fresh checkout or touched dependency can require rebinding. External BinSync artifacts stay separate; this change neither synchronizes nor publishes them.
