# ADR-031: Live coverage views and explicit portable exports

- **Status**: Accepted. Amends [ADR-012](012-metadata-store-tiers.md) with live views, and [ADR-028](028-cli-domains-and-explicit-operations.md) with `coverage export --output` in place of `coverage build`.
- **Date**: 2026-10

## Context

Both dashboards consumed generated coverage TOMLs, while notes and blockers already came from canonical metadata. Projects carried `db_dir` without a database. Normal viewing required regeneration and could show stale state. Historical transitions lived only in exports and could not simply be discarded.

## Decision

Normal dashboards derive an immutable view from canonical metadata, sources, inventory, binary sections and link evidence through one shared Rebrew reader. Views cache per project/target with input invalidation and coherent publication; failed targets stay explicit beside healthy siblings. Reads never compile or write project files. Grid coverage stays presentation data, separate from status/todo byte denominators.

Remove project `db_dir` and directory resolution APIs. Portable coverage TOMLs remain an explicit `coverage export --output <directory>` operation with explicit offline serving. Recoverage uses `RECOVERAGE_SNAPSHOTS` only for this offline mode; no legacy environment alias or metadata-format parser.

Comparison writers record status transitions in `status_history` atomically with the earned verdict. The metadata owner supports strict, idempotent imports of existing exported history without changing identity, STATUS, ordinary provenance or verification. Previews write nothing. Export refuses to overwrite unimported history. Retiring exports preserves configured inventory files.

## Consequences

Local views follow canonical inputs without a generated store. Shared accounting and normalization keep the two dashboards from inventing separate answers. Cold live reads do more analysis than parsing a prebuilt document; the reader caches views by input fingerprint, rechecks inputs before publication, and reports a target failure if its inputs changed during the read.

Offline exports stay useful for sharing and disconnected browsing, read-only in Recoverage. Refresh generates no files; backup/restore operate only on explicit portable exports. ADR 012's coverage-tier part is amended; canonical address-only source ownership remains ADR 030.
