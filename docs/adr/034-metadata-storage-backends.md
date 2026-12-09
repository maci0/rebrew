# ADR-034: Managed metadata storage backends

- **Status**: Amended by [ADR-035](035-metadata-replication.md) (ordered multi-backend reads and replicated writes; PostgreSQL is an additional backend). Amends [ADR-012](012-metadata-store-tiers.md) (storage boundary behind the tiers).
- **Date**: 2026-10

> See [the metadata guide](../METADATA.md) for current backends and routing.

## Context

Functions, data, types, and libraries own managed metadata; readers, file watchers, and review guards also depended on physical TOML paths. New formats need a shared storage boundary that leaves schema validation, provenance, and comparison verdicts with their domain owners.

## Decision

`metadata.storage.MetadataStore` handles document reads, writes, discovery, fingerprints, snapshots and transactions. The function, data, type and library APIs stay the domain owners; source evidence is stored under `[source]` in format-3 `rebrew-functions.toml` per [ADR-033](033-consolidated-source-evidence.md). `rebrew-project.toml` selects `[metadata].backend` (default TOML, with ordered replication per [ADR-035](035-metadata-replication.md)). Optional factories register through the `rebrew.metadata_backends` entry-point group (resolved by `rebrew.registry`; there is no importable `rebrew.metadata_backends` module).

The TOML backend keeps main files and ownership-preserving `.d/*.toml` fragments. The experimental SQLite backend stores logical documents by project-relative filename in `rebrew-metadata.sqlite3`, TOML-encoded to preserve existing scalar types. It provides transactional persistence, not a relational query API or performance guarantee.

Writers take the project-config lock before selecting and locking storage. SQLite uses a reentrant transaction across all logical stores in one database, mode 0444 at rest. Readers and previews never create storage. All backends keep domain validation and earned-STATUS rules.

`rebrew metadata migrate` previews and validates all documents, optionally checks a reviewed input digest, copies and verifies the destination, then switches the project selection, keeping the source. Destination-only documents are removed so switching back cannot resurrect deleted settings. No fallback to inactive metadata, no implicit import on configuration change.

## Consequences

Existing TOML projects need no configuration change. SQLite is an explicit, project-wide experiment; its database is durable project data needing backups. Migrating to TOML yields a reviewable export and preserves existing fragment ownership where records still exist. TOML replacements are atomic per file, with rollback on write failure, but not crash-atomic across a collection. A failed migration leaves the original backend selected; an inactive destination may hold a partial export, replaceable by a later migration.
