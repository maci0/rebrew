# ADR-034: Managed metadata storage backends

- **Status**: Amended by [ADR-035](035-metadata-replication.md) (ordered multi-backend reads and replicated writes; PostgreSQL is an additional backend). Amends [ADR-012](012-metadata-store-tiers.md) (storage boundary behind the tiers).
- **Date**: 2026-10

> See [the metadata guide](../METADATA.md) for current backends and routing.

## Context

Functions, data, types, and libraries own managed metadata. Readers, file
watchers, and review guards also depended on physical TOML paths. New formats
need a shared storage boundary that leaves schema validation, provenance, and
comparison verdicts with their domain owners.

## Decision

Use `metadata.storage.MetadataStore` for document reads, writes, discovery,
fingerprints, snapshots and transactions. Keep the existing function, data,
type and library APIs as domain owners; source evidence is stored under
`[source]` in the format-3 `rebrew-functions.toml` per [ADR-033](033-consolidated-source-evidence.md).
`rebrew-project.toml` selects `[metadata].backend` (default TOML, with
ordered replication per [ADR-035](035-metadata-replication.md)). Optional
factories register through the `rebrew.metadata_backends` entry-point group
(`rebrew.registry` resolves it; there is no `rebrew.metadata_backends`
importable module).

The TOML backend retains main files and ownership-preserving `.d/*.toml` fragments.
The experimental SQLite backend stores logical documents by project-relative
filename in `rebrew-metadata.sqlite3`. Documents use TOML encoding inside SQLite
to preserve the existing scalar types. This first backend provides transactional
persistence rather than a relational query API or a performance guarantee.

Writers take the project-config lock before selecting and locking storage.
SQLite uses a reentrant transaction across all logical stores in one database;
the database is mode 0444 at rest. Readers and previews never create storage.
All backends retain domain validation and earned-STATUS rules.

`rebrew metadata migrate` previews and validates all documents, optionally checks
a reviewed input digest, copies and verifies the destination, then changes the
project selection. It retains the source. Destination-only documents are removed
so switching back cannot resurrect previously deleted settings. There is no
fallback to inactive metadata and no implicit import when configuration changes.

## Consequences

Existing TOML projects need no configuration change. SQLite is an explicit,
project-wide experiment; its database is durable project data and needs backups.
Migration to TOML provides a reviewable export and preserves existing fragment
ownership where records still exist. TOML replacements remain atomic per file,
with rollback on write failures, but are not crash-atomic across a collection.
A failed migration leaves the original backend selected; an inactive destination
may contain a partial export and can be replaced by a subsequent migration.
