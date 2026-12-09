# ADR-035: Ordered metadata reads and durable replicated writes

- **Status**: Accepted. Amends [ADR-034](034-metadata-storage-backends.md) (adds ordered multi-backend reads and replicated writes beside single-backend selection) and [ADR-012](012-metadata-store-tiers.md) (replication state beside the canonical tier).
- **Date**: 2026-11-05

## Context

A project can read from SQLite or PostgreSQL while keeping TOML files and
other database replicas. A write can fail after another destination commits.
Domain `updated_at` fields are optional, miss some stores and cannot describe
deletions. Wall-clock ordering alone can discard independent offline edits or
favor a machine with a fast clock.

## Decision

Extend the ADR 034 storage boundary with independent nonempty
`[metadata].read_backends` and `[metadata].write_backends` lists. Readers use
configured order, falling back only on unavailability; missing documents,
invalid data and unsupported schemas stay authoritative outcomes or errors.
Single-backend projects keep `backend`.

Domain validation, provenance and verdict ownership are unchanged. A routed
store implements the physical backends' document operations. Staged mutations
commit first to a local durable write-ahead journal, then to each writer;
failed destinations stay queued and are reported. Ordinary reads may overlay
committed local operations on a lagging replica without writing repairs;
previews stay read-only.

Separate replication state tracks each document's timestamp, causal revision
clock and complete payload; deletions persist as tombstones. Later causal
versions replace older ones; concurrent divergent versions and conflicting
unstamped copies require review. Revision clocks decide whether one edit
incorporated another, independent of wall clocks, and cover whole logical
documents without merging rows or manufacturing verdicts.

Catch-up runs on the next metadata write and through `metadata reconcile`,
which validates domain documents, supports read-only preview and never changes
configuration. Single-backend `metadata migrate` stays a separate reviewed
operation, refused while routing multiple backends.

## Consequences

The journal and replica receipts are durable recovery inputs, not caches. TOML
and SQLite backups include the local files; PostgreSQL backups still need the
project's [local recovery files](../METADATA.md#backup-and-restore).

Backends commit independently: success means the recovery journal is durable,
not that every replica is current. No background retry daemon, cross-system
atomic commit, indexed record query API or performance guarantee. Losing an
unreplicated journal can lose the newest operations. Independent edits stay
conflicts until reviewed; reconciliation never picks a winner from timestamps
alone.
