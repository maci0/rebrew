# ADR-033: Source evidence shares the function metadata store

- **Status**: Accepted. Amends [ADR-030](030-address-only-source.md) (separate source store, function format version and migration policy) and [ADR-012](012-metadata-store-tiers.md) (source evidence joins the canonical tier).
- **Date**: 2026-10

## Context

Original assembly receipts can describe inline helpers without native addresses, and support units need target-scoped purposes without invented VAs. A separate source store for them duplicates the function store's ownership, locking and atomic publication boundary. Ordinary function/data comments already have canonical fields and need no second copy.

## Decision

Use format 3 for `rebrew-functions.toml`, keeping its `MODULE.0xVA` rows and adding `[source.definitions.FILE.SYMBOL.MODULE]` (`source_hash`, `evidence`) and `[source.files.FILE.MODULE]` (`purpose`). Data stays format 2. Both source APIs and function writers share the function-store lock and preserve each other's sections, including on full row replacement. Existing hashes keep their meaning; mechanical renames refresh only receipts that were current beforehand.

Normal readers accept only the current canonical stores. The explicit `source consolidate` operation previews format-2 function/source inputs and applies with the reviewed input digest, preserving every function field and source receipt before removing the retired source store. A failed retirement restores the original function document; interrupted identical publications can be retried.

## Consequences

Each metadata root must migrate before using the format-3 store. Preview and apply share schema validation; stale reviews cannot overwrite newer inputs. Addressless helpers and file purposes stay explicit identities, never fabricated function rows or byte verdicts. Comments stay in their existing source/function/data locations.

ADR 030's address-only C bindings and rejection of inline state are unchanged.
