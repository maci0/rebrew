# AGENTS.md: metadata/

Read and write `rebrew-functions.toml` and `rebrew-data.toml` through this
package. Follow [field ownership](../../../docs/METADATA.md) and the root
[managed metadata and STATUS rules](../../../AGENTS.md#key-architectural-rules).

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `c_syntax.conditionals`, `c_syntax.parser`, `compiler.toolchain`, `config`, `errors`, `fact_cache`, `registry`, `source.c_rename`, `source.discovery`, `utils`, `workspace`. Enforced in `tools/check_layering.py`.

## Contracts

- **Name the distinct concepts.** Config `module` selects the target namespace;
  metadata `kind` classifies a row; optional `ADDRESS` comments are source anchors.
  Resolved consumers use `rebrew.config.target_module(cfg)`.

### Drop-in ownership

- Each main TOML also reads direct TOMLs in its sibling `.d` directory. Reject
  duplicates, update records in their owning file, add new records to the
  main TOML. The main filename owns the collection lock.
- A write parses only the records and members it changes; replica text routes
  records by their text. `TomlStore.text()` joins members when that preserves the
  merged values.

### Reader snapshots

- **Batch readers pass one snapshot.** Load each store once (`load_metadata`
  and `load_data_metadata` with `deepcopy=False`, plus `data_file_index`); pass
  `function_entries`, `data_entries`, and `preloaded_data_rows` to
  `source_bindings` or `read_source_bindings`, and `index` to `data_rows_for_path`.
  Without a snapshot each call fingerprints the store: for SQLite an extra
  statement, plus a connection and schema check outside `sqlite.reading()`.
- **Reuse unchanged bindings.** In `reuse_source_bindings()` and
  `strict_bindings()`, `read_source_bindings` given all three snapshots returns
  copies while source text, address-comment syntax, rows whose `file` names it,
  rows at its anchors, and data rows are unchanged. An anchor with binding history
  forces a fresh read. `rebrew source rename-batch` holds the reuse scope across its lines.
- **Reuse parsed records.** `lazydoc.split_records` caches each top-level value
  by exact text, so a write and its replication digest parse only changed records.
  `lazydoc.render` hands its own text's split to the digest; a
  replication state save hands rendered records to its next load. Those
  values and `parse_roundtrip`'s validator view are read-only.
  `lazydoc.loads` returns copies for SQLite and replicated reads.
- **One SQLite reader per op.** `rebrew.ops` runs every op inside `sqlite.reading()`:
  one read-only connection per database; the first read checks the schema,
  replacement reopens, op exit closes. Reads hold no lock
  between statements, so the op sees its own committed writes. A reader finding
  a killed writer's hot journal rolls it back with one empty locked
  `transaction()` and retries.

### Writes and restores

- **Persist through storage.** All managed collections use `storage.metadata_store`;
  validation and provenance stay with domain owners; project configuration
  stays TOML. Only unavailability, not missing or corrupt data, triggers
  fallback to explicitly configured readers. Reads check tracked
  replicas for external edits (e.g. a Git checkout); review independent edits
  with `rebrew metadata reconcile --dry-run`.
- **Lock the complete edit.** Wrap the full read-modify-write in `storage.metadata_write_lock`.
  Take the project-config lock before storage locks to serialize against migration.
  Backends own atomic writes. TOML files and
  SQLite databases are mode 0444 at rest; PostgreSQL uses database permissions.
  SQLite and PostgreSQL transactions span their logical documents.
- **Back up and restore under lock.** TOML backup and restore take the
  project-config lock, then all collection locks in sorted order. SQLite restore
  rolls back a hot journal and refuses an unreadable live database before replacing it.

### Domain rules

- **Identity can share a STATUS write.** `update_statuses_batch` accepts `identity` (keys and empty-value rules as in `record_function_rows`) in that locked edit. `overwrite_name` defaults off: a verdict replaces a stored name only on request.
- **Commands live outside.** Metadata-editing commands (`rebrew.source.register`, `rebrew.blocker`) write through the owning store APIs (`source.register` writes via `record_function_rows`/`record_data_rows`/`set_source_file`; `rebrew.blocker` writes `BLOCKER` via `set_fields`/`remove_fields_batch`).
- **`rebrew.c_syntax.type_metadata` stays outside.** The type store compiles probes and hashes headers, importing the compile path this package must not.
- **Current format only.** Functions require format 3, data format 2. No inline metadata block parser or ordinary legacy reader; `source consolidate` explicitly migrates reviewed format-2 function metadata and the retired format-2 `rebrew-source.toml` evidence (not format-2 `rebrew-data.toml`, which stays current) with a digest. All state, including reconstruction source, STRUCT/CALLERS and support purposes, lives in the stores.
- **History is comparison evidence.** Accepted STATUS transitions append
  `status_history` in the same locked write; generic field setters cannot forge
  it. `import_status_history` imports reviewed portable history without
  changing current verdicts, identities, edit stamps or verification; dry runs
  read through the strict metadata loader and create no files.
- **Reviewed identity is separate from provider attribution.** Only `record_native_identity`
  writes `native_identity`, after a strict complete code,
  operand and compiler-literal proof; generic field writers cannot forge it.
  Stale binary/claim/extent/dependency receipts contribute no trusted name.
