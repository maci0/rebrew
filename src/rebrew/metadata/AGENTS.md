# AGENTS.md: metadata/

Read and write `rebrew-functions.toml` and `rebrew-data.toml` through this
package. Follow [field ownership](../../../docs/METADATA.md) and the root
[managed metadata and STATUS rules](../../../AGENTS.md#key-architectural-rules).

## Modules

| Module | Role |
|--------|------|
| `functions.py` | `rebrew-functions.toml` store: `METADATA_FIELDS`, `update_field`, `update_source_status`, `update_statuses_batch`, library presets |
| `data.py` | `rebrew-data.toml` store for DATA/GLOBAL rows |
| `storage.py` | `MetadataStore` protocol, backend selection, discovery and review-input API |
| `files.py` | Default TOML backend, `.d/*.toml` discovery and ownership-preserving writes |
| `sqlite.py` | Experimental project-wide SQLite backend, cross-store transactions, and bulk document validation/reads |
| `pgsql.py` | Optional PostgreSQL backend, project namespaces and cross-client transactions |
| `replication.py` | Ordered readers, durable write journal, tombstones and causal reconciliation |
| `locking.py` | Reentrant project and physical-storage locks |
| `document.py` | Qualified-key algebra and backend-neutral document cache |
| `lazydoc.py` | Parses edited TOML records on demand, caches values by exact record text, and falls back to a full parse when the document cannot be split safely |
| `rendered_toml.py` | `loads`: fast TOML loader backed by `rtoml.loads`, with `tomllib.loads` fallback on parse errors |
| `records.py` | Record boundaries of a logical document, shared by backends and diffs |
| `model.py` | `MetadataEntry`: typed view and validation of a function entry |
| `anchors.py` | Configurable address comments bound to the next declaration; C stays AST-based |
| `pascal.py` | Delphi string/comment masking and implementation routine headings, no ABI inference |
| `bindings.py` | `SourceBinding`, joining current addresses with canonical metadata |
| `binding_history.py` | Reviewed source-identity changes without discarding native comparison evidence |
| `native_identity.py` | Locked publication of reviewed native names, separate from source providers |
| `source_schema.py` | Strict schemas for addressless definitions and support files in the function store |
| `source_provenance.py` | Original-assembly evidence and target-scoped support file purposes |
| `coordinated.py` | Coordinated metadata and source-file edits with failure rollback |

Externals (the only allowed imports from other Rebrew packages): `c_syntax.parser`, `compiler.toolchain`, `config`, `errors`, `registry`, `source.rename_ops`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- **Name the distinct concepts.** Config `module` selects the target namespace;
  metadata `kind` classifies a row; optional `ADDRESS` comments are source anchors.
  Resolved consumers use `rebrew.config.target_module(cfg)`.

### Drop-in ownership

- Each main TOML also reads direct TOMLs in its sibling `.d` directory. Reject
  duplicates, update records in their owning file, and add new records to the
  main TOML. The main filename owns the collection lock.
- A write parses only the records and members it changes. Replica text routes
  records by their text. `TomlStore.text()` joins members when that keeps the
  merged values.

### Reader snapshots

- **Batch readers pass one snapshot.** Load each store once (`load_metadata`
  and `load_data_metadata` with `deepcopy=False`, plus `data_file_index`). Pass
  `function_entries`, `data_entries`, and `preloaded_data_rows` to
  `source_bindings` or `read_source_bindings`, and `index` to `data_rows_for_path`.
  Omitting a snapshot fingerprints the store per call. For SQLite that adds a
  statement, plus a connection and schema check outside `sqlite.reading()`.
- **Reuse unchanged bindings.** In `reuse_source_bindings()` and
  `strict_bindings()`, `read_source_bindings` given all three snapshots returns
  copies while source text, address-comment syntax, rows whose `file` names it,
  rows at its anchors, and data rows stay equal. An anchor with binding history
  forces a fresh read. `rebrew source rename-batch` uses the reuse scope across its lines.
- **Reuse parsed records.** `lazydoc.split_records` caches each top-level value
  by exact text. A write and its replication digest parse only changed records.
  `lazydoc.render` supplies the split of its own text to the digest, and a
  replication state save supplies the rendered records to its next load. Those
  values and the validator view from `parse_roundtrip` are read-only.
  `lazydoc.loads` returns copies for SQLite and replicated reads.
- **One SQLite reader per op.** `rebrew.ops` runs every op inside `sqlite.reading()`.
  Each database gets one read-only connection. The first read checks the schema,
  replacement reopens the connection, and op exit closes it. Reads hold no lock
  between statements, so the op sees its own committed writes. A reader finding
  a killed writer's hot journal rolls it back with one empty locked
  `transaction()` and retries.

### Writes and restores

- **Persist through storage.** All four managed stores use `storage.metadata_store`.
  Validation and provenance stay in the domain owners. Project configuration
  remains TOML. Only unavailability triggers fallback to explicitly configured
  readers. Missing or corrupt data does not trigger it. Reads check tracked
  replicas for external edits, such as a Git checkout. Review independent edits
  with `rebrew metadata reconcile --dry-run`.
- **Lock the complete edit.** Use `storage.metadata_write_lock` around the full
  read, modify, and write. Acquire the project-config lock before storage locks
  to serialize against migration. Backends own atomic writes. TOML files and
  SQLite databases use mode 0444 at rest. PostgreSQL uses database permissions.
  SQLite and PostgreSQL transactions span their logical documents.
- **Back up and restore under lock.** TOML backup and restore take the
  project-config lock, then all collection locks in sorted order. SQLite restore
  rolls back a hot journal and refuses an unreadable live database before replacement.

### Domain rules

- **Identity can share a STATUS write.** `update_statuses_batch` accepts `identity` (the same keys and empty-value rules as `record_function_rows`) in that locked edit. `overwrite_name` defaults off, so a verdict does not replace a stored name unless the caller asks.
- **Commands live outside.** Metadata-editing commands such as `rebrew.source.register` and `rebrew.blocker` live outside this package. They write through the owning store APIs.
- **`rebrew.c_syntax.type_metadata` stays outside.** The type store compiles probes and hashes headers, so it imports the compile path this package must not.
- **Current format only.** Functions require format 3; data requires format 2. No inline metadata block parser or ordinary legacy reader; `source consolidate` explicitly migrates reviewed format-2 functions/source stores. All state, including reconstruction source, STRUCT/CALLERS and support purposes, belongs in the stores.
- **History is comparison evidence.** Accepted STATUS transitions append
  `status_history` in the same locked write. Generic field setters cannot forge
  history. `import_status_history` imports reviewed portable history without
  changing current verdicts, identities, edit stamps or verification; dry runs
  read through the strict metadata loader and create no files.
- **Reviewed identity is separate from provider attribution.** `native_identity`
  is written only by `record_native_identity` after a strict complete code,
  operand and compiler-literal proof. Generic field writers cannot forge it;
  stale binary/claim/extent/dependency receipts contribute no trusted name.
