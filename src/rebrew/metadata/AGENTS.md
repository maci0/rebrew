# AGENTS.md: metadata/

Source annotations and the locked metadata stores: every read and write of `rebrew-functions.toml` and `rebrew-data.toml` goes through this package. The field ownership contract lives in [METADATA.md](../../../docs/METADATA.md); the root `AGENTS.md` "Never" section and the volatile-metadata and STATUS rules apply here unchanged.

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

Externals (the only packages this one may import): `c_syntax.parser`, `compiler.toolchain`, `config`, `errors`, `registry`, `source.rename_ops`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`; this line follows it.

## Contracts

- **Name the distinct concepts.** Config `module` selects the target namespace;
  metadata `kind` classifies a row; optional `ADDRESS` comments are source anchors.
  Resolved consumers use `rebrew.config.target_module(cfg)`.
- **Drop-ins partition records.** Each main TOML also reads direct TOMLs in its sibling `.d` directory. Reject duplicates, update existing records in their owning file, and put new records in the main TOML. The main filename owns the collection lock. A write parses only the records and members it changes: a replica text routes records by their text, and `TomlStore.text()` joins the members when that keeps the merged values.
- **Batch readers pass one snapshot.** A whole-tree reader loads each store once (`load_metadata` / `load_data_metadata` with `deepcopy=False`, `data_file_index`) and hands it to every source: `source_bindings` / `read_source_bindings` take `function_entries`, `data_entries` and `preloaded_data_rows`, and `data_rows_for_path` takes `index`. An omitted one is read per call, which fingerprints the store again (an SQLite statement; outside `sqlite.reading()` also a connection and a schema check).
- **A batch reuses unchanged bindings.** Inside `reuse_source_bindings()` and `strict_bindings()`, a `read_source_bindings` call given all three snapshots returns copies of its previous result while the source text, its address-comment syntax, the function rows whose `file` names it, the rows at its anchors and its data rows compare equal. A source anchoring a row with binding history is read every time. `rebrew source rename-batch` opens it around its lines.
- **Parsed records are shared.** `lazydoc.split_records` caches each top-level record's value by its exact text for the process, so a write and its replication digest parse only the records the previous write changed; `lazydoc.render` hands the digest the split of its own text, and a replication state save hands the next load the records it rendered. Those values, and the plain view `parse_roundtrip` hands to validators, are read-only; `lazydoc.loads` (the SQLite and replicated store reads) returns copies.
- **One SQLite reader per op.** `rebrew.ops` runs every op inside `sqlite.reading()`: each database gets one read-only connection, schema-checked at its first read, reopened when the file is replaced, closed when the op ends. It holds no lock between statements, so the op's own writes commit and are read back. Opening a reader over a killed writer's hot journal runs one empty locked `transaction()` to roll it back, then retries.
- **Persist through storage.** All four managed stores use `storage.metadata_store`; keep validation and provenance in the domain owners. Project configuration remains TOML. Read fallback uses only explicitly configured readers and only on unavailability; missing or corrupt data does not trigger it. Reads also check tracked replicas for external edits, such as a Git checkout. Independent edits require review with `rebrew metadata reconcile --dry-run`.
- **Writers lock through storage.** Domain edits use `storage.metadata_write_lock` around the complete read/modify/write. Acquire the project-config lock before storage locks so migration cannot race a writer. Backends own atomic writes. TOML files and SQLite databases use mode 0444 at rest; PostgreSQL uses database permissions. SQLite and PostgreSQL transactions span their logical documents. TOML backup and restore hold the project-config lock, then every collection lock in sorted order; SQLite restore rolls a hot journal back and refuses a live database it cannot read before replacing it.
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
