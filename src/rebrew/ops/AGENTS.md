# AGENTS.md: ops/

Worker dispatch protocol (`rebrew ops call` / `rebrew ops serve`), typed request/reply schemas, retained-source snapshots, and HTTP transport.

## Modules

| Module | Role |
|--------|------|
| `__init__.py` | `Op`/`OPS`/`dispatch`, CLI entry points, and package re-exports |
| `core.py` | Limits, refusal constants/helpers, `OpsError`, cancellation, and `WorkerConfig` |
| `staging.py` | Filestore resolution, pinned URL downloads, workspace confinement, and snapshot staging |
| `handlers_analysis.py` | Disassembly, analysis, reporting, metadata, and child-command ops |
| `handlers_project.py` | Verification, build, candidate, data, and retained-snapshot ops |
| `http.py` | HTTP transport (`OpsServer`, bearer auth, admission caps, metrics, progress streaming) |
| `requests.py` | Frozen wire request dataclasses decoded via `msgspec` |
| `replies.py` | Closed `TypedDict` reply contracts and JSON schema projection |
| `named_snapshot.py` | Retained-source snapshot assembly and verification |
| `snapshot_mutations.py` | Retained-source mutation operations |
| `supervise.py` | Supervised children: the fork server, per-op CPU and address-space ceilings, `resource-limit` |
| `preload.py` | Resolves Rebrew imports eagerly for fork-server preload. Missing optional dependencies can leave modules unloaded. A missing Rebrew module raises. |

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.analyze`, `binary.asm`, `binary.cfg_ged`, `binary.crypto_scan`, `binary.describe`, `binary.discover`, `binary.fingerprints`, `binary.imports`, `binary.pe_info`, `binary.strings`, `binary.xrefs`, `buildsys.splat_config`, `c_syntax.name_decomp`, `c_syntax.parser`, `c_syntax.struct_recover`, `call_progress`, `catalog.loaders`, `cli`, `compare.instruction_diff`, `compiler.compile`, `compiler.recompile_client`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler`, `config`, `coverage.input_contract`, `coverage.project`, `coverage.report`, `coverage.toml`, `decompiler`, `errors`, `formats.archives`, `formats.binary_loader`, `formats.binary_model`, `formats.import_table`, `formats.relocations`, `ghidra`, `library.flirt`, `library.gen_flirt_pat`, `library.identify`, `limits`, `matcher.scoring`, `metadata.anchors`, `metadata.bindings`, `metadata.functions`, `metadata.replication`, `metadata.sqlite`, `metadata.storage`, `metadata_sets`, `metadata_transfer`, `naming`, `project_archive`, `security_scan`, `skeleton`, `source.c_rename`, `source.discovery`, `source.rename_ops`, `telemetry`, `toolchain_detect`, `utils`, `verify.cache`, `verify.test`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Keep wire request and reply schemas aligned with `tools/gen_dispatch_schema.py`, the packaged `src/rebrew/rebrew.schema.json`, and the matching `tests/fixtures/dispatch/rebrew.schema.json`.
- After rewriting `DISPATCH_SCHEMA_SHA256` in `core.py`, delete `ops/__pycache__/core*.pyc`: the new digest has the same length, so a rewrite within the same second as the bytecode keeps the stale `.pyc` (Python checks only mtime and size) and `rebrew.release` answers the old digest.
- Every refusal of a compiling op includes `remote_compile`. With no remote
  compile calls, `count`, `billed_undelivered`, `unsettled`, and `wait_ms` are zero.
