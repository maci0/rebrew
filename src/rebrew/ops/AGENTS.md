# AGENTS.md: ops/

Worker dispatch protocol (`rebrew ops call` / `rebrew ops serve`), typed request/reply schemas, retained-source snapshots, and HTTP transport.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.analyze`, `binary.asm`, `binary.cfg_ged`, `binary.crypto_scan`, `binary.describe`, `binary.discover`, `binary.fingerprints`, `binary.imports`, `binary.pe_info`, `binary.strings`, `binary.xrefs`, `buildsys.splat_config`, `c_syntax.name_decomp`, `c_syntax.parser`, `c_syntax.struct_recover`, `call_progress`, `catalog.loaders`, `cli`, `compare.instruction_diff`, `compiler.compile`, `compiler.recompile_client`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler`, `config`, `coverage.input_contract`, `coverage.project`, `coverage.report`, `coverage.site_data`, `coverage.toml`, `decompiler`, `errors`, `formats.archives`, `formats.binary_loader`, `formats.binary_model`, `formats.import_table`, `formats.relocations`, `ghidra`, `library.flirt`, `library.gen_flirt_pat`, `library.identify`, `limits`, `matcher.scoring`, `metadata.anchors`, `metadata.bindings`, `metadata.functions`, `metadata.replication`, `metadata.sqlite`, `metadata.storage`, `metadata_sets`, `metadata_transfer`, `naming`, `project_archive`, `security_scan`, `skeleton`, `source.c_rename`, `source.discovery`, `source.rename_ops`, `telemetry`, `toolchain_detect`, `utils`, `verify.cache`, `verify.test`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Keep wire request and reply schemas aligned with `tools/gen_dispatch_schema.py`, the packaged `src/rebrew/rebrew.schema.json`, and the matching `tests/fixtures/dispatch/rebrew.schema.json`. Regenerate with `make gen-dispatch-schema` (or `python tools/gen_dispatch_schema.py`); `--check` verifies both local copies. A test holds `DISPATCH_SCHEMA_SHA256` in `core.py` to the schema file's digest, so re-stamp it in the same commit.
- Every refusal of a compiling op includes `remote_compile`. With no remote
  compile calls, `count`, `billed_undelivered`, `unsettled`, and `wait_ms` are zero.
