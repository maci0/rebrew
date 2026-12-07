# AGENTS.md: verify/

Batch verification (`rebrew verify`), compile-and-compare (`rebrew test`), verification cache, input hashing, and export and placement checks.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.gate`, `buildsys.check`, `buildsys.linked_exact`, `call_progress`, `catalog`, `catalog.loaders`, `cli`, `compare.alignment`, `compare.coff_reloc`, `compare.instruction_diff`, `compiler.cache`, `compiler.compile`, `compiler.context`, `compiler.overrides`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.unshare`, `compiler.xtensa`, `config`, `data.layout`, `data.ownership`, `data.placement`, `data.verify`, `errors`, `formats.binary_loader`, `formats.pe_headers`, `function_providers`, `matcher`, `matcher.parsers`, `matching.semantics`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `naming`, `orphans`, `present`, `source.discovery`, `source.rename_ops`, `status_style`, `text_audit`, `toolchain_detect`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Verification cache and hash helpers stay library-only. CLI entry points live in `cli.py`, `test.py`, `exports.py`, and `placement.py`.
