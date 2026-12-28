# AGENTS.md: verify/

Batch verification (`rebrew verify`), compile-and-compare (`rebrew test`), verification cache, input hashing, and export and placement checks.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.gate`, `buildsys.check`, `buildsys.linked_exact`, `call_progress`, `catalog`, `catalog.loaders`, `cli`, `compare.alignment`, `compare.coff_reloc`, `compare.instruction_diff`, `compiler.cache`, `compiler.compile`, `compiler.host`, `compiler.context`, `compiler.delphi_compare`, `compiler.overrides`, `compiler.result`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.xtensa`, `config`, `data.layout`, `data.ownership`, `data.placement`, `data.verify`, `errors`, `formats.binary_loader`, `formats.binary_model`, `function_providers`, `matcher`, `matcher.parsers`, `matching.semantics`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `naming`, `object_evidence`, `orphans`, `present`, `source.c_rename`, `source.discovery`, `status_style`, `text_audit`, `toolchain_detect`, `utils`, `workspace`. Enforced in `tools/check_layering.py`.

## Contracts

- Cache and hash helpers are library-only; CLI entry points live in `cli.py`, `test.py`, `exports.py`, and `placement.py`.
