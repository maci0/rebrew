# AGENTS.md: c_syntax/

C AST parsing, conditionals, cast rewriting, struct recovery, and type metadata.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `cache_scope`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.temp_dirs`, `config`, `data.ownership`, `decompiler`, `errors`, `fact_cache`, `formats.binary_loader`, `formats.import_table`, `formats.relocations`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.storage`, `source.c_rename`, `source.contracts`, `source.discovery`, `source.rename_ops`, `utils`, `verify.hash`, `workspace.config`. Enforced in `tools/check_layering.py`.
