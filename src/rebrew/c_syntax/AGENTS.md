# AGENTS.md: c_syntax/

C AST parsing, conditionals, cast rewriting, struct recovery, and type metadata.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.temp_dirs`, `config`, `data.ownership`, `decompiler`, `errors`, `formats.binary_loader`, `formats.import_table`, `formats.relocations`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.storage`, `source.contracts`, `source.discovery`, `source.rename_ops`, `utils`, `verify.hash`, `workspace.config`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.
