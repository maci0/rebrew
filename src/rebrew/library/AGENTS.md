# AGENTS.md: library/

Static library identification, FLIRT signatures/patterns, CRT matching, and vendored inspection.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `c_syntax.parser`, `catalog`, `catalog.loaders`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.toolchain`, `compiler.toolchain_paths`, `config`, `data.layout`, `errors`, `formats.archives`, `formats.binary_loader`, `formats.coff`, `formats.import_table`, `metadata.binding_history`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.storage`, `naming`, `native_review`, `source.binding`, `source.discovery`, `source.rename_ops`, `toolchain_detect`, `utils`, `workspace.config`. Enforced in `tools/check_layering.py`.
