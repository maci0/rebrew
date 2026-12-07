# AGENTS.md: cross_import/

Cross-target function matching, shared-tree promotion, source import, and byte-level preview (`rebrew source import-related`).

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `binary.analysis`, `c_syntax.parser`, `catalog`, `catalog.loaders`, `cli`, `compare.coff_reloc`, `compare.similar`, `compiler.cache`, `compiler.compile`, `compiler.overrides`, `config`, `formats.binary_loader`, `formats.relocations`, `matcher.scoring`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `source.discovery`, `source.layout`, `source.split`, `utils`, `verify.cli`, `workspace.status`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- `__init__.py` owns the CLI (`app`/`main_entry()`); `matching.py` and `importer.py` never import it.
