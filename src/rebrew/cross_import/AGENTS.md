# AGENTS.md: cross_import/

Cross-target function matching, shared-tree promotion, source import, and byte-level preview (`rebrew source import-related`).

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `binary.analysis`, `c_syntax.parser`, `catalog`, `catalog.loaders`, `cli`, `compare.alignment`, `compare.coff_reloc`, `compare.similar`, `compiler.cache`, `compiler.compile`, `compiler.overrides`, `config`, `formats.binary_loader`, `formats.relocations`, `matcher.scoring`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `source.discovery`, `source.layout`, `source.split`, `utils`, `verify.cli`, `workspace.status`. Enforced in `tools/check_layering.py`.

## Contracts

- `cli.py` owns the CLI (`app`/`main_entry()`); `__init__.py` holds the library wrappers only, and `matching.py`/`importer.py` never import `cli` or the package.
