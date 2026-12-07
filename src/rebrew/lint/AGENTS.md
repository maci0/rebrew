# AGENTS.md: lint/

Source binding, metadata store, data extent, provenance, type, scaffold, and C convention validation (`rebrew lint`).

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `c_syntax.parser`, `c_syntax.type_metadata`, `catalog`, `cli`, `compiler.overrides`, `config`, `data.layout`, `formats.binary_loader`, `init`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.source_provenance`, `metadata.source_schema`, `metadata.storage`, `source.discovery`, `source.rename_ops`, `utils`, `workspace.config`, `workspace.names`, `workspace.status`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Helper submodules (`metadata_rules.py`, `source_rules.py`) stay library-only: no `app = typer.Typer`, no `main_entry()`, and never import `__init__.py`.
- Cross-module imports never target `_`-prefixed names; `__init__.py` binds local `_`-aliases to public submodule symbols for test compatibility.
