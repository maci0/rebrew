# AGENTS.md: coverage/

Live project coverage views, portable `coverage-*.toml` documents, HTML coverage reports, and the read-only coverage dashboard server.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.sections`, `catalog.loaders`, `catalog.pipeline`, `cli`, `compression`, `config`, `data.ownership`, `data.scan`, `depgraph`, `errors`, `formats.binary_loader`, `formats.import_table`, `formats.ne_loader`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `naming`, `source.discovery`, `source.rename_ops`, `status.collect`, `status_style`, `status`, `telemetry`, `theme`, `utils`, `verify.cache`, `verify.hash`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- `toml.py`, `db.py`, `project.py`, `history.py`, `input_contract.py`, and `site_data.py` are library modules and must not import CLI commands. (`dashboard.py` is in `COMPOSITION_LAYER`).
