# AGENTS.md: status/

Aggregates reversing progress across annotations, function structure, data metadata, built images, and the verify cache (`rebrew status`), and renders the terminal dashboard.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.sections`, `catalog.loaders`, `cli`, `compiler.cache`, `config`, `data.layout`, `formats.binary_loader`, `formats.binary_model`, `formats.ne_analysis`, `metadata.data`, `metadata.document`, `metadata.functions`, `naming`, `present`, `source.discovery`, `status_style`, `utils`, `verify.cache`, `workspace.status`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Invariants

- **Library/command separation**: `collect.py` and `render.py` stay non-CLI (no `typer.Typer`, no `main_entry`) and never import `rebrew.status.__init__`.
- **Direct calls.** `collect.py` and `render.py` call their own imports, never an
  attribute looked up on `rebrew.status`: `collect_status` runs in process for
  concurrent ops reports. Tests patch the module that makes the call
  (`rebrew.status.collect.<name>`, `rebrew.status.render.console`).
