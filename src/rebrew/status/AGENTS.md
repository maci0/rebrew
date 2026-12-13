# AGENTS.md: status/

Aggregates reversing progress across annotations, function structure, data metadata, built images, and the verify cache (`rebrew status`), and renders the terminal dashboard.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binary.sections`, `catalog.loaders`, `cli`, `compiler.cache`, `config`, `data.layout`, `formats.binary_loader`, `formats.binary_model`, `formats.ne_analysis`, `metadata.data`, `metadata.document`, `metadata.functions`, `naming`, `present`, `source.discovery`, `status_style`, `utils`, `verify.cache`, `workspace.status`. Enforced in `tools/check_layering.py`.

## Invariants

- **Library/command separation**: `collect.py` and `render.py` stay non-CLI (no `typer.Typer`, no `main_entry`) and never import `rebrew.status.__init__`.
- **Direct calls.** `collect.py` and `render.py` call their own imports, never
  attributes looked up on `rebrew.status` (`collect_status` runs in process for
  concurrent ops reports). Tests patch the calling module
  (`rebrew.status.collect.<name>`, `rebrew.status.render.console`).
- **Library bytes need a trusted verdict**: in trusted coverage mode an identified library row counts in `library_bytes` only; its bytes enter `matched_bytes` (and `library_verified`) only when the row's STATUS is in the matched set. Identification alone credits nothing in trusted mode.
