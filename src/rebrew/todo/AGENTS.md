# AGENTS.md: todo/

Action dashboard (`rebrew todo`): ranks verify cache verdicts, coverage status, and function/data metadata into an impact-ordered work queue.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `c_syntax.parser`, `catalog`, `cli`, `compiler.compile`, `config`, `data.layout`, `formats.binary_loader`, `library.identify`, `library.match`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `naming`, `present`, `source.discovery`, `status`, `status_style`, `utils`, `verify.cache`, `workspace.status`. Enforced in `tools/check_layering.py`.

## Contracts

- `cli.py` owns the CLI; `__init__.py` holds library re-exports plus the `collect_all`/`render_matched_headline` seam. `models.py`, `collectors.py`, and `render.py` never import `cli` or CLI command modules.
