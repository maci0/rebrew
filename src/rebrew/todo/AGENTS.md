# AGENTS.md: todo/

Prioritized action dashboard (`rebrew todo`): synthesizes verify cache verdicts, coverage status, and function/data metadata into an impact-ranked work queue.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `c_syntax.parser`, `catalog`, `cli`, `compiler.compile`, `config`, `data.layout`, `formats.binary_loader`, `library.identify`, `library.match`, `matching.prove`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `naming`, `present`, `source.discovery`, `status`, `status_style`, `utils`, `verify.cache`, `workspace.status`. Enforced in `tools/check_layering.py`.

## Contracts

- `__init__.py` owns the CLI; `models.py`, `collectors.py`, and `render.py` never import it or CLI command modules.
