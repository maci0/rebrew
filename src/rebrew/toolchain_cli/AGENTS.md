# AGENTS.md: toolchain_cli/

Host-side CLI (`rebrew toolchain`) and helpers for toolchain discovery, vendoring, Docker builds, smoke verification, and upstream pin checks.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `cli`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.toolchain_data`, `config`, `formats.coff`, `toolchain_detect`, `utils`, `wibo`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Typer `app` and `main_entry()` live only in `__init__.py`; `vendor.py`, `smoke.py`, and `updates.py` remain non-CLI helper modules and never import `__init__.py`.
- Cross-module helpers are public in `vendor.py`, `smoke.py`, and `updates.py`; `__init__.py` binds local `_`-aliases only for test/caller compatibility.
