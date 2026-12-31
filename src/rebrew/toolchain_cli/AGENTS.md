# AGENTS.md: toolchain_cli/

Host-side CLI (`rebrew toolchain`) and helpers for toolchain discovery, vendoring, Docker builds, smoke verification, and upstream pin checks.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `cli`, `compiler.action_worker`, `compiler.host`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.toolchain_data`, `config`, `formats.binary_loader`, `formats.coff`, `present`, `toolchain_detect`, `utils`, `wibo`. Enforced in `tools/check_layering.py`.

## Contracts

- Typer `app` and `main_entry()` live only in `__init__.py`; non-CLI helpers `vendor.py`, `smoke.py`, `updates.py` never import it.
- Import and patch helpers via their owning module.
