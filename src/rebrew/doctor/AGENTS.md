# AGENTS.md: doctor/

Diagnostic project-health checks and `rebrew doctor` CLI.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binsync.git`, `binsync.serial`, `catalog`, `cli`, `compiler.cache`, `compiler.compile`, `compiler.toolchain`, `config`, `decompiler`, `errors`, `formats.binary_loader`, `ghidra`, `library.flirt`, `library.match`, `matching.prove`, `metadata.bindings`, `metadata.sqlite`, `metadata.storage`, `source.discovery`, `toolchain_cli`, `toolchain_detect`, `utils`, `wibo`, `workspace.config`. Enforced in `tools/check_layering.py`.

## Contracts

- Helper submodules (`checks.py`, `integrations.py`) stay library-only: no `app = typer.Typer`, no `main_entry()`, and never import `__init__.py`.
- Cross-module imports never target `_`-prefixed names; `resolve_pkg_hook` reads `__init__.py`'s `_image_toolchain_check` and `_library_site_counts` by name.
