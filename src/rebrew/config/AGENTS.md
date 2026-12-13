# AGENTS.md: config/

Centralized project configuration loader (`rebrew-project.toml`), environment variable validators, address-comment dialect settings, and `ProjectConfig`.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `buildsys.layout_meta`, `compiler.cache`, `compiler.toolchain`, `compiler.toolchain_paths`, `compiler.toolchain_spec`, `errors`, `formats.binary_loader`, `formats.pe_headers`, `metadata.files`, `metadata.storage`, `registry`, `utils`, `workspace`. Enforced in `tools/check_layering.py`.

## Contracts

- `rebrew.config` re-exports public configuration symbols.
- `rebrew.binary.cfg._BOOL_CONFIG_KEYS` names the keys `rebrew cfg set` requires booleans for.
