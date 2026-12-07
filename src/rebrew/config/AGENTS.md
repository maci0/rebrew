# AGENTS.md: config/

Centralized project configuration loader (`rebrew-project.toml`), environment variable validators, address-comment dialect settings, and `ProjectConfig`.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `buildsys.layout_meta`, `compiler.cache`, `compiler.toolchain`, `compiler.toolchain_paths`, `compiler.toolchain_spec`, `errors`, `formats.binary_loader`, `formats.pe_headers`, `metadata.storage`, `registry`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Public configuration symbols remain re-exported at `rebrew.config`.
- `rebrew.binary.cfg._BOOL_CONFIG_KEYS` names the keys for which `rebrew cfg set` explicitly requires boolean values.
