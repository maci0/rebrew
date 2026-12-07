# AGENTS.md: matching/

Matching CLI orchestration, flag sweeps, GA search, LLM seeding, round-trip checks, and proving.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `binary.analysis`, `binary.sections`, `c_syntax.parser`, `call_progress`, `catalog`, `cli`, `compare.alignment`, `compare.coff_reloc`, `compare.near_analysis`, `compiler`, `compiler.cache`, `compiler.compile`, `compiler.overrides`, `compiler.temp_dirs`, `compiler.toolchain`, `config`, `decompiler`, `errors`, `flag_data`, `formats.binary_loader`, `formats.binary_model`, `formats.import_table`, `formats.pe_headers`, `limits`, `matcher`, `matcher.core`, `matcher.mutator`, `matcher.parsers`, `matcher.scoring`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.storage`, `present`, `source.c_rename`, `source.discovery`, `source.rename_ops`, `status_style`, `utils`, `verify.cache`, `verify.hash`, `workspace.config`, `workspace.status`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library (non-command) modules stay free of CLI `app`/`main_entry` imports.
