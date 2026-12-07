# AGENTS.md: toolchain_detect/

Heuristic compiler-family, era, CRT-linkage, and codegen-signal detection for target binaries.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `compiler.toolchain`, `formats.binary_loader`, `formats.import_table`, `formats.lzexe`, `formats.ne_loader`, `formats.pdb`, `registry`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- **Hints, not verdicts.** Detection signals are heuristic evidence; keep `detect_toolchain` non-raising on unreadable or unrecognized inputs.
- **Snapshot coherence.** Readers consume `detection_tables()` as a single generation; writers republish through `refresh_detection_tables()` under its lock.
- **CLI ownership.** This package provides detection helpers. The toolchain and doctor commands that use them live in `toolchain_cli/` and `doctor/`.
