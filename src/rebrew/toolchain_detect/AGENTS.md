# AGENTS.md: toolchain_detect/

Heuristic compiler-family, era, CRT-linkage, and codegen-signal detection for target binaries.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `compiler.toolchain`, `formats.binary_loader`, `formats.import_table`, `formats.lzexe`, `formats.ne_loader`, `formats.pdb`, `registry`, `utils`. Enforced in `tools/check_layering.py`.

## Contracts

- **Hints, not verdicts.** Signals are heuristic; `detect_toolchain` never raises on unreadable or unrecognized inputs.
- **Snapshot coherence.** Readers use one `detection_tables()` generation; writers republish via `refresh_detection_tables()` under its lock.
- **CLI ownership.** Helpers only; the toolchain and doctor commands live in `toolchain_cli/` and `doctor/`.
