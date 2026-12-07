# AGENTS.md: formats/

Executable, object and archive file parsers: the layer every analysis, compile and coverage tool reads a binary through. The CLI adapters for `rebrew binary pe` and `rebrew binary unpack-lzexe` live in `rebrew.binary.pe_info` and `rebrew.binary.lzexe` and use these parsers.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `errors`, `registry`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- **LIEF first.** The root `AGENTS.md` Code Style section owns which formats LIEF parses and why `pe_headers`, `pe_image`, `ne_loader` and `omf16` exist.
- **Loaded images are coherent snapshots.** `load_binary` rejects replacement during parsing. `BinaryInfo.data` rejects replacement before its lazy read or in-place rewrite during the read, preventing mismatched sections and bytes.
- **Parsers do not reach upward.** Nothing here imports a command, the compile path, or the metadata stores; a helper that needs them belongs to its caller.
