# AGENTS.md: formats/

Executable, object and archive parsers: every analysis, compile and coverage tool reads binaries through this layer. CLI adapters for `rebrew binary pe` and `rebrew binary unpack-lzexe` live in `rebrew.binary.pe_info` and `rebrew.binary.lzexe`.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `cache_scope`, `errors`, `registry`, `utils`. Enforced in `tools/check_layering.py`.

## Contracts

- **LIEF first.** Root `AGENTS.md` Code Style owns which formats LIEF parses and why `pe_headers`, `pe_image`, `ne_loader` and `omf16` exist.
- **Loaded images are coherent snapshots.** `load_binary` rejects file replacement during parsing; `BinaryInfo.data` rejects replacement before its lazy read and in-place rewrite during it, so sections and bytes cannot mismatch.
- **Parsers never reach upward.** No imports of commands, the compile path, or metadata stores; a helper needing them belongs to its caller.
