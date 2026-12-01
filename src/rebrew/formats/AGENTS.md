# AGENTS.md: formats/

Executable, object and archive file parsers: the layer every analysis, compile and coverage tool reads a binary through. The CLI adapters for `rebrew binary pe` and `rebrew binary unpack-lzexe` live in `rebrew.binary.pe_info` and `rebrew.binary.lzexe` and use these parsers.

## Modules

| Module | Role |
|--------|------|
| `coff.py` | LIEF COFF parsing and canonical symbol names; retain the parsed owner while using symbol views |
| `binary_loader.py` | `load_binary` and the `rebrew.binary_loaders` plugin group; PE/ELF/Mach-O through LIEF |
| `binary_model.py` | `BinaryInfo`, `SectionInfo`: the format-agnostic model the loaders fill |
| `dfm.py` | Bounded Delphi 1 form codec with lossless property order/wire types |
| `ne_analysis.py` | Validated physical segments, fixup-backed far calls, and content overlap |
| `win16_res.py` | Named and ordinal Win16 resource records |
| `ne_loader.py` | 16-bit NE images (LIEF cannot parse NE) |
| `ne_relocations.py` | One NE segment as a raw 16-bit image with its fixups applied (chains followed; far calls to other segments and imports become named stubs) for the kuna `--raw-image` path |
| `pe_headers.py` / `pe_image.py` | Read and patch PE header fields in place; the image walk for MSVC link options |
| `pe_symbols.py` | PE data directories as symbol records |
| `import_table.py` | Import tables and import-stub detection |
| `relocations.py` | Typed relocation spans |
| `xtensa.py` | ELF32 RELA decoding and exact standard Xtensa operand relocation |
| `omf16.py` | 16-bit OMF objects (MSVC 1.52 dialect LIEF cannot parse) |
| `lzexe.py` | LZEXE 0.90/0.91 unpacker |
| `archives.py` | Static archive members and stock-library cache paths |
| `pdb.py` | PDB compiler, flags, and function-name extraction via `llvm-pdbutil` |

Externals (the only packages this one may import): `errors`, `registry`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`; this line follows it.

## Contracts

- **LIEF first.** The root `AGENTS.md` Code Style section owns which formats LIEF parses and why `pe_headers`, `pe_image`, `ne_loader` and `omf16` exist.
- **Loaded images are coherent snapshots.** `load_binary` rejects a file replaced during parsing. `BinaryInfo.data` rejects a replacement before its lazy read and an in-place rewrite during that read, rather than pairing one image's sections with another image's bytes.
- **Parsers do not reach upward.** Nothing here imports a command, the compile path, or the metadata stores; a helper that needs them belongs to its caller.
