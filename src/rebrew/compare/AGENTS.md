# AGENTS.md: compare/

Binary/function comparison, relocations, near-match diagnosis, drift, and stack analysis.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `binary.analysis`, `binary.asm`, `binary.cfg_ged`, `binary.similarity`, `catalog`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.temp_dirs`, `config`, `data.ownership`, `data.scan`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.relocations`, `formats.xtensa`, `function_providers`, `matcher`, `matcher.parsers`, `matcher.scoring`, `matching.semantics`, `matching.sweep`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.native_identity`, `source.discovery`, `source.rename_ops`, `utils`, `workspace.status`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library (non-command) modules cannot import command modules, including inside function bodies.
- `apply_coff_relocations`, `smart_reloc_compare` and `relocation_binding_evidence` link MIPS ELF `R_MIPS_26`/`HI16`/`LO16` through one helper, `_mips_linked_word`, in the record's byte order, and compare every bit outside the relocated field. A record against the function's own section (`local_offset`, a `jal` to a static function) binds to `section_va + local_offset`, never to a catalog name.
- `smart_reloc_compare` masks a MIPS ELF 16-bit GP-, GOT-, literal- or PC-relative fixup (`_MIPS_IMM16_TYPES`) only when every bit above the immediate agrees; nothing binds its value, so `strict` refuses it.
- `smart_reloc_compare` masks a PowerPC record's field (`_ppc_field`, for `elf-ppc`, `coff-ppc` and `macho-ppc` records) only when every other bit of its 4-byte word agrees, and `strict` refuses it. `R_PPC_ADDR32`, `IMAGE_REL_PPC_ADDR32` and a 4-byte Mach-O `VANILLA` are validated as a big-endian DIR32; `R_PPC_NONE`, `IMAGE_REL_PPC_ABSOLUTE` and `PAIR` write nothing. Any other PowerPC type is never masked. A `macho-ppc` record's type is `r_length << 4 | r_type`.
