# AGENTS.md: compare/

Binary/function comparison, relocations, near-match diagnosis, drift, and stack analysis.

## Modules

| Module | Role |
|--------|------|
| `alignment.py` | Instruction alignment shared by comparison reports and statement search. |
| `coff_reloc.py` | Core matching and relocation handling logic. |
| `diff.py` | Compile and diff a reversed function against the target binary. |
| `drift.py` | Localise byte drift between compiled and reference code from branch targets. |
| `drift_cli.py` | `rebrew diagnose drift` locates byte drift from branch targets without disassembling. |
| `gap_trace.py` | Where does a function lose (or gain) length vs the reference? |
| `instruction_clones.py` | Exact duplicate structure over instruction streams. |
| `instruction_diff.py` | Instruction-level comparison of a function's target bytes and its rebuilt bytes. |
| `near_analysis.py` | Classify WHY a NEAR_MATCHING function does not match. |
| `near_diag.py` | The `rebrew diagnose near` command. |
| `pinned_diff.py` | SequenceMatcher with known line pins. |
| `reloc_diff.py` | Compare PE base relocation sites between the reference and a build. |
| `similar.py` | Rank functions by structural similarity. |
| `stack_analysis.py` | Compare the stack frame of a compiled function against the target. |
| `stack_cmp.py` | The `rebrew diagnose stack` command. |

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `binary.analysis`, `binary.asm`, `binary.cfg_ged`, `binary.similarity`, `catalog`, `cli`, `compiler.compile`, `compiler.overrides`, `compiler.temp_dirs`, `config`, `data.ownership`, `data.scan`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.relocations`, `formats.xtensa`, `function_providers`, `matcher`, `matcher.parsers`, `matcher.scoring`, `matching.semantics`, `matching.sweep`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.native_identity`, `source.discovery`, `source.rename_ops`, `utils`, `workspace.status`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library modules remain free of CLI `app`/`main_entry` imports (`tools/check_layering.py`).
- `apply_coff_relocations`, `smart_reloc_compare` and `relocation_binding_evidence` link MIPS ELF `R_MIPS_26`/`HI16`/`LO16` through one helper, `_mips_linked_word`, in the record's byte order, and compare every bit outside the relocated field. A record against the function's own section (`local_offset`, a `jal` to a static function) binds to `section_va + local_offset`, never to a catalog name.
- `smart_reloc_compare` masks a MIPS ELF 16-bit GP-, GOT-, literal- or PC-relative fixup (`_MIPS_IMM16_TYPES`) only when every bit above the immediate agrees; nothing binds its value, so `strict` refuses it.
- `smart_reloc_compare` masks a PowerPC record's field (`_ppc_field`, for `elf-ppc`, `coff-ppc` and `macho-ppc` records) only when every other bit of its 4-byte word agrees, and `strict` refuses it. `R_PPC_ADDR32`, `IMAGE_REL_PPC_ADDR32` and a 4-byte Mach-O `VANILLA` are validated as a big-endian DIR32; `R_PPC_NONE`, `IMAGE_REL_PPC_ABSOLUTE` and `PAIR` write nothing. Any other PowerPC type is never masked. A `macho-ppc` record's type is `r_length << 4 | r_type`.
- `matcher/parsers.py` reads two relocation tables itself because LIEF 1.0 misreads them: a POWERPCBE COFF object's types (LIEF says `UNKNOWN`) and a PowerPC Mach-O object's entries (big-endian bit fields, addresses offset by the section's file offset).
