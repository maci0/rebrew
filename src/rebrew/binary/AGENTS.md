# AGENTS.md: binary/

Binary analysis, disassembly, CFG construction, discovery, and PE/PDB/NE inspection.

## Modules

| Module | Role |
|--------|------|
| `analysis.py` | Shared binary-analysis primitives for recon and visualization tools. |
| `analyze.py` | One-shot intelligence dossier for a target binary. |
| `asm.py` | Disassemble and export function bytes from the target binary. |
| `cfg.py` | `rebrew cfg` edits `rebrew-project.toml`. |
| `cfg_ged.py` | Control-flow-graph structural similarity (DecBench GED-inspired). |
| `crypto_scan.py` | Name-and-constant crypto detector for a target binary. |
| `describe.py` | Per-function recon dossier (callers, callees, strings, globals, imports). |
| `discover.py` | `rebrew binary functions` enumerates functions in the target binary. |
| `extract.py` | Extract and disassemble functions from the target binary. |
| `fingerprints.py` | Content fingerprint bundle for a target binary. |
| `forms.py` | Inspect and verify Delphi 1 form streams in NE images or standalone form data. |
| `gate.py` | Whole-binary parity primitives for the CI gate. |
| `imports.py` | `rebrew binary imports list` reports imports and forwarding stubs. `rebrew binary imports mark` annotates detected stubs. |
| `inventory_repair.py` | Review and repair selected native function inventory extents. |
| `jump_table.py` | Recognise a jump-table switch dispatch in decoded x86. |
| `lzexe.py` | `rebrew binary unpack-lzexe` unpacks LZEXE 0.90/0.91 DOS executables. |
| `ne_compare.py` | Compare physical NE bytes independently of relocation and content inventories. |
| `pdb_export.py` | `rebrew export pdb` writes a synthetic PDB for the original target binary. |
| `pdb_info.py` | `rebrew binary pdb show` extracts compiler version, flags, and function names from a PDB. |
| `pe_info.py` | Read-only PE metadata dump via LIEF. |
| `resource.py` | `rebrew binary resource compare` compares two PE resource sections. `rebrew binary resource extract` writes one section's raw bytes to a file. |
| `score.py` | `rebrew binary score` measures same-offset byte agreement between the reference and a build. |
| `sections.py` | Binary section and globals helpers. |
| `similarity.py` | Whole-binary structural similarity between two binaries. |
| `strings.py` | Extract printable strings from a binary, with cross-references. |
| `switch.py` | Jump-table switch dispatch decoding. |
| `xrefs.py` | Cross-reference explorer: who references a given address. |

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `buildsys.layout_meta`, `c_syntax.float_const`, `c_syntax.parser`, `c_syntax.vtordisp`, `catalog`, `catalog.inventory`, `cli`, `compare.similar`, `compiler.cache`, `compiler.toolchain`, `compiler.xtensa`, `config`, `data.layout`, `data.ownership`, `data.scan`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.dfm`, `formats.import_table`, `formats.lzexe`, `formats.ne_analysis`, `formats.ne_loader`, `formats.pdb`, `formats.pe_headers`, `formats.pe_symbols`, `formats.win16_res`, `init_profiles`, `library.flirt`, `library.identify`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.storage`, `naming`, `registry`, `source.discovery`, `source.rename_ops`, `status_style`, `symbol_addrs`, `toolchain_detect`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library modules cannot import command modules, including inside function
  bodies. `tools/check_layering.py` enforces the runtime import boundary.
