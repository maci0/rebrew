# AGENTS.md: binary/

Binary analysis, disassembly, CFG construction, discovery, and PE/PDB/NE inspection.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `buildsys.layout_meta`, `c_syntax.float_const`, `c_syntax.parser`, `c_syntax.vtordisp`, `catalog`, `catalog.inventory`, `cli`, `compare.similar`, `compiler.cache`, `compiler.toolchain`, `compiler.xtensa`, `config`, `data.layout`, `data.ownership`, `data.scan`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.dfm`, `formats.import_table`, `formats.lzexe`, `formats.ne_analysis`, `formats.ne_loader`, `formats.pdb`, `formats.pe_headers`, `formats.pe_symbols`, `formats.win16_res`, `init_profiles`, `library.flirt`, `library.identify`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.storage`, `naming`, `registry`, `source.discovery`, `source.rename_ops`, `status_style`, `symbol_addrs`, `toolchain_detect`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library (non-command) modules cannot import command modules, including inside function bodies.
