# AGENTS.md: binary/

Binary analysis, disassembly, CFG construction, discovery, and PE/PDB/NE inspection.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `angr_analysis`, `buildsys.layout_meta`, `c_syntax.float_const`, `c_syntax.parser`, `c_syntax.vtordisp`, `cache_scope`, `catalog`, `catalog.inventory`, `cli`, `compare.similar`, `compiler.cache`, `compiler.toolchain`, `compiler.xtensa`, `config`, `data.layout`, `data.ownership`, `data.scan`, `errors`, `fact_cache`, `formats.binary_loader`, `formats.binary_model`, `formats.dfm`, `formats.elf_cpp`, `formats.import_table`, `formats.lzexe`, `formats.ne_analysis`, `formats.ne_loader`, `formats.pdb`, `formats.pe_headers`, `formats.pe_symbols`, `formats.win16_res`, `init_profiles`, `library.flirt`, `library.identify`, `matcher.scoring`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.data`, `metadata.functions`, `metadata.storage`, `naming`, `present`, `registry`, `source.c_rename`, `source.discovery`, `status_style`, `symbol_addrs`, `toolchain_detect`, `utils`. Enforced in `tools/check_layering.py`.

## Contracts

- Library (non-command) modules never import command modules, even inside function bodies.
