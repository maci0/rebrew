# AGENTS.md: source/

C source discovery, selection, layout views, contracts, bindings, address anchors, merging, splitting, rehoming, renaming, and string inlining.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.gate`, `blocker`, `buildsys.link_order`, `c_syntax.operand_rewrite`, `c_syntax.parser`, `c_syntax.readability`, `c_syntax.type_metadata`, `c_syntax.types`, `catalog.loaders`, `catalog`, `cli`, `compare.coff_reloc`, `compiler.cache`, `compiler.compile`, `compiler.image_headers`, `compiler.overrides`, `compiler.toolchain`, `config`, `cu_map`, `data.layout`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.coff`, `formats.pe_headers`, `function_providers`, `matcher.parsers`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.locking`, `metadata.source_provenance`, `metadata.storage`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library (non-command) modules never import CLI command modules.
- The `rebrew source` CLI mounts per submodule from `rebrew.app.builtins` (`DOMAIN_COMPONENTS["source"]`); `source/__init__.py` holds no Typer app.
