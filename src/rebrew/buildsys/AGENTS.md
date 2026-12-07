# AGENTS.md: buildsys/

Build-system integration, CMake toolchain/file generation, linker order/sweep/postlink pipelines, layout manifests, stub generation, and splat imports.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `binary.gate`, `c_syntax.parser`, `c_syntax.types`, `catalog.loaders`, `catalog.registry`, `cli`, `compiler.cache`, `compiler.compile`, `compiler.delphi16`, `compiler.overrides`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.unshare`, `compiler`, `config`, `cu_map`, `data.ownership`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.coff`, `formats.pe_headers`, `formats.pe_image`, `library.identify`, `limits`, `lint.cflags`, `metadata.anchors`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.locking`, `metadata.storage`, `naming`, `skeleton`, `source.c_rename`, `source.discovery`, `source.selection`, `symbol_addrs`, `toolchain_detect`, `utils`, `verify.cache`, `verify.hash`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Protect configured `raw_link` destinations. Compare complete files for whole-file equality. Record the measurement stage in residue baselines.
- Build generators and link-order/postlink helpers stay cycle-free and respect `PACKAGE_EXTERNALS`.
