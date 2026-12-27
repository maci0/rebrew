# AGENTS.md: buildsys/

Build-system integration, CMake toolchain/file generation, linker order/sweep/postlink pipelines, layout manifests, stub generation, and splat imports.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binary.gate`, `c_syntax.parser`, `c_syntax.types`, `catalog.loaders`, `catalog.registry`, `cli`, `compiler`, `compiler.cache`, `compiler.compile`, `compiler.delphi16`, `compiler.overrides`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.unshare`, `config`, `cu_map`, `data.ownership`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.coff`, `formats.pe_headers`, `formats.pe_image`, `library.identify`, `limits`, `lint.cflags`, `metadata.anchors`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.locking`, `metadata.storage`, `naming`, `present`, `skeleton`, `source.c_rename`, `source.discovery`, `source.selection`, `symbol_addrs`, `toolchain_detect`, `utils`, `verify.cache`, `verify.hash`, `workspace`. Enforced in `tools/check_layering.py`.

## Contracts

- Protect configured `raw_link` destinations; check whole-file equality on complete files; record the measurement stage in residue baselines.
- Build generators and link-order/postlink helpers stay cycle-free within `PACKAGE_EXTERNALS`.
