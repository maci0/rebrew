# AGENTS.md: buildsys/

Build-system integration, CMake toolchain/file generation, linker order/sweep/postlink pipelines, layout manifests, stub generation, and splat imports.

## Modules

| Module | Role |
|--------|------|
| `artifact_checks.py` | `rebrew build compare-objects`, `link-providers`, and `wine-load` artifact checks |
| `cmake_tc.py` | `rebrew build cmake-toolchain` generator |
| `cmake_cache.py` / `cmake_flags.py` / `cmake_sources.py` | CMake cache, per-file flag, and source-list sync |
| `check.py` | CMake File API (`codemodel-v2`), `compile_commands.json`, Ninja, and Makefile build check |
| `delphi.py` | 16-bit Delphi build integration |
| `objdiff.py` | `objdiff.json` project generator |
| `link_anchors.py` / `link_order.py` / `link_sweep.py` / `linked_exact.py` | Linker order, option sweep, and linked-exact verification |
| `layout_map.py` / `layout_meta.py` / `gen_layout.py` | PE layout metadata, text maps, and layout generator |
| `gen_stubs.py` / `gen_link_stubs.py` | Extern/link stub generators |
| `postlink.py` | Post-link binary patching and verification |
| `residue.py` | Input and postlink measurements, fixer effects, and stage-aware baselines |
| `splat_config.py` | Splat YAML config import |

Externals (the only allowed imports from other Rebrew packages): `binary.gate`, `c_syntax.parser`, `c_syntax.types`, `catalog.loaders`, `catalog.registry`, `cli`, `compiler.cache`, `compiler.compile`, `compiler.delphi16`, `compiler.overrides`, `compiler.temp_dirs`, `compiler.toolchain`, `compiler.unshare`, `compiler`, `config`, `cu_map`, `data.ownership`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.coff`, `formats.pe_headers`, `formats.pe_image`, `library.identify`, `limits`, `lint_cflags`, `metadata.anchors`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.locking`, `metadata.storage`, `naming`, `skeleton`, `source.c_rename`, `source.discovery`, `source.selection`, `symbol_addrs`, `toolchain_detect`, `utils`, `verify.cache`, `verify.hash`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Protect configured `raw_link` destinations. Compare complete files for whole-file equality. Record the measurement stage in residue baselines.
- Build generators and link-order/postlink helpers stay cycle-free and respect `PACKAGE_EXTERNALS`.
