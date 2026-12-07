# AGENTS.md: source/

C source discovery, selection, layout views, contracts, bindings, address anchors, merging, splitting, rehoming, renaming, and string inlining.

## Modules

| Module | Role |
|--------|------|
| `discovery.py` | `iter_sources`, `iter_library_headers`, `source_glob`, `scan_files` |
| `selection.py` / `paths.py` / `units.py` | Target source selection, path helpers, and native unit inventory |
| `layout.py` / `contracts.py` / `guard_context.py` | Parser-backed source spans and source contract audits |
| `anchors.py` / `binding.py` / `register.py` / `cflags.py` / `consolidate.py` | Source anchor, binding, registration, and consolidation workflows |
| `organization.py` / `organize.py` / `order.py` | Source organization review and native order planning |
| `merge.py` / `merge_sweep.py` / `guarded_merge.py` / `split.py` / `rehome.py` | TU merge, split, and rehome operations |
| `rename.py` / `rename_batch.py` / `rename_ops.py` / `c_rename.py` / `refactor.py` | Coordinated symbol renaming across C sources and metadata |
| `inline_strings.py` | Inline literal globals from reference binaries |
| `dead_casts.py` | Preview and verify redundant cast removal and expression simplification |
| `check_symbol_rewrites.py` | Compile-backed evidence for symbol rewrites |
| `readability_cli.py` | `rebrew source check-readability` presentation over `c_syntax.readability` |
| `review_fixes.py` / `rewrite_gate.py` | Preview external refactoring proposals and verify guarded source edits |

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.gate`, `blocker`, `buildsys.link_order`, `c_syntax.operand_rewrite`, `c_syntax.parser`, `c_syntax.readability`, `c_syntax.type_metadata`, `c_syntax.types`, `catalog.loaders`, `catalog`, `cli`, `compare.coff_reloc`, `compiler.cache`, `compiler.compile`, `compiler.image_headers`, `compiler.overrides`, `compiler.toolchain`, `config`, `cu_map`, `data.layout`, `errors`, `formats.binary_loader`, `formats.binary_model`, `formats.coff`, `formats.pe_headers`, `function_providers`, `matcher.parsers`, `metadata.anchors`, `metadata.binding_history`, `metadata.bindings`, `metadata.coordinated`, `metadata.data`, `metadata.functions`, `metadata.locking`, `metadata.source_provenance`, `metadata.storage`, `utils`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- Library (non-command) modules never import CLI command modules.
- The `rebrew source` CLI mounts per submodule from `rebrew.app.builtins` (`DOMAIN_COMPONENTS["source"]`); `source/__init__.py` holds no Typer app.
