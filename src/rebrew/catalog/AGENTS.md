# AGENTS.md: catalog/

Merges function sources (discovery inventory, Ghidra JSON, binary exports) into a unified registry and builds the cell-level view shared by live dashboards and explicit portable exports.

## Modules

| Module | Role |
|--------|------|
| `models.py` | `FunctionEntry`, `GhidraDataLabel` |
| `loaders.py` | Ghidra/discovery I/O, `scan_reversed_dir` (its per-source reads are `scan_source_bindings`, which a caller needing both passes back as `source_bindings=`), `parse_rizin_afl` |
| `registry.py` | `build_function_registry` (inventory + exports, inventory sizes), `count_inventory`, `is_jump_table` |
| `grid.py` | `build_coverage_data` (coverage grid) |
| `pipeline.py` | `build_catalog_data` (scan/registry/grid dict; may write derived caches, no metadata changes or exports) |
| `inventory.py` | `repair_inventory_extents` (guarded native inventory extent repairs) |
| `cli.py` | `run_catalog` + Typer entry |

Externals (the only allowed imports from other Rebrew packages): `binary.sections`, `cli`, `config`, `formats.binary_loader`, `formats.binary_model`, `formats.import_table`, `function_providers`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `present`, `source.discovery`, `status`, `utils`, `verify.hash`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Data flow

Reversed `.c` + `library_*.h` → `scan_reversed_dir` → annotations; discovery/Ghidra JSON → `load_function_structure`; binary → `load_binary`. Then `build_function_registry` (inventory rows and exports by VA, the inventory size as canonical) → `build_coverage_data` → the dict shared by live project views and `rebrew coverage export --output <directory>`.

## Invariants

- **One inventory.** `build_function_registry` reads the rows `cached_function_list` returns and nothing else: `detected_by` is `["list"]` (plus `"exports"`), `size_by_tool` holds only `list`, and `canonical_size` is that size (0 for an export-only VA or one in `r2_bogus_vas`). A second read of the same file is not a second source.
- **Target byte order**: jump-table probes read pointer slots through `config.arch_byte_order(arch, endian)`, where `endian` is `BinaryInfo.endian`. The image header wins over the arch default (a little-endian MIPS build is little-endian); an empty `endian` falls back to `config.arch_is_big_endian`. Pass the loaded image's `arch`/`endian` down rather than defaulting to `x86_32`, which also picks the wrong pointer width.
- **Gap absorption.** A predecessor absorbs switch data identified by a Ghidra
  `data` label or jump-table probe, out-of-line code, or a tail of at most
  64 bytes that starts with a non-padding byte. It trims trailing padding and
  never crosses a function start or an import stub (`find_import_stubs`). A
  stub paints as a 6-byte `thunk` gap. Absorption repeats until stable.
- **Cell sizes**: `.text` 64B (64 cols/row); `.data`/`.rdata` 16B; `.bss` 4096B.

## Gotchas

- **Lazy binary parse**: `build_coverage_data` parses once (`_bin_info`) per run; other tools call `load_binary()` themselves.
- **Multi-function files**: read every function row whose dedicated metadata `file` names the `.c` file. Optional `ADDRESS: MODULE 0xVA` comments bind the next declaration through the AST; classification and state remain in the format-3 function store. There is no legacy block reader.
- **Library headers**: `library_bindings_for_file` reads LIBRARY identities from `rebrew-functions.toml`; headers carry no inventory state. The module is the row's module, not the filename. Do not add a filter there. `scan_reversed_dir` then keeps a row only when its module is empty or this target's module (`preset_module_key(target_module(cfg))`): a shared header has no path affinity, and another target's rows must not enter this registry. Compiled library providers use their managed source-file and symbol identities.
- **Ghidra labels**: only `thunk_*` → "thunk"; everything else → "data". `GhidraDataLabel.from_dict` coerces a non-string `label`/`state` to its default, since export JSON is untrusted and `_classify_ghidra_label` calls `.lower()` on the label.
- **Inventory cache**: `loaders.py` has a bounded, path-keyed process cache invalidated by stat fingerprint (mtime/size/inode). The decoded-JSON cache is bounded by retained characters, not entry count (one inventory is multi-MB); the entry caches keep an entry cap. Preserve its lock around lookup, eviction, and replacement.
- **Coverage views have their own scope.** Grid cells and coverage documents are
  derived presentation data. Do not substitute cell/symbol counts for the byte
  buckets in `status`; use the shared accounting frame for status/todo. Nested
  origins and verification tables remain canonical metadata, not coverage rows.
