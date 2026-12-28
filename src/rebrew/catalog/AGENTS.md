# AGENTS.md: catalog/

Merges function sources (discovery inventory, Ghidra JSON, binary exports) into a unified registry and builds the cell-level view shared by live dashboards and explicit portable exports.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binary.sections`, `cli`, `config`, `formats.binary_loader`, `formats.binary_model`, `formats.import_table`, `function_providers`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `present`, `source.discovery`, `status`, `status_style`, `utils`, `verify.hash`, `workspace`. Enforced in `tools/check_layering.py`.

## Data flow

Reversed `.c` + `library_*.h` → `scan_reversed_dir` → annotations; discovery/Ghidra JSON → `load_function_structure`; binary → `load_binary`. Then `build_function_registry` (inventory rows and exports by VA; inventory size canonical) → `build_coverage_data` → the dict shared by live project views and `rebrew coverage export --output <directory>`.

## Invariants

- **One inventory.** `build_function_registry` reads only the rows `cached_function_list` returns: `detected_by` is `["list"]` for an inventory row (plus `"exports"` when also exported; an export-only VA gets `["exports"]` from a default entry), `size_by_tool` holds only `list`, and `canonical_size` is that size (0 for an export-only VA or one in `r2_bogus_vas`). Rereading the same file is not a second source.
- **Target byte order**: jump-table probes read pointer slots through `config.arch_byte_order(arch, endian)` (`endian` = `BinaryInfo.endian`). The image header beats the arch default (little-endian MIPS is little-endian); empty `endian` falls back to `config.arch_is_big_endian`. Pass the loaded image's `arch`/`endian` down; defaulting to `x86_32` also picks the wrong pointer width.
- **Gap absorption.** A predecessor absorbs switch data (Ghidra
  `data` label or jump-table probe), out-of-line code, or a tail of at most
  64 bytes starting with a non-padding byte. It trims trailing padding and
  never crosses a function start or import stub (`find_import_stubs`); a
  stub paints as a 6-byte `thunk` gap. Repeats until stable. Only the cell
  grows: `functions[].size` stays the compared bytes (`function_size`).
- **Cell sizes**: `.text` 64B (64 cols/row); `.data`/`.rdata` 16B; `.bss` 4096B.

## Gotchas

- **Single-VA registry lookup**: `lookup_registry_entry` applies the same IAT / `case.` / `r2_bogus_vas` filters as `build_function_registry` to one indexed inventory row. Do not rebuild the full registry for a solitary `.get(va)` (skeleton single-VA path).
- **Lazy binary parse**: `build_coverage_data` parses once (`_bin_info`) per run; other tools call `load_binary()` themselves.
- **Multi-function files**: read every function row whose metadata `file` names the `.c` file. Optional `ADDRESS: MODULE 0xVA` comments bind the next declaration through the AST; classification and state stay in the format-3 function store. No legacy block reader.
- **Library headers**: `library_bindings_for_file` reads LIBRARY identities from `rebrew-functions.toml`; headers carry no inventory state. Module is the row's, not the filename's; add no filter there. `scan_reversed_dir` keeps a row only when its module is empty or this target's (`preset_module_key(target_module(cfg))`): a shared header has no path affinity, and other targets' rows must not enter this registry. Compiled library providers use their managed source-file and symbol identities.
- **Ghidra labels**: only `thunk_*` → "thunk"; else "data". `GhidraDataLabel.from_dict` coerces a non-string `label`/`state` to its default: export JSON is untrusted and `_classify_ghidra_label` calls `.lower()` on the label.
- **Inventory cache**: `loaders.py` keeps a bounded, path-keyed process cache invalidated by stat fingerprint (mtime/size/inode). The decoded-JSON cache is bounded by retained characters, not entries (one inventory is multi-MB); entry caches keep an entry cap. Keep the lock around lookup, eviction, and replacement.
- **Coverage views have their own scope.** Grid cells and coverage documents are
  derived presentation data; never substitute cell/symbol counts for `status` byte
  buckets (status/todo use the shared accounting frame). Nested
  origins and verification tables stay canonical metadata, not coverage rows.
