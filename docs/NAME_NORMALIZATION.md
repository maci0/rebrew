# Cross-Tool Name Normalization

Each reverse engineering tool generates default names for discovered functions.
Rebrew joins discoveries by **virtual address (VA)** and retains tool-specific names
for cross-referencing. Name conversion depends on the ingestion or source-generation path.

---

## Tool Naming Conventions

| Tool | Auto-name prefix | Hex casing | Separator | Example |
|------|-----------------|------------|-----------|---------|
| Ghidra | `FUN_` | UPPER | `_` | `FUN_10001000` |
| IDA Pro | `sub_` | lower | `_` | `sub_10001000` |
| Binary Ninja | `sub_` | lower | `_` | `sub_10001000` |
| radare2 / rizin | `fcn.` | lower | `.` | `fcn.10001000` |
| r2 symbols | `sym.` | lower | `.` | `sym.imp.CreateFileA` |
| FLIRT (r2) | `flirt.` | lower | `.` | `flirt.memcpy` |

> [!IMPORTANT]
> Preserve observed names such as `CreateGameObject` and `_inflate` in their
> tool provenance fields. The placeholder rule below classifies spellings.

---

## Name conversion

`rebrew.naming.sanitize_name()` creates safe C filenames and identifiers. It
rewrites Ghidra's `FUN_` prefix to `func_` and lowercases that suffix. Other
prefixes retain their spelling, with punctuation replaced by underscores:

| Input | `sanitize_name()` result |
|-------|--------------------------|
| `FUN_10001000` | `func_10001000` |
| `FUN_1000AB20` | `func_1000ab20` |
| `sub_10001000` | `sub_10001000` |
| `fcn.10001000` | `fcn_10001000` |

The sanitizer also removes surrounding and repeated underscores, guards leading
digits, and caps the result at 64 characters. It can change user-assigned names
when making a C identifier; it does not rewrite the tool's provenance column.

`rebrew.catalog.loaders.parse_rizin_afl()` handles discovery separately. It
converts `->`, `loc`, and `sub.*` labels to `fcn.<va>` with at least eight
lowercase hex digits. Other names, including existing `fcn.` names, pass through.
Neither path normalizes every tool's auto-name to one shared string.

---

## Cross-Reference Model

Rebrew stores tool-specific names as **parallel metadata columns**, keyed by VA:

```
VA (integer)  ←  canonical join key
  ├── name          "func_10001000"  (display name from the selected source binding)
  ├── ghidra_name   ""               (kept in the coverage document; no Ghidra source fills it)
  ├── list_name     "fcn.10001000"   (name from the function inventory)
  └── detected_by   ["list"]         (sources that list the VA: "list", "exports")
```

This design allows:

- **Lookup in any direction**: given `FUN_10001000` from a Ghidra script, find the matching function-list name via the shared VA.
- **Display name**: the coverage grid uses the selected source binding's name. `ghidra_name` and `list_name` remain separate provenance fields.
- **Size**: the inventory is the only size source. `size_by_tool` holds its size under `list`, `canonical_size` is that size, and `size_reason` is `list` (or `none` when the row has no size).

### Where This Lives

| Layer | File | Key fields |
|-------|------|------------|
| Coverage document | `coverage-<target>.toml` (portable export, one file per target) → `functions` array | Read `list_name`, `detected_by`, and `size_by_tool` here (`ghidra_name` is kept, empty). |
| Dashboard API | `GET /api/functions?target=` (`rebrew coverage serve`) | The response omits `ghidra_name` and `list_name`. See the [dashboard API contract](dashboard-api.yaml). |

---

## Detecting Auto-Generated vs User-Assigned Names

A name is **not meaningful** (auto-generated / placeholder) when
`rebrew.workspace.names.is_placeholder_name` accepts it: the one rule behind
`is_meaningful` in `binsync/importer.py` (shared by `binsync/diff.py` and
`binsync/overlay.py`), lint W023, the default-names recommendation and the
dependency graph's focus lookup, and the `placeholder_name` the
`rebrew.vocabulary` op publishes. `PLACEHOLDER_NAME_PATTERN` in that module
lists the accepted forms: the empty name, bare `fcn`/`fn`/`fun`, Ghidra's
`FUN_`, `DAT_`, `thunk_` and `switchdata` labels, `FUN_`/`func_`/`sub_`/`fcn_`
hex labels with their calling-convention decorations, rebrew's `fcn.<hex>`
catalog labels and synthetic `g_<4 to 8 hex>` globals, and the dependency
graph's `fn_0x<hex>` nodes.

Names outside the pattern are treated as meaningful. A chosen name can match
the pattern, and a tool-generated name can fall outside it.

`rebrew.naming.normalize_name()` is separate from both ingestion and C-name
sanitization: it strips import/calling-convention decorations and folds Unicode
case for cross-source symbol matching (see `library/crt_match.py`).

### Implications

- **`rebrew sync pull`** (and `rebrew binsync` import/diff/overlay, via
  `rebrew.binsync.importer.is_meaningful`, which is `not
  is_placeholder_name`): skips placeholder names such as `func_10001000`
  when applying incoming name changes.

---

## Adding a New Tool

To add support for a new RE tool (e.g. IDA, Binary Ninja, angr):

### 1. Ingestion

Add a parser for the tool's function list in `catalog/loaders.py` or a new
module. Discovery inventory consumes `va`, `size`, and `name`. The Ghidra
function structure uses `tool_name` and falls back to `name`. To retain a
separate provenance name for the new tool, carry it alongside the existing
record fields:

```python
{"va": int, "size": int, "name": str, "<tool>_name": str}
```

### 2. Function Registry

`build_function_registry()` in `catalog/registry.py` reads one inventory. A new
tool is a second source only if it is a separate input (not the same
`function_structure.json` again): pass its rows in, add a pass that sets

```python
registry[va]["<tool>_name"] = entry["<tool>_name"]
registry[va]["detected_by"].append("<tool>")
registry[va]["size_by_tool"]["<tool>"] = entry["size"]
```

and decide in the same change how `canonical_size` and `size_reason` choose
between the two sizes.

### 3. Name Normalization

Extend `PLACEHOLDER_NAME_PATTERN` in `rebrew/workspace/names.py` for the new
tool's auto-labels, in syntax Python `re` and RE2 read alike, with cases in
`tests/test_workspace_names.py`. Preserve the calling-convention decorations it
already recognizes.
If source generation needs a prefix rewrite, extend `sanitize_name()` in
`rebrew/naming.py` and its tests while retaining the shared C-identifier guards.

### 4. Coverage document

Add a `<tool>_name` field to each row of the `functions` array
(`coverage/toml.py`'s `_FUNCTION_COLUMNS`, fed by the grid builder in
`catalog/grid.py`).
