# Cross-Tool Name Normalization

Each reverse engineering tool auto-names discovered functions. Rebrew joins
discoveries by **virtual address (VA)** and keeps tool-specific names for
cross-referencing. Name conversion depends on the ingestion or source-generation path.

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
> Keep observed names such as `CreateGameObject` and `_inflate` in their tool
> provenance fields. The placeholder rule below classifies spellings.

---

## Name conversion

`rebrew.naming.sanitize_name()` makes safe C filenames and identifiers. It
rewrites Ghidra's `FUN_` prefix to `func_` and lowercases that suffix; other
prefixes keep their spelling, with punctuation replaced by underscores:

| Input | `sanitize_name()` result |
|-------|--------------------------|
| `FUN_10001000` | `func_10001000` |
| `FUN_1000AB20` | `func_1000ab20` |
| `sub_10001000` | `sub_10001000` |
| `fcn.10001000` | `fcn_10001000` |

The sanitizer also strips surrounding and repeated underscores, guards leading
digits, and caps the result at 64 characters. It can change user-assigned names
to make a C identifier, but never rewrites the tool's provenance column.

`rebrew.catalog.loaders.parse_rizin_afl()` handles discovery separately,
converting `->`, `loc`, and `sub.*` labels to `fcn.<va>` with at least eight
lowercase hex digits; other names, existing `fcn.` names included, pass through.
Neither path normalizes every tool's auto-name to one shared string.

---

## Cross-Reference Model

Tool-specific names are **parallel metadata columns** keyed by VA:

```
VA (integer)  ←  canonical join key
  ├── name          "func_10001000"  (display name from the selected source binding)
  ├── ghidra_name   ""               (kept in the coverage document; no Ghidra source fills it)
  ├── list_name     "fcn.10001000"   (name from the function inventory)
  └── detected_by   ["list"]         (sources that list the VA: "list", "exports")
```

VA keys support:

- **Lookup in any direction**: from `FUN_10001000` in a Ghidra script, find the function-list name via the shared VA.
- **Display name**: the coverage grid uses the selected source binding's name; `ghidra_name` and `list_name` stay separate provenance fields.
- **Size**: the inventory is the only size source. In the function registry,
  `size_by_tool` holds it under `list`, `canonical_size` equals that size (or
  0), and `size_reason` is `list` (`none` when the row has no size). The
  portable coverage document stores the same byte count as `functions[].size`
  (not `canonical_size`); see [metadata ownership](METADATA.md#who-owns-which-fact).

### Where This Lives

| Layer | File | Key fields |
|-------|------|------------|
| Function registry | `catalog/registry.py` (`build_function_registry`) | In-memory `list_name`, `detected_by`, `size_by_tool`, `canonical_size`, `size_reason` (`ghidra_name` stays empty: the registry reads no Ghidra source). |
| Coverage document | `coverage-<target>.toml` (portable export, one file per target) → `functions` array | Read `list_name`, `detected_by`, `size_by_tool`, and `size` here (`ghidra_name` is kept, empty). |
| Dashboard API | `GET /api/functions?target=` (`rebrew coverage serve`) | The response omits `ghidra_name` and `list_name`. See the [dashboard API contract](dashboard-api.yaml). |

---

## Detecting Auto-Generated vs User-Assigned Names

A name is **not meaningful** (auto-generated / placeholder) when
`rebrew.workspace.names.is_placeholder_name` accepts it. That one rule backs
`is_meaningful` in `binsync/importer.py` (shared by `binsync/diff.py` and
`binsync/overlay.py`), lint W023, the default-names recommendation and the
dependency graph's focus lookup, and the `placeholder_name` the
`rebrew.vocabulary` op publishes. `PLACEHOLDER_NAME_PATTERN` in that module
lists the accepted forms: the empty name, bare `fcn`/`fn`/`fun`, Ghidra's
`FUN_`, `DAT_`, `thunk_` and `switchdata` labels, `FUN_`/`func_`/`sub_`/`fcn_`
hex labels with their calling-convention decorations, rebrew's `fcn.<hex>`
catalog labels and synthetic `g_<4 to 8 hex>` globals, and the dependency
graph's `fn_0x<hex>` nodes.

Other names are meaningful. A chosen name can match the pattern, and a
tool-generated name can fall outside it.

`rebrew.naming.normalize_name()` is separate from ingestion and C-name
sanitization: it strips import/calling-convention decorations and folds Unicode
case for cross-source symbol matching (see `library/crt_match.py`).

### Implications

- **`rebrew sync pull`** (and `rebrew binsync` import/diff/overlay, via
  `rebrew.binsync.importer.is_meaningful`, which is `not
  is_placeholder_name`): skips incoming placeholder names such as
  `func_10001000`.

---

## Adding a New Tool

To support a new RE tool (for example IDA, Binary Ninja, angr):

### 1. Ingestion

Add a parser for the tool's function list in `catalog/loaders.py` or a new
module. Discovery inventory consumes `va`, `size`, and `name`; the Ghidra
function structure uses `tool_name`, falling back to `name`. To keep a separate
provenance name for the new tool, carry it beside the existing record fields:

```python
{"va": int, "size": int, "name": str, "<tool>_name": str}
```

### 2. Function Registry

`build_function_registry()` in `catalog/registry.py` reads one inventory. A new
tool is a second source only as a separate input (not the same
`function_structure.json` again): pass its rows in and add a pass that sets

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
`tests/test_workspace_names.py`, keeping the calling-convention decorations it
already recognizes. If source generation needs a prefix rewrite, extend
`sanitize_name()` in `rebrew/naming.py` and its tests, keeping the shared
C-identifier guards.

### 4. Coverage document

Add a `<tool>_name` field to each row of the `functions` array
(`coverage/toml.py`'s `_FUNCTION_COLUMNS`, fed by the grid builder in
`catalog/grid.py`).
