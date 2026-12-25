# DATA annotations (`rebrew-data.toml`)

DATA metadata lives in **`rebrew-data.toml`** at `cfg.metadata_dir`: the directory of the outermost function store between the source tree and the project root, or the project root when no store exists and sources are inside the project. Pass `cfg.metadata_dir` to the loader; it reads `rebrew-data.toml` and direct `rebrew-data.d/*.toml` fragments there without walking up.
New writers emit a declaration with an ADDRESS anchor and record the row. All identity and state belong in format-2 `rebrew-data.toml`. Register existing address-bound declarations with `rebrew source register --dry-run`, then apply. Anchorless metadata-only rows stay valid. Older inline blocks and schemas are rejected. Extern declarations never establish storage ownership.

| Field | Purpose |
|-------|---------|
| `file` | Source path relative to the metadata root. `rebrew source register` records it |
| `kind` | `GLOBAL`, `DATA`, `VTABLE`, or `STRING`. A row without it is read as `DATA` |
| `name` | Preferred variable label; overrides C stem; imported from BinSync state |
| `type` | Declared type `data header` uses when the source has none; set with `rebrew data set --type 0xVA=TYPE` |
| `storage_kind` | Storage relationship: `object`, `alias`, `literal`, `span`, or `import` (canonical closed set; other values rejected) |
| `backing` | Identifies the allocation behind a view |
| `link_symbol` | Verified native symbol for the link |
| `size` | Size in bytes |
| `section` | PE section (`.data`, `.rdata`, `.bss`) |
| `note` | Local analysis description; native BinSync globals do not carry notes |
| `status` | Data verdict written by `rebrew verify --data`: `EXACT` (bytes and placement agree), `VERIFIED` (bytes agree, placement unproven), `DISPLACED` (linked provider is away from its reference VA), `DRIFT` (bytes differ or are missing), `UNCHECKED` (not compared, or not in the link map of an image with displaced data). `rebrew status` counts every verdict; `rebrew todo --category data-drift` lists `DRIFT` and `DISPLACED` |

See [global ownership](global-ownership.md) for storage relationships and evidence.

`rebrew data set` applies multiple fields atomically: preview with `--dry-run --json`, then apply the same request with `--expected-digest HASH` from `input_digest`. Definition, identity and placement edits clear the verdict but keep verification evidence; notes and unchanged values preserve it.
`data list --all-targets` uses each target's own link map.
`rebrew data move 0xOLD 0xNEW` re-addresses a row with all fields, drops its verdict, keeps its `verification` record, and refuses an occupied address. Registration preserves existing fields and verdicts. `origins` (external source facts) and `verification` (comparison evidence) are nested tables, separate from ordinary edit stamps. Writers store `size` as a non-negative integer and descriptive fields as strings; lint W031 validates the same way. Duplicate spellings of one `(module, VA)` count once; W031 reports them and granular writers refuse ambiguous updates.

Verification needs a known complete extent. Without `size`, only supported x86_32 types and complete constant arrays are inferred; unresolved types or bounds and other architectures need explicit `size`. A matching prefix of an unknown-sized symbol cannot earn `VERIFIED`.

> [!CAUTION]
> **Never manually edit `rebrew-data.toml`.** Use Rebrew writers: `rebrew data set`, `rebrew data annotate`, `rebrew source register`, `rebrew sync pull --state-dir <dir>`, or `rebrew data fix-bss` (writes the gap rows it generates). `rebrew data list` does not write.
> Entries are keyed `"MODULE.0xVA"` (qualified, same scheme as `rebrew-functions.toml`).
