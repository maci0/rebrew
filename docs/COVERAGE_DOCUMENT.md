# Rebrew coverage views and portable snapshots

Both local dashboards use immutable project views from
`rebrew.coverage.project.load_project_coverage`. It reads canonical
function/data metadata, source bindings, binary sections, discovery inventory,
and link evidence. It needs no generated coverage files or project `db_dir` setting.

```mermaid
flowchart LR
    M["Canonical metadata and source bindings"] --> C["Shared catalog and coverage model"]
    I["Inventory, binary sections and link evidence"] --> C
    C --> L["Live dashboards"]
    C --> E["Explicit portable export"]
    E --> O["Offline dashboards"]
```

The cache keys views by project and target. Input changes invalidate affected
targets, and failures appear as diagnostics alongside healthy targets. Reads
may fill derived `.rebrew/` caches (including parsed metadata and data-scan
roles) without compiling, editing canonical metadata, or writing exports.
Status/todo use separate byte denominators. Grid cells are presentation data.

| Operation | Command | Result |
| --- | --- | --- |
| View live project | `rebrew coverage serve` | Reads project inputs directly |
| Export for offline use | `rebrew coverage export --output snapshots/` | `snapshots/coverage-<target>.toml` |
| View offline exports | `rebrew coverage serve --snapshots snapshots/` | Read-only exported state |
| View offline | Run `rebrew coverage serve --snapshots DIRECTORY` | Read-only exported state |
| Preserve older history | `rebrew coverage import-history --snapshots db/ --dry-run` | Preview a legacy export directory. Substitute its path and repeat without `--dry-run` to apply. |

Comparison writers store status transitions with the verdict in the configured
function metadata backend. History survives dashboard restarts, source retirement
and export removal. Importing existing snapshot history never changes a current
STATUS, binding, edit stamp or verification record. An import can succeed with
unreadable snapshots skipped. Check stderr warnings and the imported targets
before retiring exports. Keep skipped snapshots for repair, and retain any
configured inventory JSON in the same directory.

## 1. Portable `coverage-<target>.toml`

An export contains sections/cells, functions, globals, comparison measurements
and canonical status history. It excludes nested origins/verification tables;
those remain in the metadata stores. Exporting never changes the metadata.
The explicit directory can be copied and served without a project checkout.

### Document shape

Change project inputs through their owning tools and export again.

```toml
version = 1
target = "server.dll"
functions = [
  {va = 268439552, name = "adler32", vaStart = "0x10001000", size = 304, fileOffset = 4096, status = "EXACT", module = "GAME", cflags = ["-O2"], symbol = "adler32", markerType = "FUNCTION", ghidra_name = "", list_name = "", is_thunk = 0, is_export = 1, sha256 = "abc", files = ["zlib.c"], detected_by = ["flirt"], size_by_tool = {gcc = 300}, textOffset = 32, blocker = "", blockerDelta = "", size_reason = "", similarity = 1.0, updated_by = "tester", updated_at = "2026-01-01T00:00:00+00:00"},
]
globals = [
  {va = 268632064, name = "g_counter", decl = "int g_counter;", files = ["globals.c"], module = "GAME", size = 4, status = "VERIFIED"},
]
verify_results = [
  {va = 268439552, verified_at = "2026-02-01T00:00:00+00:00", byte_delta = 0, diff_lines = "", similarity = 1.0, reg_delta = 0, effective_match = 0},
]
history = [
  {va = 268439552, old_status = "STUB", new_status = "EXACT", changed_at = "2026-02-01T00:00:00+00:00", updated_by = "tester"},
]

[metadata]
paths = {originalDll = "/original/Server/server.dll", sourceRoot = "/src/server.dll"}

[sections.".text"]
va = 268439552
size = 4096
fileOffset = 4096
unitBytes = 64
columns = 64
cells = [
  {section = ".text", start = 0, end = 64, span = 1, state = "exact", functions = ["adler32"], label = "", parent_function = ""},
]
```

Top-level keys:

| Key | Type | Meaning |
|-----|------|---------|
| `version` | integer | Document-format version (current: `1`). |
| `target` | string | The target's name, matching the `<target>` in the filename. |
| `functions` | array of inline tables | One row per function, sorted by `va`. |
| `globals` | array of inline tables | One row per global, sorted by `va`. |
| `verify_results` | array of inline tables | One row per stored verification verdict. |
| `history` | array of inline tables | One row per recorded status change, oldest first. |
| `[metadata]` | table | Facts the catalog supplied; currently only `paths`. |
| `[sections."<name>"]` | one table per section | The section's scalars and its `cells` array. |

`[metadata]` carries `paths`, the catalog's originalDll / sourceRoot mapping.  A
number the reader could compute stays out of it: a stored aggregate is a second
place for two writers to disagree (see *Derived at Load*).

### The two rules the format depends on

**TOML has no null.**  A `None` is written as `""`, so a reader cannot tell an
absent value from an empty one.  Every nullable column is an optional field: a
cell's `label` / `parent_function`, a section's `va` / `size` / `fileOffset`, a
function's `size` / `fileOffset` / `textOffset` / `blockerDelta` / `similarity`,
and every measurement in a `verify_results` row.  Consumers already treat missing
and empty alike, and where the difference decides an answer the reader keeps it:
a section's `va` and `fileOffset` and a function's optional numbers come back as
`None`. A `.bss` section has no file offset. A section's `size` defaults to
`0`.

**A bare key belongs to the table above it.** The writer puts `functions`,
`globals`, `verify_results` and `history` before the first table header, including
`[metadata]`, so the reader finds them at the document's top level.

### Row Shapes

#### `functions`

| Key | Type | Meaning |
|-----|------|---------|
| `va` | integer | Virtual address, from the catalog key, falling back to `vaStart`. |
| `name` | string | Function name. |
| `vaStart` | string | Hex spelling of the VA (`0x10001000`). |
| `size` | integer or `""` | Bytes of the function: its stored `SIZE`, or the inventory's extent ([SIZE precedence](METADATA.md)). The cells of a function can cover more, such as its switch tables. |
| `fileOffset` | integer or `""` | Offset in the original binary. |
| `status` | string | Canonical STATUS (`EXACT`, `RELOC`, `PROVEN`, `STUB`, …); `UNKNOWN` when unset or outside the vocabulary. |
| `module` | string | Origin module (`GAME`, `ZLIB`, …), `""` when unset. |
| `cflags` | string or array | The catalog's compilation flags, stored as spelled. |
| `symbol` | string | Raw mangled or internal symbol name. |
| `markerType` | string | `FUNCTION` / `LIBRARY` / `STUB` for code rows; `GLOBAL` / `DATA` / `VTABLE` / `STRING` for data rows.  An unknown marker is stored as `FUNCTION`. |
| `ghidra_name` | string | `""`: the registry reads no Ghidra source; the inventory name is `list_name`. |
| `list_name` | string | Name from the function inventory (`function_structure.json`). |
| `is_thunk` | `0` / `1` | IAT thunk (`jmp [IAT]` stub). |
| `is_export` | `0` / `1` | Exported from the binary. |
| `sha256` | string | SHA-256 of the function's original bytes. |
| `files` | array of strings | Associated source files. |
| `detected_by` | array of strings | Sources that list the row: `"list"` (the inventory) and `"exports"` (`dll_exports`). |
| `size_by_tool` | inline table | The inventory size (`{list = 302}`); empty for an export-only VA or one in `r2_bogus_vas`. |
| `textOffset` | integer or `""` | Offset within the containing section. |
| `blocker` | string | Blocker text, `""` when none. |
| `blockerDelta` | integer or `""` | Bytes from the target while blocked. |
| `size_reason` | string | `list` when the inventory has a size for the row, `none` otherwise. |
| `similarity` | float or `""` | Structural similarity in `[0, 1]`; `""` when never scored. |
| `updated_by` | string | Tool tag of the last ordinary metadata change. |
| `updated_at` | string | UTC stamp of the last ordinary metadata change. |

Rows sharing a VA collapse to the last one with a warning, and a row whose VA
parses from neither the catalog key nor `vaStart` is dropped the same way, so the
document never holds a function no reader can key.

#### `globals`

| Key | Type | Meaning |
|-----|------|---------|
| `va` | integer | Virtual address. |
| `name` | string | Variable name. |
| `decl` | string | C declaration (`int g_counter;`). |
| `files` | array of strings | Declaration sites, copied from the catalog `files` list. |
| `owners` | array of strings | Source definition, `library:object`, linker import, or backing owner. Empty means unknown. |
| `referenced_in` | array of strings | Syntactic users. |
| `declared_in` | array of strings | Declaration sites, including headers. |
| `storage_kind` | string | `object`, `alias`, `literal`, `span`, or `import`. |
| `backing` | string | Backing allocation for an alias. |
| `module` | string | Origin module. |
| `size` | integer | Bytes; display fallback `4` when the catalog gives no usable size. This is not a verification extent. |
| `status` | string | Data verdict: `EXACT`, `VERIFIED`, `DISPLACED`, `DRIFT`, `UNCHECKED`, or `""` when no verdict is stored. |

Global ownership fields are optional additions to version 1. Readers of older
documents leave owners empty and retain `files` as declaration sites; they never
guess ownership from those files. Regenerate with `rebrew coverage export --output snapshots/` to populate
the roles from the shared scanner.

#### `verify_results`

| Key | Type | Meaning |
|-----|------|---------|
| `va` | integer | Function VA. |
| `verified_at` | string | ISO 8601 stamp of the measurement. |
| `byte_delta` | integer or `""` | Differing bytes. |
| `diff_lines` | integer or `""` | Structural differing disassembly lines; register-encoding-only differences are not counted here (see `reg_delta`). |
| `similarity` | float or `""` | Code similarity in `[0, 1]`: the current canonical function receipt's score when one exists, else the verify cache's 0–100 `Sim %` divided by 100; `""` when unscored, including an unavailable optional scorer or scoring failure. |
| `reg_delta` | integer or `""` | Register-encoding-only differing instructions; `""` when the cache has no value. |
| `effective_match` | `0` / `1` or `""` | `1` when the whole byte delta is register allocation. |

The rows come from the selected verify cache (`.rebrew/verify_cache.toml`, or
`.rebrew/targets/<sha256-of-exact-target-name>/verify_cache.toml` once the
project keeps per-target verification state), imported by `rebrew coverage export --output snapshots/`;
`rebrew verify` writes no coverage document (only its `--output` JSON report).
Canonical function receipts also supply rows (similarity only) when there is no
cache. A stored receipt `similarity` takes precedence even when its inputs have
changed: a stale receipt clears the cached score, and with no cache it yields an
empty row set that replaces the previous rows. When neither the cache nor any
receipt says anything about the target, the document keeps its previous
rows. Export reads recorded measurements. An unchanged row keeps its earlier
`verified_at`. A new or changed cache row uses `measured_at` when supplied,
then the cache file's modification time, then the export time if the file
timestamp is unavailable.

#### `history`

| Key | Type | Meaning |
|-----|------|---------|
| `va` | integer | Function VA. |
| `old_status` | string | Status before the change. |
| `new_status` | string | Status after the change. |
| `changed_at` | string | ISO 8601 stamp of the change. |
| `updated_by` | string | Provenance tag of the write that caused it. |

The exporter reads durable transitions from function metadata. Comparison writers
record each accepted STATUS change in the same locked write as its verdict;
unchanged or refused updates add no event. Imports deduplicate existing events
and retain at most 10,000 transitions per native identity.

#### `[sections."<name>"]`

The section's name is the table key, not a field inside it, so a dotted name such
as `.text` is quoted.  Each table holds five scalars and one array:

| Key | Type | Meaning |
|-----|------|---------|
| `va` | integer or `""` | Section virtual address. |
| `size` | integer or `""` | Section byte size. |
| `fileOffset` | integer or `""` | Section data's offset in the file; `""` for an uninitialised section such as `.bss`. |
| `unitBytes` | integer | Bytes per grid unit; `64` when the catalog omits it or gives a non-positive value. |
| `columns` | integer | Grid columns; `64` on the same fallback. |
| `cells` | array of inline tables | The section's cells, ordered by `start`; `[]` for a section with none. |

`size` is the section header's claim.  The cells of a section with file bytes
cover only the bytes the binary holds for it, so they can end before `size`
when the header claims more.  A section with no file bytes (the `.data` tail
split off as `.bss`, a section whose raw size is `0`, or every section when no
binary loads) is zero-fill: its cells use 4096-byte units, and one larger than
2 GiB (`0x80000000`) fails the export.

One `cells` row:

| Key | Type | Meaning |
|-----|------|---------|
| `section` | string | The section's own name. |
| `start` | integer | Start offset relative to the section. |
| `end` | integer | End offset relative to the section, clamped to at least `start`. |
| `span` | integer | Width in grid units, at least 1. |
| `state` | string | Match state (see *Cell States*). |
| `functions` | array of strings | Function names or VAs mapped to this cell. |
| `label` | string | Display label (a Ghidra data label, for instance); `""` when none. |
| `parent_function` | string | Name of the cell's parent function; `""` when none. |

The enclosing table determines the section. If several cells share a `start`,
the reader keeps the last row and logs a warning.

#### Cell states

The storable vocabulary is derived, not hand-listed: `KNOWN_STATUSES` lowercased,
unioned with the gap/label states and the data-metadata verdicts
(`KNOWN_CELL_STATES` in `coverage/db.py`).  Adding a function `STATUS` thus
widens the set without a format change.  The table below is the full set;
`tests/test_build_db.py::TestCellStateVocabulary` fails if it and the code drift
apart.

| State | Description | Bucket | Mark in the report |
|-------|-------------|--------|-------------------|
| `none` | Uncovered / unmatched region | `none` | none (count only) |
| `exact` | Byte-identical match (a function, or a data symbol the link map places at its reference VA) | `exact` | EXACT `#0c7040` |
| `verified` | Data verdict `VERIFIED` (`rebrew verify --data`) | `exact` | none (count only) |
| `reloc` | Match after relocation normalization | `reloc` | RELOC `#00686e` |
| `near_matching` / `near_match` | Byte-similar, not byte-identical; semantics unproven | `near_match` | NEAR_MATCHING `#445b99` |
| `proven` | PROVEN status (semantic equivalence, bytes differ) | `proven` | PROVEN `#265937` |
| `size_mismatch` | SIZE_MISMATCH status | `size_mismatch` | SIZE_MISMATCH `#a32318` |
| `stub` | Stub implementation (placeholder) | `stub` | STUB `#5f6673` |
| `padding` | NOP/INT3 alignment padding | `padding` | none (count only) |
| `data` | Non-code data in .text (residual switch tables, etc.) | `data` | none (count only) |
| `thunk` | IAT thunk stub (not reversible) | `thunk` | none (count only) |
| `skip` | Parked in managed metadata | `other` | SKIP `#616873` |
| `unknown` | Unset or unrecognized (the coercion target) | `other` | UNKNOWN `#636a73` |
| `compile_error` | The compile step failed | `other` | error `#a32318` |
| `extract_error` | No bytes could be extracted for the VA | `other` | error `#a32318` |
| `missing_size` | Target size unknown | `other` | error `#a32318` |
| `missing_file` | Source file missing | `other` | error `#a32318` |
| `invalid_va` | VA below the arch-aware floor | `other` | error `#a32318` |
| `drift` | Data verdict `DRIFT`: the recompiled bytes no longer match | `other` | none (count only) |
| `displaced` | Data verdict `DISPLACED`: the link map places the symbol away from its reference VA | `other` | none (count only) |
| `unchecked` | Data verdict `UNCHECKED` | `other` | none (count only) |

A state gets a mark only when it is a function `STATUS`: the report and the
dashboard paint `STATUS_HEX[<STATUS>]`, so a cell state that names a status
(`exact`, `reloc`, `stub`, the machine verdicts) is coloured the same as a
function row carrying it, and the gap/label/data states are only counts in
the sections table.  `tests/test_docs_hygiene.py::TestCellStateMarks` fails if a
hex here and `rebrew.status_style.STATUS_HEX` disagree.

The `Bucket` column names the served cell-count bucket. `other_count` is a catch-all
served as `other`, so counts sum to `total_cells`. `Section.buckets` keeps byte
totals by individual state.

### Derived at Load

Nothing below is stored.  The writer writes facts, and
`rebrew.coverage.toml`'s reader computes every aggregate once, at load:

| Field | Computed from | Rule |
|-------|---------------|------|
| `Cell.size` | the cell's `end` and `start` | Byte length of the span. |
| `Section.buckets` | the section's cells | Bytes covered, per state. |
| `Section.covered_bytes` | `buckets` | Every byte not in a `none` cell. |
| `Section.coverage_pct` | `covered_bytes` over the section's cell bytes | Floored to 2 places, never rounded up; `0.0` for a section with no cells. |
| `Section.cell_count` | the section's cells | Number of cells. |
| `Section.bucket_counts` | the section's cells | Cell count per served bucket, `total_cells` and the `other` catch-all included. A function or global that continues in the next row of the grid counts once. |
| `CoverageSnapshot.function_stats` | the stored code rows (`FUNCTION` / `LIBRARY` / `STUB`) and the `.text` size | `total`, `covered_bytes`, `matched_bytes`, `total_bytes`, `by_status`, `by_module_counts`. |
| `CoverageSnapshot.functions_by_va` | the `functions` array | VA to function index. |

- A code row contributes its nonnegative size, clipped at the next code-row
  start, to `covered_bytes`. This includes STUB placeholders. `matched_bytes`
  uses the same clipped sizes for `EXACT`, `RELOC`, and `LIBRARY` rows
  regardless of library status. `/api/summary` divides those totals by
  `total_bytes` to report `identified_pct` and `coverage_pct`, respectively.
  Data rows (`DATA`, `GLOBAL`, `VTABLE`, `STRING`) contribute to neither total.
- `total_bytes` is the `.text` section's `size`, so a target with no `.text`
  table reports `0` there.  Byte counts past that size (a stale `size` field, a
  function span outside `.text`) are capped at it for the percentages and logged
  rather than shown as coverage over 100%.

### A Document the Reader Cannot Use

| Condition | Result |
|-----------|--------|
| `version` is not the current integer (`1`), including a float, a string, or a missing key | unreadable |
| the TOML does not parse | unreadable |
| `target` names a different target than the filename | unreadable |
| the file is absent, or cannot be read as UTF-8 | unreadable |
| `functions`, `globals`, `verify_results`, or `history` is present with a value other than an array of tables | unreadable |
| `metadata`, `metadata.paths`, `sections`, or a section entry is present and is not a table | unreadable |
| the single-snapshot loader gets an empty target or one where `Path(target).name != target` | refused before a file is opened |

Absent arrays read as empty. A missing or empty document `target` takes
its name from the filename. If the document supplies a name, it must match
the filename after NFC normalization.

Every failure above is one exception, `CoverageTomlError`.  The reader that walks
a whole directory skips an unreadable document with a log line naming the file
and the reason and serves the rest: two readable targets beside one broken file
beat a 500.  A target with no readable document is a 404 `unknown_target` on the
target-scoped routes, and `/api/health` answers 500 `database_error` only when
the whole directory yields none: the case `rebrew coverage serve` also refuses to
start on.

Explicit exports replace each document atomically after validating the existing
one. Malformed or foreign-version documents block overwrite. Retained history
must first be imported into canonical metadata with `rebrew coverage import-history`;
unimported events also block overwrite. `coverage export` has no `--force` or
`--regen` option to bypass these checks.

Project exports take history from the canonical function store. Previous
`verify_results` preserve the measurement time when the measurements have not
changed; exported function statuses are not the project's history authority.

---

## 2. The In-Process Catalog Dict

`rebrew coverage export --output snapshots/` calls `rebrew.catalog.pipeline.build_catalog_data`, which
returns this dict for one target and is rendered into the document.  It is
never written to disk; it is an intermediate value, not a format.

```json
{
  "sections": {
    ".text": { "va": ..., "size": ..., "fileOffset": ..., "cells": [...], "unitBytes": 64, "columns": 64 },
    ".data": { ... },
    ".rdata": { ... },
    ".bss": { ... }
  },
  "globals": {
    "0x10030000": { "va": ..., "name": "g_var", "decl": "int g_var;", "files": ["file.c"] }
  },
  "summary": {
    "totalFunctions": 471, "matchedFunctions": 100,
    "exactMatches": 60, "relocMatches": 10, "provenMatches": 5, "nearMatchCount": 20, "stubCount": 10,
    "coveredBytes": 50000, "coveragePercent": 33.5, "textSize": 150000
  },
  "functions": {
    "0x10001000": {
      "name": "func_name", "vaStart": "0x10001000", "size": 302,
      "status": "EXACT", "module": "GAME", "cflags": "/O2",
      "symbol": "_func_name", "markerType": "FUNCTION",
      "fileOffset": 4096, "textOffset": 0, "sha256": "abcd...",
      "files": ["func_name.c"],
      "detected_by": ["list"],
      "size_by_tool": {"list": 302},
      "ghidra_name": "", "list_name": "fcn.10001000",
      "is_thunk": false, "is_export": false,
      "blocker": "", "blockerDelta": null, "size_reason": "list"
    }
  },
  "paths": { "originalDll": "/original/Server/server.dll", "sourceRoot": "/src/server.dll" }
}
```

Functions and globals are keyed by **hex VA**.  `rebrew coverage export --output snapshots/` turns that key
into the document's integer `va`, falling back to the row's `vaStart` (or `va`),
sorting each array by the result.  A row where neither parses is dropped with a
warning naming the target and the count.

> [!NOTE]
> The catalog's `summary.coveragePercent` measures grid coverage
> (`(func_cell_bytes + padding + data + thunk) / textSize`). It can be high for
> an all-STUB binary. The snapshot omits `summary`. See [Derived at Load](#derived-at-load)
> for the dashboard's matched and identified percentages. All PE sections that
> the catalog finds become `[sections."<name>"]` tables.

---

## 3. Dashboard REST API

`rebrew coverage serve` serves live project coverage over HTTP by default;
`--snapshots DIR` selects portable coverage documents. It binds
`http://127.0.0.1:8000` by default (`--host` / `--port`). There is no
authentication: it binds loopback, and a non-loopback `--host` prints a startup
warning. The machine-readable contract is
[`dashboard-api.yaml`](dashboard-api.yaml) (OpenAPI 3.1); the table below is the
human summary, and both are checked against the code by
`tests/test_dashboard.py`.

| Method | Endpoint | Query | Description |
|--------|----------|-------|-------------|
| `GET`, `HEAD` | `/` | | Dashboard HTML shell (inlined CSS, deferred `/app.js`) |
| `GET`, `HEAD` | `/app.js` | `v` | Dashboard client; `?v=<content hash>` is served `immutable` |
| `GET`, `HEAD` | `/favicon.svg` | `v` | The rebrew mark, served as its own asset rather than inlined; `?v=<content hash>` is served `immutable` |
| `GET`, `HEAD` | `/api/bootstrap` | | Targets plus the first target's summary and functions, in one round trip |
| `GET`, `HEAD` | `/api/health` | | Probe a coverage read. Fields include `"status"`, `"targets"`, `"coverage_source"`, `"requests"`, `"server_errors"`, `"client_errors"`, `"not_modified"`, `"timeouts"`, `"busy_refusals"`, `"slow_requests"`, `"slowest_ms"`, `"latency_ms_total"`, `"latency_ms_avg"`, `"latency_exemplar"`, `"per_route"`, `"active_connections"`, `"trace_spans_dropped"`, `"trace_spans_failed"`, `"trace_spans_queued"`, and `"latency_buckets"`. |
| `GET`, `HEAD` | `/api/metrics` | | Prometheus text exposition of the same server totals (`rebrew_dashboard_*`, per-route labels bounded by the served set); `no-store`, no `ETag` |
| `GET`, `HEAD` | `/api/targets` | | Readable targets, with failed live siblings reported in `failures` |
| `GET`, `HEAD` | `/api/summary` | `target` | Coverage percentages plus the derived `function_stats` object |
| `GET`, `HEAD` | `/api/functions` | `target`, `status`, `module`, `q`, `limit`, `offset` | Paged function rows |
| `GET`, `HEAD` | `/api/sections` | `target` | Per-section cell counts, unpaged |
| `GET`, `HEAD` | `/api/globals` | `target`, `module`, `q`, `limit`, `offset` | Paged global data rows |
| `GET`, `HEAD` | `/api/history` | `target`, `q`, `limit`, `offset` | Paged status-change history, newest first |

Health is `degraded` with `failures` (HTTP 503, body unchanged) when live
siblings fail and returns 500 `database_error` when no target is readable. The response is `no-store`
and carries no `ETag`. The HTTP server includes `coverage_source` only on
loopback binds. Request counters and `active_connections` are HTTP-only.
The trace counters also appear in direct API calls. See the
[Health schema](dashboard-api.yaml) for field definitions.

`q` searches function names and symbols, global names, or history function
names. Text is normalized
to NFC with Unicode case folding (`casefold`), so `CAFÉ` matches `café`.
A term of 4–16 hex digits, optionally
prefixed with `0x`, also matches an exact VA within `VA_MAX`.
A present empty `module=` matches a blank module. Omitting `module`
does not filter. `module` is compared in the spelling the rows are stored in
(NFC, then upper, on both sides), so `?module=server` selects the `SERVER` rows.
A repeated parameter takes its first value. On the target-scoped routes an
unrecognised parameter answers 400 `invalid_status` (after the 404 for an
unknown target); on the unscoped routes (`/api/bootstrap`, `/api/targets`,
`/api/health`, `/api/metrics`, the assets) it is ignored. A missing, malformed,
or non-positive `limit` uses 100 and larger values clamp to 5000; a missing,
malformed, or negative `offset` uses 0 and values past `VA_MAX` (rebrew's
address ceiling) clamp to it,
so `limit=0`, `limit=-1`, and `limit=abc` never silently return an empty page.
Malformed is anything but ASCII digits under an optional minus sign, so
`limit=1_0` falls back too rather than answering a page of ten.
Clients read the applied values back from the envelope.

See the [OpenAPI contract](dashboard-api.yaml) for row envelopes, errors,
revalidation, and response headers. Advance pagination by the returned
`count`.

> [!NOTE]
> A successful response for `/`, `/app.js`, `/views.js`, `/favicon.svg`, or `/og.svg` carries an `ETag`
> derived from the asset's bytes. `Cache-Control` is
> `private, max-age=31536000, immutable` for the versioned `/app.js`, `/views.js`,
> `/favicon.svg`, and `/og.svg` URLs. Cacheable JSON responses use a weak ETag derived from
> the coverage version. A nonempty query also scopes that tag to the path and query.
>
> Access and error logs share stderr. They use UTC timestamps, the request
> ID, and a trace ID when available. Access entries include the status,
> response size, and elapsed time. Use the request ID from the response to
> find related errors. A disconnected client is logged at INFO. An unhandled
> server failure is logged at ERROR and counts toward server errors. The
> server prints totals on shutdown. See [dashboard.py](../src/rebrew/coverage/dashboard.py).
