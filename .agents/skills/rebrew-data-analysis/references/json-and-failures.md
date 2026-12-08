# Data command JSON shapes and failure modes

`--json` prints one JSON document on **stdout** (rich tables go to stderr). Parse it
with `jq` or Python; do not parse the terminal output.

## Inventory (`--json` / `--conflicts` / `--summary`)

Use `--json` for this inventory. With it, `--conflicts` filters `globals` to
conflicting names and recounts `summary`. `--summary` replaces `summary` with
`{"sections": [{"name", "globals", "annotated", "annotated_bytes", "declared_bytes",
"section_size", "coverage_pct"}], "conflicts"}` (`annotated_bytes` is the union
of estimated annotated spans, clipped when the section bounds are known.
`coverage_pct` uses that union. `declared_bytes` sums the annotated type size
estimates and uses four bytes for an absent type and zero for one it cannot
size, such as a struct or unknown typedef). Without `--json`, both flags
select terminal views.

```json
{"globals": {"g_name": {"name": "g_name", "type": "int *", "va": "0x10025000",
                        "section": ".bss", "declared_in": ["server/main.c"],
                        "defined_in": ["server/owner.c"], "referenced_in": ["server/main.c"],
                        "library_owners": [], "storage_kind": "object", "size": 4,
                        "backing": "", "link_symbol": "", "generated_owners": [],
                        "annotated": true}},
 "data_annotations": [{"va": "0x10025000", "name": "g_sprite_lut", "size": 256,
                       "section": ".rdata", "note": "lookup table", "filepath": "server/main.c"}],
 "type_conflicts": [{"name": "g_count", "types": {"int": ["a.c"], "short": ["b.c"]}}],
 "summary": {"total": 42, "annotated": 10, "unannotated": 32, "data_entries": 5, "conflicts": 1, "multiple_definitions": 0, "library_owned": 0},
 "sections": {".data": {"va": "0x10022000", "size": 4096}},
 "unread": []}
```

When the target binary's sections are not read, `sections` is `null` and
`unread` is `[{"section": "sections", "reason"}]`: reason `missing` when the
binary does not exist, `scan-failed` when it cannot be parsed. Globals then
carry no section. An empty `sections` with empty `unread` means the binary has
no data sections.

`defined_in` lists source storage definitions, including tentative definitions and
initialized externs. `declared_in` lists all source/header declaration sites,
including definitions. `referenced_in` lists syntactic expression references,
excluding declaration names, member names, and local shadows. Users can reference
a symbol supplied by an included header without redeclaring it in their `.c`.
These are raw source facts: macros/conditional branches are not preprocessed, and
archive ownership requires separate link evidence. An empty `defined_in` means
no source definition found, not a claim that a specific library owns the symbol.
`summary.multiple_definitions` counts globals with more than one source definition.
`library_owners` records `{library, member, symbol, linked_va, map, map_hash,
evidence}`; evidence is `link-map`, or `link-map+archive` with `archive_hash` for
COMMON data. `summary.library_owned` counts globals with an established library
owner. See [global ownership](global-ownership.md) for map selection and
the evidence required to assign an archive member.

Check `summary.conflicts > 0` to decide whether `--conflicts` needs attention.
`globals` with `"annotated": false` have no native address binding; they can
be declarations or storage definitions. Inspect `defined_in` for source owners.
Establish the VA and canonical data identity before expecting section assignment.
Do not add inline metadata state.

## `data bss --json`

`{"bss_va", "bss_size", "known_entries": [{"name", "va", "size_hint", "source_file"}],
 "gaps": [{"offset", "size", "between": [before, after]}], "coverage_bytes", "coverage_pct",
 "summary": {"total_globals", "gaps", "total_gap_bytes"}}`. `bss_va`, entry `va` and gap
`offset` are absolute VAs in `0x`-prefixed hex. `coverage_pct` is a string such
as `"12.5%"`.

A gap is uncovered inventory, not proof of missing storage. Check complete extents,
alignment, interior views, and linked library storage before using `data fix-bss`.

## `data dispatch --json`

A list of tables:
`[{"va", "section", "num_entries", "resolved", "coverage", "entries": [{"target_va",
"name", "status"}]}]`. `coverage` is a floored percent string (`"99%"`). `status`
is the target's stored function status (any STATUS value) or `""` for a name with
no source binding. Coverage counts named entries, including inventory or Ghidra
names. Check source bindings or function status for reversing progress.

## Failure modes

`verify --data --json` includes a `data.results` row for every visible named
symbol: `{module, va, name, size, status}` plus `first_diff` on a content
mismatch. Identity is `(module, va)`; aliases keep separate verdicts and
symbols from another target are excluded. The result row also carries
`input_hash` and `definition_hash`; only an acknowledged raw-link comparison
writes them into canonical verification evidence. Incomplete reference bytes remain
`UNCHECKED`; missing or truncated built bytes are `DRIFT`.

| Symptom | Cause | Fix |
|---|---|---|
| `Could not find rebrew-project.toml in any parent of the current directory` / `Config not found: <path>` | Running outside a project | `cd` into the project (config discovery walks up to `rebrew-project.toml`) |
| `target binary not found` / `could not be parsed (needed for data dispatch)` | Binary missing or unparseable | Fix `binary` under `[targets.<name>]` in `rebrew-project.toml`; only `data dispatch` hard-requires the binary (plain scans degrade gracefully) |
| `already exists. Use --force to overwrite.` | `data header` clobber guard | Pass `--force`, or `--output` to a new path |
| `No annotated BSS globals - nothing to verify` | No data row or `extern` with a `.bss` VA | Record the row, then re-run `data bss` |
| Gap size looks wrong | `size_hint` uses stored `size`, then a C type estimate (`int` = 4, `char` = 1), or four bytes if the type is absent | Check stored size and declared types on either side of the gap |
| Small gaps not reported | The scan omits gaps below its 4-byte reporting threshold | Inspect smaller spans separately when needed; their omission does not establish alignment padding |
