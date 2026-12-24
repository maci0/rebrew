# Source addresses and metadata

Dedicated metadata holds all Rebrew state. C source may place address anchors
directly above a function definition, variable declaration, or data constant:

```c
/* ADDRESS: SERVER 0x10001000 */
/* ADDRESS: CLIENT 0x00402000 */
int tick(void) { return 1; }

/* ADDRESS: SERVER 0x10025000 */
extern const unsigned char lookup[256];
```

Each full-line anchor identifies the next C declaration, which must resolve to
exactly one declarator or definition; only blank lines and comments may intervene.
Stack one line per target sharing the declaration. An extern
declares a symbol without owning storage.
Generated C uses C89-safe block comments. Strings and function-body comments
establish no identity.

`rebrew source register [SOURCES]... --dry-run` previews identities recovered from
these addresses; omit `--dry-run` to record them. It validates the whole
selection before writing and preserves existing metadata fields. Without SOURCES
it scans configured sources and headers. `--support "reason"` with one source
records its target-scoped support purpose in `rebrew-functions.toml` under `[source.files]`.

Addressless sources stay supported through stored `file`, `symbol`,
`name`, and `kind` identities; `kind` alone classifies.
Library inventories without a C declaration are
metadata-only; inventory rows need no fake definitions or storage.

## Managed stores

Function metadata field identifiers (CLI and validation):
STATUS, SIZE, CFLAGS, TOOLCHAIN, BLOCKER, BLOCKER_DELTA, NOTE, GHIDRA, ANALYSIS,
SOURCE, SKIP, GLOBALS, LOCALS, COMMENTS, STRUCT, CALLERS, PROVE_CONSTRAINTS,
ORIGINS, VERIFICATION, SIMILARITY, STATUS_HISTORY, BINDING_HISTORY,
NATIVE_IDENTITY, LIBRARY_SECTIONS, UPDATED_BY, UPDATED_AT, MOVED_FROM. TOML
uses lowercase keys. `MOVED_FROM` is the dedup token a replayed `source rehome`
checks: the file the row named before its last rehome. `LIBRARY_SECTIONS` lists
the archive code sections `library adopt --section` tiled a symbol-less
LIBRARY row from.

Functions require `format = 3`, data `format = 2`; both keep qualified
`MODULE.0xVA` tables. The function store also holds `[source.definitions]` and
`[source.files]` for addressless evidence and target-scoped purposes. Ordinary
readers, registration included, reject older schemas and inline metadata blocks.
To fold format-2 function/source stores into the current function store, preview
`rebrew source consolidate --dry-run --json`, then apply with the returned `--expected-digest`.

Illustrative managed output (edit only via the CLI or locked owner APIs):

```toml
format = 3

["SERVER.0x10001000"]
file = "src/tick.c"
name = "tick"
symbol = "_tick"
kind = "FUNCTION"
size = 16
status = "STUB"
```

`rebrew-functions.toml` owns identity, size, flags, toolchain, blockers, notes,
external origins, verification evidence, STRUCT/CALLERS information, and
`source = "naked"` for generated assembly reconstructions. `rebrew-data.toml`
owns data identity, type, extent, section, storage relationships and data
verification. The function store owns assembly evidence for definitions without
a native address (`source.definitions.FILE.SYMBOL.MODULE`) and target-scoped file
purposes (`source.files.FILE.MODULE`); these never invent a native VA. File paths are relative to
`cfg.metadata_dir`; pass that directory to readers and writers.

Never hand-edit these stores; writers use their owning metadata APIs, locks,
and backend persistence. TOML files and SQLite databases are mode 0444 at rest;
PostgreSQL uses database permissions. `rebrew test` and `rebrew verify` record
byte verdicts; `rebrew prove` records semantic evidence as `PROVEN`.
Registration preserves stored state. Library origin and actual linked provider stay
separate; a signature candidate is not a verified provider.

Function and data verification have separate denominators. Data aliases are
views of one backing allocation, externs are users or declarations, and BSS
is not initialized file data. Moving or renaming identities preserves canonical provenance and stored comparison
inputs.

See the project AGENTS.md and the [metadata guide](https://github.com/maci0/rebrew/blob/main/docs/METADATA.md).
