# Source addresses and metadata

Dedicated stores hold function and data records. C source may anchor a function
definition, variable declaration, or data constant immediately above it:

```c
/* ADDRESS: SERVER 0x10001000 */
/* ADDRESS: CLIENT 0x00402000 */
int tick(void) { return 1; }

/* ADDRESS: SERVER 0x10025000 */
extern const unsigned char lookup[256];
```

Each anchor binds exactly the next C declaration, which must have one
unambiguous declarator; stack one line per target sharing it. Blank lines and
comments may intervene; preprocessor directives and other code may not. An
extern declares a symbol without owning its storage; a full-line anchor can
bind a block-scope `extern`. Strings cannot establish identities. Generated C
defaults to C89-safe block comments ([other styles](CONFIG.md#address-comment-syntax)).

`rebrew source register [SOURCES]... --dry-run` previews identities recovered from
these addresses; without `--dry-run` it records them, validating the whole
selection before writing and preserving existing fields. Without SOURCES it
scans configured sources and headers. `--support "reason"` with one source
records its target-scoped support purpose in `rebrew-functions.toml` under `[source.files]`.

Sources without addresses use stored `file`, `symbol`, `name`, and `kind`
identities. Library inventories without a C declaration are metadata-only and
need no fake definitions or storage.

## Managed stores

Function rows use format 3 and data rows use format 2. Both use qualified
`MODULE.0xVA` keys and classify rows by `kind`. The
[managed formats](METADATA_FORMAT.md) describe field ownership, addressless
source records, and how to migrate format-2 function/source stores with
`rebrew source consolidate --dry-run --json` and `--expected-digest`.
Ordinary readers and registration reject older schemas and inline metadata blocks.

Illustrative managed output (use the CLI or locked owner APIs to edit):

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

Source identity paths are relative to `cfg.metadata_dir`; pass that directory
to readers and writers. Compiled LIBRARY providers use the project root
([source contract](METADATA.md#current-source-contract)). Configured source
directories must stay inside the metadata root
([configuration rule](CONFIG.md#what-the-config-loader-provides)).

Edit these stores through the CLI or owning APIs; anchors and registration
establish identity. Preserve provenance and comparison inputs when moving or
renaming identities. See [verdict writers](METADATA_FORMAT.md#functions) for
comparison state and [metadata storage](METADATA.md#storage-api-and-backend-selection)
for backend and permission rules.

See [metadata ownership](METADATA.md) and [ADR 030](adr/030-address-only-source.md).

## Lint reference

`--fix` repairs redundant flags and resolvable data sections. It never imports
source comments or rewrites obsolete blocks.

| Code | Meaning |
|------|---------|
| E000 | Cannot read file: file permissions or encoding. |
| E001 | No source binding, invalid address or empty file; a support file requires a stored purpose. |
| E002 | Address is invalid or outside the supported native range. |
| E004 | Stored function status is outside the known vocabulary. |
| E008 | Stored size is not an integer. |
| E012 | Binding module belongs to no configured target or declared library module. |
| E013 | Duplicate address ownership across definitions or files. |
| E015 | Stored classification conflicts with the configured module classification. |
| E017 | STUB classification conflicts with stored comparison state. |
| E023 | Whole-function naked assembly beyond minor alignment padding. See [assembly warnings](#assembly-warnings). |
| E024 | Source contains a metadata tag; put all state in the dedicated stores. No fix or migration parser reads these blocks. |
| W003 | A bound or support file contains no implementation. |
| W005 | An unfinished function lacks a stored blocker explanation. |
| W006 | A declared library module lacks source provenance in function metadata. |
| W015 | Hex address digits use inconsistent case. |
| W016 | A data identity lacks its native section. `--fix` can resolve it from the binary. |
| W018 | Missing CFLAGS with no config fallback. No CFLAGS in metadata **and** no `[compiler].cflags` default in project config: compile may use wrong flags. |
| W020 | Inline assembly lacks original-source evidence for this definition and target. See [assembly warnings](#assembly-warnings). |
| W021 | Duplicate global. Conflicting addresses for one module/name, or initialized definitions in more than one file; same-address extern references are allowed. |
| W022 | Zero-init `.bss` global: file-scope `= 0` initializer on a `.bss`-style global. |
| W023 | Default function name. Function named with a placeholder (`fcn`, `FUN_<hex>`, `sub_<hex>`, `fcn_<hex>`, ...; `rebrew.workspace.names.is_placeholder_name`; pedantic only): rename it; a descriptive name is what the call graph and reports key on. |
| W024 | Function name violates `[project.lint] naming_convention`. |
| W025 | Opening brace violates `[project.lint] brace_style`. |
| W026 | Indentation violates `[project.lint] indent_style`. |
| W027 | Line exceeds `[project.lint] max_line_length` characters. |
| W028 | A FUNCTION or STUB binding is absent from the inventory or points inside another function's span. Review it or run `rebrew binary functions --output <inventory>`. Earned EXACT and RELOC bindings are exempt, as are interior starts at or after the known end of the binding at the inventory span's start. |
| W029 | Per-function `cflags` that match the module preset or project fallback, or module presets that match project `compiler.cflags`. The check skips per-library overrides. `rebrew lint --fix` removes flagged fields. |
| W030 | Function addresses for one target do not follow C definition order. |
| W031 | A metadata store contains an unsupported format or field, malformed provenance or evidence, or evidence bound to a changed, missing, or ambiguous definition. |
| W033 | Generated agent instructions or skills have drifted. See [refreshing the scaffold](#refreshing-the-scaffold). |
| W034 | A stored `file` is absolute, drive-qualified, or contains a `..` segment. Writers reject these values. An unreadable store also triggers W034 because lint cannot check its identities. |
| W035 | Module belongs to no target. A metadata row's `module` matches no project binding, target binding, or declared library module, so `status`, `todo` and the dashboards (all of which filter by module) cannot show it. Typical after a target rename left rows behind. |
| W036 | Stray `rebrew-data.toml` or `rebrew-functions.toml`. See [stray stores](#stray-stores). |
| W037 | A data row's size or type extent disagrees with its definition. See [data extent warnings](#data-extent-warnings). |
| W038 | Overlapping named data rows in one module. See [data extent warnings](#data-extent-warnings). |
| W039 | A function row has the status `MISSING_SIZE` and a size. `rebrew verify --fix-sizes` removes the status. |

### Assembly warnings

W020 checks each selected-target definition using `__asm` or `_emit`. It skips
assembly that `#if` removes for the target, judged by the targets' `defines`: a
name only other targets define is undefined, and a condition on any other macro
keeps its branches, as does one on a macro the source or the compiler flags
define. Headers are not read, so a header must not define another target's name.
Assembly in a macro belongs to the definitions that use the macro; an unused
macro is not reported.
It accepts
a blocker on that definition or current evidence from
`rebrew source document-assembly`. A byte match alone does not document provenance.

E023 flags a whole-function `__declspec(naked)` assembly body
(`__asm` or `__emit`) beyond one or two alignment bytes
(`nop`, `int 3`, `0x90`, or `0xCC`). Decompile the body to C or document its
original assembly with `rebrew source document-assembly` to exempt that definition.

### Refreshing the scaffold

`rebrew init --refresh-agents --check` previews W033 fixes;
`rebrew init --refresh-agents` refreshes generated files and removes unchanged
retired skills recorded in the scaffold manifest, reporting and keeping locally
modified ones.

### Stray stores

W036 reports stores outside `metadata_dir`, `reversed_dir`, and `shared_dir`.
Readers resolve a store by directory with no fallback, so a second copy answers
for its own directory when a command points there. Confirm no command uses it
before removing it.

### Data extent warnings

W037 checks computable byte sizes for the selected target. A `span` row with no
definition in the file is measured by its extern declaration. A tiled allocation
sums contiguous same-file definitions whose alias rows name it as `backing`; a
gap before the next tile is reported if it starts within the stored extent.
Ambiguous or uncomputable extents are skipped. Review the definition before correcting metadata with `rebrew data
set --type '0xVA=TYPE'` or `rebrew data set --size 0xVA=BYTES`.

W038 flags two named rows in one module whose `[va, va + size)` extents
(from `size` or a computable `type`) intersect; adjacent extents do not. An
`alias` with a `backing` is a view and is excluded.
Correct a stale extent (W037 may identify it) or record the view with
`rebrew data set --storage-kind 0xVA=alias --backing 0xVA=GLOBAL`.
`rebrew status` counts overlapping bytes once.
