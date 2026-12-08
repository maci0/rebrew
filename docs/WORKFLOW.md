# Decompilation Workflow Guide

Use this guide after [setting up your first project](GETTING_STARTED.md).
For MSVC 6 instruction patterns and SEH helpers, see
[MSVC 6 matching patterns](CODEGEN_PATTERNS.md).

## Iteration Loop

```mermaid
flowchart LR
    Pick["Pick a function (todo)"] --> Library{"Library code?"}
    Library -->|Candidate| Review["Review attribution"]
    Review -->|Game code| Source["Open source or generate a skeleton"]
    Review -->|Library code| Pick
    Library -->|Game code| Source
    Source --> Edit["Edit C using disassembly"]
    Edit --> Test{"Compare bytes (test)"}
    Test -->|EXACT / RELOC| Next{"More functions?"}
    Next -->|Yes| Pick
    Next -->|No| Verify["Verify and lint"]
    Test -->|Mismatch| Diff["Inspect diff or search for a match"]
    Diff --> Edit
    Test -->|Build error| Edit
```

### 1. Pick a function

```bash
rebrew todo
rebrew todo --category start-function    # uncovered functions, ranked by affected extent
rebrew todo --stats              # coverage summary
```

`rebrew todo` ranks work for the selected target, starting with setup. Within
each tier, it orders items by affected bytes and score. Each item includes a
`command`. See [queue ordering](CLI.md#rebrew-todo).

### 2. Open the source or generate a skeleton

Review [library attribution](GETTING_STARTED.md#5-check-library-attribution)
before editing a library candidate. Open the source listed by `todo`. If absent, generate a skeleton by VA, such as
`0x00401000`.

```bash
rebrew skeleton 0x00401000
```

Use `--decomp --decompiler ghidra` for configured Ghidra output, `--xrefs` for
cross-references, or `--append existing_file.c` to append the definition.
Rebrew records the binding and prints the source path and test command. See
[skeleton options](CLI.md#rebrew-skeleton).

### 3. Get the decompilation

With Ghidra + ReVa MCP, rebrew calls the `get-decompilation` tool with
`programPath="/target.dll"` and `functionNameOrAddress="0x00401000"` (the
same fetch as `rebrew skeleton --decomp --decompiler ghidra`). Without
Ghidra, use the built-in disassembler.

```bash
rebrew binary asm show 0x00401000
```

### 4. Implement the function

Use the compiler’s dialect. For MSVC 6, use C89 and the [matching patterns](CODEGEN_PATTERNS.md).

### 5. Test the match

```bash
rebrew test src/target_name/my_func.c
```

`test` records comparisons in function metadata. Move on after `EXACT` or
`RELOC`, inspect the diff on mismatch, and check compiler output or the source
binding on compile or extraction failure. See [match types](MATCH_TYPES.md)
for verdict rules.

For one function, `--dry-run` compiles and previews metadata changes without
writing them. It can still populate the compile cache. Add `--force-status`
to preview replacing a protected status. `test --all --dry-run` lists candidates
without compiling. Use `rebrew test --no-promote <file>` to measure without
updating verdicts.

### 6. Inspect byte mismatches

```bash
rebrew diff src/target_name/my_func.c

# Show structural differences and invalid relocation rows
rebrew diff --mismatches-only src/target_name/my_func.c

# Select the stored binding by VA.
rebrew diff 0x10009310
```

**Diff markers:**
- `==` identical bytes
- `~~` relocation-only difference (acceptable)
- `**` structural difference (needs fixing)
- `XX` invalid relocation
- `RR` register-only difference under `diff --register-aware` (normalized register encodings)

### 7. If bytes still differ: sweep flags or run the GA

```bash
# Sweep compiler flag combinations for one function
rebrew match flags src/target_name/my_func.c

# Run the GA over C source variants
rebrew match run src/target_name/my_func.c --generations 100 --pop-size 64

# Batch flag sweep on NEAR_MATCHING functions; update CFLAGS after a confirmed byte match
rebrew match batch --fix-cflags --algorithm flags

# Near-miss batch: focus on NEAR_MATCHING functions with ≤5B delta
rebrew match batch --near-miss --threshold 5
```

| Remaining difference | Try |
| --- | --- |
| Identifier qualifiers affect allocation | `rebrew match qualifiers <file>` |
| Independent statements compile in a different order | `rebrew match climb <file>` |
| Diff grows after an unexpected function boundary | `rebrew diagnose gap <file>` |
| Function bytes match but data addresses differ | `rebrew build check-data-placement` |

### 8. Update metadata

Preview new bindings with `rebrew source register FILE --dry-run`, then apply.
Omit `FILE` to scan configured sources and headers. After moving a registered
definition, update its stored file with [`source rehome`](CLI.md#rebrew-source-rehome). See
[source bindings and metadata](#source-addresses-and-metadata).

For NEAR_MATCHING functions, auto-classify and write the BLOCKER:

```bash
rebrew diff --fix-blocker src/target_name/my_func.c
rebrew diagnose near --fix-blocker src/target_name/my_func.c
```

Use a blocker to record what an unfinished function needs, such as a
structure layout or a reference library:

```bash
rebrew blocker set src/target_name/my_func.c "needs RE structs; see rebrew types recover"
rebrew blocker set 0x401000 "needs table layout for local dispatch"
rebrew blocker clear src/target_name/my_func.c          # remove it again
```

The CLI writes blockers in the function store. Use the CLI or metadata API for
changes. See [metadata ownership](METADATA.md).

### 9. If still NEAR_MATCHING: prove semantic equivalence

When the remaining diff is purely structural (register allocation, instruction
reordering), use symbolic execution to verify equivalence:

```bash
rebrew prove src/target_name/my_func.c                # prove and update STATUS → PROVEN
rebrew prove src/target_name/my_func.c --json         # JSON output
rebrew prove src/target_name/my_func.c --dry-run      # preview without updating
rebrew prove my_func --timeout 120                    # allow 2 minutes for complex functions
```

A completed equivalence proof can promote STATUS to `PROVEN`. See the
[proof scope and limits](MATCH_TYPES.md#proven).

> [!NOTE]
> Install the [`prove` extra](../README.md#optional-features) in the
> environment running Rebrew. Contributor environments set up with
> `make setup` already include it.

> [!CAUTION]
> The next byte verdict replaces `PROVEN`. An `EXACT` or `RELOC` result
> clears the blocker when the source is readable and has no inline assembly. `status` counts
> `PROVEN` separately, and `todo` lists it as improve-match work.

### 10. Verify STATUS is current

```bash
rebrew verify  # rechecks tracked functions, reusing unchanged verdicts; auto-updates drifted STATUS
```

The writer preserves parked `SKIP`, `STUB` against `SIZE_MISMATCH` or
`MISSING_SIZE`, and earned `EXACT`, `RELOC`, or `PROVEN` against tooling
failures. See the [verdict writer rules](METADATA.md#who-owns-which-fact).

### 11. Lint source bindings and metadata

```bash
rebrew lint              # check for source bindings, metadata, and project conventions
rebrew coverage catalog --summary # view overall RE progress and stats
```

Each global allocation has one `MODULE.0xVA` row in `rebrew-data.toml`.
Its source binding uses `file`, `kind`, and `name`. In one module, **E013**
flags a duplicate VA when both data bindings define storage. **W021** flags
the same global name across files at different addresses or with two initialized
definitions. Keep the row in the owning file, such as `globals.c`, and use plain
`extern` declarations elsewhere.

## Check what postlink supplied

Run `rebrew build residue build/raw/game.exe --target game --json` on the linker
output. If only the postlink image matches, inspect `fixers` to see which
operations supplied the differing bytes. Use the raw image for verification.
See the [residue fields and baselines](CLI.md#rebrew-build-residue).

## JSON Output for Scripting and CI

Use `--json` on commands that declare it. See [output and exit codes](CLI.md#exit-codes)
for stdout and stderr behavior.

```bash
# Keep a failed comparison from being masked by jq.
set -o pipefail

# Single-function JSON has a top-level status.
rebrew test src/target_name/my_func.c --json | jq '.status'

# Select one binding in a multi-function file.
rebrew test src/target_name/multi.c --va 0x10003da0 --json | jq '.status'

# Get progress stats as JSON
rebrew todo --stats --json | jq '.coverage.pct_matched'

# List prioritized action items as JSON
rebrew todo --json --limit 10 | jq '.items[] | {category, roi_score, name}'

# List tiny-byte-diff quick wins (fix-delta is ≤20B; this filter narrows to ≤5B)
rebrew todo --category fix-delta --json | jq '.items[] | select(.byte_delta != null and .byte_delta <= 5)'

# Structured diff output
rebrew diff --json src/target_name/my_func.c | jq '.summary'

# Disassembly as JSON
rebrew binary asm show 0x10003da0 --size 160 --json | jq '.instructions[] | .mnemonic'
```

## Working with Multiple Binaries

When a game ships multiple executables or DLLs that share code, rebrew handles them
as **separate targets** inside one project.

Define each binary as its own `[targets.<name>]` section in `rebrew-project.toml`.
Each target gets its own binary path, source directory, function list, and optional
compiler overrides. Global `[compiler]` settings are inherited unless overridden.

See [CONFIG.md](CONFIG.md) for the full `rebrew-project.toml` key reference and
architecture presets.

Set `[project] default_target` for commands run without `--target`. Use
`--target` to select another target.

```bash
rebrew test --target game_alt src/game_alt/my_func.c
rebrew todo --target game_alt
```

### Sharing code between targets

Keep one C definition under the shared source directory and bind each target
to it at its own VA. Targets can use different preprocessor defines and
compiler flags. See the [shared-source example](CONFIG.md#shared-source-across-targets).

Before importing candidate twins, review
`rebrew source import-related --from TARGET --pair-evidence`. Optionally pass
a reviewed CSV to `--pair-anchors` with the header `source_va,destination_va`.

## Review source rewrites and build artifacts

### Source rewrites

For 32-bit x86 code addresses and import calls, preview with
`rebrew source symbolize FILE --kind code --dry-run` or select
`--kind imports`. The selected target needs a raw link and map. The
command uses missing relocations and compiler-visible declarations.
For raw string casts, preview with
`rebrew source inline-strings --raw-addresses --files FILE --json` and
apply with `--expected-digest` set to the returned `input_digest`. Audit the
edited translation unit with `rebrew source check-symbol-rewrites --base HEAD --file FILE`,
then remeasure each affected target.

### Inventory extents

Use `rebrew binary preview-extents` for differences backed by stored byte
verdicts. Preview reviewed boundaries with
`rebrew binary repair-extents 0xVA=SIZE --reason TEXT --dry-run --json`.
Apply the same repair with the preview's `--expected-digest`.

### Build artifacts

Compare COFF objects with `rebrew build compare-objects OLD NEW`, inspect
MSVC map providers with `rebrew build link-providers MAP`, and use
`rebrew build wine-load DLL Init Exit` to check exports on a trusted DLL.
Wine runs DLL initialization.

### Progress graphics

For a portable progress graphic, feed
`rebrew status --all-targets --json` into
`rebrew coverage progress-svg --mode summary`. Select `map` for the
function map or `data` for data verification. Map mode reads live project
inventory along with the status snapshot.

## File Naming Conventions

After `intake`, generated stubs use `fcn_<VA>.c`. For `skeleton`, use the
reported path. You can keep several functions in one file or organize files
by subsystem.

## Source Addresses and Metadata

Function and data metadata use `MODULE.0xVA` keys. Source can carry an
`ADDRESS: MODULE 0xVA` comment immediately above the relevant definition or
variable declaration, with one anchor per target for shared code. Keep
verdicts, sizes, flags, and blockers in the metadata store. Run
`rebrew source register FILE --support "reason"` for addressless helpers.
See [annotation syntax and lint diagnostics](ANNOTATIONS.md).

A multi-function file has several stored rows naming that file. `rebrew source
split` slices the selected C definition, preserves file-scope storage, and
retargets every row bound to that definition. It rewrites the input in place.
If no functions or file-scope storage remain, it creates a sibling `.bak`
copy if one does not already exist, then removes the input.

`rebrew source merge` copies selected definitions and file-scope objects into
the output and retargets input rows. It removes input files only with
`--delete`. Preview either operation with `--dry-run` and verify affected
functions.

---

## See also

- [Configuration](CONFIG.md) and [toolchains](TOOLCHAIN.md)
- [Library identification with FLIRT](FLIRT_SIGNATURES.md)
- [Ghidra and BinSync integration](BINSYNC_INTEGRATION.md)
- [CLI reference](CLI.md)
