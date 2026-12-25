# Decompilation workflow guide

Use after [setting up your first project](GETTING_STARTED.md). For MSVC 6
instruction patterns and SEH helpers, see
[MSVC 6 matching patterns](CODEGEN_PATTERNS.md).

## Iteration loop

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

`rebrew todo` ranks by tier (setup, then unfinished work, then linked-match
audits, then documented work), then by affected bytes descending, then by
`roi_score` descending. The score is an effort heuristic, not a cost estimate:
a higher score ranks first, and within it a low match percentage and a small
byte delta score higher because they usually need less work. Each item
includes a `command`. See [queue ordering](CLI.md#rebrew-todo).

### 2. Open the source or generate a skeleton

Review [library attribution](GETTING_STARTED.md#5-check-library-attribution)
before editing a library candidate. Open the source `todo` lists, or
generate a skeleton by VA (for example `0x00401000`).

```bash
rebrew skeleton 0x00401000
```

`--decomp --decompiler ghidra` adds configured Ghidra output, `--xrefs`
cross-references, `--append existing_file.c` appends the definition.
Rebrew records the binding and prints the source path and test command. See
[skeleton options](CLI.md#rebrew-skeleton).

### 3. Get the decompilation

With Ghidra + ReVa MCP, rebrew calls `get-decompilation` with
`programPath` = the target's `ghidra_program_path` (default
`/<binary name>`) and `functionNameOrAddress="0x00401000"` (the
same fetch as `rebrew skeleton --decomp --decompiler ghidra`). Without
Ghidra, use the built-in disassembler.

```bash
rebrew binary asm show 0x00401000
```

### 4. Implement the function

Use the compiler's dialect. For MSVC 6, use C89 and the [matching patterns](CODEGEN_PATTERNS.md).

### 5. Test the match

```bash
rebrew test src/target_name/my_func.c
```

`test` records comparisons in function metadata. Move on after `EXACT` or
`RELOC`; on mismatch inspect the diff; on compile or extraction failure check
compiler output or the source binding. Verdict rules: [match types](MATCH_TYPES.md).

For one function, `--dry-run` compiles and previews metadata changes without
writing them (it can still populate the compile cache); add `--force-status`
to preview replacing a protected status. `test --all --dry-run` lists candidates
without compiling. `rebrew test --no-promote <file>` measures without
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

# Near-miss batch: focus on NEAR_MATCHING functions with at most a 5-byte delta
rebrew match batch --near-miss --threshold 5
```

| Remaining difference | Try |
| --- | --- |
| Identifier qualifiers affect allocation | `rebrew match qualifiers <file>` |
| Independent statements compile in a different order | `rebrew match climb <file>` |
| Diff grows after an unexpected function boundary | `rebrew diagnose gap <file>` |
| Function bytes match but data addresses differ | `rebrew build check-data-placement` |
| Functions match but the relinked program behaves differently | `rebrew build check-data-placement --operands` |

### 8. Update metadata

Preview new bindings with `rebrew source register FILE --dry-run`, then apply;
omit `FILE` to scan configured sources and headers. After moving a registered
definition, update its stored file with [`source rehome`](CLI.md#rebrew-source-rehome). See
[source bindings and metadata](#source-addresses-and-metadata).

For NEAR_MATCHING functions, auto-classify and write the BLOCKER:

```bash
rebrew diff --fix-blocker src/target_name/my_func.c
rebrew diagnose near --fix-blocker src/target_name/my_func.c
```

A blocker records what an unfinished function needs, such as a structure
layout or a reference library:

```bash
rebrew blocker set src/target_name/my_func.c "needs RE structs; see rebrew types recover"
rebrew blocker set 0x401000 "needs table layout for local dispatch"
rebrew blocker clear src/target_name/my_func.c          # remove it again
```

The CLI writes blockers to the function store; change them via the CLI
or metadata API. See [metadata ownership](METADATA.md).

### 9. If still NEAR_MATCHING: prove semantic equivalence

When the remaining diff is purely structural (register allocation, instruction
reordering), verify equivalence with symbolic execution. A whole-function
proof (not a slice) promotes STATUS to `PROVEN`; a slice proof only reports.
`prove` accepts only `NEAR_MATCHING`, `SIZE_MISMATCH`, or a blocker-documented
`STUB` function. An already byte-matched function is promoted to `EXACT` or
`RELOC` instead. See the [proof scope and limits](MATCH_TYPES.md#proven).

```bash
rebrew prove src/target_name/my_func.c                # prove and update STATUS → PROVEN
rebrew prove src/target_name/my_func.c --json         # JSON output
rebrew prove src/target_name/my_func.c --dry-run      # preview without updating
rebrew prove my_func --timeout 120                    # allow 2 minutes for complex functions
```

> [!NOTE]
> Install the [`prove` extra](../README.md#optional-features) in the
> environment running Rebrew; `make setup` contributor environments
> include it.

> [!CAUTION]
> The next byte verdict replaces `PROVEN`. `prove` keeps the blocker when it
> writes `PROVEN`, because the bytes still differ. A later `EXACT` or `RELOC`
> result clears the blocker only when the source is readable and has no
> inline assembly; an unreadable source, or one with inline assembly, keeps
> it. `status` counts `PROVEN` separately, and `todo` lists it as
> improve-match work.

### 10. Verify STATUS is current

```bash
rebrew verify  # rechecks tracked functions, reusing unchanged verdicts; auto-updates drifted STATUS
rebrew verify --no-cache  # ignore saved verdicts; the compiler-object cache may still be reused
```

The writer preserves parked `SKIP`, `STUB` against `MISSING_SIZE`, and earned
`EXACT`, `RELOC`, or `PROVEN` against tooling failures (`INFRASTRUCTURE_STATUSES` or `MISSING_SIZE`). It does not preserve
`PROVEN` against a byte verdict: the next `EXACT`, `RELOC`, `NEAR_MATCHING`,
or `STUB` result replaces it. See the
[verdict writer rules](METADATA.md#who-owns-which-fact).

### 11. Lint source bindings and metadata

```bash
rebrew lint              # check for source bindings, metadata, and project conventions
rebrew coverage catalog --summary # view overall RE progress and stats
```

Each global allocation has one `MODULE.0xVA` row in `rebrew-data.toml`,
with source binding `file`, `kind`, and `name`. Within one module, **E013**
flags a duplicate VA when both data bindings define storage; **W021** flags
the same global name across files at different addresses or with two initialized
definitions. Keep the row in the owning file (for example `globals.c`) and use plain
`extern` declarations elsewhere.

## Check what postlink supplied

Run `rebrew build residue build/raw/game.exe --target game --json` on the linker
output. If only the postlink image matches, `fixers` shows which
operations supplied the differing bytes. Verify against the raw image.
See the [residue fields and baselines](CLI.md#rebrew-build-residue).

## JSON output for scripting and CI

Use `--json` on commands that declare it. Stdout and stderr behavior:
[output and exit codes](CLI.md#exit-codes).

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

## Working with multiple binaries

Multiple executables/DLLs sharing code are **separate targets** in one project:
each `[targets.<name>]` in `rebrew-project.toml` has its own binary path, source
directory, function list, and optional compiler overrides; global `[compiler]`
settings inherit unless overridden. See [CONFIG.md](CONFIG.md) for all keys and
architecture presets. Set `[project] default_target` for commands run without
`--target`; otherwise pass `--target`.

```bash
rebrew test --target game_alt src/game_alt/my_func.c
rebrew todo --target game_alt
```

### Sharing code between targets

Keep one C definition under the shared source directory and bind each target
to it at its own VA; targets can use different preprocessor defines and
compiler flags. See the [shared-source example](CONFIG.md#shared-source-across-targets).

Before importing candidate twins, review
`rebrew source import-related --from TARGET --pair-evidence`; optionally pass
a reviewed CSV with header `source_va,destination_va` to `--pair-anchors`.

## Review source rewrites and build artifacts

### Source rewrites

32-bit x86 code addresses and import calls: preview with
`rebrew source symbolize FILE --kind code --dry-run` (or `--kind imports`).
The selected target needs a raw link and map; the command uses missing
relocations and compiler-visible declarations.
Raw string casts: preview with
`rebrew source inline-strings --raw-addresses --files FILE --json`, then
apply with `--expected-digest` set to the returned `input_digest`. Audit the
edited translation unit with `rebrew source check-symbol-rewrites --base HEAD --file FILE`,
then remeasure each affected target.

### Inventory extents

`rebrew binary preview-extents` shows differences backed by stored byte
verdicts. Preview reviewed boundaries with
`rebrew binary repair-extents 0xVA=SIZE --reason TEXT --dry-run --json`,
then apply the same repair with the preview's `--expected-digest`.

### Build artifacts

Compare COFF objects with `rebrew build compare-objects OLD NEW`, inspect
MSVC map providers with `rebrew build link-providers MAP`, and use
`rebrew build wine-load DLL Init Exit` to check exports on a trusted DLL
(Wine runs DLL initialization).

### Progress graphics

For a portable progress graphic, feed
`rebrew status --all-targets --json` into
`rebrew coverage progress-svg --mode summary`; `map` selects the
function map, `data` data verification. Map mode also reads live project
inventory beside the status snapshot.

## File naming conventions

`intake` stubs use `fcn_<VA>.c`; `skeleton` reports its path. Files may
hold several functions or be organized by subsystem.

## Source addresses and metadata

Function and data metadata use `MODULE.0xVA` keys. Source may carry an
`ADDRESS: MODULE 0xVA` comment directly above the definition or variable
declaration, one anchor per target for shared code. Verdicts, sizes, flags,
and blockers stay in the metadata store. Register addressless helpers with
`rebrew source register FILE --support "reason"`.
See [annotation syntax and lint diagnostics](ANNOTATIONS.md).

A multi-function file has several stored rows naming it. `rebrew source
split` slices the selected C definition, preserves file-scope storage,
retargets every row bound to that definition, and rewrites the input in
place; if no functions or file-scope storage remain, it creates a sibling
`.bak` copy (unless one exists), then removes the input.

`rebrew source merge` copies selected definitions and file-scope objects into
the output and retargets input rows, removing input files only with
`--delete`. Preview either with `--dry-run` and verify affected functions.

---

## See also

- [Configuration](CONFIG.md) and [toolchains](TOOLCHAIN.md)
- [Library identification with FLIRT](FLIRT_SIGNATURES.md)
- [Ghidra and BinSync integration](BINSYNC_INTEGRATION.md)
- [CLI reference](CLI.md)
