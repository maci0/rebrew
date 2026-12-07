---
name: rebrew-intake
description: >-
  Onboard a new binary into Rebrew for the first time (intake, analyze a
  binary, compiler identification, discovery, library detection, and initial
  catalog/coverage triage). Trigger: "onboard this binary", "intake this
  binary", "rebrew intake", "rebrew cfg target add", "analyze this binary for the first time", "identify the compiler",
  "what compiler built this", "first-time binary triage", "unpack this DOS
  binary before intake", "LZEXE/PKLITE packed DOS binary".
  Use rebrew-init for scaffolding alone, rebrew-workflow for later
  reversing or recon on an already-onboarded target, and rebrew-matching
  when an onboarded target's byte match stalls.
license: MIT
---

# Rebrew Intake

Onboard a binary, then identify libraries, catalog functions, and triage.

## Set up the target

For a new project, pass the existing binary from the intended project root.
Pin a known toolchain.

```bash
rebrew intake <path-to-binary> --toolchain <profile> --dry-run
rebrew intake <path-to-binary>
```

In new projects, intake copies the binary into `original/`, discovers
functions, and scaffolds documentable unmatched functions. For existing
projects, add a target with `rebrew cfg target add <name> --binary <path>`.
Use `rebrew intake <path-to-binary> --target <name>` when the configured name
differs from the binary stem. Existing config skips project scaffolding.
On an existing project, `intake --dry-run` still requires the target to be configured first (it exits 2 otherwise): add it with `cfg target add` before previewing.
Prepare missing local toolchain images during the doctor step.

### Multi-target file layout

Shared code across targets: one `.c` body, and a `MODULE.0xVA` row per target
in `rebrew-functions.toml`. Do not duplicate the `.c`.

### Linker-script scaffolding (optional, after the catalog)

```bash
rebrew build layout --target <target>
```

Writes `src/<target>/<target>.def`, `src/<target>/crt_region/crt_imports.c`, and
`layout/<target>/` (layout metadata and reference bytes). Commit the layout
package. To normalize a copy without the original DLL, run
`rebrew build postlink <built.dll> --layout layout/<target> --output <normalized.dll>`.

Identify data provenance alongside library code: a fully linked CRT supplies its
own storage. Keep game constants in game/subsystem sources and runtime externs in
a CRT header. Imported labels and generated section spans are inventory facts,
not additional definitions. Use `rebrew-data-analysis` for ownership and aliases.

## Intake Procedure

### 0. Toolchain ID + optional recon

Before FLIRT/catalog, confirm the compiler family (MSVC vs MinGW vs DOS MZ vs NE).
Decision tree / packing: `references/toolchain-id.md`. Prefer `rebrew intake` or
`rebrew init --guess-compiler`; override with `--toolchain` when headers lie.

Optional `rebrew binary fingerprints`, `rebrew binary pe`, `rebrew binary crypto`,
and `rebrew source security`: `references/binary-recon.md`.

### 1. Doctor

```bash
rebrew doctor                           # validate config, binary, toolchain, metadata
rebrew doctor --json                    # machine-readable per-check report
rebrew toolchain pull <profile>         # fetch a prebuilt image when the toolchain check fails
rebrew cfg target list # confirm target is configured
```

`doctor` exits 2 if a required check fails. Read `checks[].fix` in the JSON
report. Pull a missing image or use the suggested build command with the
sibling recompile-toolchains checkout. Fix a missing binary by placing it at the configured
path. If you have no FLIRT signatures, generate them from the matching stock
archive:

```bash
rebrew library signatures <path-to-msvcrt.lib> --output flirt_sigs/msvcrt_vc6.pat
# .lib from a vendored toolchain/ tree, or extract Lib/ from the profile docker image
```

### 2. FLIRT Library Scan

Scan for library candidates. If you need CRT source cross-matches, check and
configure the CRT source paths:

```bash
rebrew library scan-signatures --json
rebrew cfg detect-crt show --json
rebrew cfg detect-crt apply
rebrew library crt-match --all --json
```

With access to a compatible shared ReconDB checkout, use
`rebrew library init-signatures --matched-only` to copy the relevant set into
the project. Review signature hits before using a metadata writer. After
reviewing CRT source matches, `rebrew library crt-match --all --fix-source --json`
records accepted source references.
FLIRT JSON: `matches[].names`; ambiguous hits in `ambiguous_matches`. A hit
names an origin, not the linked provider. `rebrew library adopt 0xVA --reason
"<evidence>" --dry-run --json` re-matches that VA against the archives the
target links and previews the unique `(symbol, member)` candidate; applying
the preview needs `--expected-digest` and `--reason`. `rebrew library presence
--object member.obj --json` reports whether one object's bodies occur in the
reference, so an `/INCLUDE` does not pull a member the target never carried.
A match is the bytes, not proof the linker selected that member.

### 3. Inspect coverage

```bash
rebrew coverage export --output snapshots/                         # optional portable snapshots for offline use
rebrew coverage catalog --export-ghidra-labels --json   # write ghidra_data_labels.json (switch tables etc.)
rebrew coverage catalog --fix-sizes --force              # fill missing SIZE or grow short extents from the catalog
```

Live coverage uses the configured inventory and current project state. See
[apply confirmation](../rebrew-workflow/SKILL.md#apply-confirmation) for the
catalog's size write and `--force` rules.

### 4. Initial Triage

```bash
rebrew status --json                    # high-level overview: STATUS counts, % coverage
rebrew todo --json                      # prioritized action items
rebrew data dispatch --json # detect dispatch tables / vtables
```

- `status --json` reports function status counts, matched and accounted text bytes,
  and a separate data summary.
- `todo --json` → ranked `items[]`; each item carries a ready-to-run `command` field
  (e.g. `rebrew skeleton 0x...`, `rebrew diff 0x...`); use those commands directly.
  Filter with `-c <category>` (e.g. `fix-delta`, `start-function`).
- `rebrew data dispatch --json` → JSON array of dispatch tables `[{va, section, entries: [{target_va, name, status}]}]`
  (requires the target binary).

### 5. Infer Compilation Units

Identify which functions were likely compiled from the same source file:

```bash
rebrew source graph --cu-map --json            # cluster functions into inferred translation units
```

This uses inter-function gap analysis and call-graph signals to group contiguous functions.
`--json` → `{total_functions, clustered_functions, total_clusters, clusters, unclustered}`.
High-confidence clusters suggest functions that should be merged into the same `.c` file.

### 6. Assess Scope

From the triage output, evaluate:

- **Total functions** and size distribution
- **Library vs game code ratio** (from FLIRT matches)
- **Quick wins**: small functions, leaf functions, known library matches
- **Blockers**: large functions, functions with many dependencies

### 7. Extract Disassembly (Optional)

```bash
rebrew binary extract list                     # list un-reversed candidates
rebrew binary extract batch 20                 # extract first 20 smallest
```

### 8. Generate First Skeletons

Open the file named by the queue if it already exists. Generate skeletons
for uncovered functions:

```bash
rebrew todo --json                      # get recommended functions to start
rebrew skeleton --batch 10              # generate 10 skeletons (smallest first)
rebrew skeleton 0x<VA>                  # generate one skeleton by VA
rebrew skeleton 0x<VA> --decomp         # include decompilation in skeleton
rebrew skeleton 0x<VA> --decomp --decompiler ghidra  # Ghidra via MCP
rebrew skeleton 0x<VA> --xrefs          # with caller context from Ghidra
```

`--batch N` picks the N smallest eligible functions. See `rebrew-workflow`
§2 for skeleton flags, batch exclusions, `--decomp-body` validation, and the
decompiled-body caution. Here: `--decomp` needs a reachable decompiler
(`--decompiler`: `auto`, `r2ghidra`, `r2dec`, `ghidra`, `kuna`, `m2c`,
`angr`; `skeleton` defaults to `auto`, standalone `rebrew decompile` to
`kuna`). Select `angr` explicitly with `rebrew[prove]` installed.

For library functions identified by FLIRT, check if vendored reference source is
available under the project's `toolchain/` tree (e.g. MSVCRT at
`toolchain/msvc/…/CRT/SRC/` after `cfg detect-crt apply`) or a project
`zlib-1.1.3/` tree.

### 9. Sync to Ghidra (Optional)

Field sync needs only the shared BinSync state dir, no Ghidra or MCP:

```bash
rebrew sync push --state-dir <dir> # export names, types, and metadata fields to the BinSync state dir
```

See `rebrew-ghidra-sync` for pull, conflict resolution, and structural operations.

### 10. Coverage Dashboard (optional, ask first)

```bash
rebrew coverage serve                        # read-only dashboard (default http://127.0.0.1:8000; blocks the shell)
```

The dashboard reads live inputs. See [Inspect coverage](#3-inspect-coverage)
for portable snapshots. Only start `rebrew coverage serve` when the user asks for the UI. It blocks until
stopped. `--port` changes the bind. Default handoff is
`rebrew status --json` / `rebrew todo --json`, then `rebrew-workflow`.
