# Advanced / linkage commands

Manual inspection and linkage outside the main reversing loop. Use
`rebrew <cmd> --help` for options and `--json` for structured output.

## Binary and Source Inspection

| Command | Purpose |
|---------|---------|
| `rebrew binary function` | Per-function recon dossier: callers, callees, strings, imports. |
| `rebrew diagnose config` | Explain why a function compiles with its toolchain and flags (resolution trace). |
| `rebrew diagnose stack` | Compare the compiled function's stack frame against the target binary. |
| `rebrew binary pdb show` | Extract compiler version, flags, and function names from a sibling PDB. |
| `rebrew binary elf-cpp` | Extract C++ RTTI (`_ZTI*`), vtables (`_ZTV*`), Qt 4 `QMetaObject`, `STT_FILE` TUs, and DWARF structs from unstripped ELF binaries (`summary`, `tus`, `classes`, `qt-meta`, `dwarf`). |
| `rebrew types recover` | Recover struct definitions from decompiler output (offset evidence to typedefs). |
| `rebrew similarity binary` | Whole-binary structural similarity against another binary (versions, DLL+EXE). |
| `rebrew binary analyze` | One-shot intelligence dossier for a target binary (layout, strings, imports, coverage, FLIRT). |
| `rebrew decompile` | Decompile a function VA (`--decompiler`: auto, r2ghidra, r2dec, ghidra, kuna, m2c, angr; default kuna). |
| `rebrew diagnose drift` | Localize where compiled bytes drift from reference, from branch targets. |
| `rebrew binary switches` | Decode jump-table dispatches (case → handler VA). Try `--angr` when the native scan misses a table. |
| `rebrew binary xrefs` | Show cross-references (callers/callees) to/from a target address. |
| `rebrew binary imports list` | List import-table symbols (PE IAT/ELF/NE) and detect import stubs. |
| `rebrew binary strings` | Extract strings from binary with cross-references (`--xref`, `--section`). |
| `rebrew binary resource compare` / `extract` | Byte-compare two PE `.rsrc` sections (`compare` exits 1 on drift) or dump the raw bytes. |

## Build and Linkage

| Command | Purpose |
|---------|---------|
| `rebrew build check-exports` | Verify the recompiled binary's export table matches the original target. |
| `rebrew layout predict` | List every place where the link of the present objects leaves the native layout, without linking. Continue with `rebrew layout solve` and `rebrew layout apply`. |
| `rebrew build order-sources` | Order source files by their first function's original VA (position-aligned `.text`). |
| `rebrew build calibrate-bss` | Calibrate a BSS tail pad so the raw link's `.data` VirtualSize matches the reference. |
| `rebrew library inspect` | List a `.lib`'s members: sections (size, alignment, COMDAT), defined, COMMON and undefined symbols, short imports; `--refs`/`--defines SYMBOL` find who pulls or supplies a symbol when reproducing link order. |
| `rebrew build symbol-stubs` | Generate a stub TU for unresolved linker symbols (LNK2001/LNK2019, TLINK32). Default output is `src/symbol_stubs.c`. |
| `rebrew build link-stubs` | Generate a BSS placeholder TU from data metadata. Default output is `src/link_stubs.c`. |
| `rebrew build sweep-link-flags` | Sweep LINK options to reproduce the reference PE header (find stamp-only fields). |
| `rebrew build cmake-toolchain` | Write a CMake toolchain file that calls `rebrew build driver` with the configured backend. |
| `rebrew build warm-sessions` | Run a build command (`rebrew build warm-sessions -- cmake --build build`) so its unshare `build driver` runs reuse a persistent Wine sandbox per identical input set instead of booting one each ([toolchain guide](https://github.com/maci0/rebrew/blob/main/docs/TOOLCHAIN.md#warm-wine-sessions)). |
| `rebrew build cmake-flags` | Write per-file CFLAGS from `rebrew-functions.toml` as a CMake include. |
| `rebrew build cmake-sources` | Write the target's metadata-selected source list as a CMake include. |
| `rebrew build check` | Verify `build/` still matches what CMake generated (catches a hand-edited `build.make`). |
| `rebrew build residue` | Compare input and postlink image bytes with the reference. |

## Source, Libraries, and Matching

| Command | Purpose |
|---------|---------|
| `rebrew source document-unmatched` | Document unmatched functions as STUB skeletons plus blockers. Writes one `.c` + BLOCKER per unmatched function: preview with `--dry-run` and check that the file count fits the authorized scope. `--backfill-blockers` adds a BLOCKER to existing STUBs. |
| `rebrew source import-related` | Import matched functions from another target (same code, different VAs). `--shared` records the destination `MODULE.0xVA` row on the shared file in `src/shared` (one file, one row per target) instead of copying; prefer it when targets share one codebase. |
| `rebrew source inline-strings` | Inline string-literal globals from the reference binary: `s_<hint>_<0xADDR>` placeholders and `g_<hex>` externs bound to `storage_kind = "literal"` data rows; `--named` inlines a file's own `char s_x[] = "..."` pool. |
| `rebrew source register` | Register optional ADDRESS anchors above C declarations in canonical stores (functions format 3; data format 2); `--dry-run` previews. Sources and headers are scanned. |
| `rebrew recommend` | Deterministic advice lanes (TU layout, hygiene, next action); `--apply` fixes safe lanes. |
| `rebrew source fix` | Make raw decompiler output compilable (DecBench-style fixup). |
| `rebrew match solutions` | Query the GA solutions database (`.rebrew/ga_runs.jsonl` wins + run history). |
| `rebrew library identify` | Batch identify library functions (FLIRT + imports + CRT) into `library_<module>.h`. |
| `rebrew binary imports mark` | Record detected import stubs as library identifications. Preview with `--dry-run`; `--rebind-retired` replaces a retired source claim with its LIBRARY identity. |
| `rebrew source clear-cflags` | Clear a saved function flag override; preview with `--dry-run --json`, inspect effective flags with `diagnose config`. |
| `rebrew source import-splat` | Seed a project from a splat YAML config (names, layout, and dedicated metadata); dry run unless `--apply`. |

## BinSync and Cache

| Command | Purpose |
|---------|---------|
| `rebrew binsync init` | Create the BinSync state repository. |
| `rebrew binsync diff` | Report field divergence and provenance freshness. |
| `rebrew binsync overlay` | Import a related target's field evidence. Preview with `--dry-run`. |
| `rebrew binsync push` | Export fields with Git commit and push support. Field sync: rebrew-ghidra-sync. |
| `rebrew binsync pull` | Pull Git state and reconcile its fields. Preview with `--dry-run`. |
| `rebrew binsync export` | Export local state; Git actions are opt-in. |
| `rebrew binsync import` | Reconcile local state without pulling Git. |
| `rebrew cache stats` / `clear` | Inspect or delete the compile cache. See [apply confirmation](../SKILL.md#apply-confirmation) before `clear`. |

## Compile a library function from project sources

Provider rules and binding command: [library origin and provider](verify-and-progress.md#library-origin-and-the-build-provider).
Preview with `--dry-run`, apply the reviewed binding, then verify the function.

## Reproduce a vendored library tree

`rebrew library vendor MANIFEST...` checks pinned pristine files plus ordered
patches; `--apply` only to regenerate the declared output trees after editing
patches. All manifests stage before any write. Paths are root-relative, patch
paths manifest-relative; listed patches require GNU patch.
Inputs are the manifest, checksum list, pristine sources and reviewed patches;
never edit the generated tree or patch a stock archive. Archive URL
and SHA-256 document provenance; the command verifies the unpacked file pins.

## Artifact previews and machine output

- For 32-bit x86 function addresses and import calls, preview
  `rebrew source symbolize FILE --kind code --dry-run` or use
  `--kind imports`. For raw string pointers use `rebrew source inline-strings --raw-addresses --files FILE --json`
  and apply with the returned `--expected-digest`.
  After source edits run `rebrew source check-symbol-rewrites --base HEAD --file FILE --json`:
  it compiles baseline and current file and reports
  unvalidated evidence for review. Measure byte verdicts separately.
- `rebrew source import-related --from TARGET --pair-evidence` gives caller and
  link-order candidates without importing; a reviewed `--pair-anchors` CSV
  has `source_va,destination_va` columns. `rebrew binary preview-extents`
  reviews stored byte verdicts against the selected inventory; apply reviewed
  extent edits separately with `rebrew binary repair-extents`.
- `rebrew build compare-objects OLD NEW` compares link-relevant COFF
  contents. `rebrew build link-providers MAP` resolves map providers and
  counts scaffold objects given with `--scaffold-object`.
  `rebrew build wine-load DLL Init Exit` resolves exports on a trusted DLL
  without calling them; Wine runs DLL initialization.
- `binary functions [BINARY]` defaults to the configured target;
  an explicit binary wins and works outside a project. PDB operations
  still take the binary beside the PDB.
- `binary extract show VA --dry-run` plans size and output path without
  parsing or extracting bytes; an explicit address has no batch size filters.
- `binary asm show VA --dry-run` and `binary asm batch --dry-run` write no source
  or metadata and skip NASM verification. A written `--inline-c` artifact
  also records function metadata. NASM `show --output FILE --json` writes and
  reports FILE; batch JSON emits one summary with planned/written paths.
- `coverage serve --print-url --json` probes the dashboard URL without starting
  a server; JSON without `--print-url` is an error.
- `cfg raw --format toml` and `--json` are mutually exclusive.
