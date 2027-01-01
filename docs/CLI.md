# CLI Reference

The CLI exposes 279 surfaces: 243 leaf commands and 36 groups, including the
root. `rebrew` gives the overview; `rebrew help <command>` or
`rebrew <command> --help` (`-h`) gives arguments, defaults, and examples. See
[CLI migration](CLI_MIGRATION.md) for
renamed routes, [Getting started](GETTING_STARTED.md) for a first match.

`--version` / `-V`, `--verbose` / `-v` (repeatable), `--quiet` / `-q`, `--no-color`, and `--no-input` work
at every depth; a command's own definition wins (`rebrew lint --quiet` = errors
only). `REBREW_LOG_LEVEL` applies when neither logging flag is given. Build
hooks forward compiler/linker options after `--` ([ADR 027](adr/027-build-hooks-under-umbrella.md)).

## Typical Workflow

[todo](#rebrew-todo) picks a function, [skeleton](#rebrew-skeleton) creates
source, [test](#rebrew-test) and [diff](#rebrew-diff) run while editing,
[verify](#rebrew-verify) checks the whole target. Worked examples:
[workflow guide](WORKFLOW.md).

## test vs verify vs match

| Command | Scope | Saved verdicts reused |
| --- | --- | --- |
| `rebrew test <file>` | One file, or one selected function within it | No |
| `rebrew test --all` | Batch through the verifier | No |
| `rebrew verify` | Batch, with optional linked-artifact checks | Yes, unless you pass `--no-cache` |
| `rebrew match run <file>` | Source search for a single function | No |

For byte verdicts and symbolic proof, see [match types](MATCH_TYPES.md).

## Selection flags

| Flag | Selects |
| --- | --- |
| `--target NAME` / `-t NAME` | One configured target. Most commands use the project default when omitted. |
| `--all-targets` | Every configured target. Each run uses the command's own item selection. |
| `--source-targets` | Every target bound to one source file. Mutually exclusive with `--target` and `--all-targets`. |
| `--all` | Every eligible item in the selected target. Omit the subject argument. |
| `--no-cache` | Recheck functions selected by `verify` without saved verdicts. Compiler objects may still be reused. |

With the shared selector, a bare final `--target` lists configured targets
(JSON: `{"items","total","default_target"}`). In `init` and `intake`,
`--target` names a target. Standalone inspection may take a binary path
without project selection.

## Shared options

Command tables reference these shared options.

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--dry-run` | flag | `False` | Preview changes without writing |
| `--json` | flag | `False` | Output results as JSON |
| `--target` / `-t` | str | none | Select a [project target](#selection-flags) |
| `--all-targets` | flag | `False` | Repeat the same item selection for every configured target. Excludes --target. |

## Exit Codes

Every command shares this exit contract, enforced by `rebrew.cli.run_cli`:

| Code | Meaning |
|------|---------|
| 0 | Success (all functions matched / no errors) |
| 1 | Mismatch, divergence, or a failed command-specific check |
| 2 | Build error, config error, or usage error (bad flag or argument) |
| 130 | Interrupted (Ctrl+C) |
| 141 | stdout closed early: `rebrew … \| head`, or the reader exited |

Per-command codes: see each section or `--help`.

Status, progress, warnings, and errors go to stderr; JSON and data exports to
stdout unless written to a file. Select JSON with `rebrew -o json <command>`
or, where declared, `rebrew <command> --json` (after the command name). Before
the command, `-o` / `--output` takes `auto`, `text`, or `json`; explicit
`-o text` overrides `--json`, and `auto` stays text even in a pipe. A
subcommand's own `-o` is a file path. `rebrew schema` always writes JSON.

`--no-input` (before the command) disables terminal interaction: it skips the
`init` wizard, refuses terminal-only watch modes, and requires the command's
bypass flag instead of confirmation prompts. Stdin data pipes still work.

In JSON mode a failure ends stderr with `{"error":{"kind","message","hint"}}`;
an exit-1 comparison outcome still writes its report to stdout.

Human-readable tables fit the terminal width, panels included; when columns
cannot fit unclipped, rows become aligned label/value blocks. Addresses,
verdicts, and measured numbers stay complete; long text wraps. Help and report
layouts are checked at 60, 80, 100, and 120 columns. JSON and source/assembly
exports keep their machine-readable formats.

Confirmation prompts reject non-terminal stdin before reading it; a piped
answer never approves, and the refusal exits 2. `cache clear`,
`cfg target remove`, `cfg module remove`, `coverage catalog --fix-sizes`,
`source merge`, and `source split` need a terminal or `--force`;
`export decompme` needs a terminal or `--publish`. In JSON mode the kind is
`confirmation_required` and those writes require `--force` (`--publish` for
`export decompme`) instead of prompting.
A compile the toolchain ran and rejected (`rebrew test`'s COMPILE ERROR) exits 2
with kind `toolchain_rejected`, the compiler diagnostics as message. A
toolchain or compile service that could not run yields `NOT_RUN`: `test` exits
2; `verify` reports the row and its gate can exit 1.
Continuous watch modes are terminal-only; `--watch --json` is rejected.
`sync watch` writes monitor output to stderr; global `-o json` selects
structured errors, including `tty_required` for piped stdin. For one
structured result use `sync push --json`.
`rebrew verify --json | jq` and `rebrew test src/f.c --json | python -c 'import json,sys; json.load(sys.stdin)'`
need no `--quiet`.

141 keeps an early-exiting reader (`rebrew verify --json | head -20`) from
looking like a verification failure (1). `run_cli` overrides Python's
broken-pipe exit default (120) and click's (1).

## Exit Code Alignment: `rebrew diff` vs `rebrew test`

`rebrew diff` exits 1 whenever a structural byte difference (`**`) exists
between compiled object and target function.

`rebrew test` exits 0 for EXACT or RELOC, 1 for a needs-work byte verdict
(NEAR_MATCHING, STUB, SIZE_MISMATCH, ...), 2 for tooling failures (NOT_RUN,
COMPILE_ERROR, EXTRACT_ERROR), on both single-function and `--all` paths.
`--dry-run` only skips STATUS writes on compiling paths; exit rules still
apply. `test --all --dry-run` exits 0: it lists candidates without compiling.

Register-only changes can stay NEAR_MATCHING under `test` while
`diff --register-aware` reports no structural differences. For CI, use
`--json` and check `.status` (single `test`), `.results[].status`
(collection), or `.summary.structural` (`diff`) alongside the exit code.

## Entry Points

Links to each built-in command or group. Counts include the group and its
nested operations.

| Entry | Surfaces | Purpose |
| --- | ---: | --- |
| [`rebrew test`](#rebrew-test) | 1 | Compile a function, compare its bytes with the binary and record the verdict. |
| [`rebrew verify`](#rebrew-verify) | 1 | Compile every function and compare its bytes with the binary. |
| [`rebrew skeleton`](#rebrew-skeleton) | 1 | Write a .c skeleton for functions that have no source. |
| [`rebrew lint`](#rebrew-lint) | 1 | Check C source bindings, metadata, and project conventions. |
| [`rebrew decompile`](#rebrew-decompile) | 1 | Decompile a function, optionally applying known struct names. |
| [`rebrew diff`](#rebrew-diff) | 1 | Compile and diff a reversed function against the target binary. |
| [`rebrew init`](#rebrew-init) | 1 | Initialize a new rebrew project directory. |
| [`rebrew intake`](#rebrew-intake) | 1 | Set up a project from a binary: find its compiler, list its functions, write stubs. |
| [`rebrew status`](#rebrew-status) | 1 | Print how many functions and bytes match, by status. |
| [`rebrew todo`](#rebrew-todo) | 1 | List the functions to work on next, most affected bytes first. |
| [`rebrew doctor`](#rebrew-doctor) | 1 | Check the project, its toolchain and its tools, with a fix for each problem. |
| [`rebrew schema`](#rebrew-schema) | 1 | Print the clispec 0.3 JSON document for this CLI. |
| [`rebrew ops`](#rebrew-ops) | 3 | Serve Rebrew operations over stdin/stdout or HTTP. |
| [`rebrew prove`](#rebrew-prove) | 1 | Prove semantic equivalence of eligible functions via symbolic execution. |
| [`rebrew recommend`](#rebrew-recommend) | 1 | List problems in source layout and metadata, each with a command to run. |
| [`rebrew sync`](#rebrew-sync) | 8 | Exchange metadata with Ghidra through BinSync and perform structural operations. |
| [`rebrew data`](#rebrew-data) | 20 | Inspect global data, edit metadata, and generate declarations and layout repairs. |
| [`rebrew metadata`](#rebrew-metadata) | 8 | Manage metadata storage and preview backend transfers. |
| [`rebrew blocker`](#rebrew-blocker) | 4 | Record, inspect, and clear function blockers in dedicated metadata. |
| [`rebrew orphans`](#rebrew-orphans) | 4 | List or prune metadata rows without a live source binding. |
| [`rebrew types`](#rebrew-types) | 8 | Manage types, audit contracts, reconcile headers, and check layouts. |
| [`rebrew cfg`](#rebrew-cfg) | 18 | Read and edit rebrew-project.toml. |
| [`rebrew cache`](#rebrew-cache) | 3 | Manage the compile result cache (.rebrew/compile_cache/). |
| [`rebrew skills`](#rebrew-skills) | 3 | Discover and display agent skills bundled with rebrew. |
| [`rebrew library`](#rebrew-library) | 18 | Identify libraries, compare code, and manage source providers and compiler settings. |
| [`rebrew toolchain`](#rebrew-toolchain) | 13 | Manage compiler profiles and Docker images for shipped toolchains. |
| [`rebrew binsync`](#rebrew-binsync) | 9 | Synchronize Git-backed state or exchange raw BinSync artifacts. |
| [`rebrew source`](#rebrew-source) | 34 | Organize, import, and inspect C sources. |
| [`rebrew build`](#rebrew-build) | 28 | Generate build inputs and inspect linked artifacts. |
| [`rebrew layout`](#rebrew-layout) | 5 | Predict where the linker places code and data, and list what differs from the target. |
| [`rebrew diagnose`](#rebrew-diagnose) | 7 | Explain compiler configuration and locate byte mismatches. |
| [`rebrew binary`](#rebrew-binary) | 39 | Inspect binaries and extract functions or resources. |
| [`rebrew coverage`](#rebrew-coverage) | 7 | View live project coverage, export portable snapshots, and serve reports. |
| [`rebrew match-lib`](#rebrew-match-lib) | 1 | Match prebuilt archives, objects, or library sources against the target binary. |
| [`rebrew sync-twins`](#rebrew-sync-twins) | 1 | Find functions with the same code in two targets of this project. |
| [`rebrew sig-build`](#rebrew-sig-build) | 1 | Build a JSON signature pack of relocation-normalized hashes from archives. |
| [`rebrew sig-scan`](#rebrew-sig-scan) | 1 | Scan a target binary against signature packs to identify LIBRARY functions. |
| [`rebrew match`](#rebrew-match) | 10 | Search source mutations, compiler flags, and toolchains for byte matches. |
| [`rebrew similarity`](#rebrew-similarity) | 3 | Compare function structure within or between binaries. |
| [`rebrew dev`](#rebrew-dev) | 2 | Inspect the Python repository for contributor maintenance. |
| [`rebrew export`](#rebrew-export) | 6 | Generate exchange artifacts or upload a decomp.me scratch. |

## Component Registration (Plugins)

Every registry group below accepts registrations from outside the host source
tree (`src/rebrew/registry.py`). Discovered components merge over the packaged
built-ins. Conflict and failure policy:

- `rebrew.toolchains`: a duplicate name or failed load raises `RegistryError`
  (fields `group`, `name`, `origin`); a wrong compiler produces wrong bytes.
- `rebrew.commands` / `rebrew.multicommands`: a name already used by a
  built-in or another CLI plugin is ignored with a warning; malformed
  declarations are skipped with a logged warning; import or export-shape
  failures mount an unavailable stub (exit 2).
- `rebrew.flag_sets`, `rebrew.library_presets`, `rebrew.msvc_versions`:
  tuning data; a later source extends or overrides by name.
- Other groups: a broken or duplicate registration is skipped with a logged
  warning, so one bad plugin cannot disable the host module.

| Component | Entry-point group | Registration shape |
|-----------|-------------------|--------------------|
| Toolchain | `rebrew.toolchains` | `module:attr`: a zero-arg callable returning `dict[str, ToolchainSpec]` |
| Decompiler backend | `rebrew.decompiler_backends` | `module:attr`: `fn(binary, va, root, **kwargs) -> str \| None`; selectable by name, and joins the `auto` backend probe order (`skeleton --decompiler auto`) when the callable carries `__rebrew_auto_probe__ = True` |
| CLI single command | `rebrew.commands` | `module` (uses `main`/`app` help, like built-ins) or `module:callable` |
| CLI multi-command group | `rebrew.multicommands` | `module` (uses `module.app`) or `module:app`; the app must be a `typer.Typer` |
| GA mutation | `rebrew.mutations` | `module:attr`: `(source, rng) -> str \| None`; `None` or an exception counts as a failed attempt (an exception is warned once per process) |
| Sweep flag set | `rebrew.flag_sets` | `module:attr`: zero-arg callable returning `dict[profile, (Flags, tiers)]`; tuning data: may override a packaged profile's axes |
| Library preset | `rebrew.library_presets` | `module:attr`: zero-arg callable returning `dict[name, {toolchain, cflags}]`; tuning data: may override a packaged preset |
| Detection alignment | `rebrew.toolchain_detectors` | `module:attr`: zero-arg callable returning `dict[family, list[profile]]`; lets a plugin toolchain align with a detected family (or open an un-matchable one) |
| Binary family detector | `rebrew.binary_detectors` | `module:attr`: `(path) -> ToolchainInfo \| None`; runs when the packaged backends (DIE/PDB/PE-meta/heuristics) leave the family unknown, so a novel compiler is detectable end-to-end (`detected_by` = `plugin-<name>`) |
| Binary loader | `rebrew.binary_loaders` | `module:attr`: `(path, fmt) -> BinaryInfo \| None`; runs when LIEF cannot parse the file, so a novel container format can be loaded |
| MSVC version table | `rebrew.msvc_versions` | `module:attr`: zero-arg callable returning `dict["build:<n>" \| "linker:<M>.<m>", list[profile]]`; a plugin MSVC-derivative declares which exact builds it byte-matches, joining the version-exact `suggested_profiles` (union per key) |
| Compile-cache backend | `rebrew.cache_backends` | `module:attr`: factory `(cache_dir, size_limit) -> CacheBackend` (get/put/volume/count/clear/close/stats; `stats()` must carry `entries`, `volume_mib`, `size_limit_mib`, the `session_*` counters are optional); selected via `[cache] backend` in `rebrew-project.toml`; the keying semantics are shared and not pluggable |
| Metadata backend | `rebrew.metadata_backends` | `module:attr`: zero-arg provider returning `dict[name, factory]`; each factory `(logical_path, project_root) -> MetadataStore` implements `metadata.storage.MetadataStore`. Selected project-wide through `[metadata].backend`; domain validation and verdict ownership are shared. |
| Function discoverer | `rebrew.discoverers` | `module:attr`: `(binary: Path) -> list[(va, size, name)]`; merged into `rebrew binary functions` by entry-point name; return `[]` when nothing is found (a raise, or anything but a list of `(int >= 0, int >= 0, str)` tuples, is skipped with a warning) |

Packaged and third-party tools mount through `rebrew.app.plugin`.
`main.compose()` provides `cli` and `console`; `activate()` registers every
`CliComponent` on a `CoeffectScope`. First access to `rebrew.app.main.app`
composes and holds context and scope (`_COMPOSED`) until exit: no earlier
unmount, no hot reload ([ADR 037](adr/037-no-service-withdrawal.md)). If the
first argument after root options (`-o`/`--output`, `-v`, `-q`, `-V`,
`--no-input`) names a built-in, `rebrew` mounts only that command on a fresh
root and imports no other command modules. No command, root `--help`, a
plugin, or an unknown name or option triggers full composition. Built-ins win
name collisions; only full composition warns about the skipped plugin.
The [Cordis guide](contributing/CORDIS.md) owns dependency, ownership, failure, and
teardown contracts; the [tutorial](contributing/CORDIS_TUTORIAL.md) runs them end to end.

A CLI plugin whose module fails to import becomes a stub command reporting the
missing dependency (exit 2), as built-ins do when an optional dependency is
absent.

Project-local (unpackaged) toolchains are TOML files in the directory named by
`REBREW_TOOLCHAIN_OVERLAY_DIR`, each holding one or more `name = { … }` tables
of `ToolchainSpec` fields:

```toml
# mytoolchain.toml
[mytc]
image = "rebrew/custom:1.0-win32"
binary = "mycc"
flags_style = "posix"
obj_ext = ".o"
```

Unknown spec fields in an overlay are a declaration error; a name colliding
with a packaged toolchain raises `RegistryError`. A spec may declare
`bits = 16` (or `32`/`64`) so the arch-alignment check accepts a 16-bit
toolchain on x86_16 DOS/NE targets instead of flagging it as 32/64-bit.

`REBREW_SKILLS_DIR` names a directory of SKILL.md directories merged over the
packaged `agent-skills/` tree (same name: user skill wins; unset:
packaged-only). Add skills by copying directories or checking them out; there
are no install/remove commands. `rebrew skills list` marks user skills
(`origin` in JSON, `(user)` suffix in the table); `rebrew init` renders
packaged and community skills into `.agents/skills/` with the same override.
A missing `REBREW_SKILLS_DIR` path warns once rather than silently disabling
community skills.

## Command Reference

Tables list command-specific parameters, types, defaults, and meaning; shared
version, logging, and help flags (above) work at every depth. `none` means no
explicit value. Meaning describes defaults read from configuration.

`--fix-sizes` evidence differs per operation. `test` accepts a compiled size
only when all shared bytes match; a longer compile must also match the binary
in the extra bytes, a shorter one must end on an instruction boundary before
padding-only bytes or at the disassembled function end. `verify` records
binary-derived extents; `coverage catalog` writes canonical registry sizes
under the [confirmation rules](#exit-codes). `--module` filters metadata
modules in batch `test`, `verify`, and `build order-sources`; it is unrelated
to provenance. `verify --skip-libraries` excludes library-attributed rows.

## Daily workflow

### `rebrew test`

`rebrew test [OPTIONS] [SOURCE]`

`rebrew test <file.c> [--va 0xHEX] [--symbol NAME] [--size N]` tests one
function. In a multi-function file, `--va` selects the metadata binding at that
VA (supplying symbol and fallback size); `--symbol` overrides the symbol. With
none of `--va`/`--symbol`/`--size`, every bound function in the file is
tested. The resolved size and explicit `--cflags`, `--toolchain`, or `--size`
overrides persist to `rebrew-functions.toml` with STATUS, so `rebrew diff` /
`rebrew diagnose near` resolve them later and `rebrew verify` recompiles with
the flags that produced the match.

`test` reads CMake pins from the configured `raw_link` build tree or `build/`.
With multiple targets, the File API codemodel must tie the source to
`raw_link` or `build/<target>`; request it by creating an empty
`.cmake/api/v1/query/codemodel-v2` in the build directory and rerunning CMake
configure. Single-target projects also accept `compile_commands.json` and
legacy `flags.make` custom options. Unambiguous pins fill an unset compiler or
flags; without a pin, normal compiler resolution for the target applies. A
promoting `--cflags` write fails if a CMake pin would override it.

`rebrew test --all` rejects `--cflags`, `--toolchain`, `--size`, `--va`,
`--symbol`, `--target-bin`, `--force-status`, `--fix-sizes`, `--linked`,
`--watch`, `--instructions`, and `--object-evidence` (exit 2). `--dir`,
`--module`, `--jobs`, and `--graded` require `--all`. `--object-evidence` requires `--json`
and a source selection by path, symbol, or VA. `--all-targets` excludes
`--watch`, `--va`, and `--target-bin`.

`test --json` function results and `diff --json` summaries include
`aligned_pairs`, `target_instructions`, `candidate_instructions`, and `hunks`
from climb's normalized instruction alignment (address operands folded) over
the full compiled object, with no extra compile. The ratio is
`2 * aligned_pairs / (target_instructions + candidate_instructions)` (zero
when nothing decodes). `test` and `verify` store that ratio as `similarity`
on a 0–100 percent scale (floored to six decimals); `diff --json` leaves the
unit-interval ratio (0–1) in `similarity`. Hunks count non-equal alignment
regions. An insertion keeps later matching pairs, though extra instructions
still lower similarity. Pair these with native evidence when judging
SIZE_MISMATCH edits; they prove neither behavior nor operand bindings, change
no STATUS, and add no matched bytes (`match_count` stays positional).
Promoting test/verify writes the percent as protected function-row
`similarity`, counts in `verification`; `--no-promote` records neither.

The same results carry `graded_similarity` (0–100), `cfg_similarity` (0–100)
and `graded` counts. Neither score is stored in metadata. `verify --json
--graded` and `test --all --json --graded` add `graded_similarity`, `graded`,
`target_instructions` and `candidate_instructions` to every row whose function
was compared. Saved verdicts do not hold them, so `--graded` compares every
selected function like `--no-cache`. The number of instruction differences is
`target_instructions + candidate_instructions - 2 * graded.level_pairs[0]`.
Graded alignment pairs instructions by an LCS of exact normalized text, then
aligns each unequal hunk again by an LCS of progressively coarser keys. A pair
weighs the deepest level at which both instructions agree: 1.0 identical (L0),
0.75 after folding registers to `REG` (L1), 0.5 after also folding immediates,
displacements with their sign, addresses and memory sizes (L2), 0.25 for the
same mnemonic (L3), else 0. The score is `100 * Σ weight * (len_t + len_c) /
(target_bytes + candidate_bytes)` over decoded bytes, floored to six decimals;
equal code with agreeing relocations gives exactly 100.0. On 32-bit x86, each
candidate DIR32/REL32 field whose symbol resolves through the relocation-check
name map is compared with the native field at the same instruction offset by
referenced VA (REL32 by destination). A different VA weighs the pair 0 at
every level and counts in `graded.symbol_conflicts`. An unresolved symbol or a
pair of different lengths keeps the folded comparison and counts in
`graded.unresolved_operands`; `graded.level_pairs` counts pairs per level.
`cfg_similarity` (x86 only) is a diagnostic: the mean of the basic-block count
ratio, the edge count ratio and the cosine of the block byte-size histograms.

When `--va` selects a function without recorded SIZE, `--no-promote` compares
at the inventory SIZE for that address and says so; a promoting run still
requires `--size` rather than record an inventory size as metadata.

`test --json --instructions` (one function) adds `instructions`, the
instruction-level comparison of target bytes and rebuild
(`rebrew.compare.instruction_diff`); for an `EXACT` rebuild it is the target
listing against itself (`rebrew.instruction_listing`). Fields:

- `original`, `rebuilt`: instructions decoded at the function VA in
  `binary asm show` capstone text (`offset`, `bytes` hex, `mnemonic`,
  `operands`). Each undecodable stretch is one `db`; a 32-bit in-function jump
  table is one `dd` per case address and one `db` per index-table slot. The
  rebuild's relocations to its own labels (unset in an unlinked object) are
  applied: tables resolve and an operand naming such a label shows its
  address, while `bytes` stay the object's.
- `rows`: alignment (`op` `equal`, `replace`, `insert`, or `delete`;
  `left`/`right` indexes or null). `reloc` is true on an equal row whose
  bytes, labels applied, differ only in the rebuild's relocation fields
  (invalid relocations excepted), as the RELOC verdict masks them.
- per-instruction `spans`: character ranges of each register and number in
  `operands`, with `kind` and a `value` id shared by both sides; on a
  `replace` or `reloc` row a span whose counterpart differs is `changed`.
- `symbols`: on a rebuilt instruction with relocation fields, the object
  file's symbol for each field, in byte order.

Each side decodes up to `max_bytes` (8192); a longer side sets `truncated`.
`verify --json --instructions` adds the same object to every non-`EXACT` row
compiled in that run (cache-served rows have none; the object is never
cached). Measured in commit `bb8d1461` (2026-11-16) on the bench-rebrew
fixture (123 functions, 24,484 bytes in 122 non-`EXACT` rows): +1.83 MB JSON,
about 75 bytes per function byte, +0.14 s.

Target `check_known_bindings` enables operand diagnostics in
test/verify/import ([CONFIG.md](CONFIG.md#known-operand-bindings)). Size
repair checks every mapped operand across the extended native window before
writing metadata.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | none | Source file, symbol name, or VA (hex) (omit with --all) |
| `--va` | str | none | Target VA in hex (default: from metadata). Excludes --all |
| `--symbol` | str | none | Compiled symbol name (default: from metadata or source definition). Excludes --all |
| `--target-bin` | path | none | Raw function byte slice to compare against. Does not update metadata; excludes --all and --fix-sizes |
| `--size` | int | none | Target size in bytes (default: stored SIZE). Excludes --all. |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config). Excludes --all. |
| `--toolchain` | str | none | Compiler profile (e.g. msvc-5.0); overrides the project default. Excludes --all |
| `--compile-timeout` | int range (≥ 1) | none | Override the compile subprocess timeout in seconds for this invocation |
| `--all` | flag | `False` | Every reversed .c file in the selected target. Does not select other targets. |
| `--dir` | path | none | Restrict to this subdirectory of reversed_dir. Requires --all (exit 2 without it) |
| `--module` | str | none | Restrict to one module (e.g. GAME). Requires --all (exit 2 without it) |
| `--jobs` / `-j` | int | none | Parallel jobs (default: project.jobs, or 4, clamped at load to available CPUs). Requires --all (exit 2 without it) |
| `--no-promote` | flag | `False` | Measure without metadata writes. Otherwise records STATUS and explicit --cflags/--toolchain/--size overrides for future runs. Use this when trying candidate settings |
| `--force-status` | flag | `False` | Write the STATUS even where the promotion policy refuses it, for example to unpark a SKIP function (single-function only) |
| `--fix-sizes` | flag | `False` | Fix stale SIZE metadata when all shared bytes match: writes the compiled size into metadata and reclassifies as EXACT/RELOC.  No-op when the mismatch is a real byte difference |
| `--linked` | flag | `False` | Compare linker-resolved bytes in a padded shell; requires a VA; excludes --all, --context, and --fix-sizes |
| `--watch` | flag | `False` | Watch the source file and re-test on every change (terminal only; no --json) |
| `--context` | path | none | C declarations to compile with the source (e.g. 'rebrew export context' output); the result records the context hash it was earned under |
| `--instructions` | flag | `False` | With --json, add the instruction-level comparison of a rebuild that is not EXACT: both listings, their alignment rows and operand spans (single function only) |
| `--graded` | flag | `False` | With --json, add graded_similarity, graded and the instruction counts to each compared row. Saved verdicts are not used |
| `--object-evidence` | flag | `False` | Include compiled function and relocation digests in JSON |
| `--source-targets` | flag | `False` | Repeat this command for every target bound to the given source file. Unbound targets are skipped. Excludes --target and --all-targets. |
| `--dry-run`, `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

With `--source-targets`, SOURCE must be an existing path (absolute or relative
to the current directory). Bindings are preflighted before compiling: unbound
targets get a `skipped` reason, invalid ones an `error`, and the rest still
run; a wholly unbound scope exits 1. Excludes `--target`, `--all-targets`,
batch filters, watch/linked mode, and target-pinned VA/symbol/size/byte-slice
overrides; explicit compiler flags/context still apply.

When a target's compiler rejects the source, a JSON sweep (`--source-targets`
or `--all-targets`) reports each function of the failed compile with status
`COMPILE_ERROR` and the compiler text in `message`, under the target's
`result`, and exits 2. Nothing is recorded for these functions; functions with
other flags or targets that compiled keep their verdicts. A single-target run
prints the error envelope instead.

Strict source/data proof callers can use the API mode (not a CLI flag) `rebrew.compare.coff_reloc.smart_reloc_compare(..., strict=True)`. It rejects mapped address mismatches even when the actual address is absent from the catalog and reports unbound, unsupported, out-of-extent, and symbol-free claims in `invalid_relocs`. Compiler-local labels must be bound from their COFF owner; explicit IAT-region policy still applies. Ordinary test/verify source agreement stays tolerant.

### `rebrew verify`

Multi-target projects keep independent verification results and `--compare`
baselines under `.rebrew/targets/<sha256-of-exact-target-name>/`; untouched
single-target projects keep `.rebrew/verify_cache.toml` and
`.rebrew/verify_baseline.toml`. Before the first isolated write, an
identity-matching legacy file can be read; writers leave it intact. Once a
target namespace exists, removing sibling targets keeps it selected. Existing
target files are authoritative even when stale or corrupt; compiler, binary,
and per-entry freshness guards still apply. Switching targets neither erases
another target's receipts nor skips its baseline. `rebrew metadata backup` /
`rebrew metadata restore` cover both files. The cache can be rebuilt; back up
the baseline to keep the same regression reference
([backup and restore](METADATA.md#backup-and-restore)). A passing run whose
report matches the saved baseline except for `timestamp` leaves the file
untouched, earlier `timestamp` included; `verify_baseline.toml.digest` records
the report digest and the file's SHA-256 for that check, and a missing or
mismatched record rewrites the baseline.

`--experimental-unshare` opts one run into the experimental rootless
MSVC and Borland Wine backend; `[compiler] execution_backend = "unshare"` makes it the
project default, and `"docker"` / `"podman"` select those frontends
explicitly ([prerequisites and cleanup](TOOLCHAIN.md#experimental-unshare-backend)).

`rebrew verify [OPTIONS] [FILE]`

```mermaid
graph TD
    Start[rebrew verify] --> Collect[collect bound sources<br/>--no-cache to recheck]
    Collect --> Compile[compile each .c with its CFLAGS<br/>parallel --jobs N]
    Compile --> Compare[byte-compare vs target<br/>reloc-aware · padding-tolerant]
    Compare --> Classify{result}
    Classify -->|EXACT / RELOC| Pass[pass · byte match]
    Classify -->|NEAR_MATCHING| NM[near-match · byte verdict]
    Classify -->|STUB / SIZE_MISMATCH| Fail[fail · byte verdict]
    Classify -->|COMPILE_ERROR / EXTRACT_ERROR / NOT_RUN| Error[infrastructure outcome · earned STATUS kept]
    Pass --> Report[aggregate report<br/>--json · --output file (baseline beside the selected verify cache)]
    NM --> Report
    Fail --> Report
    Error --> Report
    Report -->|--data| Data[byte-compare built<br/>.data/.rdata per symbol]
    Data --> Text{--text?}
    Text -->|yes| TA[check .text placement<br/>vs metadata; RELOC with identical<br/>raw-link bytes → EXACT]
    Text -->|no| Whole{--whole-binary?}
    TA --> Whole
    Whole -->|yes| WB[+ exports/imports/resources<br/>sections/header freshness]
    Whole -->|no| Gate{--compare<br/>regression vs saved baseline?}
    WB --> Gate
    Gate -->|yes| CI[exit 1, CI gate]
    Gate -->|no| OK[exit 0]
```


When the remote compile service or local toolchain gives no compiler verdict,
the result is `NOT_RUN`; locally a `ToolchainError`: container runtime ran no
compiler (`docker run` / `podman run` exit 125, 126, 127), compile killed
(137), timeout, missing image. The JSON row carries a structured error
(`kind`, `error_code`, `retryable`, `message`); stored STATUS and cached
verification result are preserved. A compiler rejection is `COMPILE_ERROR`.

The last line counts three results: `8 of 28 functions matched, 19 unmatched, 1
not compared`. Matched is EXACT or RELOC, unmatched is a difference from the
binary, and not compared is an error before the comparison (`COMPILE_ERROR`,
`NOT_RUN`, …), listed under its own heading. When no compiler ran, the line says
`28 functions not run`. The JSON counts the last two together as `failed`.

The progress bar and the last line count every checked
function, library-attributed source functions included; with libraries
included, the next line splits game and library results, and only game
functions count toward reversing progress (e.g. 262 checks = 260 game + 2
library). Library header entries and DATA/GLOBAL entries are skipped and not
counted. JSON `summary.passed` / `summary.total` use the same combined counts,
with `library_passed` / `library_total` as subsets.

`LIBRARY` records origin: a project `.c` is built from source; a unique native
symbol in a configured external archive's link map is statically linked;
neither leaves the declaration unresolved; with both, source wins. To verify
a vendored function identified in a header, bind source and native symbol:

```sh
rebrew library bind-source 0x10001000 references/zlib/adler32.c --symbol _adler32
rebrew verify
```

Source identity lives in managed metadata. Bound sources outside the reversed
tree are included; a missing bound source fails verification. `rebrew status`
and `rebrew todo` count these rows as library code, not uncovered work. A data
row works the same way: `file`, name, and kind live in `rebrew-data.toml`, and
the `.c` needs no data marker. The report's `libraries` rows classify providers
as `compiled`, `prebuilt`, or `unresolved`; `summary.library_providers` counts
that inventory regardless of run scope. `prebuilt` is the static link (a
configured external archive plus a unique native symbol in the raw link map).
Prebuilt and unresolved declarations are not compile passes; compiled-library
verdicts are shown apart from game progress.

`--json` report fields:

- Always: `dry_run`, `size_divergences`, `missing_sizes`; `sizes_fixed` after
  `--fix-sizes`, whose fixed VAs are dropped from the same-run
  `size_divergences`/`missing_sizes`.
- Summary: `total` (bindings verified) and `inventory_count` (function
  catalog registry entries). A gap means inventory coarseness (the
  discoverer's partition is often coarser than source bindings), not missing
  functions, and the human line says so. `--skip-libraries` adds
  `library_excluded`; `--prune-orphans` adds `orphans_pruned`.
- `--data`: `data` block (`matched` count; `mismatched`/`missing` lists with
  first-diff offsets).
- `--text`: `text` block shaped like `build check-text-placement`
  (`functions`/`found`/`correct`/`misplaced`/`missing` counts, `misplaced_list`
  rows; exit 1 on any misplaced function), a `linked` block (`image`,
  `image_hash`, `candidates` (RELOC rows), `identical`, `promoted`,
  `kept_reloc` rows with the reason each stayed RELOC, `placement` (link map
  path or `objects`)), and `raw_link_status_suppressed` without the raw-link
  acknowledgement.
- `--whole-binary`: `whole_binary` block with per-area verdicts for `file`
  (whole-file raw bytes, first differing file offset), sections, exports,
  imports, `relocations` (PE base fixups by RVA and type, with
  block/directory/section byte layout), `rsrc`, headers, plus `layout`
  freshness; `errors` lists binaries that failed to load or parse (counts as
  drift).
- Per-function rows: `diff_lines` (structural diff count), `similarity`
  (aligned normalized instructions, 0–100 percent), `reg_delta`
  (register-encoding-only diff count), `effective_match` (true when the whole
  delta is register allocation), all consumed by the coverage documents
  `rebrew coverage export --output snapshots/` writes. Byte counts named as in
  `rebrew test --json`: `match_count`, `total` (longer of annotated and
  compiled size), `obj_size` (compiled bytes), `reloc_count` (masked
  relocation slots), null when the compile produced no bytes or the cache
  entry predates them. `source`: compiled file relative to the project root
  (`filepath` is relative to `reversed_dir`), null outside the source roots or
  project root. `compile`: what this run's remote compile used (`flags`, the
  service's `execution` provenance, shipped headers), as `rebrew test --json`
  reports it; null for local compiles and cache-served rows.

A cache write keeps the target binary identity the comparison measured;
replacing the target before the write drops the row instead of blessing it
under the new image.

When a function with a `REBREW_ALLOW_NAKED` fence differs, verify points to
`rebrew build round-trip --allow-naked` to check the assembly branch.

By default verify records accepted STATUS changes in `rebrew-functions.toml`;
`--no-promote` measures without touching managed function or data stores.
Verdict writes record `updated_by` and UTC `updated_at`
([STATUS writers](METADATA.md#who-owns-which-fact)). A byte verdict replaces
PROVEN. Compile, extraction, missing-file, and invalid-VA failures preserve
earned EXACT, RELOC, and PROVEN; parked SKIP stays parked; MISSING_SIZE does
not replace a STUB, while the verdict of a written body does. `passed` counts only
byte-matched (EXACT/RELOC) functions.

**Data placement.** `verify --data` locates private data via the link map and
checked COFF sections from selected project objects or cached stock archives.
An alias can inherit its bounded offset from a resolved backing object. A
layout span is checked as a complete section-relative interval, not a C
allocation. Each receipt states `built_va` and `placement_method`; only
matching bytes at that resolved address earn EXACT, and displaced objects and
unplaced names stay separate. This is placement evidence, not source/storage
ownership.

**Linked EXACT.** The object compare masks relocation slots, so a function
with a relocation is RELOC there; the raw link resolves them.
`rebrew verify --text` with an acknowledged raw link (`--raw-link` or the
configured `raw_link`) promotes RELOC to EXACT when the built image places the
function at its reference VA (link map function row from `--link-map` or the
`.map` beside the image; without a map, the `build check-text-placement`
object walk) and its linked bytes `[va, va+size)` equal the reference bytes,
unmasked. Linked EXACT is a byte match of identical linked bytes, not an
inference. Functions whose source is newer than the built image stay RELOC
(rebuild first). `--dry-run` and `--no-promote` skip these metadata writes.
Each verdict is written once: a promoted function never first records the
unlinked RELOC.

Promotion records the usual comparison inputs plus `linked_image` (path
relative to project root) and `linked_image_hash` (SHA-256 of the whole image)
in the function's `verification` table. A later `rebrew verify` or
`rebrew test` with object compare RELOC keeps EXACT while that evidence holds:
same source, header, compiler, flags, defines, context, and reference inputs,
and a regular file at `linked_image`, inside the root, still hashing to
`linked_image_hash`. A built image outside the project root is never promoted
(`kept_reloc` reason "built image outside the project"). Other object verdicts
(NEAR_MATCHING, STUB, ...) record as usual; a changed input or rebuilt image
with different bytes records RELOC until the next `verify --text --raw-link`.
A cached verdict is served for such a function only while the image hash
still matches.

```sh
rebrew verify --text --raw-link --built build/<target>
```

Output prefixes for unambiguous parsing:

| Prefix | Meaning |
|--------|---------|
| `[COMPILE_ERROR]` | Source failed to compile |
| `[MISSING_FILE]` | Source file not found |
| `[MISSING_SIZE]` | No stored SIZE: backfill with `--fix-sizes`, which also removes this status from rows that have a size |
| `[FAIL]` / `[xx.x%]` | Compiled but bytes differ (percentage = match) |

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILE` | path | none | Restrict to one source file (e.g. src/x/foo.c) for per-file CI gating |
| `--jobs` / `-j` | int | none | Parallel jobs (default: project.jobs, or 4, clamped at load to available CPUs) |
| `--compile-timeout` | int range (≥ 1) | none | Override the compile subprocess timeout in seconds for this invocation |
| `--summary` / `-s` | flag | `False` | Show summary table with STATUS breakdown and match percentages |
| `--compare` | flag | `False` | Compare against the saved baseline and detect regressions |
| `--no-cache` | flag | `False` | Recheck every selected function, ignoring saved verdicts; compiler objects may still be reused. The default reuses unchanged verdicts; a symbol-catalog change re-verifies every row unless `check_known_bindings` is set. |
| `--fix-sizes` | flag | `False` | Correct stored SIZE from the binary-derived size: stale sizes (false SIZE_MISMATCH) and missing sizes (MISSING_SIZE stubs, which rebrew test refuses) are both backfilled into metadata |
| `--dir` | path | none | Restrict to this subdirectory of reversed_dir |
| `--module` | str | none | Restrict to one module (e.g. GAME) |
| `--no-promote` | flag | `False` | Measure without updating managed function or data metadata. Reports and cache still save. |
| `--watch` | flag | `False` | Re-verify all sources whenever any .c file changes (terminal only; no --json) |
| `--skip-libraries` | flag | `False` | Exclude library-origin functions from verification. Game code only: source-built and statically linked library rows are left out of the compile and the count |
| `--prune-orphans` | flag | `False` | Prune orphaned metadata rows (earned results are preserved) before verifying, same scan as `rebrew orphans prune` |
| `--data` | flag | `False` | Byte-compare built .data/.rdata against the reference, per metadata symbol; image-only unless --functions, --text, or a source/scope selection is given |
| `--functions` | flag | `False` | Also compile and verify functions with --data or --whole-binary (the default when neither image-only check is selected) |
| `--built` | path | none | Built image (configured `raw_link` if set, otherwise `build/<target>`) |
| `--raw-link` | flag | `False` | Confirm --built is an unmodified raw link. Required for --data verdict writes and --text linked EXACT promotion unless --built matches configured raw_link. Postlink byte copies cannot establish these verdicts |
| `--link-map` | path | none | MSVC link map for the built image, defaulting to its adjacent `.map`. Data `EXACT` requires matching bytes at the reference VA. A map can establish `DISPLACED`. When it does for any symbol, a symbol that the map does not name and whose bytes differ stays `UNCHECKED`. Without a map, `--text` uses the object walk for placement. |
| `--text` | flag | `False` | Check .text function placement against metadata addresses (position-alignment gate). With an acknowledged raw link, a RELOC function placed at its VA whose linked bytes equal the reference becomes EXACT (linked EXACT) |
| `--whole-binary` | flag | `False` | Compare built binary against the reference: sections, exports, imports, resources, headers; image-only unless --functions, --text, or a source/scope selection is given |
| `--context` | path | none | C declarations to compile with every source (e.g. 'rebrew export context' output); each result records the context hash it was earned under |
| `--experimental-unshare` | flag | `False` | Experimental Linux namespace runner for 32-bit MSVC or Borland Wine; no Docker fallback |
| `--output` / `-o` | path | none | Write the JSON report to a file (explicit export; the --compare baseline lives in .rebrew/ and needs no flag) |
| `--instructions` | flag | `False` | With --json, add to each function compiled in this run whose rebuild is not EXACT its instruction-level comparison (as rebrew test --instructions) |
| `--graded` | flag | `False` | With --json, add graded_similarity, graded and the instruction counts to each compared row. Saved verdicts are not used |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml). |
| `--source-targets` | flag | `False` | Repeat this command for every target bound to the given source file. Unbound targets are skipped. Excludes --target and --all-targets. |
| `--dry-run`, `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

`--data` and `--whole-binary` are image-only and compile no functions; add
`--functions` for the function pipeline, which bare `verify`, `--text`,
`--context`, `--fix-sizes`, `--dir`, and source/scope selections already run.
JSON records `functions_checked`.

With `--source-targets`, FILE is a cwd-relative or absolute path (also under
`--root`); eligibility, skips and failure isolation follow
`test --source-targets`. It excludes target/all-target selection, watch, batch
filters, shared report output, orphan pruning and linked data/text/binary
checks; each selected target verifies its bound functions in that source.


### `rebrew skeleton`

`rebrew skeleton [OPTIONS] [VA]`

The stub signature follows the calling convention inferred from the
disassembly (thiscall → `__fastcall`/naked `__declspec(naked)` with `ret N`,
stdcall → `__stdcall` with N args). The window is the exact extent when it ends
on `ret` (or a jmp thunk ≤ 16 bytes), else `max(extent, 48) + 96` bytes, capped
at 256. A tail call forwards N/4 arguments when the jump target's name ends in
`@N`; an `@N` above 65,543 bytes (max `ret imm16` pop plus two fastcall register
words) is not a decoration, so the stub keeps a plain signature with a note.
When the resolved size is stale (extent runs past it; truncated discovery
entry), skeleton warns with the real extent and suggests
`rebrew binary asm show --size <extent>` / `rebrew test --fix-sizes`; JSON
carries `size_warning`.

A rerun that would rewrite identical content (single-VA file byte-equal, or
`--append` block already present) writes nothing, prints `PRESENT` and exits 0.
JSON: `"action": "already_present"` with `dry_run`, `file`, `va`, `size`,
`symbol`; single-VA adds `size_warning`, `test_command`, `diff_command`,
`replaced_backup` (`null`). An existing file with other content exits 2 without
`--force`. `--batch` skips, with a `SKIP` line, a VA whose name sanitizes to a
file this batch already wrote, even under `--force`.

A single VA already covered by a source writes nothing and exits 0; JSON
`action` `"none"`, `covered_by` (that source) and `message`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | none | Function VA in hex (e.g. 0x10003da0). Excludes --batch |
| `--name` | str | none | Custom function name. Excludes --batch |
| `--batch` | int range (≥ 0) | none | Generate N skeletons (smallest first; 0 generates none). Excludes a function VA, --name, --output, and --append (exit 2) |
| `--skip-fragments` | flag | `False` | (batch) Exclude entries whose first bytes look like data/fragments (no common function-start prefix); don't waste skeleton slots on non-code |
| `--min-size` | int | `10` | Minimum function size |
| `--max-size` | int | none | Maximum function size; unset means no upper bound |
| `--force` | flag | `False` | Overwrite existing files |
| `--append` | path | none | Append function to an existing .c file (multi-function file). Excludes --batch |
| `--decomp` | flag | `False` | Embed decompilation in skeleton |
| `--decomp-body` | flag | `False` | With --decomp: embed the complete validated C implementation |
| `--decompiler` | str | `auto` | Decompiler backend: auto, r2ghidra, r2dec, ghidra, kuna, m2c, angr |
| `--xrefs` | flag | `False` | Fetch cross-references from Ghidra and embed in skeleton |
| `--endpoint` | str | `http://localhost:8080/mcp/message` | ReVa MCP endpoint URL |
| `--output` / `-o` | path | none | Output file path. Excludes --batch |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

Complete decompiler bodies have no GA population size limit. The shared C gate
checks syntax, one definition, identity, declarations, directives, pragmas and
inline assembly; a rejection names the failing rule and keeps the output as a
comment. Renaming works on identifiers (comments and literals kept, recursive
calls updated). Extra GA seeds keep their 8K-character budget, which never
truncates the user's original translation unit.

### `rebrew lint`

`rebrew lint [OPTIONS] [FILES…]`

`--warnings-as-errors` also exits 1 on warnings; the report keeps both counts
separate, also with `--quiet`.

Project rules in `rebrew-project.toml` `[project.lint]`:
- `naming_convention`: "snake_case", "camelCase", or "none" (default)
- `brace_style`: "same_line", "new_line", or "none" (default)
- `indent_style`: "spaces", "tabs", or "none" (default)
- `max_line_length`: integer (default: 200)

Full code reference: [ANNOTATIONS.md](ANNOTATIONS.md) (11 E-codes, 25 W-codes; unassigned numbers are reserved, not emitted).

`rebrew lint` checks the source corpus: optional ADDRESS anchors and dedicated
metadata. **W028** flags a FUNCTION/STUB binding (qualified `MODULE.0xVA` row)
whose VA no longer has a function in the discovery inventory, or now points
*inside* another function's span (stale after a binary update;
LIBRARY/DATA/GLOBAL rows are excluded so import stubs and data labels never
false-positive). Not flagged: byte-matched (EXACT/RELOC) bindings, and ones
whose inventory host starts at a bound function ending at or before it
(discovery merged the two; the bindings tile the span). **W029** flags
per-function `cflags` (and matching `cflags_presets`) that only repeat the
inherited ladder; `--fix` drops them. **W037** compares each active-target data
row with its `name`'s definition in its owning `file` (an `extern` view for a
`span` row) and reports a byte-size disagreement with the
`rebrew data set --size` / `--type` fix. A tiled allocation (short leading
definition plus separately defined interior names and pads, each an `alias` row
in the same file whose `backing` names the allocation) is measured as the
contiguous run of those definitions; a hole is reported by address. **W038**
reports overlapping named rows within one module. **W039** reports a
`MISSING_SIZE` row that has a size. Environment/setup health
belongs to `rebrew doctor`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--fix` | flag | `False` | Remove redundant compiler flags and backfill SECTION metadata (W016) |
| `--quiet` / `-q` | flag | `False` | Only show errors, suppress warnings |
| `--pedantic` | flag | `False` | Warn on functions that have not been renamed yet to a meaningful name |
| `FILES` | path… | none | Specific files to check (defaults to all *.c in project) |
| `--summary` | flag | `False` | Print status/origin breakdown |
| `--warnings-as-errors` | flag | `False` | Fail on warnings and errors |
| `--dry-run`, `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

### `rebrew decompile`

`rebrew decompile [OPTIONS] ADDRESS`

Print one function's pseudo-C to stdout, or in text mode write it with
`--output FILE`. Backends are shared with `types recover`; prerequisites per
provider: the `kuna` executable, radare2/rizin plugins, ReVa MCP, or the
optional `m2c` decompiler (pinned Git dependency; MIPS/PPC/ARM/SH). A packaged
backend that cannot run here is refused up front (error kind
`decompiler_not_available`, naming what it lacks); `rebrew doctor` lists every
packaged backend's state from the same check. Ghidra endpoint:
`REBREW_GHIDRA_MCP_ENDPOINT`, else `http://localhost:8080/mcp/message`.

`--named` runs the **known-struct naming pass** (`rebrew.c_syntax.name_decomp`).
Decompilers type struct pointers as primitives (`int a1` +
`*(int *)(a1 + 0x10)`); the pass matches each anonymous pointer variable
against structs declared in the reversed sources and `library_*.h` headers and
rewrites it:

    unsigned int sub_1000d350(int a0,command_s *a1,char *a2)
    a1->field_10 = dat_10030b6c;      // was *(unsigned int *)(a1 + 0x10)
    v3->field_16 = v4;                // v3 = a1; alias inherits the match
    sub_1000b1c0(&a1->field_10);      // was sub_1000b1c0(a1 + 0x10)

A variable is typed only when at least one accessed offset is an exact
(non-padding) field of the smallest covering struct and every access falls
within its span; misaligned reads into `gap_*` padding stay as written. Loop:
`types recover` emits an anonymous layout candidate, you name the type (e.g.
`command_s`) in a header, `--named` applies it. `--json` returns
`{va, backend, named, applied, code}`; `applied` lists `{var, struct, offsets}`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `ADDRESS` | str | required | Function VA (hex, e.g. 0x1000d350) |
| `--decompiler` | str | `kuna` | Decompiler backend: auto, r2ghidra, r2dec, ghidra, kuna, m2c, angr |
| `--output` / `-o` | path | none | Write C to this file in text mode (default: stdout); JSON mode prints the result instead |
| `--named` | flag | `False` | Apply known struct names to the output |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

`--decompiler angr` (explicit only; needs `rebrew[prove]` in the Rebrew
environment) gives a second pseudocode view. Use Kuna for 16-bit NE images.

### `rebrew diff`

`rebrew diff [OPTIONS] SEED_C`

`--dry-run` requires `--fix-blocker` and previews the BLOCKER change. Watch
mode is terminal-only and rejects `--json` before project loading.
`--mismatches-only` keeps structural differences (`**`) and invalid
relocations (`XX`).

The seed is a `.c` path, symbol name, or hex VA; VAs and symbols resolve to
their source file (shared `resolve_source_arg`), as in `rebrew prove` /
`rebrew test`.

When the candidate is shorter than the target, `--json` adds `missing_tail`
(`count` / `first` / `last` target instruction of the not-yet-decompiled tail,
e.g. `{"count": 6, "first": "call 0x40cf26", "last": "ret"}`); the terminal
prints a matching hint.

Both sides are decoded at the function's VA, so a call or a jump shows the
address it goes to. In `--json` and CSV an address that has a name shows the name.
The operand of a relocation in the candidate has no address before linking and
keeps the number in its bytes.

`--fix-blocker --json` embeds a `blocker` outcome dict (`written` / `cleared` /
`text` / `delta` / `dry_run`), mirroring `rebrew diagnose near`'s
`blocker_written` contract. A blocker is cleared only when no structural rows
remain; structural rows no blocker pattern names (an `add` against a `sub`, a
missing tail) keep it, reported as `kept: true`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SEED_C` | str | required | Source file, symbol name, or VA (hex) |
| `--mismatches-only` / `-m` | flag | `False` | Show only structural (**) and invalid-relocation (XX) lines |
| `--register-aware` / `-r` | flag | `False` | Normalize register encodings and mark differences as RR |
| `--fix-blocker` | flag | `False` | Record BLOCKER metadata from the diff; required with --dry-run |
| `--format` / `-f` | terminal / csv | `terminal` | Output format: terminal, csv (mutually exclusive with --json) |
| `--ignore-lint` | flag | `False` | Continue even if source binding lint errors exist |
| `--watch` | flag | `False` | Watch the seed source and re-diff on every change (terminal only; no --json) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew init`

`rebrew init [OPTIONS]`

Packaged profiles use compiler images; pull or build the selected image before
compiling. `--link-tools-from` links a vendored host tree into `toolchain/` for
file access. See [compile backends](TOOLCHAIN.md#compile-backends).

A rerun where `rebrew-project.toml` exists writes nothing. It exits 0 only when
the project already defines `--target` with the same `--binary` and
`--toolchain` (the target's `[compiler] profile`, else the global one; not
compared under `--guess-compiler`); `--json` prints
`{"already_initialized": true, "path", "target", "binary", "toolchain"}` with
the project's values. A different request or an unparsable file exits 2 naming
what differs.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--binary` / `-b` | str | `program.exe` | Name of the executable binary file (an 'original/' prefix is accepted and stripped) |
| `--toolchain` | str | `msvc-6.0` | Compiler profile to use |
| `--guess-compiler` | flag | `False` | Auto-select the compiler profile from the target binary (diec → PDB → PE metadata → heuristics; prefers the 16-bit profile for DOS/NE binaries).  Requires the binary to be in place |
| `--install-wibo` | flag | `False` | Download optional tools/wibo for host-only plugin toolchains |
| `--write-completions` | flag | `False` | Write bash/zsh/fish completion scripts into completions/ |
| `--link-tools-from` | path | none | Directory containing vendored toolchain trees, e.g. /opt/toolchains. Skips profiles with no host tree |
| `--refresh-agents` | flag | `False` | Rewrite the generated scaffold (AGENTS.md, PRINCIPLES.md, .agents/skills/) from rebrew-project.toml and exit; `--dry-run` previews drift without writing or pruning |
| `--check` | flag | `False` | Report generated-scaffold drift (AGENTS.md, PRINCIPLES.md, .agents/skills/) against the packaged sources instead of writing; exit 1 when any file differs |
| `--wizard` / `--no-wizard` | flag | `True` | Run the interactive onboarding wizard (TTY only, off under --json).  Only parameters not passed on the CLI are prompted |
| `--target` / `-t` | str | `main` | Target name for the initial binary |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew intake`

`rebrew intake [OPTIONS] BINARY`

One-shot onboarding (automates the `rebrew-intake` skill): compiler detection,
function discovery, STUB/blocker scaffolding. FLIRT signatures need a separate
`rebrew library scan-signatures`; the coverage document a later
`rebrew coverage export --output snapshots/`.

Exit 2 when no discoverer yields **any** function, so a missing rizin or an
analysis timeout never passes as an empty onboarding. The scaffold is still
created; fix rizin or register another plugin and re-run. With `--json` the
error kind is `no_functions`.

For repeat discovery, pass the configured target name and its existing binary
under `original/`; a different input can replace the reference copy before
discovery finishes. Successful discovery replaces the default inventory and may
remove obsolete generated stubs and their metadata rows. See
[repeat discovery](ONBOARDING.md#repeat-discovery).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | required | Path to the target binary (copied into original/) |
| `--toolchain` | str | none | Compiler profile (default: auto-detected) |
| `--target` / `-t` | str | none | Target name (default: binary stem) |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew status`

`rebrew status [OPTIONS]`

Progress without compilation, with the same accounting as the `coverage` frame
in `todo` JSON. The terminal shows these independent measures when their
inputs exist:

| Measure | JSON | Denominator |
|---|---|---|
| Whole-file agreement | `file.similarity_pct` | Longer of reference and built image; bytes compared at the same file offsets |
| NE content overlap | `file.content.pct` | Reference bytes in runs of at least `file.content.window` bytes (the target's `content_window`) found at any offset in the built image; `binary ne-compare`'s `content_bytes`. NE targets only; absent, with a warning, when either image is over 2 MiB (`rebrew.status.collect.NE_CONTENT_MAX_IMAGE_BYTES`) |
| Accounted executable bytes | `byte_coverage_pct` | Virtual `.text` size. Matched functions, library attributions, and alignment fill count. |
| Stored data verification | `data.byte_pct` | File-backed `.data` + `.rdata`. The verified bucket includes `EXACT` and `VERIFIED` bytes without conflicting verdicts. |

Never add these percentages or treat stored verdicts as a fresh build check.
Whole-file agreement uses configured `raw_link` or `build/<target>`; a missing
configured image is reported, never substituted. Without configured
`raw_link`, a missing `build/<target>` omits the file score; other targets'
images are never substituted. `.bss` has no file bytes and appears as symbol
counts/virtual-layout work.

The overlap warning concerns stored byte verdicts, independent of the C type
checks in `rebrew data list --conflicts`. Bytes of a VERIFIED object inside a
larger DRIFT layout span count as unverified, without alleging a type
disagreement. The symbol table counts each record's verdict; the byte table
counts each initialized address once.

Function `coverage_pct` counts source presence; `matched_pct` counts
EXACT/RELOC. Rows of kind `LIBRARY` or in a configured external module leave
those denominators, appear as `library_identified` (and the separate
`Library functions` count), and still add bytes to accounted `.text`; sourced
ones stay compilable. Exclusion follows attribution, not code origin: vendored
code tracked as `FUNCTION` stays counted, so set a confirmed vendored row's
`kind` to `LIBRARY` through `rebrew.metadata.functions`, never by hand.

The terminal leads with `Linked file` (linked-file percentage), then
`Code account` (`byte_coverage_pct` of virtual `.text`), distinct measures; the
file block notes an on-disk `.text` larger than its virtual size. Game function
counts list the total, EXACT/RELOC matched, sourced (when different), and
no-source counts. Library rows, including a `LIBRARY` row whose `file` lies
outside the reversed tree (e.g. vendored zlib), stay out of that total but in
the code account. With known `.text` size the status table lists counts and
bytes, no per-status percentage; without per-status bytes it falls back to
`Count %`. Sourced functions with no status in metadata or the verification
cache default to `STUB`. The data byte percentage covers initialized `.data`
and `.rdata`; the symbol table beside it is a count including `.bss` and prints
no second percentage while the byte percentage shows.

`decompiled_pct` excludes matched `source = "naked"` assembly reconstructions;
when any are matched the terminal prints `N/M functions decompiled`. JSON
`naked_matched`/`naked_bytes` count them and are already inside the matched
counts and `matched_bytes`. `source_files` counts source files scanned under
the reversed tree. `library_bytes` (every library row's extent),
`library_verified` and `library_verified_bytes` (rows/bytes a trusted verdict
matched) are filled only under trusted coverage (coverage report, ops worker),
where a library row matches only with a trusted verdict; `rebrew status`
reports all three as 0. `library_verified_bytes` is inside `matched_bytes`;
never add it. `Verify cache` prints `N/M matched` over cached
game-function verdicts, including older ones kept by scoped runs; its
timestamp is the cache's last modification, not per-function. PROVEN is
semantic evidence and earns no byte-match credit.

Executable accounting reconciles as:

```text
matched_bytes + unmatched_bytes + padding_bytes + unattributed_bytes = total_text_bytes
accounted_text_bytes = matched_bytes + padding_bytes
```

`matched_bytes` includes library attributions. `status_bytes` partitions
function extents by effective status plus LIBRARY, NO_SOURCE, and
UNVERIFIED_TAIL (discovered native bytes beyond the compared source body;
unmatched, overlapping source definitions counted once). Alignment fill in such
a tail counts as padding; `unverified_tail_ranges` lists the remaining tail
bytes and `unattributed_ranges` the remaining non-padding gaps, as VA/size
objects. Sourced functions use the annotated SIZE that verification compares;
library rows use the larger of annotated and discovered extents, so discovery
stopping at an early return leaves no branch unattributed. Spans stop at the
next actual function start and at section bounds; switch arms do not split a
function. Padding is CC/90/00 runs at gap edges, not zero bytes inside unknown
code. Without `.text`, the terminal falls back to the matched-function ratio.
The shared status/todo loader rejects anonymous, unannotated x86 inventory
spans under 16 bytes of only NOP/INT3 ending at the next aligned start; they
count as padding, not pending functions. Named or exported functions and source
bindings are kept.

Data JSON has symbol counts (`verified`, `drift`, `unchecked`, `total`,
`sections`) and disjoint `bytes` buckets (`drift`, `unchecked`, `verified`,
`untracked`) summing to `total_bytes`. Overlaps count once: drift over
unchecked over verified. `conflicting_verified_bytes` reports VERIFIED spans
excluded by another verdict. Unknown complete extents claim no guessed bytes.
Covers the active target and its library modules, not other targets in the
shared data store.

`file.matched_bytes + file.unmatched_bytes = file.total_bytes`. `file.sections`
attributes the same-offset comparison to reference sections and headers/other;
extra or missing built bytes stay unmatched. File agreement also catches
layout/header differences function matching misses.

Statuses use the effective verify-cache overlay; see
[STATUS display precedence](METADATA.md#precedence-rules-who-wins-on-conflict). JSON `verify_cache` includes
`overrides`, `missing_size`, and `effective_matches` (register-only residue).
`last_verify.library_passed` / `library_total` keep library checks visible
outside reversing progress. `last_verify.stale` flags source/function metadata
newer than the cached run; full input/evidence freshness belongs to integration
health. Unavailable byte measurements are omitted or null, never zero.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

### `rebrew todo`

`rebrew todo [OPTIONS]`

Actions rank by affected byte extent, descending; estimated effort
(`roi_score`) breaks ties, so small deltas and small functions never outrank
larger unresolved work for looking easier. Setup comes first, then unfinished
work, then linked-match audits (`exact-only`, `postlink-mangled`), then
documented work. `Impact` / JSON `impact_bytes` is affected
scope, not expected newly matched bytes or effort. Unknown extents contribute
zero. Code and data keep separate coverage denominators.

Compile errors in one translation unit collapse to one action whose impact is
the union of that file's unfinished function extents (overlapping aliases
counted once); `affected_functions` counts unfinished definitions. Other code
actions report one affected function, data actions zero. Declared externs are
reference hints, not proof of a blocked caller.

`improve-match` items whose blocker came from
`rebrew diagnose near --fix-blocker` carry a `mutations` array in `--json` (GA
operators to try next) and a `[try: ...]` terminal hint.

`extract-error` also reports managed C identities whose source file or
definition is missing; restore or repair the named source before testing. These
items keep the stored name and blocker, never suggest a new skeleton, and are
not source coverage; a cached match cannot establish an absent definition.

Two categories report the gap to a build identical straight out of the
toolchain, so a 100% byte-matched project still lists work instead of
"no action items":

- `exact-only`: a `RELOC` function, identical only after relocation masking.
  Closing it means `EXACT`; the no-masking oracle is `rebrew test <VA> --linked`.
  When the whole raw link is already byte-identical,
  `rebrew verify --text --raw-link` records them as linked EXACT in one run.
- `postlink-mangled`: a function whose `build/<target>` bytes differ from the
  pre-postlink `raw_link` image (a `rebrew build postlink` fixer supplied
  them). Detected only when the target configures `raw_link`.

Both score 0, below every open item; the coverage header counts them
(`RELOC: N · E identical straight from the toolchain`).

`Match %` rounds down to one decimal, so a near miss never reads 100%.

With virtual `.text` known, the bar is the code account (matched functions,
identified libraries, alignment padding), the percentage `rebrew status`
prints; below it is the count `N/M functions matched`. The title says
`of .text` or `of functions` and lists every status with a count; EXACT,
RELOC, PROVEN, NEAR_MATCHING, and STUB show even at zero. JSON:
`coverage.pct_matched` is the function ratio; `coverage.byte_coverage_pct` the
code account, or null when `.text` was not measured; `coverage.statuses`
counts each covered function once; `documented` counts STUB, SIZE_MISMATCH, and
NEAR_MATCHING rows marked non-targets; `coverage.ghidra_funcs` equals `rebrew status`'s
`functions.total` (tracked rows plus discovered functions, minus library rows
and switch arms); `total_items` (also `total`) counts every action before
`--offset` and `--limit`; `count` is the returned page length.

`start-data` is the unchecked data lane after skipping import slots, BSS, and
zero-fill tails, unlike the status data table, which counts every named
symbol. An unknown data spelling is unchecked in both.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--limit` / `-n` | int | `20` | Number of items to show (0 = none) |
| `--offset` | int | `0` | Skip this many items before listing |
| `--fields` | str | none | Comma-separated JSON item fields; envelope fields are always included |
| `--category` / `-c` | str | none | Filter by category (fix-delta, start-function, compile-error, ...) |
| `--stats` / `-s` | flag | `False` | Show coverage stats header |
| `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

### `rebrew doctor`

`rebrew doctor [OPTIONS]`

Exits 0 when every check passes, 2 when any check fails. A failing check is
a missing prerequisite, an unreadable config, or an unusable toolchain, so it
never returns the 1 that a byte mismatch produces.

Checks: project toml, target binary, arch/format, toolchain alignment
(diec → PDB → PE metadata → heuristics), CRT linkage, optimization level, compiler +
CL.EXE reachability, runner, include/lib paths, function list, source dirs,
FLIRT signatures, Ghidra sync, optional tools (angr/claripy), metadata
files, and shared-source setup (multi-target projects warn when
`src/shared` is missing or disabled; skipped on single-target projects).
The **Function bindings** check warns about function records whose source's
`ADDRESS` anchor names another function, by `MODULE.0xVA` key: every read skips
such a record (logging its key once per command or op call), and
`rebrew.retained_source_operation` refuses `400 invalid-project-config` when its
operation reads one. Re-running `rebrew intake`
repairs a generated stub whose record holds a name that is no identifier.
Otherwise `rebrew doctor` is environment health only; source-corpus checks
(source bindings, VA-vs-function-list consistency) live in
`rebrew lint`.  16-bit-only checks (e.g. Delphi 1.0) only appear on
x86_16 targets.
The **Runner** check treats wine as the compatible default. When wibo is
also present it notes that fact on a passing check: it does **not**
recommend switching (`runner = "tools/wibo"`), because wibo fails on some
tools. For image-backed profiles the host runner config is obsolete;
`rebrew toolchain install-wibo` downloads only and leaves `compiler.runner`
untouched. For an image-less (host-only plugin) profile it also rewrites
`compiler.runner` to `tools/wibo` in `rebrew-project.toml`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew schema`

`rebrew schema [COMMAND...]`

Print the clispec 0.3 JSON document for this CLI. The document is JSON on
stdout and does not read a project, a credential, or the network. A command
path keeps that command and any command under it.

Run `make cli-contract` to check help, schema declarations, and JSON behavior.
The reference documents are the [CLI Spec 0.3 candidate](https://clispec.dev/)
and the [Command Line Interface Guidelines](https://clig.dev/).

`global_args` are `--output`/`-o` (`auto`, `text`, or `json`; default `auto`),
`--verbose`/`-v`, `--quiet`/`-q`, `--version`/`-V`, and `--no-input`. `--json` is not in
that list. It is an argument of each command that declares it.
`rebrew -o text <command> --json` stays text.

The schema declares effects on full command paths. Commands with optional
writes, such as `binary forms --pack-res`, `lint --fix`, and
`match solutions --restore`, are `non_idempotent`. The schema assigns the
same conservative default to third-party commands. Artifact output, such
as `coverage progress-svg` on stdout, declares its media type. Some older
reports still have permissive stdout schemas and retain their existing
JSON keys. A shared error exit code means callers should read the error kind.

A negative boolean spelling is the `negative` field of the positive parameter,
not its own argument: `--no-wizard` (`init`), `--no-copy` (`cfg target add`),
`--no-annotate` (`binary asm show`), `--no-compare-obj` (`match run`), and
`--no-seed-solved` (`match batch`).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `COMMAND` | str | none | Command path to include. Matching commands and their children are kept. |

`schema` has no `--json` flag (passing one exits 2), and its document stays
JSON under `-o text`.

### `rebrew prove`

`rebrew prove [OPTIONS] [SOURCE]`

`--watch-va` always reads hexadecimal addresses, including bare digits; `0x` is
optional. Watch mode is terminal-only and cannot be combined with `--json`.

Prove semantic equivalence of an eligible function via angr symbolic execution + Z3 constraint solving. Requires the optional `angr` dependency (extras: `rebrew[prove]`; `make setup` syncs `--all-extras`). The source argument accepts a `.c` path, a symbol name, or a hex VA (resolved via the shared `resolve_source_arg` helper, like `rebrew diff`).


Single-function mode accepts effective `NEAR_MATCHING`/`SIZE_MISMATCH` from
metadata or the verify cache, or a `STUB` with nonempty `BLOCKER` or nonzero
`BLOCKER_DELTA`. `--all` selects stored NEAR_MATCHING/SIZE_MISMATCH candidates
with known sizes; it does not select blocker-documented STUBs.

A successful whole-function symbolic comparison can record `PROVEN`,
including for `SIZE_MISMATCH`. Both executions must cover their feasible
paths through modeled returns. A timeout, loop cutoff, unresolved exit,
execution error, or unsupported signature leaves equivalence unproven.
A distinguishing input reports differing register or memory values.
Both outcomes preserve the stored STATUS. If the compiled object already
matches, the preliminary whole-function byte check can record `EXACT` or
`RELOC` before symbolic execution.

String import models read bounded, initialized strings through concrete
addresses. Supported CRT imports include `strlen`, `wcslen`, `strrchr`,
`strspn`, `strcspn` and `strpbrk`, including leading-underscore spellings.
Win32 `lstrlenA` and `lstrlenW` use stdcall. Missing terminators or unresolved
inputs leave the modeled call inconclusive.

A call to an import with no model leaves equivalence unproven and names the
import (`Beep is an import prove has no model for`), whether it goes through
the IAT slot or the import's jump thunk: what the import writes or changes is
unknown. Imports that write through a pointer argument, run window code, or
have an effect outside process memory the prover cannot compare (a file, the
registry, a message queue, the last-error value, a DLL load, a closed handle, a
device context, a global memory lock: `SendMessageA`, `DeleteFileA`,
`RegSetValueExA`, `LoadLibraryA`, `CloseHandle`, `GetDC`, `GlobalUnlock`)
are refused the same way, as are the frees (`HeapFree`, `VirtualFree`,
`LocalFree`, `GlobalFree`, `free`): the prover does not track which blocks are
live. The allocators (`HeapAlloc`, `HeapReAlloc`, `GlobalAlloc`,
`GlobalReAlloc`, `LocalReAlloc`, `VirtualAlloc`, `malloc`, `calloc`, `realloc`)
return a pointer or NULL, so a function's allocation-failure path is compared.
`LocalAlloc` and `GlobalLock` return a zeroed 256-byte block or NULL.

`InitializeCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection` and
`DeleteCriticalSection` write the first four bytes of the section they are
passed: the same calls in the same order on the same section leave equal
memory, and another section, order, or an extra or missing call differs. Pass
the section's address to `--watch-va` to compare it. The value stands for the
section's state and is not Windows' `CRITICAL_SECTION` layout.

The x86-32 prover supports cdecl, stdcall (including WINAPI/CALLBACK/APIENTRY),
fastcall and thiscall. Pointers, arrays, callbacks and 8/16/32/64-bit integer
parameters use their ABI slots. Qualified thiscall supplies the implicit
receiver. Unqualified thiscall needs an explicit receiver pointer. Use `(void)`
for zero arguments. Variadics, by-value aggregates, unresolved typedefs,
plain `char` with unknown signedness, floating-point values and unsupported
attributes or calling conventions leave equivalence unproven.

Integer results compare AL, AX, EAX or EDX:EAX according to return width.
Pointers compare EAX. A 64-bit integer return (`long long`, `__int64`,
`int64_t`, `uint64_t`) enables EDX automatically. `--check-edx` forces
an EDX comparison for other non-void results.

A function can pass the return-register checks while its memory effects differ.
Pass `--watch-va` (repeatable) or set `prove_constraints.watched_vas = [0x...]`
in function metadata to compare the first four bytes at each watched address.
An address mapped on only one side counts as a difference. Void functions
require at least one watched address and skip return-register comparison.
Keep the watched set below ten addresses to limit Z3's workload.

Use `rebrew prove my_func --suggest-watch --json` to find candidate addresses,
including for void functions. Review the global names and offsets before
passing `--watch-va`. Unobserved writes can still occur. Suggestions never
promote a status or record a counterexample.

`--start-offset` and `--end-offset` slice one function. A slice that proves
equivalent is reported (`slice`, `action: "none"`) and writes no STATUS:
PROVEN is the whole function's equivalence. A non-zero offset
combined with `--all` exits 2. A zero offset is the full function and is
accepted with `--all`. `--ceiling` and `--max-delta` require `--all` and
exclude each other. Either flag without `--all`, or both flags together,
exits 2. These rejections happen before symbolic execution.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | none | Source file, symbol name, or VA (hex) (omit with --all) |
| `--all` | flag | `False` | Every eligible NEAR_MATCHING or SIZE_MISMATCH function in the selected target. Does not select other targets. |
| `--ceiling` | flag | `False` | With --all, restrict to GA_CEILING functions. Requires --all. Excludes --max-delta (exit 2) |
| `--max-delta` | int | none | With --all, cap recorded blocker_delta in bytes. Requires --all. Excludes --ceiling (exit 2) |
| `--timeout` | int | `60` | Seconds before giving up |
| `--loop-bound` | int | `10` | Max loop iterations for angr |
| `--start-offset` | int | `0` | Start byte offset within one function (0-based). Excludes --all when non-zero (exit 2) |
| `--end-offset` | int | `0` | End byte offset within one function (0 means the full function). Excludes --all when non-zero (exit 2) |
| `--check-edx` | flag | `False` | Also compare EDX register (forced on when return type is 64-bit) |
| `--watch-va` | str (repeatable) | none | Also compare 4 bytes of memory at this VA (hex, repeatable; adds to prove_constraints.watched_vas) |
| `--suggest-watch` | flag | `False` | Report candidate four-byte watches from observed writes to known globals on either side and list unresolved destinations. Diagnostic only. Supports `--all` and bypasses single-function status admission. |
| `--stub-thunks` | flag | `False` | Stub every absolute thunk address the compiled blob references via DIR32 (including thunks LIEF did not list as imports), seeding both sides' IAT slots so indirect thunk calls terminate instead of dead-ending the CFG at address 0 |
| `--watch` | flag | `False` | Watch the source and re-prove on changes. Terminal only. Excludes --json and --all. |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew recommend`

`rebrew recommend [OPTIONS]`

Deterministic project advice across lanes (read-only by default):

| Lane | Kinds | Source |
|------|-------|--------|
| TU layout | `merge`, `split`, `move`, `flag-split`, `fix-sizes`, `cluster-fill` | `cu-map` clusters vs source files; merges carry the exact `rebrew source merge ... --consolidate` command, CFLAGS-divergent merges flagged to reconcile first; `flag-split` fires when one file mixes per-function flag sets; `fix-sizes` points at unsized functions; `cluster-fill` skeletons unreversed VAs inside a reversed cluster via `--append` |
| Hygiene | `link-order`, `orphans`, `matched-orphans`, `lint-fixable`, `lint-errors`, `duplicate-globals`, `stale-addresses`, `shared-twins`, `foreign-sources`, `data-drift`, `start-data`, `build-check`, `stale-cache` | CMake VA-order drift, prunable metadata orphans (matched held back), matched orphans needing repaired source bindings, `lint --fix` repairs (W029/W016), E-code errors per file, W021 global collisions, W028 stale bound addresses, identical per-target twins for `rebrew source merge --shared`, files excluded from this target's build, DRIFT/unchecked data symbols, stale build/ flags, sources newer than verify cache |
| Next | `stub-sort`, `verify-failures`, `missing-externs`, `default-names`, `backfill-blockers`, `next-action`, `merge-sweep` | Unannotated inventory functions, COMPILE/EXTRACT/MISSING_SIZE cache failures, undefined extern callees, decompiler default names, bare STUBs, highest-impact `todo` item pointer, `rebrew match partitions --dry-run` when partitions unproven |

`--apply` runs only the safe mechanical lanes (`lint --fix`,
`rebrew build link-order --apply`, `orphans prune`, `rebrew source merge --shared` twins);
TU merge/split/move stay advisory. Only children exiting 0 without exception are
recorded; failures are reported (`failed` under `--json`) and the command exits
with the highest child status (a missing status, or an exception on status 0,
counts as 2). The shared-twins lane runs `source merge --shared --force` (no stdin
read); each twin group merges into a new `<first file stem>_twins.c` in `shared_dir`
(numbered past existing files, never replacing one), and fails with status 2 when
`shared_dir` is unset.

`--json` prints `recommendations` rows: `kind` (lane), `cluster_id` (`cu-map`
cluster, twin group for `shared-twins`, else `-1`), `confidence`, `functions`
(`va`, `name`), `files`, `evidence`, `command` (empty when nothing runs) and
`applyable` (whether `--apply` runs it). `--offset` / `--limit` page the list;
JSON keeps `count` as the unpaged total and adds `offset`, `limit`, and
`truncated`. The table puts errors first, then the higher confidence, and shows
a merge as a count and an address range; `--json` keeps the lane order and lists
every address. `--apply` still acts on every recommendation (paging is display-
only). `--apply --json` prints `applied`, plus `failed` when a child failed;
each entry is the child command line with its exit status.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--category` / `-c` | tu / hygiene / next | none | Filter lanes: tu, hygiene, next |
| `--min-confidence` | float | `0.0` | Skip TU clusters below this confidence |
| `--apply` | flag | `False` | Auto-fix safe lanes (lint, link-order, orphans, twins). Records children that exit 0. Exits with the highest child status. Twins merge passes --force |
| `--limit` | int | none | Maximum recommendations to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many recommendations before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Source

### `rebrew source`

`rebrew source [OPTIONS] COMMAND [ARGS]…`

Organize C sources, update identities through dedicated metadata writers, import related sources, and inspect source structure. Most transformations write by default and support `--dry-run`; `import-splat` previews by default and writes with `--apply`.


Use `rebrew source <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew source consolidate` | Fold source evidence into the format-3 function metadata store (preview with `--dry-run --json`, apply with its `--expected-digest`). |
| `rebrew source units` | Inventory native source-path strings and bounded direct references. |
| `rebrew source findings` | Find prior documented findings mentioning a native address or address range. |
| `rebrew source clear-cflags` | Clear a saved per-function CFLAGS override through the locked writer (`--dry-run`, `--json`, `--va`, `--target`); use `diagnose config` to inspect effective flags. |
| `rebrew source register` | Register address-only source bindings, or a support file purpose, in metadata. |
| `rebrew source anchors` | Materialize ADDRESS comments for existing canonical bindings. |
| `rebrew source rename` | Rename a function, global, type or struct member and update every reference. |
| `rebrew source rename-batch` | Run a list of renames in one process, each line one `rebrew source rename`. |
| `rebrew source fix` | Fix the parts of decompiler output that a C compiler rejects. |
| `rebrew source inline-strings` | Inline string-literal globals from the reference binary: s_<hint>_<ADDR> placeholders and g_<hex> externs bound to storage_kind = "literal" data rows. |
| `rebrew source document-unmatched` | Write a STUB skeleton and a blocker for every function without source. |
| `rebrew source graph` | Print the call graph of the project's functions. |
| `rebrew source security` | Scan C sources for unsafe API use (unbounded copies, format strings, command execution). |
| `rebrew source split` | Split multi-function C files into single-function files. |
| `rebrew source merge` | Merge single-function C files into one multi-function file. |
| `rebrew source import-related` | Import matched functions from another target (same code, different VAs). |
| `rebrew source import-splat` | Seed a Rebrew project from splat YAML: names, layout, and metadata. |
| `rebrew source rehome` | Point function and data rows at the source file that now defines them. |
| `rebrew source drop-dead-casts` | Review redundant C casts across compiler contexts. |
| `rebrew source simplify` | Review typed C expression simplifications. |
| `rebrew source check-readability` | Audit changed C lines for redeclarations and raw pointer casts. |
| `rebrew source review-fixes` | Review Clang-Tidy fixes or a unified patch before verified apply. |
| `rebrew source check-symbol-rewrites` | Check new external symbol uses after C preprocessing and compilation. |
| `rebrew source symbolize` | Rewrite raw (T *) 0xVA casts to the data symbols the reference relocates. |
| `rebrew source document-assembly` | Record target-scoped original assembly evidence for a named C definition. |
| `rebrew source binding` | Review and apply target-scoped source retirement or rebinding. |
| `rebrew source organize` | Review all-target TU organization and compare complete PE raw artifacts. |

### `rebrew source anchors`

`rebrew source anchors [OPTIONS] FILES...`

`rebrew source anchors FILE... --dry-run --json` previews optional address
comments for existing canonical bindings across all modules. Apply only the
reviewed input digest with `--expected-digest`; ambiguous definitions are refused.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILE...` | path… | required | Source files with existing canonical bindings |
| `--expected-digest` | str | none | Reviewed preview input digest; required to apply |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew source units`

`rebrew source units [OPTIONS]`

Inventory native source-path strings and their direct instruction references,
with bounded attribution, shared bindings and conflicts. Unauthenticated jump prefixes and section-linear references cannot claim owners.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--limit` | int | none | Maximum paths to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many paths before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source findings`

`rebrew source findings [OPTIONS] ADDRESSES…`

`rebrew source findings VA [END] --window N --context N --doc PATH --json` finds
prior documented findings mentioning a native address or range. It searches project
documentation (default `docs/**/*.md`) without target filtering; `--root` selects
another project. `--offset` / `--limit` page the hit list; JSON keeps `count` as
the unpaged total and adds `offset`, `limit`, and `truncated` for the page in
`hits` (alongside `vas` and `window`).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `ADDRESSES` | str… | required | Native address, or the endpoints of a range |
| `--window` | int range (≥ 0) | `0` | Widen the address span by this many bytes |
| `--context` | int range (≥ 0) | `0` | Include this many surrounding document lines |
| `--doc` | path (repeatable) | none | Document to search (repeatable; default: docs/**/*.md) |
| `--limit` | int | none | Maximum hits to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many hits before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json` | flag | `False` | Output results as JSON |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml). |

### `rebrew source consolidate`

`rebrew source consolidate [OPTIONS]`

Preview the migration from format-2 `rebrew-functions.toml` and optional
`rebrew-source.toml` with `--dry-run --json`; review the counts and `input_digest`,
then apply with `--expected-digest DIGEST`. The selected target chooses the metadata
root (shared roots migrate once). Function rows, verdicts, assembly hashes and
support purposes move into format-3 functions, then the retired source store is
removed; data stays format 2. Stale digests and conflicting existing source
sections refuse without writes; ordinary readers never fall back to the retired store.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--expected-digest` | str | none | Reviewed preview input digest; required to apply |
| `--target` / `-t` | str | none | Select the configured target's metadata root |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew source register`

`rebrew source register [OPTIONS] [SOURCES]...`

Register optional `ADDRESS: MODULE 0xVA` comments immediately above the next C
function definition, variable or constant in canonical metadata (functions format 3;
data format 2); stacked targets bind one declaration. Without SOURCES, scan configured
sources and headers. The full selection is validated, then written once; existing
fields and verdicts are preserved. Registering functions and data together needs one backend
that can roll back both writes (SQLite/PostgreSQL: a transaction; TOML: restores the
previous store files when a write raises). With one source, `--support REASON` records
a target-scoped file purpose in `rebrew-functions.toml` under `[source.files]`. Old
source blocks and older store formats are rejected.
See [source addresses](ANNOTATIONS.md).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCES` | path | none | Sources to register in one write (default: configured sources and headers) |
| `--support` | str | none | Record a reason for a support file without a native address |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source rename`

`rebrew source rename [OPTIONS] TARGET_IDENT NEW_NAME`

Renames a function, a global (`--data`), a type (`--type`) or a struct/union
member (`--field`) across every source and header, plus its bound metadata rows.
The whole rename is planned first; any refused part means nothing is written.

Rerunning a landed function rename succeeds without writing when a metadata row
ties the old name to the definition now carrying the new name (JSON adds
`already_named: true`). Without a row, a rerun after the old name is gone is
refused like a mistyped name.

Moves and owner-row updates need a coordinated TOML or SQLite transaction; other
backends are refused for them. Moving a file with type bindings is refused until
those bindings can be reviewed and revalidated at the new path. A concurrent source
replacement is preserved, with any staged original retained for reconciliation.
This is exception recovery, not crash recovery or isolation from open editor handles.


Choosing the symbol:

- With `NEW_NAME` set to `MODULE.0xVA`, bind an unbound placeholder's declarations
  and references to that existing function's C name, explicitly asserting that
  they identify it; its definition, identity and verification stay unchanged. The
  destination needs one external source definition or a managed `LIBRARY` identity
  naming a library inventory header; a library binding creates no replacement body
  and establishes no build provider. Placeholder definitions or identities, and
  conflicting variables, types, statics or macros in affected files, refuse before
  any write. `--file` and `--all-modules` do not apply.
- `TARGET_IDENT` for a function is a name, symbol, file, VA (active target) or
  `MODULE.0xVA` (any module). For `--data` it is a name, VA or `MODULE.0xVA`.
  A name with rows in several modules prefers the active target's row.
- A name the active target has no row for is renamed at source level: its
  definition (one per project, or every one with `--all-modules`), every
  declaration and use, and other modules' rows bound to it (e.g. a function
  compiled into a target but discarded there).
- `MODULE.0xVA` of a managed `LIBRARY` row without a C definition renames that
  identity through the metadata owner (inventory headers carry no inline state or
  placeholder definitions). Native symbol decoration is preserved; only the
  selected module's rows count as collisions.

Modules and shared sources:

- One `.c` definition is one symbol. Every row (any module) whose `file` is that
  source and whose name is the old name is bound to it and follows the rename. A
  row-level rename carrying other modules' rows refuses and lists them until
  `--all-modules` acknowledges them; no row is left naming a vanished symbol.
- Same-named definitions in other files (per-target twins such as
  `GOLDTL.<name>.c`) keep their name and references; the output notes the rows
  left alone. `--all-modules` renames every definition.
- A reference is attributed by the modules whose rows bind its file. While another
  definition exists, a header, a row-less file, or a file built into targets
  linking different definitions cannot be attributed; the rename refuses with the
  file list.
- A `static` definition renames only within its own file.
- Function and global renames also update exact native symbols in each affected
  target's `layout/<target>/**/*.rsp` linker response files (`/INCLUDE`,
  `/ALTERNATENAME` and `/EXPORT` internal bindings), leaving exported public names,
  decoration, qualifiers and unrelated paths unchanged. Previews list these as
  `linker` edits; a write failure restores them with the C sources. Explicit
  placeholder binding can repair a remaining linker reference with no C reference
  left. Response files outside the project refuse before any write.

Syntax rules:

- Only whole identifiers are rewritten, classified by tree-sitter after
  calling conventions, `__declspec` and inline assembly are blanked for the
  parse (assembly operands that name a global are still renamed). String and
  character literals are never rewritten; comments only with `--comments`.
- A function or global rename leaves struct members, goto labels, struct tags
  and a macro's own name alone; macro bodies are renamed outside literals and
  member accesses.
- A type rename rewrites tags and typedef names, casts, `sizeof` and macro
  bodies, plus the `type` of data rows and function `locals` naming it. A typedef
  name also declared as a variable or function is refused.
- A member rename resolves each access (`p->m`, `a[i].m`, casts, member
  chains, function returns, designated initializers, `offsetof`, and
  `name.m` in a macro body) to its struct. If no other struct has a same-named
  member, every access is renamed; otherwise an access of unresolvable type
  refuses the rename and is listed by `file:line`.
- The new name must be a non-keyword C89 identifier. A name already used as an
  identifier, macro, type, member of the same struct, or by any function or data
  row is refused.

Writes and output:

- Sources are written first; if a write or the file move fails, every written
  source is restored and no row changes. Rows then change through the locked
  writers (`updated_by = "rename"`). A data row whose `name` or `type` changes
  loses its stored verdict; re-run `rebrew verify --data`.
- `--dry-run` prints every edit as `file:line:column role`, every row change
  and the file move. `--json` returns `files[].edits[]`, `rows[]` (`store`,
  `module`, `va`, `old`, `new`), `move`, `notes`, `files_updated` and
  `dry_run`; a function rename also returns `module`, `va` and `new_symbol`.
- BinSync struct artifacts are projected from the sources, so the next
  `rebrew sync push` exports a renamed member or `struct.<new>`; a state dir
  keeps its `struct.<old>` artifact until it is removed there.
- `rebrew data set --name` changes only the row; use `--data` here to rename
  the source symbol with it.

`rebrew source rename MODULE.0xVA NEW --shared-definition --dry-run --json` scopes
acknowledgement to rows sharing the selected source definition. Independent
twins remain separate; `--all-modules` retains its wider meaning. For
same-file conditional definitions, configured target conditions must distinguish
the selected body and every affected reference. A reference visible to both
definitions refuses the rename. This scope preserves the shared file path and
requires separate review for assembly provenance.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `TARGET_IDENT` | str | required | Old name: function name, symbol, file, VA or MODULE.0xVA; a global with --data; a type with --type; STRUCT.MEMBER with --field |
| `NEW_NAME` | str | required | New name, or MODULE.0xVA to bind function references |
| `--file` | str | none | New filename |
| `--data` | flag | `False` | Rename a global (data row, definition, declarations, uses); excludes --type and --field |
| `--include-data-row` | str, repeatable | none | Include an additional reviewed `MODULE.0xVA` data row with the same name; requires `--data` |
| `--include-scaffold` | path, repeatable | none | Include a distinct project-relative source file defining the data name; requires `--data` |
| `--type` | flag | `False` | Rename a struct/union/enum tag or typedef name; excludes --data and --field |
| `--field` | flag | `False` | Rename a struct/union member given as STRUCT.MEMBER; excludes --data and --type |
| `--all-modules` | flag | `False` | Rename every module's rows of this definition, and every other definition of the name |
| `--shared-definition` | flag | `False` | Rename every function row bound to one definition; requires MODULE.0xVA; excludes --all-modules, --data, --type, and --field |
| `--reference-owner` | str, repeatable | none | Reviewed owner of all references in project-relative `FILE=MODULE.0xVA`; requires `--shared-definition` |
| `--preserve-reference` | path, repeatable | none | Leave references in a reviewed file unchanged without asserting an owner; requires `--shared-definition` |
| `--pending-owner` | str, repeatable | none | Reviewed prospective target identity for `FILE=MODULE.0xVA`, paired with a selected `--reference-owner` |
| `--expected-digest` | str | none | Digest from a reviewed preview; required when applying explicit reference owners or selected data rows or scaffolds |
| `--comments` | flag | `False` | Also rewrite whole-word occurrences inside comments |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

For data renames, `--dry-run --json` yields an `input_digest`; when applying with
`--expected-digest`, reselect the additional data rows and scaffolds (changed inputs
refuse before writing). A selected scaffold must be a distinct project-relative file
defining the old data name; it is a comparison input, not evidence of storage
ownership. An additional row with a stored source file requires that exact file to
be selected and rewritten (missing or unselected backing files are refused). An
unbound row can be selected explicitly without asserting source ownership.

Function reference binding (`PLACEHOLDER MODULE.0xVA`) previews `input_digest` and
`input_hashes` with `--dry-run --json`; `--expected-digest DIGEST` then guards the
reviewed references, destination source, source/header inventory, managed stores,
configuration, target binaries and linker edits. Each source is rechecked as it is
staged and published only to a vacant path; an editor save detected during
publication is preserved. The destination keeps its definition, identity and
verdict. Applying without a digest remains supported.

When independent definitions coexist in one target, module membership cannot
attribute shared declarations or callers. Use `--reference-owner` only after
reviewing every occurrence in that file across its targets. The selected identity
must name an existing definition of the old symbol; its related-target rows define
the owner. References assigned to another definition are retained; those assigned
to the renamed definition follow it. Unassigned ambiguous files still refuse. A
file referencing both definitions needs a finer ownership repair than one
file-level owner.

`--preserve-reference FILE` leaves an unresolved reference file unchanged without
asserting ownership; its path and contents enter the preview digest. Check the
linked provider afterwards: unchanged text may resolve to a different definition.

Use `--pending-owner FILE=MODULE.0xVA` with the selected reference owner only when
a caller target has a reviewed, retired, currently unbound inventory identity
intended for that definition. It records a prospective claim, not proof of a
native call or active provider; bind and verify the pending identity before
linking. The decision, inventory and binary are digest-pinned.

Preview with `--dry-run --json`, review `reference_owners`, edited files and rows,
then repeat with `--expected-digest DIGEST`. The digest covers the operation,
decisions, source/header inventory and bytes, metadata/configuration, target
binaries and linker edits; changed or newly discovered inputs refuse before writes.
The existing source rollback and locked metadata writers still apply. Ownership is
an explicit reviewed source claim covering C sources and headers; it neither proves
native callees nor earns STATUS. Reverify all affected definitions and callers in
every target. If independent definitions still share a native linker symbol,
ambiguous response-file references refuse the rename; a C reference owner does not
establish export or linker ownership.

### `rebrew source rename-batch`

`rebrew source rename-batch [OPTIONS] PLAN_FILE`

Runs many renames in one process. Each `PLAN_FILE` line holds one
`rebrew source rename`'s arguments, e.g. `GOLD.0x405000 gm_Init --shared-definition`;
blank lines and `#` comments are skipped. Lines run in order through the single
command's planner and writer, each seeing the tree earlier lines left.

A refused line is reported with its message and later lines still run; any refusal
makes the exit code 1. Lines may not carry `--dry-run`, `--json` or `--help`; every
other rename option applies per line (`--target` and `--expected-digest` included),
under the single command's rules: reviewed reference selections still need their digest.

`--dry-run` previews every line against the unchanged tree, so a line depending on
an earlier line of the plan is refused in the preview.

Each applied line is its own transaction: it publishes its sources and commits its
metadata rows (replication journal, then each replica) before the next line plans.
A refused line, including a failed write, restores its sources, commits no row and
does not undo earlier lines. This is rollback on error, not crash recovery: a
process killed mid-write can leave that line's sources ahead of its rows. There is
no batch-wide transaction, which would hold the project metadata lock for the whole
batch and publish every line's sources long before its rows.

Each source is parsed once per process, and each top-level metadata record once per
exact text: a write re-renders only the records it changed, so the next line's
reads, its write and the replication digest reuse the rest. Only the first line pays
the full parse. See the [rename-batch measurement](PERFORMANCE.md#source-rename-batch).

`--json` prints `dry_run`, `renamed`, `refused` and `items`; an item carries its plan
`line`, `arguments` and either the `rebrew source rename --json` change list or `error`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `PLAN_FILE` | path | required | Text file: the arguments of one `rebrew source rename` per line |
| `--target` / `-t` | str | none | Select a [project target](#selection-flags) for lines without their own |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew source binding`

Review source-claim changes while retaining native inventory and comparison history.
Subcommands `retire`, `rebind` and `rebind-batch` never copy a counterpart verdict
and rewrite referring C identifiers only under `rebind --retarget-references`.
`source_references` lists syntax references (declarations and uses) for review; it
does not prove native callee identity.

### `rebrew source binding rebind-batch`

`rebrew source binding rebind-batch [OPTIONS] PLAN_FILE`

Pass a JSON array with `va` (hex), `file`, `name`, and optional `symbol` for
each reviewed replacement in one target, with `--reason` recording the evidence.
Preview with `--dry-run --json`, then apply that digest. Each row uses the ordinary
rebind writer; apply stops at the first refusal and reports rows already applied.
Destination verdicts are earned separately.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `PLAN_FILE` | path | required | JSON array of reviewed replacement rows |
| `--reason` | str | required | Reviewed evidence |
| `--expected-digest` | str | none | Apply a reviewed preview |
| `--target` / `-t` | str | none | Select the destination target |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |


### `rebrew source binding retire`

`rebrew source binding retire VA --reason TEXT [--counterpart VA] [--dry-run]`

Retire a proved-wrong source claim. The native row, size, provenance, verification
record and comparison history survive; the current source identity and verdict are
removed, with the previous claim and reason recorded in `binding_history`. An
existing same-target counterpart can be recorded explicitly (its metadata and
verdict stay unchanged). Source bytes are retained. Old optional address anchors in
the reviewed former definition become historical and cannot resurrect it. A TU with
only historical claims is inactive, not an unbound shared helper.

Preview with `--dry-run --json`, then repeat with `--expected-digest HASH` set to the
preview's `input_digest` (covers metadata, binary and reviewed source inputs, rechecked
under the metadata write lock). `--target` selects the native address space; `--json`
outputs one document.

```bash
rebrew source binding retire 0x401000 --reason proof --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | Native function address |
| `--reason` | str | required | Reviewed evidence explaining the incorrect binding |
| `--counterpart` | str | none | Existing native counterpart; its binding/verdict is preserved |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source binding rebind`

`rebrew source binding rebind VA SOURCE --reason TEXT [--name NAME] [--symbol SYMBOL] [--retarget-references] [--expected-digest HASH]`

Bind one unambiguous definition in the configured source universe. The name
defaults to the current or last retired claim; the symbol derives from the
definition's calling convention. Library ancestry is retained, except a retired
LIBRARY claim rebound to a definition in the target's own source tree becomes a
FUNCTION (game code wrongly given a library name); explicit compiled-library
providers may live elsewhere in the project and enter source collection. Duplicate
same-target definitions/symbols and undiscoverable destinations are rejected. The
replacement earns its own verdict; other targets' valid claims survive.
Preview/apply guards, `--dry-run`, `--json` and `--target` follow `retire`.

For several same-named conditional definitions, the selected local MSVC or POSIX
compiler preprocesses the source with the target's compile flags and defines;
exactly one definition must remain. Apply places the target's address anchor above
it in the same coordinated write as the binding.

`--retarget-references` renames references to the previous C name in that same
write. The rename engine resolves caller ownership by target, preserves independent
foreign callers, and refuses ambiguous shared references or local-name conflicts.
Existing generated-name, symbol and prototype collision guards still apply, and
old-name declarations must agree with the replacement's types. Target linker
response references are included; comments and literals stay unchanged.

An old source file is removed only when it has one function body, no file-scope
storage, and no other function row, data row or support-file record names it,
and neither the `CMakeLists.txt` source list nor an `#include` in a discovered
source names its file name; multi-body and still-owned files stay, with references in their other functions
retargeted and the previous definition intact. The replacement source is never
removed. `file_changes` lists each source or response file rewrite and removal.
The digest covers their bytes and modes, all rename review inputs, metadata and
planned edits; changed inputs refuse apply. Exceptions restore sources and metadata
together (no crash recovery). Rebuild and verify affected targets after applying.

```bash
rebrew source binding rebind 0x401000 src/f.c --reason proof --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | Native function address |
| `SOURCE` | path | required | Source containing the replacement definition |
| `--name` | str | none | Replacement C definition (default: current or last retired name) |
| `--symbol` | str | none | Native object symbol (default: derived from definition) |
| `--reason` | str | required | Reviewed native evidence supporting this binding |
| `--retarget-references` | flag | `False` | Retarget owned references and remove an unowned single-body file |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source organize`

`rebrew source organize [OPTIONS] COMMAND [ARGS]…`

Review target providers, TU contexts and native orders before reorganizing
source, then compare complete PE raw links afterwards. Subcommands `guards`,
`review` and `check` are all read-only.

### `rebrew source organize guards`

`rebrew source organize guards [OPTIONS] FILES…`

`rebrew source organize guards FILE... --json` inspects exact conditional
contexts and declaration conflicts; it does not approve a merge.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILES` | path… | required | Existing project sources to inspect |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew source organize review`

`rebrew source organize review [OPTIONS] FILES…`

`rebrew source organize review src/a.c src/b.c --destination src/merged.c --json`
is a read-only preflight across every configured target (source and destination
paths relative to the current directory). It records actual source providers,
original TU compiler settings/includes, configured archive order, source storage
definitions, static header instances and available raw-link hashes. Proposed merges
expose foreign definitions, namespace/storage collisions and incompatible compiler
settings; a guarded header's per-TU static counter must not silently become one
allocation.

Native VA order constraints combine across targets. A common order is only a
constraint result; a cycle names the conflicting definitions and requires a
reviewed source split or binding repair. `--shared` models same-named body-sharing
candidates, keeping their distinct native bindings. Nothing is moved (definitions,
attached comments, ADDRESS anchors, preprocessor directives, inventory, metadata).
Problems/unknown inputs exit 1; a clean analysis does not prove a safe
reorganization. A source the binding read refuses (a metadata comment, a malformed
or conflicting `ADDRESS:` anchor) is an error naming its file and line, not an
unknown input. Review COMDAT/linker policies and every affected target.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILES` | path… | required | Existing project sources to review across every target |
| `--destination` | path | none | Proposed merged TU; checks foreign-definition and compiler-setting changes |
| `--shared` | flag | `False` | Model same-named identical definitions as shared merge candidates |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew source organize check`

`rebrew source organize check [OPTIONS] BEFORE AFTER`

Preserve each target's raw pre-change image, then use existing source split/merge/
rename commands and rebuild with the original compiler/provider context.
`rebrew source organize check old-raw.dll build/raw.dll --json` compares complete
PE raw files and their code/data regions, including file alignment and section
placement. Header, import/export, relocation and resource drift stay visible;
identical `.text` cannot hide initialized-data changes. It requires independent
artifacts, complete declared PE tables/raw spans and unchanged comparison inputs;
other executable formats are unsupported. Invalid inputs exit 2; raw drift exits 1.
An unchanged raw link neither earns source STATUS nor proves equality to the
reference; also run affected function/data verification.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BEFORE` | path | required | Preserved raw link before the source reorganization |
| `AFTER` | path | required | Fresh raw rebuild after the source reorganization |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew source clear-cflags`

`rebrew source clear-cflags [OPTIONS] FUNCTION`

Clear a saved per-function compiler flag override through the locked metadata
writer. Use `rebrew diagnose config` to inspect the effective flags.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FUNCTION` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Disambiguate VA in a multi-function file (hex) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source fix`

`rebrew source fix [OPTIONS] SOURCE_FILE`

Make raw decompiler output (Ghidra, r2ghidra, r2dec, Kuna, angr) compilable
for byte matching (the DecBench fairness pass):

- **sanitize**: pseudo-types (`undefined4` → `int`,
  `undefined1` → `char`, `byte` → `unsigned char`, `qword` → `unsigned long long`),
  qualified symbols (`GLIBC_2.2.5::stderr` → `stderr`), junk
  specifiers, leading `*` casts. String, character and macro text stays
  byte-for-byte, so a literal spelling a pseudo-type survives.
- **inject**: what compiler errors ask for (typedefs for undeclared type
  names, prototypes for implicitly-declared functions), never redefining
  source declarations.

Writes `<name>.c.fixed.c` (`raw.c` → `raw.c.fixed.c`); `--output` overrides, `--dry-run`
prints. `rebrew match run --seed-kuna` also uses it.

`--compile-check` compiles the fixed source with the project's default
flags before writing; on failure the first compiler error is
banner-commented into the output and the exit code is 2.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE_FILE` | path | required | Path to the pseudo-C file to fix |
| `--compile-check` | flag | `False` | Compile the fixed source; on failure, banner the error into the output and exit nonzero |
| `--output` / `-o` | path | none | Write the fixed source to this path (default: raw.c.fixed.c for raw.c) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source inline-strings`

`rebrew source inline-strings [OPTIONS]`

For raw string pointers, run
`rebrew source inline-strings --raw-addresses --files src/unit.c --json`.
The preview checks the referenced text is initialized, NUL-terminated,
used once across the project and has no managed storage owner.
Apply with the returned `--expected-digest`; remeasure all affected targets.

Materializes `s_<hint>_<0xADDR>` string-literal globals from the reference
binary: rewrites C-level uses to inline literals (never in comments or
`__asm` blocks) and by default turns each remaining
asm-referenced `extern char s_x[];` into `char s_x[N] = "...";`
in the most-referencing TU, so the string gets content and lands in that
TU's `.data` slot.

The rewrite also covers `extern char g_<hex>[]` (or
`char *g_<hex>`) whose name has exactly one managed data row
for the selected target with `storage_kind = "literal"`: uses become
the string decoded from the reference binary at the row VA,
bounded to the row size, and the extern goes once every use is inlined.
Rows bound to another file are ignored; an ambiguous cross-module lookup,
or bytes not NUL-terminated within the row size, is skipped
and named in JSON `skipped`. The target's layout
package supplies the data base when its `.data` raw size matches the
binary; otherwise the binary's `.data` section does, so
rows map through the section that supplied the raw bytes.

`--named` reads no binary. For each file-scope `[static] [const] char
<prefix>name[] = "...";` in a selected file, it replaces every use in that
file with the initializer (byte-for-byte, so escapes and concatenated
literals survive) and removes the definition and every `extern char
<prefix>name[];` in the file. MSVC6 emits a TU's string literals as `??_C@`
COMDATs after its plain `.data`, so inlining a named-array literal pool
restores its original placement. A name is skipped, with its reason
in the output (`files[].skipped` under `--json`), when another scanned `.c`
or a `.h` under the source directories mentions it outside comments and
literals, a use sits in `__asm`, other unparsed code or a macro body,
the file redeclares it in another form, it is defined twice, or
it has no use. Explicitly sized arrays are left alone. Data rows
for an inlined name in that file get `storage_kind = "literal"`
(`updated_by = "inline-strings"`); `link_symbol` and verdict stay, so
re-run `rebrew verify --data` and record the literal's `??_C@` symbol from
the link map with `rebrew data set --link-symbol 0xVA=SYMBOL`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--files` | path (repeatable) | none | Restrict to these files |
| `--raw-addresses` | flag | `False` | Preview unique raw address casts as string literals |
| `--expected-digest` | str | none | Require the digest from a raw-address preview when writing |
| `--source-dir` | path | none | Directory of reversed sources (default: config reversed_dir) |
| `--binary` | path | none | Reference binary (default: config target_binary) |
| `--token-prefix` | str | `s_` | Placeholder token prefix (s_<hint>_<ADDR>) |
| `--inline-only` | flag | `False` | Replace string uses without materializing new global definitions |
| `--named` | flag | `False` | Inline each file's own char <prefix>x[] = "..." definitions instead (no binary) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source document-unmatched`

`rebrew source document-unmatched [OPTIONS]`

Intake's document-unmatched step, standalone: writes a STUB `.c` skeleton
plus BLOCKER/STATUS=STUB metadata for every undocumented function in the
function list. Skips VAs with a `fcn_<va>.c` file or a bound FUNCTION/STUB
metadata row (renamed files included). Idempotent: a rerun reports zero
unmatched. Use it after re-discovery instead of re-running intake.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--backfill-blockers` | flag | `False` | Write a BLOCKER for every existing STUB function that lacks one (the lint W005 class: stubs documented before document-unmatched existed), and record available SIZE metadata so the stub stays testable |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source graph`

`rebrew source graph [OPTIONS]`

Generate a function dependency graph from reversed `.c` files.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--format` / `-f` | mermaid / dot / summary | `mermaid` | Output format: mermaid, dot, summary |
| `--focus` | str | none | Focus on a specific function and its neighbors |
| `--depth` | int | `1` | Neighborhood depth for --focus |
| `--cu-map` | flag | `False` | Show compilation unit boundary map; excludes --output |
| `--include-dispatch` | flag | `False` | Augment the call graph with dispatch-table edges detected in the binary. Adds a virtual dispatch_0x<VA> node per table connected to all its function-pointer targets. Edges appear as dashed lines in mermaid/dot |
| `--min-table-len` | int | `3` | Minimum entries to qualify as a dispatch table (--include-dispatch) |
| `--max-pointer-stride` | int | `4` | Maximum byte stride between pointer slots when scanning tables (--include-dispatch) |
| `--from-binary` | flag | `False` | Add call edges from the target binary's xrefs to the source graph. 16-bit NE support is included. The source graph is empty for stub-only projects |
| `--output` / `-o` | path | none | Output file (default: stdout); excludes --cu-map |
| `--limit` | int | none | Maximum `--cu-map` clusters to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many `--cu-map` clusters before listing |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source security`

`rebrew source security [OPTIONS] [DIRECTORY]`

Scan a C source tree for unsafe API use. `DIRECTORY` may be any C source tree
(no project needed; default: the project's reversed source directory).
Callees and arguments are read from the tree-sitter AST, never by regex.

| Rule | Matches | CWE | Severity | Confidence |
|------|---------|-----|----------|------------|
| `unbounded-copy` | `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`, `lstrcpyA/W`, `lstrcatA/W`, `wcscpy`, `wcscat` | CWE-120 | high | high |
| `format-string` | `printf`, `fprintf`, `sprintf`, `snprintf`, `vprintf`, `vfprintf`, `vsnprintf` with a non-literal format argument | CWE-134 | medium | medium |
| `command-exec` | `system`, `_wsystem`, `popen`, `_popen`, `_wpopen`, `WinExec`, `ShellExecuteA/W`, `ShellExecuteExA/W`, `CreateProcessA/W`, `CreateProcessAsUserA/W`, `CreateProcessWithLogonW`, and every `exec`/`spawn` form (`l`, `le`, `lp`, `lpe`, `v`, `ve`, `vp`, `vpe`) bare, with `_` and with `_w` | CWE-78 | medium | medium |
| `unchecked-memcpy` | `memcpy`, `memmove`, `RtlCopyMemory`, `CopyMemory` with a non-literal size argument | CWE-787 | low | low |
| `insecure-random` | `rand`, `srand`, `random`, `srandom` used as a value source | CWE-338 | low | low |
| `stack-alloc` | `alloca`, `_alloca` with a non-literal size | CWE-770 | low | low |

The format argument index is per callee (`printf` 0, `fprintf`/`sprintf` 1,
`snprintf`/`vsnprintf` 2). `insecure-random` fires only when the result is
consumed (`x = rand()`, `if (rand())`), not discarded as a statement.

Each finding carries `rule`, `cwe`, `severity`, `confidence`, `file`, `line`
(1-based), `function` (enclosing function, empty outside one), `snippet`
(trimmed source line), and `message`, sorted by file, line, rule.

`--min-severity` drops findings below the level (default `low` reports
everything). `--offset` and `--limit` page the finding rows (file, line,
rule order); JSON keeps `count` / `by_severity` as the unpaged filtered
totals and adds `offset`, `limit`, and `truncated`. `--json` prints
`{"root", "files_scanned", "findings", "items", "total", "count",
"by_severity", "offset", "limit", "truncated"}` (`items` mirrors the paged
`findings`; `total` mirrors `count`); `by_severity` always has `high`,
`medium` and `low` keys. No findings exits 0.

A finding is a review indicator, not proof of an exploitable bug.

```bash
rebrew source security --json
rebrew source security --offset 20 --limit 10 --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `DIRECTORY` | path | none | C source tree (default: the project's reversed sources) |
| `--min-severity` | str | `low` | Minimum severity to report (high, medium, or low) |
| `--limit` | int | unlimited | Maximum findings to list (`0` = none) |
| `--offset` | int | `0` | Skip this many findings before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source split`

`rebrew source split [OPTIONS] SOURCE`

Split a multi-function `.c` file into one file per C definition with
dedicated metadata identities, preserving shared preambles and quoted-header
providers. File-scope storage stays in the original; static dependencies and
definitions inside preprocessor conditionals are refused before writes. Every
row bound to a moved definition follows it. Optional ADDRESS
anchors stay declaration-bound; no legacy blocks are read.

`--va` extracts a **single function** into its own file (in a subdirectory named after the source, such as `multi_c/`) and removes it from the original, for iterating on it alone. It rewrites the source, so a non-interactive run needs `--force`; a piped answer does not approve the prompt. `--dry-run` previews and writes nothing.

Rerunning a landed split writes nothing; its JSON adds `already_split: true` and each `files` row lists `retargeted: []`. The ops `retained_source_operation` split answers the same member. The existing output must tie to the named source, through the default output directory (named after it) or, with `--output`, the `<source>.bak` a split leaves of a consumed source; otherwise the rerun reports "Source file not found".

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | path | required | Path to a multi-function source file |
| `--va` | str | none | Extract a single function by VA (hex) into its own file |
| `--occurrence` | int | none | 1-based C definition to pick when a VA has several definitions; requires `--va`. Definitions inside a preprocessor conditional stay refused |
| `--force` | flag | `False` | Overwrite existing output files; also skips the --va extraction prompt. Without it, stdin must be a terminal; a piped answer does not approve |
| `--output` / `-o` | path | none | Output directory |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source merge`

`rebrew source merge [OPTIONS] SOURCES…`

Merge C definitions and their file-scope objects into one translation unit.
Storage precedes functions; input metadata rows are retargeted through locked
writers. Header resolution and compiler-sensitive ordering stay explicit.
A non-static function needs a managed identity; static helpers move with their
file. Reconstruction provenance stays scoped to each function identity.
`--shared` is for identical bodies across targets only: one definition carries
stacked ADDRESS anchors and one metadata row per target; different bodies are
refused. Preview with `--dry-run`; `--force` permits noninteractive apply (a
piped answer does not approve the prompt).
Nothing records consumed inputs, so rerunning a `--delete` merge
whose inputs are gone is refused like a mistyped one (`Merge requires at least
two source files`, exit 2) and writes nothing.

The plain merge reports `extern_conflicts` for file-scope prototypes naming
one symbol with different types (with or without `extern`; parameter names
alone do not conflict). The dry run shows them in `--json`; apply refuses
while a conflict exists, since the output would not compile. Identical
declarations are clean. `--consolidate` gives the hoisted, conflict-resolving
merge instead.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCES` | path… | required | Input source files (or directories) |
| `--force` | flag | `False` | Overwrite existing output and skip merge/delete confirmation prompts. Without it, stdin must be a terminal; a piped answer does not approve |
| `--delete` | flag | `False` | Delete input files after successful merge |
| `--consolidate` | flag | `False` | Hoist unique includes/externs/typedefs/intrinsics to the top of the merged TU. Without it, a conflicting extern/prototype pair is reported in extern_conflicts and a non-dry-run apply is refused, since the plain output would not compile |
| `--shared` | flag | `False` | Combine identical bodies across targets into one definition with stacked ADDRESS anchors; retarget all input metadata rows. Different bodies are refused |
| `--guarded-interleave` | flag | `False` | Interleave the supported bounded guarded functions after all-target review; requires `--delete` and an expected digest to apply |
| `--accept-include` | str (repeatable) | `[]` | Accept a reviewed unresolved include header name reported by the include closure check; bare header names or relative include paths only, no absolute paths and no `..`; accepted names are sorted into the reviewed input digest and reported as `accepted_unresolved_includes` plus `tolerated_unresolved_includes` in the JSON payload; without this option unresolved includes still refuse |
| `--expected-digest` | sha256 | none | Require the digest from the reviewed preview |
| `--output` / `-o` | path | required | Output merged source file |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source import-related`

`rebrew source import-related [OPTIONS]`

`--pair-evidence` reports candidates without importing. Matched shared
callers supply operand pairs; reviewed `--pair-anchors pairs.csv`
(`source_va,destination_va` hex columns) also bounds link-order gaps.
The report includes competing references and contiguous split-body
candidates. Both targets must be 32-bit x86.

`--global-search` adds link-order-independent candidates to that report:
among remaining spans within the size window, pairs whose mnemonic scores
are best both ways and clear the score and gap thresholds. Verify candidate
identities separately. A `gap` or `global-mnemonics` candidate's `score`, which
`--min-score` and `--min-gap` gate in this report, is 100 times
`difflib.SequenceMatcher(None, destination, source, autojunk=False).ratio()`
over the two mnemonic sequences.

`--limit 0` selects no imports; omit it for the default.

Imports functions already matched in **another target** of the project into the selected target: binary versions (same code, different VAs) or a DLL+EXE pair sharing code. The source target's EXACT/RELOC functions are structurally matched (from target bytes; no compile) against this target's unmatched functions; an unambiguous match above the threshold is imported, then **compiled + verified against this target** before the standard verify flow promotes STATUS. In the default copy mode, a new file that fails comparison stays on disk, reports `imported-unverified`, and records the verdict. A copy over the destination's own source for that address is kept only when it verifies: a failure rolls back (source, metadata, STATUS) and reports `skipped-unverified`; a success leaves the replaced source in `.rebrew/source-backups/`, named in the row's message.

Signatures drop trailing x86 `0x90`/`0xCC` alignment bytes only when a bounded disassembly walk reaches a real return covering all observed forward conditional targets and the whole suffix is padding. Reachable NOPs and later return blocks stay in the body; jumps, incomplete extents and non-padding tails keep the supplied span. BinSync related-target overlays use the same rule. Compile verification still uses the original inventory span; a structural score never establishes a byte match.


For ambiguous pairs, `--bindiff-review` shows the top two structural donors,
their score/gap outcome and BinDiff evidence from both call graphs. One
`--va` focuses it; add `--source-va` with that `--va` to inspect a particular
matched donor. Review excludes `--shared`, `--promote`,
`--require-resolved`, `--candidates-only`, `--limit`, `--same-va-preview`,
`--interior-preview`, and `--pair-evidence`; verify bytes with a separate
ordinary import.

The import writes pure C, replaces the destination's existing file for that VA, and records the destination `MODULE.0xVA` row with `SIZE`. Only the matched function is emitted, so co-resident functions of a multi-function source do not leak into the destination tree. With `--shared` the row names the shared source instead, one file serving both targets, still verified before STATUS promotion. A source still in the per-target tree moves under `src/shared` first (as `--promote`), and rows whose `file` named the old path move with it. A matched shared import deletes the destination's old stub file so the VA is claimed once (an unverified one leaves the stub). Review with `--dry-run` first.

The compare masks relocation operands the destination cannot bind, so an import can verify as
`RELOC` while its callees and globals keep the source target's names. Each result lists
them under `unresolved_relocations` (offset, symbol, kind) and the table output warns; the body
does not link until those names exist in the destination. `--require-resolved` records an import
only when every operand binds; otherwise the row is `skipped-unresolved` and nothing is written.
A retired destination row is refused before verification, metadata untouched.

A destination inventory entry can merge two functions (discovery joins them across `ret` + alignment padding), so a true twin verifies as `SIZE_MISMATCH`. When the compiled body is shorter than the entry, matches all its bytes (relocations masked), and the destination bytes from its end to the next 16-byte boundary are all `0x90`/`0xCC`, the import re-verifies at the body size; on EXACT/RELOC, `SIZE` in `rebrew-functions.toml` becomes the body size and the message says `destination inventory entry merges functions: sized to the N-byte body`. Any other `SIZE_MISMATCH` stays nonmatching. The verified symbol is the one `rebrew test` derives from the definition, including `__stdcall`/`__fastcall` decoration.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--from` | str | required | Source target to import matched functions from |
| `--min-score` | float | `95.0` | Minimum similarity score (0-100) to import (identical code scores 100, structural siblings with a shared prologue score high 80s-low 90s) |
| `--min-gap` | float | `5.0` | Best match must beat the runner-up by at least this |
| `--va` | str | none | Restrict to one destination VA (hex, e.g. 0x401000); repeatable only with `--same-va-preview` or `--interior-preview` |
| `--source-va` | str | none | Restrict to one matched source VA (hex); score, gap and verification still apply |
| `--limit` | int | none | Import at most N functions (0 = none; omitted = unlimited) |
| `--shared` | flag | `False` | Record the destination MODULE.0xVA row on the shared source file instead of copying into the destination tree (one file, one row per target). Promotes the source into src/shared first when needed |
| `--promote` | flag | `False` | Move the source file into src/shared (preserving relative path) without importing, the manual step before --shared |
| `--bindiff-review` | flag | `False` | Compare structural candidates with angr BinDiff and its caller/callee matches. Read-only. Requires `rebrew[prove]`. |
| `--same-va-preview` | flag | `False` | Read-only byte check only: report exact/reloc-equal/differ/unreadable/unavailable per `--va` against the `--from` target's matched function at the same VA (or `--source-va`), relocation-masked from the linked image's own base-relocation table, with an inputs digest. Writes nothing, never registers or imports. A same-VA row missing from the destination inventory is still compared directly; structural search for a destination VA is out of scope |
| `--interior-preview` | flag | `False` | Read-only interior-entry evidence only: report the containing inventory head (greatest function start at or below the VA), offset, head end, external call/jmp callers outside the head and prologue per `--va`, with an inputs digest. Writes nothing and records no alias |
| `--pair-evidence` | flag | `False` | Report caller, link-order and split-body candidates without importing |
| `--global-search` | flag | `False` | With `--pair-evidence`, also search remaining pairs without link order |
| `--pair-anchors` | path | none | CSV of reviewed source and destination address pairs. Requires --pair-evidence. |
| `--require-resolved` | flag | `False` | Record an import only when every relocation operand binds in the destination; otherwise report it as skipped-unresolved and write nothing |
| `--candidates-only` | flag | `False` | Report only destination functions with a match: the per-function 'no match' rows for the whole inventory are hidden (use with --dry-run to answer 'is this code already reversed in another target, and where?') |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source import-splat`

`rebrew source import-splat [OPTIONS] CONFIG`

Seed an existing project from a [splat](https://github.com/ethteck/splat) YAML
config instead of re-deriving names, addresses and section geometry by hand.
It reads the config keys rebrew consumes and writes the rebrew equivalent;
**nothing is written without `--apply`**.


Run it inside a project (`rebrew init` or `rebrew intake` first); without
`rebrew-project.toml` it exits 2 with the project-not-found error.

**What it reads and where it lands**

| splat config | rebrew |
|--------------|--------|
| `options.target_path` | `[targets.<t>] binary` (copied to `original/<name>` when it lives outside the project) |
| `options.platform` / `options.compiler` | `format` / `arch` / `[targets.<t>.compiler] profile` (via the splat tag → profile table; an unmapped tag keeps the project's profile and reports a note) |
| `segments[].start/vram/subsegments` | `layout/<target>/rebrew-layout.toml` = `image_base` + `sections` (`name`/`va`/`vs`/`raw`/`ptr`/`chars`), the same shape `rebrew build layout` writes, so `rebrew data list` and `rebrew build calibrate-bss` read it unchanged |
| `symbol_addrs_path` rows typed `func` in a code segment | pure-C stub via `generate_skeleton`; identity, `SIZE`, `STATUS`, and `BLOCKER` in `rebrew-functions.toml` |
| a row whose `//` comment says `import from <DLL>` in a code segment | `LIBRARY` row whose `file` is `library_<dll>.h` (the header is a banner) |
| rows typed `u8`/`u16`/`u32`/`s32`/`f32` in a data segment | the C declaration, with `file`, `kind`, `size`, and `section` in `rebrew-data.toml` |
| `undefined_funcs_auto`/`undefined_syms_auto` | read with the same symbol reader: an address inside the image becomes a `LIBRARY` row with the module inferred from the name (the CRT/zlib tables `rebrew library identify` uses); one outside it is **reported**, not annotated (splat records no bytes for it; link it with `rebrew build symbol-stubs` instead) |

The preview reports planned C declarations, function and data metadata identities, layout sections, and target configuration changes. Generated definitions include ADDRESS anchors; no inline metadata blocks are produced or read.

**Conflicts.** A planned identity whose address the project already
records is `unchanged` (a rerun writes nothing). When the project
disagrees, the import refuses, naming the address, the existing identity
and splat's value. `--force` replaces an overwritable conflict (a planned
`.c` that exists without binding that address); another file already
claiming the address is **not** forceable, since a second claim
for one VA fails lint E013, and the message says so.

**What it ignores, and why.** Every unconsumed key is reported by name
with a reason:

- GNU linker-script directives (`subalign`, `emit_subalign`, `ld_*`,
  `ld_script_path`, `section_order`, the `vram_class`/`follows_vram`
  machinery): they drive splat's own `ld` script; rebrew links
  with the target's toolchain.
- splat's reassembly and analysis options (`asm_path`, `src_path`,
  `asset_path`, `cache_path`, `o_as_suffix`, `string_encoding`,
  `disassemble_all`, `dump_symbols`, `elf_path`, ...): rebrew's sources are
  hand-written and its layout comes from the binary. `elf_path` is parsed into
  the model and reported here: it is splat's reassembly output, read by
  nothing in rebrew.
- The PSX/MIPS/N64 segment and asset vocabulary (`Vtx`/`Gfx`/`Yay0`/`Ci4`-style
  subsegments, `c`/`hasm` split ranges). A `platform` other than `win32` is
  refused (exit 2): the importer seeds only Win32/PE, though rebrew has
  compiler profiles for several non-Win32 targets.

A strict reader accepts the YAML subset splat's `create_config`
emits: block mappings and sequences, inline `{...}`/`[...]`, quoted and plain
scalars, `#` comments, `0x` integers, `true`/`false`, a leading `---`. Tab
indentation, block scalars (`|`/`>`), anchors/aliases/tags, multiple
documents and duplicate keys raise an error naming the line instead of
half-importing.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `CONFIG` | path | required | Path to the splat YAML config |
| `--force` | flag | `False` | Replace overridable conflicts; a VA claimed by another file stays bound |
| `--apply` | flag | `False` | Apply the plan (default: dry run, nothing is written) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source rehome`

`rebrew source rehome [OPTIONS] [SPECS…]`

`rebrew source rehome --from OLD --to NEW [--dry-run] [--json]`

Sets a function row's `file` to PATH after a definition was moved by hand between multi-function files. PATH must define the row's function (tree-sitter definition scan); source text is not edited. `merge` and `split` retarget their own rows. A LIBRARY row may move to a `library_*.h` header unchecked: the linker supplies its body and the header declares none.

`0xVA=PATH:NAME` binds the row to definition NAME in PATH: `name` becomes NAME and `symbol` keeps its decoration around NAME (`_fcn_x@8` becomes `_NAME@8`). A client row joins a shared file's existing definition this way; the caller deletes its old placeholder definition. `--json` adds `old_name` and `symbol` to such a row.

`--from OLD --to NEW` follows a renamed or moved file (`git mv`): every function and data row, in every module, whose stored `file` equals OLD after slash and Unicode normalization moves to NEW. OLD may be gone; NEW must exist and define every moved function by name (data rows need only NEW to exist). Nothing is written unless every row passes. Each store takes one locked write, functions first; if the data write fails, the function rows stay moved and rerunning the command moves the rest. Once all rows have moved, a rerun is refused like a mistyped OLD (`no function or data row names OLD`, exit 2), since nothing records where rows at NEW came from. `--json` prints `rows` (function rows) and `data` (data rows), each with `module`, `va`, `name`, `old_file`, `file`, plus `changed`.

Documented original-assembly evidence follows each move. If it cannot (the new path already holds other evidence for that definition and module, or lies outside the metadata directory), the run is refused before any write, naming the path; `--dry-run` reports the same refusal.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SPECS` | str… | none | Function VA and its new file; :NAME binds the row to that definition |
| `--from` | path | none | Retarget every row naming this old source path; requires --to; excludes positional specs |
| `--to` | path | none | New source path; requires --from; excludes positional specs |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source drop-dead-casts`

`rebrew source drop-dead-casts [OPTIONS] SOURCE`

`rebrew source drop-dead-casts FILE --dry-run --json` reviews one Windows x86 C
translation unit with host Clang. Every configured compiler context selecting
the file must parse, and candidates must leave the typed AST unchanged in
each after Clang reparses the edits. Macro expansions and
same-type floating casts stay.
`--image-headers` reads SDK headers from the local compiler images (from the
exported image with the `unshare` backend, which needs no container runtime).
With a plain pointer and an integer constant, a redundant cast in
`*(T *)(p + K)` can become `p[K]`.

`--check` exits 1 for removable casts and writes nothing. Apply with
the preview's `--expected-digest HASH`. `--verify` in both commands
compares before and after with `test --source-targets --no-promote`.
The preview includes a unified diff and each edit's reason.
The gate compares complete extracted function bytes, relocation evidence
and comparison measurements; a rejected apply restores the source and
names the restored files.

`--link-check PATH` in both commands runs an existing project
executable after object verification, from the project root with no
arguments; it must rebuild and check the linked image without editing source
or metadata. A nonzero exit restores source edits; the script's build
outputs remain for inspection.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | path | required | Project-local C translation unit |
| `--check` | flag | `False` | Check for removable casts without editing |
| `--verify` | flag | `False` | Require unchanged native measurements when applying |
| `--link-check` | path | none | Run a project executable during verified apply |
| `--image-headers` | flag | `False` | Read SDK headers from local compiler images |
| `--expected-digest` | str | none | Apply a reviewed preview |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |


### `rebrew source simplify`

`rebrew source simplify [OPTIONS] SOURCE`

`rebrew source simplify FILE --dry-run --json` reviews one translation
unit in every configured compiler context selecting it. Inside function
bodies it removes parentheses around atomic expressions, simplifies address
and dereference pairs on plain identifiers, and rewrites plain
pointer-plus-index dereferences as subscripts. Plain equality comparisons
can be inverted directly. It preserves file-scope initializers,
mixed-operator grouping, macros, comments, volatile accesses in the pointer
rules, and line breaks.

Clang checks Windows x86 PE and GCC/Clang x86 or AArch64 ELF contexts;
configurations without a constructible AST view are refused. Apply the
preview with `--expected-digest HASH`; apply requires a native comparison
for every edited function in every target where the edit is active. The
optional linked check follows `source drop-dead-casts --link-check`.

`--constant LINE:COLUMN=NAME` reviews a named integer replacement at an
explicit position (one-based byte columns); repeat it for a group of
sites. Each enum name or macro expansion must preserve the value and
integer type in every affected context. Only the requested sites are
processed.

`--array-bound LINE:COLUMN=ARRAY` replaces a reviewed integer with the
element count of a complete fixed array in scope; the generated `sizeof`
expression keeps the original integer type, checked in every affected
context. `--copies` reports, read-only, locals initialized from another
identifier and read once; it does not prove the original value survives
until the read.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | path | required | Project-local C translation unit |
| `--check` | flag | `False` | Exit 1 when simplifications are found |
| `--link-check` | path | none | Run a project executable during verified apply |
| `--image-headers` | flag | `False` | Read SDK headers from the local compiler images |
| `--expected-digest` | str | none | Apply a reviewed preview |
| `--constant` | str | none | Review only these integer replacements (repeatable LINE:COLUMN=NAME) |
| `--array-bound` | str | none | Review fixed-array bounds (repeatable LINE:COLUMN=ARRAY) |
| `--copies` | flag | `False` | Report single-read local copies without editing |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew source check-readability`

`rebrew source check-readability [OPTIONS]`

`rebrew source check-readability --base HEAD --json` reviews added and
modified lines in changed C files at the Git worktree root; new untracked
C files are checked in full. A duplicate declaration must match the
same header in every target selecting its translation unit, and the
source must include that header directly before it. A raw pointer-cast
address is flagged only with a unique named storage candidate backed by
native relocation and raw link-map evidence in every target.

It writes nothing and exits 1 on any candidate. Missing evidence appears
under `unavailable` in JSON and does not change the exit status. `complete` is
false then, and `pairs` counts the file and target pairs under review: a
`total` of 0 is a clean result only with `complete`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--base` | str | HEAD | Git commit to compare with the working tree |
| `--image-headers` | flag | `False` | Resolve SDK headers from local compiler images |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew source review-fixes`

`rebrew source review-fixes [OPTIONS] PROPOSAL`

`rebrew source review-fixes fixes.yaml --dry-run --json` previews a
Clang-Tidy `--export-fixes` document; `fixes.patch` previews a unified
patch (Coccinelle exports included), which Git interprets in a temporary
directory. `--strip 0` handles project-relative paths without an `a/` or
`b/` prefix.

Only edits inside functions in existing UTF-8 C sources are supported;
changes to signatures, headers, directives, or static data are rejected.
The preview reports affected functions and targets. Apply with
`--expected-digest HASH` only after reviewing the diff and source inputs;
apply requires unchanged native comparison evidence for the affected
functions. `--link-check` optionally runs a project executable to verify
the linked image.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `PROPOSAL` | path | required | Clang-Tidy YAML or a unified patch |
| `--strip` | int | 1 | Strip this many path components from a patch |
| `--link-check` | path | none | Run a project linked-image check during apply |
| `--expected-digest` | str | none | Apply a reviewed preview |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew source check-symbol-rewrites`

`rebrew source check-symbol-rewrites [OPTIONS]`

`rebrew source check-symbol-rewrites --base HEAD --file src/unit.c --json`
compiles the selected files before and after an edit. Without `--file` it
checks changed C sources; without `--target`, every target selecting each
file. The baseline builds in a disposable Git worktree with its own headers.

It checks that new names survive preprocessing, each added use gains an
external COFF relocation, and the native comparison reports compatible
bindings. Changed headers, unresolved references, and unfamiliar compiler
contexts become review items. Exit 1 means a failure or a review item;
`--allow-unvalidated` still fails when a verified check fails.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--base` | str | `HEAD` | Git revision to compile and compare |
| `--file` | path (repeatable) | none | C source to check |
| `--allow-unvalidated` | flag | `False` | Allow review items when every completed check passes |
| `--limit` | int | none | Maximum findings to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many findings before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source symbolize`

`rebrew source symbolize [OPTIONS] SOURCE`

`--kind code` and `--kind imports` use the selected 32-bit x86 target's
missing relocation sites and active compiler declarations, previewing
function pointer and IAT call rewrites with `--dry-run`. Shadowed names and
incompatible source expressions are left for review.

Rewrites raw absolute addresses in a C source to the symbols the original code named (`--kind data` by default; `--kind code` and `--kind imports` rewrite code addresses and import calls). A cast such as `*(int *) 0x10034618` can match the instruction bytes while the image lacks the reference's base relocation at that operand. For each function whose row names the file and whose symbol the link map places in the file's object (`net.c.obj` or `net.obj`), the reference's base relocations are compared with the raw link's at the same function-relative offsets, so a drifted layout still compares. A fixup the build lacks becomes a rewrite when its target lies inside a named `rebrew-data.toml` row whose native symbol (`link_symbol`, else `_` + `name`) the map defines: `&name` at the row's start, `((char *) &name + 0xOFF)` inside it. Layout spans (`storage_kind = "span"`) and import slots are never `--kind data` targets. Only `(T *) <integer>` casts in that function's own body change.

Reads the target's `raw_link` and the `.map` beside it, so build first. Sites whose target has no defined row are listed as unresolved; functions the map links from another object, as unlinked.

Re-test afterwards (`rebrew test <file>`). A symbol can change register allocation in a few functions; `--skip` each one the test reports. A loop walking a global needs both bounds symbolized, each keeping the original cast type and thus the comparison's signedness: with one raw bound or changed signedness, MSVC strength-reduces the loop differently.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | path | required | C source to rewrite |
| `--kind` | str | `data` | Operand kind: data, code, or imports (`--declare` applies only to `data`) |
| `--skip` | str (repeatable) | `[]` | Leave this function's body unchanged (repeatable) |
| `--declare` | str (repeatable) | `[]` | Declare NAME on an existing extern line or a blank line before the first function (repeatable; `data` only) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew source document-assembly`

`rebrew source document-assembly [OPTIONS] FILE`

Record positive evidence that a named C definition contains original assembly,
including a file-local inline helper with no standalone target VA. For example:

```bash
rebrew source document-assembly src/game.c --symbol fill0 --target client \
  --evidence 'Original fill macro at 0x401123; disassembly and archive exclusions recorded with the definition'
rebrew source document-assembly src/game.c --symbol fill0 --target client --clear
```

The CLI records evidence under `[source.definitions]` in format-3
`rebrew-functions.toml` at `cfg.metadata_dir`, sharing its lock and atomic writer.
Never hand-edit it; keep it in version control and ignore its `.lock`.
Records bind the metadata-relative file, C identifier, target module and SHA-256 of the parsed
definition's source text (signature and body, comments included). When
`#if` branches define the name several times, the record takes the definition
that the target's `defines` select. A definition that stays ambiguous or
unparseable refuses before writing; a malformed existing store
is never overwritten. `--dry-run` creates neither store nor lock.

W020 accepts evidence only for that exact definition and target while its hash
is current. Mechanical renames and moves through the source writers carry
records with the definition, refreshing only hashes current before the edit
(stale stays stale). W031 reports stale/orphaned records after other
definition edits or unmanaged renames/moves; clear the old record and
re-review evidence before recording the new definition. Edits outside the
definition do not invalidate it. `--clear` works after the old source is
removed and preserves other targets' evidence.

Evidence is a review record, not a byte verdict or proof of compiled
reachability. Cite original disassembly, macro patterns and library exclusions;
a byte match alone is insufficient. The command invents no VA, changes no
function/data STATUS, and exempts the documented definition from E023.
Functions with a VA may still document provenance in their own
`rebrew blocker` entry.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILE` | path | required | Source file containing the definition |
| `--symbol` | str | required | C identifier of the definition, including inline helpers |
| `--evidence` | str | none | Positive evidence of original assembly; a byte match alone is insufficient; excludes --clear |
| `--clear` | flag | `False` | Remove this definition's evidence for the selected target; excludes --evidence |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### Shared multi-version sources (`src/shared` + per-target defines)

One source definition; per-target address binding and compiler options. See the [shared-source configuration example](CONFIG.md#shared-source-across-targets)
and [workflow](WORKFLOW.md#sharing-code-between-targets).

## Matching

### `rebrew match`

`rebrew match [OPTIONS] COMMAND [ARGS]…`

Choose a search operation explicitly. `run SOURCE` runs the genetic algorithm; `flags SOURCE` searches compiler flags; `toolchains SOURCE` compares compiler profiles and adds per-profile flag search with `--flags`. `batch` selects functions from the project and chooses `--algorithm ga|flags|flags-then-ga`. `history` reads past runs without compiling.

Single-function operations take a source file, symbol, or VA. `match run
--output/-o` names a search-results directory. Toolchain sweeps use plural
`--toolchains`/`--exclude-toolchains`; ordinary compilation picks one profile
with `--toolchain`.


Use `rebrew match <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew match run` | Run genetic matching for one source function. |
| `rebrew match batch` | Run matching over selected project functions. |
| `rebrew match flags` | Search compiler flags for one source function. |
| `rebrew match toolchains` | Compare compiler profiles, optionally searching flags per profile. |
| `rebrew match history` | List saved match runs. |
| `rebrew match solutions` | List saved matches and the runs that found them. |
| `rebrew match partitions` | Search for the grouping of functions into source files that matches best. |
| `rebrew match climb` | Try one-statement changes to a function and keep those that score better. |
| `rebrew match qualifiers` | Try const, volatile and other qualifiers in one function and keep what helps. |

### `rebrew match run`

`rebrew match run [OPTIONS] SEED_C`

Run genetic matching for one source function.


```bash
rebrew match run src/game/f.c --seed 7 --json
```

`--count` prints the maximum compile count (`{"candidates": N}` with `--json`) and compiles nothing: `--generations` × `--pop-size`, plus one champion ceiling check. It refuses extra seeds (`--seed-file`, `--seed-llm`, `--seed-kuna`), which can enlarge the first generation.

`--seed-llm` reuses nonempty answers to prompts already sent in the process,
so a `--watch` rerun with an unchanged prompt costs no request slot or tokens;
refusals and outages are not cached. The `LLM cost:` line reports model,
prompt version, tokens, latency, seeds kept, and candidates rejected by the C
checks. A different endpoint-reported model warns. Sampling stays on; the
request carries no generation seed. See the [LLM budget settings](CONFIG.md#llm-seeding-llm).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SEED_C` | str | required | Source file, symbol name, or VA (hex) |
| `--cl` | str | none | Compiler command override (default: project config) |
| `--inc` | path | none | Include dir (auto from project config) |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config) |
| `--symbol` | str | none | Symbol to match (default: C definition or metadata) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--compare-obj` / `--no-compare-obj` | flag | `True` | Use object comparison instead of full link |
| `--lib` | path | none | Lib dir |
| `--link` | str | none | Linker command (auto from project config) |
| `--ldflags` | str | none | Linker flags |
| `--jobs` / `-j` | int | none | Parallel jobs (default: project.jobs, or 4, clamped at load to available CPUs) |
| `--ignore-lint` | flag | `False` | Continue even if source binding lint errors exist |
| `--seed` | int | none | RNG seed for reproducible GA runs |
| `--seed-file` | path (repeatable) | none | Extra .c file(s) to seed GA population from solved functions. Ignored if --no-seeds is also passed |
| `--no-seeds` | flag | `False` | Disable cross-function solution seeding (takes precedence over --seed-file) |
| `--mutation-focus` | auto / register / equivalent / structural | none | Bias GA mutation selection toward a diagnose near category: register &#124; equivalent &#124; structural, or auto (read the function's BLOCKER metadata). Suggested operators get 6x selection weight |
| `--generations` / `-g` | int | `100` | Number of GA generations |
| `--pop-size` / `-p` | int | `64` | Population size per generation |
| `--seed-llm` | flag | `False` | Seed one function from the configured LLM endpoint; required with --dry-run |
| `--seed-kuna` | flag | `False` | Seed the GA's initial population with Kuna's decompilation of the target function (github.com/Noelo-Lab/kuna, requires the `kuna` binary on PATH). The output is compilability-fixed (rebrew source fix) before injection |
| `--watch` | flag | `False` | Watch the seed source and re-run the GA on every change (terminal only; no --json) |
| `--output` / `-o` | path | `output/ga_runs` | Directory for search results |
| `--collect-pairs` | path | none | Append source/binary training pairs to a JSONL file (keep it under `.rebrew/` so metadata backup carries it) |
| `--count` | flag | `False` | Print how many compiles the search would make, and compile nothing |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match batch`

`rebrew match batch [OPTIONS]`

Select project functions and run `--algorithm ga`, `flags`, or `flags-then-ga`. `--target` and `--all-targets` are mutually exclusive. `--max-stubs 0` = unlimited; `--max-size` defaults to no cap, else keeps functions at or below it. `--seed-llm` is `match run` only.

`--all-targets` continues past a compiler or config exception on one target;
`errors` counts those targets and the command exits 2 (`--dry-run` too), after
`--json` prints one aggregate (`matched`, `failed`, `errors`). Non-zero
`failed` exits 1. `--dry-run` returns before compiling, so `failed` stays 0.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--algorithm` | ga / flags / flags-then-ga | `ga` | Search: ga, flags, flags-then-ga |
| `--tier` | quick / targeted / normal / thorough / full | `targeted` | Flag sweep tier: quick, targeted, normal, thorough, or full |
| `--seed` | int | none | RNG seed for reproducible GA runs |
| `--mutation-focus` | register / equivalent / structural | none | Bias every selected function toward register, equivalent, or structural mutations. Suggested operators get 6x selection weight |
| `--generations` / `-g` | int | `100` | Number of GA generations |
| `--pop-size` / `-p` | int | `64` | Population size per generation |
| `--jobs` / `-j` | int | none | Parallel jobs (default: project.jobs, or 4, clamped at load to available CPUs) |
| `--skip-recent` | int | `0` | Skip stubs with a GA run record within the last N hours |
| `--seed-solutions-file` | path | none | Additional GA run log for cross-project seeds (e.g. runs.jsonl) |
| `--resume` | flag | `False` | Resume interrupted GA runs from their per-function checkpoints |
| `--near-miss` | flag | `False` | Target NEAR_MATCHING near-misses instead of STUBs |
| `--improve` | flag | `False` | Target all NEAR_MATCHING functions (no delta threshold) |
| `--size-mismatch` | flag | `False` | Target SIZE_MISMATCH functions (length differs) with the GA |
| `--threshold` | int | `10` | Max byte delta for --near-miss mode |
| `--fix-cflags` | flag | `False` | With --algorithm flags: auto-update CFLAGS metadata on exact match |
| `--max-stubs` | int range (≥ 0) | `0` | Maximum functions to process (0 means all) |
| `--min-size` | int | `10` | Min target size to attempt |
| `--max-size` | int | none | Max target size to attempt (default: no bound) |
| `--filter` | str | `""` | Only process functions matching substring |
| `--timeout-min` | int | `30` | Per-function GA timeout (minutes) |
| `--seed-solved` / `--no-seed-solved` | flag | `True` | Seed GA population from similar solved functions |
| `--collect-pairs` | path | none | Append source/binary training pairs to a JSONL file (keep it under `.rebrew/` so metadata backup carries it) |
| `--dry-run`, `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

### `rebrew match flags`

`rebrew match flags [OPTIONS] SEED_C`

Search compiler flags for one source function.


```bash
rebrew match flags src/game/f.c --tier quick --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SEED_C` | str | required | Source file, symbol name, or VA (hex) |
| `--cl` | str | none | Compiler command override (default: project config) |
| `--inc` | path | none | Include dir (auto from project config) |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config) |
| `--symbol` | str | none | Symbol to match (default: C definition or metadata) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--jobs` / `-j` | int | none | Parallel jobs (default: project.jobs, or 4, clamped at load to available CPUs) |
| `--tier` | quick / targeted / normal / thorough / full | `targeted` | Flag sweep tier: quick, targeted, normal, thorough, or full |
| `--define-matrix` | str | `""` | Comma-separated macros to sweep all 2^N -D subsets (max 6 defines) |
| `--ignore-lint` | flag | `False` | Continue even if source binding lint errors exist |
| `--count` | flag | `False` | Print how many compiles the search would make, and compile nothing |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match toolchains`

`rebrew match toolchains [OPTIONS] SEED_C`

Compare compiler profiles, optionally searching flags per profile.


```bash
rebrew match toolchains src/game/f.c --toolchains msvc-6.0,msvc-7.0 --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SEED_C` | str | required | Source file, symbol name, or VA (hex) |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config) |
| `--symbol` | str | none | Symbol to match (default: C definition or metadata) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--jobs` / `-j` | int | none | Parallel jobs (default: project.jobs, or 4, clamped at load to available CPUs). Requires --flags |
| `--tier` | quick / targeted / normal / thorough / full | `targeted` | Flag sweep tier: quick, targeted, normal, thorough, or full. Requires --flags |
| `--flags` | flag | `False` | Search flags for each compiler profile |
| `--toolchains` | str | `""` | Comma-separated profiles or version prefixes to compare (e.g. msvc-6.0,7.0) |
| `--exclude-toolchains` | str | `""` | Comma-separated profiles or version prefixes to exclude |
| `--ignore-lint` | flag | `False` | Continue even if source binding lint errors exist |
| `--count` | flag | `False` | Print how many compiles the search would make, and compile nothing |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match history`

`rebrew match history [OPTIONS]`

List saved match runs.


```bash
rebrew match history --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match solutions`

`rebrew match solutions [OPTIONS]`

Query the GA solutions database. By default, list winning solution
fingerprints from `.rebrew/ga_runs.jsonl` (target, symbol, size, cflags,
score, solved_at), filtered by `--symbol`/`--min-size`/`--max-size`. `--best`
instead folds every record of that append-only file into the best-known GA
outcome per function. `--offset` / `--limit` page the rows; JSON keeps
`count` as the unpaged total and adds `offset`, `limit`, and `truncated` for
the page in `rows` (alongside `best`). Read-only except `--backup` (writes a
copy) and `--restore` (replaces the GA log).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--symbol` | str | none | Only list solutions whose symbol contains this substring |
| `--min-size` | int | `0` | Minimum function size |
| `--max-size` | int | `0` | Maximum function size (0 = no cap) |
| `--best` | flag | `False` | Show best-known GA score per function (run history) |
| `--backup` | path | none | Copy the irreplaceable GA log (and its pruned-key tombstones) to this directory and verify the copy |
| `--restore` | path | none | Install a backup file made with --backup as the GA log (tombstones ride if present; current log preserved) |
| `--limit` | int | none | Maximum rows to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many rows before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match partitions`

`rebrew match partitions [OPTIONS]`

Deterministic TU-partition search over `cu-map` clusters.
`rebrew source graph --cu-map` infers translation units from gaps and call
edges without compiling; this tool hill-climbs from that partition toward the
one whose merged TUs compile to the most matched bytes. Phase A greedily
merges adjacent cluster pairs sharing a call edge or string (only on strictly
more matched bytes); Phase B greedily splits clusters at internal
`large_nonpadding` gaps (ties accepted). Both repeat to a fixpoint (default 3
passes, cap 2n compiles). Each merged TU compiles once via `merge`; every
function scores through `compile_and_compare`. Traversal is VA-ordered with no
RNG, scores memoize per partition and cluster (unchanged clusters are not
recompiled), and every accepted move goes to the JSON audit log. If the
compile cap stops the search before a fixpoint, `--json` sets
`budget_exhausted` and text output says so. The source tree is only read.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--passes` | int | `3` | Search passes over the partition |
| `--max-compiles` | int range (≥ 1) | none | Cap on TU compilations (at least 1) |
| `--audit` | path | none | Write the JSON audit log to FILE |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match climb`

`rebrew match climb [OPTIONS] SOURCE`

Relocate one top-level statement at a time and keep every move that matches more
bytes. Deterministic counterpart to `rebrew match run`: when the residual is
statement *order*, not expression shape, the GA can stall while the climb still
finds moves. In one downstream project, on gm_CreateEntityFromParents (3689 B),
`rebrew match run` ran 100 generations with no improvement; one climb sweep
found five moves worth +21 matched bytes.

Each candidate swaps two adjacent top-level statements in the bound function's
body, scored by `rebrew test`'s compile → compare path. Multi-line statements
(including `if`/`for`/`while` blocks) move as a unit. Sweeps repeat for
`--passes`, stopping early when one finds nothing.

Candidates are written to the real `.c` and compiled; the run restores the
pre-run bytes unless the climb wins, on normal, exception, and
`SIGTERM`/`SIGINT`/`SIGHUP` paths. For kills that run no Python (`SIGKILL`, OOM
kill, power cut), the pre-run copy goes to `.rebrew/source-backups/` before the
first candidate, its path printed as written. The copy is deleted when the run
finishes, so a leftover means it did not. `--dry-run` compiles candidates from
a scratch copy under `.rebrew/climb/`, leaving the source untouched.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | required | Source file, symbol name, or VA (hex); unregistered functions require --va, --symbol, and --size |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--symbol` | str | none | COFF symbol (e.g. _funcname) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config) |
| `--passes` | int | `1` | Sweeps of adjacent statement swaps |
| `--objective` | positional / aligned | `positional` | Scoring: 'positional' matches bytes in place (test's count); 'aligned' counts aligned instructions (near_diag), which is honest when the object's byte stream is out of step with the target's |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match qualifiers`

`rebrew match qualifiers [OPTIONS] SOURCE`

Sweep one declaration qualifier at a time over every declaration in the bound
function, keeping winners. Counterpart to `rebrew match climb` for register
*naming* residue: if the target keeps a counter in `ebx` and we keep it in
`edi` with identical instruction kinds, adding `volatile` to a local perturbs
the allocator without changing behavior. Candidates compile from copies under
`.rebrew/qualsweep/`; the real file is written only per winning round, after
the pre-run bytes are copied to `.rebrew/source-backups/` (removed when the
run finishes) so a kill that skips cleanup still leaves the original. A
candidate must meet or beat the target size (the composition trims an overrun
but cannot pad a gap).

A positional hex VA or `--va` selects that function's metadata binding
(including size and compiler fields) in the active target. A VA absent from
the resolved file errors before any source edit; the first function's
identity is never reused.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--symbol` | str | none | COFF symbol (default: from metadata) |
| `--rounds` | int | `4` | Sweep rounds (stops early on convergence) |
| `--jobs` / `-j` | int | none | Parallel jobs (default: project.jobs, or 4, clamped at load to available CPUs) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew match-lib`

`rebrew match-lib --archive LIB [--archive LIB ...] [--target TARGET]`

Match prebuilt archives, objects, or library sources against the target binary. Use `--source-dir` to compile library sources and `--flag-grid` to probe compiler flags. Use `--apply` to record matches as library metadata.

| Argument or option | Meaning |
| --- | --- |
| `--archive` | Archive or object input, repeatable. |
| `--source-dir` | Source directory or translation unit. |
| `--cflags` | Override compiler flags. |
| `--flag-grid` | Probe `{-O0, -O2, -O3, -O3 -DNDEBUG, -Os}` x `{"", -fPIC}` x `{"", -fno-exceptions}` flags. |
| `--include` / `-I` | Additional include directory (relative paths resolved against CWD), repeatable. |
| `--min-size` | Minimum stripped-function size. |
| `--note` | Library version or provenance note. |
| `--seed-limit` | Maximum seed translation units per flag combination. |
| `--toolchain` | Compiler profile for source inputs. |
| `--verbose` / `-v` | Show per-TU compiler stderr diagnostics on compile failures. |
| `--apply` | Write library bindings. |
| `--dry-run` | Preview changes without writing. |
| `--json` | Output results as JSON. |
| `--target` | Select a project target. |

### `rebrew sync-twins`

`rebrew sync-twins --from SOURCE --to DESTINATION`

Find functions with the same code in two targets of this project. Use `--apply` to write identified twin bindings for the destination target.

| Argument or option | Meaning |
| --- | --- |
| `--from` | Source target. |
| `--to` | Destination target. |
| `--min-size` | Minimum function size. |
| `--apply` | Write matched twin bindings. |
| `--dry-run` | Preview changes without writing. |
| `--json` | Output results as JSON. |

### `rebrew sig-build`

`rebrew sig-build --archive LIB --output PACK`

Build a JSON signature pack of relocation-normalized hashes from archives. Repeat `--archive` to include multiple inputs.

| Argument or option | Meaning |
| --- | --- |
| `--archive` | Archive or object input, repeatable. |
| `--arch` | Architecture for relocation normalization. |
| `--library` | Library label. |
| `--min-size` | Minimum function size. |
| `--output` | Signature pack path. |
| `--json` | Output results as JSON. |

### `rebrew sig-scan`

`rebrew sig-scan --pack PACK [--target TARGET]`

Scan a target binary against signature packs to identify LIBRARY functions. Repeat `--pack` to scan multiple packs. Use `--apply` to record matches.

| Argument or option | Meaning |
| --- | --- |
| `--pack` | Signature pack, repeatable. |
| `--apply` | Write library bindings. |
| `--dry-run` | Preview changes without writing. |
| `--json` | Output results as JSON. |
| `--target` | Select a project target. |

## Diagnose

### `rebrew diagnose`

`rebrew diagnose [OPTIONS] COMMAND [ARGS]…`

Explain compiler resolution or inspect byte mismatches. `config` reports the selected configuration; `probe`, `near`, `drift`, `gap`, and `stack` retain their separate analyses and shared compilation/selection owners.


Use `rebrew diagnose <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew diagnose stack` | Compare the stack frame of a compiled function against the target binary. |
| `rebrew diagnose drift` | Localize where compiled bytes drift from the reference, from branch targets. |
| `rebrew diagnose config` | Explain why a function compiles with its toolchain+flags (resolution trace). |
| `rebrew diagnose probe` | Measure one function against the reference without writing metadata. |
| `rebrew diagnose near` | Classify why a NEAR_MATCHING function does not byte-match. |
| `rebrew diagnose gap` | Trace length-gap drift between object and reference instruction streams. |

### `rebrew diagnose stack`

`rebrew diagnose stack [OPTIONS] SEED_C`

Compare stack frames disassembled from the target bytes and compiled object.
Supports x86 16-, 32-, and 64-bit targets, including MSVC 6.0 without its PDB.
It assumes x86 stack and register conventions: do not use it for ARM, MIPS,
PPC, SH or Xtensa frames. Compared:

- `frame_size`: peak tracked stack depth in a linear disassembly walk
  (push/pop/sub/add/`lea esp`/enter/pushad)
- `frame_pointer`: ebp-frame vs esp-based (frame-pointer omission, `/Oy`)
- `ret_popping`: `__stdcall`/`__thiscall` `ret N` vs `__cdecl`
- `slots`: the `[ebp±N]`/`[bp±N]` displacements referenced (local layout)

A diagnostic summary: the walk ignores control flow, so matching summaries do
not prove equal runtime stack behavior. A frame delta suggests candidate
per-function flags (`/Oy`, `/O1` vs `/O2`, `/Gs` probes, calling convention)
or source-layout differences to inspect when tuning static-CRT /
vendored-zlib LIBRARY functions. Exits 1 when summaries differ, 2 on build
failure.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SEED_C` | str | required | Source file, symbol name, or VA (hex) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew diagnose drift`

`rebrew diagnose drift [OPTIONS] SOURCE`

Localize where a function's compiled bytes drift from the reference, using
branch targets rather than a byte diff.

A jump whose *encoding* matches the reference but whose *target* differs is a
measurement, not a defect: the target difference is exactly the byte drift
accumulated between jump and target. Each such pair yields a window with a
signed byte count, without disassembling the window. This locates lost bytes
in a function of roughly the right size but wrong bytes, where one early size
difference shifts everything after it and turns a raw byte diff into noise.

Nested windows **subtract**: an inner window accounts for part of the outer
one's drift, and the remainder (possibly of opposite sign) belongs to the
uncovered region. This is the only way to see a region with no branch pair of
its own.

**Negative** drift means the compiled code is *shorter* across that span:
evidence about register pressure, not a defect, constraining what a change to
an opposing window can achieve. Read both signs before attributing a cause.


```
rebrew diagnose drift src/server.dll/Units/Error/CrashDump.c
rebrew diagnose drift --va 0x10002770 --size 2115 --json src/…/CrashDump.c
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config) |
| `--toolchain` | str | none | Override toolchain profile |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew diagnose config`

`rebrew diagnose config [OPTIONS] SOURCE_ARG`

Explain why a function compiles with its toolchain+flags. Prints the
resolution chain: per-function `TOOLCHAIN`/`CFLAGS` metadata, the nearest
`rebrew-libraries.toml` and its presets, the matching per-module
`cflags_presets` entry, and project defaults. Flags three conflicts:

- an unknown toolchain name (function or library), checked against the registry;
- a library preset contradicted by the resolved toolchain (its flags may be
  invalid for the winning compiler);
- a per-function toolchain whose family disagrees with the enclosing
  library's (possible drift).

Pass a file, directory (every source under it), symbol name, or hex VA.
`--json` gives `steps`, `effective`, and `warnings` per function.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE_ARG` | str | required | Source file, directory, symbol name, or hex VA (0x…) |
| `--limit` | int | none | Maximum sources to diagnose (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many sources before diagnosing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew diagnose probe`

`rebrew diagnose probe [OPTIONS] SOURCE`

Compile the source and report the match against the reference bytes:
`matched` (strict, both-sides reloc rule), `matched_reloc` (generous,
either-side), `aligned_bytes` (of `aligned_bytes_total`; the gradient to climb
on large functions where fixed-offset saturates), and COMDAT span vs trimmed
code length. Metadata stays untouched.

A positional hex VA selects that metadata binding, even in a shared
multi-function file. `--va` selects an annotated entry in the resolved file;
an absent entry errors before compiling. Without a VA selector, the file's
first binding is used. `--size` and `--cflags` override the selected
function's measurement inputs.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew diagnose near`

`rebrew diagnose near [OPTIONS] [SOURCE]`

`rebrew diagnose near --all [--fix-blocker] [--json] [--target NAME]`

Compile the source and classify which category of compiler choice blocks the
byte match. Each mismatching byte goes to `register` (same instruction,
different register allocation), `encoding` (same instruction and registers,
different opcode), `equivalent` (heuristic instruction-family candidate, e.g.
`lea` vs `mov` or a mirrored conditional jump), `reloc` (relocation-masked
site), or `structural` (different layout/block order). `equivalent` needs
semantic review: it does not establish equal operands, memory effects, or a
flipped `cmp` operand order. Register-allocation differences yield
`EFFECTIVE` absent structural or instruction-selection deltas; use
`rebrew prove` to establish PROVEN, or adjust register allocation in C to match
the bytes. The verdict says whether C-level changes likely solve the delta and
lists the GA mutation operators most likely to fix the dominant category.
JSON adds `frame` (the [`rebrew diagnose stack`](#rebrew-diagnose-stack)
comparison of compiled and target bytes) and `first_mismatch` (the earliest
differing instruction, its category and both sides' text; dtk `dol diff`-style:
fix the first mismatch and the rest usually follows). Alignment is pinned:
instructions byte-identical and unique on both sides are anchors, so
structural churn in one block cannot scramble later blocks. See
[RECCMP_ADAPTATIONS.md](RECCMP_ADAPTATIONS.md).
`--explain-defs --json` adds `reaching_definitions`, with function-relative
offsets and unlinked rebuilt instructions. Memory aliasing, indirect control
flow and external calls can leave origins unknown; a side without an aligned
instruction reports why.
`--fix-blocker` writes `BLOCKER` and requests `NEAR_MATCHING` under the
[status write guards](METADATA.md#who-owns-which-fact); at the 200-character
limit, top GA mutations take priority over suggestion prose. `--catalog`
prints the verdict registry's symptom index (category → suggestion → GA
mutations). `--all` classifies known-size `NEAR_MATCHING` and `SIZE_MISMATCH`
functions in the selected target, recording per-function compile and
extraction failures and continuing.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | none | Source file, symbol name, or VA (hex) (omit with --all) |
| `--all` | flag | `False` | Known-size NEAR_MATCHING and SIZE_MISMATCH functions in the selected target. |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--fix-blocker` | flag | `False` | Write BLOCKER and request NEAR_MATCHING. Skips matches, GA_CEILING blockers, and dry runs. |
| `--explain-defs` | flag | `False` | For one x86-32/64 function, trace the first mismatch's incoming definitions and affected returns or stores on both sides. Requires `rebrew[prove]`. Excludes --all, --catalog and --fix-blocker. |
| `--catalog` | flag | `False` | Print the symptom index (delta category → suggestion → GA mutations); with `--json`, returns it as `{"catalog": <markdown>}` |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew diagnose gap`

`rebrew diagnose gap [OPTIONS] SOURCE`

Align the compiled object's instruction stream with the reference's and print
the running gap (our offset minus the reference's) at each equal block. A flat
0 is aligned code; a step marks lost or gained length, the LENGTH hypothesis
invisible to `rebrew test` and `rebrew diagnose near` (e.g. a short COMDAT body
pulling an out-of-line jump table early, moving every relocated entry while
the score stays flat). The window defaults to the reference's real body (up to
the next function VA), not the metadata size, so table bytes are not decoded
as phantom instructions. Counts include trailing alignment fill: compare
code-end offsets, not instruction counts. Branch targets and the object's
relocated bytes are blanked on both streams, so `fault` (the first instruction
whose mnemonic or remaining bytes differ) is never a relocated call or global
access alone.

A positional hex VA or `--va` selects the active target's metadata binding
(including symbol and compiler fields). An absent entry in the resolved file
errors before compiling; another function's identity is never a fallback.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Window in bytes (default: real body) |
| `--cflags` | str | none | Compiler flags (default: resolved metadata or project config) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Binary

### `rebrew binary`

`rebrew binary [OPTIONS] COMMAND [ARGS]…`

Inspect executable structure, discover functions, or extract artifacts. Whole executable paths and raw byte slices remain distinct inputs: `binary asm show --bin` is a raw blob, while executable inspection uses its documented binary argument or project configuration.


Use `rebrew binary <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew binary score --built <path> [--reference <path>] --json` | Same-offset byte agreement with the reference, whole file and per section. |
| `rebrew binary ne-compare` | Compare NE file/segment bytes and report separate content overlap. |
| `rebrew binary forms` | Decode Delphi 1 form streams and verify lossless re-encoding. |
| `rebrew binary switches` | Decode jump-table switch dispatches in a function (case → handler map). |
| `rebrew binary preview-extents` | Preview differences between native extents and stored byte verdicts. |
| `rebrew binary repair-extents` | Repair selected native inventory extents from reviewed binary evidence. |
| `rebrew binary functions` | List the binary's functions and their sizes. |
| `rebrew binary unpack-lzexe` | Unpack an LZEXE 0.90/0.91 compressed DOS executable. |
| `rebrew binary fingerprints` | Print a binary's hashes and section entropy. |
| `rebrew binary pe` | Dump PE metadata: identity, sections, security flags, loader directories, version info, debug, Rich header. |
| `rebrew binary crypto` | Detect crypto in a binary: constant tables, crypto imports, and function names. |
| `rebrew binary strings` | Extract strings from a binary, optionally with cross-references. |
| `rebrew binary xrefs` | Show cross-references to a target address. |
| `rebrew binary function` | Print a function's callers, callees, strings, globals and imports. |
| `rebrew binary analyze` | Print a binary's sections, compiler, strings, imports, coverage and library functions. |
| `rebrew binary relocs` | Compare PE base relocation sites of the reference and a built image. |
| `rebrew binary asm` | Inspect function assembly and export single or batch reconstruction artifacts. |
| `rebrew binary pdb` | Extract compiler version, flags, and function names from a PDB. |
| `rebrew binary elf-cpp` | Extract C++ RTTI, vtables, Qt 4 QMetaObject, STT_FILE TUs, and DWARF metadata from ELF binaries. |
| `rebrew binary imports` | List import-table symbols (PE IAT, ELF dynamic imports, or 16-bit NE modules) and detect import stubs. |
| `rebrew binary extract` | Extract and disassemble functions from the target binary. |
| `rebrew binary resource` | Compare / extract PE resource (.rsrc) sections. |

### `rebrew binary score`

`rebrew binary score --built PATH [OPTIONS]`

Report how many bytes equal the reference at the same file offset. The score is
split into the reference's section windows (`.text`, `.rdata`, `.data`, `.data1`,
`.rsrc`) plus a whole-file total, so a padded or shortened build cannot earn
credit for bytes outside the reference's sections. Comparing at the same offset
is what the layout work optimizes: a match means both the placement and the
content are right. `informative` counts only positions where the reference byte is
non-zero, so zero-initialized layout padding cannot inflate it. Each denominator is the
reference's bytes, so bytes a shorter build lacks count as unmatched.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--built` | path | required | Built image to compare |
| `--reference` | path | none | Reference image (default: the target's binary) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary ne-compare`

`rebrew binary ne-compare [OPTIONS] REBUILT`

Compare NE file/segment bytes and report separate content overlap.

`rebrew binary ne-compare REBUILT --original REFERENCE --window N --json` separates
full-file equality, same-offset bytes, per-index physical segment equality and
matching-content byte spans. Omitting `--original` selects the configured
reference and makes the target's `content_window` the default `--window`;
with `--original` the default is 32. Mismatch exits 1; malformed fixup blocks exit 2. Content windows
count overlapping bytes once and do not establish source recovery. Iterated
segments are compared as stored encodings; virtual expansion is not implied.
Use repeatable `--range SEG:OFFSET:SIZE` for a bounded range of plain stored
reference bytes. Segment numbers are one-based. The `regions` report counts
matching window starts, distinct covered bytes, runs, and a whole-range
verbatim file offset in the rebuild when present. The command's exit status
still follows full-file equality.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `REBUILT` | path | required | Rebuilt NE executable |
| `--original` | path | none | Reference (default: configured target) |
| `--window` | int range (≥ 1) | target `content_window`, `32` with `--original` | Minimum full content window |
| `--range` | str (repeatable) | none | Reference SEG:OFFSET:SIZE with a one-based segment |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary forms`

`rebrew binary forms [OPTIONS] [BINARY]`

Decode Delphi 1 form streams and verify lossless re-encoding.

`rebrew binary forms [IMAGE_OR_DFM] --json` decodes the supported Delphi 1 wire types
with bounded reads, preserves property order and verifies exact re-encoding.
Unsupported candidates are explicit errors (exit 2), not an omitted subset.

Use `--pack-res FORMS.RES` to write the verified raw form streams as
Win16 RCDATA. The uppercase class names must be unique. Packing includes
form streams only. Use the Win16 resource writer API for explicit names,
ordinals and flags on additional resources.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | NE executable or standalone form stream |
| `--pack-res` | path | none | Write verified form streams as a Win16 .RES |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary switches`

`rebrew binary switches [OPTIONS] [VA]`

`rebrew binary switches --all [--json] [--target NAME]`

Decode a function's jump-table switch dispatches. MSVC compiles `switch`
into a bounds-checked indirect jump (`jmp dword ptr [edx*4 + 0x...]`); this
command finds those dispatches, reads each table from the binary, and prints
index → handler VA → known function name, so hard-to-decompile switch bodies
are readable before writing C. It reads the function up to its size in the
function list, at most 512 bytes; `--window` sets the number of bytes and may
pass the function's end. Best-effort: no dispatch in that range gives an
empty result; unresolvable entries show as raw VAs; the entry count comes from
the preceding `cmp reg, N` bounds check, else from walking the table to the
first non-image entry (cap 256).

`--all` scans every function-list entry and prints one line per function
containing dispatches, with its dispatch and case counts. It reads the
instructions of a function up to its size in the function list, or up to
`--window` when the list has no size or a larger one; a table may lie anywhere.
`--offset` / `--limit` page that ranked hit list;
JSON keeps `count` as the unpaged total and adds `offset`, `limit`, and
`truncated` for the page in `with_dispatches` (alongside `scanned`). With
`--angr`, the scan builds one CFG per target on the first miss. Recovered rows
report linked VAs, table indices, entry encoding and whether the entry count
was guessed; the 256-entry cap applies.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | none | Function VA in hex (omit with --all) |
| `--window` | int | `512` | Bytes to read. Without this option also not past the function's end. |
| `--angr` | flag | `False` | On a native scan miss, recover jump tables with CFGFast. Requires `rebrew[prove]`. |
| `--all` | flag | `False` | Every function-list entry in the selected target. Does not select other targets. |
| `--limit` | int | none | Maximum `--all` hits to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many `--all` hits before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary functions`

`rebrew binary functions [OPTIONS] [BINARY]`

Omit `BINARY` for the configured project target (`--target` selects one). An
explicit binary takes precedence and works outside a project. PDB inspection
and import commands still take the binary beside the PDB.

Discovery merges rizin's `aaa` and `aa; aap` results, unwind records, ELF
function symbols and a Capstone sweep, then validates heuristic extents.
16-bit NE and DOS MZ use native discovery. In a PE, no candidate starts between
the first and last import-address-table slot: MSVC can open `.text` with the
table, and a sweep reads its pointers as code.

An extent ends at the next function start or import stub (`rebrew binary
imports list`), after the `ret` that padding follows, at the end of the
section's file bytes, or at a PE data directory the header declares inside the
section (Win2k notepad's import directory follows its last stub in `.text`);
no candidate starts inside a stub or declared directory. An import stub is
always an import, never a function. A function with no known successor before
that end stops at its first `ret`; without one it has size 0 (unknown), which
`--min-size` drops. Known errors: a switch table after the code stays in the
function only without preceding padding; an `int3` run inside a function
(after a noreturn call) can start a splitting candidate; a cold part placed
elsewhere is its own function; a first `ret` that is an early return before an
unlisted successor cuts the function there.

Discoverers are plugins: `rebrew.discoverers` entry points
(`fn(binary: Path) -> [(va, size, name)]`) join every format branch under
their entry-point name; one that raises or returns another shape is skipped
with a warning and counted as 0.

`--offset` and `--limit` page the displayed and JSON rows after discovery;
the `--output` inventory still holds every discovered function.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (default: configured project target) |
| `--min-size` | int | `8` | Drop functions smaller than this (an ELF function with a positive symbol-table size is kept) |
| `--output` / `-o` | path | none | Write function_structure.json to this path (default: stdout as text) |
| `--offset` | int | `0` | Skip this many functions before listing |
| `--limit` | int | none | Maximum functions to list (0 = none; omitted = unlimited) |
| `--fields` | str | none | Comma-separated JSON item fields (`va`, `size`, `name`); envelope fields are always included |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary unpack-lzexe`

`rebrew binary unpack-lzexe [OPTIONS] BINARY`

Unpack an LZEXE 0.90/0.91 compressed DOS executable. Many DOS games (1990s
shareware especially) shipped packed with Fabrice Bellard's LZEXE: the visible
code is an appended decompressor stub, so static analysis (function discovery,
strings, compiler detection) sees almost nothing until the image is restored.
The command rebuilds the original MZ executable (decompressed image,
reconstructed header, standard relocation table), validated byte-for-byte
against the classic `unlzexe` reference implementation.

Detection matches the decompressor stub (canonical and patched 0.91
variants), not just the `LZ91` magic, so plain MZ files are rejected.
`rebrew toolchain detect` reports `packed: lzexe 0.91` and points here on a
packed binary.

The default destination is the input path plus `.unpacked.exe`. An existing
destination is overwritten, except the packed input and, inside a project,
any target's configured reference binary: both are refused.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | required | Path to the LZEXE-packed executable |
| `--output` / `-o` | path | none | Output path for the unpacked file |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew binary fingerprints`

`rebrew binary fingerprints [OPTIONS] [BINARY]`

Print the fingerprint bundle for `BINARY` (default: project target): the
streamed file digests (`md5`, `sha1`,
`sha256`, `sha512`, `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512`,
`crc32`), `format` / `arch`, `size`, the Mandiant `imphash` (import order
preserved, ordinals as `dll.ord<N>`), the `export_hash` (SHA-256 over the
sorted, lowercased `<ordinal>:<name>` lines of the PE export table, or over
the empty string when the image has no exports), the `rich_header_hash`
(MD5 over the canonical MSVC Rich-header bytes), `section_entropies`
(per-section Shannon entropy over the raw bytes, `null` when LIEF reports a
value that is non-finite or outside 0 to 8), and `tlsh` / `ssdeep`
when their optional backend is installed (PyPI `tlsh` and `ppdeep`; no
rebrew group or extra requires them, so add them with
`uv pip install 'tlsh>=4.0,<5' 'ppdeep>=3.5,<4'`). An underivable field is
`null` (`export_hash` too when the export table is unreadable). A missing
binary exits `EXIT_ERROR` (2), as does a PE with a header that no format
backend can parse (`FingerprintError`): a truncated or corrupt file, not one
with no imports.

Use it to tell two builds apart, confirm an identical rebuild, and spot a
changed import set (imphash), export set (`export_hash`) or linker stamp
(Rich header) after a rebuild.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (default: project target) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary pe`

`rebrew binary pe [OPTIONS] [BINARY]`

Read-only PE metadata dump for `BINARY` (default: project target). An ELF or
Mach-O `BINARY` reports the shared identity block (format, arch, bits, image
base, entry point, entry bytes, size) and a note that PE-only metadata is
unavailable, not an error.

For a PE the payload carries:

- **Identity**: `format`, `arch`, `bits` (32/64 from the optional-header
  magic), `type` (`exe` / `dll` from the file-header characteristics, omitted
  when neither bit is set), `image_base`, `entry_point` (absolute),
  `entry_bytes` (the first 16 bytes at the entry point, hex; `null` when the
  address is 0 or unmapped, so a packer's stub is visible without the file),
  `subsystem`, `timestamp` (plus `timestamp_iso`, derived from the file
  value), `checksum`, `size`, `resource_count` (the leaf entries of the
  resource tree; 0 when the image has none).
- **Sections**: `name`, `virtual_address`, `virtual_size`, `raw_size`,
  `raw_offset`, `entropy` (Shannon bits per byte via LIEF, `null` when
  unusable), `characteristics` (the full `IMAGE_SCN_*` name list, ALIGN
  resolved from the nibble) and `characteristics_value` (the raw dword),
  plus `read` / `write` / `execute` resolved from the same bits.
- **`security_flags`**: booleans `aslr` (DYNAMIC_BASE), `nx` (NX_COMPAT),
  `cfg` (GUARD_CF), `gs` and `safe_seh` (from the load config),
  `high_entropy_va`, `force_integrity`, `isolation`, `seh`, plus
  `certificate_table`, alongside the raw `dll_characteristics` dword.
  `flags_summary` lists the enabled mitigations in a fixed order.
- **`security`**: an 11-item mitigation checklist in display order
  (`aslr`, `dep`, `cfg`, `driver_model`, `app_container`,
  `terminal_server_aware`, `image_isolation`, `code_integrity`,
  `high_entropy`, `seh`, `bound_image`).  Each item is
  `{"enabled", "flag", "flag_name"}`: `enabled` is `true` / `false` and
  `null` when the underlying value is unavailable (reported as unknown, never
  as a false the file did not state); `flag` is the raw DllCharacteristics bit
  (the bound-import directory size for `bound_image`); `flag_name` is the
  winnt.h name.  `security_score` is `{"enabled": N, "total": K}`: `total`
  counts the items whose state is known (11 when all are, 0 when none is) and
  `enabled` counts those that are on, so an unknown item is never scored as off.
- **`exports`**: one record per export (`name`, absolute `va`, `ordinal`,
  `forwarder`).  A forwarded export keeps its record with a `null` `va` and
  the `DLL.Function` target in `forwarder`; an ordinal-only export keeps an
  empty `name`.  `export_count` is the record count.
- **`authenticode`**: `present`, `signature_count`, and `signers` when LIEF
  exposes them.
- **`debug`**: one entry per debug directory record (`type`), with
  `pdb_path`, `guid`, and `age` for CodeView records when LIEF exposes them.
- **`rich_header`**: `present`, the XOR `key`, and the decoded
  `{id, build_id, count}` entries.
- **`presence`**: TLS directory, load config, resources, relocations,
  exports, imports; **`counts`** gives exports, imports, import DLLs, and
  relocations.
- **`delay_imports`**: one record per delay-load slot (`dll`, `name`,
  `ordinal`, `va`), read from the descriptor bytes because LIEF 0.17 misreads
  the VA-based descriptors MSVC emits.  `name` is null for an ordinal-only
  slot.
- **`tls_callbacks`**, **`safe_seh_handlers`**, **`cfg_targets`**: absolute
  VAs, in table order.  The SafeSEH and `/guard:cf` tables come from the
  load config's addresses and counts with their entries read from the image
  bytes (LIEF parses the load config but does not enumerate those entries).
- **`version_info`**: the version resource's `company_name`,
  `product_name`, `file_version`, and `original_filename`, or null when the
  image carries none of them.

An unreadable directory is `null` in these blocks; an absent one is an empty
list (null for `version_info`), so "unknown" never reads as "absent". Human
output prints one table per block, truncating large tables at 64 rows
(`--json` carries every entry).

Fields are best-effort: an attribute the installed LIEF does not expose is
omitted, not guessed. The payload has no run timestamp, so runs over the same
binary are byte-identical. A missing binary exits `EXIT_ERROR` (2).

`rebrew binary pe --json` includes the reference path, COFF `timestamp` and separate
`export_timestamp` (null when no export table exists).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (default: project target) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary crypto`

`rebrew binary crypto [OPTIONS] [BINARY]`

Detect cryptography in `BINARY` (default: project target) from two
independent signals, without external tools:

- **Constant tables** searched in the binary's data sections: the AES forward
  and inverse S-boxes (256 bytes each), the SHA-256 round constants K (64
  uint32) and initial hash H (8 uint32), the SHA-1 initial hash H (5 uint32),
  and the MD5 T table (64 uint32).  The uint32 tables are searched in both
  little- and big-endian encodings.  Each hit reports the table name, the
  absolute VA, and the section.
- **Names**: imported APIs and, when a project is present, the project's
  function names, matched against curated pattern sets for Windows
  CryptoAPI/CNG (`Crypt*`, `BCrypt*`, `NCrypt*`), OpenSSL (`EVP_*`, `RSA_*`,
  `AES_*`, `DES_*`, `SHA*`, `MD5*`, `HMAC*`), and common libraries
  (`ChaCha*`, `Poly1305*`, `Salsa20*`, `Blowfish*`, `libsodium`, `mbedtls_*`,
  `wolfSSL*`, `CRC32`).  An import is `high` confidence; a function name is
  `medium`.

`--json` prints `{"binary", "findings", "count", "by_confidence"}`, findings
sorted by confidence then name.  Each finding is a constant
(`kind`, `name`, `va`, `section`, `confidence`) or a name (`kind`, `name`,
`detail`, `confidence`). No findings is a valid result (exit 0). A finding
indicates, not proves, use: a statically linked library leaves tables whether
or not they are called.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (default: project target) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary strings`

`rebrew binary strings [OPTIONS] [BINARY]`

Extract printable strings from the binary's data sections. `--xref` adds
referencing addresses; with JSON, `--fields` selects `va`, `section`, `kind`,
`size`, `text` or `xrefs`. `count` is the filtered total; `truncated` says
whether more rows follow the page.

```bash
rebrew -o json binary strings --limit 20 --fields va,text
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (default: project target) |
| `--min-len` | int | `4` | Minimum string length |
| `--section` | str (repeatable) | none | Section to scan (repeatable; default .rdata/.data/.rodata) |
| `--filter` | str | none | Case-insensitive regex filter on string text |
| `--xref` | flag | `False` | Show referencing code addresses |
| `--offset` | int | `0` | Skip this many filtered strings before listing |
| `--limit` | int | none | Maximum strings to list (0 = none; omitted = unlimited) |
| `--fields` | str | none | Comma-separated JSON fields |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary xrefs`

`rebrew binary xrefs [OPTIONS] VA [BINARY]`

On NE images, internal far-call cross-references use declared fixups. Selector
fixups preserve the target offset in the instruction; far-pointer fixups use
the record offset. Conflicting targets remain unresolved.

Lists encoded calls, jumps and data references to the address. The scan
covers `.text` (non-NE) or code segments (NE); it does not enumerate every
runtime reference.

Image-valued x86 comparison immediates appear as `cmp`, separate from
`cmp_mem` memory accesses. Like `mov` immediates, they are possible address
references, since numeric constants can coincide with image addresses. The
scan resolves no register-relative or indexed memory address and establishes
no object extent. No-base indexed memory displacements appear as separate
`indexed_mem` candidates, index and scale kept in the instruction text: an
encoded table base, not an exact access or imported API callee.
`--kind mov_mem_store` and `--kind iat_call` keep their exact-reference meanings.

On an x86-32 PE, `iat_call` / `iat_jmp` also cover a call or jump through a
register holding an import pointer: MSVC loads it once (`mov esi,
[__imp__lstrlenW]`) and calls it repeatedly (`call esi`). The scan walks back
from each `call reg` / `jmp reg` over decoded control flow and reports the
slot only when every path loads that register from that one slot. A
predecessor is the previous instruction when it falls through, a direct `jmp`,
`jcc` or `loop`, or the `jmp [index*4 + table]` switch dispatch of a table entry
(at most 256 entries read, ending at the first outside the section). Each of
these gives no reference rather than a guess:

- a write to any part of the register after the load, explicit or implicit
  (`pop esi`, `lodsd`, `mov si, 1`), an interrupt, or undecodable bytes;
- an intervening call when the register is `eax`, `ecx` or `edx` (callees are
  taken to keep `ebx`, `esi`, `edi` and `ebp`, per the Win32 x86 conventions);
- two slots on two paths, or more than 4096 instructions walked;
- a path reaching an instruction control may also enter from code the walk
  does not follow: one with no predecessor (a function entry), a direct call
  target, an in-section address an instruction carries as a value, or an
  entry of any other pointer table (a memory operand with a register and an
  in-image displacement).

Register copies and stack spills are not followed. Invisible predecessors are
taken as absent: an indirect jump through a table whose address is not a
displacement, an exception continuation, a branch into a decoded instruction's
middle. Register calls in x86-64 images are not resolved.

`--offset` and `--limit` page the reference rows (scan order); JSON keeps
`count` as the unpaged total and adds `offset`, `limit`, and `truncated`.
Instruction text is resolved only for the page.

```bash
rebrew binary xrefs 0x401000 --json
rebrew binary xrefs 0x401000 --offset 20 --limit 10 --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | Target address in hex (0x prefix optional) |
| `BINARY` | path | none | Binary path (default: project target) |
| `--kind` | str (repeatable) | none | Only show this ref kind (repeatable) |
| `--calls-from` | int | `0` | Instead of refs TO va, inventory calls FROM the function at va, for this many bytes (resolves register-cached imports) |
| `--limit` | int | unlimited | Maximum references to list (`0` = none) |
| `--offset` | int | `0` | Skip this many references before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary function`

`rebrew binary function [OPTIONS] VA`

Per-function recon dossier: callers, callees, strings, imports, globals.
A section whose computation raised is `null` and named in `unread`
(`[{"section", "reason"}]`, reason `scan-failed`), as in
[`rebrew binary analyze`](#rebrew-binary-analyze). When the reference scan
raises (every Alpha or IA-64 image), `callers`, `callees`, `globals` and
`imports` are unread; `strings` runs its own scan. An unreadable import table
leaves `imports` unread and IAT callees unnamed. `rebrew.describe` answers
this dossier.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | Function address in hex (0x prefix optional) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary analyze`

`rebrew binary analyze [OPTIONS] [BINARY]`

One-shot intelligence dossier: binary layout, toolchain detection (diec →
PDB → PE metadata → heuristics), strings + references, imports + IAT stubs, reversed-function
coverage, dispatch tables, vtordisp (MI thunk) detection, the float-constant
pool referenced from code, FLIRT matches (when `flirt_sigs/` exists), and
NEAR_MATCHING blockers. Best-effort: a section whose scan raised is `null` and
named in `unread` (`[{"section", "reason"}]`, reason `scan-failed`); other
sections are kept. A `null` section absent from `unread` does not apply.

The Markdown report leaves out what does not apply, names every unread part in
one section at the end, and gives the binary's path from the project root (its
file name outside a project).

Works **standalone**: `rebrew binary analyze some_unknown.exe --json` runs
outside a project (the binary argument is then required). Project-scoped
sections (functions, near-match metadata, FLIRT) are `null` and `library` is
omitted, making it a first step on a binary not yet onboarded.
`rebrew.analyze` answers this standalone dossier.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (required when no project is present; default: project target binary) |
| `--min-len` | int | `4` | Minimum string length to report |
| `--top-strings` | int | `10` | How many most-referenced strings to list |
| `--function` | str | none | Drill into one function (hex VA): callers, callees, strings, imports |
| `--output` / `-o` | path | none | Write a Markdown report to this path (mutually exclusive with --json) |
| `--with-unknown-arch` | flag | `False` | Also load signature files whose architecture is not stated; on a test program they added 5,525 matches, 2 of them right |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary relocs`

`rebrew binary relocs [OPTIONS]`

`--limit 0` displays no human-readable site rows; JSON keeps the complete
site lists regardless of the display cap.

Compare the PE base relocation sites (every type but `ABSOLUTE`) of the
target's reference binary with a built image. A site is the absolute VA a
fixup patches; `missing` sites are reference-only, `extra` sites build-only.
Each is counted per section and listed with:

| Field | Meaning |
|---|---|
| `site`, `type`, `section` | Site VA, relocation type name (`HIGHLOW`, `DIR64`, ...), containing section |
| `symbol` | Nearest link-map symbol at or below the site, as `name+0xN` |
| `target` | Pointer the site holds (reference image for `missing`, build for `extra`); `null` for a type that is not a full pointer |
| `target_section`, `target_symbol` | Section and nearest link-map symbol of `target` |
| `target_data` | The `rebrew-data.toml` row whose `size` covers `target` |

Symbol names come from the MSVC link map beside the built image (`.map`) or
`--link-map`, so they describe the build's layout: exact for `extra` sites,
right for `missing` sites only where the build matches the reference. Without
a map the symbol fields are `null`. Data rows carry reference VAs.

`--pairs START:END` adds `pairs`: for sites both images relocate with a
reference pointer in `[START, END)`, one row per distinct `(reference, built)`
pointer pair with `delta` (built minus reference), `sites` count,
`reference_data` row and `built_symbol`. A displaced global shows a non-zero
delta.

Exits `EXIT_MISMATCH` (1) when any site is missing or extra, `EXIT_ERROR` (2)
when an image is not a PE, the image bases differ, or a named input is
missing.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--built` | path | none | Built image (default: build/<target>) |
| `--link-map` | path | none | MSVC link map of --built for symbol names (default: the built image's .map beside it) |
| `--pairs` | str | none | START:END hex VA range: pair reference and built operands at shared sites whose reference target is inside it |
| `--limit` | int | `50` | Max sites printed per list (0 = none; JSON lists all) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary asm`

`rebrew binary asm [OPTIONS] COMMAND [ARGS]…`

`show` disassembles one function or raw blob. `batch` emits NASM round-trip artifacts for functions bound in project sources (6 bytes and up); `--stubs` limits it to stored STUB functions, `--inline-c` selects generated C skeletons, and the two combine. `batch --output/-o` names a directory.

Use `rebrew binary asm <operation> --help` for exact arguments and examples.

| Operation | Purpose |
| --- | --- |
| `rebrew binary asm show` | Disassemble one function or a raw byte slice. |
| `rebrew binary asm batch` | Export assembly for project functions, optionally restricted to stubs. |

### `rebrew binary asm show`

`rebrew binary asm show [OPTIONS] [VA]`

`--dry-run` reports the planned function extent and artifact path without
writing source or metadata or running NASM verification. With NASM output,
`--output` writes the artifact even with `--json` or `--stats`; JSON reports
`output`, `written` and `dry_run`. Writing `--inline-c` also records dedicated
function metadata. `--target` selects the project binary and metadata module.

Disassemble one function from the target binary as a hex dump (default) or
NASM-style listing (`--format nasm`). `--imports`/`--strings`/`--hints`
annotate it with IAT imports, referenced strings and codegen hints; `--json`
emits the instruction list (address, bytes, mnemonic, operands).

`--format cfg` prints the basic-block control-flow graph instead: per block
its absolute start VA, byte size, instruction count, and first and last
instruction text; per edge the absolute VAs it connects, a `back_edge` marker
and a `kind`. A block starts at the first instruction, after each jump or
return, and at each direct jump target, so an edge always lands on the jump's
own operand; a jump into an instruction's middle gives no edge.  `kind` comes from the
source block's last instruction: `taken` (a conditional jump's target),
`not_taken` (its fall-through), `unconditional` (a `jmp`, or plain flow into
a block that starts at a jump target), `switch` (a jump-table case).  On
32-bit targets a `jmp dword ptr [reg*4 + table]` gets one `switch` edge per
distinct case target, and each case target starts a block.  The table holds
`N + 1` entries when a `cmp reg, N` bounds the index, `N` when `jb` or `jae`
tests that compare (MSVC's two-level form,
a `mov cl, byte ptr [eax + index_table]` before the `jmp`, takes the count
from the index table's bytes), else it ends at the first entry outside the
function.  MSVC memcpy and memmove index two tables below their base: after
`neg ecx` the slots run from `-(N - 1)` to 0, and a dispatch reached only
by `sub ecx, K; jb` reads slots `-K` to -1.  An entry outside the function gives no edge (within a bound the
walk goes on past it, for MSVC memcpy's unused slot 0).  A table past the extent
is read from the target binary, and table bytes inside the extent are data,
not blocks.  The default case is the guard's `taken` edge.  Other indirect
jumps give no edge. Human output lists each block as
`B<index> <va> <size> B <n> insns <first> ... <last>`, then the edges with
their kind (back edges labeled); `--json` emits the same payload with every
address as a `0x...` string, plus `block_count`, `block_total`, `block_cap`,
`truncated` and `note`. The extent is `--size`, else the function list, else
the disassembly walk; when none resolves or the VA's bytes are unreadable,
the payload has empty `blocks` and a `note` (exit 0) instead of a guessed
window. The block list is capped: `block_total`/`block_cap`/`truncated` give
the true count and whether the cap hit, and edges touching a dropped block
are omitted so the graph stays self-consistent. Segmentation is
`rebrew.binary.cfg_ged.build_cfg_view`, the segmenter behind the CFG
similarity metric (which resolves no jump table); `--format cfg` covers x86
targets.

`--format nasm --inline-c` generates an **exact-bytes naked C skeleton**
for functions without a C implementation: the target bytes are emitted
verbatim (`__asm _emit 0xNN` on MSVC, `__asm__(".byte ...")` on GCC;
no assembler-encoding risk, unlike assembler mnemonics) behind the
`REBREW_ALLOW_NAKED` fence, with a plain-C fallback for the comparison
build.  The C definition carries an ADDRESS anchor; identity, SIZE, and
`source = "naked"` live in dedicated function metadata, so the generated source
and metadata support
`rebrew test func.c --cflags /DREBREW_ALLOW_NAKED`: iterate one function
at a time through the normal compile→compare loop, then replace the
fallback body with real C and drop the define.  `rebrew build round-trip --allow-naked`
splices the naked branch.  `rebrew status` / `rebrew todo`
bucket these as byte-covered but not decompiled (`decompiled_pct` /
`naked-reconstruction`).  `rebrew binary asm batch --inline-c` generates the
selected project baseline into `output/naked/` (`binary asm batch --stubs` limits it to
stored STUB functions).

Both outputs include the inferred **calling convention** (cdecl / stdcall /
thiscall / thiscall-with-no-stack-args / ctor thunk / EH-guard thunk /
tail call / tail-call thunk),
derived from the epilogue (`ret` vs `ret N`) and this-pointer usage (ECX
dereferenced or saved to ESI/EDI/EBX without a prior memory load).  This is
the per-function answer that determines the C signature: `__stdcall`,
`__fastcall` this emulation, or naked asm for thiscall-with-stack-args on
MSVC 5.0: before writing any code.  A jmp-terminated function with a real
body (>2 insns) is a `tail call` (forwarding function); only 1-2 insn
jmp sequences are pure `tail-call thunk` entries.

When the function-list size is stale (the code continues past the declared
size, e.g. a discovery entry that truncates mid-instruction), `rebrew binary asm show`
warns and extends the dump to the disassembly extent; an explicit `--size`
is honored as-is (warn only).  The JSON report carries `stale_size` and the
pre-extension `requested_size`.

`--verify` assembles the NASM listing and compares it with the original bytes.
A byte or size mismatch exits 1. `--json` writes that report to stdout
(`roundtrip_pass`, `roundtrip_message`) and then exits. NASM missing, or NASM
producing no bytes, exits 2. In JSON mode the structured error is on stderr
and stdout is empty.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | none | Function VA in hex |
| `--size` | int | none | Function size in bytes |
| `--format` / `-f` | hex / nasm / cfg | `hex` | Output format: hex, nasm, cfg |
| `--annotate` / `--no-annotate` | flag | `True` | (hex) Annotate calls with known function names |
| `--imports` | flag | `False` | (hex) Annotate call/jmp [IAT] with import names |
| `--strings` | flag | `False` | (hex) Annotate push/mov/lea of string addresses with text |
| `--hints` | flag | `False` | (hex) Annotate decompiler-relevant codegen patterns |
| `--bin` | path | none | (nasm) Raw .bin file |
| `--label` | str | none | (nasm) Label name for the function |
| `--verify` | flag | `False` | (nasm) Verify round-trip: assemble and compare. Exit 1 on a byte or size mismatch. Exit 2 when NASM is missing or produces no bytes |
| `--stats` | flag | `False` | (nasm) Print statistics instead of source on stdout |
| `--inline-c` | flag | `False` | (nasm) Output an exact-bytes naked C skeleton: raw _emit/.byte emission behind the REBREW_ALLOW_NAKED fence + a plain-C fallback. A written file records identity in rebrew-functions.toml; source = naked is stored only in metadata |
| `--base-va` | str | `0` | (nasm) Base VA for --bin files |
| `--output` / `-o` | path | none | Output file (default: stdout) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary asm batch`

`rebrew binary asm batch [OPTIONS]`

`--dry-run` plans artifacts for the selected target without creating files or
metadata. JSON emits one summary with `output`, `total`, `ok`, `failed`,
`skipped`, `planned`, `written`, `files`, and `dry_run`; `written` is a count.
`files` contains planned paths during preview and written paths otherwise.
Counts use the selected inventory after size/stub filters; `skipped` counts
extraction failures.

`--verify` checks each written listing. A byte or size mismatch exits 1.
NASM missing, or NASM producing no bytes, exits 2. One check that cannot run
makes the batch exit 2. `--json` prints the summary first (`failed` counts
checks that did not pass), then exits 1 or 2.

Choose a dedicated output directory. Its resolved subtree is excluded from
inputs, so repeated runs, including through symlinks, retain stable filenames
and identities. Output equal to or above any configured source root is rejected
before writes or verification probes; a dedicated subdirectory remains valid.

Export assembly for project functions, optionally restricted to stubs.


```bash
rebrew binary asm batch --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--stubs` | flag | `False` | (nasm) Batch: STUB functions only |
| `--verify` | flag | `False` | (nasm) Verify round-trip: assemble and compare. Exit 1 on a byte or size mismatch. Exit 2 when NASM is missing or produces no bytes |
| `--inline-c` | flag | `False` | (nasm) Output an exact-bytes naked C skeleton: raw _emit/.byte emission behind the REBREW_ALLOW_NAKED fence + a plain-C fallback. Each written file records identity in rebrew-functions.toml; source = naked is stored only in metadata |
| `--output` / `-o` | path | none | Output directory for batch assembly |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary pdb`

`rebrew binary pdb [OPTIONS] COMMAND [ARGS]…`

`show BINARY` reads PDB/compiler evidence; `import-cflags BINARY` persists accepted S_COMPILE3 compiler flags. Inspect before importing; MSVC bitmask decoding and target scoping remain unchanged.


Use `rebrew binary pdb <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew binary pdb show` | Show PDB compiler evidence and function names. |
| `rebrew binary pdb import-cflags` | Import verified command-line flags from PDB evidence. |

### `rebrew binary pdb show`

`rebrew binary pdb show [OPTIONS] BINARY`

Extract PDB metadata for toolchain detection (e.g. MSVC `S_COMPILE3`: compiler
version and a symbolic CodeView flag list such as `sdl | pgo`, not the original
command line). `rebrew binary pdb import-cflags BINARY` writes only `/`- or
`-`-prefixed S_COMPILE3 tokens into `[compiler] cflags`, skipping the write when
none exist (`--dry-run` previews).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | required | Path to the binary whose sibling .pdb to read |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew binary pdb import-cflags`

`rebrew binary pdb import-cflags [OPTIONS] BINARY`

Import verified command-line flags from PDB evidence.


```bash
rebrew binary pdb import-cflags original/game.exe --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | required | Path to the binary whose sibling .pdb to read |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew binary elf-cpp`

`rebrew binary elf-cpp [OPTIONS] COMMAND [ARGS]…`

Extract structural C++, Qt 4, translation-unit, and DWARF metadata from unstripped (or partially DWARF-annotated) ELF binaries. When `BINARY` is omitted inside a Rebrew project, defaults to the active target binary and overlays `rebrew-functions.toml` match statuses.

Use `rebrew binary elf-cpp <operation> --help` for exact arguments and examples.

| Subcommand | Summary |
| --- | --- |
| `rebrew binary elf-cpp summary` | Combined inventory of `STT_FILE` TUs, Itanium C++ ABI classes/vtables, Qt 4 `QMetaObject`s, and DWARF `.debug_info`. |
| `rebrew binary elf-cpp tus` | Group functions by `STT_FILE` translation unit (with ARM/AArch64 `$t`/`$a`/`$x` mapping-symbol and DWARF attribution for global/weak symbols) and optionally emit format-3 `.cpp` skeletons (`--emit-skeletons`). |
| `rebrew binary elf-cpp classes` | Parse Itanium C++ ABI RTTI (`_ZTI*`), vtables (`_ZTV*`), and `.symtab` methods, and optionally scaffold `.h` class headers (`--emit-headers`, embedding Qt 4 `QMetaObject` signals/slots when present). |
| `rebrew binary elf-cpp qt-meta` | Decode Qt 4 `QMetaObject` (`*16staticMetaObjectE`) superclass, signals, slots, properties, enums, and classinfo. |
| `rebrew binary elf-cpp dwarf` | Extract DWARF `.debug_info` compile units, struct layouts with byte offsets, and subprogram ranges, and optionally emit a C header (`--emit-header`). |

```bash
rebrew binary elf-cpp summary --json
rebrew binary elf-cpp tus --top 20 --emit-skeletons skeletons/
rebrew binary elf-cpp classes --class '^MainWindow$' --emit-headers include/classes
rebrew binary elf-cpp qt-meta --class '^MainWindow$' --json
rebrew binary elf-cpp dwarf --emit-header include/dwarf_types.h
```

### `rebrew binary imports`

`rebrew binary imports [OPTIONS] COMMAND [ARGS]…`

`list` inspects import pointers. `mark` records import-stub metadata through the existing writer; use `--dry-run` to preview.


Use `rebrew binary imports <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew binary imports list` | List imported APIs and detected forwarding stubs. |
| `rebrew binary imports mark` | Annotate detected import stubs through the owning writers. |

### `rebrew binary imports list`

`rebrew binary imports list [OPTIONS] [BINARY]`

List the target binary's PE import table (DLL → API, with IAT slot VAs) and
detect `jmp [IAT]` import stubs: one-instruction thunks into imported APIs
(linker glue, not compiled C, so unmatchable by decompilation). A `jmp [IAT]`
is a stub when it opens `.text`, follows an `int3`/`nop`/`ret` byte, is a
direct `call` target, or sits next to another stub; one following only other
code is an in-function tail call (the CRT's `getSystemCP` ends in
`jmp [GetOEMCP]`) and is not listed.

An ordinal-only import (nearly all MFC DLL imports) has no hint/name entry, so
it is listed as `ordinal_<N>`. Each `--json` record is
`{"dll", "name", "iat_va", "ordinal", "hint_name_rva"}`; `ordinal` is null for
a named import. `hint_name_rva` is the hex RVA of the PE hint/name entry
(including its two-byte hint prefix), null for ordinal and non-PE imports. This
table position does not establish linker load order or ownership.

An empty `imports` list means the table was read and lists nothing. A file
whose import table cannot be read (truncated, malformed, or not an executable)
exits 2 with `cannot read the import table of <binary>`.

`--offset` and `--limit` page the import rows (sorted by IAT VA); JSON keeps
`count` as the unpaged total and adds `offset`, `limit`, and `truncated`.
Detected stubs stay unpaged beside the page.


```bash
rebrew binary imports list --json
rebrew binary imports list --offset 20 --limit 10 --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (default: project target) |
| `--limit` | int | unlimited | Maximum imports to list (`0` = none) |
| `--offset` | int | `0` | Skip this many imports before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary imports mark`

`rebrew binary imports mark [OPTIONS] [BINARY]`

Annotate detected import stubs through the owning writers.


```bash
rebrew binary imports mark --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | none | Binary path (default: project target) |
| `--rebind-retired` | flag | `False` | Replace a retired source claim with the LIBRARY import identity |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary extract`

`rebrew binary extract [OPTIONS] COMMAND [ARGS]…`

`list`, `show VA`, and `batch N` are subcommands, not positionals of
`binary extract`.


| Operation | Purpose |
| --- | --- |
| `rebrew binary extract list` | List unreversed candidates. |
| `rebrew binary extract show` | Extract and disassemble a single VA. |
| `rebrew binary extract batch` | Extract and disassemble a batch of functions. |

### `rebrew binary extract list`

`rebrew binary extract list [OPTIONS]`

List unreversed candidates.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--binary` | path | none | Path to DLL/EXE (default: from config) |
| `--min-size` | int | `8` | Minimum function size |
| `--max-size` | int | `50000` | Maximum function size |
| `--limit` | int | unlimited | Maximum candidates to list (`0` = none) |
| `--offset` | int | `0` | Skip this many candidates before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

JSON keeps `count` as the unpaged total and adds `offset`, `limit`, and
`truncated` for the page in `candidates`.

### `rebrew binary extract show`

`rebrew binary extract show [OPTIONS] VA`

The address may already be reversed and ignores batch size filters. `--size`
overrides its extent. `--dry-run` reports the expected size and output path
before parsing, extracting, or writing.

Extract and disassemble a single VA.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | VA (hex) to extract and disassemble |
| `--size` | int range (≥ 1) | none | Override catalog-recorded size for this extraction |
| `--binary` | path | none | Path to DLL/EXE (default: from config) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary extract batch`

`rebrew binary extract batch [OPTIONS] [COUNT]`

Extract and disassemble a batch of functions. The whole batch runs; if any
function fails, the command exits 1 after writing its report.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `COUNT` | int | `20` | Number of functions to extract |
| `--start` | int | `0` | Start offset for batch mode |
| `--binary` | path | none | Path to DLL/EXE (default: from config) |
| `--min-size` | int | `8` | Minimum function size |
| `--max-size` | int | `50000` | Maximum function size |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary resource`

`rebrew binary resource [OPTIONS] COMMAND [ARGS]…`

`rebrew binary resource extract PE [--output FILE] [--json]`

Byte-compare (`compare`) or extract (`extract`) the PE resource (`.rsrc`)
section. `compare` reports byte-identity, first-diff offset, diff-byte count
and size delta, and exits `EXIT_MISMATCH` (1) when the sections differ,
catching resource diffs that function-only verify/diff cannot see.


| Operation | Purpose |
| --- | --- |
| `rebrew binary resource compare` | Byte-compare the .rsrc sections of two PEs; exit 1 when they differ. |
| `rebrew binary resource extract` | Extract the .rsrc section raw bytes to output. |

### `rebrew binary resource compare`

`rebrew binary resource compare [OPTIONS] RECOMPILED ORIGINAL`

Byte-compare the .rsrc sections of two PEs; exit 1 when they differ.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `RECOMPILED` | path | required | Recompiled PE (e.g. np_recompiled.exe) |
| `ORIGINAL` | path | required | Original PE (e.g. original/notepad.exe) |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew binary resource extract`

`rebrew binary resource extract [OPTIONS] PE`

Extract the .rsrc section raw bytes to output. Refuses an output naming the
input PE or (inside a project) any target's configured reference binary.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `PE` | path | required | PE to extract the .rsrc section from |
| `--output` / `-o` | path | `resource.rsrc` | Output file |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew binary preview-extents`

`rebrew binary preview-extents --json` previews inventory differences from
stored EXACT/RELOC comparison receipts against current reference bytes,
reporting padding, unverified rows and trailing code separately. The table has
the size in the inventory, the size of the stored match and what differs.
Review, then apply selected rows with `rebrew binary repair-extents`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--limit` | int | none | Maximum rows to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many rows before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binary repair-extents`

`rebrew binary repair-extents 0xVA=SIZE... --reason TEXT [--merge 0xHEAD=0xTAIL] [--retire 0xVA] [--add-missing] [--sync-rows] [--expected-digest HASH] [--dry-run]`

Repair selected sizes in the configured native inventory, preserving unrelated
rows and their extra fields. Each span must fit file-backed executable bytes
and end before the next recorded native start. Unknown addresses (by default),
conflicting repetitions, derived coverage rows and malformed inputs fail before
any write. This is reviewed boundary evidence and earns no comparison verdict.
An `extent_history` event records old/new sizes, reason and binary hash.
Source metadata sizes, provenance and verdicts stay untouched.

`--sync-rows` also sets the matching function row's `SIZE` to the reviewed
extent (either direction) for each `0xVA=SIZE` repair and `--merge` head, in
one store write. Without it a shrunk extent never reaches the row (the regular
size writer only grows), so the row keeps reporting SIZE_MISMATCH or STUB
against bytes equal to the shortened native span.

`--add-missing` admits reviewed functions discovery omitted (e.g. a three-byte
callback below the default minimum size). A new entry cannot overlap any
retained extent; shrink an overextended predecessor in the same operation when
native evidence requires it. Existing rows keep their fields and order.
Admission records `old_size: null` in the extent history and leaves source
identity, ownership and STATUS unchanged.

`--merge 0xHEAD=0xTAIL` absorbs the immediately following row into the head
(the inverse of a split): the head grows to the tail's end, the tail row is
removed, and its extent history is preserved on the head. `--retire 0xVA`
removes a reviewed erroneous row and applies only with a preview's
`--expected-digest`. Retiring a row inside a retained extent leaves an
`extent_history` event on that extent's row naming the retired `va`, `size` and
`name`; a replayed retirement converges only when such an event names the
address, so an address that never held a row is refused (exit 2). A replayed
merge or retirement is not reapplied: its `merges`/`retirements` entry carries
`already_applied: true` (with `old_size: null` or `row: null`), and a run whose
every change is such an entry exits 0 without writing. A merge head cannot
also be resized; a retired row cannot also be resized or merged. Neither option
touches source bindings or earned verdicts; retire those through their own
reviewed writers.

Preview with `--dry-run --json`, then repeat with `--expected-digest HASH` to
guard updates, reason, admission policy, and complete inventory/binary inputs
under the inventory lock. `--target` selects inventory and binary; `--json`
emits one result document. Regeneration and selected repairs share the
output-file lock; regeneration refuses to replace reviewed extent history
(reconcile the inventory or choose a new output).

```bash
rebrew binary repair-extents 0x401000=16 --reason proof --dry-run
rebrew binary repair-extents 0x401010=3 --add-missing --reason proof --dry-run
rebrew binary repair-extents --retire 0xVA --reason TEXT --dry-run --json
```

Save the retire preview's receipt: `retirements` holds the complete original
rows and history, and applying requires its `--expected-digest`. Combine
retirement with `0xNEW=SIZE --add-missing` to replace an interior discovery
artifact in one locked write. Source identities and verdicts are unchanged.


| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SPECIFICATIONS` | str… | none | Native 0xVA=SIZE repairs (optional with --merge/--retire) |
| `--reason` | str | required | Reviewed native boundary evidence |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--add-missing` | flag | `False` | Explicitly admit reviewed functions absent from the inventory |
| `--merge` | str (repeatable) | `[]` | Absorb a following inventory row: --merge 0xHEAD=0xTAIL (repeatable, in order) |
| `--retire` | str (repeatable) | `[]` | Retire a reviewed erroneous inventory row (repeatable; requires preview digest) |
| `--sync-rows` | flag | `False` | Also set the matching function row SIZE to the reviewed extent |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Metadata

### `rebrew metadata`

`rebrew metadata [OPTIONS] COMMAND [ARGS]…`

Select and transfer the four managed metadata stores: TOML (default), SQLite
(one project-wide `rebrew-metadata.sqlite3`), or PostgreSQL (a configured
database). `rebrew-project.toml` stays TOML. Domain commands use the selected
backend. See
[metadata storage](METADATA.md#storage-api-and-backend-selection).

```bash
rebrew metadata migrate sqlite --dry-run --json
# Set reviewed_digest to input_digest from the reviewed preview.
rebrew metadata migrate sqlite --expected-digest "$reviewed_digest"
rebrew metadata backup --dir /off-tree/backups --json
# Set backup_path to the file value returned by the backup command.
rebrew metadata restore --file "$backup_path"
```

| Operation | Purpose |
| --- | --- |
| `rebrew metadata checkpoint` | Check stored function verdicts against a Git baseline and all target measurements. |
| `rebrew metadata reconcile` | Catch up replicas and report unavailable destinations. |
| `rebrew metadata split-functions` | Repartition existing function TOML records into drop-ins. |
| `rebrew metadata migrate` | Transfer managed documents between storage backends. |
| `rebrew metadata backup` | Export the active local metadata store and recovery files. |
| `rebrew metadata verify-backup` | Prove a backup bundle restorable without installing it (restore drill). |
| `rebrew metadata restore` | Restore a reviewed local metadata bundle. |

### `rebrew metadata checkpoint`

`rebrew metadata checkpoint [--base REV] [--exceptions FILE] [--jobs N] [--timeout SECONDS] [--json]`

Compare active function rows with the tracked function store and its drop-ins
at `REV` (default `HEAD`), and measure every configured target with
`verify --no-promote`, which checks linked EXACT evidence against current
inputs. No verdicts are written. The child verify runs for at most `--timeout`
seconds (default 3600); on expiry the command fails naming the timeout and
writes no verdict. A cold compile cache under a slow runner needs a warm
cache, a faster runner, or a longer `--timeout`.

Reviewed prebuilt library rows earn a checkpoint measurement when their
identity receipt matches the target, the configured provider maps the exact
symbol at its native VA, and the complete raw-linked extent matches native bytes.

Findings: a lower stored status or lost binding, a stored status above the
measured verdict, and a stored STUB whose body measures higher. Rank:
EXACT, RELOC, PROVEN, NEAR_MATCHING, SIZE_MISMATCH, STUB, then all others.
Unmeasured stored rows are listed separately. Reviewed exceptions are one
`MODULE 0xVA reason` per line, `#` comments allowed. Exits 1 for unexcepted
findings or unmeasured rows and 2 for invalid inputs. JSON includes `base` (resolved
commit), `items`, `total`, `failed`, `unmeasured`, and `unmeasured_items`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--base` | str | `HEAD` | Git revision containing baseline function rows |
| `--exceptions` | path | none | Reviewed exceptions |
| `--jobs` / `-j` | positive int | project jobs | Workers per target |
| `--timeout` | positive int | `3600` | Seconds the child verify may run |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew metadata split-functions`

`rebrew metadata split-functions [OPTIONS]`

`rebrew metadata split-functions --dry-run --json` previews moving qualified
function rows from the main TOML into module-named drop-ins. Each repeated
`--module MODULE` gets its own file; the rest go to `other-modules.toml`.
Source evidence and existing drop-in ownership stay put. Repeat with
`--expected-digest HASH` to apply under the TOML lock.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--module` | str (repeatable) | `[]` | Modules to separate explicitly |
| `--expected-digest` | str | none | Apply a reviewed preview |
| `--target` / `-t` | str | none | Select the project target |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |


### `rebrew metadata reconcile`

`rebrew metadata reconcile [OPTIONS]`

Catch up recovered metadata replicas and report unavailable destinations.
`rebrew metadata reconcile --dry-run --json` previews the queued replication. Each item's `diverged` lists documents whose replica text differs from the reconciled state (e.g. a replica file reset outside rebrew); reconcile rewrites them, the dry run only lists them.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew metadata migrate`

`rebrew metadata migrate [OPTIONS] BACKEND`

Validate and copy all managed stores to `toml`, `sqlite`, or `pgsql`, verify
the destination, then update `[metadata].backend`, retaining the source.
Destination-only documents listed by the preview are removed so old settings
cannot reappear after switching back. `--expected-digest` rejects changes to
either side since the preview, which creates no files.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BACKEND` | `toml` / `sqlite` / `pgsql` | required | Destination backend: toml, sqlite or pgsql |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew metadata backup`

`rebrew metadata backup [OPTIONS]`

Copy the active TOML or SQLite backend into a directory. PostgreSQL is refused;
use `pg_dump` / `pg_restore` for the database and copy the project files
separately (see [PostgreSQL backup and restore](METADATA.md#postgresql-backup-and-restore)).

TOML copies the store trees, project config, the GA log
(`.rebrew/ga_runs.jsonl`) and the BinSync baselines (`.rebrew/sync/*.toml`)
into a bundle directory. SQLite writes `rebrew-metadata.backup.sqlite3` via
its online backup API, with the same `.rebrew/` sidecars beside it. An
existing destination can yield a new bundle path; restore from the printed
path or the JSON `file` field. Both bundle types include `rebrew-project.toml`,
configured target binaries, and configured BinSync state directories when
project-relative and present. TOML files and sidecars are compared byte for
byte with their sources, and `rebrew-backup.manifest.json` records each copied
file's size and SHA-256; SQLite also checks database schema and row count. A
TOML backup does not validate metadata records and requires at least one
managed metadata store, even when project configuration and GA log exist.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--dir` | path | required | Directory to copy the active metadata backend's stores (with GA log and BinSync baselines) into |
| `--keep` | integer | unset (keep all) | After publishing, delete older backup generations beyond the newest N (the canonical bundle and the just-published generation are never deleted; JSON reports the `pruned` paths). A value below 1 exits 2 before anything is written |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew metadata verify-backup`

`rebrew metadata verify-backup [OPTIONS]`

Prove a backup bundle restorable without installing it: manifest
verification plus restore's pre-write checks (TOML parse, SQLite
schema/integrity, durable-extra validation; a store must be present). Writes
nothing. Schedule it against the newest off-tree bundle (an unverified backup
is a hypothesis); exit 0/1 and the one-line JSON error give the job something
to alert on.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--file` | path | required | TOML bundle directory or SQLite backup file to verify |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew metadata restore`

`rebrew metadata restore [OPTIONS]`

Install a metadata backup. The manifest is verified before writing; a bundle
with a missing or corrupted file is refused. TOML bundles' managed stores and
project config must parse as TOML (parsing does not establish domain-record
validity); SQLite backups also pass schema and integrity checks. Existing
stores, GA log and baselines are preserved as `.before-restore` sidecars, then
the backup, GA log, baselines and other `.rebrew/` extras are installed. With
several configured read/write backends, the restored backend then replaces the
other replicas, so a later reconcile does not undo the restore.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--file` | path | required | Backup made with 'rebrew metadata backup' |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Data

### `rebrew data`

`rebrew data [OPTIONS] COMMAND [ARGS]…`

`rebrew data list` lists globals bound to the active target module, plus
library modules that are not themselves targets (`MSVCRT`, `ZLIB`). Rows bound
only to another target are excluded. Optional ADDRESS anchors resolve C
declarations; dedicated metadata supplies identity and state. `rebrew status`,
`rebrew todo`, `rebrew recommend`, `rebrew verify --data`, and the portable
`coverage-<target>.toml` from coverage export count the same rows.

The inventory separates source storage owners (`defined_in`), syntactic symbol
users (`referenced_in`), and all declaration sites (`declared_in`). The table's
single `Owner` column shows a source file or `library:object`; JSON keeps each
kind's evidence separate. An extern declaration or DATA/GLOBAL metadata row
alone does not own storage. `summary.multiple_definitions` counts globals with
multiple source definitions. An empty owner list means no source definition;
identifying a library owner needs archive/map evidence. The raw source scan
neither expands macros nor selects conditional build branches.
`library_owners` records archive/member, link symbol, linked VA, map hash, and
evidence (`link-map` or `link-map+archive`); `summary.library_owned` counts
established library owners. The default map is the MSVC `.map` beside
configured `raw_link`; `--link-map` selects another. COMMON data requires a
unique defining member in an already-cached configured archive the map
selected. Missing automatic maps or archives leave attribution unknown; the
scan never downloads libraries. Map addresses can differ from reference VAs,
so match symbol names. DLL import slots, uncertain aliases, and unselected
archive members are excluded.

Metadata changes use `data set`: combine fields (`--type`, `--name`, `--size`, `--section`, `--file`, `--storage-kind`, `--backing`, `--link-symbol`, `--kind`, or `--note`), repeating `0xVA=VALUE` for multiple records. A size change clears the current verdict but keeps its historical `verification` record. Sections include `.data`, `.rdata`, `.bss`, and `.text` (embedded data such as compiler jump tables); `--storage-kind 0xVA=span` marks a layout view without its own allocation. `data move 0xOLD 0xNEW` re-addresses one row. No operation treats a declaration, alias, or interior view as another storage allocation.

Storage kinds (`--storage-kind 0xVA=KIND`): `object`, `alias`, `literal`,
`span`, `import`. `--backing 0xVA=GLOBAL` names an alias's allocation,
`--link-symbol 0xVA=SYMBOL` its verified native symbol. Backing aliases inherit
ownership; compiler literal and library labels need verified native-symbol
mappings; PE IAT slots are linker-owned pointers; layout spans have no
standalone owner. Owner, users and declarations stay separate.

`data header --output/-o FILE` generates declarations; physical section grouping does not establish game/CRT ownership, so preview and reconcile the header with canonical subsystem and CRT headers. `data layout` separates audit, fill, own, fix-ownership, and converge. Establish full extents and provenance before emitting storage. Convergence measures the existing build without re-linking between rounds.


Use `rebrew data <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew data list` | Inventory globals and report section summaries or conflicts. |
| `rebrew data status` | Show how many data identities have meaningful, generated, or missing names. |
| `rebrew data resolve` | Find named allocations that cover an address and access width. |
| `rebrew data audit-literals` | Compare complete compiler literals at operand-selected native locations. |
| `rebrew data set` | Set one or more non-verdict metadata fields atomically. |
| `rebrew data move` | Re-address one data row, refusing an occupied target address. |
| `rebrew data mark-literals` | Mark rows the link map shows to be compiler literals (storage_kind=literal). |
| `rebrew data pair` | Pair two targets' copies of one function and give their data operands one name. |
| `rebrew data dispatch` | Decode dispatch tables and their storage extents. |
| `rebrew data bss` | Report BSS extents and gaps. |
| `rebrew data fix-bss` | Generate BSS padding from proven extents. |
| `rebrew data header` | Generate canonical global declarations. |
| `rebrew data annotate` | Record discovered globals in dedicated data metadata. |
| `rebrew data layout` | Audit and repair linked data layout. |

### `rebrew data list`

`rebrew data list [OPTIONS]`

Inventory globals and report section summaries or conflicts.
`Annotated %` is each section's share covered by the union of annotated
type-sized spans. When the binary's sections are not read, `--json` answers
`sections: null` and names it in `unread` (`[{"section": "sections",
"reason"}]`, as in [`rebrew binary analyze`](#rebrew-binary-analyze)): reason
`missing` (no binary) or `scan-failed` (unparseable); globals then carry no
section. `rebrew.data_list` answers this reply.

`--offset` and `--limit` page the displayed and JSON `globals` after conflict
filtering; `count` and `summary.total` stay the unpaged total. `--summary`
skips paging (it emits section progress only).


```bash
rebrew data list --json
rebrew data list --offset 20 --limit 10 --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--link-map` | path | none | MSVC link map for library data owners (default: raw_link's .map) |
| `--conflicts` | flag | `False` | Show only globals with type conflicts |
| `--summary` | flag | `False` | Show section-level summary only |
| `--limit` | int | unlimited | Maximum globals to list (`0` = none) |
| `--offset` | int | `0` | Skip this many globals before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

`--all-targets` reports each target independently in configured order with its
own raw link map; it excludes an explicit `--link-map`.

### `rebrew data status`

`rebrew data status [OPTIONS]`

Counts each stored (module, address) identity visible to the selected target
once; declarations without a metadata row do not count. `meaningful_percent`
is the share of rows whose name is present and matches no known placeholder
pattern (generated names include `DAT_00401000`, `dword_401000`,
`g_gap_00401000`); an empty inventory reports 0.0%. A missing name counts as
unnamed; a descriptive imported symbol counts as meaningful, so the result
measures current naming coverage regardless of who supplied the name.

```bash
rebrew data status
rebrew data status --all-targets --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json` | flag | `False` | Output results as JSON |
| `--target` / `-t` | str | none | Select a project target. Defaults to the configured default target. |
| `--all-targets` | flag | `False` | Report each configured target separately. Excludes `--target`. |

### `rebrew data resolve`

`rebrew data resolve [OPTIONS] ADDRESS...`

`rebrew data resolve ADDRESS --width 4 --target TARGET --json` reports the named
allocation candidates whose stored extents cover the complete access. Supply
multiple addresses to look them up in the same target. Aliases and layout
spans do not establish ownership. Overlap is reported as ambiguous. Treat
the results as metadata evidence when reviewing address rewrites.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `ADDRESS` | str… | required | One or more hexadecimal addresses |
| `--width` | int | `1` | Width of the whole access in bytes |
| `--json` | flag | `False` | Output results as JSON |
| `--target` / `-t` | str | none | Select the target address space |


### `rebrew data set`

`rebrew data set [OPTIONS]`

Set non-verdict fields in one atomic patch. Repeated fields for one identity must
agree. All fields and the existing store are checked before publication; any
failing row leaves the store unchanged.

Preview with `--dry-run --json`, review `input_digest` and `set`, then repeat with
`--expected-digest HASH`; a changed store rejects the apply. Previews create no
metadata, lock sidecars or directories. Notes and no-op edits keep verdicts;
definition, identity and placement edits invalidate the verdict but keep its
`verification` record. Patches cannot supply a verdict or forge evidence/provenance.

```bash
rebrew data set --type 0x401000=int --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--storage-kind` | str (repeatable) | `[]` | 0xVA=KIND: object, alias, literal, span, or import (repeatable) |
| `--backing` | str (repeatable) | `[]` | 0xVA=SYMBOL: backing storage for an alias (repeatable) |
| `--link-symbol` | str (repeatable) | `[]` | 0xVA=SYMBOL: exact native linker symbol for an analysis label (repeatable) |
| `--type` | str (repeatable) | `[]` | Set a global's declared type in rebrew-data.toml: 0xVA=TYPE (repeatable) |
| `--name` | str (repeatable) | `[]` | Set a global's C identifier in rebrew-data.toml: 0xVA=NAME (repeatable) |
| `--size` | str (repeatable) | `[]` | Set a global's positive byte size: 0xVA=BYTES (decimal or hex, repeatable); clears its stored verification verdict |
| `--section` | str (repeatable) | `[]` | Set a global's PE section in rebrew-data.toml: 0xVA=.data (repeatable) |
| `--file` | str (repeatable) | `[]` | Set the source file that defines a global: 0xVA=PATH (repeatable) |
| `--kind` | str (repeatable) | `[]` | Set a global's kind: 0xVA=GLOBAL&#124;DATA&#124;VTABLE&#124;STRING (repeatable) |
| `--note` | str (repeatable) | `[]` | Set a global's free-text note: 0xVA=TEXT (repeatable); keeps its verdict |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data move`

`rebrew data move [OPTIONS] OLD_VA NEW_VA`

Re-address one row of the active target in one locked rewrite, stamped
`updated_by = "data"`. Every field moves, including `verification` (its
`definition_hash` names the old VA); `status` is dropped since it compared bytes
at the old address, and the next `rebrew verify --data` measures the new one.
Refused, nothing written: equal addresses, no row at `OLD_VA`, a row already at
`NEW_VA`, or a row whose `file` still has an ADDRESS anchor for `OLD_VA` (update
or remove it first). A rerun after the move is also refused as "no data row":
the old address is not recorded. Only addresses are checked; `rebrew lint` W038
reports an extent now overlapping another row. JSON: `{dry_run, moved: {module, from, to, name, status_was}}`.

```bash
rebrew data move 0x10035400 0x10035408 --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `OLD_VA` | str | required | Address of the row to move (hex) |
| `NEW_VA` | str | required | Address it moves to (hex) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data mark-literals`

`rebrew data mark-literals [OPTIONS]`

Mark rows the link map shows to be compiler literals (storage_kind=literal).

A row whose VA holds a `??_C@` string or `__real@` constant in the map gets
`storage_kind = "literal"` and `link_symbol` = that symbol in one locked write
(`updated_by = "data"`). Rows match by VA, so the map must come from a
reference-aligned link (`rebrew build check-data-placement` clean). A row with no
kind or `object` is replaced; `alias`, `span` and `import` rows, and VAs holding
two literal symbols, are left alone under `conflicts`. JSON carries `marked` (with
`storage_kind_was` / `link_symbol_was`), `unchanged`, and `conflicts`.


```bash
rebrew data mark-literals --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--link-map` | path | none | MSVC link map of a reference-aligned build (default: raw_link's .map) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data audit-literals`

`rebrew data audit-literals [OPTIONS] OBJ`

`rebrew data audit-literals f.obj --va 0x401000 --symbol _f --size 24 --json`
reads an i386 COFF object and the reference binary, writing nothing. Each compiler
string/float reference reports its full object bytes and the bytes at the pool
base the native DIR32 operand selects, interior addends included. Embedded NULs
do not truncate strings; equal-value pools keep distinct addresses. Unknown
extents, unsupported relocation kinds and unmapped/truncated spans fail (exit 1);
invalid inputs exit 2. Value agreement proves neither raw-link placement nor
storage ownership. The audit is opt-in and does not change STATUS.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `OBJ` | path | required | Compiled i386 COFF object |
| `--va` | str | required | VA in hex (e.g. 0x10009310) |
| `--symbol` | str | required | Exact defined object function symbol |
| `--size` | int | required | Complete native function extent in bytes |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data pair`

`rebrew data pair [OPTIONS] VA_A VA_B`

Pair two targets' copies of one function and give their data operands one name.

With two binaries built from one source, a shared C file spelling a global as a
raw address matches only that address's target, and `source symbolize` needs
base relocations most executables lack. This decodes both reference bodies
(`VA_A` in `--from`, `VA_B` in `--target`) instruction by instruction and pairs
every absolute operand lying in a non-code section of each image. A pair named
on one side only yields the other side's row (same name, size, type and kind;
an interior operand creates the row at the paired start) through the locked data
writer. Pairs named differently per side, conflicting names proposed for one new
row, and overlapping existing or proposed extents are left alone as `conflict`s.
Each new extent must fit one non-code section; repeated compatible writes are
combined. Pairs named on neither side are `unnamed` unless `--name-unnamed`
creates the same row in both targets for each such pair whose instructions
access memory there: name `g_` plus the `--from` address in lowercase unpadded
hex (the project's existing address-row label), `size` the widest paired
access, `type` only when every access has one width (`unsigned char`,
`unsigned short`, `int`; `float` or `double` when all are x87 operands). The
pair's `evidence` lists widths and access count. A pair reached only by
address-taking instructions (`push offset`, `lea`) evidences no extent and stays
`unnamed`; an extent overlapping an existing or proposed row on either side is a
`conflict`. The row is a layout label, not an ownership or type claim: review,
then rename or retype it with `data set`.

Instructions must agree in registers, widths, addressing modes, prefixes and
non-data constants; internal relative branches keep their offsets; external
direct calls and branches may target different addresses. Other operand
differences are refused. JSON has a separate `calls` list (text: call pairs),
each entry with instruction `offset`, hex destinations `a` and `b`, and
`name_a`/`name_b` from the function rows there (`null` when unnamed). These are
positional associations, not proof of callee equivalence; they never create
metadata rows or rewrite calls.

`--rewrite` replaces raw `--from` address casts in the shared source with
`&name` and declares the names on an existing one-line unconditional extern or
an empty gap between top-level parser nodes (not comments or preprocessor
branches); with no eligible line the rewrite is refused. Line numbers do not
move. Re-test both targets afterwards.

```bash
rebrew data pair 0x402320 0x401e50 --from a.exe -t b.exe --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA_A` | str | required | Function VA in --from |
| `VA_B` | str | required | Function VA in the selected --target |
| `--from` | str | required | Target whose rows and addresses the shared source spells |
| `--size` | int | none | Body size in bytes (default: the --from function row) |
| `--rewrite` | path | none | Shared C source: replace raw --from address casts with the names |
| `--name-unnamed` | flag | `False` | Create a g_<--from address> row in both targets for pairs named on neither side, sized from the instructions' access width |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data dispatch`

`rebrew data dispatch [OPTIONS]`

Decode dispatch tables and their storage extents.


```bash
rebrew data dispatch --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--link-map` | path | none | Accepted but not read here; only `data list` loads library owners (passing it prints a warning) |
| `--min-table-len` | int | `3` | Minimum number of entries to qualify as a dispatch table |
| `--max-pointer-stride` | int | `4` | Maximum byte stride between pointer slots when scanning for tables |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data bss`

`rebrew data bss [OPTIONS]`

Report BSS extents and gaps.


```bash
rebrew data bss --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--link-map` | path | none | Accepted but not read here; only `data list` loads library owners (passing it prints a warning) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data fix-bss`

`rebrew data fix-bss [OPTIONS]`

Generate BSS padding from proven extents.


```bash
rebrew data fix-bss --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--link-map` | path | none | Accepted but not read here; only `data list` loads library owners (passing it prints a warning) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data header`

`rebrew data header [OPTIONS]`

Generate canonical global declarations.


```bash
rebrew data header --output include/rebrew_globals.h --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--force` | flag | `False` | Overwrite an existing generated header |
| `--output` / `-o` | path | none | Header output file (default: {reversed_dir}/rebrew_globals.h) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data annotate`

`rebrew data annotate [OPTIONS]`

Record discovered globals in dedicated metadata.


```bash
rebrew data annotate --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data layout`

`rebrew data layout [OPTIONS] COMMAND [ARGS]…`

Audit and repair linked data layout.


| Operation | Purpose |
| --- | --- |
| `rebrew data layout audit` | Check per-object data spans, ordering, and storage ownership. |
| `rebrew data layout fill` | Generate padding for uncovered initialized-data and BSS byte ranges. |
| `rebrew data layout own` | Move placeholder globals into their owning source files. |
| `rebrew data layout fix-ownership` | Move global definitions so each source owns a contiguous address range. |
| `rebrew data layout converge` | Adjust leading data padding from measured object placement. |

### `rebrew data layout audit`

`rebrew data layout audit [OPTIONS]`

Audit linked layout using provenance and locked metadata owners.


```bash
rebrew data layout audit --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--section` | str | `.data` | Section to audit (.data or .rdata) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data layout fill`

`rebrew data layout fill [OPTIONS]`

Fill uncovered ranges with reviewed padding and record their extents.


```bash
rebrew data layout fill --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--bss-only` | flag | `False` | Only BSS pads; skip initialized-region pads |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data layout own`

`rebrew data layout own [OPTIONS]`

Move placeholder globals into the source files identified by linked layout evidence.


```bash
rebrew data layout own --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--stub-file` | path | none | Stub TU whose placeholders to own (default src/link_stubs.c) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data layout fix-ownership`

`rebrew data layout fix-ownership [OPTIONS]`

Move global definitions so each source owns a contiguous address range.


```bash
rebrew data layout fix-ownership --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew data layout converge`

`rebrew data layout converge [OPTIONS]`

Adjust leading data padding using measured object placement.

A TU whose source is newer than its object is not measured, so a rerun before
the next build never applies a delta twice. Such TUs are listed under `skipped`
(`{"tu", "reason": "source newer than object"}`), counted in the text line, and
may stay off until you rebuild and rerun.

```bash
rebrew data layout converge --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--rounds` | int | `1` | Measure/adjust rounds in this invocation. The built binary is not re-linked between them, so an extra round re-measures the same build; rebuild and re-run for a new fixed point |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Types

### `rebrew types`

`rebrew types [OPTIONS] COMMAND [ARGS]…`

Manage type bindings and declaration contracts, check layouts, and recover
structures from decompiler evidence. Preview source edits and byte-verify
affected functions after declaration changes.


Use `rebrew types <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew types check` | Check declared structs against decompiler offset evidence. |
| `rebrew types bind` | Bind a type to a target layout after sizeof/offsetof compiler checks. |
| `rebrew types migrate-context` | Rewrite legacy type context digests to the checkout-independent form. |
| `rebrew types contracts` | Audit declarations, definitions and callers in actual target/include contexts. |
| `rebrew types reconcile` | Review and apply a canonical subsystem-header signature across targets. |
| `rebrew types apply` | Rewrite one parameter's type in project C source (recovered types reach the compiler). |
| `rebrew types recover` | Recover struct definitions from decompiler output. |

### `rebrew types check`

`rebrew types check [OPTIONS]`

Check declared structs against decompiler offset evidence and managed type
bindings for stale inputs. JSON includes `type_findings`; invalid or stale
managed bindings exit 1. Registered headers are checked independently of
decompiler evidence. Raw conditional fields are incomplete until a compiler
selects the target branch.


```bash
rebrew types check --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--compile` | flag | `False` | Recompile managed sizeof/offsetof assertions |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew types contracts`

`rebrew types contracts [OPTIONS]`

`rebrew types contracts --name queue --all-targets --json` inventories each
selected target's build providers and actual include closure, comparing function
declarations/definitions, unmarked global declarations and return-using calls,
independent of STATUS. Static symbols belong to their own translation units.
Return/value/pointer, argument-count and calling-convention disagreements are
distinct findings; opaque pointer views are review findings. Simple typedefs
resolve per source context. Parse errors/missing C tokens, missing or ambiguous
aliases, unresolved includes and unsupported declarations stay explicit
uncertainty. A syntax/context audit, not a preprocessor or compiler proof; errors
or uncertainty exit 1. A source the binding read refuses (a metadata comment, a
malformed or conflicting `ADDRESS:` anchor) stops the audit with an error naming
its file and line. JSON `header_duplicates` reports matching function and
object declarations with one header candidate per translation unit and target,
for reviewing include order and declaration removal.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--name` | str | none | Audit one C name; defaults to every declaration |
| `--image-headers` | flag | `False` | Resolve SDK headers from the admitted compiler images |
| `--json`, `--target` / `-t`, `--all-targets` | | | [Shared options](#shared-options) |

### `rebrew types reconcile`

`rebrew types reconcile [OPTIONS] NAME HEADER`

`rebrew types reconcile queue src/api.h --prototype 'int queue(int id)' --dry-run`
previews one reviewed signature across every configured target. The existing
canonical project header is checked even if no current source includes it.
Definitions keep their parameter names and bodies; conflicting per-file
prototypes are removed and real header includes added at the declaration
position. The report has complete source diffs, caller argument expressions,
proposed parameter types and every affected target/source context. Conversion
semantics still need compiler checks and affected-function verification.

Pass the preview's `input_digest` as `--expected-digest` to apply the same
reviewed inputs. Exact snapshotted bytes drive the edits; the source/provenance
writer rolls back earlier source edits after a failed publication. No comparison
verdict is assigned. Refused (repair explicitly first): external SDK files,
static or target-conditional signatures, variadic definitions, unknown contexts,
incompatible argument counts, and return statements needing a body repair.
Whole-header matching include guards are kept; comments and disabled includes
cannot suppress inserting a real declaration.

`--verify` in both preview and apply compares native results for affected
translation units and restores source and header edits if a comparison changes;
the guarded apply requires the preview digest and leaves stored verdicts
untouched. The same `--link-check PATH` on both runs a project executable that
rebuilds and checks the linked image.

Opt-in `--image-headers` (`types contracts` or `types reconcile`) resolves SDK
includes from the configured compiler images; without it include discovery is
unchanged. Headers are freshly extracted from local immutable image IDs; images
are never pulled. Reports include `compiler_images` and use `image://<id>/...`
paths in `input_hashes` and other header references, so a preview digest stays
valid across processes with different extraction directories. Before apply,
reconciliation rechecks image identity and extracted header contents under the
publication lock; changed image IDs or audited header contents need a new
preview.

Named audits scope per-site typedef and multi-declarator function uncertainty
to the selected name; an unfiltered `types contracts` audit shows unrelated
declarations. Each physical file is extracted once; its sites and calls keep
every translation-unit context. Reconciliation keeps include rescanning, byte
snapshots and publication checks. Include scanning caches only lexical
directives from identical bounded header texts; path resolution, shadow probes,
content hashes and race checks stay fresh.

Incomplete include closures, unknown compiler profiles and C parse errors block
reconciliation even when the selected name is absent. Missing headers, macro
expansion and parser recovery can hide affecting declarations or calls;
raw-text absence does not prove independence. Refusals name the first five
incomplete contexts and count the rest. With `--image-headers`, reports still
say `preprocessed=false`.

```bash
rebrew types reconcile queue src/api.h --prototype 'int queue(int id)' --image-headers --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | C function name to reconcile across every target |
| `HEADER` | path | required | Existing canonical subsystem header |
| `--prototype` | str | required | Complete reviewed C prototype |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--image-headers` | flag | `False` | Resolve SDK headers from the admitted compiler images |
| `--verify` | flag | `False` | Require unchanged native measurements when applying |
| `--link-check` | path | none | Run a project executable during verified apply |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew types bind`

`rebrew types bind [OPTIONS] IDENTITY FILE SYMBOL`

```bash
rebrew types bind engine.object src/object.h OBJECT --size 0x228 --native-size 0x228 \
  --extent allocation --field name=0 --evidence 'A.0x401000 allocates 0x228' --json
```

`IDENTITY FILE SYMBOL` identifies a type independently of its spelling. Sizes
accept decimal or hex. `--extent` is `allocation` (default) or `stride`;
`--field member=offset` repeats and excludes bitfields. `--cflags` defaults to
the target flags. `--dry-run` validates and previews without compiling or
writing. `--target` selects the native binary/compiler context. Writes require a
unique parseable definition, a C view within the native extent, and passing
target compiler assertions. No link, allocation or function/data verdict is
created. Rebind the same ID after reviewing stale evidence, including after
source rename/move. Evidence is reviewed input; Rebrew never infers a native
extent from sizeof.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `IDENTITY` | str | required | Stable type ID, independent of the C name |
| `FILE` | path | required | Owning C source or header |
| `SYMBOL` | str | required | C typedef or struct tag |
| `--size` | str | required | C sizeof in bytes (decimal or hex) |
| `--native-size` | str | required | Evidenced native extent in bytes |
| `--evidence` | str | required | Native allocation/stride and instance evidence |
| `--extent` | str | `allocation` | Native extent kind: allocation or stride |
| `--field` | str (repeatable) | `[]` | Compiler-check member=offset (repeatable; no bitfields) |
| `--cflags` | str | none | Compile flags; defaults to target flags |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew types migrate-context`

`rebrew types migrate-context [OPTIONS]`

```bash
rebrew types migrate-context --dry-run
```

A type record's compiler-context digest spells project paths relative to the
project root, so evidence stays fresh in a clone elsewhere. Records bound by
earlier releases hash absolute paths: `types check` and lint W031 accept them in
the recording checkout and report them stale anywhere else. This rewrites the
selected target's context digests to the portable form only where source,
header and binary digests still match and the stored digest equals the legacy
one at this location; other rows await a reviewed rebind. Run it once in the
recording checkout, then commit the store.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew types apply`

`rebrew types apply [OPTIONS] TARGET_IDENT`

Rewrite one parameter's type in project C source (recovered types reach the compiler).
The function is the one the argument names: a C name or decorated symbol
(`_foo@8`) its definition, a VA the function bound at it, a file path its only
function. A file path to a file with several functions is refused, naming them.


```bash
rebrew types apply 0x401000 --param 0 --type int --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `TARGET_IDENT` | str | required | Source file, symbol name, or VA (hex) |
| `--param` | int | required | 0-based parameter index |
| `--type` | str | required | New parameter type spelling |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew types recover`

`rebrew types recover [OPTIONS]`

Omit `--limit` to decompile all selected functions; `--limit 0` selects none.
`--dry-run` requires `--output` to preview an intended header append.
`--functions` with `--filter` or `--all` exits 2 before decompilation. If no
selected function decompiles, exit 2; in JSON mode the structured error goes to
stderr and stdout stays empty.

Recover struct definitions by decompiling functions and aggregating their
member-access offsets per pointer base.  Parses `->field_N` /
`->field_0xN` accesses (Ghidra/Kuna style), `*(T *)(p + 0xN)` casts
(width from *T*, hex or decimal offsets), and Kuna's array-index form
(`*(int *)&a0[10]`; byte offset = index × element width).  Evidence is
grouped by the pointer's named base type, and synthesized into
`typedef struct name_s { ... } name;` definitions with `gap_XXXX` padding
(the decomp convention). The most frequent width at each offset wins (ties
choose the largest). Overlapping selected fields stop recovery before any
output is written. Unaligned fields use byte arrays. Typed fields assume the
target C89 ABI has 1-, 2-, 4-, and 8-byte `char`, `short`, `int`, and
`double`, respectively, and that each type's alignment divides its size;
verify the resulting layout against the target compiler. Pseudo-types (`undefined4`, `byte`, ...) never
name a struct, but their pointer evidence is NOT lost: it is reported as
**anonymous candidates** (Kuna's `int a0` params, Ghidra's
`undefined4 *this`) grouped by variable name, with a synthesized layout so
you can name the type in Ghidra and re-run for a named struct.  Meaningful
variable names (`pPlayer`, `this`) get a type name with the Hungarian
prefix stripped; compiler temporaries (`v1`, `local_8`) are dropped.
Offsets at or above the target's image base are absolute addresses (Kuna
folds `global_base + index` into `var + 0xADDR`) and are filtered out.

The merge step compares against the project's existing structs
(`struct_parser`) and marks each result NEW vs already-declared; `--output FILE`
appends NEW definitions (C89-safe), never anonymous ones (name them first).
Needs a backend: `kuna` on PATH (github.com/Noelo-Lab/kuna), a rizin/radare2
ghidra plugin, or a Ghidra MCP endpoint. This is the guild-rebrew-style
"recover more structs" workflow.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--functions` | str | none | Comma-separated VAs to decompile. Excludes --all and --filter (exit 2) |
| `--all` | flag | `False` | Every function bound in metadata in the selected target. Does not select other targets. |
| `--filter` | str | none | Only functions whose name contains SUBSTR. Excludes --functions (exit 2) |
| `--decompiler` | str | `kuna` | Decompiler backend: auto, r2ghidra, r2dec, ghidra, kuna, m2c, angr |
| `--limit` | int | none | Cap functions decompiled (default: unlimited; 0 = none) |
| `--output` / `-o` | path | none | Append recovered definitions to this header; required with --dry-run |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Build

### `rebrew build`

`rebrew build [OPTIONS] COMMAND [ARGS]…`

Generate build configuration, drive external build tools, and measure linked artifacts. `build driver <cl|link|lib|rc> -- ARG...` forwards tool arguments unchanged. After migrating command paths, regenerate toolchain files and reconfigure CMake; regenerate objdiff configuration with `export objdiff`. `rebrew build <operation> --help` gives exact arguments and examples.

| Operation | Purpose |
| --- | --- |
| `rebrew build compare-objects` | Compare two COFF build directories. |
| `rebrew build link-providers` | Report linked symbol providers from an MSVC map. |
| `rebrew build wine-load` | Load a trusted DLL in Wine and resolve named exports. |
| `rebrew build anchors` | Generate VA-ordered native function anchors and explicitly selected data anchors. |
| `rebrew build delphi` | Compile a complete Delphi 1.0 Pascal program through its Docker image. |
| `rebrew build postlink` | Normalize a built binary's layout onto a reference (post-link fixes). |
| `rebrew build layout` | Generate linker-script scaffolding (def, layout manifest, IAT seed, data restore). |
| `rebrew build cmake-toolchain` | Write a CMake toolchain file that drives a docker toolchain via rebrew. |
| `rebrew build driver` | Run a CMake tool: rebrew build driver <cl&#124;link&#124;lib&#124;rc> -- <arguments>. |
| `rebrew build warm-sessions` | Run a build command with warm Wine sessions for its unshare tool runs. |
| `rebrew build objdiff-driver` | Rebuild an objdiff base object using its source's toolchain and flags. |
| `rebrew build cmake-flags` | Emit the per-file CFLAGS a CMake build must compile with. |
| `rebrew build cmake-sources` | Emit the per-target source list a CMake build must compile. |
| `rebrew build check` | Check that build/ still holds what CMake generated (hand-edit drift). |
| `rebrew build order-sources` | Order source files by their first function's original VA (position-aligned .text). |
| `rebrew build calibrate-bss` | Calibrate a BSS tail pad so the raw link's .data VirtualSize matches the reference. |
| `rebrew build link-stubs` | Generate a link_stubs.c-style BSS placeholder TU from the data metadata. |
| `rebrew build symbol-stubs` | Generate a stub TU for unresolved linker symbols (LNK2001/LNK2019, TLINK32). |
| `rebrew build check-data-placement` | Compare .data symbol VAs of the current build against the data metadata. |
| `rebrew build check-text-placement` | Compare .text function VAs of the current build against metadata addresses. |
| `rebrew build sweep-link-flags` | Sweep LINK options to reproduce the reference PE header. |
| `rebrew build link-order` | Enforce VA-ordered sources into CMakeLists.txt SOURCES (drift gate). |
| `rebrew build check-exports` | Verify the recompiled binary's export table matches the original target. |
| `rebrew build round-trip` | Rebuild matched functions in a copy of the target PE or ELF image and check byte equality. |
| `rebrew build residue` | Compare input and postlink image bytes with the reference. |
| `rebrew build layout-map` | Dump reference-side layout measurements (sections, gaps, IAT, exports). |
| `rebrew build check-tu-data` | Flag linked objects whose .data/.rdata breaks the MSVC6 one-TU shape. |

### `rebrew build compare-objects`

`rebrew build compare-objects [OPTIONS] BEFORE AFTER`

`rebrew build compare-objects OLD_DIR NEW_DIR --json` lists added, removed
and changed COFF objects by section data, attributes, link directives, public
definitions and relocation targets, ignoring timestamps and debug sections.
Exit 1 means differences.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BEFORE` | path | required | Directory of reference COFF objects |
| `AFTER` | path | required | Directory of rebuilt COFF objects |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew build link-providers`

`rebrew build link-providers [OPTIONS] LINK_MAP`

`rebrew build link-providers build/game.map --symbol '_Init*' --scaffold-object abi_stubs.c.obj --json`
reports matching symbols and their link-map providers (link provenance).
Both options repeat. Missing patterns exit 1.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `LINK_MAP` | path | required | MSVC link-map file |
| `--scaffold-object` | str (repeatable) | none | Object basename to count as scaffold |
| `--symbol` | str (repeatable) | none | Public symbol or glob to check |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew build wine-load`

`rebrew build wine-load [OPTIONS] BINARY EXPORTS...`

`rebrew build wine-load build/game.dll Init Exit` loads a PE DLL with Wine and a
matching MinGW cross-compiler and resolves each named export before returning
success. Exports are not called, but DLL initialization runs: trusted builds
only. Uses the configured `WINEPREFIX`, else a temporary prefix.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | required | Trusted PE DLL to load |
| `EXPORTS` | str… | required | One or more export names to resolve |
| `--timeout` | int | `60` | Timeout per compiler or Wine call, in seconds |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew build anchors`

`rebrew build anchors [OPTIONS]`

Generate VA-ordered native function anchors and explicitly selected data anchors.

`rebrew build anchors --data-source FILE --data-prefix _ --symbol NATIVE --output FILE`
emits game function symbols in target VA order, then external definitions from
the selected data sources, then extra native anchors. Excludes library
functions, extern-only declarations and statics. Data decoration is never
inferred. Preview with `--dry-run`; gate drift with `--check`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--data-source` | path (repeatable) | none | Anchor external definitions from this source (repeatable) |
| `--symbol` | str (repeatable) | none | Additional native linker symbol (repeatable) |
| `--data-prefix` | str | `""` | Explicit native decoration prefix for selected data definitions |
| `--check` | flag | `False` | Fail when the response file differs; requires --output |
| `--output` / `-o` | path | none | Response file to write |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build delphi`

`rebrew build delphi [OPTIONS] SOURCE`

Compile a complete Delphi 1.0 Pascal program through its Docker image.

`rebrew build delphi PROGRAM.DPR --output build/PROGRAM.EXE --map build/PROGRAM.MAP`
runs the shipped Delphi 1 Docker image, stages current sibling units/resources,
always rebuilds source units and requires fresh outputs (map included, from the
same invocation). `--dcc-args`, `--cfg` and `--units` pass explicit
switches/configuration through. JSON reports the actual compiler arguments.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | path | required | Pascal program source (.DPR or .PAS) |
| `--map` | path | none | Also write a fresh compiler segment map |
| `--dcc-args` | str | `""` | Additional DCC switches after configured compiler flags |
| `--cfg` | path | none | DCC.CFG to stage verbatim |
| `--units` | path | none | Replace the image's RTL/VCL unit directory |
| `--work-dir` | path | none | Retain fresh compilation directories below this path |
| `--output` / `-o` | path | none | Executable output (default: the target's bin_dir) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build postlink`

`rebrew build postlink [OPTIONS] BUILT [REFERENCE]`

Normalize PE imports, data, and headers using a reference image or layout package.
Writes in place unless `--output` or `--dry-run`; refuses changed writes to
any configured `raw_link`, including via `--output`.
Fixer preconditions and layout limits: [Postlink](POSTLINK.md).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BUILT` | path | required | Built binary to fix (in place) |
| `REFERENCE` | path | none | Reference binary to converge onto (omit when --layout is used; reduced to text metadata in memory) |
| `--layout` | path | none | Text-only layout package directory (layout/<target>/) from 'rebrew build layout'. Reconstruct the reference from metadata instead of a reference binary |
| `--fix` | str | `all` | Comma-separated fixers: all, imports, data, pe-metadata |
| `--output` / `-o` | path | none | Write the result here instead of in place |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew build layout`

`rebrew build layout [OPTIONS]`

Generate byte-identity linker scaffolding from the target binary:
`<target>.def` (EXPORTS with original ordinals); the text-only layout package
`layout/<target>/` (`rebrew-layout.toml`, hex dumps of opaque linker-stamped
regions, sparse `.text` maps: all `rebrew build postlink --layout` needs, no
binary blobs); the CRT IAT-forcing import list; and data-restore bits.
`--dry-run` previews the file list; `--json` emits a manifest. A target whose
`.reloc` raw data runs past EOF is refused: postlink would zero-fill bytes the
file lacks.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--def-only` | flag | `False` | Only emit <target>.def |
| `--link-config` | flag | `False` | Print the derived [link] toml block for rebrew-project.toml |
| `--layout-config` | flag | `False` | Print standalone layout TOML for layout/<target>/rebrew-layout.toml |
| `--data-gap` | str | none | Also emit crt_region/data_restore.c: the reference's raw .data bytes [<raw-size>:raw_end] (hex, e.g. 0x3000). Copies reference scaffolding; does not check native data ownership or relocate pointers |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build cmake-toolchain`

`rebrew build cmake-toolchain [OPTIONS]`

`--toolchain` defaults to the project's compiler profile, or `msvc-6.0`
outside a project. Only MSVC-style CL/LINK/LIB images are bridged; a configured
GCC profile is rejected before writing, never replaced with MSVC. JSON reports
`toolchain`, `output` and `dry_run` for previews and writes.

The generated file points `CMAKE_C_COMPILER`, `CMAKE_LINKER` and `CMAKE_AR` at
`rebrew`; argument prefixes and generated rule overrides select
`rebrew build driver <cl|link|lib|rc>`. The driver defaults to Docker; Podman or
experimental unshare are configurable ([compile backends](TOOLCHAIN.md#compile-backends)).
Use it with `cmake -B build --toolchain <file> -DCMAKE_BUILD_TYPE=Release`.
Keep the companion `rules-<toolchain>-docker.cmake` beside it: it preserves
CMake's MSVC link/archive rules and adds the subcommand arguments after platform
initialization. Custom archive commands use `${REBREW_CMAKE_AR_COMMAND}` (a
CMake argument list); `${CMAKE_AR}` alone names only the executable.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--toolchain` | str | none | Toolchain profile (default: project profile, or msvc-6.0 outside a project) |
| `--output` / `-o` | path | `cmake` | Output dir for the toolchain file |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew build driver`

`rebrew build driver [OPTIONS] MODE [ARGS…]`

Invoke the compiler, linker or archiver inside the selected toolchain image.
Everything after `--` (including `--help`, `--version`, `-v`) reaches the
tool unchanged. Tool exit codes propagate.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `MODE` | cl / link / lib / rc | required | Tool to invoke: cl, link, lib, or rc (VC6) |
| `ARGS` | str… | none | Tool arguments (place flags after --) |

On the explicit `unshare` backend, ordinary single-source object-only `cl`
commands can reuse the project's compile cache, in a domain separate from staged
`test`/`verify` objects. Identity includes cwd, original paths/argv, toolchain
specification, admitted immutable image, backend and source/header contents. A
hit atomically materializes the object and replays the exact compiler
stdout/stderr; it earns no STATUS.

Admission requires the runner's frozen clock (`SOURCE_DATE_EPOCH`), no time
builtin tokens, ordinary supported flags with simple identifier/integer defines,
and complete literal leaf-header resolution on the host, with single-filename
include spellings. Caching is bypassed for directory, absolute or traversal
include spellings, nested includes, macros/unsupported preprocessing, image
`CL`/`_CL_` flags, response files, debug/PDB/PCH, and dependency, preprocess or
assembly output. `/Fd` alone is allowed with the nondebug flag set. Docker/Podman
runs and LINK/LIB are never cached. Source/header content changes
invalidate entries even with unchanged size and mtime; success is published only
if before/after inputs agree. Cache reuse leaves generated CMake files and their
mtimes untouched.

### `rebrew build warm-sessions`

`rebrew build warm-sessions [OPTIONS] COMMAND…`

Run a build command whose `rebrew build driver` runs reuse warm `unshare`
sandboxes: each boots its Wine session once, then runs one tool at a time.
Requires a project with `[compiler] execution_backend` = `unshare`. Exits with
the command's status (128 + signal if killed by one). Sharing rules, timeouts and
teardown: [warm Wine sessions](TOOLCHAIN.md#warm-wine-sessions-for-cmake-builds).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `COMMAND` | str… | required | Build command to run (place it after --) |
| `--workers` | int ≥ 1 | CPU count | Most warm sandboxes at once |

```bash
rebrew build warm-sessions -- cmake --build build --parallel 8
```

### `rebrew build objdiff-driver`

`rebrew build objdiff-driver [OPTIONS] TARGET_NAME BASE_OBJECT`

Rebuild the base object supplied by objdiff using the source's compiler and flags.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `TARGET_NAME` | str | required | Project target to compile |
| `BASE_OBJECT` | path | required | Base object path supplied by objdiff |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew build cmake-flags`

`rebrew build cmake-flags [OPTIONS]`

Write per-file CMake `COMPILE_FLAGS`, resolved from `rebrew-functions.toml`
by the tools' chain (per-function metadata → nearest `rebrew-libraries.toml` →
module preset → `[compiler].cflags`). Include the result and add
`rebrew-functions.toml` to `CMAKE_CONFIGURE_DEPENDS` so metadata edits
reconfigure instead of reusing stale flags:

```cmake
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             ${CMAKE_CURRENT_SOURCE_DIR}/rebrew-functions.toml)
execute_process(COMMAND ${REBREW} build cmake-flags -o ${CMAKE_BINARY_DIR}/rebrew-cflags.cmake
                WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
include(${CMAKE_BINARY_DIR}/rebrew-cflags.cmake)
```

A TU compiles with one flag set, so a file whose functions resolve to
different **codegen** flags is an error (split the file or align the metadata)
and gets no entry. `--sources-file` restricts checks and output to the build's
file list: an empty list emits nothing, and unlisted TUs' conflicts cannot
reject the build; without it, all annotated sources are checked. A listed
source with no metadata binding still gets its project-default entry. The
selected target's `defines` become `COMPILE_DEFINITIONS` on every entry,
listed support sources included, so CMake selects the same shared-source branch
as `test` and `verify`; JSON reports them in `defines`. Metadata `/D` defines
such as `/DREBREW_ALLOW_NAKED` (which enables the reconstruction branch) are
omitted, each with a printed note. Shared sources (`src/shared`) are collected
for every target through their own metadata bindings; otherwise a shared TU
would build flagless.

When several CMake build targets compile the same source, generate one table
per target with `--cmake-target <build-target-name>` and include each after
declaring that target; its flags and definitions then apply only to that
target, regardless of inclusion order. `--target` selects the Rebrew
configuration, `--cmake-target` the CMake build target (they can differ); JSON
reports the latter as `cmake_target` (`null` when omitted). Without it,
properties stay source-wide (single-target builds).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--sources-file` | path | none | Restrict to this build source list: one project-relative path per line. Emits resolved metadata flags or project defaults for every listed source, including files without bindings |
| `--cmake-target` | str | none | CMake build target receiving these flags. Required when targets share sources in one build tree; include the table after declaring that target |
| `--output` / `-o` | path | `build/rebrew-cflags.cmake` | CMake include to write |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build cmake-sources`

`rebrew build cmake-sources [OPTIONS]`

Write the target's metadata-selected sources as a CMake include fragment:
files bound to the target's metadata module, unbound helpers shared by every
target, and support files scoped to it by source-purpose metadata. CMake then
compiles exactly the reversed tree with no hand-listing. Pairs with
`rebrew build cmake-flags` (per-file CFLAGS) and `rebrew build cmake-toolchain`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--var` | str | `REBREW_SOURCES` | CMake variable to set with the source list |
| `--output` / `-o` | path | `build/rebrew-sources.cmake` | CMake include to write |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build check`

`rebrew build check [OPTIONS]`

Check the generated build tree for changes to CMake's per-file flags.
When `build/` is ignored, `git status` omits edits to `build.make`.

Without a CMake File API reply, it reads every `CMakeFiles/<target>.dir`
holding a `flags.make`, else `compile_commands.json`. CMake records each
object's per-file flags in `flags.make` (beside `build.make`) as
`# Custom flags: <obj>_FLAGS = ...` and `# Custom options: <obj>_OPTIONS = ...`.
A codegen flag token in `build.make`'s compile line missing from that comment
was added by hand. Objects without a `Custom` comment use the global `C_FLAGS`
and are not drift.

`--objects` asks the host's `make -q` for object freshness, header dependencies
included. It is not a sandbox: trusted build files only. The preflight refuses
detected make-function expansion, computed includes, include graphs past its
inspection limit, and known recursive-recipe forms (`+` modifiers on
tab-prefixed recipes, literal `$(MAKE)` / `${MAKE}`); diagnostics name the file
and line (recursive recipes) or file and cap (include limit). See the
[threat model](THREAT_MODEL.md).

Exits 1 on drift; 2 when `build/` is missing or incomplete or the query is
refused. Prints the restore command.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--build-dir` | path | `build` | CMake build directory to inspect |
| `--objects` | flag | `False` | Query host make for object/header freshness; trusted build files only |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew build order-sources`

`rebrew build order-sources [OPTIONS] FILES…`

Order source files by lowest original function VA to reproduce the original
`.text` and `.data` layout: MSVC6 LINK keeps object order and, without /Gy,
function order. `--first-va` positions library files; `--exclude` drops files
absent from the original.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILES` | path… | required | Source files to order |
| `--first-va` | str (repeatable) | `[]` | File basename=0xVA for files without bound functions (repeatable). A key with a directory (`zlib/a.c`, `./.cfg/a.c`) names only the input whose path ends with it, after leading `./` and `../` segments |
| `--first-va-file` | path | none | Read `FILE=0xVA` lines (one per line, `#` comments allowed) for files without bound functions; a conflicting VA is refused |
| `--exclude` | str (repeatable) | `[]` | File basenames absent from the original (repeatable) |
| `--module` | str | `""` | Metadata module to order by (e.g. SERVER) for multi-target sources |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build calibrate-bss`

`rebrew build calibrate-bss [OPTIONS]`

Size the BSS tail pad until the raw link's `.data` VirtualSize matches the
reference (`layout/<target>/rebrew-layout.toml`): relink raw, measure, adjust
the tail array, recompile the stub, repeat. The raw link reuses the first
`build/CMakeFiles/*/link.txt`; the stub recompiles to the object that line
links, `<target dir>/<stub path>.obj` (`src/link_stubs.c` ->
`CMakeFiles/<t>.dir/src/link_stubs.c.obj`), and the command refuses if the
build left no such object.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--stub` | path | `src/link_stubs.c` | Stub TU holding the tail |
| `--symbol` | str | `g_bss_tail` | Tail array symbol name |
| `--target-vs` | str | none | Target .data VirtualSize (default: the layout metadata's) |
| `--max-iters` | int | `8` | Max calibration iterations |
| `--compile-cmd` | str | `rebrew build driver cl --` | Command to recompile the stub TU |
| `--cflags` | str | `/O2 /Gd` | Flags for the stub compile |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build link-stubs`

`rebrew build link-stubs [OPTIONS]`

Generate a `link_stubs.c`-style BSS placeholder TU: a `char <sym>[1] = {0};`
stub per `.data` symbol in the data metadata plus a `g_bss_tail[0x400000]`
pad, which `rebrew build calibrate-bss` sizes to match the reference `.data`
VirtualSize.

Regenerating keeps the calibrated pad size (`--json`: `tail` /
`tail_preserved`); only a fresh file gets `0x400000`. Two `.data` addresses
sharing a name emit one stub, so a re-annotated global still compiles. An
existing output lacking the `AUTO-GENERATED by rebrew build link-stubs` marker
(hand-written) is refused, `--dry-run` included; move it or pass another
`--output`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--data-metadata` | path | `rebrew-data.toml` | Data metadata toml path |
| `--output` / `-o` | path | `src/link_stubs.c` | Output TU path |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew build symbol-stubs`

`rebrew build symbol-stubs [OPTIONS]`

Default output is `src/symbol_stubs.c` (not `build link-stubs`'s
`src/link_stubs.c`).

Generate a stub TU for unresolved external symbols (LNK2001/LNK2019) parsed
from a build (`--build-cmd`), a saved log (`--log`) or piped stdin. Types come
from `extern` declarations in the reversed sources; output is zero-init
globals, `s_*` string globals and stub functions with simplified C89 types. A
global whose managed data row is in `.rdata`, or whose declaration is `const`,
gets a `const` definition (lands in `.rdata`) unless a source stores to it.
`--library-csv` (functions CSV tagged `library`) filters CRT symbols. Project
policy (forwarding stubs, big non-tentative BSS arrays, the `g_bss_tail` pad, a
footer such as a `_fltused` marker) comes from `--specials <toml>` /
`--footer <file>`:

```toml
bss_arrays = [["g_player_slot_0", 0x264264]]
bss_tail_size = 0x1269f30
keep_stub_exceptions = ["_vfs_Crc32Update"]

[specials.thread_proc]
decl = "extern int __cdecl ServerMainThread(void*);"
impl = "int __stdcall thread_proc(void* param)\n{\n\treturn ServerMainThread(param);\n}"
```

No other keys exist. An unknown key, a `[specials.NAME]` table without a
string `impl` (or with keys beyond `decl`, `impl`, `kind`), a non-`[name, size]`
`bss_arrays` row, or a negative or non-integer `bss_tail_size` exits with an
error naming the file and field.

`--update-symbol NAME` (repeatable) previews a digest-bound change to an
existing definition from `--specials`; an empty `impl` removes it. To append an
absent function, give its complete reviewed `impl` and `kind = "function"` in
`[specials.NAME]`; additions do not infer or verify ABI, external provider,
target participation or macro context in other files, so review those.
`--update-data-symbol NAME` appends a zero-init data definition from the unique
owned managed data row. It refuses alias, literal, span and import rows and
names the scaffold defines differently; an identical definition is a no-op, so
reruns converge. Rows bound to another stub file are ignored (a name shared
across modules resolves to this scaffold's row); fileless rows stay candidates.
The uniqueness refusal lists candidate keys. The preview labels each action:
run `--dry-run`, then apply with its digest via `--expected-digest`. Existing
file bytes are preserved. If an error follows publication and the output path
is occupied, the error names a retained original backup for manual
reconciliation; this is exception handling, not crash recovery or isolation
from editors holding the file open.

Build integration: `--exclude-file PATH` renames the stub TU out of the build
(`.off`) for the run; `--cmake-stub-var LINK_STUBS` temporarily blanks a
`set(LINK_STUBS "...")` line in `CMakeLists.txt` to drop the stub from the
link. Both restore afterward, also on failure. The unpatched file waits in
`CMakeLists.txt.gen-stubs.orig`; after a killed run, the next run restores it
and the `.off` TU before building.

`--relink LINK_TXT --exclude-object NAME` reads the unresolved symbols from a
link only, without changing the build. `LINK_TXT` is CMake's
`<build>/CMakeFiles/<target>.dir/link.txt`; its single command runs from
`<build>` with the input whose file name is `NAME` (for example
`symbol_stubs.c.obj`) left out, directly or from a response file. `/out:`,
`/implib:`, `/pdb:` and `/map:` are redirected into a temporary directory that
is removed afterwards, so the target's artifacts stay unchanged. `NAME` must
match exactly one input and the command must name an `/out:`. Removing the stub
source from a Makefile-generator target instead rewrites that target's
`flags.make`, which every object depends on, so the next build recompiles all
of them; on guild-rebrew's GoldTL client the relink takes about 5 seconds.

```bash
rebrew build symbol-stubs --relink build/CMakeFiles/app.dir/link.txt \
  --exclude-object symbol_stubs.c.obj --source-dir src --output stubs/symbol_stubs.c
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--source-dir` | path | none | Directory of reversed sources (.c and .h extern decl scan) |
| `--library-csv` | path | none | Functions CSV to filter CRT library symbols |
| `--build-cmd` | str | none | Build argv to run for LNK2001/2019 output (no shell; pipe for redirects) |
| `--exclude-file` | path | none | With --build-cmd: temporarily rename this TU out of the build (.off) |
| `--cmake-stub-var` | str | none | With --build-cmd: blank 'set(VAR "...")' in CMakeLists.txt for the build |
| `--log` | path | none | Read linker output from this file instead of building/stdin |
| `--relink` | path | none | CMake <build>/CMakeFiles/<target>.dir/link.txt to rerun without --exclude-object (link only; outputs go to a temporary directory) |
| `--exclude-object` | str | none | With --relink: object file name to leave out of the link (e.g. symbol_stubs.c.obj) |
| `--specials` | path | none | TOML with forwarding stubs, BSS arrays, pad size, and exceptions |
| `--footer` | path | none | Text file appended verbatim (e.g. a _fltused marker) |
| `--module` | str | none | Target module whose data rows decide read-only placement (default: every module; a name writable in any stays writable) |
| `--reference` | path | none | Reference image whose sections classify each data row VA (default: the row's stored section) |
| `--output` / `-o` | path | `src/symbol_stubs.c` | Output TU path |
| `--update-symbol` | str (repeatable) | none | Update a definition or add a reviewed function from specials (repeatable) |
| `--update-data-symbol` | str (repeatable) | none | Append a zero-init data definition from the managed data row (repeatable) |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew build check-data-placement`

`rebrew build check-data-placement [OPTIONS]`

Post-edit check: compare each symbol's current `.data` VA with the data
metadata. Addresses come from the image's sibling link map (`<name>.map`).
Without a map, the command adds up the objects of the CMake target that links
`--built`, in link order. A name with several addresses in the map is left out.
Misplaced symbols (exit 1) mean object-order or TU layout drift. No common
symbol between build and metadata is an error (exit 2). Project-only:
`--built` defaults to the active target's `build/<target>`, and a missing or
unreadable `rebrew-project.toml` is a usage error, never a guessed binary name.

Per-object tallies (`symbols`, `misplaced`, `mean_delta`) cover every linked
object with a misplaced symbol, worst mean delta first. One drifted TU shifts
everything after it by the same delta, so object rows point at the culprit and
symbol rows show the victims. Terminal: a "placement drift by object" table;
JSON: the same rows under `per_object`.

`--operands` checks code instead of symbols. RELOC masks address operands, so a
function can match and still reach other memory in the link. For every function
whose object, target and linked bytes agree outside relocated fields, the
command reads each data address from both images. Operands that reach one
variable in the target must reach one variable in the link. It needs an x86_32
PE target and the image's link map. Private data that the map omits is covered,
because the addresses come from the image. Findings (exit 1):

| `kind` | Meaning |
| --- | --- |
| `split` | Another symbol stands for the variable and has its own storage. |
| `neighbour` | The code reaches the variable from another variable's symbol plus an offset, and the link puts the two at another distance. |
| `bound` | A loop over one variable ends at the address of another (an ordered compare with an immediate), and the link puts the two at another distance. |
| `literal` | Some functions use a string literal where others use a variable, so they miss what the program writes to it. A constant text that the target shares between functions looks the same: accept it after a review. Read-only data and literals with a `content` finding are left out. |
| `content` | The data there differs, for example a table with too few values in C. |
| `code` | The stored status is RELOC or EXACT, but the linked code of the function differs, for example because the build uses another loader (`REBREW_RUNNER`) than `test` and `verify`. |

`expected` is the address of the variable's own symbol, else the place most
operands use. For a variable in `.rdata`, a place with the target's value wins.
An operand may use any copy of such a constant that has this value
(`constant_copies`). A loop end written from the loop's own symbol and an index
base before the table are no findings.

`content` compares the width of a plain access, and the text at an address that
starts one. An index or another address is compared up to the next data address
in native code. A reference inside the same linked symbol does not end the
comparison, nor does the size of a data row, which can be too small. Pointers
are equal when they lead to the same function or variable, to functions with
equal bytes, or to equal texts. Up to 15 zero bytes of padding are ignored. A
finding shows the first dword that differs (`difference`, `native_bytes`,
`built_bytes`). It can be the next variable: accept it after a review. Behind a
variable of a linked library, differences are only counted when the code takes
its address (`behind_library_data`). Operands with another finding are not
compared.

Data metadata supplies names and extents: a row that is too small gives false
findings, one that is too large hides faults, so each finding shows
`variable_size` (0: unknown). Accept a reviewed finding with
[`accepted_operands`](CONFIG.md#accepted-operands). JSON adds `accepted`,
`unused_accepted` and `skipped` (functions not compared, by reason). No
comparable function is an error (exit 2). Code addresses and pointers in data
that no matched function reaches are outside this check: see
[`rebrew data audit-literals`](#rebrew-data-audit-literals),
[`check_known_bindings`](CONFIG.md#known-operand-bindings) and `verify --data`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--data-metadata` | path | none | Data metadata file (default: configured metadata directory/rebrew-data.toml) |
| `--built` | path | none | Built image (default: build/<target>) |
| `--operands` | flag | `False` | Check where matched functions reach data in the link. Excludes --cut and --fields. |
| `--limit` | int | `15` | Max misplaced symbols or operand findings to print (0 = none) |
| `--offset` | int | `0` | Skip this many misplaced symbols or operand findings before listing |
| `--cut` | str | none | VA of a .data cut. Score size shifts of the bytes after it |
| `--shift-step` | int | `8` | Bytes between candidate size shifts |
| `--shifts` | int | `4` | Candidate shifts to try on each side of zero |
| `--fields` | str | none | Comma-separated JSON row fields for `misplaced_list` |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build check-text-placement`

`rebrew build check-text-placement [OPTIONS]`

Compare linked function addresses with annotated VAs (`MODULE.0xVA` rows or
declaration-bound ADDRESS anchors). Source precedence: the image's sibling MSVC
map (also for an alternate build directory), else the link's object
contributions, else the image's exports. An empty map neither triggers fallback
nor turns missing functions into success. OK/MISPLACED/MISSING rows carry
address deltas; missing or misplaced functions exit 1.

`--rounding` audits extents of functions already at their expected VA: linked
extent (distance to the next actual function) vs reference annotation size
rounded up to 16 bytes. Only shorter extents are reported, since a short body
shifts every later function that many bytes early; a longer one is usually
layout data. Each deviation names the function, its extents, and how many later
functions are offset by exactly that amount (the rows a fix would restore). The
last function is skipped (extent unknown). Diagnostic only; exit code
unchanged.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--built` | path | none | Built image (default: build/<target>) |
| `--limit` | int | `15` | Max misplaced functions to print (0 = none) |
| `--offset` | int | `0` | Skip this many misplaced or missing functions before listing |
| `--list-correct` | flag | `False` | Include the functions already at their expected VA in the `--json` payload as `correct_list` |
| `--rounding` | flag | `False` | Report functions whose linked extent is shorter than the reference rounding, as `rounding` in the `--json` payload |
| `--fields` | str | none | Comma-separated JSON row fields for `misplaced_list` and `correct_list` |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build sweep-link-flags`

`rebrew build sweep-link-flags [OPTIONS]`

Empirically find which MSVC6 LINK options reproduce the reference PE header:
links the project's objects with each candidate option set, diffs the
resulting header fields against the target, and reports which fields each
candidate fixes and which are linker-stamped (reachable only via the
post-link metadata fix, `rebrew build postlink`). The link command comes
from `build/CMakeFiles/*/link.txt` when present, else `--link-cmd` (a
template with `{options}` and `{out}` placeholders).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--link-cmd` | str | none | Link command template with {options} and {out} placeholders (default: auto-discover build/CMakeFiles/*/link.txt) |
| `--cwd` | path | none | Working directory for the link command (default: the build dir) |
| `--keep` | flag | `False` | Keep scratch DLLs in the temp dir |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build link-order`

`rebrew build link-order [OPTIONS]`

Write the `order-sources` VA order into the project's `CMakeLists.txt` so
the link builds TUs in position-aligned order. By default prints the order
(preview); `--apply` rewrites the `set(SOURCES ...)` block (or the first
`add_library`/`add_executable` file list) in place, keeping keywords,
quoting, and surrounding text; `--dry-run` previews without writing;
`--check` exits 1 with a unified diff on drift (CI gate). The list holds
this target's sources (as `cmake-sources` selects them), then any listed
source outside `reversed_dir` and `shared_dir`, in listed order.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--check` | flag | `False` | Exit 1 if SOURCES drifts from VA order; excludes --apply |
| `--apply` | flag | `False` | Rewrite the SOURCES block in VA order; excludes --check |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build check-exports`

`rebrew build check-exports [OPTIONS] RECOMP_BINARY`

`rebrew build check-exports RECOMP_BINARY [--json] [--target NAME]`

Compare export names (addresses may differ) between the recompiled binary
and the project target. Reports `missing` (original-only) and `added`
(recomp-only); exits `EXIT_MISMATCH` (1) when the sets differ. Catches a
missing or renamed export (e.g. an accidentally renamed DLL entry point)
before it becomes a runtime failure.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `RECOMP_BINARY` | path | required | Path to the recompiled DLL/EXE (built from your sources) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build round-trip`

`rebrew build round-trip [OPTIONS]`

Compile functions marked EXACT or RELOC and splice their rebuilt bytes into
a copy of the target PE or ELF image. The report compares the two images
and lists functions that could not be spliced. Header repair applies only to PE.

```mermaid
graph TD
    Start[rebrew build round-trip] --> Enumerate[enumerate EXACT/RELOC functions<br/>--filter SUBSTR]
    Enumerate --> Compile[compile each function]
    Compile --> Extract[extract .text + relocs + strings<br/>resolve \$SG / ??_C@ / \$L labels]
    Extract --> Resolve[resolve symbol → VA<br/>catalog → fallbacks → name-encoded]
    Resolve --> Apply{reloc resolution ok?}
    Apply -->|no| Skip[skipped_catalog, informational]
    Apply -->|yes| Verify{patched == original?}
    Verify -->|yes| Done[splice verified bytes at file offset]
    Verify -->|no| Drift[catalog_resolution_drift / compile_drift, exit 1]
    Done --> Report[report + write &lt;binary&gt;.reasm<br/>--strict-catalog fails on any gap]
```

```bash
rebrew build round-trip                       # splice + write reasm + exit 1 on mismatch
rebrew build round-trip --json                # machine-readable report
rebrew build round-trip --output path/to/file    # choose where to write the rebuilt image
rebrew build round-trip --dry-run             # in-memory only
rebrew build round-trip --filter SUBSTR       # restrict to matching symbols
rebrew build round-trip --allow-naked         # define REBREW_ALLOW_NAKED for splice builds
rebrew build round-trip --fix-headers         # patch the reassembled copy's patchable PE header fields ([link] overrides, else the original's; file alignment is only reported)
```

`--allow-naked` is the round-trip-only switch for **fenced naked functions**:
sources generated from raw asm (`rebrew binary asm show`) or thiscall stubs
lacking a native calling-convention keyword (MSVC 5.0) put their
`__declspec(naked)` + inline-asm body behind `#ifdef REBREW_ALLOW_NAKED`,
with an idiomatic-C `#else` fallback. The flag defines the macro
(`/DREBREW_ALLOW_NAKED` for MSVC-style toolchains, `-DREBREW_ALLOW_NAKED` for
posix), so the naked branch reproduces exact bytes for byte-identity
verification. `rebrew test`/`verify`/`match` compile the fallback by default
(`rebrew prove` can establish it as PROVEN without byte equality); explicit
CFLAGS such as `rebrew test --cflags /DREBREW_ALLOW_NAKED` select the naked
branch for a comparison build. Naked is never a GA mutation.

Catches relocation-application bugs and padding regressions per-function
`rebrew verify` cannot: it applies relocations and compares actual bytes, so
a call to the wrong function (masked as a reloc by `verify`) fails here.
PROVEN functions are deliberately skipped.

JSON report fields include `schema_version` (2), `match`, `spliced`, `skipped_proven`,
`skipped_other`, `skipped_catalog` (unresolved symbols; informational by default),
`mismatches` (compile drift / oversize / catalog resolution drift; fail),
`byte_coverage` (`text_size`, `spliced_bytes`, `proven_bytes`, `passthrough_*`).

Before reporting an unresolved catalog gap, the resolver tries three
round-trip-only fallbacks: Ghidra auto-names with their VA in trailing hex
(`_g_1003546c`), MSVC `$L<N>`/`$cleanup_loop$<N>` jump/dispatch tables
(mapped via the function's own .obj layout), and string literals whose
compiled copy is a strict prefix of the target's (e.g. a source message
missing a trailing `\n`, bound to the target string's start). Wrong fallback
hits surface as `catalog_resolution_drift`, never silent corruption.

A mismatch inside an i386 REL32 relocation can name both call targets, e.g.
`reloc@0x6: source → 0x100179b0 (gm_GetBuildingTypeCategory), target → 0x10018200 (gm_MapEntityStatRange)`:
a source-level call bug `rebrew test` cannot see. SIZE including trailing
NOP/INT3 padding causes no false "oversize": the trimmed span is compared and
spliced, and `spliced_bytes` counts it, not the padded SIZE.

```bash
rebrew build round-trip --strict-catalog     # also fail on catalog gaps
```

Exit 0 only when `mismatches` is empty **and** SHA-256(reasm) equals the original.
`--strict-catalog` also fails on non-empty `skipped_catalog`. Passthrough
keeps the SHA equal when a splice is skipped; compile/drift failures still
exit 1. Workspace CI recipes (`verify --compare`,
`rebrew build round-trip --strict-catalog`): [CI.md](contributing/CI.md).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--filter` | str | none | Only round-trip functions whose symbol contains this substring |
| `--strict-catalog` | flag | `False` | Exit non-zero when any EXACT/RELOC function hits an unresolved catalog symbol |
| `--fix-headers` | flag | `False` | Patch the reasm copy's PE header (linker/OS/subsystem versions, TSAWARE, stack, timestamp, checksum) to match the original. Values from [link] in rebrew-project.toml, falling back to the original's own fields |
| `--allow-naked` | flag | `False` | Define REBREW_ALLOW_NAKED so fenced naked functions use their __declspec(naked) + __asm exact-byte branch in this round-trip build; comparison commands keep the idiomatic C fallback unless explicit CFLAGS define it |
| `--output` / `-o` | path | none | Write the rebuilt image here (default: `<binary>.reasm` next to the target) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build residue`

`rebrew build residue [OPTIONS] [BUILT]`

Compare the input PE with the reference and, when a layout package exists,
also the image after applying its fixers in memory. An invalid package or
failed fixer exits 2 before writing a report.

In JSON, `stage` identifies the top-level summary (including per-function
`.text` differences). `measurements.input` and, when available,
`measurements.postlink` each hold `sections` and `whole_file_equal`
(headers and trailing bytes included). Each `fixers` entry records its
statistics and `section_changes`.

`--baseline` compares reports from the same stage. Older reports without
`stage` stay readable, yielding `delta_vs_baseline.baseline_stage: null`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BUILT` | path | none | Built image to measure (default: build/<target>) |
| `--baseline` | path | none | Baseline JSON file: also print per-function deltas vs it |
| `--new-baseline` | path | none | Write this run's report as JSON to PATH (adopt as baseline) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build layout-map`

`rebrew build layout-map [OPTIONS]`

Dump the reference binary's measurable layout in one manifest: section-table
geometry (name, VA, virtual/raw size, file offset,
characteristics), the `.text` function-start alignment histogram (mod 16 of
the catalog function VAs), the inter-function gap-class histogram (padding,
jump table, small/large non-padding), the `.reloc` HIGHLOW density per 4K
page, the IAT slot order (`dll!symbol` at slot VA), the export `name @ordinal`
rows, the Rich-header toolchain guess, and the linker version plus key
header flags. `--output DIR` (conventionally `layout/<target>/text-map/`)
also writes the committed text-map files (`sections.txt`, `gaps.txt`,
`iat.txt`, `exports.txt`) in `rebrew build layout` package style. `--json`
(the default shape) emits the full manifest with per-gap rows.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--output` / `-o` | path | none | Write text-map files (sections.txt, gaps.txt, iat.txt, exports.txt) into DIR |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew build check-tu-data`

`rebrew build check-tu-data [OPTIONS]`

MSVC 6 lays out a translation unit's initialized data as its plain
`.data`/`.rdata` contribution, then the literal COMDATs it references
(`??_C@` strings, `__real@` floating-point constants). The check reads the
link map's segment table and Publics/Static rows, groups each project
object's data symbols by section in VA order (excluding library members,
COMMON storage, functions and `.bss`), and flags two breaks:

- `data_after_literals`: plain data after a literal, a TU boundary inside
  the object; that datum and what follows belong to the next TU.
- `named_strings`: named string arrays (`_s_*`) after the object's last plain
  datum, a literal pool spelled as globals (`rebrew source inline-strings`).

`shape` spells each object section's run-length order (`D` data, `L`
literal, `S` named string), e.g. `D3L12D2`. JSON lists every object section
under `objects` (`object`, `section`, `first_va`, `symbols`, `shape`,
`issues`) plus `checked` and `flagged` counts; the terminal prints only
flagged rows. Exits 1 when any object is flagged, 2 when the map is
unreadable. `--link-map` defaults to the active target's `build/<target>`
with a `.map` suffix.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--link-map` | path | none | MSVC link map of the build (default: build/<target>.map) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Layout

### `rebrew layout`

`rebrew layout [OPTIONS] COMMAND [ARGS]…`

Predict where the linker places code and data, and list what differs from the target. The commands read x86 COFF objects of MSVC and the function rows of the target; they never link. `--verbose` logs the CPU time of each step.

| Operation | Purpose |
| --- | --- |
| `rebrew layout predict` | List every place where the link of the present objects leaves the native layout. |
| `rebrew layout check` | Compare single objects with the blocks they have in the native image. |
| `rebrew layout solve` | Plan the source edits that lead to the native layout, without a compile or a link. |
| `rebrew layout apply` | Merge the files of units, move their variables there and compare every function. |

The model follows CL and LINK of MSVC 6:

- `.text` follows the order of the definitions. Referenced COMDATs stay; identical ones fold under `/OPT:ICF`, which `/OPT:REF` implies without `/OPT:NOICF`.
- `.data` holds initialized variables, then literals, per object. `.bss` holds uninitialized statics by the hash of their names, then variables defined with `= 0`.
- COMMON variables lie behind `.bss`, in the reverse order of all symbol tables.
- CL reads a variable of one or two bytes as 32 bits only when the same file defines it outside COMMON at an offset divisible by four. Such a native read proves which unit owns the variable.

### `rebrew layout predict`

`rebrew layout predict [OPTIONS]`

List every place where the link of the present objects leaves the native layout. Exit 1 with findings.

```bash
rebrew layout predict --json
rebrew layout predict --objects objects.rsp --kind hole
rebrew layout predict --validate
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--objects` | path | the CMake link of `raw_link` | Object list in link order, one per line or a response file |
| `--validate` | flag | `False` | Compare the model with the linked `raw_link` image instead: every relocated field that names an object of the link must have the predicted value; fields that name a library or an import are not checked |
| `--section` | str | none | Only findings of `.text`, `.rdata`, `.data`, `.bss` or `COMMON` |
| `--kind` | str | none | Only findings of this kind |
| `--limit` | int | unlimited | Maximum findings to list (0 = none) |
| `--offset` | int | `0` | Skip this many findings before listing |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

| Kind | Meaning |
| --- | --- |
| `class` | The item is in another section than in the native image. |
| `object` | The item lies among the items of another object. |
| `order` | The order inside the object differs. |
| `hole` | The native image has bytes between two neighbours that no object supplies. |
| `overlap` | Two neighbours are closer in the native image than their sizes allow. |
| `absent` | The native image has no address for the item. |
| `operand` | Two references give one item different native addresses. |
| `owner` | `check` only: only code of this unit names the variable, but the object does not define it. |
| `code` | `check` only: the function differs from the native code. |

JSON: `target`, `objects`, `native` (`opt_ref`, `bss_start`, `common_start`), `sections`, `by_kind`, `items` (`kind`, `section`, `native`, `object`, `names`, `count`, `detail`, `size`), `total`, `offset`, `limit`, `truncated`. With `--validate`: `target`, `fields`, `wrong`, `first_wrong`.

### `rebrew layout check`

`rebrew layout check [OPTIONS] FILES...`

Compare single objects with the blocks they have in the native image. A C source is compiled with the settings of the target first. Exit 1 when an object differs.

```bash
rebrew layout check src/game/player.c
rebrew layout check build/player.obj --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILES` | path | required | C sources or their objects |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew layout solve`

`rebrew layout solve [OPTIONS]`

Plan the source edits that lead to the native layout, without a compile or a link. Exit 1 while edits remain that `--unit` and `--edit` select. The same inputs always give the same plan.

```bash
rebrew layout solve --json
rebrew layout solve --units units.tsv --unit src/game/player.c
rebrew layout solve --units units.tsv --edit move --limit 20
```

`--units` names a tab-separated table with a header line. `first` and `last` are the addresses of the first and the last function of the unit; `target` is a target or its module:

```text
unit	target	first	last
src/game/player.c	game.exe	0x00401000	0x00403a10
```

Several targets are solved together: a variable gets one unit that suits all of them. Without `--units` the units of the selected target follow from its source files and its `.data` and COMMON blocks.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--units` | path | units derived from the selected target | Unit table; covers all its targets |
| `--pins` | path | none | Table with the columns `name` and `unit` that settles tied variables |
| `--objects` | text | the CMake link of each `raw_link` | `TARGET=FILE` object list of one target; repeatable |
| `--unit` | str | none | Only this unit |
| `--edit` | str | none | Only edits of this kind |
| `--limit` | int | unlimited | Maximum edits to list (0 = none) |
| `--offset` | int | `0` | Skip this many edits before listing |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

| Edit | Meaning |
| --- | --- |
| `merge` | Put the listed files into one source. |
| `move` | Define the variable in this unit instead of its present file. |
| `define` | Define a variable that no source defines in some targets. |
| `class` | Give the variable the initial value, `= 0` or neither that its section needs. |
| `literal` | The bytes look like a string literal: write it in place. |
| `order` | The targets disagree about its place in the unit. |
| `rename` | A COMMON variable's name must hash between those of its neighbours. |
| `add` | Bytes no row covers: a variable or literal is missing. |

`certainty` is `forced` (the images allow one answer), `tied` (`choices` lists the units that fit; settle it with `--pins`) or `free` (the images leave the content open).

A variable that no unit suits in all targets goes to the unit most of its users are in; `without_common_unit` lists it with the units each target allows.

JSON: `targets` (`target`, `units`, `problems`, `contradicted_starts`), `without_common_unit` (`name`, `unit`, `units`), `counts`, `units`, `items`, `total`, `offset`, `limit`, `truncated`.

### `rebrew layout apply`

`rebrew layout apply [OPTIONS] [UNIT…]`

Merge the files of units, move their variables there and compare every function. Functions follow the native order. Where two files declare one name differently, each function keeps what its file saw: by a cast at the call, a macro around the functions of the file, or a new name for a type. Text of one target stays behind that target's condition.

Every changed source is compiled for the targets that have a function or variable in it, or that link it without one because a build list names it. A unit is left out when a source does not compile, when a function has no body, or when a function that matched would not match any more; then the exit code is 1. A function also counts as lost when one of its operands names another symbol than the native code and did not before. A target outside the plan keeps the definitions its files have: a variable that moves stays there behind the target's condition. The order of its functions and initialised variables stays too; a unit that would change it is left out. One declaration must define one variable: `int a, b;` is refused. One transaction writes the sources of all other units and moves the function and data rows of all targets.

The accepted objects then replace the old ones in the link of every target. A unit is left out when a name would have two definitions or none, unless it had before. `replaced` counts the names that a file outside the source folders, such as a generated stub, defines beside a unit: generate that file again.

A function or variable that stays in its file is declared in the unit, and a `static` variable that the old file still uses becomes external. A variable that a target takes from a library gets no definition for that target. When the last row leaves a file that the unit includes as code, its text takes the place of the include line.

Several units give the same result as one command for each, in the order given; `--all-units` takes the order of the plan. One command is much faster: units merge and compile in parallel, and the rows are written once.

A file without functions compiles only as the last unit leaves it. When that text has an error, every state of the file compiles, so the unit that broke it is left out. `--verbose` logs the CPU and wall time of every step.

```bash
rebrew layout apply Units/bio/bio.c --units units.tsv --dry-run
rebrew layout apply --all-units --units units.tsv --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `UNIT` | str | none | Units of the plan |
| `--all-units` | flag | `False` | Every unit with a source file |
| `--units` | path | units derived from the selected target | Unit table; covers all its targets |
| `--pins` | path | none | Table with the columns `name` and `unit` that settles tied variables |
| `--objects` | text | the CMake link of each `raw_link` | `TARGET=FILE` object list of one target; repeatable |
| `--allow-lost` | flag | `False` | Write the change although functions lose their match |
| `--jobs` / `-j` | int | `project.jobs`, or 4 | Parallel jobs |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

JSON: `written`, `units` (`unit`, `file`, `applied`, `error`, `functions`, `variables`, `notes` (`kind`, `name`, `text`), `without_body`, `compared`, `equal`, `gained`, `lost` (`file`, `target`, `va`, `name`, `was`), `failed`, `symbols` (`target`, `name`, `problem`: `doubled` or `missing`, `files`), `layout`), `files`, `function_rows`, `data_rows`, `replaced`, `unlinked`, `mentions`. `unlinked` lists targets without a build at `raw_link`: a missing name stays unseen there. `mentions` lists project files, such as build lists, that still name a removed source.

Register allocation can depend on unrelated text of the file, so a merge can lose a few functions whose own text is right. `lost` is the list to work on.

## Coverage

### `rebrew coverage`

`rebrew coverage [OPTIONS] COMMAND [ARGS]…`

`catalog` inspects the source/binary catalog, `export` writes explicit portable
documents, `import-history` preserves old exported status transitions, and `report`
renders a static report directory. `serve` reads canonical project
inputs through the shared live reader; `serve --snapshots` selects offline
exports instead. Live refresh writes no coverage documents.


Use `rebrew coverage <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew coverage progress-svg` | Render an SVG from status JSON. |
| `rebrew coverage report` | Write a static HTML report of the project. |
| `rebrew coverage export --output snapshots/` | Write explicit portable coverage documents from project inputs. |
| `rebrew coverage import-history` | Import exported status history without changing current verdicts. |
| `rebrew coverage serve` | Serve live project coverage or explicitly selected offline snapshots. |
| `rebrew coverage catalog` | Validate source bindings and summarize function catalog and coverage data. |

### `rebrew coverage progress-svg`

`rebrew coverage progress-svg [OPTIONS] [INPUT_FILE]`

`rebrew coverage progress-svg status.json --mode summary --output progress.svg`
renders the status summary; `--mode map` the address-ordered map; `--mode
data` separate data-byte and placement accounting. No input path reads
stdin. The map also checks current project inventory against the snapshot
and draws RELOC cells hollow and PROVEN cells as two bars, distinct from EXACT
without hue. "Not compared" is every other status, such as SKIP. `--date`
sets a fixed snapshot label.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `INPUT_FILE` | path | none | Status JSON file. Omit to read stdin. |
| `--mode` | str | `summary` | Render summary, map or data |
| `--date` | str | none | Snapshot label, defaults to the current UTC time (`SOURCE_DATE_EPOCH` when set) |
| `--output` / `-o` | path | none | SVG file, defaults to stdout |

### `rebrew coverage report`

`rebrew coverage report [OPTIONS]`

`rebrew coverage report --decomp-dev report.json [--json]`

Generate a static self-contained HTML site (`index.html`, `strings.html`,
`imports.html`, `graph.html`). The function index opens with a map (one cell
per function, in address order), the count of each state, the matched
functions and the bytes of the code section they account for. Its table has
the name, address, size, status and source file of each function. `CFLAGS`
is a column when the flags differ (one value for all is said once above the
table), and `Blocker` (`rebrew diagnose near`/`rebrew diff` guidance) when a
function has one; the text `rebrew intake` writes for untouched code is left
out. `What the states mean` explains each status the page names. A function
with a source and no verdict is `STUB`, as in `rebrew status`. With no
reversed function found, the note names the `reversed_dir` the loader read,
from the project root.
Function, string and import tables split across `*-pN.html` past 250 rows.
Import stubs stay in `imports.html` only while both import and stub tables
fit in 250 rows; otherwise they move to `import-stubs.html` (paginated as
`import-stubs-pN.html` past 250 stub rows), keeping the first page to a few
hundred rows. Function-index and strings pages after the first show their
rows' address span in the pager.
`graph.html` lists who calls whom, the functions with the most edges first
(250 rows at most; `adjacency.txt` has all). The Mermaid source is in a
disclosure, or in `callgraph.mmd` when it is over 32 KiB. Pages follow the
reader's color scheme; print is light, with the target and page number in the
foot of each sheet, and landscape when the table has both `CFLAGS` and `Blocker`. The rebrew mark is written once as
`favicon.svg` beside the pages (not inlined per head), alongside `og.svg`,
a share card no page names (no `og:image` meta). Each text file also gets
`.gz` and `.zst` sidecars when smaller. Regenerating deletes pages and
sidecars the new report does not write.

Sidecars pay off only when served directly: use precompressed-asset support,
not on-demand compression (nginx `gzip_static on;` picks up `.gz`; a server
mapping `.zst` to `Content-Encoding: zstd` picks up the smaller one).
Otherwise every load re-compresses the same bytes.

`--decomp-dev <path>` instead emits an objdiff-format progress report
(`report.proto` v2, JSON-serialized) for decomp.dev: per-unit function lists
with `fuzzy_match_percent` (EXACT/RELOC → 100, NEAR_MATCHING/PROVEN → cached
`match_percent`, else 0) and whole-binary measures (`total_code` from
`.text`, `total_functions` from the function registry, `matched_code` from
matched bytes, libraries included and alignment padding excluded,
`complete_code` and `complete_code_percent` from the status code account).
These measures do not establish linked-image placement; check that with
`rebrew verify --text --raw-link`.

With trusted verification records (`rebrew.coverage_report` on a retained
snapshot), library code is accounted apart. A library row (a `LIBRARY` row,
or one in an `external_libs` module) leaves `total_functions`,
`matched_functions` and `matched_code`, which then count original code alone
(`original_code` is its bytes), and is listed under `library_functions` and
`library_code`. Only a trusted record matches a library row
(`library_verified_functions`, `library_verified_code`); without one it is
library, not verified, whatever status the project wrote, and neither matched
nor counted against original code. `complete_code` counts the original and
library bytes the records matched.
Upload the file as a GitHub Actions artifact named `<version>_report`
containing `report.json`, then register the repo at decomp.dev/manage/new.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--decomp-dev` | path | none | Write an objdiff-format report.json for decomp.dev (path to report.json) |
| `--output` / `-o` | path | none | Output directory (default: <output_dir>/report) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew coverage export`

`rebrew coverage export --output <directory> [--root <project>] [--target T] [--json]`

Export portable `coverage-<target>.toml` snapshots, with durable status
history and stored comparison measurements, for offline viewing into
`--output`; every configured target unless `--target` selects one. Local
dashboards read metadata, inventory, binaries and sources directly and need
no export.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--output` / `-o` | path | required | Directory for portable coverage snapshots |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml) |
| `--json` | flag | `False` | Output results as JSON |
| `--target` / `-t` | str | none | Select a [project target](#selection-flags); omitted exports every target |

### `rebrew coverage import-history`

`rebrew coverage import-history --snapshots <directory> [--root <project>] [--target T] [--dry-run] [--json]`

Import status history from every snapshot in the directory (`--target T`
selects one). History from readable snapshots is validated before writing;
unreadable snapshots warn without blocking readable siblings. Check the
warnings and imported targets before retiring exports; keep snapshots whose
history was skipped, with any configured inventory files beside them.

Preview with `--dry-run`, then rerun without it. Imports are idempotent and
preserve current STATUS, verification, identity, and provenance.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--snapshots` | path | required | Directory containing portable coverage snapshots |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml) |
| `--target` / `-t` | str | none | Import one target's snapshot (default: every readable snapshot) |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew coverage serve`

`rebrew coverage serve [OPTIONS]`

Read-only (GET/HEAD) dashboard derived directly from project metadata, source
bindings, sections, inventory and link evidence; binds `127.0.0.1` by
default. `--root` selects the live project (auto-detected when omitted);
`--snapshots <directory>` serves portable exports instead (mutually exclusive
with `--root`). No export step or `db_dir` setting is needed. Failed live
targets appear in `failures` beside healthy ones, and health reports
`degraded` with HTTP 503; detailed reasons and source paths are withheld off
loopback. `--print-url` reports the URL without serving; with `--json` it
returns `{"url", "coverage_source"}`. JSON without `--print-url` is rejected
before project loading. Full contract: [dashboard-api.yaml](dashboard-api.yaml).

Served files: `/`, `/app.js`, `/views.js`, `/favicon.svg`, `/og.svg`. Read-only
API: `/api/bootstrap`, `/api/targets`, `/api/health`, `/api/metrics`,
`/api/summary`, `/api/functions`, `/api/sections`, `/api/globals`,
`/api/history`. Filters, pagination, error responses, and logging:
[dashboard HTTP behavior](COVERAGE_DOCUMENT.md#3-dashboard-rest-api).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--host` | str | `127.0.0.1` | Bind host |
| `--port` / `-p` | int | `8000` | Bind port |
| `--print-url` | flag | `False` | Print the dashboard URL without serving; required with --json |
| `--snapshots` | path | none | Serve portable exports instead of a live project |
| `--json` | flag | `False` | Output results as JSON |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml). |

### `rebrew coverage catalog`

`rebrew coverage catalog [OPTIONS]`

The `--summary` progress lines (matched functions, per-status counts,
library identified, and the code account when the section size is known) are
`rebrew status`'s own figures, caption included:
`Matched functions, identified libraries, and alignment padding.` `--json`
`identified_bytes` / `identified_pct` are the `.text` bytes claimed by any
bound function (stubs and library code included); the terminal prints them
as `Identified spans`. The scan line above them counts the annotations and the
functions of the one inventory the registry reads. `registry` is the inventory size. The
document `rebrew coverage export --output snapshots/` writes stores the same
globals: this target's catalog plus annotated globals whose data module is
visible to the target (the active module and modules no other target owns).

Explicit data extents between functions appear under `EMBEDDED_DATA`. The
code account includes bytes matching at the same address in the configured
raw link.

The catalog writes nothing by default. `--export-ghidra-labels` writes
`ghidra_data_labels.json`; `--fix-sizes` grows undersized stored extents.
For a portable coverage document use `rebrew coverage export --output snapshots/`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--summary` | flag | `False` | Print summary table (stderr) |
| `--export-ghidra` | flag | `False` | Print Ghidra function-list export instructions (mutually exclusive with --json) |
| `--export-ghidra-labels` | flag | `False` | Generate ghidra_data_labels.json from detected tables |
| `--fix-sizes` | flag | `False` | Update stored SIZE to canonical sizes (requires --force with --json or when stdin is not a terminal) |
| `--force` | flag | `False` | Skip the --fix-sizes confirmation prompt. Without it, stdin must be a terminal; a piped answer does not approve |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml). |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Local field exchange and Ghidra

### `rebrew sync`

`rebrew sync [OPTIONS] COMMAND [ARGS]…`

Field exchange uses local BinSync artifacts: `push` exports, `pull` accepts
metadata through reconciliation, `summary` reports outgoing changes. Git
collaboration uses `binsync push/pull` (push commits locally, publishing with
`--git-push`; pull can fetch configured remote branches). Raw
`binsync export/import` operates on state artifacts.
`sync pull --create-functions` also creates missing functions in live Ghidra;
`sync create-functions`, `bookmarks`, and `pull-data` are structural
operations. The routes keep distinct effects (ADR 028).

Field synchronization is BinSync-primary: `sync push`, `pull`, `summary`, and `watch` use the shared state directory (`--state-dir` or the configured target default); Ghidra's BinSync plugin relays fields. `sync pull-data` uses MCP; `sync create-functions` and `bookmarks` follow `ghidra_backend` (`reva`, the default: ReVa MCP; `cli`: the ghidra-cli subprocess, also the fallback when MCP fails before any operation lands).

`sync pull --create-functions` chains explicitly: BinSync accepts imported fields first, then functions the pull stubbed (`--create-missing`) are created structurally; imported globals and existing functions are not. Conflicts require an explicit acceptance policy; previews and failed synchronization do not advance the binary-scoped reconciliation baseline.

`sync pull --create-functions --json` is one JSON document, creation under
`create_functions`. Standalone `sync bookmarks` and `sync create-functions`
print their `{applied, errors, operations}` document, then exit 2 on
non-zero `errors`; the chained creation does the same for its
`create_functions` object, after the import is applied.


Use `rebrew sync <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew sync push` | Export fields to a local BinSync state directory. |
| `rebrew sync pull` | Import fields and optionally create the accepted functions. |
| `rebrew sync summary` | Preview local field export without writing. |
| `rebrew sync watch` | Watch sources and export changes until interrupted. |
| `rebrew sync create-functions` | Create missing functions through the configured structural backend. |
| `rebrew sync bookmarks` | Apply status bookmarks through the structural backend. |
| `rebrew sync pull-data` | Import Ghidra data labels through MCP. |

### `rebrew sync push`

`rebrew sync push [OPTIONS]`

Export fields to a local BinSync state directory. In a BinSync repo it writes
rebrew's own branch `binsync/<user>` (see `rebrew binsync push`) without
committing.


```bash
rebrew sync push --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--state-dir` | path | none | BinSync state directory (default: configured binsync_state_dir) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew sync pull`

`rebrew sync pull [OPTIONS]`

Import fields and optionally create the accepted functions. In a BinSync repo
it imports every other user's branch, like `rebrew binsync pull` minus the
fetch.

`--create-functions --json` prints one document: `create_functions` holds
`applied`, `errors`, and `operations` after an apply, or `dry_run` and
`operations` on a preview. Non-zero `errors` exits 2 after the document.

The rest is the [`rebrew binsync import`](#rebrew-binsync-import) reply:
`state_dir`, the counts `applied_names`, `applied_prototypes`,
`applied_globals`, `applied_structs`, `applied_enums`, `applied_typedefs`,
`applied_locals`, `applied_comments` and `applied_notes`, `health`,
`conflicts`, `skipped`, `touched_vas`, `created_vas`, and when present
`proposed`, `skipped_details`, `conflict_details`, `module` and `peers`.


```bash
rebrew sync pull --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--state-dir` | path | none | BinSync state directory (default: configured binsync_state_dir) |
| `--accept-binsync` | flag | `False` | Accept BinSync names on pull conflicts |
| `--accept-local` | flag | `False` | Keep local names on pull conflicts (records provenance) |
| `--create-missing` | flag | `False` | Create STUB files for catalog-known BinSync functions with no local source |
| `--create-functions` | flag | `False` | Create the imported functions in Ghidra through the configured `ghidra_backend` (ReVa MCP or ghidra-cli); a clean MCP setup failure falls back to ghidra-cli |
| `--endpoint` | str | `http://localhost:8080/mcp/message` | ReVa MCP endpoint URL |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew sync summary`

`rebrew sync summary [OPTIONS]`

Preview local field export without writing.


```bash
rebrew sync summary --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--state-dir` | path | none | BinSync state directory (default: configured binsync_state_dir) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew sync watch`

`rebrew sync watch [OPTIONS]`

Terminal-only, with no `--json` option: without a terminal,
`rebrew -o json sync watch` exits 2 with `tty_required` before export or the
watch loop. For one structured result use `sync push --json`.

Watch sources and export changes until interrupted.


```bash
rebrew sync watch
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--state-dir` | path | none | BinSync state directory (default: configured binsync_state_dir) |
| `--target` / `-t` | str | none | Select a [project target](#selection-flags) |

### `rebrew sync create-functions`

`rebrew sync create-functions [OPTIONS]`

Request a function for every inventory VA with a canonical size (IAT thunks
skipped) through the configured structural backend. The registry does not know
which ones Ghidra has; Ghidra answers "already exists" for those, which counts
as applied.

A completed apply prints its progress, then exits 2 when `errors` is non-zero.
`--json` prints `applied`, `errors`, and `operations` on stdout before that exit.


```bash
rebrew sync create-functions --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--endpoint` | str | `http://localhost:8080/mcp/message` | ReVa MCP endpoint URL |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew sync bookmarks`

`rebrew sync bookmarks [OPTIONS]`

Apply status bookmarks through the structural backend.

A completed apply prints its progress, then exits 2 when `errors` is non-zero.
`--json` prints `applied`, `errors`, and `operations` on stdout before that exit.
`--dry-run --json` prints one document. An empty preview has `dry_run` true
and `operations` 0.


```bash
rebrew sync bookmarks --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--endpoint` | str | `http://localhost:8080/mcp/message` | ReVa MCP endpoint URL |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew sync pull-data`

`rebrew sync pull-data [OPTIONS]`

JSON reports `output`, `globals`, `written`, and `dry_run`, with `error` on
failure. Preview writes neither the generated declaration file nor metadata.

Import Ghidra data labels through MCP.


```bash
rebrew sync pull-data --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--endpoint` | str | `http://localhost:8080/mcp/message` | ReVa MCP endpoint URL |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## BinSync collaboration

### `rebrew binsync`

`rebrew binsync [OPTIONS] COMMAND [ARGS]…`

BinSync initialization, reconciliation, raw state operations, and Git
orchestration. `export`/`import` handle state artifacts; `push`, `pull`, and
`summary` orchestrate them.

Without declib (the `binsync` extra), every command here except `init`, plus
`rebrew sync push`/`pull`/`summary`, exits `2` with the install command before
writing anything.


| Operation | Purpose |
| --- | --- |
| `rebrew binsync init` | Initialize a BinSync git repo (root + user branches) for a target. |
| `rebrew binsync diff` | Show where rebrew and a BinSync state differ. |
| `rebrew binsync overlay` | Overlay a related target's BinSync data onto structurally-matched functions. |
| `rebrew binsync push` | Export the project into rebrew's own BinSync branch and commit it. |
| `rebrew binsync pull` | Import the other BinSync users' branches into the project. |
| `rebrew binsync summary` | Preview outgoing and incoming BinSync changes. |
| `rebrew binsync export` | Export Rebrew symbols and types to a BinSync state directory. |
| `rebrew binsync import` | Import a BinSync state directory into rebrew metadata. |

### `rebrew binsync init`

`rebrew binsync init [OPTIONS] STATE_DIR`

Create the git repo upstream BinSync's `Client` requires: a
`binsync/__root__` root commit carrying `.gitignore` (`.git/*`) and
`binary_hash` (target binary MD5), a `binsync/<user>` branch from it, and
`rebrew.user` in local git config for later `push`/`pull`. The root commit adds
only those two files (never `-A`); existing files stay untracked.

A rerun on an initialized directory (`binsync/__root__` exists) converges:
root untouched, `binsync/<user>` checked out (created from root if missing).
This covers a second user joining and a crash past the root commit. A root
`binary_hash` differing from the target binary's MD5 errors.

`--json` prints `state_dir`, `target`, `user`, `binary_hash`, `root_branch`
(`binsync/__root__`), `user_branch` (`binsync/<user>`) and `dry_run`.

Refused (with `--dry-run` too): a git repo with commits or staged files but no
`binsync/__root__` (the orphan root commit would carry that index, pushing
project sources and binary to the BinSync remote on `push --git-push`), and a
directory whose `.gitignore` or `binary_hash` the root commit would replace.
Name a new directory such as `.binsync`, which gets its own repo. Root files an
interrupted init wrote or staged count as its own, so a rerun completes it.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `STATE_DIR` | path | required | BinSync state directory to initialize |
| `--user` | str | none | BinSync user rebrew writes as (branch binsync/<user>; default: targets.<name>.binsync_user, the user 'rebrew binsync init' recorded, else rebrew) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binsync diff`

`rebrew binsync diff [OPTIONS] STATE_DIR`

Read-only report of where the local project (bound source records +
catalog/project file) and a BinSync state directory disagree on functions,
names, prototypes, and globals. For CI and pre-import preview: exits 1 on any
divergence; `--json` prints pure JSON on stdout. Filters those records like
`rebrew binsync import --dry-run`; types and comments are not compared (preview
them with that command).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `STATE_DIR` | path | required | BinSync state directory to compare |
| `--module` | str | none | Only this module (e.g. SERVER) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binsync overlay`

`rebrew binsync overlay [OPTIONS] STATE_DIR`

Overlay a related target's BinSync function fields and type definitions onto
structurally matched functions (same code, different VAs). Source target:
`--from`, else the state `manifest.toml` `target` key; destination: `--target`
(default: project default). Matching reuses the `rebrew source import-related`
structural matcher; no compilation.

`--fields global` searches the source global's bytes in the destination's
same-named section and applies only a unique occurrence (duplicate or missing
section: skipped).

A conflicting field stays local unless `--accept-binsync` or `--accept-local`
resolves it. Unresolved conflicts exit `1` after the run, so without
`--dry-run` non-conflicting fields and definitions are already written; preview
with `--dry-run`.

`--json` prints `state_dir`, `from_target` (the source target), `target`,
`dry_run`, `matches` (structurally matched functions), the counts
`applied_names`, `applied_prototypes`, `applied_notes`, `applied_globals`,
`applied_structs`, `applied_enums`, `applied_typedefs`, `applied_locals`,
`applied_comments` and `applied_ghidra` (BinSync names kept as the `ghidra`
field under `--accept-local`), `skipped`, `touched_vas` (destination VAs whose
metadata was written), `conflicts`, and `proposed` in the
[`rebrew binsync import`](#rebrew-binsync-import) row shape.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `STATE_DIR` | path | required | BinSync state directory of the related target |
| `--from` | str | none | Source target name (defaults to the state manifest's target) |
| `--accept-binsync` | flag | `False` | Accept BinSync values for all conflicts |
| `--accept-local` | flag | `False` | Keep local values for all conflicts (records provenance) |
| `--min-score` | float | `95.0` | Minimum structural similarity (0-100) to overlay |
| `--min-gap` | float | `5.0` | Best match must beat the runner-up by at least this |
| `--fields` | str | `name,prototype,note,stack_vars,comments,types` | Select only these categories: name, prototype, note, stack_vars, comments, types (structs/enums/typedefs), global (opt-in) |
| `--module` | str | none | Only overlay metadata in this module (e.g. SERVER) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binsync push`

`rebrew binsync push [OPTIONS] STATE_DIR`

Export the project into rebrew's own BinSync branch and commit it.

When the state directory's `git add` or `git commit` fails or times out, push
exits 2 with an error naming the failed commit (directory and commit message)
and git's stderr; the exported files stay written and uncommitted. Nothing to
commit is a success. A state directory without `.git`, or a missing `git`,
skips the commit with a warning.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `STATE_DIR` | path | required | BinSync state directory to export into |
| `--module` | str | none | Only export this module (e.g. SERVER) |
| `--no-git` | flag | `False` | Do not stage/commit the state directory |
| `--git-push` | flag | `False` | Push the root and current branches to the remote |
| `--remote` | str | `origin` | Git remote for --git-push |
| `--user` | str | none | BinSync user rebrew writes as (default: targets.<name>.binsync_user, the user 'rebrew binsync init' recorded, else rebrew) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binsync pull`

`rebrew binsync pull [OPTIONS] STATE_DIR`

Import the other BinSync users' branches into the project.

In a BinSync repo, every binsync/<user> branch except rebrew's own is
imported (fetched from --remote first if configured); a plain state directory
is fast-forwarded and imported from its working tree.
`--json` prints the [`rebrew binsync import`](#rebrew-binsync-import) reply,
with `peers` in a BinSync repo.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `STATE_DIR` | path | required | BinSync state directory to import from |
| `--no-git` | flag | `False` | Do not pull the state directory's git repo |
| `--accept-binsync` | flag | `False` | Accept BinSync values for all conflicts |
| `--accept-local` | flag | `False` | Keep local values for all conflicts (records provenance) |
| `--module` | str | none | Only import this module (e.g. SERVER) |
| `--create-missing` | flag | `False` | Create STUB files for catalog-known BinSync functions with no local source |
| `--remote` | str | `origin` | Git remote to fetch user branches from |
| `--user` | str | none | BinSync user rebrew writes as (default: targets.<name>.binsync_user, the user 'rebrew binsync init' recorded, else rebrew) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binsync summary`

`rebrew binsync summary [OPTIONS] STATE_DIR`

Preview push and pull. In a BinSync repo it uses temporary worktrees and may
initialize a peer baseline, so `rebrew schema` classifies it `non_idempotent`,
not `read_only`. See [BinSync preview behavior](BINSYNC_INTEGRATION.md).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `STATE_DIR` | path | required | BinSync state directory to preview |
| `--module` | str | none | Only this module (e.g. SERVER) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binsync export`

`rebrew binsync export [OPTIONS] OUTDIR`

Shared field ownership, three-way reconciliation, manifest digests, and JSON
`health` are specified in [BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md#field-ownership-reconciliation-and-provenance).

Export dedicated metadata to a BinSync state directory, merging bound source
records (`scan_reversed_dir`) with the **project catalog**
(`function_structure.json` → `build_function_registry`, canonical sizes), so
catalog-only functions appear with correct offsets/sizes before they have a
`.c` file and IDA/BinSync collaborators see your project file's function list.

Functions export their C name (undecorated linker symbol); a bound row's
prototype comes from its C definition. JSON `warnings` lists VAs with two
identities and row names that are not C identifiers (exported as `func_<va>`).
State files are mode 0644 so BinSync can commit over them.

`--json` also prints `outdir`, `dry_run`, the counts `functions`, `globals`,
`structs`, `enums`, `typedefs` and `comments`, and the files written:
`function_files` and `struct_files` (lists), `global_vars_file`, `enums_file`,
`typedefs_file`, `comments_file` and `metadata_file` (`null` when not written).
When present: `user` (the BinSync user written as), `health`, `cleaned` (stale
state files `--clean` removed), `clean_skipped` (why `--clean` removed
nothing), `commit` and `module`. A failed or timed-out `git add` or
`git commit` under `--git` exits 2, as in
[`rebrew binsync push`](#rebrew-binsync-push).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `OUTDIR` | path | required | Output directory for the BinSync state |
| `--module` | str | none | Only export this module (e.g. SERVER) |
| `--git` | flag | `False` | Stage and commit the state directory with git |
| `--clean` | flag | `False` | Remove orphan function TOMLs no longer in the catalog or metadata. Refused with `--module`; skipped (`clean_skipped` in JSON) when the catalog scan fails |
| `--user` | str | none | BinSync user to write as (default: targets.<name>.binsync_user, the user 'rebrew binsync init' recorded, else rebrew) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew binsync import`

`rebrew binsync import [OPTIONS] STATE_DIR`

Import a BinSync state directory into rebrew metadata. Also reads the project
file/catalog, so BinSync names for **catalog-known but not yet reversed**
functions surface in `proposed` (`field` `new_function`); `--create-missing`
writes them as STUB files.

`--json` prints `state_dir`, `dry_run`, one count per field kind applied
(under `--dry-run`, the count that would apply): `applied_names`,
`applied_prototypes`, `applied_globals`, `applied_structs`, `applied_enums`,
`applied_typedefs`, `applied_locals`, `applied_comments`, `applied_notes`; then
`health` ([BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md#field-ownership-reconciliation-and-provenance)),
the counts `conflicts` and `skipped`, `touched_vas` (VAs whose source or
metadata the import wrote, created stubs included) and `created_vas` (VAs whose
STUB file `--create-missing` wrote; under `--dry-run`, would write), as
`0x%08x` strings. Present only when non-empty:
`proposed`, one row per change previewed, held as a conflict, or proposed for a
catalog-only function (`va`, `field`, `local`, `binsync`, and `action` when the
row needs one; a struct member row has `type` instead of `va`);
`skipped_details` (`va`, `field`, `reason`); `conflict_details`. `module`
appears with `--module`, and `peers` (the BinSync users imported) when the
state directory is a BinSync repo.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `STATE_DIR` | path | required | BinSync state directory to import |
| `--module` | str | none | Only import this module (e.g. SERVER) |
| `--accept-binsync` | flag | `False` | Accept BinSync names for all conflicts |
| `--accept-local` | flag | `False` | Keep local names for all conflicts (records provenance) |
| `--create-missing` | flag | `False` | Create STUB files for catalog-known BinSync functions with no local source |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Export

### `rebrew export`

`rebrew export [OPTIONS] COMMAND [ARGS]…`

Export local symbol/PDB/context/objdiff artifacts or create a remote decomp.me scratch. Each operation keeps its own output and side effects; a remote upload needs its explicit command. `rebrew export <operation> --help` gives exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew export symbols` | Export metadata symbols as a splat-style symbol_addrs file. |
| `rebrew export pdb` | Write a synthetic PDB for the target binary from rebrew's symbols. |
| `rebrew export context` | Emit a universal C context file (types + signatures) for decompiler backends. |
| `rebrew export objdiff` | Generate an objdiff project (target objects + objdiff.json) for GUI diffing. |
| `rebrew export decompme` | Upload a function to decomp.me. |

### `rebrew export symbols`

`rebrew export symbols [OPTIONS]`

Export every bound function, sorted by VA, as a splat-style `symbol_addrs`
file (excluding GLOBAL/DATA rows and unnamed entries), importable by Ghidra and
third-party tooling.

Three output modes, one per run:

- **rich** (default): `name = 0x00100000; // type:func size:0x2A`. The
  comment carries the splat type, size when known, and origin of PE-named
  symbols. A forwarded export (no address in this image) is written as a
  `// name -> DLL.Function` note line.
- `--csv`: the bare two-column `0xVA,name` lines.
- `--references`: a CSV with the header
  `va,name,type,size,referenced_by`; `referenced_by` lists referencing symbols
  joined with `|`, from the shared xref scan (`analysis.scan_references`); a
  reference site in no known symbol is named `fcn_<VA>`.

`--pe-symbols` adds the symbols named from the target PE's data directories
(`rebrew.formats.pe_symbols`): `entrypoint`, exports, every IAT slot as
`__imp_<dll>_<name>` (or `__imp_<dll>_ord<N>` for an ordinal-only import),
delay-load slots as `__dimp_<dll>_<name>`, `tls_callback_<N>`, `safeseh_<N>`,
`cfg_target_<N>`, and `security_cookie`. Default output has none of them.

On a same-VA or same-name collision, the metadata identity beats the PE symbol;
the dropped symbol is reported on stderr and under `pe_collisions` in `--json`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--csv` | flag | `False` | Write the bare 0xVA,name CSV instead of the rich symbol format; excludes --references |
| `--references` | flag | `False` | Write the CSV symbols dump with a referenced_by column; excludes --csv |
| `--pe-symbols` | flag | `False` | Include symbols named from the target PE's data directories |
| `--output` / `-o` | path | `symbol_addrs.csv` | Output path |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew export pdb`

`rebrew export pdb [OPTIONS]`

Write a PDB of rebrew's recovered symbols for the target binary, loadable by
WinDbg, x64dbg, Ghidra, or IDA. Requires `llvm-pdbutil` (LLVM) on `PATH` to
assemble (`yaml2pdb`) and read back the identity (`dump -summary`); a missing
tool, failed write, or identity that does not read back is an error.

Contents:

- every bound function as an `S_PUB32` public under its link symbol
  (`_foo`), plus an `S_GPROC32` under its C name with `CodeSize` and a
  section contribution when the metadata row has a size;
- every annotated global and every named `rebrew-data.toml` row visible to
  the target as `S_PUB32` + `S_GDATA32` (layout spans are skipped). A type
  that is a C base type, a pointer to one at any depth, or an array of
  either becomes a CodeView type; an omitted bound (`char[]`) is filled from
  the stored size when it divides evenly. Structs, typedefs (`DWORD`), and
  function pointers stay untyped; `const`/`volatile` are dropped;
- with `--pe-symbols`, the same PE-derived symbols as `export symbols`;
- the target's section headers.

In a VA or name clash, functions beat data and metadata identities beat PE
symbols; dropped symbols are listed under `collisions`, symbols outside every
section under `outside_sections`.

Identity comes from the target's first CODEVIEW debug-directory record:

| Record | PDB identity | Tool behavior |
| --- | --- | --- |
| `RSDS` (VC7+) | GUID and age copied; signature is the image timestamp | Matches by GUID + age. Verified: Ghidra headless pairs it automatically and applies names and data types |
| `NB10` (VC6 and older) | 32-bit signature and age copied; GUID zero | `llvm-pdbutil` writes only PDB 7.0, and a 7.0 file always has a GUID. Ghidra matches a 7.0 file by GUID, so it reports a mismatch; load it with Ghidra's force-load option. DbgHelp (WinDbg, x64dbg) and IDA acceptance is unverified |
| none | refused; `--unmatched` writes zero identifiers | Nothing identifies a matching PDB. Ghidra and IDA can load one on request; DbgHelp has no record to match |

Default output: the file name the record names (what a debugger searches
for), else `<binary stem>.pdb`, in the current directory.
Not exported: function types and prototypes, struct/enum types, locals,
line numbers, and MSVC RTTI class names.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--pe-symbols` | flag | `False` | Include symbols named from the target PE's data directories |
| `--unmatched` | flag | `False` | Write a PDB with zero identifiers when the target has no CodeView record |
| `--output` / `-o` | path | none | Output path (default: the PDB file name the target's debug record names) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew export context`

`rebrew export context [OPTIONS]`

Emit a universal (m2c-style) C context file for decompiler backends: structs,
typedefs, enums, and function signatures (definitions AND prototypes) from every
library header and reversed source, deduplicated by text. Function-pointer
variables/typedefs are skipped (Ghidra normalization mangles them);
pointer-returning prototypes are kept. Feed it to a backend's context pane or
include it from a stub TU.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--sources-only` | flag | `False` | Include only reversed sources, not library headers |
| `--output` / `-o` | path | `ctx.c` | Output context file path |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew export objdiff`

`rebrew export objdiff [OPTIONS]`

Generate an objdiff project for GUI byte-diffing: one synthesized target COFF
object per bound source file (reference-binary bytes at original VAs, stored
symbols, i386; other machines via `write_coff_object(machine=...)`), plus an
`objdiff.json` with one unit per file, `custom_make: rebrew`, and
`custom_args: [build, objdiff-driver, <target>]`. Opened in the objdiff GUI, it
rebuilds base objects on demand via
`rebrew build objdiff-driver <target> <base-object>`, which maps the object to
its source and compiles with the same per-file toolchain/flag resolution as
`rebrew test`/`verify`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--target-dir` | path | `build/objdiff/target` | Where synthesized target objects are written |
| `--output` / `-o` | path | `objdiff.json` | Output objdiff config path |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew export decompme`

`rebrew export decompme [OPTIONS] SOURCE`

Upload a function to decomp.me as a collaborative scratch: its bytes as a
synthesized COFF object (`target_obj`), its C as `source_code`, the
`rebrew export context` file as `context`, and the resolved toolchain/flags
mapped to a decomp.me compiler (`msvc-6.0` → `msvc6.0`, ...) and platform
(`pe` → `win32`, `mz`/`ne` → `msdos`). Override with `--compiler`/`--platform`
otherwise (console targets, mingw-16.2.0). Creation is anonymous (like
objdiff's integration); the printed claim URL
(`/scratch/<slug>/claim?token=...`) keeps the scratch. `--dry-run` prints the
payload without uploading. Instance: `--api`, then `REBREW_DECOMPME_API`
(selects a private instance without repeating the option), then
`https://decomp.me`.

decomp.me has no idempotency key, so the created slug is stored in
`.rebrew/decompme-uploads.json`, keyed by a payload digest (form data plus
object bytes, per `--api`); an unchanged re-run prints the same claim URL and
`"reused": true` under `--json` instead of a duplicate scratch. Entries older
than 90 days (wall-clock; `SOURCE_DATE_EPOCH` ignored) are not reused and are
dropped on write; the file is capped at 500 entries. `--reupload` uploads
anyway.

Retained `rebrew ops` exports create a public scratch. `context_mode` `none`
sends an empty context; `project` includes the target's declarations. The dry
run returns the exact `context` and its UTF-8 `context_sha256`; send that
digest with a project-context upload. A different context answers 409
`decompme-context-changed` before contacting decomp.me. Omit `context_sha256`
for `none` or previews.

Retained exports keep the ledger in the worker workspace and mix a scope into
the digest: target, binary, source snapshot, plus organization, project, and
user when attribution is supplied, so replay after snapshot cleanup reuses the
scratch without crossing projects. Internal environment overrides:
[CONFIG.md](CONFIG.md#environment-variables).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SOURCE` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Target VA in hex (default: from metadata) |
| `--size` | int | none | Target size in bytes (default: stored SIZE) |
| `--compiler` | str | none | decomp.me compiler id (default: mapped from the project toolchain) |
| `--platform` | str | none | decomp.me platform id (default: win32/msdos from the binary format) |
| `--cflags` | str | none | Compiler flags (default: the function's resolved cflags) |
| `--context` | path | none | C context file (default: auto-generated via `rebrew export context`) |
| `--no-context` | flag | `False` | Send an empty context |
| `--show-context` | flag | `False` | Include the exact context and its SHA-256 in a JSON dry run |
| `--context-sha256` | str | none | Refuse unless the context has this SHA-256 |
| `--api` | str | none | API base URL (default: REBREW_DECOMPME_API, then https://decomp.me) |
| `--reupload` | flag | `False` | Create a new scratch even if this payload was uploaded before |
| `--publish` | flag | `False` | Confirm uploading the source and object bytes to the public decomp.me service |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Library

### `rebrew library`

`rebrew library [OPTIONS] COMMAND [ARGS]…`

Identify library code, inspect archives, and manage per-subtree compiler
overrides. Preset contents and precedence:
[per-library overrides](TOOLCHAIN.md#per-library-overrides-rebrew-librariestoml).


| Operation | Purpose |
| --- | --- |
| `rebrew library bind-source` | Bind an identified library function to a source file we compile ourselves. |
| `rebrew library adopt` | Record a unique stock-archive match, with or without a prior FUNCTION/STUB claim. |
| `rebrew library review-native` | Establish exact library callee identities through binary-bound strict proof. |
| `rebrew library headers` | Refresh managed library inventory headers. |
| `rebrew library show` | Show the library settings that apply to a directory. |
| `rebrew library list` | List every rebrew-libraries.toml in the project. |
| `rebrew library set` | Declare (or update) the per-library toolchain/flags override. |
| `rebrew library remove` | Remove a rebrew-libraries.toml (revert to project defaults). |
| `rebrew library crt-match` | Match functions of the binary to C runtime source files. |
| `rebrew library presence` | Report which functions of a COFF object are in the reference binary. |
| `rebrew library match` | Byte-compare reversed functions against linked static libraries (.lib/.a). Flags code the linker supplies, so it is not worth reversing. |
| `rebrew library scan-signatures` | Find known library functions in the binary by FLIRT signature. |
| `rebrew library init-signatures` | Copy shared signatures into flirt_sigs/ and replace withdrawn stock copies. |
| `rebrew library identify` | Identify library functions (FLIRT + imports + CRT) into library_*.h. |
| `rebrew library signatures` | Generate FLIRT .pat files from COFF .lib and ELF .a archives. |
| `rebrew library inspect` | List COFF archive members: sections (size, alignment, COMDAT), defined, COMMON, and undefined symbols, and short import members. |
| `rebrew library vendor` | Check or regenerate vendored sources from pristine files plus ordered patches. |

### `rebrew library bind-source`

`rebrew library bind-source [OPTIONS] VA SOURCE`

Bind an identified library function to a project C translation unit. The
source must hold one complete definition (static K&R included) whose C object
symbol matches `--symbol`. C++ and decorated functions whose argument layout
the declaration cannot establish are refused. If raw parsing fails,
`bind-source` preprocesses the file with the selected local MSVC or POSIX
compiler and effective flags; only definitions from the selected file can bind,
and the preview digest covers the expanded source. An active `FUNCTION`/`STUB`
claim must first be retired or rebound; a retired row keeps its binding
history. Preview with `--dry-run`, then pass its `input_digest` as
`--expected-digest` to guard source, target binary, and metadata during apply.
This validates source identity only, not that the build selected the object or
that native bytes match: review the link map and compare the complete object
separately.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | Reference virtual address of a library function |
| `SOURCE` | path | required | Project source file compiled for this function |
| `--symbol` | str | required | Native object symbol to compare |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library adopt`

`rebrew library adopt [OPTIONS] VA`

Record a stock-archive identity from a native VA. Re-runs the project's
archive match for that VA and requires one unique `(symbol, archive member)`
candidate. The row becomes kind `LIBRARY` with the family's
`library_<family>.h` declaration header, the native symbol, and a C name
derived from it. A prior row (`FUNCTION`, `STUB`, a `LIBRARY` row naming another symbol
or header, a retired binding, or an address-only row with its verdict) stays in
`binding_history`; a `LIBRARY` row that already holds the match is a replay and
reports `already_present` without writing.
With no row under the target's module, a row keyed by the archive family (as
`library identify` writes) is updated instead of adding a second identity. A VA
with no row at all gets the LIBRARY row directly, sized from the discovery
inventory, and the comparison verdict is cleared. A matched symbol with no C identifier (C++ mangled or static
data) keeps its exact native symbol and gets a derived display name. Preview with
`--dry-run` and pass the reported digest back as `--expected-digest` to apply;
the digest covers the matched extent, and a metadata change after the scan
refuses the write. A vendored-object match is refused; use
`rebrew library bind-source` for a source provider.

`--section` adopts linker-supplied code that no public symbol starts, such as
`.text$x` C++ exception-unwind funclets or a section's bytes before its first
symbol. The extent must be whole COFF code sections of one linked archive, each
equal outside its relocations, separated only by fill (`00`/`90`/`CC`) that pads
to the next section's alignment; the last section may continue past the extent
when the image holds its remaining bytes. `--section auto` searches every linked
archive and takes the longest matching section at each offset;
`--section MEMBER:N` (repeatable, in address order) names section `N` (1-based
COFF section number) of a member given as `lib:member`, the member path or its
file name. The row's symbol and name are the synthesized
`<family>_sections_<va>`, and `library_sections` records `offset`, `size`,
`object`, `section` and `name` for each piece. Like any `LIBRARY` row it counts
as covered in `rebrew status`.

```bash
rebrew library adopt 0x660ae0 --section auto --reason "d3dx8 .text$x funclets" --dry-run
rebrew library adopt 0x64e780 --section strchr.obj:1 --reason "strchr.obj .text before _strchr"
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | Native VA proved library code (FUNCTION/STUB claim, wrong LIBRARY identity, or no row) |
| `--reason` | str | required | Reviewed evidence naming the unique match |
| `--expected-digest` | str | none | Require the digest from a reviewed preview |
| `--symbol` | str | none | Reviewed native symbol when the bytes match several byte-identical archive aliases; the stored identity is the symbol alone |
| `--section` | str (repeatable) | none | Adopt code with no public symbol by tiling the extent with whole archive code sections: MEMBER:N names section N of an archive member (repeatable, in address order); 'auto' searches every linked archive |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library review-native`

`rebrew library review-native [OPTIONS] VA OBJ`

`rebrew library review-native 0x401000 f.obj --symbol _f --reason proof --dry-run`
requires a LIBRARY metadata row with a complete positive SIZE. The complete code
and every typed operand must pass strict comparison, and all referenced compiler
literals must pass the content audit. Only up to 15 trailing NOP/INT3 alignment
bytes may be excluded from the object, and that exclusion is reported. Incomplete
COFF parses and non-executable function sections are rejected. An unsupported or
unbound operand prevents publication. The preview returns an `input_digest`; pass
it as `--expected-digest` when applying a reviewed preview.

The resulting `native_identity` receipt establishes only the exact reviewed
symbol for target-scoped callee validation. It retains full binary/object hashes,
the source claim and size, named operand dependencies, reason and review time.
Changed binaries, claims, extents or dependency bindings disable that trust.
Unreviewed LIBRARY names remain excluded. Provider selection and raw-link archive
ownership are independent; no source provider, STATUS or verification is changed.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | required | Native library function address |
| `OBJ` | path | required | Compiled i386 COFF object with the complete function |
| `--symbol` | str | required | Exact native object symbol to establish |
| `--reason` | str | required | Reviewed identity evidence |
| `--expected-digest` | str | none | Require the input digest from a reviewed preview |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library headers`

`rebrew library headers [OPTIONS] FILES...`

`rebrew library headers FILE [FILE...] --dry-run --json` previews comment-only
inventories of the LIBRARY rows that name the selected headers. Existing
inventories keep their titles. Hand-written headers are refused. A header
whose rows were removed is left as an empty inventory for project review.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FILES` | path | required | One or more project-local inventory headers |
| `--target` / `-t` | str | none | Select the project target |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |


### `rebrew library show`

`rebrew library show [OPTIONS] [DIRECTORY]`

Show the effective library override for a directory (nearest
rebrew-libraries.toml walking up toward the project root).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `DIRECTORY` | path | `.` | Library directory (walk-up from here) |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew library list`

`rebrew library list [OPTIONS] [ROOT]`

List every rebrew-libraries.toml in the project: its directory, library,
toolchain and flags. "project default" is a field that the file leaves out.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `ROOT` | path | `.` | Project root (recursively finds rebrew-libraries.toml) |
| `--limit` | int | none | Maximum libraries to list |
| `--offset` | int | `0` | Skip this many libraries |
| `--fields` | str | none | Comma-separated JSON fields |
| `--json` | flag | `False` | Output results as JSON |

JSON is `{"items": [...], "total": N, "offset": ..., "limit": ..., "truncated":
...}`; omitting `--limit` lists every override.

### `rebrew library set`

`rebrew library set [OPTIONS] [DIRECTORY]`

Declare (or update) the per-library toolchain/flags override.

Writes `rebrew-libraries.toml` in the selected directory. Explicit
`--toolchain` and `--cflags` take precedence over the values from `--preset`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `DIRECTORY` | path | `.` | Library directory (writes rebrew-libraries.toml here) |
| `--toolchain` | str | none | Compiler profile, e.g. msvc-6.0 / msvc-6.0-sp6 |
| `--cflags` | str | none | Compiler flags, e.g. /O2 /Gd /MT |
| `--preset` | str | none | Known-library preset, e.g. msvcrt-static; excludes --library |
| `--library` | str | none | Library name (drives presets); excludes --preset |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew library remove`

`rebrew library remove [OPTIONS] [DIRECTORY]`

Remove the directory's `rebrew-libraries.toml`; resolution then falls back to
remaining settings, including any enclosing library override.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `DIRECTORY` | path | `.` | Library directory (removes rebrew-libraries.toml here) |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew library crt-match`

`rebrew library crt-match [OPTIONS] [VA]`

Compare library-attributed functions with configured CRT reference sources.



| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | none | Virtual address to match (hex, e.g. 0x10006c00) |
| `--all` | flag | `False` | Every LIBRARY metadata entry in the selected target. Does not select other targets. |
| `--fix-source` | flag | `False` | Record library source provenance in metadata |
| `--index` | flag | `False` | Show CRT source index without matching |
| `--limit` | int | none | Maximum index entries to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many index entries before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library match`

`rebrew library match [OPTIONS]`

Byte-compare reversed functions against the target's linked static archives to
flag code a library already supplies (not worth reversing). Unlike
`scan-signatures` (short signatures) and `crt-match` (reference source), it
compares whole bodies against the `.lib`/`.a`, masking each object's relocation
slots; the index includes COFF static symbols (MSVC marks helpers like
`_initterm` static). Exit 0 = clean, 1 = a reversed function matches a library,
2 = config/library error.

`--stock-lib` names a toolchain-shipped archive, extracted from the profile's
image and md5-checked against it before use. The image digest is cached per
image id in `.stock-digests.json` beside the copy, so later runs hash only the
local copy and start no container. Objects from a source-vendored library
subtree (which never ships a `.LIB`) are indexed from the build database; with
explicit `--lib` or `--stock-lib` this requires `--compile-commands FILE`.

Batch matching needs an extent in the configured native inventory and warns
when one is missing; single-address matching uses the inventory, then the
metadata size, else errors. Object spans may end in up to 15 relocation-free
NOP or INT3 padding bytes. Relocation masking makes matches candidates, not
proof of operands, literal contents, or the linked provider.

A masked wrapper pair can match several library bodies, so a JSON finding
carries `symbol` and `object` (each `null` if unresolved) plus a `candidates`
array of every `{symbol, object}` pair; `--va` adds `library`.

`--resolve-callees` adds `callee_resolution`: each original candidate's status
and its direct REL32 calls/tail jumps (`offset`, `symbol`, native `va`,
status). Known callees are compared over complete indexed bodies with
relocation masking; a matching prefix alone does not support them. A
contradicted edge rejects its parent candidate. Missing callees, aliases,
self-calls, insufficient fixed bytes and unavailable native bytes stay
unresolved. One level only: not data verification, a call-graph proof, or
evidence of the linked provider. Writes no metadata.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--lib` | path (repeatable) | none | Static library to check against (repeatable) |
| `--stock-lib` | str (repeatable) | none | Stock archive from the project toolchain's image (repeatable), e.g. LIBCMT.LIB. Cached under .scratch/, extracted when missing, refused when it differs from the image's copy |
| `--compile-commands` | path | none | Build database used to index objects built from a source-vendored tree (default: build/compile_commands.json; skipped when absent) |
| `--va` | str | none | Check a single VA (hex) instead of every reversed function. |
| `--allow` | path | none | File of VAs known library code, one hex VA per line (# comments) |
| `--resolve-callees` | flag | `False` | With --va, check candidates against complete native direct callees; report unresolved edges |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library presence`

`rebrew library presence --object PATH [OPTIONS]`

Locate each function body of one COFF object in an image; report
`present`/`absent`/`unknown` per symbol with the located VA, masked byte ratio,
the body's `size`, its offset in its section, and the object's text size. With
one code section, `va - object_offset` is the member start VA; a `/Gy` object
gives each function its own COMDAT section, so offsets are 0 and each `va`
places only that function. Present means 85% of non-relocation bytes match with
at least 48 fixed bytes; smaller bodies stay unknown, as do bodies whose
relocations leave no 8-byte window to search for. A match shows the image
contains the bytes, not that the linker selected this member: shared inline
copies and masked wrappers can appear elsewhere.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--object` | path | required | COFF object to look for (required) |
| `--binary` | path | none | Image to search (default: the target's reference binary) |
| `--min-ratio` | float | `0.85` | Fixed-byte ratio a body needs to count as present |
| `--min-fixed` | int | `48` | Minimum fixed bytes a body must have to be tested |
| `--limit` | int | none | Maximum symbols to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many symbols before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library scan-signatures`

`rebrew library scan-signatures [OPTIONS] [SIG_DIR]`

Every executable section is scanned, not only `.text`: `-ffunction-sections`
(firmware, bootloaders, most cross builds) can leave `.text` almost empty with
code in `.text.<name>`. JSON `text_size` sums those sections. Formats whose
loader does not classify sections (PE, Mach-O) scan only `.text`. NE scans its
code segments (DATA bit clear in the segment table). A DOS MZ header does not
say where code ends, so the load module is split at the segment frames its
relocation table names; a span is scanned when it holds the entry point, a far
call or jump names its frame, or the NE segment probe finds code in it (at most
64 spans probed). Not scanned: data, the stack, code reached only through a far
pointer the probe misses, and anything past the first 640 KiB of the load
module (the DOS maximum, though a header may declare about 32 MiB). The scan
reports how many load-module bytes it skipped. `rebrew library identify` and
`rebrew binary analyze` scan the same regions.

Probe stride: every byte on 16-bit x86 (its compilers pack functions
unaligned), 16 on 32/64-bit x86, 2 on SH2, 4 on other RISC. Stride 1 costs
about 1 µs CPU per code byte with a 3,114-pattern set (about 0.6 s for a
640 KiB MZ load module). NE code segments have no such bound; the operation
deadline bounds them.

Each directory prefers a `.sig` over a `.pat` with the same stem. A directory
with `sigs/index.json` or `index.json` uses index schema 3 or 4 to select entries
for the target architecture. Unlisted files are skipped. Files with unset or
empty `arch` load only with `--with-unknown-arch`. The scan counts skipped entries
in `skipped_unknown_architecture` and labels matches from those files with
`signature_file` and `architecture_not_stated: true`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `SIG_DIR` | path | none | Directory containing .sig/.pat files |
| `--binary` | path | none | Target PE file (default: from config) |
| `--min-size` | int | `16` | Minimum function size in bytes to report |
| `--va` | str | none | Check a single function VA (hex) instead of the whole .text |
| `--show-ambiguous` | flag | `False` | Report ambiguous matches (offsets with >3 candidate names) as well |
| `--with-unknown-arch` | flag | `False` | Also load signature files whose architecture is not stated; on a test program they added 5,525 matches, 2 of them right |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library init-signatures`

`rebrew library init-signatures [OPTIONS]`

Copy files from the signature directory configured by
`REBREW_FLIRT_SIGS_DIR` into `flirt_sigs/`, preserving paths relative to the
source signature root (`flirt_sigs/msvc/vc6/libcmt_vc6.sig`), so
same-named files in different directories both arrive and the index still
filters them. Ordinary project copies are kept. When the index withdraws a
compiled OMF signature, the newer pattern
is installed and the compiled copy removed after a digest check: managed copies
against `flirt_sigs/.rebrew-installed.json`, older copies against the withdrawn
file's published digest. A withdrawal without replacement (`reason` and
`evidence` instead of `replacement`) removes the verified copy and prints the
reason. JSON reports `replaced_withdrawn`, `removed_withdrawn` (with reason),
and `preserved_withdrawn` (local edits). Until it runs, a scan skips (and
counts) project copies holding a withdrawn file's exact bytes; edited copies
load. A stock copy at a key a later index lists neither as file nor withdrawn
is removed the same way (reason "the checkout's index no longer lists it") and
not loaded meanwhile. The install record keeps each copy's architecture: a
kept, edited, unindexed copy loads only for that architecture, or, with none
recorded, only with `--with-unknown-arch`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--matched-only` | flag | `False` | Copy only signatures for the detected CRT linkage plus WinAPI imports |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library identify`

`rebrew library identify [OPTIONS]`

Mark VAs as library glue (CRT/ZLIB/etc.) via the library-identification
backends; powers `rebrew binary analyze`'s library section. An ordinal import
stub takes the decorated symbol its configured import library (`external_libs`,
path specs, cached stock archives) records for that DLL and ordinal, e.g.
`_bind@12` for WS2_32 ordinal 2; otherwise it stays `ordinal_N`. FLIRT
candidates come from the files `rebrew library scan-signatures` selects for the
target (project `flirt_sigs/`, then the configured shared signature directory), so
`init-signatures` is not required.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--module` | str | none | Default module for names no backend classified (default: first configured library_modules, else MSVCRT) |
| `--build-sigs` | flag | `False` | Generate flirt_sigs/*.pat from the toolchain's .lib files first, then identify with them |
| `--lib-dir` | path | none | Toolchain .lib directory for --build-sigs (default: search project tools/ first, then the shared toolchain checkout) |
| `--with-unknown-arch` | flag | `False` | Also load signature files whose architecture is not stated; on a test program they added 5,525 matches, 2 of them right; their candidates are not written |
| `--imports-only` | flag | `False` | Only identify PE import thunks (skip FLIRT and CRT heuristics) |
| `--limit` | int | none | Maximum candidates to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many candidates before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library signatures`

`rebrew library signatures [OPTIONS] LIB_PATH`

Generate FLIRT `.pat` files from a compiler `.lib` archive (e.g. MSVC6's
`msvcrt.lib`) for `rebrew library scan-signatures`. A library without signable
code writes no `.pat` (JSON `written: false`) and removes an existing output.
JSON `boundaries` is the function-splitting rule version (`2`;
[FLIRT_SIGNATURES.md](FLIRT_SIGNATURES.md)); a `.pat` from another version is
rebuilt.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `LIB_PATH` | path | required | Path to .lib file |
| `--output` / `-o` | path | none | Output .pat file path |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew library inspect`

`rebrew library inspect [OPTIONS] LIBRARY`

List what each member of a COFF archive allocates, defines, and references.
LINK loads a member for the first unresolved symbol it defines; `/OPT:REF` then
drops unreferenced COMDAT code, so a member may load only for its data. Its
`.data`/`.bss` and COMMON symbols still occupy the image, and its undefined
symbols still pull further members (`__imp_*` ones pull import-library
members). For reproducing link order: `--defines` names a symbol's supplier,
`--refs` the members pulling it, and the listing shows each member's data.

`LIBRARY` is a path or a `targets.<name>.external_libs` key or spec. A spec with
a directory is project-relative; a bare spec (`LIBCMT.lib`) is the stock
archive cached under `.scratch/`, extracted from the toolchain image if absent.
The image's `Lib` directory is searched case-insensitively (it holds
`LIBCMT.LIB`); zero or multiple matches is an error. `library match
--stock-lib` extracts and hash-checks the same way.

`--member` matches a full archive name or basename, ignoring case.

A COFF member row (`kind: "coff"`) has `sections` (`index`, `name`, `size`
= SizeOfRawData, `align` or `null` when unspecified, `comdat`, `uninitialized`,
`characteristics`), `defined` (external symbols with `section` and the 1-based
`section_index`; an absolute symbol has a negative index and `section: null`),
`common` (communal data with its `size`), `aliases` (weak search aliases with
their `target`), and `undefined`. A short import member (`kind: "import"`) has
`dll`, `symbol`, `type` (`code`, `data`, `const`), `import_name` (`null` for an
import by ordinal), `ordinal`, `hint`, and the symbols it `defines`
(`__imp_<symbol>`, plus the thunk `<symbol>` for code). A member LIEF cannot
parse is listed as `kind: "unparsed"`. `--refs` answers
`{archive, refs, members, count}` and `--defines` answers
`{archive, defines, members: [{member, how}], count}`. `how` is
`section:<name>`, `absolute:<hex>`, `common`, `alias`, or `import`.

```text
$ rebrew library inspect LIBCMT.LIB --refs __imp__GetCPInfo@8
build\intel\mt_obj\mbctype.obj
build\intel\mt_obj\a_cmp.obj
build\intel\mt_obj\initctyp.obj
3 member(s) reference __imp__GetCPInfo@8
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `LIBRARY` | str | required | Archive path, or an external_libs key/spec from rebrew-project.toml |
| `--member` / `-m` | str (repeatable) | none | Only this member (full archive name or basename, repeatable) |
| `--refs` | str | none | List the members with an undefined reference to SYMBOL; excludes --defines |
| `--defines` | str | none | List the members that define SYMBOL (section, absolute, COMMON, alias, import); excludes --refs |
| `--limit` | int | none | Maximum members to list (`0` = none; omitted = unlimited) |
| `--offset` | int | `0` | Skip this many members before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew library vendor`

`rebrew library vendor [OPTIONS] MANIFESTS…`

Check a vendored source tree against its pinned pristine files and ordered patches.
By default it only compares; `--apply` regenerates the output tree and removes
unlisted output files. All manifests are validated and staged (in auto-removed
temporary directories) before any output changes. Listed patches need GNU
`patch` on PATH (`-p1 --batch --forward --fuzz=0`).

Each TOML manifest requires:

```toml
name = "mylib"
version = "1.0"
url = "https://example.org/mylib-1.0.tar.gz"
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
pristine = "references/mylib-1.0"
checksums = "references/vendor/mylib/pristine.sha256"
output = "references/mylib"
files = ["mylib.c", "mylib.h"]
patches = ["0001-native-allocator.patch"]
```

Manifest arguments, `pristine`, `checksums` and `output` are project-root
relative (`--root` supports standalone trees); patch paths are
manifest-relative. The checksum list has one `SHA256  root-relative-path` per
line and must pin every pristine file, including unselected ones; manifests may
share a checksum list and pristine tree. Every selected output file must be
pinned, and patches must keep that complete file inventory. Symlinks, escaping
paths, duplicate checksums and overlapping outputs/inputs are rejected. URL,
version and archive digest are provenance only: nothing is downloaded; the
unpacked files are verified against the checksum list.

```bash
rebrew library vendor references/vendor/mylib/vendor.toml
rebrew library vendor references/vendor/mylib/vendor.toml --apply
```

Exit 1 means drift, invalid manifest or patch failure; missing files or tools exit 2.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `MANIFESTS` | path… | required | Vendor TOML manifests (relative to root) |
| `--apply` | flag | `False` | Regenerate the output trees |
| `--json` | flag | `False` | Output results as JSON |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml). |

## Toolchain

### `rebrew toolchain`

`rebrew toolchain [OPTIONS] COMMAND [ARGS]…`

Toolchain management. Every shipped profile is image-backed (Docker default;
Podman or experimental unshare via `compiler.execution_backend`, ADR-032; one
image per toolchain-version); a plugin toolchain without an `image` may run as
a host binary. See [TOOLCHAIN.md](TOOLCHAIN.md).


| Operation | Purpose |
| --- | --- |
| `rebrew toolchain list` | List known toolchains and how each is invoked. |
| `rebrew toolchain status` | Show how one toolchain resolves (image built? vendored tree present?). |
| `rebrew toolchain detect` | Detect which compiler/toolchain built a binary; check profile alignment. |
| `rebrew toolchain pull` | Pull with REBREW_CONTAINER_RUNTIME or import a registry image for unshare. |
| `rebrew toolchain vendor` | Assemble the host toolchain tree from the pinned source. |
| `rebrew toolchain smoke` | Compile the fixed smoke source in each image and verify the object hash matches the golden bytes (reproducibility gate). |
| `rebrew toolchain build` | Build a toolchain's docker image from the recompile-toolchains checkout. |
| `rebrew toolchain check-updates` | Detect upstream drift in pinned toolchain sources. |
| `rebrew toolchain update` | Report the pin a toolchain source would take from current upstream. |
| `rebrew toolchain execute-action` | Run one compile action from standard input in the unshare sandbox. |
| `rebrew toolchain host-import` | Unpack a profile image's /opt tree for `execution_backend = "host"`. |
| `rebrew toolchain install-wibo` | Download wibo into tools/wibo if missing; keep existing installations. |

### `rebrew toolchain list`

`rebrew toolchain list [OPTIONS]`

List known toolchains and how each is invoked.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--limit` | int | none | Maximum toolchains to list |
| `--offset` | int | `0` | Skip this many toolchains |
| `--fields` | str | none | Comma-separated JSON fields |
| `--verbose, -v` | flag | `False` | Also show the compiler, its flag style and object type |
| `--json` | flag | `False` | Output results as JSON |

JSON has `items` (canonical collection key, as in every list command) and
`toolchains` (same page under the original key, kept for SDK readers), plus
`total`, `offset`, `limit`, `truncated`, and `docker_available`. Row fields
(the `--fields` names): `name`, `image`, `binary`, `runtime`, `flags_style`,
`obj_ext`, `host_path` (vendored host tree the native runner searches for
`binary`; null for image-only), `description`, `withdrawn`, `origin`, `docker`.
Omitting `--limit` lists all; a truncated page says so.

### `rebrew toolchain status`

`rebrew toolchain status [OPTIONS] NAME`

Show how one toolchain resolves (image built? vendored tree present?).

Shipped toolchains are image-backed (Docker default; Podman or experimental
unshare via `compiler.execution_backend`), so image state is the primary
signal; the vendored tree (the byte-identical source the image builds from) is
informational.

`--json` prints `name`, `image`, `binary`, `description`, `image_pulled`
(`null` with no image, no container runtime, or a failed inspect),
`host_binary_present` (vendored tree's binary, or `PATH` binary for an
image-less toolchain; `null` if neither or the probe failed), `resolved_host`
(vendored binary path) and `host_probe_error` (why the vendored probe failed).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Toolchain name (e.g. msvc-6.0, delphi-1.0) |
| `--unshare` | flag | `False` | Resolve the image ID for unshare. |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain detect`

`rebrew toolchain detect [OPTIONS] BINARY`

Detect which compiler/toolchain built a binary; check profile alignment.

`--json` prints `binary`, `family` (`msvc`, `mingw` for GCC on PE, `gcc` for GCC on
ELF and Mach-O, `zig`, `delphi`, a plugin family, `unknown`), `version_hint`,
`confidence` (`low`, `medium`, `high`),
`detected_by` (the backend), `arch`, `flags`, `evidence`, `crt`, `crt_linkage`
(`dynamic`, `static`, or `null` when unknown), `base_cflags_hint` (suggested
`base_cflags` when an MSVC program imports a CRT DLL), `packed`, `packer`, `codegen`,
`msvc_version` (the exact compiler version from PE metadata),
`suggested_profiles` (version-exact profiles) and `compatible_profiles` (every
profile that can match the detected family); `null` = undetermined. Inside a
project it adds `profile`, `aligned` and `explanation` for the configured
profile.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `BINARY` | path | required | Path to the target binary (PE/NE/ELF/Mach-O) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew toolchain pull`

`rebrew toolchain pull [OPTIONS] NAME`

Pull with REBREW_CONTAINER_RUNTIME or import a registry image for unshare.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Toolchain name (e.g. delphi-1.0) |
| `--registry-image` | str | unset | Digest-pinned image to import with crane for unshare. |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain vendor`

`rebrew toolchain vendor [OPTIONS] NAME`

Assemble the host toolchain tree from the pinned source.

Downloads the pinned archive, checks its sha256 and extracts it into
<family>/<version>-<arch>/source in the recompile-toolchains checkout, the
source the docker image builds from, so host trees and containers are
byte-identical. A complete tree succeeds idempotently (already_present), like
pull. An incomplete source/ from a failed run is removed so retries converge;
unexpected non-meta content is never clobbered. Concurrent runs for one tree
take turns on a lock file under the user cache
(`rebrew/vendor-locks/<family>/<version>-<arch>.lock`), so the checkout gains
no untracked file.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Toolchain name (e.g. msvc-1.52, borland-5.5) |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain smoke`

`rebrew toolchain smoke [OPTIONS] [NAME]`

Compile the fixed smoke source in each image and verify the object
hash matches the golden bytes (reproducibility gate).

Inputs use a FIXED work directory and FIXED source mtime (objects embed the
source path and mtime; fresh writes would break the golden hashes).

--print-goldens recomputes masked hashes WITHOUT comparing, for refreshing
expectations after bumping a pinned toolchain source (new tarball/snapshot):
run it, confirm a second run gives the same hashes, then paste them in.
--fixture reuses another profile's smoke inputs for a named new or overlay
profile; it requires --print-goldens and never supplies an expected hash.

A bare run skips withdrawn profiles and profiles with neither an image nor
a vendored host tree; an explicit NAME for a withdrawn profile is refused,
and an explicit NAME with neither an image nor a host tree fails as
infrastructure. A run that decides nothing (every target skipped) fails
with exit 2 instead of passing.

A bare run names the toolchains whose object differs, then those whose run
failed, and counts the rest: reproduced, without a built image, skipped.
`--verbose` and `--json` list every toolchain.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | none | Toolchain name; omitted runs the built-in smoke recipes |
| `--print-goldens` | flag | `False` | Print computed masked SHA-256 hashes instead of comparing recorded expectations |
| `--fixture` | str | none | Reuse a built-in smoke source, flags and timestamp mask; requires a named toolchain and --print-goldens |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain build`

`rebrew toolchain build [OPTIONS] NAME`

Build a toolchain's docker image from the recompile-toolchains checkout.

Local `rebrew/` bases build first, oldest first. A `rebrew/` base without a
Dockerfile in the checkout must exist locally (never pulled; absent exits 2
before any build). No `--pull` is passed, so the digest-pinned distribution
base at the chain's bottom is pulled only when missing.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Toolchain name (e.g. watcom-2.0-win32, msvc-6.0) |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain check-updates`

`rebrew toolchain check-updates [OPTIONS]`

Detect upstream drift in pinned toolchain sources.

Every profile in the vendored manifest is checked, image-only profiles
included. For GitHub codeload pins, compare the pinned commit with the named
branch head or, for commit-addressed pins, the default branch head. Moving
`Last-CI-build` assets are downloaded and hashed again, as are rolling
`-snapshot` assets (the dated Open Watcom `ow-snapshot` downloads).
Immutable pins report as static, as does a profile whose name carries its
pinned commit (`ack-6.2-7afa32a-linux386`): a later commit is a new profile.

`--json` prints `toolchains` (profile name to status: `current`,
`static (immutable release asset)`,
`static (snapshot named by its commit)`, `DRIFTED ...`, `unpinned ...` or
`check failed (...)`) and `drifted` (the drifted profile names). Exits 0 when
every pin is current or static; exits 1 after printing the report, `--json`
included, when any pin drifted, failed its check (a network error included)
or is unpinned. A script that reads the JSON under `set -e` must accept
exit 1.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain update`

`rebrew toolchain update [OPTIONS] NAME`

Report the pin a toolchain source would take from its current upstream.

Downloads the current source and reports the old -> new pin (sha256 +
commit). Pins live in recompile-toolchains: set the new one in its
`sources.json`, regenerate there, then vendor the released `toolchains.json`
into rebrew ([TOOLCHAIN.md](TOOLCHAIN.md)); `rebrew toolchain vendor`, `build`
and `smoke --print-goldens` then rebuild tree, image and smoke golden.
`--json` prints `{toolchain, status}` plus `sha256` when current, or `old` and
`new` (`{sha256, commit}`) when drifted.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Toolchain name (e.g. msvc-6.0, watcom-2.0-win32) |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain execute-action`

`rebrew toolchain execute-action [OPTIONS]`

Run one [compile action](COMPILE_ACTIONS.md#worker-command) for a build launcher:
one JSON request line on stdin, one JSON response line on stdout. The profile
image must already be prepared for the `unshare` backend; nothing is fetched. A
declined action and a failed compile are both responses with exit status 0.

### `rebrew toolchain host-import`

`rebrew toolchain host-import [OPTIONS] NAME`

Unpack a profile image's `/opt` tree for `execution_backend = "host"` into a
cache keyed by the image config digest. Without a source option the image is
saved from `REBREW_CONTAINER_RUNTIME` (default docker). See
[host execution](TOOLCHAIN.md) for running the unpacked tools.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Toolchain name (e.g. msvc-6.0) |
| `--archive` | path | none | docker/podman `image save` archive of the profile image |
| `--runtime` | str | none | Container runtime to `image save` the profile image from |
| `--registry-image` | str | none | Digest-pinned image to read with crane |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew toolchain install-wibo`

`rebrew toolchain install-wibo [OPTIONS]`

Download the optional host runner into `tools/wibo` if absent; existing
installs are kept. Image-backed profiles keep their runner config; for an
image-less profile it sets `runner = "tools/wibo"` in the selected target's
`[targets.<name>.compiler]` if that table sets a runner, else in `[compiler]`
(created if missing). No health checks. `--json` reports destination, download
result and whether runner config changed. `--target/-t` selects the compiler
profile.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Configuration

### `rebrew cfg`

`rebrew cfg [OPTIONS] COMMAND [ARGS]…`

General config: `cfg show`, `set`, `raw`, `effective`, `path`. Targets: `cfg target list|add|remove|set-compiler`. Module origins and presets: `cfg module add|remove|set-cflags`. `cfg detect-crt show` inspects CRT directories; `cfg detect-crt apply` records accepted paths. Every writer supports `--dry-run`; put leading-dash CFLAGS values after `--`.


Use `rebrew cfg <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew cfg show` | Show the current config, or a specific key. |
| `rebrew cfg effective` | Show the config values in force after env and default resolution. |
| `rebrew cfg raw` | Print rebrew-project.toml as JSON or TOML, credentials redacted. |
| `rebrew cfg path` | Print the absolute path to rebrew-project.toml. |
| `rebrew cfg set` | Set a scalar config key. |
| `rebrew cfg target` | Manage configured targets. |
| `rebrew cfg module` | Manage source modules and flags. |
| `rebrew cfg detect-crt` | Detect and import CRT source paths. |

### `rebrew cfg show`

`rebrew cfg show [OPTIONS] [KEY]`

Show the current config, or a specific key.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `KEY` | str | none | Dot-separated key to show, e.g. 'compiler.cflags' |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew cfg effective`

`rebrew cfg effective [OPTIONS]`

Show the config values in force after env and default resolution.

`cfg show` echoes the TOML file; this resolves it, distinguishing env
overrides, defaults, and typo-rejected values. Credentials are redacted.
`env_overrides` names the REBREW_* variables present, never their values;
a set TOML field still beats the `[llm]` endpoint and model env vars, so
presence does not mean use. `env_errors` names knobs whose value their
reader would reject (e.g. a mistyped container runtime or wine-headless
flag), reported here instead of as a spawn failure mid-compile.

A config load failure still prints the env report: some knobs
(`REBREW_LLM_MAX_REQUESTS`, `REBREW_LLM_ENDPOINT`, `REBREW_RECOMPILE_URL`,
...) are validated during load, and aborting would hide the error this
command diagnoses.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew cfg raw`

`rebrew cfg raw [OPTIONS]`

`--format toml` with `--json` is rejected before reading the project.

Print rebrew-project.toml as JSON or TOML, credentials redacted.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--format` / `-f` | json / toml | `json` | Output format: json, toml (toml conflicts with --json) |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew cfg path`

`rebrew cfg path [OPTIONS]`

Print the absolute path to rebrew-project.toml.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew cfg set`

`rebrew cfg set [OPTIONS] KEY VALUE`

Set a scalar config key. Source-directory keys follow the
[metadata-root containment rule](CONFIG.md#what-the-config-loader-provides);
normal and `--dry-run` calls both reject a violation. Other edits stay
available for repairing broken profiles or partial configs.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `KEY` | str | required | Dot-separated key, e.g. 'compiler.cflags' or 'targets.mygame.arch' |
| `VALUE` | str | required | Value to set |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew cfg target`

`rebrew cfg target [OPTIONS] COMMAND [ARGS]…`

Manage configured targets.


| Operation | Purpose |
| --- | --- |
| `rebrew cfg target list` | List all targets defined in rebrew-project.toml. |
| `rebrew cfg target add` | Add a new target section to rebrew-project.toml (idempotent). |
| `rebrew cfg target remove` | Remove a target section from rebrew-project.toml (idempotent). |
| `rebrew cfg target set-compiler` | Set the compiler profile for a target. |

### `rebrew cfg target list`

`rebrew cfg target list [OPTIONS]`

List all targets defined in rebrew-project.toml. JSON: `{"items","total"}`;
items have `name`, `binary`, `arch`, `default`.


```bash
rebrew cfg target list --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew cfg target add`

`rebrew cfg target add [OPTIONS] NAME`

Add a new target section to rebrew-project.toml (idempotent).
Repeating an existing target's settings returns `changed: false`. `conflict`
results from an existing target with a different path or incompatible explicit
setting, or an absolute `--binary` copied into `original/` over a different
same-named file (an identical file is reused; `--no-copy` references the
binary in place).

Unspecified format and architecture are detected from file headers. Origins
and other defaults come from the project's first existing target, if any.

A missing binary is an error unless `--force`, which writes a stanza with
default format/arch and warns.


```bash
rebrew cfg target add CLIENT --binary original/client.dll --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Target name (e.g. 'mygame') |
| `--binary` / `-b` | path | required | Path to the original binary |
| `--arch` / `-a` | str | none | Architecture: xtensa, x86_16, x86_32, x86_64, arm32, arm32-thumb, thumb, arm64, mips32, mips64, ppc32, ppc64, sh2, alpha, alpha64, ia64 (auto-detected if omitted) |
| `--format` / `-f` | pe / elf / macho / ne / mz | none | Binary format: pe, elf, macho, ne, mz (auto-detected if omitted) |
| `--modules` | str | none | Comma-separated module list (inherits from project or defaults to GAME) |
| `--source-ext` | str | none | Source file extension (e.g. .c, .cpp). Auto-detected from binary if omitted |
| `--copy` / `--no-copy` | flag | `True` | Copy binary into original/ |
| `--force` | flag | `False` | Skip binary existence check; write stanza with default format/arch |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew cfg target remove`

`rebrew cfg target remove [OPTIONS] NAME`

Remove a target section from rebrew-project.toml (idempotent).


```bash
rebrew cfg target remove my-game --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Target name to remove |
| `--force` | flag | `False` | Skip confirmation prompt. Without it, stdin must be a terminal; a piped answer does not approve |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew cfg target set-compiler`

`rebrew cfg target set-compiler [OPTIONS] TARGET PROFILE`

Set the compiler profile for a target.

Writes `targets.<TARGET>.compiler.profile` plus `command`/`includes`/`libs`
from the named preset, overwriting existing values. Image-backed profiles also
clear the target's `runner`. List profiles with 'rebrew toolchain list'.


```bash
rebrew cfg target set-compiler SERVER msvc-6.0 --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `TARGET` | str | required | Target name (e.g. 'mygame') |
| `PROFILE` | str | required | Compiler profile to set (e.g. 'msvc-6.0', 'gcc-14.2.0'; run 'rebrew toolchain list' for all) |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew cfg module`

`rebrew cfg module [OPTIONS] COMMAND [ARGS]…`

Manage source modules and flags.


| Operation | Purpose |
| --- | --- |
| `rebrew cfg module add` | Add a module to a target's origins list. |
| `rebrew cfg module remove` | Remove a module from a target's origins list (idempotent). |
| `rebrew cfg module set-cflags` | Set cflags preset for a module. |

### `rebrew cfg module add`

`rebrew cfg module add [OPTIONS] MODULE`

Add a module to a target's origins list.


```bash
rebrew cfg module add GAME --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `MODULE` | str | required | Module name to add (e.g. 'ZLIB') |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew cfg module remove`

`rebrew cfg module remove [OPTIONS] MODULE`

Remove a module from a target's origins list (idempotent).


```bash
rebrew cfg module remove GAME --dry-run
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `MODULE` | str | required | Module name to remove |
| `--force` | flag | `False` | Skip confirmation prompt. Without it, stdin must be a terminal; a piped answer does not approve |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew cfg module set-cflags`

`rebrew cfg module set-cflags [OPTIONS] MODULE FLAGS`

Set cflags preset for a module.


```bash
rebrew cfg module set-cflags --dry-run -- GAME /O2
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `MODULE` | str | required | Module/preset name (e.g. 'ZLIB', 'GAME') |
| `FLAGS` | str | required | Compiler flags string (e.g. '/O3') |
| `--target` / `-t` | str | none | Target name (sets per-target preset). Omit to set global preset |
| `--dry-run`, `--json` | | | [Shared options](#shared-options) |

### `rebrew cfg detect-crt`

`rebrew cfg detect-crt [OPTIONS] COMMAND [ARGS]…`

Detect and import CRT source paths.


| Operation | Purpose |
| --- | --- |
| `rebrew cfg detect-crt show` | Show detected CRT paths without changing project configuration. |
| `rebrew cfg detect-crt apply` | Import missing detected CRT paths through the locked config writer. |

### `rebrew cfg detect-crt show`

`rebrew cfg detect-crt show [OPTIONS]`

Show detected CRT paths without changing project configuration.


```bash
rebrew cfg detect-crt show --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew cfg detect-crt apply`

`rebrew cfg detect-crt apply [OPTIONS]`

Import missing detected CRT paths through the locked config writer.


```bash
rebrew cfg detect-crt apply --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Blocker

### `rebrew blocker`

`rebrew blocker [OPTIONS] COMMAND [ARGS]…`

```
rebrew blocker set <function> <blocker> [--delta INT] [--va HEX] [--dry-run] [--json] [--target NAME]
rebrew blocker clear <function> [--va HEX] [--dry-run] [--json] [--target NAME]
rebrew blocker show <function> [--va HEX] [--json] [--target NAME]
```

Manage `BLOCKER` / `BLOCKER_DELTA` in `rebrew-functions.toml` for one
function (file, symbol, or hex VA). `set` writes the text and optional
`--delta`; `clear` removes both; `show` prints them. Use it for blockers the
auto-writers (`rebrew diff --fix-blocker`, `rebrew diagnose near --fix-blocker`,
`rebrew source document-unmatched`) cannot classify. Writes go through
`rebrew.metadata.functions` (locked, atomic); never hand-edit the toml.


| Operation | Purpose |
| --- | --- |
| `rebrew blocker set` | Set BLOCKER (and optional BLOCKER_DELTA) for a function. |
| `rebrew blocker clear` | Clear BLOCKER and BLOCKER_DELTA for a function. |
| `rebrew blocker show` | Show BLOCKER metadata for a function. |

### `rebrew blocker set`

`rebrew blocker set [OPTIONS] FUNCTION BLOCKER`

Set BLOCKER (and optional BLOCKER_DELTA) for a function.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FUNCTION` | str | required | Source file, symbol name, or VA (hex) |
| `BLOCKER` | str | required | BLOCKER text to write |
| `--delta` | str | none | BLOCKER_DELTA as integer (decimal or 0x hex) |
| `--va` | str | none | Disambiguate VA in a multi-function file (hex) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew blocker clear`

`rebrew blocker clear [OPTIONS] FUNCTION`

Clear BLOCKER and BLOCKER_DELTA for a function.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FUNCTION` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Disambiguate VA in a multi-function file (hex) |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew blocker show`

`rebrew blocker show [OPTIONS] FUNCTION`

Show BLOCKER metadata for a function.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FUNCTION` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Disambiguate VA in a multi-function file (hex) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Orphans

### `rebrew orphans`

`rebrew orphans [OPTIONS] COMMAND [ARGS]…`

`orphans list` reports metadata with neither a live source binding nor a function-list entry, excluding import slots and named data. `orphans prune --dry-run` previews removals. `prune` and `verify --prune-orphans` (same prune owner) refuse when the target has no function inventory, which would make every unbound real-function row look orphaned; `list` still reports. `prune` keeps EXACT, RELOC, and PROVEN records unless `--include-matched`. `orphans drop FUNCTION` removes one selected record through the locked writers.

A support-file purpose from `rebrew source register FILE --support` becomes an orphan of its module once FILE is gone (source selection walks only existing files). `list` reports these under `support_files` (file, module, purpose); `prune` removes the target module's entries (`pruned_support_files`) along with its unearned orphan rows. To retire one support file, use `rebrew orphans drop FILE --support --target T` (preview with `--dry-run`); it removes the module's purpose of FILE whether or not FILE exists.


Use `rebrew orphans <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew orphans list` | List metadata entries without a source identity. |
| `rebrew orphans prune` | Remove orphaned entries, preserving earned results by default. |
| `rebrew orphans drop` | Delete one VA's metadata block from rebrew-functions.toml / rebrew-data.toml. |

### `rebrew orphans list`

`rebrew orphans list [OPTIONS]`

List metadata entries without a source identity.

`--offset` and `--limit` page the orphan rows; JSON keeps `count` as the
unpaged total and adds `offset`, `limit`, and `truncated`. Support-file
purposes stay unpaged beside the page.


```bash
rebrew orphans list --json
rebrew orphans list --offset 20 --limit 10 --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--limit` | int | unlimited | Maximum orphans to list (`0` = none) |
| `--offset` | int | `0` | Skip this many orphans before listing |
| `--fields` | string | none | Comma-separated JSON output fields to keep (`--json` only) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew orphans prune`

`rebrew orphans prune [OPTIONS]`

Remove orphaned entries, preserving earned results by default.


```bash
rebrew orphans prune --dry-run --json
```

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--include-matched` | flag | `False` | Also prune orphans claiming EXACT/RELOC/PROVEN or VERIFIED data |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew orphans drop`

`rebrew orphans drop [OPTIONS] FUNCTION`

Delete one VA's metadata block from rebrew-functions.toml / rebrew-data.toml.


```bash
rebrew orphans drop 0x401000 --dry-run --json
```

A library-family module that no target lists (for example `D3DX8`, the archive-family key `library identify` writes) is reachable only through `--module`: `rebrew orphans drop 0x5eb22b --module D3DX8 --dry-run` previews deleting that module's row and leaves the target's row at the same VA alone. `--module` needs a bare VA and does not combine with `--va` or `--support`.

Retrying a finished drop returns `dropped: 0` and "was dropped before" when a pre-delete snapshot (`.rebrew/prune-snapshots/`, or `<db>.before-prune` and numbered siblings on SQLite) holds the block or support-file purpose. Otherwise (e.g. a mistyped VA or wrong module) it exits 2 with "no metadata record".

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `FUNCTION` | str | required | Source file, symbol name, or VA (hex) |
| `--va` | str | none | Disambiguate VA in a multi-function file (hex) |
| `--support` | flag | `False` | Drop FILE's support-file purpose for the target's module |
| `--module` | str | none | Select the row under this metadata module instead of the target's (e.g. a library family such as D3DX8); FUNCTION must be a VA |
| `--dry-run`, `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Cache

### `rebrew cache`

`rebrew cache [OPTIONS] COMMAND [ARGS]…`

The compile cache is project-wide: `stats` and `clear` select the project
with `--root`; no target name restricts them.

`stats --json` always prints `exists`, `backend`, `cache_dir`, `entries`,
`volume_bytes`, `volume_mib`, `size_limit_mib`, `session_hits`,
`session_misses`, `session_hit_rate_pct`; with no cache on disk, counters are
zero and `size_limit_mib` is the configured value. Only a plugin backend may
omit `session_*` (see [component registration](#component-registration-plugins)).
`clear --json` always prints `cleared`, `cache_dir`, `backend`, plus `message`
when nothing was cleared.


| Operation | Purpose |
| --- | --- |
| `rebrew cache stats` | Show compile cache statistics. |
| `rebrew cache clear` | Delete all cached .obj files. |

### `rebrew cache stats`

`rebrew cache stats [OPTIONS]`

Show compile cache statistics. With JSON, `--fields` selects fields (e.g.
`entries,volume_bytes`). A backend may omit session counters it cannot
attribute to the current process.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--fields` | str | none | Comma-separated JSON fields |
| `--json` | flag | `False` | Output results as JSON |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml). |

### `rebrew cache clear`

`rebrew cache clear [OPTIONS]`

Delete all cached .obj files.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--force` | flag | `False` | Skip confirmation prompt. Without it, stdin must be a terminal; a piped answer does not approve |
| `--json` | flag | `False` | Output results as JSON |
| `--root` | path | none | Project root directory (default: auto-detected from rebrew-project.toml). |

## Skills

### `rebrew skills`

`rebrew skills [OPTIONS] COMMAND [ARGS]…`

Community skills live under `REBREW_SKILLS_DIR`, one SKILL.md directory each.
Add them by hand or from version control; there is no `install`/`remove`.


| Operation | Purpose |
| --- | --- |
| `rebrew skills list` | List the agent skills and what each is for. |
| `rebrew skills show` | Print the guide of one skill. |

### `rebrew skills list`

`rebrew skills list [OPTIONS]`

List the agent skills and what each is for. JSON output is
`{"items":[{"name","description","origin"}],"total":N,"offset":N,"limit":N,"truncated":bool}`.
`total` counts all skills before paging; `offset`/`limit` echo the request
(`limit` `null` when unset); `truncated` is true when skills remain after the
page. The text table goes to stdout, the truncation note to stderr.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--limit` | int | none | Maximum skills to list |
| `--offset` | int | `0` | Skip this many skills |
| `--fields` | str | none | Comma-separated JSON fields |
| `--json` | flag | `False` | Output results as JSON |

### `rebrew skills show`

`rebrew skills show [OPTIONS] NAME`

Print the guide of one skill.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `NAME` | str | required | Skill name (e.g. 'rebrew-workflow') |
| `--json` | flag | `False` | Output results as JSON |

## Backend worker

### `rebrew ops`

`rebrew ops [OPTIONS] COMMAND [ARGS]…`

Serves Rebrew operations over stdin/stdout or HTTP. Ops, request
fields, and replies are the backend's contract (`internal/engines/rebrew` and
generated `contracts/dispatch/rebrew.schema.json` in the backend repository).
Both transports serve the registered ops. Requests with missing or unknown
fields or wrong JSON types are rejected. Refusals carry
`{"error","detail","status"}`.

| Code | HTTP | Meaning |
| --- | --- | --- |
| `invalid-request` | 400, 411, 413, 414, 415, 431, 505 | Invalid fields, a wrapped command's `usage` error with its message, or a request over 16 MiB (413). Over HTTP the same code also carries transport refusals before dispatch: a missing or malformed `Content-Length` (411), a non-JSON `Content-Type` (415), and parse errors the server itself raises (400, 414, 431, 505). If the recompile service refuses the attribution with `400 invalid_attribution`, the detail is "the recompile service refused the attribution" and nothing is billed. |
| `unknown-op` | 404 | The worker does not serve the requested operation. |
| `engine-error` | 500 | Unclassified failure. Over HTTP, a fault such as a native panic returns `the engine failed while answering this call` and the server keeps serving. |
| `unsupported-binary-format` | 422 | On `pe_info`, `analyze`, `strings`, and `crypto_scan`, an unsupported format or truncated or malformed PE, ELF, Mach-O, MZ, or NE file. Examples include overlapping NE segment tables and PE optional-header magic other than PE32 or PE32+. The detail identifies the file by name. |
| `malformed-signatures` | 422 | `rebrew.reference_flirt` rejects an uploaded `.sig` or `.pat` that python-flirt cannot read or compile into a matcher, or whose compressed body inflates past 64 MiB. |
| `import-table-unreadable` | 422 | `rebrew.imports` cannot read the binary's import table (truncated, malformed, or not an executable), so no part of an imports reply would be true. |
| `source-refused` | 422 | `rebrew.analyse`'s intake discovers no function in the uploaded binary (for example, code sections holding only padding): the caller can submit another binary, and the same upload is refused the same. Or a project report (`rebrew.import-project`, `rebrew.analyse`, `rebrew.import_archive`) whose live coverage fails only on sources the person can correct (metadata in a comment, an unreadable, ambiguous or conflicting address anchor, a stored record bound to another file); the detail names each file and line. With exactly one such source the body adds `file` (relative to the project root) and `line` (1-based, absent when the refusal names none, as for an anchor that does not parse); with several, neither. |
| `remote-compile-headers` | 422 | Remote compilation cannot use the required headers. See the operation details below. |
| `toolchain-rejected` | 422 | The compiler ran and rejected the source. The detail starts with `COMPILE_ERROR: ` and includes each line of compiler diagnostics. There is no verdict. |
| `invalid-project-config` | 400 | Invalid project settings, including a retained source operation whose function record disagrees with its source anchor. See `rebrew doctor` and `rebrew.project_targets`. |
| `project-import-refused` | 422 | The archive import was refused. See `rebrew.import_archive` below. |
| `compile-not-run` | 503 | For `rebrew.apply_candidate`, the remote service never ran the compile, so nothing was applied. `serve` adds `Retry-After` when the service supplies it. |
| `compiler-not-offered` | 400 | The selected compiler is withdrawn locally or withdrawn or missing on the remote service. See compiler handling below. |
| `decompiler-not-offered` | 400 | `rebrew.decompile`, `rebrew.decompile_snapshot`, or `rebrew.structs` cannot select the requested backend. See decompiler handling below. |
| `decompiler-unreachable` | 503 | The configured Ghidra endpoint did not answer before or during decompilation. The response carries `Retry-After: 30`, and the worker logs a bounded transport error. |
| `no-decompilation` | 422 | The same three ops ran a decompiler or exhausted the backends tried by `auto` without producing code. The detail can say `decompiler 'auto' produced no code for 0x401000`, or name a function selected by `rebrew.structs`. Retrying the same request returns the same refusal. |
| `candidate-not-one-function` | 400 | See `rebrew.apply_candidate` below. |
| `candidate-address-comment` | 400 | See `rebrew.apply_candidate` below. |
| `candidate-name-taken` | 409 | See `rebrew.apply_candidate` below. |
| `deadline-exceeded` | 504 | The operation reached its deadline. |
| `resource-limit` | 422 | A supervised operation reached its resource ceiling. |
| `worker-busy` | 503 | `serve` refused admission. |
| `caller-gone` | 499 | `serve` writes this for a caller that already closed the connection. |
| `unauthorized` | 401 | `serve` only: no or wrong bearer token. Every routed request needs one, so this answers before any 404/405 outcome (the Host check, 403, still runs first). |
| `auth-throttled` | 429 | `serve` only: too many authentication failures from this peer; retry later (`Retry-After` carries the window). |
| `host-not-allowed` | 403 | `serve` only: the request `Host` is not one the server answers (DNS-rebinding guard; runs before bearer auth). |
| `cross-origin` | 403 | `serve` only: a browser-shaped POST carrying `Origin`/`Referer`. |
| `method-not-allowed` | 405 | `serve` only: an authenticated request with the wrong method for the path (`Allow` names the method to use). |
| `not-acceptable` | 406 | `serve` only: `Accept-Encoding` refused identity (the only coding `serve` sends), before any op runs; routing comes first, so a POST to `/health`/`/metrics` still answers 405 and an unknown op 404. |
| `coverage-input-unverified` | 409 | A retained coverage input whose files or verification records do not match what it names. |
| `analysis-capture-failed` | 500 | `rebrew.analyse` generated a report site it will not retain (over the file/byte caps, empty, or holding a symlink). |
| `idempotency-key-reused` | 409 | `serve` only: an `Idempotency-Key` reused with a different request body. |
| `idempotency-key-in-progress` | 409 | `serve` only: an `Idempotency-Key` whose first call is still running. |
| `decompme-context-changed` | 409 | A project-context upload whose `context_sha256` does not match the context the retained export would send; refused before contacting decomp.me. |
| `readset-too-large` | 422 | A retained source capture over the readset bounds (see `rebrew.import_archive` below). |
| `report-output-invalid` | 500 | `rebrew.analyse` generated a report site it will not retain (over the file/byte caps, empty, or holding a symlink), and the output directory is removed. |
| `supervision-unavailable` | 501 | The worker cannot supervise this op here (a resource-ceiling or process-supervision prerequisite is missing); the reason is in the detail and other ops remain available. |

For `compiler-not-offered`, the detail gives the local registry's withdrawal
reason or a fixed message for a remote registry refusal. Nothing is compiled
or billed. Choose another compiler, since a retry returns the same refusal.
`verify_target` and `build` check the project compiler before running. A source
with an unavailable per-function toolchain appears as `NOT_RUN` with its
reason. See [compile backends](TOOLCHAIN.md#compile-backends).

`decompiler-not-offered` refuses before any work when the backend is missing
or Ghidra has no configured endpoint (detail:
`decompiler 'ghidra' is not offered here: no Ghidra endpoint is configured`).
`auto` probes `r2ghidra`, `r2dec`, `kuna`; with none available it returns
`no decompiler 'auto' probes is offered here`. Choose a backend
`rebrew.vocabulary` lists as `available`.

An engine failure without a more specific refusal answers
`<op> failed while <step>: <cause>` (e.g. staging the retained snapshot,
checking sources for remote compilation), else `<op> failed: <cause>`, and
logs its traceback on stderr. Refusal details replace URLs with `<url>` and
show absolute paths relative to the project, retained snapshot, workspace, or
filestore, or by file name. Only POSIX paths with two or more components count,
so a single `/name` (MSVC `/Fo`, `/link`) is shown as sent.

Binaries are referenced, never sent:

- A stored binary is its `sha256` plus exactly one of a filestore key
  (`key`, `file_key`, `file`) or `url`. A key is relative, resolved under
  `--filestore` (the backend's local filestore directory); an absolute key,
  one containing `.`/`..`, or one resolving outside the directory (e.g. via
  symlink) is refused. A `url` is a presigned HTTPS GET, downloaded into
  `<workspace>/.scratch` without following redirects (any 3xx answers 500
  `engine-error` like an upstream 5xx, `Location` unread); a body over
  `--max-download` is refused, and the file is deleted when the call ends.
  Either way the bytes must hash to `sha256`. Refusals never echo the URL (its
  query string is a credential). A well-formed key naming no stored file, or a
  file of another digest, answers 500 `engine-error`: the worker's filestore
  failed, not the request.
- An analysed binary is the `project_dir` of its rebrew project. A request
  `sha256` selects the target with that binary hash, else the default target.
- `rebrew.analyse` runs `rebrew intake` in `<workspace>/projects/<sha256>`
  without `project_id`; a nonempty `project_id` (at most 256 UTF-8 bytes, no
  NUL) selects
  `<workspace>/projects/scopes/<sha256-of-UTF-8-project-id>/<binary-sha256>`,
  reused for the same ID and binary, isolated across IDs. A project that exists
  keeps its default target, whatever `name` the request has. For a one-target
  binary the `analysis_capture` holds the analysis report at its `report_path`,
  `.relumea/analysis-report.json` (`rebrew.ops.ANALYSIS_REPORT_PATH`):
  `{version, binary_sha256, target, functions: [{va, name, size}], stubs: [{va,
  name}]}`, both lists sorted by `va`, compact JSON with sorted keys; the
  dispatch schema publishes that shape under `documents`, keyed by the path.
  `rebrew.report` writes its relative `output_dir` under `--workspace` and
  answers the summary, not the pages; the backend serves pages from its own
  workspace's `reports/<binary_id>`, so they reach users only when
  `--workspace` is that directory (one host, or a shared volume). A retained
  `rebrew.report` (with `files`) also answers `manifest`: one
  `{path, size, digest, kinds}` per site file, sidecars (`.gz`, `.zst`)
  included. `kinds` names what a reader may be refused, from the closed set
  `call_graph`, `cross_references`, `decompilation`, `ai_derived`,
  `member_identities`, or `["none"]` alone (`rebrew.coverage.site_data.SITE_DATA_KINDS`);
  each page declares it where generated, and a site file without one fails
  the report (500). `graph.html`, `adjacency.txt`, `callgraph.mmd` are
  `call_graph`; `strings.html`, `strings-pN.html` are `cross_references`
  (each string lists its referencing addresses); every other file
  (`index*.html`, `imports*.html`, `import-stubs*.html`, `favicon.svg`) is
  `none`. No page carries decompiled source, AI-derived text or member
  identities. Consumers withhold by `kinds`, never by name, and fail closed:
  treat an entry without `kinds` (older rebrew) as carrying every kind. The
  dispatch schema declares the reply and the set as its `enum`. A retained
  site over 4096 files or 64 MiB (`rebrew.ops.MAX_REPORT_FILES`,
  `MAX_REPORT_BYTES`), empty, or holding a symlink is not retained: 500
  `report-output-invalid` (engine failure), output directory removed.

Project paths (`project_dir`, `snapshots`) must be absolute and, with
`--workspace`, resolve (symlinks followed) inside it; `serve` requires one, so
no HTTP caller reaches a project outside it. A local `call` worker without
`--workspace` reads any absolute project path. A retained request (carrying
`files`, plus `rebrew.decompile_snapshot` / `rebrew.security_scan_snapshot`)
reads only its snapshot, never its `project_dir`, which need not exist on this
worker.

Every op has a deadline: `timeout_seconds` beside an `interruptible` flag in
the dispatch schema (`rebrew.ops.OPS`). Past it, the call answers 504
`deadline-exceeded` at the next stoppable point, on both transports: a child
command is stopped with its process tree (checked every 0.5 s), and no further
download chunk, retained-snapshot file or checked step starts. An
interruptible op's long work consists of such points, so it overruns only by
the in-process step already running. A supervised op (`rebrew.skeleton`, `rebrew.import_archive`, `rebrew.reference_flirt`, `rebrew.identify_library`, `rebrew.rename_identifier`, the compiling ops, and `rebrew.call_references`' scan; RFC 001)
runs each call in a child forked from the worker's fork server under its own
CPU-time and address-space ceilings, killed at the deadline. A child that
meets a ceiling or ends by a signal answers 422 `resource-limit` naming the
ceiling; not retryable (the same input meets it again). A compiling op's
`resource-limit` carries `remote_compile`, counting every recompile call in
flight at the kill as unsettled.

Supervised ops require a Linux worker and the supervisor's preload in the
process's `multiprocessing` fork server. At startup one fork-server child sets
and reads back each declared CPU and address-space ceiling, checks that a
mapping of each address-space ceiling's size is refused under it, and raises
its OOM score where `/proc/self/oom_score_adj` exists; the CPU probe checks
only that the limit is configurable. Ops declaring `commands: one` also need
the worker to find and stop the call's processes through `/proc` and pidfds.
A missing prerequisite is logged at startup and the affected op returns 501
`supervision-unavailable` with the reason; other ops remain available.

`platforms` CI jobs, measured 2026-12-01:

- Linux (`ubuntu-24.04`) passed every ceiling probe and the process sweep.
- macOS (`macos-latest`) set every CPU ceiling; `setrlimit` returned `EINVAL`
  for each address-space ceiling from 512 MiB to 8 GiB, and the process sweep
  required `/proc`. Every supervised op returned 501.
- Windows (`windows-latest`) had no `resource` limits or `forkserver` start
  method; probes were skipped and every supervised op returned 501.

`rebrew ops serve` starts the preloaded fork server at startup and refuses to
start without it. It also refuses local compilation (`REBREW_RECOMPILE_URL`
unset or empty) when the compiling ceiling is below the 3.5 GiB of address
space a local Wine toolchain needs. A nonempty `REBREW_RECOMPILE_URL`
conflicts with `REBREW_CONTAINER_RUNTIME` `sbx` or `edera`. A supervised call
in a process where something else started the fork server first returns 500
`engine-error`, logging the fault once. Unsupervised ops run in the worker
process; their `timeout_seconds` bounds the caller's wait.

| Ops | `timeout_seconds` | `interruptible` |
| --- | --- | --- |
| `analyse` (two intakes of at most 600 s each, steps checked between) | 1200 | true |
| `verify_target`, `build`, `flag_search`, `retained_source_operation` | 3600 | true |
| `reference_flirt`, `apply_candidate`, `data_list`, `data_set` | 600 | true |
| `import_archive` (steps checked between, the last before the project is replaced) | 600 | true |
| every other op, `verify_function` included (without `candidate` it runs `rebrew test` in the worker; with one, its `rebrew test` child is stopped at the deadline as `apply_candidate`'s is) | 600 | false |

Op details the contract leaves open:

- `rebrew.verify_function` with `instructions` true (a candidate only, else
  400) passes `--instructions` to `rebrew test`; `rebrew.verify_target` with
  `instructions` true passes it to `rebrew verify`.
- `rebrew.verify_function` without a candidate tests the function of `source`
  bound at `va` (the file's first binding when `va` is 0), with `size` as its
  SIZE when non-zero; a `va` the file does not bind is 400.
- `rebrew.instruction_listing` answers the `instructions` object of
  `[va, va+size)` compared with itself (every row `equal`), standing in for an
  `EXACT` rebuild; `size` is 1 to 8192 bytes.
- `rebrew.disassemble`: `arch` overrides the target's arch in every format and
  must be a rebrew arch name (`x86_16`, `x86_32`, `arm32`, ...); `nasm` covers
  `x86_32` only. `size` is 1 byte to 1 MiB, as for the other extent ops.
- `rebrew.disassemble` and `rebrew.disassemble_bytes` answer `renderer` beside
  `text`: `rebrew.binary.asm.LISTING_RENDERER`, capstone version and nasm
  version (`nasm-none` without nasm), e.g. `1+capstone-5.0.7+nasm-2.16.03`.
  Equal renderers render equal bytes to equal text, so a caller may keep a
  listing across engine builds while the renderer is unchanged.
  `LISTING_RENDERER` changes with any listing-text change;
  `tests/test_ops.py` `TestListingRenderer` hashes its fixtures' text beside it.
- 32-bit x86 listings (`rebrew.disassemble` in every format,
  `rebrew.disassemble_bytes`, `rebrew.instruction_listing`, `binary asm
  show`) render in-bytes jump tables the CFG resolves (`--format cfg`) as
  data: one `dd <case address>` per entry and one `db <slot>` per byte of
  MSVC's index table, under a `jump_table_<VA>:` label (`nasm`, `asm`) or with
  `; jump table` on the first entry (`hex`). NASM source still reassembles to
  the same bytes. `rebrew.library_functions` lists each i386 COFF function
  linked at 0 as far as its references to its own section go (a jump table's
  `$L` label plus the field's addend), so its tables are data too.
- `rebrew.xrefs`: `kinds` narrows the reply to at most 64 valid reference
  kinds (`rebrew.binary.analysis.is_xref_kind`: `call`, `jmp`, `iat_call`,
  `iat_jmp`, `push`, `push_mem`, `mov`, `cmp`, `lea`, `mov_mem`,
  `mov_mem_store`, `indexed_mem`, or a mnemonic plus `_mem`); anything else
  answers 400.
- `rebrew.call_references`: `references` are the `.text` scan's `call`, `jmp`,
  `iat_call` and `iat_jmp` references, including `call reg` / `jmp reg`
  through a register holding an import slot's pointer on every path (rules and
  limits under [`rebrew binary xrefs`](#rebrew-binary-xrefs)). `rebrew ops
  serve` caches answers for the last 8 scanned project binaries (JSON, at most
  64 MiB; `CALL_SCANS_MAX_ENTRIES`, `CALL_SCANS_MAX_BYTES`), keyed by project
  root and the sha256 of the binary's bytes read before and after the scan: no
  project reads or warms another's answer, and changed bytes are rescanned.
  `rebrew ops call` caches nothing.
- `rebrew.report`, `rebrew.coverage_report`, `rebrew.data_list`: a
  `coverage_input` carries all eight fields or answers 400.
- `rebrew.structs`: `limit` caps the annotated functions decompiled (`0`: no
  cap). No decompiled code for any selected function returns 422
  `no-decompilation`.
- `rebrew.crypto_scan`: each finding has `kind`, `name`, `confidence`; a
  `constant` finding also `va` and `section`.
- `rebrew.import-project`: live coverage is always read with `refresh=True`;
  `build_db` selects that live view and excludes `snapshots`.
- Discovery rule: `rebrew.analyse` answers `discovery_rule`, the version of the
  rule its functions were discovered under (`rebrew.binary.discover.DISCOVERY_RULE`):
  function starts, extents, and import stubs. `rebrew.vocabulary` answers the
  current one. It rises with every release that moves any binary's function
  start, extent or kind, so a lower-stamped analysis lists functions this
  engine would list differently; re-analyse for the current list. Rules: 1,
  rebrew 6.58.0 discovery (import stubs are boundaries, extents end at a
  declared data directory). An unstamped analysis is from 6.57.0 or earlier,
  under the prior discovery. `rebrew.import-project` and
  `rebrew.import_archive` answer none: a project's rows may come from any rule.
- In every project report (`rebrew.analyse`, `rebrew.import-project`) an import
  stub (`rebrew binary imports list`) with a function row is one identity: a
  row with the generated `fcn_` name and status STUB is reported as the stub,
  any other as a function, named after the import when its name is generated.
- `rebrew.import_archive` installs an uploaded project archive (`archive_key`
  or `archive_url`, checked against `archive_sha256`) as the project of the
  binary hashing to `sha256`, in the directory `rebrew.analyse` would use for
  `project_id`, and answers as `rebrew.analyse` does. The archive is a tar
  (plain or compressed) or zip with `rebrew-project.toml` at its top or in its
  one top-level directory, unpacked into scratch first: at most 32768 entries
  and 256 MiB unpacked, 64 KiB of headers per tar member, names up to 1024
  UTF-8 bytes with no part over 255, regular files and directories only, under
  portable relative names. A link, device, FIFO, absolute or `..` name,
  repeated or case-colliding name, or member under a file refuses it. Members
  under an engine state directory (`.rebrew/`, the schema's
  `engine_state_dirs`) pass the same checks but are not extracted
  (`intake.skipped_engine_state` counts them). Only the target whose in-archive
  binary hashes to `sha256` is imported, but every archive target must keep its
  paths inside the project and may not set `raw_link` (an op picking a target
  by hash may load any of them, and only an in-project binary is picked). No
  compiler table may set `command`, `runner`, `execution_backend` or
  `recompile_url`; metadata must be TOML. The target's function inventory must
  be valid JSON with names of at most 4096 characters and no control character
  or line break; the refusal counts names by reason (reading an inventory
  elsewhere empties such names and warns with the same counts). Other modules'
  function and data records are dropped (`intake.dropped_records` counts
  them), metadata moves to SQLite, and the project is captured as an analysis
  is, every source file the report names (including a library row's reference
  source outside the reversed directory) captured as a source. Nothing from
  the archive runs. Refusals: 422 `project-import-refused` naming the entry or
  setting; an unreadable `rebrew-project.toml` is 400 `invalid-project-config`
  (as for `rebrew.project_targets` and retained snapshots); a capture over the
  readset bounds is 422 `readset-too-large`; a failed worker write while
  unpacking (full disk, quota, `EACCES`, `EIO`) is 500 `engine-error`.
  Files are written 0644, directories with the worker's default mode; no
  archive mode, owner or link is kept. Replacing an existing project requires
  atomic directory exchange on the workspace filesystem; the canonical path
  holds a complete project throughout. A displaced file the worker may not
  delete stays under `<workspace>/.scratch/replaced-*` with a worker-log
  warning and does not fail the import.
- `rebrew.metadata_describe`, `rebrew.metadata_diff`, `rebrew.metadata_carry`
  read and carry metadata file sets; the client never parses or names rebrew's
  metadata files. See
  [the dispatch metadata contract](METADATA.md#dispatch-metadata-contract).
- A remote compile that fails to produce a verdict yields `NOT_RUN`:
  `rebrew.verify_function` answers 200 with the `rebrew test` report, `status`
  `NOT_RUN`, plus `not_run_reason` (the compile client's outcome kind:
  `network`, `http`, `validation`, `protocol`, `service`, `deadline`,
  `compiler_withdrawn`, `compiler_not_installed`, or `toolchain_not_run` for a
  local toolchain that gave no verdict; `rebrew.ops.replies.NotRunReason`),
  `error` (the structured `RecompileError` minus its message: `status_code`,
  `error_code`, `retry_after`, `retryable`) and `verdict_valid` false, matching
  a `verify_target` row, which carries the same two members. The compile
  client's message (which can name the service's address and quote its body)
  is in no reply. `rebrew.apply_candidate` refuses 503 `compile-not-run` and
  applies nothing; its fixed detail names the answer only by kind, HTTP status
  and `code` (the service's address and text go to the worker log where the
  client received them).
- `rebrew.verify_function` replies and `rebrew.apply_candidate`'s `result` add
  `compile_inputs` and `verdict_valid`. `compile_inputs` has the metadata
  descriptor shape: `files` are the compiled source (the candidate as
  compiled, with its anchor) and `rebrew-project.toml` with their SHA-256, plus
  each project header the remote compile shipped in its include bundle (the
  `includes` of the reply's `compile` block); a header whose bytes differ from
  the snapshot's answers 400. `documents` holds the nearest
  `rebrew-libraries.toml` settings document, if any, by logical digest.
  `verdict_valid` is `rebrew.workspace.status.comparison_verdict_valid`: true
  only when the reply names the requested source, VA and size, carries every
  count, and the counts agree with its status (EXACT and RELOC cover every
  byte, relocations only for RELOC; NEAR_MATCHING, STUB and SIZE_MISMATCH stay
  below a full match). Any other status is a tooling failure, no verdict.
- Replies of ops in `rebrew.ops.SKIPPED_RECORD_OPS` (`data_list`, `identify_library`,
  `coverage_report`, `report`, `describe`, `structs`, `import-project`, `import_archive`,
  `verify_function`, `build`, `apply_candidate`, `flag_search`, `retained_source_operation`)
  carry `skipped_records` `{count, keys, truncated}` when the read left out
  function records whose source anchor names another function: their
  `MODULE.0xVA` keys, at most `MAX_SKIPPED_RECORD_KEYS` (256); beyond that
  `count` stays exact and `truncated` is true. Absent when nothing was left
  out. `rebrew doctor` lists the same records.
- `rebrew.release` `{}` answers `release` (this engine's rebrew version) and
  `schema_sha256` (SHA-256 of the served dispatch schema,
  `rebrew.ops.DISPATCH_SCHEMA_SHA256`, held to
  `tests/fixtures/dispatch/rebrew.schema.json` by a test). A caller refuses an
  engine whose schema differs from the one it was built against.
- `rebrew.vocabulary` `{}` answers the names rebrew owns. `statuses` is the
  function STATUS table from `rebrew.workspace.status`: `known` (every status a
  row may hold), `matched` (byte matches: EXACT, RELOC), `earned` (adds PROVEN,
  not a byte match), `infrastructure` (tool failures, never a verdict) and
  `aliases` (`{alias, canonical}` spellings `canonical_status` folds after
  trimming and upper-casing); clients read it instead of keeping a copy.
  `cache_files` are the exact names of derived caches rebrew writes in a
  project (`rebrew.verify.cache.CACHE_FILENAMES`: the verify cache, its JSON
  sidecar and its lock); clients never retain such a file as project input.
  `placeholder_name` is `rebrew.workspace.names.PLACEHOLDER_NAME_PATTERN`, the
  one placeholder-name rule (BinSync import, lint W023, `recommend`, the
  dependency graph): a regex anchored with `^` and `$` in syntax Python `re`
  and RE2 read alike; a name is a generated label when it matches whole. It
  matches the empty name, `fcn`/`fn`/`fun`, anything starting
  `FUN_`, `DAT_`, `thunk_` or `switchdata`, `FUN_`/`func_`/`sub_`/`fcn_` plus
  hex (optionally `_`/`@`-prefixed and `@N`/`@@N`-decorated), `fcn.<hex>`,
  `g_` plus 4 to 8 hex digits, and `fn_0x<hex>` optionally followed by `_` and
  anything. Prefixes are case-sensitive; hex digits take either case.
  `decompilers` lists every decompiler the ops name except `auto` (`ghidra`,
  `kuna`, `r2dec`, `r2ghidra`) as `{name, state}`, `state` one of `available`,
  `not-installed`, `unreachable`, plus a `reason` when not available: `no-rizin` (neither rizin nor radare2 on PATH),
  `no-plugin` (rizin loads no plugin serving the backend's `pdg` or `pdd`),
  `no-kuna`, `no-endpoint` (no `REBREW_GHIDRA_MCP_ENDPOINT`; the engine
  has no default Ghidra) or `endpoint-unreachable` (the configured endpoint opened
  no MCP session). States are rechecked at most every 30 s
  (`rebrew.decompiler.STATE_WINDOW_SECONDS`), so a newly installed plugin or
  started Ghidra is offered without a restart.
- `rebrew.check_cflags` `{cflags}` answers `{cflags}`: the flag string as every
  compiling op uses it (`rebrew.ops.checked_cflags`), tokens joined by single
  spaces. A string over 256 characters, or a token that is not a plain option,
  names a file, or changes the command, answers 400 `invalid-request` whose
  detail starts with `invalid-cflags:` and names the token.
- `rebrew.rename_identifier` `{source, renames: [{old, new}]}` answers
  `{source, renames: [{applied, reason, offsets}]}`. Renames apply in order,
  each to the previous result, via `rebrew.source.c_rename.rename_identifier`:
  identifiers, type names and macro-body code are rewritten; comments, string
  and character literals, struct members, labels and tags are not. `offsets`
  are the ascending UTF-8 byte offsets where `old` was replaced, in the text
  the rename applied to. A rename is skipped with a `reason` when either name
  is not a C identifier or is a keyword, the names are equal, `old` is not an
  identifier in the text, `new` already names something ordinary or a macro
  there, or `new` is a parameter of a function-like macro whose body uses
  `old` (the renamed use would read the parameter). An empty list or over 256
  renames answers 400.
- `rebrew.project_targets` `{files}` answers `{targets}`: the `[targets]`
  tables of the set's `rebrew-project.toml`, keyed in the config loader's NFC
  spelling, sorted by UTF-8 bytes. The set uses retained-snapshot file entries
  and limits; an unreadable config answers 400 `invalid-project-config` whose
  detail starts `invalid project config:` and names the file within the set,
  never the worker's scratch path.
- `rebrew.binary_function_digests`: the image is parsed once; every byte a
  typed fixup covers (PE or ELF, x86_32 and x86_64 only; other images refused)
  is zeroed before SHA-256 (`sha256-relocations-v1`). At most 128 extents of 1
  byte to 1 MiB; an extent not file backed, or all fixup bytes, refuses the
  call.
- `rebrew.identify_compiler`: `arch` is the loader's reading of the image
  header (`x86_32` for an i386 PE, `x86_16` for NE and DOS MZ); `packed` is
  the packer scan's answer (LZEXE, PKLITE), false when none found, with
  `packer` naming it when true; `opt_level` (`/O1`, `/O2` or a mix) and
  `codegen` (the VC6 code generator) come from MSVC codegen fingerprints. Each
  of the five is null when the detector cannot tell. `profile` is never a
  withdrawn compiler profile.
- `rebrew.library_functions` answers `boundaries` beside `functions`: the
  version of the rule cutting an object into functions
  (`rebrew.library.gen_flirt_pat.FUNCTION_BOUNDARIES`, `2`). Under `1` (6.56.0
  and before, no field) every named symbol of a COFF code section was a
  function, so MSVC's `memcpy.obj` was 37 fragments; rows stored under another
  value describe other functions and are rebuilt, not mixed.
- `rebrew.library_functions`, `rebrew.identify_compiler`, `rebrew.splat_parse`
  read a stored file or the request text, never a project. `splat_parse` opens
  nothing the config names and refuses a config over 256 KiB.
- The dispatch schema declares the refusal body in `error_response` (optional
  `file`, a project-relative path of at most 1024 characters with no `..`
  segment or drive letter, and `line`, at least 1, on `source-refused`); compiling
  ops' refusals include `remote_compile` totals (four zeros if no remote calls
  ran). It declares the refusal codes with the statuses each is answered with
  (`errors`, from `rebrew.ops.PROBLEMS`), and per op the codes it answers (its
  entry's `errors`: `rebrew.ops.DISPATCH_PROBLEMS`, answerable by every op,
  plus its `rebrew.ops.OP_PROBLEMS`). Every reply is a closed object: those
  `rebrew.ops.replies` declares come from its TypedDicts, onto which the
  dispatcher projects each reply, so a reply carries exactly the schema's
  members. `tools/gen_dispatch_schema.py` writes all of it.
- The backend generates its contract from Go types with
  `go run ./cmd/surface-tracker`; compare the files byte for byte when pairing
  backend and engine revisions. `tests/fixtures/dispatch/NOTE.txt` records the
  local digest and contract history.
- Both generators inline every definition, express nullable fields as
  `"oneOf": [{...}, {"type": "null"}]`, and omit empty `required` lists;
  `tests/test_ops.py` checks this on the engine fixture.
- An engine-host path leaves the engine only in a member the schema marks
  `"format": "workspace-path"` (`rebrew.ops.replies.WORKSPACE_PATHS`): `analyse`,
  `import-project` and `import_archive`'s `project`, `coverage_dir` and each target's
  `document` and `path`, and `report`'s `out`. Replies withhold paths the
  commands they run print (`rebrew.ops.replies.WITHHELD`): `binary` of `verify_target`, `build`,
  `analyze`, `crypto_scan`, `imports`, `pe_info`, `strings` and `reference_flirt`,
  `build`'s `out`, `reference_flirt`'s `sig_dirs`, `flag_search`'s `source`,
  `structs`' `applied`, and a `verify_target` library's `map`. `verify_function` answers the request's `source`,
  and `security_scan` its `root` and each finding's `file` relative to the project;
  `retained_source_operation` answers `split`'s `source` and `output_dir`, `merge`'s
  `output` and the keys of `rename`'s `input_hashes` as project paths, and projects
  each operation's result onto its shape (`rebrew.ops.replies.RETAINED_RESULTS`).
  Its `files` hold no path under an engine state directory (`engine_state_dirs`
  in the dispatch schema), and a retained manifest naming such a path is
  refused 400 `invalid-request`.
- `rebrew.identify_library` (and `binary analyze`'s `library`): each
  candidate's `modules` lists, sorted, at most 8 (`more_modules` counts the
  rest) libraries whose signature sets DECLARE its first real name, not those
  whose pattern matched at that address; `module` is that library when exactly
  one, `""` when several. A candidate with empty `module` names no library and
  is never written as one. A FLIRT match lists its real names sorted, the
  placeholder `?` last. An import's `module` is the DLL's stem in upper case
  (`KERNEL32`), or the ELF library as the file names it (`libc.so.6`; `LIBC.SO`
  up to 6.193.0).
- `rebrew.identify_library` answers `unreadable_signatures`: paths in the
  project's `flirt_sigs/` of signature files skipped as unreadable or
  unparsable (python-flirt panics included).
- Reconstruction ops (`reference_flirt`, `verify_function`, `verify_target`,
  `build`, `skeleton`, `coverage_report`, `data_list`, `data_set`) take
  `project_dir` and an optional target `sha256`; `source` is project-relative
  and may not leave the project. Ops wrapping a command (`verify`,
  `build round-trip`, `data list`/`set`, `library scan-signatures`, and the
  `match run`, `export decompme` and `source rename`/`split`/`merge` that
  `retained_source_operation` runs on a snapshot) run it as a child process
  and answer its printed JSON. The child ends at the op's deadline or its own
  bound, whichever is first: 3600 s for `verify_target`, `build`,
  `flag_search` and the retained variant search, 600 s otherwise. For
  `verify_target`, `build` and the variant search, exit 1 (a mismatch) still
  answers the report.
- `rebrew.retained_source_operation` `split` extracts the function at `va`,
  zero included; omit `va` or send null to split the whole file.
- `rebrew.decompile` accepts an optional `rebrew_target` name; with one, the
  worker checks that target's binary against `sha256` and confines it to
  `project_dir`.
- `rebrew.retained_source_operation` `variants` takes `generations` and
  `population` of 1 to 100 each (`rebrew.ops.VARIANT_MAX_GENERATIONS`,
  `VARIANT_MAX_POPULATION`), checked before staging the snapshot; a value over
  its cap answers 400 `invalid-request` naming the cap. At both caps the search
  compiles at most 10,000 candidates plus the champion once more, about 1,460 s
  at the measured 585 ms per compile and compare
  ([performance notes](PERFORMANCE.md)) over the GA's default 4 parallel jobs,
  inside the op's 3600 s deadline.
- `rebrew.retained_source_operation` `variants` and `decompme` write the candidate over `source` verbatim. When
  its own `ADDRESS` comment for `va` names the function other than the registry does, the private copy's
  registry follows that name and derived symbol for the run and must hold the same bytes after it, as for a
  `verify_function` candidate (below), and a name another function of the module has answers 409
  `candidate-name-taken`.
- A retained snapshot compiles only through the operator's recompile service
  (`REBREW_RECOMPILE_URL`, which the snapshot's `[compiler] recompile_url` must
  equal) with include directories inside the snapshot, and only with an offered
  compiler: `verify_function`, `apply_candidate`, `verify_target`, `build`,
  `flag_search` (`count_only` too) and the retained variant search
  (`retained_source_operation` `variants`) refuse otherwise before compiling.
- While the compile backend is the remote recompile service
  (`REBREW_RECOMPILE_URL` or `[compiler] recompile_url`), `verify_function`,
  `verify_target`, `build` and the retained variant search ship the project
  headers a source reads as an include bundle
  ([TOOLCHAIN.md](TOOLCHAIN.md#compile-backends)), and refuse 422
  `remote-compile-headers` before compiling when a source's headers cannot
  ship (an `#include` a macro computes, a header outside the project root or
  not UTF-8, a DOS toolchain, a bundle over the service's bounds) or when the
  service's `GET /api/v1/features` does not list `include-bundles`; that
  detail names the first such source and the header it includes and, when the
  op compiles several sources, how many of them read project headers. A
  service that cannot be asked is not refused here; the compile reports it.
  Local backends are unaffected.
- The ops that compile (`verify_function`, `apply_candidate`, `verify_target`,
  `build`, `flag_search`, `retained_source_operation`; of its operations only
  `variants` compiles, the others report a count of 0) take an optional `attribution`, `{org, project, user,
  job}` (each 1 to 128 printable ASCII characters; anything else is a 400
  `invalid-request`), which every recompile call they make sends in
  `X-Relumea-Attribution`, and their reply carries `remote_compile: {count,
  billed_undelivered, unsettled, wait_ms}`, three counts of which each compile is in at
  most one: `count` is the compiles the service billed and gave the op a verdict on (an
  object or the compiler's rejection), `billed_undelivered` the compiles it billed whose
  verdict the op did not get (an object whose download failed, and that source reads
  `NOT_RUN`; `billed_not_delivered`, `retained_output_unavailable`, `artifact_expired`),
  `unsettled` the compiles recompile may have billed with no answer that says whether
  it did ([TOOLCHAIN.md](TOOLCHAIN.md#compile-backends)); a consumer reads each on its
  own, never adding one to another; `wait_ms` the
  wall milliseconds spent waiting on the service, refused and retried calls
  included, child commands counted. A refusal after a recompile call carries
  the same `remote_compile`, so a rejected candidate still says it compiled.
  `flag_search` with `count_only` stages the same snapshot and answers
  `{"candidates": N}`, the compiles the search would make (`rebrew match flags
  --count` or `rebrew match toolchains --count`), and compiles nothing. A
  toolchain comparison leaves out, of the count and of the search, a profile the
  remote compile service has not installed, and its reply names them in
  `not_installed`.
  `retained_source_operation` `variants` with `count_only` does the same and
  answers `{"result": {"candidates": N}}` (`rebrew match run --count`:
  `generations` times `population`, plus one); `count_only` with another
  operation is a 400 `invalid-request`.
- A child command gets its op's deadline, less 30 s to print its report
  (`rebrew.ops.CHILD_REPORT_SECONDS`), in `REBREW_CALL_DEADLINE`; its remote
  compiles start no attempt or retry wait a whole request could not finish
  before it. A source the service gave no verdict on (it refused or failed the
  compile, or the deadline left no time to send it) is `NOT_RUN` in the
  `verify_target` results (summary `not_run`) and a `not_run` mismatch of
  `build`, never `COMPILE_ERROR` or a verdict
  ([TOOLCHAIN.md](TOOLCHAIN.md#compile-backends)).
- A retained snapshot (`files`) whose staged `rebrew-project.toml` rebrew
  refuses to load, or a `project_dir` whose config it refuses, is a 400
  `invalid-project-config`: `invalid project config:` then the config error,
  prefixed `rebrew-project.toml:` and without the worker's paths.
- `verify_function` takes an optional `cflags`: plain option tokens (each starts
  with `/` or `-`, characters `A-Za-z0-9_:=.+-`, 256 characters at most) that
  replace the project's compiler flags for that one comparison, passed to
  `rebrew test --cflags`. A token that names a file, path or output or changes
  the command (`/F*`, `/I`, `/Y*`, `/AI`, `/Tc`, `/Tp`, `/LD`, `/E`, `/EP`, `/P`,
  `/link`, and `-o`, `-I`, `-L`, `-l`, `-B`, `-T`, `-x`, `-M*`, `-include`,
  `-isystem`, `-iquote`, `-specs`, `-wrapper`, `-Xlinker`, `-fplugin`, `-dump*`)
  answers 400 `invalid-request` naming it. Without `cflags` the project's flags
  and the function's metadata apply. The reply carries `compile`: the flags the
  call's remote compile ran with and the service's `execution` provenance block
  verbatim, plus `source_dir` and `includes` (each shipped header's `path` and
  `sha256`) when it shipped an include bundle, or null when the compile was
  local.
- A `verify_function` candidate is judged by the bytes it compiles to, whatever it names its function. It must
  define exactly one function (else 400 `candidate-not-one-function`, the detail counting and naming the
  definitions); an `ADDRESS` comment of its own must be well formed, alone on its line and name the requested VA
  (else 400 `candidate-address-comment`). The comparison names the symbol rebrew derives from the candidate's
  prototype (`_add@8` for a stdcall `add`). When the candidate's name differs from the registry's, the snapshot's
  registry follows it for the run (the identity writer `apply_candidate` uses) and must hold the same bytes after
  it; nothing of it leaves the op. A name or derived symbol another function of the module already has answers
  409 `candidate-name-taken`, naming both functions: `the candidate names the function at 0x00401000
  (fcn_00401000) 'other', the name of the function at 0x00401020; give it another name`.
- `apply_candidate` takes `verify_function`'s candidate fields (`cflags`, `project_cflags` included) and runs the
  comparison in promote mode in the private snapshot: the candidate takes the function's `ADDRESS` anchor, the
  registry entry moves to the candidate's name and derived symbol, `rebrew test` records STATUS, SIZE and the
  explicit CFLAGS, and the op requires an EXACT or RELOC verdict. The snapshot
  must include the active function registry and omit the inactive backend's registry.
  The reply
  includes `result`, `files`, `metadata`, `attested_registry_digest`, and
  `remote_compile`. Each file has `path`, `size`, `digest` (SHA-256), and
  `data` (Base64). The returned files are the changed source and its active
  registry: `rebrew-functions.toml` or an integrity-checked
  `rebrew-metadata.sqlite3`. Each returned file is at most 1 MiB.
- `verify_function`, `verify_target` and `build` take an optional `project_cflags` (the same rules as `cflags`),
  the target's flags: the private snapshot they run in gets them as its project `cflags`
  (`[compiler] cflags`, and the target's own compiler override when it sets cflags), so a function's own
  cflags metadata still overrides them. A request without a retained snapshot (`files`) refuses it.

| Operation | Purpose |
| --- | --- |
| `rebrew ops call` | Answer one op: request on stdin, reply on stdout. |
| `rebrew ops serve` | Answer `POST /<op>` over HTTP. |

### `rebrew ops call`

`rebrew ops call [OPTIONS] OP`

Reads the JSON request on stdin and writes the reply on stdout. A refusal
writes the error object on stdout and exits 2. Anything rebrew prints while
answering goes to stderr. When `RELUMEA_DISPATCH_PROGRESS_FD` names an open
file descriptor, the call writes there each new count its child command
reports, one `{"progress": {"done": N, "total": M}}` line per count; stdout
still carries only the reply. A value that names no open descriptor exits 2. The op's deadline applies (see
[`rebrew ops`](#rebrew-ops)). SIGTERM cancels the call, also while a child command is starting: the child
(run in its own session, outside the caller's process group) is stopped with its
process tree, a retained snapshot is removed, no reply is written, and the
command exits 143.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `OP` | str | required | Wire op name, such as `rebrew.disassemble` |
| `--filestore` | path | `REBREW_OPS_FILESTORE` | The backend's local filestore directory; request file keys resolve under it |
| `--workspace` | path | `REBREW_OPS_WORKSPACE` | Directory analyse creates projects/<sha256> in, report output_dir resolves under, url downloads land in, and project paths must lie inside |
| `--max-download` | int | `REBREW_OPS_MAX_DOWNLOAD`, else 268435456 | Largest binary in bytes a request url may name |
| `--max-jobs` | int | `REBREW_OPS_MAX_JOBS`, else 4 | Most parallel jobs and concurrent remote compiles one call may use; a project asking for more gets this many |

### `rebrew ops serve`

`rebrew ops serve [OPTIONS]`

Serves `POST /<op>` until interrupted. `GET` and `HEAD` on `/health` (JSON
running totals, `"status"` `up` with HTTP 200, or `draining` with HTTP 503 once
the server stops admitting calls) and `/metrics` (Prometheus
`rebrew_ops_*` text) also answer, bearer-gated like every other route; other
methods on those paths answer 405 `Allow: GET, HEAD`. Every request needs
`Authorization: Bearer $REBREW_OPS_TOKEN`; the command exits 2 when the
variable is unset or no workspace is given. A request needs a
`Content-Length` of at most 16 MiB. Calls run on one thread each, at most
`--concurrency` at once, each holding its slot from admission until its
reply starts (a caller that has read its reply finds its slot free); an
authenticated call that finds every slot busy is answered 503
`worker-busy` with `Retry-After: 5`.

A caller whose `Accept` names `application/x-ndjson` gets the counts of a long
call while it runs. `verify` and `build round-trip`, the child commands of
`verify_target` and `build`, count their finished functions; once the first
count arrives the answer is a 200 `application/x-ndjson` stream: one
`{"progress": {"done": N, "total": M}}` line per new count, then
`{"status": S, "reply": R}` (with `retry_after` seconds when the refusal names
them), the status and reply a plain answer would have carried. A call that
reports no count is answered as plain JSON. Counts arrive at most every half
second, and each is a function whose verdict or splice is settled.

A call is cancelled when its caller closes the connection, or once the seconds
its optional `X-Rebrew-Timeout` header names (a positive number; anything else
answers 400) have passed, or at the op's own deadline when that comes first. A
cancelled call stops where a call past its deadline stops (see
[`rebrew ops`](#rebrew-ops)), so its slot is free for the next call, and
answers 504 `deadline-exceeded`, or 499 `caller-gone` to a closed caller. Work
an op runs in the worker process itself is not interrupted and holds the slot
until it returns.

A caller may name one logical call across its retries with an `Idempotency-Key` header. The key binds the op name and the body: a repeated key on the same op with a byte-identical body replays the first reply instead of running the op again; a duplicate that arrives while the first call is still running waits for that reply (at most its `X-Rebrew-Timeout` budget, or 60 seconds without that header) and then replays it, drawing 409 `idempotency-key-in-progress` only when that wait runs out first. The same key with a different body or on another op is answered 409 (`idempotency-key-reused`). A call that ended 499 `caller-gone` or 504 `deadline-exceeded` is not kept: the retry runs the op. The key stays in progress until the first call has answered, which is after its op stopped, so a retry never runs beside it. Completed replies are kept for one hour and at most 1024 keys; a retry after that re-runs the op. Without a key a call runs as before.

Requests with an unlisted HTTP `Host` authority get 403. `--allowed-hosts`
(or `REBREW_OPS_ALLOWED_HOSTS`) adds exact names and ports to the automatic
Host allow-list; wildcard entries are refused. Include the port when the
client's `Host` header carries it.

With `REBREW_OTLP_ENDPOINT` set, spans export to that collector. It must be
`https`, or `http` to loopback; plain `http` to another host exits 2 at start
unless `REBREW_OTLP_ALLOW_HTTP=1`, which serves and logs one warning naming the
endpoint ([CONFIG](CONFIG.md)).

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--port` | int | required | TCP port; 0 picks a free one |
| `--host` | str | `127.0.0.1` | Address to bind (loopback by default) |
| `--allowed-hosts` | str | `REBREW_OPS_ALLOWED_HOSTS`, else `""` | Comma-separated exact additional HTTP Host authorities, including ports |
| `--filestore` | path | `REBREW_OPS_FILESTORE` | The backend's local filestore directory; request file keys resolve under it |
| `--workspace` | path | `REBREW_OPS_WORKSPACE` | Directory analyse creates projects/<sha256> in, report output_dir resolves under, url downloads land in, and project paths must lie inside (required) |
| `--max-download` | int | `REBREW_OPS_MAX_DOWNLOAD`, else 268435456 | Largest binary in bytes a request url may name |
| `--max-jobs` | int | `REBREW_OPS_MAX_JOBS`, else 4 | Most parallel jobs and concurrent remote compiles one call may use; a project asking for more gets this many |
| `--concurrency` | int | `REBREW_OPS_CONCURRENCY`, else 4 | Calls answered at once; the next is refused 503 with Retry-After |

## Similarity

### `rebrew similarity`

`rebrew similarity [OPTIONS] COMMAND [ARGS]…`

Compare function structure in the current binary or between binaries. `--limit` bounds displayed results; zero displays no rows. Similarity suggestions do not accept source or metadata changes.


Use `rebrew similarity <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew similarity function` | Find structurally similar functions in the target binary. |
| `rebrew similarity binary` | Compare the structure of two binaries, function by function. |

### `rebrew similarity function`

`rebrew similarity function [OPTIONS] [VA]`

`rebrew similarity function <VA> --submatch --other <VA2> [--min-run N] [--json]`
`rebrew similarity function [<VA>] --cluster [--min-cluster-size N] [--json]`

Find functions in the target binary that are structurally similar to the function at `<VA>`. The score (0–100) blends the mnemonic histogram cosine (50%) with size agreement (20%), call-count agreement (15%), and branch-count agreement (15%), so a 10-byte thunk cannot score near 100 against a 1000-byte function with the same opcode mix. When either size is missing or zero, the blend is 60% histogram, 20% call count, and 20% branch count. Gated scores (`--min-score`) are floored to six decimals so a just-below cut never passes; display may round. Useful for finding which STUBs likely share the same source and optimization approach as a solved function.


**Ranking similarity differs from reporting structure.** The default mode
ranks, as does the sibling
[resembl](ECOSYSTEM.md#resembl-assembly-similarity-search) project over a
persisted cross-project corpus (MinHash + LSH, fragment queries,
near-duplicates, snippet keys that are the SHA256 of normalized code).
`--submatch` and `--cluster` are in-process, exact, one target, no index, and
answer what a resemblance score cannot.

`--submatch` reports *where* two functions agree, not *how much*: it
disassembles both, normalizes each instruction (registers to `R`, immediates
to `IMM`), and reports every maximal common run of at least `--min-run`
instructions as `(left_va, right_va, length)` with the matched text. The run
search (`difflib` matching blocks, longest run first) is quadratic in the
instruction counts, so it runs per pair and refuses a pair above 5000
instructions either side. No common run yields an empty list, not an error.

`--cluster` groups functions with identical normalized instruction sequences,
largest first ("these forty functions are the same thunk"). It fingerprints
each catalog function once (linear), stops after 4000 and reports `skipped`,
and ignores catalog thunks. A `<VA>` makes `query_group` name that function's
group. JSON shape:
`{total_functions, skipped, min_size, duplicate_groups, duplicate_functions, query_group, clusters: [{size, signature, instructions, members: [{va, name, size}]}]}`.

Cross-project duplicate detection, near-duplicate clustering, and fragment
queries against a snippet library belong on `resembl` (`resembl find`). Both
modes normalize with rebrew's diff-path operand stripping, not resembl's
`string_normalize`/`code_tokenize`, because resembl is an optional extra and a
required import would break them on a plain install.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `VA` | str | none | Query function VA in hex (e.g. 0x10001000); omitted with --cluster |
| `--size` | int | none | Query function size in bytes (defaults to catalog size) |
| `--limit` | int | `10` | Number of results to show (0 = none) |
| `--min-score` | float | `0.0` | Minimum similarity score (0-100) to include |
| `--submatch` | flag | `False` | Report WHERE two functions correspond (common instruction runs, with offsets and text) instead of ranking their similarity |
| `--other` | str | none | Second function VA for --submatch (e.g. 0x10002000) |
| `--min-run` | int | `4` | Shortest common instruction run --submatch reports |
| `--cluster` | flag | `False` | Group the functions of THIS target whose normalized instruction sequence is identical (exact duplicates; cross-project or near-duplicate clustering is the resembl project's job) |
| `--min-cluster-size` | int | `2` | Smallest group --cluster reports |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

### `rebrew similarity binary`

`rebrew similarity binary [OPTIONS] [OTHER_BINARY]`

`rebrew similarity binary --other-target CLIENT [--json]`

Aggregates per-function structural signatures (mnemonic histogram, call
count, branch count; the same fields `rebrew similarity function` and
`rebrew source import-related` build) across every target function
against another binary, such as a different game version or a DLL+EXE pair
sharing code. A function whose bytes cannot be read or disassembled refuses
the comparison (exit 2, naming the missed addresses) instead of scoring a
partial side as complete. Best-match scores use the size-less blend (60%
mnemonic-histogram cosine, 20% call-count agreement, 20% branch-count
agreement); unlike `similarity function` / `import-related`, size is not a
term. Each target function best-matches one function in the other binary
(one-to-many, vectorized numpy; two ~2000-function binaries compare in
seconds). The report gives:

- `overall`: byte-weighted mean similarity (fraction of target code
  replicated in the other binary), floored so a near miss never reads 100
- `mean` / `median`: unweighted per-function stats (also floored)
- threshold buckets (`>=95` near-identical, 85–95, 60–85, `<60`) with byte
  shares
- the lowest-scoring functions: the *version deltas* to decompile first

`--other-list` supplies the other binary's function inventory
(`function_structure.json`); `--other-target NAME` resolves binary and
inventory from a configured target. Same-arch binaries only.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `OTHER_BINARY` | path | none | Path to the other binary (omit with --other-target) |
| `--other-list` | path | none | Function inventory for the other binary (function_structure.json); excludes --other-target |
| `--other-target` | str | none | Use a configured target instead of OTHER_BINARY and --other-list |
| `--limit` | int | `10` | Maximum lowest-scoring functions to list (0 = no rows) |
| `--json`, `--target` / `-t` | | | [Shared options](#shared-options) |

## Contributor tools

### `rebrew dev`

`rebrew dev [OPTIONS] COMMAND [ARGS]…`

Contributor tools operate on the Python repository. `dev refactor --repository PATH` scans Python files and requires no reversing-project configuration.


Use `rebrew dev <operation> --help` for exact arguments and examples.


| Operation | Purpose |
| --- | --- |
| `rebrew dev refactor` | List long files and functions in the rebrew source tree. |

### `rebrew dev refactor`

`rebrew dev refactor [OPTIONS]`

Print per-file refactoring hints for the repository's Python files: oversized
modules, TODO density, missing type hints, for/while-loop counts (heuristics,
not enforced rules). `--min-lines` selects files with at least N lines
(default 200; 0 reports every file). `--json` emits
`{files: [{file, lines, too_long, todos, missing_typing, for_loops, while_loops, suggestions}]}`.

| Argument or option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--repository` | directory | `.` | Python repository root to scan |
| `--min-lines` | int range (≥ 0) | `200` | Minimum file length in lines (0 reports every file) |
| `--json` | flag | `False` | Output results as JSON |


## Examples

Workflows: [Getting started](GETTING_STARTED.md),
[matching and verification](WORKFLOW.md), [project CI](contributing/CI.md#project--workspace-ci).
Each command section lists its options and details.

## Internal Modules

See the [architecture guide](ARCHITECTURE.md#module-map) for the module map and
the [Python API](PYTHON_API.md) for `CompareResult`, structured failures, and
service clients.
