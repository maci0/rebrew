# PRD 09: Full BinSync Integration

- **Status**: Partial (umbrella + declib I/O shipped; divergent git merge remains open)
- **Date**: 2026-05 (updated 2026-12)
- **Owner**: rebrew team

> `rebrew sync push` / `pull --state-dir D` share the declib state I/O and conflict rules. `rebrew binsync` adds Git-backed collaboration: BinSync repos fetch and reconcile peer branches individually; plain state repos use `git pull --ff-only`.

**Feature:** Bidirectional BinSync ↔ Rebrew Sync (git-backed state, declib format)
**Value:** Make rebrew a first-class BinSync peer so reverse-engineering knowledge round-trips losslessly between IDA Pro, Binary Ninja, Ghidra, and rebrew's C source; collaborators on different decompilers share names, types, comments, and stack vars without conversion.

## Problem It Solves

Rebrew exchanges native names, sizes, prototypes, globals with C types, struct layouts, enums, typedefs, stack variables, and per-instruction comments through declib (`rebrew[binsync]`, `declib>=4.5.0,<5`). Struct members use byte-offset keys in `structs/<name>.toml`; incomplete or ambiguous layouts are omitted, preserving existing remote artifacts. A `struct` metadata name without a scanned definition gets no placeholder.

`rebrew binsync export` / `import` exchange raw state; `diff` reports divergence read-only (exit 1). `push` / `pull` / `summary` / `init` / `overlay` add collaboration and related-target transfer. [BINSYNC_INTEGRATION.md](../BINSYNC_INTEGRATION.md) covers reconciliation, provenance and per-file atomicity.

## Users

- **Solo reverser** sharing annotations with a teammate in IDA Pro without manual conversion.
- **Team** on one binary where one person works at source level (rebrew) and others in decompiler GUIs: git-backed BinSync state is the canonical merge point.
- **AI agent** running CI-style sync between rebrew's annotations and a published BinSync repo.
- **Switchers** moving an IDA + BinSync project to rebrew without losing names/types/comments.

## Goals

- One `rebrew binsync` command group for Git-backed sync, raw state exchange, initialization, comparison, overlay, and summary.
- Bidirectional sync through Git-backed state, reconciling peer branches on pull and optionally publishing on push.
- Real declib-compatible struct fields, enums, typedefs. (Shipped via declib artifacts.)
- Annotation surface for stack vars / local vars (see "Annotation Surface" below). (Shipped: `LOCALS` metadata ↔ `Function.stack_vars`.)
- Conflict detection on `binsync pull` and `binsync import`: compare fields against a shared baseline, with `--accept-binsync` / `--accept-local` for conflicts, as in `rebrew sync pull`.
- Per-instruction comments, both directions. (Shipped: dedicated `comments` metadata ↔ BinSync Comment artifacts.)
- Declib as an optional dependency (`[project.optional-dependencies].binsync`, `declib>=4.5.0,<5`) so users who skip this feature need not install it. (Shipped.)

## Non-Goals

- **Patch tracking**: BinSync supports binary patches; rebrew has no patch concept, and adding one is a separate feature. Skipped in v1.
- **Custom GUI**: rebrew is CLI-first; no graphical conflict resolver. Conflicts surface as JSON / Rich tables and accept-flags.
- **Real-time collaboration** (live cursor / presence). BinSync's git substrate gives push/pull semantics, which suffice.
- **Replacing `rebrew sync push`**: `rebrew sync push` is BinSync-primary for field sync (same BinSync state directory format, ReVa MCP for structural ops); `rebrew binsync` is the cross-decompiler portability umbrella.

## Functional Requirements

**Status (2026-12, subcommand count rechecked):** `rebrew binsync` ships eight subcommands: `export` / `import` exchange raw state, `push` / `pull` add the Git steps, and `init` / `diff` / `overlay` / `summary` are shared. Accept-flags (`--accept-binsync` / `--accept-local`) ship on `pull` / `import` / `overlay`; `push` has none because it writes local state outward. Declib serialization ships (`rebrew[binsync]`), including structs with fields, enums, typedefs, `LOCALS`, and per-instruction `COMMENTS`.

### F1: `rebrew binsync` umbrella

Shipped subcommands:

```bash
rebrew binsync push <state-dir>      # write local annotations into BinSync state + git commit
rebrew binsync pull <state-dir>      # fetch peer branches + apply BinSync state
rebrew binsync summary <state-dir>   # preview push and pull using local Git refs
rebrew binsync init <state-dir>      # initialise a fresh BinSync state directory
rebrew binsync diff <state-dir>      # per-VA diff: where do rebrew + BinSync disagree?
rebrew binsync overlay ...           # overlay a related target's BinSync data
```

`binsync export` and `binsync import` are the raw-state peers of `push` and `pull`.

All subcommands accept `--target` and `--json`; all but `init` accept `--module FILTER`. Writing subcommands (`push`, `pull`, `init`, `overlay`, `export`, `import`) accept `--dry-run`; `diff` is read-only. `summary` previews field changes without applying them and can initialize missing peer-baseline fields from the existing baseline. `push` / `pull` / `export` / `init` accept `--user FILTER` (the BinSync user rebrew writes as); `pull` / `import` accept `--create-missing`. `summary` accepts `--module` but not `--dry-run` or `--user`; `overlay` accepts neither `--user` nor `--create-missing`.

### F2: `push` writes via declib

All artifact writing goes through declib serializers (struct field, enum, typedef, function header, stack frame); artifact TOML is never hand-serialized. Rebrew's `[rebrew:note]` synthetic comment stays: it is orthogonal and BinSync clients ignore it (the write-only `[rebrew] STATUS=… CFLAGS=…` comment was removed; see `rebrew/binsync/export.py`).

After writing, `push` auto-commits: `git -C <state-dir> add -A && git commit -m "rebrew binsync export: <target> @ <utc>"` (the message shipped `binsync export --git` already writes). `--git-push` also runs `git push`; `--no-git` (a `binsync push` / `pull` flag) skips git entirely. Raw `binsync export` commits only with `--git`.

`binsync export --clean` removes orphan function TOMLs on a complete export. It refuses `--module` and reports `clean_skipped` in JSON when the catalog scan prevents cleanup.

### F3: `pull` reads via declib, applies to rebrew metadata

For each function in the BinSync state:

- **Name** → skip placeholders (`rebrew.workspace.names.is_placeholder_name`). Apply a remote-only name change against the shared baseline; report conflicting edits for review. Accepted renames update the managed identity, C declaration and bound cross-references; ADDRESS anchors keep the same module/VA.
- **Prototype** → update the C function declaration via the prototype-rewrite path in `rebrew.binsync.importer` (the `--pull-signatures` flag it replaced is removed).
- **Stack frame / locals** → write a `[locals]` block in `rebrew-functions.toml`. See F4.
- **Per-instruction comments** → native-address-keyed comment fields in dedicated function metadata. No ANALYSIS state goes into C source.
- **Struct / enum / typedef** → unknown type definitions go into `binsync_types.h` in `reversed_dir` (see F5).
- **Global variable** → `name`/`size`/`type` into `rebrew-data.toml` (canonical data metadata file).

`pull` fetches `binsync/*` from `--remote` (default `origin`) and imports every peer against its own baseline without changing the state working tree; a plain state repo uses `git pull --ff-only`. `--no-git` skips network steps. Dry runs use local refs and can initialize peer-baseline fields without applying imported changes. Git failures abort, naming the state directory and failure reason.

### F4: Annotation surface: locals + stack vars

Shipped: `[locals]` in `rebrew-functions.toml` (offset-keyed `{name, type, size}`), round-tripped via declib `Function.stack_vars`:

```toml
format = 3

["SERVER.0x10008880"]
status = "EXACT"
["SERVER.0x10008880".locals]
"-4" = { name = "ret_val",   type = "int" }
"-8" = { name = "tmp",       type = "char *" }
"8"  = { name = "arg_count", type = "size_t" }
```

Keys are stringified stack offsets from BinSync's `Function.stack_vars` (`"-4"`, `"8"`), not register-relative names.

Informational in v1: rebrew neither lints local-var names against the C source nor uses them for matching. Optional future: validate against tree-sitter-extracted locals.

### F5: Annotation surface: enums + typedefs

Shipped: tree-sitter extraction of `enum` / standalone `typedef` from headers and sources; `binsync push`/`export` emit `enums.toml` / `typedefs.toml` via declib; pull/import write unknown definitions into `binsync_types.h`. Remote-only changes to one unambiguous existing definition apply; concurrent changes conflict. Related-target overlays preserve known names.

### F6: Conflict resolution

Pull surfaces conflicts in the same shape as `rebrew sync pull`:

```
  CONFLICT 0x10008880: local='BitReverse' vs binsync='ReverseBits'
```

Resolution flags:

- `--accept-binsync` takes the BinSync value for conflicting fields, updating local files or metadata as applicable.
- `--accept-local` keeps conflicting local fields and can retain an alternate function name as GHIDRA metadata. Independent changes still apply.
- Interactive per-conflict prompts are deferred to v2.

### F7: Offline fallback

`binsync pull --no-git` reads the state directory as-is without pulling: for CI where the state-dir is a checked-out artifact, or users with credential issues.

### F8: `declib` dependency

Shipped in `pyproject.toml`:

```toml
[project.optional-dependencies]
binsync = ["declib>=4.5.0,<5"]
```

Every BinSync state command goes through `rebrew.binsync.serial`; missing declib raises an explicit "install rebrew[binsync]" error.

## CLI Surface

See the current command reference for [`rebrew binsync`](../CLI.md#rebrew-binsync).

Each state directory is a local path. `binsync push --no-git` writes without committing; `binsync export --git` commits a raw export.

## User Stories

### Story 1: Solo reverser switches between rebrew + IDA Pro

The reverser works in rebrew; once a function is `EXACT`, they inspect it in IDA Pro with proper names.

```bash
rebrew binsync push ./binsync_state              # export + commit
# (in IDA Pro: load binsync_state directory via the BinSync plugin)
# (analyst adds local variable name "loop_counter" in IDA)
rebrew binsync pull ./binsync_state              # pulls "loop_counter" into rebrew-functions.toml [locals] block
```

### Story 2: Team collaboration via shared git repo

Two reversers share a binary, one in rebrew, one in Binary Ninja, and a `binsync-state` git repo both can push to.

```bash
# Reverser A (rebrew), after cloning the team repo:
rebrew binsync pull ./binsync-state               # fetch peer branches + apply
# ... reverses some functions in rebrew ...
rebrew binsync push ./binsync-state --git-push    # commit and push to origin

# Reverser B (Binary Ninja):
# (BinSync plugin pulls + pushes the same git repo)
```

Every `state-dir` above is a local checkout; no BinSync command takes a remote URL as its state-directory argument. `pull` / `diff` / `import` abort with "State directory not found" when the path is not an existing directory, and `push` would create a local directory of that name. Clone the team repo yourself (or share a checked-out artifact); `--git-push` pushes the branches of the given local clone. Merging divergent upstream history is the open item in "Known Limitations / Open Questions" below.

### Story 3: Migrating an IDA project to rebrew

An IDA Pro + BinSync user migrates to rebrew.

```bash
rebrew init --target legacy --binary original/legacy.dll --toolchain msvc-6.0
rebrew binsync init ./binsync_state                   # initialises a state dir if migrating from scratch
# OR if they already have one from IDA:
rebrew binsync pull /path/to/ida_binsync_state        # imports names, types, locals, comments
rebrew status                                          # rebrew now knows what IDA knew
```

### Story 4: CI conflict detector

A nightly CI run cross-checks local rebrew state against the shared BinSync repo.

```bash
rebrew binsync diff ./binsync-state --json > diff.json
# Exit 1 reports divergence, blocked reconciliation, or a required deletion.
# Inspect the JSON health field for reconciliation conflicts.
```

## Success Metrics

- A function reversed in rebrew, pushed to BinSync, pulled into IDA Pro, renamed there, pushed back from IDA Pro, and pulled into rebrew round-trips losslessly. Same for stack vars, structs, enums.
- A 100-function project with all four artifact types (names, prototypes, locals, structs) pushes in <5s on a warm git tree and pulls in <5s after a `git pull` no-op.
- The pull conflict report lists every divergent VA + field with one-line provenance, as parseable JSON.
- Declib-format outputs validate via declib's own loaders: a BinSync/IDA/Ghidra/Binary Ninja state dir rebrew wrote must parse, and rebrew must parse theirs.

## Known Limitations / Open Questions

- **Divergent Git merge.** Pull reconciles BinSync peer branches individually and fast-forwards plain repos. Merging divergent upstream Git history remains open, the gap behind the Partial status in the PRD index. Phases 1-6 below shipped, including `binsync pull`'s divergent-history refusal/refetch path, but no divergent merge is performed.
- **Patch tracking is out of scope.** Revisit if rebrew gains a patch annotation type.
- **declib version pinning.** v1 pins `declib>=4.5.0,<5` (the `binsync` extra); the upper bound excludes an unreviewed major. As declib evolves, `pull` may need migration code for old state dirs. *(This PRD originally named the pin `libbs>=2.0`.)*
- **Per-instruction comments.** Native addresses stay dedicated metadata keys. C line mapping is unavailable; no inline ANALYSIS representation is emitted or parsed. Comments round-trip through `comments.toml`; an out-of-range comment needs a known owning `func_addr` (see [BINSYNC_INTEGRATION.md](../BINSYNC_INTEGRATION.md#known-issues)).
- **Locals annotation discipline.** Without lint validation against tree-sitter-extracted locals, `[locals]` can drift from the C source. Current mitigation: pass imported locals through.
- **Multi-target state directories.** Per-target by default; multi-target uses `--target` and separate state dirs (BinSync expects one binary per state directory).

## Implementation Phasing

| Phase | Scope | Effort | Status |
|-------|-------|--------|--------|
| **P1**: Foundation | Optional `declib` dep; rewrite struct export via declib | ~1 day | Shipped |
| **P2**: Bidirectional core | `binsync push`/`pull`/`summary`/`diff` (+ git commit / ff-only) | ~2 days | Shipped |
| **P3**: Type-system depth | Struct fields, enum + typedef export/import | ~1 day | Shipped |
| **P4**: Locals | `[locals]` ↔ `Function.stack_vars` | ~1.5 days | Shipped |
| **P5**: Conflict + comments | Accept-flags; per-instruction comments round-trip | ~1 day | Shipped |
| **P6**: Polish | `binsync init`, `--module`, JSON, docs | ~1 day | Shipped |

Estimated v1 scope: ~7 days, in independently shippable phases.

## Related

- [`rebrew binsync export` / `binsync import` / `binsync diff`](../BINSYNC_INTEGRATION.md): the bridge shipping today; raw state exchange and Git-aware synchronization keep distinct semantics.
- [Ghidra field sync](07-ghidra-sync.md#field-sync-binsync-state-dir) uses the same BinSync state directory. PRD 07 also covers structural operations through ReVa MCP and the optional bridge.
- [BinSync](https://github.com/binsync/binsync): the upstream plugin.
- [declib](https://github.com/binsync/declib): BinSync's artifact layer (this PRD originally named it `libbs`).
- `ghidra_backend = "cli"` ([CONFIG.md](../CONFIG.md)): the shipped ghidra-cli alternative to the ReVa MCP transport (orthogonal to BinSync).
