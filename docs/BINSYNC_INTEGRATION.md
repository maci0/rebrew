# BinSync Integration

Rebrew exchanges names, C signatures, notes, comments, locals, globals, and
types with BinSync-compatible decompilers. Ghidra field exchange goes through a
BinSync state directory; function creation and bookmarks through ReVa MCP or
the Ghidra CLI backend; data-label pulls through ReVa MCP.

Install the `binsync` extra in Rebrew's runtime environment; as a tool:

```bash
uv tool install --reinstall 'rebrew[binsync] @ git+https://github.com/maci0/rebrew.git@v6.144.0'
```

`make setup` contributor environments include it. Build prerequisites:
[installation notes](../README.md#optional-features).

| Task | Route |
| --- | --- |
| Preview and exchange fields with a local BinSync state directory | [`rebrew sync`](CLI.md#rebrew-sync) |
| Exchange a Git-backed state directory with collaborators | [`rebrew binsync push`](CLI.md#rebrew-binsync-push) and [`pull`](CLI.md#rebrew-binsync-pull) |
| Read, write, or compare raw state files | [`rebrew binsync`](CLI.md#rebrew-binsync) export, import, and diff |

## Init: `rebrew binsync init <state-dir>`

Creates the git envelope upstream BinSync's `Client` requires: a repo whose
`binsync/__root__` branch root commit carries `.gitignore` (`.git/*`) and
`binary_hash` (the target binary's MD5), plus a `binsync/<user>` branch from
that root. Without it, `is_binsync_repo` in `rebrew.binsync.repo` is false and
rebrew treats the directory as a plain (unversioned) state tree.

```bash
rebrew binsync init ./binsync_state
rebrew binsync init ./binsync_state --user alice
rebrew binsync init ./binsync_state --dry-run
```

### The rebrew user

rebrew writes as one BinSync user, named both in `metadata.toml` `user` and
the branch `binsync/<user>` (BinSync's `Client` reads the user from
`metadata.toml` and checks out `binsync/<that user>`). The first nonempty name
wins: `--user`, `targets.<name>.binsync_user`, the user `rebrew binsync init`
recorded in the state repo (`git config --local rebrew.user`), else `rebrew`.
`git config user.name` (a display name, usually with spaces) is never used. A
name BinSync cannot branch on (containing `/` or `__root__`, or failing
`git check-ref-format --branch binsync/<user>`, for example with a space) exits `2`
before anything is written.

The root commit adds only `.gitignore` and `binary_hash` (never `-A`), so
existing files stay untracked. Rerunning on a directory with a
`binsync/__root__` branch keeps the root and checks out `binsync/<user>`,
creating it from the root if missing (a second user joining, or recovery after
a crash past the root commit). A root `binary_hash` differing from the target
binary is an error.

---

## Umbrella: `rebrew binsync <push|pull|summary|init|diff|overlay>`

`rebrew binsync` wraps the same export/import owners with Git automation:

```bash
rebrew binsync init ./binsync_state          # build the Git envelope
rebrew binsync push ./binsync_state          # export + git commit
rebrew binsync push ./binsync_state --git-push --remote origin
rebrew binsync pull ./binsync_state          # fetch + import every other user's branch
rebrew binsync pull ./binsync_state --no-git --accept-binsync
rebrew binsync summary ./binsync_state       # preview both directions (seeds peer baselines)
rebrew binsync diff ./binsync_state          # inspect divergence
rebrew binsync overlay ./binsync_state       # apply related-target evidence
```

- **`push`** checks out rebrew's branch `binsync/<user>` (creating it from the
  root), runs `rebrew binsync export` into it, and commits (`--no-git` skips the
  commit). It never writes another user's branch: a working tree left on one
  (BinSync's `Client` checks out each user's branch to read it) is switched
  back, or refused if it has uncommitted changes there. `--git-push` pushes
  `binsync/__root__` and rebrew's branch to `--remote` (default `origin`).
- **`pull`** in a BinSync repo imports every other user's branch: it fetches
  `binsync/*` from `--remote` if that remote exists (`--no-git` skips the
  fetch), checks each `binsync/<peer>` out detached into `.rebrew/sync/peers/`
  (the fetched tracking ref beats a local branch), and imports it against that
  peer's own baseline, in name order, leaving the state repo's branches and
  working tree unchanged. JSON lists them in `peers`. A plain state directory
  (no `binsync/__root__`) is fast-forwarded with `git pull --ff-only` and
  imported from its working tree. Unresolved conflicts exit `1`, like raw import.
- **`summary`** runs export and import as dry runs: the push side reports the
  artifact totals export would emit (unchanged functions included), the pull
  side counts incoming changes and conflicts. Use `binsync diff` for
  divergence. In a BinSync repo the preview uses temporary peer worktrees and
  may seed missing fields in `.rebrew/sync/` from the local baseline; Git refs,
  state files, and project metadata stay untouched.

`init`, `push`, and `pull` accept `--user NAME` using the precedence above.

Every BinSync git child inherits the operator's environment, so a deploy key
(`GIT_SSH_COMMAND="ssh -i key"` or `GIT_SSH`), an askpass helper
(`GIT_ASKPASS`, `SSH_ASKPASS`), or `GIT_PROXY_COMMAND` reaches
`push --git-push` and `pull`. What a received state directory could set is
pinned on the command line (`core.sshCommand=ssh`, hooks, fsmonitor) or
refused (other config keys, `info/attributes`); `GIT_SSH` is passed as the
equivalent `GIT_SSH_COMMAND`, since the `core.sshCommand` pin outranks it.
`pull` also accepts `--create-missing`, `--accept-binsync`, and `--accept-local`
as raw import does.

State files stay writable (mode 0644): BinSync's `State.dump` rewrites every
artifact in the working tree, so a read-only file fails its commit with
`PermissionError`; export restores 0644 on existing read-only files. rebrew's
own stores (`rebrew-functions.toml`, `rebrew-data.toml`) and the baseline
sidecar keep their 0444 lock.

Every `binsync` and `sync` command exchanging native state needs declib (the
`binsync` extra; `binsync init` only creates the Git envelope and does not).
Without it they exit `2` with the install command before touching anything,
and `rebrew doctor` fails its BinSync check when a state directory is
configured.

Raw `rebrew binsync export`/`import` exchange local state without push/pull's
default Git steps. All operations live under `rebrew binsync` and keep their
distinct option sets.

---

## Field ownership, reconciliation, and provenance

`SYNC_FIELD_RULES` in `rebrew.metadata.functions` is the field schema shared
by push, pull, and diff. Function size is push-only; global name/type/size and
native function/type fields sync both ways. STATUS, CFLAGS, toolchain choices,
blockers, origins, and verification evidence stay local.

Push and pull compare each field with its last shared value:

| Change since baseline | Pull | Push |
|---|---|---|
| Local only | Preserve local edit | Export local edit |
| Remote only | Apply remote edit | Preserve incoming edit |
| Both, same value | Keep shared value | Keep shared value |
| Both, different values | Report conflict | Preserve conflict |
| Remote field/artifact removed | Report deletion requiring resolution | Do not recreate it automatically |

Without a baseline, import applies the conservative meaningful-name and
prototype conflict rules. On pull or raw import, `--accept-binsync` takes
remote conflict values; `--accept-local` keeps local ones, recording alternate
function names as GHIDRA. Meaningful names beat generic incoming names (per
`rebrew.workspace.names.is_placeholder_name`).

The binary-scoped baseline is a local `.rebrew/sync/<hash>.toml` sidecar keyed
by resolved state-directory path and module. Each peer branch reconciles
against its own baseline, keyed by its snapshot directory, so a field rebrew
changed after the peer last synced reads as a local edit, not a peer revert.
Fields the peer baseline never recorded are seeded from rebrew's (the value
rebrew published) for identities the peer holds; an identity the peer lacks is
not a removal. Only fields equal after successful writes/applications advance
it; previews and failed writes do not. Atomic replacement protects each
file/store, but a whole sync is not a multi-file transaction. Related-target
overlays use structural matching, not this same-binary baseline.

Imported function/global fields record tool, user, snapshot, and value digests
in canonical `origins` tables; comparison writers keep separate `verification`
evidence. Later local edits can make an origin stale without rewriting its
history. See [evidence ownership](METADATA.md#external-origin-and-measurement-evidence)
and [the baseline contract](METADATA.md#integration-baseline-and-freshness).

`rebrew binsync diff STATE_DIR --json` exposes `health`: pending push/pull,
conflicts, unbased fields, deletions requiring resolution, stale verification,
and stale origins. Binary identity or metadata-schema mismatches block writes;
ordinary local/remote changes since export only inform the merge. Matching
digests mean unchanged inputs/artifacts, not a byte-match verdict.

---

## Export: `rebrew binsync export <outdir>`

Writes a [BinSync](https://github.com/binsync/binsync) state directory from
source bindings and dedicated metadata:

```
<outdir>/
    metadata.toml        -- user + version (declib State.parse requires it)
    functions/
        <hex>.toml       -- one declib Function artifact per function
    structs/
        <name>.toml      -- one declib Struct artifact per struct (name sanitized)
    comments.toml        -- Comment.dumps_many, keyed by hex addr
    global_vars.toml     -- GlobalVariable.dumps_many, keyed by hex addr
    enums.toml           -- Enum.dumps_many, keyed by name
    typedefs.toml        -- Typedef.dumps_many, keyed by name
    binary_hash          -- target binary MD5 (rebrew-added)
    manifest.toml        -- rebrew freshness facts (ignored by declib)
```

Export merges bound source records (`rebrew.catalog.loaders.scan_reversed_dir`,
authoritative names/sizes/prototypes) with the **project file / catalog**
(`src/<target>/function_structure.json` → `rebrew.catalog.registry.build_function_registry`,
canonical sizes) for eligible unbound functions. Catalog-only export skips
IAT thunks, entries inside bound functions, and entries without a positive
`canonical_size`, and omits the `GHIDRA` comment.

### What Gets Exported

| Rebrew field | declib artifact | Location |
|---|---|---|
| `va` + C name of `symbol` | `Function.addr` / `Function.name` (undecorated: `_x@4` exports as `x`; a name that is no C identifier as `func_<va>`) | `functions/<hex>.toml` |
| `size` | `Function.size` | `functions/<hex>.toml` |
| `prototype` (parsed from the bound C definition) | `Function.header.type` | `functions/<hex>.toml` |
| `locals` metadata | `Function.stack_vars` (`StackVariable`) | `functions/<hex>.toml` |
| `note` | `Comment` at `va + 1` (`func_addr=va`) | `comments.toml` |
| `ghidra` | `Comment` at `va + 2` (only when different) | `comments.toml` |
| `comments` metadata | `Comment` per instruction addr | `comments.toml` |
| DATA/GLOBAL entries | `GlobalVariable.addr/name/type/size` | `global_vars.toml` (hex-addr keys) |
| Struct definitions | `Struct` members keyed by byte offset | `structs/<name>.toml` |
| Enum definitions | `Enum.name` + `Enum.members` values | `enums.toml` (`[<name>.members]`) |
| Standalone typedefs | `Typedef.name` + `Typedef.type` | `typedefs.toml` |
| Target binary MD5 | Binary identity binding | `binary_hash` (omitted when the target binary is unavailable) |
| Export manifest | Freshness facts | `manifest.toml` (`exported_at`, `content_hash`, `target`, `binary_hash`, optional `commit`, `metadata_schema`, `input_hash`) |

### Rebrew Metadata Comment Format

Notes, the Ghidra-synced name, and per-instruction comments travel as declib
`Comment` artifacts in `comments.toml`, keyed by address and tagged with the
owning `func_addr`:

```toml
# comments.toml
[0x10008881]
addr = 0x10008881
func_addr = 0x10008880
comment = "[rebrew:note] Matches original exactly"
decompiled = false
```

The prefix separates provenance from instruction comments.

### Function TOML Layout

```toml
# functions/10008880.toml
addr = 0x10008880
size = 0x1f
name = "BitReverse"

[header]
name = "BitReverse"
addr = 0x10008880
type = "int __cdecl BitReverse(int x)"

[header.args]

[stack_vars.-0x4]
offset = -4
name = "ret"
type = "int"
size = 0x4
addr = 0x10008880
```

### Global Variables

DATA and GLOBAL annotations become declib `GlobalVariable` artifacts with
their real C types (from `extern` declarations + data metadata; `char`
fallback). declib's `GlobalVariable` has no section; import and overlay derive
it from the binary by address:

```toml
[0x10008000]
addr = 0x10008000
name = "g_szNotepad"
type = "char[64]"
size = 0x40
```

### Structs

Struct definitions are collected from `*.h` headers and source files via
tree-sitter, with field-level detail. The scan covers the target's
`reversed_dir` and, when configured, the project-shared tree
(`[project].shared_dir`, default `src/shared`), so a type declared once
exports for every target:

```toml
# structs/Point.toml
name = "Point"
size = 0x28

[members.0x0]
name = "x"
offset = 0x0
type = "int"
size = 0x4

[members.0x4]
name = "y"
offset = 0x4
type = "int"
size = 0x4

[members.0x8]
name = "name"
offset = 0x8
type = "char[32]"
size = 0x20
```

Member offsets come from the shared layout model (`rebrew.c_syntax.types`,
32-bit MSVC alignment) under the full file's `#pragma pack` push/pop context.
Named embedded structs defined in that file keep their size and alignment;
complete layouts keep their total size, including natural tail padding. Size
and members form one reconciled definition, so push preserves an incoming or
conflicting layout whole. Upgraded member-only baselines keep their previously
shared member extent.

Incomplete layouts are omitted from outgoing state; a known prefix does not
fix the full size. Anonymous or unknown aggregates, bitfields, function
pointers, and multiple field declarators can stop the model early; the warning
names the last known member. A managed compiler-checked total size alone
neither establishes bit offsets nor makes those members representable in
BinSync's byte-offset member map.

Also omitted: differing definitions or layouts under one name (including
identical text under different packing) and types with an omitted embedded
value type. File-local typedefs expand only in their own file; an unrelated
source's alias cannot supply a member's width. Block-local, repeated, and
target-conditional definitions are not hoisted into a global type; a
conventional outer header guard is accepted. These refusals preserve existing
remote artifacts and their shared baseline. A function's `struct` metadata
alone creates no zero-size placeholder.

The 32-bit MSVC layout model omits target preprocessing and does not follow includes to
recover aliases or inherited packing.

Export also warns (JSON `warnings`) when one VA has two selected source
identities or a row's name is not a C identifier.

### Enums and typedefs

The same scan collects name-keyed enums and standalone typedefs, omitting
conflicting, private, or conditional names and any enum with an unparseable
explicit value; existing remote types stay preserved. Like upstream BinSync,
export writes one file per nonempty collection:

```toml
# enums.toml
[E]
name = "E"

[E.members]
A = 0x0
B = 0x5
C = 0x6
```

```toml
# typedefs.toml
[uint32_t]
name = "uint32_t"
type = "unsigned int"
```

Bare enum members auto-increment from the previous value (starting at 0).
declib carries no enum/typedef body text, so import synthesizes the
declaration from name + members/type. `rebrew binsync import` writes unknown
enum/typedef definitions into local `binsync_types.h`; remote-only changes to
an existing, unambiguous definition update it through the C AST; concurrent
edits conflict. Related-target overlays add unknown definitions and preserve
known ones.

### Export Examples

```bash
# Export to a directory
rebrew binsync export ./binsync_state

# Export one module only
rebrew binsync export ./binsync_state --module SERVER

# Export + git commit the state
rebrew binsync export ./binsync_state --git

# Export for a specific target (multi-target project)
rebrew binsync export ./binsync_state --target server

# Preview without writing (dry-run)
rebrew binsync export ./binsync_state --dry-run

# Machine-readable summary
rebrew binsync export ./binsync_state --json
```

---

## Import: `rebrew binsync import <state-dir>`

Reads a BinSync state directory (rebrew's or another tool's) and applies
changes to rebrew metadata/source:

- **Names**: declib `Function.name` → rebrew symbols
  (via `rebrew source rename` cross-reference rewriting). Generic→meaningful
  applies directly without a baseline; established fields follow the three-way
  rules above.
- **Prototypes**: declib `Function.header.type` → the C function signature,
  via the AST. The body, local name, and text between parameter list and body
  (the line break before `{`) are kept; name changes use the rename path. No
  `// PROTOTYPE:` comment is written. Whitespace-only differences are ignored;
  concurrent signature edits conflict. Source changes only when types differ:
  a prototype spelling the same types differently (a typedef such as `LPVOID`
  for `void *`, other parameter names, explicit `__cdecl`, `()` for `(void)`)
  or using Ghidra size placeholders (`undefined4`) is not applied, and the
  baseline settles on it so it stops reading as incoming.
- **Globals**: declib `GlobalVariable` records → `rebrew-data.toml`
  `name`/`type`/`size` (section from the binary), compared through the
  baseline's normalized projection, so only rows with changed fields are
  written. Renames go through the `rebrew source rename --data` engine:
  definition, declarations, references, and the row's `link_symbol` move
  together. A refused rename or a non-positive-integer size skips the whole
  global.
- **Notes / comments**: declib `Comment` artifacts in `comments.toml` with
  `[rebrew:note]`/`[rebrew:ghidra]` prefixes become rebrew `note`/`ghidra`
  metadata; instruction comments: [per-address comments](#per-address-comments).
- **Locals**: declib `Function.stack_vars` → the function's `locals` metadata
  (`[<module>.<va>.locals]`, offset-keyed `{name, type, size}`).
- **Structs / enums / typedefs**: declib `Struct`, `Enum`, and `Typedef`
  records unknown locally land in `binsync_types.h`. A remote-only member
  rename (same offset and type, new name) goes through the
  `rebrew source rename --field` engine, so every access follows; other remote-only changes update one
  unambiguous existing definition; concurrent edits conflict. A definition not
  parsing as exactly one declaration of its struct, enum, or typedef imports
  as a comment, not active code.

Notes and comments compare with whitespace folded and declib's hyphen line
breaks joined: declib re-wraps comment text at 100 columns, and a re-wrapped
local note is not an edit. A pull applies each field once; a repeat pull with
nothing new writes no file. Refused edits (an engine-rejected rename, a
non-unique type definition) are listed in `skipped_details` with their reason,
not only logged.

### Per-address comments

Per-instruction comments live only in the owning function's `comments`
metadata, keyed by address. Import/pull update them through locked writers;
export/push translate them to BinSync `Comment` artifacts. Overlay shifts
accepted comment addresses by the matched function-pair delta and stores the
destination fields. No ANALYSIS comments are emitted or read in C, and no
source representation outranks metadata.

An address outside any known function range stays associated through an
explicit valid `func_addr`; a missing source-line mapping creates no source
binding or second storage owner.

Conflict resolution mirrors `rebrew sync pull`:

```
CONFLICT 0x10001000: local=_OldName vs binsync=_NewName
```

- `--accept-binsync`: accept remote field values on conflicts.
- `--accept-local`: keep local field values; record an alternate function name as GHIDRA.

`--module FILTER` restricts to one module; `--dry-run` previews; `--json`
gives machine-readable output.

### Examples

A meaningful incoming name for a catalog-known VA without a local binding
becomes a `new_function` row in import's `proposed` list; `--create-missing`
materializes a `STUB`.

```bash
# Preview what would be imported
rebrew binsync import ./binsync_state --dry-run

# Accept remote values on conflicts
rebrew binsync import ./binsync_state --accept-binsync

# Accept only one module
rebrew binsync import ./binsync_state --module SERVER --accept-binsync

# Machine-readable summary
rebrew binsync import ./binsync_state --dry-run --json | jq .
```

---

## Overlay: `rebrew binsync overlay <state-dir>`

Transfers BinSync names, prototypes, notes, stack variables, comments, and
types (globals opt-in) from a **related target**. Two binaries in one project
(a DLL+EXE pair sharing a static lib, or two versions) hold the same code at
different VAs; overlay pairs them by structural signature (no compilation) and
applies the fields the source target knows.

The source target is `--from`, else the `target` key in the state
`manifest.toml`; the destination is `--target` (default: project default).

- **Names**: applied when the local name is generic or empty; a meaningful
  local name that differs is a conflict.
- **Prototypes**: applied when the local prototype is empty; a differing
  non-empty local prototype is a conflict (whitespace-normalized compare).
- **Notes**: a differing non-empty remote note goes to `note` metadata.
- **Stack variables** (`stack_vars`): normalized local-variable records keep
  their stack-frame offsets.
- **Comments** (`comments`): comments within the source function's recorded
  extent shift by the matched functions' VA difference.
- **Structs, enums, typedefs** (`types`): unknown definitions from the state
  import into the destination's `binsync_types.h` as in `rebrew binsync import`;
  known names are never overwritten.
- **Globals** (opt-in via `--fields global`): matched by exact content, not
  address. Source bytes are searched in the destination's same-named section
  and mapped only on exactly one occurrence; duplicates or a missing section
  are skipped, never guessed. The matched destination VA takes the source name
  plus `type`/`size`/`section`.

Default `--fields` is `name,prototype,note,stack_vars,comments,types`
(`global` opt-in). An explicit list selects exactly those categories:
`--fields name,prototype,note` excludes stack variables, comments, globals, and
type definitions. `types` covers structs, enums, and typedefs together;
`global` adds content-matched globals. `--module NAME` restricts the
destination to one module.

A conflicting field stays local unless resolved; unresolved conflicts exit
`1`. Other eligible fields and definitions still apply (not all-or-nothing).
`--dry-run` previews. `--accept-binsync` takes the remote conflict value;
`--accept-local` keeps the local one and records the remote as `GHIDRA`
provenance.

```bash
# Preview what would move from v1's state onto this target
rebrew binsync overlay ../v1/state --dry-run

# Source target from the manifest; accept BinSync names on conflicts
rebrew binsync overlay ../v1/state --accept-binsync

# Only names and prototypes, machine-readable
rebrew binsync overlay ./state --fields name,prototype --json | jq .

# Include content-matched globals
rebrew binsync overlay ./state --fields global
```

---

## Diff: `rebrew binsync diff <state-dir>`

Read-only comparison of local bindings and catalog with a BinSync state
directory; needs function or global artifacts (for types-only or
comments-only state, use `rebrew binsync import --dry-run`). Exits `1` on
divergence, blocked reconciliation, or deletions requiring resolution.

- **Names**: generic-vs-meaningful and meaningful↔meaningful conflicts
- **Prototypes**: BinSync `[header].type` vs local prototype (whitespace-normalized)
- **Globals**: `global_vars.toml` labels missing or renamed locally
- **New in BinSync**: catalog-known functions with meaningful incoming names
  and no local binding, also reported by import as `new_function` rows in `proposed`
- **Types, locals, comments, and deletions**: shared field rules identify incoming, outgoing, and conflicting changes
- **Freshness**: manifest schema/input/artifact digests and canonical origin/verification freshness in JSON `health`

```bash
rebrew binsync diff ./binsync_state            # divergences (exit 1 if any)
rebrew binsync diff ./state --json | jq .      # machine-readable report
rebrew binsync diff ./state --module SERVER    # one module only
```

---

## Common Flags

For `rebrew binsync export`, `import`, `diff`, and `overlay`; read-only
`diff` takes `--target`, `--module`, and `--json`. For `init`, `push`, and
`pull` options, see
[`rebrew binsync init`](CLI.md#rebrew-binsync-init),
[`push`](CLI.md#rebrew-binsync-push), and
[`pull`](CLI.md#rebrew-binsync-pull).

| Flag | Effect |
|---|---|
| `--target NAME` | Operate on a specific target |
| `--module NAME` | Only this module (export filters, import/diff skip) |
| `--dry-run` | Preview without writing |
| `--json` | Machine-readable output |
| `--git` (export only) | Stage + `git commit` the state directory after writing |
| `--clean` (export only) | Delete orphan `functions/<hex>.toml` no longer in the catalog/annotations |
| `--user NAME` | Set the BinSync state user (export, init, push, pull) |
| `--from`, `--fields` (overlay only) | Select the source target and field categories |
| `--min-score`, `--min-gap` (overlay only) | Require a minimum structural score and lead over the runner-up (defaults 95.0 and 5.0) |
| `--create-missing` | Create STUB files for catalog-known BinSync functions with no local annotation (import, pull) |
| `--accept-binsync`, `--accept-local` | Resolve field conflicts using BinSync or local values (import, pull, overlay) |

---

## Sync feature matrix and known issues

`rebrew sync push` exports fields to the local BinSync state directory,
`pull` imports them, `summary` previews outgoing changes, and `watch` exports
as sources change. Structural operations use the Ghidra bridge; `pull-data`
uses ReVa MCP, `create-functions` and `bookmarks` the configured
`ghidra_backend`. See the [sync command reference](CLI.md#rebrew-sync) and
[Ghidra sync design](prd/07-ghidra-sync.md).

```mermaid
graph TD
    Sync[rebrew sync] --> Push[rebrew sync push --state-dir D]
    Push --> Relay[external BinSync plugin relays into Ghidra]
    Sync --> Pull[rebrew sync pull --state-dir D]
    Pull --> Names[names + prototypes + structs + globals + notes]
    Pull --> Create[--create-missing --create-functions creates local stubs and Ghidra functions]
    Sync --> Struct[create-functions · bookmarks · pull-data]
    Struct --> MCP[ReVa MCP, or ghidra-cli for create-functions and bookmarks]
    Names --> Conflict{conflict?}
    Conflict -->|yes| Decide[--accept-binsync / --accept-local]
    Decide --> Update[update metadata]
    Conflict -->|no| Update
    Update --> Summary[summary / pull --dry-run preview]
```

| Feature | Direction | Command |
|---------|-----------|---------|
| Export fields to a BinSync state dir | Local → file | `rebrew sync push --state-dir D` |
| Import a BinSync state dir into rebrew | File → Local | `rebrew sync pull --state-dir D` |
| Import structs / notes / global types+sizes | File → Local | `rebrew sync pull` (structs → `binsync_types.h`, notes → metadata, global type/size → `rebrew-data.toml`) |
| Create missing functions in Ghidra | Local → Ghidra | `rebrew sync create-functions` for discovered functions, or `rebrew sync pull --create-missing --create-functions` for newly created local stubs. Both use the configured `ghidra_backend`. |
| Status bookmarks | Local → Ghidra | `rebrew sync bookmarks` (category `rebrew`, status in the comment) |
| Custom MCP endpoint URL | n/a | `--endpoint URL` |
| Summary / dry-run preview | n/a | `rebrew sync summary`, `rebrew sync pull --dry-run` |
| Prototype conflict gating | File → Local | remote-only edits apply; concurrent edits conflict; `--accept-binsync` resolves |
| Whitespace-normalized prototype compare | n/a | formatting-only differences are not divergence |
| Freshness manifest | File | `manifest.toml` schema/input/artifact digests; JSON `health` reports freshness |
| Field conflict detection | Both | Warns on conflict, `--accept-binsync`/`--accept-local` |
| Pull data labels from Ghidra | Ghidra → Local | `rebrew sync pull-data` (generates `rebrew_globals.h`) |
| Validate `programPath` against Ghidra project | n/a | queries `get-current-program` via ReVa MCP and warns on mismatch |
| Watch mode (live input-change sync) | Local → state dir | `rebrew sync watch` |
| XREF context in skeleton generation | Ghidra → Local | `rebrew skeleton --xrefs` |
| Ghidra decompilation backend for skeleton | Ghidra → Local | `rebrew skeleton --decomp --decompiler ghidra` |
| Metadata-aware linting | Local | `rebrew lint` reads `rebrew-functions.toml` before validation |

### Known issues

- **Per-instruction comments**: native addresses are metadata keys, not C line
  mappings; out-of-range comments need a known owning `func_addr`
  ([per-address comments](#per-address-comments)).
- **Library rows without a C definition** (a `library_*.h` identification, a
  row bound to a reference source outside the source roots) export no
  prototype.
- **Catalog-only functions**: `rebrew binsync diff` health lists their `name`
  and `size` as pending push (its local view holds annotations only). A
  meaningful incoming name can appear in `new_in_binsync`; import proposes it
  as a `new_function` row in `proposed` until `--create-missing` creates a `STUB`.
- **Struct layouts** with unknown members, conflicting definitions, or
  unresolved scope are omitted from outgoing state ([Structs](#structs));
  existing remote layouts and shared history are preserved. Packing inherited
  from includes, conditional preprocessing, and custom compiler packing flags
  need preprocessed input; the source scan does not evaluate them. A peer size
  change without a layout change is kept and reported as skipped on pull; fix
  the source's packing or padding locally before syncing again.
- **Locals** round-trip through `locals` metadata, never C local-variable
  declarations.

### Round trip test with BinSync

`tests/test_binsync_roundtrip.py` checks the full loop against BinSync's own
`Client`: push; BinSync loads the state; a second user commits a function
rename, global rename, struct member rename, prototype, and comment; the first
pull applies each once; a second pull writes nothing; the next push leaves
that user's branch untouched. BinSync is not a rebrew dependency: the BinSync
side runs `tests/binsync_peer.py` under `REBREW_BINSYNC_PYTHON` (any Python
with `binsync` installed), and the test skips without it:

```bash
REBREW_BINSYNC_PYTHON=/path/to/binsync-venv/bin/python make test-one T=tests/test_binsync_roundtrip.py
```

---

## Related

- [`rebrew coverage catalog`](CLI.md#rebrew-coverage-catalog): function registry and coverage grid
- [BinSync GitHub](https://github.com/binsync/binsync)
- [declib](https://github.com/binsync/declib)
