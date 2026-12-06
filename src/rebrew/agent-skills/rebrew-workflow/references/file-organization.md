# File organization and dependency graph

One-function-per-file is the default. Split when a file mixes CFLAGS, merge
when functions share a translation unit (file statics or file-scope globals).
Preview source mutations with `--dry-run`. The `source organize` subcommands
`review`, `check`, and `guards` are read-only, as is `build layout-map`. These
commands take no `--dry-run`.
`source graph` normally writes to stdout. `--output` writes a file.

## Review every target before moving source

`rebrew source organize review a.c b.c --destination merged.c --json` reads all
configured targets. Review provider participation, original compiler/header
contexts, storage/namespace collisions, static header instances and native order
cycles. A header guard can collapse separate per-TU statics after a merge. Preserve
source comments, ADDRESS anchors, file-scope state and preprocessor boundaries;
do not choose one target's order when another contradicts it. `--shared` models
body-sharing candidates; it does not establish common storage ownership.

Preserve each pre-change raw link, make the reviewed source change, and rebuild
every affected target. `rebrew source organize check old.dll build/raw.dll --json`
compares independent complete PE images, full code/data bytes and placement.
Unsupported formats, incomplete tables/spans and changed inputs fail explicitly.
Object matches and a common order do not prove raw-link agreement. This check earns
no source STATUS and does not establish reference equality: verify functions and
data as well. The review is read-only and never automatically reorders definitions.

## Add optional anchors to existing bindings

`rebrew source anchors src/unit.c --dry-run --json` previews ADDRESS comments
for every canonical function binding on the selected files, across modules.
Apply the reviewed plan with `--expected-digest DIGEST` without `--dry-run`.
It preserves source encoding, line endings and reviewed assembly provenance;
ambiguous definitions, conflicting anchors and retired claims are refused.
It does not add data anchors, create identities or earn byte verdicts.

## Inspect conditional contexts

`rebrew source organize guards a.c b.c --json` reports exact original source,
byte ranges and nested preprocessor directives for function definitions,
alongside conflicting parseable prototypes and the all-target review digest.
Pass `--expected-digest DIGEST` to reject changed review inputs. It preserves
input bytes and performs no source rewrite. Parse errors, declaration conflicts,
and unresolved organization review inputs remain explicit; it does not
establish guard evaluation, compatible headers or a safe merged TU.

## Split / merge / rename

Use `--dry-run --json` to preview split or merge without `--force`. See
[apply confirmation](../SKILL.md#apply-confirmation) before applying.

```bash
rebrew source split src/<target>/multi.c [--dry-run] [--va 0x...]
rebrew source merge a.c b.c --output merged.c
rebrew match partitions --dry-run
rebrew build link-order --check
rebrew build layout-map
rebrew source rename old_func new_func [--dry-run]
rebrew source rename SERVER.0x10003da0 new_func [--all-modules] [--dry-run]
rebrew source rename g_old g_new --data [--dry-run]
rebrew source rename OldType NewType --type [--dry-run]
rebrew source rename Struct.old_member new_member --field [--dry-run]
rebrew recommend --json                   # all lanes: TU layout + hygiene + next action
```

- `rebrew source split --va <va>` moves one function out of a multi-function file.
  Definitions are resolved from canonical function rows and C syntax. File-scope storage stays
  in the original file. A static dependency is refused.
- `rebrew source merge` moves C definitions to the output and retargets all
  rows naming an input. `--shared` keeps one copy of matching bodies and
  refuses bodies that differ. Reconstruction source stays scoped to its
  metadata identity.

  - **Target selection.** Merge checks actual source selection across targets
    and refuses to expose a definition or file-scope object to an additional
    target. Identical shared bodies retain the union of their original provider
    contexts. Rowless helpers retain their original input scope. Review
    static-instance ownership, header and ABI compatibility, and linked placement
    separately.
  - **Native order.** Merge refuses output whose definition order contradicts
    any bound module's native VA order. Use `--guarded-interleave --delete
    --dry-run --json` to preview interleaving complete UTF-8 translation units
    containing only externally bound scalar functions with attached comments
    and simple outer `#ifdef` or `#ifndef` guards. It supports named `int` and
    `float` parameters and one identical no-argument scalar prototype across all
    inputs. It refuses unresolved or symlinked includes, incompatible contexts,
    other preambles, local declarations, storage, unknown identifiers, and
    unsupported guards. Apply the reviewed preview with `--expected-digest`.
    Review target participation and compare complete raw links.
  - **Rollback.** Coordinated merge stages source files and restores metadata
    and source after ordinary exceptions. It detects edits during staging and
    publishes outputs without overwriting newly created files. After a crash,
    check the staged files before retrying. Outside editors can still write to
    staged paths. If an editor recreates one, merge retains both the editor's
    file and the staged original for manual recovery.

- `rebrew source import-related --shared` records the destination identity on
  the shared definition (`--promote` moves the file first). Optional address
  anchors follow their declarations; metadata carries every other field.
- `rebrew source rehome 0xVA=src/<target>/file.c --dry-run` points that function
  row at the file that now defines it, after a hand move, without moving its
  text. `0xVA=PATH:NAME` binds the row to definition NAME. `--from OLD --to NEW`
  retargets every function and data row naming OLD, and NEW must define each
  moved function. `--json` needs no `--force`.
- `rebrew source rename` rewrites whole identifiers only: never inside string
  literals, and inside comments only with `--comments`. Read the `--dry-run` list
  (`file:line:column role` plus row changes) before writing.
  Reviewed assembly provenance follows definitions and file moves. Only records
  current before the mechanical rename receive refreshed hashes; stale evidence
  stays stale. Reverify byte matches after renaming.
- `rebrew source rename PLACEHOLDER MODULE.0xVA --dry-run` previews binding
  unbound calls to an existing external definition or header-owned `LIBRARY`
  identity, including compiled library sources bound outside `reversed_dir`.
  Apply the reviewed binding without `--dry-run`; the destination
  identity/verdict stays unchanged. Verify library providers separately against
  the configured archive and raw link; binding requires no replacement C body.
- Use `rebrew source rename MODULE.0xVA NEW --shared-definition --dry-run --json`
  to preview the rename of a shared definition and its bound rows. Use
  `--all-modules` when independent definitions with the old name should also
  change. `MODULE.0xVA` identifies the starting row.
- `--data` renames a global's rows, definition, `extern` declarations and
  uses (`rebrew data set --name` changes only the row). `--type` renames a tag
  or typedef and the `type` strings of data rows and function `locals`.
  `--field STRUCT.MEMBER` resolves each access to its struct and refuses,
  with `file:line`, accesses it cannot resolve while another struct has a
  member of that name.
- After a rename run `rebrew test --all`; after `--data` or `--type` also run
  `rebrew verify --data`, since a changed name or type clears the row's verdict.

For many renames, write one `rebrew source rename` argument list per line to a
file and run `rebrew source rename-batch FILE --json`. One process reads the
sources once, a refused line is reported and the rest still run, and each line
sees the lines before it.

## Review reference ownership

For independent definitions in the same target, review every reference in a file
and preview `source rename MODULE.0xVA NEW --shared-definition --reference-owner
FILE=OWNER_MODULE.0xVA --dry-run --json`. Repeat the owner option for each ambiguous
file, then apply with its `--expected-digest`. Ownership is a reviewed claim, not
native call proof. A file with mixed owners or ambiguous linker references needs
a finer repair; reverify every affected target after the rename.

For a reviewed file whose references have unresolved ownership,
`--preserve-reference FILE` leaves its text unchanged without asserting an
owner. Preview with `--dry-run --json` and apply with `--expected-digest`; the
file and decision are included in the digest. Check its linked provider after
the rename: unchanged text can still bind to a different definition.

`--pending-owner FILE=MODULE.0xVA` pairs a selected reference owner with a
reviewed, retired and unbound native identity in another caller target. The
preview pins inventories and marks the claim prospective; rebind and verify the
identity before linking. It does not establish native call or provider proof.

## Dependency graph

```bash
rebrew source graph --format summary           # stats, leaf functions, top blockers
rebrew source graph --focus <Func> --depth 2   # neighbourhood of a specific function
rebrew source graph                            # full mermaid call graph
rebrew source graph --cu-map --json            # infer compilation unit boundaries
```

`--cu-map` clusters functions into inferred translation units from gap
analysis plus call-graph signals; high-confidence clusters are the merge
candidates. The `rebrew-intake` skill includes this as a manual triage step
after `rebrew intake`.

## Retire bindings and repair native extents

For a proved-wrong native identity, preview `rebrew source binding retire VA
--reason TEXT --dry-run --json`. An optional `--counterpart VA` records an existing
same-target counterpart without changing its verdict. Rebind with `rebrew source
binding rebind VA SOURCE --name NAME --reason TEXT --dry-run --json`. Repeat a
reviewed request with `--expected-digest HASH`. History and native sizes survive;
references are reported, not rewritten, and the replacement earns a fresh verdict.
Former-only TUs stay inactive. Historical address comments do not reactivate them.

For selected stale discovery extents, preview `rebrew binary repair-extents
0xVA=SIZE --reason TEXT --dry-run --json`, then guard apply with the preview digest.
Use complete native boundary evidence; the command does not promote a match or
replace unrelated inventory rows.
