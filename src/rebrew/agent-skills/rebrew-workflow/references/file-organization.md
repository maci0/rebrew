# File organization and dependency graph

Default: one function per file. Split when a file mixes CFLAGS; merge
when functions share a translation unit (file statics or file-scope globals).
Preview source mutations with `--dry-run`. `source organize review`, `check`,
`guards`, and `build layout-map` are read-only and take no `--dry-run`.
`source graph` writes to stdout unless `--output` names a file.

## Review every target before moving source

`rebrew source organize review a.c b.c --destination merged.c --json` reads all
configured targets. Review provider participation, original compiler/header
contexts, storage/namespace collisions, static header instances and native order
cycles; a header guard can collapse separate per-TU statics after a merge. Preserve
source comments, ADDRESS anchors, file-scope state and preprocessor boundaries;
never pick one target's order over a contradicting one. `--shared` models
body-sharing candidates, not common storage ownership.

Preserve each pre-change raw link, make the reviewed source change, and rebuild
every affected target. `rebrew source organize check old.dll build/raw.dll --json`
compares independent complete PE images: full code/data bytes and placement.
Unsupported formats, incomplete tables/spans and changed inputs fail explicitly.
Object matches and a common order do not prove raw-link agreement. The check earns
no source STATUS and does not prove reference equality: verify functions and
data too. It is read-only and never reorders definitions.

## Add optional anchors to existing bindings

`rebrew source anchors src/unit.c --dry-run --json` previews ADDRESS comments
for every canonical function binding in the selected files, across modules.
Apply the reviewed plan with `--expected-digest DIGEST` (no `--dry-run`).
It preserves source encoding, line endings and reviewed assembly provenance,
and refuses ambiguous definitions, conflicting anchors and retired claims.
It adds no data anchors, creates no identities, earns no byte verdicts.

## Inspect conditional contexts

`rebrew source organize guards a.c b.c --json` reports exact original source,
byte ranges and nested preprocessor directives for function definitions,
plus conflicting parseable prototypes and the all-target review digest.
`--expected-digest DIGEST` rejects changed review inputs. Input bytes are
untouched; no source rewrite. Parse errors, declaration conflicts,
and unresolved organization review inputs stay explicit; it does not
establish guard evaluation, compatible headers or a safe merged TU.

## Split / merge / rename

Preview split or merge with `--dry-run --json` (no `--force`). Read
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
  Definitions resolve from canonical function rows and C syntax; file-scope storage stays
  in the original file. Static dependencies are refused.
- `rebrew source merge` moves C definitions to the output and retargets all
  rows naming an input. `--shared` keeps one copy of matching bodies and
  refuses differing ones. Reconstruction source stays scoped to its
  metadata identity.

  - **Target selection.** Merge checks actual source selection across targets
    and refuses to expose a definition or file-scope object to another
    target. Identical shared bodies keep the union of their original provider
    contexts; rowless helpers keep their original input scope. Review
    static-instance ownership, header and ABI compatibility, and linked placement
    separately.
  - **Native order.** Merge refuses output whose definition order contradicts
    any bound module's native VA order. `--guarded-interleave --delete
    --dry-run --json` previews interleaving complete UTF-8 translation units
    holding only externally bound scalar functions with attached comments
    and simple outer `#ifdef`/`#ifndef` guards. Supported: named `int` and
    `float` parameters, and one identical no-argument scalar prototype across all
    inputs. Refused: unresolved or symlinked includes, incompatible contexts,
    other preambles, local declarations, storage, unknown identifiers,
    unsupported guards. Apply the reviewed preview with `--expected-digest`;
    review target participation and compare complete raw links.
  - **Rollback.** Coordinated merge stages source files and restores metadata
    and source after ordinary exceptions. It detects edits during staging and
    publishes without overwriting newly created files. After a crash,
    check the staged files before retrying. Outside editors can still write
    staged paths; if one recreates a path, merge keeps both the editor's
    file and the staged original for manual recovery.

- `rebrew source import-related --shared` records the destination identity on
  the shared definition (`--promote` moves the file first). Optional address
  anchors follow their declarations; metadata carries all other fields.
- `rebrew source rehome 0xVA=src/<target>/file.c --dry-run` points that function
  row at the file now defining it after a hand move, without moving
  text. `0xVA=PATH:NAME` binds the row to definition NAME. `--from OLD --to NEW`
  retargets every function and data row naming OLD; NEW must define each
  moved function. `--json` needs no `--force`.
- `rebrew source rename` rewrites whole identifiers only: never inside string
  literals, inside comments only with `--comments`. Read the `--dry-run` list
  (`file:line:column role` plus row changes) before writing.
  Reviewed assembly provenance follows definitions and file moves; only records
  current before the mechanical rename get refreshed hashes (stale evidence
  stays stale). Reverify byte matches after renaming.
- `rebrew source rename PLACEHOLDER MODULE.0xVA --dry-run` previews binding
  unbound calls to an existing external definition or header-owned `LIBRARY`
  identity, including compiled library sources bound outside `reversed_dir`.
  Apply without `--dry-run`; destination
  identity/verdict stay unchanged. Verify library providers separately against
  the configured archive and raw link; binding needs no replacement C body.
- `rebrew source rename MODULE.0xVA NEW --shared-definition --dry-run --json`
  previews renaming a shared definition and its bound rows (`MODULE.0xVA` is the starting row).
  Add `--all-modules` to also rename independent definitions with the old name.
- `--data` renames a global's rows, definition, `extern` declarations and
  uses (`rebrew data set --name` changes only the row). `--type` renames a tag
  or typedef and the `type` strings of data rows and function `locals`.
  `--field STRUCT.MEMBER` resolves each access to its struct and refuses,
  with `file:line`, unresolvable accesses while another struct has a
  member of that name.
- After a rename run `rebrew test --all`; after `--data` or `--type` also
  `rebrew verify --data` (a changed name or type clears the row's verdict).

For many renames, put one `rebrew source rename` argument list per line in a
file and run `rebrew source rename-batch FILE --json`: one process reads
sources once, refused lines are reported while the rest run, and each line
sees earlier lines' effects.

## Review reference ownership

For independent definitions in the same target, review every reference in a file
and preview `source rename MODULE.0xVA NEW --shared-definition --reference-owner
FILE=OWNER_MODULE.0xVA --dry-run --json`, repeating the owner option per ambiguous
file; apply with its `--expected-digest`. Ownership is a reviewed claim, not
native call proof. Files with mixed owners or ambiguous linker references need
a finer repair; reverify every affected target after the rename.

For a reviewed file whose reference ownership is unresolved,
`--preserve-reference FILE` leaves its text unchanged without asserting an
owner. Preview with `--dry-run --json`, apply with `--expected-digest` (the digest
covers file and decision). Check its linked provider after
the rename: unchanged text can still bind to a different definition.

`--pending-owner FILE=MODULE.0xVA` pairs a selected reference owner with a
reviewed, retired, unbound native identity in another caller target. The
preview pins inventories and marks the claim prospective; rebind and verify the
identity before linking. Not native call or provider proof.

## Dependency graph

```bash
rebrew source graph --format summary           # stats, leaf functions, top blockers
rebrew source graph --focus <Func> --depth 2   # neighbourhood of a specific function
rebrew source graph                            # full mermaid call graph
rebrew source graph --cu-map --json            # infer compilation unit boundaries
```

`--cu-map` clusters functions into inferred translation units from gap
analysis plus call-graph signals; high-confidence clusters are merge
candidates. The `rebrew-intake` skill runs this as manual triage
after `rebrew intake`.

## Retire bindings and repair native extents

For a proved-wrong native identity, preview `rebrew source binding retire VA
--reason TEXT --dry-run --json`; optional `--counterpart VA` records an existing
same-target counterpart without changing its verdict. Rebind with `rebrew source
binding rebind VA SOURCE --name NAME --reason TEXT --dry-run --json`. Repeat a
reviewed request with `--expected-digest HASH`. History and native sizes survive;
references are reported, not rewritten; the replacement earns a fresh verdict.
Former-only TUs stay inactive; historical address comments do not reactivate them.

For selected stale discovery extents, preview `rebrew binary repair-extents
0xVA=SIZE --reason TEXT --dry-run --json`, then apply guarded by the preview digest.
Use complete native boundary evidence; the command neither promotes a match nor
replaces unrelated inventory rows.
