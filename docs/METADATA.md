# Metadata & Derived-State Architecture (the "store tiers")

[Choose a backend](#storage-api-and-backend-selection) and [back up metadata](#backup-and-restore).
See [field owners](#who-owns-which-fact) and [on-disk formats](#store-formats).

## Storage API and backend selection

`rebrew.metadata.storage.metadata_store(path)` serves all four managed stores.
Its `MetadataStore` protocol owns persistence, discovery, fingerprints, review
snapshots and transactions. Domain APIs own validation, identities, provenance
and earned verdicts. Write through `rebrew.metadata.functions`,
`rebrew.metadata.data`, `rebrew.metadata.source_provenance`, `rebrew.c_syntax.type_metadata`
or the library API. Handles stay bound to their backend. Domain writers
reselect storage after locking project configuration.

TOML is the default. Enable experimental SQLite per project.

```bash
rebrew metadata migrate sqlite --dry-run --json
rebrew metadata migrate sqlite --expected-digest <input_digest-from-preview>
rebrew metadata migrate toml --dry-run
rebrew metadata migrate toml
```

Migration validates all four store schemas, discovers nested library settings, verifies
copied documents, and only then writes `[metadata] backend = "sqlite"` (or
`"toml"`) in `rebrew-project.toml`. Project configuration stays in TOML.
Changing that setting manually selects storage without importing existing data;
inactive metadata is never used as a fallback. Previews create no storage files.
The report lists inactive destination documents that will be removed because
they are absent from the active source. Source files remain available after a
transfer. Before overwriting an inactive local store, migration saves its
pre-image as `.before-transfer` and rotates older copies when their bytes differ.
After a failed transfer, the source stays selected. Retry to replace the incomplete inactive destination.

SQLite uses the canonical project-root `rebrew-metadata.sqlite3` database,
protected by its `.lock` sidecar and mode 0444 at rest. A read that finds a
killed writer's hot `-journal` rolls it back through the locked write path
before reading. Back up the database as
durable project data; ignore its `.lock` and transient `-journal`. It stores each
logical document using TOML encoding to preserve existing value types. A
transaction can cover all four stores in that database. This experimental
backend adds no relational query API or performance promise. See
[ADR 034](adr/034-metadata-storage-backends.md).

### Isolated worker captures

Fresh independent captures from `rebrew.analyse` import the intake's TOML stores
through the reviewed migration API, passing the preview's expected digest. SQLite
is selected only after the import verifies. Existing worker workspaces keep their
current backend, and standalone projects still default to TOML.

Capture version 3 includes a closed, self-contained `rebrew-metadata.sqlite3`
backup and declares its metadata in the backend-neutral descriptor below. Config
remains TOML, and the inventory and normalized report remain JSON. Stored version 2
captures (descriptor fields `backend`, `path`, `documents`,
`migration_input_digest`) and version 1 TOML captures (no descriptor) stay
readable by every retained operation.

Retained verification accepts the SQLite artifact after schema, integrity,
logical-document and file checks. Journal, WAL and SHM dependencies are refused;
measure-only verification must leave the captured database unchanged. Metadata
readsets retain the shared 8 MiB per-file, 32 MiB aggregate and 32768-file
bounds. Public source uploads keep their separate limit.

A retained target reads only the registry its project config selects, so its file
set may not carry the other one: a SQLite config refuses a `rebrew-functions.toml`,
and a TOML config refuses a `rebrew-metadata.sqlite3`. `rebrew.decompile_snapshot`
and `rebrew.security_scan_snapshot` accept every capture version, as the backend
stores it, with up to 32768 entries, the bound of rebrew's own capture (one stub
per discovered function); the request bound (16 MiB) bounds the manifest text.
Over a SQLite capture, the source tree may supply no document the
descriptor lists, including a `rebrew-functions.toml` with a matching
`attested_registry_digest`, and the captured store must hold exactly the listed
documents.

`rebrew.apply_candidate` over a SQLite snapshot writes the promoted function into
the staged store and returns a closed, integrity-checked copy of
`rebrew-metadata.sqlite3` as the registry, in place of `rebrew-functions.toml`.
The backend publishes that store in the target's source tree. The attested
registry is the TOML registry over a version 1 capture and the SQLite store over a
later capture: a source `rebrew-metadata.sqlite3` whose SHA-256 is the
`attested_registry_digest` replaces the captured store whole, after the same
schema and integrity checks, and must hold `rebrew-functions.toml`. Any other
source store is refused.

### Dispatch metadata contract

Rebrew owns its metadata files. A dispatch client (the backend) treats them as
opaque files named by rebrew and never parses, opens or names them itself;
everything it needs comes from the operations below, over files it already holds.
File sets use the retained-snapshot entry (`path`, `digest`, `size`, `key` or
`url`), the same staging, digest checks and readset bounds as
`rebrew.decompile_snapshot`, and must include `rebrew-project.toml`, whose
`[metadata]` selection decides which files are metadata. Files that are not
metadata are ignored. A set carrying a metadata file its config does not read, a
config selecting anything but one local backend, or an invalid store answers 400.

**Descriptor.** `{files: [{path, sha256}], documents: [{path, logical_sha256}]}`.
`files` are the physical metadata files the config reads (TOML stores and their
`.d` drop-ins, or `rebrew-metadata.sqlite3`), with the SHA-256 of their bytes;
each is also a capture entry or a file in the set. `documents` are the logical
documents (`rebrew-functions.toml`, `rebrew-data.toml`, `rebrew-types.toml`,
`rebrew-libraries.toml`, nested copies, `.rebrew/metadata-replication.toml`), each
hashed over the storage layer's complete snapshot: a single-file TOML store hashes
its bytes, and its SQLite import reports the same digest. Both lists are sorted by UTF-8 path. A
capture's `metadata` field, `rebrew.metadata_describe`, both sides of
`rebrew.metadata_diff`, and the `metadata` field of the `rebrew.apply_candidate`
and `rebrew.metadata_carry` replies all use this shape.

**`rebrew.metadata_describe`** takes `{files}` and returns the descriptor
`{files, documents}`. Use it for captured trees and applied results to let
the storage layer identify the active metadata backend.

**`rebrew.metadata_diff`** `{before, after}` (two file sets) answers
`{before, after, changes}`: both descriptors and every changed record, read
through the storage layer, so the two sides may use different backends.
A record is what the storage layer edits as one unit: a function or data row
(`SERVER.0x1000`), a type, or a `[source]` definition or file purpose. The
document's top-level scalars (`format`) form the record with the empty key. Each
change carries `document` (logical path), `store` (`functions`, `data`, `types`,
`libraries` or `replication`), `key` (the record's key path in the document, such
as `["SERVER.0x1000"]`), `module` and `va` (parsed from a one-part address key,
else `""` and `null`), `change` (`added`, `removed` or `changed`), and `fields`:
`{field, before, after}` for every field whose value differs, with JSON values
(TOML dates and times as ISO 8601 strings) and `null` for an absent field. A whole
document added or removed lists each of its records.
Changes are sorted by document, then key. The answer is computed by a separate
call over bytes the caller supplies, never taken from the producing worker's
report; a policy such as "an applied proposal changed only its own function's
`name`, `symbol` and earned fields" is enforced by the caller on this answer.

**`rebrew.metadata_carry`** `{capture, target}` carries a retained target onto a
fresh capture of its binary. `capture` is the new capture's config and metadata
files; `target` is the target's published `rebrew-project.toml` plus the metadata
files its last applied proposal or carry published, if any. Rebrew builds the
target's new metadata from the capture's documents, merging each function
registry the target published per record:

- a function in both keeps the published row whole, since it carries applied
  proposals;
- a function only the fresh analysis found is added as found;
- a function only the published registry holds is kept;
- a fresh-only function whose `name` or `symbol` a published row already uses
  keeps its address placeholder (`fcn_<va>`, symbol `_fcn_<va>`) instead, so no
  published identity is renamed.

Data, types, libraries and replication documents come from the fresh capture.
The result goes through the reviewed `metadata migrate` preview and apply, and its
logical documents are checked against the merged inputs. The reply's `files` are the files to
publish in the target's source tree (`{path, size, digest, data}`: the config,
now selecting the capture's backend, and the carried store when the target had
published metadata), `remove` lists target metadata paths the new config no
longer reads, and `metadata` describes what the target reads afterwards.

**Attestation.** `rebrew.apply_candidate` and `rebrew.metadata_carry` replies carry
`attested_registry_digest`: the SHA-256 of the registry file among the returned
`files` (the SQLite store, or `rebrew-functions.toml` under TOML), or `""` when the
reply publishes none. After publishing the reply's files, the client records this
value and passes it as `attested_registry_digest` to later retained snapshot
operations; a source copy of the registry is accepted only with that digest. A
carry with `""` leaves the target reading the capture's own store, so the client
clears its attestation.

### PostgreSQL

Install the optional `rebrew[pgsql]` extra and the system `libpq` client library.
Connection settings belong in `rebrew-project.toml`:

```toml
[metadata]
backend = "pgsql"

[metadata.pgsql]
dsn = "service=rebrew"
project = "my-game"
```

`dsn` accepts a libpq connection string or PostgreSQL URI. A libpq service and
password file keep credentials outside the committed project configuration.
`project` is a required stable namespace: checkouts with the same database and
project key share documents; different keys remain separate. The database must
already exist. The database role needs access to `public.rebrew_metadata_documents`
and permission to create it on the first write. Reads and previews persist nothing.
The schema check also needs the database's `TEMPORARY` privilege (granted to
`PUBLIC` by default) and a writable session: once per process it builds the table
and its indexes in `pg_temp` from the same DDL, reads their catalog entries as the
expected shape, and drops them in the same transaction. A read-only standby cannot
run that check.

For existing TOML or SQLite metadata, add `[metadata.pgsql]` while retaining the
current `backend`, then run `rebrew metadata migrate pgsql --dry-run --json` and
`rebrew metadata migrate pgsql --expected-digest <input_digest-from-preview>`.
Setting `backend = "pgsql"` directly selects it without importing local documents.
Migration back to TOML or SQLite uses the same command. Before replacing an
inactive PostgreSQL destination, migration saves its documents under
`.rebrew/pgsql-before-transfer/`. A later transfer that displaces different
bytes rotates the previous snapshot to a numbered sibling
(`rebrew-functions.toml.1`, `.2`, …) instead of overwriting it, so every
displaced destination survives; an identical snapshot is reused.

This experimental backend preserves TOML types and comments. Transactions span
all documents for a project; PostgreSQL advisory locks serialize participating
writers across checkouts. Cache fingerprints detect remote document edits,
including in the live coverage dashboard. Single-backend connection failures raise
an error without falling back to inactive local files or printing credentials.

Database permissions and backups protect these documents. See
[PostgreSQL backup and restore](#postgresql-backup-and-restore) for the database
dump and the separate project-file backup.

### Multiple read and write backends

Use separate lists to read from a database while also maintaining files:

```toml
[metadata]
read_backends = ["sqlite", "pgsql", "toml"]
write_backends = ["sqlite", "pgsql", "toml"]

[metadata.pgsql]
dsn = "service=rebrew"
project = "my-game"
```

`read_backends` is ordered. A read tries the next configured source only when
one is unavailable. A SQLite database that holds no metadata document yet (a fresh clone carries
the git-tracked TOML replica but not the database file) counts as unavailable while a
later read backend remains, so reads fall back to TOML and the next write
publishes the full document to both. An empty document, missing record, malformed metadata or an
incompatible schema does not cause fallback. If a tracked read replica changes
outside Rebrew, for example after Git switches branches or pulls a new TOML
file, the next read uses that change if it is the only new version. Independent
changes raise a conflict. Preview the differences with
`rebrew metadata reconcile --dry-run` before reconciling. Reads leave all
replicas untouched. `write_backends` lists every destination to update. The lists
are independent, nonempty, and reject duplicate or unknown names. Omit
`write_backends` to write to all configured readers. Existing single-backend
projects can keep `backend = "toml"` or `"sqlite"`/`"pgsql"`; do not combine
`backend` with `read_backends`.

All domain owners still use `MetadataStore` operations. Routing is below that
interface, including discovery, snapshots, fingerprints, writes and removals.
SQL stores remain document-based; selecting them does not introduce indexed
queries over individual metadata records or guarantee faster workloads.

A successful replicated write first commits its complete operation to
`.rebrew/metadata-journal.toml`, then publishes to the configured writers.
An unavailable or failed writer is reported and remains queued. The journal
survives process exit and keeps reads from returning an older replica value
for an operation already committed locally. Metadata payloads, earned verdicts,
verification receipts and history are copied unchanged. An exception before
the operation commits discards its staged metadata edits.

Each backend stores document timestamps and causal revision clocks in a
separate `.rebrew/metadata-replication.toml` logical document. Its rows are
internal state and are excluded from managed-document discovery. Tombstones
represent removed documents, so an older offline copy cannot resurrect them.
Clocks distinguish a later version from an independently edited copy; a larger
wall-clock timestamp alone cannot safely resolve an offline conflict. Conflicting
independent changes, including differing pre-existing unstamped documents, stop
reconciliation and preserve both copies for review. Reconciliation is per logical
document; it does not merge independently changed rows within a document.

The journal and the replication state carry a top-level `format`. Format 2
records hold `clock`, `updated_at_ns`, `content`, `deleted`, `digest` and
`content_sha256` (the raw SHA-256 of `content`). Format 1 is still readable.
Rebrew 6.59.0 added `content_sha256` to format 1. The next write converts it to
format 2. Format 2 requires Rebrew 6.60.0 or newer, including in tools
that read the project through Rebrew such as recoverage's live mode. A newer,
unsupported format produces an upgrade error that includes the format number.

Recovered destinations catch up during the next metadata write, or explicitly:

```bash
rebrew metadata reconcile --dry-run --json
rebrew metadata reconcile --json
```

Preview and ordinary reads do not create storage or perform repair writes.
Reconciliation validates document schemas, catches up reachable writers and
reports unavailable ones as `pending`; it does not change the configured lists.
Each item also lists `diverged` documents, those whose replica text differs from the
reconciled state. When a tracked replica changed outside Rebrew, reconciliation uses the same
single-change and conflict rules as an ordinary read.
`metadata restore` publishes the restored backend to the other replicas.
There is no background retry daemon. Use `metadata migrate` to prepare a single
backend before enabling the lists; use `metadata reconcile` after enabling them.

Back up the local recovery journal and the TOML replication sidecar along with
the chosen durable stores. The TOML and SQLite backup commands include these
local files; PostgreSQL backups additionally need the project files. Independent
backends do not share one atomic commit. A replica may lag after a failure or
crash; recovery depends on retaining the journal and replication state. Their
local files use mode 0444 at rest. See [ADR 035](adr/035-metadata-replication.md).

## Backup and restore

For TOML or SQLite, use `rebrew metadata backup --dir <off-tree>` to
save managed state and `rebrew-project.toml` in a verified bundle. Preserve:

- The four logical stores and their TOML drop-ins, or
  `rebrew-metadata.sqlite3` for a SQLite project.
- `.rebrew/ga_runs.jsonl`, BinSync baselines in `.rebrew/sync/*.toml`,
  the sensitive `.rebrew/decompme-uploads.json` ledger, and Ghidra
  dedup state in `.rebrew/ghidra_sync_state.json`.
- `--collect-pairs` corpora kept under `.rebrew/*.jsonl` (any `.jsonl`
  other than `ga_runs.jsonl`): the source/binary pairs a training run
  collected, fsynced per record because recollecting them costs the
  compile-and-compare run. A corpus path anywhere else is in neither
  the bundle nor a manual copy that follows this list, so keep the
  corpus at `.rebrew/<name>.jsonl`. Its readers skip unparseable and
  torn-tail lines, so a crash tail rides in the bundle opaque.
- `.rebrew/metadata-journal.toml`, `.rebrew/metadata-replication.toml`, and
  any previous destination stored under `.rebrew/pgsql-before-transfer/`.
- SQLite `.before-transfer` and `.before-prune` snapshots beside the live
  database (and their numbered siblings): the only copies of the rows a
  transfer displaced or an `orphans prune`/`drop` deleted.
- Non-SQLite prune snapshots under `.rebrew/prune-snapshots/` (and their
  numbered siblings): the only copies of the rows an `orphans prune`/
  `drop` or a stale-stub prune deleted on the TOML/PGSQL backends.
- `.corrupt` salvage copies beside a managed store (and the database
  under `.rebrew/`): `preserve_corrupt` moved an unparseable store aside
  before a write rebuilt it, so the copy is the only record of the bytes
  that write discarded. They ride as opaque bytes, never parsed.
- The `verify_baseline.toml` used by `verify --compare`, at the root of
  `.rebrew/` or under `.rebrew/targets/<sha256-of-exact-target-name>/`.
- Retained source pre-images in `.rebrew/source-backups/*.orig`. Backup and
  restore include these copies. Shared imports and `rebrew skeleton --force`
  (`*.pre-skeleton.*.orig`) can retain the only copy of the original source
  after success. Climb and qualifier sweeps remove their pre-run copy after
  a clean return. A failed or interrupted run can leave a copy behind, and a
  backup taken mid-run can capture it.
- Coverage snapshots with historical verdicts. Import their history before
  retiring them. See [coverage history](COVERAGE_DOCUMENT.md).
- GA resume state under `<output_dir>/ga_runs/` (default `output/`):
  per-symbol `checkpoints/*.json` and champion sources (`best.c`,
  `<symbol>.best.c`). Losing them restarts a hours-long search from
  scratch; an absolute or parent-relative `output_dir` (relative to the
  project root, from any working directory) is not carried and
  `rebrew doctor` names it — copy it separately.

The bundle also includes regenerable caches such as `verify_cache.toml`,
the root and per-target `verify_cache.json` sidecars, name maps, scan roles, extern names,
`.rebrew/include-closures.json`,
parsed metadata under `.rebrew/metadata-doc/`, and the FLIRT install
record `flirt_sigs/.rebrew-installed.json` (which signature copies are
stock) with the `.sig`/`.pat` bytes under `flirt_sigs/` — gitignored in
scaffolded projects, so the bundle is their only off-tree copy. Scan and parsed-document caches beside a
nested `metadata_dir` ride along at their nested paths too. Use the manual
copy procedure below for the equivalent recovery set.

Compile caches, build outputs, and toolchain
images can be regenerated. Other GA run-directory contents (candidate
populations beyond the checkpoint/champion files above) are not carried.
The include-closure sidecar lets `rebrew status` reuse header search results
across processes for absolute search paths. It checks the source and search
configuration, re-reads reached headers, and rechecks missing includes and
earlier search directories before using an entry. Entries are versioned by the
rebrew release and the source of its include resolver, so a changed resolver
rescans. A missing, incompatible, or damaged sidecar costs a rescan.

The target binary named by each `[targets.*].binary` is the
non-regenerable reference the whole project verifies against. TOML and SQLite
backups include existing binaries whose configured paths are project-relative
and contain no `..` component. Absolute paths and parent-relative paths are
skipped. `rebrew doctor`'s Backup readiness check names a skipped reference
as not carried and warns; back it up separately. A configured
project-relative binary missing from disk at backup time publishes a
bundle without it (named in a warning); `rebrew metadata verify-backup`
then refuses that bundle naming the binary, and restore installs the
stores with a warning naming the gap — back the binary up separately
and restore it alongside the bundle. A carried durable extra that
no longer parses fails the backup before anything is published — except
the GA log and `--collect-pairs` corpora, whose append-only readers skip
malformed lines: a crash-torn tail rides along with a warning instead
of blocking the backup.

Back up source trees separately: the metadata backup command does not walk C or
Pascal source directories. Both TOML and SQLite bundles include
`rebrew-project.toml`; restore parses and installs it before recovering
configured reference binaries and BinSync state. A SQLite bundle without that
file requires a separately saved matching config and manual recovery of those
binary/state files. A complete recovery set combines the metadata bundle with
source backups and any reference binaries or BinSync state excluded by the path
rules above.

RPO is the last successful backup of the files above; RTO is a file
copy restore plus `rebrew verify` for the touched target. No schedule
or off-host copy is provisioned by rebrew itself: the operator owns
the cadence (how often `rebrew metadata backup --dir <off-tree>`
runs) and the off-tree store, which sets the actual RPO. There is no
point-in-time recovery: logical corruption is recovered by restoring
the whole backup set, not by replay.

A successful `rebrew metadata backup` also leaves an in-tree receipt at
`.rebrew/backup-receipt.json` (publish instant + backend + file count,
nothing else). `rebrew doctor`'s Backup readiness check warns when no
receipt exists, when the last recorded backup is more than a week
old, and when the receipt names a different backend than the active
one (a pre-migration receipt proves nothing about the current store),
so a backup job that stops running is visible instead of silent;
a fresh receipt for the active backend keeps the check at `pass`.
Only a successful `backup` publish mints a receipt;
`verify-backup` (the read-only drill) never does, so a drill cannot
forge fresh-backup evidence for a store changed since the bundle.
The receipt is derived
state: it never rides in a bundle and never restores, so a restored
tree must take a new backup before doctor passes again. The GA-only
`rebrew match solutions --backup` path intentionally leaves no
receipt: it covers one file, not the metadata stores doctor checks.

The GA log (`.rebrew/ga_runs.jsonl`) is the one append-only durable
file with its own fast path: `rebrew match solutions --backup <dir>`
copy-verifies it byte-for-byte off-tree (an in-tree destination is
refused, as for `rebrew metadata backup`; repeat backups to the same
directory rotate the previous copy aside to a `ga_runs.backup.jsonl.1`
sibling instead of overwriting the only earlier generation), and
`restore_ga_runs`
carries malformed lines as-is with a warning (a crash mid-append tears
the tail; the readers skip such lines) and preserves the displaced log as
`.before-restore`, rotating an older sidecar to a numbered sibling
(`.before-restore.1`, …) when a later restore displaces different bytes.
GA records are fsynced before `rebrew match run` reports a win. The GA
log also rides in the metadata bundle (see `extra_durable_sources`).
`*.before-restore` sidecars plus their
numbered siblings (what each restore displaced, rotated aside rather than
overwritten) stay out of
the bundle. They persist until explicitly removed; keep prior bundles as
off-tree copies. Transfer snapshots are included, like the PostgreSQL
destination snapshots under
`.rebrew/pgsql-before-transfer/` (including numbered siblings): the SQLite
`.rebrew/rebrew-metadata.sqlite3.before-transfer` snapshots and their
`.before-transfer.1`, … siblings, and the PostgreSQL TOML snapshots, are the
only copy of what each backend migrate replaced. Prune snapshots ride the
same way: `.rebrew/rebrew-metadata.sqlite3.before-prune` on SQLite and
`.rebrew/prune-snapshots/` on the other backends are the only copy of what
each prune deleted.

The configured BinSync state dir (`targets.<name>.binsync_state_dir`,
or `--state-dir` on sync commands) is durable project state as well:
it is git-versioned (the plugin commits and rebase-pulls it) and is
carried by `rebrew metadata backup` only when its configured path is
project-relative, contains no `..` component and exists as a directory. Then
every file under it, including `.git/`, is copied and restored. Back up an
absolute or parent-relative state directory separately. Pushing or cloning the
state repo remains a valid second copy. `rebrew doctor`'s Backup readiness check
names it when it is configured and present.

Every `rebrew metadata backup` bundle carries a manifest
(`rebrew-backup.manifest.json`, beside the SQLite database or inside
the TOML bundle directory) listing each backed-up file with its size
and sha256. Restore verifies the whole manifest before installing
anything and refuses a bundle with a missing or corrupted listed file.
Each run stages and verifies a complete bundle before publishing it. Reusing
a destination creates a separate generation and leaves earlier backups
available. Pass the path printed by the backup command to restore that
generation. Generations accumulate one per changed backup, so a scheduled
backup should pass `--keep N` to retain only the newest N generations beside
the canonical bundle (the just-published generation is always kept); without
it the destination grows until the backup target fills. Retention never
drops below the newest generation (library callers asking for `keep=0`
keep one), and an attached prune verifies each kept generation against
its manifest and names any that fail restore verification, so the sole
pre-corruption fallback is never silently retained as if usable. A TOML restore replaces each included collection. It preserves
destination-only drop-ins as `.before-restore` files and removes them from the
active collection. A TOML backup copies while holding the project-config lock
and every collection lock, so it never captures half of a collection write. A
backup never restored is a hypothesis, not a backup: run
`rebrew metadata verify-backup --file <backup>` on a schedule against
the newest bundle (manifest + every pre-write restore check, installs
nothing and leaves no backup receipt; nonzero exit / JSON error is
the alertable signal). A SQLite bundle an earlier release wrote
(schema 1 to 7) verifies and restores: the checks run on an in-memory
copy upgraded to the current schema, and restore installs the database
at schema 8, which 6.118.0 and earlier refuse. The drill
needs only the bundle path — run it from any directory, including a
fresh host with no project config (a bundle whose config selects
PostgreSQL is refused, never verified: it never held the documents) —
and run
the full restore procedure against a scratch copy of the latest bundle
(not the live tree) whenever the backup job, the backend, or the
restore command changes, and after any incident in which the live
tree was lost.
No RPO/RTO is promised by rebrew itself: data loss is bounded only by
how often the operator runs `rebrew metadata backup` (or commits the
TOML stores/sources to git) and copies the bundle off-host, and
recovery time is the restore procedure below plus re-verification.
There is no point-in-time recovery: logical corruption is recovered
by restoring the newest verified bundle that predates it, so the
previous generation matters.

Backup procedure: with no `rebrew` process running (the TOML writers
hold `.lock` sidecars and the SQLite writer holds its own transaction),
copy the project tree excluding `.rebrew/compile_cache/`,
`bin/`, `__pycache__/`, and any `-journal`/`-wal` sidecar — but not
`output/`: `rebrew metadata backup` carries only
`<output_dir>/ga_runs/` checkpoints and champion sources from it,
so keep that subtree (or copy it separately) and drop the rest of
`output/` only when the run is finished. `rebrew metadata
backup --dir` refuses a destination inside the project tree: an in-tree
bundle shares the tree's failure domain. For the
SQLite backend, prefer `rebrew metadata backup` for an online copy. A manual single-file
copy is safe only after all connections have closed cleanly and no recovery
journal or WAL remains. A database copied during a transaction may contain
uncommitted changes; discarding its journal can prevent recovery. Preserve the
original database and sidecars and let SQLite recover them before taking a new
backup. See [SQLite rollback journals](https://www.sqlite.org/lockingv3.html#the_rollback_journal)
and the [online backup API](https://www.sqlite.org/backup.html). Keep the copy outside the
project directory; the project `.gitignore` excludes the SQLite
database, so git is not a backup for it. Commit the TOML stores and
sources to git as usual. Copy the gitignored `.rebrew/` extras off-host too.
To install a verified bundle, use `rebrew metadata restore --file <backup>`.
A bundle carries in-tree `coverage-*.toml` exports (any `--output` dir,
including the legacy `db/`), TOML before-transfer destination
snapshots beside each store, and the `.rebrew/` extras above. An
absolute `--output` coverage export, an absolute/parent-relative target
binary, and an out-of-tree BinSync state dir are never carried: back
them up separately (`rebrew doctor` names them under Backup readiness;
an absolute `--output` coverage export it cannot name, because the
path lives only in the export command's argument). A
`--collect-pairs` corpus outside `.rebrew/` is likewise never carried
and no check can name it: keep it at `.rebrew/<name>.jsonl`.

Restore procedure: stop all `rebrew` processes, unpack the backup,
confirm `rebrew-project.toml` selects the backend matching the
restored stores (`backend = "toml"` with the TOML files, or
`"sqlite"` with `rebrew-metadata.sqlite3`), then run
`rebrew doctor` and `rebrew verify --target <name>` for one target.
For a SQLite copy taken during a transaction, follow the journal recovery
steps above before taking a fresh backup, or restore a verified online backup.
A corrupt or wrong-schema database is refused with
`MetadataStorageError` and never silently replaced; restore it from
the backup copy or migrate back to TOML from a TOML backup.
`rebrew metadata restore` refuses to replace a live database it cannot
read, since it could not preserve it; move that file aside first.

### PostgreSQL backup and restore

The PostgreSQL backend keeps its documents in the database, so there
is no rebrew-side backup command: `rebrew metadata backup` and
`restore` reject it rather than copying inactive local files, the
library backup functions refuse a pgsql-selected config (a bundle
would claim stores it never held), and `verify-backup` refuses a
bundle whose config selects PostgreSQL. Back up
the database and the project files as separate pieces, in this order:

```bash
# 1. Database (the durable documents). --format=custom keeps it
#    restorable with pg_restore into a fresh cluster.
pg_dump --format=custom --file=rebrew-metadata.backup.dump <dsn>
```

Then make an off-tree copy of the project files using the manual copy procedure
above, including sources, `rebrew-project.toml`, reference binaries, `.rebrew/`
extras and any configured source or BinSync directories outside the project.

Create the database and role, then restore the example dump with
`pg_restore --dbname=<dsn> rebrew-metadata.backup.dump`. Use `psql` for a
plain SQL dump. Install the project files and run `rebrew doctor` and
`rebrew verify` as above. The dump is the only copy of the PostgreSQL documents: keep it
off-tree like any other backup, and keep the most recent dump
alongside the current one (a restore pointed at a bad dump is itself
recoverable only from the previous one). There is no point-in-time
recovery here either: logical corruption is recovered by restoring
the whole dump, not by replay.

## Metadata drop-in directories (TOML backend)

Each managed store may be split between its optional main TOML and TOML files
immediately inside a sibling directory:

| Main file | Drop-ins |
|---|---|
| `rebrew-functions.toml` | `rebrew-functions.d/*.toml` |
| `rebrew-data.toml` | `rebrew-data.d/*.toml` |
| `rebrew-types.toml` | `rebrew-types.d/*.toml` |
| `rebrew-libraries.toml` | `rebrew-libraries.d/*.toml` |

For example, `rebrew-functions.d/game.toml` and
`rebrew-functions.d/runtime.toml` can hold different function records. Each
fragment is a complete document in that store's existing schema, including
its `format` and required tables. Library settings retain their existing
schema without a format marker. Names are arbitrary; only direct files with
the `.toml` suffix are read, in filename order after the main file. Nested
directories and backup files are ignored. No project configuration option is
needed, and `rebrew-project.toml` is unchanged.

These files partition records: duplicate identities are errors, even when
the fields agree or the VA has a different hexadecimal spelling. Source
records are unique by file/symbol/module or file/module; type records by
identity/module; library settings by field. Library walk-up still selects
the nearest directory containing settings.

Use the existing CLI and owner APIs for edits. Updates and removals go back
to the file holding the record; new records go into the main TOML. Writers
retain comments in existing files, use the main store's `.toml.lock` for the
whole collection, and write mode 0444. Review digests and live caches include
all fragments and notice added, removed, renamed and edited files. Multi-file
write failures roll back prior files; each replacement is atomic, but the
collection is not a crash-atomic transaction. Keep all fragments in version
control, with the same ownership and earned-STATUS rules as the main stores.

## The four tiers

The managed names in this table identify logical documents. SQLite stores them
in `rebrew-metadata.sqlite3`. See [backup and restore](#backup-and-restore)
for consistent database copies and recovery sidecars.

| Tier | Stores | Contract |
|---|---|---|
| **Canonical (durable)** | pure C sources, `rebrew-functions.toml`, `rebrew-data.toml`, `rebrew-types.toml`, `rebrew-libraries.toml`, `rebrew-project.toml` | Source/config are editable; identity and other non-derivable evidence are CLI/API-managed. Optional ADDRESS anchors bind declarations; old inline blocks and earlier schemas are rejected. Derived views are rebuilt from these plus the binary; recorded history is identified separately below. |
| **Derived, VCS-intended** | `src/<target>/function_structure.json` (discovery inventory), `<target>.def`, `crt_region/*.c`, `src/link_stubs.c`, `src/<target>/bss_padding.c`, `src/<target>/rebrew_globals.h`, `layout/<target>/`, `flirt_sigs/*.pat`, `cmake/toolchain-*.cmake` | Build scaffolding generated from the binary / binary-derived facts (`rebrew build layout`, `rebrew binary functions`, `rebrew coverage catalog`, `rebrew build link-stubs`, `rebrew data fix-bss`, `rebrew data header`, signature tools).  Keep generated inputs required by the build in version control. Regenerate them with their owning commands. |
| **Derived, gitignored (build output)** | `snapshots/coverage-<target>.toml`, `bin/<target>/*.bin`, `output/report/` | Rebuildable via `rebrew coverage export --output snapshots/` / `rebrew verify` / `rebrew binary extract show` / `rebrew binary extract batch` / `rebrew coverage report`.  Treat as build output.  `rebrew verify` writes a report file only with an explicit `--output` path; the `--compare` baseline lives beside the selected verify cache (see [`rebrew verify`](CLI.md#rebrew-verify)). The `--compare` baseline is loaded via `rebrew.verify.cache.load_baseline`. A scoped run or a failed comparison gate leaves it unchanged. |
| **Cache** | `.rebrew/compile_cache/`, `.rebrew/verify_cache.toml` and its legacy JSON sidecar, `.rebrew/include-closures.json`, in-memory file caches | Rebrew can recompile or reverify after eviction. Per-target verify caches live under `.rebrew/targets/<sha256-of-exact-target-name>/`. GA search caches candidate results in memory. Its native compiler path can also reuse candidate objects across runs. Backup bundles also carry these caches when present, so a restore does not pay a full recompile/rescan; a missing or incompatible sidecar costs a rescan. |

Keep the following when cleaning build output:

- **Search progress.** Keep `checkpoints/*.json` in the GA run directory for `rebrew match batch --resume`. Candidate files (`best.c` and `<symbol>.best.c`) let you inspect the best sources. Runs default to `output/ga_runs/` and follow `[project].output_dir` when configured. The separate `.rebrew/ga_runs.jsonl` log preserves winning fingerprints and the most recent non-winning records.
- **Source recovery.** Keep [source pre-images](#backup-and-restore)
  until you verify the rewrite. After an interrupted search, look for the
  logged pre-run copy.
- **Historical coverage.** An older export may hold status transitions absent from the live project. Use `rebrew coverage import-history` before discarding such a snapshot.

## Who owns which fact

`rebrew-types.toml` is a canonical managed store for stable type identity and
target layout evidence (see [ADR 029](adr/029-managed-type-identities.md)).
`types.ID.MODULE` binds a C definition file/name to compiler-checked `size` and
`offsets`, separate `native_size` and `extent` (`allocation` or `stride`),
reviewed `evidence`, `cflags`, and input fingerprints. `rebrew types bind` owns
the locked atomic 0444 writes; never hand-edit this store. Keep it in version
control and ignore its `.lock`. `types check`/lint W031 report stale evidence;
`types check --compile` repeats layout assertions. Rebind the same ID after
reviewing a changed definition/context. A type has no instance address and
these records create no game progress or function/data verdict.

A type record may carry `path_revalidation_required` and a `path_history` of
prior full type records. Type checks report such a binding stale without
compiling it. A successful reviewed rebind clears the marker and retains the
history. No current writer sets these fields.
Older Rebrew versions with strict
format-1 field validation do not understand these optional fields; do not write
them in a project that still relies on such a version.

The format-3 `rebrew-functions.toml` includes addressless source evidence under
`source.definitions."metadata-relative/file.c".C_symbol.MODULE`, with
`source_hash` and `evidence` fields. `source.files.FILE.MODULE` records support
purposes. `rebrew source document-assembly` and `source register --support` use
the same function-store lock and atomic 0444 writer; keep the function store in
version control and ignore its `.lock`. Ordinary function/data comments remain
in their existing fields. The SHA-256 binds the parsed
definition text, including its signature/body/comments, to the selected target.
The review record neither asserts compiled reachability nor creates a byte
STATUS. Mechanical renames and file moves through the source writers carry the
records forward. Rename hashes refresh only for evidence current before the edit;
stale evidence stays stale. Other definition edits or unmanaged renames/moves
require clearing the old record and reviewing evidence again. Malformed or stale
records warn through W031 and cannot exempt W020.
See [the CLI contract](CLI.md#rebrew-source-document-assembly).

| Fact | Canonical store | Derived/cached copies |
|---|---|---|
| Function **identity** (which VAs are functions) | registry (`catalog/registry.py`: the discovery inventory `function_structure.json` + exports, minus IAT slots) | the coverage document's `functions` array (the grid is built in-process by `catalog/grid.py` and has no file of its own) |
| Function **size** | registry `canonical_size` (`+ size_reason`): the compile contract is stored metadata `SIZE` | the coverage document's `functions[].size` |
| Function **name** | C definition name (or the row's `name` / catalog fallback). The `MODULE.0xVA` key is the address | the coverage document's `functions[].name`, plus `list_name` (the inventory name; `ghidra_name` is kept empty) |
| Match **STATUS** | `rebrew-functions.toml`, through `update_source_status` or `update_statuses_batch` in `rebrew.metadata.functions`. See the writer and verdict rules below. | `functions[].status` and `history[]` in coverage, plus the selected verify-cache overlay in status and todo |
| **BLOCKER / BLOCKER_DELTA** | `rebrew-functions.toml`, through `update_field` and `remove_field` in `rebrew.metadata.functions`. See the CLI writers below. | `functions[].blocker` and `blockerDelta` in coverage, status/todo counts, lint W005 for a STUB without a blocker |
| **cflags / toolchain** | `rebrew-functions.toml` (per-function) → `rebrew-libraries.toml` (per-library, walk-up) → matching per-module `cflags_presets` (CFLAGS only) → project defaults, resolved by `resolve_compile_overrides` | the coverage document's `functions[].cflags` |
| **Data symbols (globals)** | `rebrew-data.toml` (`file`/`kind`/`name` identity, plus `type`/`size`/`section`/`note`, verify-written data STATUS `EXACT`/`VERIFIED`/`DISPLACED`/`DRIFT`/`UNCHECKED`, and the `updated_by`/`updated_at` write stamp) | the coverage document's `globals[]`; `<reversed_dir>/rebrew_globals.h` (`rebrew data header`; extern declarations for the build); `rebrew status` data counts + `rebrew todo --category data-drift` |
| Coverage presence | the project tree | the coverage document (`rebrew coverage export --output snapshots/` renders it in-process) |
| **Layout / PE normalization** | `layout/<target>/` package: `rebrew-layout.toml` (sections, exports, imports, export_stamp, link_options, image_base), `header.hex` (full PE header block: SizeOfImage/CheckSum/TimeDateStamp/section table), `iat.hex`, `prefix.hex`, `bookkeeping.hex`, `data.hex`, `reloc.hex`, `operands.txt`, `calls.txt` | `[link]` block (`file_align`, `stack_*`, `tsaware`, `timestamp`) consumed by `rebrew build round-trip --fix-headers` |
| **Import order / IAT** | original binary (IAT order), captured into `layout/<target>/` | `crt_region/crt_imports.c` (`#pragma comment(linker, "/include:__imp_...")`), `layout/<target>/rebrew-layout.toml` `imports[]` |
| **`.data` / BSS layout** | `rebrew-data.toml` (symbols) + `layout/<target>/data.hex` (reference bytes) | `src/link_stubs.c` (`g_bss_tail` pad, mutated by `rebrew build calibrate-bss`), `<reversed_dir>/bss_padding.c` (`rebrew data fix-bss`; `gap_<va:08x>[N]` dummy arrays for detected gaps), `_dpad_<addr>[N]` pads inserted into `.c` files by `rebrew data layout fill` (byte-exact from the reference in the raw region, zero-init for BSS), `rebrew-layout.toml` `sections[.data].vs` |
| **Export table** | original binary, captured into `layout/<target>/` (`exports`, `export_stamp`, `exp_rva`) | `<target>.def` (`name @ ordinal` for the linker) |
| **Ghidra provenance** (names/sizes) | `src/<target>/function_structure.json`, `ghidra_data_labels.json` (external exports, provenance-stamped) | registry `list_name`, the coverage document's `functions[].detected_by` / `size_by_tool` / `size_reason` |

Byte-match verdicts come from `rebrew test`, `rebrew verify`, validated
`match` promotions, or the preliminary whole-function byte check in
`rebrew prove`. A successful symbolic proof records `PROVEN`.
`rebrew diagnose near --fix-blocker` can mark a mismatch `NEAR_MATCHING`.
Intake, `rebrew source document-unmatched`, `rebrew binsync import --create-missing`,
and `rebrew source import-splat` can scaffold `STUB`. Lint never writes STATUS.

The status writer preserves parked `SKIP`, protects `STUB` against
`SIZE_MISMATCH` and `MISSING_SIZE`, and protects earned `EXACT`, `RELOC` and
`PROVEN` against tooling failures. An accepted byte verdict replaces
`PROVEN`. The writer's `force=True` bypasses the verdict guards.

`rebrew blocker set` and `rebrew blocker clear`, `rebrew diff --fix-blocker`,
`rebrew diagnose near --fix-blocker`, and `rebrew source document-unmatched`
manage blockers. `diagnose near --fix-blocker` leaves `blocker_delta` alone.
Tagged edits record `updated_by` and UTC `updated_at`.

## Write provenance

Who last changed a fact, and when, lives in the canonical store itself: both
stores carry an `UPDATED_BY` / `UPDATED_AT` pair, and every gated writer
supplies its own tag.

- **Function store.** `update_source_status` / `update_statuses_batch` stamp on
  a status write; `update_field` and `set_fields` stamp on every other field, so
  a `BLOCKER` / `NOTE` / `CFLAGS` / `GHIDRA` edit names the tool that made it
  instead of leaving the last status writer's tag standing.  A writer that passes no tag
  leaves the stored stamp alone, so an un-tagged programmatic write is never
  mistaken for a tool's work.
- **The tag vocabulary is closed.**
  `rebrew.metadata.functions.PROVENANCE_TAGS` lists the nineteen writers (`binsync-import`,
  `blocker`, `cross-import`, `data`, `diff`, `document-unmatched`, `fix-sizes`,
  `import-splat`, `inline-strings`, `intake`, `lint`, `match`, `near-diag`,
  `prove`, `rehome`, `rename`, `skeleton`, `test`, `verify`).  A tag outside it is a typo
  or a tool nobody updated the list for; `rebrew lint` reports both (W031)
  rather than letting "who wrote this" be answerable only by grepping the
  writers.
- **Each store carries a format stamp.**  The top-level `format`
  (`rebrew.metadata.document.FUNCTION_FORMAT_VERSION`, currently `3`, for the
  function store; `FORMAT_VERSION`, currently `2`, for data) is mandatory.
  Readers and writers reject missing or foreign versions; they never silently
  upgrade a store. W031 also reports malformed metadata.
- **The pair means "last changed", not "last checked".**  A writer that sets a
  field to the value it already holds returns without a write, so a re-run of
  `verify --data` that finds the same data verdict
  leaves the stamp where the last *change* left it.  Durable measurement evidence is the row's `verification` table;
  the coverage document's `verify_results[].verified_at` is a derived view; "who changed this, and
  when" is the pair.
- **Deletes leave no tombstone.**  `remove_field` / `remove_fields_batch` and
  the orphan pruning drop a field or a row outright; the coverage document's
  `history[]` records status transitions only.  A store that needs an audit
  trail of removals gets one deliberately (a log the tools append to), not by
  hoping the absence is reconstructable.
- **Identity paths are gated.** `validate_identity_file` checks the `file`
  field before storage, refusing an absolute path or a `..` segment. Source and
  compiled-provider identities use the distinct resolution roots in the
  [current source contract](#current-source-contract). W034 reports rows written
  before that gate.  W035 reports a row whose module matches no target module or
  library module: invisible to `status`/`todo`, which filter by module.
- **The store is found by directory, not by search.**  A reader is handed
  `metadata_dir` (plus `reversed_dir` and `shared_dir`) and reads whatever is
  there; no loader walks up looking for a better copy.  So a second
  `rebrew-data.toml` elsewhere in the tree is not a backup, it is a file that
  answers for its own directory when a tool is pointed at it and is invisible
  everywhere else.  W036 reports one outside those three directories.
- **Data store.** `set_data_field` / `set_data_fields_batch` stamp the same pair
  alongside whichever field they change, tagged by the writer that ran: `verify`
  from `verify --data` on a data verdict, `rename` from `rebrew source rename` on a
  renamed global, `data` from operations such as `rebrew data set`, `move`,
  `fix-bss`, and `mark-literals`, and `lint` when it fills a missing section.
  The separate `verification` table keeps the measurement's producer, input
  digest and time alive after removing portable coverage exports and after later label/note edits.
  The coverage document's `verify_results[]` row
  (`verified_at`, `byte_delta`, `diff_lines`, `similarity`, `reg_delta`,
  `effective_match`) is derived and a rebuild only carries it forward.
- **Similarity belongs to the comparison.** Function rows may carry a protected
  `similarity` percentage, copied from accepted test/verify evidence. Numeric
  alignment counts stay in `verification`; ordinary setters cannot supply the
  row field. Live readers omit scores with stale source/header/compiler inputs
  or changed size/compile overrides. This score never changes STATUS or matched
  byte accounting; see [the store format](METADATA_FORMAT.md#functions).
- **Status history is durable.** The function metadata owner appends
  `status_history` (`old_status`, `new_status`, `changed_at`, `updated_by`)
  atomically when an existing, nonempty status changes. The initial assignment
  creates no event. The writer validates and deduplicates history and retains
  the newest 10,000 events per native identity. Live views and portable
  documents expose that history with each identity's `va`. Generic field setters
  cannot forge history. `rebrew coverage import-history --snapshots <directory>`
  preserves existing exported events without changing verdicts, bindings, edit
  stamps or measurement evidence; `--dry-run` creates no files or locks.
- **No generation stamp.** The document deliberately carries no "written at"
  field: a rebuild of unchanged input must be byte-identical, and a timestamp is
  the one value that would move on every run.  Freshness is read from the inputs:
  live readers fingerprint metadata, inventory, source, binary and link inputs.
  Explicit offline readers key their cache on portable document file identity.
  `version` is the schema stamp, not a build stamp.

### External origin and measurement evidence

`UPDATED_BY/AT` remains the last ordinary row change. `verification` separately
records the comparison `status`, `writer` (`test` or `verify`), `input_hash`
(SHA256), and `measured_at`, plus available source/reference/header/compiler
fingerprints. Function evidence is captured before compilation. A linked EXACT
(`rebrew verify --text --raw-link`) adds `linked_image` and `linked_image_hash`, the
raw link it was measured on; see [linked EXACT](CLI.md#rebrew-verify). Data evidence
includes the definition and compared bytes. Repeating the same evidence preserves
its time and does not replace a note editor's stamp; a changed input digest is
recorded even if the verdict stays the same. `measured_at` is the first observation
of that exact evidence, not a heartbeat recording every check.

`origins.<native_field>` records the last accepted external value's tool, user
when supplied, snapshot content hash, binary/commit identity when available, and
`value_hash`. It is distinct from the importing command's `UPDATED_BY` tag. A
later local edit can make that origin historical; sync health reports such
`stale_origins` instead of attributing the new value to the earlier contributor.
Definition edits still invalidate data STATUS, while retaining earlier evidence
for inspection. Sync health reports stale measurement evidence independently.

## Precedence rules (who wins on conflict)

1. **Dedicated metadata is the only state source.** Identity is the qualified
   `MODULE.0xVA` row with `file`, `symbol`, `name`, and `kind`. SIZE, CFLAGS,
   STATUS, reconstruction `source`, STRUCT/CALLERS and other state are stored
   there. Optional ADDRESS comments bind exactly the next C declaration.
   Inline state and old block formats fail lint E024; `--fix` does not migrate
   them. `rebrew source register` validates current anchors and preserves
   existing stored fields. No compatibility reader is shipped.
   A function's `name` is its definition name, the identifier its ADDRESS anchor
   binds (optionally `::`- or `.`-qualified); `symbol` is the linker symbol derived
   from it. Intake's stub defines the
   record's name, or `fcn_<va>` when the stored name is no C identifier, and then
   writes that placeholder into the record with the old text kept in `note` as
   `earlier name: <text>`; it repairs a source-bound record whose stored name is no
   identifier the same way, from the anchor's name.
2. **STATUS display precedence in status and todo.** Stored `PROVEN` and
   `SKIP` win. Stored `STUB` also wins over a cached `SIZE_MISMATCH`,
   `MISSING_SIZE`, or `STUB`. Otherwise use the selected verify cache's
   applicable verdict, then the ordinary stored status, then `STUB` for a
   sourced binding with neither. Offline coverage uses the portable document.
3. **Per-function > per-library > per-module preset > project** for CFLAGS;
   toolchain resolves per-function > per-library > project
   (`resolve_compile_overrides`).
4. **SIZE precedence**: compile contract = stored metadata `SIZE`;
   coverage = registry canonical size.
5. **Shared-tree scoping**: one `rebrew-functions.toml` holds qualified rows
   for every target at a metadata root. Shared C definitions may bind one row
   per target, with optional stacked ADDRESS anchors. Library headers carry no
   inventory state: readers use managed LIBRARY rows naming the header, scoped
   to the active target and configured libraries. A compiled-source provider
   binding takes precedence over a header declaration. Independent same-VA
   identities in different modules remain separate.
6. **Library attributions are not progress**: `kind = "LIBRARY"` rows and
   rows whose module is listed in `targets.<name>.external_libs` tally
   into `library_identified`, outside the EXACT/RELOC progress table and
   its denominators; the table answers "how much of this binary's code
   is reversed".

## Sync stores (external)

- **BinSync state dir** (the field-level sync interchange): `functions/*.toml`, `global_vars.toml`, `structs/*.toml` carry
  BinSync-native fields (name, prototype, size, notes, globals, structs);
  rebrew exports via `rebrew sync push --state-dir D` and imports via
  `rebrew sync pull --state-dir D`. Raw local artifacts use
  `rebrew binsync export` / `rebrew binsync import`. The BinSync Ghidra plugin relays
  the state to/from Ghidra.  STATUS/CFLAGS are NOT in the state: they stay
  local in `rebrew-functions.toml`: STATUS is comparison-earned and CFLAGS
  are compiler inputs. See [BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md)
  for shared field ownership and reconciliation.
- **Ghidra** (ReVa MCP): only the structural ops the state dir cannot
  express; `rebrew sync create-functions`, `rebrew sync bookmarks`,
  `rebrew sync pull-data`.
  `src/<target>/function_structure.json` and `ghidra_data_labels.json` are
  Ghidra exports used as **registry inputs** (not sync outputs).
- **recondb checkout** (release `v4.0.0`, 3.0.0 or later loads; sibling repo, `REBREW_FLIRT_SIGS_DIR`
  overrides): standard-library `.sig`/`.pat` signatures and their
  `sigs/index.json`, merged with the project's own `flirt_sigs/` at load time
  (a project file at the same path relative to `sigs/` wins).  Read-only
  input, like the recompile-toolchains checkout, it is external, not a
  project store.

## Layout package lifecycle

`rebrew build layout` writes the reference-derived package under
`layout/<target>/`, including `rebrew-layout.toml` and the `*.hex` byte files.
`--layout-config` prints the standalone layout document. `--link-config` prints
reference-derived values for the project's `[link]` table. Commit the layout package.
`rebrew build postlink <built.dll> --layout <dir> --output <normalized.dll>`
normalizes a copy using the recorded bytes. Regenerate the package when the
reference changes. Keep the raw image for [linked verification](MATCH_TYPES.md#linked-exact).

## Store formats

Managed function, data, type, and library settings use logical TOML
documents. The [selected backend](#storage-api-and-backend-selection)
determines whether records live in TOML files, SQLite, or PostgreSQL.
`rebrew-project.toml`, portable coverage exports, verification caches, and
verification baselines use TOML files. Other artifacts have their own formats.

| File | Owner of the format |
|---|---|
| `compile_commands.json` | clang's compilation database |
| `objdiff.json` | objdiff's project file |
| `sigs/index.json` (FLIRT pack) | the signature pack that ships it |
| `src/<target>/function_structure.json`, `ghidra_data_labels.json`, `ghidra_switchdata.json` | the Ghidra scripts that export and re-import them |
| `.rebrew/ga_runs.jsonl` | Append-only GA history maintained by `rebrew.matcher.solutions`. Winning fingerprints are retained and older non-winning records are pruned. See [backup and restore](#backup-and-restore). |
| `.rebrew/*.jsonl` (`--collect-pairs`) | Append-only source/binary training pairs maintained by `rebrew.matching.ga`. Every record is fsynced before the run advances; readers skip unparseable and torn-tail lines. See [backup and restore](#backup-and-restore). |
| `.rebrew/sync/*.toml` | Binary-scoped integration baselines. See [baseline and freshness](#integration-baseline-and-freshness). |
| declib BinSync state files | declib |

"One source of truth" is about rebrew-owned state: one store per fact, no cache
that can disagree with it.  A format another program reads stays where it is
until that program changes with it.

## Rules for new stores

1. Ask *which tier* the new store is before writing it.  If it derives
   from existing canonical data, it belongs in Derived or Cache, and
   should be buildable from one command, never hand-edited.
2. One parser per file format.  Shared parsers live in
   `catalog/loaders.py` (discovery inventory, rizin `afl`) and
   `rebrew/metadata/document.py` (`load_metadata_doc`, `parse_metadata_doc`);
   the collection transaction is `metadata.storage.metadata_write_lock`.
   Do not hand-roll another copy.
3. Writes to canonical stores go through the gated APIs:
   `update_source_status` / `update_statuses_batch` (STATUS),
   `update_field` / `remove_field` (function metadata, incl. `rebrew blocker`
   for BLOCKER), `set_data_field` / `set_data_fields_batch` (data metadata;
   keys limited to `DATA_METADATA_FIELDS`, STATUS to `DATA_STATUSES`
   (see [data verdicts](METADATA_FORMAT.md#data)), so a function-only field such as BLOCKER raises), `rebrew library set`
   (library overrides).  **Do not hand-edit `rebrew-functions.toml`,
   `rebrew-data.toml`, `rebrew-types.toml`, or `rebrew-libraries.toml`**:
   writers lock through `metadata_write_lock` and persist through
   `metadata_store(path).write(...)`. The TOML backend uses
   `atomic_write_locked` when replacing files.
   `rebrew-project.toml` is a store too: every writer (`lint --fix` dropping a
   `cflags_presets` key, a splat import patching `[targets.<name>].arch`, the
   intake arch rewrite, `rebrew toolchain install-wibo`) takes
   `rebrew.config.project_toml_lock` around the whole read, edit, and write,
   not just the write.  Each edits one key in a document it parsed wholesale,
   so an unlocked writer drops a concurrent writer's key silently.
   No module-less metadata keys: the writers reject an empty module (a bare
   `0xVA` key was once writable but never readable; the guard now raises
   instead).
4. Caches must be invalidation-correct: stat-keyed or content-keyed, and
   written with the shared `atomic_write_text` / `metadata_write_lock`
   machinery (tool-owned TOML uses `atomic_write_locked` so the file stays
   mode 0444). `write_coverage_toml` holds `_coverage_write_lock` across
   validation and replacement of an explicit export. Malformed existing snapshots
   and unimported historical events block overwrite, preserving old evidence.
   Import the events through the metadata owner before re-exporting. Live reads
   never write snapshots or acquire writer locks.
5. Generated scaffolding that must survive without `original/` (layout
   package, `.def`, `crt_region/`, `link_stubs.c`, toolchain files) is
   **VCS-intended**: derive it once, commit it, rebuild only on binary
   change.  Keep the generator idempotent so re-runs are no-ops when the
   binary is unchanged.

## Integration baseline and freshness

`.rebrew/sync/<identity>.toml` is a project-local integration sidecar. Its identity
scopes it to the state directory and target module; its binary hash prevents
using acknowledgements from a different image. It stores the normalized values
last observed equal after successful application. It is not authoritative
metadata: deleting it loses automatic three-way decisions, not names or evidence.

Push, pull and `binsync diff --json` use the same native field rules from
`rebrew.metadata.functions.SYNC_FIELD_RULES`. STATUS, compiler flags and verification evidence
are not integration fields. Function SIZE is export-only. Names and prototypes
are compared separately; prototype pulls update the actual C definition through
the AST, and type updates require an unambiguous existing definition.

With a baseline, a local-only change is pending push, a remote-only change is
pending pull, equal values are acknowledged without rewriting, and differing
changes on both sides are conflicts. Push preserves incoming/conflicting values.
Pull keeps unresolved fields, with explicit `--accept-binsync` or `--accept-local`
for resolution. Failed applications and previews never acknowledge their changes.
Omitted remote fields or removed functions are reported as `deletion_required`;
absence is not permission to erase local work or resurrect the remote object.
Explicit local clears and `--clean` exports remain deliberate outgoing removals.

`manifest.toml` carries `metadata_schema`, `input_hash` of the canonical native
projection, and `content_hash` over artifact paths and contents, alongside the
existing export time and binary identity. Timestamps and verification stamps
are excluded from the projection. `health` in diff/push/pull JSON explains pending
pushes/pulls, conflicts, missing baselines, removals, changed inputs or artifacts,
stale origins and evidence, and blocking binary/schema mismatches. An unchanged
export preserves artifact, manifest and baseline mtimes. Watch mode refreshes
its input paths so newly added sources and types, data metadata, config, binary,
and remote state changes trigger reconciliation.

## Current source contract

Store formats, row fields and the `source consolidate` migration are in
[METADATA_FORMAT.md](METADATA_FORMAT.md); ADDRESS anchor syntax and
`rebrew source register` are in [ANNOTATIONS.md](ANNOTATIONS.md) (decision:
[ADR 030](adr/030-address-only-source.md)). BinSync manifests retain schema 2:
synchronized field records did not change when the local function container
gained its addressless source section.

Source `file` identities use exact paths relative to the resolved metadata root.
Configured source directories must resolve inside that root; see the
[configuration rule](CONFIG.md#what-the-config-loader-provides).
Compiled LIBRARY providers explicitly use the project root. Source readers and
file-index helpers share that distinction; their optional `project_root` keyword
passes known configuration context without another project lookup. Standalone
reads resolve the enclosing project from the metadata directory, never CWD.
Suffix/basename matching is not supported. Contradictory address anchors fail
instead of inheriting the managed provider's verdict.

Data storage relationships use managed `storage_kind` (`object`, `alias`,
`literal`, `span`, `import`), `backing` (the allocating global), and `link_symbol`
(the exact verified native symbol). Write them through `rebrew data set --storage-kind`,
`--backing`, `--link-symbol`, or `set_data_fields_batch`. These describe
provenance rather than a byte verdict; recording them does not verify storage.

Non-verdict data edits use `rebrew.metadata.data.patch_data_fields_batch`: normalize and
validate all fields, merge equal repetitions, reject contradictions and report
`input_digest`. A dry run takes no writer lock and creates no artifacts. Apply
can require that digest; it is checked again under the same metadata write lock.
Identity/definition/placement changes remove current `status` while retaining
`verification`; notes and unchanged fields preserve the verdict.


Reviewed source identity changes use `metadata.binding_history.change_source_binding`.
The managed `binding_history` array retains prior identities and their last measured
status/verification. Generic setters cannot edit it. Retirement removes the current
source claim and verdict, preserving the native row/size and all existing evidence.
Only a reviewed rebind can reactivate it; a delayed comparison cannot promote a
retired row. Ordinary registration and historical ADDRESS comments cannot resurrect
it. A replacement drops its own current verdict; an explicit existing counterpart
is validated and left unchanged. Automatic pruning preserves binding history.

`catalog.inventory.repair_inventory_extents` edits only selected native inventory
sizes. Its complete-input digest and one-publication batch are independent from
function/data metadata, and boundary evidence does not earn a comparison verdict.

### Reviewed native library identity

`native_identity` is managed by `metadata.native_identity.record_native_identity`
after `native_review.review_native_identity` proves the complete compiled function,
typed fixups and compiler-literal values. Generic field writers cannot forge or
remove it. The receipt is binary-bound and records the exact symbol, complete
size, object hash, named dependencies, current source claim, reason and UTC review
time. Resolver reads validate the receipt and current binary/claim/size/dependencies;
stale receipts remain historical evidence but contribute no trusted name. Library
attribution and selected build providers do not establish this identity themselves.

The callee map retains conflicting function names as `rebrew.compare.coff_reloc.AMBIGUOUS_VA`
(a negative non-address). This is separate from an absent/unidentified symbol.
An ambiguous operand fails both tolerant and strict comparison and reports
`AMBIGUOUS`; it does not fail construction of the entire target catalog. The
symbol resolver never exposes the sentinel as a relocation destination.
