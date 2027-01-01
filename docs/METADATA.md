# Metadata & Derived-State Architecture (the "store tiers")

[Choose a backend](#storage-api-and-backend-selection) and [back up metadata](#backup-and-restore).
See [field owners](#who-owns-which-fact) and [on-disk formats](#store-formats).

## Storage API and backend selection

`rebrew.metadata.storage.metadata_store(path)` serves all four managed stores;
its `MetadataStore` protocol owns persistence, discovery, fingerprints, review
snapshots and transactions. Domain APIs own validation, identities, provenance
and earned verdicts. Write through `rebrew.metadata.functions`,
`rebrew.metadata.data`, `rebrew.metadata.source_provenance`, `rebrew.c_syntax.type_metadata`
or the library API. Handles stay bound to their backend; domain writers
reselect storage after locking project configuration.

TOML is the default; experimental SQLite is enabled per project.

```bash
rebrew metadata migrate sqlite --dry-run --json
rebrew metadata migrate sqlite --expected-digest <input_digest-from-preview>
rebrew metadata migrate toml --dry-run
rebrew metadata migrate toml
```

Migration validates all four store schemas, discovers nested library settings,
verifies copied documents, and only then writes `[metadata] backend = "sqlite"`
(or `"toml"`) in `rebrew-project.toml`; project configuration stays TOML.
Editing that setting by hand selects storage without importing data; inactive
metadata is never a fallback. Previews create no storage files. The report lists
inactive destination documents to be removed as absent from the active source.
Source files remain after a transfer. Before overwriting an inactive local store,
migration saves its pre-image as `.before-transfer`, rotating older copies whose
bytes differ. A failed transfer leaves the source selected; retry to replace the
incomplete inactive destination.

SQLite uses the canonical project-root `rebrew-metadata.sqlite3`, protected by
its `.lock` sidecar and mode 0444 at rest. A read finding a killed writer's hot
`-journal` rolls it back through the locked write path first. Back up the
database as durable project data; ignore its `.lock` and transient `-journal`.
Each logical document is stored TOML-encoded to preserve value types; one
transaction can cover all four stores. This experimental backend adds no
relational query API or performance promise. See
[ADR 034](adr/034-metadata-storage-backends.md).

### Isolated worker captures

Fresh independent captures from `rebrew.analyse` import the intake's TOML stores
through the reviewed migration API with the preview's expected digest; SQLite is
selected only after the import verifies. Existing worker workspaces keep their
backend; standalone projects still default to TOML.

Capture version 3 includes a closed, self-contained `rebrew-metadata.sqlite3`
backup and declares its metadata in the backend-neutral descriptor below; config
stays TOML, inventory and normalized report stay JSON. Every retained operation
still reads stored version 2 captures (descriptor fields `backend`, `path`,
`documents`, `migration_input_digest`) and version 1 TOML captures (no
descriptor).

Retained verification accepts the SQLite artifact after schema, integrity,
logical-document and file checks, refusing journal, WAL and SHM dependencies;
measure-only verification must leave the captured database unchanged. Metadata
readsets keep the shared 8 MiB per-file, 32 MiB aggregate and 32768-file bounds;
public source uploads keep their separate limit.

A retained target reads only the registry its config selects, so its file set
may not carry the other: a SQLite config refuses `rebrew-functions.toml`, a TOML
config refuses `rebrew-metadata.sqlite3`. `rebrew.decompile_snapshot` and
`rebrew.security_scan_snapshot` accept every capture version as the backend
stores it, up to 32768 entries (rebrew's own capture bound, one stub per
discovered function); the 16 MiB request bound limits the manifest text. Over a
SQLite capture, the source tree may supply no descriptor-listed document
(including a `rebrew-functions.toml` with a matching `attested_registry_digest`),
and the captured store must hold exactly the listed documents.

`rebrew.apply_candidate` over a SQLite snapshot writes the promoted function into
the staged store and returns a closed, integrity-checked copy of
`rebrew-metadata.sqlite3` as the registry in place of `rebrew-functions.toml`;
the backend publishes it in the target's source tree. The attested registry is
the TOML registry over a version 1 capture and the SQLite store over later ones:
a source `rebrew-metadata.sqlite3` whose SHA-256 is the
`attested_registry_digest` replaces the captured store whole, after the same
schema and integrity checks, and must hold `rebrew-functions.toml`. Any other
source store is refused.

### Dispatch metadata contract

Rebrew owns its metadata files. A dispatch client (the backend) treats them as
opaque, rebrew-named files it never parses, opens or names; it gets everything
from the operations below, over files it already holds. File sets use the
retained-snapshot entry (`path`, `digest`, `size`, `key` or `url`) and the same
staging, digest checks and readset bounds as `rebrew.decompile_snapshot`, and
must include `rebrew-project.toml`, whose `[metadata]` selection decides which
files are metadata; others are ignored. A set carrying a metadata file its config
does not read, a config selecting anything but one local backend, or an invalid
store answers 400.

**Descriptor.** `{files: [{path, sha256}], documents: [{path, logical_sha256}]}`.
`files` are the physical metadata files the config reads (TOML stores and their
`.d` drop-ins, or `rebrew-metadata.sqlite3`), with the SHA-256 of their bytes;
each is also a capture entry or a file in the set. `documents` are the logical
documents (`rebrew-functions.toml`, `rebrew-data.toml`, `rebrew-types.toml`,
`rebrew-libraries.toml`, nested copies, `.rebrew/metadata-replication.toml`), each
hashed over the storage layer's complete snapshot (a single-file TOML store
hashes its bytes; its SQLite import reports the same digest). Both lists sort by
UTF-8 path. A capture's `metadata` field, `rebrew.metadata_describe`, both sides
of `rebrew.metadata_diff`, and the `metadata` field of `rebrew.apply_candidate`
and `rebrew.metadata_carry` replies use this shape.

**`rebrew.metadata_describe`** takes `{files}` and returns `{files, documents}`,
letting the storage layer identify the active backend of captured trees and
applied results.

**`rebrew.metadata_diff`** `{before, after}` (two file sets) answers
`{before, after, changes}`: both descriptors and every changed record, read
through the storage layer, so the sides may use different backends. A record is
the storage layer's edit unit: a function or data row (`SERVER.0x1000`), a type,
or a `[source]` definition or file purpose; top-level scalars (`format`) form the
empty-key record. Each change carries `document` (logical path), `store` (`functions`, `data`, `types`,
`libraries` or `replication`), `key` (the record's key path in the document, such
as `["SERVER.0x1000"]`), `module` and `va` (parsed from a one-part address key,
else `""` and `null`), `change` (`added`, `removed` or `changed`), and `fields`:
`{field, before, after}` for every field whose value differs, with JSON values
(TOML dates and times as ISO 8601 strings), `null` for an absent field. A whole
document added or removed lists each record. Changes sort by document, then key.
The answer comes from a separate call over caller-supplied bytes, never from the
producing worker's report; the caller enforces policies such as "an applied
proposal changed only its own function's `name`, `symbol` and earned fields" on
it.

**`rebrew.metadata_carry`** `{capture, target}` carries a retained target onto a
fresh capture of its binary. `capture` is the new capture's config and metadata
files; `target` is the target's published `rebrew-project.toml` plus any metadata
files its last applied proposal or carry published. Rebrew builds the target's
new metadata from the capture's documents, merging each published function
registry per record:

- in both: the published row is kept whole (it carries applied proposals);
- only in the fresh analysis: added as found;
- only in the published registry: kept;
- fresh-only with a `name` or `symbol` a published row already uses: keeps its
  address placeholder (`fcn_<va>`, symbol `_fcn_<va>`), so no published identity
  is renamed.

Data, types, libraries and replication documents come from the fresh capture.
A published data or type row that an edit wrote (its `updated_by` is not `intake`)
is kept whole.
The result passes the reviewed `metadata migrate` preview and apply, and its
logical documents are checked against the merged inputs. The reply's `files` are
to publish in the target's source tree (`{path, size, digest, data}`: the config,
now selecting the capture's backend, plus the carried store if the target had
published metadata); `remove` lists target metadata paths the new config no
longer reads; `metadata` describes what the target then reads.

**Attestation.** `rebrew.apply_candidate` and `rebrew.metadata_carry` replies carry
`attested_registry_digest`: the SHA-256 of the registry file among the returned
`files` (the SQLite store, or `rebrew-functions.toml` under TOML), or `""` if none
is published. After publishing the files, the client records it and passes it as
`attested_registry_digest` to later retained snapshot operations; a source copy
of the registry is accepted only with that digest. A carry with `""` leaves the
target reading the capture's own store, so the client clears its attestation.

### PostgreSQL

Install the optional `rebrew[pgsql]` extra and the system `libpq` client library.
Connection settings belong in `rebrew-project.toml`:

```toml
[metadata]
backend = "pgsql"

[metadata.pgsql]
dsn = "service=rebrew sslmode=require"
project = "my-game"
```

`dsn` accepts a libpq connection string or PostgreSQL URI; a libpq service and
password file keep credentials out of the committed config. Non-loopback hosts
and bare `service=` names must set `sslmode=require` (or `verify-ca` /
`verify-full`); loopback and Unix-socket DSNs may omit it. `project` is a
required stable namespace: checkouts with the same database and key share
documents, different keys stay separate. The database must already exist. The
role needs access to `public.rebrew_metadata_documents` and permission to create
it on first write; reads and previews persist nothing. The schema check also
needs the `TEMPORARY` privilege (granted to `PUBLIC` by default) and a writable
session: once per process it builds the table and indexes in `pg_temp` from the
same DDL, reads their catalog entries as the expected shape, and drops them in
the same transaction, so a read-only standby cannot run it.

For existing TOML or SQLite metadata, add `[metadata.pgsql]` keeping the current
`backend`, then run `rebrew metadata migrate pgsql --dry-run --json` and
`rebrew metadata migrate pgsql --expected-digest <input_digest-from-preview>`.
Setting `backend = "pgsql"` directly selects it without importing local documents.
The same command migrates back to TOML or SQLite. Before replacing an inactive
PostgreSQL destination, migration saves its documents under
`.rebrew/pgsql-before-transfer/`; a later transfer displacing different bytes
rotates the previous snapshot to a numbered sibling (`rebrew-functions.toml.1`,
`.2`, …) rather than overwriting it, and an identical snapshot is reused.

This experimental backend preserves TOML types and comments. Transactions span
all of a project's documents; PostgreSQL advisory locks serialize participating
writers across checkouts. Cache fingerprints detect remote document edits,
including in the live coverage dashboard. Single-backend connection failures
raise an error, never falling back to inactive local files or printing
credentials.

Database permissions and backups protect these documents; see
[PostgreSQL backup and restore](#postgresql-backup-and-restore) for the dump and
separate project-file backup.

### Multiple read and write backends

Separate lists read from a database while also maintaining files:

```toml
[metadata]
read_backends = ["sqlite", "pgsql", "toml"]
write_backends = ["sqlite", "pgsql", "toml"]

[metadata.pgsql]
dsn = "service=rebrew sslmode=require"
project = "my-game"
```

`read_backends` is ordered; a read tries the next source only when one is
unavailable. A SQLite database holding no metadata document yet (a fresh clone
has the git-tracked TOML replica but not the database file) counts as
unavailable while a later read backend remains, so reads fall back to TOML and
the next write publishes the full document to both. An empty document, missing
record, malformed metadata or incompatible schema never causes fallback. If a
tracked read replica changes outside Rebrew (say Git switches branches or pulls a
new TOML file), the next read uses that change if it is the only new version;
independent changes raise a conflict. Preview differences with
`rebrew metadata reconcile --dry-run` before reconciling. Reads leave all
replicas untouched. `write_backends` lists every destination to update; omitted,
it writes to all configured readers. Both lists are independent and nonempty and
reject duplicate or unknown names. Single-backend projects can keep
`backend = "toml"` or `"sqlite"`/`"pgsql"`; never combine `backend` with
`read_backends`.

Domain owners still use `MetadataStore` operations; routing (discovery,
snapshots, fingerprints, writes, removals) sits below that interface. SQL stores
stay document-based: selecting them adds no indexed per-record queries and
guarantees no speedup.

A successful replicated write first commits its complete operation to
`.rebrew/metadata-journal.toml`, then publishes to the configured writers; an
unavailable or failed writer is reported and stays queued. The journal survives
process exit and keeps reads from returning an older replica value for an
operation committed locally. Metadata payloads, earned verdicts, verification
receipts and history are copied unchanged. An exception before commit discards
the operation's staged edits.

Each backend stores document timestamps and causal revision clocks in a separate
`.rebrew/metadata-replication.toml` logical document, whose rows are internal and
excluded from managed-document discovery. Tombstones mark removed documents so an
older offline copy cannot resurrect them. Clocks tell a later version from an
independently edited copy; a larger wall-clock timestamp alone cannot safely
resolve an offline conflict. Conflicting independent changes, including differing
pre-existing unstamped documents, stop reconciliation and preserve both copies
for review. Reconciliation is per logical document and never merges independently
changed rows within one.

The journal and replication state carry a top-level `format`. Format 2 records
hold `clock`, `updated_at_ns`, `content`, `deleted`, `digest` and
`content_sha256` (raw SHA-256 of `content`). Format 1 stays readable; Rebrew
6.59.0 added `content_sha256` to it, and the next write converts it to format 2.
Format 2 requires Rebrew 6.60.0 or newer, including in tools reading the project
through Rebrew. A newer, unsupported format raises
an upgrade error naming the format number.

Recovered destinations catch up during the next metadata write, or explicitly:

```bash
rebrew metadata reconcile --dry-run --json
rebrew metadata reconcile --json
```

Previews and ordinary reads create no storage and do no repair writes.
Reconciliation validates document schemas, catches up reachable writers and
reports unavailable ones as `pending`, leaving the configured lists unchanged.
Each item also lists `diverged` documents (replica text differs from the
reconciled state). A tracked replica changed outside Rebrew follows the same
single-change and conflict rules as an ordinary read. `metadata restore`
publishes the restored backend to the other replicas. There is no background
retry daemon. Prepare a single backend with `metadata migrate` before enabling
the lists; use `metadata reconcile` after.

Back up the local recovery journal and TOML replication sidecar with the durable
stores; the TOML and SQLite backup commands include them, PostgreSQL backups
also need the project files. Independent backends share no atomic commit, so a
replica may lag after a failure or crash; recovery depends on keeping the
journal and replication state, whose local files are mode 0444 at rest. See
[ADR 035](adr/035-metadata-replication.md).

## Backup and restore

For TOML or SQLite, `rebrew metadata backup --dir <off-tree>` saves managed
state and `rebrew-project.toml` in a verified bundle. Every item below
also rides beside a nested `metadata_dir` (the store directory the config
resolves, below the root): `extern-names.json` is written under
`metadata_dir`, and the journal, replication state, verify caches, sync
baselines, snapshots and uploads ledger key off the same root, so a
nested project's pending-write journal is not the only copy left behind
on the restored tree. Preserve:

- The four logical stores and their TOML drop-ins, or `rebrew-metadata.sqlite3`
  for SQLite. A SQLite bundle also carries any managed TOML stores present
  on disk beside the database (for example a pre-migration or hand-written
  `rebrew-libraries.toml`): the routed store reads the database row while
  SQLite is selected, but the file is the bytes a later TOML switch would
  read, so restore reinstates it rather than discarding it.
- `.rebrew/ga_runs.jsonl` with its pruned-loss tombstones in
  `.rebrew/ga_runs.pruned-keys` (one run-key per line; a restored log without
  them resurrects pruned losses on replay), BinSync baselines in
  `.rebrew/sync/*.toml`, the sensitive `.rebrew/decompme-uploads.json` ledger,
  and Ghidra dedup state in `.rebrew/ghidra_sync_state.json`.
- `--collect-pairs` corpora under `.rebrew/*.jsonl` (any `.jsonl` but
  `ga_runs.jsonl`): a training run's source/binary pairs, fsynced per record
  since recollecting costs the compile-and-compare run. A corpus elsewhere is in
  neither the bundle nor a manual copy following this list, so keep it at
  `.rebrew/<name>.jsonl`. Its readers skip unparseable and torn-tail lines, so a
  crash tail rides in the bundle opaque.
- `.rebrew/metadata-journal.toml`, `.rebrew/metadata-replication.toml`, and any
  previous destination under `.rebrew/pgsql-before-transfer/`.
- SQLite `.before-transfer` and `.before-prune` snapshots beside the live
  database (and numbered siblings): the only copies of rows a transfer displaced
  or an `orphans prune`/`drop` deleted.
- Non-SQLite prune snapshots under `.rebrew/prune-snapshots/` (and numbered
  siblings): the only copies of rows an `orphans prune`/`drop` or stale-stub
  prune deleted on TOML/PGSQL.
- `.corrupt` salvage copies beside a managed store (and the database under
  `.rebrew/`): `preserve_corrupt` moved an unparseable store aside before a write
  rebuilt it, so the copy is the only record of the discarded bytes. They ride
  as opaque bytes, never parsed.
- The `verify_baseline.toml` used by `verify --compare`, at the `.rebrew/` root
  or under `.rebrew/targets/<sha256-of-exact-target-name>/`.
- Retained source pre-images in `.rebrew/source-backups/*.orig`, included by
  backup and restore. Shared imports and `rebrew skeleton --force`
  (`*.pre-skeleton.*.orig`) can retain the only copy of the original source
  after success. Climb and qualifier sweeps remove their pre-run copy after a
  clean return; a failed or interrupted run can leave one, and a mid-run backup
  can capture it.
- Coverage snapshots with historical verdicts; import their history before
  retiring them. See [coverage history](COVERAGE_DOCUMENT.md).
- GA resume state under `<output_dir>/ga_runs/` (default `output/`): per-symbol
  `checkpoints/*.json` and champion sources (`best.c`, `<symbol>.best.c`).
  Losing them restarts an hours-long search. An absolute or parent-relative
  `output_dir` (relative to the project root, from any working directory) is not
  carried and `rebrew doctor` names it; copy it separately.
- Off-tree coverage exports (`coverage export --output <absolute path>`):
  the only copy of their retained history. The writer records the resolved
  directory in `.rebrew/coverage-exports.json`; that naming record rides
  in every bundle, so `rebrew doctor`'s Backup readiness check keeps
  naming the export as uncarried after a restore. The export directory
  itself is still not carried: copy it separately or export inside the
  tree.

The bundle also includes regenerable caches: `verify_cache.toml`, root and
per-target `verify_cache.json` sidecars, name maps, scan roles, extern names,
`.rebrew/include-closures.json`, parsed metadata under `.rebrew/metadata-doc/`,
and the FLIRT install record `flirt_sigs/.rebrew-installed.json` (which signature
copies are stock) with the `.sig`/`.pat` bytes under `flirt_sigs/`, gitignored in
scaffolded projects so the bundle is their only off-tree copy. Scan and
parsed-document caches beside a nested `metadata_dir` ride at their nested
paths. The manual copy procedure below gives the equivalent recovery set.

Bundles leave out `.rebrew/replica-state/`, the parsed journal and replication
states keyed by the SHA-256 of their text. Each replicated document's text is
stored once under `content/<sha256>.toml` (about the size of the replicated
stores in total), and content no state names is removed. A missing or
mismatched copy costs one parse.

Compile caches, build outputs and toolchain images are regenerable. Other GA
run-directory contents (candidate populations beyond the checkpoint/champion
files) are not carried. The include-closure sidecar lets `rebrew status` reuse
header search results across processes for absolute search paths. Before using
an entry it checks source and search configuration, re-reads reached headers,
and rechecks missing includes and earlier search directories. Entries are
versioned by rebrew release and include-resolver source, so a changed resolver
rescans; a missing, incompatible or damaged sidecar costs a rescan.

Each `[targets.*].binary` is the non-regenerable reference the project verifies
against. TOML and SQLite backups include existing binaries whose configured paths
are project-relative without a `..` component; absolute and parent-relative
paths are skipped, and `rebrew doctor`'s Backup readiness check warns, naming
each as not carried; back those up separately. A configured project-relative
binary missing at backup time yields a bundle without it (named in a warning);
`rebrew metadata verify-backup` then refuses that bundle naming the binary, and
restore installs the stores with a warning naming the gap. Back the binary up
separately and restore it with the bundle. A carried durable extra that no
longer parses fails the backup before anything is published, except the GA log
and `--collect-pairs` corpora, whose append-only readers skip malformed lines: a
crash-torn tail rides along with a warning.

Back up source trees separately: the backup command does not walk C or Pascal
source directories, and `rebrew doctor`'s Backup readiness check warns while a
configured source tree exists only in-tree (even with a fresh receipt): the
bundle alone does not recover the project. TOML and SQLite bundles include `rebrew-project.toml`;
restore parses and installs it before recovering configured reference binaries
and BinSync state. A SQLite bundle without it needs a separately saved matching
config and manual recovery of those binary/state files. A complete recovery set
is the metadata bundle plus source backups and any reference binaries or BinSync
state the path rules above exclude.

RPO is the last successful backup of the files above; RTO is a file-copy restore
plus `rebrew verify` for the touched target. Rebrew provisions no schedule or
off-host copy: the operator owns the cadence of
`rebrew metadata backup --dir <off-tree>` and the off-tree store, which set the
actual RPO. There is no point-in-time recovery: logical corruption is recovered
by restoring the whole backup set, not by replay. Pass `--keep N` to bound
retention: without it every changed backup publishes a new generation and the
destination grows until it fills (the CLI warns once per run), so a scheduled
job should always carry a keep count. An absolute `coverage export --output`
outside the tree likewise warns at write time: its snapshots (the only copy of
their status history) ride no bundle; the writer records the resolved
directory in `.rebrew/coverage-exports.json` (which rides in bundles) so
`rebrew doctor` keeps naming it uncarried.

A successful `rebrew metadata backup` also writes the in-tree receipt
`.rebrew/backup-receipt.json` (publish instant, backend, file count; nothing
else). `rebrew doctor`'s Backup readiness check warns when no receipt exists, the
last backup is over a week old, or the receipt names a backend other than the
active one (a pre-migration receipt proves nothing about the current store), so a
stopped backup job is visible; a fresh receipt for the active backend keeps it at
`pass`. Only a successful `backup` publish mints a receipt; `verify-backup` (the
read-only drill) never does, so a drill cannot forge fresh-backup evidence for a
store changed since the bundle. The receipt is derived state: never bundled,
and an in-place restore invalidates it (the restored bytes are the bundle's,
which no backup of the current content covers), so a restored tree needs a
new backup before doctor passes. The GA-only
`rebrew match solutions --backup` path deliberately leaves no receipt: it covers
one file, not the stores doctor checks.

The GA log (`.rebrew/ga_runs.jsonl`) is the one append-only durable file with
its own fast path: `rebrew match solutions --backup <dir>` copy-verifies it
byte-for-byte off-tree (refusing an in-tree destination, as
`rebrew metadata backup` does; repeat backups to one directory rotate the
previous copy to a `ga_runs.backup.jsonl.1` sibling rather than overwrite the
only earlier generation). The pruned-key tombstone sidecar rides beside it as
`ga_runs.pruned-keys.backup` and restores with the log, displaced tombstones
preserved like the log; a backup made before the pairing restores the log
alone and leaves live tombstones in place. A `ga_runs.backup.manifest.json`
(size+sha256 per shipped file) rides beside them: `restore_ga_runs` verifies
it before installing, so a truncated or bit-rotted off-host copy refuses
naming the mismatched file instead of installing silently shorter history;
a backup made before the manifest shipped has none beside it and restores
as-is with a warning. `restore_ga_runs` carries malformed lines as-is with a
warning (a crash mid-append tears the tail; readers skip such lines) and keeps
the displaced log as `.before-restore`, rotating an older sidecar to a numbered
sibling (`.before-restore.1`, …) when a later restore displaces different bytes.
GA records are fsynced before `rebrew match run` reports a win. The GA log also
rides in the metadata bundle (see `extra_durable_sources`).

`*.before-restore` sidecars and numbered siblings (what each restore displaced,
rotated rather than overwritten) stay out of the bundle and persist until
explicitly removed; keep prior bundles as off-tree copies. Transfer snapshots are
included: the PostgreSQL TOML snapshots under `.rebrew/pgsql-before-transfer/`
(on TOML/SQLite projects; a pgsql project's own transfer snapshots ride only
in its manual project-file copy, since `rebrew metadata backup` refuses
pgsql)
and the SQLite `.rebrew/rebrew-metadata.sqlite3.before-transfer` snapshots
(`.before-transfer.1`, …), each with numbered siblings, are the only copy of what each
backend migrate replaced. Prune snapshots ride likewise:
`.rebrew/rebrew-metadata.sqlite3.before-prune` on SQLite and
`.rebrew/prune-snapshots/` elsewhere are the only copy of what each prune
deleted.

The configured BinSync state dir (`targets.<name>.binsync_state_dir`, or
`--state-dir` on sync commands) is also durable project state. It is
git-versioned (the plugin commits and rebase-pulls it), and
`rebrew metadata backup` carries it only when its configured path is
project-relative, has no `..` component and exists as a directory; then every
file under it, `.git/` included, is copied and restored. Back up an absolute or
parent-relative state directory separately. Pushing or cloning the state repo
remains a valid second copy. `rebrew doctor`'s Backup readiness check names it
when configured and present.

Every `rebrew metadata backup` bundle carries a manifest
(`rebrew-backup.manifest.json`, beside the SQLite database or inside the TOML
bundle directory) listing each file's size and sha256. Restore verifies the whole
manifest before installing anything, refusing a bundle with a missing or
corrupted listed file. Each run stages and verifies a complete bundle before
publishing. Reusing a destination creates a separate generation, keeping earlier
backups; pass the path the backup command prints to restore that generation.
Generations accumulate one per changed backup, so a scheduled backup should pass
`--keep N` to retain only the newest N beside the canonical bundle (the
just-published one is always kept); otherwise the destination grows until the
backup target fills. Retention never drops below the newest generation (library
callers asking `keep=0` keep one), and an attached prune verifies the kept
generations against their manifests before deleting anything, naming any that
fail and widening retention to the next verifiable generation — so a corrupt
sole fallback is dropped rather than kept while the last good generation is
deleted around it.

A TOML restore replaces each included collection, preserving destination-only
drop-ins as `.before-restore` files and removing them from the active
collection. A TOML backup copies while holding the project-config lock and every
collection lock, so it never captures half a collection write.

A backup never restored is a hypothesis, not a backup: run
`rebrew metadata verify-backup --file <backup>` on a schedule against the newest
bundle (manifest plus every pre-write restore check; installs nothing, leaves no
receipt; nonzero exit / JSON error is the alertable signal). A SQLite bundle from
an earlier release (schema 1 to 14) verifies and restores: checks run on an
in-memory copy upgraded to the current schema (15), and restore installs the
database at the current schema, which an earlier release that reads only
schema 14 or older refuses. The drill needs only the bundle
path, so it runs from any directory, including a fresh host with no project
config (a bundle whose config selects PostgreSQL is refused, never verified: it
never held the documents). Run the full restore procedure against a scratch copy
of the latest bundle (not the live tree) whenever the backup job, backend or
restore command changes, and after any incident losing the live tree.
Rebrew promises no RPO/RTO: data loss is bounded only by how often the operator
runs `rebrew metadata backup` (or commits the TOML stores/sources to git) and
copies the bundle off-host; recovery time is the restore procedure below plus
re-verification. Without point-in-time recovery, logical corruption is recovered
by restoring the newest verified bundle predating it, so the previous generation
matters.

Backup procedure: with no `rebrew` process running (TOML writers hold `.lock`
sidecars, the SQLite writer its own transaction), copy the project tree
excluding `.rebrew/compile_cache/`, `bin/`, `__pycache__/` and any
`-journal`/`-wal` sidecar, but not `output/`: `rebrew metadata backup` carries
only `<output_dir>/ga_runs/` checkpoints and champion sources from it, so keep
that subtree (or copy it separately) and drop the rest of `output/` only once the
run is finished. `rebrew metadata backup --dir` refuses a destination inside the
project tree, which would share the tree's failure domain. For SQLite, prefer
`rebrew metadata backup` for an online copy. A manual single-file copy is safe
only after all connections closed cleanly and no recovery journal or WAL
remains. The writer pins `journal_mode = DELETE` and `synchronous = FULL`
(`apply_writer_pragmas`), so a committed write survives power loss. A database
copied mid-transaction may contain uncommitted changes, and
discarding its journal can prevent recovery: preserve the original database and
sidecars and let SQLite recover them before a new backup. See
[SQLite rollback journals](https://www.sqlite.org/lockingv3.html#the_rollback_journal)
and the [online backup API](https://www.sqlite.org/backup.html). Keep the copy
outside the project directory; the project `.gitignore` excludes the SQLite
database, so git does not back it up. Commit TOML stores and sources to git as
usual, and copy the gitignored `.rebrew/` extras off-host too. Install a verified
bundle with `rebrew metadata restore --file <backup>`. The backup receipt
names the published bundle, and `rebrew doctor` (Backup readiness) re-checks
that bundle's manifest, so a deleted or corrupted bundle warns instead of
passing on receipt age alone. A bundle carries in-tree
`coverage-*.toml` exports (any `--output` dir, including legacy `db/`), TOML
before-transfer destination snapshots beside each store, and the `.rebrew/`
extras above. Never carried, so back them up separately: an absolute `--output`
coverage export, an absolute/parent-relative target binary, and an out-of-tree
BinSync state dir. `rebrew doctor` names all of these under Backup readiness:
the export's resolved directory is recorded in
`.rebrew/coverage-exports.json` (which rides in bundles) when the export runs. A `--collect-pairs` corpus outside `.rebrew/` is also never carried and
no check can name it: keep it at `.rebrew/<name>.jsonl`.

Restore procedure: stop all `rebrew` processes, unpack the backup, confirm
`rebrew-project.toml` selects the backend matching the restored stores
(`backend = "toml"` with the TOML files, `"sqlite"` with
`rebrew-metadata.sqlite3`), then run `rebrew doctor` and
`rebrew verify --target <name>` for one target. For a SQLite copy taken
mid-transaction, follow the journal recovery steps above before a fresh backup,
or restore a verified online backup. A corrupt or wrong-schema database is
refused with `MetadataStorageError`, never silently replaced; restore it from the
backup copy or migrate back to TOML from a TOML backup. `rebrew metadata restore`
refuses to replace a live database it cannot read (it could not preserve it);
move that file aside first.

### PostgreSQL backup and restore

PostgreSQL keeps its documents in the database, so rebrew has no backup command
for it: `rebrew metadata backup` and `restore` reject it rather than copy
inactive local files, the library backup functions refuse a pgsql-selected
config (a bundle would claim stores it never held), and `verify-backup` refuses a
bundle whose config selects PostgreSQL. Back up the database and project files
separately, in this order:

```bash
# 1. Database (the durable documents). --format=custom keeps it
#    restorable with pg_restore into a fresh cluster.
pg_dump --format=custom --file=rebrew-metadata.backup.dump <dsn>
```

Then copy the project files off-tree by the manual procedure above: sources,
`rebrew-project.toml`, reference binaries, `.rebrew/` extras (the `ga_runs`
log, journal/replication sidecars, verify caches, and the
`pgsql-before-transfer/` and prune snapshots — each the only copy of what a
migrate or prune replaced) and any configured source or BinSync directories
outside the project. No `rebrew metadata backup` bundle carries a pgsql
project's extras: the command refuses pgsql outright, so the manual copy
is the only protection those snapshots have.

Create the database and role, then restore the example dump with
`pg_restore --dbname=<dsn> rebrew-metadata.backup.dump` (`psql` for a plain SQL
dump). Install the project files and run `rebrew doctor` and `rebrew verify` as
above. The dump is the only copy of the PostgreSQL documents: keep it off-tree,
and keep the previous dump beside the current one (a restore from a bad dump is
recoverable only from the previous one). No point-in-time recovery here either:
logical corruption is recovered by restoring the whole dump, not by replay.

## Metadata drop-in directories (TOML backend)

Each managed store may split between its optional main TOML and TOML files
directly inside a sibling directory:

| Main file | Drop-ins |
|---|---|
| `rebrew-functions.toml` | `rebrew-functions.d/*.toml` |
| `rebrew-data.toml` | `rebrew-data.d/*.toml` |
| `rebrew-types.toml` | `rebrew-types.d/*.toml` |
| `rebrew-libraries.toml` | `rebrew-libraries.d/*.toml` |

For example, `rebrew-functions.d/game.toml` and `rebrew-functions.d/runtime.toml`
can hold different function records. Each fragment is a complete document in the
store's schema, including `format` and required tables; library settings keep
their schema without a format marker. Names are arbitrary; only direct `.toml`
files are read, in filename order after the main file, ignoring nested
directories and backup files. No config option is needed; `rebrew-project.toml`
is unchanged.

Fragments partition records: duplicate identities are errors even when fields
agree or the VA is spelled differently in hex. Source records are unique by
file/symbol/module or file/module, type records by identity/module, library
settings by field. Library walk-up still selects the nearest directory with
settings.

Edit through the existing CLI and owner APIs. Updates and removals go to the
file holding the record; new records go to the main TOML. Writers keep comments
in existing files, lock the whole collection with the main store's `.toml.lock`,
and write mode 0444. Review digests and live caches include all fragments and
notice added, removed, renamed and edited files. Multi-file
write failures roll back prior files; each replacement is atomic, but the
collection is not a crash-atomic transaction. Keep all fragments in version
control, with the same ownership and earned-STATUS rules as the main stores.

## The four tiers

Managed names below are logical documents; SQLite stores them in
`rebrew-metadata.sqlite3` (consistent copies and recovery sidecars:
[backup and restore](#backup-and-restore)).

| Tier | Stores | Contract |
|---|---|---|
| **Canonical (durable)** | pure C sources, `rebrew-functions.toml`, `rebrew-data.toml`, `rebrew-types.toml`, `rebrew-libraries.toml`, `rebrew-project.toml` | Source/config editable; identity and other non-derivable evidence CLI/API-managed. Optional ADDRESS anchors bind declarations; old inline blocks and earlier schemas are rejected. Derived views rebuild from these plus the binary; recorded history is listed separately below. |
| **Derived, VCS-intended** | `src/<target>/function_structure.json` (discovery inventory), `<target>.def`, `crt_region/*.c`, `src/link_stubs.c`, `src/<target>/bss_padding.c`, `src/<target>/rebrew_globals.h`, `layout/<target>/`, `flirt_sigs/*.pat`, `cmake/toolchain-*.cmake` | Build scaffolding generated from binary-derived facts (`rebrew build layout`, `rebrew binary functions`, `rebrew coverage catalog`, `rebrew build link-stubs`, `rebrew data fix-bss`, `rebrew data header`, signature tools). Commit build-required inputs; regenerate with their owning commands. |
| **Derived, gitignored (build output)** | `snapshots/coverage-<target>.toml`, `bin/<target>/*.bin`, `output/report/` | Build output, rebuildable via `rebrew coverage export --output snapshots/` / `rebrew verify` / `rebrew binary extract show` / `rebrew binary extract batch` / `rebrew coverage report`. `rebrew verify` writes a report only with explicit `--output`; the `--compare` baseline lives beside the selected verify cache ([`rebrew verify`](CLI.md#rebrew-verify)), loads via `rebrew.verify.cache.load_baseline`, and is unchanged by a scoped run or failed comparison gate. |
| **Cache** | `.rebrew/compile_cache/`, `.rebrew/verify_cache.toml` and its legacy JSON sidecar, `.rebrew/include-closures.json`, in-memory file caches | Recompiled or reverified after eviction. Per-target verify caches live under `.rebrew/targets/<sha256-of-exact-target-name>/`. GA search caches candidate results in memory; its native compiler path can also reuse candidate objects across runs. Backup bundles carry these caches when present so a restore skips a full recompile/rescan; a missing or incompatible sidecar costs a rescan. |

When cleaning build output, keep:

- **Search progress.** GA run-directory `checkpoints/*.json` for `rebrew match batch --resume`; `best.c` and `<symbol>.best.c` hold the best sources. Runs default to `output/ga_runs/`, following `[project].output_dir` when configured. `.rebrew/ga_runs.jsonl` keeps winning fingerprints and the most recent non-winning records.
- **Source recovery.** [Source pre-images](#backup-and-restore) until the
  rewrite is verified; after an interrupted search, the logged pre-run copy.
- **Historical coverage.** Older exports may hold status transitions absent from the live project; run `rebrew coverage import-history` before discarding one.

## Who owns which fact

`rebrew-types.toml` is the canonical managed store for stable type identity and
target layout evidence ([ADR 029](adr/029-managed-type-identities.md)).
`types.ID.MODULE` binds a C definition file/name to compiler-checked `size` and
`offsets`, separate `native_size` and `extent` (`allocation` or `stride`),
reviewed `evidence`, `cflags`, and input fingerprints. Only `rebrew types bind`
writes it (locked, atomic, 0444); never hand-edit. Commit it; ignore its
`.lock`. `types check`/lint W031 report stale evidence; `types check --compile`
repeats layout assertions. After reviewing a changed definition/context, rebind
the same ID. Types have no instance address; these records create no game
progress or function/data verdict.

A type record may carry `path_revalidation_required` and a `path_history` of
prior full records. Type checks report such a binding stale without compiling
it; a successful reviewed rebind clears the marker and keeps the history. No
current writer sets these fields. Older Rebrew versions with strict format-1
field validation do not understand them; do not write them in a project still
relying on such a version.

Format-3 `rebrew-functions.toml` holds addressless source evidence under
`source.definitions."metadata-relative/file.c".C_symbol.MODULE` (`source_hash`,
`evidence`); `source.files.FILE.MODULE` records support purposes.
`rebrew source document-assembly` and `source register --support` use the
function-store lock and atomic 0444 writer; commit the store, ignore its
`.lock`. Ordinary function/data comments stay in their existing fields. The
SHA-256 binds the parsed definition text (signature/body/comments) to the
selected target. The review record asserts no compiled reachability and creates
no byte STATUS. Mechanical renames and file moves through the source writers
carry records forward; rename hashes refresh only for evidence current before
the edit (stale stays stale). Other definition edits or unmanaged renames/moves
require clearing the record and re-reviewing. Malformed or stale records warn
through W031 and cannot exempt W020.
See [the CLI contract](CLI.md#rebrew-source-document-assembly).

| Fact | Canonical store | Derived/cached copies |
|---|---|---|
| Function **identity** (which VAs are functions) | registry (`catalog/registry.py`: the discovery inventory `function_structure.json` + exports, minus IAT slots) | the coverage document's `functions` array (the grid is built in-process by `catalog/grid.py` and has no file of its own) |
| Function **size** | stored metadata `SIZE`, the bytes `test` and `verify` compare; the registry's `canonical_size` (`+ size_reason`) is the extent in the inventory | the coverage document's `functions[].size` and the report's table, both through `catalog.loaders.function_size` (precedence rule 4 below) |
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
`match` promotions, or `rebrew prove`'s preliminary whole-function byte check;
a successful symbolic proof records `PROVEN`.
`rebrew diagnose near --fix-blocker` can mark a mismatch `NEAR_MATCHING`.
Intake, `rebrew source document-unmatched`, `rebrew binsync import --create-missing`,
and `rebrew source import-splat` can scaffold `STUB`. Lint never writes STATUS.

The status writer keeps parked `SKIP`, keeps `STUB` against `MISSING_SIZE`
(no body was measured), and protects earned `EXACT`, `RELOC` and `PROVEN` against
tooling failures. An accepted byte verdict replaces `PROVEN`; `force=True`
bypasses the guards. Recording a positive SIZE removes `MISSING_SIZE`.

Blockers are managed by `rebrew blocker set`/`clear`, `rebrew diff --fix-blocker`,
`rebrew diagnose near --fix-blocker` (leaves `blocker_delta` alone), and
`rebrew source document-unmatched`. Tagged edits record `updated_by` and UTC
`updated_at`.

## Write provenance

Both canonical stores record who last changed a fact, and when, as an
`UPDATED_BY` / `UPDATED_AT` pair; every gated writer supplies its own tag.

- **Function store.** `update_source_status` / `update_statuses_batch` stamp on
  status writes; `update_field` and `set_fields` stamp on every other field, so
  a `BLOCKER` / `NOTE` / `CFLAGS` / `GHIDRA` edit names its tool instead of the
  last status writer. A writer passing no tag leaves the stamp alone, so an
  untagged programmatic write is never mistaken for a tool's work.
- **The tag vocabulary is closed.**
  `rebrew.metadata.functions.PROVENANCE_TAGS` lists the nineteen writers (`binsync-import`,
  `blocker`, `cross-import`, `data`, `diff`, `document-unmatched`, `fix-sizes`,
  `import-splat`, `inline-strings`, `intake`, `lint`, `match`, `near-diag`,
  `prove`, `rehome`, `rename`, `skeleton`, `test`, `verify`). A tag outside it
  (a typo or an unlisted tool) is reported by `rebrew lint` (W031).
- **Each store carries a format stamp.** The top-level `format`
  (`rebrew.metadata.document.FUNCTION_FORMAT_VERSION`, currently `3`, for
  functions; `FORMAT_VERSION`, currently `2`, for data) is mandatory. Readers
  and writers reject missing or foreign versions and never silently upgrade.
  W031 also reports malformed metadata.
- **The pair means "last changed", not "last checked".** Setting a field to
  its current value writes nothing, so a `verify --data` re-run finding the same
  data verdict leaves the stamp at the last *change*. Durable measurement
  evidence is the row's `verification` table; the coverage document's
  `verify_results[].verified_at` is a derived view.
- **Deletes leave no tombstone.** `remove_field` / `remove_fields_batch` and
  orphan pruning drop a field or row outright; coverage `history[]` records
  status transitions only. A store needing a removal audit trail gets one
  deliberately (a log the tools append to).
- **Identity paths are gated.** `validate_identity_file` refuses an absolute
  `file` or a `..` segment before storage. Source and compiled-provider
  identities use the distinct resolution roots in the
  [current source contract](#current-source-contract). W034 reports rows written
  before that gate. W035 reports a row whose module matches no target or
  library module (invisible to `status`/`todo`, which filter by module).
- **The store is found by directory, not by search.** Readers get
  `metadata_dir` (plus `reversed_dir` and `shared_dir`) and read what is there;
  no loader walks up for a better copy. A second `rebrew-data.toml` elsewhere is
  not a backup: it answers only for its own directory when a tool is pointed
  there. W036 reports one outside those three directories.
- **Data store.** `set_data_field` / `set_data_fields_batch` stamp the same pair
  with each change, tagged by writer: `verify` (`verify --data` data verdict),
  `rename` (`rebrew source rename` on a global), `data` (`rebrew data set`,
  `move`, `fix-bss`, `mark-literals`, and similar), `lint` (filling a missing
  section). The `verification` table keeps the measurement's producer, input
  digest and time after portable coverage exports are removed and after later
  label/note edits. The coverage document's `verify_results[]` row
  (`verified_at`, `byte_delta`, `diff_lines`, `similarity`, `reg_delta`,
  `effective_match`) is derived; a rebuild only carries it forward.
- **Similarity belongs to the comparison.** Function rows may carry a protected
  `similarity` percentage copied from accepted test/verify evidence; numeric
  alignment counts stay in `verification`, and ordinary setters cannot supply
  it. Live readers omit scores with stale source/header/compiler inputs or
  changed size/compile overrides. It never changes STATUS or matched byte
  accounting; see [the store format](METADATA_FORMAT.md#functions).
- **Status history is durable.** The function metadata owner atomically appends
  `status_history` (`old_status`, `new_status`, `changed_at`, `updated_by`)
  when an existing, nonempty status changes; the initial assignment creates no
  event. It validates, deduplicates, and keeps the newest 10,000 events per
  native identity. Live views and portable documents expose it with each
  identity's `va`; generic setters cannot forge it.
  `rebrew coverage import-history --snapshots <directory>` preserves exported
  events without changing verdicts, bindings, edit stamps or measurement
  evidence; `--dry-run` creates no files or locks.
- **No generation stamp.** The document deliberately has no "written at" field:
  a rebuild of unchanged input must be byte-identical, and a timestamp would
  move on every run. Freshness comes from inputs: live readers fingerprint metadata, inventory, source, binary and link
  inputs; explicit offline readers key their cache on portable document file
  identity. `version` is the schema stamp, not a build stamp.

### External origin and measurement evidence

`UPDATED_BY/AT` stays the last ordinary row change. `verification` separately
records comparison `status`, `writer` (`test` or `verify`), `input_hash`
(SHA256), `measured_at`, and available source/reference/header/compiler
fingerprints. Function evidence is captured before compilation. A linked EXACT
(`rebrew verify --text --raw-link`) adds `linked_image` and `linked_image_hash`
for the raw link measured ([linked EXACT](CLI.md#rebrew-verify)). Data evidence
includes the definition and compared bytes. Repeated identical evidence keeps
its time and does not replace a note editor's stamp; a changed input digest is
recorded even with the same verdict. `measured_at` is the first observation of
that exact evidence, not a heartbeat.

`origins.<native_field>` records the last accepted external value's tool, user
when supplied, snapshot content hash, binary/commit identity when available, and
`value_hash`, distinct from the importing command's `UPDATED_BY` tag. A later
local edit makes that origin historical; sync health reports `stale_origins`
rather than crediting the new value to the earlier contributor. Definition edits
invalidate data STATUS but keep earlier evidence for inspection. Sync health
reports stale measurement evidence independently.

## Precedence rules (who wins on conflict)

1. **Dedicated metadata is the only state source.** Identity is the qualified
   `MODULE.0xVA` row with `file`, `symbol`, `name`, and `kind`. SIZE, CFLAGS,
   STATUS, reconstruction `source`, STRUCT/CALLERS and other state are stored
   there. Optional ADDRESS comments bind exactly the next C declaration.
   Inline state and old block formats fail lint E024 (`--fix` does not migrate
   them). `rebrew source register` validates current anchors and preserves
   stored fields. No compatibility reader ships.
   A function's `name` is its definition name, the identifier its ADDRESS anchor
   binds (optionally `::`- or `.`-qualified); `symbol` is the derived linker
   symbol. Intake's stub defines the record's name, or `fcn_<va>` when the
   stored name is no C identifier, then writes that placeholder into the record,
   keeping the old text in `note` as `earlier name: <text>`; a source-bound
   record whose stored name is no identifier is repaired the same way from the
   anchor's name.
2. **STATUS display precedence in status and todo.** Stored `PROVEN` and
   `SKIP` win; stored `STUB` also wins over a cached `MISSING_SIZE`.
   Otherwise: the selected verify cache's applicable
   verdict, then the ordinary stored status, then `STUB` for a sourced binding
   with neither. Offline coverage uses the portable document.
3. **Per-function > per-library > per-module preset > project** for CFLAGS;
   toolchain resolves per-function > per-library > project
   (`resolve_compile_overrides`).
4. **SIZE precedence**: compile contract = stored metadata `SIZE`.
   Coverage and the HTML report use it too: for a matched function always,
   for any other one when the inventory's extent is not shorter. The
   inventory sizes a row without a stored `SIZE`. A library function takes
   the larger of the two.
5. **Shared-tree scoping**: one `rebrew-functions.toml` holds qualified rows
   for every target at a metadata root. Shared C definitions may bind one row
   per target (optional stacked ADDRESS anchors). Library headers carry no
   inventory state: readers use managed LIBRARY rows naming the header, scoped
   to the active target and configured libraries. A compiled-source provider
   binding beats a header declaration. Same-VA identities in different modules
   stay separate.
6. **Library attributions are not progress**: `kind = "LIBRARY"` rows and
   rows whose module is in `targets.<name>.external_libs` tally into
   `library_identified`, outside the EXACT/RELOC progress table and its
   denominators (which measure how much of this binary's code is reversed).

## Sync stores (external)

- **BinSync state dir** (the field-level sync interchange): `functions/*.toml`, `global_vars.toml`, `structs/*.toml` carry
  BinSync-native fields (name, prototype, size, notes, globals, structs);
  `rebrew sync push --state-dir D` exports, `rebrew sync pull --state-dir D`
  imports; raw local artifacts use `rebrew binsync export` / `rebrew binsync import`.
  The BinSync Ghidra plugin relays the state to/from Ghidra. STATUS
  (comparison-earned) and CFLAGS (compiler inputs) are NOT in the state; they
  stay local in `rebrew-functions.toml`. Shared field ownership and
  reconciliation: [BINSYNC_INTEGRATION.md](BINSYNC_INTEGRATION.md).
- **Ghidra** (ReVa MCP): only structural ops the state dir cannot express
  (`rebrew sync create-functions`, `rebrew sync bookmarks`, `rebrew sync pull-data`).
  `src/<target>/function_structure.json` and `ghidra_data_labels.json` are
  Ghidra exports used as **registry inputs** (not sync outputs).
- **shared signature directory** (`REBREW_FLIRT_SIGS_DIR`
  overrides): standard-library `.sig`/`.pat` signatures and `sigs/index.json`,
  merged at load time with the project's `flirt_sigs/` (a project file at the
  same path relative to `sigs/` wins). Read-only external input like the
  recompile-toolchains checkout, not a project store.

## Layout package lifecycle

`rebrew build layout` writes the reference-derived package under
`layout/<target>/` (`rebrew-layout.toml`, `*.hex` byte files); commit it and
regenerate when the reference changes. `--layout-config` prints the standalone
layout document; `--link-config` prints reference-derived values for the
project's `[link]` table.
`rebrew build postlink <built.dll> --layout <dir> --output <normalized.dll>`
normalizes a copy using the recorded bytes. Keep the raw image for
[linked verification](MATCH_TYPES.md#linked-exact).

## Store formats

Managed function, data, type, and library settings are logical TOML documents
stored in TOML files, SQLite, or PostgreSQL per the
[selected backend](#storage-api-and-backend-selection).
`rebrew-project.toml`, portable coverage exports, verification caches, and
verification baselines are TOML files. Other artifacts have their own formats.

| File | Owner of the format |
|---|---|
| `compile_commands.json` | clang's compilation database |
| `objdiff.json` | objdiff's project file |
| `sigs/index.json` (FLIRT pack) | the signature pack that ships it |
| `src/<target>/function_structure.json`, `ghidra_data_labels.json`, `ghidra_switchdata.json` | the Ghidra scripts that export and re-import them |
| `.rebrew/ga_runs.jsonl` | Append-only GA history (`rebrew.matcher.solutions`); keeps winning fingerprints, prunes older non-winning records. See [backup and restore](#backup-and-restore). |
| `.rebrew/ga_runs.pruned-keys` | Pruned-loss tombstones (`rebrew.matcher.solutions`): one canonical-JSON run-key per line so a replayed pruned loss stays dropped. See [backup and restore](#backup-and-restore). |
| `.rebrew/*.jsonl` (`--collect-pairs`) | Append-only source/binary training pairs (`rebrew.matching.ga`); each record is fsynced before the run advances; readers skip unparseable and torn-tail lines. See [backup and restore](#backup-and-restore). |
| `.rebrew/sync/*.toml` | Binary-scoped integration baselines. See [baseline and freshness](#integration-baseline-and-freshness). |
| declib BinSync state files | declib |

"One source of truth" covers rebrew-owned state: one store per fact, no cache
that can disagree with it. A format another program reads stays put until that
program changes with it.

## Rules for new stores

1. Decide the new store's *tier* first. If it derives from existing canonical
   data, it is Derived or Cache and should be buildable from one command, never hand-edited.
2. One parser per file format; never hand-roll another. Shared parsers:
   `catalog/loaders.py` (discovery inventory, rizin `afl`) and
   `rebrew/metadata/document.py` (`load_metadata_doc`, `parse_metadata_doc`);
   the collection transaction is `metadata.storage.metadata_write_lock`.
3. Canonical-store writes go through the gated APIs:
   `update_source_status` / `update_statuses_batch` (STATUS),
   `update_field` / `remove_field` (function metadata, incl. `rebrew blocker`
   for BLOCKER), `set_data_field` / `set_data_fields_batch` (data metadata;
   keys limited to `DATA_METADATA_FIELDS`, STATUS to `DATA_STATUSES`
   ([data verdicts](METADATA_FORMAT.md#data)), so a function-only field such as BLOCKER raises), `rebrew library set`
   (library overrides). **Do not hand-edit `rebrew-functions.toml`,
   `rebrew-data.toml`, `rebrew-types.toml`, or `rebrew-libraries.toml`**:
   writers lock through `metadata_write_lock` and persist through
   `metadata_store(path).write(...)`; the TOML backend replaces files with
   `atomic_write_locked`.
   `rebrew-project.toml` is a store too: every writer (`lint --fix` dropping a
   `cflags_presets` key, a splat import patching `[targets.<name>].arch`, the
   intake arch rewrite, `rebrew toolchain install-wibo`) holds
   `rebrew.config.project_toml_lock` across the whole read, edit, and write.
   Each edits one key of a wholesale-parsed document, so an unlocked writer
   silently drops a concurrent writer's key.
   No module-less metadata keys: writers raise on an empty module (a bare
   `0xVA` key was once writable but never readable).
4. Caches must be invalidation-correct (stat- or content-keyed) and written
   with the shared `atomic_write_text` / `metadata_write_lock` machinery
   (tool-owned TOML uses `atomic_write_locked`, keeping mode 0444).
   `write_coverage_toml` holds `_coverage_write_lock` across validation and
   replacement of an explicit export. Malformed existing snapshots and
   unimported historical events block overwrite, preserving old evidence;
   import the events through the metadata owner before re-exporting. Live
   reads never write snapshots or take writer locks.
5. Generated scaffolding that must survive without `original/` (layout
   package, `.def`, `crt_region/`, `link_stubs.c`, toolchain files) is
   **VCS-intended**: derive once, commit, rebuild only on binary change, with
   an idempotent generator (re-runs on an unchanged binary are no-ops).

## Integration baseline and freshness

`.rebrew/sync/<identity>.toml` is a project-local integration sidecar. Its
identity scopes it to the state directory and target module; its binary hash
blocks acknowledgements from a different image. It stores the normalized values
last observed equal after successful application. It is not authoritative:
deleting it loses automatic three-way decisions, not names or evidence.

Push, pull and `binsync diff --json` share the native field rules in
`rebrew.metadata.functions.SYNC_FIELD_RULES`. STATUS, compiler flags and
verification evidence are not integration fields; function SIZE is export-only.
Names and prototypes compare separately; prototype pulls update the actual C
definition through the AST, and type updates require an unambiguous existing
definition.

With a baseline: local-only change = pending push, remote-only = pending pull,
equal values are acknowledged without rewriting, differing changes on both sides
are conflicts. Push preserves incoming/conflicting values; pull keeps unresolved
fields until explicit `--accept-binsync` or `--accept-local`. Failed
applications and previews never acknowledge. Omitted remote fields or removed
functions are reported as `deletion_required`; absence never permits erasing
local work or resurrecting the remote object. Explicit local clears and
`--clean` exports remain deliberate outgoing removals.

`manifest.toml` carries `metadata_schema`, `input_hash` of the canonical native
projection (excluding timestamps and verification stamps), and `content_hash`
over artifact paths and contents, beside the export time and binary identity.
`health` in diff/push/pull JSON explains pending pushes/pulls, conflicts,
missing baselines, removals, changed inputs or artifacts, stale origins and
evidence, and blocking binary/schema mismatches. An unchanged export preserves
artifact, manifest and baseline mtimes. Watch mode refreshes its input paths so
new sources and types, data metadata, config, binary, and remote state changes
trigger reconciliation.

## Current source contract

Store formats, row fields and the `source consolidate` migration are in
[METADATA_FORMAT.md](METADATA_FORMAT.md); ADDRESS anchor syntax and
`rebrew source register` are in [ANNOTATIONS.md](ANNOTATIONS.md) (decision:
[ADR 030](adr/030-address-only-source.md)). BinSync manifests keep schema 2:
synchronized field records did not change when the local function container
gained its addressless source section.

Source `file` identities are exact paths relative to the resolved metadata
root, inside which configured source directories must resolve
([configuration rule](CONFIG.md#what-the-config-loader-provides)). Compiled
LIBRARY providers explicitly use the project root. Source readers and
file-index helpers share that distinction; their optional `project_root`
keyword passes known configuration context without another project lookup.
Standalone reads resolve the enclosing project from the metadata directory,
never CWD. No suffix/basename matching. Contradictory address anchors fail
rather than inherit the managed provider's verdict.

Data storage relationships use managed `storage_kind` (`object`, `alias`,
`literal`, `span`, `import`), `backing` (the allocating global), and `link_symbol`
(the exact verified native symbol), written through `rebrew data set --storage-kind`,
`--backing`, `--link-symbol`, or `set_data_fields_batch`. They record
provenance, not a byte verdict; recording them does not verify storage.

Non-verdict data edits use `rebrew.metadata.data.patch_data_fields_batch`: it
normalizes and validates all fields, merges equal repetitions, rejects
contradictions and reports `input_digest`. A dry run takes no writer lock and
creates no artifacts. Apply can require that digest, rechecked under the same
metadata write lock. Identity/definition/placement changes remove current
`status` but keep `verification`; notes and unchanged fields keep the verdict.


Reviewed source identity changes use `metadata.binding_history.change_source_binding`.
The managed `binding_history` array keeps prior identities with their last
measured status/verification; generic setters cannot edit it. Retirement removes
the current source claim and verdict, keeping the native row/size and all
evidence. Only a reviewed rebind reactivates a retired row; delayed comparisons,
ordinary registration and historical ADDRESS comments cannot promote or
resurrect it. A replacement drops its own current verdict; an explicit existing
counterpart is validated and left unchanged. Automatic pruning preserves
binding history.

`catalog.inventory.repair_inventory_extents` edits only selected native
inventory sizes. Its complete-input digest and one-publication batch are
independent of function/data metadata; boundary evidence earns no comparison
verdict.

### Library section evidence

`library_sections` (written only by `rebrew library adopt --section`) lists the
archive code sections a symbol-less `LIBRARY` row was tiled from. Each entry has
int `offset` (from the row's VA), `size` (bytes inside the row), `section`
(1-based COFF section number) and str `object` (`lib:member`) and `name`
(section name, for example `.text$x`). A later adopt of the same VA by symbol
removes it.

### Reviewed native library identity

`metadata.native_identity.record_native_identity` writes `native_identity`
after `native_review.review_native_identity` proves the complete compiled
function, typed fixups and compiler-literal values; generic field writers cannot
forge or remove it. The binary-bound receipt records the exact symbol, complete
size, object hash, named dependencies, current source claim, reason and UTC
review time. Resolver reads validate it against the current
binary/claim/size/dependencies; stale receipts stay as historical evidence but
give no trusted name. Library attribution and selected build providers do not
by themselves establish this identity.

The callee map keeps conflicting function names as `rebrew.compare.coff_reloc.AMBIGUOUS_VA`
(a negative non-address), distinct from an absent/unidentified symbol. An
ambiguous operand fails both tolerant and strict comparison and reports
`AMBIGUOUS` without failing construction of the whole target catalog. The
symbol resolver never exposes the sentinel as a relocation destination.
