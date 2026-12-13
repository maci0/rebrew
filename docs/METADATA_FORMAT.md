# Rebrew Metadata Format

Canonical metadata is function format 3 and data format 2; the default TOML
backend stores these logical documents under `cfg.metadata_dir`
([backend selection](METADATA.md#storage-api-and-backend-selection) covers SQLite
and PostgreSQL). Optional source anchors default to ADDRESS comments
([source addresses](ANNOTATIONS.md): syntax, configuration). Ordinary readers
reject old inline blocks and older metadata formats. Explicit
`source consolidate` upgrades reviewed format-2 function/source stores: preview
with `--dry-run --json`, then apply with its `--expected-digest`.

Edit only through the CLI or owner APIs, which validate, lock, and persist via
the selected backend; never hand-edit. TOML and SQLite use mode 0444 at rest,
PostgreSQL database permissions. Examples show managed output.

## Functions

```toml
format = 3

["SERVER.0x10001000"]
file = "src/tick.c"
symbol = "_tick"
name = "tick"
kind = "FUNCTION"
size = 32
cflags = "/O2 /Gd"
status = "STUB"
blocker = "needs structure layout"
```

Keys are qualified `MODULE.0xVA` identities, unique after Unicode/module and
hex-address normalization. Missing modules, duplicate spellings, unknown fields
and the retired `marker_type` field are rejected. Tools emit zero-padded
addresses; an existing qualified spelling is updated in place. `file` is
relative to the metadata root for ordinary source bindings and to the project
root for compiled library providers; a row can lack a file until a provider is
established. See the [source contract](METADATA.md#current-source-contract).

Identity fields are `file`, `symbol`, `name`, `kind`. Classification is
independent of comparison state: library origin is `kind = "LIBRARY"`; the linked
provider is verified separately. Function state includes `size`, `cflags`,
`toolchain`, `status`, `blocker`, `blocker_delta`, `note`, `ghidra`, `analysis`,
`skip`, `source`, `struct`, `callers`, `globals`, `locals`, `comments`, and
`prove_constraints`. Evidence and provenance fields (`verification`,
`similarity`, `status_history`, `binding_history`, `native_identity`,
`moved_from`, `origins`, `updated_by`, `updated_at`) have their own writers.
`moved_from` names the file a row's last `source rehome` left; no other
writer sets it.
`source = "naked"` records an assembly reconstruction, never a source comment.
`METADATA_FIELD_TYPES` in `rebrew.metadata.functions` owns the field shapes.

`rebrew source register` records current declaration-bound identities, leaving
existing fields and verdicts intact. `record_function_identity` and
`record_function_rows` are the Python identity writers. `update_field`,
`remove_field` and batch forms edit ordinary state. STATUS writes go only through
`update_source_status` / `update_statuses_batch`. Byte-match STATUS is earned
by comparison. Whole-function `prove` records `EXACT` or `RELOC` for an
already-matching object, or `PROVEN` after symbolic equivalence.
`diagnose near --fix-blocker` can record `NEAR_MATCHING`. Intake,
`rebrew source document-unmatched`, `rebrew binsync import --create-missing`,
and `rebrew source import-splat` scaffold `STUB`. `EXACT` and `RELOC` are
byte matches. The next accepted byte verdict replaces `PROVEN`. Parked
`SKIP` and unfinished `STUB` retain their documented writer rules.

`similarity` is an optional numeric percentage in `[0, 100]`, zero included.
Only the locked test/verify verdict writer sets it, copying
`verification.similarity` when it accepts the comparison; generic setters and
removers refuse it. An accepted status write without a verification score clears
it; retiring or replacing a source binding clears the current score but keeps it
in binding history. Source, header, compiler, size and flag changes make the
score stale, and live readers omit stale measurements until reverified.

The supporting non-negative integer counts (`aligned_pairs`,
`target_instructions`, `candidate_instructions`, `hunks`) stay in `verification`.
Similarity is diagnostic: it never promotes STATUS or contributes matched bytes.
Status JSON exposes `similarity` keyed by status, with `count` and `mean` in
percent. Catalog and coverage use the existing `similarity` field on a `[0, 1]`
scale, durable receipts included when the delete-safe verify cache is absent.
BinSync exports neither STATUS nor similarity.

## Data

```toml
format = 2

["SERVER.0x10025000"]
file = "src/tables.c"
kind = "DATA"
name = "lookup"
type = "const unsigned char[256]"
size = 256
section = ".rdata"
status = "UNCHECKED"
storage_kind = "object"
```

The data store uses the same qualified key algebra. It owns `file`, `kind`,
`name`, `type`, `size`, `section`, `note`, `status`, `storage_kind`, `backing`,
`link_symbol`, and the evidence/stamp tables below. Classifications are DATA,
GLOBAL, STRING and VTABLE; an unspecified kind is an ordinary DATA row.
`storage_kind` is `object`, `alias`, `literal`, `span`, or `import`. An interior
address is a view into its backing object, not another allocation. Extern
declarations are declarations or users, not storage owners.

`record_data_rows`, `set_data_field`, `set_data_fields_batch` and the `rebrew data`
commands own edits. Definition, identity, placement and classification changes
invalidate the current verdict but keep historical comparison evidence; no-op
edits and notes preserve it. `rebrew data move` changes a row's address and drops
its verdict, keeping the previous comparison evidence, and stamps
`moved_from` with the source address so a rerun of the same move converges
instead of failing on the vanished row (a move whose `moved_from` names a
different address is refused as a mistype). Update or remove a
conflicting ADDRESS anchor before moving the row.

Data verification has its own verdicts (EXACT, VERIFIED, DISPLACED, DRIFT,
UNCHECKED), independent of function matches. EXACT includes checked placement;
VERIFIED records byte agreement without placement proof. Overlapping initialized
spans count once; BSS is excluded from file-byte verification. Coverage documents and dashboards never establish owners.

## Evidence and edit stamps

Function and data rows may carry `origins` (accepted external fields and their
source facts), `verification` (comparison inputs, status, writer, input hash and
measurement time), `updated_by`, and `updated_at`, as independent facts. An
ordinary edit must not rewrite an imported field's origin or pose as a fresh
comparison. Previews and failed integration syncs never advance the
binary-scoped baseline. See [BinSync reconciliation](BINSYNC_INTEGRATION.md).

## Source purposes and assembly evidence

```toml
format = 3

[source.definitions]

[source.files."src/link_shims.c".SERVER]
purpose = "retains the reviewed native link layout"
```

`rebrew-functions.toml` holds a reserved `source` table with `definitions` and
`files`. `source.files` stores a non-empty target-scoped purpose for support code
without a native VA; write it with `rebrew source register FILE --support "reason"`
or `set_source_file`.

Assembly records live under `source.definitions.<file>.<symbol>.<module>`, with
exactly `source_hash` and `evidence`. They identify reviewed original assembly by
file, C definition, target, and SHA-256 of the full definition (signature
included), and carry no comparison verdict. Write them with
`rebrew source document-assembly` or the provenance owner API. Rename/move
writers retarget both kinds of source records.

Full store map: [metadata ownership](METADATA.md). Breaking source/format
decision: [ADR 033](adr/033-consolidated-source-evidence.md).
