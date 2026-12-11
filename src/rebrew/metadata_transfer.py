"""Reviewed transfer of managed metadata between storage backends."""

lazy import contextlib
lazy import hashlib
lazy import json
lazy import logging
lazy import tempfile
lazy import unicodedata
lazy from functools import partial
lazy from pathlib import Path
lazy from typing import Any

lazy import tomlkit

lazy from rebrew.c_syntax.type_metadata import validate_type_document
lazy from rebrew.config import ProjectConfig, project_toml_lock
lazy from rebrew.metadata.data import DATA_METADATA_FIELDS
lazy from rebrew.metadata.document import (
    FUNCTION_FORMAT_VERSION,
    metadata_format,
    parse_metadata_doc,
    parse_metadata_key,
)
lazy from rebrew.metadata.functions import (
    FUNCTION_IDENTITY_FIELDS,
    METADATA_FIELDS,
    validate_library_document,
)
lazy from rebrew.metadata.storage import (
    MetadataStore,
    available_metadata_backends,
    metadata_store,
    project_metadata_stores,
)
lazy from rebrew.utils import (
    atomic_write_bytes,
    atomic_write_text,
    file_bytes_equal,
    load_toml_for_write_strict,
    sha256_file,
)

logger = logging.getLogger(__name__)

#: Suffix beside the inactive destination holding its pre-transfer bytes.
DESTINATION_SNAPSHOT_SUFFIX = ".before-transfer"


def _resolve_prepare_stores(
    stores: Any,
    destinations: Any,
    *,
    discover_source: Any,
    discover_destination: Any,
) -> tuple[Any, Any]:
    """Prefer caller-supplied store lists; discover only when a side is missing.

    The write path discovers each backend once and passes the lists through
    lock / digest / snapshot / obsolete. Rediscovering inside prepare would
    walk the tree again and could disagree with the locked set.
    """
    resolved_source = discover_source() if stores is None else stores
    resolved_destination = discover_destination() if destinations is None else destinations
    return resolved_source, resolved_destination


if __debug__:

    def _check_resolve_prepare_stores_prefers_supplied() -> None:
        sentinel_source = (object(),)
        sentinel_dest = (object(),)

        def _boom_source() -> tuple[Any, ...]:
            raise AssertionError("must not rediscover source stores")

        def _boom_dest() -> tuple[Any, ...]:
            raise AssertionError("must not rediscover destination stores")

        got_source, got_dest = _resolve_prepare_stores(
            sentinel_source,
            sentinel_dest,
            discover_source=_boom_source,
            discover_destination=_boom_dest,
        )
        if got_source is not sentinel_source or got_dest is not sentinel_dest:
            raise AssertionError("resolve_prepare_stores did not keep the supplied store lists")

        discovered_source = (object(),)
        discovered_dest = (object(),)
        got_source, got_dest = _resolve_prepare_stores(
            None,
            None,
            discover_source=lambda: discovered_source,
            discover_destination=lambda: discovered_dest,
        )
        if got_source is not discovered_source or got_dest is not discovered_dest:
            raise AssertionError(
                "resolve_prepare_stores did not use discovery when lists were absent"
            )

    _check_resolve_prepare_stores_prefers_supplied()


def validate_store_document(path: Path, doc: dict[str, Any]) -> None:
    """Apply the existing owning schema before transferring durable records."""
    match path.name:
        case "rebrew-functions.toml":
            metadata_format(path)
            parse_metadata_doc(
                doc,
                known_fields=METADATA_FIELDS | {key.upper() for key in FUNCTION_IDENTITY_FIELDS},
                version=FUNCTION_FORMAT_VERSION,
                deepcopy=False,
            )
        case "rebrew-data.toml":
            parse_metadata_doc(doc, known_fields=DATA_METADATA_FIELDS, deepcopy=False)
        case "rebrew-types.toml":
            validate_type_document(doc)
        case "rebrew-libraries.toml":
            validate_library_document(path, doc)
        case _:
            raise ValueError(f"unsupported metadata store {path}")


def _stores(cfg: ProjectConfig, backend: str | None = None) -> tuple[MetadataStore, ...]:
    return project_metadata_stores(cfg.root.resolve(), backend=backend, recursive=True)


def reconcile_metadata(cfg: ProjectConfig, *, dry_run: bool = False) -> dict[str, Any]:
    """Reconcile configured read/write replicas without changing backend selection."""
    from rebrew.metadata.replication import RoutedStore

    selected = metadata_store(cfg.root.resolve() / "rebrew-functions.toml")
    if not isinstance(selected, RoutedStore):
        raise ValueError("configure multiple metadata read_backends/write_backends to reconcile")
    return selected.reconcile(dry_run=dry_run, validate=validate_store_document)


def adopt_restored_replicas(cfg: ProjectConfig, backend: str) -> bool:
    """After restoring *backend*'s stores, make every other configured replica equal to them.

    Without this the replicas the restore did not touch keep their later
    state, which reconciliation then prefers over the restored one. Returns
    False when the project has no replicated backends or *backend* is not one
    of them.
    """
    from rebrew.metadata.replication import RoutedStore

    selected = metadata_store(cfg.root.resolve() / "rebrew-functions.toml")
    if not isinstance(selected, RoutedStore) or backend not in selected.factories:
        return False
    selected.adopt(backend)
    return True


#: The stores whose records are keyed MODULE.0xVA; module scoping drops the other modules' records from these.
MODULE_KEYED_STORES = frozenset({"rebrew-functions.toml", "rebrew-data.toml"})


def scope_metadata_to_module(cfg: ProjectConfig, module: str) -> int:
    """Remove every function and data record of a module other than *module*; return how many were removed.

    A project imported for one target keeps that target's own records (its
    ``MODULE.0xVA`` keys) and every record without a module key, such as the
    format stamp; the type and library stores are unchanged.  Each store is
    read without its formatting (a format-preserving parse of a whole-game
    store costs most of an import), the records kept are validated with the
    owning schema, and the store is rewritten through its backend under the
    project and store locks.
    """
    root = cfg.root.resolve()
    # Module keys are almost always ASCII (SERVER, GAME); ASCII is already NFC.
    module = module if module.isascii() else unicodedata.normalize("NFC", module)
    removed = 0
    with project_toml_lock(root):
        for store in _stores(cfg):
            if store.path.name not in MODULE_KEYED_STORES:
                continue
            with store.transaction():
                doc = store.read("module scope")
                kept = {
                    key: value
                    for key, value in doc.items()
                    if (parsed := parse_metadata_key(key)) is None or parsed[0] == module
                }
                if len(kept) == len(doc):
                    continue
                validate_store_document(store.path, kept)
                store.write(kept, "module scope")
                removed += len(doc) - len(kept)
    return removed


def _input_digest(
    stores: tuple[MetadataStore, ...], destinations: tuple[MetadataStore, ...], config: Path
) -> str:
    """The digest a migration pins: every source and destination snapshot and the project config."""
    inputs = {f"source:{store.path}": store.digest() for store in stores}
    inputs.update({f"destination:{store.path}": store.digest() for store in destinations})
    inputs[str(config)] = sha256_file(config)
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode("utf-8")).hexdigest()


def migration_input_digest(cfg: ProjectConfig, backend: str) -> str:
    """The ``input_digest`` a preview of migrating to *backend* would report, without reading any store's records.

    A caller that needs no preview report pins a migration with it
    (``expected_digest``) for the cost of hashing the stores' bytes.
    """
    root = cfg.root.resolve()
    return _input_digest(_stores(cfg), _stores(cfg, backend), root / "rebrew-project.toml")


def migrate_metadata(
    cfg: ProjectConfig, backend: str, *, dry_run: bool = False, expected_digest: str | None = None
) -> dict[str, Any]:
    """Copy validated documents, then select the destination; retain the source unchanged."""
    if backend not in available_metadata_backends():
        raise ValueError(f"unknown metadata backend {backend!r}")
    from rebrew.metadata.replication import RoutedStore

    if isinstance(metadata_store(cfg.root / "rebrew-functions.toml"), RoutedStore):
        raise ValueError("use metadata reconcile for a project with multiple configured backends")
    root = cfg.root.resolve()
    config_path = root / "rebrew-project.toml"

    def prepare(
        stores: tuple[MetadataStore, ...] | None = None,
        destinations: tuple[MetadataStore, ...] | None = None,
    ) -> tuple[
        tuple[MetadataStore, ...],
        tuple[MetadataStore, ...],
        list[tuple[Path, dict[str, Any]]],
        dict[str, Any],
    ]:
        source = metadata_store(root / "rebrew-functions.toml").name
        metadata_format(root / "rebrew-functions.toml")
        # Callers that already walked the tree (write path below) pass the
        # lists through so lock / digest / snapshot / obsolete share one
        # discovery per backend instead of rediscovering four times.
        stores, destinations = _resolve_prepare_stores(
            stores,
            destinations,
            discover_source=lambda: _stores(cfg),
            discover_destination=lambda: _stores(cfg, backend),
        )
        digest = _input_digest(stores, destinations, config_path)
        if expected_digest is not None and digest != expected_digest:
            raise ValueError("metadata inputs changed since preview; review a new preview")
        documents = []
        for store in stores:
            doc = store.read(
                "metadata transfer",
                validate=partial(validate_store_document, store.path),
                roundtrip=True,
            )
            documents.append((store.path, doc))
        if _input_digest(stores, destinations, config_path) != digest:
            raise ValueError("metadata changed while preparing transfer; retry")
        return (
            stores,
            destinations,
            documents,
            {
                "source": source,
                "backend": backend,
                "experimental": backend in {"sqlite", "pgsql"},
                "stores": [str(path.relative_to(root)) for path, _doc in documents],
                "removed_destination_stores": [
                    str(store.path.relative_to(root))
                    for store in destinations
                    if store.path not in {path for path, _doc in documents}
                ],
                "input_digest": digest,
                "dry_run": dry_run,
                "changed": source != backend,
            },
        )

    # A preview, or a migration onto the selected backend, only reports. A transfer reads its
    # sources once, under the locks it writes with: each format-preserving read is a full parse.
    if dry_run or metadata_store(root / "rebrew-functions.toml").name == backend:
        return prepare()[3]
    # Discover each backend's stores once: ``project_metadata_stores(..., recursive=True)``
    # walks the tree; lock, prepare, snapshot and obsolete all share these lists.
    source_stores = _stores(cfg)
    destination_stores = _stores(cfg, backend)
    with project_toml_lock(root), contextlib.ExitStack() as locks:
        for store in sorted(
            {store.location: store for store in source_stores}.values(),
            key=lambda store: str(store.location),
        ):
            locks.enter_context(store.transaction())
        _, destinations, documents, report = prepare(source_stores, destination_stores)
        if not report["changed"]:
            return report
        destination = metadata_store(root / "rebrew-functions.toml", backend=backend, root=root)
        # Copy the inactive destination first: a transfer is the one deliberate
        # mass-replace of durable metadata, and this copy is the only record of
        # the replaced bytes. Written atomically and verified; a failed copy
        # aborts before any write.
        if backend != "pgsql":
            _snapshot_destination(root, backend, destinations)
        with destination.transaction():
            if backend == "pgsql":
                _snapshot_destination(root, backend, destinations)
            current_paths = {path for path, _doc in documents}
            for obsolete in destinations:
                if obsolete.path not in current_paths:
                    obsolete.remove()
            for path, doc in documents:
                target = metadata_store(path, backend=backend, root=root)
                target.write(doc, "metadata transfer")
                if target.read("metadata transfer") != dict(doc):
                    raise ValueError(f"metadata transfer verification failed for {path}")
        # A failed transfer never changes the active backend. Inactive copies
        # remain safe to retry; source metadata is never deleted.
        config = load_toml_for_write_strict(config_path, "project configuration")
        config.setdefault("metadata", {})["backend"] = backend
        atomic_write_text(config_path, tomlkit.dumps(config))
    return report


def _snapshot_destination(
    root: Path, backend: str, destinations: tuple[MetadataStore, ...]
) -> None:
    """Copy the inactive destination's bytes beside it before a transfer.

    For the SQLite backend the copy is a consistent backup-API snapshot of
    the whole database (a file copy can be torn mid-transaction); for TOML
    it is the store's own snapshot bytes. Raises on a failed copy so the
    caller aborts before any destination write.
    """
    if backend == "sqlite":
        from rebrew.metadata.sqlite import DATABASE_FILENAME, snapshot_metadata_database

        location = root / DATABASE_FILENAME
        if not location.is_file():
            return
        sqlite_snapshot = root / ".rebrew" / (DATABASE_FILENAME + DESTINATION_SNAPSHOT_SUFFIX)
        # Staged in a scratch directory beside the snapshot, so a crash never
        # half-writes it. A verified copy is installed only when stored rows
        # differ: rerunning the same transfer is a no-op; a different existing
        # snapshot is rotated aside first so the first transfer's displaced
        # copy survives. The database copy holds every store; no per-store copy.
        import sqlite3

        def _rows(db: Path) -> str | None:
            # Streamed digest, O(1) memory (fetchall() held both databases'
            # texts just to compare; parity with sqlite.py _snapshot).
            digest = hashlib.sha256()
            try:
                with contextlib.closing(
                    sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=30)
                ) as conn:
                    for path, content in conn.execute(
                        "SELECT path, content FROM metadata_documents ORDER BY path"
                    ):
                        digest.update(str(path).encode())
                        digest.update(b"\0")
                        digest.update(str(content).encode())
                        digest.update(b"\0")
            except sqlite3.Error as exc:
                # An unreadable snapshot must not silently read as absent
                # (the caller would install over it as fresh). Log it;
                # ``None`` still forces the safe reinstall.
                logger.warning("cannot read destination snapshot rows from %s: %s", db, exc)
                return None
            return digest.hexdigest()

        sqlite_snapshot.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="rebrew-snapshot-", dir=sqlite_snapshot.parent
        ) as staging:
            # Single-file snapshot, not the off-tree backup bundle: staging
            # sits inside the tree by design (D-engines10-1003).
            dest = snapshot_metadata_database(root, Path(staging) / DATABASE_FILENAME)
            payload = dest.read_bytes()
            recorded = _rows(sqlite_snapshot) if sqlite_snapshot.is_file() else None
            copied = _rows(dest)
            if recorded is not None and copied is not None and recorded == copied:
                return
            if sqlite_snapshot.is_file():
                _rotate_snapshot(sqlite_snapshot, sqlite_snapshot.read_bytes())
            atomic_write_bytes(sqlite_snapshot, payload, mode=0o444)
            if not file_bytes_equal(sqlite_snapshot, payload):
                raise ValueError(
                    f"metadata destination snapshot verification failed for {sqlite_snapshot}"
                )
        return
    for store in destinations:
        data = store.snapshot()
        if data is None:
            continue
        target = (
            root / ".rebrew" / "pgsql-before-transfer" / store.path.relative_to(root)
            if backend == "pgsql"
            else store.location.with_name(store.location.name + DESTINATION_SNAPSHOT_SUFFIX)
        )
        # Keep every displaced copy. Rerunning the same transfer (destination
        # holds the recorded bytes) is a no-op; displacing different bytes
        # rotates the current snapshot aside first, since the sidecar is the
        # only copy of what a transfer replaced (see restore_ga_runs).
        held: bytes | None = None
        try:
            held = target.read_bytes()
        except FileNotFoundError:
            held = None
        if held is not None:
            if held == data:
                continue
            _rotate_snapshot(target, held)
        elif target.exists():
            # Exists but read as missing (raced away between stat and read,
            # or unreadable as a file): keep the rotate-aside contract.
            _rotate_snapshot(target, target.read_bytes())
        atomic_write_bytes(target, data, mode=0o444)
        if not file_bytes_equal(target, data):
            raise ValueError(f"metadata destination snapshot verification failed for {target}")


def _rotate_snapshot(target: Path, held: bytes) -> None:
    """Move *target* aside; see :func:`rebrew.metadata.sqlite.rotate_preserved_copy`."""
    from rebrew.metadata.sqlite import rotate_preserved_copy

    rotate_preserved_copy(target, held)
