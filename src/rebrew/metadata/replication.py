"""Ordered reads, durable multi-backend writes and causal replica reconciliation."""

import contextlib
import logging
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
lazy import hashlib
lazy import json
lazy import os
lazy import socket
lazy import time
lazy import uuid
lazy from collections.abc import Callable, Generator, Iterator
lazy from pathlib import Path
lazy from typing import Any

from cachetools import LRUCache
lazy import msgspec
lazy import rtoml

from rebrew.metadata.records import (
    DATABASE_FILENAME,
    MetadataStorageError,
    MetadataUnavailableError,
)
lazy from rebrew.metadata import lazydoc, rendered_toml
lazy from rebrew.metadata.files import METADATA_FILENAMES, TomlStore, metadata_paths
lazy from rebrew.metadata.lazydoc import parse_roundtrip, render
lazy from rebrew.metadata.locking import project_transaction
lazy from rebrew.metadata.sqlite import SqliteStore
lazy from rebrew.utils import atomic_write_bytes, atomic_write_text, resolved_path

if TYPE_CHECKING:
    from rebrew.metadata.storage import BackendFactory, Fingerprint, MetadataStore, Validator

__all__ = [
    "JOURNAL_PATH",
    "STATE_PATH",
    "MetadataConflictError",
    "RoutedStore",
    "clear_caches",
]

STATE_PATH = ".rebrew/metadata-replication.toml"
JOURNAL_PATH = ".rebrew/metadata-journal.toml"
#: ``format`` of the journal and replication-state documents. 2 requires
#: ``content_sha256`` per record; 1 is read (only 6.59.0+ wrote the field)
#: and rewritten as 2 on the next write.
_STATE_FORMAT = 2
_BASE_FIELDS = frozenset({"clock", "updated_at_ns", "content", "deleted", "digest"})
#: Required and optional record fields by ``format``.
_RECORD_FIELDS: dict[int, tuple[frozenset[str], frozenset[str]]] = {
    1: (_BASE_FIELDS, frozenset({"content_sha256"})),
    2: (_BASE_FIELDS | {"content_sha256"}, frozenset()),
}
_ACTIVE = threading.local()
logger = logging.getLogger(__name__)


class MetadataConflictError(MetadataStorageError):
    """Replicas contain independent changes which cannot safely overwrite one another."""


#: Semantic digests by raw-content hash: normalizing a large store costs
#: seconds, and one operation digests the same text repeatedly.
_DIGEST_MAX = 64
_DIGEST_LOCK = threading.Lock()
_DIGESTS: LRUCache[tuple[str, bool], str] = LRUCache(maxsize=_DIGEST_MAX)

#: Normalized JSON per top-level record, by exact text, so the next digest
#: after a write normalizes only changed records. Bound is in normalized JSON
#: (33 MB for guild-rebrew's functions store).
_RECORD_JSON_MAX_CHARS = 96 * 1024 * 1024
_RECORD_JSON: LRUCache[str, str] = LRUCache(maxsize=_RECORD_JSON_MAX_CHARS, getsizeof=len)


def clear_caches() -> None:
    """Drop retained replication digest and per-record JSON caches."""
    with _DIGEST_LOCK:
        _DIGESTS.clear()
        _RECORD_JSON.clear()


def _content_sha256(content: str) -> str:
    """Raw SHA-256 of a replicated document's text (no parse)."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _normalized(value: Any, enc: Callable[[str], str] | None = None) -> str:
    """Render canonical ASCII normalized JSON directly without intermediate lists."""
    if enc is None:
        enc = json.encoder.encode_basestring_ascii
    kind = type(value)
    if kind is str:
        return f'["str", {enc(value)}]'
    if kind is int:
        return f'["int", "{value}"]'
    if kind is bool:
        return '["bool", "True"]' if value else '["bool", "False"]'
    if kind is dict:
        if not value:
            return '["table", []]'
        return (
            '["table", ['
            + ", ".join([f"[{enc(k)}, {_normalized(value[k], enc)}]" for k in sorted(value)])
            + "]]"
        )
    if kind is list:
        if not value:
            return '["array", []]'
        return '["array", [' + ", ".join([_normalized(item, enc) for item in value]) + "]]"
    return f"[{enc(kind.__name__)}, {enc(str(value))}]"


def _record_items(content: str) -> list[tuple[str, str]] | None:
    """Per-record normalized JSON in key order; ``None`` for a small document.

    A large document is assembled from the JSON of each top-level record, cached
    by the record's digest: a dict normalizes to its items sorted by key, so the
    document's JSON is the records' JSON in key order.
    """
    split = lazydoc.split_records(content) if len(content) >= lazydoc.LAZY_MIN_CHARS else None
    if split is None:
        return None
    _preamble, head, records = split
    enc = json.encoder.encode_basestring_ascii
    items = [(key, f"[{enc(key)}, {_normalized(value, enc)}]") for key, value in head.items()]
    raw_keys = [
        hashlib.blake2b(raw.encode("utf-8"), digest_size=16).hexdigest()
        for _key, raw, _value in records
    ]
    with _DIGEST_LOCK:
        known = [_RECORD_JSON.get(raw_key) for raw_key in raw_keys]
    computed: list[tuple[str, str]] = []
    for (key, _raw, value), raw_key, item in zip(records, raw_keys, known, strict=True):
        if item is None:
            item = f"[{enc(key)}, {_normalized(value, enc)}]"
            computed.append((raw_key, item))
        items.append((key, item))
    if computed:
        with _DIGEST_LOCK:
            for raw_key, item in computed:
                if raw_key not in _RECORD_JSON and len(item) <= _RECORD_JSON_MAX_CHARS:
                    _RECORD_JSON[raw_key] = item
    items.sort(key=lambda pair: pair[0])
    return items


def _digest_normalized(content: str) -> str:
    """Hash the normalized JSON of *content* without materializing a joined 33 MB string."""
    items = _record_items(content)
    if items is None:
        raw_json = _normalized(rendered_toml.loads(content), json.encoder.encode_basestring_ascii)
        return hashlib.sha256(raw_json.encode("ascii")).hexdigest()
    hasher = hashlib.sha256(b'["table", [')
    first = True
    for _key, item in items:
        if first:
            first = False
        else:
            hasher.update(b", ")
        hasher.update(item.encode("ascii"))
    hasher.update(b"]]")
    return hasher.hexdigest()


#: Bump when :func:`_digest_normalized` output changes for the same text.
_DIGEST_ABI = 1
#: Content hashes kept in the on-disk digest sidecar, newest last.
_PERSISTED_DIGEST_MAX = 8


def _digest_sidecar(root: Path) -> Path:
    return root / ".rebrew" / "metadata-doc" / "replica-digests.json"


def _persisted_digests(root: Path) -> dict[str, str]:
    """Digests saved by earlier processes, keyed by raw content SHA-256.

    An unreadable, malformed or other-ABI sidecar is empty: a digest is a pure
    function of the content its key hashes, so a miss only costs recomputing.
    """
    try:
        loaded = json.loads(_digest_sidecar(root).read_text(encoding="utf-8"))
    except OSError, ValueError:
        return {}
    if not isinstance(loaded, dict) or loaded.get("abi") != _DIGEST_ABI:
        return {}
    digests = loaded.get("digests")
    if not isinstance(digests, dict):
        return {}
    return {k: v for k, v in digests.items() if isinstance(k, str) and isinstance(v, str)}


def _persist_digest(root: Path, content_key: str, digest: str) -> None:
    digests = _persisted_digests(root)
    digests.pop(content_key, None)
    digests[content_key] = digest
    kept = dict(list(digests.items())[-_PERSISTED_DIGEST_MAX:])
    path = _digest_sidecar(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(path, json.dumps({"abi": _DIGEST_ABI, "digests": kept}), durable=False)
    except OSError as exc:
        logger.debug("cannot save replica digest sidecar %s: %s", path, exc)


def _digest(content: str, deleted: bool = False, *, root: Path | None = None) -> str:
    """Hash semantic TOML values, independent of comments and fragment placement.

    With *root*, a digest an earlier process computed for the same text is
    read from ``.rebrew/metadata-doc/replica-digests.json`` instead of
    normalizing the whole document again, and a new one is saved there.
    """
    content_key = hashlib.sha256(content.encode("utf-8")).hexdigest()
    key = (content_key, deleted)
    with _DIGEST_LOCK:
        cached = _DIGESTS.get(key)
        if cached is not None:
            return cached
    if deleted:
        digest = hashlib.sha256(b'["deleted"]').hexdigest()
    else:
        digest = _persisted_digests(root).get(content_key) if root is not None else None
        if digest is None:
            digest = _digest_normalized(content)
            if root is not None:
                _persist_digest(root, content_key, digest)
    with _DIGEST_LOCK:
        _DIGESTS[key] = digest
    return digest


def _render_state(records: dict[str, _Record], node: str, body: str | None = None) -> str:
    """Render a journal or replication-state document via ``rtoml``.

    *body* is :func:`_render_records` of *records*, when the caller already has it.
    """
    header: dict[str, Any] = {"format": _STATE_FORMAT}
    if node:
        header["node"] = node
    rendered_body = _render_records(records) if body is None else body
    return rtoml.dumps(header) + "\n" + rendered_body


def _render_records(records: dict[str, _Record]) -> str:
    """The record tables of a journal or state document; a commit writes the same ones to each."""
    payload: dict[str, Any] = {}
    for key, record in records.items():
        payload[key] = {
            "updated_at_ns": record.updated_at_ns,
            "content": record.content,
            "deleted": record.deleted,
            "digest": record.digest,
            "content_sha256": _content_sha256(record.content),
            "clock": dict(record.clock),
        }
    return rtoml.dumps({"records": payload})


def _parse_rendered(text: str) -> dict[str, Any] | None:
    """Parse a rendered journal or replication-state TOML document via ``rtoml``.

    Returns ``None`` on parse failure so the caller falls back to the store
    reader and surfaces its standard error contract.
    """
    try:
        doc = rtoml.loads(text)
    except rtoml.TomlParsingError:
        return None
    return doc if isinstance(doc, dict) else None


@dataclass(frozen=True)
class _Record:
    _clock: dict[str, int] | None
    updated_at_ns: int
    content: str
    deleted: bool
    _untracked_store: str | None = None
    # Guards the lazy hash/clock writes: ``_LOADED``/``_VIEWS`` share instances
    # across handler threads, and a bare ``cached_property`` is an unsynchronized
    # check-then-set on a free-threaded interpreter.
    _hash_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @property
    def clock(self) -> dict[str, int]:
        if self._clock is not None:
            return self._clock
        # Same lock discipline as :meth:`digest` / :meth:`content_sha256`: an
        # unlocked ``__dict__.get`` races a peer's first store under
        # free-threaded builds. Hash work stays outside the lock (it is not
        # reentrant), then the check-then-set re-runs under it.
        with self._hash_lock:
            cached: dict[str, int] | None = self.__dict__.get("clock")
            if cached is not None:
                return cached
        assert self._untracked_store is not None
        digest = self.digest
        with self._hash_lock:
            cached = self.__dict__.get("clock")
            if cached is None:
                cached = {f"untracked:{self._untracked_store}:{digest}": 1}
                self.__dict__["clock"] = cached
            return cached

    @property
    def content_sha256(self) -> str:
        with self._hash_lock:
            cached = self.__dict__.get("content_sha256")
            if cached is not None:
                return cached
        computed = _content_sha256(self.content)
        with self._hash_lock:
            cached = self.__dict__.get("content_sha256")
            if cached is None:
                cached = computed
                self.__dict__["content_sha256"] = cached
            return cached

    @property
    def digest(self) -> str:
        # Hash work stays outside the lock: ``_hash_lock`` is not reentrant,
        # and ``_digest`` can take the process digest lock / parse large
        # stores. Same discipline as :meth:`clock`.
        with self._hash_lock:
            cached = self.__dict__.get("digest")
            if cached is not None:
                return cached
        computed = _digest(self.content, self.deleted)
        with self._hash_lock:
            cached = self.__dict__.get("digest")
            if cached is None:
                cached = computed
                self.__dict__["digest"] = cached
            return cached


#: Parsed journal and state documents by store fingerprint; each copies every
#: replicated document and one operation loads them repeatedly.
_LOADED_MAX = 8
_LOADED_LOCK = threading.Lock()
_LOADED: LRUCache[tuple[str, str, Fingerprint], tuple[dict[str, _Record], str]] = LRUCache(
    maxsize=_LOADED_MAX
)


#: Resolved replica views by every input fingerprint (journal, each read
#: backend's document and state); resolving reads and hashes the document.
_VIEWS_MAX = 32
_VIEWS_LOCK = threading.Lock()
_VIEWS: LRUCache[tuple[object, ...], _Record | None] = LRUCache(maxsize=_VIEWS_MAX)


def _load(
    store: MetadataStore, known_records: dict[str, _Record] | None = None
) -> tuple[dict[str, _Record], str]:
    fingerprint = store.fingerprint()
    if not fingerprint:
        return {}, ""
    key = (str(store.location), str(store.path), fingerprint)
    with _LOADED_LOCK:
        cached = _LOADED.get(key)
        if cached is not None:
            return dict(cached[0]), cached[1]
    records, node = _parse_state(store, known_records)
    if store.fingerprint() == fingerprint:
        with _LOADED_LOCK:
            _LOADED[key] = (records, node)
    return dict(records), node


#: Layout of a parsed-state sidecar; a different value is a miss.
_STATE_SIDECAR_ABI = 2


def _state_dir(store: MetadataStore) -> Path:
    return store.root / ".rebrew" / "replica-state"


def _state_sidecar(store: MetadataStore) -> Path:
    name = hashlib.sha256(str(store.path).encode("utf-8")).hexdigest()[:32]
    return _state_dir(store) / f"{name}.msgpack"


def _state_content(store: MetadataStore, content_sha256: str) -> Path:
    return _state_dir(store) / "content" / f"{content_sha256}.toml"


def _cached_state(
    store: MetadataStore, text_key: str, known_records: dict[str, _Record] | None
) -> tuple[dict[str, _Record], str] | None:
    """Records an earlier process parsed from the same state text, or ``None``.

    The sidecar is keyed by the raw text's SHA-256 and holds the validated
    records with their digests. Each record's text is stored once under
    ``content/<sha256>.toml`` and reused from *known_records* when the hashes
    match. An unreadable, malformed or stale sidecar, or a missing or
    mismatched content file, is a miss.
    """
    try:
        loaded = msgspec.msgpack.decode(_state_sidecar(store).read_bytes())
    except OSError, msgspec.DecodeError:
        return None
    if (
        not isinstance(loaded, list)
        or len(loaded) != 4
        or loaded[0] != _STATE_SIDECAR_ABI
        or loaded[1] != text_key
        or not isinstance(loaded[2], str)
        or not isinstance(loaded[3], list)
    ):
        return None
    records: dict[str, _Record] = {}
    for row in loaded[3]:
        if not isinstance(row, list) or len(row) != 6:
            return None
        key, clock, updated_at_ns, content_sha256, deleted, digest = row
        if not (
            isinstance(key, str)
            and isinstance(clock, dict)
            and type(updated_at_ns) is int
            and isinstance(content_sha256, str)
            and type(deleted) is bool
            and isinstance(digest, str)
        ):
            return None
        known = known_records.get(key) if known_records is not None else None
        if known is not None and known.content_sha256 == content_sha256:
            content = known.content
        else:
            try:
                raw = _state_content(store, content_sha256).read_bytes()
            except OSError:
                return None
            if hashlib.sha256(raw).hexdigest() != content_sha256:
                return None
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError:
                return None
        record = _Record(clock, updated_at_ns, content, deleted)
        record.__dict__["digest"] = digest
        record.__dict__["content_sha256"] = content_sha256
        records[key] = record
    return records, loaded[2]


def _persist_state(
    store: MetadataStore, text_key: str, records: dict[str, _Record], node: str
) -> None:
    rows = [
        [key, r.clock, r.updated_at_ns, r.content_sha256, r.deleted, r.digest]
        for key, r in records.items()
    ]
    path = _state_sidecar(store)
    try:
        for record in records.values():
            content_path = _state_content(store, record.content_sha256)
            if not content_path.exists():
                content_path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_bytes(content_path, record.content.encode("utf-8"), durable=False)
        atomic_write_bytes(
            path, msgspec.msgpack.encode([_STATE_SIDECAR_ABI, text_key, node, rows]), durable=False
        )
    except OSError as exc:
        logger.debug("cannot save replica state sidecar %s: %s", path, exc)
        return
    _prune_state_content(_state_dir(store))


def _prune_state_content(directory: Path) -> None:
    """Remove content files no state sidecar names; a peer's lost file is only a miss."""
    referenced: set[str] = set()
    try:
        sidecars = list(directory.glob("*.msgpack"))
        for sidecar in sidecars:
            loaded = msgspec.msgpack.decode(sidecar.read_bytes())
            if isinstance(loaded, list) and len(loaded) == 4 and isinstance(loaded[3], list):
                referenced.update(
                    row[3] for row in loaded[3] if isinstance(row, list) and len(row) == 6
                )
        for content in (directory / "content").glob("*.toml"):
            if content.stem not in referenced:
                content.unlink(missing_ok=True)
    except (OSError, msgspec.DecodeError) as exc:
        logger.debug("cannot prune replica state content in %s: %s", directory, exc)


def _parse_state(
    store: MetadataStore, known_records: dict[str, _Record] | None
) -> tuple[dict[str, _Record], str]:
    raw: bytes | None = None
    if type(store) is TomlStore and metadata_paths(store.path) == (store.path,):
        # A single file's bytes are its text encoded: hash them and decode
        # only on a sidecar miss.
        try:
            raw = store.path.read_bytes()
        except FileNotFoundError:
            return {}, ""
        text_key = hashlib.sha256(raw).hexdigest()
    else:
        text = store.text()
        if text is None:
            return {}, ""
        text_key = hashlib.sha256(text.encode("utf-8")).hexdigest()
    cached = _cached_state(store, text_key, known_records)
    if cached is not None:
        return cached
    if raw is not None:
        text = raw.decode("utf-8")
    records, node = _parse_state_text(store, text, known_records)
    if records:
        _persist_state(store, text_key, records, node)
    return records, node


def _parse_state_text(
    store: MetadataStore, text: str, known_records: dict[str, _Record] | None
) -> tuple[dict[str, _Record], str]:
    doc = _parse_rendered(text)
    if doc is None:
        doc = store.read("metadata replication state")
    if not doc:
        return {}, ""
    number = doc.get("format")
    if type(number) is int and number > _STATE_FORMAT:
        raise MetadataStorageError(
            f"metadata replication state format {number} is newer than this rebrew reads"
            f" ({_STATE_FORMAT}); upgrade rebrew"
        )
    if (
        set(doc) - {"format", "node", "records"}
        or type(number) is not int
        or number not in _RECORD_FIELDS
    ):
        raise MetadataStorageError("invalid metadata replication state")
    fields, optional = _RECORD_FIELDS[number]
    node = doc.get("node", "")
    if not isinstance(node, str) or not isinstance(doc.get("records"), dict):
        raise MetadataStorageError("invalid metadata replication state")
    records = {}
    for key, row in doc["records"].items():
        path = store.root / key
        if (
            Path(key).is_absolute()
            or ".." in Path(key).parts
            or not resolved_path(path).is_relative_to(store.root)
            or path.name not in METADATA_FILENAMES
        ):
            raise MetadataStorageError("invalid metadata replication document path")
        if (
            not isinstance(row, dict)
            or set(row) - optional != fields
            or not isinstance(row.get("content_sha256", ""), str)
            or not isinstance(row["clock"], dict)
            or any(
                not isinstance(k, str) or type(v) is not int or v < 0
                for k, v in row["clock"].items()
            )
            or type(row["updated_at_ns"]) is not int
            or row["updated_at_ns"] < 0
            or not isinstance(row["content"], str)
            or type(row["deleted"]) is not bool
        ):
            raise MetadataStorageError("invalid metadata replication record")
        content = row["content"]
        known = known_records.get(key) if known_records is not None else None
        # The journal may carry an identical copy of this replica's text.
        if known is not None and type(content) is str and known.content == content:
            content = known.content
        else:
            known = None
        record = _Record(row["clock"], row["updated_at_ns"], content, row["deleted"])
        if "content_sha256" in row:
            # The raw hash proves the digest's source content; skip parsing.
            if known is not None:
                record.__dict__["content_sha256"] = known.content_sha256
            if record.content_sha256 != row["content_sha256"]:
                raise MetadataStorageError("metadata replication content hash mismatch")
            record.__dict__["digest"] = row["digest"]
        elif record.digest != row["digest"]:
            raise MetadataStorageError("metadata replication digest mismatch")
        records[key] = record
    return records, node


def _save(
    store: MetadataStore, records: dict[str, _Record], node: str = "", body: str | None = None
) -> None:
    text = _render_state(records, node, body)
    store.write_text(text)
    # A store reading back this text parses to these records, so the next load
    # skips parsing. A SQL state inside its transaction reads committed text
    # and is parsed on its next load.
    fingerprint = store.fingerprint()
    if fingerprint and store.text() == text and store.fingerprint() == fingerprint:
        with _LOADED_LOCK:
            _LOADED[str(store.location), str(store.path), fingerprint] = (dict(records), node)


def _new_node(scope: str) -> str:
    """A fresh random writer identity.

    Two checkouts copied from one another must not share a node, or their
    independent writes merge as one writer's; ``SOURCE_DATE_EPOCH`` never
    makes it deterministic.
    """
    return uuid.uuid4().hex + ":" + scope


def _observed(store: MetadataStore, recorded: _Record | None) -> _Record | None:
    text = store.text()
    exists = text is not None
    if not exists and recorded is None:
        return None
    content = text or ""
    if recorded is None:
        return _Record(None, 0, content, False, _untracked_store=store.name)
    if recorded.deleted == (not exists) and recorded.content == content:
        # Same text, same digest: skip parsing the document to hash it.
        return recorded
    digest = _digest(content, not exists, root=getattr(store, "root", None))
    if digest == recorded.digest:
        return recorded
    # An edit outside the router is independent of other replicas' pending writes.
    clock = dict(recorded.clock)
    node = f"external:{store.name}:{digest}"
    clock[node] = clock.get(node, 0) + 1
    return _Record(
        clock,
        max(time.time_ns(), recorded.updated_at_ns + 1),
        content,
        not exists,
    )


def _winner(key: str, records: list[_Record]) -> _Record | None:
    if not records:
        return None
    if len(records) == 1:
        return records[0]
    maxima = [
        r
        for r in records
        if not any(
            all(other.clock.get(k, 0) >= v for k, v in r.clock.items())
            and any(v > r.clock.get(k, 0) for k, v in other.clock.items())
            for other in records
        )
    ]
    if len(maxima) > 1 and len({r.digest for r in maxima}) != 1:
        edited_backends = sorted(
            {
                node.split(":", 2)[1]
                for r in maxima
                for node in r.clock
                if node.startswith("external:")
            }
        )
        detail = f" (external edits: {', '.join(edited_backends)})" if edited_backends else ""
        raise MetadataConflictError(
            f"conflicting metadata replicas for {key}{detail}; preserve both copies and review with "
            "rebrew metadata reconcile --dry-run"
        )
    # All maxima share one digest (disagreement raised above), so vector
    # clocks settle content; only the merged stamp remains. Tie-break on
    # digest, never ``updated_at_ns``: a skewed host clock's far-future stamp
    # would win every tie and propagate through later ``prior + 1`` fences.
    # The merged stamp is the least among the maxima: the earliest host
    # claim both twins already satisfy.
    chosen = maxima[0] if len(maxima) == 1 else max(maxima, key=lambda record: record.digest)
    clock: dict[str, int] = {}
    for record in maxima:
        for node, revision in record.clock.items():
            clock[node] = max(clock.get(node, 0), revision)
    merged = _Record(
        clock,
        min(record.updated_at_ns for record in maxima),
        chosen.content,
        chosen.deleted,
    )
    # Same content and deletion flag: cached hashes carry over unrecomputed.
    for cached in ("digest", "content_sha256"):
        if cached in chosen.__dict__:
            merged.__dict__[cached] = chosen.__dict__[cached]
    return merged


class _Session:
    def __init__(self, route: RoutedStore) -> None:
        self.route = route
        self.journal = TomlStore(route.root / JOURNAL_PATH, route.root)
        self.records, self.node = _load(self.journal)
        self.journaled = dict(self.records)
        # surrogateescape, like other path hashes here: a non-UTF-8 root byte
        # arrives as a lone surrogate, which a strict encode rejects.
        self.scope = hashlib.sha256(
            f"{socket.gethostname()}:{route.root}".encode("utf-8", errors="surrogateescape")
        ).hexdigest()[:16]
        if self.node:
            self.node = self.node.split(":", 1)[0] + ":" + self.scope
        self.states: dict[str, dict[str, _Record]] = {}
        self.contexts: dict[str, contextlib.ExitStack] = {}
        self.pending: set[str] = set()
        self.changed: set[str] = set()
        self.committed = False
        self.report_divergence = False
        self.divergence: dict[str, list[str]] | None = None
        self.validator: Callable[[Path, dict[str, Any]], None] | None = None

    def open(self, *, transactional: bool = True) -> None:
        for name in sorted(self.route.factories):
            stack = contextlib.ExitStack()
            try:
                state = self.route.state(name)
                if transactional and name in self.route.write_backends:
                    stack.enter_context(state.transaction())
                self.states[name], _ = _load(state)
                self.contexts[name] = stack
            except (OSError, MetadataUnavailableError) as exc:
                stack.close()
                self._mark_pending(
                    name,
                    "metadata replica %s unavailable at open (%s: %s); queued for reconciliation",
                    exc,
                )
            except BaseException:
                stack.close()
                raise

    def _mark_pending(self, name: str, message: str, exc: BaseException, *extra: Any) -> None:
        logger.warning(message, name, *extra, type(exc).__name__, exc)
        self.pending.add(name)

    def collect(self, key: str) -> _Record | None:
        candidates = [self.records[key]] if key in self.records else []
        for name in self.contexts:
            if name in self.pending:
                continue
            try:
                record = _observed(self.route.store(name, key), self.states[name].get(key))
            except (OSError, MetadataUnavailableError) as exc:
                self._mark_pending(
                    name,
                    "metadata replica %s unreadable while collecting %s (%s: %s); "
                    "queued for reconciliation",
                    exc,
                    key,
                )
                continue
            if record is not None:
                candidates.append(record)
        return _winner(key, candidates)

    def stage(self, key: str, content: str | None) -> None:
        prior = self.collect(key)
        deleted = content is None
        if (
            prior is not None
            and prior.digest == _digest(content or "", deleted)
            and prior.content == (content or "")
        ):
            self.records[key] = prior
            return
        self.node = self.node or _new_node(self.scope)
        clock = dict(prior.clock) if prior else {}
        clock[self.node] = clock.get(self.node, 0) + 1
        self.records[key] = _Record(
            clock,
            max(time.time_ns(), prior.updated_at_ns + 1) if prior else time.time_ns(),
            content or "",
            deleted,
        )
        self.changed.add(key)

    def keys(self) -> set[str]:
        """Every document key any replica, receipt or the journal knows."""
        keys = set(self.records)
        for name, records in self.states.items():
            keys.update(records)
            if name not in self.pending:
                try:
                    keys.update(
                        path.relative_to(self.route.root).as_posix()
                        for path in self.route.store(name, "rebrew-functions.toml").documents(
                            recursive=True
                        )
                    )
                except (OSError, MetadataUnavailableError) as exc:
                    # The listing is the only source of this replica's
                    # unseen keys: a failed walk must not read as "this
                    # replica holds nothing more", or reconciliation and
                    # adoption silently skip documents it alone carries.
                    # Mark pending like the sibling collect/open paths do
                    # (which also log it) so the replica is excluded
                    # everywhere until it answers again.
                    self._mark_pending(
                        name,
                        "metadata replica %s document listing failed (%s: %s); "
                        "its unseen documents will not be reconciled this session",
                        exc,
                    )
        return keys

    def reconcile(self) -> None:
        for key in sorted(self.keys()):
            if key not in self.changed:
                record = self.collect(key)
                if record is not None:
                    self.records[key] = record

    def adopt(self, source: str) -> None:
        """Make *source*'s documents the state of every replica, whatever the others hold.

        Each adopted record carries a clock above every replica's, so no
        replica's later reconciliation can win over it.
        """
        if source not in self.contexts or source in self.pending:
            raise MetadataUnavailableError(f"{source} replica is unavailable")
        for key in sorted(self.keys()):
            text = self.route.store(source, key).text()
            candidates = [self.records[key]] if key in self.records else []
            for name in self.contexts:
                if name not in self.pending:
                    seen = _observed(self.route.store(name, key), self.states[name].get(key))
                    if seen is not None:
                        candidates.append(seen)
            digest = _digest(text or "", text is None)
            if all(c.digest == digest and c.deleted == (text is None) for c in candidates):
                continue
            clock: dict[str, int] = {}
            for candidate in candidates:
                for node, revision in candidate.clock.items():
                    clock[node] = max(clock.get(node, 0), revision)
            self.node = self.node or _new_node(self.scope)
            clock[self.node] = clock.get(self.node, 0) + 1
            newest = max((c.updated_at_ns for c in candidates), default=0)
            self.records[key] = _Record(
                clock, max(time.time_ns(), newest + 1), text or "", text is None
            )
            self.changed.add(key)

    def diverged(self) -> dict[str, list[str]]:
        """Per write backend, the documents whose replica text differs from the resolved record."""
        found: dict[str, list[str]] = {}
        for name in self.route.write_backends:
            if name not in self.contexts or name in self.pending:
                continue
            differing = []
            for key, record in sorted(self.records.items()):
                seen = _observed(self.route.store(name, key), self.states[name].get(key))
                same = (
                    record.deleted
                    if seen is None
                    else seen.deleted == record.deleted and seen.digest == record.digest
                )
                if not same:
                    differing.append(key)
            found[name] = differing
        return found

    def validate(self) -> None:
        if self.validator is not None:
            for key, record in self.records.items():
                if not record.deleted:
                    self.validator(self.route.root / key, rendered_toml.loads(record.content))

    def finish(self) -> None:
        self.reconcile()
        self.validate()
        if self.report_divergence:
            self.divergence = self.diverged()
        if (
            not self.changed
            and not self.pending
            and self.records == self.journaled
            and all(
                self.states[name] == self.records
                for name in self.route.write_backends
                if name in self.contexts
            )
        ):
            # The journal, every writable state and (through reconcile) every
            # replica already hold these records: publishing would rewrite
            # the same documents.
            self.committed = True
            return
        body = _render_records(self.records)
        if self.records:
            # This local write-ahead journal is the durable commit before replica publication.
            _save(self.journal, self.records, self.node, body)
        self.committed = True
        for name in self.route.write_backends:
            if name not in self.contexts or name in self.pending:
                continue
            try:
                for key, record in self.records.items():
                    store = self.route.store(name, key)
                    current = _observed(store, self.states[name].get(key))
                    if current is not None:
                        winner = _winner(key, [record, current])
                        if winner is not None and winner.digest != record.digest:
                            raise MetadataConflictError(
                                f"metadata replica changed during publication: {key}"
                            )
                    if (
                        current is None
                        or current.digest != record.digest
                        or current.content != record.content
                    ):
                        if record.deleted:
                            store.remove()
                        else:
                            store.write_text(record.content)
                _save(self.route.state(name), self.records, body=body)
                self.contexts.pop(name).close()
            except (OSError, MetadataStorageError) as exc:
                # The journal holds the commit; a refusing replica does not undo
                # it. Log the failure so operators tell storage errors from conflicts.
                self._mark_pending(
                    name,
                    "metadata replica %s refused publication (%s: %s); "
                    "the recovery journal holds the commit",
                    exc,
                )
                stack = self.contexts.pop(name, None)
                if stack is not None:
                    stack.__exit__(type(exc), exc, exc.__traceback__)
        if self.pending:
            logger.warning(
                "metadata committed to recovery journal; reconciliation pending for: %s",
                ", ".join(sorted(self.pending)),
            )

    def close(self, error: BaseException | None = None) -> None:
        for name, stack in reversed(list(self.contexts.items())):
            cause = error or (
                MetadataUnavailableError("replica unavailable") if name in self.pending else None
            )
            try:
                stack.__exit__(
                    type(cause) if cause else None, cause, cause.__traceback__ if cause else None
                )
            except (OSError, MetadataStorageError) as exc:
                if not self.committed and error is None:
                    raise
                # Rolling back (or already journalled): a failed __exit__
                # leaves this replica inconsistent with the journal. Queue it
                # for reconciliation and report backend and cause; the next
                # read must not trust a replica whose rollback never completed.
                self._mark_pending(
                    name,
                    "metadata replica %s transaction close failed (%s: %s); "
                    "queued for reconciliation",
                    exc,
                )
        self.contexts.clear()


class RoutedStore:
    """Abstract metadata operations over ordered readers and replicated writers."""

    def __init__(
        self,
        path: Path,
        root: Path,
        read_backends: tuple[str, ...],
        write_backends: tuple[str, ...],
        factories: dict[str, BackendFactory],
    ) -> None:
        self.path, self.root = path, root
        self.key = path.relative_to(root).as_posix()
        self.read_backends, self.write_backends = read_backends, write_backends
        self.factories = factories
        self._handles: dict[tuple[str, str], MetadataStore] = {}
        self._handles_lock = threading.Lock()
        self.name = read_backends[0]
        if (
            self.name == "sqlite"
            and getattr(self.factories.get("sqlite"), "__name__", None) == "_lazy_sqlite_store"
        ):
            self.location = self.root / DATABASE_FILENAME
        else:
            self.location = self.store(self.name, self.key).location

    def store(self, name: str, key: str) -> MetadataStore:
        """Resolve the logical document *key* on backend *name*."""
        factory = self.factories[name]
        if key in (self.key, STATE_PATH) and (
            factory is TomlStore
            or getattr(factory, "__name__", None) == "_lazy_sqlite_store"
            or factory is SqliteStore
        ):
            # These handles contain paths only. Each probe still reads the current fingerprint.
            # Every map access stays under ``_handles_lock``: an unlocked
            # check-then-lock races free-threaded dict resize when a peer
            # publishes the first handle (``verify --jobs N`` / routed reads).
            index = (name, key)
            with self._handles_lock:
                handle = self._handles.get(index)
                if handle is None:
                    handle = self._handles[index] = factory(self.root / key, self.root)
                return handle
        return factory(self.root / key, self.root)

    def state(self, name: str) -> MetadataStore:
        """Resolve the replication state document for backend *name*."""
        return self.store(name, STATE_PATH)

    def _read_from[T](
        self, operation: Callable[[MetadataStore, dict[str, _Record]], T], local: dict[str, _Record]
    ) -> T:
        errors: list[str] = []
        for position, name in enumerate(self.read_backends):
            try:
                store = self.store(name, self.key)
                if position < len(self.read_backends) - 1 and not store.provisioned():
                    # An empty preferred backend is authoritative; a never-created
                    # one (fresh clone with only the TOML replica) is not, or reads
                    # return nothing and the next write publishes only itself.
                    raise MetadataUnavailableError(f"{name} storage not created yet")
                records, _ = _load(self.state(name), local)
                return operation(store, records)
            except (OSError, MetadataUnavailableError) as exc:
                errors.append(f"{name}: {exc}")
                continue
        raise MetadataUnavailableError(
            f"all configured metadata read backends are unavailable: {'; '.join(errors)}"
        )

    def _inputs_token(self) -> tuple[object, ...] | None:
        """Cheap change token for every input of the resolved view; None if unreadable."""
        try:
            return (
                str(self.root),
                self.key,
                TomlStore(self.root / JOURNAL_PATH, self.root).fingerprint(),
                tuple(
                    (name, self.store(name, self.key).fingerprint(), self.state(name).fingerprint())
                    for name in self.read_backends
                ),
            )
        except (OSError, MetadataUnavailableError) as exc:
            # Returning None skips the view cache (the safe outcome), but
            # silently: a permanently unreadable replica then re-reads
            # and re-hashes on every call with nothing naming it. The
            # sibling receipt/external-edit paths warn per replica, so
            # match them; nothing here may raise into the read.
            logger.warning(
                "metadata inputs token failed for %s (%s: %s); view cache bypassed for this read",
                self.key,
                type(exc).__name__,
                exc,
            )
            return None

    def _other_receipts(
        self, preferred: str, local: dict[str, _Record]
    ) -> dict[str, dict[str, _Record]]:
        receipts = {}
        for name in self.read_backends:
            if name != preferred:
                try:
                    receipts[name], _ = _load(self.state(name), local)
                except (OSError, MetadataUnavailableError) as exc:
                    # A failed receipt load is not empty; dropping it would
                    # hide an external edit on that backend.
                    logger.warning(
                        "metadata replica %s receipt unreadable for %s (%s: %s); "
                        "external edits on that backend will not be seen",
                        name,
                        self.key,
                        type(exc).__name__,
                        exc,
                    )
                    continue
        return receipts

    def _external_edits(
        self, key: str, receipts: dict[str, dict[str, _Record]]
    ) -> Iterator[_Record]:
        for name, records in receipts.items():
            recorded = records.get(key)
            if recorded is None:
                continue
            try:
                current = _observed(self.store(name, key), recorded)
            except (OSError, MetadataUnavailableError) as exc:
                logger.warning(
                    "metadata replica %s unreadable while checking external edits for %s "
                    "(%s: %s); that edit will not be seen",
                    name,
                    key,
                    type(exc).__name__,
                    exc,
                )
                continue
            if current is not None and current is not recorded:
                yield current

    def _view(self) -> _Record | None:
        session: _Session | None = getattr(_ACTIVE, "sessions", {}).get(self.root)
        if session is not None:
            if self.key in session.changed:
                return session.records[self.key]
            token = None
        else:
            # Resolving reads and hashes the whole document; lint asks for a
            # fingerprint per source file.

            token = self._inputs_token()
            if token is not None:
                with _VIEWS_LOCK:
                    if token in _VIEWS:
                        return _VIEWS[token]
        local, _ = _load(TomlStore(self.root / JOURNAL_PATH, self.root))

        def view(store: MetadataStore, records: dict[str, _Record]) -> _Record | None:
            candidates = [local[self.key]] if self.key in local else []
            observed = _observed(store, records.get(self.key))
            if observed is not None:
                candidates.append(observed)
            candidates.extend(
                self._external_edits(self.key, self._other_receipts(store.name, local))
            )
            return _winner(self.key, candidates)

        record = self._read_from(view, local)
        if token is not None and self._inputs_token() == token:
            with _VIEWS_LOCK:
                _VIEWS[token] = record
        return record

    def read(
        self,
        _description: str,
        *,
        validate: Validator | None = None,
        roundtrip: bool = False,
        clone: bool = True,
        share: bool = False,
    ) -> dict[str, Any]:
        """Winning replica document as a dict; untracked keys read their backend.

        With *share*, record values from a recent split are shared, not copied
        (:func:`lazydoc.loads` ``copy=False``); the caller must not mutate them.
        """
        direct = self._untracked_store()
        if direct is not None:
            if type(direct) is TomlStore or isinstance(direct, SqliteStore):
                return direct.read(
                    _description, validate=validate, roundtrip=roundtrip, clone=clone
                )
            return direct.read(_description, validate=validate, roundtrip=roundtrip)
        record = self._view()
        if record is None or record.deleted:
            return {}
        if roundtrip:
            return parse_roundtrip(record.content, validate)
        doc = lazydoc.loads(record.content, copy=not share)
        if validate is not None:
            validate(doc)
        return doc

    def is_toml_only(self) -> bool:
        """True when all active reads fall straight through to TOML with no DB or journal."""
        if (
            type(self) is not RoutedStore
            or "toml" not in self.read_backends
            or any(name not in ("sqlite", "toml") for name in self.read_backends)
            or self.factories.get("toml") is not TomlStore
            or self.root in getattr(_ACTIVE, "sessions", {})
        ):
            return False
        if "sqlite" in self.read_backends:
            sqlite_factory = self.factories.get("sqlite")
            if (
                getattr(sqlite_factory, "__name__", None) != "_lazy_sqlite_store"
                and sqlite_factory is not SqliteStore
            ):
                return False
        root_str = os.fspath(self.root)
        if os.path.lexists(os.path.join(root_str, JOURNAL_PATH)):  # ruff: ignore[os-path-join] -- string-path probe, no Path per check
            return False
        if os.path.lexists(os.path.join(root_str, STATE_PATH)):  # ruff: ignore[os-path-join] -- string-path probe, no Path per check
            return False
        return not (
            "sqlite" in self.read_backends
            and os.path.lexists(
                os.path.join(root_str, DATABASE_FILENAME)  # ruff: ignore[os-path-join] -- string-path probe, no Path per check
            )
        )

    def _untracked_store(self) -> MetadataStore | None:
        """Return the active read backend directly when *self.key* has no replication state."""
        if self.is_toml_only():
            return TomlStore(self.path, self.root)
        session: _Session | None = getattr(_ACTIVE, "sessions", {}).get(self.root)
        if session is not None and self.key in session.changed:
            return None
        local, _ = _load(TomlStore(self.root / JOURNAL_PATH, self.root))
        if self.key in local:
            return None

        def probe(store: MetadataStore, records: dict[str, _Record]) -> MetadataStore | None:
            if self.key in records:
                return None
            receipts = self._other_receipts(store.name, local)
            if any(self.key in replica for replica in receipts.values()):
                return None
            return store

        return self._read_from(probe, local)

    def exists(self) -> bool:
        """True when the winning record exists and is not a deletion."""
        direct = self._untracked_store()
        if direct is not None:
            return direct.exists()
        record = self._view()
        return record is not None and not record.deleted

    def snapshot(self) -> bytes | None:
        """Winning document bytes, or ``None`` when absent or deleted."""
        record = self._view()
        return record.content.encode("utf-8") if record is not None and not record.deleted else None

    def digest(self) -> str | None:
        """Content SHA-256 of the winning record, or ``None`` when absent."""
        direct = self._untracked_store()
        if direct is not None:
            return direct.digest()
        record = self._view()
        return record.content_sha256 if record is not None and not record.deleted else None

    def cache_digest(self) -> str | None:
        """Fast internal content token for cache/sidecar validation."""
        direct = self._untracked_store()
        if direct is not None:
            return direct.cache_digest() if type(direct) is TomlStore else direct.digest()
        record = self._view()
        return record.content_sha256 if record is not None and not record.deleted else None

    def fingerprint(self) -> Fingerprint:
        """Version fingerprint; empty when the document is absent or deleted."""
        direct = self._untracked_store()
        if direct is not None:
            return direct.fingerprint()
        record = self._view()
        if record is None or record.deleted:
            return ()
        return ((self.key, record.updated_at_ns, int(record.content_sha256, 16), 0, 1),)

    def inputs(self) -> tuple[Path, ...]:
        """Journal plus every read backend's input paths, sorted."""
        return tuple(
            sorted(
                {
                    self.root / JOURNAL_PATH,
                    *(
                        path
                        for name in self.read_backends
                        for path in self.store(name, self.key).inputs()
                    ),
                }
            )
        )

    def documents(self, *, recursive: bool = False) -> tuple[Path, ...]:
        """Live document paths across replicas after winner selection."""
        local, _ = _load(TomlStore(self.root / JOURNAL_PATH, self.root))
        in_session = self.root in getattr(_ACTIVE, "sessions", {})

        def discover(store: MetadataStore, records: dict[str, _Record]) -> tuple[Path, ...]:
            receipts = self._other_receipts(store.name, local)
            store_keys = {
                path.relative_to(self.root).as_posix()
                for path in store.documents(recursive=recursive)
            }
            receipt_keys: set[str] = set()
            for replica in receipts.values():
                receipt_keys.update(replica)
            keys = store_keys | set(local) | set(records) | receipt_keys
            paths = []
            for key in sorted(keys):
                path = self.root / key
                if not path.is_relative_to(self.path.parent) or (
                    not recursive and path.parent != self.path.parent
                ):
                    continue
                if (
                    key in store_keys
                    and key not in local
                    and key not in records
                    and key not in receipt_keys
                ):
                    paths.append(path)
                    continue
                if in_session:
                    candidates = [local[key]] if key in local else []
                    observed = _observed(self.store(store.name, key), records.get(key))
                    if observed is not None:
                        candidates.append(observed)
                    candidates.extend(self._external_edits(key, receipts))
                    record = _winner(key, candidates)
                else:
                    # The same winner as that document's own view, which is
                    # memoized by input fingerprints: exists() and read() of the
                    # document then reuse it instead of re-reading every replica.
                    record = type(self)(
                        path, self.root, self.read_backends, self.write_backends, self.factories
                    )._view()
                if record is not None and not record.deleted:
                    paths.append(path)
            return tuple(paths)

        return self._read_from(discover, local)

    def reconcile(
        self,
        *,
        dry_run: bool = False,
        validate: Callable[[Path, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Repair available replicas and durably queue unavailable destinations.

        With ``dry_run=True``, inspect and report reconciliation without publishing.
        """
        if dry_run:
            session = _Session(self)
            session.validator = validate
            try:
                session.open(transactional=False)
                session.reconcile()
                session.validate()
                session.divergence = session.diverged()
            finally:
                session.close()
        else:
            with self.transaction():
                session = _ACTIVE.sessions[self.root]
                session.validator = validate
                session.report_divergence = True
        diverged = session.divergence or {}
        items = [
            {
                "backend": name,
                "pending": name in session.pending,
                "documents": len(session.records),
                "diverged": diverged.get(name, []),
            }
            for name in self.write_backends
        ]
        return {"items": items, "total": len(items), "dry_run": dry_run}

    def adopt(self, source: str) -> None:
        """Make backend *source* authoritative for the replica set.

        A document missing on *source* is adopted as a deletion. Existing content
        on other replicas is replaced by the selected state.
        """
        with self.transaction():
            _ACTIVE.sessions[self.root].adopt(source)

    def write(self, doc: dict[str, Any], _description: str) -> None:
        """Stage *doc* rendered as TOML (empty render becomes a newline)."""
        self.write_text(render(doc) or "\n")

    def text(self) -> str | None:
        """Winning document text, or ``None`` when absent or deleted."""
        record = self._view()
        return record.content if record is not None and not record.deleted else None

    def write_text(self, content: str) -> None:
        """Stage *content* as the document in the active transaction."""
        with self.transaction():
            _ACTIVE.sessions[self.root].stage(self.key, content)

    def provisioned(self) -> bool:
        """True when any read backend already holds this document."""
        return any(self.store(name, self.key).provisioned() for name in self.read_backends)

    def remove(self) -> None:
        """Stage a deletion of this document for the active transaction."""
        with self.transaction():
            _ACTIVE.sessions[self.root].stage(self.key, None)

    @contextlib.contextmanager
    def transaction(self) -> Generator[None]:
        """Replicated transaction scope; nested use joins the active session."""
        with project_transaction(self.root, self.path.name):
            sessions: dict[Path, _Session] | None = getattr(_ACTIVE, "sessions", None)
            if sessions is None:
                sessions = {}
                _ACTIVE.sessions = sessions
            if self.root in sessions:
                yield
                return
            session = _Session(self)
            sessions[self.root] = session
            error: BaseException | None = None
            try:
                session.open()
                yield
                session.finish()
            except BaseException as exc:
                error = exc
                raise
            finally:
                try:
                    session.close(error)
                finally:
                    sessions.pop(self.root, None)
