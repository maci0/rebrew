"""Share qualified keys and parsed reads across function and data stores.

Data documents use format 2. Function documents use format 3 and also allow
a ``source`` table. Only qualified tables such as ``SERVER.0x01006364`` become
``{(module, va): fields}``. The cache uses the selected store fingerprint.
Writes go through the storage API.
"""

import logging
import re
import threading
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path, PurePath
from typing import Any
lazy import contextlib
lazy import gc
lazy import os
lazy import unicodedata
lazy from collections.abc import Sequence
lazy from datetime import UTC, datetime

lazy import msgspec
lazy import tomlkit
lazy from tomlkit import TOMLDocument

lazy from rebrew.metadata.pgsql import PgsqlStore
lazy from rebrew.metadata.pgsql import reading as pgsql_reading
lazy from rebrew.metadata.replication import RoutedStore
lazy from rebrew.metadata.source_schema import validate_source_metadata
lazy from rebrew.metadata.sqlite import SqliteStore
lazy from rebrew.metadata.sqlite import reading as sqlite_reading
lazy from rebrew.metadata.storage import Fingerprint, TomlStore, metadata_store
lazy from rebrew.utils import atomic_write_bytes, clone_plain

FORMAT_KEY = "format"
FORMAT_VERSION = 2
FUNCTION_FORMAT_VERSION = 3

#: Field value types shared between ``rebrew-functions.toml`` and ``rebrew-data.toml``.
SHARED_METADATA_FIELD_TYPES: dict[str, type | tuple[type, ...]] = {
    "size": int,
    "note": str,
    "status": str,
    "updated_by": str,
    "updated_at": str,
    "origins": dict,
    "verification": dict,
}


def _is_src_dir(path: PurePath) -> bool:
    """Whether *path* is named ``src``, under its parser's case rules.

    On a case-insensitive filesystem (Windows, default macOS) ``SRC`` is the
    same entry as ``src``; on POSIX the two spellings are distinct trees and
    must not be conflated, so the fold is the parser's own ``normcase``.
    """
    name = path.name
    return name == "src" or path.parser.normcase(name) == path.parser.normcase("src")


def _is_functions_store(path: PurePath) -> bool:
    """Whether *path* names the functions store, under its parser's case rules."""
    name = path.name
    return name == "rebrew-functions.toml" or path.parser.normcase(name) == path.parser.normcase(
        "rebrew-functions.toml"
    )


def resolve_metadata_dir(directory: Path | str | Any) -> Path:
    """Resolve *directory* to a :class:`pathlib.Path`, extracting ``cfg.metadata_dir`` if given config."""
    if isinstance(directory, Path):
        # Source scans pass resolved paths here per file and per store read;
        # probing two attributes and rebuilding the Path cost more than the rest.
        p = directory
    elif hasattr(directory, "metadata_dir"):
        return Path(getattr(directory, "metadata_dir"))  # ruff: ignore[getattr-with-constant] -- duck-typed directory protocol, name is a string
    elif hasattr(directory, "reversed_dir"):
        if hasattr(directory, "root") and directory.root is not None:
            return Path(getattr(directory, "root"))  # ruff: ignore[getattr-with-constant] -- duck-typed directory protocol, name is a string
        rev = Path(getattr(directory, "reversed_dir"))  # ruff: ignore[getattr-with-constant] -- duck-typed directory protocol, name is a string
        return rev.parent.parent if _is_src_dir(rev.parent) else rev.parent
    else:
        p = Path(directory)
    if (
        _is_src_dir(p)
        and not metadata_store(p / "rebrew-functions.toml").exists()
        and not metadata_store(p / "rebrew-data.toml").exists()
        and (
            metadata_store(p.parent / "rebrew-functions.toml").exists()
            or metadata_store(p.parent / "rebrew-data.toml").exists()
        )
    ):
        return p.parent
    return p


def resolved_store_path(directory: Path | str, filename: str) -> Path:
    """``<directory>/<filename>`` under the caller's spelling.

    The path is absolute but not symlink-resolved: reads follow the current
    link target, so a project symlink retargeted during a long-lived process
    reaches the new store, and a relative spelling after a ``chdir`` cannot
    keep the previous working directory.  Resolving eagerly would cache the
    first target for the process, and would also re-resolve whenever a store
    write bumps the directory mtime.
    """
    # abspath normalizes dot segments without following symlinks; resolve()
    # would pin the current target.
    return Path(os.path.abspath(directory)) / filename  # ruff: ignore[os-path-abspath] -- abspath before Path keeps symlink roots stable


def stamp_format(doc: Any, *, version: int | None = None) -> None:
    """Stamp a new document; reject an existing document with another schema."""
    expected = version if version is not None else doc.get(FORMAT_KEY, FORMAT_VERSION)
    current = doc.get(FORMAT_KEY, expected)
    if (
        (not isinstance(current, int) or isinstance(current, bool))
        or current != expected
        or expected not in {FORMAT_VERSION, FUNCTION_FORMAT_VERSION}
    ):
        raise ValueError(f"unsupported metadata format {current!r}; expected {expected}")
    doc[FORMAT_KEY] = expected


def stamp_now(now: datetime | None, *, timespec: str = "auto") -> str:
    """Render *now* (default: the wall clock) as an aware UTC ISO stamp.

    A naive *now* is interpreted as UTC. Stored stamps include an offset, as
    required by :func:`parse_stamp`.

    Without *now* the stamp is :func:`rebrew.utils.wall_clock`, never
    ``SOURCE_DATE_EPOCH``: ``updated_at`` and ``changed_at`` record when the
    write happened.
    """
    if now is None:
        from rebrew.utils import wall_clock

        moment = wall_clock()
    else:
        moment = now
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    if timespec not in ("auto", "hours", "minutes", "seconds", "milliseconds", "microseconds"):
        raise ValueError("Unknown timespec value")
    return moment.astimezone(UTC).isoformat(timespec=timespec)


def generated_stamp(*, timespec: str = "seconds") -> str:
    """Stamp a generated artifact, honoring ``SOURCE_DATE_EPOCH`` when set.

    Header and figure generators embed this in shipped bytes, so a
    validated build epoch pins it (the reproducible-builds convention the
    verify report and the native compile paths already follow); without
    one the wall clock stands, as :func:`stamp_now` renders it. History
    stamps (``updated_at``, ``changed_at``) keep :func:`stamp_now` and are
    never pinned.
    """
    from rebrew.config import source_date_epoch

    epoch = source_date_epoch()
    if epoch is None:
        return stamp_now(None, timespec=timespec)
    return stamp_now(datetime.fromtimestamp(int(epoch), UTC), timespec=timespec)


def utc_from_epoch_ns(ns: int) -> datetime:
    """The aware UTC instant *ns* nanoseconds after the epoch, exactly.

    ``fromtimestamp(ns / 1e9)`` goes through a float: at the current epoch
    it rounds past the stored nanosecond (``... .123456789`` renders
    ``.123457``), and near year 9999 it overflows ``datetime`` outright.
    Integer ``divmod`` keeps every representable nanosecond stamp exact
    up to the microsecond ceiling ``datetime`` can render.
    """
    seconds, remainder_ns = divmod(ns, 1_000_000_000)
    from datetime import timedelta

    return datetime.fromtimestamp(seconds, UTC) + timedelta(microseconds=remainder_ns // 1_000)


# Fast path for canonical UTC ISO stamps (valid calendar days 01..31;
# Feb 29 leap years and non-UTC offsets fall through to parse_stamp).
UTC_ISO_FAST_MATCH = re.compile(
    r"^\d{4}-(?:"
    r"(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])"
    r"|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)"
    r"|02-(?:0[1-9]|1\d|2[0-8])"
    r")T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?\+00:00\Z"
).match


@lru_cache(maxsize=16384)
def _parse_iso_stamp(raw: str) -> tuple[datetime | None, bool]:
    """Parse stripped ISO 8601 *raw*; return ``(datetime | None, has_tz)``."""
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(raw)
    except ValueError:
        return None, False
    return stamp, (stamp.tzinfo is not None and stamp.utcoffset() is not None)


def parse_stamp(value: str, *, field: str) -> datetime:
    """Parse an ISO 8601 stamp that must name its zone, as an aware datetime.

    Normalize a trailing ``Z`` or ``z`` to ``+00:00`` for consistent parsing.
    A parse failure and a zone-less stamp raise the same ``ValueError``
    naming *field*, so callers never surface the raw ``Invalid isoformat
    string`` for a stamp that simply lacks its zone.
    """
    raw = value.strip()
    stamp, has_tz = _parse_iso_stamp(raw)
    if stamp is None:
        # An unparseable stamp is not zone-less: blaming the timezone sent
        # repairs after an offset the row already had (or could never parse),
        # hiding the real defect.
        raise ValueError(f"{field} is not an ISO 8601 timestamp: {raw!r}")
    if not has_tz:
        raise ValueError(f"{field} requires a timezone")
    return stamp


def _retired_source_store_exists(path: Path) -> bool:
    """True when a retired ``rebrew-source.toml`` or ``rebrew-source.d/*.toml`` exists."""
    parent = path.parent
    try:
        (parent / "rebrew-source.toml").stat()
        return True
    except FileNotFoundError:
        pass
    try:
        with os.scandir(parent / "rebrew-source.d") as entries:
            return any(
                entry.name.casefold().endswith(".toml")
                and len(entry.name) > len(".toml")
                and entry.is_file()
                for entry in entries
            )
    except FileNotFoundError, NotADirectoryError:
        return False


def metadata_format(path: Path) -> int:
    """Select the current schema and refuse the retired separate source store."""
    if _is_functions_store(path):
        if _retired_source_store_exists(path):
            raise ValueError(
                "separate rebrew-source.toml is retired; run rebrew source consolidate --dry-run"
            )
        return FUNCTION_FORMAT_VERSION
    return FORMAT_VERSION


logger = logging.getLogger(__name__)

#: Serializes metadata-doc cache mutations (``rebrew-functions.toml`` /
#: ``rebrew-data.toml``): ``rebrew verify --jobs N`` workers fill it while
#: ``rebrew test`` / match / GA writers pop after STATUS promotion.
_METADATA_DOC_CACHE_LOCK = threading.Lock()
#: Entry cap, so a long-lived process walking many roots (or a pytest session
#: with unique tmp_path TOMLs) does not retain every parsed table. FIFO eviction.
_METADATA_DOC_CACHE_MAX = 64
#: Publication counter, bumped under the lock on every store/pop/clear. A
#: reader snapshots it before parsing; if it changed by publish time, a writer
#: (and maybe a post-write reader) raced the parse, so the stale parse is not
#: published over theirs. A stale entry without a race (same-stat rewrite)
#: keeps the old value and is overwritten normally.
_METADATA_DOC_PUBLISH_SEQ = 0
#: Version of the on-disk parsed-row sidecar. The fingerprint covers input,
#: not parser, so sidecars from older row semantics must not be read. Bump
#: when :func:`parse_metadata_doc` output changes or the sidecar token gains a
#: component (v2 adds the store digest, so stat-only-token sidecars never match).
_DOC_CACHE_VERSION = 3

#: Path and ``(mtime_ns, ctime_ns, size, ino)`` per metadata input. mtime alone
#: misses a rewrite within one tick (coarse filesystems, ``cp -p``); atomic
#: renames give a new inode, and ctime catches in-place mtime-restoring rewrites.
MetadataDocFingerprint = tuple[
    tuple[str, int, int, int, int] | tuple[str, int, int, int, int, str] | tuple[str, str], ...
]
MetadataDocCache = dict[Path, tuple[MetadataDocFingerprint, dict[tuple[str, int], dict[str, Any]]]]


_SLIM_OMIT_FIELDS: frozenset[str] = frozenset({"verification", "status_history"})
_SLIM_DOC_CACHE: MetadataDocCache = {}
_NOHIST_OMIT_FIELDS: frozenset[str] = frozenset({"binding_history", "status_history"})
_NOHIST_DOC_CACHE: MetadataDocCache = {}


def pop_metadata_doc_cache(
    cache: MetadataDocCache,
    path: Path,
) -> None:
    """Drop one entry from a metadata-doc cache under the shared lock.

    Also retire the on-disk sidecars for *path*: writers pop after replacing
    the store, and the next read must re-parse the new bytes rather than
    serve the sidecar written for the pre-write document when the new file
    lands in the same stat slot (a same-size in-place rewrite with a
    restored mtime on a filesystem whose ctime does not move).  The digest
    half of the token catches that case too; unlinking keeps the stale
    sidecar from being parsed on every read until something rewrites it.
    """
    global _METADATA_DOC_PUBLISH_SEQ
    sidecar = _doc_cache_file(path)
    slim_sidecar = _slim_doc_cache_file(path)
    nohist_sidecar = _nohist_doc_cache_file(path)
    from rebrew.metadata.storage import digest_sidecar_path

    digest_sidecar = digest_sidecar_path(path)
    with _METADATA_DOC_CACHE_LOCK:
        cache.pop(path, None)
        _SLIM_DOC_CACHE.pop(path, None)
        _NOHIST_DOC_CACHE.pop(path, None)
        _WRITTEN_DOC_CACHES.pop(sidecar, None)
        _WRITTEN_DOC_CACHES.pop(slim_sidecar, None)
        _WRITTEN_DOC_CACHES.pop(nohist_sidecar, None)
        _METADATA_DOC_PUBLISH_SEQ += 1
    sidecar.unlink(missing_ok=True)
    slim_sidecar.unlink(missing_ok=True)
    nohist_sidecar.unlink(missing_ok=True)
    digest_sidecar.unlink(missing_ok=True)


def clear_digest_memo() -> None:
    """Ask the active store to drop its stat-keyed CRC digest memo.

    A cold claimant must not answer its timed digest from this memo, so
    ``clear_metadata_doc_cache(cold=True)`` calls it: leaving it warm turns
    the digest half of a cold read into a stat lookup, passing a
    digest-regression unseen. Domain code reaches the memo only through the
    storage layer, never the file backend module itself.
    """
    from rebrew.metadata.storage import clear_store_digest_memo

    clear_store_digest_memo()


def clear_metadata_doc_cache(
    cache: MetadataDocCache,
    *,
    cold: bool = False,
) -> None:
    """Clear a metadata-doc cache under the shared lock.

    ``cold=True`` additionally retires this process's written-sidecar
    records and deletes the on-disk sidecars beside ``cache``'s stores, so
    the next read re-parses the TOML instead of decoding the JSON sidecar
    a prior read wrote. Benchmarks and tests that claim a cold read must
    use it: the plain clear leaves a warm sidecar that turns every timed
    unit into a sidecar decode, passing a TOML-parse regression unseen.
    The digest sidecar and stat memo go too: a surviving digest sidecar
    lets the next read skip hashing the store bytes it claims to time.
    The parsed-TOML-member memo and stamp-parse memo go too: a surviving
    member lets the next load reuse the parse instead of re-parsing.
    """
    global _METADATA_DOC_PUBLISH_SEQ
    sidecars: list[Path] = []
    with _METADATA_DOC_CACHE_LOCK:
        # Snapshot the cold paths under the lock: ``verify --jobs N`` workers
        # publish into both caches concurrently, and an unlocked iteration
        # here raises ``RuntimeError: dictionary changed size during
        # iteration`` (and can miss a just-published path's sidecar).
        paths = list(cache) if cold else []
        if cold:
            seen_paths = set(paths)
            for extra in (_SLIM_DOC_CACHE, _NOHIST_DOC_CACHE):
                for p in extra:
                    if p not in seen_paths:
                        seen_paths.add(p)
                        paths.append(p)
        cache.clear()
        _SLIM_DOC_CACHE.clear()
        _NOHIST_DOC_CACHE.clear()
        _METADATA_DOC_PUBLISH_SEQ += 1
        if cold:
            from rebrew.metadata.storage import digest_sidecar_path

            for path in paths:
                for sidecar in (
                    _doc_cache_file(path),
                    _slim_doc_cache_file(path),
                    _nohist_doc_cache_file(path),
                    digest_sidecar_path(path),
                ):
                    _WRITTEN_DOC_CACHES.pop(sidecar, None)
                    sidecars.append(sidecar)
    for sidecar in sidecars:
        sidecar.unlink(missing_ok=True)
    if cold:
        clear_digest_memo()
        # Parsed-member memo and stamp parses survive a cold doc clear,
        # so the next load reuses them instead of re-parsing; a cold
        # claimant timed those hits as cold work. Clear through storage,
        # mirroring clear_digest_memo's no-import-if-absent rule.
        from rebrew.metadata.storage import clear_store_parsed_members

        clear_store_parsed_members()
        _parse_iso_stamp.cache_clear()


def copy_file_index(
    index: dict[str, list[tuple[str, int, dict[str, Any]]]],
) -> dict[str, list[tuple[str, int, dict[str, Any]]]]:
    """A per-call copy of a built file index: new dict, new lists, new row dicts."""
    return {
        path: [(module, va, dict(entry)) for module, va, entry in rows]
        for path, rows in index.items()
    }


def _doc_cache_file(path: Path) -> Path:
    """Parsed-document cache beside the project, not beside the locked store."""
    return path.parent / ".rebrew" / "metadata-doc" / f"{path.name}.json"


def _slim_doc_cache_file(path: Path) -> Path:
    """Inventory-only projection sidecar omitting verification/history blobs."""
    return path.parent / ".rebrew" / "metadata-doc" / f"{path.name}.slim.json"


def _nohist_doc_cache_file(path: Path) -> Path:
    """On-demand projection sidecar omitting binding_history/status_history (keeps verification)."""
    return path.parent / ".rebrew" / "metadata-doc" / f"{path.name}.nohist.json"


_KNOWN_FIELDS_SORTED_CACHE: dict[frozenset[str], list[str]] = {}
_KNOWN_FIELDS_KEY_CACHE: dict[frozenset[str], str] = {}
_LOWERED_KNOWN_FIELDS_CACHE: dict[frozenset[str], frozenset[str]] = {}
_DOC_CACHE_PAYLOAD_TYPE: Any = None
_DOC_CACHE_JSON_DECODER: Any = None
_DOC_CACHE_MSGPACK_ROWS_DECODER: Any = None
_MSGPACK_MAGIC = b"RBM1"


def _known_fields_key(known_fields: frozenset[str] | None) -> str:
    if known_fields is None:
        return ""
    with _METADATA_DOC_CACHE_LOCK:
        cached = _KNOWN_FIELDS_KEY_CACHE.get(known_fields)
        if cached is not None:
            return cached
        key = ",".join(sorted(known_fields))
        if len(_KNOWN_FIELDS_KEY_CACHE) < 64:
            _KNOWN_FIELDS_KEY_CACHE[known_fields] = key
        return key


def _lowered_known_fields(known_fields: frozenset[str]) -> frozenset[str]:
    with _METADATA_DOC_CACHE_LOCK:
        cached = _LOWERED_KNOWN_FIELDS_CACHE.get(known_fields)
        if cached is not None:
            return cached
        lowered = frozenset(f.lower() for f in known_fields if f.lower().upper() == f)
        if len(_LOWERED_KNOWN_FIELDS_CACHE) < 64:
            _LOWERED_KNOWN_FIELDS_CACHE[known_fields] = lowered
        return lowered


def _doc_cache_payload_type() -> Any:
    global _DOC_CACHE_PAYLOAD_TYPE
    # Warm and cold paths both take the lock: an unlocked warm-path load can
    # observe the class reference before its body is visible under
    # free-threading (same barrier rule as BinaryInfo.data). Build the class
    # outside the lock so concurrent first callers do not hold the cache lock
    # across msgspec.Struct construction; last coherent publish wins.
    with _METADATA_DOC_CACHE_LOCK:
        cached = _DOC_CACHE_PAYLOAD_TYPE
        if cached is not None:
            return cached

    class _DocCachePayload(msgspec.Struct):
        version: int
        fingerprint: list[Any]
        rows: list[tuple[str, int, dict[str, Any]]]

    with _METADATA_DOC_CACHE_LOCK:
        if _DOC_CACHE_PAYLOAD_TYPE is None:
            _DOC_CACHE_PAYLOAD_TYPE = _DocCachePayload
        return _DOC_CACHE_PAYLOAD_TYPE


def _doc_cache_json_decoder() -> Any:
    global _DOC_CACHE_JSON_DECODER
    with _METADATA_DOC_CACHE_LOCK:
        cached = _DOC_CACHE_JSON_DECODER
        if cached is not None:
            return cached
    decoder = msgspec.json.Decoder(type=_doc_cache_payload_type())
    with _METADATA_DOC_CACHE_LOCK:
        if _DOC_CACHE_JSON_DECODER is None:
            _DOC_CACHE_JSON_DECODER = decoder
        return _DOC_CACHE_JSON_DECODER


def _doc_cache_msgpack_rows_decoder() -> Any:
    global _DOC_CACHE_MSGPACK_ROWS_DECODER
    with _METADATA_DOC_CACHE_LOCK:
        cached = _DOC_CACHE_MSGPACK_ROWS_DECODER
        if cached is not None:
            return cached
    decoder = msgspec.msgpack.Decoder(type=dict[tuple[str, int], dict[str, Any]])
    with _METADATA_DOC_CACHE_LOCK:
        if _DOC_CACHE_MSGPACK_ROWS_DECODER is None:
            _DOC_CACHE_MSGPACK_ROWS_DECODER = decoder
        return _DOC_CACHE_MSGPACK_ROWS_DECODER


def _fingerprint_token(
    fingerprint: Fingerprint,
    known_fields: frozenset[str] | None,
    digest: str | None = None,
) -> list[Any]:
    # The digest beside the stat parts changes the token on a same-stat
    # rewrite of an aged store.
    fields_list: list[str] | None = None
    if known_fields is not None:
        with _METADATA_DOC_CACHE_LOCK:
            # Hand out a copy: the token is persisted into the sidecar
            # payload, and the live cached list would let one caller's
            # mutation poison every later token for this field set.
            cached_fields = _KNOWN_FIELDS_SORTED_CACHE.get(known_fields)
            if cached_fields is None:
                fields_list = sorted(known_fields)
                if len(_KNOWN_FIELDS_SORTED_CACHE) < 64:
                    _KNOWN_FIELDS_SORTED_CACHE[known_fields] = list(fields_list)
            else:
                fields_list = list(cached_fields)
    return [
        [list(part) for part in fingerprint],
        fields_list,
        digest,
    ]


#: ``sidecar -> (stat identity, fingerprint token)`` per sidecar this process
#: wrote. One still holding that write is stale for any other token, so reads
#: skip parsing it (else an edit batch parses guild-rebrew's 22 MB functions
#: sidecar once per edit only to find it stale).
_WRITTEN_DOC_CACHES: OrderedDict[Path, tuple[tuple[int, int, int, int], list[Any]]] = OrderedDict()


def _sidecar_identity(path: Path) -> tuple[int, int, int, int] | None:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        logger.debug("metadata doc sidecar stat failed for %s: %s", path, exc)
        return None
    return (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)


#: Nested pause of cyclic GC while decoding large JSON sidecars. Own lock:
#: must not share :data:`_METADATA_DOC_CACHE_LOCK`, or a data-scan decode
#: that reuses these helpers would contend with every doc-cache lookup, and
#: an unlocked disable/enable pair races a peer's nest count (one worker
#: re-enables GC while another is still inside a pause).
_GC_PAUSE_LOCK = threading.Lock()
_GC_PAUSE_DEPTH = 0
_GC_WAS_ENABLED = False


def pause_cyclic_gc() -> None:
    """Disable cyclic GC for a nested critical section (process-wide)."""
    global _GC_PAUSE_DEPTH, _GC_WAS_ENABLED
    with _GC_PAUSE_LOCK:
        if _GC_PAUSE_DEPTH == 0:
            _GC_WAS_ENABLED = gc.isenabled()
            if _GC_WAS_ENABLED:
                gc.disable()
        _GC_PAUSE_DEPTH += 1


def resume_cyclic_gc() -> None:
    """Undo one :func:`pause_cyclic_gc`; re-enable GC when the nest unwinds."""
    global _GC_PAUSE_DEPTH, _GC_WAS_ENABLED
    with _GC_PAUSE_LOCK:
        # A mismatched resume (no matching pause) must not drive depth
        # negative: the next pause would skip ``gc.disable`` and leave a
        # peer's decode under a false nest, re-enabling GC mid-parse.
        if _GC_PAUSE_DEPTH <= 0:
            return
        _GC_PAUSE_DEPTH -= 1
        if _GC_PAUSE_DEPTH == 0 and _GC_WAS_ENABLED:
            _GC_WAS_ENABLED = False
            gc.enable()


def validate_slim_doc_cache(raw: bytes) -> None:
    """Check a backup's slim sidecar structure. Only the live reader checks freshness."""
    if not raw.startswith(_MSGPACK_MAGIC):
        import json

        if not isinstance(json.loads(raw), dict):
            raise ValueError("not a JSON object")
        return
    end = 8 + int.from_bytes(raw[4:8], "little")
    if end >= len(raw):
        raise ValueError("truncated slim metadata cache")
    view = memoryview(raw)
    msgspec.json.decode(view[8:end], type=tuple[int, list[Any]])
    _doc_cache_msgpack_rows_decoder().decode(view[end:])


def _read_doc_cache(
    path: Path,
    fingerprint: Fingerprint,
    known_fields: frozenset[str] | None,
    digest: str | None = None,
    *,
    cache_path: Path | None = None,
) -> dict[tuple[str, int], dict[str, Any]] | None:
    """Return a previously parsed document, or None when the cache is absent or stale.

    Supports both compact ``RBM1`` MessagePack sidecars (full ``.json`` and
    ``.slim.json``) written by this process and legacy JSON sidecars. A
    truncated or foreign file misses and the TOML is parsed again. A missing
    digest (the store could not be hashed) also misses: without it the stat
    token cannot tell a same-stat rewrite from the bytes the sidecar holds.
    """
    if digest is None:
        return None
    if cache_path is None:
        cache_path = _doc_cache_file(path)
    token = _fingerprint_token(fingerprint, known_fields, digest)
    with _METADATA_DOC_CACHE_LOCK:
        written = _WRITTEN_DOC_CACHES.get(cache_path)
    if written is not None and written[1] != token and _sidecar_identity(cache_path) == written[0]:
        return None
    try:
        with cache_path.open("rb") as fh:
            magic = fh.read(8)
            if len(magic) == 8 and magic[:4] == _MSGPACK_MAGIC:
                hdr_len = int.from_bytes(magic[4:8], "little")
                expected_hdr = msgspec.json.encode([_DOC_CACHE_VERSION, token])
                if hdr_len != len(expected_hdr):
                    return None
                hdr_bytes = fh.read(hdr_len)
                if hdr_bytes != expected_hdr:
                    return None
                raw_rows = fh.read()
                pause_cyclic_gc()
                try:
                    return _doc_cache_msgpack_rows_decoder().decode(raw_rows)
                finally:
                    resume_cyclic_gc()
            expected_prefix = (
                msgspec.json.encode({"version": _DOC_CACHE_VERSION, "fingerprint": token})[:-1]
                + b',"rows":['
            )
            head = magic + fh.read(max(0, len(expected_prefix) + 64 - len(magic)))
            has_bom = head.startswith(b"\xef\xbb\xbf")
            if has_bom:
                head = head[3:]
            # Reject stale compact msgspec.json.encode sidecars in <0.05 ms
            # without decoding 30+ MiB.
            if (
                head.startswith(b'{"version":')
                and b',"rows":[' in head
                and not head.startswith(expected_prefix)
            ):
                return None
            rest = fh.read()
            raw = head + rest
        # Decoded JSON contains only acyclic plain containers; pausing cyclic
        # GC avoids repeated Gen-2 scans over 150k+ freshly allocated dicts.
        pause_cyclic_gc()
        try:
            payload = _doc_cache_json_decoder().decode(raw)
            if payload.version != _DOC_CACHE_VERSION or payload.fingerprint != token:
                return None
            return {(module, va): fields for module, va, fields in payload.rows}
        finally:
            resume_cyclic_gc()
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, msgspec.DecodeError) as exc:
        # An unreadable sidecar is not a cold cache: every read would silently
        # re-parse and retry. Report it once per failure, like the verify cache.
        logger.warning("ignoring unreadable metadata doc cache %s: %s", cache_path, exc)
        return None


def _record_written_sidecar(cache_path: Path, token: list[Any]) -> None:
    identity = _sidecar_identity(cache_path)
    with _METADATA_DOC_CACHE_LOCK:
        if identity is None:
            _WRITTEN_DOC_CACHES.pop(cache_path, None)
            return
        _WRITTEN_DOC_CACHES[cache_path] = (identity, token)
        _WRITTEN_DOC_CACHES.move_to_end(cache_path)
        while len(_WRITTEN_DOC_CACHES) > _METADATA_DOC_CACHE_MAX:
            _WRITTEN_DOC_CACHES.popitem(last=False)


def _write_sidecar(cache_path: Path, token: list[Any], rows: list[Any], label: str) -> bool:
    payload = {"version": _DOC_CACHE_VERSION, "fingerprint": token, "rows": rows}
    try:
        atomic_write_bytes(cache_path, msgspec.json.encode(payload), durable=False)
    except OSError as exc:
        logger.debug("%s write skipped for %s: %s", label, cache_path, exc)
        return False
    _record_written_sidecar(cache_path, token)
    return True


def _write_projection_doc_cache(
    path: Path,
    fingerprint: Fingerprint,
    known_fields: frozenset[str] | None,
    result: dict[tuple[str, int], dict[str, Any]],
    digest: str | None,
    *,
    cache_path: Path,
    omit_a: str,
    omit_b: str,
    label: str,
    token: list[Any] | None = None,
    hdr_bytes: bytes | None = None,
    pre_encoded_rows: bytes | None = None,
) -> None:
    """Write an ``RBM1`` projection sidecar omitting *omit_a* and *omit_b*."""
    if digest is None or not _is_functions_store(path):
        return
    proj_rows: dict[tuple[str, int], dict[str, Any]] | None = None
    for key, fields in result.items():
        has_a = omit_a in fields
        has_b = omit_b in fields
        if has_a or has_b:
            if proj_rows is None:
                proj_rows = result.copy()
            proj_fields = fields.copy()
            if has_a:
                del proj_fields[omit_a]
            if has_b:
                del proj_fields[omit_b]
            proj_rows[key] = proj_fields
    resolved_token = (
        token if token is not None else _fingerprint_token(fingerprint, known_fields, digest)
    )
    resolved_hdr = (
        hdr_bytes
        if hdr_bytes is not None
        else msgspec.json.encode([_DOC_CACHE_VERSION, resolved_token])
    )
    if proj_rows is None and pre_encoded_rows is not None:
        rows_bytes = pre_encoded_rows
    else:
        target_rows = result if proj_rows is None else proj_rows
        try:
            rows_bytes = msgspec.msgpack.encode(target_rows)
        except OverflowError, TypeError:
            _write_sidecar(
                cache_path,
                resolved_token,
                [(module, va, fields) for (module, va), fields in target_rows.items()],
                label,
            )
            return
    body = _MSGPACK_MAGIC + len(resolved_hdr).to_bytes(4, "little") + resolved_hdr + rows_bytes
    try:
        atomic_write_bytes(cache_path, body, durable=False)
    except OSError as exc:
        logger.debug("%s write skipped for %s: %s", label, cache_path, exc)
        return
    _record_written_sidecar(cache_path, resolved_token)


def _write_slim_doc_cache(
    path: Path,
    fingerprint: Fingerprint,
    known_fields: frozenset[str] | None,
    result: dict[tuple[str, int], dict[str, Any]],
    digest: str | None = None,
    *,
    token: list[Any] | None = None,
    hdr_bytes: bytes | None = None,
    pre_encoded_rows: bytes | None = None,
) -> None:
    """Write the inventory-only slim projection sidecar for ``rebrew-functions.toml``."""
    _write_projection_doc_cache(
        path,
        fingerprint,
        known_fields,
        result,
        digest,
        cache_path=_slim_doc_cache_file(path),
        omit_a="verification",
        omit_b="status_history",
        label="slim metadata doc cache",
        token=token,
        hdr_bytes=hdr_bytes,
        pre_encoded_rows=pre_encoded_rows,
    )


def _write_nohist_doc_cache(
    path: Path,
    fingerprint: Fingerprint,
    known_fields: frozenset[str] | None,
    result: dict[tuple[str, int], dict[str, Any]],
    digest: str | None = None,
    *,
    token: list[Any] | None = None,
    hdr_bytes: bytes | None = None,
    pre_encoded_rows: bytes | None = None,
) -> None:
    """Write the on-demand no-history projection sidecar for ``rebrew-functions.toml``."""
    _write_projection_doc_cache(
        path,
        fingerprint,
        known_fields,
        result,
        digest,
        cache_path=_nohist_doc_cache_file(path),
        omit_a="binding_history",
        omit_b="status_history",
        label="nohist metadata doc cache",
        token=token,
        hdr_bytes=hdr_bytes,
        pre_encoded_rows=pre_encoded_rows,
    )


def _write_doc_cache(
    path: Path,
    fingerprint: Fingerprint,
    known_fields: frozenset[str] | None,
    result: dict[tuple[str, int], dict[str, Any]],
    digest: str | None = None,
) -> None:
    """Store *result* for the next process. A failure leaves the TOML path working.

    Writes compact ``RBM1`` MessagePack sidecars (same format as the slim
    projection, skipping the per-row JSON tuple-to-dict rebuild on load) and
    falls back to JSON if MessagePack cannot encode a value.

    Not fsynced: the sidecar is derived from the TOML, so a crash costs one
    reparse rather than data, and a cold load waited on two fsyncs per store.
    A missing digest writes nothing: a sidecar keyed without one would be
    served on the stat token alone after a same-stat rewrite.
    """
    if digest is None:
        return
    token = _fingerprint_token(fingerprint, known_fields, digest)
    cache_path = _doc_cache_file(path)
    hdr_bytes = msgspec.json.encode([_DOC_CACHE_VERSION, token])
    rows_bytes: bytes | None = None
    wrote = False
    try:
        rows_bytes = msgspec.msgpack.encode(result)
    except OverflowError, TypeError:
        rows = [(module, va, fields) for (module, va), fields in result.items()]
        wrote = _write_sidecar(cache_path, token, rows, "metadata doc cache")
    else:
        body = _MSGPACK_MAGIC + len(hdr_bytes).to_bytes(4, "little") + hdr_bytes + rows_bytes
        try:
            atomic_write_bytes(cache_path, body, durable=False)
        except OSError as exc:
            logger.debug("metadata doc cache write skipped for %s: %s", cache_path, exc)
            return
        _record_written_sidecar(cache_path, token)
        wrote = True
    if wrote:
        _write_slim_doc_cache(
            path,
            fingerprint,
            known_fields,
            result,
            digest,
            token=token,
            hdr_bytes=hdr_bytes,
            pre_encoded_rows=rows_bytes,
        )


def _publish_doc_cache(
    target_cache: MetadataDocCache,
    path: Path,
    cache_key: MetadataDocFingerprint,
    digest: str | None,
    publish_seq: int,
    result: dict[tuple[str, int], dict[str, Any]],
) -> dict[tuple[str, int], dict[str, Any]]:
    """Publish *result* into *target_cache* and return it, or return an equal-key cached entry.

    When the cache changed since this read began, an entry under another key
    may be fresher than this parse: it is kept, and the read still answers its
    own rows.
    """
    global _METADATA_DOC_PUBLISH_SEQ
    evicted: Any = None
    replaced: Any = None
    # Allocate the entry tuple before taking the lock so a post-decode cyclic
    # GC triggered by the first allocation after resume_cyclic_gc() runs outside
    # _METADATA_DOC_CACHE_LOCK instead of stalling concurrent cache lookups.
    entry = (cache_key, result)
    with _METADATA_DOC_CACHE_LOCK:
        cached = target_cache.get(path)
        if cached is not None and cached[0] == cache_key and digest is not None:
            return cached[1]
        if cached is not None and publish_seq != _METADATA_DOC_PUBLISH_SEQ:
            return result
        if len(target_cache) >= _METADATA_DOC_CACHE_MAX and path not in target_cache:
            oldest = next(iter(target_cache))
            evicted = target_cache.pop(oldest, None)
        replaced = cached
        target_cache[path] = entry
        _METADATA_DOC_PUBLISH_SEQ += 1
    # Drop evicted/replaced dict graphs outside the lock so CPython's
    # deallocation of 150k+ nested dicts never stalls peer cache lookups.
    del evicted, replaced
    return result


def load_metadata_doc(
    path: Path,
    cache: MetadataDocCache,
    description: str,
    *,
    deepcopy: bool = True,
    known_fields: frozenset[str] | None = None,
    resolved: bool = False,
    slim: bool = False,
    omit_history: bool = False,
) -> dict[tuple[str, int], dict[str, Any]]:
    """Parse a qualified-key store into ``{(module, va): fields}``.

    Function and data stores share the validation and fingerprinted cache.
    The selected storage backend reads and parses the document.

    *path* is resolved for stable cache keys unless the caller already did
    (``resolved=True``; a whole-tree scan calls this once per source file).
    *cache* is the caller's
    stat-fingerprinted in-memory cache (invalidated by write helpers).  Returns an
    empty dict for a missing file or a valid store with no entries. Invalid or
    unreadable stores raise.  Pass *known_fields*
    (the store's closed field set, upper case) to have a hand-edited key that
    no reader understands reported instead of dropped.

    When *deepcopy* is True (default), each caller receives an isolated
    copy so mutating overlays cannot corrupt the cache.  Read-only
    overlays (annotation finalize, skip checks) pass ``deepcopy=False``
    to avoid cloning the whole table once per source file.

    When *slim* is True (``rebrew-functions.toml`` only), inventory-only
    callers that never read ``verification``, ``binding_history``, or
    ``status_history`` may be answered from the compact ``.slim.json``
    projection sidecar (~6x smaller) unless the full table is already warm
    in memory.

    When *omit_history* is True and *slim* is False (``rebrew-functions.toml``
    only), callers that need ``verification`` but never read
    ``binding_history`` or ``status_history`` may be answered from the
    on-demand ``.nohist.json`` projection sidecar unless the full table is
    already warm in memory.
    """
    if not resolved:
        # Not resolved_path: its memo keys on the leaf's lstat and misses a
        # retargeted ancestor symlink over a hardlinked store link.
        path = path.resolve()
    store = metadata_store(path)
    # Share one read-only SQLite/PostgreSQL connection across
    # fingerprint() -> digest() -> read() for DB backends (or routed readers),
    # skipping repeat connect + schema checks, without eagerly importing
    # unused DB backends on TOML-only routes.
    if type(store) is TomlStore:
        use_sqlite_scope = False
        use_pgsql_scope = False
    elif isinstance(store, RoutedStore):
        if store.is_toml_only():
            use_sqlite_scope = False
            use_pgsql_scope = False
        else:
            use_sqlite_scope = "sqlite" in store.read_backends
            use_pgsql_scope = "pgsql" in store.read_backends
    else:
        store_name = getattr(store, "name", None)
        use_sqlite_scope = store_name == "sqlite" or isinstance(store, SqliteStore)
        use_pgsql_scope = store_name == "pgsql" or isinstance(store, PgsqlStore)
    if use_sqlite_scope or use_pgsql_scope:
        with contextlib.ExitStack() as stack:
            if use_sqlite_scope:
                stack.enter_context(sqlite_reading())
            if use_pgsql_scope:
                stack.enter_context(pgsql_reading())
            return _load_metadata_doc_in_scope(
                path,
                cache,
                description,
                store,
                None,
                deepcopy=deepcopy,
                known_fields=known_fields,
                slim=slim,
                omit_history=omit_history,
            )
    return _load_metadata_doc_in_scope(
        path,
        cache,
        description,
        store,
        None,
        deepcopy=deepcopy,
        known_fields=known_fields,
        slim=slim,
        omit_history=omit_history,
    )


def _load_metadata_doc_in_scope(
    path: Path,
    cache: MetadataDocCache,
    description: str,
    store: Any,
    version: int | None,
    *,
    deepcopy: bool,
    known_fields: frozenset[str] | None,
    slim: bool,
    omit_history: bool = False,
) -> dict[tuple[str, int], dict[str, Any]]:
    try:
        current_fp = store.fingerprint()
    except OSError:
        pop_metadata_doc_cache(cache, path)
        raise
    if not current_fp:
        metadata_format(path)
        pop_metadata_doc_cache(cache, path)
        return {}
    # Stat cannot tell a same-size, mtime-restoring rewrite of an aged file
    # (the fingerprint hashes only racy files), so both cache layers also
    # key on the store digest. When every part already carries a content
    # hash (all members racy), key on those instead: re-hashing measured
    # ~half a large store's cache-hit cost. A missing digest (unreadable
    # store) leaves both layers cold for this read.

    if len(current_fp) == 1:
        part0 = current_fp[0]
        digest: str | None = part0[5] if len(part0) >= 6 and part0[5] != "unreadable" else None
    else:
        hashes: list[str] = []
        for part in current_fp:
            if len(part) < 6 or part[5] == "unreadable":
                hashes = []
                break
            hashes.append(part[5])
        digest = "\0".join(hashes) if hashes else None
    if digest is None:
        try:
            digest = (
                store.cache_digest()
                if type(store) is TomlStore or type(store) is RoutedStore
                else store.digest()
            )
        except Exception as exc:  # a digest failure must not break the read
            logger.warning(
                "metadata digest failed for %s; doc caches bypassed for this read: %s: %s",
                path,
                type(exc).__name__,
                exc,
            )
            digest = None
    # Same composite key as the store below: fingerprint plus a one-str digest
    # part (the cast admits it; opaque like the sixth stat element). The
    # known-field set joins the key since it changes which rows
    # parse_metadata_doc rejects; a broader-set hit must not answer a narrower
    # reader.
    fields_key = _known_fields_key(known_fields)
    cache_key: MetadataDocFingerprint = current_fp + (((digest, fields_key),) if digest else ())
    want_nohist = omit_history and not slim
    is_fn_store: bool | None = None
    with _METADATA_DOC_CACHE_LOCK:
        publish_seq = _METADATA_DOC_PUBLISH_SEQ
        cached = cache.get(path)
        hit = (
            cached[1]
            if cached is not None and cached[0] == cache_key and digest is not None
            else None
        )
        if hit is None and slim:
            slim_cached = _SLIM_DOC_CACHE.get(path)
            if slim_cached is not None and slim_cached[0] == cache_key and digest is not None:
                is_fn_store = _is_functions_store(path)
                if is_fn_store:
                    hit = slim_cached[1]
        if hit is None and want_nohist:
            nohist_cached = _NOHIST_DOC_CACHE.get(path)
            if nohist_cached is not None and nohist_cached[0] == cache_key and digest is not None:
                if is_fn_store is None:
                    is_fn_store = _is_functions_store(path)
                if is_fn_store:
                    hit = nohist_cached[1]
    if hit is not None:
        # Deep copy outside the lock: callers mutate entries (merge
        # overlays, status promotion); aliasing would corrupt the cache,
        # and ``clone_plain`` walks the whole document so holding
        # ``_METADATA_DOC_CACHE_LOCK`` across it starved verify/status
        # workers that share this memo (same shape as the TOML cache).
        return clone_plain(hit) if deepcopy else hit
    if (slim or want_nohist) and is_fn_store is None:
        is_fn_store = _is_functions_store(path)
    use_slim = slim and bool(is_fn_store)
    use_nohist = want_nohist and bool(is_fn_store)
    if use_slim:
        slim_result = _read_doc_cache(
            path,
            current_fp,
            known_fields,
            digest,
            cache_path=_slim_doc_cache_file(path),
        )
        if slim_result is not None:
            published = _publish_doc_cache(
                _SLIM_DOC_CACHE, path, cache_key, digest, publish_seq, slim_result
            )
            return clone_plain(published) if deepcopy else published
    elif use_nohist:
        nohist_result = _read_doc_cache(
            path,
            current_fp,
            known_fields,
            digest,
            cache_path=_nohist_doc_cache_file(path),
        )
        if nohist_result is not None:
            published = _publish_doc_cache(
                _NOHIST_DOC_CACHE, path, cache_key, digest, publish_seq, nohist_result
            )
            return clone_plain(published) if deepcopy else published
    result = _read_doc_cache(path, current_fp, known_fields, digest)
    if result is not None:
        published = _publish_doc_cache(cache, path, cache_key, digest, publish_seq, result)
        if use_slim:
            _write_slim_doc_cache(path, current_fp, known_fields, published, digest)
        elif use_nohist:
            _write_nohist_doc_cache(path, current_fp, known_fields, published, digest)
        return clone_plain(published) if deepcopy else published
    resolved_version = version if version is not None else metadata_format(path)
    parsed: list[dict[tuple[str, int], dict[str, Any]]] = []

    def validate(doc: Any) -> None:
        # Only the last call's rows are kept (TOML also validates each fragment).
        rows = parse_metadata_doc(
            doc,
            known_fields=known_fields,
            source=str(path),
            version=resolved_version,
            deepcopy=False,
        )
        parsed[:] = [rows]

    if type(store) is RoutedStore:
        store.read(description, validate=validate, clone=False, share=True)
    elif isinstance(store, (TomlStore, SqliteStore, RoutedStore)):
        store.read(description, validate=validate, clone=False)
    else:
        store.read(description, validate=validate)
    result = parsed[0] if parsed else {}
    # SqliteStore parses fresh rows and RoutedStore shares read-only split
    # values that the published cache only hands out read-only; a class declaring
    # detaches_validated_rows=True (TomlStore) clones members before
    # validating the final view. Check the concrete class dict so a subclass
    # overriding read() stays protected.
    if type(store) not in (RoutedStore, SqliteStore) and not type(store).__dict__.get(
        "detaches_validated_rows", False
    ):
        result = clone_plain(result)
    published = _publish_doc_cache(cache, path, cache_key, digest, publish_seq, result)
    if published is result:
        _write_doc_cache(path, current_fp, known_fields, result, digest)
        if use_nohist:
            _write_nohist_doc_cache(path, current_fp, known_fields, result, digest)
    # Deep copy for the same reason as the cache-hit path above.
    return clone_plain(published) if deepcopy else published


def nfc_module(module: str) -> str:
    """Return *module* in NFC; skip the normalize call when it is already ASCII.

    Metadata keys are almost always ASCII (``SERVER``, ``GAME``). Hot lookups
    used to call ``unicodedata.normalize`` on every probe; ASCII modules are
    already NFC, so the call is pure overhead on the common path.
    """
    return module if module.isascii() else unicodedata.normalize("NFC", module)


def _format_qualified_key(module: str, va: int) -> str:
    """Format an address with its already normalized module."""
    return f"{module}.0x{va:08x}"


def qualified_key(module: str | None, va: int) -> str:
    """Return the canonical TOML key for *(module, va)*. An empty module raises ValueError.

    Used by both ``metadata/functions.py`` and ``metadata/data.py`` for consistent
    key encoding in ``rebrew-functions.toml`` / ``rebrew-data.toml``.

    Examples::

        >>> qualified_key("SERVER", 0x01006364)
        'SERVER.0x01006364'

    """
    if module:
        return _format_qualified_key(nfc_module(module), va)
    raise ValueError("metadata identities require a non-empty target module")


_META_KEY_MATCH = re.compile(r"(.*)\.0[xX]0*([0-9a-fA-F]{1,16})\Z", re.DOTALL).match


def parse_metadata_key(key: str) -> tuple[str, int] | None:
    """Parse a metadata TOML key into ``(module, va_int)``.

    Accept the qualified ``MODULE.0xVA`` form, including ``0X`` and dotted
    module names. The last dot separates the module from the address.
    Return ``None`` for unrecognised keys.

    Examples::

        >>> parse_metadata_key("SERVER.0x01006364")
        ('SERVER', 16802660)
        >>> parse_metadata_key("not_a_key") is None
        True

    """
    if key[-11:-8] == ".0x":
        digits = key[-8:]
        if not digits.strip("0123456789abcdefABCDEF"):
            module = key[:-11]
            return (module if module.isascii() else unicodedata.normalize("NFC", module)), int(
                digits, 16
            )
    match = _META_KEY_MATCH(key)
    if match is None:
        return None
    module, digits = match.group(1, 2)
    return (module if module.isascii() else unicodedata.normalize("NFC", module)), int(digits, 16)


def build_metadata_key_index(doc: dict[str, Any]) -> dict[tuple[str, int], str]:
    """Map ``(module, va)`` → existing key spelling for *doc*.

    Built once per batch write so :func:`resolve_metadata_key` is O(1) per
    update instead of O(n) (intake / verify STATUS sync grow as O(n²) without
    this when every new entry misses the canonical spelling and rescans).
    Rejects duplicate identities: updating only one spelling can leave a
    later table overriding the write, or resurrect a deleted field.
    """
    index: dict[tuple[str, int], str] = {}
    for existing in doc:
        key = str(existing)
        parsed = parse_metadata_key(key)
        if parsed is None:
            continue
        if parsed in index:
            raise ValueError(
                f"duplicate metadata keys {index[parsed]!r} and {key!r} "
                f"resolve to {qualified_key(*parsed)!r}; consolidate them before writing"
            )
        index[parsed] = key
    return index


def resolve_metadata_key(
    doc: dict[str, Any],
    module: str,
    va: int,
    *,
    index: dict[tuple[str, int], str] | None = None,
) -> str:
    """Return the key naming *(module, va)* in the raw *doc*.

    ``SERVER.0x24000`` and ``SERVER.0x00024000`` are alternative spellings of
    ``("SERVER", 0x24000)``. If both occur, the index rejects the duplicate.
    Return the existing spelling or the canonical key for an absent row.

    Pass *index* (from :func:`build_metadata_key_index`) on batch writers so
    each resolve stays O(1); without it, build the checked index once for this
    single-entry write.
    """
    if module:
        module = nfc_module(module)
    # Ordinary addresses need a new spelling only on a miss. Preserve format
    # validation before lookup for other values that may compare equal to ints.
    canonical = qualified_key(module, va) if not module or type(va) is not int else None
    want = (module, va)
    if index is None:
        index = build_metadata_key_index(doc)
    existing = index.get(want)
    if existing is not None and existing in doc:
        return existing
    return _format_qualified_key(module, va) if canonical is None else canonical


def delete_metadata_entries(
    doc: dict[str, Any],
    targets: list[tuple[str, int]],
) -> int:
    """Drop whole ``(module, va)`` rows from *doc* in place; return the count removed.

    Callers validate every target's module before opening the store, so a
    bad target cannot land a partial delete. Missing rows are no-ops.
    """
    key_index = build_metadata_key_index(doc)
    removed = 0
    for module, va in targets:
        # type() rejects bool: int(True) is 1 and would delete MODULE.0x1.
        if type(va) is not int:
            raise ValueError(f"delete target VA must be an int, got {va!r}")
        va_int = va
        norm_mod = nfc_module(str(module))
        toml_key = resolve_metadata_key(doc, norm_mod, va_int, index=key_index)
        if toml_key not in doc:
            continue
        del doc[toml_key]
        key_index.pop((norm_mod, va_int), None)
        removed += 1
    return removed


def parse_metadata_doc(
    doc: dict[str, Any],
    *,
    known_fields: frozenset[str] | None = None,
    source: str = "",
    version: int = FORMAT_VERSION,
    deepcopy: bool = True,
    validate_source: bool = True,
) -> dict[tuple[str, int], dict[str, Any]]:
    """Read the current qualified-identity schema, returning detached rows by default.

    Validation-only callers may pass ``deepcopy=False`` to avoid cloning rows
    they discard; all schema and duplicate-identity checks still run.
    """
    actual_version = doc.get(FORMAT_KEY)
    if (
        not isinstance(actual_version, int) or isinstance(actual_version, bool)
    ) or actual_version != version:
        raise ValueError(
            f"{source}: metadata requires format = {version}; run rebrew source consolidate --dry-run for format-2 functions"
        )
    # Spellings the full test below accepts without calling upper/lower per key.
    lowered = _lowered_known_fields(known_fields) if known_fields is not None else None
    issuperset = lowered.issuperset if lowered is not None else None
    check_marker_first = lowered is None or "marker_type" in lowered
    match_key = _META_KEY_MATCH
    is_func_ver = version == FUNCTION_FORMAT_VERSION
    int_fn = int
    hex_chars = "0123456789abcdefABCDEF"
    module_cache: dict[str, str] = {}
    module_cache_get = module_cache.get
    last_mod = ""
    last_norm = ""
    result: dict[tuple[str, int], dict[str, Any]] = {}
    for key, value in doc.items():
        if key == FORMAT_KEY:
            continue
        if is_func_ver and key == "source":
            if validate_source:
                validate_source_metadata(value)
            continue
        dot = key.rfind(".0x")
        if dot > 0:
            digits = key[dot + 3 :]
            if 1 <= len(digits) <= 16 and not digits.strip(hex_chars):
                module = key[:dot]
            else:
                m = match_key(key)
                if m is None:
                    raise ValueError(f"{source}: expected a MODULE.0xVA table, got {key!r}")
                module, digits = m.group(1, 2)
        else:
            m = match_key(key)
            if m is None:
                raise ValueError(f"{source}: expected a MODULE.0xVA table, got {key!r}")
            module, digits = m.group(1, 2)
        if not module or (type(value) is not dict and not isinstance(value, dict)):
            raise ValueError(f"{source}: expected a MODULE.0xVA table, got {key!r}")
        if module == last_mod:
            norm_mod = last_norm
        else:
            norm_mod = module_cache_get(module)
            if norm_mod is None:
                norm_mod = module if module.isascii() else unicodedata.normalize("NFC", module)
                module_cache[module] = norm_mod
            last_mod = module
            last_norm = norm_mod
        parsed = (norm_mod, int_fn(digits, 16))
        if parsed in result:
            raise ValueError(f"{source}: duplicate metadata keys for {key!r}")
        if check_marker_first and "marker_type" in value:
            raise ValueError(f"{source}: unsupported marker_type field; current metadata uses kind")
        if issuperset is not None and not issuperset(value):
            if "marker_type" in value:
                raise ValueError(
                    f"{source}: unsupported marker_type field; current metadata uses kind"
                )
            assert known_fields is not None
            assert lowered is not None
            unknown = [
                str(k)
                for k in value
                if k not in lowered
                and (str(k).upper() not in known_fields or str(k) != str(k).lower())
            ]
            if unknown:
                raise ValueError(
                    f"{source}: unknown metadata fields in {key}: {', '.join(unknown)}"
                )
        result[parsed] = clone_plain(value) if deepcopy else value
    return result


def canonical_va_key(va: Any) -> Any:
    """Normalize a bare-VA key to its canonical form.

    Hex strings (``0x1000`` vs ``0x00001000``) map to the same int so key
    spelling drift can't silently break lookups.  Non-hex values pass
    through unchanged (still unique).  The single parser for bare-VA keys
    in verify-cache TOML and JSON verify reports; qualified TOML ``MODULE.0xVA``
    keys go through :func:`parse_metadata_key` instead.
    """
    if type(va) is str:
        if va.startswith("0x"):
            parsed = _bare_va_int(va)
            if parsed is not None:
                return parsed
    elif type(va) is int:
        # type() rejects bool: isinstance(True, int) is true and would
        # collapse a corrupt JSON ``true`` onto VA 1 alongside a real 0x1.
        return va
    elif not isinstance(va, str):
        return str(va)
    s = va.strip()
    if s[:2].lower() == "0x":
        parsed = _bare_va_int(s)
        return s if parsed is None else parsed
    return va if type(va) is str else str(va)


def _bare_va_int(text: str) -> int | None:
    """*text* as a VA int when it is a plain ASCII ``0x`` hex spelling.

    ``int(text, 16)`` alone also reads underscores and non-ASCII digits
    (``0x1_0``, ``0x١٠``) as that VA, collapsing a corrupt key onto a real
    neighbour other readers skip.  Past 16 significant hex digits the value
    exceeds VA_MAX, so it passes through as the original string instead of
    building an int whose decimal spelling trips the conversion limit.
    """
    digits = text[2:].lstrip("0")
    if not text[2:] or text[2:].strip("0123456789abcdefABCDEF") or len(digits) > 16:
        return None
    return int(digits or "0", 16)


def build_metadata_doc(
    data: dict[tuple[str, int], dict[str, Any]],
    canonical_order: Sequence[str],
    *,
    existing: dict[str, Any] | None = None,
    version: int = FORMAT_VERSION,
) -> TOMLDocument:
    """Render ``{(module, va): fields}`` into a TOML document.

    Entries are sorted by ``(module, va)`` for stable diffs, and fields are
    emitted in *canonical_order* first, then any remaining fields in insertion
    order.  Empty entries are dropped.
    """
    doc = tomlkit.document()
    stamp_format(doc, version=version)
    index = build_metadata_key_index(existing) if existing is not None else None
    canonical_fields = dict.fromkeys(canonical_order)
    for module, va_int in sorted(data):
        entry = data[module, va_int]
        if not entry:
            continue
        tbl = tomlkit.table()
        for field in canonical_fields:
            if field in entry:
                tbl.append(field, entry[field])
        for field, val in entry.items():
            if field not in canonical_fields:
                tbl.append(field, val)
        key = (
            resolve_metadata_key(existing, module, va_int, index=index)
            if existing is not None
            else qualified_key(module, va_int)
        )
        doc[key] = tbl
    return doc


def load_metadata_for_write(
    path: Path, description: str, *, known_fields: frozenset[str] | None = None
) -> dict[str, Any]:
    """Open a current metadata document under the caller's write lock."""
    version = metadata_format(path)
    # Every backend's read already validated the combined document (TomlStore
    # also each fragment).

    doc = metadata_store(path).read(
        description,
        validate=lambda member: parse_metadata_doc(
            member, known_fields=known_fields, source=str(path), version=version, deepcopy=False
        ),
        roundtrip=True,
    )
    stamp_format(doc, version=version)
    return doc
