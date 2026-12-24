"""Cache of batch verification results.

The cache row IS the report row: ``VerifyCacheEntry`` carries the same
verdict fields (``status``, ``va``, ``passed``, ``match_percent``,
``delta``, ...) that ``rebrew verify --json`` emits per function, plus the
cache-identity inputs (``source_hash``, ``mtime_ns``, ``cflags``,
``size``, ``headers_fp``, ``toolchain``, ``defines``) alongside — no
``result`` nesting.  ``rebrew status``/``todo``/``report`` therefore read
the same shape the report writes.
"""

from __future__ import annotations

import atexit
import contextlib
import threading
from dataclasses import dataclass, fields
from functools import lru_cache
from typing import TYPE_CHECKING
lazy import hashlib
lazy import json
lazy import logging
lazy import os
lazy import tomllib
lazy import unicodedata
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any

from cachetools import LRUCache
lazy import rtoml

lazy from rebrew.utils import (
    atomic_write_text,
    clamp_finite_float,
    clone_plain,
    file_lock,
    is_racy_stat,
    load_tomllib,
    read_toml_text,
    replace_lone_surrogates,
    resolved_path,
    sha256_file,
    sha256_file_or_none,
    try_parse_int,
)
lazy from rebrew.verify.hash import (
    compiler_config_hash,
    fresh_entry_fingerprint,
    headers_hash,
)
lazy from rebrew.workspace.status import MATCHED_STATUSES

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig
    from rebrew.metadata.bindings import SourceBinding

logger = logging.getLogger(__name__)

#: Current cache schema version (flat rows).  The container changed with the
#: rest of the stores (JSON to TOML); the row schema did not, so the version
#: stays: a document's *shape* is what it guards.
CACHE_VERSION = 2

#: Version of the JSON sidecar caching the parsed TOML document. Its TOML stat
#: key says nothing about the parser: bump on decode or shape changes so no
#: deploy serves older semantics. Version 2 also fingerprints change time, so
#: an in-place rewrite restoring mtime is caught. A content hash catches an
#: equal-size rewrite inside one coarse stat tick (a hashless sidecar never
#: matches a racy-window read). Version 3 moves the fingerprint and hash
#: into a fixed-width first line, so an unchanged save re-keys the sidecar
#: by rewriting that line in place.
_VERIFY_JSON_VERSION = 3
_VERIFY_JSON_MAGIC = b"rebrew-verify-json 3 "
#: Magic, four 20-wide signed integers each followed by a space, 64 hash characters, newline.
_VERIFY_JSON_HEADER_LEN = len(_VERIFY_JSON_MAGIC) + 4 * 21 + 64 + 1

#: The verify cache's canonical filename.  It sits beside the coverage
#: documents, either root-scoped (`.rebrew/verify_cache.toml`) or under
#: `.rebrew/targets/<sha256>/` once the project keeps per-target state.
CACHE_FILENAME = "verify_cache.toml"

#: Every file the verify cache keeps: the document, its parsed JSON sidecar
#: (``_verify_json_path``) and its writer lock. Derived state, never project input.
CACHE_FILENAMES: tuple[str, ...] = (
    CACHE_FILENAME,
    CACHE_FILENAME.removesuffix(".toml") + ".json",
    CACHE_FILENAME + ".lock",
)


def _result_path(cfg: Any, filename: str) -> Path:
    root = Path(cfg.root) / ".rebrew"
    target = getattr(cfg, "target_name", None)
    if target:
        # Preserve exact target identity without exposing names as path parts
        # or merging names that a lossy filename sanitizer would conflate.
        identity = hashlib.sha256(target.encode("utf-8")).hexdigest()
        namespace = root / "targets" / identity
        # Once created, keep this namespace after sibling targets are removed;
        # switching back could revive older (or foreign) root-scoped state.
        if len(getattr(cfg, "all_targets", ())) > 1 or namespace.exists() or namespace.is_symlink():
            return namespace / filename
    return root / filename


def _legacy_read_path(cfg: Any, path: Path, *, baseline: bool = False) -> Path:
    legacy = Path(cfg.root) / ".rebrew" / path.name
    if path == legacy or path.exists() or path.is_symlink() or not legacy.exists():
        return path
    try:
        raw = _read_cache_document(legacy)
    except OSError, ValueError:
        return path
    matches = _baseline_identity_matches(raw, cfg) if baseline else cache_identity_matches(raw, cfg)
    return legacy if matches else path


def cache_path_for(cfg: Any, *, for_read: bool = False) -> Path:
    """Selected cache; untouched single-target projects keep the legacy path.

    Before the first isolated write, reads may use an identity-matching legacy
    cache. A selected file is authoritative even when stale or corrupt. Reads
    never move/delete the legacy file; writers migrate only their own rows.
    """
    path = _result_path(cfg, CACHE_FILENAME)
    return _legacy_read_path(cfg, path) if for_read else path


#: Fields where ``None`` is a *reported value*, not absence. A patch measuring
#: a bare source reports ``context_hash=None`` and overwrites the stored
#: digest; a patch with no context omits the key and keeps it. TOML has no
#: null: :func:`toml_document` encodes ``None`` as ``""`` and
#: :func:`_decode_nulls` restores it for readers.
_NULLABLE_FIELDS: frozenset[str] = frozenset({"context_hash"})


def toml_document(payload: Any) -> Any:
    """Return *payload* as a TOML-safe document.

    Encode a ``None`` ``context_hash`` as an empty string so it can be restored
    on read. Omit other ``None`` values because TOML has no null.

    Non-ASCII strings pass through :func:`replace_lone_surrogates` (not an
    ``encode("utf-8", "replace")`` round-trip, which maps a lone surrogate
    to ``?``): only lone surrogates from ``surrogateescape`` reads become
    U+FFFD, matching every other TOML/JSON writer in the tree.
    """
    t = type(payload)
    if t is dict or isinstance(payload, dict):
        nullable = _NULLABLE_FIELDS
        document: dict[str, Any] = {}
        for key, value in payload.items():
            # ASCII strings carry no surrogates; skip the call for them.
            if type(key) is not str:
                key = str(key)
            safe_key = key if key.isascii() else replace_lone_surrogates(key)
            if value is None:
                if safe_key in nullable:
                    document[safe_key] = ""
                continue
            tv = type(value)
            if tv is str:
                document[safe_key] = value if value.isascii() else replace_lone_surrogates(value)
            elif tv is int or tv is float or tv is bool:
                document[safe_key] = value
            elif tv is dict:
                document[safe_key] = toml_document(value) if value else {}
            else:
                document[safe_key] = toml_document(value)
        return document
    if t is list or isinstance(payload, list):
        return [
            item
            if (ti := type(item)) is int or ti is float or ti is bool
            else (item if item.isascii() else replace_lone_surrogates(item))
            if ti is str
            else toml_document(item)
            for item in payload
        ]
    if t is str or isinstance(payload, str):
        return replace_lone_surrogates(payload)
    return payload


def _dump(document: dict[str, Any]) -> str:
    """Serialize *document* to TOML text, TOML-sanitizing every value first."""
    return rtoml.dumps(toml_document(document))


def _decode_nulls(document: dict[str, Any]) -> dict[str, Any]:
    """Map every empty :data:`_NULLABLE_FIELDS` string back to ``None``.

    One decode point for the cache and the baseline, so the JSON-era ``null``
    and the TOML-era empty string are the same value to every reader.
    """
    nullable = _NULLABLE_FIELDS
    for key in nullable:
        value = document.get(key)
        if type(value) is str and not value:
            document[key] = None
    entries = document.get("entries")
    if isinstance(entries, dict):
        # A malformed document may carry a list here; the readers treat that
        # as "no entries", and this decode must not be the one to crash.
        for entry in entries.values():
            if isinstance(entry, dict):
                for key in nullable:
                    value = entry.get(key)
                    if type(value) is str and not value:
                        entry[key] = None
    results = document.get("results")
    if isinstance(results, list):
        for row in results:
            if isinstance(row, dict):
                for key in nullable:
                    value = row.get(key)
                    if type(value) is str and not value:
                        row[key] = None
    return document


#: Stat-keyed memo of the raw verify-cache document: status and todo decode it
#: every run (sometimes twice), linear in cache size. One entry per path (a
#: rewrite changes mtime/size/inode/ctime; an old key would pin the prior JSON
#: forever); distinct paths are capped for long-lived multi-root processes.
#: Locked: eviction is a multi-step shared-dict mutation raced by concurrent
#: status/todo/coverage export callers.
_VERIFY_CACHE_MEMO_MAX = 8
_VERIFY_CACHE_MEMO: LRUCache[tuple[str, int, int, int, int], dict[str, Any] | None] = LRUCache(
    maxsize=_VERIFY_CACHE_MEMO_MAX
)
_VERIFY_CACHE_MEMO_LOCK = threading.Lock()
#: Content hash per memo key, only trusted inside the racy window below.
_VERIFY_CACHE_MEMO_HASH: dict[tuple[str, int, int, int, int], str | None] = {}
#: Sentinel for ``load_verify_cache_raw``'s hit path: the memo stores
#: ``None`` for an absent/corrupt cache, so a miss cannot be ``None``.
_VERIFY_CACHE_MEMO_MISS = object()


@atexit.register
def _release_verify_cache_memo() -> None:
    """Release parsed cache rows by refcount before final GC traverses them."""
    if not _VERIFY_CACHE_MEMO_LOCK.acquire(blocking=False):
        return  # A daemon reader may hold the lock during shutdown.
    try:
        _VERIFY_CACHE_MEMO.clear()
        _VERIFY_CACHE_MEMO_HASH.clear()
    finally:
        _VERIFY_CACHE_MEMO_LOCK.release()


def _memo_path_key(cache_path: Path) -> str:
    """Memo key for *cache_path*: resolved, so reads and invalidation agree
    when ``cfg.root`` is relative or reached through a symlink."""
    try:
        return str(resolved_path(cache_path))
    except OSError:
        return str(cache_path)


def _clamp_percent(value: float) -> float:
    """A ``match_percent`` confined to ``[0.0, 100.0]``.

    A non-finite value becomes ``0.0``; anything outside the range is clamped,
    because every consumer treats the field as a fraction of the function's
    bytes: ``report`` multiplies it by a size, ``todo`` derives an estimated
    byte diff from ``size * (100 - pct) / 100``, and a percent above 100 makes
    that diff negative, so the "too far apart" gate never fires.  Comparison
    precedes ``isfinite``/float conversion so a huge int from a hand-edited
    cache clamps to ``100.0`` instead of raising ``OverflowError``; ``bool``
    is not a percent (``True`` read as 1%).
    """
    return clamp_finite_float(value, 100.0, inf_hi=False)


def _cached_percent(value: Any) -> float | None:
    """A cached ``match_percent`` as a float, ``None`` when absent or unusable.

    The cache is a TOML document on disk, so a hand-edit or a partial write can
    leave a non-numeric value behind; coercing it unguarded would raise
    ``ValueError`` out of the write path, taking the verify that produced the
    patch down with it.  Non-finite and out-of-range values are clamped rather
    than dropped, so a corrupt row still ranks last instead of vanishing.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        return _clamp_percent(float(value))
    except TypeError, ValueError, OverflowError:
        return None


def _drop_memo_for(path_key: str) -> None:
    """Drop every memo fingerprint for *path_key*.  Caller holds the lock."""
    for old in [k for k in _VERIFY_CACHE_MEMO if k[0] == path_key]:
        del _VERIFY_CACHE_MEMO[old]
        _VERIFY_CACHE_MEMO_HASH.pop(old, None)


def _read_cache_document(cache_path: Path) -> dict[str, Any]:
    """Parse *cache_path* as a TOML document via ``rtoml``.

    Raises ``OSError`` or ``ValueError``; the latter covers malformed TOML and
    non-UTF-8 bytes (``UnicodeDecodeError``).  Parse errors fall back to
    ``tomllib`` so callers receive the standard ``TOMLDecodeError`` contract.
    """
    text = read_toml_text(cache_path)
    try:
        raw = rtoml.loads(text)
    except rtoml.TomlParsingError:
        raw = tomllib.loads(text)
    if not isinstance(raw, dict):
        raise ValueError(f"not a TOML table: {type(raw).__name__}")
    _decode_nulls(raw)
    return raw


def _verify_json_header(st: os.stat_result, content_hash: str | None) -> bytes:
    """The sidecar's first line: TOML stat fingerprint and content hash (``-`` x 64 for none)."""
    digest = content_hash if content_hash is not None else "-" * 64
    if len(digest) != 64 or not digest.isascii():
        raise ValueError(f"unexpected verify-cache content hash {digest!r}")
    fields = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    return (
        _VERIFY_JSON_MAGIC
        + b"".join(b"%020d " % value for value in fields)
        + digest.encode()
        + b"\n"
    )


def _parse_verify_json_header(head: bytes) -> tuple[list[int], str | None] | None:
    """``(fingerprint, content_hash)`` from a sidecar's first line, else None."""
    if len(head) < _VERIFY_JSON_HEADER_LEN or not head.startswith(_VERIFY_JSON_MAGIC):
        return None
    line = head[len(_VERIFY_JSON_MAGIC) : _VERIFY_JSON_HEADER_LEN]
    if line[-1:] != b"\n":
        return None
    parts = line[:-1].split(b" ")
    if len(parts) != 5 or len(parts[4]) != 64:
        return None
    try:
        fingerprint = [int(part) for part in parts[:4]]
        digest = parts[4].decode("ascii")
    except ValueError:
        return None
    return fingerprint, (None if digest == "-" * 64 else digest)


def _read_verify_json(
    cache_path: Path, st: os.stat_result, content_hash: str | None = None
) -> dict[str, Any] | None:
    """Decoded document when the sidecar matches *st* and *content_hash*, else None."""
    token = [st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns]
    path = cache_path.with_suffix(".json")
    try:
        import msgspec

        raw = path.read_bytes()
        header = _parse_verify_json_header(raw[:_VERIFY_JSON_HEADER_LEN])
        if header is None:
            if raw.startswith(b'{"version":'):
                return None  # an older sidecar version: rewritten after the TOML parse
            raise ValueError("no verify-cache sidecar header")
        fingerprint, stored_hash = header
        if fingerprint != token or (content_hash is not None and stored_hash != content_hash):
            return None
        document = msgspec.json.decode(memoryview(raw)[_VERIFY_JSON_HEADER_LEN:])
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError) as exc:
        # A missing sidecar is the normal cold path (no log); a present-but-
        # unreadable/corrupt one is logged so it is not mistaken for cold.
        logging.getLogger(__name__).warning(
            "Ignoring unreadable verify-cache sidecar %s: %s",
            path,
            exc,
        )
        return None
    if not isinstance(document, dict):
        return None
    return document


def _write_verify_json(
    cache_path: Path, st: os.stat_result, document: dict[str, Any], content_hash: str | None = None
) -> None:
    """Store *document* for the next process. A failure leaves the TOML path working."""
    path = cache_path.with_suffix(".json")
    try:
        import msgspec

        from rebrew.utils import atomic_write_bytes

        body = _verify_json_header(st, content_hash) + msgspec.json.encode(document)
        atomic_write_bytes(path, body, durable=False)
    except (OSError, TypeError, ValueError) as exc:
        # Best-effort: the TOML path still works.  A persistent failure
        # silently reverts to the slow TOML parse on every read.
        logging.getLogger(__name__).debug(
            "verify-cache JSON sidecar write skipped for %s: %s", path, exc, exc_info=True
        )
        return


def _rekey_verify_json(cache_path: Path, before: os.stat_result, st: os.stat_result) -> bool:
    """Rewrite the sidecar's first line from stat *before* to *st*, keeping its hash.

    Only for a TOML file whose bytes did not change between the two stats
    (a ``touch``), and only outside the racily-clean window of *before*,
    where its stat key identifies the bytes the sidecar was keyed on. A torn
    line matches no stat, so a reader falls back to the TOML parse.
    """
    if is_racy_stat(max(before.st_mtime_ns, before.st_ctime_ns)):
        return False
    path = cache_path.with_suffix(".json")
    try:
        with path.open("r+b") as stream:
            header = _parse_verify_json_header(stream.read(_VERIFY_JSON_HEADER_LEN))
            if header is None or header[0] != [
                before.st_mtime_ns,
                before.st_size,
                before.st_ino,
                before.st_ctime_ns,
            ]:
                return False
            line = _verify_json_header(st, header[1])
            stream.seek(0)
            stream.write(line)
    except OSError, ValueError:
        return False
    return True


def _invalidate_verify_cache_memo(cache_path: Path) -> None:
    """Drop every memo entry for *cache_path* after a write.

    ``load_verify_cache_raw`` keys on
    ``(path, mtime_ns, size, inode, ctime_ns)``.  A
    rewrite that lands in the same mtime slot with the same byte length
    (coarse filesystems, same-second agent edits, truncated status strings
    of equal width) would otherwise keep serving the pre-write JSON for the
    rest of the process — status/todo then disagree with the file
    ``rebrew test`` / ``rebrew verify`` just patched.  The inode distinguishes
    that rename-over even before this drop runs, and change time catches an
    in-place rewrite that restores the old mtime.  Mirror ``atomic_write_text``'s
    source-text memo drop.
    """
    with _VERIFY_CACHE_MEMO_LOCK:
        _drop_memo_for(_memo_path_key(cache_path))
    try:
        cache_path.with_suffix(".json").unlink(missing_ok=True)
    except OSError as exc:
        # A stale sidecar is harmless (fingerprint check rejects it), but a
        # read-only dir means every write leaves a stale file behind.
        logging.getLogger(__name__).debug(
            "verify-cache memo invalidation could not unlink %s: %s",
            cache_path.with_suffix(".json"),
            exc,
            exc_info=True,
        )
        return


def load_verify_cache_raw(cfg: Any, *, isolate: bool = True) -> dict[str, Any] | None:
    """Load the selected target's verify cache as a raw dict (memoized).

    Returns ``None`` when the file is missing or unreadable. Callers use
    :func:`cache_identity_matches` to validate the selected document before
    using its verdicts. The memo includes the inode and change time so a
    replacement can invalidate it even if the size and mtime match. Parsing
    the TOML may write a JSON sidecar to speed up the next process's read.

    *isolate* returns a deep copy so a caller may mutate the document without
    touching the memo; read-only callers pass ``False`` to skip copying every
    nested entry of a large cache.
    """
    cache_path = cache_path_for(cfg, for_read=True)
    try:
        st = cache_path.stat()
    except OSError:
        return None
    path_key = _memo_path_key(cache_path)
    key = (path_key, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    # A same-size in-place rewrite inside one stat tick leaves the key
    # unchanged (mtime/ctime steps of 4ms+ on some filesystems), and an aged
    # file's stat cannot tell a rewrite with a restored mtime from the bytes
    # a cached parse was made from.  Validate by content hash; the hash is
    # what tells the two apart.  Outside the racily-clean window the stat
    # key already distinguishes a rewrite (ctime/size move), so the
    # whole-file hash is skipped and the memo is trusted on its key.
    content_hash: str | None = None
    hit: object = _VERIFY_CACHE_MEMO_MISS
    with _VERIFY_CACHE_MEMO_LOCK:
        if key in _VERIFY_CACHE_MEMO and not is_racy_stat(max(st.st_mtime_ns, st.st_ctime_ns)):
            hit = _VERIFY_CACHE_MEMO[key]
    if hit is _VERIFY_CACHE_MEMO_MISS:
        content_hash = sha256_file_or_none(cache_path)
        with _VERIFY_CACHE_MEMO_LOCK:
            if key in _VERIFY_CACHE_MEMO:
                if content_hash is not None and _VERIFY_CACHE_MEMO_HASH.get(key) == content_hash:
                    hit = _VERIFY_CACHE_MEMO[key]
                else:
                    # Same stat, different (or unreadable) bytes: drop the stale
                    # memo entry; the read below re-parses and re-memoizes.
                    _VERIFY_CACHE_MEMO.pop(key, None)
                    _VERIFY_CACHE_MEMO_HASH.pop(key, None)
    # Hit-path clone outside the lock: ``clone_plain`` walks every nested
    # entry of a large cache, and holding ``_VERIFY_CACHE_MEMO_LOCK`` across
    # it starved ``verify -j`` workers that share this memo (same shape as
    # the TOML / metadata-doc caches).  A memoized ``None`` (absent/corrupt
    # cache) is still a hit and must not fall through to another parse.
    if hit is not _VERIFY_CACHE_MEMO_MISS:
        cached = hit
        if cached is not None:
            assert isinstance(cached, dict)
        return clone_plain(cached) if isolate and cached is not None else cached
    raw = _read_verify_json(cache_path, st, content_hash)
    if raw is None:
        try:
            raw = _read_cache_document(cache_path)
        except (OSError, ValueError) as exc:
            # Log so a corrupt cache is not mistaken for a cold start.
            logging.getLogger(__name__).warning(
                "Ignoring corrupt verify cache %s: %s", cache_path, exc
            )
            raw = None
        else:
            _write_verify_json(cache_path, st, raw, content_hash)
    try:
        after = cache_path.stat()
    except OSError:
        after = None
    stable = after is not None and (
        after.st_mtime_ns,
        after.st_size,
        after.st_ino,
        after.st_ctime_ns,
    ) == (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    if not stable:
        # File changed (or vanished) mid-read: return what we read without
        # memoizing it under a key that may already describe other bytes.
        return clone_plain(raw) if isolate and raw is not None else raw
    with _VERIFY_CACHE_MEMO_LOCK:
        # Another thread may have filled the same key while we decoded.
        if key in _VERIFY_CACHE_MEMO:
            cached = _VERIFY_CACHE_MEMO[key]
        else:
            # Drop prior fingerprints for this path before storing — otherwise each
            # verify rewrite orphans a full decoded dict under the old mtime key.
            _drop_memo_for(path_key)
            _VERIFY_CACHE_MEMO[key] = raw
            _VERIFY_CACHE_MEMO_HASH[key] = content_hash
            # The memo is an LRU of 8 paths; its eviction does not reach the hash
            # dict, so prune hashes whose memo entry fell out — otherwise a
            # long-lived process touching many roots retains one orphan per
            # evicted fingerprint forever.
            for stale in [k for k in _VERIFY_CACHE_MEMO_HASH if k not in _VERIFY_CACHE_MEMO]:
                _VERIFY_CACHE_MEMO_HASH.pop(stale, None)
            cached = raw
    return clone_plain(cached) if isolate and cached is not None else cached


#: A row's byte counts, as ``rebrew test --json`` names them; null when the
#: comparison had no compiled bytes, and in an entry cached before they existed.
COUNT_FIELDS: tuple[str, ...] = ("match_count", "total", "obj_size", "reloc_count")

#: Verdict fields shared by the report row and the cache row — one shape,
#: two envelopes.  The cache adds the identity inputs alongside (see
#: VerifyCacheEntry); the report nests rows under ``results``.
#: ``module`` rides along so a re-annotated function (same VA, new module)
#: cannot be served a stale verdict earned under its old module.
RESULT_FIELDS: tuple[str, ...] = (
    "status",
    "va",
    "size",
    "filepath",
    "name",
    "symbol",
    "module",
    "delta",
    "match_percent",
    *COUNT_FIELDS,
    "passed",
    "message",
    "similarity",
    "reg_delta",
    "effective_match",
    # report-only extras, carried so a cached row re-serves byte-identically
    "diff_lines",
    "context_hash",
    "relocation_bindings",
)


#: Row fields that a report has only when an option asks for them. Never saved.
_OPTION_FIELDS = frozenset(
    {
        "instructions",
        "graded_similarity",
        "graded",
        "target_instructions",
        "candidate_instructions",
    }
)


def order_result_row(row: dict[str, Any]) -> dict[str, Any]:
    """*row*'s verdict fields in :data:`RESULT_FIELDS` order, extras dropped.

    One key order for a report row however it was produced.  A fresh compile
    builds its row with whatever literal order the verify loop reads
    naturally, while a cache hit rebuilds it from the entry's field order; the
    two orders differ, so the same verdict serialized to the selected baseline
    (``.rebrew/verify_baseline.toml``, or its per-target file) and to
    ``verify --output`` changed bytes on the first cache-served run even though
    nothing about the result had.  Ordering both paths here keeps a second run
    byte-identical to the first.
    """
    return {
        k: row[k]
        for k in RESULT_FIELDS
        if k in row and (k != "relocation_bindings" or row[k] is not None)
    }


@lru_cache(maxsize=1)
def _entry_field_names() -> tuple[str, ...]:
    """Reuse the base entry shape; subclasses are inspected independently."""
    return tuple(field.name for field in fields(VerifyCacheEntry))


#: Per entry class, the runtime types each field accepts (see _entry_field_types).
_ENTRY_FIELD_TYPES: dict[type, dict[str, tuple[type, ...]]] = {}
#: Guards the check-then-store: two workers computing one class published
#: two distinct dicts, and a reader could receive the half-built twin.
_ENTRY_FIELD_TYPES_LOCK = threading.Lock()


def _entry_field_types(cls: type) -> dict[str, tuple[type, ...]]:
    """Runtime types each field of entry class *cls* accepts, from its annotation.

    A ``float`` field also accepts ``int``. Every field accepts ``None`` here;
    :func:`toml_document` encodes it only for designated nullable fields
    and omits it elsewhere. The type table is computed once per class.
    """
    import types
    import typing

    with _ENTRY_FIELD_TYPES_LOCK:
        found = _ENTRY_FIELD_TYPES.get(cls)
        if found is not None:
            # Return under the lock: an unlocked warm-path load of the
            # published dict can observe the reference before its body is
            # visible under free-threading (same barrier rule as
            # :func:`rebrew.formats.binary_loader._extractor_identity`).
            return found
    allowed: dict[str, tuple[type, ...]] = {}
    for name, hint in typing.get_type_hints(cls).items():
        members = typing.get_args(hint) if isinstance(hint, types.UnionType) else (hint,)
        kinds: list[type] = [type(None)]
        for member in members:
            kind = typing.get_origin(member) or member
            kinds.append(kind)
            if kind is float:
                kinds.append(int)
        allowed[name] = tuple(kinds)
    with _ENTRY_FIELD_TYPES_LOCK:
        # setdefault under the lock: a peer that computed the same table
        # while this thread parsed wins, so every caller shares one dict.
        return _ENTRY_FIELD_TYPES.setdefault(cls, allowed)


@dataclass(slots=True)
class VerifyCacheEntry:
    """One flat cached verdict containing :data:`RESULT_FIELDS` and cache identity fields."""

    status: str = ""
    va: str | int = ""
    size: int = 0
    filepath: str = ""
    name: str = ""
    symbol: str = ""
    module: str = ""
    delta: int | None = None
    match_percent: float | None = None
    match_count: int | None = None
    total: int | None = None
    obj_size: int | None = None
    reloc_count: int | None = None
    passed: bool = False
    message: str = ""
    similarity: float | None = None
    reg_delta: int | None = None
    effective_match: bool = False
    diff_lines: int | None = None
    context_hash: str | None = None
    relocation_bindings: list[dict[str, Any]] | None = None
    source_hash: str = ""
    mtime_ns: int = 0
    cflags: str = ""
    """Per-function CFLAGS used for the cached run.

    CFLAGS live in ``rebrew-functions.toml``, not in the ``.c`` file, so the
    source hash alone cannot detect a flag change (``rebrew match run
    --fix-cflags`` rewrites metadata and leaves the source untouched).
    Entries written before this field existed carry ``""`` and are re-verified
    once."""

    image_id: str = ""
    """Immutable image ID reported by the local runner, empty for an unreceipted measurement."""

    catalog_hash: str = ""
    """:func:`catalog_hash` of the symbol catalog the relocation checks used.

    Data and function names live outside the ``.c`` file, so a ``data set``
    that adds or moves a global changes the verdict without touching any
    other fingerprint.  Known-binding mode checks per-row
    ``relocation_bindings`` instead.  ``""`` marks a legacy entry, re-verified
    once."""

    headers_fp: str = ""
    """Per-source header-dependency fingerprint (reached ``#include`` closure).

    Computed via ``compiler.cache.header_dependency_hash`` over the same
    search dirs the compile uses, so editing a header re-verifies exactly the
    entries whose source reaches it.  This replaced the global
    ``headers_hash`` gate, which invalidated *every* entry on any header
    change.  Entries written before this field existed carry ``""`` and are
    re-verified once."""

    toolchain: str = ""
    """Resolved per-function toolchain override at cache time (e.g. ``watcom-2.0-win32``).

    The TOOLCHAIN field lives in ``rebrew-functions.toml`` / ``rebrew-libraries.toml``,
    not in the ``.c`` file, so the source hash cannot detect a toolchain
    change.  Only the resolved *cflags* were stored before this field, so a
    library ``TOOLCHAIN`` override edit served stale EXACT/RELOC for every
    function under it (the config fallback chain: per-function → per-library
    → project default).  ``"(default)"`` records "no override — project
    profile applies"; ``""`` marks a legacy entry, re-verified once."""

    defines: str = ""
    """Per-target compile-time defines at cache time (sorted, comma-joined).

    ``targets.<name>.defines`` feed ``#ifdef`` deltas in shared multi-version
    sources — they are compile inputs invisible to the source hash and the
    resolved cflags string, so a defines edit must invalidate the entry.
    ``""`` marks a legacy entry, re-verified once."""

    @classmethod
    def _from_dict_with_schema(
        cls,
        d: dict[str, Any],
        names: tuple[str, ...],
        kinds: dict[str, tuple[type, ...]],
    ) -> VerifyCacheEntry:
        values: dict[str, Any] = {}
        for name in names:
            if name not in d:
                continue
            value = d[name]
            value_type = type(value)
            accepted = kinds[name]
            if value_type not in accepted and (
                not isinstance(value, accepted)
                or (isinstance(value, bool) and bool not in accepted)
            ):
                raise TypeError(
                    f"verify cache field {name!r} holds {type(value).__name__}, "
                    f"not {' | '.join(kind.__name__ for kind in accepted)}"
                )
            if name == "match_percent" and value is not None:
                value = _clamp_percent(value)
            values[name] = value
        return cls(**values)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> VerifyCacheEntry:
        """Reconstruct a VerifyCacheEntry from a parsed cache mapping (flat v2 form).

        The cache is a hand-editable file, so a field whose value has another
        type than its annotation raises ``TypeError``; every reader treats
        that as a corrupt cache.  ``match_percent`` is saturated into
        ``[0.0, 100.0]`` after the type check so a hand-edited ``10**400``
        (or ``nan``) becomes a finite rank key for status/todo instead of
        raising later in ``float(entry.match_percent)``.
        """
        names = (
            _entry_field_names()
            if cls is VerifyCacheEntry
            else tuple(field.name for field in fields(cls))
        )
        kinds = _entry_field_types(cls)
        return cls._from_dict_with_schema(d, names, kinds)

    def result_row(self) -> dict[str, Any]:
        """Return the verdict fields in a shallow dict.

        Nested values such as ``relocation_bindings`` remain shared and must
        stay read-only.
        """
        return {name: getattr(self, name) for name in RESULT_FIELDS}


@dataclass(slots=True)
class VerifyCache:
    """The root structure of the verification cache file."""

    version: int
    compiler_hash: str
    target: str
    entries: dict[str, VerifyCacheEntry]
    headers_hash: str = ""  # informational only — per-entry headers_fp is authoritative
    binary_id: str = (
        ""  # SHA256 of binary stat identity (mtime, ctime, size, inode); "" = legacy cache
    )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> VerifyCache:
        """Reconstruct a VerifyCache from a parsed cache mapping."""
        raw_entries = d.get("entries", {})
        if not isinstance(raw_entries, dict):
            raw_entries = {}
        version = try_parse_int(d.get("version", 0)) or 0
        names = _entry_field_names()
        kinds = _entry_field_types(VerifyCacheEntry)
        from_entry = VerifyCacheEntry._from_dict_with_schema
        return cls(
            version=version,
            compiler_hash=str(d.get("compiler_hash", "")),
            target=str(d.get("target", "")),
            headers_hash=str(d.get("headers_hash", "")),
            binary_id=str(d.get("binary_id", "")),
            entries={
                str(k): from_entry(v, names, kinds)
                for k, v in raw_entries.items()
                if isinstance(v, dict)
            },
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping with a shallow copy of each row.

        Nested values such as ``relocation_bindings`` remain shared and must
        stay read-only.
        """
        names = _entry_field_names()
        return {
            "version": self.version,
            "compiler_hash": self.compiler_hash,
            "target": self.target,
            "entries": {
                key: {name: getattr(entry, name) for name in names}
                for key, entry in self.entries.items()
            },
            "headers_hash": self.headers_hash,
            "binary_id": self.binary_id,
        }


#: Reference-binary digests by (path, mtime_ns, size, inode, ctime_ns), reused
#: only once that stat is past the racy window. Bounded like the verify-cache memo.
_BINARY_DIGEST_MEMO: LRUCache[tuple[str, int, int, int, int], str] = LRUCache(
    maxsize=_VERIFY_CACHE_MEMO_MAX
)
_BINARY_DIGEST_MEMO_LOCK = threading.Lock()


def binary_id(cfg: ProjectConfig) -> str:
    """Stable id for the target binary (stat + content digest), "" when unreadable.

    Guards the verify cache: a rebuilt binary of the same target name must
    invalidate cached results, which the target-name check alone misses.
    Inode covers a same-size rename-over in one mtime tick
    (``atomic_write_bytes``, ``cp -p`` then ``mv``): mtime and size stay
    put, and verdicts earned against the previous image would otherwise
    be served for the new one.  Change time covers the other in-place case:
    a same-size rewrite that restores the old mtime keeps the inode, but not
    the bytes, so the cached verdicts no longer describe the image.

    The content digest is always part of the id, so an unchanged image keeps
    its id once it ages past the racy window (a baseline saved right after a
    checkout still gates ``--compare``). It is hashed again while the stat is
    racy and memoized per stat after that.
    """
    try:
        st = Path(cfg.target_binary).stat()
    except OSError, TypeError, AttributeError:
        return ""
    token = f"{st.st_mtime_ns}:{st.st_size}:{st.st_ino}:{st.st_ctime_ns}"
    key = (str(cfg.target_binary), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    racy = is_racy_stat(st.st_mtime_ns)
    with _BINARY_DIGEST_MEMO_LOCK:
        digest = None if racy else _BINARY_DIGEST_MEMO.get(key)
    if digest is None:
        try:
            digest = sha256_file(Path(cfg.target_binary))
        except OSError:
            # Fail closed: an empty-string hash here made two different
            # images with the same stat collide on one id, so verdicts
            # earned against the old bytes were served for the new ones.
            # A fresh token never matches a stored id, forcing a re-verify.
            import secrets

            return hashlib.sha256(
                f"{token}:unreadable:{secrets.token_hex(16)}".encode()
            ).hexdigest()
        if not racy:
            with _BINARY_DIGEST_MEMO_LOCK:
                _BINARY_DIGEST_MEMO[key] = digest
    return hashlib.sha256(f"{token}:{digest}".encode()).hexdigest()


def catalog_hash(name_to_va: dict[str, int]) -> str:
    """SHA-256 of the symbol catalog's sorted ``(name, va)`` pairs.

    Names are NFC-normalized first: one catalog keyed from an NFD source
    tree and one from NFC metadata must hash alike, or every volume that
    decomposes file names invalidates the cache on spelling alone.
    ASCII names are already NFC, so the normalize pass stays off the
    common path. ``ensure_ascii`` (the default) also keeps a lone
    surrogate in a PE-derived name encodable instead of raising in the
    hasher.
    """
    pairs = sorted(
        ((name if name.isascii() else unicodedata.normalize("NFC", name)), va)
        for name, va in name_to_va.items()
    )
    return hashlib.sha256(json.dumps(pairs).encode("utf-8")).hexdigest()


#: Per flock-path thread locks complement the file lock in
#: :func:`_verify_cache_write_lock`. Refcounts discard entries when the final
#: writer releases them. Keyed like coverage's write lock: a multi-root
#: process (dashboard, batch, ``verify -j`` across targets) must not share one
#: process-wide mutex, or a stuck flock / slow NFS read on one cache parks
#: every other path's patch and save.
@dataclass(slots=True)
class _VerifyWriteLock:
    lock: threading.Lock
    count: int = 0


_VERIFY_CACHE_WRITE_LOCKS: dict[str, _VerifyWriteLock] = {}
_VERIFY_CACHE_WRITE_LOCKS_LOCK = threading.Lock()


@contextlib.contextmanager
def _verify_cache_write_lock(cache_path: Path) -> Generator[None]:
    """Thread + cross-process lock around a verify-cache read-modify-write.

    Same discipline as ``rebrew.metadata.storage.metadata_write_lock`` and
    ``rebrew.coverage.toml._coverage_write_lock``: a per-path thread lock
    serializes in-process writers for that file; an advisory ``flock`` on a
    sidecar ``.lock`` file serializes concurrent processes (e.g. ``rebrew
    verify --watch`` saving while ``rebrew test`` patches a promotion —
    without it, interleaved read-modify-writes silently drop one side's
    update and status/todo serve a stale entry).
    """
    flock_path = Path(str(cache_path) + ".lock")
    lock_key = str(flock_path)
    with _VERIFY_CACHE_WRITE_LOCKS_LOCK:
        entry = _VERIFY_CACHE_WRITE_LOCKS.get(lock_key)
        if entry is None:
            entry = _VerifyWriteLock(threading.Lock())
            _VERIFY_CACHE_WRITE_LOCKS[lock_key] = entry
        entry.count += 1
        lock = entry.lock
    try:
        with lock, file_lock(flock_path):
            yield
    finally:
        with _VERIFY_CACHE_WRITE_LOCKS_LOCK:
            entry.count -= 1
            if entry.count == 0:
                del _VERIFY_CACHE_WRITE_LOCKS[lock_key]


#: Config fields :func:`rebrew.verify.hash.compiler_config_hash` reads.  A
#: config that does not carry all of them (a test fixture, a tool that knows
#: only the project root) cannot answer the compiler dimension.
_COMPILER_IDENTITY_FIELDS = (
    "compiler_command",
    "base_cflags",
    "compiler_includes",
    "compiler_libs",
)


def cache_identity_matches(raw: dict[str, Any], cfg: ProjectConfig) -> bool:
    """Check whether a cache document belongs to *cfg*.

    Require the current ``version`` and matching target. Check ``binary_id``
    when the cache records one and ``compiler_hash`` when the config provides
    the required compiler inputs. The top-level ``headers_hash`` is informational.
    Each entry's ``headers_fp`` governs header freshness.
    """
    if raw.get("version") != CACHE_VERSION:
        return False
    raw_bin = raw.get("binary_id")
    if raw_bin and raw_bin != binary_id(cfg):
        return False
    cache_target = raw.get("target")
    cfg_target = getattr(cfg, "target_name", None)
    if cache_target != cfg_target and (cache_target or cfg_target):
        return False
    if all(hasattr(cfg, field) for field in _COMPILER_IDENTITY_FIELDS):
        return raw.get("compiler_hash") == compiler_config_hash(cfg)
    return True


def patch_verify_cache_entries(cfg: ProjectConfig, patches: list[dict[str, Any]]) -> None:
    """Apply verify-cache patches with ONE read + ONE write, guarded.

    STATUS promotion sites update the cache so status and todo immediately
    reflect the new verdict.

    Guards: :func:`cache_identity_matches` must accept the cache (a multi-target
    ``test -t CLIENT`` run must never patch entries from ``verify -t SERVER``).
    The identity is checked inside the shared cross-process lock
    so a concurrent verify's full-cache save cannot swap the file between an
    outside check and the locked read-modify-write, and the read-modify-write
    itself runs under that lock so a concurrent ``verify --watch`` save
    cannot interleave and drop the patch.

    *patches*: list of dicts with ``va`` (int), ``status``, optional byte
    counts ``match_count`` and ``total``, optional ``delta`` (int|None),
    optional ``match_percent`` (float), and the comparison's ``inputs``.
    Without ``total``, a missing ``delta`` keeps the cached one, and a missing
    ``match_percent`` keeps the usable cached percent rather than overwriting
    it with 0; an unusable percent becomes ``None``. An explicit
    ``match_percent`` takes precedence over byte counts and is clamped to the
    finite percentage range; recomputing ``match_count / total`` disagrees with
    :func:`rebrew.compiler.result.classify_compare_result` whenever lengths differ
    (SIZE_MISMATCH / truncated compare), and status/todo would then rank ROI
    from a wrong percent until the next full verify.

    A byte verdict without measured inputs, or whose source/header/compiler
    inputs no longer match, removes the cached row instead of attaching the
    verdict to whatever bytes happen to be on disk now. Metadata remains the
    status source, and the next verify measures the current inputs. ``PROVEN``
    is semantic evidence rather than a byte verdict, so it needs no compile
    snapshot and metadata PROVEN already wins the status overlay.
    """
    if not patches:
        return
    cache_path = cache_path_for(cfg)
    try:
        cache_path_for(cfg, for_read=True).stat()
    except OSError:
        # Absent — nothing to patch.  (Checked before locking because taking
        # the lock would create the ``.lock`` sidecar in a possibly
        # not-yet-existing directory; a cache created after this point simply
        # gets patched by the next promotion.)
        return
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    with _verify_cache_write_lock(cache_path):
        try:
            raw = _read_cache_document(cache_path_for(cfg, for_read=True))
        except (OSError, ValueError) as exc:
            logger.warning(
                "Could not read verify cache %s — status may be stale: %s", cache_path, exc
            )
            return

        if not cache_identity_matches(raw, cfg):
            # Wrong identity — patching would misattribute status to the
            # wrong target/compiler.  Nothing to do; the next real verify
            # writes a correct cache.
            return

        entries = raw.get("entries", {})
        if not isinstance(entries, dict):
            return  # Corrupt document: the loader's own shape check, on the write path
        changed = False
        for p in patches:
            va_key = f"0x{p['va']:08x}"
            entry = entries.get(va_key)
            if not isinstance(entry, dict):
                continue  # No cached entry to patch
            measured_path: Path | None = None
            if p["status"] != "PROVEN":
                measured = p.get("inputs")
                valid = isinstance(measured, dict) and all(
                    isinstance(measured.get(field), str)
                    for field in (
                        "source_hash",
                        "headers_hash",
                        "compiler_hash",
                        "toolchain",
                        "cflags",
                        "defines",
                    )
                )
                if valid:
                    assert isinstance(measured, dict)
                    try:
                        from rebrew.utils import resolved_path
                        from rebrew.verify.hash import comparison_inputs_current

                        fspath = cfg.reversed_dir / entry.get("filepath", "")
                        valid = (
                            isinstance(entry.get("filepath"), str)
                            and bool(entry["filepath"])
                            and resolved_path(fspath).is_relative_to(
                                resolved_path(cfg.reversed_dir)
                            )
                            and int(str(measured.get("va")), 16) == p["va"]
                            and comparison_inputs_current(cfg, fspath, measured)
                        )
                        if valid:
                            measured_path = fspath
                    except OSError, KeyError, TypeError, ValueError:
                        valid = False
                if not valid:
                    # The old row may still override metadata. Drop it rather
                    # than blessing a verdict measured against other bytes.
                    if entries.pop(va_key, None) is not None:
                        changed = True
                    continue
            total = p.get("total", 0)
            match_pct: float | None
            if p.get("match_percent") is not None:
                # float(huge_int) raises OverflowError before _clamp_percent
                # can compare it (its own docstring clamps huge ints); a
                # corrupt patch percent must not abort the whole patch write.
                # Positive huge clamps to 100.0, negative to 0.0, like the
                # count-recompute branch below.
                _raw_pct = p["match_percent"]
                try:
                    raw_pct = float(_raw_pct)
                except OverflowError, TypeError, ValueError:
                    raw_pct = 100.0 if isinstance(_raw_pct, int) and _raw_pct > 0 else 0.0
                # Reject NaN/inf (they break status/`todo` ranking sorts) and
                # clamp to 0-100 (above 100 inflates report fuzzy totals and the
                # `todo` est_diff gate). Unrounded like full verify rows: rounding
                # lifted 59.96 to 60.0, across the `todo` NEAR_MATCHING threshold.
                match_pct = _clamp_percent(raw_pct)
            elif total > 0:
                # Same clamp: match_count can exceed total on a
                # truncated/SIZE_MISMATCH compare, and >100 (or huge-int
                # OverflowError) must not poison ranking or abort the write.
                # Only plain non-negative int counts recompute (a bool read as
                # one byte, a float total truncated, a huge int overflowed
                # float); anything else keeps the cached percent.
                _mc = p.get("match_count")
                if (
                    isinstance(_mc, int)
                    and not isinstance(_mc, bool)
                    and isinstance(total, int)
                    and not isinstance(total, bool)
                    and _mc >= 0
                ):
                    # Exact integer percent past float range clamps to
                    # 100.0; within range the float division is the
                    # historical value callers/tests pin.
                    if _mc >= total:
                        match_pct = 100.0
                    else:
                        try:
                            # ``100.0 * _mc / total`` rounds 59999999999999997/10**17
                            # up to 60.0, across the NEAR_MATCHING gate todo ranks
                            # by. Integer hundredths floor keeps it below.
                            match_pct = (10_000 * _mc // total) / 100.0
                        except OverflowError:
                            match_pct = _cached_percent(entry.get("match_percent"))
                else:
                    match_pct = _cached_percent(entry.get("match_percent"))
            else:
                # No byte counts and no percent: keep what the last real
                # measurement recorded rather than overwriting it with 0.0.
                match_pct = _cached_percent(entry.get("match_percent"))
            passed = p["status"] in MATCHED_STATUSES
            if p.get("delta") is not None:
                delta = p["delta"]
            elif total > 0:
                try:
                    # match_count can exceed total on a truncated compare;
                    # the byte delta is a magnitude, so clamp at 0 like the
                    # percent above instead of storing "-5B diff". Only
                    # plain int counts subtract: a bool/float/str count
                    # would store a truncated or bool-derived delta.
                    _mc_delta = p.get("match_count")
                    delta = (
                        max(0, total - _mc_delta)
                        if isinstance(_mc_delta, int)
                        and not isinstance(_mc_delta, bool)
                        and isinstance(total, int)
                        and not isinstance(total, bool)
                        else entry.get("delta")
                    )
                except TypeError, ValueError, OverflowError:
                    delta = entry.get("delta")
                # A huge-int count overflows TOML's int range at write time;
                # keep the cached delta rather than aborting the patch.
                if isinstance(delta, int) and not -(2**63) <= delta < 2**63:
                    delta = entry.get("delta")
            else:
                delta = entry.get("delta")
            # An unchanged status can still carry a fresh match count/percent
            # (a GA run improving NEAR_MATCHING 60% -> 92%): skipping only on
            # status equality left todo's prover queue reading the stale
            # percent and dropping the candidate.
            cached_pct = _cached_percent(entry.get("match_percent"))
            # Exact equality: both sides share one float lane (clamped
            # explicit, integer-hundredths recompute, or cached) and TOML
            # round-trips floats exactly. ``isclose`` (rel_tol=1e-7, ~1e-5
            # near 100) let a stored 99.999999 pass as a fresh 100.0.
            pct_matches = (
                entry.get("match_percent") is None and match_pct is None
                if cached_pct is None
                else match_pct is not None and cached_pct == match_pct
            )
            # ``context_hash`` is cache identity (see the writer), so a patch
            # that earned its metrics under a different compile context must
            # overwrite the stored one.  Absent key means "the caller has no
            # context to report", which is NOT the same as a reported ``None``
            # (bare source); only a present key is written.
            ctx_matches = "context_hash" not in p or entry.get("context_hash") == p["context_hash"]
            if (
                measured_path is None
                and entry.get("status", "") == p["status"]
                and pct_matches
                and entry.get("passed") == passed
                and entry.get("delta") == delta
                and ctx_matches
            ):
                continue  # Already in sync
            entry.pop("image_id", None)  # The patch cannot inherit another compile's receipt.
            entry["status"] = p["status"]
            entry["match_percent"] = match_pct
            entry["passed"] = passed
            entry["delta"] = delta
            if "context_hash" in p:
                entry["context_hash"] = p["context_hash"]
            if measured_path is not None:
                measured = p["inputs"]
                entry["mtime_ns"] = measured_path.stat().st_mtime_ns
                entry["source_hash"] = measured["source_hash"]
                entry["headers_fp"] = measured["headers_hash"]
                entry["cflags"] = measured["cflags"]
                entry["toolchain"] = measured["toolchain"]
                entry["defines"] = measured["defines"]
                entry["module"] = measured.get("module", entry.get("module", ""))
                if "size" in p:
                    entry["size"] = p["size"]
            entries[va_key] = entry
            changed = True

        if not changed:
            return
        raw["entries"] = entries

        try:
            atomic_write_text(cache_path, _dump(raw), encoding="utf-8")
            _invalidate_verify_cache_memo(cache_path)
        except (OSError, TypeError) as exc:
            logger.warning(
                "Could not patch verify cache %s — status may be stale: %s", cache_path, exc
            )


def load_verify_cache(cache_path: Path, cfg: ProjectConfig) -> VerifyCache | None:
    """Read and identity-check the verify cache at *cache_path*.

    ``None`` means "treat this as a cold start" and covers three distinct
    cases a caller must not confuse: the file is absent, it is unreadable or
    corrupt (a warning is logged — a corrupt cache must not silently look like
    a clean slate), or the document's identity (target binary, compiler
    config) no longer matches *cfg*.  Per-entry staleness is not resolved
    here; that happens at serve time in ``prepare_entries``.
    """
    # The canonical path goes through the memoized raw loader: status/todo call
    # it in the same process before report/verify ask here, and re-reading +
    # JSON-decoding the whole document a second time was a full redundant pass
    # over every cached entry.  Any other path is read directly.
    root = getattr(cfg, "root", None)
    if root is not None and cache_path == cache_path_for(cfg):
        raw = load_verify_cache_raw(cfg, isolate=False)
        if raw is None:
            return None
    else:
        try:
            raw = _read_cache_document(cache_path)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            logger.warning("Ignoring corrupt verify cache %s: %s", cache_path, exc)
            return None
    try:
        data = VerifyCache.from_dict(raw)
    except (ValueError, TypeError, AttributeError) as exc:
        # A corrupt cache must not look like a cold start: status/todo would
        # silently fall back to metadata and the next verify would recompile
        # everything without explaining why the on-disk cache was ignored.
        logger.warning("Ignoring corrupt verify cache %s: %s", cache_path, exc)
        return None
    # Header invalidation is per-entry via VerifyCacheEntry.headers_fp (a
    # reached-header fingerprint), checked at serve time in prepare_entries —
    # the old global headers_hash gate re-verified the whole cache on any
    # header change, defeating per-source precision.
    if not cache_identity_matches(raw, cfg):
        return None
    return data


def _measurement_matches_snapshot(
    entry: Any,
    fp: Any,
    binary_id: str,
    compiler_hash: str,
    context_hash: str | None = None,
) -> bool:
    """True while *fp* still describes the state *entry*'s verdict measured.

    ``verify_entry`` stamps ``verify_snapshot`` before compiling and the cache
    hit path stamps it when the row is validated.  A source, header, flag,
    define, compiler-policy, context, target binary, size or module edit after
    that point makes the fingerprint move, and the measured verdict no longer
    belongs under the new fingerprint.  An
    entry without a stamp (a direct writer/test caller) keeps the old
    behaviour: store what the caller supplied.
    """
    snapshot = getattr(entry, "verify_snapshot", None)
    if not isinstance(snapshot, dict):
        return True
    return (
        snapshot.get("source_hash") == fp.source_hash
        and snapshot.get("headers_hash") == fp.headers_fp
        and snapshot.get("toolchain") == fp.toolchain
        and snapshot.get("cflags") == fp.cflags
        and snapshot.get("defines", fp.defines) == fp.defines
        and snapshot.get("compiler_hash", compiler_hash) == compiler_hash
        and snapshot.get("context_hash", context_hash) == context_hash
        and snapshot.get("size") == (getattr(entry, "size", 0) or 0)
        and snapshot.get("module", "") == (getattr(entry, "module", "") or "")
        and snapshot.get("binary_id", binary_id) == binary_id
    )


def save_verify_cache(
    cache_path: Path,
    cfg: ProjectConfig,
    results: list[dict[str, Any]],
    entries: list[SourceBinding],
    preserve_keys: set[str] | None = None,
) -> None:
    """Rewrite *cache_path* from this run's *results*.

    The file is replaced wholesale, not merged, so a filtered run must pass
    the VAs it did not measure in *preserve_keys* or they are lost.
    ``INTERNAL_ERROR`` rows are dropped rather than stored, and a run with
    non-empty *preserve_keys* aborts the write rather than overwrite a prior
    cache it cannot read: the preserved VAs would be wiped with no signal. An
    unfiltered run has nothing to preserve, so it replaces the file whatever
    was there.

    A row measured against a source/header state that changed before this
    write is dropped rather than blessed under the new state: the next run
    would otherwise find a matching fingerprint and serve a verdict no
    compile produced.
    """
    filepath_info: dict[str, tuple[int, str]] = {}
    fp_by_va: dict[str, Any] = {}
    entries_by_va: dict[str, Any] = {}
    current_binary_id = binary_id(cfg)
    current_compiler_hash = compiler_config_hash(cfg)
    from rebrew.compiler.overrides import batch_override_scope

    with batch_override_scope():
        for entry in entries:
            va_key = f"0x{entry.va:08x}"
            # One shared computation of every identity input (resolved flags,
            # toolchain, defines, size, header closure, source hash) — the hit
            # check in prepare_entries compares against these same values.
            fp = fresh_entry_fingerprint(cfg, entry, require_same_stat=True)
            snapshot = getattr(entry, "verify_snapshot", None)
            snapshot_context = snapshot.get("context_hash") if isinstance(snapshot, dict) else None
            if fp is None or not _measurement_matches_snapshot(
                entry, fp, current_binary_id, current_compiler_hash, snapshot_context
            ):
                continue
            relative_path = getattr(entry, "filepath", "")
            if not relative_path:
                continue
            filepath_info[relative_path] = (fp.mtime_ns, fp.source_hash)
            fp_by_va[va_key] = fp
            entries_by_va[va_key] = entry

    cache_entries: dict[str, dict[str, Any]] = {}
    for result in results:
        va_key = result["va"]
        filepath = result.get("filepath", "")
        file_info = filepath_info.get(filepath)
        if file_info is None:
            continue
        # A tooling crash is not a verification verdict — never cache it: a
        # transient worker failure would otherwise be re-served forever as a
        # phantom failure (status count, coverage overlay, todo "0B diff"
        # quick-win) until a --no-cache re-verify.  The same holds for a row
        # carrying ``error``: the remote compile service gave no verdict.
        if result.get("status") == "INTERNAL_ERROR" or result.get("error") is not None:
            continue
        mtime, source_hash = file_info

        # The stored row IS the report row (verdict fields) plus the
        # cache-identity inputs alongside, one shape with no nesting.
        # A row whose own annotation has no current fingerprint is uncacheable.
        fp_entry = fp_by_va.get(str(va_key))
        measured_entry = entries_by_va.get(str(va_key))
        if fp_entry is None or measured_entry is None:
            continue
        if not _measurement_matches_snapshot(
            measured_entry,
            fp_entry,
            current_binary_id,
            current_compiler_hash,
            result.get("context_hash"),
        ):
            continue
        res_dict = {k: result.get(k) for k in RESULT_FIELDS}
        res_dict["va"] = va_key

        snapshot = getattr(measured_entry, "verify_snapshot", None)
        cache_entries[str(va_key)] = {
            **res_dict,
            "source_hash": source_hash,
            "mtime_ns": mtime,
            "cflags": fp_entry.cflags,
            "headers_fp": fp_entry.headers_fp,
            "toolchain": fp_entry.toolchain,
            "image_id": snapshot.get("image_id", "") if isinstance(snapshot, dict) else "",
            "catalog_hash": (
                snapshot.get("catalog_hash", "") if isinstance(snapshot, dict) else ""
            ),
            "defines": fp_entry.defines,
            # Context digest the verdict was earned under (None = bare
            # source).  Part of the cache identity: a changed context is a
            # different compile input, not a still-valid match.
            "context_hash": result.get("context_hash"),
        }

    # Carry over VAs excluded from filtered `results` (e.g. `--skip-libraries`) from the replaced
    # file; current results win. Otherwise `status`/`todo` fall back to metadata and the next
    # unfiltered run recompiles every library function.
    #
    # Refuse to overwrite an unreadable prior cache (corrupt TOML, I/O error, wrong shape):
    # `previous = {}` would erase preserved VAs. Carry over only compatible rows: the
    # root-scoped cache can hold a sibling target, an old compiler or binary, and restamping
    # those would let stale verdicts pass identity checks.
    #
    # Header-tree digest and entry-shape tables are computed before the write
    # lock: ``headers_hash`` walks every header under the source root, and
    # holding the per-path write lock across that I/O parked every concurrent
    # patch/save on the same cache (``verify -j`` workers finishing, ``test``
    # promotions) behind one mutex for the whole walk.
    measured_headers_hash = headers_hash(cfg)
    entry_names = _entry_field_names()
    entry_kinds = _entry_field_types(VerifyCacheEntry)
    entry_defaults = {field.name: field.default for field in fields(VerifyCacheEntry)}
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    with _verify_cache_write_lock(cache_path):
        if (
            binary_id(cfg) != current_binary_id
            or compiler_config_hash(cfg) != current_compiler_hash
        ):
            logger.warning(
                "Verify cache %s identity changed while results were being saved; dropping this write",
                cache_path,
            )
            return
        previous_path = cache_path
        if cache_path == cache_path_for(cfg):
            previous_path = cache_path_for(cfg, for_read=True)
        if preserve_keys and previous_path.exists():
            try:
                previous = _read_cache_document(previous_path)
            except (OSError, tomllib.TOMLDecodeError, TypeError, ValueError) as exc:
                logger.warning(
                    "Could not read verify cache %s to preserve %d excluded "
                    "entries — refusing to overwrite (would erase them): %s",
                    cache_path,
                    len(preserve_keys),
                    exc,
                )
                return
            prev_entries = previous.get("entries") if isinstance(previous, dict) else None
            if not isinstance(prev_entries, dict):
                logger.warning(
                    "Verify cache %s has no usable entries map — refusing to "
                    "overwrite while preserving %d excluded VAs",
                    cache_path,
                    len(preserve_keys),
                )
                return
            if not cache_identity_matches(previous, cfg):
                # Rows earned for another target/compiler.  Keep none of
                # them; this run's own results are still written below.
                logger.warning(
                    "Verify cache %s was written for another target/compiler — "
                    "preserving none of its %d excluded VAs",
                    cache_path,
                    len(preserve_keys),
                )
                prev_entries = {}
            for key in preserve_keys:
                kept = prev_entries.get(key)
                if key not in cache_entries and isinstance(kept, dict):
                    cache_entries[key] = kept

        nullable = _NULLABLE_FIELDS
        stored = _memoized_current_document(cache_path)
        stored_rows = stored.get("entries") if stored is not None else None
        if not isinstance(stored_rows, dict):
            stored_rows = {}
        serialized_entries: dict[str, dict[str, Any]] = {}
        for k, raw_entry in cache_entries.items():
            row_key = replace_lone_surrogates(str(k))
            stored_row = stored_rows.get(row_key)
            if not isinstance(stored_row, dict):
                stored_row = None
            row_dict: dict[str, Any] = {}
            for name in entry_names:
                if name in raw_entry:
                    val = raw_entry[name]
                    allowed = entry_kinds[name]
                    if not isinstance(val, allowed) or (
                        isinstance(val, bool) and bool not in allowed
                    ):
                        raise TypeError(
                            f"verify cache field {name!r} holds {type(val).__name__}, "
                            f"not {' | '.join(kind.__name__ for kind in allowed)}"
                        )
                else:
                    val = entry_defaults[name]
                if val is None:
                    if name in nullable:
                        row_dict[name] = ""
                    continue
                if isinstance(val, str):
                    row_dict[name] = replace_lone_surrogates(val)
                elif type(val) in (int, float, bool):
                    row_dict[name] = val
                elif stored_row is not None and stored_row.get(name) == val:
                    # Equal to a value read back from TOML, so it holds no
                    # None and no lone surrogate: sanitizing returns it unchanged.
                    row_dict[name] = val
                else:
                    row_dict[name] = toml_document(val)
            serialized_entries[row_key] = row_dict
        cache_dict: dict[str, Any] = {
            "version": CACHE_VERSION,
            "compiler_hash": replace_lone_surrogates(current_compiler_hash),
            "headers_hash": replace_lone_surrogates(measured_headers_hash),
            "binary_id": replace_lone_surrogates(current_binary_id),
            "entries": serialized_entries,
        }
        if cfg.target_name is not None:
            cache_dict["target"] = replace_lone_surrogates(str(cfg.target_name))
        if stored is not None and _same_document(cache_dict, stored):
            # A warm run re-measures every verdict unchanged: skip
            # serializing and rewriting the file (25 MB for one guild target).
            if not preserve_keys:
                try:
                    before: os.stat_result | None = cache_path.stat()
                except OSError:
                    before = None
                cache_path.touch()
                _restamp_unchanged(cache_path, stored, before)
            return
        toml_text = rtoml.dumps(cache_dict)
        atomic_write_text(cache_path, toml_text, encoding="utf-8")
        # Status uses this mtime as the full verification instant. The atomic
        # writer preserves it for identical bytes; a completed full run must
        # still advance it. A filtered run cannot refresh unmeasured rows.
        if not preserve_keys:
            cache_path.touch()
        with _VERIFY_CACHE_MEMO_LOCK:
            _drop_memo_for(_memo_path_key(cache_path))
        try:
            st = cache_path.stat()
        except OSError:
            _invalidate_verify_cache_memo(cache_path)
        else:
            content_hash = hashlib.sha256(toml_text.encode("utf-8")).hexdigest()
            _decode_nulls(cache_dict)
            _write_verify_json(cache_path, st, cache_dict, content_hash)


def _memoized_current_document(cache_path: Path) -> dict[str, Any] | None:
    """The memoized document for *cache_path*'s current bytes, else None.

    Trusted only outside the racily-clean window, where the stat key alone
    tells a rewrite apart (the rule :func:`load_verify_cache_raw` follows).
    """
    try:
        st = cache_path.stat()
    except OSError:
        return None
    if is_racy_stat(max(st.st_mtime_ns, st.st_ctime_ns)):
        return None
    key = (_memo_path_key(cache_path), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    with _VERIFY_CACHE_MEMO_LOCK:
        stored = _VERIFY_CACHE_MEMO.get(key)
    return stored if isinstance(stored, dict) else None


def _same_document(encoded: dict[str, Any], stored: dict[str, Any]) -> bool:
    """Whether *encoded* (nulls as ``""``) holds what decoded *stored* holds."""
    rows, stored_rows = encoded.get("entries"), stored.get("entries")
    if (
        encoded.keys() != stored.keys()
        or not isinstance(rows, dict)
        or not isinstance(stored_rows, dict)
        or rows.keys() != stored_rows.keys()
        or any(value != stored[key] for key, value in encoded.items() if key != "entries")
    ):
        return False
    for key, row in rows.items():
        old = stored_rows[key]
        if row == old:
            continue
        if not isinstance(old, dict):
            return False
        decoded = dict(row)
        for name in _NULLABLE_FIELDS:
            if decoded.get(name) == "":
                decoded[name] = None
        if decoded != old:
            return False
    return True


def _restamp_unchanged(
    cache_path: Path, stored: dict[str, Any], before: os.stat_result | None = None
) -> None:
    """Re-key the JSON sidecar after touching unchanged bytes (stat *before* the touch).

    The memo entry is dropped, as after a rewrite: keeping it would retain
    every saved target's parsed document for the rest of the process. A
    sidecar keyed on *before* gets only its first line rewritten; otherwise
    the file is hashed and the sidecar written whole.
    """
    with _VERIFY_CACHE_MEMO_LOCK:
        _drop_memo_for(_memo_path_key(cache_path))
    try:
        st = cache_path.stat()
    except OSError:
        _invalidate_verify_cache_memo(cache_path)
        return
    if before is not None and _rekey_verify_json(cache_path, before, st):
        return
    content_hash = sha256_file_or_none(cache_path)
    try:
        st = cache_path.stat()
    except OSError:
        _invalidate_verify_cache_memo(cache_path)
        return
    _write_verify_json(cache_path, st, stored, content_hash)


#: The --compare baseline: last good report, next to the cache (both local,
#: gitignored run state).  Carries the same identity guards as the cache so
#: a baseline from another target/compiler/binary never gates this project.
BASELINE_FILENAME = "verify_baseline.toml"


def baseline_path(cfg: ProjectConfig, *, for_read: bool = False) -> Path:
    """Selected --compare baseline, with identity-guarded legacy reads."""
    path = _result_path(cfg, BASELINE_FILENAME)
    return _legacy_read_path(cfg, path, baseline=True) if for_read else path


def _baseline_identity_matches(raw: dict[str, Any], cfg: ProjectConfig) -> bool:
    return (
        raw.get("target") == cfg.target_name
        and raw.get("compiler_hash") == compiler_config_hash(cfg)
        and (not raw.get("binary_id") or raw["binary_id"] == binary_id(cfg))
    )


def load_baseline(cfg: ProjectConfig) -> tuple[dict[str, Any] | None, str | None]:
    """Load the --compare baseline report, or (None, warning).

    Rejects baselines written for another target/compiler/binary — a stale
    baseline is a warning + no gate, never a false green or false red.
    """
    path = baseline_path(cfg, for_read=True)
    try:
        loaded = _decode_nulls(load_tomllib(path))
    except FileNotFoundError:
        return None, f"No previous verify baseline at {path}; skipping diff"
    except (OSError, tomllib.TOMLDecodeError) as exc:
        # A TOML document is always a table, so a malformed file is the only
        # way this fails; the caller gets a warning and no gate.
        return None, f"Could not read verify baseline at {path}: {exc}"
    if loaded.get("target") != cfg.target_name:
        return None, f"Verify baseline at {path} targets {loaded.get('target')!r}; skipping diff"
    if loaded.get("compiler_hash") != compiler_config_hash(cfg):
        return None, f"Verify baseline at {path} was earned under different compiler config"
    if loaded.get("binary_id") and loaded.get("binary_id") != binary_id(cfg):
        return None, f"Verify baseline at {path} was earned against a different binary"
    # diff_reports iterates the rows; a hand-edited non-array is no baseline.
    if not isinstance(loaded.get("results", []), list):
        return None, f"Verify baseline at {path}: results must be an array; skipping diff"
    return loaded, None


def save_baseline(
    cfg: ProjectConfig, report: dict[str, Any], *, reference_id: str | None = None
) -> None:
    """Persist *report* as the --compare baseline (with cache identity).

    Advances only on passing gates — the caller enforces that; this just
    stamps + writes under the shared write lock so a concurrent ``verify
    --watch`` save cannot interleave.
    """
    baseline = dict(report)
    baseline["results"] = [
        {k: v for k, v in row.items() if k not in _OPTION_FIELDS} for row in report["results"]
    ]
    baseline["compiler_hash"] = compiler_config_hash(cfg)
    baseline["binary_id"] = binary_id(cfg) if reference_id is None else reference_id
    path = baseline_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    report_digest = _baseline_report_digest(baseline)
    marker = path.with_name(path.name + ".digest")
    with _verify_cache_write_lock(path):
        if binary_id(cfg) != baseline["binary_id"]:
            logger.warning(
                "Keeping the verify baseline because the reference changed before publication"
            )
            return
        if report_digest is not None and _baseline_unchanged(path, marker, report_digest):
            return
        text = _dump(baseline)
        atomic_write_text(path, text, encoding="utf-8")
        if report_digest is not None:
            file_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            with contextlib.suppress(OSError):
                atomic_write_text(marker, f"{report_digest}\n{file_digest}\n", encoding="utf-8")


def _baseline_report_digest(baseline: dict[str, Any]) -> str | None:
    """SHA-256 of *baseline* without its timestamp, or None when msgspec cannot encode it."""
    import msgspec

    try:
        encoded = msgspec.json.encode({k: v for k, v in baseline.items() if k != "timestamp"})
    except TypeError, ValueError, OverflowError, msgspec.MsgspecError:
        return None
    return hashlib.sha256(encoded).hexdigest()


def _baseline_unchanged(path: Path, marker: Path, report_digest: str) -> bool:
    """Whether *path* holds the write for *report_digest*, checked against its bytes.

    *marker* records the report digest and the SHA-256 of the file written
    for it. A matching report skips the rewrite only while the file still
    has those bytes, so an edited or replaced baseline is written again.
    The kept file retains its earlier ``timestamp``.
    """
    try:
        recorded = marker.read_text(encoding="utf-8").split("\n")
        if len(recorded) < 2 or recorded[0] != report_digest:
            return False
        return hashlib.sha256(path.read_bytes()).hexdigest() == recorded[1]
    except OSError:
        return False
