"""Hash-based compile cache for skipping redundant compiler invocations.

Each docker-backed compile (and any native plugin toolchain without an
image) costs hundreds of milliseconds of container/subprocess startup.
During ``rebrew match batch`` (100 generations × 64 candidates × N functions by default) and
``rebrew match flags`` (192 combinations at the ``quick`` tier for msvc-6.0, up to
the ``_MAX_SWEEP_COMBOS`` cap after stride sampling), the same
``(source + flags)`` combination is frequently compiled multiple times.

This module provides a persistent, thread-safe, disk-backed cache that
maps compilation inputs to raw ``.obj`` bytes, skipping the subprocess
entirely on cache hit.

Cache location
~~~~~~~~~~~~~~
``{project_root}/.rebrew/compile_cache/`` — gitignored by convention.

Cache key
~~~~~~~~~
SHA-256 over the schema version, source digest, filename, extension, flags,
include paths, reached and forced header digests, toolchain identity, and
build epoch. The source directory anchors header resolution. Flags and
include paths are hashed in order because ordering affects compilation.

Invalidation
~~~~~~~~~~~~
Automatic via content hash — different inputs produce different keys.
Header dependencies participate via :func:`header_dependency_hash`: the
source's ``#include`` closure (resolved transitively against the source
directory and the ``/I`` dirs) is fingerprinted **per reached header**
(path and SHA-256 content, with file metadata for race checks), so editing a header invalidates only
the entries whose translation unit reaches it — an edit to an unrelated
header in the same include dir is a cache hit.  Headers that cannot be
resolved on the host (e.g. the MSVC CRT headers inside the immutable
toolchain image) are not tracked: their content is pinned by the full image
id (``sha256:`` plus 64 hex) in the key.  A compile that cannot admit that
id skips the cache, as do remote compiles. Absolute and
parent-relative includes use the same search directories as the compiler.
An unresolved include of either kind, or a nonliteral directive such as
``#include MACRO``, triggers conservative per-directory fingerprints of
the source and include directories (see :func:`include_fingerprint`).
Resolution is memoized with search-directory mtimes. A header created
while a long GA run is in flight bumps the parent directory's mtime and is
picked up on the next key computation (content edits to already resolved
headers are still picked up, because each reached file is re-read
at key time).  A header created *earlier in the search order* than a
memoized winner bumps only a subdirectory the key does not stat, so the memo
also stores the earlier dirs each include skipped and re-probes them.
The status command also retains closures on disk and runs the same checks.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import Context, ContextVar
from functools import lru_cache
from typing import Any, Protocol, override
lazy import atexit
lazy import contextlib
lazy import json
lazy import math
lazy import os
lazy import stat
lazy from collections.abc import Callable, Generator, Iterable, Iterator, Sequence
lazy from pathlib import Path

import diskcache
lazy import msgspec

from rebrew.utils import (
    BYTES_PER_MIB,
    BoundedLRU,
    atomic_write_bytes,
    file_lock,
    fold_ident,
    is_racy_stat,
    path_identity,
    path_is_relative_to,
    resolved_path,
    sha256_file,
    split_source_lines,
    try_parse_int,
)
lazy from rebrew.cache_scope import PERSISTENT_CACHES
lazy from rebrew.fact_cache import command_facts

logger = logging.getLogger(__name__)

# Bump on key semantics changes to invalidate stale entries.
CACHE_SCHEMA_VERSION = 24

# Warn once per process per operation: a corrupt/contended store degrades
# every get/put, and per-lookup lines would flood a GA batch log. Keying on
# the op still surfaces new failure modes (a close failing after the first
# get). GA workers share one store, so the check-then-act latch needs the lock.
_degraded_lock = threading.Lock()
#: Bounded: the ``open (<dir>)`` op carries a path, one string per project
#: root retained for the process life. FIFO eviction may repeat a warning,
#: never affecting correctness.
_DEGRADED_LOGGED_MAX = 32
_degraded_logged: dict[str, None] = {}


def _warn_cache_failure(op: str, exc: Exception) -> None:
    """Log the first cache failure per process and per operation at WARNING.

    The cache is an accelerator: any failure must degrade to a miss/skip,
    never break compilation — but silently losing it would leave the user
    wondering why every compile suddenly pays full subprocess cost.
    """
    with _degraded_lock:
        if op in _degraded_logged:
            return
        _degraded_logged[op] = None
        while len(_degraded_logged) > _DEGRADED_LOGGED_MAX:
            del _degraded_logged[next(iter(_degraded_logged))]
    logger.warning(
        "Compile cache %s failed (%s: %s), continuing with degraded/no cache; "
        "delete .rebrew/compile_cache/ to reset a corrupted store",
        op,
        type(exc).__name__,
        exc,
    )


# Extensions treated as headers when fingerprinting an include directory.
_HEADER_SUFFIXES = frozenset({".h", ".hpp", ".hxx", ".inl", ".hh"})

#: Default size limit: 500 MiB with LRU eviction when the limit is reached.
#: Overridden per project by ``[cache] size_limit_mib`` in rebrew-project.toml.
DEFAULT_CACHE_SIZE_LIMIT_MIB = 500
_DEFAULT_SIZE_LIMIT = DEFAULT_CACHE_SIZE_LIMIT_MIB * BYTES_PER_MIB


def mib_or_zero(byte_count: int) -> float:
    """MiB readout that saturates to 0.0 past float range instead of raising.

    ``round(huge_int / BYTES_PER_MIB, 2)`` raises ``OverflowError`` when a
    hand-built store carries a size past float max; a stats report must not
    crash on the value it exists to display. A non-finite float count reads
    as 0.0 too: ``round(inf / BYTES_PER_MIB)`` is inf, which then breaks the
    stats JSON (``allow_nan=False``) the readout exists to feed.

    Floored in integers (``byte_count * 100 // BYTES_PER_MIB``), never
    rounded to nearest: round(1048575 bytes, 2dp) is 1.0 MiB — a cache
    one byte short of the limit reads as at the limit. Flooring keeps
    the readout at-or-below the true size, like every stored percent.
    """
    if isinstance(byte_count, bool) or not isinstance(byte_count, (int, float)):
        return 0.0
    # Non-integral floats must not truncate (1048576.9 -> 1.0 MiB): only a
    # whole-byte count is a size. Non-finite reads as 0.0 for the same reason
    # round(inf / MiB) would poison stats JSON (allow_nan=False).
    if isinstance(byte_count, float) and (
        not math.isfinite(byte_count) or not byte_count.is_integer() or abs(byte_count) > 2**53
    ):
        # Past 2**53 a float cannot name every integer (``int(float(2**60 + 1))``
        # invents ``2**60``), like ``utils.try_parse_int``.
        return 0.0
    if byte_count <= 0:
        return 0.0
    try:
        return (int(byte_count) * 100 // BYTES_PER_MIB) / 100
    except OverflowError, ValueError:
        return 0.0


class NoPickleDisk(diskcache.Disk):
    """diskcache Disk that never pickle-deserializes keys or values.

    Upstream diskcache (≤5.6.3, GHSA-w8v5-vhqr-4h9v) calls ``pickle.load`` on
    any cache entry stored with ``MODE_PICKLE``.  An attacker who can write the
    cache directory can plant such an entry and achieve RCE on the next read.
    Compile caches only ever store ``(str key, bytes value)``, which Disk already
    persists without pickling; this subclass refuses pickle modes so a poisoned
    store degrades to a miss instead of executing attacker bytes.
    """

    @override
    def get(self, key: object, raw: bool) -> object:
        """Raw-mode read only; a pickled key row raises instead of loading."""
        if not raw:
            raise ValueError("refusing pickled cache key")
        return super().get(key, raw)

    @override
    def put(self, key: object) -> tuple[object, bool]:
        """Store a primitive key raw; refuse keys that would be pickled."""
        # Upstream Disk.put pickle-dumps any non-primitive key (raw=False row);
        # reading such a row back would need pickle.load. Refuse at write time
        # so this store never holds a pickled key, mirroring store() below.
        # bool is an int subclass but type() identity excludes it, matching
        # Disk.put's own branches (str/int-in-range/float/bytes only).
        if type(key) is bytes or type(key) is str or type(key) is float:
            return super().put(key)
        if type(key) is int and -9223372036854775808 <= key <= 9223372036854775807:
            return super().put(key)
        raise TypeError(
            f"NoPickleDisk refuses non-primitive keys ({type(key).__name__}); "
            "encode to str or bytes before caching"
        )

    @override
    def store(
        self, value: object, read: bool, key: object = diskcache.UNKNOWN
    ) -> tuple[int, int, str | None, object]:
        """Store a primitive value raw; refuse values that would be pickled."""
        if not read and type(value) not in (bytes, str, int, float):
            raise TypeError(
                f"NoPickleDisk refuses non-primitive values ({type(value).__name__}); "
                "encode to bytes before caching"
            )
        return super().store(value, read, key=key)

    @override
    def fetch(self, mode: int, filename: str | None, value: object, read: bool) -> object:
        """Fetch a stored value, refusing MODE_PICKLE rows (mode 4)."""
        # MODE_PICKLE == 4 in diskcache.core; compare by int to avoid importing
        # a private constant that is not part of the public package API.
        if mode == 4:
            raise ValueError("refusing pickled cache value")
        return super().fetch(mode, filename, value, read)


class CompileCache:
    """Disk-backed cache mapping compile inputs to raw .obj bytes.

    Backed by ``diskcache.Cache`` (SQLite + filesystem), which is
    thread-safe and supports concurrent readers/writers.  Values are stored
    through :class:`NoPickleDisk` so a poisoned cache cannot RCE on read
    (GHSA-w8v5-vhqr-4h9v defense in depth; chmod 0o700 remains).

    The instance outlives any single call: a GA holds one for a whole run
    while another thread can close it.  ``close()`` is therefore serialized
    against store use, so a concurrent caller never reads a torn-down store.

    In-process hit/miss counters (``hits``, ``misses``) are incremented on
    every ``get`` call so that ``rebrew cache stats`` can report a per-session
    hit rate without any extra disk I/O.  Counters reset when the process exits.
    """

    def __init__(self, cache_dir: str | Path, size_limit: int = _DEFAULT_SIZE_LIMIT) -> None:
        """Open (or create) the disk-backed compile cache at *cache_dir*.

        Args:
            cache_dir: Directory where SQLite metadata and value files are stored.
                Created automatically if it does not exist.
            size_limit: Maximum on-disk footprint in bytes.  Oldest entries
                are evicted by ``diskcache`` when the limit is exceeded (LRU).

        """
        self.hits: int = 0
        self.misses: int = 0
        # Configured cap even when open fails: stats must not report a 0 MiB
        # limit for a disabled store (that reads as "no budget" rather than
        # "store dead"; entries/volume/session still decide nothing then).
        self._size_limit = size_limit
        # Sticky: a refused volume/count read (or a store that never opened)
        # must not leave zeros looking like an empty healthy cache. Set under
        # ``_store_lock``; readers treat it as "figures decide nothing".
        self._figures_unreliable: bool = False
        # ``flag_sweep`` and ``BinaryMatchingGA`` share instances across
        # threads; ``hits``/``misses`` ``+= 1`` is guarded by ``_store_lock``.
        # diskcache is thread-safe except for ``close()``, which releases SQLite and clears
        # ``self._cache``, potentially during another target's ``get()``. At _CACHES_MAX project roots, LRU
        # eviction in ``get_compile_cache`` can close a store being read: each ``match batch
        # --all-targets`` target calls get_compile_cache per compile from its own pool thread.
        #
        # Reader-count / condition lock: concurrent ``get``/``put``/``volume``/``count``/``clear``
        # operations increment ``_active_ops`` and run SQLite I/O in parallel without serializing
        # on a Python lock; ``close()`` sets ``_closing = True`` (preventing new entrants) and
        # waits until ``_active_ops == 0`` before tearing down ``self._cache``.  Only
        # ``get_compile_cache`` nests locks: it takes ``_caches_lock`` first, then ``_store_lock``
        # for ``is_open`` and evicting ``close``. Store operations never call back into
        # ``get_compile_cache``.
        self._store_lock = threading.Lock()
        self._store_cond = threading.Condition(self._store_lock)
        self._active_ops: int = 0
        self._closing: bool = False
        # None when the store could not be opened (corrupt SQLite file,
        # unwritable directory): the cache runs disabled instead of raising,
        # so callers keep compiling at full subprocess cost.
        self._cache: diskcache.Cache | None
        self._fast_get_ok: bool = False
        try:
            self._cache = diskcache.Cache(str(cache_dir), size_limit=size_limit, disk=NoPickleDisk)
            self._fast_get_ok = (
                getattr(self._cache, "eviction_policy", None) == "least-recently-stored"
                and not getattr(self._cache, "statistics", True)
                and hasattr(self._cache, "_con")
            )
            # Owner-only dir: even with NoPickleDisk, another local user should
            # not be able to replace value files or the SQLite DB.
            try:
                Path(cache_dir).chmod(0o700)
            except OSError as exc:
                _warn_cache_failure(f"chmod ({cache_dir})", exc)
        except Exception as exc:  # any store failure must degrade, not raise
            self._cache = None
            self._figures_unreliable = True
            _warn_cache_failure(f"open ({cache_dir})", exc)

    def _enter_store(self) -> diskcache.Cache | None:
        """Acquire shared access to ``_cache``; return ``None`` if closed or closing."""
        with self._store_lock:
            if self._closing or self._cache is None:
                return None
            self._active_ops += 1
            return self._cache

    def _exit_store(self) -> None:
        """Release shared access and wake a waiting ``close()`` when drained."""
        with self._store_lock:
            self._active_ops -= 1
            if self._active_ops == 0 and self._closing:
                self._store_cond.notify_all()

    def get(self, key: str) -> bytes | None:
        """Return cached .obj bytes for *key*, or ``None`` on miss.

        Increments ``self.hits`` on a cache hit, ``self.misses`` on a miss.
        A failing store (corruption, lock contention timeout) degrades to a
        miss so compilation proceeds via the compiler subprocess.
        """
        result: Any = None
        lock = self._store_lock
        with lock:
            if self._closing or self._cache is None:
                self.misses += 1
                return None
            self._active_ops += 1
            store = self._cache
        try:
            if self._fast_get_ok and "get" not in store.__dict__ and type(key) is str:
                row = store._con.execute(
                    "SELECT expire_time, mode, filename, value FROM Cache WHERE key = ? AND raw = 1",
                    (key,),
                ).fetchone()
                if row is None:
                    result = None
                elif row[0] is None and row[2] is None and row[1] == 1 and type(row[3]) is bytes:
                    result = row[3]
                else:
                    result = store.get(key, default=None)
            else:
                result = store.get(key, default=None)
        except Exception as exc:  # degrade to miss, never break compiles
            _warn_cache_failure("lookup", exc)
            result = None
        hit = type(result) is bytes or isinstance(result, bytes)
        with lock:
            self._active_ops -= 1
            if self._active_ops == 0 and self._closing:
                self._store_cond.notify_all()
            if hit:
                self.hits += 1
            else:
                self.misses += 1
        return result if hit else None

    def put(self, key: str, obj_bytes: bytes) -> None:
        """Store .obj bytes under *key* (skipped when the store is unusable)."""
        store = self._enter_store()
        if store is None:
            return
        try:
            store.set(key, obj_bytes)
        except Exception as exc:  # a failed write only costs future hits
            # Stick the unreliable bit like volume/count: a store that
            # accepts no writes must not leave stats() reporting a healthy
            # (possibly empty) cache once the warn-once latch is spent.
            with self._store_lock:
                self._figures_unreliable = True
            _warn_cache_failure("store", exc)
        finally:
            self._exit_store()

    @property
    def volume(self) -> int:
        """Total bytes used by the cache on disk."""
        store = self._enter_store()
        if store is None:
            return 0
        try:
            # try_parse_int: bare int() truncates 1.9 MiB-worth of floats
            # and reads True as 1 byte; a negative volume is not a size.
            raw_volume = store.volume()
            parsed = try_parse_int(raw_volume)
            if parsed is None or parsed < 0:
                raise ValueError(f"cache volume is not a non-negative int: {raw_volume!r}")
            return parsed
        except Exception as exc:
            # Same once-per-process WARNING as lookup/store/clear/close: a
            # DEBUG log here left ``rebrew cache stats`` reporting an empty
            # cache for a full one, with nothing telling the operator the
            # read failed rather than the store being empty. Stick the
            # unreliable bit so ``stats()`` / ``cache stats`` refuse that
            # empty-and-healthy reading even after the warn-once latch.
            with self._store_lock:
                self._figures_unreliable = True
            _warn_cache_failure("volume", exc)
            return 0
        finally:
            self._exit_store()

    @property
    def count(self) -> int:
        """Number of entries in the cache."""
        store = self._enter_store()
        if store is None:
            return 0
        try:
            return len(store)
        except Exception as exc:
            with self._store_lock:
                self._figures_unreliable = True
            _warn_cache_failure("count", exc)
            return 0
        finally:
            self._exit_store()

    def clear(self) -> None:
        """Remove all cached entries.

        Unlike ``get``/``put``, a failed clear must reach the caller:
        ``cache clear`` reports the pre-clear count as deleted, so
        swallowing the store error would claim success while entries
        remain. A closed/disabled store (``_cache is None``) is a no-op.
        """
        store = self._enter_store()
        if store is None:
            return
        try:
            store.clear()
        finally:
            self._exit_store()

    def is_open(self) -> bool:
        """True while the store is still usable.

        Read under the store lock, because ``close()`` nulls the handle from
        another thread: the registry uses this to drop a dead backend instead
        of handing it to the next compile.
        """
        with self._store_lock:
            return self._cache is not None and not self._closing

    def close(self) -> None:
        """Close the underlying diskcache store.

        Waits for all in-flight ``get``/``put``/stats operations on other
        threads to finish first, so the SQLite handle is never torn down under
        a live lookup.
        """
        with self._store_lock:
            if self._cache is None:
                return
            self._closing = True
            while self._active_ops > 0:
                self._store_cond.wait()
            store = self._cache
            if store is None:
                self._closing = False
                return
            try:
                store.close()
            except Exception as exc:
                _warn_cache_failure("close", exc)
            finally:
                self._cache = None
                self._closing = False

    def stats(self) -> dict[str, int | float]:
        """Return cache statistics as a dict.

        Includes in-process hit/miss counters under ``session_hits``,
        ``session_misses``, and ``session_hit_rate_pct``.  These reset
        when the process exits; they reflect only the current session.

        When the store failed to open (``is_open()`` is false), ``entries``
        and ``volume_*`` are zero and every ``get`` counted as a miss: the
        session rate then measures lookup attempts against a dead store,
        not disk-cache work. The same applies after a refused volume or
        count read on an otherwise open store (zeros that would read as
        empty-and-healthy). Callers that surface these figures
        (``rebrew cache stats``) must say they decide nothing in that case;
        ``figures_decide_nothing`` is ``1`` then so machine readers need
        not infer it from the zeros alone.
        """
        with self._store_lock:
            hits = self.hits
            misses = self.misses
            store = self._cache
            # Prefer the live store's cap when open; fall back to the
            # constructor argument when the store never opened or was closed,
            # so a disabled handle still reports the configured budget.
            if store is not None and not self._closing:
                size_limit = getattr(store, "size_limit", self._size_limit)
                figures_unreliable = self._figures_unreliable
            else:
                size_limit = self._size_limit
                figures_unreliable = True
        total_lookups = hits + misses
        # Floored like every progress figure: round-to-nearest reads
        # 2809/2810 lookups (one miss) as a perfect 100.0%.
        hit_rate = (1000 * hits // total_lookups) / 10 if total_lookups > 0 else 0.0
        volume = self.volume
        entries = self.count
        # ``volume`` / ``count`` may stick ``_figures_unreliable`` on a
        # refused read; re-check after both properties run.
        with self._store_lock:
            figures_unreliable = figures_unreliable or self._figures_unreliable
        report: dict[str, int | float] = {
            "entries": entries,
            "volume_bytes": volume,
            "volume_mib": mib_or_zero(volume),
            "size_limit_mib": mib_or_zero(size_limit),
            "session_hits": hits,
            "session_misses": misses,
            "session_hit_rate_pct": hit_rate,
        }
        if figures_unreliable:
            # Machine-readable: zeros alone still look like an empty cache.
            report["figures_decide_nothing"] = 1
        return report


# ---------------------------------------------------------------------------
# Cache backend registry — the store is a component, the keying is not
# ---------------------------------------------------------------------------


#: Backend store contract for packaged diskcache (CompileCache) and plugins registered through
#: ``rebrew.cache_backends``. The shared key functions below own source/flags/toolchain digest
#: semantics. Backends may store bytes anywhere but must never reinterpret a key.
#:
#: ``is_open`` reports usability after ``close``. It must not block: the registry holds its
#: process-wide lock while discarding dead stores before the next compile.
#:
#: ``stats`` is the sole reporting interface for ``rebrew cache stats``. Track counters
#: privately and publish them here. Rendering requires ``entries``, ``volume_mib``, and
#: ``size_limit_mib``. Backends unable to attribute per-process lookups (e.g. remote/shared
#: stores) omit all three ``session_*`` keys. The command then reports no lookups.
#: When entries/volume/session cannot be attributed (store never opened, closed, or a
#: volume/count read refused), publish ``figures_decide_nothing`` as ``1`` so zeros are
#: not read as an empty healthy cache.
class CacheBackend(Protocol):
    """Store interface for compile-cache backends."""

    def get(self, key: str) -> bytes | None:
        """Cached object bytes for *key*, or ``None`` on miss."""
        ...

    def put(self, key: str, obj_bytes: bytes) -> None:
        """Store *obj_bytes* under *key*."""
        ...

    @property
    def volume(self) -> int:
        """Bytes the store occupies, when attributable."""
        ...

    @property
    def count(self) -> int:
        """Entry count, when attributable."""
        ...

    def clear(self) -> None:
        """Drop every entry."""
        ...

    def is_open(self) -> bool:
        """True when the store is usable; must not block (registry lock)."""
        ...

    def close(self) -> None:
        """Release the store."""
        ...

    def stats(self) -> dict[str, int | float]:
        """Reporting counters for ``rebrew cache stats`` (see module note)."""
        ...


#: Entry-point group of compile-cache backend factories
#: ``(cache_dir: Path, size_limit: int) -> CacheBackend``. Default: packaged
#: ``diskcache``; projects select via ``[cache] backend`` in
#: rebrew-project.toml. Remote/shared stores also take both arguments; the
#: directory is the per-project key namespace.
CACHE_BACKEND_ENTRY_POINT_GROUP = "rebrew.cache_backends"

#: Backend used when rebrew-project.toml has no ``[cache] backend``.
DEFAULT_CACHE_BACKEND = "diskcache"


def _discover_cache_backends() -> dict[str, Callable[[Path, int], CacheBackend]]:
    """The backend registry: packaged ``diskcache`` + entry-point members.

    An optional registry: a broken or conflicting member is skipped with a
    warning (the store falls back to ``diskcache``; a configured backend
    name that never registered still errors at ``get_compile_cache``)."""
    from rebrew.registry import RegistryError, iter_optional_callables, merge_into

    backends: dict[str, Callable[[Path, int], CacheBackend]] = {"diskcache": CompileCache}
    for reg, factory in iter_optional_callables(
        CACHE_BACKEND_ENTRY_POINT_GROUP, logger, expected="factory"
    ):
        try:
            merge_into(backends, reg.name, factory, reg.origin, group=reg.group)
        except RegistryError as exc:
            logger.warning("skipping %s registration %r: %s", reg.group, reg.name, exc)
    return backends


_CACHE_BACKENDS: dict[str, Callable[[Path, int], CacheBackend]] = _discover_cache_backends()

#: Held across the rebind of :data:`_CACHE_BACKENDS` so worker threads
#: (``verify --jobs N``, GA pool) calling :func:`get_compile_cache` see the
#: whole old or whole new dict. Discovery runs outside it: a plugin calling
#: :func:`available_cache_backends` on import would deadlock this
#: non-reentrant lock.
_CACHE_BACKENDS_LOCK = threading.Lock()


def refresh_cache_backends() -> dict[str, Callable[[Path, int], CacheBackend]]:
    """Re-run discovery and refresh the :data:`_CACHE_BACKENDS` snapshot.

    Long-lived processes can pick up cache-backend plugins installed after
    startup without a restart."""
    global _CACHE_BACKENDS

    discovered = _discover_cache_backends()
    with _CACHE_BACKENDS_LOCK:
        _CACHE_BACKENDS = discovered
    return dict(discovered)


def available_cache_backends() -> list[str]:
    """Names of every registered cache backend (packaged + plugin)."""
    with _CACHE_BACKENDS_LOCK:
        return sorted(_CACHE_BACKENDS)


# ---------------------------------------------------------------------------
# Cache key computation
# ---------------------------------------------------------------------------


# Path-list memo for :func:`include_fingerprint`:
# ``dir → (((subdir, mtime_ns, ctime_ns, ino), ...),
#          ((relative_path, mtime_ns, size, ino, ctime_ns, digest), ...))``.
# Reused only while the root and every subdirectory keep their identity:
# create/delete/rename bumps only the immediate parent's mtime (a header
# added under ``sys/``), and ctime/inode catch a rename-over restoring the
# old mtime (``cp -a``). A header whose stat is unchanged and not racily
# fresh reuses its content digest (the :func:`_header_stats` rule), so a
# fallback key costs stats, not a full re-hash of every header per
# compile-cache key. Bounded + locked: verify -j N and GA workers share it.
_INCLUDE_FP_PATHS: dict[
    str,
    tuple[
        tuple[tuple[str, int, int, int], ...],
        tuple[tuple[str, int, int, int, int, bytes], ...],
    ],
] = {}
_INCLUDE_FP_PATHS_MAX = 64
_INCLUDE_FP_LOCK = threading.Lock()


def _dir_mtimes_match(dir_ids: tuple[tuple[str, int, int, int], ...]) -> bool:
    """True when every recorded directory still has the same identity.

    A directory whose recorded mtime is fresh does not match even when the
    stat is identical: a header created in the same coarse tick leaves
    ``(mtime, ctime, ino)`` unchanged, so the memoized list may already be
    missing it.  Forcing a re-walk (the racily-clean rule) lets the create
    surface on the next call.
    """
    try:
        # os.stat: same hot-path convention as the include walk; Path.stat
        # allocated a Path per directory on every include_fingerprint reuse check.
        for path, mtime_ns, ctime_ns, ino in dir_ids:
            st = os.stat(path)  # ruff: ignore[os-stat] -- include-fp hot path
            if (st.st_mtime_ns, st.st_ctime_ns, st.st_ino) != (mtime_ns, ctime_ns, ino):
                return False
            if is_racy_stat(mtime_ns):
                return False
        return True
    except OSError:
        return False


def _clear_include_fingerprint_cache() -> None:
    """Drop the include-fingerprint path memo (tests / forced refresh)."""
    with _INCLUDE_FP_LOCK:
        _INCLUDE_FP_PATHS.clear()


def include_fingerprint(include_dir: str) -> str:
    """Return a digest of the headers reachable from *include_dir*.

    Hashes each relative path and header content under the directory.

    The header *path list* is memoized per directory while the identity of the
    directory and all its subdirectories is stable (membership changes at any
    depth invalidate, and change time/inode catch a same-mtime replacement).
    Each call re-stats those paths: a header whose ``(mtime_ns, size, ino,
    ctime_ns)`` still matches its memoized digest reuses it (the
    :func:`_header_stats` rule), so a warm fallback key costs stats, not a
    re-read of every header per ``compile_cache_key``. Racily-fresh stamps
    always re-read: a same-size rewrite inside one coarse tick shares the
    stat but not the bytes. A walk whose directory identity changes before
    it is published is not memoized, and a publish never replaces a
    still-valid peer entry that already lists at least as many headers:
    verify ``-j N`` and GA workers share this map, and a slow walk that
    missed a header created mid-scan must not clobber the snapshot that saw
    it.  Returns ``""`` for a path that is not an existing directory.  An
    ``OSError`` while walking an existing directory returns a distinct
    unreadable sentinel (never ``""``) so header deps are not silently
    dropped from the compile-cache key.  A listed header that cannot be
    stat'd is mixed in as its own unreadable marker for the same reason:
    omitting it collides with a tree that does not contain the header.
    """
    root = Path(include_dir)
    if not root.is_dir():
        return ""
    root_text = str(root)
    prefix = root_text if root_text.endswith(os.sep) else root_text + os.sep
    with _INCLUDE_FP_LOCK:
        cached = _INCLUDE_FP_PATHS.get(include_dir)
    # ``(dir_ids, entries)`` where each entry is
    # ``(path, mtime_ns, size, ino, ctime_ns, digest)``; an unreadable or
    # never-validated entry carries ``mtime_ns < 0`` and empty digest.
    entries: tuple[tuple[str, int, int, int, int, bytes], ...] | None = None
    recorded: tuple[tuple[str, int, int, int], ...] | None = None
    adopted: (
        tuple[
            tuple[tuple[str, int, int, int], ...],
            tuple[tuple[str, int, int, int, int, bytes], ...],
        ]
        | None
    ) = None
    if cached is not None and _dir_mtimes_match(cached[0]):
        entries = cached[1]
        adopted = cached

    if entries is None:
        try:
            root_st = root.stat()
            dir_ids = [(str(root), root_st.st_mtime_ns, root_st.st_ctime_ns, root_st.st_ino)]
            path_list: list[str] = []
            stack = [str(root)]
            while stack:
                current = stack.pop()
                with os.scandir(current) as it:
                    for entry in it:
                        if entry.is_dir(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            dir_ids.append((entry.path, st.st_mtime_ns, st.st_ctime_ns, st.st_ino))
                            stack.append(entry.path)
                        else:
                            name = entry.name
                            dot = name.rfind(".")
                            if (
                                dot > 0
                                and fold_ident(name[dot:]) in _HEADER_SUFFIXES
                                and entry.is_file()
                            ):
                                path_list.append(entry.path)
            path_list.sort()
        except OSError as exc:
            # "" is reserved for a missing dir.  Returning it here drops header
            # deps from the cache key and can serve a stale .obj after edits.
            logging.getLogger(__name__).warning(
                "include fingerprint failed for %s: %s, treating as unreadable",
                include_dir,
                exc,
            )
            return hashlib.sha256(
                f"\0unreadable\0{include_dir}\0".encode("utf-8", errors="surrogateescape")
            ).hexdigest()
        paths = tuple(path_list)
        entries = tuple((p, -1, -1, -1, -1, b"") for p in paths)
        recorded = tuple(dir_ids)
        # Snapshot under the lock; validate directory identities *outside*
        # it. ``_dir_mtimes_match`` stats every walked directory, and holding
        # ``_INCLUDE_FP_LOCK`` across that I/O starved every other
        # ``verify -j`` / GA worker on the shared path memo (same shape as
        # the include-closure publish path).
        with _INCLUDE_FP_LOCK:
            existing = _INCLUDE_FP_PATHS.get(include_dir)
        if (
            existing is not None
            and _dir_mtimes_match(existing[0])
            and len(existing[1]) >= len(paths)
        ):
            # A peer already published a snapshot that is still current
            # and at least as complete.  Keep it: our walk may have
            # started earlier and missed a header the peer saw.
            entries = existing[1]
            adopted = existing
        elif _dir_mtimes_match(recorded):
            with _INCLUDE_FP_LOCK:
                peer = _INCLUDE_FP_PATHS.get(include_dir)
            if (
                peer is not None
                and peer is not existing
                and _dir_mtimes_match(peer[0])
                and len(peer[1]) >= len(paths)
            ):
                # A different peer published a still-valid, more complete
                # snapshot while we walked; prefer it without clobbering.
                entries = peer[1]
                adopted = peer
        # else: a create/delete landed during the walk.  Hash this
        # snapshot for the caller, but do not pin it — the recorded
        # identities would no longer describe the path list.

    assert entries is not None
    h = hashlib.sha256()
    validated: list[tuple[str, int, int, int, int, bytes]] = []
    for p_str, prev_mtime_ns, prev_size, prev_ino, prev_ctime_ns, prev_digest in entries:
        try:
            st = os.stat(p_str)  # ruff: ignore[os-stat] -- hot path, avoids Path per stat
        except OSError:
            # Dropping the header makes this digest identical to a tree that
            # never contained it, so a compile from before it existed is a
            # hit.  An unreadable marker keeps the key distinct.
            if p_str.startswith(prefix):
                rel = p_str[len(prefix) :].replace(os.sep, "/")
                ident = rel
            else:
                try:
                    ident = Path(p_str).relative_to(root).as_posix()
                except ValueError:
                    ident = p_str
            h.update(f"\0unreadable\0{ident}\0".encode("utf-8", errors="surrogateescape"))
            validated.append((p_str, -1, -1, -1, -1, b""))
            continue
        if p_str.startswith(prefix):
            rel = p_str[len(prefix) :].replace(os.sep, "/")
        else:
            # A real include that resolved outside the project root (a
            # system or toolchain header).  Dropping it would alias this
            # closure onto a smaller one, so it gets the same identity
            # treatment as the unreadable branch above.
            try:
                rel = Path(p_str).relative_to(root).as_posix()
            except ValueError:
                h.update(f"\0outside-root\0{p_str}\0".encode("utf-8", errors="surrogateescape"))
                validated.append((p_str, -1, -1, -1, -1, b""))
                continue
        if (
            prev_digest
            and (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
            == (prev_mtime_ns, prev_size, prev_ino, prev_ctime_ns)
            and not is_racy_stat(st.st_mtime_ns)
            and not is_racy_stat(st.st_ctime_ns)
        ):
            content_digest = prev_digest
            h.update(f"{rel}\0{st.st_size}\0".encode("utf-8", errors="surrogateescape"))
            h.update(content_digest)
            validated.append(
                (p_str, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, content_digest)
            )
            continue
        try:
            # Streamed digest: read_bytes() pinned each header whole only to hash it.
            with open(p_str, "rb") as stream:  # ruff: ignore[builtin-open] -- avoids Path per header
                content_digest = hashlib.file_digest(stream, "sha256").digest()
            after = os.stat(p_str)  # ruff: ignore[os-stat] -- hot path, avoids Path per stat
        except OSError:
            h.update(f"\0unreadable\0{rel}\0".encode("utf-8", errors="surrogateescape"))
            validated.append((p_str, -1, -1, -1, -1, b""))
            continue
        if (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
            after.st_ino,
        ):
            h.update(os.urandom(16))
            validated.append(
                (
                    p_str,
                    after.st_mtime_ns,
                    after.st_size,
                    after.st_ino,
                    after.st_ctime_ns,
                    b"",
                )
            )
            continue
        validated.append(
            (p_str, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, content_digest)
        )
        h.update(f"{rel}\0{st.st_size}\0".encode("utf-8", errors="surrogateescape"))
        h.update(content_digest)
    # Publish the digest-carrying snapshot: our own validated walk, or a
    # refresh of the adopted peer's entries (same paths, fresher stamps).
    # A peer that published a longer still-valid snapshot while we hashed
    # keeps its entry; ours is at least as complete only in length. The
    # adopted refresh validates directory identity outside the lock like
    # the walk publish: holding it across that stat I/O starved peers.
    validated_t = tuple(validated)
    if adopted is None and recorded is not None and _dir_mtimes_match(recorded):
        with _INCLUDE_FP_LOCK:
            current = _INCLUDE_FP_PATHS.get(include_dir)
            if current is None or len(validated_t) >= len(current[1]):
                if (
                    len(_INCLUDE_FP_PATHS) >= _INCLUDE_FP_PATHS_MAX
                    and include_dir not in _INCLUDE_FP_PATHS
                ):
                    oldest = next(iter(_INCLUDE_FP_PATHS))
                    _INCLUDE_FP_PATHS.pop(oldest, None)
                _INCLUDE_FP_PATHS[include_dir] = (recorded, validated_t)
    elif adopted is not None and _dir_mtimes_match(adopted[0]):
        with _INCLUDE_FP_LOCK:
            current = _INCLUDE_FP_PATHS.get(include_dir)
            if current is adopted:
                _INCLUDE_FP_PATHS[include_dir] = (adopted[0], validated_t)
    return h.hexdigest()


# Test / forced-refresh hook — same attribute name as the former ``lru_cache``.
include_fingerprint.__dict__["cache_clear"] = _clear_include_fingerprint_cache


#: Retained source text for :func:`source_digest`, bounded by BYTES, not
#: entries (1024 multi-hundred-KB sources stayed resident through a full-tree
#: verify). Same as ``rebrew.verify.hash._SOURCE_MEMO``. Values carry their
#: byte cost so eviction never re-encodes the key.
_SOURCE_DIGEST_MAX_BYTES = 64 * BYTES_PER_MIB
_SOURCE_DIGEST_LOCK = threading.Lock()
_source_digest_memo: OrderedDict[str, tuple[int, str]] = OrderedDict()
_SOURCE_DIGEST_BYTES = 0


def clear_source_digest_memo() -> None:
    """Drop every memoized source digest and its retained-byte total."""
    global _SOURCE_DIGEST_BYTES
    with _SOURCE_DIGEST_LOCK:
        _source_digest_memo.clear()
        _SOURCE_DIGEST_BYTES = 0


def source_digest(source_content: str) -> str:
    """SHA-256 hex of C source text, memoized per unique string.

    Flag sweeps / GA runs call :func:`compile_cache_key` once per combo with
    the *same* source text; re-hashing the full source each time was pure CPU
    on a warm cache (1-8s per 258k-combo sweep).  Python strings cache their
    own ``hash()`` after the first call, so the memo lookup is cheap once a
    source string has been seen.

    Encodes with ``errors="surrogateescape"``: compile/GA paths read sources
    via ``decode("utf-8", errors="surrogateescape")`` /
    :func:`rebrew.utils.read_compile_source` (lossless for legacy
    cp1252/shift_jis bytes), so the strict ``encode("utf-8")`` round-trip
    raised ``UnicodeEncodeError`` for any non-UTF-8 source — which
    ``compile_and_compare`` then mislabeled as a COMPILE_ERROR, making
    legacy-encoded files permanently untestable.
    """
    with _SOURCE_DIGEST_LOCK:
        hit = _source_digest_memo.get(source_content)
        if hit is not None:
            _source_digest_memo.move_to_end(source_content)
            return hit[1]
    raw = source_content.encode("utf-8", errors="surrogateescape")
    digest = hashlib.sha256(raw).hexdigest()
    global _SOURCE_DIGEST_BYTES
    with _SOURCE_DIGEST_LOCK:
        raced = _source_digest_memo.get(source_content)
        if raced is not None:  # another thread hashed the same source
            _source_digest_memo.move_to_end(source_content)
            return raced[1]
        _source_digest_memo[source_content] = (len(raw), digest)
        _SOURCE_DIGEST_BYTES += len(raw)
        # Keep the newest entry even if its source alone exceeds the budget.
        while _SOURCE_DIGEST_BYTES > _SOURCE_DIGEST_MAX_BYTES and len(_source_digest_memo) > 1:
            _SOURCE_DIGEST_BYTES -= _source_digest_memo.popitem(last=False)[1][0]
    return digest


# ---------------------------------------------------------------------------
# Header dependency resolution (per-source #include closure)
# ---------------------------------------------------------------------------

_INCLUDE_RE = re.compile(r"include(?:_next)?\b")
_TRIGRAPH_RE_CACHE = re.compile(r"\?\?([=/'()!<>-])")
_TRIGRAPHS = {
    "=": "#",
    "/": "\\",
    "'": "^",
    "(": "[",
    ")": "]",
    "!": "|",
    "<": "{",
    ">": "}",
    "-": "~",
}


#: Characters that can change the masking state outside comments and literals.
#: emit() already tracks the last newline in a run of ordinary text.
_MASK_SIGNIFICANT_RE = re.compile(r"//|/\*|[\"'<]")
_MASK_QUOTE_END_RE = {'"': re.compile(r'[\\"]'), "'": re.compile(r"[\\']")}
_MASK_COMMENT_CHAR_RE = re.compile(r"[^\r\n]")
_INCLUDE_ANGLE_PREFIX_RE = re.compile(r"\s*+#\s*+include(?:_next)?\s*+")
_INCLUDE_LINE_RE = re.compile(
    r"^[ \t]*(?:#|%:)[\t ]*include(_next)?\b([^\n]*)",
    re.MULTILINE,
)


def _mask_block_comment(comment: str) -> str:
    """Replace non-newline characters in a block comment body with spaces."""
    if "\n" not in comment and "\r" not in comment:
        return " " * len(comment)
    if "\r" not in comment:
        return "\n".join(" " * len(part) for part in comment.split("\n"))
    return _MASK_COMMENT_CHAR_RE.sub(" ", comment)


def _current_line_prefix(out: list[str]) -> str:
    """Reconstruct the current line accumulated in *out* since the last newline."""
    parts: list[str] = []
    for chunk in reversed(out):
        nl = chunk.rfind("\n")
        if nl >= 0:
            parts.append(chunk[nl + 1 :])
            break
        parts.append(chunk)
    parts.reverse()
    return "".join(parts)


def mask_preprocessor_comments(text: str) -> str:
    """Apply trigraphs and line splicing, then mask comments while retaining literals.

    Comment characters become spaces except line breaks; string, character and
    ``#include <...>`` literals are kept verbatim, including comment markers
    inside them. The text is copied in runs between significant characters.
    """
    if "??" in text:
        text = _TRIGRAPH_RE_CACHE.sub(lambda m: _TRIGRAPHS[m.group(1)], text)
    if "\\" in text:
        text = text.replace("\\\r\n", "").replace("\\\n", "")
    if "/*" not in text and "//" not in text:
        return text
    out: list[str] = []
    out_append = out.append
    sig_search = _MASK_SIGNIFICANT_RE.search
    angle_match = _INCLUDE_ANGLE_PREFIX_RE.fullmatch

    size = len(text)
    block = False
    quote = ""
    i = 0
    while i < size:
        if block:
            close = text.find("*/", i)
            if close < 0:
                out_append(_mask_block_comment(text[i:]))
                break
            out_append(_mask_block_comment(text[i:close]) + "  ")
            block = False
            i = close + 2
        elif quote == ">":
            close = text.find(">", i)
            if close < 0:
                out_append(text[i:])
                break
            out_append(text[i : close + 1])
            quote = ""
            i = close + 1
        elif quote:
            match = _MASK_QUOTE_END_RE[quote].search(text, i)
            if match is None:
                out_append(text[i:])
                break
            at = match.start()
            if text[at] == "\\":
                out_append(text[i : at + 2])
                i = at + 2
            else:
                out_append(text[i : at + 1])
                quote = ""
                i = at + 1
        else:
            match = sig_search(text, i)
            if match is None:
                out_append(text[i:])
                break
            at = match.start()
            if at > i:
                out_append(text[i:at])
            char = text[at]
            if char == "/":
                if text[at + 1] == "*":
                    out_append("  ")
                    block = True
                    i = at + 2
                else:
                    end = text.find("\n", at)
                    if end < 0:
                        end = size
                    out_append(" " * (end - at))
                    i = end
            else:
                if char in "\"'":
                    quote = char
                elif char == "<" and angle_match(_current_line_prefix(out)):
                    quote = ">"
                out_append(char)
                i = at + 1
    return "".join(out)


#: Include-spec memo bounded by character count (an entry cap of 128 with
#: 256 Ki-char texts pinned ~32 Mi chars). 8 Mi chars holds the hot set of
#: repeated GA/verify texts.
_INCLUDE_SPECS_MAX_CHARS = 8 * BYTES_PER_MIB
_INCLUDE_SPECS_MAX_TEXT = 256 * 1024
_include_specs_memo: OrderedDict[str, tuple[tuple[str, str], ...]] = OrderedDict()
_include_specs_chars = 0
#: Scans this process ran before it consults the stored facts: a compile reads
#: a few files, and opening the facts costs more than scanning those.
_INCLUDE_FACTS_MIN_SCANS = 40
_include_specs_scans = 0
_include_specs_lock = threading.Lock()


def _cached_include_specs(text: str) -> tuple[tuple[str, str], ...]:
    """Reuse lexical results only; resolution and file/race checks stay fresh."""
    with _include_specs_lock:
        hit = _include_specs_memo.get(text)
        if hit is not None:
            _include_specs_memo.move_to_end(text)
            return hit
    result = _stored_include_specs(text)
    global _include_specs_chars
    with _include_specs_lock:
        raced = _include_specs_memo.get(text)
        if raced is not None:
            _include_specs_memo.move_to_end(text)
            return raced
        _include_specs_memo[text] = result
        _include_specs_chars += len(text)
        while _include_specs_chars > _INCLUDE_SPECS_MAX_CHARS and len(_include_specs_memo) > 1:
            oldest, _ = _include_specs_memo.popitem(last=False)
            _include_specs_chars -= len(oldest)
    return result


def _stored_include_specs(text: str) -> tuple[tuple[str, str], ...]:
    """:func:`_scan_include_specs` through the command's stored facts."""
    global _include_specs_scans
    if _include_specs_scans < _INCLUDE_FACTS_MIN_SCANS or not PERSISTENT_CACHES.get():
        _include_specs_scans += 1
        return tuple(_scan_include_specs(text))
    rows = command_facts("include-specs", __file__).get(
        text.encode("utf-8", errors="surrogateescape"), lambda: list(_scan_include_specs(text))
    )
    return tuple((kind, name) for kind, name in rows)


def _iter_include_specs(text: str) -> Iterator[tuple[str, str]]:
    if "#" not in text and "??=" not in text and "%:" not in text:
        return
    if "include" not in text and "??" not in text and "\\" not in text:
        return
    if len(text) <= _INCLUDE_SPECS_MAX_TEXT:
        yield from _cached_include_specs(text)
    else:
        yield from _scan_include_specs(text)


def _include_spec_from_tail(is_next: bool, tail: str) -> tuple[str, str]:
    """Classify one ``#include`` operand into ``(kind, name)``."""
    if tail.startswith('"'):
        end = tail.find('"', 1)
        return (("next" if is_next else "quote"), tail[1:end]) if end != -1 else ("nonliteral", "")
    if tail.startswith("<"):
        end = tail.find(">")
        return (("next" if is_next else "angle"), tail[1:end]) if end != -1 else ("nonliteral", "")
    return ("nonliteral", "")


def _scan_include_specs(text: str) -> Iterator[tuple[str, str]]:
    """Yield ``(kind, name)`` for every ``#include`` directive in *text*.

    *kind* is ``"quote"`` (``#include "x.h"``), ``"angle"`` (``#include
    <x.h>``), ``"next"`` for ``#include_next``, or ``"nonliteral"`` for a macro-expanded
    include (``#include LIB_H``) that cannot be resolved statically.
    Malformed directives yield ``("nonliteral", "")``.  Includes inside
    comments and ``#include``-shaped text outside directives are not matched
    (lines are scanned only at directive position).
    """
    # A leading BOM is framing (``read_source_text``/``detect_source_encoding``
    # strip it); compile paths that decode with surrogateescape keep it as
    # U+FEFF, which ``lstrip()`` does not remove, so a first-line ``#include``
    # after a BOM would be missed.  Only the first line can carry one.
    text = text.removeprefix("\ufeff")
    # Comments only change later text, so without splices or trigraphs nothing
    # after the line holding the last ``include`` can make an earlier line a
    # directive. Bodies follow the includes, so this skips masking most of a
    # source (84% of guild-rebrew's bytes). A splice can spell ``include``
    # across lines and a trigraph can splice; such texts are scanned whole.
    if "??" not in text and "\\\n" not in text and "\\\r\n" not in text:
        last = text.rfind("include")
        if last < 0:
            return
        cut = text.find("\n", last)
        if cut >= 0:
            text = text[: cut + 1]
    masked = mask_preprocessor_comments(text)
    if "include" not in masked:
        return
    if (
        "\r" not in masked
        and "\x0b" not in masked
        and "\x0c" not in masked
        and "\x1c" not in masked
        and "\x1d" not in masked
        and "\x1e" not in masked
        and masked.isascii()
    ):
        for m in _INCLUDE_LINE_RE.finditer(masked):
            yield _include_spec_from_tail(m.group(1) is not None, m.group(2).lstrip())
        return
    for raw in split_source_lines(masked):
        line = raw.lstrip()
        if line.startswith("%:"):
            line = "#" + line[2:]
        if not line.startswith("#"):
            continue
        rest = line[1:].lstrip()
        m = _INCLUDE_RE.match(rest)
        if not m:
            continue
        yield _include_spec_from_tail(m.group().endswith("_next"), rest[m.end() :].lstrip())


def include_specs(text: str) -> Iterator[tuple[str, str]]:
    """Include spellings and macro markers recognized by the shared resolver."""
    yield from _iter_include_specs(text)


_short_include_path = lru_cache(maxsize=512)(Path)


def _include_path(spelling: str) -> Path:
    return _short_include_path(spelling) if len(spelling) <= 1024 else Path(spelling)


def _find_in_dirs(
    name: Path,
    dirs: list[Path],
    *,
    lexical: list[tuple[str, str]] | None = None,
    earlier: list[Path] | None = None,
) -> Path | None:
    """Locate *name* in the first of *dirs* that contains it.

    Case-insensitive matches must be unique at every path component.
    Rejects path-traversal components (``..`` / absolute paths).
    """
    # Reject traversal — otherwise ``#include "../../etc/passwd"`` would escape.
    parts = name.parts
    if name.is_absolute() or ".." in parts:
        return None
    for directory in dirs:
        found = _walk_include_path(directory, parts, lexical=lexical)
        if found is not None:
            return found
        if earlier is not None:
            earlier.append(directory)
    return None


_REAL_FIND_IN_DIRS = _find_in_dirs
_REAL_PATH_READ_BYTES = Path.read_bytes


def _walk_include_path(
    directory: Path, parts: Sequence[str], *, lexical: list[tuple[str, str]] | None
) -> Path | None:
    try:
        return _walk_include_path_checked(directory, parts, lexical=lexical)
    except OSError as exc:
        raise ValueError("cannot inspect an include search path") from exc


#: Folded child names per include directory: ``path -> (identity, folded -> paths)``.
#: Index folded names once per directory revision. Change time invalidates
#: the index even when a membership change preserves mtime. Verify workers
#: share this cache, bounded by the number of retained child names.
_CHILD_FILE = 0
_CHILD_DIR = 1
_CHILD_OTHER = 2

_DIR_INDEX: dict[
    str,
    tuple[tuple[int, int, int, int, int], dict[str, tuple[tuple[str, int], ...]], int],
] = {}
_DIR_INDEX_MAX_NAMES = 1_000_000
_dir_index_names = 0
_DIR_INDEX_LOCK = threading.Lock()
#: A listing taken while the directory's mtime or ctime is racily recent is not
#: kept (see ``utils.is_racy_stat``): a child created in the same tick
#: would not change the identity.  On POSIX, ``st_ctime_ns`` cannot be restored
#: by ``utime``, so ``(dev, ino, mtime_ns, ctime_ns, size)`` with racy guards
#: stays fresh across calls; on non-POSIX ``shadow_unchanged`` re-lists fresh.


def fold_name(name: str) -> str:
    """Include-component comparison key: NFC-normalized, then case-folded.

    Delegates to :func:`rebrew.utils.fold_ident` so the two folds cannot
    drift (ASCII fast path included).
    """
    return fold_ident(name)


def _drop_dir_index(directory: str) -> None:
    """Forget the folded-children listing for *directory*.

    A walk that stats a listed child and finds it gone proves the listing
    stale (a rename inside one coarse tick), so the next walk re-lists.
    """
    global _dir_index_names
    call_cache = _CALL_DIR_CACHE.get()
    walk_cache = _CALL_WALK_RESULT_CACHE.get()
    if call_cache is not None or walk_cache is not None:
        with _CALL_WALK_CACHE_LOCK:
            if call_cache is not None:
                call_cache.pop(directory, None)
            if walk_cache is not None:
                for wk in [k for k in walk_cache if k[0] == directory]:
                    walk_cache.pop(wk, None)
    with _DIR_INDEX_LOCK:
        stale = _DIR_INDEX.pop(directory, None)
        if stale is not None:
            _dir_index_names -= stale[2]


#: Per-call directory listing cache scoped to a single closure validation or
#: include walk. Avoids repeating ``os.scandir`` + ``fold_name`` hundreds of
#: times on the same directory inside one call (even when its mtime is racy)
#: while preserving full cross-call freshness.
_CALL_DIR_CACHE: ContextVar[dict[str, dict[str, tuple[tuple[str, int], ...]]] | None] = ContextVar(
    "_CALL_DIR_CACHE", default=None
)
_CALL_REALPATH_CACHE: ContextVar[dict[str, str] | None] = ContextVar(
    "_CALL_REALPATH_CACHE", default=None
)
_CALL_HEADER_STATS_CACHE: ContextVar[dict[str, tuple[int, int, int, int, str]] | None] = ContextVar(
    "_CALL_HEADER_STATS_CACHE", default=None
)
_CALL_DEP_HASH_CACHE: ContextVar[
    dict[
        tuple[tuple[tuple[str, str], ...], str | None, tuple[str, ...], str | None],
        tuple[str, tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None]],
    ]
    | None
] = ContextVar("_CALL_DEP_HASH_CACHE", default=None)
_CALL_FORCED_FP_CACHE: ContextVar[
    dict[
        tuple[tuple[str, ...], str | None, tuple[str, ...]],
        tuple[str, tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None]],
    ]
    | None
] = ContextVar("_CALL_FORCED_FP_CACHE", default=None)
_CALL_FORCED_TIME_MACRO_CACHE: ContextVar[
    dict[tuple[tuple[str, ...], str | None, tuple[str, ...], bool], bool] | None
] = ContextVar("_CALL_FORCED_TIME_MACRO_CACHE", default=None)
_CALL_WALK_RESULT_CACHE: ContextVar[
    dict[tuple[str, tuple[str, ...]], tuple[str, str] | None] | None
] = ContextVar("_CALL_WALK_RESULT_CACHE", default=None)
_CALL_DIR_MTIME_CACHE: ContextVar[dict[str, int] | None] = ContextVar(
    "_CALL_DIR_MTIME_CACHE", default=None
)
_CALL_CLOSURE_SPECS_CACHE: ContextVar[
    dict[
        tuple[tuple[tuple[str, str], ...], str | None, tuple[str, ...], bool],
        tuple[tuple[str, ...], bool, tuple[tuple[int, int, int, int, str], ...] | None],
    ]
    | None
] = ContextVar("_CALL_CLOSURE_SPECS_CACHE", default=None)
_IN_INCLUDE_CACHE_SCOPE: ContextVar[bool] = ContextVar("_IN_INCLUDE_CACHE_SCOPE", default=False)
#: Set only by :func:`shadow_unchanged` probes: bypass the listing caches so a
#: create+``utime``-restore (same directory identity, new children) is seen.
#: A ContextVar, not a parameter, so the walk signature stays stable for
#: callers that wrap ``_walk_include_path_checked``.
_CALL_FRESH_LISTING: ContextVar[bool] = ContextVar("_CALL_FRESH_LISTING", default=False)
#: Guards the in-scope maps :data:`_CALL_DIR_CACHE` / :data:`_CALL_REALPATH_CACHE`
#: hold. ``contextvars.copy_context().run`` (and any worker that inherits the
#: binding) shares the same dict objects; concurrent include walks
#: check-then-store into them, so without this lock free-threaded builds race
#: those dicts the same way :data:`_INCLUDE_CLOSURE_DISK` needed
#: :data:`_INCLUDE_CLOSURE_DISK_LOCK`. Never hold this across
#: :data:`_DIR_INDEX_LOCK` (or the reverse): :func:`_drop_dir_index` takes
#: walk-cache then dir-index.
_CALL_WALK_CACHE_LOCK = threading.Lock()
#: Directory identities observed by ``_folded_children`` during one
#: ``_resolve_include_paths_with_stats`` scan, for its closing bracket:
#: ``directory -> identity`` at first list in the scan. A membership change
#: in any listed dir invalidates publishing the fresh closure, replacing
#: the removed full re-probe.
_CALL_DIR_WATCH: ContextVar[dict[str, tuple[int, int, int, int, int]] | None] = ContextVar(
    "_CALL_DIR_WATCH", default=None
)
_CALL_DIR_LSTATS: ContextVar[dict[str, tuple[os.stat_result, bool]] | None] = ContextVar(
    "_CALL_DIR_LSTATS", default=None
)


@contextlib.contextmanager
def include_cache_scope() -> Generator[None]:
    """Share directory listings, realpaths, and non-racy header stats across a batch.

    Eliminates repeated ``os.stat``/``os.lstat``/``realpath``/``scandir``
    overhead when hundreds of TUs in one ``verify``, ``precompile_batch``,
    GA, or flag-sweep pass probe the same include directories and headers.
    Nested scopes reuse the outer dicts. Racy-window headers and directories
    are not cached across calls in the batch dicts so mid-batch edits within
    the racy window remain visible.
    """
    dir_token = _CALL_DIR_CACHE.set({}) if _CALL_DIR_CACHE.get() is None else None
    rp_token = _CALL_REALPATH_CACHE.set({}) if _CALL_REALPATH_CACHE.get() is None else None
    stats_token = (
        _CALL_HEADER_STATS_CACHE.set({}) if _CALL_HEADER_STATS_CACHE.get() is None else None
    )
    dep_token = _CALL_DEP_HASH_CACHE.set({}) if _CALL_DEP_HASH_CACHE.get() is None else None
    forced_token = _CALL_FORCED_FP_CACHE.set({}) if _CALL_FORCED_FP_CACHE.get() is None else None
    forced_tm_token = (
        _CALL_FORCED_TIME_MACRO_CACHE.set({})
        if _CALL_FORCED_TIME_MACRO_CACHE.get() is None
        else None
    )
    walk_token = _CALL_WALK_RESULT_CACHE.set({}) if _CALL_WALK_RESULT_CACHE.get() is None else None
    dir_mtime_token = _CALL_DIR_MTIME_CACHE.set({}) if _CALL_DIR_MTIME_CACHE.get() is None else None
    closure_specs_token = (
        _CALL_CLOSURE_SPECS_CACHE.set({}) if _CALL_CLOSURE_SPECS_CACHE.get() is None else None
    )
    scope_token = _IN_INCLUDE_CACHE_SCOPE.set(True) if not _IN_INCLUDE_CACHE_SCOPE.get() else None
    try:
        yield
    finally:
        if scope_token is not None:
            _IN_INCLUDE_CACHE_SCOPE.reset(scope_token)
        if closure_specs_token is not None:
            _CALL_CLOSURE_SPECS_CACHE.reset(closure_specs_token)
        if dir_mtime_token is not None:
            _CALL_DIR_MTIME_CACHE.reset(dir_mtime_token)
        if walk_token is not None:
            _CALL_WALK_RESULT_CACHE.reset(walk_token)
        if forced_tm_token is not None:
            _CALL_FORCED_TIME_MACRO_CACHE.reset(forced_tm_token)
        if forced_token is not None:
            _CALL_FORCED_FP_CACHE.reset(forced_token)
        if dep_token is not None:
            _CALL_DEP_HASH_CACHE.reset(dep_token)
        if stats_token is not None:
            _CALL_HEADER_STATS_CACHE.reset(stats_token)
        if rp_token is not None:
            _CALL_REALPATH_CACHE.reset(rp_token)
        if dir_token is not None:
            _CALL_DIR_CACHE.reset(dir_token)


@contextlib.contextmanager
def fresh_include_scope() -> Generator[None]:
    """Read headers and directories from disk inside an :func:`include_cache_scope`.

    For the check after a compile that its inputs did not change: the batch
    memos hold what the check before the compile saw.
    """
    memos: Any = (
        _CALL_DIR_CACHE,
        _CALL_REALPATH_CACHE,
        _CALL_HEADER_STATS_CACHE,
        _CALL_DEP_HASH_CACHE,
        _CALL_FORCED_FP_CACHE,
        _CALL_FORCED_TIME_MACRO_CACHE,
        _CALL_WALK_RESULT_CACHE,
        _CALL_DIR_MTIME_CACHE,
        _CALL_CLOSURE_SPECS_CACHE,
        _CALL_DIR_LSTATS,
    )
    tokens = [(memo, memo.set(None)) for memo in memos]
    in_scope = _IN_INCLUDE_CACHE_SCOPE.set(False)
    try:
        yield
    finally:
        _IN_INCLUDE_CACHE_SCOPE.reset(in_scope)
        for memo, token in tokens:
            memo.reset(token)


def _dir_watch_changed(watch: dict[str, tuple[int, int, int, int, int]], *, length: bool) -> bool:
    """True if any watched directory changed membership since it was listed.

    Stat identity always; child-count length only when *length* (the
    two-scan merge window, where a create invisible to both scans'
    merged observations must still unpublish) AND the directory is still
    inside the racily-clean window: on aged-out directories any membership
    change moves ``mtime``/``ctime`` and fails the stat-identity check
    above without scanning thousands of files.
    """
    for directory, identity in watch.items():
        try:
            st = os.stat(directory)  # ruff: ignore[os-stat] -- include-walk hot path, no Path per stat
        except OSError:
            return True
        if (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns) != identity[:4]:
            return True
        if length and is_racy_stat(max(st.st_mtime_ns, st.st_ctime_ns)):
            try:
                with os.scandir(directory) as children:
                    if sum(1 for _ in children) != identity[4]:
                        return True
            except OSError:
                return True
    return False


def _folded_children(
    directory: str,
    st: os.stat_result | None = None,
    *,
    _skip_call_cache: bool = False,
    _racy: bool | None = None,
) -> dict[str, tuple[tuple[str, int], ...]]:
    """Child ``(path, kind)`` pairs of *directory*, grouped by :func:`fold_name` of their names.

    *st* is the caller's ``os.stat(directory)`` when it already took one.
    Under :data:`_CALL_FRESH_LISTING` the cross-call :data:`_DIR_INDEX` is
    bypassed (republishing under the usual racy gate) while the caller's fresh
    per-call :data:`_CALL_DIR_CACHE` still deduplicates repeated probes of the
    same directory within that single validation call.
    """
    global _dir_index_names
    fresh = _CALL_FRESH_LISTING.get()
    call_cache = _CALL_DIR_CACHE.get()
    if not _skip_call_cache and call_cache is not None:
        with _CALL_WALK_CACHE_LOCK:
            hit = call_cache.get(directory)
        if hit is not None:
            return hit
    if st is None:
        st = os.stat(directory)  # ruff: ignore[os-stat] -- include-walk hot path, no Path per stat
    identity = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    watch = _CALL_DIR_WATCH.get()
    watch_pending = watch is not None and directory not in watch
    key = directory
    # Read under the lock: writers pop/insert/evict under it, and an
    # unlocked ``get`` races that mutation on a free-threaded interpreter
    # (dict read concurrent with resize).  The tuple itself is immutable,
    # so the critical section is just the lookup.
    with _DIR_INDEX_LOCK:
        cached = _DIR_INDEX.get(key)
    # An entry is trusted only while the directory's mtime has aged out: inside
    # the window a child created in the same tick leaves the identity unchanged.
    # ``st_ctime_ns`` is part of *identity*, so a utime-restore misses on
    # identity mismatch even when mtime is backdated.
    racy: bool | None = _racy
    if not fresh and cached is not None and cached[0] == identity:
        if racy is None:
            racy = is_racy_stat(st.st_mtime_ns)
        if not racy:
            if call_cache is not None or (watch_pending and watch is not None):
                with _CALL_WALK_CACHE_LOCK:
                    if call_cache is not None:
                        call_cache[directory] = cached[1]
                    if watch_pending and watch is not None:
                        # Count from the trusted index already in hand: O(1) from stored size.
                        watch.setdefault(directory, (*identity[:4], cached[2]))
            return cached[1]
    index: dict[str, tuple[tuple[str, int], ...]] = {}
    index_get = index.get
    isascii = str.isascii
    size = 0
    with os.scandir(directory) as children:
        for child in children:
            size += 1
            try:
                if child.is_symlink():
                    kind = _CHILD_OTHER
                elif child.is_file(follow_symlinks=False):
                    kind = _CHILD_FILE
                elif child.is_dir(follow_symlinks=False):
                    kind = _CHILD_DIR
                else:
                    kind = _CHILD_OTHER
            except OSError:
                kind = _CHILD_OTHER
            cname = child.name
            folded = cname.casefold() if isascii(cname) else fold_name(cname)
            item = (child.path, kind)
            prev = index_get(folded)
            if prev is None:
                index[folded] = (item,)
            else:
                index[folded] = (*prev, item)
    if racy is None:
        racy = is_racy_stat(st.st_mtime_ns)
    store_call = call_cache is not None and (not racy or not _IN_INCLUDE_CACHE_SCOPE.get())
    if (watch_pending and watch is not None) or store_call:
        with _CALL_WALK_CACHE_LOCK:
            if watch_pending and watch is not None:
                watch.setdefault(directory, (*identity[:4], size))
            if store_call and call_cache is not None:
                call_cache[directory] = index
    if not racy:
        with _DIR_INDEX_LOCK:
            stale = _DIR_INDEX.pop(key, None)
            if stale is not None:
                _dir_index_names -= stale[2]
            _DIR_INDEX[key] = (identity, index, size)
            _dir_index_names += size
            while _dir_index_names > _DIR_INDEX_MAX_NAMES and _DIR_INDEX:
                oldest = next(iter(_DIR_INDEX))
                _dir_index_names -= _DIR_INDEX.pop(oldest)[2]
    return index


def _walk_include_path_checked(
    directory: Path, parts: Sequence[str], *, lexical: list[tuple[str, str]] | None
) -> Path | None:
    if not parts or parts[-1] == "..":
        return None
    # Plain strings and os calls: the walk runs per include per search dir
    # (141,697 times in one `rebrew status` on guild-rebrew), and Path objects
    # for every step cost more than the stats. Path.resolve(strict=True) is
    # os.path.realpath(strict=True).
    base_candidate = os.fspath(directory)
    candidate = base_candidate
    call_cache = _CALL_DIR_CACHE.get()
    rp_cache = _CALL_REALPATH_CACHE.get()
    fresh = _CALL_FRESH_LISTING.get()
    walk_cache = _CALL_WALK_RESULT_CACHE.get() if not fresh else None
    in_scope: bool | None = None
    parts_key = parts if type(parts) is tuple else tuple(parts)
    walk_key = (base_candidate, parts_key)
    st: os.stat_result | None
    first_listing: dict[str, tuple[tuple[str, int], ...]] | None = None
    real_base: str | None = None
    if call_cache is not None or rp_cache is not None or walk_cache is not None:
        with _CALL_WALK_CACHE_LOCK:
            if walk_cache is not None and walk_key in walk_cache:
                cached_walk = walk_cache[walk_key]
                if cached_walk is None:
                    return None
                if lexical is not None:
                    lexical.append(cached_walk)
                return _include_path(cached_walk[1])
            if call_cache is not None:
                first_listing = call_cache.get(candidate)
            if rp_cache is not None:
                real_base = rp_cache.get(candidate)
    can_cache_walk = walk_cache is not None
    st_racy: bool | None = None
    if first_listing is not None:
        st = None
    else:
        dir_lstats = _CALL_DIR_LSTATS.get()
        lstat_hit: tuple[os.stat_result, bool] | None = None
        if dir_lstats is not None:
            with _CALL_WALK_CACHE_LOCK:
                lstat_hit = dir_lstats.get(candidate)
        if lstat_hit is not None:
            directory_st, st_racy = lstat_hit
            st = directory_st
            if can_cache_walk and st_racy:
                in_scope = _IN_INCLUDE_CACHE_SCOPE.get()
                if in_scope:
                    can_cache_walk = False
        else:
            try:
                directory_st = os.stat(candidate)  # ruff: ignore[os-stat] -- include-walk hot path
            except FileNotFoundError, NotADirectoryError:
                if can_cache_walk and walk_cache is not None:
                    in_scope = _IN_INCLUDE_CACHE_SCOPE.get()
                    if not in_scope:
                        with _CALL_WALK_CACHE_LOCK:
                            walk_cache[walk_key] = None
                return None
            if (directory_st.st_mode & 0o170000) != 0o040000:
                return None
            st = directory_st
            if can_cache_walk:
                in_scope = _IN_INCLUDE_CACHE_SCOPE.get()
                if in_scope:
                    st_racy = is_racy_stat(st.st_mtime_ns)
                    if st_racy:
                        can_cache_walk = False
    all_canonical = rp_cache is not None
    last = len(parts) - 1
    for index, part in enumerate(parts):
        if part == "..":
            candidate = os.path.join(candidate, part)  # ruff: ignore[os-path-join] -- include-walk hot path
            st = None
            st_racy = None
            all_canonical = False
            can_cache_walk = False
            continue
        folded = part.casefold() if part.isascii() else fold_name(part)
        if index == 0 and first_listing is not None:
            matches = first_listing.get(folded, ())
        elif call_cache is not None:
            with _CALL_WALK_CACHE_LOCK:
                sub_listing = call_cache.get(candidate)
            if sub_listing is not None:
                matches = sub_listing.get(folded, ())
            else:
                matches = _folded_children(candidate, st, _skip_call_cache=True, _racy=st_racy).get(
                    folded, ()
                )
        else:
            matches = _folded_children(candidate, st, _racy=st_racy).get(folded, ())
        if len(matches) > 1:
            raise ValueError("ambiguous case-insensitive include component")
        if not matches:
            if can_cache_walk and walk_cache is not None:
                with _CALL_WALK_CACHE_LOCK:
                    walk_cache[walk_key] = None
            return None
        child, kind = matches[0]
        if kind == _CHILD_FILE:
            if index != last:
                if can_cache_walk and walk_cache is not None:
                    with _CALL_WALK_CACHE_LOCK:
                        walk_cache[walk_key] = None
                return None
            candidate = child
            st = None
            st_racy = None
            continue
        if kind == _CHILD_DIR and index == last:
            if can_cache_walk and walk_cache is not None:
                with _CALL_WALK_CACHE_LOCK:
                    walk_cache[walk_key] = None
            return None
        if kind != _CHILD_DIR:
            all_canonical = False
            can_cache_walk = False
        try:
            st = os.stat(child)  # ruff: ignore[os-stat] -- include-walk hot path
            st_racy = None
        except FileNotFoundError, NotADirectoryError:
            # The folded-children index is stale (a rename since it was
            # built): drop it and retry this component against a fresh
            # listing before reporting a miss.
            _drop_dir_index(candidate)
            can_cache_walk = False
            matches = _folded_children(candidate).get(folded, ())
            if len(matches) != 1:
                return None
            child, retry_kind = matches[0]
            if retry_kind == _CHILD_OTHER:
                all_canonical = False
            try:
                st = os.stat(child)  # ruff: ignore[os-stat] -- include-walk hot path
                st_racy = None
            except FileNotFoundError, NotADirectoryError:
                return None
        fmt = st.st_mode & 0o170000
        if fmt != (0o100000 if index == last else 0o040000):
            return None
        if can_cache_walk:
            if in_scope is None:
                in_scope = _IN_INCLUDE_CACHE_SCOPE.get()
            if in_scope:
                st_racy = is_racy_stat(st.st_mtime_ns)
                if st_racy:
                    can_cache_walk = False
        candidate = child
    if all_canonical and rp_cache is not None:
        if real_base is None:
            real_base = _realpath_cached(rp_cache, base_candidate)
        all_canonical = real_base == base_candidate
    if all_canonical:
        resolved = candidate
    elif rp_cache is not None:
        resolved = _realpath_cached(rp_cache, candidate)
    else:
        resolved = os.path.realpath(candidate, strict=True)
    if not (os.name == "posix" and candidate.startswith("/")) and not os.path.isabs(candidate):  # ruff: ignore[os-path-isabs] -- include-walk hot path
        candidate = str(Path(candidate).absolute())
    if can_cache_walk and walk_cache is not None:
        with _CALL_WALK_CACHE_LOCK:
            walk_cache[walk_key] = (candidate, resolved)
    if lexical is not None:
        lexical.append((candidate, resolved))
    return _include_path(resolved)


_PROCESS_REALPATH_CACHE_MAX = 4096
_PROCESS_REALPATH_CACHE: dict[tuple[str, int, int, int, int, int], str] = {}


def _realpath_cached(rp_cache: dict[str, str], candidate: str) -> str:
    """``os.path.realpath`` of *candidate*, memoized in the shared walk cache.

    Lookup and publish under :data:`_CALL_WALK_CACHE_LOCK`; the realpath I/O
    stays outside so concurrent walkers do not serialize on disk.
    """
    with _CALL_WALK_CACHE_LOCK:
        hit = rp_cache.get(candidate)
    if hit is not None:
        return hit
    if os.name == "posix" and not _CALL_FRESH_LISTING.get():
        dir_lstats = _CALL_DIR_LSTATS.get()
        st: os.stat_result | None = None
        st_racy: bool | None = None
        if dir_lstats is not None:
            with _CALL_WALK_CACHE_LOCK:
                lstat_hit = dir_lstats.get(candidate)
            if lstat_hit is not None:
                st, st_racy = lstat_hit
        if st is None:
            try:
                st = os.lstat(candidate)
            except OSError:
                st = None
        if st is not None:
            if st_racy is None:
                st_racy = is_racy_stat(st.st_mtime_ns)
            if not st_racy:
                p_key = (
                    candidate,
                    st.st_dev,
                    st.st_ino,
                    st.st_mtime_ns,
                    st.st_size,
                    st.st_ctime_ns,
                )
                with _CALL_WALK_CACHE_LOCK:
                    p_hit = _PROCESS_REALPATH_CACHE.get(p_key)
                if p_hit is not None:
                    with _CALL_WALK_CACHE_LOCK:
                        rp_cache[candidate] = p_hit
                    return p_hit
                resolved = os.path.realpath(candidate, strict=True)
                with _CALL_WALK_CACHE_LOCK:
                    if len(_PROCESS_REALPATH_CACHE) >= _PROCESS_REALPATH_CACHE_MAX:
                        _PROCESS_REALPATH_CACHE.clear()
                    _PROCESS_REALPATH_CACHE[p_key] = resolved
                    raced = rp_cache.get(candidate)
                    if raced is not None:
                        return raced
                    rp_cache[candidate] = resolved
                return resolved
    resolved = os.path.realpath(candidate, strict=True)
    with _CALL_WALK_CACHE_LOCK:
        raced = rp_cache.get(candidate)
        if raced is not None:
            return raced
        rp_cache[candidate] = resolved
    return resolved


def _include_spelling_parent(spelling: str, rp_cache: dict[str, str] | None = None) -> str:
    """Resolve an alias's parent, which can change without changing the header target."""
    dirname = os.path.dirname(spelling)  # ruff: ignore[os-path-dirname] -- include-walk hot path
    if rp_cache is not None:
        try:
            return _realpath_cached(rp_cache, dirname)
        except OSError:
            pass
    return os.path.realpath(dirname)


# Shadow probe for the include-closure memo.  ``_find_in_dirs`` resolves one
# include against its search dirs in order, so a later winner can be shadowed
# by a header created in an earlier dir; that creation bumps only the earlier
# *subdirectory's* mtime, which no key or reached-header stat records.  Each
# probe keeps the resolver mode, the include spelling, and either earlier
# directories or the selected target, spelling and alias parent followed by
# its ordered search roots.
_ShadowProbe = tuple[str, str, tuple[str, ...]]
type _Closure = tuple[
    tuple[str, ...],
    bool,
    tuple[tuple[int, int, int, int, str], ...],
    tuple[tuple[str, tuple[str, ...]], ...],
    tuple[_ShadowProbe, ...],
]

# Include-closure memo for :func:`_resolve_include_paths`:
# ``(source, source_dir, include_dirs, dir_mtimes) →
#   (paths, fallback, header_stats, unresolved, shadow_probes, cost)``.
# Bounded + locked: verify -j N and GA workers share this map. The bound is
# retained source CHARACTERS (keys hold whole translation units), as in the
# source-digest memo below and ``rebrew.verify.hash._SOURCE_MEMO``. Values
# carry their cost so eviction never re-measures the key.
_INCLUDE_CLOSURE_MEMO: dict[
    tuple[str, str | None, tuple[str, ...], bool, tuple[int, ...]],
    tuple[
        tuple[str, ...],
        bool,
        tuple[tuple[int, int, int, int, str], ...],
        tuple[tuple[str, tuple[str, ...]], ...],
        tuple[_ShadowProbe, ...],
        int,
    ],
] = {}
_INCLUDE_CLOSURE_BY_PREFIX: dict[
    tuple[str, str | None, tuple[str, ...], bool],
    tuple[str, str | None, tuple[str, ...], bool, tuple[int, ...]],
] = {}
_INCLUDE_CLOSURE_BY_SPECS: dict[
    tuple[tuple[tuple[str, str], ...], str | None, tuple[str, ...], bool, tuple[int, ...]],
    tuple[str, str | None, tuple[str, ...], bool, tuple[int, ...]],
] = {}
_INCLUDE_CLOSURE_BY_SPECS_MAX = 4096
_INCLUDE_CLOSURE_MEMO_MAX_BYTES = 32 * BYTES_PER_MIB
_include_closure_memo_chars = 0
_INCLUDE_CLOSURE_LOCK = threading.Lock()

#: Per-header parsed metadata cache keyed by ``(path, mtime_ns, size, ino, ctime_ns)``:
#: stores ``(content_digest, header_specs, has_time_macro)`` for non-racy files so
#: cold scans across TUs read, hash, decode, and lex each shared header once.
_HEADER_FILE_CACHE: dict[
    tuple[str, int, int, int, int], tuple[str, tuple[tuple[str, str], ...], bool]
] = {}
_HEADER_FILE_CACHE_MAX = 8192
_HEADER_FILE_LOCK = threading.Lock()

_INCLUDE_CLOSURE_DISK: ContextVar[tuple[dict[str, Any], dict[str, Any]] | None] = ContextVar(
    "_INCLUDE_CLOSURE_DISK", default=None
)
#: Serializes the read-merge-write at persist: concurrent ``status`` runs
#: (threads or processes) each snapshot the sidecar at entry, so an
#: unlocked whole-file rewrite keeps only the last finisher's keys.
_INCLUDE_CLOSURE_PERSIST_LOCK = threading.Lock()
#: Guards the in-scope ``(entries, used)`` maps :data:`_INCLUDE_CLOSURE_DISK`
#: publishes. ``ThreadPoolExecutor`` copies the ContextVar as the same dict
#: objects, and concurrent ``_resolve_include_paths_with_stats`` hits
#: (``header_dependency_hash`` under :func:`include_closure_cache`) check-
#: then-store into them; without this lock free-threaded builds race those
#: dicts the same way the memo above needed :data:`_INCLUDE_CLOSURE_LOCK`.
_INCLUDE_CLOSURE_DISK_LOCK = threading.Lock()
#: The last decoded include-closure sidecar, keyed by path, resolver version
#: and body SHA-256, so ``verify --all-targets`` decodes it once per process
#: rather than once per target. Holds one document.
_INCLUDE_CLOSURE_DECODED: dict[tuple[str, bytes, bytes], dict[str, Any]] = {}
_INCLUDE_CLOSURE_DECODED_LOCK = threading.Lock()


def clear_include_closure_memo() -> None:
    """Drop every memoized include closure (tests / benchmark resets).

    Mirrors ``include_fingerprint.cache_clear``: production callers rely on
    the memo's own validity checks, so only a forced refresh (a benchmark
    that must time the scan, not its hit) needs this. Also drops the
    folded-children directory index the scan walks through, the per-header
    content-digest memo, the reached-header dependency digest LRU, and the
    content-addressed time-macro memo, and the decoded closure sidecar: leaving any of those warm makes a
    re-scan after this clear run at hit speed on its second sample, still
    not the cold cost.
    """
    global _dir_index_names, _include_closure_memo_chars
    with _INCLUDE_CLOSURE_LOCK:
        _INCLUDE_CLOSURE_MEMO.clear()
        _INCLUDE_CLOSURE_BY_PREFIX.clear()
        _INCLUDE_CLOSURE_BY_SPECS.clear()
        _include_closure_memo_chars = 0
    with _DIR_INDEX_LOCK:
        _DIR_INDEX.clear()
        _dir_index_names = 0
    with _HEADER_DIGEST_LOCK:
        _HEADER_DIGEST_MEMO.clear()
    with _HEADER_FILE_LOCK:
        _HEADER_FILE_CACHE.clear()
    _HEADER_DIGESTS.clear()
    with _INCLUDE_CLOSURE_DECODED_LOCK:
        _INCLUDE_CLOSURE_DECODED.clear()
    with _HEADER_TIME_MACRO_LOCK:
        _HEADER_TIME_MACRO_CACHE.clear()
    with _CALL_WALK_CACHE_LOCK:
        _PROCESS_REALPATH_CACHE.clear()


@lru_cache(maxsize=1)
def _include_closure_disk_version() -> bytes:
    """Release, platform and the source of the modules that resolve and prove closures.

    A development install keeps one release number across commits, so the
    source bytes retire entries written by different resolution code.
    """
    from rebrew import __version__, utils

    digest = hashlib.sha256()
    for module_file in (__file__, utils.__file__):
        # Chunked read: read_bytes() pinned each module whole only to hash it.
        with Path(module_file).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
    return f"{__version__}:{os.name}:{digest.hexdigest()}".encode()


@contextmanager
def include_closure_cache(path: Path) -> Generator[None]:
    """Reuse validated include closures across runs through a bounded JSON sidecar."""
    try:
        version = _include_closure_disk_version()
    except OSError:
        # Unreadable resolver source leaves nothing to version entries by: scan as before.
        yield
        return

    def _read_entries() -> dict[str, Any]:
        try:
            with path.open("rb") as stream:
                raw = stream.read(_INCLUDE_CLOSURE_MEMO_MAX_BYTES + 1)
            if len(raw) <= _INCLUDE_CLOSURE_MEMO_MAX_BYTES:
                stamp, checksum, body = raw.split(b"\n", 2)
                digest = hashlib.sha256(body).hexdigest().encode()
                if stamp == version and checksum == digest:
                    memo_key = (str(path), version, digest)
                    with _INCLUDE_CLOSURE_DECODED_LOCK:
                        known = _INCLUDE_CLOSURE_DECODED.get(memo_key)
                    if known is not None:
                        # A shallow copy: a scope replaces values, never edits them.
                        return dict(known)
                    decoded = msgspec.json.decode(body)
                    if isinstance(decoded, dict):
                        with _INCLUDE_CLOSURE_DECODED_LOCK:
                            _INCLUDE_CLOSURE_DECODED.clear()
                            _INCLUDE_CLOSURE_DECODED[memo_key] = decoded
                        return dict(decoded)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError) as exc:
            # A present-but-unreadable memo must not look like a cold cache on
            # every run (the same discipline as the metadata doc sidecar).
            logger.warning("ignoring unreadable include-closure cache %s: %s", path, exc)
        return {}

    entries: dict[str, Any] = _read_entries()

    used: dict[str, Any] = {}
    token = _INCLUDE_CLOSURE_DISK.set((entries, used))
    try:
        yield
    finally:
        _INCLUDE_CLOSURE_DISK.reset(token)
    # Snapshot under the disk lock: ``ThreadPoolExecutor`` workers inherit the
    # same ``(entries, used)`` dicts and may still check-then-store after this
    # scope resets the ContextVar (a caller that did not join). Iterating or
    # encoding ``used`` unlocked races those stores (lost keys / ``dictionary
    # changed size during iteration``). Persist the snapshot only.
    with _INCLUDE_CLOSURE_DISK_LOCK:
        used_snapshot = dict(used)
        dirty = any(
            # A disk hit records the very same tuple it decoded.
            entries.get(key) is not entry
            for key, entry in used_snapshot.items()
        )
    if not dirty:
        return
    # Re-read and merge under lock: a peer that persisted since our entry
    # snapshot holds keys we never saw, and a whole-file rewrite from our
    # stale snapshot would drop them (lost update).  Our fresh keys win on
    # conflict; disjoint peer keys survive.
    # An unwritable directory costs the memo, not the command.
    with (
        contextlib.suppress(OSError),
        _INCLUDE_CLOSURE_PERSIST_LOCK,
        file_lock(Path(str(path) + ".lock")),
    ):
        merged = _read_entries()
        merged.update(used_snapshot)
        try:
            body = msgspec.json.encode(merged)
            if len(body) > _INCLUDE_CLOSURE_MEMO_MAX_BYTES:
                body = msgspec.json.encode(used_snapshot)
        except UnicodeEncodeError:
            # A non-UTF-8 disk path (surrogateescape) in a closure cannot
            # round-trip through JSON; skip the memo instead of failing the
            # command that just computed the answer.
            return
        raw = b"\n".join((version, hashlib.sha256(body).hexdigest().encode(), body))
        if len(raw) <= _INCLUDE_CLOSURE_MEMO_MAX_BYTES:
            atomic_write_bytes(path, raw, mode=0o600, durable=False)


def _decode_include_closure(value: Any) -> _Closure | None:
    """Restore tuples from JSON, treating malformed proof rows as misses."""
    if not isinstance(value, list) or len(value) != 5:
        return None
    paths, fallback, stats, misses, shadows = value
    if (
        not all(isinstance(seq, list) for seq in (paths, stats, misses, shadows))
        or type(fallback) is not bool
        or any(not isinstance(path, str) for path in paths)
        or len(paths) != len(stats)
    ):
        return None
    for row in stats:
        if (
            not isinstance(row, list)
            or len(row) != 5
            or any(type(part) is not int for part in row[:4])
            or not isinstance(row[4], str)
        ):
            return None
    for row in misses:
        if (
            not isinstance(row, list)
            or len(row) != 2
            or not isinstance(row[0], str)
            or not isinstance(row[1], list)
            or any(not isinstance(root, str) for root in row[1])
        ):
            return None
    for row in shadows:
        if (
            not isinstance(row, list)
            or len(row) != 3
            or row[0] not in ("find", "escape", "winner", "escape-winner")
            or not isinstance(row[1], str)
            or not isinstance(row[2], list)
            or any(not isinstance(part, str) for part in row[2])
            or (row[0] in ("winner", "escape-winner") and len(row[2]) < 3)
        ):
            return None
    return (
        tuple(paths),
        fallback,
        tuple(tuple(row) for row in stats),
        tuple((name, tuple(roots)) for name, roots in misses),
        tuple((mode, name, tuple(parts)) for mode, name, parts in shadows),
    )


def _resolve_escaping_include(
    name: Path,
    dirs: Sequence[Path],
    *,
    lexical: list[tuple[str, str]] | None = None,
    earlier: list[Path] | None = None,
) -> Path | None:
    """Resolve an include that carries ``..`` or is absolute.

    :func:`_find_in_dirs` rejects both, so without this resolution those
    includes resolve nowhere and stay untracked: an edit to the header leaves
    the cache key unmoved and serves the stale object.  The compiler resolves
    them, so the closure must too. Each component is checked for ambiguous
    case-insensitive matches before its bytes can be trusted.
    """
    for d in dirs:
        if name.is_absolute():
            found = _walk_include_path(Path(name.anchor), name.parts[1:], lexical=lexical)
        else:
            found = _walk_include_path(d, name.parts, lexical=lexical)
        if found is not None:
            return found
        if earlier is not None:
            earlier.append(d)
    return None


def _search_dir_mtimes(source_dir: str | None, include_dirs: tuple[str, ...]) -> tuple[int, ...]:
    """Directory mtimes for include-resolution cache identity.

    Creating/deleting a header bumps the parent directory's mtime, so a
    mid-run membership change gets a fresh resolution without a process
    restart.

    ``os.stat`` rather than ``Path.stat``: a verify batch asks for this once
    per translation unit, and building a ``Path`` per directory was the
    cost. A directory string listed twice (the source directory is also an
    include dir) keeps both key slots and is stat'd once. A fresh
    directory mtime is replaced by a per-call random marker (the racily-
    clean rule): a membership change in the same coarse tick would
    otherwise reuse the memo key and serve the old closure.
    """
    dirs: tuple[str, ...] = ((source_dir,) if source_dir else ()) + include_dirs
    scope_mtimes = _CALL_DIR_MTIME_CACHE.get()
    dir_lstats = (
        _CALL_DIR_LSTATS.get() if os.name == "posix" and not _CALL_FRESH_LISTING.get() else None
    )
    mtimes: list[int] = []
    seen: dict[str, int] = {}
    to_publish: dict[str, int] | None = None
    for d in dirs:
        hit = seen.get(d)
        if hit is None:
            if scope_mtimes is not None:
                with _CALL_WALK_CACHE_LOCK:
                    hit = scope_mtimes.get(d)
            if hit is None:
                st_obj: os.stat_result | None = None
                try:
                    if dir_lstats is not None:
                        lst = os.lstat(d)
                        if (lst.st_mode & 0o170000) == 0o040000:
                            st_obj = lst
                            st_mtime = lst.st_mtime_ns
                        else:
                            st_mtime = os.stat(d).st_mtime_ns  # ruff: ignore[os-stat] -- include-walk hot path, no Path per stat
                    else:
                        st_mtime = os.stat(d).st_mtime_ns  # ruff: ignore[os-stat] -- include-walk hot path, no Path per stat
                except OSError:
                    st_mtime = 0
                racy = bool(st_mtime) and is_racy_stat(st_mtime)
                if st_obj is not None and dir_lstats is not None:
                    with _CALL_WALK_CACHE_LOCK:
                        dir_lstats[d] = (st_obj, racy)
                if racy:
                    # Per-call unique marker (negative, so it cannot alias a
                    # real mtime): this key is never memoized, this call
                    # re-resolves.
                    hit = -int.from_bytes(os.urandom(8), "little")
                else:
                    hit = st_mtime
                    if hit > 0 and scope_mtimes is not None:
                        if to_publish is None:
                            to_publish = {}
                        to_publish[d] = hit
            seen[d] = hit
        mtimes.append(hit)
    if scope_mtimes is not None and to_publish:
        with _CALL_WALK_CACHE_LOCK:
            scope_mtimes.update(to_publish)
    return tuple(mtimes)


def unresolved_still_missing(
    unresolved: Sequence[tuple[str, tuple[str, ...]]],
) -> bool:
    """True while every include that missed on the last scan still misses.

    A header created in a searched directory's *subdirectory* bumps no
    mtime the memo is keyed on, so without this recheck the closure would
    stay empty for the life of the process and every later edit to the new
    header would be a cache hit.
    """
    # Same per-call directory listing cache as :func:`shadow_unchanged`: a
    # standalone caller (``source merge``'s post-publish check) otherwise
    # re-``scandir``s every search root for each distinct missing name.
    token = _CALL_DIR_CACHE.set({}) if _CALL_DIR_CACHE.get() is None else None
    try:
        # Each distinct probe once, in order: a header both modes and several
        # includers miss is recorded once per miss (63% repeats on guild-rebrew).
        # Reuse Path roots for a shared search-dir tuple across different names.
        roots_for: dict[tuple[str, ...], list[Path]] = {}
        for name, dirs in dict.fromkeys(unresolved):
            roots = roots_for.get(dirs)
            if roots is None:
                roots = [_include_path(d) for d in dirs]
                roots_for[dirs] = roots
            if _find_in_dirs(_include_path(name), roots) is not None:
                return False
        return True
    finally:
        if token is not None:
            _CALL_DIR_CACHE.reset(token)


def shadow_unchanged(shadows: Sequence[_ShadowProbe]) -> bool:
    """Check that misses and each winner's target and quoted-include base stay valid.

    A header created in an earlier dir (at any depth) shadows the one the
    closure recorded, but only that subdirectory's mtime moves, so neither the
    memo key nor a reached-header stat sees it. Nested quoted includes use
    the winning spelling and can also search its canonical parent.
    """
    call_cache = _CALL_DIR_CACHE.get()
    if call_cache is None:
        call_cache = {}
        token = _CALL_DIR_CACHE.set(call_cache)
    else:
        token = None
    rp_cache = _CALL_REALPATH_CACHE.get()
    if rp_cache is None:
        rp_cache = {}
        rp_token = _CALL_REALPATH_CACHE.set(rp_cache)
    else:
        rp_token = None
    # On POSIX, _DIR_INDEX validates (dev, ino, mtime_ns, ctime_ns, size) with
    # mtime+ctime racy guards — any create, delete, rename, or utime-restore
    # moves ctime_ns and forces a fresh scandir. Non-POSIX keeps fresh re-lists.
    fresh_token = _CALL_FRESH_LISTING.set(True) if os.name != "posix" else None
    try:
        # Local per-call caches of directory listings and canonical-base flags so
        # relative include probes (both single- and multi-component) avoid repeated
        # Path, ContextVar, lock, and _walk_include_path_checked overhead.
        dir_listings: dict[str, dict[str, tuple[tuple[str, int], ...]] | None] = {}
        dir_canonical: dict[str, bool] = {}
        _missing: Any = object()

        def _dir_listing(d: str) -> dict[str, tuple[tuple[str, int], ...]] | None:
            local = dir_listings.get(d, _missing)
            if local is not _missing:
                return local
            if call_cache is not None:
                with _CALL_WALK_CACHE_LOCK:
                    cached_listing = call_cache.get(d)
                if cached_listing is not None:
                    dir_listings[d] = cached_listing
                    return cached_listing
            try:
                st = os.stat(d)  # ruff: ignore[os-stat] -- include-walk hot path
            except FileNotFoundError, NotADirectoryError:
                dir_listings[d] = None
                return None
            if not stat.S_ISDIR(st.st_mode):
                dir_listings[d] = None
                return None
            try:
                listing = _folded_children(d, st, _skip_call_cache=True)
            except OSError as exc:
                raise ValueError("cannot inspect an include search path") from exc
            dir_listings[d] = listing
            return listing

        def _is_canonical(d: str) -> bool:
            canon = dir_canonical.get(d)
            if canon is not None:
                return canon
            try:
                canon = (
                    _realpath_cached(rp_cache, d) == d
                    if rp_cache is not None
                    else os.path.realpath(d, strict=True) == d
                )
            except OSError as exc:
                raise ValueError("cannot inspect an include search path") from exc
            dir_canonical[d] = canon
            return canon

        def _fast_walk_parts(
            root_dir: str, folded_parts: tuple[str, ...]
        ) -> tuple[str | None, bool]:
            """Walk *folded_parts* under *root_dir*; return ``(file_path_or_None, fallback_needed)``."""
            cur = root_dir
            last_idx = len(folded_parts) - 1
            for idx, folded in enumerate(folded_parts):
                listing = _dir_listing(cur)
                if listing is None:
                    return None, False
                matches = listing.get(folded)
                if not matches:
                    return None, False
                if len(matches) > 1:
                    return None, True
                child, kind = matches[0]
                if idx == last_idx:
                    if kind == _CHILD_FILE:
                        return child, False
                    if kind == _CHILD_DIR:
                        return None, False
                    return None, True
                if kind != _CHILD_DIR:
                    return None, kind != _CHILD_FILE
                cur = child
            return None, False

        fast_ok = _find_in_dirs is _REAL_FIND_IN_DIRS
        # Reuse Path roots for a shared search-dir tuple across fallback probes.
        roots_for: dict[tuple[str, ...], list[Path]] = {}
        isascii = str.isascii
        for mode, name, dirs in dict.fromkeys(shadows):
            folded_parts: tuple[str, ...] | None = None
            if (
                fast_ok
                and mode in {"find", "winner"}
                and name
                and "\\" not in name
                and not name.startswith("/")
            ):
                if "/" not in name:
                    if name not in {".", ".."}:
                        folded_parts = (name.casefold() if isascii(name) else fold_name(name),)
                else:
                    raw_parts = name.split("/")
                    if all(p and p not in {".", ".."} for p in raw_parts):
                        folded_parts = tuple(
                            p.casefold() if isascii(p) else fold_name(p) for p in raw_parts
                        )

            if folded_parts is not None and mode == "find":
                fallback_needed = False
                for d in dirs:
                    child, need_fb = _fast_walk_parts(d, folded_parts)
                    if need_fb:
                        fallback_needed = True
                        break
                    if child is not None:
                        return False
                if not fallback_needed:
                    continue
            elif folded_parts is not None and mode == "winner":
                spelling, expected, parent, *search = dirs
                matched_fast = False
                fallback_needed = False
                for d in search:
                    child, need_fb = _fast_walk_parts(d, folded_parts)
                    if need_fb:
                        fallback_needed = True
                        break
                    if child is None:
                        continue
                    if (
                        _is_canonical(d) and os.path.isabs(child)  # ruff: ignore[os-path-isabs] -- include-walk hot path
                    ):
                        if (child, child) != (spelling, expected) or (
                            parent and _include_spelling_parent(spelling, rp_cache) != parent
                        ):
                            return False
                        matched_fast = True
                        break
                    fallback_needed = True
                    break
                if matched_fast:
                    continue
                if not fallback_needed:
                    return False

            if mode in {"winner", "escape-winner"}:
                spelling, expected, parent, *search = dirs
                search_key = tuple(search)
                roots = roots_for.get(search_key)
                if roots is None:
                    roots = [_include_path(d) for d in search]
                    roots_for[search_key] = roots
                path = _include_path(name)
                lexical: list[tuple[str, str]] = []
                if mode == "escape-winner":
                    _resolve_escaping_include(path, roots, lexical=lexical)
                else:
                    _find_in_dirs(path, roots, lexical=lexical)
                if (
                    not lexical
                    or lexical[0] != (spelling, expected)
                    or (parent and _include_spelling_parent(spelling, rp_cache) != parent)
                ):
                    return False
                continue
            roots = roots_for.get(dirs)
            if roots is None:
                roots = [_include_path(d) for d in dirs]
                roots_for[dirs] = roots
            path = _include_path(name)
            if mode == "escape":
                found = _resolve_escaping_include(path, roots)
            elif mode == "find":
                found = _find_in_dirs(path, roots)
            else:
                raise ValueError("unknown include lookup proof")
            if found is not None:
                return False
        return True
    finally:
        if fresh_token is not None:
            _CALL_FRESH_LISTING.reset(fresh_token)
        if rp_token is not None:
            _CALL_REALPATH_CACHE.reset(rp_token)
        if token is not None:
            _CALL_DIR_CACHE.reset(token)


def _include_closure_valid(closure: _Closure) -> bool:
    paths, _, observed, misses, shadows = closure
    token = _CALL_DIR_CACHE.set({}) if _CALL_DIR_CACHE.get() is None else None
    rp_token = _CALL_REALPATH_CACHE.set({}) if _CALL_REALPATH_CACHE.get() is None else None
    walk_token = _CALL_WALK_RESULT_CACHE.set({}) if _CALL_WALK_RESULT_CACHE.get() is None else None
    try:
        return (
            _header_stats(paths) == observed
            and unresolved_still_missing(misses)
            and shadow_unchanged(shadows)
        )
    except OSError, ValueError:
        # A probe walks a tree that changed under it (a renamed symlink
        # parent, a raced delete): the recorded proof no longer describes
        # the tree, so the closure is stale and the caller re-resolves.
        return False
    finally:
        if walk_token is not None:
            _CALL_WALK_RESULT_CACHE.reset(walk_token)
        if rp_token is not None:
            _CALL_REALPATH_CACHE.reset(rp_token)
        if token is not None:
            _CALL_DIR_CACHE.reset(token)


def _resolve_include_paths(
    source_content: str, source_dir: str | None, include_dirs: tuple[str, ...]
) -> tuple[tuple[str, ...], bool]:
    paths, fallback, _observed = _resolve_include_paths_with_stats(
        source_content, source_dir, include_dirs
    )
    return paths, fallback


def _resolve_include_paths_with_stats(
    source_content: str,
    source_dir: str | None,
    include_dirs: tuple[str, ...],
    *,
    check_msvc: bool = True,
    pre_specs: tuple[tuple[str, str], ...] | None = None,
) -> tuple[tuple[str, ...], bool, tuple[tuple[int, int, int, int, str], ...] | None]:
    """Resolve the transitive ``#include`` closure of one translation unit.

    Returns ``(sorted absolute header paths, fallback, observed_stats)``.
    *fallback* is True when static resolution is incomplete, for example with a
    nonliteral include or an unresolved absolute or parent-relative include.
    Callers then fingerprint search directories. Ordinary host misses can refer
    to the immutable image's own headers and are tracked for later rechecks.

    Memoized on ``(source, dirs, check_msvc, dir_mtimes)`` and reused only while every
    reached header keeps its metadata and content digest and every missed include
    still misses: a header created later in a searched dir bumps that
    directory's mtime, an in-place header edit
    (which may add or drop an ``#include``) changes that header's stat, so
    either forces a re-resolve.  A header that appears *earlier* in the search
    order than a recorded winner is caught by the stored shadow probes, since
    it bumps only a subdirectory the key does not stat.  A scan that races an
    edit is returned for this call but not published: storing the post-edit
    stats next to the pre-edit closure would make the next lookup trust a
    stale include set.
    A still-valid peer entry is kept instead of overwritten, so parallel
    flag-sweep workers cannot clobber a fresher closure with a slower scan.
    """
    prefix = (source_content, source_dir, include_dirs, check_msvc)
    key = (
        source_content,
        source_dir,
        include_dirs,
        check_msvc,
        _search_dir_mtimes(source_dir, include_dirs),
    )
    racy_key = any(m < 0 for m in key[4])
    with _INCLUDE_CLOSURE_LOCK:
        cached = _include_closure_memo_get(key, prefix, racy_key)
        if cached is not None and racy_key and key not in _INCLUDE_CLOSURE_MEMO:
            # Peer entry lives under its own per-call marker; keep answering
            # through that key so a later store does not orphan the prefix map.
            other_key = _INCLUDE_CLOSURE_BY_PREFIX.get(prefix)
            if other_key is not None:
                key = other_key
    if cached is not None and _include_closure_valid(cached[:5]):
        return cached[0], cached[1], cached[2]
    specs = pre_specs if pre_specs is not None else tuple(_iter_include_specs(source_content))
    has_nonliteral = False
    for kind, _ in specs:
        if kind == "nonliteral":
            has_nonliteral = True
            break
    scope_closure_cache = _CALL_CLOSURE_SPECS_CACHE.get()
    scope_specs_key = (specs, source_dir, include_dirs, check_msvc)
    if scope_closure_cache is not None and not has_nonliteral and not racy_key:
        with _CALL_WALK_CACHE_LOCK:
            scope_hit = scope_closure_cache.get(scope_specs_key)
        if scope_hit is not None:
            return scope_hit
    specs_key = (specs, source_dir, include_dirs, check_msvc, key[4])
    if not has_nonliteral and not racy_key:
        with _INCLUDE_CLOSURE_LOCK:
            mapped_key = _INCLUDE_CLOSURE_BY_SPECS.get(specs_key)
            cached_by_specs = (
                _INCLUDE_CLOSURE_MEMO.get(mapped_key) if mapped_key is not None else None
            )
            if mapped_key is not None and cached_by_specs is None:
                _INCLUDE_CLOSURE_BY_SPECS.pop(specs_key, None)
        if cached_by_specs is not None and _include_closure_valid(cached_by_specs[:5]):
            res_specs = (cached_by_specs[0], cached_by_specs[1], cached_by_specs[2])
            if (
                scope_closure_cache is not None
                and not cached_by_specs[1]
                and all(
                    obs[0] >= 0 and not is_racy_stat(max(obs[0], obs[3]))
                    for obs in cached_by_specs[2]
                )
            ):
                with _CALL_WALK_CACHE_LOCK:
                    scope_closure_cache[scope_specs_key] = res_specs
            return res_specs
    disk = _INCLUDE_CLOSURE_DISK.get()
    disk_key = ""
    if disk is not None and all(
        _include_path(d).is_absolute() for d in (source_dir, *include_dirs) if d is not None
    ):
        entries, used = disk
        source_hash = hashlib.sha256(source_content.encode("utf-8", "surrogatepass")).hexdigest()
        disk_key = hashlib.sha256(json.dumps((source_hash, *key[1:])).encode()).hexdigest()
        with _INCLUDE_CLOSURE_DISK_LOCK:
            raw_entry = entries.get(disk_key)
        entry = _decode_include_closure(raw_entry)
        # A stale proof can visit a path the fresh search no longer reaches.
        with contextlib.suppress(OSError, ValueError):
            if entry is not None and _include_closure_valid(entry):
                # Disk maps first (outer), then the process memo: never take
                # ``_INCLUDE_CLOSURE_LOCK`` while holding the disk lock.
                with _INCLUDE_CLOSURE_DISK_LOCK:
                    used[disk_key] = entries[disk_key] = entry
                with _INCLUDE_CLOSURE_LOCK:
                    if key not in _INCLUDE_CLOSURE_MEMO:
                        _store_include_closure_locked(key, *entry)
                    if not has_nonliteral and not racy_key:
                        if (
                            specs_key not in _INCLUDE_CLOSURE_BY_SPECS
                            and len(_INCLUDE_CLOSURE_BY_SPECS) >= _INCLUDE_CLOSURE_BY_SPECS_MAX
                        ):
                            _INCLUDE_CLOSURE_BY_SPECS.pop(next(iter(_INCLUDE_CLOSURE_BY_SPECS)))
                        _INCLUDE_CLOSURE_BY_SPECS[specs_key] = key
                return entry[0], entry[1], entry[2]
    misses: list[tuple[str, tuple[str, ...]]] = []
    shadows: list[_ShadowProbe] = []
    # The plain and MSVC-parent scans resolve the same headers; share their
    # bracketing reads so each header is read+hashed once, not twice.
    read_cache: dict[str, tuple[tuple[int, int, int, int], tuple[int, int, int, int], bytes]] = {}
    msvc_differs_flag: list[bool] = [False]
    # Directory identities bracketing the scan(s): any membership change in
    # a searched dir during the scan (create/remove/rename, incl. the
    # two-scan merge window) marks the closure unpublished. Cheaper than
    # the removed _include_closure_valid re-probe, which re-listed every
    # dir per TU; nested-subdir changes are caught by consistent/merge
    # checks and by validation of the memo entry on its next lookup.
    scan_watch: dict[str, tuple[int, int, int, int, int]] = {}
    two_scan = [False]
    watch_token = _CALL_DIR_WATCH.set(scan_watch) if _CALL_DIR_WATCH.get() is None else None
    dir_token = _CALL_DIR_CACHE.set({}) if _CALL_DIR_CACHE.get() is None else None
    rp_token = _CALL_REALPATH_CACHE.set({}) if _CALL_REALPATH_CACHE.get() is None else None
    walk_token = _CALL_WALK_RESULT_CACHE.set({}) if _CALL_WALK_RESULT_CACHE.get() is None else None
    try:
        paths, fallback, observed, consistent = _scan_include_closure_impl(
            source_content,
            source_dir,
            include_dirs,
            unresolved=misses,
            probes=misses,
            shadow=shadows,
            read_cache=read_cache,
            msvc_differs_out=msvc_differs_flag if check_msvc else None,
            source_specs=specs,
        )
        if check_msvc and (msvc_differs_flag[0] or not consistent):
            two_scan[0] = True
            msvc_paths, msvc_fallback, msvc_observed, msvc_consistent = _scan_include_closure_impl(
                source_content,
                source_dir,
                include_dirs,
                unresolved=misses,
                probes=misses,
                shadow=shadows,
                msvc_include_parents=True,
                read_cache=read_cache,
                source_specs=specs,
            )
            observations = dict(zip(paths, observed, strict=True))
            # A header reached by only one scan, or observed differently by
            # the two, means the tree moved between scans: the merged
            # closure describes no single tree state, so never publish it.
            # (The fresh-closure re-probe is gone; this is its merge-time
            # equivalent for the two-scan case.)
            if set(observations) != set(msvc_paths):
                consistent = False
            for path, observation in zip(msvc_paths, msvc_observed, strict=True):
                if path in observations and observations[path] != observation:
                    consistent = False
                observations[path] = observation
            paths = tuple(sorted(observations))
            observed = tuple(observations[path] for path in paths)
            fallback = fallback or msvc_fallback
            consistent = consistent and msvc_consistent
    finally:
        if walk_token is not None:
            _CALL_WALK_RESULT_CACHE.reset(walk_token)
        if rp_token is not None:
            _CALL_REALPATH_CACHE.reset(rp_token)
        if dir_token is not None:
            _CALL_DIR_CACHE.reset(dir_token)
        if watch_token is not None:
            _CALL_DIR_WATCH.reset(watch_token)
    closure = (
        paths,
        fallback,
        observed,
        () if not misses else tuple(dict.fromkeys(misses)),
        () if not shadows else tuple(dict.fromkeys(shadows)),
    )
    if not consistent:
        return paths, True, None
    if _dir_watch_changed(scan_watch, length=two_scan[0]):
        # An absolute include also watches ancestors where unrelated files can change.
        # Recheck the actual dependencies outside the batch cache without storing this closure.
        if not two_scan[0] and Context().run(_include_closure_valid, closure):
            return paths, fallback, observed
        return paths, True, None
    # Validate outside the memo lock: ``_include_closure_valid`` stats the
    # reached tree (and may take ``_DIR_INDEX_LOCK``). Holding
    # ``_INCLUDE_CLOSURE_LOCK`` across that I/O starved every other
    # ``verify -j`` / GA worker on the shared memo, and nested under a
    # ``_SimilarityChecker`` lock that then waited here.
    with _INCLUDE_CLOSURE_LOCK:
        existing = _include_closure_memo_get(key, prefix, racy_key)
        if existing is None:
            _store_include_closure_locked(key, *closure)
            if not has_nonliteral and not racy_key:
                if (
                    specs_key not in _INCLUDE_CLOSURE_BY_SPECS
                    and len(_INCLUDE_CLOSURE_BY_SPECS) >= _INCLUDE_CLOSURE_BY_SPECS_MAX
                ):
                    _INCLUDE_CLOSURE_BY_SPECS.pop(next(iter(_INCLUDE_CLOSURE_BY_SPECS)))
                _INCLUDE_CLOSURE_BY_SPECS[specs_key] = key
    if existing is not None:
        if _include_closure_valid(existing[:5]):
            return existing[0], existing[1], existing[2]
        with _INCLUDE_CLOSURE_LOCK:
            peer = _include_closure_memo_get(key, prefix, racy_key)
        if peer is not None and peer is not existing and _include_closure_valid(peer[:5]):
            # A different peer published a still-valid entry while we scanned.
            return peer[0], peer[1], peer[2]
        with _INCLUDE_CLOSURE_LOCK:
            current = _include_closure_memo_get(key, prefix, racy_key)
            # Store when empty, or when the memo still holds the stale entry we
            # already rejected (or the peer we just rejected). Leave a third
            # peer's entry alone for the next lookup to validate.
            if current is None or current is existing or current is peer:
                _store_include_closure_locked(key, *closure)
                if not has_nonliteral and not racy_key:
                    if (
                        specs_key not in _INCLUDE_CLOSURE_BY_SPECS
                        and len(_INCLUDE_CLOSURE_BY_SPECS) >= _INCLUDE_CLOSURE_BY_SPECS_MAX
                    ):
                        _INCLUDE_CLOSURE_BY_SPECS.pop(next(iter(_INCLUDE_CLOSURE_BY_SPECS)))
                    _INCLUDE_CLOSURE_BY_SPECS[specs_key] = key
    if disk is not None and disk_key:
        with _INCLUDE_CLOSURE_DISK_LOCK:
            disk[1][disk_key] = closure
    if (
        scope_closure_cache is not None
        and not fallback
        and not racy_key
        and not has_nonliteral
        and all(obs[0] >= 0 and not is_racy_stat(max(obs[0], obs[3])) for obs in observed)
    ):
        with _CALL_WALK_CACHE_LOCK:
            scope_closure_cache[scope_specs_key] = (paths, fallback, observed)
    return paths, fallback, observed


def _include_closure_memo_get(
    key: tuple[str, str | None, tuple[str, ...], bool, tuple[int, ...]],
    prefix: tuple[str, str | None, tuple[str, ...], bool],
    racy_key: bool,
) -> (
    tuple[
        tuple[str, ...],
        bool,
        tuple[tuple[int, int, int, int, str], ...],
        tuple[tuple[str, tuple[str, ...]], ...],
        tuple[_ShadowProbe, ...],
        int,
    ]
    | None
):
    """Memo entry for *key*, or a still-mapped racy peer. Caller holds the lock."""
    found = _INCLUDE_CLOSURE_MEMO.get(key)
    if found is None and racy_key:
        other_key = _INCLUDE_CLOSURE_BY_PREFIX.get(prefix)
        if other_key is not None:
            found = _INCLUDE_CLOSURE_MEMO.get(other_key)
            if found is None:
                _INCLUDE_CLOSURE_BY_PREFIX.pop(prefix, None)
    return found


def _include_closure_cost(
    key: tuple[str, str | None, tuple[str, ...], bool, tuple[int, ...]],
    paths: tuple[str, ...],
    shadows: tuple[_ShadowProbe, ...],
) -> int:
    """Retained characters one closure entry costs: its source key, paths, probes."""
    total = len(key[0]) + (len(key[1]) if key[1] else 0)
    for d in key[2]:
        total += len(d)
    for p in paths:
        total += len(p)
    for _mode, name, dirs in shadows:
        total += len(name)
        for d in dirs:
            total += len(d)
    return total


def _store_include_closure_locked(
    key: tuple[str, str | None, tuple[str, ...], bool, tuple[int, ...]],
    paths: tuple[str, ...],
    fallback: bool,
    observed: tuple[tuple[int, int, int, int, str], ...],
    misses: tuple[tuple[str, tuple[str, ...]], ...],
    shadows: tuple[_ShadowProbe, ...],
) -> None:
    """Publish one closure, evicting by bytes. Caller holds
    :data:`_INCLUDE_CLOSURE_LOCK`, so this must not take it again."""
    global _include_closure_memo_chars
    cost = _include_closure_cost(key, paths, shadows)
    stale = _INCLUDE_CLOSURE_MEMO.pop(key, None)
    if stale is not None:
        _include_closure_memo_chars -= stale[5]
    _INCLUDE_CLOSURE_MEMO[key] = (paths, fallback, observed, misses, shadows, cost)
    _INCLUDE_CLOSURE_BY_PREFIX[key[0], key[1], key[2], key[3]] = key
    _include_closure_memo_chars += cost
    # Keep the newest entry even if its source alone exceeds the budget.
    while (
        _include_closure_memo_chars > _INCLUDE_CLOSURE_MEMO_MAX_BYTES
        and len(_INCLUDE_CLOSURE_MEMO) > 1
    ):
        evicted_key = next(iter(_INCLUDE_CLOSURE_MEMO))
        _include_closure_memo_chars -= _INCLUDE_CLOSURE_MEMO.pop(evicted_key)[5]
        evicted_prefix = (evicted_key[0], evicted_key[1], evicted_key[2], evicted_key[3])
        if _INCLUDE_CLOSURE_BY_PREFIX.get(evicted_prefix) == evicted_key:
            _INCLUDE_CLOSURE_BY_PREFIX.pop(evicted_prefix, None)
    if not _INCLUDE_CLOSURE_MEMO:
        # A caller that emptied the map directly left the running total
        # stale; over-counting only evicts early, but rebase it anyway.
        _include_closure_memo_chars = 0
        _INCLUDE_CLOSURE_BY_PREFIX.clear()


_HEADER_DIGEST_MEMO: dict[tuple[str, int, int, int, int], str] = {}
#: Per-header content-digest memo size (must not share a name with
#: ``_HEADER_DIGESTS_MAX`` below: same-name reassignment would shrink this).
_HEADER_DIGEST_MEMO_MAX = 8192
_HEADER_DIGEST_LOCK = threading.Lock()


def _header_stats(paths: tuple[str, ...]) -> tuple[tuple[int, int, int, int, str], ...]:
    """File metadata and content digest per path, or an unreadable marker.

    The inode is what a same-size rename-over inside one mtime tick changes
    (an editor's atomic save, a ``cp -p`` restore, a coarse-timestamp
    filesystem) and mtime+size cannot see: without it a header swapped that
    way leaves the memoized closure and the key looking untouched, and the
    old object is served against the new header.
    """
    if not paths:
        return ()
    call_stats = _CALL_HEADER_STATS_CACHE.get()
    # Snapshot existing per-call/batch entries under the walk-cache lock so
    # concurrent workers inheriting include_cache_scope() never race dict resize.
    prefetched: dict[str, tuple[int, int, int, int, str]] = {}
    if call_stats is not None:
        all_hit = True
        hit_list: list[tuple[int, int, int, int, str]] = []
        with _CALL_WALK_CACHE_LOCK:
            cs_get = call_stats.get
            for p in paths:
                hit = cs_get(p)
                if hit is not None:
                    prefetched[p] = hit
                    if all_hit:
                        hit_list.append(hit)
                else:
                    all_hit = False
        if all_hit:
            return tuple(hit_list)
    in_batch_scope = _IN_INCLUDE_CACHE_SCOPE.get()
    # Fast stat pass over unique paths not already measured in this call/scope,
    # then one batched lock lookup into _HEADER_DIGEST_MEMO.
    unique_stats: dict[str, tuple[int, int, int, int, bool] | None] = {}
    lookup_keys: list[tuple[str, tuple[str, int, int, int, int]]] = []
    for p in paths:
        if p in unique_stats or p in prefetched:
            continue
        try:
            st = os.stat(p)  # ruff: ignore[os-stat] -- header-stat hot path, avoids Path per stat
        except OSError:
            unique_stats[p] = None
            continue
        mtime_ns = st.st_mtime_ns
        size = st.st_size
        ino = st.st_ino
        ctime_ns = st.st_ctime_ns
        racy = is_racy_stat(max(mtime_ns, ctime_ns))
        unique_stats[p] = (mtime_ns, size, ino, ctime_ns, racy)
        if not racy:
            lookup_keys.append((p, (p, mtime_ns, size, ino, ctime_ns)))

    memo_hits: dict[str, str] = {}
    if lookup_keys:
        with _HEADER_DIGEST_LOCK:
            memo_get = _HEADER_DIGEST_MEMO.get
            for p, memo_key in lookup_keys:
                hit = memo_get(memo_key)
                if hit is not None:
                    memo_hits[p] = hit

    out: list[tuple[int, int, int, int, str]] = []
    seen: dict[str, tuple[int, int, int, int, str]] = {}
    to_publish: dict[str, tuple[int, int, int, int, str]] = {}
    for p in paths:
        pre = prefetched.get(p)
        if pre is not None:
            out.append(pre)
            continue
        resolved_entry = seen.get(p)
        if resolved_entry is not None:
            out.append(resolved_entry)
            continue
        info = unique_stats[p]
        if info is None:
            entry = (-1, -1, -1, -1, "unreadable")
            if call_stats is not None and not in_batch_scope:
                to_publish[p] = entry
            out.append(entry)
            continue
        mtime_ns, size, ino, ctime_ns, racy = info
        cached_digest = memo_hits.get(p)
        if cached_digest is not None:
            entry = (mtime_ns, size, ino, ctime_ns, cached_digest)
            seen[p] = entry
            if call_stats is not None:
                to_publish[p] = entry
            out.append(entry)
            continue
        try:
            digest = sha256_file(Path(p))
            after = os.stat(p)  # ruff: ignore[os-stat] -- header-stat hot path
        except OSError:
            entry = (-1, -1, -1, -1, "unreadable")
            if call_stats is not None and not in_batch_scope:
                to_publish[p] = entry
            out.append(entry)
            continue
        if (mtime_ns, size, ino, ctime_ns) != (
            after.st_mtime_ns,
            after.st_size,
            after.st_ino,
            after.st_ctime_ns,
        ):
            # A racing read is never a reusable identity, even if the same
            # metadata is observed by a second racing read.
            digest = os.urandom(16).hex()
            out.append((after.st_mtime_ns, after.st_size, after.st_ino, after.st_ctime_ns, digest))
            continue
        if not racy:
            memo_key = (p, mtime_ns, size, ino, ctime_ns)
            with _HEADER_DIGEST_LOCK:
                # Evict only when inserting a new key: overwriting an existing
                # entry must not drop an unrelated peer under concurrent fills.
                if (
                    memo_key not in _HEADER_DIGEST_MEMO
                    and len(_HEADER_DIGEST_MEMO) >= _HEADER_DIGEST_MEMO_MAX
                ):
                    _HEADER_DIGEST_MEMO.pop(next(iter(_HEADER_DIGEST_MEMO)))
                _HEADER_DIGEST_MEMO[memo_key] = digest
        entry = (mtime_ns, size, ino, ctime_ns, digest)
        seen[p] = entry
        if call_stats is not None and (not racy or not in_batch_scope):
            to_publish[p] = entry
        out.append(entry)
    if call_stats is not None and to_publish:
        with _CALL_WALK_CACHE_LOCK:
            call_stats.update(to_publish)
    return tuple(out)


def scan_include_closure(
    source_content: str,
    source_dir: str | None,
    include_dirs: tuple[str, ...],
    *,
    unresolved: list[tuple[str, tuple[str, ...]]] | None = None,
    probes: list[tuple[str, tuple[str, ...]]] | None = None,
    contents: dict[str, bytes] | None = None,
    shadow: list[_ShadowProbe] | None = None,
    lexical: list[tuple[Path, Path]] | None = None,
    identities: dict[Path, dict[str, Any]] | None = None,
    msvc_include_parents: bool = False,
    read_cache: dict[str, tuple[tuple[int, int, int, int], tuple[int, int, int, int], bytes]]
    | None = None,
) -> tuple[tuple[str, ...], bool, tuple[tuple[int, int, int, int, str], ...], bool]:
    """Uncached body of :func:`_resolve_include_paths`.

    The third element contains metadata and a content digest captured around each header
    read, in the same order as the returned paths.  The fourth is False when
    a header's stat changed between the read's bracketing stats — the bytes
    and the snapshot do not describe the same file, so the caller must not
    memoize them.  Each include that resolved nowhere is appended to
    *unresolved* as ``(name, directories searched)``, so the caller can
    revalidate the memo when one of those headers is created later. Optional
    *probes* also records absent candidates for include-next invalidation.
    *shadow* records earlier misses and the selected targets and spellings,
    so a changed lookup or nested quote base invalidates the closure.
    *contents* captures the exact bytes parsed for each reached header; callers
    needing content proof must use these bytes rather than the stat-only memo.
    *lexical* records each found spelling and resolved target before deduplication.
    *identities* pins each symlink chain around its read; differing lexical
    and resolved parents with nested quoted includes are refused for review.
    """
    return _scan_include_closure_impl(
        source_content,
        source_dir,
        include_dirs,
        unresolved=unresolved,
        probes=probes,
        contents=contents,
        shadow=shadow,
        lexical=lexical,
        identities=identities,
        msvc_include_parents=msvc_include_parents,
        read_cache=read_cache,
    )


def _scan_include_closure_impl(
    source_content: str,
    source_dir: str | None,
    include_dirs: tuple[str, ...],
    *,
    unresolved: list[tuple[str, tuple[str, ...]]] | None = None,
    probes: list[tuple[str, tuple[str, ...]]] | None = None,
    contents: dict[str, bytes] | None = None,
    shadow: list[_ShadowProbe] | None = None,
    lexical: list[tuple[Path, Path]] | None = None,
    identities: dict[Path, dict[str, Any]] | None = None,
    msvc_include_parents: bool = False,
    read_cache: dict[str, tuple[tuple[int, int, int, int], tuple[int, int, int, int], bytes]]
    | None = None,
    msvc_differs_out: list[bool] | None = None,
    source_specs: tuple[tuple[str, str], ...] | None = None,
) -> tuple[tuple[str, ...], bool, tuple[tuple[int, int, int, int, str], ...], bool]:
    source_path = _include_path(source_dir) if source_dir else None
    include_paths = [_include_path(d) for d in include_dirs]
    search_dirs = include_paths if source_path is None else [source_path, *include_paths]
    # Deduped once per scan, not per quote-include: ``_scan_specs`` probes this
    # list for every directive, so rebuilding it paid an O(dirs) hash alloc
    # per include line.
    deduped_search_dirs = list(dict.fromkeys(search_dirs))
    dir_str_cache: dict[Path, str] = {d: os.fspath(d) for d in deduped_search_dirs}
    dirs_tuple_cache: dict[tuple[Path, ...], tuple[str, ...]] = {}
    parent_path_cache: dict[str, Path] = {}

    def _dir_str(d: Path) -> str:
        s = dir_str_cache.get(d)
        if s is None:
            s = os.fspath(d)
            dir_str_cache[d] = s
        return s

    def _dirs_strs(seq: Sequence[Path]) -> tuple[str, ...]:
        key = tuple(seq)
        res = dirs_tuple_cache.get(key)
        if res is None:
            res = tuple(_dir_str(d) for d in key)
            dirs_tuple_cache[key] = res
        return res

    # ``resolved_path(directory)`` per ``#include_next`` probe, cached per dir
    # for the scan: the next-root lookup re-resolved every search dir per
    # include-next directive.
    resolved_search_dirs: dict[Path, Path] = {}
    # Angle includes (and #include_next) never see the including file's own
    # directory, matching the compiler: pinning the source-dir copy of a
    # header the compiler ignores tracks the wrong file, so an edit to the
    # one actually read left the cache key unmoved.
    misses: list[tuple[str, tuple[str, ...]]] = [] if unresolved is None else unresolved

    reached: set[str] = set()
    visited: set[tuple[str, str, tuple[str, ...]]] = set()
    observed: dict[str, tuple[int, int, int, int, str]] = {}
    fallback = False
    consistent = True
    track_msvc = msvc_differs_out is not None and not msvc_include_parents

    def _scan(
        text: str,
        base_dir: Path | None,
        current: Path | None = None,
        parents: tuple[Path, ...] = (),
        msvc_parents: tuple[Path, ...] = (),
    ) -> bool:
        """Scan the directives and report whether there was an include to search for."""
        return _scan_specs(_iter_include_specs(text), base_dir, current, parents, msvc_parents)

    def _scan_specs(
        specs: Iterable[tuple[str, str]],
        base_dir: Path | None,
        current: Path | None = None,
        parents: tuple[Path, ...] = (),
        msvc_parents: tuple[Path, ...] = (),
    ) -> bool:
        """Scan pre-lexed directives; see :func:`_scan`."""
        nonlocal fallback, consistent
        has_includes = False
        for kind, name in specs:
            has_includes = True
            if kind == "nonliteral" or not name:
                fallback = True
                return True
            if (
                track_msvc
                and msvc_differs_out is not None
                and not msvc_differs_out[0]
                and ("\\" in name or ":" in name or name.startswith("/"))
            ):
                msvc_differs_out[0] = True
            if msvc_include_parents:
                if name.startswith(("\\", "/")) or ":" in name:
                    raise ValueError("unsupported rooted or drive-qualified MSVC include")
                if "\\" in name:
                    name = name.replace("\\", "/")
                    if ".." in _include_path(name).parts:
                        raise ValueError("ambiguous MSVC include path traversal")
            # Quote includes search the including file's directory first,
            # then the /I dirs; angle includes search the /I dirs only.
            if kind == "quote" and base_dir is not None:
                if msvc_include_parents:
                    dirs = list(dict.fromkeys((base_dir, *parents, *include_paths)))
                else:
                    dirs = (
                        deduped_search_dirs
                        if base_dir == source_path
                        else list(dict.fromkeys((base_dir, *search_dirs)))
                    )
                    if (
                        track_msvc
                        and msvc_differs_out is not None
                        and not msvc_differs_out[0]
                        and not (base_dir == source_path and not msvc_parents)
                    ):
                        msvc_dirs = list(dict.fromkeys((base_dir, *msvc_parents, *include_paths)))
                        if dirs != msvc_dirs:
                            msvc_differs_out[0] = True
            else:
                dirs = include_paths
            # Include-next may select any later search root; track them all.
            searches = [[d] for d in dirs] if kind == "next" else [dirs]
            next_found = False
            current_root = -1
            if kind == "next" and current is not None:
                # ``resolved_path`` is lstat-memoized, but still a dict probe +
                # Path alloc per directory per include-next; cache the resolved
                # spelling for this scan (dirs repeat across directives).
                for i, directory in enumerate(dirs):
                    resolved = resolved_search_dirs.get(directory)
                    if resolved is None:
                        resolved = resolved_path(directory)
                        resolved_search_dirs[directory] = resolved
                    if current.is_relative_to(resolved):
                        current_root = i
                        break
            is_simple_name = (
                kind != "next"
                and _find_in_dirs is _REAL_FIND_IN_DIRS
                and lexical is None
                and identities is None
                and "/" not in name
                and "\\" not in name
                and name not in {".", ".."}
            )
            path: Path | None = None if is_simple_name else _include_path(name)
            for index, dirs in enumerate(searches):
                escaped = False
                spelling: list[tuple[str, str]] = []
                earlier: list[Path] | None = [] if shadow is not None and kind != "next" else None
                if is_simple_name:
                    parts_single = (name,)
                    found = None
                    for directory in dirs:
                        found = _walk_include_path(directory, parts_single, lexical=spelling)
                        if found is not None:
                            break
                        if earlier is not None:
                            earlier.append(directory)
                else:
                    assert path is not None
                    found = _find_in_dirs(path, dirs, lexical=spelling, earlier=earlier)
                if (
                    found is None
                    and path is not None
                    and (path.is_absolute() or ".." in path.parts)
                ):
                    # `#include "../../game_types.h"`: _find_in_dirs refuses the
                    # traversal, so resolve it here or the header joins nothing
                    # and its edit never invalidates the entry.
                    found = _resolve_escaping_include(path, dirs, lexical=spelling, earlier=earlier)
                    escaped = found is not None
                    if found is None:
                        # Unresolvable on the host (lives in the toolchain image,
                        # or the tree moved): nothing can pin it, so take the
                        # conservative per-directory fingerprint rather than
                        # cache an entry whose closure is unknown.
                        if shadow is not None:
                            shadow.append(("escape", name, _dirs_strs(dirs)))
                        fallback = True
                        return True
                if found is None:
                    # A new header bumps only its parent's mtime, possibly below
                    # the keyed search dirs. Record the miss: re-checking costs a
                    # few stats and invalidates the memo when it appears mid-run.
                    if kind != "next":
                        misses.append((name, _dirs_strs(dirs)))
                    elif probes is not None:
                        probes.append((name, _dirs_strs(dirs)))
                    continue
                spelled, resolved = spelling[0]
                spelled_path = found if spelled == resolved else Path(spelled)
                if lexical is not None:
                    lexical.append((spelled_path, found))
                current_identity = None
                observed_path = None
                if identities is not None:
                    observed_path = spelled_path
                    current_identity = path_identity(observed_path)
                    if current_identity["resolved"] != resolved:
                        raise ValueError(
                            f"{observed_path}: include identity changed while resolving"
                        )
                    previous = identities.setdefault(observed_path, current_identity)
                    if previous != current_identity:
                        raise ValueError(
                            f"{observed_path}: include identity changed while scanning"
                        )
                if kind == "next" and index > current_root:
                    next_found = True
                if shadow is not None and earlier:
                    shadow.append(("escape" if escaped else "find", name, _dirs_strs(earlier)))
                found_str = resolved
                alias_parent = None
                if shadow is not None:
                    alias_parent = (
                        _include_spelling_parent(spelled, _CALL_REALPATH_CACHE.get())
                        if spelled != resolved
                        else ""
                    )
                    shadow.append(
                        (
                            "escape-winner" if escaped else "winner",
                            name,
                            (spelled, resolved, alias_parent, *_dirs_strs(dirs)),
                        )
                    )
                if os.name == "posix" and spelled.startswith("/") and "\\" not in spelled:
                    parent_str = spelled.rpartition("/")[0] or "/"
                    lexical_parent = parent_path_cache.get(parent_str)
                    if lexical_parent is None:
                        lexical_parent = Path(parent_str)
                        parent_path_cache[parent_str] = lexical_parent
                else:
                    lexical_parent = spelled_path.parent
                    parent_str = os.fspath(lexical_parent)
                next_parents = parents
                if msvc_include_parents and base_dir is not None:
                    next_parents = (base_dir, *(p for p in parents if p != base_dir))
                next_msvc_parents = (
                    (base_dir, *(p for p in msvc_parents if p != base_dir))
                    if track_msvc and base_dir is not None
                    else msvc_parents
                )
                visit = (
                    found_str,
                    parent_str,
                    _dirs_strs(next_parents) if next_parents else (),
                )
                if visit in visited:
                    if (
                        track_msvc
                        and msvc_differs_out is not None
                        and not msvc_differs_out[0]
                        and next_msvc_parents != msvc_parents
                    ):
                        msvc_differs_out[0] = True
                    continue
                visited.add(visit)
                reached.add(found_str)
                hf_cached: tuple[str, tuple[tuple[str, str], ...], bool] | None = None
                before_stat_key: tuple[int, int, int, int] | None = None
                try:
                    before = os.stat(found_str)  # ruff: ignore[os-stat] -- include-scan hot path
                    before_stat_key = (
                        before.st_mtime_ns,
                        before.st_size,
                        before.st_ino,
                        before.st_ctime_ns,
                    )
                    if (
                        contents is None
                        and identities is None
                        and not is_racy_stat(max(before.st_mtime_ns, before.st_ctime_ns))
                    ):
                        hf_key = (found_str, *before_stat_key)
                        with _HEADER_FILE_LOCK:
                            hf_cached = _HEADER_FILE_CACHE.get(hf_key)
                    if hf_cached is not None:
                        after = before
                        raw = b""
                    else:
                        cached_read = read_cache.get(found_str) if read_cache is not None else None
                        if cached_read is not None and cached_read[0] == before_stat_key:
                            after_stat = cached_read[1]
                            raw = cached_read[2]
                            # Re-stat so a race during this scan is still seen.
                            after = os.stat(found_str)  # ruff: ignore[os-stat] -- include-scan hot path
                            if (
                                after.st_mtime_ns,
                                after.st_size,
                                after.st_ino,
                                after.st_ctime_ns,
                            ) != after_stat:
                                if os.name == "posix" and Path.read_bytes is _REAL_PATH_READ_BYTES:
                                    fd = os.open(found_str, os.O_RDONLY)
                                    try:
                                        read_sz = before.st_size + 1
                                        chunk = os.read(fd, read_sz)
                                        if len(chunk) < read_sz:
                                            raw = chunk
                                        else:
                                            chunks = [chunk]
                                            while True:
                                                more = os.read(fd, 65536)
                                                if not more:
                                                    break
                                                chunks.append(more)
                                            raw = b"".join(chunks)
                                    finally:
                                        os.close(fd)
                                else:
                                    raw = found.read_bytes()
                                after = os.stat(found_str)  # ruff: ignore[os-stat] -- include-scan hot path
                        else:
                            if os.name == "posix" and Path.read_bytes is _REAL_PATH_READ_BYTES:
                                fd = os.open(found_str, os.O_RDONLY)
                                try:
                                    read_sz = before.st_size + 1
                                    chunk = os.read(fd, read_sz)
                                    if len(chunk) < read_sz:
                                        raw = chunk
                                    else:
                                        chunks = [chunk]
                                        while True:
                                            more = os.read(fd, 65536)
                                            if not more:
                                                break
                                            chunks.append(more)
                                        raw = b"".join(chunks)
                                finally:
                                    os.close(fd)
                            else:
                                raw = found.read_bytes()
                            after = os.stat(found_str)  # ruff: ignore[os-stat] -- include-walk hot path
                            if read_cache is not None:
                                read_cache[found_str] = (
                                    before_stat_key,
                                    (
                                        after.st_mtime_ns,
                                        after.st_size,
                                        after.st_ino,
                                        after.st_ctime_ns,
                                    ),
                                    raw,
                                )
                except OSError:
                    # The compiler may still read this header and its includes.
                    # Hashing only the stat (or skipping the file) serves an
                    # object compiled against a different closure.  Fall back
                    # for this call and do not memoize the failure.
                    fallback = True
                    consistent = False
                    reached.discard(found_str)
                    return True
                if hf_cached is not None:
                    content_digest, cached_specs, has_time_macro = hf_cached
                    current_observation = (
                        before.st_mtime_ns,
                        before.st_size,
                        before.st_ino,
                        before.st_ctime_ns,
                        content_digest,
                    )
                    if found_str in observed and observed[found_str] != current_observation:
                        consistent = False
                    observed[found_str] = current_observation
                    with _HEADER_TIME_MACRO_LOCK:
                        seen_tm = content_digest in _HEADER_TIME_MACRO_CACHE
                    if not seen_tm:
                        _record_header_time_macro(content_digest, has_time_macro)
                    if not cached_specs:
                        scanned = False
                    else:
                        resolved_lexical_parent = None
                        scanned = _scan_specs(
                            cached_specs,
                            lexical_parent,
                            found,
                            next_parents,
                            next_msvc_parents,
                        )
                    if scanned and (
                        (resolved_lexical_parent or lexical_parent.resolve()) != found.parent
                        if alias_parent is None
                        else alias_parent and _include_path(alias_parent) != found.parent
                    ):
                        _scan_specs(
                            cached_specs,
                            found.parent,
                            found,
                            next_parents,
                            next_msvc_parents,
                        )
                    if fallback:
                        return True
                    continue
                if observed_path is not None and path_identity(observed_path) != current_identity:
                    raise ValueError(f"{observed_path}: include identity changed while reading")
                after_stat_key = (
                    after.st_mtime_ns,
                    after.st_size,
                    after.st_ino,
                    after.st_ctime_ns,
                )
                read_consistent = before_stat_key == after_stat_key
                if not read_consistent:
                    consistent = False
                content_digest = hashlib.sha256(raw).hexdigest()
                with _HEADER_TIME_MACRO_LOCK:
                    cached_tm = _HEADER_TIME_MACRO_CACHE.get(content_digest)
                if cached_tm is None:
                    has_time_macro = _TIME_VARYING_RE.search(raw) is not None
                    _record_header_time_macro(content_digest, has_time_macro)
                else:
                    has_time_macro = cached_tm
                current_observation = (
                    after.st_mtime_ns,
                    after.st_size,
                    after.st_ino,
                    after.st_ctime_ns,
                    content_digest,
                )
                if found_str in observed and observed[found_str] != current_observation:
                    consistent = False
                observed[found_str] = current_observation
                if contents is not None:
                    if found_str in contents and contents[found_str] != raw:
                        consistent = False
                    contents[found_str] = raw
                # Apply the include scanner's guards before decoding large leaves.
                # A splice can form the keyword through either a backslash or a trigraph.
                header_specs: tuple[tuple[str, str], ...] | None = None
                if (b"include" not in raw and b"??" not in raw and b"\\" not in raw) or (
                    b"#" not in raw and b"??=" not in raw and b"%:" not in raw
                ):
                    header_specs = ()
                    scanned = False
                else:
                    # utf-8-sig semantics on top of surrogateescape: a BOM is
                    # framing, not a leading U+FEFF code point.  Decoded as plain
                    # utf-8 it survives ``lstrip()`` (U+FEFF is not whitespace),
                    # so ``_scan_include_specs`` never sees a first-line
                    # ``#include`` in a BOM header and the closure drops it (the
                    # same miss ``read_source_text`` avoids for sources).
                    # ``utf-8-sig`` alone would reject legacy bytes; strip one
                    # BOM explicitly, then surrogateescape the rest as before.
                    header_text = (raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw).decode(
                        "utf-8", errors="surrogateescape"
                    )
                    # Lazy: resolve only when a branch below needs it. A header whose
                    # parent cannot alias back (identities is None and alias_parent set)
                    # never resolves; resolving unconditionally here broke that saving.
                    resolved_lexical_parent = None
                    # One pass over the header: materialize its specs once so the
                    # ambiguity probe and ``_scan`` below share one lexical scan.
                    # Re-iterating above rescanned (mask + scan) every >256K header
                    # a second time; memo hits only saved the small ones.
                    header_specs = tuple(_iter_include_specs(header_text))
                    if (
                        identities is not None
                        and (resolved_lexical_parent := lexical_parent.resolve()) != found.parent
                        and any(kind in {"quote", "next"} for kind, _ in header_specs)
                    ):
                        raise ValueError(f"{spelled_path}: ambiguous symlinked include parent")
                if (
                    read_consistent
                    and contents is None
                    and identities is None
                    and header_specs is not None
                    and not is_racy_stat(max(after.st_mtime_ns, after.st_ctime_ns))
                ):
                    hf_key = (found_str, *after_stat_key)
                    with _HEADER_FILE_LOCK:
                        if (
                            hf_key not in _HEADER_FILE_CACHE
                            and len(_HEADER_FILE_CACHE) >= _HEADER_FILE_CACHE_MAX
                        ):
                            _HEADER_FILE_CACHE.pop(next(iter(_HEADER_FILE_CACHE)))
                        _HEADER_FILE_CACHE[hf_key] = (
                            content_digest,
                            header_specs,
                            has_time_macro,
                        )
                scanned = False
                if header_specs:
                    scanned = _scan_specs(
                        header_specs,
                        lexical_parent,
                        found,
                        next_parents,
                        next_msvc_parents,
                    )
                if scanned and (
                    (resolved_lexical_parent or lexical_parent.resolve()) != found.parent
                    if alias_parent is None
                    else alias_parent and _include_path(alias_parent) != found.parent
                ):
                    if header_specs is not None:
                        _scan_specs(
                            header_specs, found.parent, found, next_parents, next_msvc_parents
                        )
                    else:
                        _scan(header_text, found.parent, found, next_parents, next_msvc_parents)
                if fallback:
                    return True
            if kind == "next" and not next_found:
                misses.append((name, include_dirs[current_root + 1 :]))
        return has_includes

    dir_tok = _CALL_DIR_CACHE.set({}) if _CALL_DIR_CACHE.get() is None else None
    rp_tok = _CALL_REALPATH_CACHE.set({}) if _CALL_REALPATH_CACHE.get() is None else None
    try:
        if source_specs is not None:
            _scan_specs(source_specs, source_path)
        else:
            _scan(source_content, source_path)
    finally:
        if dir_tok is not None:
            _CALL_DIR_CACHE.reset(dir_tok)
        if rp_tok is not None:
            _CALL_REALPATH_CACHE.reset(rp_tok)
    paths = tuple(sorted(reached))
    stats = tuple(observed.get(p, (-1, -1, -1, -1, "unreadable")) for p in paths)
    return paths, fallback, stats, consistent


def _header_key_entries(
    paths: tuple[str, ...],
    source_dir: str | None,
    include_dirs: list[str],
    *,
    digests: dict[str, str] | None = None,
    _resolved_paths: bool = False,
) -> list[tuple[int, str, str]]:
    """Map resolved header paths to sorted ``(anchor, rel_path, content_sha256)``.

    *anchor* is the zero-based index of the first matching search directory.
    The source directory, if given, precedes the include directories. An
    unanchored header uses its basename and anchor 0. The stored digest hashes
    the anchors, relative paths and freshly read content digests. File stats
    revalidate reads without entering the portable ``headers_hash``.
    A file that vanishes mid-run gets the ``"unreadable"`` sentinel, so its key
    differs from both a present and a never-existing file and the compile
    misses.
    """
    entries: list[tuple[int, str, str]] = []
    if os.name == "posix" and _resolved_paths and digests is not None:
        # Paths from scan_include_closure are already canonical realpaths on POSIX;
        # string prefix checks avoid per-header Path construction and lstat walks.
        rp_cache = _CALL_REALPATH_CACHE.get()
        resolved_str_anchors: dict[str, str] = {}
        anchor_prefixes: list[tuple[int, str, str]] = []
        raw_anchors = [source_dir, *include_dirs] if source_dir else include_dirs
        for idx, d in enumerate(raw_anchors):
            a_str = resolved_str_anchors.get(d)
            if a_str is None:
                if rp_cache is not None:
                    with _CALL_WALK_CACHE_LOCK:
                        a_str = rp_cache.get(d)
                if a_str is None:
                    a_str = str(resolved_path(_include_path(d)))
                resolved_str_anchors[d] = a_str
            anchor_prefixes.append((idx, a_str, a_str if a_str.endswith("/") else a_str + "/"))
        for p_str in paths:
            anchor_idx = 0
            rel = ""
            for idx, a_str, prefix in anchor_prefixes:
                if p_str.startswith(prefix):
                    rel = p_str[len(prefix) :]
                    anchor_idx = idx
                    break
                if p_str == a_str:
                    rel = "."
                    anchor_idx = idx
                    break
            else:
                slash = p_str.rfind("/")
                rel = p_str[slash + 1 :] if slash >= 0 else p_str
            entries.append((anchor_idx, rel, digests[p_str]))
        entries.sort()
        return entries

    resolved_anchors: dict[str, Path] = {}
    anchors: list[Path] = []
    if source_dir:
        ra = resolved_path(Path(source_dir))
        resolved_anchors[source_dir] = ra
        anchors.append(ra)
    for d in include_dirs:
        ra = resolved_anchors.get(d)
        if ra is None:
            ra = resolved_path(Path(d))
            resolved_anchors[d] = ra
        anchors.append(ra)

    is_relative_to = path_is_relative_to if os.name == "posix" else Path.is_relative_to
    for p_str in paths:
        p = resolved_path(Path(p_str))
        rel = p.name
        anchor_idx = 0
        for idx, anchor in enumerate(anchors):
            if is_relative_to(p, anchor):
                rel = p.relative_to(anchor).as_posix()
                anchor_idx = idx
                break
        try:
            digest = digests[p_str] if digests is not None else sha256_file(p)
        except OSError:
            # Omitting the header makes this key identical to one where the
            # file does not exist, so a .obj compiled before the read failure
            # is served from cache.  "unreadable" is not a hex digest, so the
            # marker cannot collide with a real entry.
            entries.append((anchor_idx, rel, "unreadable"))
            continue
        entries.append((anchor_idx, rel, digest))
    return sorted(entries)


def dir_fingerprint_hash(source_dir: str | None, include_dirs: list[str]) -> str:
    """Conservative whole-directory header fingerprint (ccache-style).

    Covers *source_dir* as well as the ``/I`` dirs: quote includes search it
    first, so leaving it out would miss an edit to a source-local header.
    """
    h = hashlib.sha256()
    for d in [source_dir, *include_dirs] if source_dir else include_dirs:
        h.update(include_fingerprint(d).encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


#: Digest for a translation unit with no header dependencies.  Never ``""`` —
#: the verify cache uses ``""`` to mark legacy entries (written before
#: per-entry header tracking) for a one-time re-verify, so a current entry's
#: no-deps fingerprint must be a non-empty, stable value.
_NO_DEPS_HASH = hashlib.sha256(b"").hexdigest()

#: Predefined macros whose expansion reads the build clock (and zone):
#: the same source yields different objects on different days/hosts.
_TIME_VARYING_RE = re.compile(rb"__(?:DATE|TIME|TIMESTAMP)__")

#: Content-addressed cache: ``sha256(raw).hexdigest() -> has_time_macros``.
#: Keyed by the cryptographic digest already observed in ``scan_include_closure``,
#: so hits are race-free and eliminate 2x-4x unmemoized full-closure rescans on
#: warm ``compile_cache_key`` calls.
_HEADER_TIME_MACRO_CACHE: dict[str, bool] = {}
_HEADER_TIME_MACRO_LOCK = threading.Lock()
_HEADER_TIME_MACRO_MAX = 16384


def _record_header_time_macro(content_digest: str, has_macro: bool) -> None:
    with _HEADER_TIME_MACRO_LOCK:
        if (
            content_digest not in _HEADER_TIME_MACRO_CACHE
            and len(_HEADER_TIME_MACRO_CACHE) >= _HEADER_TIME_MACRO_MAX
        ):
            _HEADER_TIME_MACRO_CACHE.pop(next(iter(_HEADER_TIME_MACRO_CACHE)))
        _HEADER_TIME_MACRO_CACHE[content_digest] = has_macro


def _resolved_carries_time_macros(
    text: str,
    source_dir: str | None,
    include_dirs: tuple[str, ...],
    *,
    pre_resolved: tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None] | None = None,
    check_msvc: bool = True,
) -> bool:
    """Check whether any header reached from *text* carries a time macro.

    Uses the memoized closure from :func:`_resolve_include_paths_with_stats`
    (or *pre_resolved* when the caller just validated the same closure) and
    looks up each reached header's SHA-256 content digest in
    ``_HEADER_TIME_MACRO_CACHE``. Falls back to a direct
    ``scan_include_closure(..., contents=...)`` read only when a digest has
    not yet been seen in this process (e.g. warmed from disk).
    """
    rescan = False
    if pre_resolved is not None:
        fallback, observed = pre_resolved
    else:
        try:
            _paths, fallback, observed = _resolve_include_paths_with_stats(
                text, source_dir, include_dirs, check_msvc=check_msvc
            )
        except ValueError:
            fallback, observed, rescan = False, None, True
    if not rescan:
        if fallback or observed is None:
            return True
        with _HEADER_TIME_MACRO_LOCK:
            for obs in observed:
                cached = _HEADER_TIME_MACRO_CACHE.get(obs[4])
                if cached is True:
                    return True
                if cached is None:
                    rescan = True
        if not rescan:
            return False
    modes = (False, True) if check_msvc else (False,)
    for msvc_parents in modes:
        contents: dict[str, bytes] = {}
        _scan_paths, scan_fallback, _stats, consistent = scan_include_closure(
            text,
            source_dir,
            include_dirs,
            contents=contents,
            msvc_include_parents=msvc_parents,
        )
        if scan_fallback or not consistent:
            return True
        if any(_TIME_VARYING_RE.search(data) for data in contents.values()):
            return True
    return False


def _closure_carries_time_macros(
    source_content: str,
    source_dir: str | None,
    include_dirs: list[str],
    cflags: list[str],
    *,
    pre_resolved: tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None] | None = None,
    pre_resolved_forced: tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None]
    | None = None,
    forced_directives: list[str] | None = None,
    has_forced_directives: bool = True,
    flags_style: str | None = None,
    forced_msvc_safe: bool = False,
) -> bool:
    """Whether any reached or forced header text carries a time macro.

    Reuses the validated closure observations from ``_resolve_include_paths_with_stats``
    and content-addressed SHA-256 digests so warm ``compile_cache_key`` calls
    do not re-read headers from disk. A fallback closure (nonliteral include,
    directory fingerprint) never proves absence, so it counts as carrying:
    salting is the safe answer when the reached set is unknown.
    """
    if "__" in source_content and _TIME_VARYING_RE.search(
        source_content.encode("utf-8", "surrogateescape")
    ):
        return True
    check_msvc = flags_style != "posix"
    inc_tuple = tuple(include_dirs)
    if _resolved_carries_time_macros(
        source_content, source_dir, inc_tuple, pre_resolved=pre_resolved, check_msvc=check_msvc
    ):
        return True
    if not has_forced_directives:
        return False
    # Forced includes (/FI, -include) are not part of the source closure;
    # scan their closure the same way when any are present.
    directives = (
        forced_directives if forced_directives is not None else _forced_include_directives(cflags)
    )
    if directives is None:
        return True
    if not directives:
        return False
    ftm_cache = _CALL_FORCED_TIME_MACRO_CACHE.get()
    ftm_key = (tuple(directives), source_dir, inc_tuple, check_msvc)
    if ftm_cache is not None:
        with _CALL_WALK_CACHE_LOCK:
            hit = ftm_cache.get(ftm_key)
        if hit is not None:
            return hit
    result = _resolved_carries_time_macros(
        "\n".join(directives),
        source_dir,
        inc_tuple,
        pre_resolved=pre_resolved_forced if (not check_msvc or forced_msvc_safe) else None,
        check_msvc=check_msvc,
    )
    if ftm_cache is not None and not result and pre_resolved_forced is not None:
        fb_f, obs_f = pre_resolved_forced
        if (
            not fb_f
            and obs_f is not None
            and all(obs[0] >= 0 and not is_racy_stat(max(obs[0], obs[3])) for obs in obs_f)
        ):
            with _CALL_WALK_CACHE_LOCK:
                ftm_cache[ftm_key] = False
    return result


#: Flag prefixes that inject a header the source never ``#include``s:
#: MSVC ``/FI`` (also spelled ``-FI``), GCC/Clang ``-include`` /
#: ``--include`` / ``-imacros``, Watcom ``-fi=``.  Case-sensitive: MSVC
#: ``/Fi`` names the preprocessor output file instead.
FORCE_INCLUDE_PREFIXES = ("/FI", "-FI", "-include", "--include", "-imacros", "-fi=")


def _forced_include_directives(cflags: list[str]) -> list[str] | None:
    """Return ``#include`` lines for forced-include flags, or ``None`` if unsafe."""
    directives: list[str] = []
    prefixes = FORCE_INCLUDE_PREFIXES
    flags = iter(cflags)
    for flag in flags:
        if not flag.startswith(prefixes) or flag.startswith("-include-pch"):
            continue
        prefix = next(p for p in prefixes if flag.startswith(p))
        name = flag[len(prefix) :].removeprefix("=") or next(flags, "")
        if not name or any(ch in name for ch in '"\n\r'):
            return None
        directives.append(f'#include "{name}"')
    return directives


def _hash_header_entries(
    paths: tuple[str, ...],
    stats: tuple[tuple[int, int, int, int, str], ...],
    source_dir: str | None,
    include_dirs: list[str],
) -> str:
    """SHA-256 over anchor index, relative path, and content digest for *paths*."""
    digests = {path: stat[-1] for path, stat in zip(paths, stats, strict=True)}
    h = hashlib.sha256()
    for anchor_idx, rel, content_digest in _header_key_entries(
        paths, source_dir, include_dirs, digests=digests, _resolved_paths=True
    ):
        h.update(
            f"{anchor_idx}\0{rel}\0{content_digest}\0".encode("utf-8", errors="surrogateescape")
        )
    return h.hexdigest()


# ``(header paths, source dir, include dirs, dir lstats, header stats)`` ->
# digest.  Every translation unit that reaches the same headers asks for the
# same digest, and building it resolves each anchor. A hit re-reads reached
# headers and checks directory identities before reusing the resolved digest.
_HEADER_DIGESTS_MAX = 256
_HEADER_DIGESTS: BoundedLRU[tuple[object, ...], str] = BoundedLRU(_HEADER_DIGESTS_MAX)


def _path_stat_id(path: str) -> tuple[int, int, int, int]:
    """Return mtime, size, inode and change time, or a missing marker.

    ``os.stat`` rather than ``Path.stat``: this re-check runs once per
    translation unit, and building a ``Path`` for it was the digest's cost.
    Symlinks are not followed: a retargeted include directory must miss the
    digest even when the old directory it named is untouched.
    """
    try:
        st = os.stat(path, follow_symlinks=False)  # ruff: ignore[os-stat] -- include-walk hot path, no Path per stat
    except OSError:
        return (-1, -1, -1, -1)
    return (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)


def _header_digest_ident(
    paths: tuple[str, ...], source_dir: str | None, include_dirs: tuple[str, ...]
) -> tuple[object, ...]:
    """Identity of one header digest: paths plus the stats that feed it.

    Include dirs are ``lstat``'d so a symlink retarget misses even when the
    old header file is untouched. Reached headers are read and hashed so an
    edit of the file the symlink names misses even with preserved timestamps.
    """
    return (
        paths,
        source_dir,
        include_dirs,
        None if source_dir is None else _path_stat_id(source_dir),
        tuple(_path_stat_id(directory) for directory in include_dirs),
        _header_stats(paths),
    )


def header_dependency_hash(
    source_content: str,
    source_dir: str | None,
    include_dirs: list[str],
    *,
    flags_style: str | None = None,
) -> str:
    """SHA-256 over the translation unit's reached-header dependencies.

    Resolves the transitive ``#include`` closure of *source_content* and
    hashes each reached header's search anchor, relative path and content
    digest in sorted order.  An edit to a reached header changes the digest;
    an edit to an unreached header does not, and neither do mtime, inode or
    change time, so the value stored as ``headers_hash`` in committed metadata
    is the same on every clone. Falls back to directory fingerprints for
    nonliteral directives and unresolved absolute or parent-relative includes.
    Returns :data:`_NO_DEPS_HASH` for a unit with no header dependencies
    (never ``""`` — the verify cache reserves ``""`` for legacy entries).

    Repeated calls reuse the digest only after re-reading the reached header
    contents and checking the include-directory identities.

    Shared by the compile-cache key and the verify-cache per-entry guard, so
    both caches invalidate on exactly the same header dependency.
    """
    digest, _closure = _header_dependency_hash_with_closure(
        source_content, source_dir, include_dirs, flags_style=flags_style
    )
    return digest


def _persisted_include_specs(text: str) -> tuple[tuple[str, str], ...]:
    """:func:`include_specs` of *text*, reused across runs through the closure sidecar.

    Entries are keyed ``specs:<sha256 of text>``; the sidecar's version stamp
    covers this module's source, so a scanner change retires them.
    """
    disk = _INCLUDE_CLOSURE_DISK.get()
    if disk is None:
        return tuple(include_specs(text))
    entries, used = disk
    key = "specs:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    with _INCLUDE_CLOSURE_DISK_LOCK:
        raw = entries.get(key)
    if isinstance(raw, list) and all(
        type(item) is list and len(item) == 2 and type(item[0]) is str and type(item[1]) is str
        for item in raw
    ):
        with _INCLUDE_CLOSURE_DISK_LOCK:
            used[key] = raw
        return tuple((kind, name) for kind, name in raw)
    specs = tuple(include_specs(text))
    with _INCLUDE_CLOSURE_DISK_LOCK:
        used[key] = [[kind, name] for kind, name in specs]
    return specs


def _header_dependency_hash_with_closure(
    source_content: str,
    source_dir: str | None,
    include_dirs: list[str],
    *,
    flags_style: str | None = None,
) -> tuple[str, tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None]]:
    """Compute :func:`header_dependency_hash` and return ``(digest, (fallback, observed))``."""
    inc_tuple = tuple(include_dirs)
    dep_cache = _CALL_DEP_HASH_CACHE.get()
    dep_key: tuple[tuple[tuple[str, str], ...], str | None, tuple[str, ...], str | None] | None = (
        None
    )
    specs: tuple[tuple[str, str], ...] | None = None
    if dep_cache is not None:
        specs = _persisted_include_specs(source_content)
        if not any(kind == "nonliteral" for kind, _ in specs):
            dep_key = (specs, source_dir, inc_tuple, flags_style)
            with _CALL_WALK_CACHE_LOCK:
                hit = dep_cache.get(dep_key)
            if hit is not None:
                return hit
    check_msvc = flags_style != "posix"
    rp_token = _CALL_REALPATH_CACHE.set({}) if _CALL_REALPATH_CACHE.get() is None else None
    dl_local: dict[str, tuple[os.stat_result, bool]] | None = _CALL_DIR_LSTATS.get()
    dl_token = None
    if dl_local is None:
        dl_local = {}
        dl_token = _CALL_DIR_LSTATS.set(dl_local)
    try:
        paths, fallback, observed = _resolve_include_paths_with_stats(
            source_content, source_dir, inc_tuple, check_msvc=check_msvc, pre_specs=specs
        )
        if fallback:
            return dir_fingerprint_hash(source_dir, include_dirs), (True, observed)
        if not paths:
            res_empty: tuple[
                str, tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None]
            ] = (
                _NO_DEPS_HASH,
                (False, observed),
            )
            if dep_cache is not None and dep_key is not None:
                with _CALL_WALK_CACHE_LOCK:
                    dep_cache[dep_key] = res_empty
            return res_empty
        stats = observed if observed is not None else _header_stats(paths)
        dir_stat_ids: dict[str, tuple[int, int, int, int]] = {}
        src_stat_id: tuple[int, int, int, int] | None = None
        if source_dir is not None:
            lstat_entry = dl_local.get(source_dir)
            if lstat_entry is not None:
                lst = lstat_entry[0]
                src_stat_id = (lst.st_mtime_ns, lst.st_size, lst.st_ino, lst.st_ctime_ns)
            else:
                src_stat_id = _path_stat_id(source_dir)
            dir_stat_ids[source_dir] = src_stat_id
        inc_stat_ids_list: list[tuple[int, int, int, int]] = []
        for directory in inc_tuple:
            d_stat = dir_stat_ids.get(directory)
            if d_stat is None:
                lstat_entry = dl_local.get(directory)
                if lstat_entry is not None:
                    lst = lstat_entry[0]
                    d_stat = (lst.st_mtime_ns, lst.st_size, lst.st_ino, lst.st_ctime_ns)
                else:
                    d_stat = _path_stat_id(directory)
                dir_stat_ids[directory] = d_stat
            inc_stat_ids_list.append(d_stat)
        ident = (
            paths,
            source_dir,
            inc_tuple,
            src_stat_id,
            tuple(inc_stat_ids_list),
            stats,
        )
        cached = _HEADER_DIGESTS.get(ident)
        if cached is not None:
            res_hit: tuple[str, tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None]] = (
                cached,
                (False, stats),
            )
            if (
                dep_cache is not None
                and dep_key is not None
                and all(obs[0] >= 0 and not is_racy_stat(max(obs[0], obs[3])) for obs in stats)
            ):
                with _CALL_WALK_CACHE_LOCK:
                    dep_cache[dep_key] = res_hit
            return res_hit
        # Reuse the digests just read for the identity: re-reading each header in
        # _header_key_entries hashed the same bytes twice on every cache miss.
        # The trailing-stat guard below still confirms nothing moved.
        digest = _hash_header_entries(paths, stats, source_dir, include_dirs)
        # A stat that moved while the digest was built belongs to the new file.
        # Storing it under the old identity would replay the new digest after a
        # restore of the old bytes. Skipped when the stats came from a closure
        # validated moments earlier: re-hashing every header to confirm nothing
        # moved costs a full read pass per digest miss for a window the
        # validation already bracketed.
        if observed is None and _header_digest_ident(paths, source_dir, inc_tuple) != ident:
            return digest, (False, stats)
        _HEADER_DIGESTS.put(ident, digest)
        res_new: tuple[str, tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None]] = (
            digest,
            (False, stats),
        )
        if (
            dep_cache is not None
            and dep_key is not None
            and all(obs[0] >= 0 and not is_racy_stat(max(obs[0], obs[3])) for obs in stats)
        ):
            with _CALL_WALK_CACHE_LOCK:
                dep_cache[dep_key] = res_new
        return res_new
    finally:
        if dl_token is not None:
            _CALL_DIR_LSTATS.reset(dl_token)
        if rp_token is not None:
            _CALL_REALPATH_CACHE.reset(rp_token)


def _forced_include_fingerprint_with_closure(
    source_content: str, cflags: list[str], source_dir: str | None, include_dirs: list[str]
) -> tuple[
    str | None,
    list[str] | None,
    tuple[bool, tuple[tuple[int, int, int, int, str], ...] | None] | None,
    bool,
]:
    """Pin forced headers and return ``(digest, directives, closure_obs, msvc_safe)``."""
    directives = _forced_include_directives(cflags)
    if directives is None:
        return os.urandom(32).hex(), None, None, False
    if not directives:
        return None, [], None, True

    # POSIX forced includes look in the compiler working directory before
    # the include path. The staged working directory has no project headers.
    # A header absent on the host (<windows.h> in the toolchain image) is
    # pinned by the toolchain id, as in header_dependency_hash.
    inc_tuple = tuple(include_dirs)
    forced_cache = _CALL_FORCED_FP_CACHE.get()
    fc_key = (tuple(directives), source_dir, inc_tuple)
    if forced_cache is not None:
        with _CALL_WALK_CACHE_LOCK:
            fc_hit = forced_cache.get(fc_key)
        if fc_hit is not None:
            if any(kind == "nonliteral" for kind, _ in include_specs(source_content)):
                return os.urandom(32).hex(), directives, fc_hit[1], False
            return fc_hit[0], directives, fc_hit[1], False
    paths, fallback, observed = _resolve_include_paths_with_stats(
        "\n".join(directives), source_dir, inc_tuple, check_msvc=False
    )
    obs_pair = (fallback, observed)
    if observed is None:
        return os.urandom(32).hex(), directives, obs_pair, False
    if fallback:
        return dir_fingerprint_hash(source_dir, include_dirs), directives, obs_pair, False
    # A forced header can define a macro used as a later include operand.
    # That closure is unknown to the literal scanner and cannot be cached.
    if any(kind == "nonliteral" for kind, _ in include_specs(source_content)):
        return os.urandom(32).hex(), directives, obs_pair, False
    if not paths:
        if forced_cache is not None:
            with _CALL_WALK_CACHE_LOCK:
                forced_cache[fc_key] = (_NO_DEPS_HASH, obs_pair)
        return _NO_DEPS_HASH, directives, obs_pair, False
    # A closure of leaf headers with no backslash/drive/absolute spelling
    # resolves identically under MSVC parent-stack rules, so the caller's
    # time-macro check can reuse obs_pair without re-resolving.
    msvc_safe = False
    if len(paths) == len(observed) and not any(
        "\\" in d or ":" in d or d.startswith('#include "/') for d in directives
    ):
        with _HEADER_FILE_LOCK:
            msvc_safe = all(
                (hf := _HEADER_FILE_CACHE.get((p, obs[0], obs[1], obs[2], obs[3]))) is not None
                and not hf[1]
                for p, obs in zip(paths, observed, strict=True)
            )
    ident = (
        paths,
        source_dir,
        inc_tuple,
        None if source_dir is None else _path_stat_id(source_dir),
        tuple(_path_stat_id(directory) for directory in inc_tuple),
        observed,
    )
    cached = _HEADER_DIGESTS.get(ident)
    if cached is not None:
        if forced_cache is not None and all(
            obs[0] >= 0 and not is_racy_stat(max(obs[0], obs[3])) for obs in observed
        ):
            with _CALL_WALK_CACHE_LOCK:
                forced_cache[fc_key] = (cached, obs_pair)
        return cached, directives, obs_pair, msvc_safe
    digest = _hash_header_entries(paths, observed, source_dir, include_dirs)
    _HEADER_DIGESTS.put(ident, digest)
    if forced_cache is not None and all(
        obs[0] >= 0 and not is_racy_stat(max(obs[0], obs[3])) for obs in observed
    ):
        with _CALL_WALK_CACHE_LOCK:
            forced_cache[fc_key] = (digest, obs_pair)
    return digest, directives, obs_pair, msvc_safe


def forced_include_fingerprint(
    source_content: str, cflags: list[str], source_dir: str | None, include_dirs: list[str]
) -> str | None:
    """Pin forced headers and their closure, or return a one-use fingerprint."""
    return _forced_include_fingerprint_with_closure(
        source_content, cflags, source_dir, include_dirs
    )[0]


def compile_cache_key(
    source_content: str,
    source_filename: str,
    cflags: list[str],
    include_dirs: list[str],
    toolchain_id: str,
    source_ext: str = ".c",
    source_dir: str | None = None,
    *,
    flags_style: str | None = None,
    arg_style: str | None = None,
) -> str:
    """Compute a SHA-256 cache key from compilation inputs.

    All inputs that affect the ``.obj`` output must be included:

    - **source_content** — the actual C code (not the file path)
    - **source_filename** — the filename the compiler sees (affects
      ``__FILE__`` expansion); use the basename, not a temp path
    - **cflags** — all compiler flags in order (base + user + include),
      hashed exactly as given.
    - **include_dirs** — ordered list of ``/I`` directory paths.  The
      source's ``#include`` closure is resolved against them (plus
      *source_dir* for quote includes) and each **reached** header is
      fingerprinted individually (see :func:`header_dependency_hash`), so
      editing a header invalidates exactly the entries that reach it.
      Forced headers are fingerprinted separately. Non-literal
      ``#include`` directives fall back to whole-directory fingerprints.
    - **toolchain_id**: compiler identity.  Local images use
      ``<image tag>@sha256:<64 hex>`` (``compile._toolchain_cache_id``).
      Image-less plugin toolchains use ``native:<name>@<64 hex>``.
      Callers skip the cache when that identity is missing.
    - **source_ext** — file extension (``.c``, ``.cpp``)
    - **source_dir** — directory of the real source file (quote-include
      search anchor; may be ``None`` when compiling a bare source string)
    - **arg_style** — the invocation dialect (``effective_arg_style``):
      it rewrites the emitted flags (``-I`` vs ``/I``, ``-c``/``-o`` vs
      ``/Fo``) without changing ``cflags`` or ``toolchain_id``, so two
      specs over one image must not share an entry.
    - **source_date_epoch** (read here from the environment via
      :func:`rebrew.config.source_date_epoch`, not a parameter):
      the validated build epoch is passed into the compiler environment and
      can change the bytes it emits, so it is hashed here.

    Returns a 64-char hex digest string.

    .. note:: Callers must include any ``base_cflags`` in the *cflags* list —
       this function does not automatically prepend them.
       :func:`rebrew.compiler.compile.effective_compile_flags` is the
       helper that prepends the project ``base_cflags`` for callers.
    """
    h = hashlib.sha256()
    h.update(f"v{CACHE_SCHEMA_VERSION}\0".encode())
    # Source digest memoized per string (see source_digest) — the running
    # hash consumes the digest's hex form, not the raw source.
    h.update(source_digest(source_content).encode())
    h.update(f"\0filename={source_filename}\0".encode("utf-8", errors="surrogateescape"))
    h.update(f"\0ext={source_ext}\0".encode("utf-8", errors="surrogateescape"))
    # Flags and include dirs are separated by \0 to prevent collisions (e.g.
    # "flag1 flag2" != "flag1flag2").  This assumes none of the inputs contain
    # embedded NUL bytes, which is safe because MSVC flags, filenames, and C
    # source are NUL-free text.
    h.update(f"\0cflags={chr(0).join(cflags)}\0".encode("utf-8", errors="surrogateescape"))
    h.update(f"\0includes={chr(0).join(include_dirs)}\0".encode("utf-8", errors="surrogateescape"))
    # Share one per-call directory/realpath/header-stat cache across header
    # closure, forced-include resolution, and time-macro checks.
    dir_token = _CALL_DIR_CACHE.set({}) if _CALL_DIR_CACHE.get() is None else None
    rp_token = _CALL_REALPATH_CACHE.set({}) if _CALL_REALPATH_CACHE.get() is None else None
    stats_token = (
        _CALL_HEADER_STATS_CACHE.set({}) if _CALL_HEADER_STATS_CACHE.get() is None else None
    )
    walk_token = _CALL_WALK_RESULT_CACHE.set({}) if _CALL_WALK_RESULT_CACHE.get() is None else None
    try:
        headers, closure_obs = _header_dependency_hash_with_closure(
            source_content, source_dir, include_dirs, flags_style=flags_style
        )
        forced, forced_dirs, forced_obs, forced_msvc_safe = (
            _forced_include_fingerprint_with_closure(
                source_content, cflags, source_dir, include_dirs
            )
        )
        h.update(f"\0headers={headers}\0forced={forced or ''}\0".encode())
        h.update(
            f"\0toolchain={toolchain_id}\0arg_style={arg_style or ''}\0".encode(
                "utf-8", errors="surrogateescape"
            )
        )
        from rebrew.config import source_date_epoch

        epoch = source_date_epoch()
        h.update(f"\0source_date_epoch={epoch}\0".encode())
        if epoch is None and _closure_carries_time_macros(
            source_content,
            source_dir,
            include_dirs,
            cflags,
            pre_resolved=closure_obs,
            pre_resolved_forced=forced_obs,
            forced_directives=forced_dirs,
            has_forced_directives=forced_dirs != [],
            flags_style=flags_style,
            forced_msvc_safe=forced_msvc_safe,
        ):
            # ``__DATE__``/``__TIME__``/``__TIMESTAMP__`` expand from the build
            # clock (and, for ``__DATE__``, the host zone), so the same source
            # compiles to different bytes on different days and machines. With
            # no pinned epoch a stable key would serve the first compile's
            # bytes forever, making verdicts depend on cache age and host TZ.
            # Salt the key per call (the ``forced_include_fingerprint``
            # precedent) so such a unit never hits; publishing under the
            # unique key is inert. The scan covers the reached-header closure
            # and any forced includes, so a macro defined in a header salts
            # exactly like one written in the source.
            h.update(os.urandom(32))
    finally:
        if walk_token is not None:
            _CALL_WALK_RESULT_CACHE.reset(walk_token)
        if stats_token is not None:
            _CALL_HEADER_STATS_CACHE.reset(stats_token)
        if rp_token is not None:
            _CALL_REALPATH_CACHE.reset(rp_token)
        if dir_token is not None:
            _CALL_DIR_CACHE.reset(dir_token)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Module-level cache registry (avoids re-opening SQLite on every call)
# ---------------------------------------------------------------------------

_caches: dict[
    tuple[str, str, int, int], tuple[Callable[[Path, int], CacheBackend], CacheBackend]
] = {}
_caches_lock = threading.Lock()
_unclosed_caches: list[CacheBackend] = []
_UNCLOSED_CACHES_MAX = 32
#: Cap open backends so a long-lived process that touches many project roots
#: does not retain every diskcache SQLite handle until atexit.
_CACHES_MAX = 8
#: atexit close armed once, with the first opened backend (registering at
#: import would run work at module load before any cache exists).
_CACHES_ATEXIT_REGISTERED = False


def get_compile_cache(
    project_root: Path,
    backend: str = DEFAULT_CACHE_BACKEND,
    size_limit: int = _DEFAULT_SIZE_LIMIT,
) -> CacheBackend:
    """Return a shared cache instance for a project root and backend.

    The diskcache backend stores at ``{project_root}/.rebrew/compile_cache/``.
    Multiple calls with the same ``(root, backend, size_limit)`` and factory
    return the same instance. A replacement factory gets a new instance;
    outstanding users retain the previous instance until eviction or shutdown.

    Args:
        project_root: The project root (cache namespace).
        backend: Name of a registered cache backend (``[cache] backend`` in
            rebrew-project.toml; default ``diskcache``).
        size_limit: On-disk cap in bytes; entries are LRU-evicted past it.
            Comes from ``[cache] size_limit_mib`` (see
            :attr:`rebrew.config.ProjectConfig.cache_size_limit`).  Part of
            the instance key because the cap is fixed when the store opens —
            a second caller asking for a different one gets its own handle
            rather than silently sharing the first cap.

    Raises:
        ValueError: When *backend* is not a registered backend.

    """
    with _CACHE_BACKENDS_LOCK:
        factory = _CACHE_BACKENDS.get(backend)
    if factory is None:
        raise ValueError(
            f"unknown cache backend {backend!r} (known: {available_cache_backends()}); "
            f"set [cache] backend in rebrew-project.toml"
        )
    cache_dir = str((project_root / ".rebrew" / "compile_cache").resolve())
    # Retain the factory beside its instance so its id cannot be reused.
    key = (backend, cache_dir, size_limit, id(factory))

    def reuse() -> CacheBackend | None:
        """Look up and refresh an existing instance while the pool lock is held."""
        entry = _caches.get(key)
        if entry is not None:
            _, existing = entry
            if not existing.is_open():
                del _caches[key]
            else:
                # Refresh insertion order so repeated use is not FIFO-evicted.
                del _caches[key]
                _caches[key] = entry
                return existing
        return None

    with _caches_lock:
        if (existing := reuse()) is not None:
            return existing
    # A plugin factory or close hook may re-enter the pool. Construct outside
    # its lock, then publish once; a racing candidate owns its own cleanup.
    with contextlib.ExitStack() as candidate_cleanup:
        candidate = factory(Path(cache_dir), size_limit)
        candidate_cleanup.callback(candidate.close)
        retired: list[CacheBackend] = []
        with _caches_lock:
            if (existing := reuse()) is not None:
                if candidate is existing:
                    candidate_cleanup.pop_all()
                return existing
            global _CACHES_ATEXIT_REGISTERED
            if not _CACHES_ATEXIT_REGISTERED:
                # Register before evicting/publishing: a failed registration
                # (interpreter shutting down) must unwind through the armed
                # ``candidate_cleanup`` instead of stranding the candidate
                # published with no atexit close ever registered.
                # cordis-boundary: process lifetime — handles outlive components.
                atexit.register(close_all_caches)
                _CACHES_ATEXIT_REGISTERED = True
            while len(_caches) >= _CACHES_MAX:
                oldest_key = next(iter(_caches))
                _, old = _caches.pop(oldest_key)
                retired.append(old)
            _caches[key] = (factory, candidate)
            candidate_cleanup.pop_all()
        failed: list[CacheBackend] = []
        try:
            while retired:
                old = retired.pop(0)
                try:
                    old.close()
                except Exception as exc:
                    logger.warning(
                        "evicted compile cache close failed (%s: %s); "
                        "handle queued for retry at exit",
                        type(exc).__name__,
                        exc,
                    )
                    failed.append(old)
                except BaseException:
                    failed.append(old)
                    failed.extend(retired)
                    raise
        finally:
            if failed:
                with _caches_lock:
                    _unclosed_caches.extend(failed)
                    # A failed close leaves the handle queued for retry. Drop the oldest
                    # unclosed handles at the cap to bound process-lifetime retention.
                    while len(_unclosed_caches) > _UNCLOSED_CACHES_MAX:
                        _unclosed_caches.pop(0)
        return candidate


def get_project_cache(cfg: Any) -> CacheBackend:
    """The compile cache for a project config: its root, backend, and cap.

    One entry point so no caller re-derives the ``[cache]`` settings with its
    own ``getattr`` defaults — a site that read the root but not the cap
    would be handed a different store than the one the project configured.
    """
    return get_compile_cache(
        cfg.root,
        getattr(cfg, "cache_backend", DEFAULT_CACHE_BACKEND),
        getattr(cfg, "cache_size_limit", _DEFAULT_SIZE_LIMIT),
    )


def close_all_caches() -> None:
    """Close all open cache instances (for clean shutdown)."""
    with _caches_lock:
        entries = [cache for _, cache in _caches.values()]
        entries.extend(_unclosed_caches)
        _caches.clear()
        _unclosed_caches.clear()
    with contextlib.ExitStack() as cleanup:
        for cache in entries:
            cleanup.callback(cache.close)
