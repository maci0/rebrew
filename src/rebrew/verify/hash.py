"""Cache-invalidation hashes for the verification pipeline.

The compiler-config, external-include, header-tree, per-source, and per-entry
hashes the verify cache keys on, plus the whole-package logic hash that
invalidates cached results when result-affecting code changes.
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
lazy import hashlib
lazy import json
lazy import os
lazy import time
lazy import weakref
lazy from collections.abc import Iterable
lazy from typing import Any, Self

lazy import rebrew.compiler.cache as compiler_cache
lazy from rebrew.compiler.compile import (
    extract_include_dirs,
    local_include_order,
    resolve_include_flags,
)
lazy from rebrew.compiler.delphi_compare import is_delphi, program_inputs_digest
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.compiler.toolchain import TOOLCHAINS
lazy from rebrew.config import ProjectConfig, compiler_dir, profile_flags_style, source_date_epoch
lazy from rebrew.metadata.functions import validate_metadata_field
lazy from rebrew.source.discovery import contained_path, files_with_ext, source_roots
lazy from rebrew.utils import (
    BYTES_PER_MIB as BYTES_PER_MIB,
)
lazy from rebrew.utils import (
    cached_source_bytes,
    is_racy_stat,
    path_is_relative_to,
    read_json_text,
    resolved_path,
    safe_shlex_split,
    sha256_file,
    xdg_cache_home,
)


def _is_racy(mtime_ns: int) -> bool:
    # Delegate to the shared anchor: a forward wall step must not age a
    # same-tick file past the window (see utils.is_racy_stat).
    return is_racy_stat(mtime_ns)


#: Sentinel stored in VerifyCacheEntry.toolchain when no override names a
#: compiler (the project's default profile applies).  Distinct from ``""`` so
#: legacy entries (written before the field existed) are re-verified once.
DEFAULT_TOOLCHAIN = "(default)"

log = logging.getLogger(__name__)


def defines_fingerprint(defines: Iterable[str] | None) -> str:
    """Canonical command-line definitions, preserving last-wins duplicates.

    Distinct macro names commute, but repeating one name does not: the compiler
    keeps its last definition. Sorting the raw strings loses that order and can
    reuse a verdict measured with a different macro value.

    Newline separates the names because the value is stored as verification
    evidence: :func:`rebrew.utils.toml_safe` drops NUL on every metadata write.
    """
    latest: dict[str, str] = {}
    for define in defines or ():
        name, separator, value = define.partition("=")
        latest[name] = f"{name}={value}" if separator and value else name
    return "\n".join(latest[name] for name in sorted(latest)) or "(none)"


def cfg_defines_fingerprint(cfg: ProjectConfig) -> str:
    """``defines_fingerprint`` of *cfg*'s defines, hoisted for per-entry loops.

    *cfg*'s defines are a batch-constant invariant: every entry in a verify
    batch shares them, yet :func:`entry_fingerprint`/:func:`comparison_inputs`
    re-sorted and re-joined them per entry.  Memoize on the defines value
    itself (tuple of the raw strings): a mutated ``cfg.defines`` list compares
    unequal to the stored tuple and recomputes, a different cfg object with
    equal defines misses (identity guard), and no defines short-circuits --
    so the result is verbatim ``defines_fingerprint`` output, never stale.
    """
    defines = getattr(cfg, "defines", None)
    if defines is None:
        return "(none)"
    try:
        key = tuple(defines)
    except TypeError:
        return defines_fingerprint(defines)
    with _CFG_DEFINES_MEMO_LOCK:
        hit = _CFG_DEFINES_MEMO.get(id(cfg))
        if hit is not None and hit[0] is cfg and hit[1] == key:
            return hit[2]
    result = defines_fingerprint(key)
    with _CFG_DEFINES_MEMO_LOCK:
        # Re-check: a peer may have published this cfg meanwhile; keep its
        # entry rather than evicting under it twice.
        raced = _CFG_DEFINES_MEMO.get(id(cfg))
        if raced is not None and raced[0] is cfg and raced[1] == key:
            return raced[2]
        _CFG_DEFINES_MEMO[id(cfg)] = (cfg, key, result)
        while len(_CFG_DEFINES_MEMO) > _CFG_DEFINES_MEMO_MAX:
            _CFG_DEFINES_MEMO.pop(next(iter(_CFG_DEFINES_MEMO)))
    return result


#: Per-cfg defines memo (see :func:`cfg_defines_fingerprint`); the strong cfg
#: reference is the identity guard, bounded oldest-first. Locked:
#: ``verify -j N`` workers and a shared ``_SimilarityChecker`` reach it
#: concurrently, and the unlocked eviction loop raised ``RuntimeError:
#: dictionary changed size during iteration`` (or popped a peer's fresh
#: entry) when two misses interleaved between ``len`` and ``pop``.
_CFG_DEFINES_MEMO: dict[int, tuple[Any, tuple[str, ...], str]] = {}
_CFG_DEFINES_MEMO_MAX = 16
_CFG_DEFINES_MEMO_LOCK = threading.Lock()


#: CFLAGS strings are a handful of distinct values across a batch, so the
#: tokenization behind every entry fingerprint is memoized on the raw string.
_FLAG_SPLIT_CACHE_MAX = 256

#: Guards :data:`_HEADERS_HASH_CACHE` and its singleflight table: concurrent
#: ``headers_hash`` callers (parallel saves, tests, a ThreadingHTTPServer
#: beside verify) must not race clear-then-store eviction, and parallel misses
#: on one header tree hash it once (``_accepts_feature`` in ``recompile_client``).
_HEADERS_HASH_CACHE_LOCK = threading.Lock()
_HEADERS_HASH_INFLIGHT: dict[tuple[tuple[str, int, int, int, int] | str, ...], threading.Event] = {}
#: Bounds one wait before rechecking; a live leader keeps owning the hash.
_HEADERS_HASH_WAIT_TIMEOUT_S = 30.0
#: Overall bound on waiting for successive leaders in ``headers_hash``; past
#: it the waiter fails closed (``""`` after hashing its own tree itself, like
#: the racy path, rather than serving another tree's digest).
_HEADERS_HASH_WAIT_DEADLINE_S = 3 * _HEADERS_HASH_WAIT_TIMEOUT_S


@dataclass(slots=True)
class EntryFingerprint:
    """Every verify-cache identity input for one entry, computed once.

    Shared by the hit check (:func:`rebrew.verify.cli.prepare_entries`) and the
    writer (:func:`rebrew.verify.cache.save_verify_cache`) so the two cannot
    drift.
    """

    toolchain: str
    cflags: str
    defines: str
    size: int
    headers_fp: str
    source_hash: str
    mtime_ns: int
    #: Resolved source path. The hit check stats it again so a delete between
    #: the read and the hit is a miss. Not a stored cache field.
    path: str


def entry_fingerprint(cfg: ProjectConfig, entry: Any) -> EntryFingerprint | None:
    """Compute the cache identity for *entry*, or None when unreadable.

    Returns None when the entry has no source path or the file cannot be
    read — the caller treats that as a cache miss, never a hit.

    Every step is already memoized at the granularity where its inputs can
    change (the source body on its stat identity, the resolved overrides in
    ``compiler.overrides``, the include closure on the reached headers' stats
    in ``compiler.cache``).  Memoizing the assembled fingerprint as well buys
    nothing and costs correctness: a per-file key that named the source and
    the config but not the headers would serve a stale ``headers_fp`` for
    the rest of the process, which is the one input a long ``verify`` run can
    see change under it.  The hit check always calls this function.  The
    writer may reuse the object just produced via
    :func:`fresh_entry_fingerprint`, and only while a fresh source stat
    still matches.
    """
    relative_path = getattr(entry, "filepath", "") or ""
    if not relative_path:
        return None
    contained = contained_path(source_roots(cfg), relative_path)
    if contained is None:
        return None
    filepath = contained
    try:
        st = filepath.stat()
    except OSError:
        return None
    try:
        # contained_path already returned the resolved path.
        source_bytes, source_digest = _source_body(
            str(filepath), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns
        )
    except OSError:
        return None
    toolchain, cflags = resolve_compile_overrides_cached(
        cfg,
        filepath.parent,
        getattr(entry, "toolchain", "") or "",
        getattr(entry, "cflags", "") or "",
        getattr(entry, "module", "") or "",
    )
    fingerprint = EntryFingerprint(
        toolchain=toolchain or DEFAULT_TOOLCHAIN,
        cflags=cflags,
        defines=cfg_defines_fingerprint(cfg),
        size=getattr(entry, "size", 0) or 0,
        headers_fp=entry_headers_fp(
            cfg, filepath, cflags, source_bytes=source_bytes, toolchain=toolchain
        ),
        source_hash=source_digest,
        mtime_ns=st.st_mtime_ns,
        path=str(filepath),
    )
    _remember_fingerprint(
        entry,
        fingerprint,
        st.st_mtime_ns,
        st.st_size,
        st.st_ino,
        st.st_ctime_ns,
        str(filepath),
    )
    return fingerprint


#: ``id(entry)`` -> ``(weakref, fingerprint, mtime_ns, size, ino, ctime_ns, path)``.
#: Not a WeakKeyDictionary: SourceBinding is unhashable (defines equality). The
#: weakref drops collected entries and rejects reused ids. Capped oldest-first
#: like the other memos; an evicted entry is recomputed
#: (``_recall_fingerprint`` misses), never served wrong.
_FRESH_FINGERPRINTS: dict[
    int, tuple[weakref.ReferenceType[Any], EntryFingerprint, int, int, int, int, str]
] = {}
_FRESH_FINGERPRINTS_MAX = 8192
#: Reentrant because the weakref callback :func:`_drop` runs synchronously on
#: the thread that triggers collection, including inside the ``with`` block
#: below: allocating the row can cross the GC threshold and collect an older
#: entry while this thread still holds the lock.  A plain Lock self-deadlocks
#: that interleaving.
_FRESH_FINGERPRINT_LOCK = threading.RLock()


def _remember_fingerprint(
    entry: Any,
    fingerprint: EntryFingerprint,
    mtime_ns: int,
    size: int,
    ino: int,
    ctime_ns: int,
    path_str: str,
) -> None:
    """Stash *fingerprint* for *entry* until the object is collected."""
    ident = id(entry)

    def _drop(ref: weakref.ReferenceType[Any], ident: int = ident) -> None:
        with _FRESH_FINGERPRINT_LOCK:
            row = _FRESH_FINGERPRINTS.get(ident)
            if row is not None and row[0] is ref:
                del _FRESH_FINGERPRINTS[ident]

    try:
        ref = weakref.ref(entry, _drop)
    except TypeError:
        # A slot object with no weak reference cannot be stashed.  The writer
        # recomputes.  The hit check never reads the stash.
        return
    with _FRESH_FINGERPRINT_LOCK:
        is_new = ident not in _FRESH_FINGERPRINTS
        _FRESH_FINGERPRINTS[ident] = (
            ref,
            fingerprint,
            mtime_ns,
            size,
            ino,
            ctime_ns,
            path_str,
        )
        if is_new:
            while len(_FRESH_FINGERPRINTS) > _FRESH_FINGERPRINTS_MAX:
                oldest = next(iter(_FRESH_FINGERPRINTS))
                row = _FRESH_FINGERPRINTS.pop(oldest, None)
                # A dropped row's weakref callback fires on collection and
                # finds nothing; a live victim just recomputes on recall.
                if row is not None and row[0]() is entry:
                    break


def _recall_fingerprint(
    entry: Any,
) -> tuple[EntryFingerprint, int, int, int, int, str] | None:
    """Return the stash for *entry*, or None when it is missing or reused."""
    with _FRESH_FINGERPRINT_LOCK:
        row = _FRESH_FINGERPRINTS.get(id(entry))
    if row is None or row[0]() is not entry:
        return None
    return row[1], row[2], row[3], row[4], row[5], row[6]


def share_entry_fingerprint(source: Any, entry: Any, fingerprint: EntryFingerprint) -> None:
    """Stash *fingerprint* for *entry* under the source stat stashed for *source*.

    For another function of the same translation unit whose fingerprint was
    copied from *source*'s: :func:`fresh_entry_fingerprint` then reuses it
    under the same stat check instead of recomputing. Nothing is stashed when
    *source* has no stash or a different resolved path.
    """
    stashed = _recall_fingerprint(source)
    if stashed is None or stashed[5] != fingerprint.path:
        return
    _, mtime_ns, size, ino, ctime_ns, path_str = stashed
    _remember_fingerprint(entry, fingerprint, mtime_ns, size, ino, ctime_ns, path_str)


def fresh_entry_fingerprint(
    cfg: ProjectConfig, entry: Any, *, require_same_stat: bool = False
) -> EntryFingerprint | None:
    """Reuse *entry*'s fingerprint when its source stat is still the same.

    :func:`entry_fingerprint` records the value it just computed, including
    the resolved path.  The verify writer calls this so an all-hit save does
    not walk the include closure or the source roots a second time.  The
    reuse holds only while a fresh ``stat`` of that resolved path still
    matches ``(mtime_ns, size, ino, ctime_ns)``: change time catches an
    in-place rewrite that restores the old mtime and size, which would
    otherwise store this run's verdict under the previous body's identity.
    A header edit that leaves the source stat alone can be stored from the
    earlier check; the next check stats the header and misses, so the stored
    row is not served.  The hit check does not call this.

    *require_same_stat* makes a changed source return ``None`` instead of
    recomputing: the caller is about to store a verdict measured against the
    stashed source, so a fresh fingerprint describes bytes that verdict never
    saw.  Cache-hit rows take that path in :func:`rebrew.verify.cache.save_verify_cache`.
    """
    stashed = _recall_fingerprint(entry)
    if stashed is not None:
        fingerprint, mtime_ns, size, ino, ctime_ns, path_str = stashed
        try:
            st = Path(path_str).stat()
        except OSError:
            st = None
        if st is not None and (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns) == (
            mtime_ns,
            size,
            ino,
            ctime_ns,
        ):
            if _is_racy(mtime_ns):
                try:
                    now = sha256_file(Path(path_str))
                except OSError:
                    now = None
                if now is not None and fingerprint.source_hash == now:
                    return fingerprint
                if now is not None:
                    # Same stat, new bytes: the stat-keyed body memo would
                    # serve the old body into the recompute below.
                    with _SOURCE_MEMO_LOCK:
                        gone = _SOURCE_MEMO.pop((path_str, mtime_ns, size, ino, ctime_ns), None)
                        if gone is not None:
                            globals()["_SOURCE_MEMO_BYTES"] -= len(gone[0])
            else:
                return fingerprint
        if require_same_stat:
            return None
    fresh_fingerprint = entry_fingerprint(cfg, entry)
    if fresh_fingerprint is not None and _is_racy(fresh_fingerprint.mtime_ns):
        try:
            now = sha256_file(Path(fresh_fingerprint.path))
        except OSError:
            now = None
        if now is not None and now != fresh_fingerprint.source_hash:
            # No stash (unweakrefable entry): the stat-keyed body memo just
            # served bytes the file no longer holds.
            if require_same_stat:
                return None
            try:
                st = Path(fresh_fingerprint.path).stat()
            except OSError:
                return fresh_fingerprint
            key = (
                str(resolved_path(Path(fresh_fingerprint.path))),
                st.st_mtime_ns,
                st.st_size,
                st.st_ino,
                st.st_ctime_ns,
            )
            with _SOURCE_MEMO_LOCK:
                gone = _SOURCE_MEMO.pop(key, None)
                if gone is not None:
                    globals()["_SOURCE_MEMO_BYTES"] -= len(gone[0])
            return entry_fingerprint(cfg, entry)
    return fresh_fingerprint


def cflags_equivalent(stored: str, current: str) -> bool:
    """True when two CFLAGS strings tokenize to the same argument list.

    Only spacing and shell quoting may differ: cl's option switches interact
    (``/Ox /Os`` is not ``/Os``), so a reorder or repeat re-verifies.  A
    legacy/degenerate empty side is never
    equivalent (re-verify once), and neither is one that ``shlex`` cannot
    tokenize at all: an unbalanced quote makes a stored CFLAGS string
    unreadable rather than wrong, and the entry is re-verified once.
    """
    if not (stored and current):
        return False
    if stored == current:
        return True
    try:
        return safe_shlex_split(stored) == safe_shlex_split(current)
    except ValueError:
        return False


def _scandir_py_entries(pkg_root_str: str) -> list[tuple[str, int, int, int, int, str]]:
    """Fast recursive ``.py`` stat walk using ``os.scandir``, skipping ``__pycache__``."""
    import os

    entries: list[tuple[str, int, int, int, int, str]] = []
    append = entries.append
    stack = [pkg_root_str]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for de in it:
                    name = de.name
                    try:
                        if de.is_dir(follow_symlinks=True):
                            if name != "__pycache__":
                                stack.append(de.path)
                            continue
                    except OSError:
                        continue
                    if not name.endswith(".py"):
                        continue
                    p_str = de.path
                    try:
                        st = de.stat(follow_symlinks=True)
                    except OSError:
                        # Dropping the module makes this digest identical to a tree
                        # that never contained it, so a verify result earned before
                        # it existed is re-served as current. An unreadable marker
                        # keeps the key distinct (same rule as
                        # ``compiler.cache.include_fingerprint``).
                        append((f"{p_str}\0unreadable", 0, 0, 0, 0, ""))
                        continue
                    content = ""
                    if _is_racy(st.st_mtime_ns):
                        try:
                            content = sha256_file(Path(p_str), _st=st)
                        except Exception:
                            # Any hash failure (unreadable, or a stat that
                            # cannot be taken) keeps the distinct marker:
                            # "" would read as a stable empty-content file.
                            content = "unreadable"
                    append((p_str, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, content))
        except OSError:
            continue
    return entries


def _package_source_fingerprint() -> tuple[tuple[str, int, int, int, int, str], ...]:
    """``(path, mtime_ns, size, ino, ctime_ns)`` for every ``.py`` file in the package.

    Calls reuse the package-wide stat snapshot within the TTL. Parallel
    misses can walk the tree concurrently. Long-lived processes see source
    edits after the snapshot expires. Change time catches in-place rewrites
    that restore the old mtime and size.
    """
    import rebrew

    global _PACKAGE_FP_MEMO
    now = time.monotonic()
    with _PACKAGE_FP_LOCK:
        cached_fp, cached_at = _PACKAGE_FP_MEMO
        if cached_fp is not None and now - cached_at < _PACKAGE_FP_TTL_SECONDS:
            return cached_fp
    pkg_root = Path(rebrew.__file__).resolve().parent
    fingerprint = tuple(sorted(_scandir_py_entries(str(pkg_root))))
    with _PACKAGE_FP_LOCK:
        # Never overwrite a fresher peer's entry: a walk that started before
        # a peer's publish holds an older snapshot, and storing it under its
        # start timestamp would serve stale identity (or force re-walks).
        # Stamping with the start instant is conservative: a slow walk's
        # entry simply expires sooner.
        cached_fp, cached_at = _PACKAGE_FP_MEMO
        if cached_fp is not None and cached_at > now:
            return cached_fp
        _PACKAGE_FP_MEMO = (fingerprint, now)
    return fingerprint


#: Share the package stat snapshot across calls for one second so long-lived
#: processes pick up edits without repeating the walk for every cache key.
_PACKAGE_FP_TTL_SECONDS = 1.0
_PACKAGE_FP_LOCK = threading.Lock()
_PACKAGE_FP_MEMO: tuple[tuple[tuple[str, int, int, int, int, str], ...] | None, float] = (None, 0.0)


#: Memo for :func:`_compare_logic_hash`, keyed by package-source stat
#: fingerprint. Lock-guarded: ``verify -j N`` computes cache identity from
#: worker threads. One entry per fingerprint so a slow walk hashing an older
#: tree cannot clobber a peer's newer digest, and an editable-install edit
#: can still publish its own entry (a single-slot memo that refused to
#: overwrite a different key stayed stuck on the first fingerprint forever).
_COMPARE_LOGIC_MEMO_LOCK = threading.Lock()
_COMPARE_LOGIC_MEMO_MAX = 4
_COMPARE_LOGIC_MEMO: OrderedDict[tuple[tuple[str, int, int, int, int, str], ...], str] | None = (
    OrderedDict()
)


def _logic_hash_cache_path() -> Path:
    """User-cache path for the fingerprint-validated package logic hash.

    Resolves through ``utils.xdg_cache_home`` like every other cache, so a
    relative ``XDG_CACHE_HOME`` is ignored (the XDG spec requires absolute
    paths) instead of anchoring the logic-hash cache in the project tree.
    """
    return xdg_cache_home() / "rebrew" / "logic_hash_v1.json"


def _read_disk_logic_hash(fp_key: str) -> str | None:
    """Return the cached logic digest if *fp_key* matches the on-disk record."""
    try:
        raw = json.loads(read_json_text(_logic_hash_cache_path()))
        if (
            isinstance(raw, dict)
            and raw.get("fp_key") == fp_key
            and isinstance(raw.get("digest"), str)
            and len(raw["digest"]) == 64
        ):
            return str(raw["digest"])
    except OSError, ValueError, TypeError:
        return None
    return None


def _write_disk_logic_hash(fp_key: str, digest: str) -> None:
    """Best-effort atomic write of the fingerprint-validated logic hash."""
    try:
        from rebrew.utils import atomic_write_text

        path = _logic_hash_cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(path, json.dumps({"fp_key": fp_key, "digest": digest}), durable=False)
    except OSError:
        return


def _compare_logic_memo() -> OrderedDict[tuple[tuple[str, int, int, int, int, str], ...], str]:
    """The live compare-logic memo; recreate when tests clear it to ``None``."""
    global _COMPARE_LOGIC_MEMO

    memo = _COMPARE_LOGIC_MEMO
    if isinstance(memo, OrderedDict):
        return memo
    memo = OrderedDict()
    _COMPARE_LOGIC_MEMO = memo
    return memo


def _publish_compare_logic(
    fingerprint: tuple[tuple[str, int, int, int, int, str], ...], digest: str
) -> str:
    """Publish *digest* for *fingerprint*, or keep a peer's matching entry.

    Hashing the package can outlive a peer that already published a newer
    fingerprint (an editable-install edit under ``verify -j``). Entries are
    keyed by fingerprint so a slow walk cannot clobber a different tree's
    digest; still return *digest* so this caller answers for the fingerprint
    it hashed even when a peer's equal key wins.
    """
    with _COMPARE_LOGIC_MEMO_LOCK:
        memo = _compare_logic_memo()
        hit = memo.get(fingerprint)
        if hit is not None:
            memo.move_to_end(fingerprint)
            return hit
        memo[fingerprint] = digest
        memo.move_to_end(fingerprint)
        while len(memo) > _COMPARE_LOGIC_MEMO_MAX:
            memo.popitem(last=False)
        return digest


def _compare_logic_hash() -> str:
    """Hash of the rebrew modules whose logic changes verification RESULTS.

    Editable installs can change without a version bump. Hash the entire
    package so a change anywhere in the comparison pipeline invalidates
    older verdicts without a hand-maintained list of modules.

    The memo uses the package's stat fingerprint so a long-lived process can
    see edits. Change time catches in-place rewrites that restore mtime and size.
    """
    fingerprint = _package_source_fingerprint()
    with _COMPARE_LOGIC_MEMO_LOCK:
        memo = _compare_logic_memo()
        hit = memo.get(fingerprint)
        if hit is not None:
            memo.move_to_end(fingerprint)
            return hit

    fp_key = hashlib.sha256(repr(fingerprint).encode("utf-8", errors="surrogateescape")).hexdigest()
    disk_digest = _read_disk_logic_hash(fp_key)
    if disk_digest is not None:
        return _publish_compare_logic(fingerprint, disk_digest)

    h = hashlib.sha256()
    # Deterministic order; only .py source (skip vendored binaries,
    # __pycache__, .so/.pyd extensions).
    for path_str, _mtime_ns, _size, _ino, _ctime_ns, *_content in fingerprint:
        if path_str.endswith("\0unreadable"):
            h.update(f"\0unreadable\0{path_str}\0".encode("utf-8", errors="surrogateescape"))
            h.update(b"\x00")
            continue
        try:
            # Streamed: read_bytes() pinned each module whole only to hash it.
            with Path(path_str).open("rb") as stream:
                for chunk in iter(lambda: stream.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            # The stat succeeded but the read did not: fold the same
            # unreadable marker in rather than skipping the module.
            h.update(f"\0unreadable\0{path_str}\0".encode("utf-8", errors="surrogateescape"))
        h.update(b"\x00")
    digest = h.hexdigest()
    _write_disk_logic_hash(fp_key, digest)
    return _publish_compare_logic(fingerprint, digest)


def current_compiler_image(cfg: ProjectConfig, override: str) -> str:
    """Resolve today's image for the effective toolchain, without a stale tag memo."""
    from rebrew.compiler.compile import recompile_url
    from rebrew.compiler.host import host_image_id
    from rebrew.compiler.toolchain import TOOLCHAINS, cached_image_digest, unshare_image_id
    from rebrew.errors import ConfigError

    backend = getattr(cfg, "execution_backend", "") or None
    if recompile_url(cfg) is not None:
        return ""
    profile = getattr(cfg, "compiler_profile", "") if override == DEFAULT_TOOLCHAIN else override
    spec = TOOLCHAINS.get(profile)
    if spec is None or spec.image is None:
        return ""
    try:
        if backend == "unshare":
            return unshare_image_id(spec.image)
        if backend == "host":
            return host_image_id(spec.image)
        return cached_image_digest(spec.image, runtime=backend, refresh=True)
    except ConfigError:
        return ""


def compiler_config_hash(cfg: ProjectConfig) -> str:
    """Digest of the compile configuration shared by every cache entry.

    Deliberately excludes the per-entry inputs (resolved cflags, defines,
    header closure, source body) and the target binary's stat: those are
    compared individually so one changed source does not invalidate the
    whole cache.  What belongs here is a change that invalidates *every*
    entry at once, including the compare/extraction logic hash, so a fix to
    the comparison code re-measures results it would otherwise keep serving.
    """
    # Do NOT inline target binary mtime/size here — compiler config is an
    # input to the cache predicate, not a per-call probe of the binary.  The
    # binary identity is guarded separately via VerifyCache.binary_id and
    # cache_identity_matches; mixing it in would bust the cache on
    # every run that touches the binary even when nothing relevant changed.
    from rebrew.compiler.compile import recompile_url as _recompile_url
    from rebrew.compiler.toolchain import compiler_backend_identity
    from rebrew.config import pe_runner_override

    remote_url = _recompile_url(cfg)
    backend_identity = (
        compiler_backend_identity(getattr(cfg, "execution_backend", "")) if not remote_url else ""
    )

    parts = [
        cfg.compiler_command,
        getattr(cfg, "compiler_runner", ""),
        cfg.base_cflags,
        compiler_dir(cfg.compiler_includes),
        compiler_dir(cfg.compiler_libs),
        # The compiler profile selects the toolchain the local compile cache
        # keys on (_toolchain_cache_id), so it changes every verdict.  Left out,
        # a `[compiler] profile` edit kept serving results measured under the
        # previous toolchain: cfg.compiler_command is just a command string
        # and defaults to an unrelated "wine CL.EXE".
        getattr(cfg, "compiler_profile", ""),
        str(getattr(cfg, "check_known_bindings", False)),
        source_date_epoch() or "",
        # Local and remote backends must not reuse each other's measurements.
        # Remote objects are not stored in the compile cache; this hash still
        # changes when the recompile URL changes so verify results do not either.
        remote_url or "",
        backend_identity,
        pe_runner_override(),
        getattr(cfg, "execution_backend", ""),
        # Content hash of the comparison/extraction logic: a code change that
        # alters results for the SAME source+compiler (e.g. the EXTRACT_ERROR
        # / STUB-symbol fixes) must invalidate cached results.  The package
        # version string alone is static during development.
        _compare_logic_hash(),
        # NOTE: cfg.cflags and cfg.cflags_presets are NOT hashed here — they
        # feed the effective-flags resolution, which is stored PER ENTRY in
        # the cache (see save_verify_cache) and compared at hit-check time,
        # so a config-level cflags/preset edit invalidates the affected
        # entries without nuking the whole cache.
    ]
    if getattr(cfg, "gust_guest_root", False):
        parts.append("gust-guest-root-v1")
    # NUL-joined: "|" inside a compiler_command or include path could shift a
    # field boundary and hide a real compiler change. surrogateescape, like all
    # path-text hashes here: a non-UTF-8 include dir arrives as a lone
    # surrogate, which a strict encode rejects with UnicodeEncodeError.
    return hashlib.sha256("\x00".join(parts).encode("utf-8", errors="surrogateescape")).hexdigest()


def _external_includes_hash(cfg: ProjectConfig) -> str:
    """Digest of headers in the config-level ``-I`` include dirs.

    These directories can sit outside the source tree. The compile cache's
    ``include_fingerprint`` memoizes their header path lists and reads the
    header contents each time to detect edits.
    """
    from rebrew.compiler.cache import include_fingerprint

    inc_dirs: list[str] = []
    inc = compiler_dir(getattr(cfg, "compiler_includes", None))
    if inc:
        inc_dirs.append(inc)
    for flag in safe_shlex_split(getattr(cfg, "base_cflags", "") or ""):
        if flag.startswith("-I"):
            inc_dirs.append(flag[2:])
    h = hashlib.sha256()
    for d in sorted(set(inc_dirs)):
        h.update(include_fingerprint(d).encode("utf-8"))
        h.update(b"\x02")
    return h.hexdigest()


def headers_hash(cfg: ProjectConfig) -> str:
    """Digest of source-tree headers and configured external include directories.

    Combine the content digest of ``.h`` files under ``cfg.reversed_dir`` with
    the external-include digest. Reuse the source-tree content digest when
    its resolved root, header paths and stats, and external digest match.
    The external digest is recomputed before each lookup.
    """
    src_dir = Path(cfg.reversed_dir)
    if not src_dir.exists():
        return ""

    ext_digest = _external_includes_hash(cfg)
    # One walk and one stat per header serves both the cache key and the
    # content digest; the two passes only differed in what they did with the
    # result. Entries share a stable order by fingerprint name.
    entries = _header_entries(src_dir)
    # The fingerprint holds paths RELATIVE to src_dir, so two project roots
    # with equal-size, equal-mtime header trees hash to the same tuple: the
    # resolved source directory is part of the key or the second root is
    # served the first root's digest.
    stat_fp: tuple[tuple[str, int, int, int, int] | str, ...] = (
        str(resolved_path(src_dir)),
        *((fingerprint_name, *stat) for _path, _rel, fingerprint_name, stat in entries),
        ext_digest,
    )
    racy = any(_is_racy(stat[0]) for _p, _r, _f, stat in entries if stat[0] >= 0)
    if racy:
        return _headers_digest(entries, ext_digest)
    wait_deadline = time.monotonic() + _HEADERS_HASH_WAIT_DEADLINE_S
    while True:
        with _HEADERS_HASH_CACHE_LOCK:
            cached = _HEADERS_HASH_CACHE.get(stat_fp)
            if cached is not None:
                return cached
            event = _HEADERS_HASH_INFLIGHT.get(stat_fp)
            if event is None:
                event = threading.Event()
                _HEADERS_HASH_INFLIGHT[stat_fp] = event
                break
        # A peer owns this tree's hash.  Recheck after every bounded wait
        # rather than hashing a second copy while the leader is merely slow.
        remaining_wait_s = wait_deadline - time.monotonic()
        if remaining_wait_s <= 0:
            return _headers_digest(entries, ext_digest)
        event.wait(timeout=min(_HEADERS_HASH_WAIT_TIMEOUT_S, remaining_wait_s))
    try:
        digest = _headers_digest(entries, ext_digest)
        with _HEADERS_HASH_CACHE_LOCK:
            # Re-check: another worker may have filled while we hashed.
            cached = _HEADERS_HASH_CACHE.get(stat_fp)
            if cached is not None:
                return cached
            if (
                stat_fp not in _HEADERS_HASH_CACHE
                and len(_HEADERS_HASH_CACHE) >= _HEADERS_HASH_CACHE_MAX
            ):
                _HEADERS_HASH_CACHE.pop(next(iter(_HEADERS_HASH_CACHE)))
            _HEADERS_HASH_CACHE[stat_fp] = digest
        return digest
    finally:
        # Set the event before releasing the lock so a timed-out waiter
        # cannot claim leadership while this leader still holds the
        # critical section (same order as coverage.toml's ``_ALL_INFLIGHT``).
        with _HEADERS_HASH_CACHE_LOCK:
            if _HEADERS_HASH_INFLIGHT.get(stat_fp) is event:
                del _HEADERS_HASH_INFLIGHT[stat_fp]
            event.set()


def _headers_digest(entries: list[_HeaderEntry], ext_digest: str) -> str:
    """Digest *entries*' header bytes plus *ext_digest*; unreadable reads as a marker."""
    h = hashlib.sha256()
    for hfile, rel, _fingerprint_name, _stat in entries:
        # Linux accepts non-UTF-8 filenames (e.g. cp1252). Strict UTF-8
        # encoding cannot hash the lone surrogates they produce.
        h.update(rel.encode("utf-8", errors="surrogateescape"))
        h.update(b"\x00")  # separator to prevent path/content collision
        try:
            # Streamed: read_bytes() pinned each header whole only to hash it.
            with hfile.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1 << 20), b""):
                    h.update(chunk)
        except OSError as exc:
            # Skipping an unreadable header makes this digest identical to a
            # tree that never contained it, so an edit behind the failed read
            # stays a cache hit.  An unreadable marker keeps the key distinct
            # (same convention as compiler.cache.include_fingerprint).
            log.warning("headers_hash: cannot read %s (%s); digesting it as unreadable", rel, exc)
            h.update(b"\x00unreadable\x00")
        h.update(b"\x01")  # entry separator
    h.update(ext_digest.encode("utf-8"))
    h.update(b"\x03")
    return h.hexdigest()


# Key: resolved source root, per-header name and stat identity, then the
# external-includes digest. Clear-then-store eviction holds the cache lock.
_HEADERS_HASH_CACHE: dict[tuple[tuple[str, int, int, int, int] | str, ...], str] = {}
_HEADERS_HASH_CACHE_MAX = 8  # one entry per distinct header-tree state


def expected_text_function_extents(
    cfg: ProjectConfig,
    *,
    scanned: Any = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> dict[str, tuple[int, int]]:
    """Return ``{C name: (VA, reference size)}`` for visible function bindings.

    Use the first binding encountered per C name. Bindings can come from
    metadata with optional ADDRESS anchors. If the symbol is absent or ``?``,
    use the source file stem. An unrecorded size is zero.

    *scanned* is a :func:`rebrew.source.discovery.scan_files` result for
    ``cfg.reversed_dir`` and *function_entries* a preloaded
    ``load_metadata(..., slim=True)`` store; a caller that already paid for
    either (``verify --data --text`` loads the stores and walks sources for
    its other blocks) passes them so this inventory does not re-walk the
    tree and re-load the store a second time. ``None`` keeps the one-shot
    walk-and-load.
    """
    from rebrew.config import target_module
    from rebrew.metadata.bindings import iter_source_bindings
    from rebrew.source.c_rename import c_name_from_symbol
    from rebrew.source.discovery import iter_sources

    target_module_name = target_module(cfg)
    out: dict[str, tuple[int, int]] = {}
    for path, annos in iter_source_bindings(
        iter_sources(cfg.reversed_dir, cfg, scanned=scanned),
        target=target_module_name,
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
        inventory_only=True,
        function_entries=function_entries,
        include_evidence=False,
    ):
        for ann in annos:
            if not ann.is_function:
                continue
            sym = ann.symbol if ann.symbol and ann.symbol != "?" else "_" + path.stem
            out.setdefault(c_name_from_symbol(sym), (ann.va, ann.size))
    return out


def expected_text_functions(
    cfg: ProjectConfig,
    *,
    scanned: Any = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> dict[str, int]:
    """Return ``{C name: VA}`` from :func:`expected_text_function_extents`.

    Shared by verify and ``build check-text-placement``. Keys use C names,
    so ``__foo`` becomes ``_foo`` and ``hook@@12`` becomes ``hook``.
    *scanned* / *function_entries* are forwarded there.
    """
    return {
        name: va
        for name, (va, _size) in expected_text_function_extents(
            cfg, scanned=scanned, function_entries=function_entries
        ).items()
    }


#: One header-tree entry: ``(path, rel_path, fingerprint_name, stat identity)``.
_HeaderEntry = tuple[Path, str, str, tuple[int, int, int, int]]


def _header_entries(src_dir: Path) -> list[_HeaderEntry]:
    """Walk the header tree once, sorted by fingerprint name.

    The stat fingerprint and the content digest need the same headers, so the
    walk and the ``stat`` are shared.  ``fingerprint_name`` is the relative
    path, or the absolute one for a header that cannot be stat'ed: a header
    that changes the key must not hash as if the tree never contained it.
    """
    entries: list[_HeaderEntry] = []
    # files_with_ext folds suffix case/NFD: rglob("*.h") misses HEADER.H on
    # case-sensitive filesystems, so a header edit would not bust the key.
    for hfile in files_with_ext(src_dir, {".h"}):
        try:
            rel = hfile.relative_to(src_dir).as_posix()
        except ValueError:
            # rglob only yields paths under src_dir, so this is unreachable
            # in practice; the absolute name still keeps the header in the
            # key rather than hashing this tree as a smaller one.
            rel = hfile.as_posix()
        try:
            st = hfile.stat()
        except OSError:
            # A header that cannot be stat'ed must still change the key, or
            # the memo serves a digest taken while it was unreadable.  -1 is
            # not a reachable mtime_ns, size, inode, or change time, so the
            # marker cannot collide with a real entry.
            entries.append((hfile, rel, hfile.as_posix(), (-1, -1, -1, -1)))
            continue
        entries.append((hfile, rel, rel, (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)))
    entries.sort(key=lambda entry: entry[2])
    return entries


#: LRU source bodies keyed by (resolved path, mtime_ns, size, inode, ctime_ns). Store ``(bytes,
#: sha256)`` together: one read serves the digest and header-dependency fingerprint. A separate
#: digest cache keyed by bytes pins those bodies beyond read-cache eviction, retaining every
#: revision touched during a watch session.
#:
#: Cap bytes. Each save re-keys (below), so under ``verify --watch`` a count limit alone cannot
#: bound retained memory by size. Lock access for concurrent ``verify -j N`` fingerprinting.
_SOURCE_MEMO_MAX_BYTES = 64 * 1024 * 1024
_SOURCE_MEMO: OrderedDict[tuple[str, int, int, int, int], tuple[bytes, str]] = OrderedDict()
_SOURCE_MEMO_BY_RAW_MAX = 8192
_SOURCE_MEMO_BY_RAW: dict[tuple[str, int, int, int, int], tuple[str, int, int, int, int]] = {}
_SOURCE_MEMO_BYTES = 0
_SOURCE_MEMO_LOCK = threading.Lock()


def clear_source_memo() -> None:
    """Drop every retained source body."""
    global _SOURCE_MEMO_BYTES
    with _SOURCE_MEMO_LOCK:
        _SOURCE_MEMO.clear()
        _SOURCE_MEMO_BY_RAW.clear()
        _SOURCE_MEMO_BYTES = 0


_REAL_PATH_READ_BYTES = Path.read_bytes


def _source_body(
    path_str: str,
    mtime_ns: int,
    size: int,
    ino: int,
    ctime_ns: int,
    *,
    racy: bool | None = None,
    raw_key: tuple[str, int, int, int, int] | None = None,
) -> tuple[bytes, str]:
    """``(bytes, sha256)`` for *path_str*, memoized per stat identity.

    *mtime_ns* and *size* are part of the key so an edit within the process
    invalidates the cached bytes without clearing the whole memo.  Size alone
    catches same-ns rewrites and ``cp -p`` / restored-mtime copies that
    ``read_source_text`` already guards against; mtime alone does not.
    *ino* catches a same-size rename-over (editor save, ``atomic_write_text``)
    landing in the same mtime tick, and *ctime_ns* catches an in-place rewrite
    that restores the old mtime and size.

    Inside the racily-clean window the whole stat identity can repeat for
    new bytes.  A hit there is never served blindly: the body is re-read
    and checked against the stored digest (the ``_load_binary_cache``
    discipline).  The re-read replaces a changed entry under the same key
    so ``source_hash`` and ``entry_fingerprint`` keep one memo.
    """
    global _SOURCE_MEMO_BYTES
    key = (path_str, mtime_ns, size, ino, ctime_ns)
    # Inside the racily-clean window a same-stat rewrite can hide behind
    # this key: never serve its hit blindly (see ``_is_racy``).
    if racy is None:
        racy = _is_racy(mtime_ns)
    if not racy:
        with _SOURCE_MEMO_LOCK:
            hit = _SOURCE_MEMO.get(key)
            if hit is not None:
                _SOURCE_MEMO.move_to_end(key)
                if raw_key is not None:
                    if len(_SOURCE_MEMO_BY_RAW) >= _SOURCE_MEMO_BY_RAW_MAX:
                        _SOURCE_MEMO_BY_RAW.clear()
                    _SOURCE_MEMO_BY_RAW[raw_key] = key
                return hit
    # The annotation scan just read these bytes. Reuse them instead of a
    # second open. 2000 files: 21 ms → the hash alone.
    path_obj = Path(path_str)
    data = cached_source_bytes(path_obj, mtime_ns, size, ino, ctime_ns)
    if data is None:
        if os.name == "posix" and Path.read_bytes is _REAL_PATH_READ_BYTES:
            fd = os.open(path_str, os.O_RDONLY)
            try:
                read_sz = size + 1
                chunk = os.read(fd, read_sz)
                if len(chunk) < read_sz:
                    data = chunk
                else:
                    chunks = [chunk]
                    while True:
                        more = os.read(fd, 65536)
                        if not more:
                            break
                        chunks.append(more)
                    data = b"".join(chunks)
            finally:
                os.close(fd)
        else:
            data = path_obj.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if racy:
        # Fresh read above: never serve a prior hit blindly while racy.
        # Publish (or replace) under the lock so ``source_hash`` and
        # ``entry_fingerprint`` share one body, and a same-tick rewrite's
        # next racy lookup re-validates against the bytes just read rather
        # than an older peer's entry. Blind serve stays gated on ``not racy``
        # at the top of this function.
        with _SOURCE_MEMO_LOCK:
            prior = _SOURCE_MEMO.get(key)
            if prior is not None and prior[1] == digest:
                _SOURCE_MEMO.move_to_end(key)
                return prior
            if prior is not None:
                _SOURCE_MEMO_BYTES -= len(prior[0])
            _SOURCE_MEMO[key] = (data, digest)
            _SOURCE_MEMO_BYTES += len(data)
            while _SOURCE_MEMO_BYTES > _SOURCE_MEMO_MAX_BYTES and len(_SOURCE_MEMO) > 1:
                _, (evicted, _) = _SOURCE_MEMO.popitem(last=False)
                _SOURCE_MEMO_BYTES -= len(evicted)
        return data, digest
    with _SOURCE_MEMO_LOCK:
        if key in _SOURCE_MEMO:  # raced with another thread's read of the same file
            _SOURCE_MEMO.move_to_end(key)
            if raw_key is not None:
                if len(_SOURCE_MEMO_BY_RAW) >= _SOURCE_MEMO_BY_RAW_MAX:
                    _SOURCE_MEMO_BY_RAW.clear()
                _SOURCE_MEMO_BY_RAW[raw_key] = key
            return _SOURCE_MEMO[key]
        _SOURCE_MEMO[key] = (data, digest)
        _SOURCE_MEMO_BYTES += len(data)
        if raw_key is not None:
            if len(_SOURCE_MEMO_BY_RAW) >= _SOURCE_MEMO_BY_RAW_MAX:
                _SOURCE_MEMO_BY_RAW.clear()
            _SOURCE_MEMO_BY_RAW[raw_key] = key
        # Keep the newest entry even if its source alone exceeds the budget.
        while _SOURCE_MEMO_BYTES > _SOURCE_MEMO_MAX_BYTES and len(_SOURCE_MEMO) > 1:
            _, (evicted, _) = _SOURCE_MEMO.popitem(last=False)
            _SOURCE_MEMO_BYTES -= len(evicted)
    return data, digest


def source_hash(filepath: Path) -> str:
    """SHA-256 of a source file's body, memoized on (path, mtime, size, inode, ctime).

    Callers already catch OSError.  A failed stat almost always means
    read_bytes would fail too — do not pretend a fallback hash exists.

    Delegates to :func:`_source_body` so the racy-window re-read and the
    memo publish stay one path: a prior split let ``source_hash`` publish
    under a key ``_source_body`` refused to create, then an aged blind
    serve could disagree with the next racy re-read.
    """
    if os.name == "posix":
        raw_path = os.fspath(filepath)
        st = os.lstat(raw_path)
        is_reg = (st.st_mode & 0o170000) == 0o100000
        if is_reg:
            mtime_ns = st.st_mtime_ns
            racy = _is_racy(mtime_ns)
            raw_key = (raw_path, mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
            if not racy:
                with _SOURCE_MEMO_LOCK:
                    canon_key = _SOURCE_MEMO_BY_RAW.get(raw_key)
                    if canon_key is not None:
                        hit = _SOURCE_MEMO.get(canon_key)
                        if hit is not None:
                            _SOURCE_MEMO.move_to_end(canon_key)
                            return hit[1]
            return _source_body(
                str(resolved_path(filepath)),
                mtime_ns,
                st.st_size,
                st.st_ino,
                st.st_ctime_ns,
                racy=racy,
                raw_key=raw_key if not racy else None,
            )[1]
    st = os.stat(filepath)  # ruff: ignore[os-stat] -- source-hash hot path
    return _source_body(
        str(resolved_path(filepath)), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns
    )[1]


@lru_cache(maxsize=_FLAG_SPLIT_CACHE_MAX)
def _split_flags(flags: str) -> tuple[str, ...]:
    """``safe_shlex_split`` memoized on the raw string.

    Base and per-function CFLAGS are the same handful of strings across a
    whole batch, so the tokenization is pure repeated work.
    """
    return tuple(safe_shlex_split(flags))


_ENTRY_INCLUDE_MEMO_LOCK = threading.Lock()
_ENTRY_INCLUDE_MEMO_MAX = 256
_ENTRY_INCLUDE_MEMO: OrderedDict[
    tuple[Any, ...], tuple[tuple[str, ...], tuple[str, ...], str | None, bool]
] = OrderedDict()


def entry_headers_fp(
    cfg: ProjectConfig,
    filepath: Path,
    cflags_str: str,
    *,
    source_bytes: bytes | None = None,
    toolchain: str | None = None,
) -> str:
    """Fingerprint the headers a verification entry depends on.

    Use the compiler's include search order, including the applicable shared
    source root, include flags and forced includes. A header edit affects
    entries that reach that header. Return ``""`` when the source cannot be
    read, which marks the entry stale.

    Pass *source_bytes* to reuse a source body the caller already read.
    *toolchain* is the entry's resolved override (``None`` for the project
    profile), the same one :func:`rebrew.compiler.compile.compile_and_compare`
    decides by. A Delphi entry depends on its whole program, so it
    fingerprints every staged program input instead.
    """
    if is_delphi(cfg, toolchain):
        return program_inputs_digest(filepath)

    compiler_profile = getattr(cfg, "compiler_profile", "") or ""
    spec = TOOLCHAINS.get(toolchain or compiler_profile)
    raw_path = os.fspath(filepath)
    source_dir: Path | None = None
    if (
        os.name == "posix"
        and raw_path.startswith("/")
        and "\\" not in raw_path
        and not raw_path.endswith("/")
    ):
        source_dir_str = raw_path.rpartition("/")[0] or "/"
    else:
        source_dir = filepath.parent
        source_dir_str = str(source_dir)
    base_cflags = getattr(cfg, "base_cflags", "") or ""
    shared = getattr(cfg, "shared_dir", None)
    shared_raw = str(shared) if shared is not None else ""
    raw_comp_inc = getattr(cfg, "compiler_includes", None)
    comp_inc_key = str(raw_comp_inc) if raw_comp_inc is not None else ""
    inc_key = (
        source_dir_str,
        base_cflags,
        cflags_str,
        toolchain or "",
        compiler_profile,
        str(cfg.root),
        shared_raw,
        comp_inc_key,
        bool(getattr(cfg, "posix_style", False)),
        id(spec),
        spec.image if spec is not None else None,
    )
    with _ENTRY_INCLUDE_MEMO_LOCK:
        cached_inc = _ENTRY_INCLUDE_MEMO.get(inc_key)
        if cached_inc is not None:
            _ENTRY_INCLUDE_MEMO.move_to_end(inc_key)
    if cached_inc is not None:
        flags_tuple, include_dirs_tuple, flags_style, has_forced = cached_inc
        include_dirs = list(include_dirs_tuple)
    else:
        if source_dir is None:
            source_dir = filepath.parent
        shared_path: Path | None = None
        shared_resolved = ""
        source_resolved = ""
        if shared is not None:
            try:
                shared_path = resolved_path(Path(shared))
                source_resolved_path = resolved_path(source_dir)
                shared_resolved = str(shared_path)
                source_resolved = str(source_resolved_path)
            except (OSError, ValueError) as exc:
                # Dropping shared_dir here hashes the source over a different
                # include path than the compile used, so the mismatch is silent.
                log.warning(
                    "shared_dir %s could not be resolved against %s (%s); hashing without it",
                    shared,
                    source_dir,
                    exc,
                )
                shared_path = None
        flags = list(_split_flags(base_cflags)) + list(_split_flags(cflags_str))
        flags = resolve_include_flags(flags, source_dir, cfg.root)
        flag_dirs = extract_include_dirs(flags)
        additional_dirs: list[str] = []
        if (
            shared_path is not None
            and path_is_relative_to(Path(source_resolved), shared_path)
            and shared_resolved not in flag_dirs
        ):
            additional_dirs.append(shared_resolved)

        # The compile's search order (local_include_order): the source's directory,
        # the flags' /I dirs, then [compiler] includes, so the header hashed for a
        # name is the one the compiler opens and the one an include bundle ships.
        lead, tail = local_include_order(
            cfg,
            source_dir,
            flags,
            None,
            spec=spec,
            known_include_dirs={*flag_dirs, *additional_dirs},
        )
        ordered_dirs = extract_include_dirs(flags, tail=[*additional_dirs, *tail])
        include_dirs = list(dict.fromkeys([*lead, *ordered_dirs]))
        flags_style = (
            profile_flags_style(toolchain)
            if toolchain
            else "posix"
            if getattr(cfg, "posix_style", False)
            else None
        )
        has_forced = any(f.startswith(compiler_cache.FORCE_INCLUDE_PREFIXES) for f in flags)
        flags_tuple = tuple(flags)
        with _ENTRY_INCLUDE_MEMO_LOCK:
            _ENTRY_INCLUDE_MEMO[inc_key] = (
                flags_tuple,
                tuple(include_dirs),
                flags_style,
                has_forced,
            )
            _ENTRY_INCLUDE_MEMO.move_to_end(inc_key)
            while len(_ENTRY_INCLUDE_MEMO) > _ENTRY_INCLUDE_MEMO_MAX:
                _ENTRY_INCLUDE_MEMO.popitem(last=False)

    try:
        if source_bytes is None:
            # Reuse the memoized source body: source_hash() just read it, so a
            # second open+read per entry is pure waste on a 500-source batch.
            try:
                if os.name == "posix":
                    st = os.lstat(raw_path)
                    if (st.st_mode & 0o170000) == 0o100000:
                        mtime_ns = st.st_mtime_ns
                        racy = _is_racy(mtime_ns)
                        raw_key = (raw_path, mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
                        if not racy:
                            with _SOURCE_MEMO_LOCK:
                                canon_key = _SOURCE_MEMO_BY_RAW.get(raw_key)
                                if canon_key is not None:
                                    hit = _SOURCE_MEMO.get(canon_key)
                                    if hit is not None:
                                        _SOURCE_MEMO.move_to_end(canon_key)
                                        source_bytes = hit[0]
                        if source_bytes is None:
                            source_bytes, _ = _source_body(
                                str(resolved_path(filepath)),
                                mtime_ns,
                                st.st_size,
                                st.st_ino,
                                st.st_ctime_ns,
                                racy=racy,
                                raw_key=raw_key if not racy else None,
                            )
                    else:
                        st = os.stat(raw_path)  # ruff: ignore[os-stat] -- entry-headers hot path
                        source_bytes, _ = _source_body(
                            str(resolved_path(filepath)),
                            st.st_mtime_ns,
                            st.st_size,
                            st.st_ino,
                            st.st_ctime_ns,
                        )
                else:
                    st = os.stat(filepath)  # ruff: ignore[os-stat] -- entry-headers hot path
                    source_bytes, _ = _source_body(
                        str(resolved_path(filepath)),
                        st.st_mtime_ns,
                        st.st_size,
                        st.st_ino,
                        st.st_ctime_ns,
                    )
            except OSError:
                source_bytes = filepath.read_bytes()
        content = source_bytes.decode("utf-8", errors="surrogateescape")
    except OSError:
        return ""
    if not has_forced:
        return compiler_cache.header_dependency_hash(
            content, source_dir_str, include_dirs, flags_style=flags_style
        )
    with compiler_cache.include_cache_scope():
        headers = compiler_cache.header_dependency_hash(
            content, source_dir_str, include_dirs, flags_style=flags_style
        )
        forced = compiler_cache.forced_include_fingerprint(
            content, list(flags_tuple), source_dir_str, include_dirs
        )
    if forced is None:
        return headers
    return hashlib.sha256(f"{headers}:{forced}".encode()).hexdigest()


def comparison_inputs(
    cfg: Any,
    source: Path,
    reference: bytes,
    *,
    toolchain: str | None,
    cflags: str,
    module: str,
    va: int,
    context_hash: str = "",
) -> dict[str, str] | None:
    """Fingerprint the actual comparison inputs before compilation, independent of caches.

    Unreadable sources or incomplete configurations produce no evidence rather
    than an invented digest. The verdict can still be reported by its caller.
    """
    try:
        inputs = {
            "source_hash": source_hash(Path(source)),
            "reference_hash": hashlib.sha256(reference).hexdigest(),
            "reference_size": str(len(reference)),
            "headers_hash": entry_headers_fp(cfg, Path(source), cflags, toolchain=toolchain),
            "compiler_hash": compiler_config_hash(cfg),
            "toolchain": toolchain or DEFAULT_TOOLCHAIN,
            "cflags": cflags,
            "module": module,
            "va": f"0x{va:x}",
            "context_hash": context_hash,
            "defines": cfg_defines_fingerprint(cfg),
        }
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        logging.getLogger(__name__).warning("cannot retain comparison input evidence: %s", exc)
        return None
    inputs["input_hash"] = hashlib.sha256(
        json.dumps(inputs, sort_keys=True, ensure_ascii=True).encode()
    ).hexdigest()
    return inputs


def _compiler_inputs_current(cfg: Any, inputs: dict[str, str]) -> bool:
    try:
        return compiler_config_hash(cfg) == inputs["compiler_hash"] and cfg_defines_fingerprint(
            cfg
        ) == inputs.get("defines")
    except OSError, AttributeError, TypeError, ValueError:
        return False


def _source_inputs_current(cfg: Any, source: Path, inputs: dict[str, str]) -> bool:
    stored = inputs.get("toolchain")
    toolchain = None if stored == DEFAULT_TOOLCHAIN else stored
    try:
        with compiler_cache.fresh_include_scope():
            return (
                source_hash(source) == inputs["source_hash"]
                and entry_headers_fp(cfg, source, inputs["cflags"], toolchain=toolchain)
                == inputs["headers_hash"]
            )
    except OSError, AttributeError, TypeError, ValueError:
        return False


def comparison_inputs_current(cfg: Any, source: Path, inputs: dict[str, str] | None) -> bool:
    """True only while captured source/header/compiler inputs still describe the comparison."""
    return bool(
        inputs
        and _source_inputs_current(cfg, source, inputs)
        and _compiler_inputs_current(cfg, inputs)
    )


_REQUIRED_EVIDENCE_KEYS: frozenset[str] = frozenset(
    ("source_hash", "cflags", "headers_hash", "compiler_hash")
)


class _SimilarityChecker:
    """Batch checker for :func:`current_similarity` rows sharing one *cfg*.

    ``compiler_config_hash`` (package walk) and ``defines_fingerprint`` are
    cfg constants, and many rows share one source file: status/coverage scan
    every row once, so recomputing the cfg hash and re-statting/re-reading
    the same source per row is pure repeated work.  This checker computes
    each cfg constant once and reads each distinct source once (memoized
    per stat identity via :func:`_source_body`), then answers rows from
    those.  A fresh checker per batch keeps freshness: a source edited
    mid-batch is seen by the next batch, and within a batch rows for one
    file agree on the body read.
    """

    __slots__ = (
        "_bodies",
        "_cfg",
        "_compiler_hash",
        "_defines",
        "_headers_fp",
        "_lock",
        "_override_cm",
        "_overrides",
    )

    def __init__(self, cfg: Any) -> None:
        self._cfg = cfg
        self._compiler_hash: str | None = None
        self._defines: str | None = None
        self._override_cm: Any = None
        # One checker may be shared by pool workers (status/coverage scans):
        # the lazy cfg constants and the two memos are check-then-act
        # sequences, so each dict publish is under this lock.  Fill work
        # (hash, stat/read, override resolve, header fp) runs *outside* it
        # and re-checks before store: holding the lock across include-closure
        # I/O nested under ``_INCLUDE_CLOSURE_LOCK`` and starved sibling
        # workers on every other key.
        self._lock = threading.Lock()
        # resolved source path spelling -> (bytes, digest) or None (unreadable),
        # the order _source_body returns.
        self._bodies: dict[str, tuple[bytes, str] | None] = {}
        # (dir, toolchain, cflags, module) -> resolved overrides. The shared
        # memo already answers repeats, but building its key re-walks the
        # library-override fingerprint per row; within one batch scan the
        # same tuple resolves identically, so answer it here.
        self._overrides: dict[tuple[str, str, str, str], tuple[str | None, str]] = {}
        # (source_str, cflags, toolchain) -> entry_headers_fp. Multi-function TUs share the
        # pinned source bytes from self._bodies and the same cflags, so computing
        # the header closure once per (source, cflags) avoids redundant scans.
        self._headers_fp: dict[tuple[str, str, str | None], str] = {}

    def __enter__(self) -> Self:
        from rebrew.compiler.overrides import batch_override_scope

        self._override_cm = batch_override_scope()
        self._override_cm.__enter__()
        return self

    def __exit__(self, *exc: object) -> None:
        cm = self._override_cm
        self._override_cm = None
        if cm is not None:
            # A teardown failure while a body exception is in flight must
            # not replace it; on a clean body it propagates as this exit's
            # own failure.
            if exc and exc[0] is not None:
                try:
                    cm.__exit__(*exc)
                except Exception:
                    logging.getLogger(__name__).warning(
                        "batch override scope teardown failed during error handling",
                        exc_info=True,
                    )
            else:
                cm.__exit__(*exc)

    def _compiler_current(self, evidence: dict[str, Any]) -> bool:
        try:
            with self._lock:
                compiler_hash = self._compiler_hash
            if compiler_hash is None:
                computed = compiler_config_hash(self._cfg)
                with self._lock:
                    if self._compiler_hash is None:
                        self._compiler_hash = computed
                    compiler_hash = self._compiler_hash
            if compiler_hash != evidence["compiler_hash"]:
                return False
            with self._lock:
                defines = self._defines
            if defines is None:
                computed_defines = cfg_defines_fingerprint(self._cfg)
                with self._lock:
                    if self._defines is None:
                        self._defines = computed_defines
                    defines = self._defines
            return defines == evidence.get("defines")
        except OSError, AttributeError, TypeError, ValueError:
            return False

    def _body(self, source: Path) -> tuple[bytes, str] | None:
        key = str(source)
        with self._lock:
            if key in self._bodies:
                return self._bodies[key]
        result: tuple[bytes, str] | None
        try:
            st = source.stat()
            result = _source_body(
                str(resolved_path(source)),
                st.st_mtime_ns,
                st.st_size,
                st.st_ino,
                st.st_ctime_ns,
            )
        except OSError:
            result = None
        with self._lock:
            if key in self._bodies:
                return self._bodies[key]
            self._bodies[key] = result
            return result

    def __call__(self, entry: dict[str, Any]) -> float | None:
        """Return the row's similarity only while its inputs are current."""
        cfg = self._cfg
        value = entry.get("similarity")
        evidence = entry.get("verification")
        if value is None or type(evidence) is not dict or not entry.get("file"):
            return None
        if not evidence.keys() >= _REQUIRED_EVIDENCE_KEYS:
            return None
        if evidence.get("status") != entry.get("status") or evidence.get("similarity") != value:
            return None
        tv = type(value)
        if not ((tv is float and 0.0 <= value <= 100.0) or (tv is int and 0 <= value <= 100)):
            try:
                validate_metadata_field("similarity", value)
            except ValueError:
                return None
        if not self._compiler_current(evidence) or str(entry.get("size")) != evidence.get(
            "reference_size"
        ):
            return None
        # A row's file identity is relative to the metadata root (identity_file).
        source = contained_path(cfg.metadata_dir, entry["file"])
        if source is None:
            return None
        override_key = (
            str(source.parent),
            str(entry.get("toolchain", "")),
            str(entry.get("cflags", "")),
            str(evidence.get("module", "")),
        )
        with self._lock:
            resolved = self._overrides.get(override_key)
        if resolved is None:
            resolved = resolve_compile_overrides_cached(
                cfg,
                source.parent,
                entry.get("toolchain", ""),
                entry.get("cflags", ""),
                evidence.get("module", ""),
            )
            with self._lock:
                prior = self._overrides.get(override_key)
                if prior is None:
                    self._overrides[override_key] = resolved
                else:
                    resolved = prior
        toolchain, cflags = resolved
        if (toolchain or DEFAULT_TOOLCHAIN) != evidence.get("toolchain") or cflags != evidence.get(
            "cflags"
        ):
            return None
        body = self._body(source)
        if body is None:
            return None
        data, digest = body
        if digest != evidence["source_hash"]:
            return None
        headers_key = (str(source), evidence["cflags"], toolchain)
        with self._lock:
            headers_fp = self._headers_fp.get(headers_key)
        if headers_fp is None:
            # An unresolvable include closure leaves this row without a similarity,
            # as _source_inputs_current does, instead of aborting the scan.
            try:
                headers_fp = entry_headers_fp(
                    cfg, source, evidence["cflags"], source_bytes=data, toolchain=toolchain
                )
            except OSError, AttributeError, TypeError, ValueError:
                return None
            with self._lock:
                prior_fp = self._headers_fp.get(headers_key)
                if prior_fp is None:
                    self._headers_fp[headers_key] = headers_fp
                else:
                    headers_fp = prior_fp
        return float(value) if headers_fp == evidence["headers_hash"] else None


def similarity_checker(cfg: Any) -> _SimilarityChecker:
    """Return a batch checker for rows sharing *cfg* (see :class:`_SimilarityChecker`)."""
    return _SimilarityChecker(cfg)


def current_similarity(cfg: Any, entry: dict[str, Any]) -> float | None:
    """Read a comparison percentage only while its verdict and inputs are current.

    Batch callers should use :func:`similarity_checker` once per scan so cfg
    constants and per-file bodies are computed once, not per row.
    """
    return _SimilarityChecker(cfg)(entry)
