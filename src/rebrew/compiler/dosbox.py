"""compiler/dosbox.py: sandbox directories for the 16-bit DOSBox toolchains.

DOSBox 0.74-3 breaks when the mounted drive sits on tmpfs (e.g. ``/tmp``):
the autoexec shell starts treating commands as ``cd`` and nothing runs.
Sandboxes must therefore live on a non-tmpfs filesystem (the user home when
writable, else a real-disk fallback; see :func:`make_sandbox_dir`).
"""

from __future__ import annotations

import itertools
import logging
import threading
lazy import atexit
lazy import shutil
lazy from pathlib import Path

from rebrew.errors import RebrewError


class DosboxError(RebrewError, RuntimeError):
    """No DOSBox sandbox directory could be created."""


log = logging.getLogger(__name__)


def remove_sandbox_tree(path: Path) -> None:
    """Delete *path*, warning when it survives (busy mount, permissions).

    ``ignore_errors=True`` alone strands a multi-GB sandbox with no trace
    when the delete fails for a reason other than a vanished tree; the
    stale sweep is the only later reclaim, so the failure must be visible.
    """
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        if path.exists():
            log.warning(
                "could not remove DOSBox sandbox %s (leaving for stale sweep): %s", path, exc
            )
        return


#: Sandboxes created by :func:`make_sandbox_dir` (default 16-bit workdirs).
#: One atexit hook sweeps the list; registering ``rmtree`` per call would
#: accumulate one callback (and leave every dir live) until process exit.
_SANDBOXES: list[Path] = []
#: Reuse one sandbox per *(prefix, thread)*. Sequential 16-bit TU compiles no longer accumulate
#: staged trees until atexit. Parallel verify -j N / GA workers need isolated trees: shared
#: ``.OBJ``/``.EXE`` names silently mixed outputs.
#:
#: Use never-reused :data:`_SANDBOX_TOKENS` instead of ``threading.get_ident()``: CPython
#: recycles dead thread IDs, giving new workers stale trees. Reap retired workers, including
#: each ``verify --watch`` pass's ThreadPoolExecutor, to avoid one leaked dir per thread until
#: exit. :data:`_SANDBOX_LOCK` guards check-and-create and list/dict mutation against races and
#: orphaned dirs.
_SANDBOX_BY_PREFIX: dict[tuple[str, int], Path] = {}
_SANDBOX_TOKENS = threading.local()
#: ``itertools.count.next`` is not atomic (the hazard the dashboard and ops
#: request-id minters guard): free-threaded, two concurrent workers could get
#: the same token and staged tree, so :func:`_sandbox_token` advances it only
#: under :data:`_SANDBOX_LOCK`.
_SANDBOX_TOKEN_SEQ = itertools.count(1)
#: Sandbox token -> owning thread, for the liveness check in
#: :func:`_reap_dead_thread_sandboxes_locked`; guarded by :data:`_SANDBOX_LOCK`.
_SANDBOX_OWNER: dict[int, threading.Thread] = {}
_SANDBOX_ATEXIT_REGISTERED = False
_SANDBOX_LOCK = threading.Lock()


def _sandbox_token() -> int:
    """The calling thread's sandbox key, minted once and never reused.

    Re-registered when the reaper has forgotten it, so a live thread that
    outlives a reap still owns its sandbox.
    """
    token = getattr(_SANDBOX_TOKENS, "token", None)
    with _SANDBOX_LOCK:
        if token is None or token not in _SANDBOX_OWNER:
            token = next(_SANDBOX_TOKEN_SEQ)
            _SANDBOX_TOKENS.token = token
            _SANDBOX_OWNER[token] = threading.current_thread()
    return token


def _untrack_sandbox(path: Path) -> None:
    """Drop *path* from :data:`_SANDBOXES`, matching on resolved form.

    Caller must hold :data:`_SANDBOX_LOCK`.  A path can be handed back in a
    non-normalized spelling (``./sandbox``), which ``list.remove`` misses, so
    fall back to a linear scan by resolved path.
    """
    try:
        _SANDBOXES.remove(path)
    except ValueError:
        resolved = path.resolve()
        for i, s in enumerate(_SANDBOXES):
            if s == path or s.resolve() == resolved:
                del _SANDBOXES[i]
                break


def _reap_dead_thread_sandboxes_locked() -> list[Path]:
    """Drop map entries whose owner thread is gone; return paths to rmtree.

    Caller must hold :data:`_SANDBOX_LOCK`.  Removals happen under the lock;
    filesystem deletes run outside so a slow ``rmtree`` does not stall other
    workers' sandbox lookups.

    The owner sweep covers tokens that never published a sandbox as well: a
    worker whose :func:`writable_temp_dir` call raised still holds a token and
    a ``Thread`` object, and the sandbox pass alone would never see it.  A new
    pool per ``verify --watch`` pass retires those workers, so without this
    one entry (and its thread object) accumulated per failed spawn.
    """
    doomed: list[Path] = []
    for key, path in list(_SANDBOX_BY_PREFIX.items()):
        owner = _SANDBOX_OWNER.get(key[1])
        if owner is not None and owner.is_alive():
            continue
        _SANDBOX_BY_PREFIX.pop(key, None)
        _SANDBOX_OWNER.pop(key[1], None)
        _untrack_sandbox(path)
        doomed.append(path)
    for token, owner in list(_SANDBOX_OWNER.items()):
        if not owner.is_alive():
            del _SANDBOX_OWNER[token]
    return doomed


def make_sandbox_dir(prefix: str) -> Path:
    """Create a writable DOSBox sandbox dir, preferring a real-disk,
    container-visible location (see :func:`rebrew.compiler.temp_dirs.writable_temp_dir`).

    DOSBox breaks on tmpfs mounts and the docker runner mounts the workdir at
    /work, so the user cache dir is preferred when writable; read-only homes
    (sandboxed / CI) fall back to the workspace ``.cache`` and TMPDIR.  A
    candidate that turns out to be tmpfs is rejected outright
    (``require_real_disk=True``) rather than preferred, since XDG_CACHE_HOME
    and the system temp dir are both commonly tmpfs.

    Repeated calls with the same *prefix* on the **same thread** reuse the
    same directory (stale ``.OBJ``/``.EXE`` cleanup in the 16-bit compilers
    already assumes reuse).  Concurrent threads get distinct dirs so parallel
    compiles cannot clobber each other's staged outputs.  Distinct prefixes
    still get distinct dirs.  Sandboxes whose owner thread has exited are
    reaped on the next call (``verify --watch`` rebuilds its pool each pass).
    Every remaining tracked sandbox is removed at process exit;
    :func:`release_sandbox` reclaims one earlier.  Callers that must keep a
    sandbox for post-mortem inspection pass their own *workdir* instead and
    own its lifetime.

    Raises :class:`DosboxError` when no candidate is writable."""
    from rebrew.compiler.temp_dirs import writable_temp_dir

    # Per-thread key: sequential reuse on one worker, isolation across -j N.
    cache_key = (prefix, _sandbox_token())
    doomed: list[Path] = []
    existing_hit: Path | None = None
    with _SANDBOX_LOCK:
        doomed.extend(_reap_dead_thread_sandboxes_locked())
        existing = _SANDBOX_BY_PREFIX.get(cache_key)
        if existing is not None and existing.is_dir():
            existing_hit = existing
    for path in doomed:
        remove_sandbox_tree(path)
    if existing_hit is not None:
        return existing_hit

    try:
        sandbox = writable_temp_dir(prefix, require_real_disk=True)
    except OSError as exc:
        raise DosboxError(str(exc)) from exc
    # The path is spliced into the DOSBox conf as ``mount c "<sandbox>"``, and
    # the conf is a line-oriented command file: a quote or newline in the base
    # directory (it comes from TMPDIR / XDG_CACHE_HOME) would end the mount
    # argument and add conf commands.  Refuse rather than sanitize, matching
    # the project-dir refusal in decompiler.py.
    if any(ch in str(sandbox) for ch in '"\r\n'):
        remove_sandbox_tree(sandbox)
        raise DosboxError(
            f"temp base directory {str(sandbox)!r} has unsafe characters for a DOSBox conf"
        )
    register_error: BaseException | None = None
    with _SANDBOX_LOCK:
        # Re-check: another worker may have published the same key while
        # we created a dir; keep theirs and drop the orphan.  The orphan
        # delete happens after the lock is dropped, like the reaper's.
        existing = _SANDBOX_BY_PREFIX.get(cache_key)
        if existing is None or not existing.is_dir():
            global _SANDBOX_ATEXIT_REGISTERED
            if not _SANDBOX_ATEXIT_REGISTERED:
                try:
                    # _cleanup_sandboxes warns-and-continues per dir: a
                    # still-mounted sandbox ("Device or resource busy")
                    # must not turn interpreter shutdown into a traceback.
                    atexit.register(_cleanup_sandboxes)
                except BaseException as exc:
                    # Register before publishing: a failed registration
                    # (interpreter shutting down) would otherwise leave this
                    # sandbox tracked with no reaper ever learning about it.
                    register_error = exc
                else:
                    _SANDBOX_ATEXIT_REGISTERED = True
            if register_error is None:
                _SANDBOX_BY_PREFIX[cache_key] = sandbox
                _SANDBOXES.append(sandbox)
                return sandbox
    remove_sandbox_tree(sandbox)
    if register_error is not None:
        raise register_error
    # Fallthrough means the recheck found a live sandbox from another
    # worker (the None case publishes ours and returns above); ty cannot
    # correlate the two, so narrow explicitly.
    assert existing is not None, "sandbox recheck left no live directory"
    return existing


def tracked_sandbox_paths() -> frozenset[Path]:
    """Snapshot of live tracked sandbox bases, resolved where possible.

    ``temp_dirs.sweep_stale_temp_dirs`` consults this so an hourly re-sweep
    in a long-lived worker never removes a base this process still owns,
    however idle its mtimes have gone.
    """
    with _SANDBOX_LOCK:
        paths = set(_SANDBOXES) | set(_SANDBOX_BY_PREFIX.values())
    resolved_paths: set[Path] = set()
    for path in paths:
        try:
            resolved_paths.add(path.resolve())
        except OSError:
            resolved_paths.add(path)
    return frozenset(resolved_paths)


def untrack_sandbox(path: Path) -> None:
    """Drop *path* from the registries without deleting it.

    Pair with an out-of-band delete (see ``delphi16._discard_sandbox``):
    without it the swept path stays in the atexit list and the per-thread
    map for the process lifetime, one dead entry per swept build in a
    long-lived worker.
    """
    with _SANDBOX_LOCK:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        stale_prefixes = [
            p for p, s in _SANDBOX_BY_PREFIX.items() if s == path or s.resolve() == resolved
        ]
        for p in stale_prefixes:
            _SANDBOX_BY_PREFIX.pop(p, None)
        _untrack_sandbox(path)


def release_sandbox(path: Path) -> None:
    """Remove a sandbox previously returned by :func:`make_sandbox_dir`.

    Idempotent: unknown or already-removed paths are ignored.  A directory
    that is still busy stays tracked so a later release or atexit can retry.
    """
    remove_sandbox_tree(path)
    if path.exists():
        return
    resolved = path.resolve()
    with _SANDBOX_LOCK:
        stale_prefixes = [p for p, s in _SANDBOX_BY_PREFIX.items() if s.resolve() == resolved]
        for p in stale_prefixes:
            _SANDBOX_BY_PREFIX.pop(p, None)
        _untrack_sandbox(path)


def _cleanup_sandboxes() -> None:
    """atexit: remove every sandbox created by :func:`make_sandbox_dir`."""
    global _SANDBOX_ATEXIT_REGISTERED
    with _SANDBOX_LOCK:
        # A test or embedder invoking this directly must not strand later
        # sandboxes without an exit hook: re-arm so the next creation
        # re-registers (see make_sandbox_dir's once-guard).
        _SANDBOX_ATEXIT_REGISTERED = False
        dirs = list(_SANDBOXES)
        _SANDBOXES.clear()
        _SANDBOX_BY_PREFIX.clear()
        _SANDBOX_OWNER.clear()
    for path in dirs:
        remove_sandbox_tree(path)


def read_uppercase(sandbox: Path, name: str) -> str:
    """Read a file DOSBox wrote; it FAT-uppercases names (DCCOUT.TXT)."""
    for candidate in (sandbox / name.upper(), sandbox / name):
        if candidate.exists():
            return candidate.read_text(encoding="utf-8", errors="replace")
    return ""


__all__ = [
    "DosboxError",
    "make_sandbox_dir",
    "read_uppercase",
    "release_sandbox",
    "remove_sandbox_tree",
    "tracked_sandbox_paths",
    "untrack_sandbox",
]
