"""Reentrant thread and process transactions for metadata storage backends."""

import contextlib
import threading
from dataclasses import dataclass
lazy from collections.abc import Generator
lazy from pathlib import Path

lazy from rebrew.utils import file_lock
lazy from rebrew.workspace.config import CONFIG_NAME


@dataclass
class _WriteLock:
    lock: threading.RLock
    count: int = 0


#: Per-file thread locks for :func:`file_transaction` (one lock per
#: metadata filename so the function and data stores don't contend).
#: Reentrant: a caller may hold the lock across a compound operation whose
#: helpers take it again (the GA batch splices a stub and promotes its STATUS
#: through ``update_source_status`` inside the same critical section).
#: ``filename -> [RLock, refcount]``: the refcount keeps the map bounded by
#: the live metadata filenames.  A lock per filename ever written would pin
#: one ``RLock`` per name for the life of a long-lived process (verify
#: --watch, dashboard), long after that file left the tree.
METADATA_WRITE_LOCKS: dict[str, _WriteLock] = {}
_METADATA_WRITE_LOCKS_LOCK = threading.Lock()

#: Per-thread reentrancy depth per resolved metadata path, so a nested acquisition
#: skips the ``flock`` (a second fd would deadlock against the first).
_METADATA_WRITE_DEPTH = threading.local()


@contextlib.contextmanager
def project_transaction(root: Path, filename: str) -> Generator[None]:
    """Keep backend selection fixed until a metadata transaction completes."""
    if filename != CONFIG_NAME and (root / CONFIG_NAME).is_file():
        with file_transaction(root, CONFIG_NAME):
            yield
    else:
        yield


@contextlib.contextmanager
def file_transaction(directory: Path, filename: str) -> Generator[None]:
    """Hold thread and cross-process locks during a file-backed transaction.

    File-backed stores, project configuration and coordinated edits use this
    lock. Each filename has a thread lock. An advisory ``.lock`` sidecar
    serializes writers across processes, using ``flock`` on Unix and
    ``msvcrt.locking`` on Windows.

    Reentrancy is per resolved path within a thread. A nested acquisition
    for the same path shares the sidecar lock until the outermost exit.
    """
    path = (directory / filename).resolve()
    # Reject directory-traversal filenames (e.g. "../../etc/passwd") — the
    # lock file is derived from this path and would otherwise escape the
    # project root.
    if Path(filename).name != filename or "/" in filename or "\\" in filename:
        raise ValueError(f"invalid metadata filename: {filename!r}")
    # Create the target directory before opening the ``.lock`` sidecar: the
    # first write into a fresh metadata root would otherwise crash with
    # FileNotFoundError inside lock acquisition. exist_ok keeps
    # concurrent creators safe.
    path.parent.mkdir(parents=True, exist_ok=True)
    with _METADATA_WRITE_LOCKS_LOCK:
        entry = METADATA_WRITE_LOCKS.get(filename)
        if entry is None:
            entry = _WriteLock(threading.RLock())
            METADATA_WRITE_LOCKS[filename] = entry
        entry.count += 1
        lock = entry.lock
    depth: dict[str, int] | None = getattr(_METADATA_WRITE_DEPTH, "depth", None)
    if depth is None:
        depth = {}
        _METADATA_WRITE_DEPTH.depth = depth
    # Depth is per resolved path, not per filename: a nested lock on the
    # same-named file in another root must still take that root's flock.
    key = str(path)
    try:
        with lock:
            if depth.get(key, 0):
                # Reentrant: this thread already holds the lock and the flock.
                # Re-opening the sidecar and flocking a second fd would block
                # against the first, so only track the depth here.
                depth[key] += 1
                try:
                    yield
                finally:
                    depth[key] -= 1
                return
            depth[key] = 1
            try:
                with file_lock(path.with_suffix(path.suffix + ".lock")):
                    yield
            finally:
                depth.pop(key, None)
    finally:
        with _METADATA_WRITE_LOCKS_LOCK:
            entry.count -= 1
            if entry.count == 0:
                del METADATA_WRITE_LOCKS[filename]
