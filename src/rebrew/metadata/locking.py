"""Reentrant thread and process transactions for metadata storage backends."""

import contextlib
import threading
from dataclasses import dataclass
lazy from collections.abc import Generator
lazy from pathlib import Path

lazy from rebrew.utils import file_lock
lazy from rebrew.workspace.config import CONFIG_NAME


@dataclass(slots=True)
class _WriteLock:
    lock: threading.RLock
    count: int = 0


#: Per-path thread locks for :func:`file_transaction`, so the function
#: and data stores don't contend. Reentrant: compound operations retake it
#: (the GA batch splices a stub and promotes its STATUS through
#: ``update_source_status`` in one critical section).
#: ``resolved path -> [RLock, refcount]``: the refcount bounds the map to
#: live paths, so long-lived processes (verify --watch, dashboard) do not
#: pin an ``RLock`` per path ever written. Keyed by resolved path, not
#: filename: two roots sharing a filename have disjoint ``.lock``
#: sidecars, so a filename-keyed lock would serialize unrelated projects.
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
    # Reject traversal filenames (e.g. "../../etc/passwd"): the lock file
    # path derives from this and would escape the project root.
    if Path(filename).name != filename or "/" in filename or "\\" in filename:
        raise ValueError(f"invalid metadata filename: {filename!r}")
    # Create the directory before opening the ``.lock`` sidecar, else the
    # first write to a fresh root raises FileNotFoundError. exist_ok keeps
    # concurrent creators safe.
    path.parent.mkdir(parents=True, exist_ok=True)
    key = str(path)
    with _METADATA_WRITE_LOCKS_LOCK:
        entry = METADATA_WRITE_LOCKS.get(key)
        if entry is None:
            entry = _WriteLock(threading.RLock())
            METADATA_WRITE_LOCKS[key] = entry
        entry.count += 1
        lock = entry.lock
    depth: dict[str, int] | None = getattr(_METADATA_WRITE_DEPTH, "depth", None)
    if depth is None:
        depth = {}
        _METADATA_WRITE_DEPTH.depth = depth
    # Depth is per resolved path (same key as the registry): a nested lock
    # on the same-named file in another root must still take that root's
    # flock.
    try:
        with lock:
            if depth.get(key, 0):
                # This thread holds the lock and flock; flocking a second fd
                # would block against the first, so only track depth.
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
                del METADATA_WRITE_LOCKS[key]
