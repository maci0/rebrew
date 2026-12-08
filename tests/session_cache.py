"""Results a test session builds once and every xdist worker reuses.

A module- or session-scoped fixture runs once per xdist worker, so a fixture
that analyses a binary repeated that analysis on every worker that ran one of
the module's tests. :func:`build_once` builds a directory once per session:
the first worker to ask builds it under an exclusive lock and the others wait
for it. Callers copy before they write; nothing here enforces that.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
from typing import Any, TextIO
lazy from collections.abc import Callable, Generator
lazy from pathlib import Path

import pytest

try:
    import fcntl
except ImportError:  # Windows: no fcntl; msvcrt locking below takes over.
    fcntl = None  # type: ignore[assignment]

_DONE = "session-cache.json"


@contextlib.contextmanager
def _exclusive_lock(lock_fh: TextIO) -> Generator[None]:
    """Hold an exclusive lock portably: ``fcntl.flock`` or ``msvcrt.locking``."""
    if fcntl is not None:
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_fh, fcntl.LOCK_UN)
        return
    import msvcrt

    lock_fh.seek(0)
    msvcrt.locking(lock_fh.fileno(), msvcrt.LK_LOCK, 1)
    try:
        yield
    finally:
        lock_fh.seek(0)
        with contextlib.suppress(OSError):
            msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)


def shared_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The session's directory every worker sees.

    Under xdist each worker's base temp is ``<session>/popen-gwN``, so the
    parent belongs to this session alone; without xdist it is the base temp.
    """
    base = tmp_path_factory.getbasetemp()
    root = (base.parent if os.environ.get("PYTEST_XDIST_WORKER") else base) / "session-cache"
    root.mkdir(exist_ok=True)
    return root


def build_once(
    tmp_path_factory: pytest.TempPathFactory, name: str, build: Callable[[Path], Any]
) -> tuple[Path, Any]:
    """``(directory, build(directory))``, built by the first caller in the session.

    *build* fills the empty *directory* in place, since its result may name
    paths inside it, and returns a JSON value. A build that raises leaves no
    result: the directory is removed and the next caller builds again.
    """
    root = shared_root(tmp_path_factory)
    directory = root / name
    done = root / f"{name}.{_DONE}"
    with (root / f"{name}.lock").open("w") as lock, _exclusive_lock(lock):
        if done.is_file():
            return directory, json.loads(done.read_text(encoding="utf-8"))
        if directory.exists():  # a build that died without its result
            shutil.rmtree(directory)
        directory.mkdir()
        try:
            value = build(directory)
        except BaseException:
            shutil.rmtree(directory)
            raise
        done.write_text(json.dumps(value), encoding="utf-8")
        return directory, value
