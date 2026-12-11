"""Shared helper: bounded joins for the thread-based concurrency tests.

A bare ``Thread.join()`` on a non-daemon thread turns a deadlock
into a CI hang until job timeout, naming no test. :func:`join_all` joins under
a deadline and fails naming the surviving thread.

Importable from tests/ because pytest puts the test directory on ``sys.path``.
"""

from __future__ import annotations

lazy import threading
lazy import time
lazy from collections.abc import Iterable

JOIN_TIMEOUT_SECONDS = 30.0


def join_all(threads: Iterable[threading.Thread], timeout: float = JOIN_TIMEOUT_SECONDS) -> None:
    """Join every thread, failing if any is still alive after *timeout*.

    *timeout* is one shared deadline for the whole set, not a per-thread budget:
    N hung workers must fail in about *timeout* seconds, not ``N * timeout``.
    """
    remaining = list(threads)
    deadline = time.monotonic() + timeout
    for thread in remaining:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        thread.join(left)
    stuck = [t.name for t in remaining if t.is_alive()]
    assert not stuck, f"threads still running after {timeout}s: {', '.join(stuck)}"
