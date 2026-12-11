"""Bounded joins for the suite's thread-based concurrency tests."""

from __future__ import annotations

import threading
import time

import pytest
from thread_util import join_all


def test_join_all_uses_one_shared_deadline() -> None:
    """N hung workers must fail in about *timeout* seconds, not N times that."""
    blockers = [threading.Event() for _ in range(4)]
    threads = [
        threading.Thread(target=event.wait, name=f"stuck-{index}", daemon=True)
        for index, event in enumerate(blockers)
    ]
    for thread in threads:
        thread.start()
    started = time.monotonic()
    with pytest.raises(AssertionError, match="threads still running after 0.2s"):
        join_all(threads, timeout=0.2)
    elapsed = time.monotonic() - started
    assert elapsed < 0.8, f"join_all waited {elapsed:.2f}s for a 0.2s deadline"
    for event in blockers:
        event.set()
    join_all(threads, timeout=1.0)


def test_join_all_accepts_finished_threads() -> None:
    started = threading.Event()
    thread = threading.Thread(target=started.set, name="done")
    thread.start()
    join_all([thread], timeout=1.0)
    assert started.is_set()
