"""Bounded joins for the suite's thread-based concurrency tests."""

from __future__ import annotations

import threading

import pytest
from thread_util import join_all


def test_join_all_uses_one_shared_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """N hung workers must fail in about *timeout* seconds, not N times that.

    Judge the budgets handed to ``join``, not wall time: a shared or
    loaded machine stretches elapsed time past any bound while the
    shared-deadline arithmetic stays correct, failing an unchanged
    build. One shared deadline means the budgets shrink monotonically
    and never sum past *timeout* (plus a small epsilon for the clock
    read between joins); a per-thread budget sums to N times it.
    """
    budgets: list[float | None] = []
    real_join = threading.Thread.join

    def recording_join(self: threading.Thread, timeout: float | None = None) -> None:
        budgets.append(timeout)
        real_join(self, timeout)

    monkeypatch.setattr(threading.Thread, "join", recording_join)
    blockers = [threading.Event() for _ in range(4)]
    threads = [
        threading.Thread(target=event.wait, name=f"stuck-{index}", daemon=True)
        for index, event in enumerate(blockers)
    ]
    for thread in threads:
        thread.start()
    with pytest.raises(AssertionError, match="threads still running after 0.2s"):
        join_all(threads, timeout=0.2)
    handed = [budget for budget in budgets if budget is not None]
    assert handed, "join_all handed no join budget"
    assert all(budget <= 0.2 for budget in handed), handed
    assert sum(handed) <= 0.2 + 0.05, f"per-join budgets sum past one deadline: {handed}"
    assert handed == sorted(handed, reverse=True), f"budgets do not shrink: {handed}"
    for event in blockers:
        event.set()
    join_all(threads, timeout=1.0)


def test_join_all_accepts_finished_threads() -> None:
    started = threading.Event()
    thread = threading.Thread(target=started.set, name="done")
    thread.start()
    join_all([thread], timeout=1.0)
    assert started.is_set()
