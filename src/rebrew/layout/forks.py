"""Run independent pure Python work on several processors."""

from __future__ import annotations

import functools
import gc
import multiprocessing
import sys
import warnings
from concurrent.futures import ProcessPoolExecutor
lazy from collections.abc import Callable, Sequence
lazy from typing import Any

#: Work of the map that runs; a forked child finds it, so it needs no pickling.
_work: Callable[[int], Any] | None = None


def fork_map[T, R](work: Callable[[T], R], items: Sequence[T], jobs: int) -> list[R]:
    """Results of *work* for all *items*, in their order.

    Children are forked, so they share what the caller has loaded, and changes they make to it
    are lost. Other systems than Linux do the work here, one item at a time.
    """
    global _work
    jobs = min(jobs, len(items))
    if jobs < 2 or sys.platform != "linux" or _work is not None:
        return [work(item) for item in items]
    _work = functools.partial(_item, work, items)
    try:
        with warnings.catch_warnings():
            # The threads belong to NumPy's libraries, which are ready for a fork.
            warnings.filterwarnings("ignore", "This process .* is multi-threaded")
            context = multiprocessing.get_context("fork")
            with ProcessPoolExecutor(jobs, mp_context=context, initializer=gc.freeze) as pool:
                return list(pool.map(_run, range(len(items))))
    finally:
        _work = None


def _item[T, R](work: Callable[[T], R], items: Sequence[T], index: int) -> R:
    return work(items[index])


def _run(index: int) -> Any:
    assert _work is not None
    return _work(index)
