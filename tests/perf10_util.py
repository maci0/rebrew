"""Shared refusal checks for the perf10 bench runners.

Each runner wires its own workload table and exit path around the shared
``bench_hotpaths`` verdict code, so the rows differ per runner; the check
that a sub-floor sample count is refused before timing is identical.
"""

from __future__ import annotations

from typing import Any

import pytest


def assert_measure_refuses_too_few_samples(bench: Any) -> None:
    """A sub-floor sample count timed runs no verdict can read.

    It read inconclusive (exit 0) over a doubled median. Refuse before
    timing (delegated to ``bench_hotpaths.measure``).
    """
    with pytest.raises(RuntimeError, match="too few timed samples"):
        bench.measure(lambda: None, cache_state="x", repeat=2)
