"""Shared refusal checks for the perf10 bench runners.

Each runner wires its own workload table and exit path around the shared
``bench_hotpaths`` verdict code, so the rows differ per runner; the check
that a sub-floor sample count is refused before timing is identical.
"""

from __future__ import annotations

import platform
import sys
from pathlib import Path
from typing import Any

import pytest

from tools.bench_hotpaths import runner_fingerprint


def compare_baseline(bench: Any, workloads: dict[str, Any]) -> dict[str, Any]:
    """One validate_compare_baseline-shaped baseline for *bench*'s runner."""
    return {
        "benchmark_sha256": runner_fingerprint(Path(bench.__file__ or "")),
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": platform.platform(),
        "python": sys.version,
        "workloads": workloads,
    }


def assert_measure_refuses_too_few_samples(bench: Any) -> None:
    """A sub-floor sample count timed runs no verdict can read.

    It read inconclusive (exit 0) over a doubled median. Refuse before
    timing (delegated to ``bench_hotpaths.measure``).
    """
    with pytest.raises(RuntimeError, match="too few timed samples"):
        bench.measure(lambda: None, cache_state="x", repeat=2)
