"""Run the benchmark runners' output checks without their measurement cost."""

import functools
import importlib
lazy from typing import Any

lazy import pytest

from tools import bench_hotpaths

_RUNNERS = (
    "bench_perf10_analysis",
    "bench_perf10_formats",
    "bench_perf10_matcher",
    "bench_perf10_metadata",
    "bench_perf10_workflow",
    "bench_source_scans",
)
_provenance = functools.cache(bench_hotpaths.git_provenance)


def reuse_git_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read the checkout's revision and diff once per process, not twice per ``main``."""
    # The runners first: each binds the name lazily from bench_hotpaths.
    for name in _RUNNERS:
        monkeypatch.setattr(importlib.import_module(f"tools.{name}"), "git_provenance", _provenance)
    monkeypatch.setattr(bench_hotpaths, "git_provenance", _provenance)


def untimed_measure(fn: Any, repeat: int = 7, **kwargs: Any) -> dict[str, Any]:
    """Make the warm-up, reset and repeat calls of ``bench_hotpaths.measure`` only."""
    fn()
    for _ in range(repeat):
        reset = kwargs.get("reset")
        if reset is not None:
            reset()
        fn()
    samples = [1.0] * repeat
    return {
        "cpu_seconds": 1.0,
        "wall_seconds": 1.0,
        "cpu_samples": samples,
        "wall_samples": samples,
        "child_cpu_samples": [0.0] * repeat,
        "child_cpu_seconds": 0.0,
    }
