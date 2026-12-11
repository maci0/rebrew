"""Every benchmark runner refuses an optimized (``-O``) interpreter."""

import sys
lazy from types import ModuleType

import pytest

from tools import (
    bench_hotpaths,
    bench_perf10_analysis,
    bench_perf10_formats,
    bench_perf10_matcher,
    bench_perf10_metadata,
    bench_perf10_workflow,
    bench_source_scans,
)

_RUNNERS: list[tuple[ModuleType, bool, list[str]]] = [
    (bench_hotpaths, False, ["--json"]),
    (bench_perf10_analysis, False, ["--json"]),
    (bench_perf10_formats, False, ["--json"]),
    (bench_perf10_matcher, True, []),
    (bench_perf10_metadata, False, ["--json"]),
    (bench_perf10_workflow, True, []),
    (bench_source_scans, False, ["struct_scan"]),
]


@pytest.mark.parametrize(
    ("module", "takes_argv", "argv"),
    [
        pytest.param(module, takes_argv, argv, id=module.__name__)
        for module, takes_argv, argv in _RUNNERS
    ],
)
def test_main_refuses_optimized_mode(
    module: ModuleType,
    takes_argv: bool,
    argv: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # ``-O`` strips asserts, so timings there cannot stand in for the
    # shipped (standard) interpreter; every runner must refuse.
    # Pin a fixed hash seed so ``bench_source_scans`` (which always saves
    # JSON) reaches the optimized refusal under a bare pytest whose
    # ambient seed is ``random``.
    monkeypatch.setattr("tools.bench_hotpaths.HASH_SEED", "0")
    monkeypatch.setattr("tools.bench_hotpaths.HASH_RANDOMIZATION", False)
    if hasattr(module, "HASH_SEED"):
        monkeypatch.setattr(module, "HASH_SEED", "0")
    if hasattr(module, "HASH_RANDOMIZATION"):
        monkeypatch.setattr(module, "HASH_RANDOMIZATION", False)
    monkeypatch.setattr(module, "BUILD_MODE", "optimized")
    monkeypatch.setattr(sys, "argv", ["bench", *argv])
    with pytest.raises(SystemExit) as exc:
        module.main([]) if takes_argv else module.main()
    assert exc.value.code == 2
    assert "refusing to benchmark under -O" in capsys.readouterr().err
