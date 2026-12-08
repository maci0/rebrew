"""Compile-cost gate verdicts: medians decide, unverifiable baselines refuse."""

import pytest

from tools.c_compile_cost import growth_report


def _row(cpu: float, samples: list[float] | None = None) -> dict[str, object]:
    row: dict[str, object] = {"source": "s.c", "mode": "-O2", "cpu_seconds": cpu}
    if samples is not None:
        row["cpu_samples_seconds"] = samples
    return row


def test_median_of_samples_decides_not_the_outlier() -> None:
    # One quantized/preempted compile in five samples must not move the
    # verdict: the median is the figure, samples recompute it.
    current = _row(0.237, [0.29, 0.236, 0.237, 0.238, 0.234])
    assert growth_report([current], [_row(0.237)]) == []


def test_planted_median_growth_fails_the_gate() -> None:
    current = _row(0.31, [0.31, 0.31, 0.31, 0.31, 0.31])
    problems = growth_report([current], [_row(0.237)])
    assert len(problems) == 1 and problems[0].startswith("growth:")


def test_max_growth_widens_the_budget() -> None:
    current = _row(0.35)
    assert growth_report([current], [_row(0.237)], max_growth=0.5) == []


def test_zero_baseline_figure_refuses_instead_of_passing() -> None:
    with pytest.raises(ValueError, match="not positive"):
        growth_report([_row(0.3)], [_row(0.0)])


def test_duplicate_baseline_row_refuses() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        growth_report([_row(0.3)], [_row(0.237), _row(0.237)])


def test_tampered_median_refuses() -> None:
    with pytest.raises(ValueError, match="do not recompute"):
        growth_report([_row(0.3)], [_row(0.1, [0.237, 0.237, 0.237])])
