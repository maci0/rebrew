"""c_compile_cost: compile-cost gate verdicts — medians decide, growth blocks.

Unverifiable baselines (duplicate rows, non-positive figures, stored
medians that do not recompute from kept samples) refuse instead of
passing; the checked-in baseline is the gate CI checks, never rewrites;
off its compiler the check skips loudly unless a verdict is required.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from tools import c_compile_cost
from tools.c_compile_cost import growth_report

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tools" / "c-compile-baseline.json"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
MAKEFILE = ROOT / "Makefile"


def test_pinned_cc_prefers_gcc_over_cc_symlink(monkeypatch: pytest.MonkeyPatch) -> None:
    # `cc` is a host-default symlink (clang here, gcc in CI); timing it makes
    # `make all` refuse the checked-in gcc baseline before `make doctor` names
    # the cause. Pin gcc like compiler/unshare.py, cc only as fallback.
    import shutil

    real_which = shutil.which

    def fake_which(name: str, path: str | None = None) -> str | None:
        return {"gcc": "/usr/bin/gcc", "cc": "/usr/bin/clang"}.get(name)

    monkeypatch.setattr(shutil, "which", fake_which)
    assert c_compile_cost.pinned_cc() == "/usr/bin/gcc"
    monkeypatch.setattr(
        shutil, "which", lambda name, path=None: "/usr/bin/cc" if name == "cc" else None
    )
    assert c_compile_cost.pinned_cc() == "/usr/bin/cc"
    monkeypatch.setattr(shutil, "which", lambda name, path=None: None)
    with pytest.raises(SystemExit, match="gcc/cc not on PATH"):
        c_compile_cost.pinned_cc()
    monkeypatch.setattr(shutil, "which", real_which)
    tool = (ROOT / "tools" / "c_compile_cost.py").read_text(encoding="utf-8")
    assert 'shutil.which("gcc") or shutil.which("cc")' in tool
    assert '= shutil.which("cc")' not in tool


def test_measured_flags_match_shipped_warning_set() -> None:
    # Measure what the gates and shipped helper pay: every -W flag in
    # compiler/unshare.py (except linker -Wl, spellings; this tool compiles -c)
    # plus -Werror/-U_FORTIFY_SOURCE, so warning-pass cost cannot hide behind
    # a -Wall-only measurement.
    unshare = (ROOT / "src" / "rebrew" / "compiler" / "unshare.py").read_text(encoding="utf-8")
    shipped = {
        token.strip('",')
        for token in unshare.split()
        if token.strip('",').startswith("-W") and not token.strip('",').startswith("-Wl,")
    }
    measured = {flag for flag in c_compile_cost._WARNING_FLAGS if flag.startswith("-W")}
    tool = (ROOT / "tools" / "c_compile_cost.py").read_text(encoding="utf-8")
    measured |= {token.strip('",') for token in tool.split() if token.strip('",').startswith("-W")}
    assert shipped <= measured
    assert "-U_FORTIFY_SOURCE" in tool


def _row(source: str, mode: str, cpu: float) -> dict[str, object]:
    return {
        "source": source,
        "mode": mode,
        "cpu_seconds": cpu,
        "wall_seconds": cpu,
        "cpu_samples_seconds": [cpu] * c_compile_cost._SAMPLES,
        "wall_samples_seconds": [cpu] * c_compile_cost._SAMPLES,
        "cc_version": "test-cc 1.0",
        "flags": list(c_compile_cost._FLAGS),
        "samples": c_compile_cost._SAMPLES,
    }


def _sampled_row(cpu: float, samples: list[float] | None = None) -> dict[str, object]:
    row: dict[str, object] = {
        "source": "s.c",
        "mode": "-O2",
        "cpu_seconds": cpu,
        "cc_version": "test-cc 1.0",
        "flags": list(c_compile_cost._FLAGS),
        "samples": c_compile_cost._SAMPLES,
    }
    # ``collect`` keeps both clocks' samples at the recorded count; the gate
    # refuses a cpu-only list as truncated, so doubles mirror that shape.
    # Default: a flat sample list that recomputes the median.
    if samples is None:
        samples = [cpu] * c_compile_cost._SAMPLES
    row["cpu_samples_seconds"] = samples
    row["wall_seconds"] = cpu
    row["wall_samples_seconds"] = list(samples)
    return row


def test_median_of_samples_decides_not_the_outlier() -> None:
    # One quantized/preempted compile in five samples must not move the
    # verdict: the median is the figure, samples recompute it.
    current = _sampled_row(0.237, [0.29, 0.236, 0.237, 0.238, 0.234])
    assert growth_report([current], [_sampled_row(0.237)]) == []


def test_planted_median_growth_fails_the_gate() -> None:
    current = _sampled_row(0.31, [0.31, 0.31, 0.31, 0.31, 0.31])
    problems = growth_report([current], [_sampled_row(0.237)])
    assert len(problems) == 1 and problems[0].startswith("growth:")


def test_max_growth_widens_the_budget() -> None:
    current = _sampled_row(0.35)
    assert growth_report([current], [_sampled_row(0.237)], max_growth=0.5) == []


def test_zero_baseline_figure_refuses_instead_of_passing() -> None:
    # Sample-less on purpose: keep the zero figure; the kept-samples refusal
    # now fires before the stored-figure positivity check.
    with pytest.raises(ValueError, match="unusable|not positive"):
        growth_report([_sampled_row(0.3)], [_sampled_row(0.0)])


def test_empty_baseline_refuses_instead_of_passing() -> None:
    with pytest.raises(ValueError, match="empty baseline"):
        growth_report([_sampled_row(0.3)], [])  # empty baseline read new-not-blocked, exit 0


def test_duplicate_baseline_row_refuses() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        growth_report([_sampled_row(0.3)], [_sampled_row(0.237), _sampled_row(0.237)])


def test_baseline_without_provenance_or_wrong_compiler_refuses() -> None:
    # A baseline naming another compiler (or none, predating provenance
    # fields) timed different work, so its growth budget verdicts nothing.
    current = _sampled_row(0.3)
    legacy = _sampled_row(0.237)
    del legacy["cc_version"]
    with pytest.raises(ValueError, match="cc_version"):
        growth_report([current], [legacy])
    other = _sampled_row(0.237)
    other["cc_version"] = "other-cc 2.0"
    with pytest.raises(ValueError, match="cc_version"):
        growth_report([current], [other])
    wrong_flags = _sampled_row(0.237)
    wrong_flags["flags"] = ["-std=c11"]
    with pytest.raises(ValueError, match="flags"):
        growth_report([current], [wrong_flags])
    wrong_samples = _sampled_row(0.237)
    wrong_samples["samples"] = 1
    with pytest.raises(ValueError, match="samples"):
        growth_report([current], [wrong_samples])


def test_tampered_median_refuses() -> None:
    with pytest.raises(ValueError, match="do not recompute"):
        growth_report([_sampled_row(0.3)], [_sampled_row(0.1, [0.237] * c_compile_cost._SAMPLES)])


def test_sample_less_rows_refuse_instead_of_verdicting_stored_median() -> None:
    # A median-only row cannot recompute its figure; a 10x-inflated baseline
    # passed a planted growth (exit 0) when neither clock kept samples.
    # Refuse both sides.
    current = _sampled_row(0.31)
    inflated = _sampled_row(2.37)
    del inflated["cpu_samples_seconds"], inflated["wall_samples_seconds"]
    with pytest.raises(ValueError, match="no kept samples"):
        growth_report([current], [inflated])
    sample_less_current = _sampled_row(2.37)
    del sample_less_current["cpu_samples_seconds"], sample_less_current["wall_samples_seconds"]
    with pytest.raises(ValueError, match="no kept samples"):
        growth_report([sample_less_current], [_sampled_row(0.237)])


def test_truncated_wall_samples_refuse() -> None:
    # One clock keeps fewer samples than recorded (later units dropped), so the
    # stored median decides unchecked. Refuse whole, like a tampered median.
    baseline = _sampled_row(0.237, [0.237] * c_compile_cost._SAMPLES)
    baseline["wall_samples_seconds"] = [0.237] * 3
    with pytest.raises(ValueError, match="not the recorded"):
        growth_report([_sampled_row(0.3)], [baseline])


class TestGrowthReport:
    def test_blocks_growth_over_budget(self) -> None:
        rows = [_row("src/x.c", "-O2", 10.0)]
        baseline = [_row("src/x.c", "-O2", 1.0)]
        problems = c_compile_cost.growth_report(rows, baseline)
        assert problems == ["growth: src/x.c @ -O2 cpu 1.000s -> 10.000s (+900.0%)"]

    def test_allows_growth_within_budget(self) -> None:
        rows = [_row("src/x.c", "-O2", 1.2)]
        baseline = [_row("src/x.c", "-O2", 1.0)]
        assert c_compile_cost.growth_report(rows, baseline) == []

    def test_custom_budget_is_honored(self) -> None:
        rows = [_row("src/x.c", "-O2", 1.3)]
        baseline = [_row("src/x.c", "-O2", 1.0)]
        blocked = c_compile_cost.growth_report(rows, baseline)
        allowed = c_compile_cost.growth_report(rows, baseline, max_growth=0.5)
        assert [p.split(":", 1)[0] for p in blocked] == ["growth"]
        assert allowed == []

    def test_new_and_removed_are_listed_not_blocked(self) -> None:
        rows = [_row("src/new.c", "-O0", 1.0)]
        baseline = [_row("src/old.c", "-O0", 1.0)]
        problems = c_compile_cost.growth_report(rows, baseline)
        assert problems == [
            "new: src/new.c @ -O0 (listed, not blocked)",
            "removed: src/old.c @ -O0 (listed, not blocked)",
        ]

    def test_self_baseline_never_blocks_informative_only(self) -> None:
        # A same-run baseline compares code to itself, so no growth line can
        # appear; the gate uses the checked-in fixture (see CI pin).
        rows = [_row("src/x.c", "-O2", 10.0)]
        assert c_compile_cost.growth_report(rows, list(rows)) == []


class TestCheckedInBaseline:
    def test_baseline_covers_every_shipped_source_and_mode(self) -> None:
        rows = json.loads(BASELINE.read_text(encoding="utf-8"))
        shipped = {
            (p.relative_to(ROOT).as_posix(), mode)
            for p in c_compile_cost.shipped_sources()
            for mode in ("-O0", "-O2")
        }
        recorded = {(row["source"], row["mode"]) for row in rows}
        assert recorded == shipped
        for row in rows:
            assert row["cpu_seconds"] > 0
            assert isinstance(row["object_bytes"], int)
            assert row["cc_version"]
            assert row["flags"] == list(c_compile_cost._FLAGS)
            assert row["samples"] == c_compile_cost._SAMPLES

    def test_main_check_blocks_on_growth(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps([_row("src/x.c", "-O2", 1.0)]), encoding="utf-8")
        monkeypatch.setattr(c_compile_cost, "cc_version", lambda: "test-cc 1.0")
        monkeypatch.setattr(c_compile_cost, "collect", lambda: [_row("src/x.c", "-O2", 10.0)])
        monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
        assert c_compile_cost.main() == 1

    def test_retimed_runs_on_one_compiler_pass_the_same_baseline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Two timings of one tree never agree to the microsecond (0.051868
        # vs 0.050071 s here); the budget, not byte equality, decides.
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps([_row("src/x.c", "-O2", 0.051868)]), encoding="utf-8")
        monkeypatch.setattr(c_compile_cost, "cc_version", lambda: "test-cc 1.0")
        monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
        for cpu in (0.050071, 0.051868 * (1 + c_compile_cost.MAX_GROWTH)):
            monkeypatch.setattr(
                c_compile_cost, "collect", lambda cpu=cpu: [_row("src/x.c", "-O2", cpu)]
            )
            assert c_compile_cost.main() == 0
            assert "within 25% CPU budget" in capsys.readouterr().out

    def test_off_the_baseline_compiler_skips_loudly_without_timing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        baseline = tmp_path / "baseline.json"
        row = _row("src/x.c", "-O2", 1.0)
        row["cc_version"] = "gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"
        baseline.write_text(json.dumps([row]), encoding="utf-8")
        monkeypatch.setattr(c_compile_cost, "cc_version", lambda: "gcc (GCC) 16.2.1 20260601")

        def collect() -> list[dict[str, object]]:
            raise AssertionError("timed compiles with no verdict to give")

        monkeypatch.setattr(c_compile_cost, "collect", collect)
        monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
        assert c_compile_cost.main() == 0
        out = capsys.readouterr().out
        assert out.startswith("SKIPPED-c-compile-cost:")
        assert "'gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0'" in out
        assert "'gcc (GCC) 16.2.1 20260601'" in out
        assert "within" not in out

        monkeypatch.setattr(
            sys, "argv", ["c_compile_cost", "--check", str(baseline), "--require-verdict"]
        )
        assert c_compile_cost.main() == 2
        captured = capsys.readouterr()
        assert "SKIPPED" not in captured.out
        assert "gcc (GCC) 16.2.1 20260601" in captured.err


class TestCiWiring:
    def test_ci_checks_checked_in_baseline_without_rewriting_it(self) -> None:
        """CI checks the checked-in baseline once and never rewrites it.

        Writing the baseline from the PR's own code and checking
        against it in the same run compares the code to itself, so no
        growth can ever block. Diffing a re-timed baseline fails every
        run instead: two timings never agree to the microsecond. CI
        runs the budget check alone and requires a verdict: off the
        baseline's compiler it fails where a local run skips.
        """
        import yaml

        job = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))["jobs"]["lint"]
        step = next(s for s in job["steps"] if s["name"] == "C compile cost check")
        run = step["run"]
        assert run.count("make c-compile-cost") == 1
        assert "make c-compile-cost C_COMPILE_REQUIRE_VERDICT=1\n" in run
        assert "C_COMPILE_REFRESH" not in run
        assert "--output" not in run
        assert "git diff" not in run
        assert "build/c-compile-baseline.json" not in run
        text = MAKEFILE.read_text(encoding="utf-8")
        assert "C_COMPILE_BASELINE ?= tools/c-compile-baseline.json" in text
        assert "C_COMPILE_REFRESH" in text
        recipe = text.split("\nc-compile-cost:", 1)[1].split("\nc-unoptimized-check:", 1)[0]
        assert "--check" in recipe
        assert "$(if $(C_COMPILE_REQUIRE_VERDICT),--require-verdict)" in recipe
        assert "C_COMPILE_REFRESH" in recipe
        assert "tools/c-compile-baseline.json" in text
        # The skip probe must accept the compiler the tool times: `command -v cc`
        # alone skips a gcc-only host the tool could run on, and passes a
        # clang-cc host through to a refusal the baseline never asked for.
        assert "command -v gcc" in recipe and "command -v cc" in recipe
        assert "SKIPPED-c-compile-cost: gcc/cc" in recipe
