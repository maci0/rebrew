"""c_compile_cost: each shipped C source timed against its checked-in copy in the same run.

Both sides compile interleaved after an untimed compile each; each side's
minimum CPU decides, growth past the budget blocks, unpaired sources and
a short source×mode row set are refused; the checked-in copies are what
CI checks, never rewrites.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from tools import c_compile_cost
from tools.c_compile_cost import growth_report

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tools" / "c-compile-baseline"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
MAKEFILE = ROOT / "Makefile"


@cache
def _makefile_text() -> str:
    """Makefile body; several gates in this module re-read it."""
    return MAKEFILE.read_text(encoding="utf-8")


@cache
def _ci_yml() -> Any:
    """Parsed ``ci.yml``; the lint-job gate re-parses the same workflow."""
    import yaml

    return yaml.safe_load(CI_YML.read_text(encoding="utf-8"))


@cache
def _tool_text() -> str:
    """``tools/c_compile_cost.py``; pin tests re-read the same source."""
    return (ROOT / "tools" / "c_compile_cost.py").read_text(encoding="utf-8")


@cache
def _unshare_text() -> str:
    """``compiler/unshare.py`` warning/hardening flags the cost tool must match."""
    return (ROOT / "src" / "rebrew" / "compiler" / "unshare.py").read_text(encoding="utf-8")


def test_pinned_cc_prefers_gcc_over_cc_symlink(monkeypatch: pytest.MonkeyPatch) -> None:
    # `cc` is a host-default symlink (clang here, gcc in CI); timing it prices
    # a compiler the shipped helper does not build with. Pin gcc like
    # compiler/unshare.py, cc only as fallback.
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
    tool = _tool_text()
    assert 'shutil.which("gcc") or shutil.which("cc")' in tool
    assert '= shutil.which("cc")' not in tool


def test_measure_forces_compiler_caches_off_and_scrubs_pkg_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ambient CCACHE_DISABLE was stripped without being reset to 1, and
    # pkg-config ran under the caller's PKG_CONFIG_PATH, so a ccache hit
    # or foreign cflags could decide the child-CPU min. Force both off
    # and scrub pkg-config into the same env as the timed compile.
    source = tmp_path / "x.c"
    source.write_text("int x;\n", encoding="utf-8")
    captured: dict[str, object] = {}

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        env = kwargs.get("env") or {}
        captured["env"] = env
        captured["cmd"] = cmd
        # Write the -o path so measure sees a real object (exit 0 alone is
        # not proof the compile reached disk).
        if "-o" in cmd:
            Path(cmd[cmd.index("-o") + 1]).write_bytes(b"\0")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setenv("CCACHE_DISABLE", "0")
    monkeypatch.setenv("SCCACHE_DISABLE", "0")
    monkeypatch.setenv("PKG_CONFIG_PATH", "/foreign/pkgconfig")
    monkeypatch.setenv("PKG_CONFIG_LIBDIR", "/foreign/libdir")
    # Wrapper-routing env must not survive either: a CCACHE_PREFIX or
    # distcc host list hands the compile off-process, and that CPU never
    # reaches RUSAGE_CHILDREN, so the min would price the hop.
    monkeypatch.setenv("CCACHE_PREFIX", "/usr/bin/distcc")
    monkeypatch.setenv("DISTCC_HOSTS", "host1")
    monkeypatch.setenv("ICECC_HOSTS", "host1")
    monkeypatch.setattr(c_compile_cost, "pinned_cc", lambda: "/usr/bin/gcc")
    cpus = iter([1.0, 1.25])
    monkeypatch.setattr(c_compile_cost, "child_cpu_s", lambda: next(cpus))
    monkeypatch.setattr(subprocess, "run", _fake_run)
    assert c_compile_cost.measure(source, "-O0", tmp_path) == pytest.approx(0.25)
    env = captured["env"]
    assert isinstance(env, dict)
    assert env.get("CCACHE_DISABLE") == "1"
    assert env.get("SCCACHE_DISABLE") == "1"
    assert "PKG_CONFIG_PATH" not in env
    assert "PKG_CONFIG_LIBDIR" not in env
    assert "CCACHE_PREFIX" not in env
    assert "DISTCC_HOSTS" not in env
    assert "ICECC_HOSTS" not in env
    tool = _tool_text()
    assert '"CCACHE_DISABLE": "1"' in tool
    assert '"SCCACHE_DISABLE": "1"' in tool


def test_measure_refuses_exit_zero_without_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A stub compiler that exits 0 without writing ``-o`` would let the
    # child-CPU sample price a no-op as the compile this gate times.
    source = tmp_path / "x.c"
    source.write_text("int x;\n", encoding="utf-8")

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(c_compile_cost, "pinned_cc", lambda: "/usr/bin/gcc")
    monkeypatch.setattr(c_compile_cost, "child_cpu_s", lambda: 1.0)
    monkeypatch.setattr(subprocess, "run", _fake_run)
    with pytest.raises(SystemExit, match="wrote no object"):
        c_compile_cost.measure(source, "-O0", tmp_path)


def test_growth_report_surfaces_inconclusive_shift_on_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A shift inside either side trimmed spread carries no verdict this
    # round. Blocking nothing there is right (host noise must not fail an
    # unchanged build), but returning empty silently let main print
    # within-budget over a shift the rounds never cleared. Say so on
    # stderr so the pass does not read as measured.
    wide = {
        "source": "src/x.c",
        "mode": "-O0",
        "baseline_cpu_seconds": 0.10,
        "cpu_seconds": 0.13,
        "baseline_cpu_samples_seconds": [0.10, 0.20, 0.30, 0.40, 0.50],
        "cpu_samples_seconds": [0.13, 0.26, 0.39, 0.52, 0.65],
    }
    assert growth_report([wide]) == []
    err = capsys.readouterr().err
    assert "inconclusive: src/x.c @ -O0" in err
    assert "no verdict this round, not a within-budget pass" in err


def test_growth_report_tight_spread_under_aa_floor_is_inconclusive(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Identical copies differ by under 4% (the documented A/A case), so a
    # +3% shift with zero spread (6dp rounding can collapse every sample)
    # carries no verdict: it must surface inconclusive, never block an
    # unchanged build, and never read as a measured within-budget pass.
    tight = {
        "source": "src/x.c",
        "mode": "-O2",
        "baseline_cpu_seconds": 1.0,
        "cpu_seconds": 1.03,
        "baseline_cpu_samples_seconds": [1.0] * 5,
        "cpu_samples_seconds": [1.03] * 5,
    }
    assert growth_report([tight]) == []
    err = capsys.readouterr().err
    assert "inconclusive: src/x.c @ -O2" in err
    assert "A/A floor" in err


def test_growth_report_tight_spread_past_aa_floor_blocks_nothing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A/A shape with drifted mins: identical copies whose deciding
    # mins land 6% apart with zero spread clear the 4% floor; under
    # the 25% budget nothing blocks and nothing is named (a pass,
    # not inconclusive). Only a shift past the budget blocks (see
    # test_growth_report_blocks_only_past_the_budget).
    drifted = {
        "source": "src/x.c",
        "mode": "-O2",
        "baseline_cpu_seconds": 1.0,
        "cpu_seconds": 1.06,
        "baseline_cpu_samples_seconds": [1.0] * 5,
        "cpu_samples_seconds": [1.06] * 5,
    }
    assert growth_report([drifted]) == []
    assert capsys.readouterr().err == ""


def test_growth_report_flat_min_over_shifted_median_is_inconclusive(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The deciding min is flat (one fast round), but every other round
    # costs +50% with tight spreads: the median shift clears both
    # spreads and the A/A floor while the min hides it. Return empty
    # silently and main prints within-budget over rounds that never
    # cleared; name it inconclusive on stderr, still blocking nothing.
    bimodal = {
        "source": "src/x.c",
        "mode": "-O2",
        "baseline_cpu_seconds": 1.0,
        "cpu_seconds": 1.0,
        "baseline_cpu_samples_seconds": [1.0] * 5,
        "cpu_samples_seconds": [1.0, 1.5, 1.5, 1.5, 1.5],
    }
    assert growth_report([bimodal]) == []
    err = capsys.readouterr().err
    assert "inconclusive: src/x.c @ -O2" in err
    assert "min decides nothing about the median" in err


def test_growth_report_flat_min_and_median_stays_silent(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Flat min and flat median: nothing regressed, nothing to name.
    flat = {
        "source": "src/x.c",
        "mode": "-O2",
        "baseline_cpu_seconds": 1.0,
        "cpu_seconds": 1.0,
        "baseline_cpu_samples_seconds": [1.0] * 5,
        "cpu_samples_seconds": [1.0] * 5,
    }
    assert growth_report([flat]) == []
    assert capsys.readouterr().err == ""


def test_compiler_identity_warns_when_unreadable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An unreadable compiler binary names no measured compiler: the
    # identity beside a figure must say it decides nothing, not pass
    # as the shipped helper rate on any host.
    missing = tmp_path / "nope-gcc"
    ident = c_compile_cost.compiler_identity(str(missing))
    assert "sha256=unreadable" in ident
    assert "compiler identity unreadable" in capsys.readouterr().err


def test_missing_child_cpu_counter_refuses_before_timing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # This gate's deciding figure is child CPU; there is no wall-time
    # fallback. An unreadable ``RUSAGE_CHILDREN`` must refuse at the door
    # (and say the timings decide nothing), never reach ``compare`` and
    # invent rates or crash mid-row as a within-budget pass.
    def _boom(*_a: object, **_k: object) -> object:
        raise OSError("RUSAGE_CHILDREN unavailable")

    monkeypatch.setattr(c_compile_cost.resource, "getrusage", _boom)
    with pytest.raises(SystemExit, match="decide nothing") as probe:
        c_compile_cost.require_child_cpu_counter()
    assert "child CPU not counted" in str(probe.value)
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
    # Door probe raises ``SystemExit`` (no wall-time fallback path that
    # could return 0/1/2 over invented rates).
    with pytest.raises(SystemExit, match="decide nothing") as through_main:
        c_compile_cost.main()
    assert "child CPU not counted" in str(through_main.value)


def test_measured_flags_match_shipped_warning_set() -> None:
    # Measure what the gates and shipped helper pay: every -W flag in
    # compiler/unshare.py (except linker -Wl, spellings; this tool compiles -c)
    # plus -Werror, so warning-pass cost cannot hide behind a -Wall-only
    # measurement. -O0 keeps -U_FORTIFY_SOURCE like c-unoptimized-check;
    # -O2 carries the shipped object hardening (fortify, stack protector,
    # PIE, CET) so the cost gate does not price a cheaper -O2 than the
    # helper. The Makefile -O0 gate and c-fast compile recipe must stay
    # in the same warning set, or the edit loop / cost check prices a
    # cheaper pass than CI and the helper build.
    unshare = _unshare_text()
    shipped = {
        token.strip('",')
        for token in unshare.split()
        if token.strip('",').startswith("-W") and not token.strip('",').startswith("-Wl,")
    }
    measured = {flag for flag in c_compile_cost._WARNING_FLAGS if flag.startswith("-W")}
    tool = _tool_text()
    measured |= {token.strip('",') for token in tool.split() if token.strip('",').startswith("-W")}
    # Non-vacuity: an empty shipped/measured set (a helper rename breaking
    # the text scrape) satisfies ``shipped <= measured`` checking nothing.
    assert shipped, "no -W flags scraped from the shipped helper; subset check would be vacuous"
    assert measured, "no -W flags in the measured set; subset check would be vacuous"
    assert shipped <= measured
    assert '"-U_FORTIFY_SOURCE"' in tool or "'-U_FORTIFY_SOURCE'" in tool
    assert c_compile_cost._SHIPPED_O2_OBJECT_FLAGS == (
        "-fstack-protector-strong",
        "-D_FORTIFY_SOURCE=2",
        "-fPIE",
        "-fcf-protection",
    )
    for flag in c_compile_cost._SHIPPED_O2_OBJECT_FLAGS:
        assert flag in unshare, flag
    makefile = _makefile_text()
    unopt_recipe = makefile.split("\nc-unoptimized-check:", 1)[1].split("\nc-optimized-check:", 1)[
        0
    ]
    gate_warnings = {
        token
        for token in unopt_recipe.replace("\\\n", " ").split()
        if token.startswith("-W") and not token.startswith("-Wl,")
    }
    assert gate_warnings, (
        "no -W flags in c-unoptimized-check recipe; subset checks would be vacuous"
    )
    assert gate_warnings <= measured
    fast_compile = makefile.split("\nc-fast:", 1)[1].split("\n# Per-source compile cost", 1)[0]
    # First cc -O0 -c line only (the object compile), not the thinner link smoke.
    fast_obj = fast_compile.split("cc -O0", 1)[1].split(" -c ", 1)[0]
    fast_warnings = {
        token
        for token in fast_obj.replace("\\\n", " ").split()
        if token.startswith("-W") and not token.startswith("-Wl,")
    }
    assert gate_warnings <= fast_warnings
    opt_recipe = makefile.split("\nc-optimized-check:", 1)[1].split("\nc-sanitizer-check:", 1)[0]
    for flag in c_compile_cost._SHIPPED_O2_OBJECT_FLAGS:
        assert flag in opt_recipe, flag


def _padding(count: int) -> str:
    """*count* small extern functions that compile clean under the measured warnings."""
    lines = []
    for n in range(count):
        lines.append(f"unsigned rebrew_pad_{n}(unsigned x);")
        lines.append(
            f"unsigned rebrew_pad_{n}(unsigned x) {{ unsigned y = x; "
            f"for (unsigned i = 0; i < {n % 7 + 3}u; i++) {{ y = y * 31u + i; }} return y; }}"
        )
    return "\n".join(lines) + "\n"


def _tree(root: Path, rels: list[str]) -> list[Path]:
    paths = []
    for rel in rels:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("int x;\n", encoding="utf-8")
        paths.append(path)
    return paths


def test_compare_interleaves_both_sides_after_an_untimed_compile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, baseline = tmp_path / "root", tmp_path / "baseline"
    shipped = _tree(root, ["src/x.c", "src/y.c"])
    _tree(baseline, ["src/x.c"])
    # D-engines16-1606: a slow stretch of the host slowed most compiles of an
    # unchanged source. The same stretch slows both sides of a round, and the
    # minimum needs one undisturbed compile, so no growth is reported.
    figures = {
        "baseline": iter([9.0, 0.237, 0.33, 0.31, 0.30, 0.32]),
        "current": iter([9.0, 0.33, 0.31, 0.236, 0.32, 0.30]),
    }
    calls: list[tuple[str, str]] = []

    def measure(source: Path, mode: str, tmp: Path) -> float:
        side = "baseline" if baseline in source.parents else "current"
        calls.append((side, mode))
        return next(figures[side])

    monkeypatch.setattr(c_compile_cost, "_ROOT", root)
    monkeypatch.setattr(c_compile_cost, "_MODES", ("-O0",))
    monkeypatch.setattr(c_compile_cost, "shipped_sources", lambda: shipped)
    monkeypatch.setattr(c_compile_cost, "measure", measure)
    rows = c_compile_cost.compare(baseline)
    assert calls == [
        ("baseline", "-O0"),
        ("current", "-O0"),
        *(
            call
            for i in range(c_compile_cost._ROUNDS)
            for call in (
                [("baseline", "-O0"), ("current", "-O0")]
                if i % 2 == 0
                else [("current", "-O0"), ("baseline", "-O0")]
            )
        ),
    ]
    assert rows[0]["compiler"] == c_compile_cost.compiler_identity(c_compile_cost.pinned_cc())
    assert {k: v for k, v in rows[0].items() if k != "compiler"} == {
        "source": "src/x.c",
        "mode": "-O0",
        "baseline_cpu_seconds": 0.237,
        "cpu_seconds": 0.236,
        "baseline_cpu_samples_seconds": [0.237, 0.33, 0.31, 0.30, 0.32],
        "cpu_samples_seconds": [0.33, 0.31, 0.236, 0.32, 0.30],
    }
    assert growth_report(rows) == []


def _sampled_row(base: float, current: float) -> dict[str, object]:
    """Row whose sample lists recompute both deciding mins at ``_ROUNDS`` length."""
    rounds = c_compile_cost._ROUNDS
    return {
        "source": "src/x.c",
        "mode": "-O2",
        "baseline_cpu_seconds": base,
        "cpu_seconds": current,
        "baseline_cpu_samples_seconds": [base] * rounds,
        "cpu_samples_seconds": [current] * rounds,
    }


def test_growth_report_blocks_only_past_the_budget() -> None:
    assert growth_report([_sampled_row(1.0, 1.25)]) == []
    assert growth_report([_sampled_row(1.0, 1.3)]) == [
        "growth: src/x.c @ -O2 cpu 1.000s -> 1.300s (+30.0%)"
    ]
    assert growth_report([_sampled_row(1.0, 1.3)], max_growth=0.5) == []


def test_growth_report_does_not_block_inside_sample_spread() -> None:
    # A/A noise: identical-copy mins 30% apart on wide-spread rounds.
    # The bare budget failed an unchanged build; a shift inside either
    # side's trimmed span is the run's own noise and blocks nothing.
    wide = {
        "source": "src/x.c",
        "mode": "-O0",
        "baseline_cpu_seconds": 0.10,
        "cpu_seconds": 0.13,
        "baseline_cpu_samples_seconds": [0.10, 0.20, 0.30, 0.40, 0.50],
        "cpu_samples_seconds": [0.13, 0.26, 0.39, 0.52, 0.65],
    }
    assert growth_report([wide]) == []
    # Tight rounds past the budget still block, and one outlier round
    # (trimmed) does not swallow a real shift.
    tight = _sampled_row(1.0, 1.3)
    tight["baseline_cpu_samples_seconds"] = [1.0, 1.0, 1.01, 1.02, 9.0]
    assert growth_report([tight]) == ["growth: src/x.c @ -O2 cpu 1.000s -> 1.300s (+30.0%)"]
    tight_current = _sampled_row(1.0, 1.3)
    tight_current["cpu_samples_seconds"] = [1.3, 1.3, 1.31, 1.32, 9.0]
    assert growth_report([tight_current]) == ["growth: src/x.c @ -O2 cpu 1.000s -> 1.300s (+30.0%)"]


def test_truncated_samples_refuse() -> None:
    # Kept samples shorter than ``_ROUNDS`` on either side: later rounds
    # silently dropped, so the stored min decides unchecked. Refuse whole.
    truncated = _sampled_row(0.237, 0.3)
    truncated["baseline_cpu_samples_seconds"] = [0.237] * 3
    with pytest.raises(ValueError, match="not the recorded"):
        growth_report([truncated])
    missing_current = _sampled_row(0.237, 0.3)
    del missing_current["cpu_samples_seconds"]
    with pytest.raises(ValueError, match="not the recorded"):
        growth_report([missing_current])


def test_tampered_min_refuses() -> None:
    # Stored min below every kept sample: the deciding figure no longer
    # recomputes from the round list, so growth would verdict unchecked.
    tampered = _sampled_row(0.3, 0.1)
    tampered["baseline_cpu_samples_seconds"] = [0.237] * c_compile_cost._ROUNDS
    with pytest.raises(ValueError, match="do not recompute"):
        growth_report([tampered])


def test_unpaired_lists_new_and_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, baseline = tmp_path / "root", tmp_path / "baseline"
    shipped = _tree(root, ["src/kept.c", "src/new.c"])
    _tree(baseline, ["src/kept.c", "src/old.c"])
    monkeypatch.setattr(c_compile_cost, "_ROOT", root)
    monkeypatch.setattr(c_compile_cost, "shipped_sources", lambda: shipped)
    assert c_compile_cost.unpaired(baseline) == [
        "new: src/new.c (no baseline copy; refusing unpaired check)",
        "removed: src/old.c (baseline copy without a source; refusing unpaired check)",
    ]


def test_expected_pairs_covers_paired_sources_and_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, baseline = tmp_path / "root", tmp_path / "baseline"
    shipped = _tree(root, ["src/kept.c", "src/new.c"])
    _tree(baseline, ["src/kept.c"])
    monkeypatch.setattr(c_compile_cost, "_ROOT", root)
    monkeypatch.setattr(c_compile_cost, "shipped_sources", lambda: shipped)
    monkeypatch.setattr(c_compile_cost, "_MODES", ("-O0", "-O2"))
    assert c_compile_cost.expected_pairs(baseline) == {
        ("src/kept.c", "-O0"),
        ("src/kept.c", "-O2"),
    }


def test_unpaired_check_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A new shipped source with no baseline copy never reaches the
    # compared work; exiting 0 after listing it read as within budget.
    root, baseline = tmp_path / "root", tmp_path / "baseline"
    shipped = _tree(root, ["src/kept.c", "src/new.c"])
    _tree(baseline, ["src/kept.c"])
    monkeypatch.setattr(c_compile_cost, "_ROOT", root)
    monkeypatch.setattr(c_compile_cost, "shipped_sources", lambda: shipped)
    monkeypatch.setattr(c_compile_cost, "compare", lambda _dir: [])
    monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
    assert c_compile_cost.main() == 2
    captured = capsys.readouterr()
    assert "refusing unpaired" in captured.err
    assert "new: src/new.c" in captured.out


def test_refresh_makes_the_directory_hold_exactly_the_shipped_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root, baseline = tmp_path / "root", tmp_path / "baseline"
    (shipped,) = _tree(root, ["src/a/kept.c"])
    shipped.write_text("int kept;\n", encoding="utf-8")
    _tree(baseline, ["src/a/kept.c", "src/gone.c"])
    monkeypatch.setattr(c_compile_cost, "_ROOT", root)
    monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--refresh", str(baseline)])
    assert c_compile_cost.main() == 0
    assert sorted(p.relative_to(baseline).as_posix() for p in baseline.rglob("*.c")) == [
        "src/a/kept.c"
    ]
    assert (baseline / "src/a/kept.c").read_text(encoding="utf-8") == "int kept;\n"
    assert "holds the 1 shipped C sources" in capsys.readouterr().out


class TestMain:
    def _run(
        self, monkeypatch: pytest.MonkeyPatch, baseline: Path, rows: list[dict[str, object]]
    ) -> int:
        monkeypatch.setattr(c_compile_cost, "compare", lambda _dir: rows)
        monkeypatch.setattr(c_compile_cost, "unpaired", lambda _dir: [])
        # Hand-built rows name synthetic sources; pin the expected set to
        # those pairs so the coverage refusal does not trip on the real tree.
        monkeypatch.setattr(
            c_compile_cost,
            "expected_pairs",
            lambda _dir: {(row["source"], row["mode"]) for row in rows},
        )
        monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
        return c_compile_cost.main()

    def _row(self, current: float) -> dict[str, object]:
        return _sampled_row(1.0, current)

    def test_growth_exits_1(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert self._run(monkeypatch, tmp_path, [self._row(10.0)]) == 1
        assert "growth: src/x.c @ -O2 cpu 1.000s -> 10.000s (+900.0%)" in capsys.readouterr().err

    def test_within_budget_exits_0(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert self._run(monkeypatch, tmp_path, [self._row(1.2)]) == 0
        assert "no source over the 25% CPU budget vs the baseline copy" in capsys.readouterr().out

    def test_inconclusive_row_not_named_within_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A wide-spread row carries no verdict this round; exit stays 0
        # (host noise must not fail an unchanged build), but the final
        # line must not claim a measured within-budget pass over it.
        wide: dict[str, object] = {
            "source": "src/x.c",
            "mode": "-O0",
            "baseline_cpu_seconds": 0.10,
            "cpu_seconds": 0.13,
            "baseline_cpu_samples_seconds": [0.10, 0.20, 0.30, 0.40, 0.50],
            "cpu_samples_seconds": [0.13, 0.26, 0.39, 0.52, 0.65],
        }
        assert self._run(monkeypatch, tmp_path, [wide]) == 0
        captured = capsys.readouterr()
        assert "not a within-budget pass" in captured.err
        assert "no source over the 25% CPU budget" in captured.out
        assert "within 25% CPU budget" not in captured.out

    def test_nothing_to_verdict_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert self._run(monkeypatch, tmp_path, []) == 2
        assert "nothing to verdict" in capsys.readouterr().err
        assert self._run(monkeypatch, tmp_path / "missing", [self._row(1.0)]) == 2
        assert "is missing" in capsys.readouterr().err

    def test_truncated_samples_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A truncated round list through ``main`` must refuse (exit 2), not
        # read the stale min as within budget (exit 0).
        truncated = self._row(1.0)
        truncated["cpu_samples_seconds"] = [1.0] * 3
        assert self._run(monkeypatch, tmp_path, [truncated]) == 2
        assert "not the recorded" in capsys.readouterr().err

    def test_short_row_set_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # One mode timed, the other expected: a short table must not read
        # as within budget for the cases that never ran.
        row = self._row(1.0)
        monkeypatch.setattr(c_compile_cost, "compare", lambda _dir: [row])
        monkeypatch.setattr(c_compile_cost, "unpaired", lambda _dir: [])
        monkeypatch.setattr(
            c_compile_cost,
            "expected_pairs",
            lambda _dir: {(row["source"], "-O0"), (row["source"], "-O2")},
        )
        monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(tmp_path)])
        assert c_compile_cost.main() == 2
        assert "fewer results than cases" in capsys.readouterr().err


class TestGrowthIsMeasuredAgain:
    """One disturbed set of rounds blocks nothing; a growth in both runs does."""

    #: CPU seconds of the copy and the source: +34.9%, as a loaded host timed identical files.
    DISTURBED = ([0.063, 0.064, 0.063, 0.065, 0.064], [0.085, 0.086, 0.085, 0.087, 0.086])
    CLEAN = ([0.062, 0.063, 0.062, 0.064, 0.063], [0.063, 0.062, 0.063, 0.064, 0.063])

    def _check(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *runs: tuple[list[float], list[float]],
    ) -> int:
        """``main`` on one source whose compiles take the seconds of *runs*."""
        root, baseline = tmp_path / "root", tmp_path / "baseline"
        shipped = _tree(root, ["src/x.c"])
        _tree(baseline, ["src/x.c"])
        # Each run starts with an untimed compile of both sides.
        seconds = [iter([s for run in runs for s in (9.0, *run[side])]) for side in (0, 1)]

        def measure(source: Path, mode: str, tmp: Path) -> float:
            return next(seconds[0 if baseline in source.parents else 1])

        monkeypatch.setattr(c_compile_cost, "_ROOT", root)
        monkeypatch.setattr(c_compile_cost, "_MODES", ("-O0",))
        monkeypatch.setattr(c_compile_cost, "shipped_sources", lambda: shipped)
        monkeypatch.setattr(c_compile_cost, "measure", measure)
        monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
        code = c_compile_cost.main()
        assert [list(left) for left in seconds] == [[], []], "a planned compile did not run"
        return code

    def test_a_disturbed_set_and_a_clean_one_pass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert self._check(tmp_path, monkeypatch, self.DISTURBED, self.CLEAN) == 0
        out, err = capsys.readouterr()
        assert "1 over the budget, measuring again" in err
        assert "growth:" not in err
        # Both runs are in the log.
        assert "0.063s (baseline copy) -> 0.085s" in out
        assert "0.062s (baseline copy) -> 0.062s" in out

    def test_a_growth_in_both_blocks_with_the_minimum_of_all_rounds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The whole second run is slower, the copy too: each run is judged by itself.
        slower = ([0.090, 0.091, 0.090, 0.092, 0.091], [0.120, 0.121, 0.120, 0.122, 0.121])
        assert self._check(tmp_path, monkeypatch, self.DISTURBED, slower) == 1
        err = capsys.readouterr().err
        assert "growth: src/x.c @ -O0 cpu 0.063s -> 0.085s (+34.9%)" in err

    def test_a_growth_within_the_budget_is_measured_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        within = (self.CLEAN[0], [0.075] * 5)
        assert self._check(tmp_path, monkeypatch, within) == 0
        assert "measuring again" not in capsys.readouterr().err

    def test_a_second_run_without_the_row_is_no_verdict(self) -> None:
        over = [_sampled_row(1.0, 1.3)]
        with pytest.raises(ValueError, match="refusing a verdict over one run"):
            c_compile_cost.confirmed_growth(over, [])
        other = _sampled_row(1.0, 1.3) | {"compiler": "another"}
        with pytest.raises(ValueError, match="same compiler"):
            c_compile_cost.confirmed_growth(over, [other])


def _has_c_toolchain() -> bool:
    if not (shutil.which("gcc") or shutil.which("cc")) or not shutil.which("pkg-config"):
        return False
    probe = subprocess.run(["pkg-config", "--exists", "json-c"], capture_output=True, check=False)
    return probe.returncode == 0


def test_real_compiles_pass_a_copy_and_block_a_padded_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # End to end on the real compiler at -O0: the shipped helper against an
    # identical copy stays inside the budget, and the same source with 300
    # small functions appended (+117% or more on the gate VM) blocks.
    if not _has_c_toolchain():
        pytest.skip("gcc/cc, pkg-config and json-c not available")
    rel = "src/rebrew/compiler/unshare_runner.c"
    text = (ROOT / rel).read_text(encoding="utf-8")
    root, baseline = tmp_path / "root", tmp_path / "baseline"
    for tree in (root, baseline):
        (tree / rel).parent.mkdir(parents=True)
        (tree / rel).write_text(text, encoding="utf-8")
    monkeypatch.setattr(c_compile_cost, "_ROOT", root)
    monkeypatch.setattr(c_compile_cost, "_MODES", ("-O0",))
    monkeypatch.setattr(sys, "argv", ["c_compile_cost", "--check", str(baseline)])
    assert c_compile_cost.main() == 0, capsys.readouterr()
    (root / rel).write_text(text + _padding(300), encoding="utf-8")
    assert c_compile_cost.main() == 1
    assert f"growth: {rel} @ -O0" in capsys.readouterr().err


class TestCheckedInBaseline:
    def test_every_shipped_source_has_a_copy_and_no_copy_is_stray(self) -> None:
        assert BASELINE.is_dir()
        assert c_compile_cost.unpaired(BASELINE) == []


class TestCiWiring:
    def test_ci_checks_the_copies_without_rewriting_them(self) -> None:
        """CI checks the checked-in copies once, requires a verdict, never refreshes.

        Refreshing from the PR's own code and checking in the same run
        compares the code to itself, so no growth could ever block.
        """
        job = _ci_yml()["jobs"]["lint"]
        step = next(s for s in job["steps"] if s["name"] == "C compile cost check")
        run = step["run"]
        assert run.count("make c-compile-cost") == 1
        assert "make c-compile-cost C_COMPILE_REQUIRE_VERDICT=1" in run
        assert "C_COMPILE_REFRESH" not in run
        assert "--refresh" not in run
        assert "git diff" not in run
        text = _makefile_text()
        assert "C_COMPILE_BASELINE ?= tools/c-compile-baseline\n" in text
        recipe = text.split("\nc-compile-cost:", 1)[1].split("\nc-unoptimized-check:", 1)[0]
        assert '--check "$(C_COMPILE_BASELINE)"' in recipe
        assert '--refresh "$(or $(C_COMPILE_BASELINE),tools/c-compile-baseline)"' in recipe
        assert "C_COMPILE_REFRESH" in recipe
        # The skip probe must accept the compiler the tool times: `command -v cc`
        # alone skips a gcc-only host the tool could run on.
        assert "command -v gcc" in recipe and "command -v cc" in recipe
        assert "SKIPPED-c-compile-cost: gcc/cc" in recipe
