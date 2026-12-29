"""Source-scan benchmark workloads must parse distinct inputs, not memo hits.

Each workload builds a fixed number of variants over a fixed-size source, so
the sink result has an exact shape: a workload that silently scans one
variant, returns a cached/empty sink, or truncates its input must fail here
rather than pass as a spurious speedup. Repeats must reproduce the first
result by value.
"""

import sys
lazy from pathlib import Path
lazy from typing import Any

import pytest
from bench_util import reuse_git_provenance

from tools import bench_source_scans as scans
from tools.bench_hotpaths import runner_fingerprint


def _pin_fixed_hash_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin a fixed hash seed so ``--compare`` tests reach their named refusal.

    ``refuse_random_hash_seed`` runs first on ``--compare``. Under a bare
    pytest without ``PYTHONHASHSEED=0`` the ambient seed is ``random`` and
    that refusal would hide the build-mode / output / slowdown checks these
    tests pin. ``make test-one`` already exports ``PYTHONHASHSEED=0``.
    """
    monkeypatch.setattr("tools.bench_hotpaths.HASH_SEED", "0")
    monkeypatch.setattr("tools.bench_hotpaths.HASH_RANDOMIZATION", False)
    monkeypatch.setattr(scans, "HASH_SEED", "0")
    monkeypatch.setattr(scans, "HASH_RANDOMIZATION", False)
    reuse_git_provenance(monkeypatch)


@pytest.fixture(autouse=True)
def _small_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tenth of each input; a test that meets a pinned digest restores the size."""
    monkeypatch.setattr(scans, "SHRINK", 10)


# (outer variant count, inner length of every variant) for the list/dict
# cases at SHRINK 10, from the workload construction in tools/bench_source_scans.py.
_EXPECTED_INNER: dict[str, tuple[int, int]] = {
    "signature_walk": (5, 50),
    "variable_text": (5, 10),
    "anchor_comments": (5, 20),
    "data_bindings": (5, 100),
    "prototype_lines": (5, 150),
    "variable_lines": (5, 300),
    "pointer_names": (5, 30),
    "struct_scan": (5, 2),
}


class TestParseCache:
    def test_parse_cache_parses_distinct_sources_each_iteration(self, tmp_path: Path) -> None:
        run = scans.workload("parse_cache", tmp_path)
        out = run()
        # 20 distinct sources, each a 50-function translation unit.
        assert len(out) == 20
        assert all(count == 51 for count in out)

    @pytest.mark.parametrize(
        "case",
        ["signature_walk", "mask_conventions", "variable_text", "variable_lines"],
    )
    def test_repeated_cases_return_sink_lists(self, case: str, tmp_path: Path) -> None:
        run = scans.workload(case, tmp_path)
        out = run()
        assert isinstance(out, list) and out, case
        if case in _EXPECTED_INNER:
            variants, inner = _EXPECTED_INNER[case]
            assert len(out) == variants, case
            assert all(len(variant) == inner for variant in out), case
        else:  # mask_conventions: 10 __stdcall variants, then 10 plain
            assert len(out) == 20, case
            assert all(isinstance(variant, str) and variant for variant in out), case
            stdcall, plain = out[:10], out[10:]
            assert all(len(variant) > len(plain[0]) for variant in stdcall), case
            # Distinct variant prefixes: a memo hit on one source would repeat it.
            # The __stdcall block masks to the same spacing, so its prefixes repeat;
            # require 10 distinct prefixes per block, not 20 overall.
            assert len({variant[:12] for variant in stdcall}) == 10, case
            assert len({variant[:12] for variant in plain}) == 10, case


def test_timed_cases_return_full_results_on_repeat(tmp_path: Path) -> None:
    # A repeat must redo the work and return the full result: exact equality,
    # not non-emptiness, so an emptied/truncated or first-variant-only repeat
    # fails instead of reading as a speedup. Pin every case in CASES: an
    # unpinned case fell through to ``first != []``, so a workload returning
    # one variant (or an empty first variant) passed as a speedup.
    covered = set(_EXPECTED_INNER) | {
        "parse_cache",
        "mask_conventions",
        "asm_tokens",
        "include_scan",
        "named_string_reuse",
    }
    assert covered == set(scans.CASES), "every bench_source_scans case needs an exact-shape pin"
    assert set(scans.EXPECTED_DIGEST) == set(scans.CASES), (
        "every CASES entry needs a pinned EXPECTED_DIGEST (and no orphan digests);"
        " a digest-only case can never run, a case-only entry KeyErrors at pin time"
    )
    for case in scans.CASES:
        run = scans.workload(case, tmp_path)
        first = run()
        assert first is not None and first != [], case
        if case in _EXPECTED_INNER:
            variants, inner = _EXPECTED_INNER[case]
            assert len(first) == variants, case
            assert all(len(variant) == inner for variant in first), case
        elif case == "parse_cache":
            assert len(first) == 20, case
            assert all(count == 51 for count in first), case
        elif case in ("asm_tokens", "include_scan"):
            # 5 variants of masked/rebased text; each must be a non-empty
            # string so a first-variant-only or emptied repeat fails.
            assert len(first) == 5, case
            assert all(isinstance(variant, str) and variant for variant in first), case
        elif case == "named_string_reuse":
            assert len(first.inlined) == 30, case
            assert set(first.inlined.values()) == {1}, case
            assert first.skipped == {}, case
        again = run()
        assert again == first, case


@pytest.mark.parametrize(
    "case",
    [
        "parse_cache",
        "signature_walk",
        "mask_conventions",
        "variable_text",
        "variable_lines",
        "asm_tokens",
        "pointer_names",
        "include_scan",
    ],
)
def test_memoized_workloads_clear_parse_caches_themselves(tmp_path: Path, case: str) -> None:
    # Cold claim travels with the workload: a direct repeat without main()'s
    # reset must not time memo hits. Spy on the clear the workload itself calls.
    import rebrew.c_syntax.parser as parser_mod

    clears = {"n": 0}
    orig_clear = parser_mod.clear_parse_caches

    def counting_clear() -> None:
        clears["n"] += 1
        orig_clear()

    run = scans.workload(case, tmp_path)
    orig = parser_mod.clear_parse_caches
    vars(parser_mod)["clear_parse_caches"] = counting_clear
    try:
        run()
        # Exactly one clear per run: ``>= 2`` over both runs would pass a
        # workload that clears twice on the first run and never again.
        assert clears["n"] == 1, case
        run()
    finally:
        parser_mod.clear_parse_caches = orig
    assert clears["n"] == 2, case


def test_struct_scan_run_clears_parse_memo_itself(tmp_path: Path) -> None:
    # Cold claim travels with the workload: parse_c_source memoizes per
    # source text, so a direct repeat without main()'s reset timed memo
    # hits under the cold claim.
    import rebrew.c_syntax.parser as parser_mod

    run = scans.workload("struct_scan", tmp_path)
    first_result = run()
    assert len(first_result) == 5
    memo = getattr(parser_mod._tls, "parse_memo", None)
    assert memo, "first struct_scan run must fill the parse memo"
    first_keys = set(memo)
    second_result = run()
    memo_after = getattr(parser_mod._tls, "parse_memo", None)
    # The second run clears, then refills from its own parses. Pin full
    # result, repeat-equal, and memo refilled to exactly the first run's keys
    # (a run that stopped clearing would accumulate or keep stale entries).
    assert memo_after is not None
    assert second_result == first_result
    assert set(memo_after) == first_keys


class TestMainSink:
    def test_main_refuses_random_hash_seed(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Stdout is this runner's only report form (a redirectable
        # baseline). A report timed under hash_seed='random' can never
        # verdict, so every run must refuse — not only ``--compare``.
        _pin_fixed_hash_seed(monkeypatch)
        monkeypatch.setattr("tools.bench_hotpaths.HASH_SEED", "random")
        monkeypatch.setattr(scans, "HASH_SEED", "random")
        monkeypatch.setattr("sys.argv", ["bench", "struct_scan"])
        with pytest.raises(SystemExit) as exc:
            scans.main()
        assert exc.value.code == 2
        assert "random hash seed" in capsys.readouterr().err

    def test_main_rejects_workload_empty_on_every_run(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Emptied on the first run too: repeats matching an unpinned
        # ``first`` proved nothing; the empty hash compared equal to itself
        # as a speedup.
        _pin_fixed_hash_seed(monkeypatch)

        def _empty_workload(case: str, root: Path) -> Any:
            return list

        monkeypatch.setattr(scans, "workload", _empty_workload)
        monkeypatch.setattr("sys.argv", ["bench", "parse_cache"])
        with pytest.raises(AssertionError, match="returned no result"):
            scans.main()

    def test_main_rejects_canned_on_every_run(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Non-empty canned output every run: repeats matched an unpinned
        # ``first``. The absolute EXPECTED_DIGEST pin refuses it at run one.
        _pin_fixed_hash_seed(monkeypatch)

        def _canned(case: str, root: Path) -> Any:
            return lambda: ["canned"]

        monkeypatch.setattr(scans, "workload", _canned)
        monkeypatch.setattr("sys.argv", ["bench", "parse_cache"])
        with pytest.raises(AssertionError, match="pinned digest"):
            scans.main()

    def test_main_rejects_empty_string_first_result(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # mask/asinc/include cases return strings: an emptied first run
        # passed the old list-only check and hashed consistently.
        _pin_fixed_hash_seed(monkeypatch)

        def _empty_workload(case: str, root: Path) -> Any:
            return lambda: ""

        monkeypatch.setattr(scans, "workload", _empty_workload)
        monkeypatch.setattr("sys.argv", ["bench", "mask_conventions"])
        with pytest.raises(AssertionError, match="returned no result"):
            scans.main()

    def test_main_rejects_emptied_timed_repeats(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Correct first run, emptied timed runs, correct post-measure probe:
        # the old check-after-measure passed this as a speedup.
        import rebrew.c_syntax.parser as parser_mod

        _pin_fixed_hash_seed(monkeypatch)
        orig = parser_mod.mask_msvc_syntax
        calls = {"n": 0}

        def fake(source: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(source, *args, **kwargs)
            # mask_conventions: 20 variants per run; run 1 + profile run are
            # correct, runs 2..11 (warm-up + timed) are emptied.
            run_idx = (calls["n"] - 1) // 20 + 1
            return "" if 2 <= run_idx <= 11 else result

        monkeypatch.setattr(parser_mod, "mask_msvc_syntax", fake)
        monkeypatch.setattr(scans, "SHRINK", 1)
        monkeypatch.setattr(scans, "measure", _measure_stub)
        monkeypatch.setattr("sys.argv", ["bench", "mask_conventions"])
        with pytest.raises(AssertionError, match="timed repeat output differs"):
            scans.main()


def _stub_struct_scan(monkeypatch: pytest.MonkeyPatch) -> str:
    """Stub ``scans.workload`` for ``struct_scan`` with a tiny deterministic payload and matching digest."""
    import hashlib
    import json as json_mod

    payload = [{"ok": True}]
    digest = hashlib.sha256(
        json_mod.dumps(payload, sort_keys=True, default=scans._serialize).encode()
    ).hexdigest()
    monkeypatch.setattr(scans, "workload", lambda case, directory: lambda: payload)
    monkeypatch.setitem(scans.EXPECTED_DIGEST, "struct_scan", digest)
    return digest


def test_main_does_not_serialize_inside_timed_runs(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Serializing every result inside the timed wrapper charged harness
    # json work (up to 200x the scan) to the CPU samples; results must be
    # sunk raw during timing and compared after.
    import json as json_mod

    _pin_fixed_hash_seed(monkeypatch)
    _stub_struct_scan(monkeypatch)
    orig_dumps = json_mod.dumps
    timed_dumps = {"n": 0}
    in_measure = {"active": False}

    def spy_dumps(obj: Any, *args: Any, **kwargs: Any) -> Any:
        if in_measure["active"]:
            timed_dumps["n"] += 1
        return orig_dumps(obj, *args, **kwargs)

    def timed_measure(fn: Any, **kwargs: Any) -> dict[str, Any]:
        in_measure["active"] = True
        try:
            fn()
            for _ in range(kwargs.get("repeat", 9)):
                reset = kwargs.get("reset")
                if reset is not None:
                    reset()
                fn()
        finally:
            in_measure["active"] = False
        return {
            "cpu_seconds": 0.001,
            "wall_seconds": 0.001,
            "cpu_samples": [0.001, 0.001, 0.001],
            "wall_samples": [0.001, 0.001, 0.001],
            "child_cpu_samples": [0.0, 0.0, 0.0],
        }

    monkeypatch.setattr(json_mod, "dumps", spy_dumps)
    # bench module imported json as module attr; patch there too if separate.
    monkeypatch.setattr("tools.bench_source_scans.json.dumps", spy_dumps, raising=False)
    monkeypatch.setattr(scans, "measure", timed_measure)
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan"])
    scans.main()
    out = capsys.readouterr().out
    assert json_mod.loads(out)["case"] == "struct_scan"
    assert timed_dumps["n"] == 0, "harness serialization ran inside timed repeats"


def test_main_compare_refuses_other_build_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The flat report adapts to the shared validator via runner_sha256 ->
    # benchmark_sha256 and a workloads map; its build_mode must reach that
    # validator at the top level, or an optimized baseline compares as a
    # speedup against a standard run (and vice versa).
    import json as json_mod
    import platform

    _pin_fixed_hash_seed(monkeypatch)
    runner_sha256 = runner_fingerprint(Path(scans.__file__))
    baseline = {
        "case": "struct_scan",
        "build_mode": "optimized" if scans.BUILD_MODE == "standard" else "standard",
        "python": sys.version,
        "platform": platform.platform(),
        "native_threads": 1,
        "hash_randomization": False,
        "hash_seed": "0",
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "clock": scans.CLOCK,
        "child_cpu_counted": scans._child_cpu_counted(),
        "output_sha256": "0" * 64,
        "runner_sha256": runner_sha256,
        "cpu_seconds": 0.001,
        "wall_seconds": 0.001,
        "cpu_samples": [0.001, 0.001, 0.001],
        "wall_samples": [0.001, 0.001, 0.001],
    }
    report = tmp_path / "before.json"
    report.write_text(json_mod.dumps(baseline))
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan", "--compare", str(report)])
    with pytest.raises(SystemExit) as exc:
        scans.main()
    assert exc.value.code == 2
    assert "same build mode" in capsys.readouterr().err


def test_main_compare_refuses_wrong_output_before_timing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A baseline whose output proof differs from the pin must refuse
    # before timing anything, as the perf10 runners do; without the pin
    # the shared validator skipped it and the refusal came only after a
    # full timed run.
    import json as json_mod
    import platform

    _pin_fixed_hash_seed(monkeypatch)
    runner_sha256 = runner_fingerprint(Path(scans.__file__))
    baseline = {
        "case": "struct_scan",
        "build_mode": scans.BUILD_MODE,
        "python": sys.version,
        "platform": platform.platform(),
        "native_threads": 1,
        "hash_randomization": False,
        "hash_seed": "0",
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "clock": scans.CLOCK,
        "child_cpu_counted": scans._child_cpu_counted(),
        "output_sha256": "0" * 64,
        "runner_sha256": runner_sha256,
        "cpu_seconds": 0.001,
        "wall_seconds": 0.001,
        "cpu_samples": [0.001, 0.001, 0.001],
        "wall_samples": [0.001, 0.001, 0.001],
        # Usable zero child samples: without them the shared validator
        # refuses for an unlabelled clock before the output-proof check
        # this test pins (check order can move; keep the baseline complete).
        "child_cpu_samples": [0.0, 0.0, 0.0],
    }
    report = tmp_path / "before.json"
    report.write_text(json_mod.dumps(baseline))

    def _boom(case: str, directory: Path) -> Any:
        raise AssertionError("workload timed despite refused baseline")

    monkeypatch.setattr(scans, "workload", _boom)
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan", "--compare", str(report)])
    with pytest.raises(SystemExit) as exc:
        scans.main()
    assert exc.value.code == 2
    assert "output_sha256 differs" in capsys.readouterr().err


def test_main_compare_exits_nonzero_on_planted_slowdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Planted slowdown end to end: baseline tight at 1s, timed side
    # doubled tight at 2s. ``--compare`` must exit 1; a runner wiring
    # its verdict to exit 0 would pass a doubled median unseen.
    import json as _json
    import platform as _platform
    import statistics as _st

    _pin_fixed_hash_seed(monkeypatch)
    output = _stub_struct_scan(monkeypatch)
    tight_old = [0.9, 1.0, 1.1]
    tight_new = [1.9, 2.0, 2.1]

    def fake_measure(fn: Any, **kwargs: Any) -> dict[str, Any]:
        fn()
        reset = kwargs.get("reset")
        for _ in range(kwargs.get("repeat", 9)):
            if reset is not None:
                reset()
            fn()
        return {
            "cpu_seconds": 2.0,
            "wall_seconds": 2.0,
            "cpu_samples": tight_new,
            "wall_samples": tight_new,
            "child_cpu_samples": [0.0] * len(tight_new),
        }

    runner_sha256 = runner_fingerprint(Path(scans.__file__))
    baseline = {
        "case": "struct_scan",
        "build_mode": scans.BUILD_MODE,
        "python": sys.version,
        "platform": _platform.platform(),
        "native_threads": 1,
        "hash_randomization": False,
        "hash_seed": "0",
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "clock": scans.CLOCK,
        "child_cpu_counted": scans._child_cpu_counted(),
        "output_sha256": output,
        "runner_sha256": runner_sha256,
        "cpu_seconds": 1.0,
        "wall_seconds": 1.0,
        "cpu_samples": tight_old,
        "wall_samples": tight_old,
        "child_cpu_samples": [0.0] * len(tight_old),
    }
    report = tmp_path / "baseline.json"
    report.write_text(_json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(scans, "measure", fake_measure)
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan", "--compare", str(report)])
    assert scans.main() == 1
    assert _st.median(tight_new) == 2.0


def test_main_compare_same_build_both_sides_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A/A noise floor: the same build on both sides (identical tight
    # samples) must exit 0 (inconclusive, never a regression), or a
    # rerun-until-green loop chases machine noise. Mirrors the hotpaths
    # A/A test; the planted-slowdown tests never cross-checked this side.
    import json as _json
    import platform as _platform

    _pin_fixed_hash_seed(monkeypatch)
    output = _stub_struct_scan(monkeypatch)
    tight = [0.9, 1.0, 1.1]

    def fake_measure(fn: Any, **kwargs: Any) -> dict[str, Any]:
        fn()
        reset = kwargs.get("reset")
        for _ in range(kwargs.get("repeat", 9)):
            if reset is not None:
                reset()
            fn()
        return {
            "cpu_seconds": 1.0,
            "wall_seconds": 1.0,
            "cpu_samples": tight,
            "wall_samples": tight,
            "child_cpu_samples": [0.0] * len(tight),
        }

    runner_sha256 = runner_fingerprint(Path(scans.__file__))
    baseline = {
        "case": "struct_scan",
        "build_mode": scans.BUILD_MODE,
        "python": sys.version,
        "platform": _platform.platform(),
        "native_threads": 1,
        "hash_randomization": False,
        "hash_seed": "0",
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "clock": scans.CLOCK,
        "child_cpu_counted": scans._child_cpu_counted(),
        "output_sha256": output,
        "runner_sha256": runner_sha256,
        "cpu_seconds": 1.0,
        "wall_seconds": 1.0,
        "cpu_samples": tight,
        "wall_samples": tight,
        "child_cpu_samples": [0.0] * len(tight),
    }
    report = tmp_path / "baseline.json"
    report.write_text(_json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(scans, "measure", fake_measure)
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan", "--compare", str(report)])
    assert scans.main() == 0


def test_main_compare_exits_nonzero_on_wall_only_slowdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Planted sleep/lock shape: CPU tight flat at 1s, wall tight doubled
    # at 2s. The CPU-doubled test above exits 1 on CPU alone, so a runner
    # wiring its wall median/samples to the CPU values passes it while a
    # wall-only regression reads inconclusive (exit 0). Pin the veto here.
    import json as _json
    import platform as _platform

    _pin_fixed_hash_seed(monkeypatch)
    output = _stub_struct_scan(monkeypatch)
    tight_old = [0.9, 1.0, 1.1]
    tight_wall = [1.9, 2.0, 2.1]

    def fake_measure(fn: Any, **kwargs: Any) -> dict[str, Any]:
        fn()
        reset = kwargs.get("reset")
        for _ in range(kwargs.get("repeat", 9)):
            if reset is not None:
                reset()
            fn()
        return {
            "cpu_seconds": 1.0,
            "wall_seconds": 2.0,
            "cpu_samples": tight_old,
            "wall_samples": tight_wall,
            "child_cpu_samples": [0.0] * len(tight_wall),
        }

    runner_sha256 = runner_fingerprint(Path(scans.__file__))
    baseline = {
        "case": "struct_scan",
        "build_mode": scans.BUILD_MODE,
        "python": sys.version,
        "platform": _platform.platform(),
        "native_threads": 1,
        "hash_randomization": False,
        "hash_seed": "0",
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "clock": scans.CLOCK,
        "child_cpu_counted": scans._child_cpu_counted(),
        "output_sha256": output,
        "runner_sha256": runner_sha256,
        "cpu_seconds": 1.0,
        "wall_seconds": 1.0,
        "cpu_samples": tight_old,
        "wall_samples": tight_old,
        "child_cpu_samples": [0.0] * len(tight_old),
    }
    report = tmp_path / "baseline.json"
    report.write_text(_json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(scans, "measure", fake_measure)
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan", "--compare", str(report)])
    assert scans.main() == 1


def test_main_refuses_current_row_with_too_few_samples(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A 1-sample median recomputes but carries no spread: accepting it
    # printed a rate over noise and saved a baseline validate_compare_baseline
    # refuses whole. Mirrors the perf10 runners' current-row refusal.
    _pin_fixed_hash_seed(monkeypatch)
    _stub_struct_scan(monkeypatch)

    def short_measure(fn: Any, **kwargs: Any) -> dict[str, Any]:
        fn()
        for _ in range(kwargs.get("repeat", 9)):
            reset = kwargs.get("reset")
            if reset is not None:
                reset()
            fn()
        return {
            "cpu_seconds": 0.001,
            "wall_seconds": 0.001,
            "cpu_samples": [0.001],
            "wall_samples": [0.001],
        }

    monkeypatch.setattr(scans, "measure", short_measure)
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan"])
    with pytest.raises(SystemExit) as exc:
        scans.main()
    assert exc.value.code == 2
    assert "too few samples" in capsys.readouterr().err


def test_main_refuses_current_row_with_unrecomputable_median(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Samples disagreeing with the stored median verdict on a figure no
    # sample supports; refuse the current row before any rate prints.
    _pin_fixed_hash_seed(monkeypatch)
    _stub_struct_scan(monkeypatch)

    def lying_measure(fn: Any, **kwargs: Any) -> dict[str, Any]:
        fn()
        for _ in range(kwargs.get("repeat", 9)):
            reset = kwargs.get("reset")
            if reset is not None:
                reset()
            fn()
        return {
            "cpu_seconds": 0.001,
            "wall_seconds": 0.002,
            "cpu_samples": [0.001, 0.002, 0.003],
            "wall_samples": [0.001, 0.002, 0.003],
        }

    monkeypatch.setattr(scans, "measure", lying_measure)
    monkeypatch.setattr("sys.argv", ["bench", "struct_scan"])
    with pytest.raises(SystemExit) as exc:
        scans.main()
    assert exc.value.code == 2
    assert "do not recompute its median" in capsys.readouterr().err


def _measure_stub(fn: Any, **kwargs: Any) -> dict[str, Any]:
    fn()
    for _ in range(kwargs.get("repeat", 9)):
        reset = kwargs.get("reset")
        if reset is not None:
            reset()
        fn()
    return {
        "cpu_seconds": 0.001,
        "wall_seconds": 0.001,
        "cpu_samples": [0.001, 0.001, 0.001],
        "wall_samples": [0.001, 0.001, 0.001],
        "child_cpu_samples": [0.0, 0.0, 0.0],
    }
