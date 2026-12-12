"""Memoized type sizing and the single angr probe in todo (measured by tools/bench_perf10_workflow.py)."""

import json
import random
from typing import Any
lazy from pathlib import Path

import pytest
from perf10_util import assert_measure_refuses_too_few_samples

from rebrew.data.layout import estimate_type_size
from rebrew.metadata.functions import GA_CEILING_PREFIX
from rebrew.status import effective_status
from rebrew.todo import CAT_IMPROVE_MATCH, CAT_RUN_PROVER, rank_by_impact
from rebrew.todo.collectors import collect_active_functions
from tools import bench_perf10_workflow as bench
from tools.bench_hotpaths import runner_fingerprint


@pytest.fixture(autouse=True)
def _pin_fixed_hash_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin a fixed hash seed so ``--json``/``--compare`` tests reach their named refusal.

    ``refuse_random_hash_seed`` runs first under a bare pytest whose ambient
    seed is ``random``; that would hide every other check these tests pin.
    ``make test-one`` already exports ``PYTHONHASHSEED=0``.
    """
    monkeypatch.setattr(bench, "HASH_SEED", "0")
    monkeypatch.setattr(bench, "HASH_RANDOMIZATION", False)
    monkeypatch.setattr("tools.bench_hotpaths.HASH_SEED", "0")
    monkeypatch.setattr("tools.bench_hotpaths.HASH_RANDOMIZATION", False)


def test_expected_keys_match_workloads() -> None:
    # A pin-only or workload-only drift lets a dropped scenario pass a
    # plain run (validate_current would only see the measured subset).
    assert set(bench.EXPECTED) == set(bench.WORKLOADS)


def test_digests_are_full_sha256_width() -> None:
    # The digest is stored as output_sha256 and pinned in EXPECTED: a
    # truncated prefix lets changed work collide with the pin and read
    # as identical work, while sibling runners store full SHA-256.
    assert len(bench._digest(["x"])) == 64
    for exp in bench.EXPECTED.values():
        assert len(exp["digest"]) == 64


def test_measure_refuses_too_few_samples() -> None:
    assert_measure_refuses_too_few_samples(bench)


def test_main_refuses_current_row_with_unrecomputable_median(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake() -> dict[str, Any]:
        # Child samples stay present and zero so this asserts the median
        # recompute refusal, not a missing child-clock field.
        return {
            "cpu_median_seconds": 0.01,
            "cpu_samples": [10.0, 10.0, 10.0],
            "wall_median_seconds": 0.01,
            "wall_samples": [10.0, 10.0, 10.0],
            "child_cpu_samples": [0.0, 0.0, 0.0],
            "output_sha256": bench.EXPECTED["todo_rank"]["digest"],
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"todo_rank": fake})
    monkeypatch.setattr(bench, "EXPECTED", {"todo_rank": bench.EXPECTED["todo_rank"]})
    with pytest.raises(SystemExit) as exc:
        bench.main(["--json"])
    assert exc.value.code == 2
    assert "samples do not recompute its median" in capsys.readouterr().err


def test_main_refuses_short_report_against_full_pins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Measuring a subset while EXPECTED still names every case emits a
    # short report a gate reading exit 0 would take as a pass. Keep the
    # full pin map; only shrink WORKLOADS.
    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples": [0.9, 1.0, 1.1],
            "wall_median_seconds": 1.0,
            "wall_samples": [0.9, 1.0, 1.1],
            "child_cpu_samples": [0.0, 0.0, 0.0],
            "output_sha256": bench.EXPECTED["todo_rank"]["digest"],
        }

    assert len(bench.EXPECTED) > 1
    monkeypatch.setattr(bench, "WORKLOADS", {"todo_rank": fake})
    with pytest.raises(SystemExit) as exc:
        bench.main(["--json"])
    assert exc.value.code == 2
    assert "fewer results than cases" in capsys.readouterr().err


def test_main_compare_exits_nonzero_on_planted_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted slowdown: baseline tight at 1s, current row tight at 2s.
    # ``--compare`` must exit 1, or a doubled median passes unseen.
    import platform as _platform
    import sys

    tight_old = [0.9, 1.0, 1.1]
    tight_new = [1.9, 2.0, 2.1]
    output = bench.EXPECTED["todo_rank"]["digest"]

    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 2.0,
            "cpu_samples": tight_new,
            "wall_median_seconds": 2.0,
            "wall_samples": tight_new,
            "child_cpu_samples": [0.0] * len(tight_new),
            "output_sha256": output,
            "cache_state": "cold: test stub",
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"todo_rank": fake})
    monkeypatch.setattr(bench, "EXPECTED", {"todo_rank": bench.EXPECTED["todo_rank"]})
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)
    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "todo_rank": {
                "cpu_median_seconds": 1.0,
                "cpu_samples": tight_old,
                "wall_median_seconds": 1.0,
                "wall_samples": tight_old,
                "child_cpu_samples": [0.0] * len(tight_old),
                "output_sha256": output,
                "cache_state": "cold: test stub",
            }
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
    assert bench.main(["--compare", str(report)]) == 1


def test_main_compare_same_build_both_sides_exits_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A/A noise floor: the same build on both sides (identical tight
    # samples) must exit 0 (inconclusive, never a regression), or a
    # rerun-until-green loop chases machine noise. Mirrors the hotpaths
    # A/A test; the planted-slowdown tests never cross-checked this side.
    import platform as _platform
    import sys

    tight = [0.9, 1.0, 1.1]
    output = bench.EXPECTED["todo_rank"]["digest"]

    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples": tight,
            "wall_median_seconds": 1.0,
            "wall_samples": tight,
            "child_cpu_samples": [0.0] * len(tight),
            "output_sha256": output,
            "cache_state": "cold: test stub",
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"todo_rank": fake})
    monkeypatch.setattr(bench, "EXPECTED", {"todo_rank": bench.EXPECTED["todo_rank"]})
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)
    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "todo_rank": {
                "cpu_median_seconds": 1.0,
                "cpu_samples": tight,
                "wall_median_seconds": 1.0,
                "wall_samples": tight,
                "child_cpu_samples": [0.0] * len(tight),
                "output_sha256": output,
                "cache_state": "cold: test stub",
            }
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
    assert bench.main(["--compare", str(report)]) == 0


def test_main_compare_exits_nonzero_on_wall_only_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted sleep/lock shape: CPU tight flat at 1s, wall tight doubled
    # at 2s. The CPU-doubled test above exits 1 on CPU alone, so a runner
    # wiring its wall verdict keys to the CPU values passes it while a
    # wall-only regression reads inconclusive (exit 0). Pin the veto here.
    import platform as _platform
    import sys

    tight_old = [0.9, 1.0, 1.1]
    tight_wall = [1.9, 2.0, 2.1]
    output = bench.EXPECTED["todo_rank"]["digest"]

    def fake() -> dict[str, Any]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples": tight_old,
            "wall_median_seconds": 2.0,
            "wall_samples": tight_wall,
            "child_cpu_samples": [0.0] * len(tight_wall),
            "output_sha256": output,
            "cache_state": "cold: test stub",
        }

    monkeypatch.setattr(bench, "WORKLOADS", {"todo_rank": fake})
    monkeypatch.setattr(bench, "EXPECTED", {"todo_rank": bench.EXPECTED["todo_rank"]})
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)
    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "todo_rank": {
                "cpu_median_seconds": 1.0,
                "cpu_samples": tight_old,
                "wall_median_seconds": 1.0,
                "wall_samples": tight_old,
                "child_cpu_samples": [0.0] * len(tight_old),
                "output_sha256": output,
                "cache_state": "cold: test stub",
            }
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
    assert bench.main(["--compare", str(report)]) == 1


def test_measure_refuses_negative_cpu_median(monkeypatch: pytest.MonkeyPatch) -> None:
    # A backwards clock gave a negative median that ``not cpu_median``
    # accepted, so a rate over it read as a speedup. Refuse whole.
    cpu = iter([100, 0, 0, 0, 0, 0])
    wall = iter([0, 10, 10, 10, 10, 10])
    monkeypatch.setattr(bench.time, "process_time_ns", lambda: next(cpu))
    monkeypatch.setattr(bench.time, "perf_counter_ns", lambda: next(wall))
    import tools.bench_hotpaths as _hotpaths

    monkeypatch.setattr(_hotpaths, "_settle_floor_rate", lambda: 0.0)
    monkeypatch.setattr(_hotpaths, "_settle_cpu_rate", lambda: 0.0)
    with pytest.raises(RuntimeError, match="refusing to report a rate"):
        bench.measure(lambda: None, cache_state="x", repeat=3)


def test_measure_refuses_nonpositive_wall_median(monkeypatch: pytest.MonkeyPatch) -> None:
    cpu = iter([0, 10, 10, 10, 10, 10])
    wall = iter([10, 10, 10, 10, 10, 0])
    monkeypatch.setattr(bench.time, "process_time_ns", lambda: next(cpu))
    monkeypatch.setattr(bench.time, "perf_counter_ns", lambda: next(wall))
    import tools.bench_hotpaths as _hotpaths

    monkeypatch.setattr(_hotpaths, "_settle_floor_rate", lambda: 0.0)
    monkeypatch.setattr(_hotpaths, "_settle_cpu_rate", lambda: 0.0)
    with pytest.raises(RuntimeError, match="refusing to report a rate"):
        bench.measure(lambda: None, cache_state="x", repeat=3)


def _measure_once(fn: Any, **kwargs: Any) -> dict[str, Any]:
    """Stub measure: one warm-up plus bench.REPEAT runs, untimed."""
    fn()
    reset = kwargs.get("reset")
    for _ in range(bench.REPEAT):
        if reset is not None:
            reset()
        fn()
    return {"cache_state": kwargs.get("cache_state", "")}


def _fns(probe: Any) -> dict[str, Any]:
    """The overlay and prover probe ``rebrew todo`` injects into the lane."""
    return {"effective_status_fn": effective_status, "prover_available_fn": probe}


_TYPES = [
    "int",
    "unsigned int g;",
    "  char   buf [ 16 ] ",
    "void *",
    "char *[8]",
    "int [4]",
    "int [5]",
    "int [1 + 1]",
    "char (*)[4]",
    "int (*table[2])[3]",
    "struct Foo",
    "extern const short tbl[0x10]",
    "",
]


class TestEstimateTypeSizeMemo:
    @pytest.mark.parametrize("type_str", _TYPES)
    def test_matches_uncached_result(self, type_str: str) -> None:
        estimate_type_size.cache_clear()
        uncached = estimate_type_size.__wrapped__(type_str)
        assert estimate_type_size(type_str) == uncached
        assert estimate_type_size(type_str) == uncached

    def test_distinct_spellings_are_not_conflated(self) -> None:
        estimate_type_size.cache_clear()
        assert estimate_type_size("int [4]") == 16
        assert estimate_type_size("int [5]") == 20
        assert estimate_type_size("int [4]") == 16

    def test_repeat_is_served_from_the_memo(self) -> None:
        estimate_type_size.cache_clear()
        estimate_type_size("short [9]")
        estimate_type_size("short [9]")
        info = estimate_type_size.cache_info()
        assert (info.misses, info.hits) == (1, 1)


def _ga_rows(count: int) -> dict[int, dict[str, str]]:
    return {
        0x401000 + i * 0x10: {
            "status": "NEAR_MATCHING",
            "symbol": f"Func_{i}",
            "size": "64",
            "filename": "f.c",
            "blocker": f"{GA_CEILING_PREFIX} register-only delta",
        }
        for i in range(count)
    }


class TestProverProbe:
    @pytest.mark.parametrize(
        ("available", "category"), [(True, CAT_RUN_PROVER), (False, CAT_IMPROVE_MATCH)]
    )
    def test_probe_runs_once_for_many_rows(self, available: bool, category: str) -> None:
        calls: list[None] = []

        def probe() -> bool:
            calls.append(None)
            return available

        items = collect_active_functions(_ga_rows(25), {}, {}, {}, **_fns(probe))
        assert len(items) == 25
        assert {item.category for item in items} == {category}
        assert len(calls) == 1

    def test_probe_not_taken_without_ga_ceiling_rows(self) -> None:
        def probe() -> bool:
            raise AssertionError("angr probed without a GA ceiling row")

        rows = _ga_rows(3)
        for row in rows.values():
            row["blocker"] = "2B diff"
        assert len(collect_active_functions(rows, {}, {}, {}, **_fns(probe))) == 3


class TestBenchmarkInputs:
    """The generators must exercise the kernels, or the benchmark times a no-op."""

    def test_todo_inputs_reach_every_category(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(bench, "TODO_FUNCTIONS", 3000)
        monkeypatch.setattr(bench, "TODO_VERIFY_ONLY", 200)
        existing, sizes, names, verify, callees = bench._make_todo_inputs(random.Random(bench.SEED))
        ranked = rank_by_impact(
            collect_active_functions(existing, sizes, names, verify, callees, **_fns(lambda: True))
        )
        categories = {item.category for item in ranked}
        assert {
            "compile-error",
            "documented",
            "exact-only",
            "extract-error",
            "fix-delta",
            "improve-match",
            "missing-annotation",
            "naked-reconstruction",
            "run-prover",
        } <= categories
        assert any(item.affected_functions > 1 for item in ranked)
        assert any("declared by" in item.description for item in ranked)
        assert any(item.mutations for item in ranked)

    def test_data_inventory_reset_also_clears_parse_caches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A cold-per-sample claim must clear the parse memo too: a type-size
        # miss parses with tree-sitter, so a size-only clear leaves later runs
        # parse-warm.
        from rebrew.c_syntax import parser as parser_mod
        from rebrew.data.layout import estimate_type_size

        parser_mod.clear_parse_caches()
        estimate_type_size.cache_clear()
        # An expression bound: a plain decimal one is sized without parsing.
        assert estimate_type_size("unsigned char [16 * 16]") == 256
        assert getattr(parser_mod._tls, "parse_memo", {})
        bench._reset_type_size_memo()
        assert not getattr(parser_mod._tls, "parse_memo", {}), (
            "reset left parse cache warm under a cold claim"
        )
        assert estimate_type_size.cache_info().currsize == 0

    def test_todo_rank_rejects_shortcut_on_timed_repeats_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A shortcut correct on the pre-check run but empty on warm-up/timed
        # repeats must fail, not read as a speedup. Full-size inputs keep the
        # pinned digest; a stubbed measure bounds the run count.
        import rebrew.todo as todo_mod

        monkeypatch.setattr(bench, "REPEAT", 1)
        monkeypatch.setattr(bench, "measure", _measure_once)
        orig = todo_mod.rank_by_impact
        calls = {"n": 0}

        def fake(items: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(items, *args, **kwargs)
            return [] if calls["n"] > 1 else result

        monkeypatch.setattr(todo_mod, "rank_by_impact", fake)
        with pytest.raises(AssertionError, match="timed repeat ranking differs"):
            bench.bench_todo_rank()

    def test_todo_rank_rejects_canned_on_every_run(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Canned from call 1 makes the pre-check run the reference; pinning
        # timed repeats to EXPECTED refuses it.
        import rebrew.todo as todo_mod

        monkeypatch.setattr(bench, "REPEAT", 1)
        monkeypatch.setattr(bench, "measure", _measure_once)
        orig = todo_mod.rank_by_impact

        def fake(items: Any, *args: Any, **kwargs: Any) -> Any:
            result = orig(items, *args, **kwargs)
            for item in result:
                item.description = "canned"
            return result

        monkeypatch.setattr(todo_mod, "rank_by_impact", fake)
        with pytest.raises(AssertionError):
            bench.bench_todo_rank()

    def test_data_inventory_rejects_shortcut_on_timed_repeats_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.data.render as render_mod

        monkeypatch.setattr(bench, "REPEAT", 1)
        monkeypatch.setattr(bench, "measure", _measure_once)
        orig = render_mod.section_summary
        calls = {"n": 0}

        def fake(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(*args, **kwargs)
            return [] if calls["n"] > 1 else result

        monkeypatch.setattr(render_mod, "section_summary", fake)
        with pytest.raises(AssertionError, match="timed run inventory differs"):
            bench.bench_data_inventory()

    def test_data_inventory_summarize_stays_outside_timed_window(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # summarize() json-dumps every global, charging ~half the sample to the
        # kernel if run inside run(): no json.dumps may run during the workload.
        monkeypatch.setattr(bench, "REPEAT", 1)
        state = {"in_run": False, "dumps_in_run": 0}
        real_dumps = json.dumps

        def spy_dumps(*args: Any, **kwargs: Any) -> Any:
            if state["in_run"]:
                state["dumps_in_run"] += 1
            return real_dumps(*args, **kwargs)

        def measure_flagged(fn: Any, **kwargs: Any) -> dict[str, Any]:
            def wrapped() -> Any:
                state["in_run"] = True
                try:
                    return fn()
                finally:
                    state["in_run"] = False

            return _measure_once(wrapped, **kwargs)

        monkeypatch.setattr(json, "dumps", spy_dumps)
        monkeypatch.setattr(bench, "measure", measure_flagged)
        bench.bench_data_inventory()
        assert state["dumps_in_run"] == 0, "summarize json ran inside timed run()"

    def test_data_inputs_reach_every_branch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.data.render import section_summary
        from rebrew.data.scan import enrich_with_sections, verify_bss_layout

        monkeypatch.setattr(bench, "DATA_GLOBALS", 2000)
        scan, sections = bench._make_scan(random.Random(bench.SEED + 1))
        enrich_with_sections(scan, sections)
        summary: list[dict[str, Any]] = section_summary(scan, sections)
        assert {row["name"] for row in summary} == {".data", ".rdata", ".bss", "unknown"}
        assert all(row["annotated_bytes"] > 0 for row in summary if row["name"] != "unknown")
        bss = verify_bss_layout(scan, sections)
        assert bss.known_entries
        assert bss.gaps
        assert len({g.type_str for g in scan.globals.values()}) > 50
