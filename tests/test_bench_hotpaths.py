"""CPU clocks and comparable, machine-readable microbenchmark reports."""

import json
import sys
from typing import Any
lazy from pathlib import Path

import pytest
from bench_util import reuse_git_provenance, untimed_measure

from tools import bench_hotpaths as bench


def _unit_workload(**overrides: Any) -> dict[str, Any]:
    """One fake timed row; compare tests tamper with its baseline copy."""
    row: dict[str, Any] = {
        "ops": 10,
        "output_sha256": "unit-output",
        "cpu_seconds": 2.0,
        "wall_seconds": 4.0,
        "cpu_samples": [1.9, 2.0, 2.1],
        "wall_samples": [3.9, 4.0, 4.1],
        "child_cpu_samples": [0.0, 0.0, 0.0],
    }
    row.update(overrides)
    return row


@pytest.fixture(autouse=True)
def _pin_fixed_hash_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin a fixed hash seed so compare tests reach their named refusal.

    ``refuse_random_hash_seed`` and ``validate_compare_baseline`` refuse
    ``hash_seed='random'`` even against itself. Under a bare pytest without
    ``PYTHONHASHSEED=0`` the ambient seed is ``random`` and that refusal
    would hide every other compare check these tests pin. ``make test-one``
    already exports ``PYTHONHASHSEED=0``. Tests that exercise the random
    refusal re-pin ``HASH_SEED`` to ``"random"``.
    """
    monkeypatch.setattr(bench, "HASH_SEED", "0")
    monkeypatch.setattr(bench, "HASH_RANDOMIZATION", False)
    reuse_git_provenance(monkeypatch)


@pytest.fixture
def _quick(monkeypatch: pytest.MonkeyPatch) -> None:
    """One untimed repeat after the warm-up, over a tenth of each unpinned fixture."""
    monkeypatch.setattr(bench, "SHRINK", 10)
    monkeypatch.setattr(bench, "MAX_SAMPLES", 1)
    monkeypatch.setattr(bench, "measure", untimed_measure)


class _HandoffClock:
    """The ``time`` of ``bench.measure``, so that no result depends on the load of the host.

    ``work`` is CPU of the timed call. ``hand_off`` leaves CPU to another thread;
    it runs while the caller sleeps.
    """

    def __init__(self) -> None:
        self.wall = self.cpu = self.caller = self.left = 0

    def perf_counter_ns(self) -> int:
        return self.wall

    def process_time_ns(self) -> int:
        return self.cpu

    def thread_time_ns(self) -> int:
        return self.caller

    def work(self, ns: int) -> None:
        self.wall += ns
        self.cpu += ns
        self.caller += ns

    def hand_off(self, ns: int) -> None:
        self.left += ns

    def sleep(self, seconds: float) -> None:
        ns = round(seconds * 1e9)
        burned = min(ns, self.left)
        self.wall += ns
        self.cpu += burned
        self.left -= burned


class TestMeasurement:
    def test_descheduled_time_is_separate_from_cpu_work(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cpu = iter([0, 10, 10, 40, 40, 60])
        wall = iter([0, 1000, 1000, 5000, 5000, 7000])
        monkeypatch.setattr("tools.bench_hotpaths.time.process_time_ns", lambda: next(cpu))
        monkeypatch.setattr("tools.bench_hotpaths.time.perf_counter_ns", lambda: next(wall))
        # The settle probe reads the same stubbed clocks; pin it idle so the
        # iterators above size exactly the timed reads they name.
        monkeypatch.setattr(bench, "_settle_floor_rate", lambda: 0.0)
        monkeypatch.setattr(bench, "_settle_cpu_rate", lambda: 0.0)
        calls = []
        result = bench.measure(lambda: calls.append(1), repeat=3)
        assert len(calls) == 4  # Untimed warmup plus three samples.
        assert result["cpu_samples"] == [10 / 1e9, 30 / 1e9, 20 / 1e9]
        assert result["cpu_seconds"] == 20 / 1e9
        assert result["wall_seconds"] == 2000 / 1e9

    def test_measure_counts_reaped_child_cpu(self) -> None:
        # process_time_ns misses child work (child burned ~150ms CPU, parent
        # read ~0; reproduced). Report reaped-child CPU beside self CPU, never
        # summed into the deciding figure: cumulative ``RUSAGE_CHILDREN``
        # attributes by reap time (a child spawned in one sample and waited
        # for in the next moved its ~150ms onto the wrong sample, reproduced).
        # Summing read off-process work as a speedup only when the wait landed
        # outside the window; splitting makes that move visible.
        import subprocess
        import sys

        child = "import time; t=time.process_time()\nwhile time.process_time()-t<0.05: pass"
        result = bench.measure(
            lambda: subprocess.run([sys.executable, "-c", child], check=True, capture_output=True),
            repeat=3,
        )
        assert result["child_cpu_seconds"] > 0.04
        assert result["child_cpu_seconds"] <= result["wall_seconds"] * 1.01 + 0.001
        assert all(s >= 0 for s in result["child_cpu_samples"])
        # Self CPU stays the deciding figure and excludes the child.
        assert result["cpu_seconds"] < result["child_cpu_seconds"]
        assert len(result["child_cpu_samples"]) == len(result["cpu_samples"])

    def test_missing_child_counter_warns_once_and_labels(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Without ``resource`` only self CPU counts; silently dropping child
        # CPU under the same clock label reads off-process work as a speedup.
        # The fallback warns (stderr; stdout JSON clean), labels itself False,
        # and must say the timings decide nothing — a bare "not counted"
        # warning still lets a reader treat the figure as a total-work verdict.
        import builtins

        original = builtins.__import__

        def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "resource":
                raise ImportError("No module named resource")
            return original(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", fake_import)
        monkeypatch.setattr(bench, "_child_cpu_counted_cache", None)
        monkeypatch.setattr(bench, "_warned_child_cpu_unavailable", False)
        assert bench._child_cpu_counted() is False
        assert bench._child_cpu_counted() is False
        err = capsys.readouterr().err
        assert err.count("child CPU not counted") == 1
        assert "decide nothing" in err
        # Per-workload beside-figure naming: a captured table must say
        # this row decides nothing, not only at import.
        bench._warn_child_fallback("unit-workload")
        assert "unit-workload" in capsys.readouterr().err

    def test_thread_budget_reads_widest_pool(self) -> None:
        # Only the first pool was stamped: a second backend still wide
        # read budget 1 while its threads summed into the CPU figure.
        import types as _types

        fake = _types.ModuleType("threadpoolctl")
        fake.threadpool_limits = lambda _n: None  # ty: ignore[missing-attribute]
        fake.threadpool_info = lambda: [  # ty: ignore[missing-attribute]
            {"num_threads": 1},
            {"num_threads": 8},
        ]
        sys.modules["threadpoolctl"] = fake
        try:
            assert bench._pin_native_thread_env() == 8
        finally:
            del sys.modules["threadpoolctl"]

    def test_native_budget_is_one_live(self) -> None:
        # The stamped budget is the live pool read-back, not a literal:
        # on this host it must be the one the report claims.
        assert bench.NATIVE_THREAD_BUDGET == 1

        # Import-time CLOCK must match the probe: the counted form names
        # the split; the fallback must say it decides nothing, or a
        # reader still treats self-only numbers as total-work verdicts.
        if bench._CHILD_CPU_AVAILABLE:
            assert "never summed" in bench.CLOCK
        else:
            assert "NOT counted" in bench.CLOCK
            assert "decides nothing" in bench.CLOCK

    def test_compare_refuses_bool_native_threads_label(self) -> None:
        # ``True == 1`` let a bool native_threads label verdict as the
        # one-thread budget (reproduced): refuse non-int labels.
        import platform as _platform

        with pytest.raises(ValueError, match="native thread count"):
            bench.validate_compare_baseline(
                {
                    "benchmark_sha256": "fp",
                    "build_mode": bench.BUILD_MODE,
                    "clock": bench.CLOCK,
                    "child_cpu_counted": bench._child_cpu_counted(),
                    "native_threads": True,
                    "hash_randomization": bench.HASH_RANDOMIZATION,
                    "hash_seed": bench.HASH_SEED,
                    "revision": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "platform": _platform.platform(),
                    "python": sys.version,
                    "workloads": {"unit": {}},
                },
                fingerprint="fp",
                workload_names=("unit",),
                rows={"unit": (1.0, [0.9, 1.0, 1.1], 1.0, [0.9, 1.0, 1.1])},
            )

    def test_compare_refuses_mismatched_child_accounting(self) -> None:
        # A counted baseline vs an uncounted current run (or a report
        # predating the label) compares two clocks: child work vanishes
        # from one side only and reads as a speedup. Refuse whole.
        import platform as _platform

        # An int stand-in (``1 == True``) names no measured run either:
        # equality alone accepted it as the counted baseline.
        for bad_child in (not bench._child_cpu_counted(), int(bench._child_cpu_counted())):
            with pytest.raises(ValueError, match="child-CPU accounting"):
                bench.validate_compare_baseline(
                    {
                        "benchmark_sha256": "fp",
                        "build_mode": bench.BUILD_MODE,
                        "clock": bench.CLOCK,
                        "child_cpu_counted": bad_child,
                        "native_threads": 1,
                        "hash_randomization": bench.HASH_RANDOMIZATION,
                        "hash_seed": bench.HASH_SEED,
                        "revision": "a" * 40,
                        "diff_sha256": "b" * 64,
                        "platform": _platform.platform(),
                        "python": sys.version,
                        "workloads": {"unit": {}},
                    },
                    fingerprint="fp",
                    workload_names=("unit",),
                    rows={"unit": (1.0, [0.9, 1.0, 1.1], 1.0, [0.9, 1.0, 1.1])},
                )

    def test_wall_below_cpu_pair_is_refused(self) -> None:
        # wall < cpu (outside read-order jitter) describes no physical
        # run on a single-thread budget: a speedup over such pairs
        # must fail closed, and validators must refuse the baseline.
        import platform as _platform

        tight_old = [0.99, 1.0, 1.01]
        tight_new = [0.495, 0.5, 0.505]
        assert (
            bench.compare_verdict(
                1.0,
                tight_old,
                0.5,
                tight_new,
                old_wall_median=0.5,
                old_wall_samples=[0.49, 0.5, 0.51],
                new_wall_median=0.6,
                new_wall_samples=[0.59, 0.6, 0.61],
            )
            == "inconclusive"
        )
        assert bench._cpu_wall_paired([1.0, 1.0, 1.0], [1.0, 1.0, 1.0])
        assert not bench._cpu_wall_paired([2.0, 2.0, 2.0], [1.0, 1.0, 1.0])
        # 1ms absolute jitter is unit-aware: seconds (0.001) and integer
        # nanosecond deltas (1e6, as bench_perf10_matcher stores). A
        # seconds-only floor refused short ns pairs that describe the
        # same physical read-order jitter, so validate_current failed
        # unchanged matcher builds.
        assert bench._cpu_within_wall_jitter(0.00016, 0.0001)
        assert bench._cpu_within_wall_jitter(160_000, 100_000)
        assert bench._cpu_within_wall_jitter(1_060_000, 1_000_000)
        assert not bench._cpu_within_wall_jitter(2_000_000_000, 1_000_000_000)
        assert bench._cpu_wall_paired([160_000, 1_060_000], [100_000, 1_000_000])
        # One misassigned pair (outlier on either clock) among physical
        # pairs does not fail the side closed: the verdict reaches the wall
        # veto instead of reading inconclusive (exit 0) over a doubled wall
        # time. A majority of unphysical pairs still refuses.
        cpu5 = [1.0, 1.0, 1.0, 1.0, 1.0]
        wall5 = [1.0, 1.0, 1.0, 1.0, 0.1]
        assert (
            bench.compare_verdict(
                1.0,
                cpu5,
                0.5,
                [0.5] * 5,
                old_wall_median=1.0,
                old_wall_samples=wall5,
                new_wall_median=2.0,
                new_wall_samples=[2.0] * 5,
            )
            == "regression"
        )
        assert (
            bench.compare_verdict(
                1.0,
                cpu5,
                0.5,
                [0.5] * 5,
                old_wall_median=1.0,
                old_wall_samples=[0.1, 0.1, 0.1, 1.0, 1.0],
                new_wall_median=2.0,
                new_wall_samples=[2.0] * 5,
            )
            == "inconclusive"
        )
        with pytest.raises(ValueError, match="wall < cpu"):
            bench.validate_compare_baseline(
                {
                    "benchmark_sha256": "fp",
                    "build_mode": bench.BUILD_MODE,
                    "clock": bench.CLOCK,
                    "native_threads": 1,
                    "hash_randomization": bench.HASH_RANDOMIZATION,
                    "hash_seed": bench.HASH_SEED,
                    "revision": "a" * 40,
                    "diff_sha256": "b" * 64,
                    "child_cpu_counted": bench._child_cpu_counted(),
                    "platform": _platform.platform(),
                    "python": sys.version,
                    "workloads": {
                        "unit": {
                            "child_cpu_samples": [0.0, 0.0, 0.0],
                            "output_sha256": "unit-output",
                        }
                    },
                },
                fingerprint="fp",
                workload_names=("unit",),
                rows={"unit": (2.0, [1.9, 2.0, 2.1], 1.0, [0.9, 1.0, 1.1])},
            )

    def test_clock_labels_child_charging_and_refuses_mismatched_baseline(self) -> None:
        # Silent self-only fallback: without ``resource`` a 150ms child
        # measured ~0ms CPU (reproduced) while the report claimed the
        # primary clock. The label must name what was counted, and a
        # baseline on a different clock must not verdict against it.
        import platform as _platform

        if bench._CHILD_CPU_AVAILABLE:
            assert "never summed" in bench.CLOCK
        else:
            assert "NOT counted" in bench.CLOCK
            assert "decides nothing" in bench.CLOCK
        self_row = {
            "cpu_seconds_median": 2.0,
            "cpu_samples": [1.9, 2.0, 2.1],
            "wall_seconds_median": 4.0,
            "wall_samples": [3.9, 4.0, 4.1],
            "child_cpu_samples": [0.0, 0.0, 0.0],
            "output_sha256": "unit-output",
        }
        rows = {"unit": (2.0, [1.9, 2.0, 2.1], 4.0, [3.9, 4.0, 4.1])}
        for bad_clock in (
            "process_time_ns",
            "process_time_ns (cpu, primary), perf_counter_ns (wall, regression veto)",
            None,
        ):
            before = {
                "benchmark_sha256": "fp",
                "build_mode": bench.BUILD_MODE,
                "clock": bad_clock,
                "native_threads": 1,
                "hash_randomization": bench.HASH_RANDOMIZATION,
                "hash_seed": bench.HASH_SEED,
                "revision": "a" * 40,
                "diff_sha256": "b" * 64,
                "platform": _platform.platform(),
                "python": sys.version,
                "workloads": {"unit": dict(self_row)},
            }
            with pytest.raises(ValueError, match="same primary clock"):
                bench.validate_compare_baseline(
                    before, fingerprint="fp", workload_names=("unit",), rows=rows
                )

    def test_compare_refuses_mismatched_hash_randomization(self) -> None:
        # Iteration order is part of the timed work: a baseline timed
        # under randomization (or predating the label) against this
        # run compares two workloads under one runner hash.
        import platform as _platform

        rows = {"unit": (1.0, [0.9, 1.0, 1.1], 1.0, [0.9, 1.0, 1.1])}
        # An int stand-in (``0 == False``) names no measured run either:
        # equality alone accepted it as the fixed-seed baseline.
        for bad in (not bench.HASH_RANDOMIZATION, None, int(bench.HASH_RANDOMIZATION)):
            before = {
                "benchmark_sha256": "fp",
                "build_mode": bench.BUILD_MODE,
                "clock": bench.CLOCK,
                "native_threads": 1,
                "hash_randomization": bad,
                "child_cpu_counted": bench._child_cpu_counted(),
                "platform": _platform.platform(),
                "python": sys.version,
                "workloads": {"unit": {}},
            }
            with pytest.raises(ValueError, match="hash randomization"):
                bench.validate_compare_baseline(
                    before, fingerprint="fp", workload_names=("unit",), rows=rows
                )

    def test_compare_refuses_mismatched_hash_seed(self) -> None:
        # The randomization bool conflates seeds: 42 and 43 both read 1
        # while iterating differently (reproduced). Same bool, wrong
        # seed must refuse whole, as must a seedless old report.
        import platform as _platform

        rows = {"unit": (1.0, [0.9, 1.0, 1.1], 1.0, [0.9, 1.0, 1.1])}
        for bad_seed in ("999999", None):
            before = {
                "benchmark_sha256": "fp",
                "build_mode": bench.BUILD_MODE,
                "clock": bench.CLOCK,
                "native_threads": 1,
                "hash_randomization": bench.HASH_RANDOMIZATION,
                "hash_seed": bad_seed,
                "revision": "a" * 40,
                "diff_sha256": "b" * 64,
                "child_cpu_counted": bench._child_cpu_counted(),
                "platform": _platform.platform(),
                "python": sys.version,
                "workloads": {"unit": {}},
            }
            with pytest.raises(ValueError, match="hash_seed"):
                bench.validate_compare_baseline(
                    before, fingerprint="fp", workload_names=("unit",), rows=rows
                )

    def test_compare_refuses_random_hash_seed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Random labels a per-process draw: two randomized runs iterate
        # in different orders, so the label matching itself proved
        # nothing about equal workloads.
        import platform as _platform

        monkeypatch.setattr(bench, "HASH_SEED", "random")
        rows = {"unit": (1.0, [0.9, 1.0, 1.1], 1.0, [0.9, 1.0, 1.1])}
        before = {
            "benchmark_sha256": "fp",
            "build_mode": bench.BUILD_MODE,
            "clock": bench.CLOCK,
            "native_threads": 1,
            "hash_randomization": bench.HASH_RANDOMIZATION,
            "hash_seed": "random",
            "revision": "a" * 40,
            "diff_sha256": "b" * 64,
            "child_cpu_counted": bench._child_cpu_counted(),
            "platform": _platform.platform(),
            "python": sys.version,
            "workloads": {"unit": {}},
        }
        with pytest.raises(ValueError, match="fixed hash seed"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )

    def test_main_refuses_save_or_compare_under_random_hash_seed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A baseline written under hash_seed='random' can never verdict;
        # refuse --output/--compare before timing rather than after.
        monkeypatch.setattr(bench, "HASH_SEED", "random")
        baseline = tmp_path / "baseline.json"
        baseline.write_text("{}", encoding="utf-8")
        monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(baseline)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "random hash seed" in capsys.readouterr().err
        monkeypatch.setattr(sys, "argv", ["bench", "--output", str(tmp_path / "out.json")])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "random hash seed" in capsys.readouterr().err

    def test_compare_refuses_when_child_cpu_uncounted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Two self-only reports compared exactly while neither counted child
        # work, so moving work to a subprocess read as a speedup on both sides.
        # A compare verdict claims total work: refuse it where the counter
        # cannot see off-process work.
        import platform as _platform

        monkeypatch.setattr(bench, "_child_cpu_counted_cache", False)
        rows = {"unit": (1.0, [0.9, 1.0, 1.1], 1.0, [0.9, 1.0, 1.1])}
        before = {
            "benchmark_sha256": "fp",
            "build_mode": bench.BUILD_MODE,
            "clock": bench.CLOCK,
            "native_threads": 1,
            "hash_randomization": bench.HASH_RANDOMIZATION,
            "hash_seed": bench.HASH_SEED,
            "revision": "a" * 40,
            "diff_sha256": "b" * 64,
            "child_cpu_counted": False,
            "platform": _platform.platform(),
            "python": sys.version,
            "workloads": {"unit": {}},
        }
        with pytest.raises(ValueError, match="child CPU is not counted"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )

    def test_measure_freezes_gc_and_restores_it(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A collection inside one sample charges harness garbage to
        # that sample, moving a median on collector luck. The freeze
        # must hold across warm-up and timed runs and restore after,
        # including on error.
        import gc

        seen: list[bool] = []
        bench.measure(lambda: seen.append(gc.isenabled()), repeat=3)
        assert seen == [False, False, False, False]  # warm-up + 3 timed
        assert gc.isenabled()
        gc.disable()
        try:
            seen.clear()
            bench.measure(lambda: seen.append(gc.isenabled()), repeat=3)
            assert seen == [False, False, False, False]
            assert not gc.isenabled()
        finally:
            gc.enable()

        def boom() -> None:
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError, match="boom"):
            bench.measure(boom, repeat=3)
        assert gc.isenabled()

    def test_measure_refuses_too_few_samples(self) -> None:
        # A sub-floor repeat timed runs no verdict can read: it read
        # inconclusive (exit 0) over a doubled median. Refuse before timing.
        with pytest.raises(RuntimeError, match="too few timed samples"):
            bench.measure(lambda: None, repeat=2)

    def test_measure_refuses_unawaited_thread_work(self) -> None:
        # Work handed to a detached thread burning past the clock read
        # lands in no sample: the handoff timed ~6x under the same burn
        # inline and ``compare_verdict`` credited a speedup over work
        # neither side's clocks saw finish. Refuse the rate instead.
        import threading

        done = threading.Event()
        detached: list[threading.Thread] = []

        def handoff() -> int:
            worker = threading.Thread(target=done.wait, daemon=True)
            worker.start()
            detached.append(worker)
            return 42

        try:
            with pytest.raises(RuntimeError, match="unawaited"):
                bench.measure(handoff, repeat=3)
        finally:
            done.set()
            for worker in detached:
                worker.join(timeout=5)

    @pytest.mark.parametrize(
        ("process", "caller", "expected"), [(400, 400, 0.0), (900, 400, 0.5), (400, None, 0.4)]
    )
    def test_settle_excludes_caller_cpu(
        self, monkeypatch: pytest.MonkeyPatch, process: int, caller: int | None, expected: float
    ) -> None:
        from itertools import cycle

        monkeypatch.setattr(bench.time, "sleep", lambda _: None)
        for clock, step in (
            ("thread_time_ns", caller),
            ("process_time_ns", process),
            ("perf_counter_ns", 1000),
        ):
            if step is None:
                monkeypatch.delattr(bench.time, clock, raising=False)
            else:
                monkeypatch.setattr(bench.time, clock, cycle((0, step)).__next__, raising=False)
        assert bench._settle_cpu_rate() == expected

    @pytest.mark.skipif(sys.platform != "linux", reason="Linux process table fallback")
    def test_missing_task_children_file(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import subprocess
        from pathlib import Path

        original = Path.read_text

        def read(path: Path) -> str:
            if path.name == "children":
                raise FileNotFoundError
            return original(path)

        monkeypatch.setattr(Path, "read_text", read)
        before = bench._unwaited_child_count()
        with subprocess.Popen([sys.executable, "-c", "pass"]) as child:
            assert bench._unwaited_child_count() == before + 1
            with monkeypatch.context() as hidden:
                hidden.setattr(Path, "read_bytes", lambda _path: b"")
                assert bench._unwaited_child_count() >= 1
            assert child.wait(timeout=10) == 0
        assert bench._unwaited_child_count() == before

    def test_measure_refuses_unawaited_child_work(self) -> None:
        # A child spawned inside the timed call and not waited for by
        # the clock read is in no sample either: self CPU prices only
        # the spawn (~0.1 ms over a 50 ms child), child-CPU samples
        # stay zero while it runs, and the paired check passes — the
        # thread twin refused, the process twin read as a speedup.
        # Refuse the rate; a child waited for inside the call (below)
        # still measures, its CPU landing in the child samples the
        # validators refuse for a deciding figure.
        import subprocess
        import sys

        spawned: list[subprocess.Popen[bytes]] = []

        def handoff() -> int:
            spawned.append(
                subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(0.05)"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            return 42

        with pytest.raises(RuntimeError, match="unwaited"):
            bench.measure(handoff, repeat=3)
        # Wait for the detached children instead of a fixed sleep: on a
        # loaded host a 0.3s guess leaves them running into the waited
        # measurement below, polluting its child-CPU samples.
        for child in spawned:
            child.wait(timeout=5)

        def waited() -> int:
            subprocess.run([sys.executable, "-c", "pass"], check=True)
            return 42

        result = bench.measure(waited, repeat=3)
        assert result["child_cpu_samples"]
        assert all(sample > 0 for sample in result["child_cpu_samples"])

    def test_measure_counts_joined_thread_pool_work(self) -> None:
        # The refusal targets unawaited handoff only: a pool joined
        # inside the timed call is counted by ``process_time_ns`` (it
        # sums every thread) and must still measure. Refusing it would
        # ban every threaded form from verdicts outright.
        import time
        from concurrent.futures import ThreadPoolExecutor

        def burn(seconds: float) -> int:
            end = time.process_time() + seconds
            total = 0
            while time.process_time() < end:
                total += 1
            return total

        def pooled() -> list[int]:
            with ThreadPoolExecutor(max_workers=2) as pool:
                return list(pool.map(burn, [0.02, 0.02]))

        result = bench.measure(pooled, repeat=3)
        assert result["cpu_seconds"] > 0.01
        assert len(result["cpu_samples"]) == 3

    @pytest.mark.parametrize("burn_ms", [50, 1])
    def test_measure_refuses_primed_pool_fire_and_forget(
        self, monkeypatch: pytest.MonkeyPatch, burn_ms: int
    ) -> None:
        # A warm-up-primed pool keeps the thread count flat across a
        # timed sample, so the growth check alone timed a
        # fire-and-forget submit at ~0 CPU and credited the handoff as
        # a speedup. The post-read settle must refuse it: the worker is
        # still burning after the clocks stop. A 1 ms spill averaged
        # ~0.1 cores over the whole 10 ms settle, below the burn share,
        # so the probe reads slices.
        from concurrent.futures import ThreadPoolExecutor

        clock = _HandoffClock()
        monkeypatch.setattr(bench, "time", clock)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(lambda: None).result()

            def handoff() -> int:
                clock.work(1_000)
                pool.submit(clock.hand_off, burn_ms * 1_000_000).result()
                return 42

            with pytest.raises(RuntimeError, match="still burning"):
                bench.measure(handoff, repeat=3)

    def test_measure_accepts_a_primed_pool_that_is_done(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = _HandoffClock()
        monkeypatch.setattr(bench, "time", clock)
        result = bench.measure(lambda: clock.work(5_000), repeat=3)
        assert result["cpu_samples"] == [5e-6] * 3

    def test_native_thread_env_pinned_at_import(self) -> None:
        # Reports claim ``native_threads: 1``; the env vars must hold that
        # value from import, before any workload imports numpy. Set only in
        # ``main()``, a pool spawned earlier summed threaded CPU into the
        # verdict and failed an unchanged build (A/A regression).
        import os

        for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
            assert os.environ.get(variable) == "1", variable

    def test_measure_refuses_negative_median(self, monkeypatch: pytest.MonkeyPatch) -> None:
        cpu = iter([100, 0, 0, 0, 0, 0])
        wall = iter([0, 10, 10, 10, 10, 10])
        monkeypatch.setattr("tools.bench_hotpaths.time.process_time_ns", lambda: next(cpu))
        monkeypatch.setattr("tools.bench_hotpaths.time.perf_counter_ns", lambda: next(wall))
        monkeypatch.setattr(bench, "_settle_floor_rate", lambda: 0.0)
        monkeypatch.setattr(bench, "_settle_cpu_rate", lambda: 0.0)
        with pytest.raises(RuntimeError, match="refusing to report a rate"):
            bench.measure(lambda: None, repeat=3)

    def test_check_timed_medians_refuses_empty_samples_without_traceback(self) -> None:
        # statistics.median([]) raises StatisticsError before the guard
        # can refuse as RuntimeError; an empty sample list must fail
        # closed with the refusal every caller catches, never a traceback.
        for cpu, wall in (([], []), ([], [0.1] * 5), ([0.1] * 5, [])):
            with pytest.raises(RuntimeError, match="refusing to report a rate"):
                bench.check_timed_medians(cpu, wall)

    def test_json_is_a_complete_report_and_can_be_compared(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        first = json.loads(capsys.readouterr().out)
        assert first == json.loads(report.read_text())
        assert first["clock"] == bench.CLOCK
        assert first["benchmarks"]["unit"]["ops_per_cpu_second"] == 5
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        assert bench.main() == 0
        compared = json.loads(capsys.readouterr().out)["benchmarks"]["unit"]
        # Identical medians verdict nothing: no speedup is credited.
        assert compared["verdict"] == "inconclusive"
        assert "speedup" not in compared

    def test_compare_rejects_baseline_without_build_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A pre-label report carries no build_mode: accepting it (the old
        # ``None`` carve-out) let an optimized (``-O``) run compare against
        # an unknown-mode baseline and read a mode change as a speedup.
        # The shipped mode is ``standard``; unknown is not standard.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        capsys.readouterr()
        labelled = json.loads(report.read_text())
        assert labelled["environment"]["build_mode"] == bench.BUILD_MODE
        del labelled["environment"]["build_mode"]
        report.write_text(json.dumps(labelled))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "same build mode" in capsys.readouterr().err

    def test_compare_rejects_baseline_with_different_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A baseline whose timed output differs did different work: its
        # timing must not verdict this run as a speedup, however tight
        # its samples. Refuse whole, before any verdict prints.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        tampered["benchmarks"]["unit"]["output_sha256"] = "other-output"
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "output_sha256 differs" in capsys.readouterr().err

    def test_compare_rejects_baseline_with_different_cache_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Same output hash, different timed work: a cold-claim baseline
        # must not verdict a warm run as a speedup. The shape check
        # alone (cold:/warm: prefix) accepted both labels.
        def workload() -> dict[str, Any]:
            return _unit_workload(cache_state="warm: unit")

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        tampered["benchmarks"]["unit"]["cache_state"] = "cold: unit cold claim"
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "baseline cache_state differs" in capsys.readouterr().err

    def test_compare_rejects_baseline_with_deleted_cache_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Deleting the label dodged both guards: the shape check passes
        # on absence and the equality check needs both sides present, so
        # a baseline stripped of its work claim verdicted this run.
        # Refuse the one-sided label pair.
        def workload() -> dict[str, Any]:
            return _unit_workload(cache_state="warm: unit")

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        del tampered["benchmarks"]["unit"]["cache_state"]
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "baseline cache_state missing on one side" in capsys.readouterr().err

    def test_compare_rejects_baseline_without_output_proof(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A pre-proof report carries no output_sha256: accepting it compared
        # timings whose outputs were never shown equal. Refuse before timing.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        del tampered["benchmarks"]["unit"]["output_sha256"]
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "baseline carries no output_sha256 proof" in capsys.readouterr().err

    def test_refuses_current_row_without_output_proof(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A workload with no pinned-output hash must not print a rate that
        # a later --compare would trust as proof of equal work.
        def workload() -> dict[str, Any]:
            row = _unit_workload()
            del row["output_sha256"]
            return row

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        monkeypatch.setattr(sys, "argv", ["bench", "--json"])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "carries no output_sha256" in capsys.readouterr().err

    def test_compare_rejects_zero_cpu_baseline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A zero baseline median divides to a silent inf speedup; refuse it.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        labelled = json.loads(report.read_text())
        labelled["benchmarks"]["unit"]["cpu_seconds"] = 0
        report.write_text(json.dumps(labelled))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        # The shared validator refuses a zero median as one no sample recomputes.
        assert "baseline CPU samples do not recompute its median (0)" in capsys.readouterr().err

    def test_compare_rejects_baseline_with_unrecomputable_median(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The speedup divides by the stored median alone, so samples that
        # disagree with it verdict on a figure no sample supports.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        tampered["benchmarks"]["unit"]["cpu_samples"] = [0.9, 1.0, 1.1]
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "do not recompute its median" in capsys.readouterr().err

    def test_compare_rejects_baseline_with_unrecomputable_wall_median(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Wall time prints beside every speedup, so a baseline whose wall
        # samples disagree with its wall median (or carry none) must be
        # refused whole, exactly like an unrecomputable CPU median.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        tampered["benchmarks"]["unit"]["wall_samples"] = [5.9, 6.0, 6.1]
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "baseline wall samples do not recompute its median" in capsys.readouterr().err

    def test_compare_rejects_baseline_with_other_native_threads(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The runner forces one native thread and labels the report with
        # it; a baseline claiming another count timed BLAS kernels on a
        # different budget (process CPU time sums every thread).
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        tampered["environment"]["native_threads"] = 8
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "native thread count" in capsys.readouterr().err

    def test_refuses_workload_row_with_unrecomputable_median(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A current row whose samples disagree with its median must be
        # refused before any rate or speedup prints, so a saved report
        # can never become an unverifiable baseline for a later run.
        def workload() -> dict[str, Any]:
            return _unit_workload(cpu_samples=[2.0, 3.0, 4.0])

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        monkeypatch.setattr(sys, "argv", ["bench", "--json"])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "samples do not recompute its median" in capsys.readouterr().err

    def test_compare_rejects_baseline_from_other_platform(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A baseline timed on another platform/interpreter differs in the
        # harness itself; its speedup reads the machine change as code.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        tampered = json.loads(report.read_text())
        tampered["environment"]["platform"] = "OtherOS"
        report.write_text(json.dumps(tampered))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "baseline platform differs" in capsys.readouterr().err

    def test_compare_refuses_unreadable_or_non_object_baseline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A missing/malformed baseline tracebacked (exit 1) and a top-level
        # JSON list crashed on ``.get``; every runner must refuse with the
        # usage error (exit 2) its other baseline refusals use.
        for text in ("{not json", "[1, 2]"):
            baseline = tmp_path / "baseline.json"
            baseline.write_text(text, encoding="utf-8")
            monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(baseline)])
            with pytest.raises(SystemExit) as exc:
                bench.main()
            assert exc.value.code == 2
            err = capsys.readouterr().err
            assert "comparison" in err
            assert "Traceback" not in err
        monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(tmp_path / "missing.json")])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "cannot read comparison baseline" in capsys.readouterr().err

    def test_compare_refuses_bench_subset(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ``--bench NAME --compare`` verdicts only the named workloads and
        # exited 0 over regressions in every unselected one (reproduced:
        # selected case sped up, others doubled, exit 0), so a gate
        # reading ``$?`` passed a regressed tree. Refuse the subset
        # compare whole, like the emptied workload table.
        baseline = tmp_path / "baseline.json"
        baseline.write_text("{}", encoding="utf-8")
        first = next(iter(bench._BENCHES))
        monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(baseline), "--bench", first])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "--compare cannot be combined with --bench" in capsys.readouterr().err

    def test_output_refuses_bench_subset(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ``--bench NAME --output`` wrote a short report a later full
        # ``--compare`` refused as missing workloads, so the saved file
        # looked like a baseline while it could never gate the suite.
        # Refuse the subset save, as ``--compare --bench`` refuses the
        # subset verdict.
        first = next(iter(bench._BENCHES))
        monkeypatch.setattr(
            sys, "argv", ["bench", "--output", str(tmp_path / "out.json"), "--bench", first]
        )
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "--output cannot be combined with --bench" in capsys.readouterr().err

    def test_duplicate_bench_selection_refused(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A repeated --bench collapses in the results dict: the report
        # carried fewer results than cases requested and exited 0.
        first = next(iter(bench._BENCHES))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--bench", first, "--bench", first])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "duplicate --bench" in capsys.readouterr().err

    @pytest.mark.usefixtures("_quick")
    def test_ga_scoring_rejects_constant_score_shortcut(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A timed-run shortcut returning one constant score per candidate
        # passes a bare ``> 0`` predicate while timing no scoring. Per-run
        # spread assertions must refuse it.
        import dataclasses

        import rebrew.matcher.scoring as scoring

        orig = scoring.score_candidate
        calls = {"n": 0}

        def fake(target: Any, cand: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(target, cand, *args, **kwargs)
            if calls["n"] <= 400:  # warm-up run: real work
                return result
            return dataclasses.replace(result, byte_score=42.0, mnemonic_score=42.0)

        monkeypatch.setattr(scoring, "score_candidate", fake)
        with pytest.raises(AssertionError, match="constant in timed run"):
            bench.bench_ga_scoring()

    @pytest.mark.usefixtures("_quick")
    def test_binary_similarity_rejects_zero_matrix(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import numpy as np

        import rebrew.binary.similarity as similarity

        monkeypatch.setattr(similarity, "score_matrix", lambda a, b: np.zeros((600, 600)))
        with pytest.raises(AssertionError, match="no scores"):
            bench.bench_binary_similarity()

    @pytest.mark.usefixtures("_quick")
    def test_binary_similarity_rejects_drifted_timed_repeats(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A shortcut serving the real matrix on the warm-up then a canned
        # matrix on timed repeats pinned cells per run (above) but hashed
        # only ``sink[0]``: the stored proof passed while every timed run
        # scored nothing. Every repeat must now hash to the first run's cells.
        import numpy as np

        import rebrew.binary.similarity as similarity

        original = similarity.score_matrix
        calls = {"n": 0}

        def drifting(a: Any, b: Any) -> Any:
            calls["n"] += 1
            real = original(a, b)
            if calls["n"] == 1:
                return real
            drifted = np.array(real, copy=True)
            drifted[0, 0] += 0.000005
            return drifted

        monkeypatch.setattr(similarity, "score_matrix", drifting)
        with pytest.raises(AssertionError, match="different cells"):
            bench.bench_binary_similarity()

    @pytest.mark.usefixtures("_quick")
    def test_signature_search_rejects_truncated_ranking(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compare.similar as similar

        orig = similar.find_similar
        calls = {"n": 0}

        def fake(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(*args, **kwargs)
            return result if calls["n"] <= 1 else result[:1]

        monkeypatch.setattr(similar, "find_similar", fake)
        with pytest.raises(AssertionError, match="truncated ranking"):
            bench.bench_signature_search()

    @pytest.mark.usefixtures("_quick")
    def test_catalog_grid_rejects_empty_payload_on_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Exit-code-only timed checks passed a catalog that skipped the
        # registry/grid build (registry/text_size 0). Payload shape must
        # be verified on every run, outside the timed window.
        import typer.testing

        orig_invoke = typer.testing.CliRunner.invoke
        calls = {"n": 0}

        def fake(self: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig_invoke(self, *args, **kwargs)
            if calls["n"] <= 1:  # warm-up invocation keeps real payload
                return result
            empty = (
                '{"target":"SERVER","annotations":0,"unique_vas":0,'
                '"registry":0,"identified_bytes":0,"text_size":0,"identified_pct":0.0}\n'
            )
            encoded = empty.encode()
            return type(result)(
                self, encoded, b"", encoded, None, result.exit_code, result.exception
            )

        monkeypatch.setattr(typer.testing.CliRunner, "invoke", fake)
        with pytest.raises(AssertionError, match="did no fixture work|different catalog"):
            bench.bench_catalog_grid()

    @pytest.mark.usefixtures("_quick")
    def test_catalog_grid_rejects_changed_payload_on_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Plausible registry/text_size passed the field checks while
        # skipping grid work; timed payloads must match the warm-up.
        import typer.testing

        orig_invoke = typer.testing.CliRunner.invoke
        calls = {"n": 0}

        def fake(self: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig_invoke(self, *args, **kwargs)
            if calls["n"] <= 1:
                return result
            changed = result.stdout.replace('"registry": 2', '"registry":  2')
            if changed == result.stdout:
                changed = result.stdout + " "
            encoded = changed.encode()
            return type(result)(
                self, encoded, b"", encoded, None, result.exit_code, result.exception
            )

        monkeypatch.setattr(typer.testing.CliRunner, "invoke", fake)
        with pytest.raises(AssertionError, match="different catalog"):
            bench.bench_catalog_grid()

    @pytest.mark.usefixtures("_quick")
    def test_catalog_grid_rejects_canned_payload_on_every_run(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A canned payload on every run (warm-up included) matched itself
        # byte-identically and passed registry/text_size shape checks
        # (text_size 1 > 0) while timing no catalog build. Pinning only
        # to the first timed run left that open; the exact fixture
        # payload is pinned on every run.
        import typer.testing

        orig_invoke = typer.testing.CliRunner.invoke

        def fake(self: Any, *args: Any, **kwargs: Any) -> Any:
            result = orig_invoke(self, *args, **kwargs)
            canned = (
                '{"target":"SERVER","annotations":0,"unique_vas":0,'
                '"registry":2,"identified_bytes":0,"text_size":1,"identified_pct":0.0}\n'
            )
            encoded = canned.encode()
            return type(result)(
                self, encoded, b"", encoded, None, result.exit_code, result.exception
            )

        monkeypatch.setattr(typer.testing.CliRunner, "invoke", fake)
        with pytest.raises(AssertionError, match="fixture decides"):
            bench.bench_catalog_grid()

    def test_runner_fingerprint_binds_fixture_bytes(self) -> None:
        # Same runner hash over a changed fixture binary compared
        # different work as a speedup; fixture bytes decide the workload.
        import hashlib

        expected = hashlib.sha256(Path(bench.__file__).read_bytes())
        for fixture in (bench._FIXTURE, bench._FIXTURE_COVERAGE):
            expected.update(fixture.read_bytes())
        assert bench._runner_fingerprint() == expected.hexdigest()

    def test_fingerprint_guard_refuses_mid_run_drift(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A fingerprint stamped before timing names the old bytes over
        # timings of new code when the runner/fixture is edited mid-run;
        # the guard must refuse instead of printing a verdict.
        import argparse

        assert not bench.fingerprint_guard_drifted(
            bench._runner_fingerprint(), Path(bench.__file__)
        )
        assert bench.fingerprint_guard_drifted("0" * 64, Path(bench.__file__))
        parser = argparse.ArgumentParser()
        bench.fingerprint_guard(
            bench._runner_fingerprint(), Path(bench.__file__), took="timing", parser=parser
        )
        with pytest.raises(SystemExit):
            bench.fingerprint_guard("0" * 64, Path(bench.__file__), took="timing", parser=parser)

    def test_provenance_guard_refuses_mid_run_drift(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A diff stamped before timing cannot describe code edited
        # while samples ran; the guard refuses the drifted stamp.
        import argparse

        monkeypatch.setattr(
            bench,
            "git_provenance",
            lambda: {"revision": "a" * 40, "diff_sha256": "b" * 64},
        )
        parser = argparse.ArgumentParser()
        bench.provenance_guard(
            {"revision": "a" * 40, "diff_sha256": "b" * 64}, took="timing", parser=parser
        )
        with pytest.raises(SystemExit):
            bench.provenance_guard(
                {"revision": "a" * 40, "diff_sha256": "c" * 64}, took="timing", parser=parser
            )

    @pytest.mark.usefixtures("_quick")
    def test_metadata_load_rejects_wrong_rows_on_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Sink-and-verify-after must still refuse a loader that empties
        # rows on timed repeats while passing the warm-up.
        import rebrew.metadata.functions as functions_mod

        orig = functions_mod.load_metadata
        calls = {"n": 0}

        def fake(root: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(root, *args, **kwargs)
            return result if calls["n"] <= 1 else {}

        monkeypatch.setattr(functions_mod, "load_metadata", fake)
        with pytest.raises(AssertionError, match="wrong rows"):
            bench.bench_metadata_load()

    @pytest.mark.usefixtures("_quick")
    def test_source_purposes_rejects_placeholder_rows_on_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Right-count placeholders pass a bare ``len == 20`` pin while
        # timing no store read. Exact rows must be required on every read.
        import rebrew.metadata.source_provenance as provenance

        orig = provenance.load_source_files
        calls = {"n": 0}

        def fake(root: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(root, *args, **kwargs)
            if calls["n"] <= 10:  # warm-up pass: real work
                return result
            return [
                provenance.SourceFilePurpose(f"support{i}.c", "SERVER", "placeholder")
                for i in range(20)
            ]

        monkeypatch.setattr(provenance, "load_source_files", fake)
        with pytest.raises(AssertionError, match="wrong rows"):
            bench.bench_source_purposes()

    @pytest.mark.usefixtures("_quick")
    def test_status_aggregation_rejects_fabricated_report_on_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A report keeping total 500 but dropping coverage/counts passes a
        # total-only pin while timing no aggregation.
        import copy

        import rebrew.status as status_mod

        orig = status_mod.collect_status
        calls = {"n": 0}

        def fake(cfg: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(cfg, *args, **kwargs)
            if calls["n"] <= 1:  # warm-up run: real work
                return result
            forged = copy.copy(result)
            forged.covered_functions = 0
            forged.source_files = 0
            forged.status_counts = {}
            return forged

        monkeypatch.setattr(status_mod, "collect_status", fake)
        with pytest.raises(AssertionError, match="wrong content"):
            bench.bench_status_aggregation()

    @pytest.mark.usefixtures("_quick")
    def test_status_aggregation_rejects_wrong_byte_fields_on_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A report keeping every pinned count but zeroing the byte/module
        # aggregation passes a totals-only pin while timing no
        # aggregation of the byte accounting this bench prices.
        import copy

        import rebrew.status as status_mod

        orig = status_mod.collect_status
        calls = {"n": 0}

        def fake(cfg: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(cfg, *args, **kwargs)
            if calls["n"] <= 1:  # warm-up run: real work
                return result
            forged = copy.copy(result)
            forged.module_status = {}
            forged.status_bytes = {"STUB": 0}
            forged.unmatched_bytes = 0
            return forged

        monkeypatch.setattr(status_mod, "collect_status", fake)
        with pytest.raises(AssertionError, match="wrong content"):
            bench.bench_status_aggregation()

    @pytest.mark.usefixtures("_quick")
    def test_registry_build_rejects_wrong_entries_on_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A right-sized registry with corrupted sizes passes a len-only
        # pin while timing no registry build.
        import rebrew.catalog.registry as registry_mod

        orig = registry_mod.build_function_registry
        calls = {"n": 0}

        def fake(funcs: Any, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(funcs, *args, **kwargs)
            if calls["n"] <= 1:  # warm-up run: real work
                return result
            forged = {va: dict(entry) for va, entry in result.items()}
            for va in list(forged)[:5]:
                forged[va]["canonical_size"] = 999999
            return forged

        monkeypatch.setattr(registry_mod, "build_function_registry", fake)
        with pytest.raises(AssertionError, match="lost names or sizes"):
            bench.bench_registry_build()

    def test_rejects_boolean_baseline_samples(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # ``bool`` is an ``int`` subclass: ``True`` would otherwise stand
        # in for a 1-second median and sample in a baseline verdict.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        path = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(path)])
        assert bench.main() == 0
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["benchmarks"]["unit"]["cpu_seconds"] = True
        doc["benchmarks"]["unit"]["cpu_samples"] = [True]
        doc["benchmarks"]["unit"]["wall_seconds"] = True
        doc["benchmarks"]["unit"]["wall_samples"] = [True]
        path.write_text(json.dumps(doc), encoding="utf-8")
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(path)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2

    def test_compare_refuses_baseline_with_child_work_or_predating_split(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A baseline predating the split clock summed reaped-child CPU
        # into its CPU samples by reap time; one carrying nonzero
        # child samples did off-process work the self figure cannot
        # verdict. Both must refuse before any speedup prints.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        capsys.readouterr()
        labelled = json.loads(report.read_text())
        del labelled["benchmarks"]["unit"]["child_cpu_samples"]
        report.write_text(json.dumps(labelled))
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "predating the split clock" in capsys.readouterr().err
        labelled["benchmarks"]["unit"]["child_cpu_samples"] = [0.0, 0.5, 0.0]
        report.write_text(json.dumps(labelled))
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "carry reaped-child CPU" in capsys.readouterr().err
        # A huge int coerces past float range in ``isfinite``: the baseline
        # validator must refuse it, not crash with ``OverflowError``.
        labelled["benchmarks"]["unit"]["child_cpu_samples"] = [10**400, 0.0, 0.0]
        report.write_text(json.dumps(labelled))
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "no usable child_cpu_samples" in capsys.readouterr().err

    def test_compare_applies_the_shared_baseline_refusals(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ``main`` re-implemented the baseline rules inline and missed the
        # ones only ``validate_compare_baseline`` makes: a row that is not an
        # object crashed with a traceback, and an edited cache claim verdicted.
        workload = _unit_workload

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        report = tmp_path / "before.json"
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--output", str(report)])
        assert bench.main() == 0
        capsys.readouterr()
        labelled = json.loads(report.read_text())
        row = labelled["benchmarks"]["unit"]
        monkeypatch.setattr(sys, "argv", ["bench", "--json", "--compare", str(report)])
        for tampered, message in (
            (5, "not a workload object"),
            ({**row, "cache_state": "edited"}, "is not a cold:/warm: claim"),
        ):
            labelled["benchmarks"]["unit"] = tampered
            report.write_text(json.dumps(labelled))
            with pytest.raises(SystemExit) as exc:
                bench.main()
            assert exc.value.code == 2
            assert message in capsys.readouterr().err

    def test_rejects_unrelated_wall_time_baselines(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        report = tmp_path / "old.json"
        report.write_text('{"annotation_parsing": 0.004}')
        monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(report)])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2


class TestSharedCompareValidator:
    def _baseline(self) -> tuple[dict[str, Any], dict[str, tuple[Any, ...]]]:
        import platform as _platform

        row = {
            "cpu_seconds_median": 2.0,
            "cpu_samples": [1.9, 2.0, 2.1],
            "wall_seconds_median": 4.0,
            "wall_samples": [3.9, 4.0, 4.1],
            "child_cpu_samples": [0.0, 0.0, 0.0],
            "output_sha256": "unit-output",
        }
        before = {
            "benchmark_sha256": "fp",
            "build_mode": bench.BUILD_MODE,
            "clock": bench.CLOCK,
            "native_threads": 1,
            "hash_randomization": bench.HASH_RANDOMIZATION,
            "hash_seed": bench.HASH_SEED,
            "revision": "a" * 40,
            "diff_sha256": "b" * 64,
            "child_cpu_counted": bench._child_cpu_counted(),
            "platform": _platform.platform(),
            "python": sys.version,
            "workloads": {"unit": row},
        }
        rows: dict[str, tuple[Any, ...]] = {"unit": (2.0, [1.9, 2.0, 2.1], 4.0, [3.9, 4.0, 4.1])}
        return before, rows

    def test_refuses_unusable_provenance(self) -> None:
        # A baseline stripped of its revision/diff hash (or carrying a
        # non-hash diff) states no timed code beside its figures, yet
        # verdicted as any runner save: differing work read as a
        # regression or speedup of this run's code.
        before, rows = self._baseline()
        for tampered in (
            {},
            {"revision": "", "diff_sha256": "b" * 64},
            {"revision": "a" * 40, "diff_sha256": "not-a-hash"},
            {"revision": "a" * 40, "diff_sha256": "B" * 64},
        ):
            baseline = {
                **before,
                "revision": tampered.get("revision"),
                "diff_sha256": tampered.get("diff_sha256"),
            }
            with pytest.raises(ValueError, match="no usable provenance"):
                bench.validate_compare_baseline(
                    baseline, fingerprint="fp", workload_names=("unit",), rows=rows
                )
        # Nested ``environment`` provenance (bench_hotpaths' own shape)
        # is likewise accepted when usable and refused when stripped.
        nested, nested_rows = self._baseline()
        for key in ("revision", "diff_sha256"):
            del nested[key]
        nested["environment"] = {"revision": "c" * 40, "diff_sha256": "d" * 64}
        saved = bench.validate_compare_baseline(
            nested, fingerprint="fp", workload_names=("unit",), rows=nested_rows
        )
        assert saved == nested["workloads"]
        nested["environment"] = {"revision": "c" * 40, "diff_sha256": "short"}
        with pytest.raises(ValueError, match="no usable provenance"):
            bench.validate_compare_baseline(
                nested, fingerprint="fp", workload_names=("unit",), rows=nested_rows
            )

    def test_accepts_matching_baseline(self) -> None:
        before, rows = self._baseline()
        saved = bench.validate_compare_baseline(
            before, fingerprint="fp", workload_names=("unit",), rows=rows
        )
        assert saved == before["workloads"]

    def test_refuses_other_runner_fingerprint(self) -> None:
        before, rows = self._baseline()
        with pytest.raises(ValueError, match="same benchmark runner"):
            bench.validate_compare_baseline(
                before, fingerprint="other", workload_names=("unit",), rows=rows
            )

    def test_refuses_unstated_workload_labels(self) -> None:
        # A baseline whose cache claim was edited, emptied, or retyped
        # (or whose dimensions were gutted) still verdicted against the
        # current run's claim: different timed work, same workload name.
        before, rows = self._baseline()
        for label, value in (
            ("cache_state", "unit"),
            ("cache_state", ""),
            ("cache_state", 123),
            ("dimensions", {}),
            ("inputs", {}),
        ):
            before["workloads"]["unit"][label] = value
            with pytest.raises(ValueError, match="refusing"):
                bench.validate_compare_baseline(
                    before, fingerprint="fp", workload_names=("unit",), rows=rows
                )
            del before["workloads"]["unit"][label]

    def test_refuses_missing_workload(self) -> None:
        before, rows = self._baseline()
        with pytest.raises(ValueError, match="missing workloads"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit", "extra"), rows=rows
            )

    def test_refuses_child_sample_count_unlike_cpu(self) -> None:
        # bench_hotpaths.main refused this inline; every runner owes it.
        before, rows = self._baseline()
        before["workloads"]["unit"]["child_cpu_samples"] = [0.0, 0.0]
        with pytest.raises(ValueError, match="child_cpu sample count differs"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )

    def test_refuses_dropped_workload(self) -> None:
        before, rows = self._baseline()
        before["workloads"]["gone"] = dict(before["workloads"]["unit"])
        rows["gone"] = (2.0, [2.0], 4.0, [4.0])
        with pytest.raises(ValueError, match="dropped"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )

    def test_refuses_row_missing_from_rows(self) -> None:
        before, rows = self._baseline()
        rows.clear()
        with pytest.raises(ValueError, match="not a workload object"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )

    def test_refuses_baseline_with_different_output(self) -> None:
        before, rows = self._baseline()
        before["workloads"]["unit"]["output_sha256"] = "other"
        with pytest.raises(ValueError, match="output_sha256 differs"):
            bench.validate_compare_baseline(
                before,
                fingerprint="fp",
                workload_names=("unit",),
                rows=rows,
                outputs={"unit": "unit-output"},
            )

    def test_refuses_baseline_without_output_when_expected(self) -> None:
        # A saved row with no proof is refused even before the pinned
        # ``outputs=`` equality check: hotpaths used to accept it and
        # only fail after every workload timed.
        before, rows = self._baseline()
        del before["workloads"]["unit"]["output_sha256"]
        with pytest.raises(ValueError, match="baseline carries no output_sha256 proof"):
            bench.validate_compare_baseline(
                before,
                fingerprint="fp",
                workload_names=("unit",),
                rows=rows,
                outputs={"unit": "unit-output"},
            )
        with pytest.raises(ValueError, match="baseline carries no output_sha256 proof"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )

    def test_refuses_output_proof_missing_for_a_workload(self) -> None:
        # A caller declaring ``outputs`` but omitting (or None-ing) a
        # workload silently skipped the output-equality check and
        # compared timings of different work. ``outputs=None`` still
        # requires the baseline field itself (see above).
        before, rows = self._baseline()
        before["workloads"]["unit"]["output_sha256"] = "other"
        for outputs in ({}, {"other": "x"}, {"unit": None}):
            with pytest.raises(ValueError, match="no baseline output_sha256 proof"):
                bench.validate_compare_baseline(
                    before,
                    fingerprint="fp",
                    workload_names=("unit",),
                    rows=rows,
                    outputs=outputs,
                )

    @pytest.mark.usefixtures("_quick")
    def test_binding_tree_rejects_wrong_data_name_on_timed_repeats(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The stored output hash covers only the warm-up sink; a timed
        # repeat returning DATA bindings with wrong names (right kind)
        # passed while timing work whose output was never verified.
        import types

        import rebrew.metadata.bindings as bindings_mod

        real = bindings_mod.read_source_bindings
        calls = {"n": 0}

        def fake(path: Any, metadata_dir: Any = None) -> Any:
            out = real(path, metadata_dir=metadata_dir)
            calls["n"] += 1
            if calls["n"] > 10:  # Past the warm-up pass: timed repeats.
                return [
                    types.SimpleNamespace(
                        name="WRONG" if b.kind == "DATA" else b.name, kind=b.kind, va=b.va
                    )
                    for b in out
                ]
            return out

        monkeypatch.setattr(bindings_mod, "read_source_bindings", fake)
        with pytest.raises(AssertionError):
            bench.bench_bindings_small()

    @pytest.mark.usefixtures("_quick")
    def test_binding_tree_rejects_wrong_va_on_timed_repeats(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The sink carried ``len([b])`` in place of the VA and the stored
        # hash covered only that slot: a timed repeat binding the right
        # names/kinds at wrong VAs passed, so the anchor/metadata lookup
        # this workload prices was never proved to run on timed repeats.
        import types

        import rebrew.metadata.bindings as bindings_mod

        real = bindings_mod.read_source_bindings
        calls = {"n": 0}

        def fake(path: Any, metadata_dir: Any = None) -> Any:
            out = real(path, metadata_dir=metadata_dir)
            calls["n"] += 1
            if calls["n"] > 10:  # Past the warm-up pass: timed repeats.
                return [
                    types.SimpleNamespace(name=b.name, kind=b.kind, va=b.va + 0xDEAD) for b in out
                ]
            return out

        monkeypatch.setattr(bindings_mod, "read_source_bindings", fake)
        with pytest.raises(AssertionError):
            bench.bench_bindings_small()

    @pytest.mark.usefixtures("_quick")
    def test_binding_tree_rejects_canned_bindings_on_every_run(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Canned bindings on every run (warm-up included) matched the
        # first run's self-derived hash and read as a speedup over a
        # real baseline differing only by re-measurement. The stored
        # hash is now pinned to the fixture-decided sequence, so a
        # canned repeat fails even when every run agrees.
        import types

        import rebrew.metadata.bindings as bindings_mod

        canned_by_path: dict[Any, list[Any]] = {}

        def fake(path: Any, metadata_dir: Any = None) -> Any:
            if path not in canned_by_path:
                canned_by_path[path] = [
                    types.SimpleNamespace(name=path.stem, kind="FUNCTION", va=0x10001000),
                    types.SimpleNamespace(
                        name=path.stem.replace("f", "g", 1), kind="DATA", va=0x10080000
                    ),
                ]
            return canned_by_path[path]

        monkeypatch.setattr(bindings_mod, "read_source_bindings", fake)
        with pytest.raises(AssertionError):
            bench.bench_bindings_small()

    def test_refuses_samples_not_recomputing_median(self) -> None:
        before, rows = self._baseline()
        rows["unit"] = (9.0, [2.0], 4.0, [4.0])
        with pytest.raises(ValueError, match="do not recompute"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )


class TestValidateCurrentRows:
    def test_refuses_short_unpaired_and_mismatched_current_rows(self) -> None:
        # Baseline-side refusals mirrored on the current side: a 1-sample
        # median recomputes but carries no spread, so ``compare_verdict``
        # read a doubled CPU as inconclusive (exit 0) instead of a
        # regression, and the saved report poisoned every later baseline.
        row = {"output_sha256": "x"}
        with pytest.raises(ValueError, match="too few samples"):
            bench.validate_current_rows({"w": row}, rows={"w": (2.0, [2.0], 4.0, [4.0])})
        with pytest.raises(ValueError, match="present unpaired"):
            bench.validate_current_rows({"w": row}, rows={"w": (2.0, [1.9, 2.0, 2.1], None, None)})
        wall = [3.9, 4.0, 4.1, 4.2]
        with pytest.raises(ValueError, match="sample counts differ"):
            bench.validate_current_rows({"w": row}, rows={"w": (2.0, [1.9, 2.0, 2.1], 4.05, wall)})
        # Clean paired rows pass; a timing-free row timed nothing and
        # would have left a ``--compare`` with no stamped verdicts.
        # With ``require_timing`` it is named as carrying no timing samples.
        bench.validate_current_rows(
            {"w": {**row, "child_cpu_samples": [0.0, 0.0, 0.0]}},
            rows={"w": (2.0, [1.9, 2.0, 2.1], 4.0, [3.9, 4.0, 4.1])},
        )
        with pytest.raises(ValueError, match="no timing figures"):
            bench.validate_current_rows({"w": row}, rows={"w": (None, None, None, None)})
        with pytest.raises(ValueError, match="carries no timing samples"):
            bench.validate_current_rows(
                {"w": row},
                rows={"w": (None, None, None, None)},
                require_timing=True,
            )

    def test_refuses_mismatched_and_malformed_current_rows(self) -> None:
        # A measured workload missing from ``rows`` raised a bare KeyError
        # (exit 1 traceback) instead of the validator's refusal; a malformed
        # timing tuple likewise. Both must read as refusals, not crashes.
        row = {"output_sha256": "x"}
        with pytest.raises(ValueError, match="do not match"):
            bench.validate_current_rows({"w": row}, rows={})
        with pytest.raises(ValueError, match="do not match"):
            bench.validate_current_rows(
                {"w": row, "extra": {"output_sha256": "x"}},
                rows={"w": (1.0, [1.0, 1.0, 1.0], 1.0, [1.0, 1.0, 1.0])},
            )
        with pytest.raises(ValueError, match="malformed"):
            bench.validate_current_rows({"w": row}, rows={"w": (1.0,)})

    def test_refuses_current_child_work(self) -> None:
        # Candidate side was never refused for off-process work: a row
        # handing work to a subprocess (child samples > 0, or no child
        # samples at all) read as a speedup on the self figure while
        # the baseline side alone refused the same shape.
        rows = {"w": (2.0, [1.9, 2.0, 2.1], 4.0, [3.9, 4.0, 4.1])}
        with pytest.raises(ValueError, match="carry reaped-child CPU"):
            bench.validate_current_rows(
                {"w": {"output_sha256": "x", "child_cpu_samples": [0.5, 0.0, 0.0]}}, rows=rows
            )
        with pytest.raises(ValueError, match="no usable child_cpu_samples"):
            bench.validate_current_rows({"w": {"output_sha256": "x"}}, rows=rows)
        with pytest.raises(ValueError, match="sample count differs"):
            bench.validate_current_rows(
                {"w": {"output_sha256": "x", "child_cpu_samples": [0.0, 0.0]}}, rows=rows
            )
        bench.validate_current_rows(
            {"w": {"output_sha256": "x", "child_cpu_samples": [0.0, 0.0, 0.0]}}, rows=rows
        )

    def test_refuses_fewer_results_than_pinned_cases(self) -> None:
        # ``outputs`` is the case list: measuring a subset while the pin
        # map still named every case emitted a short report a gate read
        # as a pass (dropped/renamed scenario). Refuse whole, as
        # ``validate_compare_baseline`` refuses a short baseline.
        row = {
            "output_sha256": "kept",
            "child_cpu_samples": [0.0, 0.0, 0.0],
        }
        rows = {"kept": (2.0, [1.9, 2.0, 2.1], 4.0, [3.9, 4.0, 4.1])}
        with pytest.raises(ValueError, match="fewer results than cases"):
            bench.validate_current_rows(
                {"kept": row},
                rows=rows,
                outputs={"kept": "kept", "dropped": "gone"},
            )
        with pytest.raises(ValueError, match="fewer results than cases"):
            bench.validate_current_rows(
                {"kept": row, "extra": {**row, "output_sha256": "x"}},
                rows={
                    "kept": rows["kept"],
                    "extra": (2.0, [1.9, 2.0, 2.1], 4.0, [3.9, 4.0, 4.1]),
                },
                outputs={"kept": "kept"},
            )
        bench.validate_current_rows(
            {"kept": row},
            rows=rows,
            outputs={"kept": "kept"},
        )

    def test_refuses_empty_and_proofless_current_rows(self) -> None:
        # An emptied workload table measured nothing, yet exited 0
        # through every runner; a row without output proof compared
        # None-against-None as equal work on the formats/metadata
        # runners (validated with ``outputs=None``).
        with pytest.raises(ValueError, match="no workloads"):
            bench.validate_current_rows({}, rows={})
        for label, value in (("cache_state", "unit"), ("dimensions", {}), ("inputs", {})):
            bad: dict[str, object] = {"output_sha256": "x", label: value}
            with pytest.raises(ValueError, match="refusing"):
                bench.validate_current_rows(
                    {"w": bad}, rows={"w": (1.0, [1.0, 1.0, 1.0], 1.0, [1.0, 1.0, 1.0])}
                )
        with pytest.raises(ValueError, match="no output_sha256 proof"):
            bench.validate_current_rows(
                {"w": {}}, rows={"w": (1.0, [1.0, 1.0, 1.0], 1.0, [1.0, 1.0, 1.0])}
            )

    def test_refuses_current_row_with_child_work(self) -> None:
        # Baseline side refused current-side-tolerated child work: a
        # candidate handing work to children dropped self CPU and
        # read as speedup while its child samples carried the moved
        # work (reproduced: self/wall at 0.4 vs 1.0 with child 0.6).
        for key in ("child_cpu_samples", "child_cpu_samples_seconds", "child_cpu_ns"):
            child: object = (
                [0.6, 0.6, 0.6] if key != "child_cpu_ns" else {"samples": [0.6, 0.6, 0.6]}
            )
            bad: dict[str, object] = {"output_sha256": "x", key: child}
            with pytest.raises(ValueError, match="reaped-child"):
                bench.validate_current_rows(
                    {"w": bad}, rows={"w": (0.4, [0.4, 0.4, 0.4], 0.4, [0.4, 0.4, 0.4])}
                )

    def test_refuses_nonfinite_child_samples(self) -> None:
        # NaN slips past both ``s < 0`` (usable) and ``s > 0`` (nonzero):
        # a row carrying off-process work as NaN child samples read
        # clean on both validators (reproduced: ``[nan]*5`` accepted).
        rows = {"w": (1.0, [1.0, 1.0, 1.0], 1.0, [1.0, 1.0, 1.0])}
        # ``10**400`` coerces past float range in ``isfinite`` and raised
        # ``OverflowError`` out of the validator instead of refusing.
        for bad_child in ([float("nan")] * 3, [float("inf")] * 3, [10**400, 0, 0]):
            with pytest.raises(ValueError, match="no usable child_cpu_samples"):
                bench.validate_current_rows(
                    {"w": {"output_sha256": "x", "child_cpu_samples": bad_child}}, rows=rows
                )

    def test_refuses_unrecomputable_child_median_and_nondict_row(self) -> None:
        # A stored child median beside usable samples must recompute
        # from them: 999.0 over [0, 0, 0] passed both validators while
        # the samples read clean, stating child work the deciding
        # figure denies. A non-dict row crashed with TypeError out of
        # the label check instead of the ValueError refusal callers
        # surface; both spellings (hotpaths seconds, matcher ns) refuse.
        rows = {"w": (1.0, [1.0, 1.0, 1.0], 1.0, [1.0, 1.0, 1.0])}
        for row in (
            {
                "output_sha256": "x",
                "child_cpu_samples": [0.0, 0.0, 0.0],
                "child_cpu_seconds": 999.0,
            },
            {"output_sha256": "x", "child_cpu_ns": {"median": 999, "samples": [0, 0, 0]}},
        ):
            with pytest.raises(ValueError, match="does not recompute"):
                bench.validate_current_rows({"w": row}, rows=rows)
        with pytest.raises(ValueError, match="is not an object"):
            bench.validate_current_rows({"w": 42}, rows=rows)  # type: ignore[dict-item]

    def test_refuses_bool_child_median(self) -> None:
        # ``False == 0``: a bool child median equated the exact 0 median
        # of clean samples and passed both validators (reproduced),
        # stating a figure no sample supports -- the bool hole
        # ``_samples_recompute_median`` already closes for CPU/wall.
        rows = {"w": (1.0, [1.0, 1.0, 1.0], 1.0, [1.0, 1.0, 1.0])}
        for row in (
            {
                "output_sha256": "x",
                "child_cpu_samples": [0.0, 0.0, 0.0],
                "child_cpu_seconds": False,
            },
            {"output_sha256": "x", "child_cpu_ns": {"median": False, "samples": [0, 0, 0]}},
        ):
            with pytest.raises(ValueError, match="does not recompute"):
                bench.validate_current_rows({"w": row}, rows=rows)
        assert bench._child_median_recomputes(0, [0, 0, 0]) is True
        assert bench._child_median_recomputes(False, [0, 0, 0]) is False

    def test_main_refuses_current_row_with_too_few_samples(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def workload() -> dict[str, Any]:
            return _unit_workload(cpu_samples=[2.0], wall_samples=[4.0], child_cpu_samples=[0.0])

        monkeypatch.setattr(bench, "_BENCHES", {"unit": workload})
        monkeypatch.setattr(sys, "argv", ["bench", "--json"])
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2
        assert "too few samples" in capsys.readouterr().err


class TestCompareVerdict:
    def test_shift_inside_spread_is_inconclusive(self) -> None:
        # A 1% median shift inside a 39x sample spread is noise, not a gain.
        assert (
            bench.compare_verdict(2.0, [0.1, 2.0, 3.9], 1.98, [0.1, 1.98, 3.86]) == "inconclusive"
        )

    def test_unsized_samples_are_inconclusive_not_crash(self) -> None:
        # None / bare-number samples have no length: the verdict must
        # fail closed to inconclusive, not raise TypeError.
        assert bench.compare_verdict(1.0, None, 0.5, [0.4, 0.5, 0.6]) == "inconclusive"  # ty: ignore[invalid-argument-type]  # deliberately unsized
        assert bench.compare_verdict(1.0, [0.9, 1.0, 1.1], 0.5, 0.5) == "inconclusive"  # ty: ignore[invalid-argument-type]  # deliberately unsized

    def test_mismatched_sample_counts_are_inconclusive(self) -> None:
        # Each runner pins one repeat per workload, so a side carrying
        # fewer samples than the other was trimmed: its tight spread
        # must not credit a shift (speedup), nor fail an unchanged
        # build (mirror regression). Both read inconclusive.
        assert (
            bench.compare_verdict(
                1.0,
                [1.0, 1.0, 1.0],
                0.5,
                [0.5] * 41,
                old_wall_median=1.05,
                old_wall_samples=[1.05, 1.05, 1.05],
                new_wall_median=0.55,
                new_wall_samples=[0.55] * 41,
            )
            == "inconclusive"
        )
        assert (
            bench.compare_verdict(
                1.0,
                [1.0, 1.0, 1.0],
                1.5,
                [1.5] * 41,
                old_wall_median=1.05,
                old_wall_samples=[1.05, 1.05, 1.05],
                new_wall_median=1.55,
                new_wall_samples=[1.55] * 41,
            )
            == "inconclusive"
        )
        # A wall-only count mismatch (CPU counts equal) downgrades a
        # would-be speedup the same way.
        assert (
            bench.compare_verdict(
                1.0,
                [0.99, 1.0, 1.01],
                0.5,
                [0.495, 0.5, 0.505],
                old_wall_median=1.05,
                old_wall_samples=[1.05, 1.05, 1.05],
                new_wall_median=0.55,
                new_wall_samples=[0.55] * 7,
            )
            == "inconclusive"
        )

    def test_clear_shift_outside_spread_verdicts(self) -> None:
        # A CPU speedup needs wall figures clearing downward too (see
        # the wall-less refusal below); a regression fails without them.
        assert (
            bench.compare_verdict(
                2.0,
                [1.9, 2.0, 2.1],
                1.0,
                [0.9, 1.0, 1.1],
                old_wall_median=2.0,
                old_wall_samples=[1.9, 2.0, 2.1],
                new_wall_median=1.0,
                new_wall_samples=[0.9, 1.0, 1.1],
            )
            == "speedup"
        )
        assert bench.compare_verdict(1.0, [0.9, 1.0, 1.1], 2.0, [1.9, 2.0, 2.1]) == "regression"

    def test_shift_at_spread_boundary_is_inconclusive(self) -> None:
        # Shift exactly equals the old spread (0.20): medians sit on each
        # other's extremes, so neither side clears its own span.
        assert (
            bench.compare_verdict(0.10, [0.09, 0.10, 0.11], 0.12, [0.117, 0.12, 0.123])
            == "inconclusive"
        )
        # Wall shift exactly at both wall spreads (0.4) vetoes nothing,
        # as the CPU boundary does; just above both spreads it vetoes.
        # A wall *rise* at the spread boundary is not a wall-confirmed
        # speedup either: unverified wall movement downgrades the
        # would-be speedup to inconclusive, never a pass.
        assert (
            bench.compare_verdict(
                1.0,
                [0.99, 1.0, 1.01],
                0.5,
                [0.495, 0.5, 0.505],
                old_wall_median=1.25,
                old_wall_samples=[1.0, 1.25, 1.5],
                new_wall_median=1.75,
                new_wall_samples=[1.4, 1.75, 2.1],
            )
            == "inconclusive"
        )
        assert (
            bench.compare_verdict(
                1.0,
                [0.99, 1.0, 1.01],
                0.5,
                [0.495, 0.5, 0.505],
                old_wall_median=1.25,
                old_wall_samples=[1.0, 1.25, 1.5],
                new_wall_median=1.76,
                new_wall_samples=[1.408, 1.76, 2.112],
            )
            == "regression"
        )

    def test_equal_medians_are_inconclusive(self) -> None:
        assert bench.compare_verdict(2.0, [1.9, 2.0, 2.1], 2.0, [1.9, 2.0, 2.1]) == "inconclusive"

    def test_disjoint_tight_sides_past_floor_still_verdict(self) -> None:
        # A/A shape with drifted medians: two tight sample sets from the
        # same build, medians 6% apart, disjoint ranges (spreads 2%).
        # The spread+floor rule credits the shift as a regression: on
        # this machine that is A/A noise the gate cannot distinguish
        # from a real 6% slowdown, so pin the behaviour rather than
        # claim a floor the code does not enforce. A would-be speedup
        # on the same drift needs wall clearing downward too.
        old = [1.00, 1.01, 1.02, 1.01, 1.00, 1.02, 1.01]
        new = [1.06, 1.07, 1.08, 1.07, 1.06, 1.08, 1.07]
        assert (
            bench.compare_verdict(
                1.01,
                old,
                1.07,
                new,
                old_wall_median=1.01,
                old_wall_samples=old,
                new_wall_median=1.07,
                new_wall_samples=new,
            )
            == "regression"
        )
        assert (
            bench.compare_verdict(
                1.07,
                new,
                1.01,
                old,
                old_wall_median=1.07,
                old_wall_samples=new,
                new_wall_median=1.01,
                new_wall_samples=old,
            )
            == "speedup"
        )

    def test_sub_floor_shift_on_zero_spread_is_inconclusive(self) -> None:
        # Identical samples have zero spread, so a 0.1% wobble (clock
        # quantization / rusage rounding) cleared the spread rule as a
        # verdict: an unchanged build read speedup or regression below
        # any measurable floor. The verdict floor refuses both.
        assert bench.compare_verdict(1.0, [1.0] * 5, 0.999, [0.999] * 5) == "inconclusive"
        assert bench.compare_verdict(1.0, [1.0] * 5, 1.001, [1.001] * 5) == "inconclusive"
        # A shift clear of the floor on zero spread still verdicts: the
        # speedup with wall sides clearing downward, the regression
        # without any wall side (it can only confirm, never excuse).
        assert (
            bench.compare_verdict(
                1.0,
                [1.0] * 5,
                0.9,
                [0.9] * 5,
                old_wall_median=1.0,
                old_wall_samples=[1.0] * 5,
                new_wall_median=0.9,
                new_wall_samples=[0.9] * 5,
            )
            == "speedup"
        )
        assert bench.compare_verdict(1.0, [1.0] * 5, 1.1, [1.1] * 5) == "regression"

    def test_single_outlier_does_not_swallow_clear_shift(self) -> None:
        # One preempted/quantized sample inflated the full max-min
        # spread until a 2x regression read inconclusive (exit 0).
        # The trimmed span drops one extreme each side on sets of
        # five or more; a genuinely wide set stays inconclusive.
        assert bench.compare_verdict(1.0, [0.1, 1.0, 1.0, 1.0, 1.0], 2.0, [2.0] * 5) == "regression"
        assert (
            bench.compare_verdict(1.0, [1.0, 1.0, 1.0, 1.0, 10.0], 2.0, [2.0] * 5) == "regression"
        )
        assert (
            bench.compare_verdict(
                1.0,
                [0.1, 1.0, 1.0, 1.0, 1.0],
                0.5,
                [0.5] * 5,
                old_wall_median=1.0,
                old_wall_samples=[0.1, 1.0, 1.0, 1.0, 1.0],
                new_wall_median=0.5,
                new_wall_samples=[0.5] * 5,
            )
            == "speedup"
        )
        assert (
            bench.compare_verdict(2.0, [0.1, 2.0, 3.9], 1.98, [0.1, 1.98, 3.86]) == "inconclusive"
        )
        # Sets under five keep the full span: an outlier there still
        # swamps a shift inside it, rather than inventing tightness.
        assert bench.compare_verdict(1.0, [0.1, 1.0, 1.0, 1.0], 1.8, [1.8] * 4) == "inconclusive"

    def test_short_samples_are_inconclusive(self) -> None:
        assert bench.compare_verdict(2.0, [2.0], 1.0, [1.0]) == "inconclusive"

    def test_unverifiable_figures_are_inconclusive_not_verdicts(self) -> None:
        # Zero/negative/NaN/inf/bool medians or samples must never crash
        # (division by a zero median) or read as speedup/regression:
        # ``measure`` refuses them, but a hand-edited or truncated saved
        # report reaching the verdict directly would otherwise do both.
        tight = [0.9, 1.0, 1.1]
        assert bench.compare_verdict(0.0, [0.0, 0.0, 0.0], 1.0, tight) == "inconclusive"
        assert bench.compare_verdict(1.0, tight, 0.0, [0.0, 0.0, 0.0]) == "inconclusive"
        assert bench.compare_verdict(-1.0, [-1.1, -1.0, -0.9], 1.0, tight) == "inconclusive"
        assert bench.compare_verdict(float("nan"), [1.0, 2.0, 3.0], 1.0, tight) == "inconclusive"
        assert bench.compare_verdict(float("inf"), [1.0, 2.0, 3.0], 1.0, tight) == "inconclusive"
        assert bench.compare_verdict(1.0, tight, float("nan"), tight) == "inconclusive"
        assert bench.compare_verdict(True, [True, True, True], 1.0, tight) == "inconclusive"
        assert bench.compare_verdict(2.0, [0.0, 2.0, 2.1], 1.0, tight) == "inconclusive"
        assert bench.compare_verdict(2.0, [float("nan"), 2.0, 2.1], 1.0, tight) == "inconclusive"
        # Non-list samples with a matching median read as a clean speedup
        # when no wall figures were present to pair-check them; stored
        # reports carry lists, so the verdict itself refuses the shape.
        assert bench.compare_verdict(2.0, [2.0, 2.0, 2.1], 1.0, (0.9, 1.0, 1.1)) == "inconclusive"  # ty: ignore[invalid-argument-type]  # deliberately a tuple
        assert bench.compare_verdict(2.0, (1.9, 2.0, 2.1), 1.0, [0.9, 1.0, 1.1]) == "inconclusive"  # ty: ignore[invalid-argument-type]  # deliberately a tuple

    def test_unverifiable_figures_are_inconclusive(self) -> None:
        # NaN/inf shifts compare false against every spread and read as
        # "regression"; a zero median divides by zero; bool passes as 1s;
        # a median its samples do not recompute verdicts on nothing.
        tight = [1.9, 2.0, 2.1]
        for old_median, old_samples, new_median, new_samples in (
            (2.0, tight, float("nan"), [float("nan")] * 3),
            (2.0, tight, float("inf"), [float("inf")] * 3),
            (float("nan"), [float("nan")] * 3, 1.0, [0.9, 1.0, 1.1]),
            (2.0, tight, 0.0, [0.0, 0.0, 0.0]),
            (2.0, tight, -1.0, [-1.1, -1.0, -0.9]),
            (2.0, [True, True, True], 1.0, [0.9, 1.0, 1.1]),
            (2.0, tight, 1.0, [999.0, 999.0, 999.0]),
            (9.0, tight, 1.0, [0.9, 1.0, 1.1]),
        ):
            assert (
                bench.compare_verdict(old_median, old_samples, new_median, new_samples)
                == "inconclusive"
            )

    def test_wall_regression_vetoes_cpu_speedup(self) -> None:
        # Planted sleep/lock shape: CPU tight at half, wall tight at
        # double. CPU time excludes waits, so a CPU-only verdict exits
        # 0 on a change users feel as twice as slow.
        tight_old = [0.99, 1.0, 1.01]
        tight_new = [0.495, 0.5, 0.505]
        tight_wall = [1.99, 2.0, 2.01]
        assert (
            bench.compare_verdict(
                1.0,
                tight_old,
                0.5,
                tight_new,
                old_wall_median=1.0,
                old_wall_samples=tight_old,
                new_wall_median=2.0,
                new_wall_samples=tight_wall,
            )
            == "regression"
        )
        # CPU-flat/equal medians with doubled wall is a regression too,
        # not the inconclusive an unchanged build gets.
        assert (
            bench.compare_verdict(
                1.0,
                tight_old,
                1.0,
                tight_old,
                old_wall_median=1.0,
                old_wall_samples=tight_old,
                new_wall_median=2.0,
                new_wall_samples=tight_wall,
            )
            == "regression"
        )

    def test_wall_never_upgrades_cpu_verdict(self) -> None:
        tight = [0.99, 1.0, 1.01]
        # Wall halved tight cannot rescue a CPU regression or an
        # inconclusive CPU shift: wall only ever vetoes.
        assert (
            bench.compare_verdict(
                1.0,
                tight,
                2.0,
                [1.99, 2.0, 2.01],
                old_wall_median=2.0,
                old_wall_samples=[1.99, 2.0, 2.01],
                new_wall_median=1.0,
                new_wall_samples=tight,
            )
            == "regression"
        )
        assert (
            bench.compare_verdict(
                1.0,
                tight,
                1.0,
                tight,
                old_wall_median=2.0,
                old_wall_samples=[1.99, 2.0, 2.01],
                new_wall_median=1.0,
                new_wall_samples=tight,
            )
            == "inconclusive"
        )
        # A wall shift inside either wall spread vetoes nothing in
        # the regression direction, but a would-be speedup still
        # needs wall time to clear its spreads downward.
        # Wall samples must pair physically with the CPU samples
        # (wall >= cpu per pair, within read-order jitter); the wide
        # spreads below keep that pairing while shifting +20%.
        assert (
            bench.compare_verdict(
                1.0,
                tight,
                0.5,
                [0.495, 0.5, 0.505],
                old_wall_median=1.0,
                old_wall_samples=[1.0, 1.0, 1.5],
                new_wall_median=1.2,
                new_wall_samples=[1.2, 1.2, 1.8],
            )
            == "inconclusive"
        )

    def test_flat_wall_credits_no_cpu_speedup(self) -> None:
        # Planted sleep-for-work swap: CPU halved tight, wall flat
        # tight (busy time replaced by waiting). Users feel no gain,
        # so the verdict must not read speedup.
        tight = [0.99, 1.0, 1.01]
        fast = [0.495, 0.5, 0.505]
        assert (
            bench.compare_verdict(
                1.0,
                tight,
                0.5,
                fast,
                old_wall_median=1.0,
                old_wall_samples=tight,
                new_wall_median=1.0,
                new_wall_samples=tight,
            )
            == "inconclusive"
        )
        # Wall halved alongside CPU still credits the speedup.
        assert (
            bench.compare_verdict(
                1.0,
                tight,
                0.5,
                fast,
                old_wall_median=1.0,
                old_wall_samples=tight,
                new_wall_median=0.5,
                new_wall_samples=fast,
            )
            == "speedup"
        )

    def test_unverifiable_wall_fails_closed_for_speedup(self) -> None:
        tight = [0.99, 1.0, 1.01]
        fast = [0.495, 0.5, 0.505]
        nan3 = [float("nan")] * 3
        # A would-be speedup with unverifiable wall sides is
        # inconclusive, never a pass: NaN/short/bool/partial wall
        # figures decide nothing.
        unverifiable: list[dict[str, Any]] = [
            {
                "old_wall_median": 1.0,
                "old_wall_samples": tight,
                "new_wall_median": float("nan"),
                "new_wall_samples": nan3,
            },
            {
                "old_wall_median": 1.0,
                "old_wall_samples": tight,
                "new_wall_median": 1.0,
                "new_wall_samples": [1.0],
            },
            {
                "old_wall_median": True,
                "old_wall_samples": [True] * 3,
                "new_wall_median": 1.0,
                "new_wall_samples": tight,
            },
            {"old_wall_median": 1.0},
            {
                "old_wall_median": 1.0,
                "old_wall_samples": tight,
                "new_wall_median": 9.0,
                "new_wall_samples": tight,
            },
        ]
        for kwargs in unverifiable:
            assert bench.compare_verdict(1.0, tight, 0.5, fast, **kwargs) == "inconclusive"
        # A CPU regression stays a regression even with bad wall sides:
        # the veto never talks a failing verdict down.
        assert (
            bench.compare_verdict(
                1.0,
                tight,
                2.0,
                [1.99, 2.0, 2.01],
                old_wall_median=1.0,
                old_wall_samples=tight,
                new_wall_median=float("nan"),
                new_wall_samples=nan3,
            )
            == "regression"
        )
        # No wall sides at all never credits a speedup: CPU halved on
        # flat wall time is work swapped for waiting, which the wall
        # veto refused above whenever the wall side was present. The
        # CPU-only return credited the same swap for a caller that
        # simply omitted the wall arguments. A regression still fails.
        assert bench.compare_verdict(1.0, tight, 0.5, fast) == "inconclusive"
        assert bench.compare_verdict(1.0, tight, 2.0, [1.99, 2.0, 2.01]) == "regression"

    def test_child_work_vetoes_speedup(self) -> None:
        # Work handed to a reaped child drops self CPU (and wall, when
        # the child runs inline or in parallel) while the child samples
        # beside it carry the moved work. ``compare_verdict`` reading
        # self/wall alone credited that move as a speedup; supplied
        # child figures must veto it like a wall regression. Clean
        # zero child samples keep the speedup, and a regression is
        # never talked down by child figures.
        tight = [0.99, 1.0, 1.01, 1.0, 1.0]
        fast = [0.49, 0.5, 0.51, 0.5, 0.5]
        zeros = [0.0] * 5
        moved = [0.5] * 5
        wall: dict[str, Any] = {
            "old_wall_median": 1.0,
            "old_wall_samples": tight,
            "new_wall_median": 0.5,
            "new_wall_samples": fast,
        }
        assert (
            bench.compare_verdict(
                1.0, tight, 0.5, fast, old_child_samples=zeros, new_child_samples=zeros, **wall
            )
            == "speedup"
        )
        for bad in (moved, [float("nan")] * 5, [True] * 5, [0.0] * 4):
            assert (
                bench.compare_verdict(
                    1.0,
                    tight,
                    0.5,
                    fast,
                    old_child_samples=zeros,
                    new_child_samples=bad,
                    **wall,
                )
                == "inconclusive"
            )
        # One-sided child figures decide nothing about the other side.
        assert (
            bench.compare_verdict(1.0, tight, 0.5, fast, old_child_samples=zeros, **wall)
            == "inconclusive"
        )
        assert (
            bench.compare_verdict(
                0.5,
                fast,
                1.0,
                tight,
                old_wall_median=0.5,
                old_wall_samples=fast,
                new_wall_median=1.0,
                new_wall_samples=tight,
                old_child_samples=zeros,
                new_child_samples=moved,
            )
            == "regression"
        )

    def test_wall_veto_exits_nonzero_through_main(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        # End-to-end planted sleep: timed side CPU-tight flat at 1s,
        # wall-tight doubled at 2s. ``--compare`` must exit 1; before
        # the wall veto this read inconclusive and exited 0.
        import platform as _platform
        import statistics as _st

        tight_old = [0.99, 1.0, 1.01]
        tight_wall = [1.99, 2.0, 2.01]
        # Baseline carries the runner's pinned repeat (default 7):
        # a trimmed 3-sample base against the 7-sample timed side
        # reads inconclusive under the matched-count rule, the same
        # refusal a hand-trimmed baseline earns in production.
        base_samples = [tight_old[i % 3] for i in range(7)]

        def fake_measure(fn: Any, repeat: int = 7, **kwargs: Any) -> dict[str, Any]:
            fn()
            for _ in range(repeat):
                reset = kwargs.get("reset")
                if reset is not None:
                    reset()
                fn()
            cpu_samples = [tight_old[i % 3] for i in range(repeat)]
            wall_samples = [tight_wall[i % 3] for i in range(repeat)]
            return {
                "cpu_seconds": _st.median(cpu_samples),
                "wall_seconds": _st.median(wall_samples),
                "cpu_samples": cpu_samples,
                "wall_samples": wall_samples,
                "child_cpu_samples": [0.0] * len(cpu_samples),
                "child_cpu_seconds": 0.0,
            }

        monkeypatch.setattr(bench, "measure", fake_measure)
        monkeypatch.setattr(bench, "SHRINK", 10)
        target = "source_purposes"
        monkeypatch.setattr(bench, "_BENCHES", {target: bench._BENCHES[target]})
        row = bench._BENCHES[target]()
        workloads = {
            target: {
                "ops": row["ops"],
                "output_sha256": row["output_sha256"],
                "cpu_seconds": 1.0,
                "wall_seconds": 1.0,
                "cpu_samples": base_samples,
                "wall_samples": base_samples,
                "child_cpu_samples": [0.0] * len(base_samples),
            }
        }
        before = {
            "schema": 1,
            "clock": bench.CLOCK,
            "benchmark_sha256": bench._runner_fingerprint(),
            "environment": {
                "python": sys.version,
                "build_mode": bench.BUILD_MODE,
                "platform": _platform.platform(),
                "revision": "test",
                "diff_sha256": "0" * 64,
                "native_threads": 1,
                "hash_randomization": bench.HASH_RANDOMIZATION,
                "hash_seed": bench.HASH_SEED,
                "child_cpu_counted": bench._child_cpu_counted(),
            },
            "benchmarks": workloads,
        }
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps(before), encoding="utf-8")
        monkeypatch.setattr("sys.argv", ["bench_hotpaths.py", "--compare", str(baseline)])
        assert bench.main() == 1

    def test_validator_refuses_short_baseline(self) -> None:
        import platform as _platform

        before = {
            "benchmark_sha256": "fp",
            "build_mode": bench.BUILD_MODE,
            "clock": bench.CLOCK,
            "native_threads": 1,
            "hash_randomization": bench.HASH_RANDOMIZATION,
            "hash_seed": bench.HASH_SEED,
            "revision": "a" * 40,
            "diff_sha256": "b" * 64,
            "child_cpu_counted": bench._child_cpu_counted(),
            "platform": _platform.platform(),
            "python": sys.version,
            "workloads": {
                "unit": {
                    "cpu_seconds_median": 2.0,
                    "cpu_samples": [2.0],
                    "wall_seconds_median": 4.0,
                    "wall_samples": [4.0],
                    "child_cpu_samples": [0.0],
                    "output_sha256": "unit-output",
                }
            },
        }
        rows = {"unit": (2.0, [2.0], 4.0, [4.0])}
        with pytest.raises(ValueError, match="too few samples"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )

    def test_validator_refuses_mismatched_sample_counts(self) -> None:
        import platform as _platform

        before = {
            "benchmark_sha256": "fp",
            "build_mode": bench.BUILD_MODE,
            "clock": bench.CLOCK,
            "native_threads": 1,
            "hash_randomization": bench.HASH_RANDOMIZATION,
            "hash_seed": bench.HASH_SEED,
            "revision": "a" * 40,
            "diff_sha256": "b" * 64,
            "child_cpu_counted": bench._child_cpu_counted(),
            "platform": _platform.platform(),
            "python": sys.version,
            "workloads": {
                "unit": {
                    "cpu_seconds_median": 2.0,
                    "cpu_samples": [1.9, 2.0, 2.1],
                    "wall_seconds_median": 4.0,
                    "wall_samples": [4.0],
                    "child_cpu_samples": [0.0, 0.0, 0.0],
                    "output_sha256": "unit-output",
                }
            },
        }
        rows = {"unit": (2.0, [1.9, 2.0, 2.1], 4.0, [4.0])}
        with pytest.raises(ValueError, match="sample counts differ"):
            bench.validate_compare_baseline(
                before, fingerprint="fp", workload_names=("unit",), rows=rows
            )


@pytest.mark.parametrize("name", sorted(bench._BENCHES))
@pytest.mark.usefixtures("_quick")
def test_every_workload_runs_and_proves_its_output(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each workload runs through an untimed ``measure`` with the warm-up and repeat
    calls the real one makes, so its own output checks run; no Makefile or CI target
    runs the bench."""
    row = bench._BENCHES[name]()
    assert isinstance(row["ops"], int)
    assert row["ops"] > 0
    assert isinstance(row["output_sha256"], str)
    assert len(row["output_sha256"]) == 64
    bench._check_workload_labels(name, row)


class TestSinkCountPins:
    @pytest.mark.usefixtures("_quick")
    def test_annotation_parsing_rejects_short_sink_on_timed_repeats(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Only warm-up entry kept: ``sink and all(...)`` alone passed with
        # timed runs appending nothing (fewer results than cases).
        import rebrew.metadata.bindings as bindings_mod

        orig = bindings_mod.read_source_bindings
        calls = {"n": 0}

        def fake(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(*args, **kwargs)
            return result if calls["n"] <= 1 else []

        monkeypatch.setattr(bindings_mod, "read_source_bindings", fake)
        with pytest.raises(AssertionError, match="returned wrong bindings"):
            bench.bench_annotation_parsing()

    @pytest.mark.usefixtures("_quick")
    def test_signature_search_rejects_canned_ranking(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A canned 10-row ranking passed the row-count check while timing
        # no search (~3µs vs ~4ms real); the exact ranking must be pinned.
        import rebrew.compare.similar as similar_mod

        monkeypatch.setattr(
            similar_mod,
            "find_similar",
            lambda *args: [
                {"va": "0x0", "size": 1, "name": f"x{i}", "score": 1.0} for i in range(10)
            ],
        )
        with pytest.raises(AssertionError, match="wrong ranking"):
            bench.bench_signature_search()

    @pytest.mark.usefixtures("_quick")
    def test_verify_cached_rejects_canned_hashes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Distinct canned strings passed the distinctness check while
        # timing no file reads; hashes must match the file bytes.
        import rebrew.verify.hash as hash_mod

        monkeypatch.setattr(hash_mod, "source_hash", lambda p: f"hash-{p.name}")
        with pytest.raises(AssertionError, match="hashed wrong source bytes"):
            bench.bench_verify_cached()

    @pytest.mark.parametrize(
        ("module_name", "reset_name", "bench_name"),
        [
            pytest.param(
                "rebrew.compiler.cache",
                "clear_include_closure_memo",
                "bench_verify_cached",
                id="verify_cached-include_closure",
            ),
            pytest.param(
                "rebrew.catalog.loaders",
                "clear_structure_json_cache",
                "bench_catalog_grid",
                id="catalog_grid-structure",
            ),
            pytest.param(
                "rebrew.matcher.ast_engine",
                "clear_parse_tree_memo",
                "bench_mutation_apply",
                id="mutation_apply-parse",
            ),
            pytest.param(
                "rebrew.matcher.scoring",
                "clear_register_mask_cache",
                "bench_diff_structural",
                id="diff_structural-register_mask",
            ),
        ],
    )
    @pytest.mark.usefixtures("_quick")
    def test_cold_workload_resets_memo_per_sample(
        self, monkeypatch: pytest.MonkeyPatch, module_name: str, reset_name: str, bench_name: str
    ) -> None:
        # Without a per-sample reset the warm-up fills the memo and every
        # timed sample hits it, timing no cold work (e.g. verify_cached
        # decayed 0.47s/0.11s/0.066s as closure hits replaced scans).
        import importlib

        module = importlib.import_module(module_name)
        calls = {"n": 0}
        orig = getattr(module, reset_name)

        def counting() -> None:
            calls["n"] += 1
            orig()

        monkeypatch.setattr(module, reset_name, counting)
        monkeypatch.setattr(bench, "MAX_SAMPLES", 2)
        getattr(bench, bench_name)()
        assert calls["n"] == 2

    @pytest.mark.usefixtures("_quick")
    def test_verify_cached_rejects_canned_header_fingerprints(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The header half was checked only for truthiness/distinctness
        # and never entered the stored hash: a constant fingerprint
        # skipping the include walk timed as a speedup.
        import rebrew.verify.hash as hash_mod

        monkeypatch.setattr(hash_mod, "entry_headers_fp", lambda *a, **k: "x" * 64)
        with pytest.raises(AssertionError, match="header fingerprints"):
            bench.bench_verify_cached()

    @pytest.mark.usefixtures("_quick")
    def test_diff_structural_rejects_canned_totals_on_timed_repeats(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # ``total > 0`` passed canned totals on every timed repeat: the
        # stored hash covered only the first run, so nothing caught it.
        import rebrew.matcher.scoring as scoring_mod

        orig = scoring_mod.diff_functions
        calls = {"n": 0}

        def fake(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(*args, **kwargs)
            if calls["n"] > 200:
                result = dict(result or {})
                result["summary"] = {**result["summary"], "total": 1}
            return result

        monkeypatch.setattr(scoring_mod, "diff_functions", fake)
        with pytest.raises(AssertionError, match="returned wrong totals"):
            bench.bench_diff_structural()

    @pytest.mark.usefixtures("_quick")
    def test_near_diag_rejects_canned_verdict(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A verdict-only dict passed the verdict-set check while timing
        # no classification; exact fields (va/bytes/categories) pin it.
        import rebrew.compare.near_analysis as near_mod

        monkeypatch.setattr(
            near_mod,
            "analyze",
            lambda *a, **k: {"verdict": "EFFECTIVE (matches modulo register allocation)"},
        )
        with pytest.raises(AssertionError, match="wrong classification"):
            bench.bench_near_diag()

    @pytest.mark.usefixtures("_quick")
    def test_diff_structural_rejects_canned_totals_on_every_run(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Canned on every run, warm-up included: comparing repeats to the
        # first run's own output made the canned shape the reference, so
        # every run matched and the shortcut read as a speedup. Pinning
        # to the absolute digest refuses it from run 0.
        import rebrew.matcher.scoring as scoring_mod

        orig = scoring_mod.diff_functions

        def fake(*args: Any, **kwargs: Any) -> Any:
            result = orig(*args, **kwargs)
            result = dict(result or {})
            result["summary"] = {**result["summary"], "total": 1}
            return result

        monkeypatch.setattr(scoring_mod, "diff_functions", fake)
        with pytest.raises(AssertionError, match="returned wrong totals"):
            bench.bench_diff_structural()

    @pytest.mark.usefixtures("_quick")
    def test_near_diag_output_hash_covers_cfg_frame_and_mutations(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The pinned counts/verdict stay correct, but cfg similarity,
        # frame matching and mutation suggestions are forged: the stored
        # output proof must cover them or a shortcut skipping that work
        # compares equal to the baseline.
        import copy

        import rebrew.compare.near_analysis as near_mod

        orig = near_mod.analyze
        calls = {"n": 0}

        def fake(*a: Any, **k: Any) -> Any:
            calls["n"] += 1
            result = copy.deepcopy(orig(*a, **k))
            if calls["n"] <= 20:  # warm-up pass: real work
                return result
            result["cfg"] = dict.fromkeys(result["cfg"], 0)
            result["frame"]["frame_match"] = False
            result["mutations"] = []
            return result

        monkeypatch.setattr(near_mod, "analyze", fake)
        with pytest.raises(AssertionError, match="wrong classification"):
            bench.bench_near_diag()

    @pytest.mark.usefixtures("_quick")
    def test_cfg_blocks_rejects_canned_scores(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # ``matched_blocks=999`` passed the >=500 count check while
        # timing no comparison; exact scores pin it.
        import rebrew.binary.cfg_ged as cfg_mod

        monkeypatch.setattr(
            cfg_mod,
            "cfg_similarity",
            lambda *a, **k: {
                "node_sim": 99.0,
                "edge_sim": 99.0,
                "overall": 99.0,
                "target_blocks": 512,
                "candidate_blocks": 512,
                "matched_blocks": 512,
            },
        )
        with pytest.raises(AssertionError, match="wrong scores"):
            bench.bench_cfg_blocks()

    @pytest.mark.usefixtures("_quick")
    def test_mutation_apply_clears_parse_memo_before_timed_samples(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The seeded run repeats identical texts, so without a reset the
        # warm-up fills the parse-tree memo and every timed sample parses
        # nothing: a parse-cost regression reads flat. The workload must
        # clear the memo once before each timed sample.
        import rebrew.matcher.ast_engine as ast_mod
        import rebrew.matcher.mutator as mut_mod

        clears: list[int] = []
        real_clear = ast_mod.clear_parse_tree_memo
        real_mutate = mut_mod.mutate_code
        mutations: list[int] = [0]

        def counting_clear() -> None:
            clears.append(mutations[0])
            real_clear()

        def counting_mutate(*args: Any, **kwargs: Any) -> Any:
            mutations[0] += 1
            return real_mutate(*args, **kwargs)

        monkeypatch.setattr(ast_mod, "clear_parse_tree_memo", counting_clear)
        monkeypatch.setattr(mut_mod, "mutate_code", counting_mutate)
        monkeypatch.setattr(bench, "MAX_SAMPLES", 2)
        bench.bench_mutation_apply()
        # One clear per timed sample, each after the previous run's 200
        # mutations: warm-up (200) precedes the first clear.
        assert clears == [200, 400]

    @pytest.mark.usefixtures("_quick")
    def test_mutation_apply_rejects_canned_outputs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Distinct canned strings passed count/distinct checks while
        # timing no mutation; exact seeded outputs pin it.
        import itertools

        import rebrew.matcher.mutator as mut_mod

        counter = itertools.count()
        monkeypatch.setattr(
            mut_mod, "mutate_code", lambda src, rng, *a, **k: f"mutated {next(counter)}\n"
        )
        with pytest.raises(AssertionError, match="wrong outputs"):
            bench.bench_mutation_apply()


class TestCompareExitCode:
    def test_regression_fails_the_gate(self) -> None:
        # Printing "[regression]" with exit 0 passed every script/CI
        # gate reading ``$?``; a doubled median must exit 1.
        assert bench.compare_exit_code(["regression"]) == 1
        assert bench.compare_exit_code(["speedup", "regression", "inconclusive"]) == 1

    def test_non_regression_passes(self) -> None:
        # No verdicts at all decides nothing: an emptied workload table
        # read as a pass through ``$?``. Refuse like unknown verdicts.
        assert bench.compare_exit_code([]) == 1
        assert bench.compare_exit_code(["speedup"]) == 0
        assert bench.compare_exit_code(["inconclusive"]) == 0
        # A missing stamp (``None``) used to exit 0 so a ``--compare``
        # that forgot to verdict — or stamped only some workloads —
        # passed every unstamped regression. Refuse like unknowns.
        assert bench.compare_exit_code([None]) == 1
        assert bench.compare_exit_code(["speedup", None]) == 1
        # An unknown verdict (rename typo, hand-built row) decides
        # nothing and must not read as a pass through ``$?``.
        assert bench.compare_exit_code(["pass"]) == 1
        assert bench.compare_exit_code(["Regression"]) == 1
        assert bench.compare_exit_code(["speedup", "ran-next-week"]) == 1

    def test_planted_slowdown_exits_nonzero_through_main(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        # End-to-end planted slowdown: baseline samples tight at 1s,
        # the timed side stubbed to 2s tight. ``--compare`` against a
        # fabricated saved report must exit 1, not print-and-pass.
        import platform as _platform

        tight_old = [0.9, 1.0, 1.1]
        tight_new = [1.9, 2.0, 2.1]
        # Baseline at the runner's pinned repeat (default 7), matching
        # the timed side's count: a trimmed base reads inconclusive
        # under the matched-count rule, so the planted slowdown would
        # never reach the regression verdict this test pins.
        base_samples = [tight_old[i % 3] for i in range(7)]

        def fake_measure(fn: Any, repeat: int = 7, **kwargs: Any) -> dict[str, Any]:
            fn()
            for _ in range(repeat):
                reset = kwargs.get("reset")
                if reset is not None:
                    reset()
                fn()
            cpu_samples = [tight_new[i % 3] for i in range(repeat)]
            import statistics as _st

            return {
                "cpu_seconds": _st.median(cpu_samples),
                "wall_seconds": _st.median(cpu_samples),
                "cpu_samples": cpu_samples,
                "wall_samples": cpu_samples,
                "child_cpu_samples": [0.0] * len(cpu_samples),
                "child_cpu_seconds": 0.0,
            }

        monkeypatch.setattr(bench, "measure", fake_measure)
        monkeypatch.setattr(bench, "SHRINK", 10)
        target = "source_purposes"
        monkeypatch.setattr(bench, "_BENCHES", {target: bench._BENCHES[target]})
        row = bench._BENCHES[target]()
        workloads = {
            target: {
                "ops": row["ops"],
                "output_sha256": row["output_sha256"],
                "cpu_seconds": 1.0,
                "wall_seconds": 1.0,
                "cpu_samples": base_samples,
                "wall_samples": base_samples,
                "child_cpu_samples": [0.0] * len(base_samples),
            }
        }
        assert workloads, "no workload produced a row to fabricate a baseline from"
        before = {
            "schema": 1,
            "clock": bench.CLOCK,
            "benchmark_sha256": bench._runner_fingerprint(),
            "environment": {
                "python": sys.version,
                "build_mode": bench.BUILD_MODE,
                "platform": _platform.platform(),
                "revision": "test",
                "diff_sha256": "0" * 64,
                "native_threads": 1,
                "hash_randomization": bench.HASH_RANDOMIZATION,
                "hash_seed": bench.HASH_SEED,
                "child_cpu_counted": bench._child_cpu_counted(),
            },
            "benchmarks": workloads,
        }
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps(before), encoding="utf-8")
        monkeypatch.setattr("sys.argv", ["bench_hotpaths.py", "--compare", str(baseline)])
        # ``main`` returns the exit code (``__main__`` raises
        # ``SystemExit(main())``); a regression verdict must make it 1.
        assert bench.main() == 1

    def test_same_build_both_sides_exits_zero_through_main(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        # A/A noise floor, end to end: the same build on both sides with
        # tight identical samples must exit 0 (inconclusive, never a
        # regression a rerun-until-green loop would chase). The planted
        # slowdown above proves the same path exits 1 when doubled.
        import platform as _platform
        import statistics as _st

        tight = [0.9, 1.0, 1.1]

        def fake_measure(fn: Any, repeat: int = 7, **kwargs: Any) -> dict[str, Any]:
            fn()
            for _ in range(repeat):
                reset = kwargs.get("reset")
                if reset is not None:
                    reset()
                fn()
            cpu_samples = [tight[i % 3] for i in range(repeat)]
            return {
                "cpu_seconds": _st.median(cpu_samples),
                "wall_seconds": _st.median(cpu_samples),
                "cpu_samples": cpu_samples,
                "wall_samples": cpu_samples,
                "child_cpu_samples": [0.0] * len(cpu_samples),
                "child_cpu_seconds": 0.0,
            }

        monkeypatch.setattr(bench, "measure", fake_measure)
        monkeypatch.setattr(bench, "SHRINK", 10)
        target = "source_purposes"
        monkeypatch.setattr(bench, "_BENCHES", {target: bench._BENCHES[target]})
        row = bench._BENCHES[target]()
        workloads = {
            target: {
                "ops": row["ops"],
                "output_sha256": row["output_sha256"],
                "cpu_seconds": 1.0,
                "wall_seconds": 1.0,
                "cpu_samples": tight,
                "wall_samples": tight,
                "child_cpu_samples": [0.0] * len(tight),
            }
        }
        before = {
            "schema": 1,
            "clock": bench.CLOCK,
            "benchmark_sha256": bench._runner_fingerprint(),
            "environment": {
                "python": sys.version,
                "build_mode": bench.BUILD_MODE,
                "platform": _platform.platform(),
                "revision": "test",
                "diff_sha256": "0" * 64,
                "native_threads": 1,
                "hash_randomization": bench.HASH_RANDOMIZATION,
                "hash_seed": bench.HASH_SEED,
                "child_cpu_counted": bench._child_cpu_counted(),
            },
            "benchmarks": workloads,
        }
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps(before), encoding="utf-8")
        monkeypatch.setattr("sys.argv", ["bench_hotpaths.py", "--compare", str(baseline)])
        assert bench.main() == 0


class TestDelegatedRunnerFingerprints:
    # perf10 runners delegate the timed region and verdict to
    # bench_hotpaths (``measure``/``compare_verdict``/
    # ``validate_compare_baseline``). Hashing only their own file let a
    # baseline timed under a different verdict rule validate as the same
    # workload; the fingerprint must cover both files, as
    # bench_source_scans already does.
    @staticmethod
    def _expected(own: Path) -> str:
        import hashlib

        fp = hashlib.sha256()
        fp.update(own.read_bytes())
        fp.update(own.with_name("bench_hotpaths.py").read_bytes())
        return fp.hexdigest()

    def test_perf10_workload_tuple_runners_hash_both_files(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json as _json

        from tools import bench_perf10_formats, bench_perf10_matcher, bench_perf10_metadata

        # metadata: one minimal row (an empty table now refuses as a
        # verdict-less run instead of emitting an empty report).
        saved_benches = dict(bench_perf10_metadata._BENCHES)
        bench_perf10_metadata._BENCHES.clear()
        _meta_digest = bench_perf10_metadata.EXPECTED_DIGEST["metadata_cold_load_validate"]
        bench_perf10_metadata._BENCHES["unit"] = lambda: {
            "output_sha256": _meta_digest,
            "cpu_seconds_median": 0.001,
            "wall_seconds_median": 0.001,
            "cpu_samples": [0.001, 0.001, 0.001],
            "wall_samples": [0.001, 0.001, 0.001],
            "child_cpu_samples": [0.0, 0.0, 0.0],
        }
        monkeypatch.setattr(bench_perf10_metadata, "EXPECTED_DIGEST", {"unit": _meta_digest})
        try:
            monkeypatch.setattr(sys, "argv", ["bench", "--json"])
            assert bench_perf10_metadata.main() == 0
            doc = _json.loads(capsys.readouterr().out)
            assert doc["benchmark_sha256"] == self._expected(
                Path(bench_perf10_metadata.__file__ or "")
            )
        finally:
            bench_perf10_metadata._BENCHES.clear()
            bench_perf10_metadata._BENCHES.update(saved_benches)

        # matcher: stub ``_measure`` to one minimal row (an empty tuple
        # now refuses as a verdict-less run). Pin EXPECTED_DIGEST to that
        # one case: validate_current refuses when measured names disagree
        # with the pinned case list (fewer results than cases).
        saved_workloads = bench_perf10_matcher.WORKLOADS
        _digest = bench_perf10_matcher.EXPECTED_DIGEST["binary_similarity_aggregate"]
        bench_perf10_matcher.WORKLOADS = (lambda: {"name": "binary_similarity_aggregate"},)
        monkeypatch.setattr(
            bench_perf10_matcher,
            "EXPECTED_DIGEST",
            {"binary_similarity_aggregate": _digest},
        )
        monkeypatch.setattr(
            bench_perf10_matcher,
            "_measure",
            lambda wl: {
                "dimensions": {"unit": 1},
                "cache_state": "warm: unit",
                "result_sha256": _digest,
                "output_sha256": _digest,
                "cpu_ns": {"median": 1000, "samples": [1000, 1000, 1000]},
                "wall_ns": {"median": 1000, "samples": [1000, 1000, 1000]},
                "child_cpu_ns": {"median": 0, "samples": [0, 0, 0]},
            },
        )
        try:
            monkeypatch.setattr(sys, "argv", ["bench", "--json"])
            assert bench_perf10_matcher.main(["--json"]) == 0
            doc = _json.loads(capsys.readouterr().out)
            assert doc["benchmark_sha256"] == self._expected(
                Path(bench_perf10_matcher.__file__ or "")
            )
        finally:
            bench_perf10_matcher.WORKLOADS = saved_workloads

        # formats: stub both bench builders to one minimal row each.
        _minimal = {
            "output_sha256": bench_perf10_formats.EXPECTED_DIGEST["archive_members"],
            "cpu_median_seconds": 0.001,
            "wall_median_seconds": 0.001,
            "cpu_samples_seconds": [0.001, 0.001, 0.001],
            "wall_samples_seconds": [0.001, 0.001, 0.001],
            "child_cpu_samples_seconds": [0.0, 0.0, 0.0],
        }
        monkeypatch.setattr(
            bench_perf10_formats,
            "_bench_archive",
            lambda work: {"workload": "archive_members", **_minimal},
        )
        monkeypatch.setattr(
            bench_perf10_formats,
            "_bench_omf16",
            lambda work: {
                "workload": "omf16_relocs",
                **_minimal,
                "output_sha256": bench_perf10_formats.EXPECTED_DIGEST["omf16_relocs"],
            },
        )
        monkeypatch.setattr(sys, "argv", ["bench", "--json"])
        assert bench_perf10_formats.main() == 0
        doc = _json.loads(capsys.readouterr().out)
        assert doc["benchmark_sha256"] == self._expected(Path(bench_perf10_formats.__file__ or ""))

    def test_perf10_workloads_dict_runners_hash_both_files(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json as _json

        from tools import bench_perf10_analysis, bench_perf10_workflow

        for mod in (bench_perf10_analysis, bench_perf10_workflow):
            saved = dict(mod.WORKLOADS)
            mod.WORKLOADS.clear()
            # One minimal row carrying its pinned output (an empty table
            # now refuses as a verdict-less run). Narrow the pinned case
            # list to that row: validate_current refuses when measured
            # names disagree with EXPECTED(_DIGEST) (fewer results than
            # cases).
            _name = next(iter(mod.EXPECTED))
            _digest = (
                bench_perf10_analysis.EXPECTED_DIGEST[_name]
                if mod is bench_perf10_analysis
                else bench_perf10_workflow.EXPECTED[_name]["digest"]
            )
            if mod is bench_perf10_analysis:
                monkeypatch.setattr(mod, "EXPECTED_DIGEST", {_name: _digest})
            else:
                monkeypatch.setattr(mod, "EXPECTED", {_name: mod.EXPECTED[_name]})
            mod.WORKLOADS[_name] = lambda _digest=_digest: {
                "output_sha256": _digest,
                "cpu_median_seconds": 0.001,
                "wall_median_seconds": 0.001,
                "cpu_samples": [0.001, 0.001, 0.001],
                "wall_samples": [0.001, 0.001, 0.001],
                "child_cpu_samples": [0.0, 0.0, 0.0],
                "dimensions": {"unit": 1},
                "cache_state": "warm: unit",
            }
            try:
                monkeypatch.setattr(sys, "argv", ["bench", "--json"])
                assert mod.main() == 0
                doc = _json.loads(capsys.readouterr().out)
                assert doc["benchmark_sha256"] == self._expected(Path(mod.__file__ or ""))
                # Sibling reports stamp git provenance like bench_hotpaths
                # (revision + diff hash): without it a saved baseline
                # cannot be tied to the src/ it timed.
                assert set(doc["revision"]) and len(doc["diff_sha256"]) == 64
            finally:
                mod.WORKLOADS.clear()
                mod.WORKLOADS.update(saved)

    def test_git_provenance_names_the_revision_and_diff(self) -> None:
        prov = bench.git_provenance()
        assert len(prov["revision"]) == 40
        assert len(prov["diff_sha256"]) == 64
