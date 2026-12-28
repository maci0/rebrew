"""Tests for rebrew.matching.ga: BinaryMatchingGA initialization and population logic."""

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
from source_util import SourceFixture, write_source

from rebrew.matching.batch import StubInfo
from rebrew.matching.ga import BinaryMatchingGA, read_ga_checkpoint

# ---------------------------------------------------------------------------
# BinaryMatchingGA — init and population
# ---------------------------------------------------------------------------


def _make_ga(tmp_path: Path, **kwargs) -> BinaryMatchingGA:
    """Create a GA instance with minimal valid parameters."""
    defaults = {
        "seed_source": "int f(void) { return 0; }",
        "target_bytes": b"\x55\x8b\xec\xc3",
        "cl_cmd": "wine CL.EXE",
        "inc_dir": "/fake/include",
        "cflags": "/O2 /Gd",
        "symbol": "_f",
        "out_dir": tmp_path / "ga_out",
        "pop_size": 8,
        "num_generations": 2,
        "num_jobs": 1,
        "rng_seed": 42,
    }
    defaults.update(kwargs)
    return BinaryMatchingGA(**defaults)


class TestCompileCflags:
    """compile_cflags is the ONE shared flag-glue definition for the
    single-function, flag-sweep, and batch-GA paths — a divergent copy in the
    sweep path silently dropped base_cflags (e.g. /MT), so a sweep-reported
    exact demoted on the next test/verify.  Every branch needs a test."""

    def test_posix_style_prepends_base(self) -> None:
        from rebrew.matching.sweep import compile_cflags

        assert compile_cflags("/O2", "-O2", posix_style=True) == "-O2 /O2"

    def test_posix_style_no_base(self) -> None:
        from rebrew.matching.sweep import compile_cflags

        assert compile_cflags("/O2", "", posix_style=True) == "/O2"

    def test_msvc_base_with_c_glue(self) -> None:
        """base_cf carries /c → base first, no /nologo /c insertion."""
        from rebrew.matching.sweep import compile_cflags

        assert compile_cflags("/O2 /Gd", "/nologo /c /MT") == "/nologo /c /MT /O2 /Gd"

    def test_msvc_base_without_c_inserts_glue(self) -> None:
        """base_cf lacks /c and cflags lacks it → the /nologo /c glue is
        inserted (the watcom E1139 regression class)."""
        from rebrew.matching.sweep import compile_cflags

        assert compile_cflags("/O2", "/MT") == "/nologo /c /MT /O2"

    def test_cflags_already_has_c(self) -> None:
        """cflags already carries /c → passed through verbatim."""
        from rebrew.matching.sweep import compile_cflags

        assert compile_cflags("/nologo /c /O1", "") == "/nologo /c /O1"

    def test_cflags_has_c_base_without_it_is_kept(self) -> None:
        """cflags carries /c but base_cf (bare /MT) must still be prepended —
        it used to be dropped, compiling a different runtime than the metadata
        declares."""
        from rebrew.matching.sweep import compile_cflags

        assert compile_cflags("/c /O2", "/MT") == "/MT /c /O2"


class TestSweepSelectAnnotation:
    """``--symbol`` on a multi-function file must name that function."""

    def test_decorated_symbol_selects_the_c_name(self) -> None:
        """Asking for ``foo`` selects ``foo``, not the earlier ``_foo``.

        ``lstrip("_")`` turned the symbol ``__foo`` into ``foo``. An empty
        name left ``hook@@12`` and ``@keeps@4`` unmatched. Asking ``_foo``
        still selects that function, and a cdecl ``_bar`` still selects
        ``bar``.
        """
        from rebrew.matching.sweep import select_annotation
        from rebrew.metadata.bindings import SourceBinding

        annos = [
            SourceBinding(va=0x1000, name="other", symbol="_other"),
            SourceBinding(va=0x2000, name="", symbol="hook@@12"),
            SourceBinding(va=0x2100, name="", symbol="@keeps@4"),
            SourceBinding(va=0x3000, name="_foo", symbol="__foo"),
            SourceBinding(va=0x4000, name="foo", symbol="_foo"),
        ]
        asked_foo = select_annotation(annos, "foo")
        assert asked_foo is not None
        assert asked_foo.va == 0x4000
        hook = select_annotation(annos, "hook")
        assert hook is not None
        assert hook.va == 0x2000
        keeps = select_annotation(annos, "keeps")
        assert keeps is not None
        assert keeps.va == 0x2100
        asked_under = select_annotation(annos, "_foo")
        assert asked_under is not None
        assert asked_under.va == 0x3000
        bar = SourceBinding(va=0x5000, name="bar", symbol="_bar")
        by_name = select_annotation([bar], "bar")
        by_symbol = select_annotation([bar], "_bar")
        assert by_name is not None and by_name.va == 0x5000
        assert by_symbol is not None and by_symbol.va == 0x5000


class TestFlagSweepBaseCflags:
    """The in-process sweep must use the same effective flags as
    test/verify/batch-GA: a resolved CFLAGS containing /c must not skip the
    base_cflags glue (the sweep-only guard did)."""

    def test_sweep_keeps_base_cflags_when_cflags_have_c(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew.matching.batch import StubInfo
        from rebrew.matching.sweep import run_flag_sweep

        src = tmp_path / "s.c"
        write_source(
            src,
            "/* ADDRESS: T 0x10001000 */\nint s(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"T.0x10001000": {"kind": "FUNCTION"}},
        )
        seen: list[str] = []

        def _fake_sweep(source, target_bytes, cl_cmd, inc_dir, cflags, symbol, *a, **k):
            seen.append(cflags)
            return [(0.0, "/O2")]

        monkeypatch.setattr("rebrew.matching.sweep.flag_sweep", _fake_sweep)
        monkeypatch.setattr("rebrew.matching.sweep.extract_raw_bytes", lambda *a, **k: b"\xc3")
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_compiler_env", lambda cfg: ("cl", "", {}, None)
        )

        stub = StubInfo(
            filepath=src,
            va="0x10001000",
            size=1,
            symbol="_s",
            cflags="/c /O2",
            status="STUB",
            module="T",
        )
        cfg = SimpleNamespace(
            target_binary=tmp_path / "t.dll",
            base_cflags="/MT",
            posix_style=False,
            compiler_profile="msvc-6.0",
            compile_timeout=60,
        )
        run_flag_sweep(stub, cfg, tier="quick")
        assert seen == ["/MT /c /O2"]


class TestBinaryMatchingGAInit:
    """Tests for BinaryMatchingGA constructor and _init_population."""

    def test_population_size(self, tmp_path: Path) -> None:
        """Population is initialized to pop_size."""
        ga = _make_ga(tmp_path, pop_size=16)
        assert len(ga.population) == 16

    def test_seed_source_in_population(self, tmp_path: Path) -> None:
        """Seed source is always the first member of the population."""
        seed = "int original(void) { return 42; }"
        ga = _make_ga(tmp_path, seed_source=seed)
        assert ga.population[0] == seed

    def test_deterministic_with_seed(self, tmp_path: Path) -> None:
        """Same RNG seed produces same initial population."""
        ga1 = _make_ga(tmp_path / "run1", rng_seed=123, pop_size=8)
        ga2 = _make_ga(tmp_path / "run2", rng_seed=123, pop_size=8)
        assert ga1.population == ga2.population

    def test_unseeded_run_replays_from_drawn_seed(self, tmp_path: Path) -> None:
        """An unseeded GA exposes the seed it drew; passing it back replays the run."""
        ga1 = _make_ga(tmp_path / "run1", rng_seed=None, pop_size=8)
        ga2 = _make_ga(tmp_path / "run2", rng_seed=ga1.rng_seed, pop_size=8)
        assert ga1.population == ga2.population
        assert ga1.rng.getstate() == ga2.rng.getstate()

    def test_checkpoint_carries_seed(self, tmp_path: Path) -> None:
        """The checkpoint records the start seed, and resume restores it."""
        ga = _make_ga(tmp_path, rng_seed=None, pop_size=8)
        ga._save_checkpoint(1)
        ckpt = read_ga_checkpoint(tmp_path / "ga_out", "_f")
        assert ckpt is not None and ckpt.rng_seed == ga.rng_seed
        resumed = _make_ga(tmp_path / "again", rng_seed=None, pop_size=8, resume_from=ckpt)
        assert resumed.rng_seed == ga.rng_seed

    def test_different_seeds_differ(self, tmp_path: Path) -> None:
        """Different RNG seeds produce different populations."""
        ga1 = _make_ga(tmp_path / "run1", rng_seed=1, pop_size=8)
        ga2 = _make_ga(tmp_path / "run2", rng_seed=2, pop_size=8)
        # Seed member is shared; every drawn member differs for seeds 1 vs 2.
        # The old ">= half" check passed with the RNG ignoring its seed for
        # half the population.
        assert ga1.population[0] == ga2.population[0]
        assert ga1.population[1:] != ga2.population[1:]
        assert all(a != b for a, b in zip(ga1.population[1:], ga2.population[1:], strict=True))


# ---------------------------------------------------------------------------
# _compute_fitness edge cases
# ---------------------------------------------------------------------------


class TestComputeFitness:
    """Tests for _compute_fitness logic without actually compiling."""

    def test_failed_build_returns_high_score(self, tmp_path: Path) -> None:
        """Failed build result should return a very high penalty score."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path)
        res = BuildResult(ok=False, error_msg="compiler not found")
        score = ga._compute_fitness(res, "test_hash", "int f() { return 0; }")
        assert score == 10000000.0

    def test_none_obj_bytes_returns_high_score(self, tmp_path: Path) -> None:
        """Build result with ok=True but no obj_bytes returns high score."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path)
        res = BuildResult(ok=True, obj_bytes=None)
        score = ga._compute_fitness(res, "test_hash", "int f() { return 0; }")
        assert score == 10000000.0

    def test_cached_fitness_skips_rescore(self, tmp_path: Path) -> None:
        """A BuildResult already carrying a fitness returns it without
        re-scoring (the warm-cache fast path)."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path)
        res = BuildResult(ok=True, obj_bytes=b"\x55\x8b\xec\xc3", fitness=42.5)
        score = ga._compute_fitness(res, "test_hash", "int f() { return 0; }")
        assert score == 42.5

    def test_scored_result_memoizes_fitness(self, tmp_path: Path) -> None:
        """After a real score computation, the fitness is stored on the
        BuildResult so a later cache hit skips the numpy work."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path)
        res = BuildResult(ok=True, obj_bytes=b"\x55\x8b\xec\xc3")
        assert res.fitness is None
        score = ga._compute_fitness(res, "test_hash", "int f() { return 0; }")
        assert res.fitness == score
        assert score == ga._compute_fitness(res, "test_hash", "int f() { return 0; }")

    def test_fresh_pickle_result_skips_rescore_via_memo(self, tmp_path: Path) -> None:
        """A BuildResult freshly unpickled from the disk cache carries
        fitness=None (the field is populated after put), so the warm path
        must consult the process-local memo; the disk-backed BuildCache alone
        could not trigger the getattr fast path, and elites persist across
        generations."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path)
        first = BuildResult(ok=True, obj_bytes=b"\x55\x8b\xec\xc3")
        score = ga._compute_fitness(first, "same_src_hash", "int f() { return 0; }")
        # Simulate a cache.get(): a fresh object with the same key but no
        # fitness field populated.
        second = BuildResult(ok=True, obj_bytes=b"\x55\x8b\xec\xc3")
        assert second.fitness is None
        assert ga._compute_fitness(second, "same_src_hash", "int f() { return 0; }") == score

    def test_memo_hit_skips_compile_pool(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A generation whose whole population is already in the process-local
        fitness memo must NOT submit compile_source — the
        old code always ran the disk BuildCache round-trip first and only then
        found the memo.  Prefill the memo for every member and make any
        compile call explode."""
        from rebrew.compiler.cache import source_digest

        ga = _make_ga(tmp_path, num_generations=1, pop_size=4)
        for src in ga.population:
            ga._fitness_memo[source_digest(src)] = 5.0
        calls: list[str] = []

        def boom(src: str) -> Any:
            calls.append(src)
            raise AssertionError("memoized source must not reach the compile pool")

        monkeypatch.setattr(ga, "compile_source", boom)
        best_src, best_score = ga.run()
        assert calls == []
        assert best_score == 5.0
        assert best_src in ga.population

    def test_memo_and_cache_evict_past_cap(self, tmp_path: Path) -> None:
        """A long GA must not retain every unique source's BuildResult until
        close() — FIFO/LRU eviction keeps the in-memory maps bounded."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path, pop_size=4)
        ga._memo_max = 3
        for i in range(8):
            key = f"src_{i}"
            res = BuildResult(ok=False, error_msg=f"fail {i}")
            with ga._memo_lock:
                ga._lru_put(ga.cache, key, res)
                ga._lru_put(ga._fitness_memo, key, float(i))
        assert len(ga.cache) == 3
        assert len(ga._fitness_memo) == 3
        # Oldest keys (0,1,2,3,4) were evicted; 5..7 remain.
        assert "src_0" not in ga.cache
        assert "src_5" in ga.cache
        # LRU touch: refreshing src_5 then inserting 8 more should keep src_5.
        with ga._memo_lock:
            ga._lru_get(ga.cache, "src_5")
            for i in range(8, 10):
                ga._lru_put(ga.cache, f"src_{i}", BuildResult(ok=False, error_msg="x"))
        assert "src_5" in ga.cache
        assert len(ga.cache) == 3


class TestGAReplay:
    def test_completion_order_does_not_change_seeded_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.cache import source_digest
        from rebrew.matcher import BuildResult

        snapshots = []
        witnessed: list[bool] = []
        for reverse, warm_cache in ((False, False), (True, False), (False, True), (True, True)):
            ga = _make_ga(tmp_path / f"{reverse}-{warm_cache}", num_jobs=4, num_generations=5)
            ga.population = [f"int f(void) {{ return {i}; }}" for i in range(8)]
            completed: list[str] = []
            clock = threading.Lock()
            gate = threading.Event()
            first, second = ga.population[0], ga.population[1]

            def _compile(
                src: str,
                reverse: bool = reverse,
                _completed: list[str] = completed,
                _clock: threading.Lock = clock,
                _gate: threading.Event = gate,
                _first: str = first,
                _second: str = second,
            ) -> BuildResult:
                # Reversed runs gate seed 0 on seed 1 so completion
                # provably leaves submission order; hash-staggered sleeps
                # only usually did and nothing witnessed the reversal.
                if reverse and src == _second:
                    with _clock:
                        _completed.append(src)
                    _gate.set()
                    return BuildResult(ok=True, obj_bytes=b"\x90", fitness=100.0)
                if reverse and src == _first:
                    _gate.wait(timeout=5)
                    with _clock:
                        _completed.append(src)
                    return BuildResult(ok=True, obj_bytes=b"\x90", fitness=100.0)
                if reverse:
                    time.sleep(0.002 * (sum(src.encode()) % 5))
                with _clock:
                    _completed.append(src)
                return BuildResult(ok=True, obj_bytes=b"\x90", fitness=100.0)

            monkeypatch.setattr(ga, "compile_source", _compile)
            if warm_cache:
                ga._fitness_memo[source_digest(ga.population[-1])] = 100.0

            with ga:
                result = ga.run()
                if reverse:
                    witnessed.append(completed.index(second) < completed.index(first))
                snapshots.append(
                    (
                        result,
                        list(ga.population),
                        ga.rng.getstate(),
                        (ga.out_dir / "best.c").read_bytes(),
                        (ga.out_dir / "checkpoints" / "_f.json").read_bytes(),
                    )
                )

        assert witnessed == [True, True], "no reversed run witnessed reversed completion"
        assert snapshots[0] == snapshots[1] == snapshots[2] == snapshots[3]

    def test_threaded_pool_matches_serial_run_byte_for_byte(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``num_jobs > 1`` must replay the ``num_jobs=1`` run exactly.

        The completion-order test above varies only the threaded runs
        among themselves: a pool that collects in completion order, drops
        the odd tail member, or scores a member twice would still agree
        with itself while diverging from the serial run. Five members
        (odd tail past four workers) with per-source fitness; in the
        threaded run seed 1 blocks seed 0 on an event so seed 1 provably
        completes first (sleep-staggered appends at entry recorded
        submission order, never completion); result, population, RNG
        state, best.c and
        checkpoint bytes must match the serial run, the threaded run must
        compile exactly the serial run's sources, and it must really use
        worker threads (else it compares the serial path with itself).
        """
        from rebrew.matcher import BuildResult

        population = [f"int f(void) {{ return {i}; }}" for i in range(5)]
        snapshots: list[tuple[Any, ...]] = []
        serial_compiled: list[str] = []
        for jobs in (1, 4):
            ga = _make_ga(tmp_path / f"jobs{jobs}", num_jobs=jobs, num_generations=5, pop_size=5)
            ga.population = list(population)
            compiled: list[str] = []
            completed: list[str] = []
            worker_threads: set[int] = set()
            lock = threading.Lock()
            main_thread = threading.get_ident()
            gate = threading.Event()

            def _compile(
                src: str,
                _compiled: list[str] = compiled,
                _completed: list[str] = completed,
                _lock: threading.Lock = lock,
                _threads: set[int] = worker_threads,
                _gate: threading.Event = gate,
                _threaded: bool = jobs > 1,
            ) -> BuildResult:
                tail = src.removeprefix("int f(void) { return ").removesuffix("; }")
                idx = int(tail) if tail.isdigit() else sum(src.encode()) % len(population)
                if _threaded and src == population[1]:
                    with _lock:
                        _compiled.append(src)
                        _threads.add(threading.get_ident())
                        _completed.append(src)
                    _gate.set()
                    return BuildResult(ok=True, obj_bytes=b"\x90", fitness=100.0 + float(idx))
                if _threaded and src == population[0]:
                    # Timeout: a serial fallback compiles seed 0 first and
                    # would wait forever for seed 1; proceed, fail below.
                    _gate.wait(timeout=5)
                    with _lock:
                        _compiled.append(src)
                        _threads.add(threading.get_ident())
                        _completed.append(src)
                    return BuildResult(ok=True, obj_bytes=b"\x90", fitness=100.0 + float(idx))
                with _lock:
                    _compiled.append(src)
                    _threads.add(threading.get_ident())
                # Later seed members finish first: completion != submission.
                # Mutated sources carry no seed index; hash them to a lane.
                time.sleep(max(0, len(population) - 1 - idx) * 0.002)
                with _lock:
                    _completed.append(src)
                # Fitness stays above the exact threshold on every lane, so
                # all five generations run; idx orders the best member.
                return BuildResult(ok=True, obj_bytes=b"\x90", fitness=100.0 + float(idx))

            monkeypatch.setattr(ga, "compile_source", _compile)
            with ga:
                result = ga.run()
                # Whole checkpoint bytes including args_hash: num_jobs is
                # scheduling parallelism, not search identity, so one seed
                # must fingerprint identically at any job count (a resume
                # across -j must not be rejected as stale).
                import json as _json

                ckpt = _json.loads((ga.out_dir / "checkpoints" / "_f.json").read_text())
                snapshots.append(
                    (
                        result,
                        list(ga.population),
                        ga.rng.getstate(),
                        (ga.out_dir / "best.c").read_bytes(),
                        _json.dumps(ckpt, sort_keys=True).encode(),
                    )
                )
            if jobs == 1:
                serial_compiled = list(compiled)
            if jobs > 1:
                assert worker_threads - {main_thread}, "threaded GA used no worker threads"
                # Witness: seed 1 completed before seed 0.
                assert completed.index(population[1]) < completed.index(population[0]), completed
                # The fitness memo dedupes repeat elites, so the threaded
                # run compiles exactly the serial run's sources, in count:
                # a dropped or doubled submission breaks the count.
                assert len(compiled) == len(serial_compiled)
                assert sorted(compiled) == sorted(serial_compiled)
                # Planted fault: dropping the first compile must fail the every-job compare.
                assert sorted(compiled) != sorted(serial_compiled[1:])
                assert snapshots[1] == snapshots[0]

        # Sanity: the serial run really wrote artifacts (else both snapshots trivial).
        assert snapshots[0][0] is not None
        assert snapshots[0][3]
        assert snapshots[0][4]


class TestGAVirtualClockReplay:
    """``run(clock=)`` is the whole time budget seam: a replay driven by a
    virtual clock must land on the same generation, population, and bytes as
    the run it replays, however long the compiles really took."""

    @staticmethod
    def _virtual_clock(step: float) -> Any:
        """A clock that advances by *step* on every read."""
        now = 0.0

        def clock() -> float:
            nonlocal now
            value = now
            now += step
            return value

        return clock

    @staticmethod
    def _seeded_run(
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        clock: Any,
        deadline: float,
    ) -> tuple[Any, ...]:
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path, num_jobs=4, num_generations=8)
        ga.population = [f"int f(void) {{ return {i}; }}" for i in range(8)]
        # Flat fitness: no generation can beat generation 0, so the run is
        # ended by the deadline alone and never by stagnation or a match.
        monkeypatch.setattr(
            ga,
            "compile_source",
            lambda src: BuildResult(ok=True, obj_bytes=b"\x90", fitness=100.0),
        )
        with ga:
            result = ga.run(deadline=deadline, clock=clock)
            return (
                result,
                ga.generation,
                ga.elapsed_sec,
                list(ga.population),
                ga.rng.getstate(),
                (ga.out_dir / "best.c").read_bytes(),
                (ga.out_dir / "checkpoints" / "_f.json").read_bytes(),
            )

    def test_same_seed_and_virtual_time_replay_byte_for_byte(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        first = self._seeded_run(tmp_path / "a", monkeypatch, self._virtual_clock(1.0), 10.0)
        second = self._seeded_run(tmp_path / "b", monkeypatch, self._virtual_clock(1.0), 10.0)
        assert first == second

    def test_deadline_ends_the_run_before_the_generation_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A budget expressed in virtual time, not in generations: the same
        seed stops at the same generation on a machine that compiles slowly
        and on one that compiles fast."""
        ga_generation = self._seeded_run(tmp_path, monkeypatch, self._virtual_clock(1.0), 10.0)[1]
        assert 0 < ga_generation < 8

    def test_injected_clock_is_the_only_time_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stray wall-clock read inside the loop would re-decouple a replay
        from its seed, so the fallback must stay unreferenced once ``clock``
        is supplied."""

        def _boom() -> float:
            raise AssertionError("run() read the wall clock despite an injected clock")

        monkeypatch.setattr(time, "monotonic", _boom)
        result = self._seeded_run(tmp_path, monkeypatch, self._virtual_clock(1.0), 10.0)
        # The run must actually complete under the injected clock; a no-op
        # run that never reads the clock would also pass the _boom check.
        assert 0 < result[1] < 8
        assert result[2] > 0.0
        assert result[0] is not None
        assert len(result[3]) == 8
        assert result[5]  # best.c bytes were written
        assert result[6]  # checkpoint bytes were written

    def test_frozen_virtual_clock_runs_the_full_generation_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A clock that never advances is the purest replay: no deadline can
        fire, so the run is bounded by ``num_generations`` alone."""
        frozen = self._seeded_run(tmp_path, monkeypatch, lambda: 0.0, 10.0)
        assert frozen[1] == 8
        assert frozen[2] == 0.0


class TestGAReplayAcrossProcesses:
    """One seed replays a run *between interpreters*, not just inside one.

    Every other replay test shares this process, where ``str.__hash__`` is
    already fixed: an iteration order that leaks into RNG consumption (a set
    of operators, a dict of weights, a ``{a, b} - {c}`` difference) looks
    deterministic there and changes with ``PYTHONHASHSEED`` on the next run.
    Two fresh interpreters, two hash seeds, one seed: any difference is a
    determinism leak.
    """

    #: The child runs the GA with the compile seam stubbed, so the fingerprint
    #: is the search, not the toolchain: population, RNG state, best.c bytes.
    _DRIVER = """\\
import hashlib, json, sys
from pathlib import Path
from rebrew.matching.ga import BinaryMatchingGA
from rebrew.matcher import BuildResult

out = Path(sys.argv[1])
ga = BinaryMatchingGA(
    seed_source="int f(void) { return 0; }",
    target_bytes=b"\\x55\\x8b\\xec\\xc3",
    cl_cmd="wine CL.EXE",
    inc_dir="/fake/include",
    cflags="/O2 /Gd",
    symbol="_f",
    out_dir=out / "ga_out",
    pop_size=8,
    num_generations=4,
    num_jobs=4,
    rng_seed=42,
)
ga.population = [f"int f(void) {{ return {i}; }}" for i in range(8)]
ga.compile_source = lambda src: BuildResult(ok=True, obj_bytes=b"\\x90", fitness=100.0)
with ga:
    ga.run()
print(json.dumps({
    "population": hashlib.sha256("\\n".join(ga.population).encode()).hexdigest(),
    "rng": hashlib.sha256(repr(ga.rng.getstate()).encode()).hexdigest(),
    "best_c": hashlib.sha256((out / "ga_out" / "best.c").read_bytes()).hexdigest(),
}, sort_keys=True))
"""

    @staticmethod
    def _fingerprint(driver: Path, out_dir: Path, hash_seed: str) -> str:
        env = dict(os.environ, PYTHONHASHSEED=hash_seed)
        proc = subprocess.run(
            [sys.executable, str(driver), str(out_dir)],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )
        assert proc.returncode == 0, proc.stderr
        return proc.stdout.strip().splitlines()[-1]

    def test_seeded_run_is_identical_under_two_hash_seeds(self, tmp_path: Path) -> None:
        from concurrent.futures import ThreadPoolExecutor

        driver = tmp_path / "ga_replay_driver.py"
        driver.write_text(self._DRIVER, encoding="utf-8")
        with ThreadPoolExecutor(max_workers=2) as pool:
            first_fut = pool.submit(self._fingerprint, driver, tmp_path / "a", "0")
            second_fut = pool.submit(self._fingerprint, driver, tmp_path / "b", "12345")
            assert first_fut.result() == second_fut.result()


class TestGATournamentSelection:
    """Parents are chosen by tournament over the whole scored population,
    not uniformly among the elite — elite-only breeding collapses the gene
    pool onto `elitism` members."""

    def test_lower_fitness_wins_more_often(self, tmp_path: Path) -> None:
        ga = _make_ga(tmp_path, rng_seed=1)
        scored = [(1.0, "best"), (2.0, "mid"), (3.0, "worst")]
        picks = [ga._tournament(scored) for _ in range(300)]
        assert set(picks) <= {"best", "mid", "worst"}
        assert picks.count("best") > picks.count("mid") > picks.count("worst")

    def test_deterministic_for_a_seeded_rng(self, tmp_path: Path) -> None:
        scored = [(float(i), f"s{i}") for i in range(8)]
        a = _make_ga(tmp_path / "a", rng_seed=7)
        b = _make_ga(tmp_path / "b", rng_seed=7)
        picks_a = [a._tournament(scored) for _ in range(25)]
        picks_b = [b._tournament(scored) for _ in range(25)]
        assert picks_a == picks_b

    def test_pressure_favours_the_better_half(self, tmp_path: Path) -> None:
        ga = _make_ga(tmp_path, rng_seed=3)
        scored = [(float(i), f"s{i}") for i in range(16)]
        ranks = [int(ga._tournament(scored)[1:]) for _ in range(200)]
        assert len(set(ranks)) > 1  # spread, not one parent
        # A uniform draw averages rank 7.5; tournament-3 pulls well below it.
        assert sum(ranks) / len(ranks) < 7.5

    def test_loop_breeds_from_the_whole_population(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A generation must select over every scored member, so the spy sees
        the pool size, not `elitism`."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path, pop_size=8, num_generations=2)
        seen: list[int] = []
        real = ga._tournament

        def spy(scored_pop: list[tuple[float, str]]) -> str:
            seen.append(len(scored_pop))
            return real(scored_pop)

        monkeypatch.setattr(ga, "_tournament", spy)
        monkeypatch.setattr(
            ga, "compile_source", lambda src: BuildResult(ok=True, obj_bytes=b"\x90")
        )
        monkeypatch.setattr(ga, "_compute_fitness", lambda res, h, src: 100.0)

        ga.run()

        assert seen
        assert set(seen) == {8}


class TestGAMutationRateRamp:
    """The per-child mutation probability rises while the search is flat."""

    def test_ramps_with_stagnation_and_caps_the_boost(self, tmp_path: Path) -> None:
        from rebrew.matching.ga import _MUTATION_PROB_BOOST_CAP

        ga = _make_ga(tmp_path, mutation_prob=0.5)
        ga.stagnant_gens = 0
        base = ga._effective_mutation_prob()
        assert base == 0.5
        ga.stagnant_gens = 1
        assert ga._effective_mutation_prob() > base
        ga.stagnant_gens = 10_000
        assert ga._effective_mutation_prob() == pytest.approx(0.5 + _MUTATION_PROB_BOOST_CAP)

    def test_never_exceeds_max_from_a_high_base(self, tmp_path: Path) -> None:
        from rebrew.matching.ga import _MUTATION_PROB_MAX

        ga = _make_ga(tmp_path, mutation_prob=0.99)
        ga.stagnant_gens = 100
        assert ga._effective_mutation_prob() == _MUTATION_PROB_MAX

    @pytest.mark.parametrize(
        ("given", "expected"),
        [
            (float("nan"), 0.0),
            (float("-inf"), 0.0),
            (-1.0, 0.0),
            (True, 0.0),
            (2.0, 1.0),
            (float("inf"), 1.0),
            (10**400, 1.0),
            (0.5, 0.5),
        ],
    )
    def test_probabilities_clamp_to_unit_interval(
        self, tmp_path: Path, given: float, expected: float
    ) -> None:
        from rebrew.matching.ga import _clamp_probability

        assert _clamp_probability(given) == expected
        ga = _make_ga(tmp_path, mutation_prob=given, crossover_prob=given)
        assert ga.mutation_prob == expected
        assert ga.crossover_prob == expected
        assert 0.0 <= ga._effective_mutation_prob() <= 1.0


class TestGAStagnationRestart:
    """A flat search reseeds part of its population instead of stopping."""

    def test_reseed_keeps_elite_and_resets_counter(self, tmp_path: Path) -> None:
        from rebrew.matching.ga import _IMMIGRANT_DIVISOR

        ga = _make_ga(tmp_path, pop_size=8, elitism=2)
        next_pop = ["elite0", "elite1"]
        ga.stagnant_gens = 5

        count = ga._reseed(next_pop)

        assert count == 8 // _IMMIGRANT_DIVISOR
        assert next_pop[:2] == ["elite0", "elite1"]
        assert len(next_pop) == 2 + count
        assert ga.restarts == 1
        assert ga.stagnant_gens == 0

    def test_loop_restarts_then_stops_at_the_limit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With fitness that never improves, the loop must restart the capped
        number of times and then end on the stagnation limit — a restart must
        not make the run unbounded."""
        from rebrew.matcher import BuildResult
        from rebrew.matching.ga import _MAX_STAGNATION_RESTARTS

        ga = _make_ga(tmp_path, pop_size=8, num_generations=60, stagnation_limit=6)
        monkeypatch.setattr(
            ga, "compile_source", lambda src: BuildResult(ok=True, obj_bytes=b"\x90")
        )
        monkeypatch.setattr(ga, "_compute_fitness", lambda res, h, src: 100.0)

        ga.run()

        assert ga.restarts == _MAX_STAGNATION_RESTARTS
        assert ga.stagnant_gens >= ga.stagnation_limit
        assert ga.generation < 60  # ended on stagnation, not the generation budget

    def test_no_restart_when_elitism_fills_the_population(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """There is no room for immigrants, so the restart is skipped rather
        than consuming a restart slot on an empty reseed."""
        from rebrew.matcher import BuildResult

        ga = _make_ga(tmp_path, pop_size=2, elitism=2, num_generations=60, stagnation_limit=6)
        monkeypatch.setattr(
            ga, "compile_source", lambda src: BuildResult(ok=True, obj_bytes=b"\x90")
        )
        monkeypatch.setattr(ga, "_compute_fitness", lambda res, h, src: 100.0)

        ga.run()

        assert ga.restarts == 0
        assert ga.stagnant_gens >= ga.stagnation_limit


# ---------------------------------------------------------------------------
# Batch orchestration (run_all): discovery, filtering, dry-run, execution
# ---------------------------------------------------------------------------


class TestRunAllBatch:
    """The batch driver: discovery filtering, dry-run JSON, GA execution with
    per-run persistence, and error isolation (one bad stub must not abort)."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=tmp_path / "src" / "T",
            root=tmp_path,
            target_name="T",
            ignored_symbols=[],
            metadata_dir=tmp_path,
            image_base=0x10000000,
            dll_exports={},
            target_binary=tmp_path / "test.dll",
            all_targets=["T"],
        )

    def _stub(self, name: str, va: str = "0x10001000", size: int = 100) -> StubInfo:
        return StubInfo(
            filepath=Path(name),
            va=va,
            size=size,
            symbol=name,
            cflags="/O2",
            status="STUB",
            module="T",
        )

    def _run(
        self,
        cfg: SimpleNamespace,
        *,
        dry_run: bool = False,
        json_output: bool = False,
        min_size: int = 0,
        max_size: int | None = None,
        filter_str: str = "",
        max_stubs: int = 0,
        skip_recent_hours: int = 0,
        jobs: int = 1,
        seed_from_solved: bool = False,
        sweep_then_ga: bool = False,
        flag_sweep: bool = False,
        clock: Any = None,
        now: Any = None,
    ) -> tuple[int, int]:
        from rebrew.matching.cli import run_all

        return run_all(
            cfg,
            jobs=jobs,
            generations=5,
            pop_size=4,
            timeout_min=1,
            dry_run=dry_run,
            min_size=min_size,
            max_size=max_size,
            filter_str=filter_str,
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=flag_sweep,
            fix_cflags=False,
            max_stubs=max_stubs,
            seed_from_solved=seed_from_solved,
            json_output=json_output,
            tier="targeted",
            flag_sweep_then_ga=sweep_then_ga,
            skip_recent_hours=skip_recent_hours,
            clock=clock,
            now=now,
        )

    @pytest.mark.parametrize("max_stubs, expected_count", [(0, 2), (1, 1)])
    def test_dry_run_json_lists_stubs(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture,
        max_stubs: int,
        expected_count: int,
    ) -> None:
        import json

        stubs = [self._stub("a.c"), self._stub("b.c", "0x10001010", 200)]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        out = self._run(self._cfg(tmp_path), dry_run=True, json_output=True, max_stubs=max_stubs)
        assert out == (0, 0)
        data = json.loads(capsys.readouterr().out)
        assert data["count"] == expected_count
        assert [item["symbol"] for item in data["items"]] == ["a.c", "b.c"][:expected_count]
        if expected_count == 2:
            assert data["items"][1]["size"] == 200

    def test_a_flag_sweep_is_two_words_in_the_title_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """``mode`` is a value of the JSON: its spelling stays when the title changes."""
        import json

        monkeypatch.setattr(
            "rebrew.matching.run.find_all_matching", lambda *a, **k: [self._stub("a.c")]
        )
        self._run(self._cfg(tmp_path), dry_run=True, json_output=True, flag_sweep=True)
        assert json.loads(capsys.readouterr().out)["mode"] == "NEAR_MATCHING (flag-sweep)"
        self._run(self._cfg(tmp_path), dry_run=True, json_output=False, flag_sweep=True)
        assert capsys.readouterr().err.startswith("Flag sweep, 1 NEAR_MATCHING function, tier ")

    @pytest.mark.parametrize(
        ("max_size", "expected"),
        [(None, ["a.c", "b.c", "c.c"]), ("20000", ["a.c", "b.c"]), ("100", ["a.c"])],
    )
    def test_cli_max_size_bounds_at_every_value(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        max_size: str | None,
        expected: list[str],
    ) -> None:
        import json

        from typer.testing import CliRunner

        from rebrew.matching.cli import app

        stubs = [
            self._stub("a.c", "0x10001000", 100),
            self._stub("b.c", "0x10001010", 15000),
            self._stub("c.c", "0x10001020", 30000),
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        cfg = self._cfg(tmp_path)
        cfg.default_jobs = 1
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        args = ["batch", "--dry-run", "--json"]
        if max_size is not None:
            args += ["--max-size", max_size]
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        items = json.loads(result.stdout)["items"]
        assert [item["symbol"] for item in items] == expected

    def test_size_and_string_filters(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        import json

        stubs = [
            self._stub("a.c", "0x10001000", 50),
            self._stub("b.c", "0x10001010", 200),
            self._stub("c.c", "0x10001020", 300),
        ]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        cfg = self._cfg(tmp_path)
        # min_size + filter_str + max_stubs compose.
        self._run(cfg, dry_run=True, json_output=True, min_size=100, filter_str="b.c")
        data = json.loads(capsys.readouterr().out)
        # Only b.c (200B) survives both filters.
        assert data["count"] == 1
        assert data["items"][0]["symbol"] == "b.c"

    def test_skip_recent_filters(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        import json

        stubs = [self._stub("a.c"), self._stub("b.c")]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        # Keep only the second stub, the way a recent-run filter would.
        monkeypatch.setattr(
            "rebrew.matching.run._filter_recently_run", lambda s, cfg, hours, j, *, now=None: [s[1]]
        )
        out = self._run(self._cfg(tmp_path), dry_run=True, json_output=True, skip_recent_hours=24)
        assert out == (0, 0)
        data = json.loads(capsys.readouterr().out)
        assert [item["symbol"] for item in data["items"]] == ["b.c"]

    def test_ga_run_persists_result(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        stubs = [self._stub("a.c")]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        calls: list[tuple] = []

        def _fake_ga(
            stub,
            cfg,
            gens,
            pop,
            jobs,
            timeout,
            seeds,
            cflags_override=None,
            rng_seed=None,
            resume_from=None,
            mutation_weights=None,
            solutions_out=None,
            collect_pairs_path=None,
            name_to_va=None,
            clock=None,
            now=None,
        ):
            return True, "MATCHED", 0.0, 3, 1234

        def _fake_record(
            root,
            *,
            target,
            va,
            symbol,
            matched,
            score=None,
            generations=0,
            rng_seed=None,
            ts="",
        ):
            calls.append((str(root), target, va, symbol, matched, score, generations, rng_seed))
            stamps.append(ts)

        stamps: list[str] = []
        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        monkeypatch.setattr("rebrew.matcher.record_ga_run", _fake_record)
        matched, failed = self._run(self._cfg(tmp_path), json_output=True)
        assert (matched, failed) == (1, 0)
        # The score and executed generations must ride along, or `match history`
        # reports avg/best score null for every batch run; the seed makes the
        # stub replayable with --seed.
        assert calls == [(str(tmp_path), "T", "0x10001000", "a.c", True, 0.0, 3, 1234)]
        # The run's own instant, not the batch's: a stamp taken at append time
        # dates every record in a multi-hour batch to one moment.
        from datetime import datetime

        assert datetime.fromisoformat(stamps[0]).tzinfo is not None

    def test_failed_stub_does_not_abort_batch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        stubs = [self._stub("bad.c"), self._stub("good.c", "0x10001010")]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)

        def _fake_ga(
            stub,
            cfg,
            gens,
            pop,
            jobs,
            timeout,
            seeds,
            cflags_override=None,
            rng_seed=None,
            resume_from=None,
            mutation_weights=None,
            solutions_out=None,
            collect_pairs_path=None,
            name_to_va=None,
            clock=None,
            now=None,
        ):
            if "bad" in stub.symbol:
                raise RuntimeError("boom")
            return True, "MATCHED", 0.0, 3, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        matched, failed = self._run(self._cfg(tmp_path), json_output=True)
        assert (matched, failed) == (1, 1)

    def test_parallel_path_matches_serial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        stubs = [self._stub(f"f{i}.c", f"0x1000{i:04x}") for i in range(1, 4)]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        monkeypatch.setattr(
            "rebrew.matching.run._run_one_stub_ga",
            lambda stub, cfg, gens, pop, jobs, timeout, seeds, cflags_override=None, rng_seed=None, resume_from=None, mutation_weights=None, solutions_out=None, collect_pairs_path=None, name_to_va=None, clock=None, now=None: (
                True,
                "MATCHED",
                0.0,
                3,
                None,
            ),
        )
        cfg = self._cfg(tmp_path)
        parallel = self._run(cfg, jobs=2, json_output=True)
        serial = self._run(cfg, jobs=1, json_output=True)
        assert parallel == serial == (3, 0)

    def test_threaded_batch_runs_every_job_once_for_odd_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # More jobs than workers, fewer than workers, and one: each stub runs once
        # and threaded counts equal serial; a serial fallback passes the
        # counts but fails the thread check.
        import threading

        main_thread = threading.get_ident()
        for count in (1, 2, 5):
            stubs = [self._stub(f"f{i}.c", f"0x1000{i:04x}") for i in range(1, count + 1)]
            monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, _s=stubs, **k: _s)
            seen: list[str] = []
            seen_lock = threading.Lock()
            worker_threads: set[int] = set()

            def _fake_ga(
                stub,
                cfg,
                gens,
                pop,
                jobs,
                timeout,
                seeds,
                *,
                _seen=seen,
                _lock=seen_lock,
                _threads=worker_threads,
                **_kw,
            ):
                with _lock:
                    _seen.append(stub.symbol)
                    _threads.add(threading.get_ident())
                return stub.symbol != "f2.c", "MATCHED", 0.0, 3, None

            monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
            cfg = self._cfg(tmp_path)
            parallel = self._run(cfg, jobs=3, json_output=True)
            parallel_seen = list(seen)
            seen.clear()
            serial = self._run(cfg, jobs=1, json_output=True)
            assert parallel == serial
            expected = [s.symbol for s in stubs]
            assert sorted(parallel_seen) == sorted(seen) == sorted(expected)
            # Planted fault: dropping the first stub must fail the every-job compare.
            if count > 1:
                assert sorted(parallel_seen) != sorted(expected[1:])
            seen.clear()
            if count > 1:
                # The threaded run really used worker threads, so the equality
                # above compares two paths, not the serial path with itself.
                assert worker_threads - {main_thread}

    def test_parallel_run_log_is_banked_as_stubs_finish(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        stubs = [self._stub(f"f{i}.c", f"0x1000{i:04x}") for i in range(1, 4)]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)

        finished = [threading.Event() for _ in stubs]

        def _fake_ga(stub, cfg, gens, pop, jobs, timeout, seeds, **_kw):
            # Completion order is forced to be the opposite of stub order:
            # stub i blocks until the record of stub i+1 is banked.  A signal
            # before the return would leave the banking order to the scheduler.
            i = int(stub.symbol[1])
            if i < 3:
                assert finished[i].wait(timeout=10), (
                    f"stub {i} ran before stub {i + 1} finished: the stubs were not run in parallel"
                )
            return True, "MATCHED", 0.0, 3, 7

        recorded: list[str] = []

        def _record(_root: Path, **fields: Any) -> None:
            recorded.append(fields["symbol"])
            finished[int(fields["symbol"][1]) - 1].set()

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        monkeypatch.setattr("rebrew.matcher.record_ga_run", _record)
        matched, failed = self._run(self._cfg(tmp_path), jobs=3, json_output=True)
        assert (matched, failed) == (3, 0)
        # Records are banked (fsynced) as each stub finishes, so log line
        # order follows completion order.  Record dedup/replay is
        # content-based (``_volatile`` fields aside), and an interrupt
        # mid-batch keeps every finished stub -- durability beats line
        # order.  Same-seed determinism of the *outcomes* is unchanged.
        assert recorded == ["f3.c", "f2.c", "f1.c"]

    def test_all_targets_banded_matches_serial_and_runs_every_target_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """Banded ``--all-targets`` must equal serial, target for target.

        ``run_all`` fans targets over ``interruptible_pool`` (``executor.map``)
        when ``jobs > 1``; the aggregate JSON is the exact-output contract.
        Force reverse completion (each target blocks until the next finished)
        so a dropped or duplicated target -- or a completion-order aggregate
        -- fails. The banded run must really use worker threads, else it
        compares the serial path with itself.
        """
        import json

        from rebrew.matching import cli as cli_mod

        names = ["T1", "T2", "T3"]
        finished = {name: threading.Event() for name in names}
        losses = {name: i for i, name in enumerate(names)}
        seen: list[str] = []
        worker_threads: set[int] = set()
        lock = threading.Lock()
        main_thread = threading.get_ident()
        outcomes: dict[int, dict[str, Any]] = {}
        armed = [False]

        def _fake_run_all(*args: Any, **kwargs: Any) -> tuple[int, int]:
            cfg = kwargs.pop("cfg") if "cfg" in kwargs else args[0]
            jobs = kwargs["jobs"]
            name = cfg.target_name
            with lock:
                seen.append(name)
                worker_threads.add(threading.get_ident())
            outcomes[id(cfg)] = {"jobs": jobs}
            idx = names.index(name)
            if armed[0] and idx + 1 < len(names):
                later = names[idx + 1]
                assert finished[later].wait(timeout=10), (
                    f"target {name} ran before {later} finished: not run in parallel"
                )
            finished[name].set()
            return (1 + idx, idx)

        _cfg_holder: list[Any] = [None]
        monkeypatch.setattr(cli_mod, "run_all", _fake_run_all)
        monkeypatch.setattr(cli_mod, "require_config", lambda **_kw: _cfg_holder[0])
        monkeypatch.setattr(
            "rebrew.config.load_config",
            lambda root, target=None: SimpleNamespace(
                root=root, target_name=target, all_targets=list(names)
            ),
        )

        def _run_all_targets(jobs: int) -> dict[str, Any]:
            seen.clear()
            worker_threads.clear()
            for ev in finished.values():
                ev.clear()
            # The entry point loads cfg itself; seed the fake require_config
            # per run via a mutable holder so jobs=1 vs jobs=3 both route here.
            _cfg_holder[0] = SimpleNamespace(
                root=tmp_path,
                target_name=names[0],
                all_targets=list(names),
                default_jobs=jobs,
            )
            cli_mod.execute_search(
                jobs=jobs,
                generations=5,
                pop_size=4,
                timeout_min=1,
                dry_run=True,
                min_size=0,
                max_size=None,
                filter_str="",
                near_miss=False,
                improve=False,
                threshold=10,
                flag_sweep=False,
                fix_cflags=False,
                max_stubs=0,
                seed_from_solved=False,
                json_output=True,
                tier="targeted",
                flag_sweep_then_ga=False,
                skip_recent_hours=0,
                all_targets=True,
            )
            return json.loads(capsys.readouterr().out)

        # Serial run first (jobs=1): the reverse-completion gate would deadlock.
        serial_result = _run_all_targets(1)
        serial_seen = list(seen)
        serial_jobs = list(outcomes.values())

        armed[0] = True
        banded_result = _run_all_targets(3)
        assert worker_threads - {main_thread}, "banded all-targets run used no worker threads"
        assert sorted(seen) == sorted(serial_seen) == sorted(names)
        assert len(seen) == len(set(seen)) == len(names)
        # Planted fault: dropping the first target must fail the compare.
        assert sorted(seen) != sorted(names[1:])
        assert (
            banded_result
            == serial_result
            == {
                "mode": "all-targets",
                "targets": names,
                "matched": sum(1 + losses[n] for n in names),
                "failed": sum(losses[n] for n in names),
                "errors": 0,
                "total": sum(1 + 2 * losses[n] for n in names),
            }
        )
        # Serial passes its one job through unchanged.
        assert serial_jobs and all(v["jobs"] == 1 for v in serial_jobs)

    def test_run_log_is_stamped_from_the_injected_instant(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The run log is the replay record, so its ``ts`` has to come from
        the same seam as the budget: a replayed seed given a fixed instant
        must produce the same bytes twice, or a divergent replay has no
        clean diff to be read against."""
        from datetime import UTC, datetime

        stubs = [self._stub(f"f{i}.c", f"0x1000{i:04x}") for i in range(1, 3)]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        monkeypatch.setattr(
            "rebrew.matching.run._run_one_stub_ga",
            lambda stub, cfg, gens, pop, jobs, timeout, seeds, **_kw: (True, "MATCHED", 0.0, 3, 7),
        )
        recorded: list[dict[str, Any]] = []
        monkeypatch.setattr("rebrew.matcher.record_ga_run", lambda root, **kw: recorded.append(kw))
        stamp = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        self._run(self._cfg(tmp_path), json_output=True, now=lambda: stamp)
        assert [r["ts"] for r in recorded] == [stamp.isoformat()] * 2

    def test_replay_run_log_order_is_stub_order_not_completion_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Under the replay seam (``now=`` injected), a parallel batch must
        append run records in stub order: banking at completion would make
        two replays of one seed differ byte-for-byte in line order alone.
        Completion is forced reverse here so the old path fails outright."""
        from datetime import UTC, datetime

        stubs = [self._stub(f"f{i}.c", f"0x1000{i:04x}") for i in range(1, 4)]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        finished = [threading.Event() for _ in stubs]

        def _fake_ga(stub, cfg, gens, pop, jobs, timeout, seeds, solutions_out=None, **_kw):
            i = int(stub.symbol[1])
            if i < 3:
                assert finished[i].wait(timeout=10)
            finished[i - 1].set()
            if solutions_out is not None:
                from rebrew.matcher import SolutionEntry

                solutions_out.append(
                    SolutionEntry(
                        symbol=stub.symbol, cflags="/O2", size=stub.size, source_file=stub.symbol
                    )
                )
            return True, "MATCHED", 0.0, 3, 7

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        recorded: list[dict[str, Any]] = []
        monkeypatch.setattr("rebrew.matcher.record_ga_run", lambda root, **kw: recorded.append(kw))
        stamp = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        matched, failed = self._run(
            self._cfg(tmp_path), jobs=3, json_output=True, now=lambda: stamp
        )
        assert (matched, failed) == (3, 0)
        assert [r["symbol"] for r in recorded] == ["f1.c", "f2.c", "f3.c"]
        assert [r["ts"] for r in recorded] == [stamp.isoformat()] * 3

    def test_run_log_stamp_is_the_wall_clock_under_a_build_epoch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The run log records when a run happened: ``SOURCE_DATE_EPOCH`` pins
        build outputs, not this stamp."""
        from datetime import UTC, datetime

        stubs = [self._stub("f1.c")]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        monkeypatch.setattr(
            "rebrew.matching.run._run_one_stub_ga",
            lambda stub, cfg, gens, pop, jobs, timeout, seeds, **_kw: (True, "MATCHED", 0.0, 3, 7),
        )
        recorded: list[dict[str, Any]] = []
        monkeypatch.setattr("rebrew.matcher.record_ga_run", lambda root, **kw: recorded.append(kw))
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        before = datetime.now(UTC)
        self._run(self._cfg(tmp_path), json_output=True)
        (record,) = recorded
        assert datetime.fromisoformat(record["ts"]) >= before

    def test_skip_recent_window_ends_at_the_wall_clock_under_source_date_epoch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``SOURCE_DATE_EPOCH`` pins build outputs, not a runtime window: with
        it set and no *now*, the ``--skip-recent`` window still ends at the
        wall clock, so a record stamped at 1970 is not recent."""
        from rebrew.matching.run import _filter_recently_run

        runs = tmp_path / ".rebrew" / "ga_runs.jsonl"
        runs.parent.mkdir(parents=True)
        runs.write_text(
            '{"target":"T","va":"0x10001000","ts":"1970-01-01T00:00:00+00:00"}\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        stubs = [self._stub("a.c"), self._stub("b.c", "0x10001010")]
        kept = _filter_recently_run(stubs, self._cfg(tmp_path), 24, True)
        assert [s.symbol for s in kept] == ["a.c", "b.c"]

    def test_the_skipped_stubs_are_counted_with_the_window(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from datetime import UTC, datetime

        from rebrew.matching.run import _filter_recently_run

        runs = tmp_path / ".rebrew" / "ga_runs.jsonl"
        runs.parent.mkdir(parents=True)
        stamp = datetime.now(UTC).isoformat()
        runs.write_text(f'{{"target":"T","va":"0x10001000","ts":"{stamp}"}}\n', encoding="utf-8")
        stubs = [self._stub("a.c"), self._stub("b.c", "0x10001010")]
        kept = _filter_recently_run(stubs, self._cfg(tmp_path), 24, False)
        assert [s.symbol for s in kept] == ["b.c"]
        assert "Skipping 1 stub run in the last 24 h" in capsys.readouterr().err

    def test_single_ga_elapsed_is_measured_under_source_date_epoch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """``elapsed_sec`` is a duration, which the wall-clock epoch does not
        fix: under ``SOURCE_DATE_EPOCH`` with no injected clock it is still the
        measured run, never a 0.0 a reader cannot tell from an instant run."""
        from rebrew.matching.run import run_single_ga

        class FakeGA:
            elapsed_sec = 12.34
            stagnant_gens = 0
            restarts = 0
            rng_seed = 7
            pairs_count = 0

            def __init__(self, *a: Any, **k: Any) -> None:
                pass

            def run(self, clock: Any = None) -> tuple[str, float]:
                return ("int f(void) { return 0; }", 0.0)

            def close(self) -> None:
                pass

        monkeypatch.setattr("rebrew.matching.run.BinaryMatchingGA", FakeGA)
        monkeypatch.setattr("rebrew.matching.run._save_solution", lambda *a, **k: None)
        cfg = SimpleNamespace(
            root=tmp_path,
            metadata_dir=tmp_path,
            target_name="T",
            compiler_profile="",
            compile_timeout=60,
            posix_style=False,
        )
        p = SimpleNamespace(
            cfg=cfg,
            seed_src="int f(void) { return 0; }",
            seed_c=tmp_path / "f.c",
            target_bytes=b"\xc3" * 4,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            va_int=0x401000,
            msvc_env=None,
            cc=None,
            target_size=4,
        )

        def _payload() -> dict[str, Any]:
            import json

            run_single_ga(
                p,
                out_dir=str(tmp_path / "out"),
                generations=1,
                pop_size=4,
                jobs=1,
                compare_obj=False,
                lib=None,
                ldflags=None,
                seed=7,
                json_output=True,
                extra_seed=None,
                no_seed=True,
            )
            out = capsys.readouterr().out
            return json.loads(out.strip().splitlines()[-1])

        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        assert _payload()["elapsed_sec"] == 12.34
        monkeypatch.delenv("SOURCE_DATE_EPOCH")
        assert _payload()["elapsed_sec"] == 12.34

    def test_parallel_solutions_are_banked_per_stub_without_reflush(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        stubs = [self._stub(f"f{i}.c", f"0x1000{i:04x}") for i in range(1, 4)]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)
        finished = [threading.Event() for _ in stubs]

        def _fake_ga(stub, cfg, gens, pop, jobs, timeout, seeds, solutions_out=None, **_kw):
            # Block so banking order is the opposite of stub order.
            # Events, not a sleep gap: a tied gap leaves the property
            # untested rather than failing.
            i = int(stub.symbol[1])
            if i < 3:
                assert finished[i].wait(timeout=10), (
                    f"stub {i} ran before stub {i + 1} finished: the stubs were not run in parallel"
                )
            if solutions_out is not None:
                from rebrew.matcher import SolutionEntry

                solutions_out.append(
                    SolutionEntry(
                        symbol=stub.symbol, cflags="/O2", size=stub.size, source_file=stub.symbol
                    )
                )
            return True, "MATCHED", 0.0, 3, 7

        saved: list[list[str]] = []

        def _save(_root: Path, entries: list[Any], **_kw: Any) -> None:
            saved.append([entry.symbol for entry in entries])
            finished[int(entries[0].symbol[1]) - 1].set()

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        monkeypatch.setattr("rebrew.matcher.record_ga_run", lambda root, **kw: None)
        monkeypatch.setattr("rebrew.matcher.save_solutions", _save)
        matched, failed = self._run(self._cfg(tmp_path), jobs=3, json_output=True)
        assert (matched, failed) == (3, 0)
        # Each win is banked as its stub finishes (completion order), and
        # the end-of-batch flush must not re-save banked entries: a
        # re-append duplicates log lines.  Durability beats log line order;
        # record dedup is content-based, so same-seed replay is unaffected.
        assert saved == [["f3.c"], ["f2.c"], ["f1.c"]]
        assert sorted(sym for call in saved for sym in call) == ["f1.c", "f2.c", "f3.c"]

    def test_interrupted_batch_keeps_banked_wins(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A Ctrl+C mid-batch must not lose earlier wins.

        Wins used to be held in memory until every stub finished, so an
        interrupt (or power loss) in a multi-hour batch discarded every
        match found so far.  Each stub's win and run record are now fsynced
        as the stub returns.
        """
        from rebrew.matcher.solutions import iter_ga_runs, load_solutions

        stubs = [self._stub(f"f{i}.c", f"0x1000{i:04x}") for i in range(1, 4)]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)

        def _fake_ga(stub, cfg, gens, pop, jobs, timeout, seeds, solutions_out=None, **_kw):
            if solutions_out is not None:
                from rebrew.matcher import SolutionEntry

                solutions_out.append(
                    SolutionEntry(
                        symbol=stub.symbol, cflags="/O2", size=stub.size, source_file=stub.symbol
                    )
                )
            if stub.symbol == "f2.c":
                raise KeyboardInterrupt
            return True, "MATCHED", 0.0, 3, 7

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        with pytest.raises(KeyboardInterrupt):
            self._run(self._cfg(tmp_path), jobs=1, json_output=True)
        assert [e.symbol for e in load_solutions(tmp_path)] == ["f1.c"]
        assert [r["symbol"] for r in iter_ga_runs(tmp_path, target="T")] == ["f1.c"]

    def test_failed_run_record_and_solution_flush_surface_on_console(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """Persistence of a matched stub must not fail log-only.

        ``record_ga_run`` feeds ``--skip-recent`` and ``save_solutions``
        feeds ``--seed-solved``; a write failure there used to surface only
        as a ``log.warning`` while the run reported its matches cleanly, so
        the next batch re-ran hours of GA with no visible cause.  The batch
        driver now names the failure (and its cause) on the console while
        keeping the matched counts.
        """
        stubs = [self._stub("f1.c")]
        monkeypatch.setattr("rebrew.matching.run.find_all_stubs", lambda *a, **k: stubs)

        def _fake_ga(stub, cfg, gens, pop, jobs, timeout, seeds, solutions_out=None, **_kw):
            if solutions_out is not None:
                from rebrew.matcher import SolutionEntry

                solutions_out.append(
                    SolutionEntry(
                        symbol=stub.symbol, cflags="/O2", size=stub.size, source_file=stub.symbol
                    )
                )
            return True, "MATCHED", 0.0, 3, 7

        def _boom(*_a: Any, **_k: Any) -> None:
            raise OSError("disk full")

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        monkeypatch.setattr("rebrew.matcher.record_ga_run", _boom)
        monkeypatch.setattr("rebrew.matcher.save_solutions", _boom)
        matched, failed = self._run(self._cfg(tmp_path), json_output=False)
        assert (matched, failed) == (1, 0)
        err = capsys.readouterr().err
        assert "GA run record failed for f1.c" in err
        assert "disk full" in err
        assert "batch solution save failed" in err


class TestUpdateStubToMatched:
    """The GA's stub→matched source splice must target the stub's OWN block."""

    def _stub(self, va: str) -> StubInfo:
        return StubInfo(
            filepath=Path("unused.c"),
            va=va,
            size=10,
            symbol="f",
            cflags="/O2",
            status="STUB",
            module="SERVER",
        )

    def test_splices_second_function_not_first(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.batch import update_stub_to_matched

        f = tmp_path / "multi.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\nint first(void) { return 1; }\n\n/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {"kind": "FUNCTION"},
                "SERVER.0x10002000": {"kind": "FUNCTION"},
            },
            metadata_dir=tmp_path,
        )
        best = "int second(void) { return 42; }\n"
        update_stub_to_matched(f, best, self._stub("0x10002000"), metadata_dir=tmp_path)
        text = f.read_text(encoding="utf-8")
        assert "return 1;" in text  # first function untouched
        assert "return 42;" in text  # second function spliced
        assert "return 2;" not in text
        # STATUS is metadata-owned — no inline STATUS line is written.
        assert "// STATUS" not in text
        from rebrew.metadata.functions import get_entry

        entry = get_entry(tmp_path, 0x10002000, module="SERVER")
        assert entry.get("status") == "RELOC"

    def test_splices_from_a_whole_file_champion(self, tmp_path: Path) -> None:
        """The GA mutates and returns the whole source file; the stub's definition is taken
        from it by name, siblings left as the source has them (D-engines10-1208)."""
        from rebrew.matching.batch import update_stub_to_matched
        from rebrew.metadata.functions import get_entry

        f = tmp_path / "multi.c"
        source = (
            "/* ADDRESS: SERVER 0x10001000 */\nint first(void) { return 1; }\n\n"
            "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n"
        )
        write_source(
            f,
            source,
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {"kind": "FUNCTION", "status": "RELOC"},
                "SERVER.0x10002000": {"kind": "FUNCTION", "status": "STUB"},
            },
            metadata_dir=tmp_path,
        )
        champion = f.read_text(encoding="utf-8").replace("return 2;", "return 42;")
        champion = champion.replace("return 1;", "return 7;")  # a sibling mutated too
        assert update_stub_to_matched(f, champion, self._stub("0x10002000"), metadata_dir=tmp_path)
        text = f.read_text(encoding="utf-8")
        assert "return 42;" in text and "return 1;" in text and "return 7;" not in text
        assert get_entry(tmp_path, 0x10002000, module="SERVER")["status"] == "RELOC"

    @pytest.mark.parametrize("operator", ["optimize", "check_stack", "auto_inline", "intrinsic"])
    def test_a_match_that_depends_on_a_pragma_outside_the_function_is_not_promoted(
        self, tmp_path: Path, operator: str
    ) -> None:
        """The confirmation compiled the champion with its ``#pragma``; the splice copies the
        definition only, so promoting it would record RELOC for a source that no longer
        compiles to the target (D-engines10-1211)."""
        import random

        from rebrew.matcher.mutations import pragmas
        from rebrew.matcher.mutations.basic import split_preamble_body
        from rebrew.matching.batch import update_stub_to_matched
        from rebrew.metadata.functions import get_entry

        f = tmp_path / "one.c"
        seed = "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n"
        write_source(
            f,
            seed,
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION", "status": "STUB"}},
            metadata_dir=tmp_path,
        )
        mutate = {
            "optimize": pragmas.mut_add_optimize_pragma,
            "check_stack": pragmas.mut_toggle_check_stack_pragma,
            "auto_inline": pragmas.mut_add_auto_inline_pragma,
            "intrinsic": pragmas.mut_add_intrinsic_pragma,
        }[operator]
        preamble, body = split_preamble_body(f.read_text(encoding="utf-8"))
        new_body = mutate(body, random.Random(1))
        assert new_body is not None and "#pragma" in new_body
        champion = (preamble + "\n" + new_body if preamble else new_body).replace(
            "return 2;", "return 42;"
        )
        before = f.read_bytes()
        assert not update_stub_to_matched(
            f, champion, self._stub("0x10002000"), metadata_dir=tmp_path
        )
        assert f.read_bytes() == before
        assert get_entry(tmp_path, 0x10002000, module="SERVER")["status"] == "STUB"

    def test_siblings_after_target_preserved(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The splice must not drop functions that FOLLOW the stub's block
        (header + best_src truncated everything after the stub)."""
        from rebrew.matching.batch import update_stub_to_matched

        f = tmp_path / "multi.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\nint first(void) { return 1; }\n\n/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n\n/* ADDRESS: SERVER 0x10003000 */\nint third(void) { return 3; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {"kind": "FUNCTION"},
                "SERVER.0x10002000": {"kind": "FUNCTION"},
                "SERVER.0x10003000": {"kind": "FUNCTION"},
            },
            metadata_dir=tmp_path,
        )
        best = "int second(void) { return 42; }\n"
        update_stub_to_matched(f, best, self._stub("0x10002000"), metadata_dir=tmp_path)
        text = f.read_text(encoding="utf-8")
        assert "return 1;" in text
        assert "return 42;" in text
        assert "return 2;" not in text
        assert "return 3;" in text  # sibling AFTER the target survives
        assert "0x10003000" in text

    def test_promotion_leaves_no_scratch_source_file(self, tmp_path: Path) -> None:
        """The post-write validation .c is staged in the source dir and removed."""
        from rebrew.matching.batch import update_stub_to_matched

        source = tmp_path / "stub.c"
        write_source(
            source,
            "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )
        assert update_stub_to_matched(
            source, "int second(void) { return 42; }\n", self._stub("0x10002000")
        )
        assert sorted(p.name for p in tmp_path.glob("*.c")) == ["stub.c"]

    def test_failed_status_write_restores_the_stub(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A matched body under a STUB status is a demotion waiting to happen."""
        from rebrew.matching.batch import update_stub_to_matched

        source = tmp_path / "stub.c"
        original = SourceFixture(
            "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n",
            {"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )
        write_source(
            source,
            original,
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )

        def _fail(*_a: Any, **_kw: Any) -> None:
            raise PermissionError("rebrew-functions.toml is read-only")

        monkeypatch.setattr("rebrew.matching.batch.update_source_status", _fail)
        with pytest.raises(RuntimeError, match="restored to its stub"):
            update_stub_to_matched(
                source, "int second(void) { return 42; }\n", self._stub("0x10002000")
            )
        assert source.read_text(encoding="utf-8") == original

    def test_failed_temp_write_leaves_no_source_file(self, tmp_path: Path) -> None:
        from rebrew.matching.batch import update_stub_to_matched

        source = tmp_path / "stub.c"
        original = SourceFixture(
            "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n",
            {"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )
        write_source(
            source,
            original,
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )
        best = 'int second(void) { return "\ud800"[0]; }\n'

        with pytest.raises(UnicodeEncodeError):
            update_stub_to_matched(source, best, self._stub("0x10002000"))

        assert source.read_text(encoding="utf-8") == original
        assert sorted(p.name for p in tmp_path.iterdir()) == [
            "rebrew-functions.toml",
            "rebrew-functions.toml.lock",
            "stub.c",
        ]

    @pytest.mark.parametrize("phase", ["close", "parse"])
    @pytest.mark.parametrize("failure", [OSError, KeyboardInterrupt])
    def test_temp_validation_cleanup(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        phase: str,
        failure: type[BaseException],
    ) -> None:
        import tempfile

        from rebrew.matching.batch import update_stub_to_matched

        source = tmp_path / "stub.c"
        original = SourceFixture(
            "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n",
            {"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )
        write_source(
            source,
            original,
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )
        temporary_file = tempfile.NamedTemporaryFile
        handles = []

        def _temporary_file(*args: Any, **kwargs: Any) -> Any:
            handle = temporary_file(*args, **kwargs)
            handles.append(handle)
            if phase == "close":
                close = handle.close

                def _close() -> None:
                    close()
                    raise failure("validation interrupted")

                monkeypatch.setattr(handle, "close", _close)
            return handle

        original_parse = __import__(
            "rebrew.metadata.bindings", fromlist=["source_bindings"]
        ).source_bindings

        def _parse(text: str, *args: Any, **kwargs: Any) -> Any:
            if not handles:
                return original_parse(text, *args, **kwargs)
            assert handles[0].closed
            assert text.endswith("return 42; }\n")
            raise failure("validation interrupted")

        monkeypatch.setattr("rebrew.matching.batch.tempfile.NamedTemporaryFile", _temporary_file)
        if phase == "parse":
            monkeypatch.setattr("rebrew.metadata.bindings.source_bindings", _parse)

        with pytest.raises(failure, match="validation interrupted"):
            update_stub_to_matched(
                source, "int second(void) { return 42; }\n", self._stub("0x10002000")
            )

        assert handles[0].closed
        assert source.read_text(encoding="utf-8") == original
        assert sorted(p.name for p in tmp_path.iterdir()) == [
            "rebrew-functions.toml",
            "rebrew-functions.toml.lock",
            "stub.c",
        ]

    def test_bak_preserves_original_across_rerun(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A second splice must not overwrite .c.bak with already-matched body
        (retry after STATUS promotion failed, or another stub in the file)."""
        from rebrew.matching.batch import update_stub_to_matched

        f = tmp_path / "stub.c"
        original = SourceFixture(
            "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n",
            {"SERVER.0x10002000": {"kind": "FUNCTION"}},
        )
        write_source(
            f,
            original,
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        best = "int second(void) { return 42; }\n"
        assert update_stub_to_matched(f, best, self._stub("0x10002000"), metadata_dir=tmp_path)
        bak = tmp_path / "stub.c.bak"
        assert bak.read_text(encoding="utf-8") == original

        # Simulate a retry / second splice: file already matched, bak must stay.
        write_source(
            f,
            original,
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        again = "int second(void) { return 99; }\n"
        assert update_stub_to_matched(f, again, self._stub("0x10002000"), metadata_dir=tmp_path)
        assert bak.read_text(encoding="utf-8") == original
        assert "return 99;" in f.read_text(encoding="utf-8")

    def test_injected_now_pins_promotion_and_cflags_stamps(self, tmp_path: Path) -> None:
        """A replayed match must land identical store bytes.

        The batch driver already injects ``now`` for ``solved_at``/``ts``; the
        metadata STATUS/CFLAGS writes it drives must take the same instant
        instead of reading the wall clock per write.
        """
        from datetime import UTC, datetime

        from rebrew.matching.batch import update_cflags_annotation, update_stub_to_matched
        from rebrew.metadata.functions import get_entry

        instant = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        f = tmp_path / "stub.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10002000 */\nint second(void) { return 2; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10002000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        assert update_stub_to_matched(
            f,
            "int second(void) { return 42; }\n",
            self._stub("0x10002000"),
            metadata_dir=tmp_path,
            now=instant,
        )
        entry = get_entry(tmp_path, 0x10002000, module="SERVER")
        assert entry["status"] == "RELOC"
        assert entry["updated_at"] == "2026-01-02T03:04:05+00:00"
        assert entry["updated_by"] == "match"

        assert update_cflags_annotation(
            f, "/O1 /Gz", metadata_dir=tmp_path, module="SERVER", va=0x10002000, now=instant
        )
        entry = get_entry(tmp_path, 0x10002000, module="SERVER")
        assert entry["cflags"] == "/O1 /Gz"
        assert entry["updated_at"] == "2026-01-02T03:04:05+00:00"


class TestFlagSweepMatchValidation:
    """A flag-sweep "exact" is reloc-masked only — the batch driver must
    confirm it against the symbol catalog (compile_and_compare) before
    promoting EXACT/RELOC."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path / "src" / "T",
            target_name="T",
            ignored_symbols=[],
            metadata_dir=tmp_path,
            image_base=0x10000000,
            dll_exports={},
            target_binary=tmp_path / "test.dll",
            all_targets=["T"],
            source_ext=".c",
            base_cflags="",
        )

    def test_unconfirmed_sweep_exact_not_promoted(self, tmp_path, monkeypatch) -> None:
        """The sweep reports score 0 (reloc-masked) but the authoritative
        compile-and-compare rejects it (wrong callee) — STATUS must NOT be
        promoted and no solution saved."""
        from rebrew.matching.run import _run_batch_flag_sweep

        cfg = self._cfg(tmp_path)
        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True, exist_ok=True)
        f = src_dir / "near.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\n\nint near(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
        )
        stub = StubInfo(
            filepath=f,
            va="0x10001000",
            size=64,
            symbol="near",
            cflags="/O2",
            status="NEAR_MATCHING",
            module="SERVER",
        )

        def _fake_sweep(stub, cfg, tier="targeted", jobs=1, **_kw):
            return 0.0, "/O1", [(0.0, "/O1")]  # reloc-masked exact

        def _fake_compare(cfg, source, symbol, target_bytes, cflags, **kw):
            from rebrew.compiler.compile import CompareResult

            return CompareResult(
                matched=False,
                status="NEAR_MATCHING",
                match_percent=60.0,
                delta=4,
                obj_bytes=b"\x90" * 64,
                reloc_offsets=[],
                message="NEAR_MATCHING: wrong callee (reloc target mismatch)",
            )

        monkeypatch.setattr("rebrew.matching.run.run_flag_sweep", _fake_sweep)
        monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", _fake_compare)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"\x90" * 64
        )
        calls: list[str] = []
        monkeypatch.setattr(
            "rebrew.metadata.functions.update_source_status", lambda *a, **k: calls.append("status")
        )
        monkeypatch.setattr("rebrew.verify.cache.patch_verify_cache_entries", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.matcher.save_solutions", lambda *a, **k: None)
        # Stub out the CFLAGS write to isolate promotion behavior.
        monkeypatch.setattr("rebrew.matching.run.update_cflags_annotation", lambda *a, **k: True)

        exact, not_exact = _run_batch_flag_sweep(
            [stub],
            cfg,
            "targeted",
            1,
            fix_cflags=True,
            json_output=True,
            mode_label="sweep",
            name_to_va={"near": 0x10001000},
        )
        assert exact == 0
        assert calls == []  # never promoted

    def test_confirmed_sweep_exact_promoted(self, tmp_path, monkeypatch) -> None:
        """The authoritative compare confirms the reloc-masked exact — the
        promotion proceeds as before."""
        from rebrew.matching.run import _run_batch_flag_sweep

        cfg = self._cfg(tmp_path)
        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True, exist_ok=True)
        f = src_dir / "near.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\n\nint near(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
        )
        stub = StubInfo(
            filepath=f,
            va="0x10001000",
            size=64,
            symbol="near",
            cflags="/O2",
            status="NEAR_MATCHING",
            module="SERVER",
        )

        def _fake_sweep(stub, cfg, tier="targeted", jobs=1, **_kw):
            return 0.0, "/O1", [(0.0, "/O1")]

        def _fake_compare(cfg, source, symbol, target_bytes, cflags, **kw):
            from rebrew.compiler.compile import CompareResult

            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\x90" * 64,
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        monkeypatch.setattr("rebrew.matching.run.run_flag_sweep", _fake_sweep)
        monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", _fake_compare)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"\x90" * 64
        )
        calls: list[str] = []
        monkeypatch.setattr(
            "rebrew.metadata.functions.update_source_status", lambda *a, **k: calls.append("status")
        )
        monkeypatch.setattr("rebrew.verify.cache.patch_verify_cache_entries", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.matcher.save_solutions", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.matching.run.update_cflags_annotation", lambda *a, **k: True)

        exact, not_exact = _run_batch_flag_sweep(
            [stub],
            cfg,
            "targeted",
            1,
            fix_cflags=True,
            json_output=True,
            mode_label="sweep",
            name_to_va={"near": 0x10001000},
        )
        assert exact == 1
        assert calls == ["status"]  # promoted

    def test_confirmed_reloc_promoted_as_reloc(self, tmp_path, monkeypatch) -> None:
        """A RELOC compare is a match but not EXACT: STATUS and the verify
        cache record RELOC."""
        from rebrew.compiler.compile import CompareResult
        from rebrew.matching.run import _run_batch_flag_sweep

        cfg = self._cfg(tmp_path)
        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True, exist_ok=True)
        f = src_dir / "near.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\n\nint near(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
        )
        stub = StubInfo(
            filepath=f,
            va="0x10001000",
            size=64,
            symbol="near",
            cflags="/O2",
            status="NEAR_MATCHING",
            module="SERVER",
        )
        reloc = CompareResult(
            matched=True,
            status="RELOC",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x90" * 64,
            reloc_offsets=[],
            message="RELOC-NORMALIZED MATCH",
        )
        monkeypatch.setattr(
            "rebrew.matching.run.run_flag_sweep", lambda *a, **k: (0.0, "/O1", [(0.0, "/O1")])
        )
        monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", lambda *a, **k: reloc)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"\x90" * 64
        )
        statuses: list[str] = []
        monkeypatch.setattr(
            "rebrew.metadata.functions.update_source_status",
            lambda _dir, status, **k: statuses.append(status) or True,
        )
        patched: list[dict[str, Any]] = []
        monkeypatch.setattr(
            "rebrew.verify.cache.patch_verify_cache_entries",
            lambda _cfg, rows: patched.extend(rows),
        )
        monkeypatch.setattr("rebrew.matcher.save_solutions", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.matching.run.update_cflags_annotation", lambda *a, **k: True)

        _run_batch_flag_sweep(
            [stub],
            cfg,
            "targeted",
            1,
            fix_cflags=True,
            json_output=True,
            mode_label="sweep",
            name_to_va={"near": 0x10001000},
        )
        assert statuses == ["RELOC"]
        assert [row["status"] for row in patched] == ["RELOC"]

    def test_unvalidated_sweep_exact_still_counted(self, tmp_path, monkeypatch) -> None:
        """Without --fix-cflags no authoritative re-verify runs, so the
        batch must report the sweep's exact rows instead of `exact: 0` and
        exiting 1 (a false red for CI)."""
        from rebrew.matching.run import _run_batch_flag_sweep

        cfg = self._cfg(tmp_path)
        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True, exist_ok=True)
        f = src_dir / "near.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\n\nint near(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION"}},
        )
        stub = StubInfo(
            filepath=f,
            va="0x10001000",
            size=64,
            symbol="near",
            cflags="/O2",
            status="NEAR_MATCHING",
            module="SERVER",
        )

        monkeypatch.setattr(
            "rebrew.matching.run.run_flag_sweep", lambda *a, **k: (0.0, "/O1", [(0.0, "/O1")])
        )
        calls: list[str] = []
        monkeypatch.setattr(
            "rebrew.metadata.functions.update_source_status", lambda *a, **k: calls.append("status")
        )
        monkeypatch.setattr("rebrew.verify.cache.patch_verify_cache_entries", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.matcher.save_solutions", lambda *a, **k: None)

        exact, not_exact = _run_batch_flag_sweep(
            [stub],
            cfg,
            "targeted",
            1,
            fix_cflags=False,
            json_output=True,
            mode_label="sweep",
            name_to_va={"near": 0x10001000},
        )
        assert exact == 1
        assert not_exact == 0
        assert calls == []  # nothing promoted without --fix-cflags

    def test_interrupted_sweep_keeps_banked_solution(self, tmp_path, monkeypatch) -> None:
        """A Ctrl+C mid-sweep must not lose an earlier confirmed solution."""
        from rebrew.matcher.solutions import load_solutions
        from rebrew.matching.run import _run_batch_flag_sweep

        cfg = self._cfg(tmp_path)
        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True, exist_ok=True)
        stubs = []
        for i, name in enumerate(("near", "other")):
            va = f"0x1000100{i}"
            f = src_dir / f"{name}.c"
            write_source(
                f,
                f"/* ADDRESS: SERVER {va} */\n\nint {name}(void) {{ return 0; }}\n",
                encoding="utf-8",
                metadata_fields={f"SERVER.{va}": {"kind": "FUNCTION"}},
            )
            stubs.append(
                StubInfo(
                    filepath=f,
                    va=va,
                    size=64,
                    symbol=name,
                    cflags="/O2",
                    status="NEAR_MATCHING",
                    module="SERVER",
                )
            )

        def _sweep(stub, cfg, tier="targeted", jobs=1, **_kw):
            return 0.0, "/O1", [(0.0, "/O1")]

        def _compare(cfg, source, symbol, target_bytes, cflags, **kw):
            from rebrew.compiler.compile import CompareResult

            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\x90" * 64,
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        def _sweep_then_crash(stub, *a, **k):
            if stub.symbol == "other":
                raise KeyboardInterrupt
            return _sweep(stub, *a, **k)

        monkeypatch.setattr("rebrew.matching.run.run_flag_sweep", _sweep_then_crash)
        monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", _compare)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_raw_bytes", lambda *a, **k: b"\x90" * 64
        )
        monkeypatch.setattr("rebrew.metadata.functions.update_source_status", lambda *a, **k: True)
        monkeypatch.setattr("rebrew.verify.cache.patch_verify_cache_entries", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.matching.run.update_cflags_annotation", lambda *a, **k: True)

        with pytest.raises(KeyboardInterrupt):
            _run_batch_flag_sweep(
                stubs,
                cfg,
                "targeted",
                1,
                fix_cflags=True,
                json_output=True,
                mode_label="sweep",
                name_to_va={"near": 0x10001000, "other": 0x10001001},
            )
        assert [e.symbol for e in load_solutions(tmp_path)] == ["near"]


class TestFindSizeMismatch:
    """SIZE_MISMATCH functions were unreachable by any batch mode — the GA
    could only target STUBs (--all), NEAR_MATCHING (--improve/--near-miss).
    --size-mismatch closes that gap."""

    def _write(self, tmp_path: Path, name: str, va: str, status: str) -> Path:
        from rebrew.metadata.functions import load_metadata, save_metadata

        f = tmp_path / name
        write_source(
            f,
            f"/* ADDRESS: SERVER {va} */\nint f(void) {{ return 0; }}\n",
            metadata_fields={f"SERVER.{va}": {"size": 64}},
            metadata_dir=tmp_path,
        )
        data = dict(load_metadata(tmp_path))
        data[("SERVER", int(va, 16))] = {**data.get(("SERVER", int(va, 16)), {}), "status": status}
        save_metadata(tmp_path, data)
        return f

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            ignored_symbols=[],
            target_name="T",
            source_ext=".c",
        )

    def test_finds_only_size_mismatch(self, tmp_path: Path) -> None:
        from rebrew.matching.batch import find_size_mismatch

        self._write(tmp_path, "sm.c", "0x10001000", "SIZE_MISMATCH")
        self._write(tmp_path, "stub.c", "0x10002000", "STUB")
        self._write(tmp_path, "near.c", "0x10003000", "NEAR_MATCHING")
        stubs = find_size_mismatch(tmp_path, cfg=self._cfg(tmp_path))
        assert [s.va for s in stubs] == ["0x10001000"]

    def test_run_all_size_mismatch_mode(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matching.batch import find_size_mismatch
        from rebrew.matching.cli import run_all

        real_find = find_size_mismatch
        self._write(tmp_path, "sm.c", "0x10001000", "SIZE_MISMATCH")
        seen: list[str] = []

        def _fake_find(*a: Any, **k: Any) -> list[Any]:
            stubs = real_find(tmp_path, cfg=self._cfg(tmp_path))
            seen.extend(s.va for s in stubs)
            return stubs

        monkeypatch.setattr("rebrew.matching.run.find_size_mismatch", _fake_find)

        def _fake_ga(*a: Any, **k: Any) -> tuple[bool, str, float, int, int | None]:
            return False, "best_score=5.00", 5.0, 3, None

        monkeypatch.setattr("rebrew.matching.run._run_one_stub_ga", _fake_ga)
        monkeypatch.setattr("rebrew.matcher.record_ga_run", lambda *a, **k: None)

        cfg = self._cfg(tmp_path)
        run_all(
            cfg,
            jobs=1,
            generations=1,
            pop_size=4,
            timeout_min=5,
            dry_run=False,
            min_size=0,
            max_size=None,
            filter_str="",
            near_miss=False,
            improve=False,
            threshold=10,
            flag_sweep=False,
            fix_cflags=False,
            max_stubs=0,
            seed_from_solved=False,
            json_output=True,
            tier="targeted",
            size_mismatch=True,
        )
        assert seen == ["0x10001000"]


# ---------------------------------------------------------------------------
# resolve_build_params — VA-targeted annotation selection in multi-function
# files (workflow: `rebrew diff 0x<va>` must diff THAT function, not the
# first one in the file)
# ---------------------------------------------------------------------------


class TestResolveBuildParamsVATargeting:
    """Regression: diff/match/prove invoked by VA on a multi-function file
    selected the FIRST annotation (wrong function) when --symbol was absent,
    producing a false 'perfect match' for the wrong bytes."""

    def _cfg(self, tmp_path: Path, src_dir: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=src_dir,
            root=tmp_path,
            target_name="T",
            module="T",
            metadata_dir=tmp_path,
            image_base=0x10000000,
            compiler_command="wine CL.EXE",
            base_cflags="/O2",
            compiler_includes="inc",
            compiler_libs="lib",
            target_binary=tmp_path / "t.dll",
            cflags="/O2 /Gd",
            default_jobs=1,
        )

    def test_va_no_match_errors(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A requested VA the resolved file does not annotate must error, not
        silently fall back to the first annotation (wrong-function diff)."""
        import typer

        from rebrew.matching.cli import resolve_build_params

        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True)
        multi = src_dir / "multi.c"
        write_source(
            multi,
            "/* ADDRESS: T 0x10001000 */\n\nvoid exit_handler(void) { return; }\n",
            encoding="utf-8",
            metadata_fields={"T.0x10001000": {"kind": "FUNCTION", "size": 8}},
        )
        cfg = self._cfg(tmp_path, src_dir)
        with pytest.raises(typer.Exit) as exc:
            resolve_build_params(
                cfg,
                str(multi),
                None,
                None,
                None,
                None,
                "0x1000a010",  # not annotated in multi.c
                None,
                False,
                False,
            )
        assert exc.value.exit_code == 2
        assert "No annotation for VA 0x1000a010" in exc.value.message  # type: ignore[attr-defined]

    def test_va_no_match_allowed_with_symbol(self, tmp_path: Path, monkeypatch: Any) -> None:
        """An explicit --symbol is a deliberate override — VA mismatch is allowed."""
        from rebrew.matching.cli import resolve_build_params

        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True)
        multi = src_dir / "multi.c"
        write_source(
            multi,
            "/* ADDRESS: T 0x10001000 */\n\nvoid exit_handler(void) { return; }\n",
            encoding="utf-8",
            metadata_fields={"T.0x10001000": {"kind": "FUNCTION", "size": 8}},
        )
        cfg = self._cfg(tmp_path, src_dir)
        monkeypatch.setattr("rebrew.matching.sweep.extract_raw_bytes", lambda *a, **k: b"\x90" * 8)
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_compiler_env",
            lambda cfg: ("wine CL.EXE", "inc", {"WINEDEBUG": "-all"}, None),
        )
        params = resolve_build_params(
            cfg,
            str(multi),
            None,
            None,
            None,
            "_exit_handler",
            "0x1000a010",  # mismatch, but symbol is explicit
            None,
            False,
            False,
        )
        assert params.symbol == "_exit_handler"

    def test_global_before_function_is_not_selected(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matching.cli import resolve_build_params

        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True)
        source = src_dir / "mixed.c"
        write_source(
            source,
            "/* ADDRESS: T 0x10002000 */\nint counter;\n/* ADDRESS: T 0x10001000 */\n\nvoid run(void) {}\n",
            metadata_fields={
                "T.0x10002000": {"kind": "GLOBAL"},
                "T.0x10001000": {"kind": "FUNCTION", "size": 8},
            },
        )
        monkeypatch.setattr("rebrew.matching.sweep.extract_raw_bytes", lambda *a, **k: b"\x90" * 8)
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_compiler_env",
            lambda cfg: ("wine CL.EXE", "inc", {}, None),
        )
        params = resolve_build_params(
            self._cfg(tmp_path, src_dir),
            str(source),
            None,
            None,
            None,
            None,
            None,
            None,
            False,
            False,
        )
        assert params.symbol == "_run"
        assert params.va_int == 0x10001000
        assert params.target_size == 8

    def test_selected_function_cflags_not_first_block(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Per-function CFLAGS must come from the SELECTED annotation, not the
        file's first block: ``read_function_fields`` returns only annos[0], so
        a `--symbol`-targeted GA compiled with the wrong flags."""
        from rebrew.matching.cli import resolve_build_params

        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True)
        multi = src_dir / "multi.c"
        write_source(
            multi,
            "/* ADDRESS: T 0x10001000 */\n\n\nvoid exit_handler(void) { return; }\n\n/* ADDRESS: T 0x1000a010 */\n\n\nvoid cleanup(void) { return; }\n",
            encoding="utf-8",
            metadata_fields={
                "T.0x10001000": {"kind": "FUNCTION", "size": 8, "cflags": "/O2"},
                "T.0x1000a010": {"kind": "FUNCTION", "size": 112, "cflags": "/Od"},
            },
        )
        cfg = self._cfg(tmp_path, src_dir)
        cfg.base_cflags = ""  # isolate the per-function flags from the project base
        monkeypatch.setattr(
            "rebrew.matching.sweep.extract_raw_bytes", lambda *a, **k: b"\x90" * 112
        )
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_compiler_env",
            lambda cfg: ("wine CL.EXE", "inc", {"WINEDEBUG": "-all"}, None),
        )
        params = resolve_build_params(
            cfg, str(multi), None, None, None, "_cleanup", "0x1000a010", None, False, False
        )
        assert "/Od" in params.cflags
        assert "/O2" not in params.cflags

    def test_selected_function_size_not_first_block(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Per-function SIZE must come from the SELECTED annotation, not the
        file's first block: a VA-targeted sibling with no SIZE must fail
        rather than extract the first function's byte span."""
        import typer

        from rebrew.matching.cli import resolve_build_params

        src_dir = tmp_path / "src" / "T"
        src_dir.mkdir(parents=True)
        multi = src_dir / "multi.c"
        write_source(
            multi,
            "/* ADDRESS: T 0x10001000 */\n\nvoid exit_handler(void) { return; }\n\n/* ADDRESS: T 0x1000a010 */\nvoid cleanup(void) { return; }\n",
            encoding="utf-8",
            metadata_fields={
                "T.0x10001000": {"kind": "FUNCTION", "size": 8},
                "T.0x1000a010": {"kind": "FUNCTION"},
            },
        )
        cfg = self._cfg(tmp_path, src_dir)
        extracted: list[tuple[int, int]] = []

        def _capture(path: Any, va: int, size: int) -> bytes:
            extracted.append((va, size))
            return b"\x90" * size

        monkeypatch.setattr("rebrew.matching.sweep.extract_raw_bytes", _capture)
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_compiler_env",
            lambda cfg: ("wine CL.EXE", "inc", {"WINEDEBUG": "-all"}, None),
        )
        with pytest.raises(typer.Exit) as exc_info:
            resolve_build_params(
                cfg, str(multi), None, None, None, "_cleanup", "0x1000a010", None, False, False
            )
        assert exc_info.value.exit_code == 2
        assert extracted == []


class TestMutationFocusWeights:
    """--mutation-focus biases GA mutation selection toward a near-diag
    category (register / equivalent / structural), or auto via the blocker."""

    def test_explicit_category_weights_its_operators(self) -> None:
        from rebrew.compare.near_analysis import mutation_suggestions
        from rebrew.matching.cli import MUTATION_FOCUS_WEIGHT, mutation_focus_weights

        # ``assert weights`` / ``len >= 5`` / ``all(...== 6)`` also pass a
        # truncated register list that dropped half the operators while still
        # scoring the survivors at the focus weight.
        assert mutation_focus_weights("register") == dict.fromkeys(
            mutation_suggestions("register"), MUTATION_FOCUS_WEIGHT
        )

    def test_reloc_returns_none(self) -> None:
        from rebrew.matching.cli import mutation_focus_weights

        assert mutation_focus_weights("reloc") is None

    def test_none_focus_returns_none(self) -> None:
        from rebrew.matching.cli import mutation_focus_weights

        assert mutation_focus_weights(None) is None

    def test_auto_with_blocker(self) -> None:
        from rebrew.compare.near_analysis import mutation_suggestions
        from rebrew.matching.cli import MUTATION_FOCUS_WEIGHT, mutation_focus_weights

        # Presence of ``mut_swap_if_else`` alone also passes a one-op map that
        # dropped every other structural suggestion named by the verdict.
        assert mutation_focus_weights(
            "auto", "NEAR_MATCHING: STRUCTURAL (100% of delta); try: mut_swap_if_else"
        ) == dict.fromkeys(mutation_suggestions("structural"), MUTATION_FOCUS_WEIGHT)

    def test_auto_without_blocker(self) -> None:
        from rebrew.matching.cli import mutation_focus_weights

        assert mutation_focus_weights("auto", None) is None
        assert mutation_focus_weights("auto", "plain blocker text") is None

    def test_weights_match_mutator_names(self) -> None:
        """Every weighted operator must exist in mutator.ALL_MUTATIONS."""
        from rebrew.matcher.mutator import ALL_MUTATIONS
        from rebrew.matching.cli import mutation_focus_weights

        weights = mutation_focus_weights("equivalent")
        # Non-vacuity: an empty weights map (a focus returning {}) passed
        # the loop without checking a single operator name.
        assert weights, "mutation_focus_weights('equivalent') is empty; check would be vacuous"
        defined = {fn.__name__ for fn in ALL_MUTATIONS}
        for op in weights:
            assert op in defined, f"{op} not in ALL_MUTATIONS"


# ---------------------------------------------------------------------------
# GA ceiling for register-only differences
# ---------------------------------------------------------------------------


class TestGaCeiling:
    """The GA exhausts on register-only deltas (not reproducible from portable
    C) — such functions get a GA_CEILING blocker and are excluded from later
    GA batch selectors while staying prove-eligible."""

    def _write_near(self, tmp_path: Path, name: str, va: str) -> Path:
        from rebrew.metadata.functions import load_metadata, save_metadata

        f = tmp_path / name
        write_source(
            f,
            f"/* ADDRESS: SERVER {va} */\nint f(void) {{ return 0; }}\n",
            metadata_fields={f"SERVER.{va}": {"size": 64}},
            metadata_dir=tmp_path,
        )
        data = dict(load_metadata(tmp_path))
        data[("SERVER", int(va, 16))] = {
            **data.get(("SERVER", int(va, 16)), {}),
            "status": "NEAR_MATCHING",
        }
        save_metadata(tmp_path, data)
        return f

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
            module="SERVER",
            ignored_symbols=[],
            target_name="T",
            source_ext=".c",
        )

    def _set_blocker(self, tmp_path: Path, va: int, text: str) -> None:
        from rebrew.metadata.functions import load_metadata, save_metadata

        data = dict(load_metadata(tmp_path))
        data[("SERVER", va)] = {"blocker": text, "status": "NEAR_MATCHING", "size": 64}
        save_metadata(tmp_path, data)

    def test_ceiling_excluded_from_improve_selectors(self, tmp_path: Path) -> None:
        from rebrew.matching.batch import find_all_matching

        self._write_near(tmp_path, "a.c", "0x10001000")
        self._write_near(tmp_path, "b.c", "0x10002000")
        # b.c hits the ceiling; a.c has a plain near-match blocker.
        self._set_blocker(tmp_path, 0x10001000, "NEAR_MATCHING — STRUCTURAL (90% of delta)")
        self._set_blocker(
            tmp_path, 0x10002000, "GA_CEILING: register-only byte delta (effective match)"
        )
        stubs = find_all_matching(tmp_path, cfg=self._cfg(tmp_path))
        # Only a.c survives — the GA_CEILING entry is excluded from further GA.
        assert [s.va for s in stubs] == ["0x10001000"]

    def test_plain_near_matching_still_selected(self, tmp_path: Path) -> None:
        from rebrew.matching.batch import find_all_matching

        self._write_near(tmp_path, "a.c", "0x10001000")
        stubs = find_all_matching(tmp_path, cfg=self._cfg(tmp_path))
        assert [s.va for s in stubs] == ["0x10001000"]

    def test_document_writes_blocker_when_register_only(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A register-only champion after GA exhaustion gets a GA_CEILING
        blocker written through the sanctioned metadata writer."""
        from rebrew.matching.run import _maybe_document_ga_ceiling
        from rebrew.metadata.functions import get_entry

        ga = SimpleNamespace(cs_mode="CS_MODE_32")
        monkeypatch.setattr("rebrew.matching.run._classify_ga_ceiling", lambda *a, **k: "register")
        text = _maybe_document_ga_ceiling(
            self._cfg(tmp_path),
            "SERVER",
            0x10001000,
            b"\x55\x8b\xec",
            ga,
            "int f(void){return 0;}",
            0.42,
            100,
        )
        # ``startswith("GA_CEILING: register-only")`` also passes when the
        # prove hint, generation count, or score are dropped from the store.
        expected = (
            "GA_CEILING: register-only byte delta (effective match), not "
            "byte-reproducible from portable C (compiler register allocation); "
            "GA exhausted 100 generations at best score 0.42; run 'rebrew "
            "prove' for PROVEN"
        )
        assert text == expected
        entry = get_entry(tmp_path, 0x10001000, "SERVER")
        assert (entry or {}).get("blocker") == expected

    def test_single_ga_ceiling_lands_on_the_run_targets_binding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A function anchored in two modules shares one symbol; the blocker
        belongs to the module the GA compared, never to the twin at this VA."""
        from rebrew.matcher.core import EXACT_SCORE_THRESHOLD
        from rebrew.matching.run import run_single_ga
        from rebrew.metadata.functions import load_metadata

        class FakeGA:
            elapsed_sec = 1.0
            stagnant_gens = 0
            restarts = 0
            rng_seed = 7
            pairs_count = 0
            generation = 60

            def __init__(self, *a: Any, **k: Any) -> None:
                pass

            def run(self, clock: Any = None) -> tuple[str, float]:
                return ("int f(void) { return 1; }", EXACT_SCORE_THRESHOLD + 1)

            def close(self) -> None:
                pass

        monkeypatch.setattr("rebrew.matching.run.BinaryMatchingGA", FakeGA)
        monkeypatch.setattr("rebrew.matching.run._classify_ga_ceiling", lambda *a, **k: "register")
        source = tmp_path / "f.c"
        source.write_text(
            "/* ADDRESS: TWIN 0x10002000 */\n/* ADDRESS: SERVER 0x10001000 */\n"
            "int f(void) { return 0; }\n",
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            **vars(self._cfg(tmp_path)), compiler_profile="", compile_timeout=60, posix_style=False
        )
        p = SimpleNamespace(
            cfg=cfg,
            seed_src=source.read_text(encoding="utf-8"),
            seed_c=source,
            target_bytes=b"\xc3" * 4,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            va_int=0x10001000,
            msvc_env=None,
            cc=None,
            target_size=4,
        )
        with pytest.raises(typer.Exit):
            run_single_ga(
                p,
                out_dir=str(tmp_path / "out"),
                generations=60,
                pop_size=4,
                jobs=1,
                compare_obj=False,
                lib=None,
                ldflags=None,
                seed=7,
                json_output=True,
                extra_seed=None,
                no_seed=True,
            )
        capsys.readouterr()
        blockers = {
            key: row["blocker"] for key, row in load_metadata(tmp_path).items() if "blocker" in row
        }
        assert list(blockers) == [("SERVER", 0x10001000)], blockers
        assert blockers[("SERVER", 0x10001000)].startswith("GA_CEILING:")

    def test_document_writes_blocker_when_encoding_only(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """An encoding-only champion is also a GA wall — no C change alters a
        compiler's opcode choice — and the blocker points at the toolchain
        sweep, not just `prove`."""
        from rebrew.matching.run import _maybe_document_ga_ceiling
        from rebrew.metadata.functions import get_entry

        ga = SimpleNamespace(cs_mode="CS_MODE_32")
        monkeypatch.setattr("rebrew.matching.run._classify_ga_ceiling", lambda *a, **k: "encoding")
        text = _maybe_document_ga_ceiling(
            self._cfg(tmp_path),
            "SERVER",
            0x10001000,
            b"\x55\x8b\xec",
            ga,
            "int f(void){return 0;}",
            0.42,
            100,
        )
        expected = (
            "GA_CEILING: encoding-only byte delta (same instructions, different "
            "opcode bytes), so byte identity needs the original compiler build's "
            "encodings, not a C change; GA exhausted 100 generations at best "
            "score 0.42; try 'rebrew match toolchains', or 'rebrew prove' for "
            "PROVEN"
        )
        assert text == expected
        entry = get_entry(tmp_path, 0x10001000, "SERVER")
        assert (entry or {}).get("blocker") == expected

    @pytest.mark.parametrize("kind", ["register", "encoding"])
    def test_the_blocker_names_no_prover_that_cannot_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
    ) -> None:
        """The prover models the x86-32 ABI only."""
        from rebrew.matching.run import _maybe_document_ga_ceiling

        cfg = self._cfg(tmp_path)
        cfg.arch = "x86_64"
        monkeypatch.setattr("rebrew.matching.run._classify_ga_ceiling", lambda *a, **k: kind)
        ga = SimpleNamespace(cs_mode="CS_MODE_64")
        text = _maybe_document_ga_ceiling(
            cfg, "SERVER", 0x10001000, b"\x55", ga, "int f(void){return 0;}", 0.42, 100
        )
        assert text is not None and "prove" not in text and "score 0.42" in text

    def test_injected_now_stamps_the_blocker(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A replayed run's ceiling blocker carries the injected instant, not
        the wall clock — otherwise two replays of one seed write different
        store bytes in ``updated_at``."""
        from datetime import UTC, datetime

        from rebrew.matching.run import _maybe_document_ga_ceiling
        from rebrew.metadata.functions import get_entry

        ga = SimpleNamespace(cs_mode="CS_MODE_32")
        monkeypatch.setattr("rebrew.matching.run._classify_ga_ceiling", lambda *a, **k: "register")
        instant = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)
        text = _maybe_document_ga_ceiling(
            self._cfg(tmp_path),
            "SERVER",
            0x10001000,
            b"\x55\x8b\xec",
            ga,
            "int f(void){return 0;}",
            0.42,
            100,
            now=lambda: instant,
        )
        expected = (
            "GA_CEILING: register-only byte delta (effective match), not "
            "byte-reproducible from portable C (compiler register allocation); "
            "GA exhausted 100 generations at best score 0.42; run 'rebrew "
            "prove' for PROVEN"
        )
        assert text == expected
        entry = get_entry(tmp_path, 0x10001000, "SERVER")
        assert (entry or {}).get("blocker") == expected
        assert (entry or {}).get("updated_at") == instant.isoformat()

    def test_document_never_clobbers_existing_blocker(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew.matching.run import _maybe_document_ga_ceiling

        self._set_blocker(tmp_path, 0x10001000, "user note: investigated")
        ga = SimpleNamespace(cs_mode="CS_MODE_32")
        monkeypatch.setattr("rebrew.matching.run._classify_ga_ceiling", lambda *a, **k: "register")
        text = _maybe_document_ga_ceiling(
            self._cfg(tmp_path),
            "SERVER",
            0x10001000,
            b"\x55\x8b\xec",
            ga,
            "int f(void){return 0;}",
            0.42,
            100,
        )
        assert text is None  # existing blocker preserved

    def test_document_skips_an_addressable_delta(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matching.run import _maybe_document_ga_ceiling

        ga = SimpleNamespace(cs_mode="CS_MODE_32")
        monkeypatch.setattr("rebrew.matching.run._classify_ga_ceiling", lambda *a, **k: None)
        text = _maybe_document_ga_ceiling(
            self._cfg(tmp_path),
            "SERVER",
            0x10001000,
            b"\x55\x8b\xec",
            ga,
            "int f(void){return 0;}",
            0.42,
            100,
        )
        assert text is None

    def test_classify_ga_ceiling_uses_in_memory_code(self, monkeypatch: Any) -> None:
        """The champion's extracted code is classified in memory: the old
        version wrote it to a `.obj` and LIEF failed to parse code bytes as
        COFF, so the ceiling was never documented."""
        from rebrew.matching.run import _classify_ga_ceiling

        class _GA:
            cs_mode = "CS_MODE_32"

            def compile_source(self, src: str, *, use_memo: bool = True) -> Any:
                self.use_memo_seen = use_memo
                from rebrew.matcher.core import BuildResult

                return BuildResult(ok=True, obj_bytes=b"\x8b\xc1", reloc_offsets={0: "_g"})

        seen: dict[str, Any] = {}

        def _fake_analyze(
            target: bytes, code: bytes, relocs: set[int], va: int, **kw: Any
        ) -> dict[str, Any]:
            seen["code"] = code
            seen["relocs"] = relocs
            return {
                "verdict": "NEAR_MATCHING",
                "categories": {"register": {"bytes": 2}, "structural": {"bytes": 0}},
            }

        monkeypatch.setattr("rebrew.compare.near_analysis.analyze", _fake_analyze)
        assert _classify_ga_ceiling(_GA(), "int f(void){return 0;}", b"\x8b\xc3", 0x1000) == (
            "register"
        )
        assert seen["code"] == b"\x8b\xc1"
        assert seen["relocs"] == {0}

    def _classify_with_categories(
        self, monkeypatch: Any, categories: dict[str, dict[str, int]]
    ) -> str | None:
        from rebrew.matching.run import _classify_ga_ceiling

        class _GA:
            cs_mode = "CS_MODE_32"

            def compile_source(self, src: str, *, use_memo: bool = True) -> Any:
                self.use_memo_seen = use_memo
                from rebrew.matcher.core import BuildResult

                return BuildResult(ok=True, obj_bytes=b"\x8b\xc1", reloc_offsets={})

        monkeypatch.setattr(
            "rebrew.compare.near_analysis.analyze",
            lambda *a, **k: {"verdict": "NEAR_MATCHING", "categories": categories},
        )
        return _classify_ga_ceiling(_GA(), "int f(void){return 0;}", b"\x8b\xc3", 0x1000)

    def test_encoding_only_is_a_ceiling(self, monkeypatch: Any) -> None:
        assert self._classify_with_categories(monkeypatch, {"encoding": {"bytes": 4}}) == "encoding"

    def test_encoding_with_structural_bytes_is_not_a_ceiling(self, monkeypatch: Any) -> None:
        assert (
            self._classify_with_categories(
                monkeypatch, {"encoding": {"bytes": 4}, "structural": {"bytes": 2}}
            )
            is None
        )

    def test_encoding_with_equivalent_bytes_is_not_a_ceiling(self, monkeypatch: Any) -> None:
        """An instruction-selection difference is C-fixable, so it clears the
        ceiling even when re-encoded bytes are present."""
        assert (
            self._classify_with_categories(
                monkeypatch, {"encoding": {"bytes": 4}, "equivalent": {"bytes": 2}}
            )
            is None
        )

    def test_classify_ga_ceiling_bypasses_the_stripped_memo(self, monkeypatch: Any) -> None:
        """The champion is the source the GA last scored, so the in-memory
        memo holds it with `obj_bytes` dropped. Reading the memo made the
        classifier see an empty result and report no ceiling; `use_memo=False`
        keeps it reading the code."""
        from rebrew.matcher.core import BuildResult
        from rebrew.matching.run import _classify_ga_ceiling

        stripped = BuildResult(ok=True, obj_bytes=None, reloc_offsets={})
        full = BuildResult(ok=True, obj_bytes=b"\x8b\xc1", reloc_offsets={})

        class _GA:
            cs_mode = "CS_MODE_32"

            def compile_source(self, src: str, *, use_memo: bool = True) -> Any:
                return stripped if use_memo else full

        seen: dict[str, Any] = {}

        def _fake_analyze(
            target: bytes, code: bytes, relocs: set[int], va: int, **kw: Any
        ) -> dict[str, Any]:
            seen["code"] = code
            return {
                "verdict": "NEAR_MATCHING",
                "categories": {"register": {"bytes": 2}, "structural": {"bytes": 0}},
            }

        monkeypatch.setattr("rebrew.compare.near_analysis.analyze", _fake_analyze)
        assert _classify_ga_ceiling(_GA(), "int f(void){return 0;}", b"\x8b\xc3", 0x1000) == (
            "register"
        )
        assert seen["code"] == b"\x8b\xc1"

    def test_classify_ga_ceiling_failure_warns_not_debug_only(
        self, monkeypatch: Any, caplog: Any
    ) -> None:
        """A classification failure drops ceiling documentation; it must warn."""
        import logging

        from rebrew.matching.run import _classify_ga_ceiling

        class _GA:
            cs_mode = "CS_MODE_32"

            def compile_source(self, src: str, *, use_memo: bool = True) -> Any:
                raise RuntimeError("compile cache exploded")

        with caplog.at_level(logging.WARNING, logger="rebrew.matching.run"):
            assert (
                _classify_ga_ceiling(_GA(), "int f(void){return 0;}", b"\x8b\xc3", 0x1000) is None
            )
        assert any("ceiling classification failed" in r.message for r in caplog.records)

    def test_compile_source_use_memo_false_rebuilds_stripped_entry(self, monkeypatch: Any) -> None:
        """`use_memo=False` skips the memo in both directions: a consumer that
        needs the code bytes must not be handed a stripped entry, and its
        rebuild must not overwrite the memoized result either."""
        from rebrew.matcher.core import BuildResult
        from rebrew.matching.ga import BinaryMatchingGA

        engine = BinaryMatchingGA.__new__(BinaryMatchingGA)
        engine.compare_obj = True
        engine.cl_cmd = ["cl"]
        engine.inc_dir = "inc"
        engine.cflags = []
        engine.symbol = "f"
        engine.env = {}
        engine.compile_cache = None
        engine.compile_timeout = 1
        engine.extra_include_dirs = []
        engine.profile = ""
        engine.cfg = None
        engine.collect_pairs_path = None
        engine._memo_lock = __import__("threading").Lock()
        engine._memo_max = 16
        engine.cache = {}
        engine._fitness_memo = {}
        engine._cache_key = lambda src: "k"  # type: ignore[method-assign]

        # The GA scored this source and stripped its bytes before memoizing.
        engine.cache["k"] = BuildResult(ok=True, obj_bytes=None, reloc_offsets={})

        built: list[str] = []

        def _fake_build(src: str, *a: Any, **kw: Any) -> BuildResult:
            built.append(src)
            return BuildResult(ok=True, obj_bytes=b"\x90", reloc_offsets={})

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        res = engine.compile_source("int f(void){return 0;}", use_memo=False)
        assert res.obj_bytes == b"\x90"
        assert built == ["int f(void){return 0;}"]
        # The memoized (stripped) entry is left alone.
        assert engine.cache["k"].obj_bytes is None
        # The default path still takes the warm hit and skips the build.
        warm = engine.compile_source("int f(void){return 0;}")
        assert warm.obj_bytes is None
        assert len(built) == 1


class TestLiveMutationFocus:
    """--mutation-focus auto falls back to a live near-diag classification
    when no verdict BLOCKER exists — the GA's first generations already
    sample the delta's category operators."""

    def _params(self, tmp_path: Path) -> SimpleNamespace:
        from rebrew.config import ProjectConfig

        return SimpleNamespace(
            seed_c=tmp_path / "f.c",
            seed_src="int f(void) { return 0; }",
            cl="cl.exe",
            inc=tmp_path,
            cflags="/O2",
            symbol="f",
            target_bytes=b"\x55\x8b\xec\x83\xec\x08\x5d\xc3",
            va_int=0x1000,
            msvc_env=None,
            cc=None,
            cfg=ProjectConfig(root=tmp_path),
        )

    def _fake_build(self, obj: bytes, ok: bool = True):
        from rebrew.matcher.core import BuildResult

        return BuildResult(ok=ok, obj_bytes=obj, reloc_offsets={0x2: "sym"})

    def test_weights_from_live_verdict(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matching.cli import live_mutation_weights

        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: self._fake_build(b"\x55\x8b\xec"),
        )
        monkeypatch.setattr(
            "rebrew.compare.near_analysis.analyze",
            lambda *a, **k: {"mutations": ["mut_reorder_register_vars", "mut_inject_dummy_var"]},
        )
        weights = live_mutation_weights(self._params(tmp_path))
        assert weights == {
            "mut_reorder_register_vars": 6.0,
            "mut_inject_dummy_var": 6.0,
        }

    def test_shares_the_ga_compile_seam(self, tmp_path: Path, monkeypatch: Any) -> None:
        """The live classification compiles through the same module binding
        as `BinaryMatchingGA.compile_source`, so one substituted compile
        covers every compile `rebrew match` makes and a simulated GA never
        reaches for a real compiler."""
        from rebrew.matcher import compiler as compile_seam
        from rebrew.matching.cli import live_mutation_weights

        assert compile_seam.build_candidate_obj_only is not None
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: self._fake_build(b"\x55\x8b\xec"),
        )
        monkeypatch.setattr(
            "rebrew.compare.near_analysis.analyze",
            lambda *a, **k: {"mutations": ["mut_inject_dummy_var"]},
        )
        assert live_mutation_weights(self._params(tmp_path)) == {"mut_inject_dummy_var": 6.0}

    def test_no_mutations_returns_none(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matching.cli import live_mutation_weights

        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: self._fake_build(b"\x55\x8b\xec"),
        )
        monkeypatch.setattr(
            "rebrew.compare.near_analysis.analyze", lambda *a, **k: {"mutations": []}
        )
        assert live_mutation_weights(self._params(tmp_path)) is None

    def test_compile_failure_returns_none(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.matching.cli import live_mutation_weights

        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: self._fake_build(None, ok=False),
        )
        assert live_mutation_weights(self._params(tmp_path)) is None

    def test_replay_clock_raises_per_compile_timeout(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A virtual clock signals replay: the seed compile must carry the
        raised bound (``timeout`` + docker ``timeout_override``) like the GA
        candidates, so a slow replay machine cannot flip the live weights
        to ``None`` (uniform sampling) by wall-clock speed. Without a clock
        the cfg bound stands and no override is forced."""
        from rebrew.config.constants import MAX_COMPILE_TIMEOUT
        from rebrew.matching.cli import live_mutation_weights

        seen: list[dict[str, Any]] = []

        def _fake(*a: Any, **k: Any) -> Any:
            seen.append(k)
            return self._fake_build(b"\x55\x8b\xec")

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake)
        monkeypatch.setattr(
            "rebrew.compare.near_analysis.analyze",
            lambda *a, **k: {"mutations": ["mut_inject_dummy_var"]},
        )
        assert live_mutation_weights(self._params(tmp_path), clock=lambda: 0.0) == {
            "mut_inject_dummy_var": 6.0
        }
        assert seen[-1]["timeout"] == MAX_COMPILE_TIMEOUT
        assert seen[-1]["timeout_override"] == MAX_COMPILE_TIMEOUT
        assert live_mutation_weights(self._params(tmp_path)) == {"mut_inject_dummy_var": 6.0}
        assert seen[-1]["timeout"] == 60
        assert seen[-1]["timeout_override"] is None


def _increment_counter_child(lock_dir: str, n: int) -> None:
    """Child-process worker: bump count.txt *n* times under match's write lock.

    Module-level so multiprocessing can import it under the spawn context
    (fork breaks slipcover's fork shim, which then skips the coverage gate).
    """
    from rebrew.matching.run import metadata_write_lock

    counter = Path(lock_dir) / "count.txt"
    for _ in range(n):
        with metadata_write_lock(Path(lock_dir), "rebrew-functions.toml"):
            value = int(counter.read_text(encoding="utf-8"))
            counter.write_text(str(value + 1), encoding="utf-8")


class TestBatchWriteLock:
    """match's batch write path must serialize across processes, not just
    threads: the old threading.Lock lived in one process, so parallel batch
    GA workers in separate processes lost metadata/solution updates."""

    def test_cross_process_writers_do_not_lose_updates(self, tmp_path: Path) -> None:
        """Two processes doing read-modify-write under match's lock must not
        drop each other's increments (flock, not just a thread lock)."""
        import multiprocessing as mp

        counter = tmp_path / "count.txt"
        counter.write_text("0", encoding="utf-8")

        ctx = mp.get_context("spawn")
        procs = [
            ctx.Process(target=_increment_counter_child, args=(str(tmp_path), 25)) for _ in range(2)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(60)
        assert all(p.exitcode == 0 for p in procs)
        assert int(counter.read_text(encoding="utf-8")) == 50

    def test_first_touch_publishes_one_lock(self, tmp_path: Path) -> None:
        """Concurrent first acquisitions of a fresh lock name must all
        synchronize on the same published Lock (no separate get-then-set)."""
        import threading

        import rebrew.metadata.storage as lock_mod

        name = "first-touch-probe.toml"
        from rebrew.metadata.locking import METADATA_WRITE_LOCKS

        METADATA_WRITE_LOCKS.pop(name, None)
        total = 0
        barrier = threading.Barrier(8)

        def _work() -> None:
            nonlocal total
            barrier.wait(timeout=30)
            for _ in range(25):
                with lock_mod.metadata_write_lock(tmp_path, name):
                    total += 1

        from thread_util import join_all

        threads = [threading.Thread(target=_work) for _ in range(8)]
        for t in threads:
            t.start()
        join_all(threads, timeout=60)
        assert total == 200
        # Reentrant: the GA batch holds the lock across update_stub_to_matched,
        # whose STATUS promotion locks the same file again.  The entry is
        # [RLock, refcount] and drops when no writer holds it, so the map
        # cannot grow one lock per filename for the life of the process.
        assert name not in METADATA_WRITE_LOCKS


class TestFlagSweepDeadline:
    """`--timeout-min` must bound the sweep, not only the GA that may follow it."""

    def test_flag_sweep_stops_submitting_past_the_deadline(self) -> None:
        """Regression: `match flags` ignored --timeout-min entirely.

        The deadline was computed in the GA path only, so `match flags`
        returned before ever reaching it and a `targeted` tier ran to
        completion regardless.  On guild-rebrew a `--timeout-min 2` run was
        still going after 7 minutes with no output; with the deadline wired it
        finishes in 126s.
        """
        import inspect

        from rebrew.matcher.compiler import flag_sweep
        from rebrew.matching.sweep import run_flag_sweep, run_single_flag_sweep

        # The whole chain must be able to carry a deadline, or the CLI flag is
        # silently inert somewhere along it.
        assert "deadline" in inspect.signature(flag_sweep).parameters
        assert "deadline" in inspect.signature(run_flag_sweep).parameters
        assert "timeout_min" in inspect.signature(run_single_flag_sweep).parameters

    def test_non_positive_timeout_min_means_unbounded_not_expired(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A non-positive budget must leave the sweep unbounded, never pre-expired.

        0 is the documented "no bound" value and the GA and batch-sweep paths
        both read it as unbounded.  This path used a truthiness test, so a
        negative `--timeout-min` stamped a deadline already in the past:
        `flag_sweep` submitted one combination, stopped, and the sweep
        reported "no flag combination matched" for a tier that was never
        searched.
        """
        from types import SimpleNamespace

        import typer

        from rebrew.matching import sweep as sweep_mod

        seed_c = tmp_path / "seed.c"
        seed_c.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        params = SimpleNamespace(
            seed_src=seed_c.read_text(encoding="utf-8"),
            target_bytes=b"\x00\x01",
            va_int=0x401000,
            cl=["cl.exe"],
            inc=[tmp_path],
            cflags="",
            symbol="_f",
            msvc_env={},
            cc=tmp_path / "ccache",
            seed_c=seed_c,
            cfg=SimpleNamespace(
                compile_timeout=60,
                arch="",
                pointer_size=4,
                compiler_profile="msvc-6.0",
            ),
        )

        seen: list[float | None] = []

        def _record(*args: Any, **kwargs: Any) -> list[tuple[float, str]]:
            seen.append(kwargs["deadline"])
            return []

        monkeypatch.setattr(sweep_mod, "flag_sweep", _record)
        monkeypatch.setattr(
            "rebrew.matcher.compiler.build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(ok=False),
        )

        clock: list[float] = [100.0]
        for timeout_min in (0, -5):
            seen.clear()
            with pytest.raises(typer.Exit):
                sweep_mod.run_single_flag_sweep(
                    params,
                    "quick",
                    1,
                    json_output=True,
                    timeout_min=timeout_min,
                    clock=lambda: clock[0],
                )
            assert seen == [None], timeout_min

        # A positive budget still bounds the sweep, measured on the injected
        # clock rather than the wall clock.
        seen.clear()
        with pytest.raises(typer.Exit):
            sweep_mod.run_single_flag_sweep(
                params,
                "quick",
                1,
                json_output=True,
                timeout_min=2,
                clock=lambda: clock[0],
            )
        assert seen == [100.0 + 2 * 60]

    def test_cli_passes_timeout_min_to_the_single_sweep(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The single-function path must forward the flag, not drop it.

        Drives ``execute_search`` itself with a recorded sweep stub, so a
        dropped or defaulted ``timeout_min`` fails on the value seen, not on
        a reformatted call line.
        """
        from rebrew.matching import cli as match_mod

        seed_c = tmp_path / "seed.c"
        seed_c.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        # A local compile backend: no remote listing to consult.
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        params = SimpleNamespace(
            seed_c=seed_c, seed_src="int f(void) { return 1; }", cfg=SimpleNamespace()
        )

        seen: dict[str, Any] = {}

        def _record(*args: Any, **kwargs: Any) -> None:
            seen["args"] = args
            seen["kwargs"] = kwargs

        fake_cfg = SimpleNamespace(
            default_jobs=1,
            target_name="T",
            all_targets=[],
        )
        monkeypatch.setattr(match_mod, "require_config", lambda **k: fake_cfg)
        monkeypatch.setattr(match_mod, "resolve_arg_params", lambda *a, **k: params)
        monkeypatch.setattr(match_mod, "run_single_flag_sweep", _record)

        match_mod.execute_search(
            seed_c=str(seed_c),
            flag_sweep_only=True,
            tier="quick",
            timeout_min=7,
            json_output=True,
        )
        assert seen["args"][1] == "quick"
        assert seen["kwargs"]["timeout_min"] == 7

        seen.clear()
        match_mod.execute_search(
            seed_c=str(seed_c),
            flag_sweep_only=True,
            tier="quick",
            timeout_min=0,
            json_output=True,
        )
        assert seen["kwargs"]["timeout_min"] == 0

    def test_clock_reaches_every_budgeted_stage(self) -> None:
        """The time source must reach the whole chain, not stop at the library.

        A replayed run is only reproducible if the injected clock that stamps
        a budget is the same one the budget is spent against; a driver that
        cannot pass one forces every budget onto the wall clock, where a slow
        machine stops the sweep (or the GA) at a different generation.
        """
        import inspect

        from rebrew.matcher.compiler import flag_sweep
        from rebrew.matching import run as match_run
        from rebrew.matching.ga import BinaryMatchingGA
        from rebrew.matching.sweep import run_flag_sweep, run_single_flag_sweep

        for fn in (
            BinaryMatchingGA.run,
            flag_sweep,
            run_flag_sweep,
            run_single_flag_sweep,
            match_run.run_single_ga,
            match_run.run_all,
            match_run._run_one_stub_ga,
            match_run._run_batch_flag_sweep,
        ):
            assert "clock" in inspect.signature(fn).parameters, fn.__qualname__

    def test_cli_forwards_replay_seams_to_batch_and_single_ga(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The CLI driver must forward *clock*/*now* to every search path.

        ``execute_search`` is the one entry point both modes share; a seam
        dropped at the batch partial (or absent from the signature, so a
        caller cannot pass it) forces the batch onto the real clocks, and
        the same seed then stops at a different generation and stamps a
        different run log than its replay.
        """
        from datetime import UTC, datetime

        from rebrew.matching import cli as match_mod

        def clock() -> float:
            return 0.0

        def now() -> datetime:
            return datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

        seen: dict[str, Any] = {}
        monkeypatch.setattr(match_mod, "run_all", lambda **kw: (seen.update(kw), (0, 0))[1])
        fake_cfg = SimpleNamespace(default_jobs=1, target_name="T", all_targets=[])
        monkeypatch.setattr(match_mod, "require_config", lambda **k: fake_cfg)
        match_mod.execute_search(
            all_mode=True, clock=clock, now=now, json_output=True, dry_run=True
        )
        assert seen["clock"] is clock
        assert seen["now"] is now

        seed_c = tmp_path / "seed.c"
        seed_c.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        params = SimpleNamespace(
            seed_c=seed_c, seed_src="int f(void) { return 1; }", cfg=SimpleNamespace()
        )
        monkeypatch.setattr(match_mod, "resolve_arg_params", lambda *a, **k: params)
        single: dict[str, Any] = {}
        monkeypatch.setattr(match_mod, "run_single_ga", lambda *a, **kw: single.update(kw))
        match_mod.execute_search(seed_c=str(seed_c), clock=clock, now=now, json_output=True)
        assert single["clock"] is clock
        assert single["now"] is now

    def test_threaded_sweep_runs_every_combo_once_like_serial(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Banded ``flag_sweep`` must equal the one-thread sweep, combo for combo.

        ``flag_sweep`` fans flag combinations over ``interruptible_pool``
        (bounded submission, refilled on completion) and merges by flag
        string, so a dropped or duplicated submission silently loses or
        doubles a candidate. The serial (``n_jobs=1``) and banded runs must
        return the same sorted results, each combo must be evaluated
        exactly once per run, and the banded run must really use worker
        threads (else it compares the one-thread path with itself).
        """
        from rebrew.matcher.compiler import flag_sweep

        main_thread = threading.get_ident()
        lock = threading.Lock()
        seen: list[str] = []
        worker_threads: set[int] = set()
        barrier = threading.Barrier(2)

        def _fake_build(
            source_code,
            cl_cmd,
            inc_dir,
            full_flags,
            symbol,
            *,
            _seen=seen,
            _lock=lock,
            _threads=worker_threads,
            _barrier=barrier,
            **_kw,
        ):
            del source_code, cl_cmd, inc_dir, symbol
            # Only the first two banded jobs rendezvous, proving two real
            # workers ran at once; later jobs must not wait on a barrier
            # nobody else reaches (they would deadlock serially).
            with _lock:
                _seen.append(full_flags)
                _threads.add(threading.get_ident())
                first_pair = len(_seen) <= 2
            if first_pair:
                _barrier.wait(timeout=10)
            return SimpleNamespace(ok=False, error_msg="")

        monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
        kwargs: dict[str, Any] = {
            "source_code": "int f(void) { return 0; }",
            "target_bytes": b"\x55\x8b\xec\xc3",
            "cl_cmd": "cl.exe",
            "inc_dir": "/tmp",
            "base_cflags": "/O2",
            "symbol": "_f",
            "tier": "quick",
        }
        banded = flag_sweep(**kwargs, n_jobs=2)  # type: ignore[arg-type]
        banded_seen = list(seen)
        banded_threads = set(worker_threads)
        seen.clear()
        worker_threads.clear()
        with lock:
            # Serial run: pre-fill past 2 so the rendezvous is disarmed and
            # the one worker cannot deadlock on a Barrier(2).
            seen.extend(["/O2 serial-seed-a", "/O2 serial-seed-b"])
        serial = flag_sweep(**kwargs, n_jobs=1)  # type: ignore[arg-type]
        serial_seen = [s for s in seen if not s.endswith(("serial-seed-a", "serial-seed-b"))]

        assert banded == serial == []
        assert sorted(banded_seen) == sorted(serial_seen)
        assert len(banded_seen) == len(set(banded_seen)), "combo evaluated twice"
        # Planted fault: dropping the first combo must fail the compare.
        if len(banded_seen) > 1:
            assert sorted(banded_seen) != sorted(banded_seen[1:])
            assert banded_seen != serial_seen[1:]
        assert banded_threads - {main_thread}, "banded sweep used no worker threads"

    def test_deadline_admits_same_prefix_at_any_jobs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """One virtual deadline must cut the same combo prefix at any -j.

        The clock ticks once per read and each compile seam advances it
        deterministically, so the admitted prefix is a pure function of
        the readings in submission order. Seeding the pool unchecked (or
        checking only after a refill submit) admitted up to n_jobs extra
        combos past the bound: the serial run stopped at 29, the 4-wide
        run at 32.
        """
        from types import SimpleNamespace

        from rebrew.matcher.compiler import flag_sweep

        def _run(jobs: int) -> tuple[Any, list[str]]:
            state = {"t": 0.0}
            seen: list[str] = []
            lock = threading.Lock()

            def _clock() -> float:
                with lock:
                    state["t"] += 1.0
                    return state["t"]

            def _fake_build(source_code, cl_cmd, inc_dir, full_flags, symbol, **_kw):
                del source_code, cl_cmd, inc_dir, symbol
                with lock:
                    seen.append(full_flags)
                return SimpleNamespace(ok=False, error_msg="")

            monkeypatch.setattr("rebrew.matcher.compiler.build_candidate_obj_only", _fake_build)
            results = flag_sweep(
                "int f(void) { return 0; }",
                b"\x55\x8b\xec\xc3",
                "cl.exe",
                "/tmp",
                "/O2",
                "_f",
                tier="quick",
                n_jobs=jobs,
                deadline=30.0,
                clock=_clock,
            )
            return results, seen

        serial_results, serial_seen = _run(1)
        banded_results, banded_seen = _run(4)
        assert serial_results == banded_results
        assert sorted(serial_seen) == sorted(banded_seen)
        assert 0 < len(serial_seen) < 192  # deadline really truncated


class TestReseedClamping:
    def test_reseed_count_never_negative(self) -> None:
        from rebrew.matching.ga import BinaryMatchingGA

        ga = object.__new__(BinaryMatchingGA)
        ga.pop_size = 10
        ga.seed_source = "int f() { return 0; }"
        ga._random_walk = lambda src, low, high: src
        ga.restarts = 0
        ga.stagnant_gens = 0

        # next_pop already has 12 items (> pop_size 10)
        next_pop = ["int f() { return 0; }"] * 12
        count = ga._reseed(next_pop)
        assert count == 0
        assert len(next_pop) == 12
