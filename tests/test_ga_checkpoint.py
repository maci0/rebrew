"""Tests for saving and resuming batch GA checkpoints."""

from __future__ import annotations

from unittest.mock import patch
lazy from pathlib import Path

import pytest

from rebrew.matcher.core import BuildResult, GACheckpoint
from rebrew.matching.ga import BinaryMatchingGA, _ga_args_hash, read_ga_checkpoint

_SOURCE = "int f(void) { return 0; }"
_TARGET = b"\x55\x8b\xec\x5d\xc3"


def _make_ga(
    tmp_path: Path, *, resume_from: GACheckpoint | None = None, seed: int = 1
) -> BinaryMatchingGA:
    return BinaryMatchingGA(
        _SOURCE,
        _TARGET,
        "cl",
        "/tmp/inc",
        "/O2",
        "_f",
        tmp_path / "out",
        pop_size=4,
        num_generations=5,
        num_jobs=1,
        rng_seed=seed,
        resume_from=resume_from,
    )


class TestGACheckpointData:
    def test_roundtrip(self) -> None:
        ckpt = GACheckpoint(
            generation=3,
            best_score=1.5,
            best_source="int f(void){return 1;}",
            population=["a", "b"],
            rng_state=(3, (1, 2, 3), None),
            args_hash="h",
        )
        restored = GACheckpoint.from_dict(ckpt.to_dict())
        assert restored.generation == 3
        assert restored.best_score == 1.5
        assert restored.population == ["a", "b"]
        assert restored.rng_state == (3, (1, 2, 3), None)

    def test_from_dict_saturates_nonfinite_best_score(self) -> None:
        """NaN/inf/huge best_score resumes as float max, not unbeatable."""
        import sys

        base = GACheckpoint(
            generation=3,
            best_score=1.5,
            best_source="x",
            population=["a"],
            rng_state=(3, (1,), None),
            args_hash="h",
        ).to_dict()
        for raw in (float("nan"), float("inf"), 10**400):
            data = dict(base)
            data["best_score"] = raw
            assert GACheckpoint.from_dict(data).best_score == sys.float_info.max
        data = dict(base)
        data["best_score"] = float("-inf")
        assert GACheckpoint.from_dict(data).best_score == sys.float_info.max
        # Below the -100 prologue-bonus floor no real score lands: a
        # hand-edited -101 resumes as unbeatable unless floored to max.
        for raw in (-101.0, -(10**400)):
            data = dict(base)
            data["best_score"] = raw
            assert GACheckpoint.from_dict(data).best_score == sys.float_info.max
        data = dict(base)
        data["best_score"] = -100.0
        assert GACheckpoint.from_dict(data).best_score == -100.0

    def test_from_dict_rejects_nonintegral_counters(self) -> None:
        """int(12.9)/int(True) would resume at a generation never reached."""
        import pytest

        base = GACheckpoint(
            generation=3,
            best_score=1.5,
            best_source="x",
            population=["a"],
            rng_state=(3, (1,), None),
            args_hash="h",
        ).to_dict()
        for raw in (12.9, True, float("inf"), -1):
            data = dict(base)
            data["generation"] = raw
            with pytest.raises(ValueError, match="generation"):
                GACheckpoint.from_dict(data)
        data = dict(base)
        data.update(restarts=3.7, stagnant_gens=True)
        with pytest.raises(ValueError, match="restarts"):
            GACheckpoint.from_dict(data)
        data = dict(base)
        data["stagnant_gens"] = True
        with pytest.raises(ValueError, match="stagnant_gens"):
            GACheckpoint.from_dict(data)

    def test_to_dict_saturates_nonfinite_best_score(self) -> None:
        """A fresh GA (best_score=inf) must serialize as valid JSON.

        ``json.dumps`` writes inf as a bare ``Infinity`` token, which
        ``allow_nan=False`` readers reject; saturate like from_dict.
        """
        import json
        import sys

        for raw, expected in (
            (float("inf"), sys.float_info.max),
            (float("-inf"), sys.float_info.max),
            (float("nan"), sys.float_info.max),
            (10**400, sys.float_info.max),
            (-(10**400), sys.float_info.max),
            (-1e308, sys.float_info.max),
        ):
            ckpt = GACheckpoint(
                generation=0,
                best_score=raw,
                best_source=None,
                population=[],
                rng_state=(3, (1,), None),
                args_hash="h",
            )
            data = json.loads(json.dumps(ckpt.to_dict(), allow_nan=False))
            assert data["best_score"] == expected
            assert GACheckpoint.from_dict(data).best_score == expected

    def test_args_hash_stable(self) -> None:
        h1 = _ga_args_hash(_SOURCE, _TARGET, "_f", "/O2", 4, 5, 1)
        h2 = _ga_args_hash(_SOURCE, _TARGET, "_f", "/O2", 4, 5, 1)
        h3 = _ga_args_hash(_SOURCE, _TARGET, "_f", "/O1", 4, 5, 1)
        assert h1 == h2
        assert h1 != h3  # cflags change invalidates

    def test_args_hash_ignores_num_jobs(self) -> None:
        """num_jobs is scheduling, not search identity.

        Futures collect in submission order, so one seed replays the same
        trajectory at any job count; folding num_jobs into args_hash made
        a checkpoint's bytes (and resume across ``-j``) depend on machine
        width instead of the seed alone.
        """
        import inspect

        assert "num_jobs" not in inspect.signature(_ga_args_hash).parameters

    def test_args_hash_canonical_over_weight_order(self) -> None:
        """Equal mutation_weights hash identically in any insertion order; the old
        str(dict) encoding made resume reject a checkpoint from the same run."""
        w1 = {"mut_a": 6.0, "mut_b": 1.0}
        w2 = {"mut_b": 1.0, "mut_a": 6.0}
        assert w1 == w2  # same mapping, different order
        h1 = _ga_args_hash(_SOURCE, _TARGET, "_f", "/O2", 4, 5, 1, mutation_weights=w1)
        h2 = _ga_args_hash(_SOURCE, _TARGET, "_f", "/O2", 4, 5, 1, mutation_weights=w2)
        assert h1 == h2
        h3 = _ga_args_hash(_SOURCE, _TARGET, "_f", "/O2", 4, 5, 1, mutation_weights={"mut_a": 1.0})
        assert h1 != h3  # different weights still invalidate

    def test_args_hash_covers_compile_inputs(self) -> None:
        """The compile inputs belong to the checkpoint identity.

        Otherwise a resume mixes candidates scored by different compilers, and
        ``best_score``/``best.c`` describe a compile that never happened. The
        compile cache already keys on all of these (``_ga_cache_key``).
        """
        base = {
            "profile": "msvc-6.0",
            "extra_include_dirs": ["inc", "vendor"],
            "defines": ["A=1", "B=2"],
        }
        baseline = _ga_args_hash(_SOURCE, _TARGET, "_f", "/O2", 4, 5, 1, **base)
        for changed in (
            {"profile": "borland-5.5"},
            {"compare_obj": False},
            {"cs_mode": 32},
            {"posix_style": True},
            {"extra_include_dirs": ["inc"]},
            {"defines": ["A=1"]},
        ):
            assert (
                _ga_args_hash(_SOURCE, _TARGET, "_f", "/O2", 4, 5, 1, **{**base, **changed})
                != baseline
            ), changed
        # Reordered include/define lists are the same compile input.
        assert _ga_args_hash(
            _SOURCE,
            _TARGET,
            "_f",
            "/O2",
            4,
            5,
            1,
            extra_include_dirs=["vendor", "inc"],
            defines=["B=2", "A=1"],
        ) == _ga_args_hash(
            _SOURCE,
            _TARGET,
            "_f",
            "/O2",
            4,
            5,
            1,
            extra_include_dirs=["inc", "vendor"],
            defines=["A=1", "B=2"],
        )


class TestCheckpointIO:
    @pytest.mark.parametrize(
        "payload",
        [
            b"null",
            b"[]",
            b'"text"',
            b"true",
            b"1",
            b'{"generation":1e999,"best_score":1}',
            b'{"generation":0,"best_score":1,"restarts":1e999}',
            b'{"generation":0,"best_score":1,"stagnant_gens":1e999}',
            b'{"generation":0,"best_score":1,"rng_state":'
            + b"[" * 1200
            + b"0"
            + b"]" * 1200
            + b"}",
        ],
    )
    def test_malformed_checkpoint_values_warn_and_restart(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, payload: bytes
    ) -> None:
        directory = tmp_path / "out" / "checkpoints"
        directory.mkdir(parents=True)
        checkpoint = directory / "_f.json"
        checkpoint.write_bytes(payload)

        assert read_ga_checkpoint(tmp_path / "out", "_f") is None
        assert "restarts _f from scratch" in caplog.text
        assert checkpoint.read_bytes() == payload

    def test_save_and_read(self, tmp_path: Path) -> None:
        ga = _make_ga(tmp_path)
        ga._save_checkpoint(2)
        ckpt_path = tmp_path / "out" / "checkpoints" / "_f.json"
        assert ckpt_path.is_file()
        loaded = read_ga_checkpoint(tmp_path / "out", "_f")
        assert loaded is not None
        assert loaded.generation == 2

    def test_missing_checkpoint_returns_none(self, tmp_path: Path) -> None:
        assert read_ga_checkpoint(tmp_path / "out", "_nope") is None

    def test_corrupt_checkpoint_returns_none(self, tmp_path: Path, caplog) -> None:
        """A truncated/corrupt checkpoint does not raise but warns: resume
        restarts from scratch, losing prior generations."""
        import logging

        ckpt_dir = tmp_path / "out" / "checkpoints"
        ckpt_dir.mkdir(parents=True)
        (ckpt_dir / "_f.json").write_text('{"generation": 3, "trunc', encoding="utf-8")
        with caplog.at_level(logging.WARNING, logger="rebrew.matching.cli"):
            loaded = read_ga_checkpoint(tmp_path / "out", "_f")
        assert loaded is None
        assert any("restarts _f from scratch" in r.message for r in caplog.records)

    def test_failed_checkpoint_save_warns_once(self, tmp_path: Path, caplog) -> None:
        """A persistent save failure (e.g. disk full) disables --resume: warn
        once per run, not at DEBUG."""
        import logging
        from unittest.mock import patch

        ga = _make_ga(tmp_path)
        with (
            caplog.at_level(logging.WARNING, logger="rebrew.matching.cli"),
            patch("rebrew.matching.ga.atomic_write_text", side_effect=OSError("disk full")),
        ):
            ga._save_checkpoint(2)
            ga._save_checkpoint(3)
        warnings = [r for r in caplog.records if "--resume unavailable" in r.message]
        assert len(warnings) == 1  # once per run, not per generation


class TestResume:
    def test_resume_restores_state(self, tmp_path: Path) -> None:
        ga1 = _make_ga(tmp_path, seed=1)
        # Simulate a mid-run state: different population + best.
        ga1.population = ["int f(void){return 7;}", "int f(void){return 8;}"]
        ga1.best_score = 3.0
        ga1.best_source = "int f(void){return 7;}"
        ga1._save_checkpoint(4)

        ga2 = _make_ga(tmp_path, seed=1, resume_from=read_ga_checkpoint(tmp_path / "out", "_f"))
        assert ga2._start_generation == 4  # continues, not restarts
        assert ga2.population == ["int f(void){return 7;}", "int f(void){return 8;}"]
        assert ga2.best_score == 3.0
        assert ga2.best_source == "int f(void){return 7;}"

    def test_resume_restores_search_state(self, tmp_path: Path) -> None:
        """Preserve adaptive selection state and mutation provenance."""
        ga1 = _make_ga(tmp_path, seed=1)
        ga1.population = ["int f(void){return 7;}", "int f(void){return 8;}"]
        ga1.best_score = 3.0
        ga1.best_source = "int f(void){return 7;}"
        ga1.restarts = 1
        ga1.stagnant_gens = 9
        ga1._save_checkpoint(4)

        ga2 = _make_ga(tmp_path, seed=1, resume_from=read_ga_checkpoint(tmp_path / "out", "_f"))
        assert ga2.rng.getstate() == ga1.rng.getstate()
        assert ga2.population == ga1.population
        assert ga2.applied_mutations == ga1.applied_mutations
        assert ga2.restarts == ga1.restarts
        assert ga2.stagnant_gens == ga1.stagnant_gens

    @pytest.mark.parametrize("split_generation", [2, 5])
    def test_resumed_run_matches_uninterrupted_run(
        self, tmp_path: Path, split_generation: int
    ) -> None:
        saved: list[GACheckpoint] = []
        save_checkpoint = BinaryMatchingGA._save_checkpoint

        def capture_checkpoint(ga: BinaryMatchingGA, generation: int) -> None:
            save_checkpoint(ga, generation)
            if generation == split_generation:
                checkpoint = read_ga_checkpoint(ga.out_dir, ga.symbol)
                assert checkpoint is not None
                saved.append(checkpoint)

        def make_run(resume_from: GACheckpoint | None = None) -> BinaryMatchingGA:
            return BinaryMatchingGA(
                _SOURCE,
                _TARGET,
                "cl",
                "/tmp/inc",
                "/O2",
                "_f",
                tmp_path / "out",
                pop_size=6,
                elitism=1,
                num_generations=10,
                stagnation_limit=6,
                num_jobs=2,
                rng_seed=7,
                verbose=0,
                resume_from=resume_from,
            )

        with (
            patch.object(BinaryMatchingGA, "compile_source", return_value=BuildResult(ok=False)),
            patch.object(BinaryMatchingGA, "_compute_fitness", return_value=1.0),
            patch("rebrew.matching.ga._CHECKPOINT_INTERVAL", 1),
            make_run() as uninterrupted,
        ):
            with patch.object(BinaryMatchingGA, "_save_checkpoint", capture_checkpoint):
                expected = uninterrupted.run()
            checkpoint_path = uninterrupted.out_dir / "checkpoints" / "_f.json"
            expected_checkpoint = checkpoint_path.read_bytes()
            assert len(saved) == 1
            assert saved[0].stagnant_gens > 0
            assert saved[0].restarts == (0 if split_generation == 2 else 1)
            with make_run(saved[0]) as resumed:
                assert resumed.run() == expected
                assert resumed.population == uninterrupted.population
                assert resumed.rng.getstate() == uninterrupted.rng.getstate()
                assert checkpoint_path.read_bytes() == expected_checkpoint

    def test_stale_checkpoint_ignored(self, tmp_path: Path) -> None:
        ga1 = _make_ga(tmp_path, seed=1)
        ga1._save_checkpoint(2)
        stale = read_ga_checkpoint(tmp_path / "out", "_f")
        # Same GA params but a different rng seed → different args_hash.
        ga2 = _make_ga(tmp_path, seed=99, resume_from=stale)
        assert ga2.args_hash != stale.args_hash
        assert ga2._start_generation == 0  # fresh start
        assert _SOURCE in ga2.population

    def test_fresh_ga_starts_at_zero(self, tmp_path: Path) -> None:
        ga = _make_ga(tmp_path)
        assert ga._start_generation == 0
        assert _SOURCE in ga.population


class TestGAConcurrentFitness:
    def test_shared_result_no_stripped_window_failure(self, tmp_path: Path) -> None:
        """Duplicate sources share one BuildResult across workers.

        A peer never sees the publish/strip window (fitness set, obj stripped,
        memo unstored) as a 1e7 compile failure, nor scores one source twice
        into divergent fitnesses.
        """
        import threading
        import time

        from thread_util import join_all

        from rebrew.matcher.core import Score

        def _score() -> Score:
            return Score(
                length_diff=1,
                byte_score=1.0,
                reloc_score=0.0,
                mnemonic_score=0.0,
                prologue_bonus=0.0,
            )

        ga = _make_ga(tmp_path)
        shared = BuildResult(ok=True, score=_score(), obj_bytes=b"x" * len(_TARGET))
        calls: list[float] = []
        errors: list[BaseException] = []
        observed_lock = threading.Lock()

        def _worker() -> None:
            try:
                fitness = ga._compute_fitness(shared, "h", _SOURCE)
                with observed_lock:
                    calls.append(fitness)
            except BaseException as exc:
                with observed_lock:
                    errors.append(exc)

        import rebrew.matching.ga as ga_mod

        real_candidate = ga_mod.score_candidate

        def _slow_candidate(*a: object, **k: object) -> object:
            time.sleep(0.01)
            return real_candidate(*a, **k)  # type: ignore[arg-type]

        ga_mod.score_candidate = _slow_candidate  # type: ignore[assignment]
        threads = [threading.Thread(target=_worker) for _ in range(8)]
        try:
            for t in threads:
                t.start()
            join_all(threads)
        finally:
            ga_mod.score_candidate = real_candidate  # type: ignore[assignment]
        assert errors == []
        assert len(calls) == 8
        assert len(set(calls)) == 1
        assert calls[0] != 10000000.0
