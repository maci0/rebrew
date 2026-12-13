"""Invariants of the LCS mnemonic matcher (measured by tools/bench_perf10_matcher.py)."""

import difflib
import itertools
import random
from typing import Any
lazy from pathlib import Path

import numpy as np
import pytest
from rapidfuzz.distance import LCSseq

from rebrew.matcher import scoring
from tools import bench_perf10_matcher as matcher_bench
from tools.bench_hotpaths import runner_fingerprint


@pytest.fixture(autouse=True)
def _pin_fixed_hash_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin a fixed hash seed so ``--json``/``--compare`` tests reach their named refusal.

    ``refuse_random_hash_seed`` runs first under a bare pytest whose ambient
    seed is ``random``; that would hide every other check these tests pin.
    ``make test-one`` already exports ``PYTHONHASHSEED=0``.
    """
    monkeypatch.setattr(matcher_bench, "HASH_SEED", "0")
    monkeypatch.setattr(matcher_bench, "HASH_RANDOMIZATION", False)
    monkeypatch.setattr("tools.bench_hotpaths.HASH_SEED", "0")
    monkeypatch.setattr("tools.bench_hotpaths.HASH_RANDOMIZATION", False)


def test_main_refuses_current_row_with_unrecomputable_median(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    name = next(iter(matcher_bench.EXPECTED_DIGEST))

    def fake_measure(wl: dict[str, Any]) -> dict[str, Any]:
        # Child samples stay present and zero so this asserts the median
        # recompute refusal, not a missing child-clock field.
        return {
            "cpu_ns": {"median": 1, "samples": [10, 10, 10]},
            "wall_ns": {"median": 1, "samples": [10, 10, 10]},
            "child_cpu_ns": {"median": 0, "samples": [0, 0, 0]},
            "output_sha256": matcher_bench.EXPECTED_DIGEST[name],
        }

    monkeypatch.setattr(
        matcher_bench,
        "WORKLOADS",
        (lambda: {"name": name},),
    )
    monkeypatch.setattr(
        matcher_bench,
        "EXPECTED_DIGEST",
        {name: matcher_bench.EXPECTED_DIGEST[name]},
    )
    monkeypatch.setattr(matcher_bench, "WORKLOAD_NAMES", (name,))
    monkeypatch.setattr(matcher_bench, "_measure", fake_measure)
    with pytest.raises(SystemExit) as exc:
        matcher_bench.main(["--json"])
    assert exc.value.code == 2
    assert "samples do not recompute its median" in capsys.readouterr().err


def test_main_refuses_duplicate_workload_names(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A repeated name overwrites the earlier row: fewer results than
    # cases would emit a short report a gate reads as a pass.
    name = next(iter(matcher_bench.EXPECTED_DIGEST))
    digest = matcher_bench.EXPECTED_DIGEST[name]

    def fake_measure(wl: dict[str, Any]) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 1_000_000_000, "samples": [0.9e9, 1e9, 1.1e9]},
            "wall_ns": {"median": 1_000_000_000, "samples": [0.9e9, 1e9, 1.1e9]},
            "child_cpu_ns": {"median": 0, "samples": [0, 0, 0]},
            "output_sha256": digest,
        }

    monkeypatch.setattr(
        matcher_bench,
        "WORKLOADS",
        (lambda: {"name": name}, lambda: {"name": name}),
    )
    monkeypatch.setattr(matcher_bench, "EXPECTED_DIGEST", {name: digest})
    monkeypatch.setattr(matcher_bench, "WORKLOAD_NAMES", (name,))
    monkeypatch.setattr(matcher_bench, "_measure", fake_measure)
    with pytest.raises(SystemExit) as exc:
        matcher_bench.main(["--json"])
    assert exc.value.code == 2
    assert "duplicate workload name" in capsys.readouterr().err


def test_main_refuses_short_report_against_full_pins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Measuring a subset while EXPECTED_DIGEST still names every case
    # emits a short report a gate reading exit 0 would take as a pass.
    # Keep the full pin map; only shrink WORKLOADS. (Every sibling
    # perf10 runner pins this refusal; matcher previously rested on
    # the len(results) check alone, which a tuple+pin co-shrink
    # defeats silently -- validate_current's pinned-case check is
    # the guard.)
    name = next(iter(matcher_bench.EXPECTED_DIGEST))
    digest = matcher_bench.EXPECTED_DIGEST[name]

    def fake_measure(wl: dict[str, Any]) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 1_000_000_000, "samples": [0.9e9, 1e9, 1.1e9]},
            "wall_ns": {"median": 1_000_000_000, "samples": [0.9e9, 1e9, 1.1e9]},
            "child_cpu_ns": {"median": 0, "samples": [0, 0, 0]},
            "output_sha256": digest,
        }

    assert len(matcher_bench.EXPECTED_DIGEST) > 1
    monkeypatch.setattr(matcher_bench, "WORKLOADS", (lambda: {"name": name},))
    monkeypatch.setattr(matcher_bench, "_measure", fake_measure)
    with pytest.raises(SystemExit) as exc:
        matcher_bench.main(["--json"])
    assert exc.value.code == 2
    assert "fewer results than cases" in capsys.readouterr().err


def test_main_compare_exits_nonzero_on_planted_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted slowdown: baseline tight at 1s, current row tight at 2s.
    # ``--compare`` must exit 1, or a doubled median passes unseen.
    import json as _json
    import platform as _platform
    import sys

    tight_old = [900_000_000, 1_000_000_000, 1_100_000_000]
    tight_new = [1_900_000_000, 2_000_000_000, 2_100_000_000]

    def fake_measure(wl: dict[str, Any]) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 2_000_000_000, "samples": tight_new},
            "wall_ns": {"median": 2_000_000_000, "samples": tight_new},
            "child_cpu_ns": {"median": 0, "samples": [0] * len(tight_new)},
            "output_sha256": matcher_bench.EXPECTED_DIGEST[wl["name"]],
        }

    monkeypatch.setattr(
        matcher_bench,
        "WORKLOADS",
        tuple((lambda n=n: {"name": n}) for n in matcher_bench.EXPECTED_DIGEST),
    )
    monkeypatch.setattr(matcher_bench, "_measure", fake_measure)
    own = Path(matcher_bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _old(digest: str) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 1_000_000_000, "samples": tight_old},
            "wall_ns": {"median": 1_000_000_000, "samples": tight_old},
            "child_cpu_ns": {"median": 0, "samples": [0] * len(tight_old)},
            "output_sha256": digest,
        }

    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": matcher_bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": matcher_bench.HASH_RANDOMIZATION,
        "hash_seed": matcher_bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": matcher_bench._child_cpu_counted(),
        "clock": matcher_bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            wl_name: _old(digest) for wl_name, digest in matcher_bench.EXPECTED_DIGEST.items()
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(_json.dumps(baseline), encoding="utf-8")
    assert matcher_bench.main(["--compare", str(report)]) == 1


def test_main_compare_same_build_both_sides_exits_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A/A noise floor: the same build on both sides (identical tight
    # samples) must exit 0 (inconclusive, never a regression), or a
    # rerun-until-green loop chases machine noise. Mirrors the hotpaths
    # A/A test; the planted-slowdown tests never cross-checked this side.
    import json as _json
    import platform as _platform
    import sys

    tight = [900_000_000, 1_000_000_000, 1_100_000_000]

    def fake_measure(wl: dict[str, Any]) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 1_000_000_000, "samples": tight},
            "wall_ns": {"median": 1_000_000_000, "samples": tight},
            "child_cpu_ns": {"median": 0, "samples": [0] * len(tight)},
            "output_sha256": matcher_bench.EXPECTED_DIGEST[wl["name"]],
        }

    monkeypatch.setattr(
        matcher_bench,
        "WORKLOADS",
        tuple((lambda n=n: {"name": n}) for n in matcher_bench.EXPECTED_DIGEST),
    )
    monkeypatch.setattr(matcher_bench, "_measure", fake_measure)
    own = Path(matcher_bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _old(digest: str) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 1_000_000_000, "samples": tight},
            "wall_ns": {"median": 1_000_000_000, "samples": tight},
            "child_cpu_ns": {"median": 0, "samples": [0] * len(tight)},
            "output_sha256": digest,
        }

    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": matcher_bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": matcher_bench.HASH_RANDOMIZATION,
        "hash_seed": matcher_bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": matcher_bench._child_cpu_counted(),
        "clock": matcher_bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            wl_name: _old(digest) for wl_name, digest in matcher_bench.EXPECTED_DIGEST.items()
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(_json.dumps(baseline), encoding="utf-8")
    assert matcher_bench.main(["--compare", str(report)]) == 0


def test_main_compare_exits_nonzero_on_wall_only_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted sleep/lock shape: CPU tight flat at 1s, wall tight doubled
    # at 2s. The CPU-doubled test above exits 1 on CPU alone, so a runner
    # wiring its wall verdict keys to the CPU values passes it while a
    # wall-only regression reads inconclusive (exit 0). Pin the veto here.
    import json as _json
    import platform as _platform
    import sys

    tight_old = [900_000_000, 1_000_000_000, 1_100_000_000]
    tight_wall = [1_900_000_000, 2_000_000_000, 2_100_000_000]

    def fake_measure(wl: dict[str, Any]) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 1_000_000_000, "samples": tight_old},
            "wall_ns": {"median": 2_000_000_000, "samples": tight_wall},
            "child_cpu_ns": {"median": 0, "samples": [0] * len(tight_wall)},
            "output_sha256": matcher_bench.EXPECTED_DIGEST[wl["name"]],
        }

    monkeypatch.setattr(
        matcher_bench,
        "WORKLOADS",
        tuple((lambda n=n: {"name": n}) for n in matcher_bench.EXPECTED_DIGEST),
    )
    monkeypatch.setattr(matcher_bench, "_measure", fake_measure)
    own = Path(matcher_bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _old(digest: str) -> dict[str, Any]:
        return {
            "cpu_ns": {"median": 1_000_000_000, "samples": tight_old},
            "wall_ns": {"median": 1_000_000_000, "samples": tight_old},
            "child_cpu_ns": {"median": 0, "samples": [0] * len(tight_old)},
            "output_sha256": digest,
        }

    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": matcher_bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": matcher_bench.HASH_RANDOMIZATION,
        "hash_seed": matcher_bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": matcher_bench._child_cpu_counted(),
        "clock": matcher_bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            wl_name: _old(digest) for wl_name, digest in matcher_bench.EXPECTED_DIGEST.items()
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(_json.dumps(baseline), encoding="utf-8")
    assert matcher_bench.main(["--compare", str(report)]) == 1


def test_score_candidate_workload_never_masks_registers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # score_candidate's heuristic path never uses the register-mask cache
    # (register-aware diff_functions owns it), so cache_state must not claim
    # warm-up fills it; routing this path through the cache would time warm hits.
    calls = {"insn": 0}
    orig_insn = scoring._register_mask_insn

    def counting_insn(*args: Any, **kwargs: Any) -> Any:
        calls["insn"] += 1
        return orig_insn(*args, **kwargs)

    monkeypatch.setattr(scoring, "_register_mask_insn", counting_insn)
    wl = matcher_bench._workload_score_candidate()
    wl["run"]()
    assert calls == {"insn": 0}
    assert "never masks registers" in wl["cache_state"]


_Sig = dict[str, Any]


class _ReferenceMatcher(difflib.SequenceMatcher[str]):
    def get_matching_blocks(self) -> list[difflib.Match]:
        blocks = [
            difflib.Match(op.src_start, op.dest_start, op.src_end - op.src_start)
            for op in LCSseq.opcodes(self.a, self.b)
            if op.tag == "equal"
        ]
        return [*blocks, difflib.Match(len(self.a), len(self.b), 0)]


def _assert_valid_lcs(a: list[str], b: list[str]) -> None:
    edits = longest = 0
    for tag, i, end_i, j, end_j in _ReferenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            longest = max(longest, end_i - i)
        else:
            edits += max(end_i - i, end_j - j)
    assert scoring._mnemonic_edits(a, b) == (edits, longest)


def _sequences(alphabet: str, max_len: int) -> list[list[str]]:
    return [list(t) for n in range(max_len + 1) for t in itertools.product(alphabet, repeat=n)]


def _assert_valid_up_to_renaming(alphabet: str, max_len: int) -> None:
    """Every pair over *alphabet* up to *max_len*, one pair per renaming of the symbols."""
    seqs = _sequences(alphabet, max_len)
    for a in seqs:
        for b in seqs:
            used = list(dict.fromkeys(a + b))
            if used == list(alphabet[: len(used)]):
                _assert_valid_lcs(a, b)


class TestLcsMatcher:
    def test_exhaustive_binary_alphabet(self) -> None:
        _assert_valid_up_to_renaming("ab", 7)

    def test_exhaustive_ternary_alphabet(self) -> None:
        _assert_valid_up_to_renaming("abc", 4)

    @pytest.mark.parametrize("alphabet", [2, 6, 25, 400])
    def test_random_edited_copies(self, alphabet: int) -> None:
        rng = random.Random(alphabet)
        vocab = [f"op{i}" for i in range(alphabet)]
        for _ in range(150):
            a = [rng.choice(vocab) for _ in range(rng.randint(0, 90))]
            b = list(a)
            for _m in range(rng.randint(0, 20)):
                pos = rng.randint(0, len(b))
                kind = rng.randrange(3)
                if kind == 0:
                    b.insert(pos, rng.choice(vocab))
                elif b and kind == 1:
                    del b[min(pos, len(b) - 1)]
                elif b:
                    b[min(pos, len(b) - 1)] = rng.choice(vocab)
            _assert_valid_lcs(a, b)
            _assert_valid_lcs(a, [rng.choice(vocab) for _ in range(rng.randint(0, 90))])

    def test_single_replacement_counts_once(self) -> None:
        assert scoring._mnemonic_edits(["mov", "push", "pop"], ["mov", "xor", "pop"]) == (1, 1)

    def test_trailing_edit_preserves_adjacent_run(self) -> None:
        a = list("aabbaabb")
        assert scoring._mnemonic_edits(a, a + ["z"]) == (1, 8)

    def test_score_candidate_needs_no_difflib_index(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def unexpected_index(*args, **kwargs):
            pytest.fail("mnemonic scoring built a second sequence index")

        monkeypatch.setattr(difflib.SequenceMatcher, "__init__", unexpected_index)
        body = b"\x8b\xc1\x50\x8b\xd8\x53" * 50  # repetitive: mov/push/mov/push
        target = b"\x55\x8b\xec" + body + b"\x5d\xc3"
        spaced = b"".join(
            body[i : i + 6] + (b"\x90" if i % 18 == 0 else b"") for i in range(0, 300, 6)
        )
        cand = b"\x55\x8b\xec" + spaced + b"\x5d\xc3"
        score = scoring.score_candidate(target, cand)
        # Spaced nops insert one mnemonic edit per 18-byte stride; exact
        # copy stays at 0. ``mnemonic_score > 0`` also passes a scorer that
        # only charged the length/byte lanes and left mnemonics at 0.
        assert score.mnemonic_score == pytest.approx(1.6923076923076925)
        assert scoring.score_candidate(target, target).mnemonic_score == 0.0


def _old_score_matrix(sigs_a: list[_Sig], sigs_b: list[_Sig]) -> np.ndarray:
    """Independent dense reference for :func:`score_matrix` (same contract).

    Mirrors the shipped path: cosine snap for identical-histogram float noise,
    then bare 6-decimal floor (not round-then-floor, which lifted
    ``nextafter(cut, 0)`` onto threshold cuts the scalar scorer refuses).
    """
    from rebrew.binary.similarity import _COSINE_ONE_EPS, _SCORE_NOISE_DECIMALS, _pair_ratio

    vocab = sorted(
        {m for s in sigs_a for m in s["histogram"]} | {m for s in sigs_b for m in s["histogram"]}
    )
    vmap = {m: i for i, m in enumerate(vocab)}

    def rows(sigs: list[_Sig]) -> np.ndarray:
        out = np.zeros((len(sigs), len(vocab)), dtype=float)
        for i, s in enumerate(sigs):
            for m, c in s["histogram"].items():
                out[i, vmap[m]] = c
        return out

    ha, hb = rows(sigs_a), rows(sigs_b)
    na, nb = np.linalg.norm(ha, axis=1), np.linalg.norm(hb, axis=1)
    cos = np.divide(
        ha @ hb.T,
        na[:, None] * nb[None, :],
        out=np.zeros((len(sigs_a), len(sigs_b)), dtype=float),
        where=(na[:, None] > 0) & (nb[None, :] > 0),
    )
    np.clip(cos, 0.0, 1.0, out=cos)
    cos[cos > 1.0 - _COSINE_ONE_EPS] = 1.0
    ca = np.array([s["calls"] for s in sigs_a], dtype=float)[:, None]
    cb = np.array([s["calls"] for s in sigs_b], dtype=float)[None, :]
    ba = np.array([s["branches"] for s in sigs_a], dtype=float)[:, None]
    bb = np.array([s["branches"] for s in sigs_b], dtype=float)[None, :]
    raw = 0.6 * cos * 100.0 + 0.2 * _pair_ratio(ca, cb) * 100.0 + 0.2 * _pair_ratio(ba, bb) * 100.0
    scale = 10**_SCORE_NOISE_DECIMALS
    scores: np.ndarray = np.floor(raw * scale) / scale
    return scores


class TestScoreMatrixParity:
    def test_matches_the_independent_dense_reference(self) -> None:
        """Blocked matrix path agrees with dense arithmetic within one floor unit.

        Accumulation order differs (in-place block adds vs one dense expression),
        so a raw score a few ulp below an exact sixth decimal can floor one unit
        lower. That is the documented contract, not bit-identity: a larger drift
        would mean different weights or flooring.
        """
        from rebrew.binary.similarity import _SCORE_NOISE_DECIMALS, score_matrix

        rng = random.Random(3)
        vocab = [f"op{i}" for i in range(40)]

        def sig() -> _Sig:
            names = rng.sample(vocab, rng.randint(0, 12))  # includes empty histograms
            return {
                "histogram": {m: rng.randint(1, 6) for m in names},
                "calls": rng.choice([0, 0, 1, 2, 5, 9]),
                "branches": rng.choice([0, 1, 3, 3, 8]),
            }

        a = [sig() for _ in range(70)]
        b = [sig() for _ in range(55)]
        a.append({"histogram": {}, "calls": 0, "branches": 0})
        b.append({"histogram": {}, "calls": 0, "branches": 0})
        got = score_matrix(a, b)
        ref = _old_score_matrix(a, b)
        assert got.shape == (71, 56)
        assert got[-1, -1] == pytest.approx(40.0)  # both empty: cosine 0, counts agree
        # Compare in scaled integer space: float subtraction of two
        # sixth-decimal values can read slightly above ``1e-6``.
        scale = 10**_SCORE_NOISE_DECIMALS
        assert int(np.max(np.abs(np.round(got * scale) - np.round(ref * scale)))) <= 1

    def test_large_matrix_bounds_pairwise_scratch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.binary import similarity

        ratio = similarity._pair_ratio
        scratch: list[int] = []

        def measured(left: np.ndarray, right: np.ndarray) -> np.ndarray:
            # Every count-agreement form builds its pairwise scratch here.
            scratch.append(left.size * right.size)
            return ratio(left, right)

        monkeypatch.setattr(similarity, "_pair_ratio", measured)
        sigs = [
            {"histogram": {"mov": i % 5, "ret": 1}, "calls": i, "branches": i % 7}
            for i in range(513)
        ]
        right = sigs[:301]
        got = similarity.score_matrix(sigs, right)
        assert scratch
        assert max(scratch) <= 131_072
        # Dense reference also calls ``_pair_ratio`` at full N×M; measure
        # the blocked path's scratch before it runs.
        ref = _old_score_matrix(sigs, right)
        scale = 10**similarity._SCORE_NOISE_DECIMALS
        assert int(np.max(np.abs(np.round(got * scale) - np.round(ref * scale)))) <= 1

    @pytest.mark.parametrize(("na", "nb"), [(0, 3), (3, 0), (1, 1)])
    def test_degenerate_shapes(self, na: int, nb: int) -> None:
        from rebrew.binary.similarity import score_matrix

        sig = {"histogram": {"mov": 2}, "calls": 1, "branches": 0}
        got = score_matrix([sig] * na, [sig] * nb)
        assert got.shape == (na, nb)
        assert (got == 100.0).all()


class TestMatcherBenchmarkWindow:
    def test_digest_check_stays_outside_timed_window(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Canonical digest (json+sha256 over large results) inside the timed
        # window charges harness hashing to the kernel sample.
        state = {"in_run": False, "inside": 0, "outside": 0}
        orig_digest = matcher_bench._canonical_digest

        def counting_digest(result: Any) -> Any:
            state["inside" if state["in_run"] else "outside"] += 1
            return orig_digest(result)

        def run() -> Any:
            state["in_run"] = True
            try:
                return {"v": [1, 2, 3]}
            finally:
                state["in_run"] = False

        monkeypatch.setattr(matcher_bench, "_canonical_digest", counting_digest)
        monkeypatch.setattr(matcher_bench, "SAMPLES", 3)
        monkeypatch.setattr(matcher_bench, "WARMUP_RUNS", 1)
        monkeypatch.setattr(matcher_bench, "EXPECTED_DIGEST", {"wl": ""})
        out = matcher_bench._measure(
            {
                "name": "wl",
                "run": run,
                "verify": lambda _r: None,
                "dimensions": {},
                "cache_state": "x",
            }
        )
        assert len(out["cpu_ns"]["samples"]) == 3
        assert state["inside"] == 0, "digest ran inside timed window"
        assert state["outside"] == 4  # first + 3 timed, after timing

    def test_measure_refuses_too_few_samples(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A sub-floor sample count timed runs no verdict can read: it read
        # inconclusive (exit 0) over a doubled median. Refuse before timing.
        monkeypatch.setattr(matcher_bench, "SAMPLES", 2)
        with pytest.raises(RuntimeError, match="too few timed samples"):
            matcher_bench._measure(
                {
                    "name": "wl",
                    "run": lambda: {"v": [1]},
                    "verify": lambda _r: None,
                    "dimensions": {},
                    "cache_state": "x",
                }
            )

    def test_measure_refuses_unawaited_thread_work(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A run returning while its worker still burns past the clock
        # read hands the burn to no sample (see bench_hotpaths.measure).
        import threading
        import time

        detached: list[threading.Thread] = []

        def run_handoff() -> Any:
            def burn() -> None:
                end = time.process_time() + 0.05
                while time.process_time() < end:
                    pass

            worker = threading.Thread(target=burn, daemon=True)
            worker.start()
            detached.append(worker)
            return {"v": [1, 2, 3]}

        monkeypatch.setattr(matcher_bench, "SAMPLES", 3)
        monkeypatch.setattr(matcher_bench, "WARMUP_RUNS", 1)
        monkeypatch.setattr(matcher_bench, "EXPECTED_DIGEST", {"wl": ""})
        with pytest.raises(RuntimeError, match="unawaited|still burning"):
            matcher_bench._measure(
                {
                    "name": "wl",
                    "run": run_handoff,
                    "verify": lambda _r: None,
                    "dimensions": {},
                    "cache_state": "x",
                }
            )
        for worker in detached:
            worker.join(timeout=5)

    def test_measure_refuses_unawaited_child_work(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A run spawning a child and returning without waiting hands
        # the child's work past the clock read (see
        # bench_hotpaths.measure).
        import subprocess
        import sys

        spawned: list[subprocess.Popen[bytes]] = []

        def run_handoff() -> Any:
            spawned.append(
                subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(0.05)"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            return {"v": [1, 2, 3]}

        monkeypatch.setattr(matcher_bench, "SAMPLES", 3)
        monkeypatch.setattr(matcher_bench, "WARMUP_RUNS", 1)
        monkeypatch.setattr(matcher_bench, "EXPECTED_DIGEST", {"wl": ""})
        with pytest.raises(RuntimeError, match="unwaited"):
            matcher_bench._measure(
                {
                    "name": "wl",
                    "run": run_handoff,
                    "verify": lambda _r: None,
                    "dimensions": {},
                    "cache_state": "x",
                }
            )
        for child in spawned:
            child.wait(timeout=5)

    def test_emptied_timed_result_fails_work_check(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Per-run verify must refuse a timed run returning an emptied result.
        calls = {"n": 0}

        def run_emptied() -> Any:
            calls["n"] += 1
            return {"v": [1, 2, 3]} if calls["n"] <= 1 else {"v": []}

        def verify_work(result: Any) -> None:
            assert result["v"] == [1, 2, 3], "timed run did no work"

        # Floor is MIN_COMPARE_SAMPLES (3): keep at the floor so this
        # asserts the emptied-result check, not the sample-count refusal.
        monkeypatch.setattr(matcher_bench, "SAMPLES", 3)
        monkeypatch.setattr(matcher_bench, "WARMUP_RUNS", 1)
        monkeypatch.setattr(matcher_bench, "EXPECTED_DIGEST", {"wl": ""})
        with pytest.raises(AssertionError, match="did no work"):
            matcher_bench._measure(
                {
                    "name": "wl",
                    "run": run_emptied,
                    "verify": verify_work,
                    "dimensions": {},
                    "cache_state": "x",
                }
            )

    def test_compare_refuses_edited_baseline_dimensions(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The matcher's flat adaptation stripped ``dimensions`` /
        # ``cache_state`` before ``apply_compare_verdicts``, so its
        # label check compared two label-less rows: an edited baseline
        # stating shrunken dimensions (smaller timed work) read as the
        # same workload and credited a speedup over the current run
        # (reproduced: baseline n=10 vs current n=100, 2x speedup, exit
        # 0). Carry both labels through the adaptation and refuse.
        import argparse
        import inspect

        import tools.bench_hotpaths as hotpaths
        import tools.bench_perf10_matcher as bench

        def shaped(cpu: float, dims: dict[str, Any]) -> dict[str, Any]:
            return {
                "cpu_ns": {"median": cpu, "samples": [cpu] * 5},
                "wall_ns": {"median": cpu, "samples": [cpu] * 5},
                "child_cpu_ns": {"median": 0.0, "samples": [0.0] * 5},
                "output_sha256": "x" * 64,
                "dimensions": dims,
                "cache_state": "warm: x",
            }

        # The runner's adaptation lives inside ``main``; pin its label
        # carry by source, then exercise the verdict helper with the
        # carried shape (a label-stripping flat would pass silently).
        src = inspect.getsource(bench.main)
        assert '"cache_state", "dimensions"' in src, (
            "matcher flat adaptation must carry work labels into the verdict"
        )

        def flat(row: dict[str, Any]) -> dict[str, Any]:
            fields: dict[str, Any] = {
                "cpu_median": row["cpu_ns"]["median"],
                "cpu_samples": row["cpu_ns"]["samples"],
                "wall_median": row["wall_ns"]["median"],
                "wall_samples": row["wall_ns"]["samples"],
            }
            for label in ("cache_state", "dimensions"):
                if label in row:
                    fields[label] = row[label]
            return fields

        parser = argparse.ArgumentParser()
        saved_row = shaped(2.0, {"n": 10})
        current_row = shaped(1.0, {"n": 100})
        with pytest.raises(SystemExit) as exc:
            hotpaths.apply_compare_verdicts(
                parser,
                {"w": flat(saved_row) | {"output_sha256": saved_row["output_sha256"]}},
                {"w": flat(current_row) | {"output_sha256": current_row["output_sha256"]}},
                cpu_median=lambda r: r["cpu_median"],
                verdict_keys=("cpu_median", "cpu_samples", "wall_median", "wall_samples"),
            )
        assert exc.value.code == 2
        assert "dimensions" in capsys.readouterr().err

    def test_digest_keys_match_workload_names(self) -> None:
        # A digest-only or name-only drift lets a dropped scenario pass
        # a plain run (validate_current would only see the measured subset).
        assert set(matcher_bench.EXPECTED_DIGEST) == set(matcher_bench.WORKLOAD_NAMES)
        names = [build()["name"] for build in matcher_bench.WORKLOADS]
        assert set(names) == set(matcher_bench.WORKLOAD_NAMES)
        assert len(names) == len(set(names))

    def test_pinned_digests_match_real_workloads(self) -> None:
        # Pinned digests prove the timed kernels do work. The suite otherwise
        # stubs EXPECTED_DIGEST to "", so a semantics change or stale pin would
        # crash every real run before timing, unnoticed.
        for build in matcher_bench.WORKLOADS:
            wl = build()
            result = wl["run"]()
            wl["verify"](result)
            assert (
                matcher_bench._canonical_digest(result) == matcher_bench.EXPECTED_DIGEST[wl["name"]]
            ), wl["name"]

    def test_canned_timed_result_still_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A canned result matches the first run; pinning timed repeats to
        # EXPECTED_DIGEST refuses it. Sample count stays at the verdict
        # floor so this asserts the pin, not the sample-count refusal.
        def run() -> Any:
            return {"v": [9, 9, 9]}

        monkeypatch.setattr(matcher_bench, "SAMPLES", 3)
        monkeypatch.setattr(matcher_bench, "WARMUP_RUNS", 1)
        monkeypatch.setattr(
            matcher_bench,
            "EXPECTED_DIGEST",
            {"wl": matcher_bench._canonical_digest({"v": [1, 2, 3]})},
        )
        with pytest.raises(AssertionError, match="result digest"):
            matcher_bench._measure(
                {
                    "name": "wl",
                    "run": run,
                    "verify": lambda _r: None,
                    "dimensions": {},
                    "cache_state": "x",
                }
            )

    def test_changed_timed_result_still_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls = {"n": 0}

        def run() -> Any:
            calls["n"] += 1
            return {"v": calls["n"] if calls["n"] > 1 else 0}

        monkeypatch.setattr(matcher_bench, "SAMPLES", 3)
        monkeypatch.setattr(matcher_bench, "WARMUP_RUNS", 1)
        monkeypatch.setattr(matcher_bench, "EXPECTED_DIGEST", {"wl": ""})
        with pytest.raises(AssertionError, match="timed result digest"):
            matcher_bench._measure(
                {
                    "name": "wl",
                    "run": run,
                    "verify": lambda _r: None,
                    "dimensions": {},
                    "cache_state": "x",
                }
            )


class TestNormalizationWork:
    """Work and parity gates for raw disp32 normalization."""

    def test_standard_modrm_disp32_skips_capstone_detail_and_matches_detail_bytes(self) -> None:
        import struct

        import capstone

        from rebrew.matcher import scoring

        md_det = scoring.get_cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32, detail=True)

        class _FailDetail:
            def disasm(self, *_args: object, **_kwargs: object) -> object:
                raise AssertionError("standard ModR/M+SIB disp32 must not fall back to detail mode")

        disps = (
            0,
            0x10000,
            0x10001,
            0x7FFFFFFF,
            0x80000000,
            0xFFFEFFFF,
            0xFFFF0000,
            0xFFFFF000,
        )
        for disp_u32 in disps:
            dbytes = struct.pack("<I", disp_u32)
            samples = (
                b"\x8d\x05" + dbytes,  # lea eax, [disp32]
                b"\x8d\x04\x85" + dbytes,  # lea eax, [eax*4 + disp32]
                b"\x8d\x85" + dbytes,  # lea eax, [ebp + disp32]
                b"\x8b\x80" + dbytes,  # mov eax, [eax + disp32]
                b"\x89\x84\x85" + dbytes,  # mov [ebp + eax*4 + disp32], eax
                b"\x03\x05" + dbytes,  # add eax, [disp32]
                b"\x3b\x04\x85" + dbytes,  # cmp eax, [eax*4 + disp32]
                b"\xc7\x85" + dbytes + b"\x11\x22\x33\x44",  # mov dword ptr [ebp+disp32], imm32
                b"\x81\x85" + dbytes + b"\x11\x22\x33\x44",  # add dword ptr [ebp+disp32], imm32
                b"\x83\x85" + dbytes + b"\x11",  # add dword ptr [ebp+disp32], imm8
            )
            for code in samples:
                out_raw = bytearray(code)
                scoring._zero_reloc_fields_raw(0, len(code), code, out_raw, _FailDetail())  # type: ignore[arg-type]
                out_det = bytearray(code)
                for insn in md_det.disasm(code, 0):
                    scoring._zero_reloc_fields(insn, out_det)
                assert out_raw == out_det, (code.hex(), out_raw.hex(), out_det.hex())
