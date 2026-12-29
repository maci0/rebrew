"""Tests for rebrew.binary.similarity: whole-binary structural similarity."""

from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.binary.similarity import aggregate_similarity, app, score_matrix


def _sig(hist: dict[str, int], calls: int = 0, branches: int = 0) -> dict:
    return {"histogram": hist, "calls": calls, "branches": branches}


def _fn(va: int, size: int, name: str, hist: dict[str, int], calls=0, branches=0) -> dict:
    return {"va": va, "size": size, "name": name, "signature": _sig(hist, calls, branches)}


MOV_RET = {"mov": 2, "ret": 1}
XOR_RET = {"xor": 1, "ret": 1}
PUSH_POP = {"push": 2, "pop": 2, "ret": 1}
# Fully disjoint from MOV_RET/XOR_RET (no shared mnemonics): a clean non-match.
_SYSENTER = {"sysenter": 1, "loop": 1}


class TestScoreMatrix:
    def test_identical_scores_100(self) -> None:
        s = _sig(MOV_RET, calls=1, branches=2)
        m = score_matrix([s], [s])
        assert m[0][0] == 100.0

    def test_disjoint_histograms_low(self) -> None:
        m = score_matrix([_sig(MOV_RET)], [_sig(PUSH_POP)])
        # Only shared mnemonic is ``ret``: cosine 1/sqrt(5*6), so
        # 60 * cosine + 19 + 19 for the two 0-vs-0 agreement terms.
        # ``< 60`` alone also passes a cosine of 0.5 (score 68-equivalent
        # weight shifts); pin the floored six-decimal value.
        assert m[0][0] == 48.944271

    def test_call_agreement_weighting(self) -> None:
        # The 1:10 call ratio earns 2 of the 20 call-agreement points.
        a = _sig(MOV_RET, calls=1, branches=2)
        b = _sig(MOV_RET, calls=10, branches=2)
        m = score_matrix([a], [b])
        assert m[0][0] == 0.6 * 100.0 + 0.2 * (1 / 10) * 100.0 + 0.2 * 100.0

    def test_score_keeps_precision_below_the_bucket_edges(self) -> None:
        # The aggregate must classify 60 + 20 * 0.749 + 20 = 94.98 using
        # the unrounded score. Rounding to 95.0 would place it in the top bucket.
        m = score_matrix(
            [_sig(MOV_RET, calls=749, branches=1000)], [_sig(MOV_RET, calls=1000, branches=1000)]
        )
        assert m[0][0] == 94.98  # not merely < 95: 94.97 would also pass the loose form

    def test_empty_side(self) -> None:
        assert score_matrix([], [_sig(MOV_RET)]).shape == (0, 1)
        assert score_matrix([_sig(MOV_RET)], []).shape == (1, 0)

    def test_best_matches_empty_b(self) -> None:
        """Empty B reads unmatched (-1/0.0), not a ZeroDivisionError."""
        import numpy as np

        import rebrew.binary.similarity as sim

        idx, scores = sim._best_matches([_sig(MOV_RET), _sig(MOV_RET)], [])
        assert idx.tolist() == [-1, -1]
        assert scores.tolist() == [0.0, 0.0]
        assert np.array_equal(sim._best_matches([], [_sig(MOV_RET)])[1], np.zeros(0))
        assert np.array_equal(sim._best_matches([], [])[1], np.zeros(0))

    def test_best_matches_does_not_lift_just_below_cut(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A best score one ulp below 95 stays below 95 after flooring.

        ``_best_matches`` used to ``round`` then ``floor`` the scaled score;
        ``np.round(nextafter(95, 0) * 1e6, 6)`` became ``95000000`` and the
        aggregate's ``>= 95`` bucket admitted a below-cut match. Bare floor
        keeps that input at ``94.999999``.
        """
        import math

        import numpy as np

        import rebrew.binary.similarity as sim

        just_below = math.nextafter(95.0, 0.0)

        def _inject(
            block: np.ndarray,
            na_rows: np.ndarray,
            nb: np.ndarray,
            rows: slice,
            count_specs: object,
            *,
            round_floor: bool = True,
        ) -> None:
            block[:] = just_below

        # One A vs two equal B columns so the near-tie floor path also runs.
        monkeypatch.setattr(sim, "_score_block", _inject)
        _idx, scores = sim._best_matches([_sig(MOV_RET)], [_sig(MOV_RET), _sig(MOV_RET)])
        assert float(scores[0]) < 95.0
        assert float(scores[0]) == 94.999999

    def test_blocked_rows_match_single_block_rows(self) -> None:
        """Blocked score_matrix rows equal the one-row (single-block) lanes.

        The block loop splits *sigs_a* at ``_SCORE_BLOCK_CELLS // len(b)`` rows;
        a row computed in a later block must carry the same bits as the same
        row computed alone, including at the block boundary (first row of
        block 2) and the last row. Zero-count histograms and disjoint
        vocabularies ride along so empty lanes cannot hide a shift.
        """
        import random

        import rebrew.binary.similarity as sim

        rng = random.Random(11)
        vocab = [f"op{i}" for i in range(20)]

        def _one() -> dict:
            return {
                "histogram": {m: rng.randint(0, 3) for m in rng.sample(vocab, rng.randint(0, 8))},
                "calls": rng.randint(0, 4),
                "branches": rng.randint(0, 4),
            }

        rows, cols = 300, 120
        sigs_a = [_one() for _ in range(rows)]
        sigs_b = [_one() for _ in range(cols)]
        blocked = score_matrix(sigs_a, sigs_b)
        assert blocked.shape == (rows, cols)
        per_block = max(1, sim._SCORE_BLOCK_CELLS // cols)
        probes = {0, 1, per_block - 1, per_block, per_block + 1, rows - 1}
        for i in sorted(p for p in probes if 0 <= p < rows):
            single = score_matrix([sigs_a[i]], sigs_b)[0]
            assert (blocked[i] == single).all(), i

    def test_similarity_scores_match_scalar_oracle(self) -> None:
        """Batch ``similarity_scores`` lanes equal the scalar oracle to 3e-6.

        ``similarity_score`` is the scalar reference; ``similarity_scores``
        recomputes the cosine with a BLAS matmul, whose reassociation moves
        the final 6-decimal score by 1e-6 on a large share of inputs, and two
        six-decimal floors (batch cosine, scalar combine) can land 2e-6 apart.
        The cross-import gates (``min_score``, tie/gap) read these scores, so
        a drift past 3e-6 (a changed weight, a dropped agreement term) would
        silently move matches across the gate.
        """
        import random

        from rebrew.compare.similar import similarity_score, similarity_scores

        rng = random.Random(99)
        vocab = [f"op{i}" for i in range(12)]

        def _sig_rand() -> dict:
            return {
                "histogram": {m: rng.randint(0, 5) for m in rng.sample(vocab, rng.randint(0, 6))},
                "calls": rng.choice([0, 1, 4]),
                "branches": rng.choice([0, 2]),
                "size": rng.choice([0, 10, 100]),
            }

        for _ in range(100):
            query = _sig_rand()
            candidates = [_sig_rand() for _ in range(rng.randint(0, 20))]
            expected = [similarity_score(query, sig) for sig in candidates]
            actual = list(similarity_scores(query, candidates))
            assert len(actual) == len(expected)
            for want, got in zip(expected, actual, strict=True):
                # Both forms round to 6 decimals, so a lane reassociation
                # can land two quanta (2e-6) apart after the combined gate
                # (batch cosine plus scalar combine); a real drift (weight
                # or term change) exceeds that by orders of magnitude.
                assert abs(got - want) <= 3e-6, (want, got)
            # Planted fault: dropping the first expected score must fail.
            if len(expected) > 1:
                assert actual != expected[1:]

    def test_similarity_scores_match_scalar_on_edges_and_long_batches(self) -> None:
        """Edge counts and >256-candidate batches stay within the quantum.

        The oracle above uses small batches (<=20) with small counts.
        ``similarity_scores`` switches at 256 rows to blocked matmul
        lanes and converts counts through float64, so this extends the
        same 3e-6 bound (see ``test_similarity_scores_match_scalar_oracle``)
        to batch sizes spanning the block seam and to edge counts
        (zero, negative, NaN, inf, huge, bool) on both sides: a lane
        that dropped an edge term or misindexed a later block would
        move a score past the bound instead of hiding under it.
        """
        import math
        import random

        from rebrew.compare.similar import similarity_score, similarity_scores

        rng = random.Random(42)

        def _sig(hist: object, calls: object, branches: object, size: object) -> dict:
            return {"histogram": hist, "calls": calls, "branches": branches, "size": size}

        edge_counts = [0, 1, 5, -5, float("nan"), float("inf"), 10**400, True, 1e308]
        queries = [
            _sig({}, 0, 0, 0),
            _sig({"mov": 1}, 1, 1, 10),
            _sig({"mov": float("nan")}, float("nan"), 1, 10),
            _sig({"mov": 10**400}, 1, 2, 100),
            _sig({"mov": 2, "ret": 1}, 1, 2, 100),
        ]
        candidates = [
            _sig(
                {"mov": rng.randint(0, 5), "ret": rng.randint(0, 5)},
                rng.choice(edge_counts[:5]),
                rng.choice([0, 1, 2]),
                rng.choice([0, 10, 100]),
            )
            for _ in range(400)
        ]
        for query in queries:
            expected = [similarity_score(query, sig) for sig in candidates]
            actual = list(similarity_scores(query, candidates))
            assert len(actual) == len(expected)
            for want, got in zip(expected, actual, strict=True):
                if math.isnan(want) and math.isnan(got):
                    continue
                assert abs(got - want) <= 3e-6, (query, want, got)

    def test_similarity_scores_gate_agreement_at_cut(self) -> None:
        """Batch lanes must not cross the ``>= 95`` gate the scalar sets.

        ``similarity_scores`` reassociates the cosine in BLAS lanes, so its
        floored score can sit 1e-6..2e-6 from ``similarity_score`` (the
        documented 3e-6 quantum).  Callers gate on the floored score itself
        (``--min-score``, import-related's 95.0 default), so a lane drift
        that only shows as a quantum must still never flip the gate
        decision for the same pair: every candidate at and around the cut,
        in a >256 batch (the blocked-matmul seam), over edge counts.
        Dropping the first candidate must fail the compare.
        """
        import random

        from rebrew.compare.similar import similarity_score, similarity_scores

        rng = random.Random(2026)

        def _sig() -> dict:
            return {
                "histogram": {
                    m: rng.choice([0, 1, 2, 5, 20])
                    for m in rng.sample(["mov", "ret", "add", "xor", "push"], rng.randint(1, 5))
                },
                "calls": rng.choice([0, 1, 4, 10]),
                "branches": rng.choice([0, 1, 3, 9]),
                "size": rng.choice([10, 100, 1000, 9999]),
            }

        query = _sig()
        # Near-identical twins cluster scores at the 95 cut; randoms span it.
        candidates = [{**_sig(), "histogram": dict(query["histogram"])} for _ in range(600)]
        expected = [similarity_score(query, sig) for sig in candidates]
        actual = list(similarity_scores(query, candidates))
        assert len(actual) == len(expected) == 600
        for want, got in zip(expected, actual, strict=True):
            assert abs(got - want) <= 3e-6, (want, got)
            assert (got >= 95.0) == (want >= 95.0), (want, got)
        # Planted fault: dropping the first candidate must fail the compare.
        assert actual != expected[1:]


class TestAggregateSimilarity:
    def test_identical_binaries_near_100(self) -> None:
        a = [_fn(0x1000, 100, "f1", MOV_RET, calls=1, branches=2)]
        b = [_fn(0x2000, 100, "f1", MOV_RET, calls=1, branches=2)]
        r = aggregate_similarity(a, b)
        assert r["overall"] == 100.0
        assert r["functions_a"] == 1 and r["functions_b"] == 1

    def test_byte_weighted_overall(self) -> None:
        # f1 (100B) matches g1 exactly; f2 (10B) is fully disjoint from g2:
        # the byte-weighted score must be dominated by the big match.
        a = [_fn(0x1000, 100, "f1", MOV_RET, calls=1), _fn(0x1100, 10, "f2", XOR_RET)]
        b = [_fn(0x2000, 100, "g1", MOV_RET, calls=1), _fn(0x2100, 10, "g2", _SYSENTER)]
        r = aggregate_similarity(a, b)
        # f1 scores 100 (100 bytes), f2 scores 40 (10 bytes): byte-weighted
        # (100*100 + 10*40) / 110 = 94.5, plain mean (100 + 40) / 2 = 70.
        assert r["overall"] == 94.5
        assert r["mean"] == 70.0

    def test_buckets_byte_shares(self) -> None:
        a = [_fn(0x1000, 100, "f1", MOV_RET), _fn(0x1100, 100, "f2", XOR_RET)]
        b = [_fn(0x2000, 100, "g1", MOV_RET), _fn(0x2100, 100, "g2", _SYSENTER)]
        r = aggregate_similarity(a, b)
        buckets = {bk["label"]: bk for bk in r["buckets"]}
        near = buckets[">= 95 (near-identical)"]
        diverged = buckets["< 60 (diverged)"]
        assert near["count"] == 1
        assert diverged["count"] == 1

    def test_mean_median_exact_at_tenth_boundary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # A float64 mean of three 57.3 scores is 57.29999999999999, which
        # floored to 57.2. Mean/median floor the exact Fraction instead.
        import numpy as np

        import rebrew.binary.similarity as similarity

        a = [_fn(0x1000 + i * 0x100, 100, f"f{i}", MOV_RET) for i in range(3)]
        b = [_fn(0x2000, 100, "g1", MOV_RET)]
        monkeypatch.setattr(
            similarity,
            "_best_matches",
            lambda _a, _b: (
                np.zeros(3, dtype=np.intp),
                np.full(3, 57.3),
            ),
        )
        r = aggregate_similarity(a, b)
        assert r["mean"] == 57.3
        assert r["median"] == 57.3

    def test_bucket_percents_floor_not_round_to_100(self) -> None:
        # 99999/100000 bytes near-identical floored 99.9%; rounding to
        # nearest read 100.0% while the diverged bucket held 1 byte, and
        # the byte-weighted overall read 100.0 while mean was 70.0.
        a = [
            _fn(0x1000, 99999, "big", MOV_RET),
            _fn(0x2000, 1, "small", _SYSENTER),
        ]
        b = [_fn(0x3000, 100, "g1", MOV_RET)]
        r = aggregate_similarity(a, b)
        buckets = {bk["label"]: bk for bk in r["buckets"]}
        assert buckets[">= 95 (near-identical)"]["percent"] == 99.9
        assert r["overall"] == 99.9
        assert r["overall"] < 100.0

    def test_bucket_percents_exact_at_huge_sizes(self) -> None:
        # Scaled-float weights (size/max_size) underflowed the 1-byte
        # diverged function to 0.0 beside a 10**17-byte one: its bucket
        # read 100.0% and overall read 100.0 while a byte still diverged.
        a = [
            _fn(0x1000, 10**17, "big", MOV_RET),
            _fn(0x2000, 1, "small", _SYSENTER),
        ]
        b = [_fn(0x3000, 100, "g1", MOV_RET)]
        r = aggregate_similarity(a, b)
        buckets = {bk["label"]: bk for bk in r["buckets"]}
        assert buckets[">= 95 (near-identical)"]["percent"] == 99.9
        assert buckets["< 60 (diverged)"]["bytes"] == 1
        assert r["overall"] == 99.9
        assert r["overall"] < 100.0

    def test_low_score_floors_not_rounds_to_bucket_edge(self) -> None:
        # A 94.98 score (calls 749/1000) landed in the "85 - 95" bucket
        # with overall 94.9, but the low row rounded it to 95.0: the
        # ">= 95" edge beside it (near-identical).
        a = [_fn(0x1000, 100, "f1", MOV_RET, calls=749, branches=1000)]
        b = [_fn(0x2000, 100, "g1", MOV_RET, calls=1000, branches=1000)]
        r = aggregate_similarity(a, b, low_count=1)
        assert r["buckets"][1]["label"].startswith("85")
        assert r["buckets"][1]["count"] == 1
        assert r["low"][0]["score"] == 94.9
        assert r["overall"] == 94.9

    def test_low_list_reports_matches(self) -> None:
        a = [_fn(0x1000, 10, "f1", MOV_RET), _fn(0x1100, 10, "f2", XOR_RET)]
        b = [_fn(0x2000, 10, "g1", MOV_RET), _fn(0x2100, 10, "g2", _SYSENTER)]
        r = aggregate_similarity(a, b, low_count=1)
        assert len(r["low"]) == 1
        # The diverged function is the lowest.
        assert r["low"][0]["score"] < 60.0
        # f2 is the A function nothing matched, and the row names the closest
        # B function rather than leaving the match unlabelled.
        assert r["low"][0]["va"] == "0x00001100"
        assert r["low"][0]["name"] == "f2"
        assert r["low"][0]["matches"] == {"va": "0x00002000", "size": 10, "name": "g1"}

    def test_low_list_tied_scores_keep_inventory_order(self) -> None:
        """Tied scores in ``low`` keep inventory order, as the scalar oracle does.

        Two near-identical rows score 100; the remaining 498 diverged rows
        tie at one score. At n=500 the default unstable ``argsort`` put
        a327 first among the ties; a scalar
        ``sorted(range(n), key=scores.__getitem__)`` (stable) puts a2
        first. The low list is reported output, so equal scores must not
        reorder by sort internals.
        """
        a = [
            _fn(0x1000, 16, "a0", MOV_RET),
            _fn(0x1010, 16, "a1", MOV_RET),
        ] + [_fn(0x1020 + i * 0x10, 16, f"a{i + 2}", _SYSENTER) for i in range(498)]
        b = [_fn(0x2000, 16, "b0", MOV_RET)]
        r = aggregate_similarity(a, b, low_count=6)
        assert [entry["name"] for entry in r["low"]] == [f"a{i}" for i in range(2, 8)]
        assert all(entry["score"] == r["low"][0]["score"] for entry in r["low"])

    def test_negative_size_skipped(self) -> None:
        # A negative byte size is not a weight: it made the byte-weighted
        # overall 0.0 and the bucket bytes negative while mean stayed 100.
        a = [_fn(0x1000, -10, "f1", MOV_RET, calls=1, branches=2)]
        b = [_fn(0x2000, 100, "g1", MOV_RET, calls=1, branches=2)]
        r = aggregate_similarity(a, b)
        assert r["functions_a"] == 0
        assert r["overall"] == 0.0
        assert r["buckets"] == []

    def test_negative_count_stays_in_score_range(self) -> None:
        a = _sig(MOV_RET, calls=-5, branches=2)
        b = _sig(MOV_RET, calls=10, branches=2)
        m = score_matrix([a], [b])
        assert 0.0 <= m[0][0] <= 100.0
        assert m[0][0] == 0.6 * 100.0 + 0.2 * 0.0 * 100.0 + 0.2 * 100.0

    def test_non_finite_counts_read_as_zero_like_scalar_ratio(self) -> None:
        # _ratio reads a non-finite side as zero, then equality decides: nan/nan
        # and 0/nan both score the full count term, nan/1 none. The vectorised
        # lane must agree lane for lane (it did not: nan == 0 is False there).
        nan = float("nan")
        for left, right, calls_term in [
            (nan, nan, 20.0),
            (0, nan, 20.0),
            (nan, 0, 20.0),
            (float("inf"), float("-inf"), 20.0),
            (nan, 1, 0.0),
            (1, nan, 0.0),
            (float("inf"), 1, 0.0),
        ]:
            m = score_matrix(
                [_sig(MOV_RET, calls=left, branches=1)],
                [_sig(MOV_RET, calls=right, branches=1)],
            )
            assert m[0][0] == 0.6 * 100.0 + calls_term + 0.2 * 100.0, (left, right)

    def test_pair_ratio_matches_scalar_ratio_on_every_lane(self) -> None:
        import numpy as np

        from rebrew.binary.similarity import _pair_ratio
        from rebrew.compare.similar import _ratio

        vals = [0.0, 1.0, 2.0, 5.0, -1.0, -5.0, float("nan"), float("inf"), float("-inf")]
        a = np.array([[v] for v in vals], dtype=float)
        b = np.array([vals], dtype=float)
        got = _pair_ratio(a, b)
        want = np.array([[_ratio(x, y) for y in vals] for x in vals])
        assert np.array_equal(got, want)

    def test_large_matrix_non_finite_counts_match_scalar(self) -> None:
        # Blocked path (>131072 cells): the nan/nan cell must still read as
        # full agreement, not the divide's masked zero.
        nan = float("nan")
        sig = _sig(MOV_RET, calls=nan, branches=1)
        m = score_matrix([sig] * 600, [sig] * 300)
        assert m[599, 299] == 100.0

    def test_non_finite_and_huge_histogram_counts_read_as_zero(self) -> None:
        # The cosine lane cleaned nothing: a NaN/inf mnemonic count made the
        # norm NaN and the score NaN (invalid JSON), and a huge-int count raised
        # OverflowError on the float conversion. The scalar _cosine reads those
        # histograms as empty (40.0 = the two 0/0 count terms only).
        import numpy as np

        for count in (float("nan"), float("inf"), 10**400):
            m = score_matrix(
                [_sig({"mov": count}, calls=0, branches=0)],
                [_sig({"mov": 1}, calls=0, branches=0)],
            )
            assert np.isfinite(m[0, 0])
            assert m[0, 0] == 40.0

    def test_huge_histogram_counts_do_not_overflow_the_cosine(self) -> None:
        # A 1e308 count overflowed both norms and the matmul to inf, so an
        # identical histogram scored inf/inf = NaN instead of 100.
        import numpy as np

        m = score_matrix(
            [_sig({"mov": 1e308}, calls=0, branches=0)],
            [_sig({"mov": 1e308}, calls=0, branches=0)],
        )
        assert np.isfinite(m[0, 0])
        assert m[0, 0] == 100.0

    def test_huge_call_count_reads_as_zero_like_scalar_ratio(self) -> None:
        m = score_matrix(
            [_sig(MOV_RET, calls=10**400, branches=1)],
            [_sig(MOV_RET, calls=1, branches=1)],
        )
        assert m[0, 0] == 80.0

    def test_count_agreement_table_path_matches_direct_on_every_lane(self) -> None:
        """The distinct-pair table gather must equal the direct ratio lanes.

        ``score_matrix`` rounds to six decimals, which can hide a lane the
        table gather misroutes, so the table path is compared here against
        the direct form (``_pair_ratio``) on every lane, including the
        non-finite and negative counts ``_ratio`` cleans to zero.  Sizes are
        chosen so the table path is taken (>= _COUNT_TABLE_MIN_CELLS cells
        with enough reuse) and a short batch exercises the direct path.
        """
        import numpy as np

        from rebrew.binary.similarity import _count_agreement, _pair_ratio

        vals = [0.0, 1.0, 2.0, 5.0, -1.0, float("nan"), float("inf")]
        # 100x100 sits exactly at _COUNT_TABLE_MIN_CELLS; 99x102 below it.
        for size_a, size_b in ((3, 3), (99, 102), (100, 100), (120, 120)):
            a = np.array([vals[i % len(vals)] for i in range(size_a)], dtype=float)
            b = np.array([vals[(i + 3) % len(vals)] for i in range(size_b)], dtype=float)
            want = 0.2 * _pair_ratio(a[:, None], b[None, :]) * 100.0
            assert np.array_equal(_count_agreement(a, b), want), (size_a, size_b)
        # The table path must actually run at the threshold size: a
        # one-cell table gather proves the lanes above compared two
        # direct forms with themselves.
        import rebrew.binary.similarity as sim

        widths: list[tuple] = []
        real_ratio = sim._pair_ratio

        def _spy(left, right):
            widths.append((left.shape, right.shape))
            return real_ratio(left, right)

        orig_ratio = sim._pair_ratio
        sim._pair_ratio = _spy  # type: ignore[misc]
        try:
            a = np.array([vals[i % len(vals)] for i in range(100)], dtype=float)
            b = np.array([vals[(i + 3) % len(vals)] for i in range(100)], dtype=float)
            _count_agreement(a, b)
        finally:
            sim._pair_ratio = orig_ratio  # type: ignore[misc]
        assert widths == [((7, 1), (1, 7))], widths

    def test_count_agreement_precomputed_matches_direct_on_every_lane(self) -> None:
        """The precomputed-b lane must equal the direct ratio lanes.

        ``_count_agreement`` assembles its own unique table per call;
        ``_count_agreement_precomputed`` reuses the right-hand uniques
        ``_prepare_score_inputs`` built once for every row block, and is
        what ``score_matrix``/``_best_matches`` actually run above
        ``_COUNT_TABLE_MIN_CELLS``. The existing table test covers only
        ``_count_agreement``, so a gather drift here (swapped inverse
        indices, a stale ``ib`` from a different right vector) would
        misroute count-agreement lanes in every large matrix while the
        small-matrix tests stay green. Compared lane-for-lane against
        the direct ``_pair_ratio`` form, including non-finite, negative
        and huge counts ``_ratio`` cleans to zero, and a spy proves the
        table path inside the precomputed form actually runs.
        """
        import numpy as np

        import rebrew.binary.similarity as sim
        from rebrew.binary.similarity import _count_agreement_precomputed, _pair_ratio

        vals = [0.0, 1.0, 2.0, 5.0, -1.0, -5.0, float("nan"), float("inf"), float("-inf"), 1e308]
        # Sizes straddle the in-function table threshold (10_000 cells
        # with reuse): 100x100 sits exactly on it with repeats, the
        # non-square pairs above it keep row/column gathers distinct
        # (a transposed gather must fail, not read as a square matrix),
        # and 3x3 / 50x50 below it take the direct fallback inside the form.
        for size_a, size_b in ((3, 3), (50, 50), (100, 100), (200, 80), (80, 150)):
            a = np.array([vals[i % len(vals)] for i in range(size_a)], dtype=float)
            b = np.array([vals[(i + 3) % len(vals)] for i in range(size_b)], dtype=float)
            ub, ib = np.unique(b, return_inverse=True)
            got = _count_agreement_precomputed(a, b, ub, ib)
            want = 0.2 * _pair_ratio(a[:, None], b[None, :]) * 100.0
            assert np.array_equal(got, want), (size_a, size_b)
        # score_matrix must take a unique-pair table above the threshold: every
        # ratio it computes for one distinct count per side is a single cell,
        # where the direct form would be a 600x300 block.
        cells: list[int] = []
        orig_ratio = sim._pair_ratio

        def _spy(left, right):
            cells.append(np.broadcast(left, right).size)
            return orig_ratio(left, right)

        sim._pair_ratio = _spy  # type: ignore[misc]
        try:
            nan_sig = _sig(MOV_RET, calls=float("nan"), branches=1)
            score_matrix([nan_sig] * 600, [nan_sig] * 300)
        finally:
            sim._pair_ratio = orig_ratio  # type: ignore[misc]
        # One table per count axis; >= proves both axes took the table form.
        assert len(cells) >= 2, cells
        assert all(c == 1 for c in cells), cells

    def test_score_matrix_histogram_lanes_match_scalar_cosine(self) -> None:
        """Every histogram lane must match the scalar cosine form exactly.

        ``score_matrix`` is the shared vectorised path behind
        ``similarity_score``/``_cosine``; a lane that drifts (wrong norm,
        dropped mnemonic, transposed matrix) changes scores gated at
        ``--min-score``.  Compared lane-for-lane against a scalar cosine
        plus the two count ratios, on random and edge inputs (empty and
        disjoint histograms, zero counts): not only through the final
        rounded aggregate.
        """
        import math
        import random

        import numpy as np

        from rebrew.compare.similar import _ratio

        rng = random.Random(7)
        vocab = [f"op{i}" for i in range(12)]

        def sig() -> dict:
            hist = {
                m: rng.randint(0, 5)
                for m in rng.sample(vocab, rng.randint(0, 6))
                if rng.random() < 0.8
            }
            return {
                "histogram": hist,
                "calls": rng.choice([0, 1, 4]),
                "branches": rng.choice([0, 2]),
            }

        def scalar(sa: dict, sb: dict) -> float:
            ha, hb = sa["histogram"], sb["histogram"]
            dot = sum(ha.get(m, 0) * hb.get(m, 0) for m in ha.keys() | hb.keys())
            na = math.sqrt(sum(v * v for v in ha.values()))
            nb = math.sqrt(sum(v * v for v in hb.values()))
            cos = dot / (na * nb) if na > 0 and nb > 0 else 0.0
            cos = min(1.0, max(0.0, cos))
            # Match score_matrix / _cosine: snap identical-histogram ulp dust.
            if cos > 1.0 - 8 * 2.220446049250313e-16:
                cos = 1.0
            raw = (
                0.6 * cos * 100.0
                + 0.2 * _ratio(sa["calls"], sb["calls"]) * 100.0
                + 0.2 * _ratio(sa["branches"], sb["branches"]) * 100.0
            )
            # Match score_matrix: bare floor, never round-then-floor (which
            # lifts nextafter(95, 0) onto the --min-score cut).
            return math.floor(raw * 1_000_000) / 1_000_000

        for _ in range(30):
            a = [sig() for _ in range(rng.randint(1, 9))]
            b = [sig() for _ in range(rng.randint(1, 9))]
            got = score_matrix(a, b)
            want = np.array([[scalar(x, y) for y in b] for x in a], dtype=float)
            assert got.shape == want.shape
            assert np.array_equal(got, want)
        # Planted fault: dropping the first row must fail the lane compare.
        assert not np.array_equal(got[1:], want)

    def test_score_matrix_matches_scalar_on_mantissa_boundary_counts(self) -> None:
        """Unequal ints past the float mantissa keep the floored score contract.

        ``score_matrix`` converts counts through float64 (so ``2**54 - 1`` and
        ``2**54`` collapse to one value) while the scalar ``_ratio`` int path
        caps unequal pairs just below 1.0. The gated six-decimal score the
        matrix emits must still match a scalar that mirrors its multiply
        order (``cos * 0.6 * 100``), lane for lane — including a short last
        batch of an odd-shaped matrix. Dropping the first cell is a planted
        fault the compare must reject. Against ``similarity_score`` (which
        scales the cosine as ``(cos * 100) * 0.6``) the documented 3e-6
        quantum still holds.
        """
        import math

        import numpy as np

        from rebrew.compare.similar import _ratio, similarity_score

        def scalar(sa: dict, sb: dict) -> float:
            ha, hb = sa["histogram"], sb["histogram"]
            dot = sum(ha.get(m, 0) * hb.get(m, 0) for m in ha.keys() | hb.keys())
            na = math.sqrt(sum(v * v for v in ha.values()))
            nb = math.sqrt(sum(v * v for v in hb.values()))
            cos = dot / (na * nb) if na > 0 and nb > 0 else 0.0
            cos = min(1.0, max(0.0, cos))
            if cos > 1.0 - 8 * 2.220446049250313e-16:
                cos = 1.0
            # Mirror score_matrix: ``*= 0.6`` then ``*= 100``, not ``* 100 * 0.6``.
            raw = (
                cos * 0.6 * 100.0
                + 0.2 * _ratio(sa["calls"], sb["calls"]) * 100.0
                + 0.2 * _ratio(sa["branches"], sb["branches"]) * 100.0
            )
            return math.floor(raw * 1_000_000) / 1_000_000

        boundaries = (
            (2**54 - 1, 2**54),
            (2**53 + 1, 2**53 + 2),
            (2**60 - 3, 2**60),
            (10**18, 10**18 + 1),
        )
        left: list[dict] = []
        right: list[dict] = []
        for i, (ca, cb) in enumerate(boundaries):
            left.append(
                {
                    "histogram": {"mov": 1 + (i % 3), "ret": 1},
                    "calls": ca,
                    "branches": boundaries[(i + 1) % len(boundaries)][0],
                }
            )
            right.append(
                {
                    "histogram": {"mov": 2, "add": i % 2},
                    "calls": cb,
                    "branches": boundaries[(i + 1) % len(boundaries)][1],
                }
            )
        # Odd shape: 5x4 spans a short last row relative to a wider B.
        left.append({"histogram": {}, "calls": 0, "branches": 0})
        got = score_matrix(left, right)
        want = np.array([[scalar(x, y) for y in right] for x in left], dtype=float)
        assert got.shape == (5, 4)
        assert np.array_equal(got, want)
        for sa, sb, cell in zip(left, right, got.diagonal(), strict=False):
            assert abs(float(cell) - similarity_score(sa, sb)) <= 3e-6
        # Planted fault: dropping the first cell must fail the lane compare.
        assert not np.array_equal(got.ravel()[1:], want.ravel())

    def test_blocked_table_lanes_match_scalar_with_cleaned_counts(self) -> None:
        """Blocked rows through the distinct-pair table keep scalar bits.

        ``score_matrix`` combines two lane splits the targeted tests cover
        separately: row blocking at ``_SCORE_BLOCK_CELLS`` cells and the
        ``_count_agreement`` distinct-pair gather at
        ``_COUNT_TABLE_MIN_CELLS`` cells.  A 120x100 matrix crosses both
        splits, and its first rows carry the counts ``clean_count``
        zeroes (huge int past float range, inf/nan, bool, negative) in
        both histogram and call/branch lanes, so a drift in cleaning,
        scaling, blocking or the gather that only shows past a split
        fails here lane for lane against the scalar form (cleaned counts,
        per-row scale, ``_ratio``), not through the final aggregate.
        """
        import math

        import numpy as np

        from rebrew.compare.similar import _ratio, clean_count

        def scalar(sa: dict, sb: dict) -> float:
            ha = {m: clean_count(c) for m, c in sa["histogram"].items()}
            hb = {m: clean_count(c) for m, c in sb["histogram"].items()}
            for hist in (ha, hb):
                if hist:
                    scale = max(hist.values())
                    if scale > 0:
                        for m in hist:
                            hist[m] /= scale
            dot = sum(ha.get(m, 0.0) * hb.get(m, 0.0) for m in ha.keys() | hb.keys())
            na = math.sqrt(sum(v * v for v in ha.values()))
            nb = math.sqrt(sum(v * v for v in hb.values()))
            cos = dot / (na * nb) if na > 0 and nb > 0 else 0.0
            cos = min(1.0, max(0.0, cos))
            # Match score_matrix / _cosine: snap identical-histogram ulp dust.
            if cos > 1.0 - 8 * 2.220446049250313e-16:
                cos = 1.0
            raw = (
                0.6 * cos * 100.0
                + 0.2 * _ratio(clean_count(sa["calls"]), clean_count(sb["calls"])) * 100.0
                + 0.2 * _ratio(clean_count(sa["branches"]), clean_count(sb["branches"])) * 100.0
            )
            # Match score_matrix: bare floor, never round-then-floor.
            return math.floor(raw * 1_000_000) / 1_000_000

        vals = [0, 1, 2, 5]
        pool = [
            _sig(
                {"mov": vals[i % 4], "ret": vals[(i + 1) % 4]},
                calls=vals[i % 4],
                branches=vals[(i + 2) % 4],
            )
            for i in range(120)
        ]
        pool[0] = _sig({"mov": 10**400}, calls=float("nan"), branches=1)
        pool[1] = _sig({"mov": 1e308, "ret": 1e308}, calls=1, branches=float("inf"))
        pool[2] = _sig({"mov": True, "ret": -5}, calls=-5, branches=2)
        pool[3] = _sig({"mov": 1.0}, calls=10**400, branches=0)
        got = score_matrix(pool, pool[:100])
        want = np.array([[scalar(x, y) for y in pool[:100]] for x in pool], dtype=float)
        assert got.shape == want.shape
        assert np.array_equal(got, want)

    def test_undecodable_skipped(self) -> None:
        a = [
            _fn(0x1000, 100, "f1", MOV_RET),
            {"va": 0x1100, "size": 10, "name": "bad", "signature": None},
        ]
        b = [_fn(0x2000, 100, "g1", MOV_RET)]
        r = aggregate_similarity(a, b)
        assert r["functions_a"] == 1  # the None-signature function is dropped
        assert r["overall"] == 100.0

    def test_best_matches_blocked_rows_match_score_matrix_argmax(self) -> None:
        """``_best_matches`` blocked rows equal the ``score_matrix`` argmax.

        ``aggregate_similarity`` streams row blocks through ``_best_matches``
        (one block of scratch at a time) instead of materialising the full
        matrix.  A row split at the block boundary (``_SCORE_BLOCK_CELLS //
        len(b)`` rows) must still pick the same best B function and the
        same best score, lane for lane, as ``argmax`` over the full
        ``score_matrix``, including ties (``argmax`` keeps the first) and
        an empty first row (cosine 0 everywhere, count points only).  The odd row count
        (fewer rows than bands, plus a short last batch) catches a band
        that starts a row late.  The block count is asserted so the test
        cannot pass by comparing the single-block path with itself.
        """
        import random

        import numpy as np

        import rebrew.binary.similarity as sim

        rng = random.Random(23)
        vocab = [f"op{i}" for i in range(16)]

        def _one() -> dict:
            return {
                "histogram": {m: rng.randint(0, 4) for m in rng.sample(vocab, rng.randint(0, 7))},
                "calls": rng.randint(0, 4),
                "branches": rng.randint(0, 4),
            }

        rows, cols = 700, 400
        sigs_a = [_one() for _ in range(rows)]
        sigs_b = [_one() for _ in range(cols)]
        # Ties and an empty row: duplicate the first B signature so two
        # columns tie exactly, and empty the first A signature so its
        # cosine lane is 0 everywhere (only count agreement remains).
        sigs_b[1] = dict(sigs_b[0])
        sigs_a[0] = {"histogram": {}, "calls": 0, "branches": 0}
        per_block = max(1, sim._SCORE_BLOCK_CELLS // cols)
        assert rows > per_block, "rows must span more than one block or the split is untested"

        idx, scores = sim._best_matches(sigs_a, sigs_b)
        full = score_matrix(sigs_a, sigs_b)
        want_idx = np.argmax(full, axis=1)
        want_scores = full[np.arange(rows), want_idx]
        assert np.array_equal(idx, want_idx)
        # Both paths bare-floor to 6dp (never round-then-floor, which lifts
        # ``nextafter(95, 0)`` onto the ``>= 95`` cut). Blocked vs full-matrix
        # accumulation can differ by one ulp before the floor quantum, so
        # compare within one millionth rather than requiring bit-identity.
        assert np.allclose(scores, want_scores, rtol=0.0, atol=1e-6)
        # Planted fault: dropping the first row's match must fail the compare.
        assert list(idx) != list(want_idx)[1:]

    def test_best_matches_keeps_just_below_95_under_the_cut(self) -> None:
        """``_best_matches`` must not lift ``nextafter(95, 0)`` onto 95.0.

        Concrete input: identical histograms (cosine snapped to 1.0) with
        call/branch agreement that yields a raw score of ``nextafter(95, 0)``.
        Round-then-floor used to store 95.0 and place the pair in the
        ``>= 95`` bucket; bare floor keeps 94.999999.
        """
        import math

        import rebrew.binary.similarity as sim

        # 60 (identical hist) + 20 * (749/1000) + 20 = 94.98 is below the cut;
        # force the winning cell through the same scale/floor path with an
        # injected just-below-95 value so the lift is tested without needing
        # a signature that lands exactly on nextafter(95, 0).
        just_below = math.nextafter(95.0, 0.0)
        scale_f = float(10**sim._SCORE_NOISE_DECIMALS)
        # Mirror the winning-vector floor in ``_best_matches``.
        floored = just_below * scale_f
        import numpy as np

        arr = np.array([floored], dtype=float)
        np.floor(arr, out=arr)
        arr /= scale_f
        assert arr[0] == 94.999999
        assert arr[0] < 95.0
        # And the call/branch shape that scores 94.98 stays under the cut end-to-end.
        idx, scores = sim._best_matches(
            [_sig(MOV_RET, calls=749, branches=1000)],
            [_sig(MOV_RET, calls=1000, branches=1000)],
        )
        assert idx.tolist() == [0]
        assert scores[0] == 94.98
        assert scores[0] < 95.0

    def test_aggregate_blocked_rows_match_scalar_oracle(self) -> None:
        """Blocked ``aggregate_similarity`` equals the scalar oracle, lane for lane.

        ``aggregate_similarity`` streams ``_best_matches`` row blocks; a
        band starting one row late past the first block would misassign
        that row's best match while the small-matrix tests stay green.
        With rows spanning several blocks and a short last batch, the
        full aggregate dict (overall/mean/median/buckets/low) must equal
        a scalar oracle built from ``score_matrix`` argmax, and the
        ``_best_matches`` call count asserted so the split is real.
        """
        import random

        import numpy as np

        import rebrew.binary.similarity as sim

        rng = random.Random(31)
        vocab = [f"op{i}" for i in range(16)]

        def _sig() -> dict:
            return {
                "histogram": {m: rng.randint(0, 4) for m in rng.sample(vocab, rng.randint(0, 7))},
                "calls": rng.randint(0, 4),
                "branches": rng.randint(0, 4),
            }

        rows, cols = 700, 400
        sigs_a = [_sig() for _ in range(rows)]
        sigs_b = [_sig() for _ in range(cols)]
        funcs_a = [
            {"va": 0x1000 + i * 0x10, "size": 10 + (i % 7) * 10, "name": f"a{i}", "signature": s}
            for i, s in enumerate(sigs_a)
        ]
        funcs_b = [
            {"va": 0x2000 + i * 0x10, "size": 20, "name": f"b{i}", "signature": s}
            for i, s in enumerate(sigs_b)
        ]
        per_block = max(1, sim._SCORE_BLOCK_CELLS // cols)
        assert rows > per_block, "rows must span more than one block or the split is untested"

        # Scalar oracle from the full matrix.
        full = score_matrix(sigs_a, sigs_b)
        want_idx = np.argmax(full, axis=1)
        want_scores = full[np.arange(rows), want_idx]
        got = aggregate_similarity(funcs_a, funcs_b)
        assert got["functions_a"] == rows and got["functions_b"] == cols
        # mean/median/overall: oracle floors of the same scores. Floor the
        # exact Fraction mean/median, not float(mean): 700 scores of 94.9
        # average to 94.89999999999998 in float64, and flooring that repr
        # reads 94.8 while the exact mean floors to 94.9.
        from fractions import Fraction

        exact_scores = [Fraction(repr(float(score))) for score in want_scores]
        ordered = sorted(exact_scores)
        n = len(ordered)
        exact_mean = sum(exact_scores, Fraction(0)) / n if n else Fraction(0)
        exact_median = (
            (ordered[n // 2] if n % 2 else (ordered[n // 2 - 1] + ordered[n // 2]) / 2)
            if n
            else Fraction(0)
        )

        def _floored_tenth(value: Fraction) -> float:
            return min(float((value * 10) // 1 / 10), 100.0) if value > 0 else 0.0

        assert got["mean"] == _floored_tenth(exact_mean)
        assert got["median"] == _floored_tenth(exact_median)
        assert got["overall"] == _floored_tenth(
            sum(
                (
                    Fraction(repr(float(score))) * int(f["size"])
                    for score, f in zip(want_scores, funcs_a, strict=True)
                ),
                Fraction(0),
            )
            / sum(int(f["size"]) for f in funcs_a)
        )
        import math

        assert len(got["buckets"]) == 4, got["buckets"]
        assert len(got["low"]) == 10, got["low"]
        for bucket in got["buckets"]:
            label = bucket["label"]
            if label.startswith("\u003e= 95"):
                want_count = int((want_scores >= 95.0).sum())
            elif label.startswith("85"):
                want_count = int(((want_scores >= 85.0) & (want_scores < 95.0)).sum())
            elif label.startswith("60"):
                want_count = int(((want_scores >= 60.0) & (want_scores < 85.0)).sum())
            else:
                want_count = int((want_scores < 60.0).sum())
            assert bucket["count"] == want_count, label
        # Low list: lowest scores first, each naming the oracle best match.
        # Stable order, matching aggregate_similarity: tied scores keep
        # inventory order (the unstable default reorders ties by n).
        order = np.argsort(want_scores, kind="stable")
        for entry, i in zip(got["low"], order[:10], strict=True):
            assert entry["va"] == f"0x{funcs_a[int(i)]['va']:08x}"
            assert entry["matches"]["va"] == f"0x{funcs_b[int(want_idx[i])]['va']:08x}"
            assert math.isfinite(entry["score"])


class TestCli:
    def _patch(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[Path, Path]:
        import rebrew.binary.similarity as bs

        target = tmp_path / "a.dll"
        target.write_bytes(b"MZfake")
        other = tmp_path / "b.dll"
        other.write_bytes(b"MZfake")
        import json as _json

        other_list = tmp_path / "b.json"
        other_list.write_text(
            _json.dumps([{"va": 0x2000, "size": 100, "name": "g1"}]), encoding="utf-8"
        )
        (tmp_path / "function_structure.json").write_text(
            _json.dumps([{"va": 0x1000, "size": 100, "name": "f1"}]), encoding="utf-8"
        )
        cfg = SimpleNamespace(target_binary=target, reversed_dir=tmp_path)
        monkeypatch.setattr("rebrew.binary.similarity.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            bs,
            "_load_side",
            lambda binary, func_list, arch, mode: [_fn(0x1000, 100, "f1", MOV_RET, calls=1)],
        )
        return other, other_list

    def test_runs_and_exits_zero(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        other, other_list = self._patch(monkeypatch, tmp_path)
        # Options before the positional (Typer callback convention).
        result = CliRunner().invoke(app, ["--other-list", str(other_list), str(other)])
        assert result.exit_code == 0
        assert "overall" in result.stderr.lower()

    def test_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        other, other_list = self._patch(monkeypatch, tmp_path)
        result = CliRunner().invoke(app, ["--json", "--other-list", str(other_list), str(other)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["overall"] == 100.0
        assert data["binary_a"].endswith("a.dll")

    def test_missing_target_inventory_is_refused_not_scored_zero(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A missing input must not read as a fully diverged binary."""
        other, other_list = self._patch(monkeypatch, tmp_path)
        (tmp_path / "function_structure.json").unlink()
        result = CliRunner().invoke(app, ["--json", "--other-list", str(other_list), str(other)])
        assert result.exit_code != 0, result.output
        assert "function_structure.json" in cli_payload(result)["error"]

    def test_identical_functions_are_not_listed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.binary.similarity as bs

        other, other_list = self._patch(monkeypatch, tmp_path)
        other.write_bytes(b"MZfake")
        monkeypatch.setattr(
            bs,
            "_load_side",
            lambda binary, func_list, arch, mode: [
                _fn(0x1000, 100, "same", MOV_RET),
                _fn(0x2000, 100, "other", PUSH_POP if binary == other else {"nop": 1}),
            ],
        )
        shown = CliRunner().invoke(app, ["--other-list", str(other_list), str(other)]).output
        listed = shown.partition("Least similar functions:\n")[2].splitlines()
        assert [" 0x00002000 other " in line for line in listed] == [True]

    def test_a_side_with_no_readable_function_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.binary.similarity as bs

        other, other_list = self._patch(monkeypatch, tmp_path)
        monkeypatch.setattr(
            bs,
            "_load_side",
            lambda binary, func_list, arch, mode: (
                [] if func_list == other_list else [_fn(0x1000, 100, "f1", MOV_RET)]
            ),
        )
        result = CliRunner().invoke(app, ["--json", "--other-list", str(other_list), str(other)])
        assert result.exit_code != 0, result.output
        assert "b.dll" in cli_payload(result)["error"]

    def test_other_target_of_another_architecture_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Its functions would be disassembled with this target's mode."""
        other, _other_list = self._patch(monkeypatch, tmp_path)
        other_cfg = SimpleNamespace(
            target_binary=other, reversed_dir=tmp_path, capstone_arch=3, capstone_mode=0
        )
        monkeypatch.setattr("rebrew.config.load_config", lambda **kw: other_cfg)
        result = CliRunner().invoke(app, ["--json", "--other-target", "CLIENT"])
        assert result.exit_code != 0, result.output
        assert "architecture" in cli_payload(result)["error"]

    def test_other_binary_missing_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cli import EXIT_ERROR

        cfg = SimpleNamespace(target_binary=tmp_path / "a.dll")
        monkeypatch.setattr("rebrew.binary.similarity.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(
            app, ["--other-list", str(tmp_path / "x.txt"), str(tmp_path / "nope.dll")]
        )
        assert result.exit_code == EXIT_ERROR, result.output
        assert "other binary not found" in result.output

    def test_missing_other_list_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cli import EXIT_ERROR

        target = tmp_path / "a.dll"
        target.write_bytes(b"MZfake")
        other = tmp_path / "b.dll"
        other.write_bytes(b"MZfake")
        cfg = SimpleNamespace(target_binary=target)
        monkeypatch.setattr("rebrew.binary.similarity.require_config", lambda **kw: cfg)
        # No --other-list and no --other-target → explicit error.
        result = CliRunner().invoke(app, [str(other)])
        assert result.exit_code == EXIT_ERROR
        assert "function inventory" in result.output

    def test_binary_derived_names_are_literal_terminal_text(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Crafted filename/function name must not restyle or forge lines."""
        import rebrew.binary.similarity as bs

        _other, other_list = self._patch(monkeypatch, tmp_path)
        other = tmp_path / "[bold]PWNED.dll"
        other.write_bytes(b"MZfake")
        evil = "x[/][dim]FAKE[/dim]" + chr(10) + "SECOND-LINE"
        monkeypatch.setattr(
            bs,
            "_load_side",
            lambda binary, func_list, arch, mode: [
                _fn(0x1000, 100, evil, XOR_RET if binary == other else MOV_RET)
            ],
        )
        result = CliRunner().invoke(app, ["--other-list", str(other_list), str(other)])
        assert result.exit_code == 0, result.output
        assert "[bold]PWNED.dll" in result.output
        assert chr(92) + "x0aSECOND-LINE" in result.output
        assert chr(10) + "SECOND-LINE" not in result.output
