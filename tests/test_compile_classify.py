"""Tests for compiler/compile.py classification: the central status decisions."""

import random
lazy from pathlib import Path

import pytest

from rebrew.compiler.compile import (
    NEAR_MATCH_DEN,
    NEAR_MATCH_NUM,
    UNCLASSIFIED_DIFF,
    CompareResult,
    classify_compare_result,
    classify_match_status,
    is_matched,
    matched_byte_count,
)


class TestMatchedByteCount:
    def test_matched_returns_total(self) -> None:
        assert matched_byte_count(100.0, matched=True, compared_len=9, total=12) == 12

    def test_scales_against_compared_len_not_total(self) -> None:
        # 50% of a 10B compared region must stay 5 even when total is 13.
        assert matched_byte_count(50.0, matched=False, compared_len=10, total=13) == 5

    def test_perfect_short_prefix_is_not_full_target(self) -> None:
        # 100% of a 5B truncated compare against a 100B target → 5, not 100.
        assert matched_byte_count(100.0, matched=False, compared_len=5, total=100) == 5

    def test_empty_compared(self) -> None:
        assert matched_byte_count(100.0, matched=False, compared_len=0, total=10) == 0

    def test_percent_reconstruction_floors_never_credits_a_byte(self) -> None:
        # 94.5% of 10 bytes is 9.45; round() would bank it to 9 but 45% of 10
        # is 4.5, which banker's rounding sends to 4 and half-up to 5.
        assert matched_byte_count(94.5, matched=False, compared_len=10, total=10) == 9
        assert matched_byte_count(45.0, matched=False, compared_len=10, total=10) == 4
        # 55% of 10 is 5.5: half-up would claim 6 of 10 matched.
        assert matched_byte_count(55.0, matched=False, compared_len=10, total=10) == 5

    def test_percent_round_trip_recovers_exact_count(self) -> None:
        # A percent computed as count/total*100 in float must reconstruct
        # the count: (1/3)*100/100*3 floors to 0 without the epsilon nudge.
        for count, total in [(1, 3), (2, 3), (1, 6), (4, 6), (59, 100), (60, 100)]:
            pct = (count / total) * 100
            assert matched_byte_count(pct, matched=False, compared_len=total, total=total) == count

    def test_floored_percent_round_trip_recovers_exact_count(self) -> None:
        # floored_match_percent sits up to one six-decimal step below the
        # share; flooring the product again lost a byte (1/3 read 0).
        from rebrew.compiler.result import floored_match_percent

        for count, total in [(1, 3), (2, 3), (999, 1001)]:
            pct = floored_match_percent(count, total)
            assert matched_byte_count(pct, matched=False, compared_len=total, total=total) == count

    def test_explicit_match_count_wins_over_percent(self) -> None:
        # A 1-decimal rounded percent of a 1500B body round-trips off-by-one;
        # the integer from classify must win.
        assert (
            matched_byte_count(
                0.1,
                matched=False,
                compared_len=1500,
                total=1500,
                match_count=1,
            )
            == 1
        )

    def test_classify_stores_match_count(self) -> None:
        # 4 of 5 bytes match → match_count 4, not a float reconstruction.
        r = classify_compare_result(
            False, "diff", b"\x55\x89\xe5\x90\x90", b"\x55\x89\xe5\x91\x90", None
        )
        assert r.match_count == 4
        assert (
            matched_byte_count(
                r.match_percent,
                matched=False,
                compared_len=5,
                total=5,
                match_count=r.match_count,
            )
            == 4
        )

    def test_floored_percent_never_reads_imperfect_share_as_whole(self) -> None:
        # (2**54 - 1) / 2**54 * 100 is 100.0 in float: one matching unit
        # short of whole must stay below 100.0 in integers, and an exact
        # share keeps 100.0.
        from rebrew.compiler.result import floored_match_percent

        n = 2**54
        # One unit short of whole: ``< 100.0`` also passes a 99.0 under-floor.
        assert floored_match_percent(n - 1, n) == 99.999999
        assert floored_match_percent(n, n) == 100.0
        assert floored_match_percent(1, 3) == 33.333333
        assert floored_match_percent(0, 3) == 0.0
        assert floored_match_percent(3, 0) == 0.0

    def test_huge_int_and_bool_percent_do_not_overflow(self) -> None:
        assert matched_byte_count(10**400, matched=False, compared_len=10, total=10) == 10
        assert matched_byte_count(True, matched=False, compared_len=100, total=100) == 0

    def test_epsilon_never_credits_phantom_byte_at_huge_length(self) -> None:
        # At 1e12 compared bytes the relative epsilon alone exceeds one
        # byte: a 999999999999/1e12 percent reconstructed as full length.
        total = 10**12
        pct = ((total - 1) / total) * 100
        assert matched_byte_count(pct, matched=False, compared_len=total, total=total) == total - 1


class TestClassifyCompareResult:
    def test_matched_no_relocs_exact(self) -> None:
        r = classify_compare_result(True, "match", b"\x55", b"\x55", None)
        assert r.status == "EXACT"
        assert r.matched is True
        assert r.match_percent == 100.0

    def test_matched_with_relocs_reloc(self) -> None:
        r = classify_compare_result(True, "match", b"\x55", b"\x55", [4])
        assert r.status == "RELOC"
        assert r.reloc_offsets == [4]

    def test_compile_error_in_message(self) -> None:
        r = classify_compare_result(False, "COMPILE_ERROR: syntax", None, None, None)
        assert r.status == "COMPILE_ERROR"
        assert r.obj_bytes is None
        assert r.match_percent == 0.0

    def test_no_obj_bytes_compile_error(self) -> None:
        r = classify_compare_result(False, "something", b"\x55", None, None)
        assert r.status == "COMPILE_ERROR"

    def test_missing_size(self) -> None:
        r = classify_compare_result(False, "MISSING SIZE metadata", b"\x55", b"\x55", None)
        assert r.status == "MISSING_SIZE"

    def test_missing_file(self) -> None:
        r = classify_compare_result(False, "MISSING FILE: x.c", b"\x55", b"\x55", None)
        assert r.status == "MISSING_FILE"

    def test_size_mismatch_flag(self) -> None:
        r = classify_compare_result(
            False, "bytes differ", b"\x55\x89", b"\x55", None, size_mismatch=True
        )
        assert r.status == "SIZE_MISMATCH"
        # 1 of 2 target bytes matches over the common prefix → exactly 50%.
        assert r.match_percent == 50.0
        assert r.delta == 1
        assert r.matched is False

    def test_size_mismatch_in_message(self) -> None:
        r = classify_compare_result(False, "SIZE_MISMATCH", b"\x55", b"\x55", None)
        assert r.status == "SIZE_MISMATCH"

    def test_near_matching(self) -> None:
        # 4 of 5 bytes match (one mismatch) → 80% → NEAR_MATCHING.
        r = classify_compare_result(
            False, "diff", b"\x55\x89\xe5\x90\x90", b"\x55\x89\xe5\x91\x90", None
        )
        assert r.status == "NEAR_MATCHING"
        assert r.delta == 1

    def test_at_threshold_is_near_matching(self) -> None:
        """Exactly at the threshold is NEAR_MATCHING: the comparison is
        inclusive (>=), so a `>` here demotes a still-close function to
        STUB with no test else catching it."""
        total = 10
        # Integer share (NUM/DEN), not ``int(0.60 * total)``: 0.60 is not
        # exactly 3/5 in binary, and the classifier gates on the fraction.
        count = total * NEAR_MATCH_NUM // NEAR_MATCH_DEN
        r = classify_compare_result(
            False,
            "diff",
            b"\x00" * count + b"\x01" * (total - count),
            b"\x00" * count + b"\x02" * (total - count),
            None,
        )
        assert r.match_percent == (NEAR_MATCH_NUM / NEAR_MATCH_DEN) * 100
        assert r.status == "NEAR_MATCHING"

    def test_just_below_threshold_is_stub(self) -> None:
        total = 10
        count = total * NEAR_MATCH_NUM // NEAR_MATCH_DEN - 1
        r = classify_compare_result(
            False,
            "diff",
            b"\x00" * count + b"\x01" * (total - count),
            b"\x00" * count + b"\x02" * (total - count),
            None,
        )
        # Five of ten match → 50%, one step under the 60% NEAR cut.
        # ``match_percent < threshold`` also passes a 0% mis-count.
        assert r.match_percent == 50.0
        assert r.status == "STUB"
        assert r.delta == total - count
        assert r.match_count == count

    def test_message_names_the_decided_status(self) -> None:
        """The compare step does not know NEAR_MATCHING from STUB yet; the
        message must carry the status classification decided, not both."""
        msg = f"{UNCLASSIFIED_DIFF}: 1 byte diffs"
        near = classify_compare_result(
            False, msg, b"\x55\x89\xe5\x90\x90", b"\x55\x89\xe5\x91\x90", None
        )
        stub = classify_compare_result(
            False, msg, b"\x55\x89\xe5\x90\x90", b"\xaa\xbb\xcc\xdd\xee", None
        )
        assert near.message == "NEAR_MATCHING: 1 byte diffs"
        assert stub.message == "STUB: 1 byte diffs"

    def test_stub_below_threshold(self) -> None:
        # 1 of 5 bytes match → 20% → STUB.
        r = classify_compare_result(
            False, "diff", b"\x55\x89\xe5\x90\x90", b"\xaa\xbb\xcc\xdd\xee", None
        )
        assert r.status == "STUB"
        assert r.delta == 5

    def test_vector_mask_matches_scalar_mask_on_every_lane(self) -> None:
        """The NumPy diff/reloc mask must equal a lane-for-lane scalar scan.

        ``classify_compare_result`` masks each reloc's 4-byte span with
        NumPy slices, then derives percent, delta, and stored match_count
        from the surviving lanes. Cases span truncated and padded sides,
        relocs before/after the common prefix, one straddling its end,
        duplicates, and a nonzero ``size_delta``, so a slice-clip or
        negative-index drift changes a lane the percent or delta must
        expose instead of being read as a byte verdict.
        """
        rng = random.Random(42)

        def _scalar(
            target: bytes, obj: bytes, relocs: list[int] | None, size_delta: int
        ) -> tuple[float, int, int]:
            cmp_len = min(len(target), len(obj))
            masked: set[int] = set()
            for r in relocs or []:
                if 0 <= r < cmp_len:
                    masked.update(range(r, min(r + 4, cmp_len)))
            mismatches = sum(1 for i in range(cmp_len) if target[i] != obj[i] and i not in masked)
            matching = cmp_len - mismatches
            # Integer-floored percent: float matching/len*100 rounds a
            # share one unit short of a whole percent up to it at scale.
            percent = (matching * 100_000_000 // len(target)) / 1_000_000 if target else 0.0
            delta = max(abs(len(target) - len(obj)), size_delta) + mismatches
            return percent, delta, matching

        cases: list[tuple[bytes, bytes, list[int] | None, int]] = [
            (b"\x01\x02\x03\x04\x05", b"\x01\x02\x09\x04\x05", [2], 0),
            (b"\x01\x02\x03\x04", b"\x09\x02\x03\x09", [-1, 4, 3], 0),
            (b"\x01\x02", b"\x01\x02\x03\x04", [1], 7),
            (b"", b"\x01\x02", [0], 0),
            (b"\x01", b"", None, 3),
            (b"\xaa" * 6, b"\xbb" * 6, [0, 0, 5, -4, 99], 0),
        ]
        for _ in range(80):
            n = rng.choice([0, 1, 2, 5, 17, 80])
            m = max(0, n + rng.choice([-3, -1, 0, 0, 1, 5]))
            target = bytes(rng.randrange(256) for _ in range(n))
            obj = bytes(rng.randrange(256) for _ in range(m))
            relocs = (
                [rng.randint(-2, n + 2) for _ in range(rng.randint(0, 5))]
                if rng.random() < 0.8
                else None
            )
            cases.append((target, obj, relocs, rng.choice([0, 0, 3, 9])))
        for target, obj, relocs, size_delta in cases:
            result = classify_compare_result(
                False, "diff", target, obj, relocs, size_delta=size_delta
            )
            want_percent, want_delta, want_count = _scalar(target, obj, relocs, size_delta)
            assert result.match_percent == want_percent, (target, obj, relocs, size_delta)
            assert result.delta == want_delta, (target, obj, relocs, size_delta)
            assert result.match_count == want_count, (target, obj, relocs, size_delta)
        # Planted fault: under-counting matches by one must fail the exact compare.
        last = cases[-1]
        last_result = classify_compare_result(
            False, "diff", last[0], last[1], last[2], size_delta=last[3]
        )
        want_percent, want_delta, want_count = _scalar(last[0], last[1], last[2], last[3])
        planted_count = want_count - 1 if want_count else 1
        assert (last_result.match_percent, last_result.delta, last_result.match_count) != (
            want_percent,
            want_delta,
            planted_count,
        )

    def test_count_compare_mismatches_forced_vector_and_fallback_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and no-numpy reloc masks equal the scalar mismatch count.

        ``_count_compare_mismatches`` routes through ``numpy_module`` so
        tests can force each form; the lane-for-lane classify cases above
        run whichever probe the process already selected, so a slice-clip
        or negative-index drift in the unused lane stays silent. Seeding
        the probe forces each form on truncated sides, straddling relocs,
        and empty buffers; under-counting mismatches by one is a planted
        fault the compare must reject.
        """
        import rebrew.utils as utils
        from rebrew.compiler.result import _count_compare_mismatches

        rng = random.Random(47)

        def _scalar(target: bytes, obj: bytes, relocs: list[int]) -> tuple[int, int]:
            cmp_len = min(len(target), len(obj))
            if cmp_len == 0:
                return 0, 0
            masked: set[int] = set()
            for r in relocs:
                if 0 <= r < cmp_len:
                    masked.update(range(r, min(r + 4, cmp_len)))
            mismatches = sum(1 for i in range(cmp_len) if target[i] != obj[i] and i not in masked)
            return mismatches, cmp_len

        cases: list[tuple[bytes, bytes, list[int]]] = [
            (b"", b"", []),
            (b"\x01\x02\x03\x04\x05", b"\x01\x02\x09\x04\x05", [2]),
            (b"\x01\x02\x03\x04", b"\x09\x02\x03\x09", [-1, 4, 3]),
            (b"\x01\x02", b"\x01\x02\x03\x04", [1]),
            (b"\xaa" * 6, b"\xbb" * 6, [0, 0, 5, -4, 99]),
        ]
        for _ in range(40):
            n = rng.choice([0, 1, 2, 5, 17, 64])
            m = max(0, n + rng.choice([-3, -1, 0, 0, 1, 5]))
            target = bytes(rng.randrange(256) for _ in range(n))
            obj = bytes(rng.randrange(256) for _ in range(m))
            relocs = [rng.randint(-2, n + 2) for _ in range(rng.randint(0, 5))]
            cases.append((target, obj, relocs))

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        for target, obj, relocs in cases:
            assert _count_compare_mismatches(target, obj, relocs) == _scalar(target, obj, relocs)

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        for target, obj, relocs in cases:
            want = _scalar(target, obj, relocs)
            got = _count_compare_mismatches(target, obj, relocs)
            assert got == want
            # Planted fault: under-counting mismatches by one must fail.
            if want[0]:
                assert got != (want[0] - 1, want[1])

    def test_reloc_slots_masked_in_percent(self) -> None:
        # Masking the differing byte at relocation offset 1 leaves a zero delta.
        r = classify_compare_result(
            False, "diff", b"\x55\xaa\xcc\xdd\xee", b"\x55\xbb\xcc\xdd\xee", [1]
        )
        assert r.status == "NEAR_MATCHING"  # 100% after masking the only mismatch
        assert r.delta == 0

    def test_negative_reloc_offset_masks_nothing(self) -> None:
        # Scalar parity: a negative reloc covers no bytes, so every differing
        # byte counts (a wrapping slice would mask the tail instead).
        r = classify_compare_result(False, "diff", b"\x01" * 8, b"\x02" * 8, [-1])
        assert r.match_percent == 0.0
        assert r.delta == 8
        assert r.status == "STUB"

    def test_short_obj_penalized(self) -> None:
        r = classify_compare_result(False, "diff", b"\x55\x89\xe5", b"\x55", None)
        # One shared byte of a 3-byte target → 33.333333%. ``< 60`` also
        # passes a scorer that dropped the length penalty and reported 50%.
        assert r.match_percent == 33.333333
        assert r.status == "STUB"
        assert r.match_count == 1
        # delta = abs(size diff) + mismatches; abs(3-1) already counts the 2
        # missing target bytes; adding `missing` again double-counted short objects.
        assert r.delta == 2

    @pytest.mark.parametrize(
        ("target_bytes", "obj_bytes", "size_delta", "expected_delta"),
        [
            (b"\x55\x89\xe5", b"", 0, 3),
            (b"", b"\x55\x89\xe5", 0, 3),
            (b"", b"", 3, 3),
            (b"", b"", 0, 0),
        ],
    )
    def test_empty_bytes_preserve_length_difference(
        self, target_bytes: bytes, obj_bytes: bytes, size_delta: int, expected_delta: int
    ) -> None:
        result = classify_compare_result(
            False,
            "SIZE_MISMATCH",
            target_bytes,
            obj_bytes,
            None,
            size_mismatch=True,
            size_delta=size_delta,
        )
        assert result.delta == expected_delta
        assert result.match_percent == 0.0
        assert result.matched is False

    def test_size_mismatch_delta_includes_truncated_length_diff(self) -> None:
        # The SIZE_MISMATCH caller truncates both sides before classifying and
        # passes the pre-truncation length difference; delta must include it
        # (10B vs 5B with 1 common-prefix diff → 6, not 1).
        r = classify_compare_result(
            False,
            "SIZE_MISMATCH",
            b"\x55\x89\xe5\x90\x90",  # truncated target (orig 10B)
            b"\x55\x89\xe5\x91\x90",  # truncated obj (orig 5B)
            None,
            size_mismatch=True,
            size_delta=5,
        )
        assert r.status == "SIZE_MISMATCH"
        assert r.delta == 6

    def test_truncated_length_diff_not_double_counted(self) -> None:
        # Callers pass truncated bytes plus the full length diff in
        # size_delta; summing both terms charged the missing tail twice
        # when the truncated sides also differed in length.
        r = classify_compare_result(
            False,
            "SIZE_MISMATCH",
            b"\x55\x89\xe5\x90\x90",
            b"\x55\x89\xe5",
            None,
            size_mismatch=True,
            size_delta=5,
        )
        assert r.delta == 5

    def test_size_mismatch_without_size_delta_unchanged(self) -> None:
        # Direct classify on untruncated bytes still counts the size diff via
        # abs(len diff); size_delta defaults to 0.
        r = classify_compare_result(False, "SIZE_MISMATCH", b"\x55\x89\xe5", b"\x55", None)
        assert r.status == "SIZE_MISMATCH"
        assert r.delta == 2

    def test_full_obj_size_passthrough(self) -> None:
        """full_obj_size records the pre-truncation compiled size so
        rebrew test --fix-sizes can correct a stale SIZE annotation."""
        r = classify_compare_result(
            False,
            "SIZE_MISMATCH",
            b"\x55\x89\xe5",  # truncated target
            b"\x55\x89\xe5",  # truncated obj (orig 12B)
            None,
            size_mismatch=True,
            size_delta=9,
            full_obj_size=12,
        )
        assert r.status == "SIZE_MISMATCH"
        assert r.full_obj_size == 12

    def test_full_obj_size_none_by_default(self) -> None:
        r = classify_compare_result(True, "match", b"\x55", b"\x55", None)
        assert r.full_obj_size is None

    def test_matched_preserves_full_obj_size(self) -> None:
        # The --fix-sizes reclassification rebuilds a matched result from a
        # truncated SIZE_MISMATCH view; the full size must survive so JSON
        # reporting is not re-truncated.
        r = classify_compare_result(True, "match", b"\x55", b"\x55", None, full_obj_size=12)
        assert r.matched is True
        assert r.full_obj_size == 12

    def test_minimal_body_vs_large_target_is_stub(self) -> None:
        """A 3-byte `return 0` skeleton body against a 42-byte target must
        classify STUB (unimplemented skeleton), not a bare SIZE_MISMATCH;
        the caller truncates the longer side, so the original lengths arrive
        via full_obj_size / full_target_size."""
        r = classify_compare_result(
            False,
            "SIZE_MISMATCH: Size 3B vs 42B (0 byte diffs in common prefix)",
            b"\x33\xc0\xc3",  # target truncated to candidate length by caller
            b"\x33\xc0\xc3",
            None,
            size_mismatch=True,
            size_delta=39,
            full_obj_size=3,
            full_target_size=42,
        )
        assert r.status == "STUB"
        assert "stub body" in r.message
        assert "42B" in r.message

    def test_absolute_size_delta_does_not_invent_a_stub(self) -> None:
        """size_delta is an absolute gap. Both truncated views are the short
        side, so adding the gap to the target would call a 24B object a 4B
        stub against a 24B target."""
        short = b"\x33\xc0\xc3\x90"
        result = classify_compare_result(
            False,
            "SIZE_MISMATCH",
            short,
            short,
            None,
            size_mismatch=True,
            size_delta=20,
        )
        assert result.status == "SIZE_MISMATCH"
        assert "stub body" not in result.message

    def test_minimal_body_without_full_sizes_stays_size_mismatch(self) -> None:
        """Without the original lengths (other callers), the heuristic falls
        back to the truncated view (no false STUB)."""
        r = classify_compare_result(
            False,
            "SIZE_MISMATCH",
            b"\x33\xc0\xc3",
            b"\x33\xc0\xc3",
            None,
            size_mismatch=True,
        )
        assert r.status == "SIZE_MISMATCH"


class TestClassifyMatchStatus:
    """classify_match_status: raw-result → EXACT/RELOC/NEAR_MATCHING/STUB.

    The threshold boundary is inclusive (>= NEAR_MATCH_THRESHOLD), and a
    zero-length target must classify STUB rather than divide by zero.
    """

    def test_matched_no_relocs_exact(self) -> None:
        assert classify_match_status(True, 10, 10, []) == "EXACT"

    def test_matched_default_relocs_exact(self) -> None:
        # The default relocs sentinel (empty tuple) must behave like [].
        assert classify_match_status(True, 10, 10) == "EXACT"

    def test_matched_with_relocs_reloc(self) -> None:
        assert classify_match_status(True, 9, 10, [4]) == "RELOC"

    def test_at_threshold_is_near_matching(self) -> None:
        # Exactly at the threshold counts as NEAR_MATCHING (>=, not >).
        total = 100
        count = total * NEAR_MATCH_NUM // NEAR_MATCH_DEN
        status = classify_match_status(False, count, total)
        assert status == "NEAR_MATCHING"

    def test_just_below_threshold_is_stub(self) -> None:
        total = 100
        count = total * NEAR_MATCH_NUM // NEAR_MATCH_DEN - 1
        status = classify_match_status(False, count, total)
        assert status == "STUB"

    def test_above_threshold_near_matching(self) -> None:
        assert classify_match_status(False, 90, 100) == "NEAR_MATCHING"

    def test_zero_total_is_stub_not_crash(self) -> None:
        # Empty comparison (both sides zero-length): no ZeroDivisionError.
        assert classify_match_status(False, 0, 0) == "STUB"

    def test_zero_total_with_relocs_still_unmatched(self) -> None:
        # Relocs never promote a non-matching result to RELOC.
        assert classify_match_status(False, 0, 0, [4]) == "STUB"

    def test_float_round_up_below_threshold_is_stub(self) -> None:
        # 59999999999999997/10**17 is exactly 0.6 as a float but just
        # below 3/5 exactly: the float compare promoted it to
        # NEAR_MATCHING. The exact integer compare must not.
        total = 100_000_000_000_000_000
        assert classify_match_status(False, total * 3 // 5 - 3, total) == "STUB"
        assert classify_match_status(False, total * 3 // 5, total) == "NEAR_MATCHING"


class TestIsMatched:
    def test_matched_statuses(self) -> None:
        # Pin against the owner set, not a literal duplicate: if
        # MATCHED_STATUSES gains/loses a member (e.g. PROVEN, ADR 024),
        # this test must notice via is_matched disagreeing with the set.
        from rebrew.workspace.status import MATCHED_STATUSES

        assert MATCHED_STATUSES == ("EXACT", "RELOC")
        for status in MATCHED_STATUSES:
            assert is_matched(status) is True, status

    def test_matched_statuses_canonicalized(self) -> None:
        """Hand-edited lowercase / NEAR_MATCH alias still count as matched."""
        assert is_matched("exact") is True
        assert is_matched("reloc") is True

    def test_unmatched_statuses(self) -> None:
        # PROVEN bytes differ from the target: not matched.
        unmatched = ("STUB", "NEAR_MATCHING", "SIZE_MISMATCH", "", "COMPILE_ERROR", "PROVEN")
        for status in unmatched:
            assert is_matched(status) is False, status

    def test_clears_blocker_requires_matched_and_no_inline_asm(self, tmp_path: Path) -> None:
        """``clears_blocker`` gates BLOCKER removal on promotion.

        No direct test called it: a regression clearing the blocker for
        PROVEN/NEAR_MATCHING, or clearing it while the source still has
        inline asm the blocker documents (or cannot be read), passed
        because promotion paths only use matched statuses on readable
        sources.
        """
        from rebrew.compiler.compile import clears_blocker

        source = tmp_path / "game.c"
        source.write_text("int f(void) { return 0; }", encoding="utf-8")
        assert clears_blocker("EXACT", source) is True
        assert clears_blocker("RELOC", source) is True
        assert clears_blocker("PROVEN", source) is False
        assert clears_blocker("NEAR_MATCHING", source) is False
        assert clears_blocker("bogus", source) is False
        source.write_text("void f(void) { __asm { nop } }", encoding="utf-8")
        assert clears_blocker("EXACT", source) is False
        assert clears_blocker("EXACT", tmp_path / "missing.c") is False

    def test_real_tiny_function_not_stub(self) -> None:
        """A genuinely tiny candidate (5B) against a small target (8B) is not
        a stub: target < _STUB_TARGET_MIN."""
        r = classify_compare_result(
            False,
            "SIZE_MISMATCH",
            b"\x33\xc0\xc3\x90\x90\x90\x90\x90",  # target truncated to 5
            b"\x33\xc0\xc3\x90\x90",
            None,
            size_mismatch=True,
            size_delta=3,
            full_obj_size=5,
            full_target_size=8,
        )
        assert r.status == "SIZE_MISMATCH"


class TestCompareResultInvariant:
    @pytest.mark.parametrize(
        ("matched", "status"),
        [(False, "EXACT"), (False, "RELOC"), (True, "NEAR_MATCHING"), (True, "PROVEN")],
    )
    def test_rejects_matched_contradicting_status(self, matched: bool, status: str) -> None:
        with pytest.raises(ValueError, match="contradicts status"):
            CompareResult(
                matched=matched,
                status=status,  # ty: ignore[invalid-argument-type]  # parametrized Literal
                match_percent=0.0,
                delta=0,
                obj_bytes=None,
                reloc_offsets=None,
            )
