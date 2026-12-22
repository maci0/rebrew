"""Tests for the binary similarity search (`rebrew similarity function`)."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import capstone
import pytest

import rebrew.compare.similar as similar_mod
from rebrew.binary import similarity
from rebrew.cache_scope import PERSISTENT_CACHES
from rebrew.config import ProjectConfig
from rebrew.formats import binary_loader

# Hand-crafted 32-bit x86 blobs.
_CALL_RET = b"\xe8\x00\x00\x00\x00\xc3"  # call +0; ret
_RET = b"\xc3"  # ret
_JMP_RET = b"\xeb\x00\xc3"  # jmp short +0; ret
_THREE_RETS = b"\xc3\xc3\xc3"  # ret; ret; ret


class TestDisasmSignature:
    def test_ret(self) -> None:
        sig = similar_mod.disasm_signature(_RET, 0x1000, "CS_ARCH_X86", "CS_MODE_32")
        assert sig is not None
        assert sig["histogram"] == {"ret": 1}
        assert sig["calls"] == 0
        assert sig["branches"] == 0

    def test_call_and_branch_counts(self) -> None:
        with patch.object(capstone.Cs, "disasm", side_effect=AssertionError("full decode")):
            sig = similar_mod.disasm_signature(_CALL_RET, 0x1000, "CS_ARCH_X86", "CS_MODE_32")
        assert sig is not None
        assert sig["calls"] == 1
        assert sig["histogram"]["ret"] == 1

        jmp_sig = similar_mod.disasm_signature(_JMP_RET, 0x1000, "CS_ARCH_X86", "CS_MODE_32")
        assert jmp_sig is not None
        assert jmp_sig["branches"] == 1

    def test_empty_returns_none(self) -> None:
        assert similar_mod.disasm_signature(b"", 0x1000, "CS_ARCH_X86", "CS_MODE_32") is None


class TestSizeOrZeroFloatRange:
    def test_float_past_exact_int_range_reads_as_zero(self) -> None:
        """Past 2**53 a float cannot name every integer: float(2**60+1) is 2**60."""
        assert similar_mod._size_or_zero(float(2**53)) == 2**53
        assert similar_mod._size_or_zero(float(2**60 + 1)) == 0


class TestCosine:
    def test_identical(self) -> None:
        assert similar_mod._cosine({"mov": 3, "ret": 1}, {"mov": 3, "ret": 1}) == pytest.approx(1.0)

    def test_disjoint(self) -> None:
        assert similar_mod._cosine({"mov": 1}, {"ret": 1}) == pytest.approx(0.0)

    def test_partial(self) -> None:
        score = similar_mod._cosine({"a": 1, "b": 1}, {"a": 1})
        assert score == pytest.approx(1 / 2**0.5)  # 1 / (sqrt(2) * 1), not merely in (0, 1)


class TestSimilarityScore:
    def test_identical_sigs_score_100(self) -> None:
        sig = similar_mod.disasm_signature(_CALL_RET, 0, "CS_ARCH_X86", "CS_MODE_32")
        assert similar_mod.similarity_score(sig, sig) == 100.0

    def test_identical_sigs_with_sizes_score_100(self) -> None:
        sig = similar_mod.disasm_signature(_CALL_RET, 0, "CS_ARCH_X86", "CS_MODE_32")
        assert similar_mod.similarity_score(sig, sig, 6, 6) == 100.0

    def test_size_mismatch_penalized(self) -> None:
        """Same opcode mix at wildly different sizes must not score ~100."""
        sig = similar_mod.disasm_signature(_CALL_RET, 0, "CS_ARCH_X86", "CS_MODE_32")
        # Identical histogram/calls/branches (80 points) plus a size term
        # for 10-vs-1000 that floors to 0.2: any ``< 90`` would also pass
        # a dropped size term (exactly 80.0) or a full one (100.0).
        assert similar_mod.similarity_score(sig, sig, 10, 1000) == 80.2

    def test_unknown_size_skips_penalty(self) -> None:
        sig = similar_mod.disasm_signature(_CALL_RET, 0, "CS_ARCH_X86", "CS_MODE_32")
        assert similar_mod.similarity_score(sig, sig, 0, 6) == 100.0
        assert similar_mod.similarity_score(sig, sig, None, None) == 100.0

    def test_longer_body_with_the_same_mix_scores_below_the_threshold(self) -> None:
        """The regression cross-import hit: one small function was the best
        match for 59 unrelated destinations because the caller passed no
        sizes and the histogram said "identical"."""
        short = similar_mod.disasm_signature(_CALL_RET, 0, "CS_ARCH_X86", "CS_MODE_32")
        long_sig = similar_mod.disasm_signature(_CALL_RET * 20, 0, "CS_ARCH_X86", "CS_MODE_32")
        assert short["size"] == len(_CALL_RET)
        assert similar_mod.similarity_score(short, long_sig) == 66.75

    def test_just_below_gate_stays_below_after_six_decimal_floor(self) -> None:
        """60 (histogram) + 40 * 0.874999999 (calls/branches) = 94.99999996
        exactly: nearest rounding at six decimals read it as 95.0, across
        the ``>= 95.0`` gate. Floored, it stays below."""
        sig_a = {"histogram": {"mov": 500}, "calls": 4374999995, "branches": 4374999995}
        sig_b = {"histogram": {"mov": 500}, "calls": 5000000000, "branches": 5000000000}
        score = similar_mod.similarity_score(sig_a, sig_b)
        assert score == 94.999999
        assert score < 95.0

    def test_none_returns_zero(self) -> None:
        sig = similar_mod.disasm_signature(_CALL_RET, 0, "CS_ARCH_X86", "CS_MODE_32")
        assert similar_mod.similarity_score(sig, None) == 0.0
        assert similar_mod.similarity_score(None, sig) == 0.0

    def test_different_sigs_score_lower(self) -> None:
        a = similar_mod.disasm_signature(_CALL_RET, 0, "CS_ARCH_X86", "CS_MODE_32")
        b = similar_mod.disasm_signature(_THREE_RETS, 0, "CS_ARCH_X86", "CS_MODE_32")
        # Histogram cosine 1-based overlap plus call/branch/size terms
        # floor to 60.355339; the (0, 100) range alone passes any score
        # a shifted weight produces.
        assert similar_mod.similarity_score(a, b) == 60.355339


class TestFindSimilar:
    def _setup(
        self, monkeypatch: pytest.MonkeyPatch, extract: dict[int, bytes]
    ) -> list[dict[str, Any]]:
        registry: dict[int, dict[str, Any]] = {
            0x1000: {"canonical_size": 6, "list_name": "_query"},
            0x2000: {"canonical_size": 6, "list_name": "_twin"},
            0x3000: {"canonical_size": 3, "list_name": "_other"},
        }
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda funcs, cfg, bin_path: registry,
        )
        monkeypatch.setattr(binary_loader, "load_binary", lambda _: object())
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda binary, va, size, *, trim_padding: extract.get(va, b""),
        )
        cfg = type(
            "Cfg",
            (),
            {
                "capstone_arch": "CS_ARCH_X86",
                "capstone_mode": "CS_MODE_32",
                "reversed_dir": Path("/tmp"),
                "target_binary": Path("/tmp/target.dll"),
            },
        )()

        def run(**kw: Any) -> list[dict[str, Any]]:
            return similar_mod.find_similar(cfg, 0x1000, **kw)

        return [run, registry]

    def test_ranks_and_excludes_query(self, monkeypatch: pytest.MonkeyPatch) -> None:
        run, _reg = self._setup(
            monkeypatch,
            {
                0x1000: _CALL_RET,
                0x2000: _CALL_RET,  # identical to query
                0x3000: _THREE_RETS,  # different
            },
        )
        results = run()
        vas = [r["va"] for r in results]
        assert vas == ["0x00002000", "0x00003000"]
        assert "0x00001000" not in vas
        assert results[0]["score"] == 100.0
        assert results[0]["name"] == "_twin"
        assert results[0]["size"] == 6

    def test_a_second_query_disassembles_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        run, _reg = self._setup(
            monkeypatch, {0x1000: _CALL_RET, 0x2000: _CALL_RET, 0x3000: _THREE_RETS}
        )
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        expected = run()
        token = PERSISTENT_CACHES.set(True)
        try:
            assert run() == expected

            def _unexpected(*_args: Any) -> None:
                raise AssertionError("disassembled again")

            monkeypatch.setattr(similar_mod, "_disasm_signature_resolved", _unexpected)
            assert run() == expected
        finally:
            PERSISTENT_CACHES.reset(token)

    def test_min_score_filters(self, monkeypatch: pytest.MonkeyPatch) -> None:
        run, _reg = self._setup(
            monkeypatch,
            {
                0x1000: _CALL_RET,
                0x2000: _CALL_RET,
                0x3000: _THREE_RETS,
            },
        )
        results = run(min_score=70.0)
        assert [r["va"] for r in results] == ["0x00002000"]

    def test_size_prefilter_skips_infeasible_candidate(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """At ``min_score=95`` a size ratio of 0.70 cannot qualify: max score
        is 80 + 20 * 0.70 = 94 (``_weighted_score`` weights). The pre-filter
        must skip its disassembly instead of keeping it on the old 85/15
        threshold (0.667), which scored-and-discarded it."""
        seen: list[int] = []

        def extract(binary: Any, va: int, size: int, *, trim_padding: bool) -> bytes:
            seen.append(va)
            return _CALL_RET

        registry: dict[int, dict[str, Any]] = {
            0x1000: {"canonical_size": 100, "list_name": "_query"},
            0x2000: {"canonical_size": 70, "list_name": "_twin"},
        }
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda funcs, cfg, bin_path: registry,
        )
        monkeypatch.setattr(binary_loader, "load_binary", lambda _: object())
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_bytes_at_va", extract)
        cfg = type(
            "Cfg",
            (),
            {
                "capstone_arch": "CS_ARCH_X86",
                "capstone_mode": "CS_MODE_32",
                "reversed_dir": Path("/tmp"),
                "target_binary": Path("/tmp/target.dll"),
            },
        )()
        assert similar_mod.find_similar(cfg, 0x1000, min_score=95.0) == []
        assert 0x2000 not in seen

    def test_float_canonical_size_is_not_truncated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # int(12.9) invented a 12-byte query and sliced the image; a
        # fractional inventory size must read as absent (no candidates).
        registry: dict[int, dict[str, Any]] = {
            0x1000: {"canonical_size": 12.9, "list_name": "_query"},
            0x2000: {"canonical_size": 12, "list_name": "_twin"},
        }
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda funcs, cfg, bin_path: registry,
        )
        monkeypatch.setattr(binary_loader, "load_binary", lambda _: object())
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("must not extract")),
        )
        cfg = type(
            "Cfg",
            (),
            {
                "capstone_arch": "CS_ARCH_X86",
                "capstone_mode": "CS_MODE_32",
                "reversed_dir": Path("/tmp"),
                "target_binary": Path("/tmp/target.dll"),
            },
        )()
        assert similar_mod.find_similar(cfg, 0x1000) == []

    def test_size_prefilter_keeps_exact_cut_and_skips_just_below(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """At ``min_score=95`` the feasible ratio is exactly 0.75.

        ``20 * lo >= need * hi`` keeps 75/100 and skips 74/100. A float
        ``lo/hi + 1e-9`` comparison drifted either side of the cut.
        """
        seen: list[int] = []

        def extract(binary: Any, va: int, size: int, *, trim_padding: bool) -> bytes:
            seen.append(va)
            return _CALL_RET

        registry: dict[int, dict[str, Any]] = {
            0x1000: {"canonical_size": 100, "list_name": "_query"},
            0x2000: {"canonical_size": 75, "list_name": "_at_cut"},
            0x3000: {"canonical_size": 74, "list_name": "_below"},
        }
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda funcs, cfg, bin_path: registry,
        )
        monkeypatch.setattr(binary_loader, "load_binary", lambda _: object())
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_bytes_at_va", extract)
        cfg = type(
            "Cfg",
            (),
            {
                "capstone_arch": "CS_ARCH_X86",
                "capstone_mode": "CS_MODE_32",
                "reversed_dir": Path("/tmp"),
                "target_binary": Path("/tmp/target.dll"),
            },
        )()
        similar_mod.find_similar(cfg, 0x1000, min_score=95.0)
        assert 0x1000 in seen  # query itself
        assert 0x2000 in seen  # exact cut kept for scoring
        assert 0x3000 not in seen  # just below skipped before disassembly

    def test_top_limits(self, monkeypatch: pytest.MonkeyPatch) -> None:
        run, _reg = self._setup(
            monkeypatch,
            {
                0x1000: _CALL_RET,
                0x2000: _CALL_RET,
                0x3000: _THREE_RETS,
            },
        )
        results = run(top=1)
        assert [r["va"] for r in results] == ["0x00002000"]

    def test_vector_scores_match_scalar_oracle_within_quantum(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``find_similar`` lanes stay within the scalar quantum, lane for lane.

        ``find_similar`` computes cosines through ``score_matrix`` (floored
        to six decimals), rescales via ``_unscale_cosine``, then re-weights
        with ``_weighted_score`` and the inventory sizes, a reassociation the
        scalar ``similarity_score`` lane never takes. Each result is checked
        against ``similarity_score`` on the same pair of signatures, so a
        dropped size term or a misindexed lane moves a score past the bound.
        Tolerance is 3e-6 (two six-decimal floors), far below any weight or
        term drift.
        """
        import random

        # push, pop, call, je, mov, add, ret, nop, xor, jmp: varied histograms and counts.
        vocab = [
            b"\x50",
            b"\x58",
            b"\xe8\x00\x00\x00\x00",
            b"\x74\x00",
            b"\x89\xc3",
            b"\x01\xd8",
            b"\xc3",
            b"\x90",
            b"\x31\xc0",
            b"\xeb\x00",
        ]
        rng = random.Random(20261208)
        cfg = type(
            "Cfg",
            (),
            {
                "capstone_arch": "CS_ARCH_X86",
                "capstone_mode": "CS_MODE_32",
                "target_binary": Path("target.dll"),
            },
        )()
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda cfg: [])
        monkeypatch.setattr(binary_loader, "load_binary", lambda _: object())
        for _ in range(20):
            code = {
                0x1000 + 0x100 * i: b"".join(rng.choices(vocab, k=rng.randint(1, 30)))
                for i in range(26)
            }
            registry = {
                va: {"canonical_size": len(body), "list_name": f"f{va:x}"}
                for va, body in code.items()
            }
            monkeypatch.setattr(
                "rebrew.catalog.build_function_registry",
                lambda funcs, cfg, bin_path, registry=registry: registry,
            )
            monkeypatch.setattr(
                "rebrew.formats.binary_loader.extract_bytes_at_va",
                lambda binary, va, size, *, trim_padding, code=code: code[va][:size],
            )
            results = similar_mod.find_similar(cfg, 0x1000, top=len(code))
            assert len(results) == len(code) - 1
            query = similar_mod.disasm_signature(code[0x1000], 0x1000, "CS_ARCH_X86", "CS_MODE_32")
            for row in results:
                va = int(row["va"], 16)
                assert (row["name"], row["size"]) == (f"f{va:x}", len(code[va]))
                cand = similar_mod.disasm_signature(code[va], va, "CS_ARCH_X86", "CS_MODE_32")
                want = similar_mod.similarity_score(query, cand)
                assert abs(row["score"] - want) <= 3e-6, (row, want)


class TestFindSimilarEdgeCases:
    def test_negative_query_size_precedes_binary_load(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        run, _ = TestFindSimilar()._setup(monkeypatch, {})
        with (
            patch.object(binary_loader, "load_binary", side_effect=AssertionError("binary load")),
            pytest.raises(ValueError, match="size must be non-negative"),
        ):
            run(size=-1)

    def test_query_extract_none_returns_empty(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Empty bytes → disasm_signature returns None → no results.
        run, _ = TestFindSimilar()._setup(monkeypatch, {0x1000: b""})
        assert run() == []

    def test_query_sig_none_returns_empty(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compare.similar as similar_mod

        run, _ = TestFindSimilar()._setup(monkeypatch, {0x1000: b"\x90" * 6})
        monkeypatch.setattr(similar_mod, "disasm_signature", lambda *a, **k: None)
        assert run() == []

    def test_zero_size_candidates_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        run, registry = TestFindSimilar()._setup(
            monkeypatch, {0x1000: _CALL_RET, 0x2000: _CALL_RET, 0x3000: _THREE_RETS}
        )
        registry[0x2000]["canonical_size"] = 0
        results = run()
        # 0x3000 (canonical 3) still compares; 0x2000 is skipped. Exact:
        # a bare ``all(va != ...)`` also passes when the search returns
        # nothing at all, which would hide the twin and the survivor.
        assert [r["va"] for r in results] == ["0x00003000"]
        assert results[0]["name"] == "_other"

    def test_candidate_sig_none_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compare.similar as similar_mod

        run, _ = TestFindSimilar()._setup(
            monkeypatch, {0x1000: _CALL_RET, 0x2000: _CALL_RET, 0x3000: _THREE_RETS}
        )
        real_sig = similar_mod.disasm_signature

        def _sig(code, va, cs_arch, cs_mode):
            if va == 0x2000:
                return None
            return real_sig(code, va, cs_arch, cs_mode)

        monkeypatch.setattr(similar_mod, "disasm_signature", _sig)
        results = run()
        # Exact survivor, as in the zero-size case above: a sig-None
        # twin is skipped while 0x3000 still compares.
        assert [r["va"] for r in results] == ["0x00003000"]
        assert results[0]["name"] == "_other"

    def test_cosine_zero_denominator(self) -> None:
        from rebrew.compare.similar import _cosine

        assert _cosine({}, {}) == 0.0
        assert _cosine({"push": 2}, {}) == 0.0

    def test_ratio_zero_side(self) -> None:
        from rebrew.compare.similar import _ratio

        assert _ratio(0, 5) == 0.0
        assert _ratio(5, 0) == 0.0
        assert _ratio(0, 0) == 1.0  # a == b
        assert _ratio(4, 2) == 0.5

    def test_ratio_huge_int_and_bool(self) -> None:
        from rebrew.compare.similar import _ratio

        assert _ratio(10**400, 10**400) == 1.0
        assert _ratio(10**400, 1) == 0.0
        assert _ratio(True, 1) == 0.0

    def test_ratio_non_numeric_count_reads_like_vector_lane(self) -> None:
        from rebrew.compare.similar import _ratio

        # A corrupt signature's string/None count used to raise TypeError
        # out of the scalar lane while the vector lane read it via
        # ``clean_count``; both lanes now agree.
        assert _ratio("5", 10) == 0.5  # type: ignore[arg-type]
        assert _ratio(None, 0) == 1.0  # type: ignore[arg-type]
        assert _ratio("x", 1) == 0.0  # type: ignore[arg-type]

    def test_ratio_unequal_huge_counts_do_not_read_as_equal(self) -> None:
        import math

        from rebrew.compare.similar import _ratio

        # (2**54 - 1) / 2**54 rounds to 1.0 in float; 1.0 is reserved for
        # equal counts, so an unequal pair caps below it instead.
        assert _ratio(2**54 - 1, 2**54) == math.nextafter(1.0, 0.0)
        assert _ratio(2**54, 2**54) == 1.0

    def test_ratio_negative_count_stays_in_unit_interval(self) -> None:
        from rebrew.compare.similar import _ratio

        # A negative count is not a count: -5/10 was -0.5 and -2/-10 was
        # 5.0, pushing the 0-100 similarity score out of range.
        assert _ratio(-5, 10) == 0.0
        assert _ratio(-2, -10) == 1.0
        assert 0.0 <= _ratio(-5, 10) <= 1.0

    def test_similarity_huge_int_size_does_not_overflow(self) -> None:
        from rebrew.compare.similar import similarity_score

        # math.isfinite(size) raised OverflowError on a huge int. Equal huge
        # sizes match perfectly; a huge negative is unknown (size term off).
        huge = 10**400
        same = {"histogram": {"mov": 1}, "calls": 1, "branches": 1, "size": huge}
        assert similarity_score(same, same) == 100.0
        neg = {"histogram": {"mov": 1}, "calls": 1, "branches": 1, "size": -huge}
        assert similarity_score(neg, same) == 100.0
        assert similarity_score(same, same, size_a=huge, size_b=huge) == 100.0

    def test_similarity_fractional_size_reads_unknown_not_truncated(self) -> None:
        from rebrew.compare.similar import _weighted_score, similarity_score

        # int(99.9) invented a 99-byte function. A fractional size is
        # unknown (size term off, 60/20/20).
        frac = {"histogram": {"mov": 1}, "calls": 1, "branches": 1, "size": 99.9}
        whole = {"histogram": {"mov": 1}, "calls": 1, "branches": 1, "size": 100}
        assert similarity_score(frac, whole) == 100.0
        assert _weighted_score(whole, whole, 1.0, 99.9, 100.0) == 100.0  # type: ignore[arg-type]
        # An integral float spelling of a byte count still sizes the term.
        assert _weighted_score(whole, whole, 1.0, 100.0, 1000.0) == _weighted_score(  # type: ignore[arg-type]
            whole, whole, 1.0, 100, 1000
        )

    def test_weighted_score_nonfinite_cosine_reads_zero(self) -> None:
        from rebrew.compare.similar import _weighted_score

        # A NaN/inf cosine poisoned the score (NaN breaks the min-score gate
        # and JSON); out-of-range cosines clamp to the unit interval.
        sig = {"histogram": {"mov": 1}, "calls": 1, "branches": 1, "size": 100}
        assert _weighted_score(sig, sig, float("nan")) == 50.0
        assert _weighted_score(sig, sig, float("inf")) == 50.0
        assert _weighted_score(sig, sig, -0.5) == 50.0
        assert _weighted_score(sig, sig, 1.5) == 100.0

    def test_weighted_score_nonfinite_reads_zero(self) -> None:
        """``math.floor`` on NaN/inf raises; a corrupt term must score 0."""
        import math

        from rebrew.utils import floor_places

        assert floor_places(float("nan"), 6) == 0.0
        assert floor_places(float("inf"), 6) == 0.0
        assert floor_places(-float("inf"), 6) == 0.0
        assert floor_places(True, 6) == 0.0  # type: ignore[arg-type]
        assert floor_places(57.3, 6) == 57.3
        # nextafter(95, 0) must stay below the --min-score 95 cut: the old
        # floor(round(x*1e6, 6))/1e6 lifted it to 95.0 and admitted a
        # below-cut pair.
        just_below = math.nextafter(95.0, 0.0)
        floored = floor_places(just_below, 6)
        assert floored < 95.0
        assert floored == 94.999999


class TestDisasmSignatureIntConstants:
    def test_accepts_int_constants(self) -> None:
        """cfg.capstone_arch/capstone_mode return ints; Cs must accept them."""

        sig = similar_mod.disasm_signature(
            _CALL_RET, 0x1000, capstone.CS_ARCH_X86, capstone.CS_MODE_32
        )
        assert sig is not None
        assert sig["calls"] == 1


def test_inventory_loads_are_bounded(tmp_path: Path) -> None:
    binary = Path(__file__).parent / "fixtures/coverage/reloc-worker-reference.exe"
    listing = tmp_path / "function_structure.json"
    rows = [{"va": 0x401000 + 32 * i, "size": 32, "name": f"row{i}"} for i in range(16)]
    listing.write_text(json.dumps(rows))
    cfg = ProjectConfig(
        target_name="SERVER",
        target_binary=binary,
        reversed_dir=tmp_path,
        root=tmp_path,
        arch="x86_32",
        module="SERVER",
    )
    with patch.object(binary_loader, "load_binary", wraps=binary_loader.load_binary) as loads:
        side = similarity._load_side(binary, listing, "CS_ARCH_X86", "CS_MODE_32")
        assert len(side) == len(rows) and all(r["signature"] for r in side)
        assert loads.call_count == 1
        loads.reset_mock()
        results = similar_mod.find_similar(cfg, 0x401000)
        assert results and results[0]["name"].startswith("row")
        assert loads.call_count == 1
