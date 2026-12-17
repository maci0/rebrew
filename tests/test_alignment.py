"""Shared shift-resistant instruction measurements."""

from difflib import Match, SequenceMatcher
from types import SimpleNamespace
from typing import cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from rapidfuzz.distance import LCSseq

from rebrew.compare.alignment import (
    AlignedMatcher,
    measure_alignment,
    record_alignment,
)
from rebrew.compiler.compile import CompareResult
from rebrew.verify.test import build_result_dict_from_compare
lazy from rebrew.config import ProjectConfig


class TestAlignment:
    @pytest.mark.parametrize("candidate", [b"\x90\x50\x58\xc3", b"\x50\x58\xc3\x90"])
    def test_insertions_keep_pairs_and_penalize_extra_instructions(self, candidate: bytes) -> None:
        metrics = measure_alignment(
            cast("ProjectConfig", SimpleNamespace()), b"\x50\x58\xc3", candidate, 0x401000
        )
        assert metrics == {
            "aligned_pairs": 3,
            "target_instructions": 3,
            "candidate_instructions": 4,
            "hunks": 1,
            # Floored unit-interval (6dp), not the raw float quotient.
            "similarity": 0.857142,
        }

    def test_full_object_tail_and_json_preserve_byte_verdict(self) -> None:
        cmp = CompareResult(
            False,
            "SIZE_MISMATCH",
            0.0,
            3,
            b"\x90\x50\x58",
            [],
            full_obj_bytes=b"\x90\x50\x58\xc3",
            full_obj_size=4,
        )
        evidence: dict[str, object] = {"input_hash": "unchanged"}
        record_alignment(
            cast("ProjectConfig", SimpleNamespace()), cmp, b"\x50\x58\xc3", 0x401000, evidence
        )
        result = build_result_dict_from_compare("a.c", "_f", "0x401000", 3, cmp, b"\x50\x58\xc3")
        assert CompareResult.from_dict(cmp.to_dict()).alignment == cmp.alignment
        assert result["aligned_pairs"] == 3
        assert result["candidate_instructions"] == 4
        # JSON similarity is the percent-scale CompareResult value, not the
        # unit-interval alignment field (verify/metadata use 0-100).
        assert result["similarity"] == 85.714285
        assert result["status"] == "SIZE_MISMATCH"
        # Floored to 6dp in integers (85.714285), never the raw float
        # product: a just-below-100 share must not store as 100.0.
        assert evidence["similarity"] == 85.714285
        assert cmp.similarity == 85.714285
        assert evidence["input_hash"] == "unchanged"

    def test_just_below_perfect_similarity_floors_below_100(self) -> None:
        # 19999 of 20000 instructions pair on each side: raw percent is 99.995,
        # which ``:.1f`` renders as 100.0. The stored similarity floors to 6dp
        # from the integer counts, so it stays below 100.
        target = b"\x90" * 19999 + b"\x50"  # nops; push eax
        candidate = b"\x90" * 19999 + b"\x58"  # nops; pop eax
        cmp = CompareResult(False, "NEAR_MATCHING", 0.0, 0, candidate, [])
        evidence: dict[str, object] = {}
        record_alignment(cast("ProjectConfig", SimpleNamespace()), cmp, target, 0x401000, evidence)
        assert evidence["aligned_pairs"] == 19999
        assert evidence["similarity"] == cmp.similarity == 99.995

    def test_empty_and_undecodable_are_not_perfect(self) -> None:
        assert (
            measure_alignment(cast("ProjectConfig", SimpleNamespace()), b"", b"", 0)["similarity"]
            == 0
        )
        assert (
            measure_alignment(cast("ProjectConfig", SimpleNamespace()), b"\x0f", b"\x0f", 0)[
                "similarity"
            ]
            == 0
        )


# Few distinct tokens force repeated instructions.
_TOKENS = st.lists(st.integers(min_value=1, max_value=4), max_size=64)


class TestAlignedMatcher:
    @settings(max_examples=300, deadline=None)
    @given(_TOKENS, _TOKENS)
    def test_the_blocks_are_optimal_lcs(self, left: list[int], right: list[int]) -> None:  # type: ignore[misc]
        a, b = [str(t) for t in left], [str(t) for t in right]
        matcher = AlignedMatcher(a=a, b=b, autojunk=False)
        blocks = matcher.get_matching_blocks()
        assert blocks[-1] == Match(len(a), len(b), 0)
        prev_i = prev_j = -1
        for blk in blocks[:-1]:
            assert blk.size > 0
            assert blk.a >= prev_i and blk.b >= prev_j
            assert not (blk.a == prev_i and blk.b == prev_j)
            assert a[blk.a : blk.a + blk.size] == b[blk.b : blk.b + blk.size]
            prev_i = blk.a + blk.size
            prev_j = blk.b + blk.size
        matched = sum(blk.size for blk in blocks)
        assert matched == LCSseq.similarity(a, b)
        difflib_matched = sum(
            blk.size for blk in SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks()
        )
        assert matched >= difflib_matched
        reconstructed: list[str] = []
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                assert a[i1:i2] == b[j1:j2]
                reconstructed.extend(a[i1:i2])
            elif tag in ("replace", "insert"):
                reconstructed.extend(b[j1:j2])
        assert reconstructed == b


class TestRelocationFields:
    """A relocation field holds the object's addend, the target the resolved address."""

    #: mov dword ptr [eax + 0xb18], <abs32>; ret (zlib _tr_init's static_l_desc store).
    _TARGET = b"\xc7\x80\x18\x0b\x00\x00\x34\xe5\x5f\x00\xc3"
    _CANDIDATE = b"\xc7\x80\x18\x0b\x00\x00\x00\x00\x00\x00\xc3"

    def _similarity(self, reloc_symbols: dict[int, str], cfg: SimpleNamespace) -> float | None:
        cmp = CompareResult(
            True, "RELOC", 100.0, 0, self._CANDIDATE, [6, 7, 8, 9], reloc_symbols=reloc_symbols
        )
        record_alignment(cast("ProjectConfig", cfg), cmp, self._TARGET, 0x456AE0)
        return cmp.similarity

    def test_unresolved_abs32_field_aligns_like_the_resolved_address(self) -> None:
        assert self._similarity({6: "_static_l_desc"}, SimpleNamespace()) == 100.0

    def test_immediate_zero_without_a_relocation_still_differs(self) -> None:
        assert self._similarity({}, SimpleNamespace()) == 50.0

    def test_other_modes_keep_the_object_bytes(self) -> None:

        cfg = SimpleNamespace(capstone_mode="CS_MODE_16")
        assert self._similarity({6: "_static_l_desc"}, cfg) == self._similarity({}, cfg)
