"""Shared shift-resistant instruction measurements."""

from difflib import Match, SequenceMatcher
from types import SimpleNamespace
from typing import Any, cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from rapidfuzz.distance import LCSseq

from rebrew.binary.analysis import disasm_insns
from rebrew.compare.alignment import (
    AlignedMatcher,
    cfg_similarity,
    grade_instructions,
    measure_alignment,
    record_alignment,
)
from rebrew.compare.coff_reloc import relocation_referents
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


_VA = 0x401000


def _graded(
    target: bytes,
    candidate: bytes,
    referents: dict[int, tuple[str, int]] | None = None,
    unresolved: tuple[int, ...] = (),
) -> dict[str, Any]:
    return grade_instructions(
        disasm_insns(target, _VA),
        disasm_insns(candidate, _VA),
        target,
        _VA,
        referents or {},
        unresolved=unresolved,
    )


class TestGradedSimilarity:
    """Each pair weighs its deepest equal level, byte-weighted over both sides."""

    _RET = b"\xc3"

    def test_identical_streams_score_exactly_100(self) -> None:
        code = b"\x55\x8b\xec\x8b\x45\x08\x5d\xc3"  # push ebp; mov ebp, esp; mov eax, [ebp+8]; pop ebp; ret
        graded = _graded(code, code)
        assert graded["graded_similarity"] == 100.0
        assert graded["level_pairs"] == [5, 0, 0, 0]

    def test_empty_streams_are_not_perfect(self) -> None:
        assert _graded(b"", b"")["graded_similarity"] == 0.0

    @pytest.mark.parametrize(
        ("candidate", "level", "score"),
        [
            # mov ecx, [ebp-8]: register only (L1, 0.75): (3*6 + 4*2) / (4*8).
            (b"\x8b\x4d\xf8", 1, 81.25),
            # mov eax, [ebp+0x10]: displacement and sign (L2, 0.5): (2*6 + 8) / 32.
            (b"\x8b\x45\x10", 2, 62.5),
            # Same mnemonic, other operand kinds: mov eax, 5 (L3, 0.25): (1*8 + 8) / 40.
            (b"\xb8\x05\x00\x00\x00", 3, 40.0),
        ],
    )
    def test_each_level_weighs_its_pair(self, candidate: bytes, level: int, score: float) -> None:
        target = b"\x8b\x45\xf8" + self._RET  # mov eax, dword ptr [ebp - 8]; ret
        graded = _graded(target, candidate + self._RET)
        expected_levels = [1, 0, 0, 0]
        expected_levels[level] += 1
        assert graded["level_pairs"] == expected_levels
        assert graded["graded_similarity"] == score

    def test_different_mnemonic_weighs_zero(self) -> None:
        graded = _graded(b"\x50" + self._RET, b"\x58" + self._RET)  # push eax / pop eax
        assert graded["level_pairs"] == [1, 0, 0, 0]
        assert graded["graded_similarity"] == 50.0

    def test_register_progress_is_visible_where_instruction_dice_is_flat(self) -> None:
        target = b"\x8b\x45\xf8" + self._RET
        cmp = CompareResult(False, "NEAR_MATCHING", 0.0, 3, b"\x8b\x4d\xf8" + self._RET, [])
        record_alignment(cast("ProjectConfig", SimpleNamespace()), cmp, target, _VA)
        unrelated = CompareResult(False, "NEAR_MATCHING", 0.0, 3, b"\x50\x58\x90\xc3", [])
        record_alignment(cast("ProjectConfig", SimpleNamespace()), unrelated, target, _VA)
        assert cmp.similarity == 50.0
        assert cmp.graded_similarity is not None and unrelated.graded_similarity is not None
        assert cmp.graded_similarity > unrelated.graded_similarity

    def test_inserted_instruction_near_the_start_keeps_the_rest_aligned(self) -> None:
        body = bytes.fromhex("558bec83ec0853568b75088b460485c074058b4e08eb0233c95e5b8be55dc3")
        target_count = len(disasm_insns(body, _VA))
        for candidate in (b"\x90" + body, body[:3] + b"\x90" + body[3:]):
            graded = _graded(body, candidate)
            assert graded["level_pairs"] == [target_count, 0, 0, 0]
            # 2 * |body| / (|body| + |body| + 1), floored.
            assert (
                graded["graded_similarity"]
                == (200_000_000 * len(body) // (2 * len(body) + 1)) / 1e6
            )
        deleted = _graded(body, body[:1] + body[3:])  # drop mov ebp, esp
        assert deleted["graded_similarity"] > 95.0

    def test_scores_weigh_bytes_not_instruction_counts(self) -> None:
        # Same instruction counts and one differing instruction each; the
        # differing 5-byte instruction costs more than the 1-byte one.
        target = b"\xb8\x78\x56\x34\x12\x53\xc3"  # mov eax, 0x12345678; push ebx; ret
        small = _graded(target, b"\xb8\x78\x56\x34\x12\x55\xc3")  # push ebp: L1
        large = _graded(target, b"\xbb\x78\x56\x34\x12\x53\xc3")  # mov ebx, ...: L1
        assert small["level_pairs"] == large["level_pairs"] == [2, 1, 0, 0]
        assert small["graded_similarity"] > large["graded_similarity"]


class TestGradedRelocations:
    """Relocated operands compare by referenced VA; unknowns keep the folded comparison."""

    #: push <abs32>; ret against a native push 0x4a1000.
    _TARGET = b"\x68\x00\x10\x4a\x00\xc3"
    _CANDIDATE = b"\x68\x00\x00\x00\x00\xc3"

    def _cmp(self, referents: dict[int, tuple[str, int]]) -> CompareResult:
        cmp = CompareResult(
            True,
            "RELOC",
            100.0,
            0,
            self._CANDIDATE,
            [1],
            reloc_symbols={1: "_callback"},
            reloc_referents=referents,
        )
        evidence: dict[str, object] = {}
        record_alignment(cast("ProjectConfig", SimpleNamespace()), cmp, self._TARGET, _VA, evidence)
        assert not any(key.startswith(("graded", "cfg")) for key in evidence)
        return cmp

    def test_same_symbol_scores_100(self) -> None:
        cmp = self._cmp({1: ("abs32", 0x4A1000)})
        assert cmp.graded_similarity == 100.0
        assert cmp.graded is not None and cmp.graded["resolved_operands"] == 1

    def test_wrong_symbol_weighs_zero_where_the_folded_score_is_perfect(self) -> None:
        cmp = self._cmp({1: ("abs32", 0x4A2000)})
        assert cmp.similarity == 100.0
        assert cmp.graded is not None and cmp.graded["symbol_conflicts"] == 1
        assert cmp.graded["level_pairs"] == [1, 0, 0, 0]
        assert cmp.graded_similarity == 16.666666  # only ret: 2 of 12 bytes

    def test_unresolved_symbol_falls_back_to_the_folded_comparison(self) -> None:
        cmp = self._cmp({})
        assert cmp.graded_similarity == 100.0
        assert cmp.graded is not None and cmp.graded["unresolved_operands"] == 1

    def test_json_row_carries_the_graded_scores(self) -> None:
        cmp = self._cmp({1: ("abs32", 0x4A2000)})
        row = build_result_dict_from_compare("a.c", "_f", "0x401000", 6, cmp, self._TARGET)
        assert row["similarity"] == 100.0
        assert row["graded_similarity"] == 16.666666
        assert row["cfg_similarity"] == 100.0
        assert row["graded"]["symbol_conflicts"] == 1
        restored = CompareResult.from_dict(cmp.to_dict())
        assert restored.graded_similarity == cmp.graded_similarity
        assert restored.cfg_similarity == cmp.cfg_similarity

    def test_rel32_call_compares_its_destination(self) -> None:
        target = b"\xe8\xfb\x0f\x00\x00\xc3"  # call 0x402000 at 0x401000
        candidate = b"\x90\xe8\x00\x00\x00\x00\xc3"  # nop; call <rel32>; ret
        # Evidence for the shifted field at offset 2: expected = S - (va + 2 + 4).
        row = {"offset": 2, "kind": "rel32", "expected_value": 0x402000 - (_VA + 2 + 4)}
        referents = relocation_referents([row], _VA)
        assert referents == {2: ("rel32", 0x402000)}
        assert _graded(target, candidate, referents)["resolved_operands"] == 1
        wrong = relocation_referents([{**row, "expected_value": row["expected_value"] + 16}], _VA)
        assert _graded(target, candidate, wrong)["symbol_conflicts"] == 1

    def test_referents_skip_unresolved_rows(self) -> None:
        rows = [
            {"offset": 1, "kind": "abs32", "status": "UNRESOLVED"},
            {"offset": 5, "kind": "rel32", "expected_value": 0},
        ]
        assert relocation_referents(rows, None) == {}


class TestCfgSimilarity:
    #: test eax, eax; je ELSE; mov eax, 1; jmp END; ELSE: mov eax, 2; END: ret
    _TARGET = bytes.fromhex("85c07407b801000000eb05b802000000c3")

    def _cfg(self, candidate: bytes) -> float:
        return cfg_similarity(
            disasm_insns(self._TARGET, _VA),
            disasm_insns(candidate, _VA),
            _VA,
            len(self._TARGET),
            len(candidate),
        )

    def test_identical_code(self) -> None:
        assert self._cfg(self._TARGET) == 100.0

    def test_inverted_branch_keeps_the_shape(self) -> None:
        inverted = bytes.fromhex("85c07507b802000000eb05b801000000c3")
        assert self._cfg(inverted) == 100.0
        assert _graded(self._TARGET, inverted)["graded_similarity"] < 100.0

    def test_added_block_lowers_the_shape_score(self) -> None:
        # ... END: test ecx, ecx; je +1; inc eax; ret
        added = bytes.fromhex("85c07407b801000000eb05b80200000085c9740140c3")
        assert 0.0 < self._cfg(added) < 100.0

    def test_empty_side_scores_zero(self) -> None:
        assert self._cfg(b"") == 0.0
