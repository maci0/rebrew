"""Tests for rebrew.compare.diff classify_blockers and blocker delta calculations."""

from typing import Any

import pytest

from rebrew.compare.diff import classify_blockers

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_insn(match: str, target_asm: str, cand_asm: str) -> dict[str, Any]:
    return {
        "match": match,
        "target": {"disasm": target_asm, "bytes": ""},
        "candidate": {"disasm": cand_asm, "bytes": ""},
    }


# ---------------------------------------------------------------------------
# classify_blockers — pattern detection
# ---------------------------------------------------------------------------


class TestClassifyBlockers:
    # Exact list per case: membership alone also passes an extra spurious category.
    @pytest.mark.parametrize(
        ("match", "target_asm", "candidate_asm", "expected"),
        [
            ("RR", "mov eax, ecx", "mov edx, ecx", "register allocation"),
            ("**", "jne 0x1234", "je 0x1234", "jump condition swap"),
            ("**", "jmp 0x1234", "je 0x1234", "loop rotation / branch layout"),
            ("**", "xor eax, eax", "mov eax, 0", "zero-extend pattern (xor vs mov)"),
            ("**", "cmp eax, ecx", "cmp ecx, eax", "comparison direction swap"),
            ("**", "push ebp", "sub esp, 4", "stack frame choice (push vs sub esp)"),
            ("**", "lea eax, [ecx+4]", "mov eax, ecx", "instruction folding (lea vs mov)"),
        ],
    )
    def test_pattern_detected(
        self, match: str, target_asm: str, candidate_asm: str, expected: str
    ) -> None:
        summary = {"instructions": [_make_insn(match, target_asm, candidate_asm)]}
        assert classify_blockers(summary) == [expected]

    def test_exact_match_no_blockers(self) -> None:
        summary = {"instructions": [_make_insn("==", "mov eax, 1", "mov eax, 1")]}
        assert classify_blockers(summary) == []

    def test_empty_summary(self) -> None:
        assert classify_blockers({}) == []
        assert classify_blockers({"instructions": []}) == []

    def test_multiple_blockers_sorted(self) -> None:
        summary = {
            "instructions": [
                _make_insn("RR", "mov eax, ecx", "mov edx, ecx"),
                _make_insn("**", "jne 0x10", "je 0x10"),
            ]
        }
        result = classify_blockers(summary)
        assert result == ["jump condition swap", "register allocation"]

    def test_deduplicates_same_type(self) -> None:
        summary = {
            "instructions": [
                _make_insn("RR", "mov eax, ecx", "mov edx, ecx"),
                _make_insn("RR", "add eax, 1", "add edx, 1"),
            ]
        }
        result = classify_blockers(summary)
        assert result.count("register allocation") == 1


# ---------------------------------------------------------------------------
# classify_blockers — edge cases
# ---------------------------------------------------------------------------


class TestClassifyBlockersEdgeCases:
    def test_non_dict_instructions_ignored(self) -> None:
        summary = {"instructions": ["not a dict", 42, None]}
        assert classify_blockers(summary) == []

    def test_non_list_instructions_ignored(self) -> None:
        summary = {"instructions": "not a list"}
        assert classify_blockers(summary) == []

    def test_missing_disasm_fields(self) -> None:
        summary = {
            "instructions": [
                {"match": "**", "target": {}, "candidate": {}},
            ]
        }
        assert classify_blockers(summary) == []

    def test_exact_match_lines_skipped(self) -> None:
        summary = {
            "instructions": [
                _make_insn("==", "mov eax, 1", "mov ecx, 1"),
                _make_insn("RR", "add eax, 1", "add edx, 1"),
            ]
        }
        assert classify_blockers(summary) == ["register allocation"]
