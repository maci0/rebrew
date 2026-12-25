"""Tests for the ``content`` finding of ``build check-data-placement --operands``."""

import struct
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from rebrew.formats.binary_model import BinaryInfo, SectionInfo
from rebrew.verify.operand_content import ContentCheck, Memory
from rebrew.verify.operand_placement import Operand, Variable, VariableIndex

CODE, DATA, MOVED = 0x1000, 0x5000, 0x9000
SIZE = 0x200


def _memory(data_va: int, data: bytes, code: bytes = b"") -> Memory:
    raw = code.ljust(SIZE, b"\xcc") + data
    sections = {
        ".text": SectionInfo(".text", CODE, SIZE, 0, SIZE, True),
        ".data": SectionInfo(".data", data_va, SIZE, SIZE, len(data), False),
    }
    return Memory(BinaryInfo(Path("image"), "pe", "x86_32", sections=sections, _data=raw))


def _operand(offset: int, instruction: str = "", **changes: Any) -> Operand:
    """Operand on ``DATA + offset`` that the link moved with its section."""
    row = Operand(
        function="f",
        function_va=CODE,
        offset=offset,
        symbol="_table",
        addend=0,
        native=DATA + offset,
        built=MOVED + offset,
        instruction=instruction,
    )
    return replace(row, **changes)


INDEXED = _operand(0, "mov eax, dword ptr [ecx*4 + 0x5000]", indexed=True)
PUSHED = _operand(0, "push 0x5000", immediate=True)


def _check(
    native: bytes,
    built: bytes,
    *operands: Operand,
    rows: tuple[Variable, ...] = (),
    references: tuple[int, ...] = (),
    functions: dict[int, tuple[str, int]] | None = None,
    placements: dict[str, set[int]] | None = None,
    library: tuple[str, ...] = (),
    code: tuple[bytes, bytes] = (b"", b""),
) -> tuple[list[int], int]:
    """Return ``(offsets of the differences, operands that differ behind a library variable)``."""
    findings, behind = ContentCheck(
        _memory(DATA, native, code[0]),
        _memory(MOVED, built, code[1]),
        VariableIndex(rows),
        functions or {},
        placements or {},
        references,
        operands,
        library,
    ).findings()
    return [int(row["difference"], 16) - DATA for row in findings], behind


def _ints(*values: int) -> bytes:
    return struct.pack(f"<{len(values)}I", *values)


class TestExtent:
    def test_table_behind_a_row_that_is_too_small(self) -> None:
        """C defines the first of five values, and the row says four bytes."""
        row = Variable(DATA, 4, "table", "_table")
        native, built = _ints(1, 2, 3, 4, 5), _ints(1, 9, 9, 9, 9)
        assert _check(native, built, INDEXED, rows=(row,)) == ([4], 0)

    def test_next_reference_ends_the_table(self) -> None:
        native, built = _ints(1, 2, 3), _ints(1, 2, 9)
        assert _check(native, built, INDEXED, references=(DATA + 8,)) == ([], 0)

    def test_reference_inside_the_symbol_does_not_end_the_table(self) -> None:
        """Code that names ``table[1]`` must not hide ``table[2]``."""
        native, built = _ints(1, 2, 3), _ints(1, 2, 9)
        element = _operand(4, "mov eax, dword ptr [0x5004]")
        assert _check(native, built, INDEXED, element) == ([8], 0)
        following = {"_table": {MOVED}, "_next": {MOVED + 4}}
        assert _check(native, built, INDEXED, element, placements=following) == ([], 0)
        apart = replace(element, built=MOVED + 0x100)
        assert _check(native, built.ljust(SIZE, b"\2"), INDEXED, apart)[0] == [4]

    def test_plain_access_compares_its_width(self) -> None:
        native, built = b"\1\2\3\4", b"\1\2\3\5"
        assert _check(native, built, _operand(0, "mov al, byte ptr [0x5000]")) == ([], 0)
        assert _check(native, built, _operand(0, "mov eax, dword ptr [0x5000]")) == ([0], 0)

    def test_index_base_before_the_table(self) -> None:
        """``table[i - 1]`` must not compare the variable in front."""
        base = replace(INDEXED, native=DATA + 4, built=MOVED + 4, addend=-4)
        assert _check(_ints(1, 1, 5), _ints(2, 2, 5), base) == ([], 0)
        assert _check(_ints(1, 1, 5), _ints(2, 2, 6), base) == ([8], 0)

    def test_zeros_behind_the_file_data_are_compared(self) -> None:
        assert _check(b"", _ints(0, 0, 7), INDEXED) == ([8], 0)

    @pytest.mark.parametrize(("zeros", "found"), [(12, []), (16, [4])])
    def test_alignment_padding(self, zeros: int, found: list[int]) -> None:
        native, built = _ints(1) + bytes(zeros), _ints(1, 7, 7, 7, 7)
        assert _check(native, built, INDEXED, references=(DATA + 4 + zeros,)) == (found, 0)


class TestAddresses:
    def test_variable_that_is_too_short_in_c(self) -> None:
        row = Variable(DATA, 4, "table", "_table")
        assert _check(_ints(1, 2), _ints(1, 9), PUSHED, rows=(row,)) == ([4], 0)

    def test_what_follows_a_library_variable_is_only_counted(self) -> None:
        row = Variable(DATA, 4, "table", "_table")
        native = _ints(1, 2)
        for built, expected in ((_ints(1, 9), ([], 1)), (_ints(9, 2), ([0], 0))):
            result = _check(native, built, PUSHED, rows=(row,), library=("_table",))
            assert result == expected

    def test_text_ends_at_its_nul(self) -> None:
        assert _check(b"Sky\0\1\1\1\1", b"Sky\0\2\2\2\2", PUSHED) == ([], 0)
        assert _check(b"_BUTT\0", b"_IMG\0\0", PUSHED) == ([0], 0)

    def test_text_at_the_start_of_a_larger_row(self) -> None:
        row = Variable(DATA, 8, "entry", "_entry")
        assert _check(b"Sky\0\1\1\1\1", b"Sky\0\2\2\2\2", PUSHED, rows=(row,)) == ([4], 0)

    def test_numbers_and_loop_ends_are_no_starts(self) -> None:
        native, built = _ints(1), _ints(2)
        same = replace(PUSHED, built=DATA)
        compare = replace(PUSHED, instruction="cmp eax, 0x5000")
        assert _check(native, built, same, compare) == ([], 0)

    def test_operand_with_a_placement_finding_is_left_out(self) -> None:
        check = ContentCheck(
            _memory(DATA, _ints(1)),
            _memory(MOVED, _ints(2)),
            VariableIndex([]),
            {},
            {},
            (),
            [INDEXED],
        )
        assert check.findings([(CODE, 0)]) == ([], 0)
        assert check.findings()[0][0]["count"] == 1


class TestPointers:
    def test_function_by_name(self) -> None:
        functions = {CODE + 0x10: ("_run", 2)}
        native, built = _ints(CODE + 0x10), _ints(CODE + 0x40)
        code = b"\x90" * 0x10 + b"\x33\xc0", b""
        for place, found in ((0x40, []), (0x50, [0])):
            placements = {"_run": {CODE + place}}
            result = _check(
                native, built, INDEXED, functions=functions, placements=placements, code=code
            )
            assert result == (found, 0)

    def test_folded_functions_of_equal_bytes(self) -> None:
        """The target's linker kept one of several equal handlers."""
        functions = {CODE: ("_first", 3)}
        body = b"\x33\xc0\xc3"
        for other, found in ((body, []), (b"\x33\xc9\xc3", [0])):
            result = _check(
                _ints(CODE),
                _ints(CODE + 0x20),
                INDEXED,
                functions=functions,
                placements={"_first": {CODE + 0x60}},
                code=(body, bytes(0x20) + other),
            )
            assert result == (found, 0)

    def test_variable_by_name_and_offset(self) -> None:
        row = Variable(DATA + 0x20, 8, "other", "_other")
        native, built = _ints(DATA + 0x24), _ints(MOVED + 0x84)
        for place, found in ((0x80, []), (0x90, [0])):
            placements = {"_other": {MOVED + place}}
            result = _check(native, built, INDEXED, rows=(row,), placements=placements)
            assert result == (found, 0)

    def test_equal_texts(self) -> None:
        native = _ints(DATA + 8, 7) + b"text\0"
        for text, found in ((b"text\0", []), (b"next\0", [0])):
            built = _ints(MOVED + 12, 7, 0) + text
            assert _check(native, built, INDEXED, references=(DATA + 8,)) == (found, 0)

    def test_pointer_in_a_packed_structure(self) -> None:
        native = b"\1" + _ints(DATA + 8) + bytes(3) + b"text\0"
        built = b"\1" + _ints(MOVED + 12) + bytes(7) + b"text\0"
        assert _check(native, built, INDEXED, references=(DATA + 8,)) == ([], 0)
