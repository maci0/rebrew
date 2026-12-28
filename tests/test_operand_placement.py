"""Tests for ``rebrew build check-data-placement --operands``.

The rules run on hand-built operands. One synthetic project (target, linked
image, map and object) runs the command from end to end.
"""

import struct
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from bin_util import append_pe_section, make_coff_obj, make_pe
from cli_json import cli_payload
from source_util import write_store_fixture
from typer.testing import CliRunner

from rebrew.compare.coff_reloc import CoffRelocRecord
from rebrew.formats.binary_model import BinaryInfo, SectionInfo
from rebrew.object_evidence import ObjectFunction
from rebrew.verify.operand_placement import (
    Operand,
    Variable,
    VariableIndex,
    apply_accepted,
    compare_operands,
    function_operands,
    literal_findings,
    target_variables,
)

TABLE = Variable(0x5000, 0x40, "table", "_table")
NEXT = Variable(0x5040, 0x10, "next", "_next")


def _operand(
    symbol: str,
    native: int,
    delta: int,
    *,
    addend: int = 0,
    function: int = 1,
    immediate: bool = False,
    indexed: bool = False,
    ordered: bool = False,
) -> Operand:
    return Operand(
        function=f"f{function}",
        function_va=function,
        offset=native & 0xFF,
        symbol=symbol,
        addend=addend,
        native=native,
        built=native + delta,
        immediate=immediate,
        indexed=indexed,
        ordered=ordered,
    )


def _kinds(
    operands: list[Operand],
    variables: list[Variable] | None = None,
    placements: dict[str, int] | None = None,
) -> list[tuple[str, str, str]]:
    findings, _variables, _copies = compare_operands(
        operands, variables or [TABLE, NEXT], placements or {}, lambda _variable, _delta: False
    )
    return [(row["kind"], row["symbol"], row["variable"]) for row in findings]


class TestVariables:
    def test_inner_row_wins_over_its_container(self) -> None:
        inner = Variable(0x5010, 4, "inner", "_inner")
        index = VariableIndex([inner, TABLE, NEXT])
        assert index.owner(0x5012) is inner
        assert index.owner(0x5014) is TABLE
        assert index.owner(0x5040) is NEXT
        assert index.owner(0x5050) is None
        assert index.owner(0x4FFF) is None

    def test_views_spans_and_other_modules_are_not_storage(self, tmp_path: Path) -> None:
        store = tmp_path / "rebrew-data.toml"
        write_store_fixture(
            store,
            'format = 2\n["GAME.0x5000"]\nname = "table"\nsize = 64\n'
            '["GAME.0x5010"]\nname = "view"\nsize = 4\nstorage_kind = "alias"\n'
            'backing = "GAME.0x5000"\n'
            '["GAME.0x5020"]\nname = "filler"\nsize = 32\nstorage_kind = "span"\n'
            '["GAME.0x5040"]\nname = "next"\ntype = "int"\nlink_symbol = "?next@@3HA"\n'
            '["OTHER.0x5000"]\nname = "other"\nsize = 4\n',
        )
        rows = target_variables(store, "GAME", arch="x86_32")
        assert sorted(rows, key=lambda row: row.va) == [
            TABLE,
            Variable(0x5040, 4, "next", "?next@@3HA"),
        ]


class TestRules:
    def test_one_place_per_variable_is_clean(self) -> None:
        operands = [
            _operand("_table", 0x5000, 0x100),
            _operand("_table", 0x5008, 0x100, addend=8, function=2),
            _operand("_next", 0x5040, 0x900),
        ]
        assert _kinds(operands) == []

    def test_second_name_with_its_own_storage_is_a_split(self) -> None:
        operands = [
            _operand("_next", 0x5040, 0x100),
            _operand("_next", 0x5044, 0x100, addend=4),
            _operand("_g_5040", 0x5040, 0x700, function=2),
        ]
        assert _kinds(operands) == [("split", "_g_5040", "next")]

    def test_offset_into_the_next_variable_is_a_neighbour(self) -> None:
        operands = [
            _operand("_next", 0x5040, 0x700),
            _operand("_table", 0x5044, 0x100, addend=0x44, function=2),
        ]
        assert _kinds(operands, placements={"_next": 0x5740}) == [("neighbour", "_table", "next")]

    def test_the_variables_own_symbol_outvotes_the_operands(self) -> None:
        operands = [
            _operand("_g_5040", 0x5040, 0x700),
            _operand("_g_5040", 0x5044, 0x700, addend=4, function=2),
            _operand("_next", 0x5040, 0x100, function=3),
        ]
        assert _kinds(operands) == [("split", "_next", "next")]
        placements = {"_next": 0x5140}
        assert _kinds(operands, placements=placements) == [("split", "_g_5040", "next")]
        # Metadata vouches for ``_next`` even when no function uses it.
        assert _kinds(operands[:2], placements=placements) == [("split", "_g_5040", "next")]

    def test_address_without_a_row_is_grouped_by_its_symbol(self) -> None:
        operands = [
            _operand("_unknown", 0x9000, 0x100),
            _operand("_unknown", 0x9010, 0x100, addend=0x10, function=2),
        ]
        assert _kinds(operands) == []
        moved = [operands[0], replace(operands[1], built=0x9990)]
        assert _kinds(moved) == [("split", "_unknown", "_unknown")]


class TestLoops:
    START = _operand("_table", 0x5000, 0x100, immediate=True)
    END = _operand("_next", 0x5040, 0x100, immediate=True, ordered=True)

    def test_end_written_as_the_next_variable_moves_with_it(self) -> None:
        """The loop over ``table`` runs to wherever the link puts ``next``."""
        wrong = replace(self.END, built=0x5940)
        findings, _variables, _copies = compare_operands(
            [self.START, wrong], [TABLE, NEXT], {}, lambda _variable, _delta: False
        )
        assert [row["kind"] for row in findings] == ["bound"]
        assert findings[0]["variable"] == "table"
        assert findings[0]["operands"][0]["expected"] == "0x00005140"
        assert findings[0]["operands"][0]["actual"] == "0x00005940"

    def test_end_at_the_right_distance_is_clean(self) -> None:
        """``next`` itself lies elsewhere; the loop compares addresses and reads nothing."""
        reader = _operand("_next", 0x5040, 0x900, function=2)
        assert _kinds([self.START, self.END, reader], placements={"_next": 0x5940}) == []

    @pytest.mark.parametrize("size", [0x40, 0])
    def test_end_plus_a_field_offset_is_the_tables_own(self, size: int) -> None:
        """``&table[N].field`` lies inside the next variable. An unsized row does not matter."""
        operands = [
            _operand("_table", 0x5008, 0x100, addend=8, immediate=True),
            _operand("_table", 0x5048, 0x100, addend=0x48, immediate=True, ordered=True),
            _operand("_next", 0x5040, 0x900, function=2),
        ]
        assert _kinds(operands, [replace(TABLE, size=size), NEXT]) == []

    def test_range_check_is_clean(self) -> None:
        operands = [
            replace(self.START, ordered=True),
            _operand("_table", 0x5040, 0x100, addend=0x40, immediate=True, ordered=True),
            _operand("_next", 0x5040, 0x900, function=2),
        ]
        assert _kinds(operands) == []

    def test_equality_with_the_next_variable_is_not_a_loop_end(self) -> None:
        operands = [
            self.START,
            _operand("_table", 0x5040, 0x100, addend=0x40, immediate=True),
            _operand("_next", 0x5040, 0x900, function=2),
        ]
        assert _kinds(operands, placements={"_next": 0x5940}) == [("neighbour", "_table", "next")]

    def test_index_base_before_the_table(self) -> None:
        """``next[i - 1]`` encodes an address in ``table``; a fixed access there reads it."""
        reader = _operand("_table", 0x5000, 0x900, function=2)
        before = _operand("_next", 0x503C, 0x100, addend=-4, indexed=True)
        assert _kinds([reader, before]) == []
        fixed = replace(before, indexed=False)
        assert _kinds([reader, fixed], placements={"_table": 0x5900}) == [
            ("neighbour", "_next", "table")
        ]


class TestConstants:
    HALF = Variable(0x5000, 4, "half", "_half")

    def test_a_copy_with_the_same_value_is_counted(self) -> None:
        operands = [
            _operand("_half", 0x5000, 0x100),
            _operand("_half", 0x5000, 0x200, function=2),
        ]
        findings, variables, copies = compare_operands(
            operands, [self.HALF], {}, lambda _variable, _delta: True
        )
        assert (findings, variables, copies) == ([], 1, 1)

    @pytest.mark.parametrize("placements", [{}, {"_half": 0x5100}])
    def test_the_value_decides_over_votes_and_names(self, placements: dict[str, int]) -> None:
        """Two operands and the symbol lead to a wrong value, one to the right one."""
        operands = [
            _operand("_half", 0x5000, 0x100),
            _operand("_half", 0x5000, 0x100, function=2),
            _operand("_half", 0x5000, 0x200, function=3),
        ]
        findings, _variables, _copies = compare_operands(
            operands, [self.HALF], placements, lambda _variable, delta: delta == 0x200
        )
        assert [row["count"] for row in findings] == [2]
        assert {row["function"] for row in findings[0]["operands"]} == {"f1", "f2"}


class TestLiterals:
    def _findings(self, *operands: Operand, writable: bool = True) -> list[dict[str, Any]]:
        return literal_findings(operands, [TABLE, NEXT], lambda _va: writable)

    def test_literal_in_place_of_a_variable(self) -> None:
        """One function passes "german" where the others pass the name read from a file."""
        literal = replace(_operand("??_C@_06IAFA@german?$AA@", 0x5040, 0x900), literal=True)
        named = [_operand("_next", 0x5040, 0x100, function=n) for n in (2, 3)]
        (finding,) = self._findings(literal, *named)
        assert (finding["kind"], finding["symbol"], finding["variable"]) == (
            "literal",
            literal.symbol,
            "next",
        )
        (row,) = finding["operands"]
        assert (row["function"], row["expected"]) == ("f1", "0x00005140")
        assert self._findings(literal, *named, writable=False) == []
        reported = {(literal.function_va, literal.offset)}
        assert literal_findings([literal, *named], [NEXT], lambda _va: True, reported) == []

    def test_one_kind_of_operand_is_clean(self) -> None:
        literal = replace(_operand("$SG12", 0x5040, 0x900), literal=True)
        assert self._findings(literal, replace(literal, function_va=2)) == []
        assert self._findings(literal, _operand("_next", 0x5044, 0x100, addend=4)) == []


class TestDecoding:
    @staticmethod
    def _operands(code: bytes, relocs: list[tuple[int, str]]) -> list[Operand]:
        info = BinaryInfo(
            path=Path("game.exe"),
            format="pe",
            arch="x86_32",
            sections={
                ".text": SectionInfo(".text", 0x1000, 0x1000, 0x200, 0x1000, is_code=True),
                ".data": SectionInfo(".data", 0x5000, 0x1000, 0x1200, 0x1000),
            },
        )
        function = ObjectFunction(
            code=bytes(len(code)),
            relocs=tuple(CoffRelocRecord(offset, 6, symbol) for offset, symbol in relocs),
            literals=(),
            local_symbols={"$L1": 0},
            excluded_padding=0,
        )
        return function_operands(function, name="f", va=0x1000, native=code, built=code, info=info)

    @pytest.mark.parametrize(
        ("tail", "ordered"),
        [
            (b"\x7c\x00", True),  # jl
            (b"\x8b\xd9\x72\x00", True),  # mov ebx, ecx; jb
            (b"\x75\x00", False),  # jne
            (b"\x03\xd9\x7c\x00", False),  # add ebx, ecx changes the flags
        ],
    )
    def test_ordered_compare(self, tail: bytes, ordered: bool) -> None:
        code = b"\x3d" + struct.pack("<I", 0x5040) + tail  # cmp eax, 0x5040
        (operand,) = self._operands(code, [(1, "_next")])
        assert (operand.immediate, operand.ordered) == (True, ordered)
        assert operand.instruction == "cmp eax, 0x5040"

    def test_memory_operands(self) -> None:
        code = (
            b"\xa1\x00\x50\x00\x00"  # mov eax, [0x5000]
            b"\x8b\x04\x8d\xfc\x4f\x00\x00"  # mov eax, [ecx*4 + 0x4ffc]
            b"\x68\x40\x50\x00\x00"  # push 0x5040
        )
        fixed, indexed, pushed = self._operands(code, [(1, "_a"), (8, "_b"), (13, "_c")])
        assert (fixed.immediate, fixed.indexed) == (False, False)
        assert (indexed.immediate, indexed.indexed) == (False, True)
        assert (pushed.immediate, pushed.indexed) == (True, False)

    def test_other_operands_are_left_out(self) -> None:
        """Imports, local labels and code addresses have their own checks."""
        names = ["__imp__Sleep@4", "$L1"]
        code = (b"\x68" + struct.pack("<I", 0x5040)) * len(names) + b"\x68\x10\x10\x00\x00"
        relocs = [(5 * index + 1, name) for index, name in enumerate([*names, "_callback"])]
        assert self._operands(code, relocs) == []

    def test_literals_are_marked(self) -> None:
        """They have no variable, so only their content is compared."""
        names = ["??_C@_03HASH@abc?$AA@", "$SG12", "__real@4@00000000000000000000"]
        code = (b"\x68" + struct.pack("<I", 0x5040)) * len(names)
        operands = self._operands(code, [(5 * i + 1, name) for i, name in enumerate(names)])
        assert [(row.symbol, row.literal) for row in operands] == [(name, True) for name in names]
        assert compare_operands(operands, [], {}, lambda _variable, _delta: False) == ([], 0, 0)


class TestAccepted:
    def test_findings_and_entries_are_paired(self) -> None:
        findings: list[dict[str, Any]] = [
            {"symbol": "_a", "variable": "x"},
            {"symbol": "_b", "variable": "x"},
        ]
        used = {"symbol": "_a", "variable": "x", "reason": "original reads past its table"}
        unused = {"symbol": "_c", "variable": "x", "reason": "gone"}
        assert apply_accepted(findings, [used, unused]) == (
            [{"symbol": "_b", "variable": "x"}],
            [{"symbol": "_a", "variable": "x", "reason": "original reads past its table"}],
            [unused],
        )


PROJECT_TOML = """\
[project]
name = "t"
default_target = "game"

[targets.game]
binary = "game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src"
module = "GAME"
raw_link = "build/link.exe"

[compiler]
profile = "gcc-14.2.0"
command = "gcc"
includes = ""
libs = ""
"""

ACCEPTED = """
[[targets.game.accepted_operands]]
symbol = "_counter"
variable = "other"
reason = "the original reads past its counter"
"""

RDATA, DATA = 0x402000, 0x403000


def _code(half: int, counter: int, other: int) -> bytes:
    """``fld [half]; mov eax, [counter]; mov ecx, [other]; ret`` in 20 bytes."""
    return (
        b"\x90\x90\xd9\x05"
        + struct.pack("<I", half)
        + b"\xa1"
        + struct.pack("<I", counter)
        + b"\x8b\x0d"
        + struct.pack("<I", other)
        + b"\xc3"
    )


def _image(path: Path, code: bytes, rdata: bytes) -> None:
    pe = append_pe_section(make_pe(code), ".rdata", rdata)
    path.write_bytes(append_pe_section(pe, ".data", bytes(0x40)))


def _project(
    root: Path, *, config: str = "", half: float = 0.5, built_code: bytes | None = None
) -> Path:
    """Write a project whose ``work`` reaches ``other`` as ``counter + 8``.

    The link keeps that distance but puts ``other`` in front, and it holds
    ``half`` (value *half*) four bytes further.
    """
    (root / "rebrew-project.toml").write_text(PROJECT_TOML + config)
    (root / "src").mkdir()
    (root / "src" / "work.c").write_text("void work(void) {}\n")
    write_store_fixture(
        root / "rebrew-functions.toml",
        'format = 3\n["GAME.0x00401000"]\nkind = "FUNCTION"\nfile = "src/work.c"\n'
        'name = "work"\nsymbol = "_work"\nsize = 20\n',
    )
    write_store_fixture(
        root / "rebrew-data.toml",
        f'format = 2\n["GAME.{RDATA:#010x}"]\nname = "half"\nsize = 4\n'
        f'["GAME.{DATA:#010x}"]\nname = "counter"\nsize = 8\n'
        f'["GAME.{DATA + 8:#010x}"]\nname = "other"\nsize = 4\n',
    )
    _image(root / "game.exe", _code(RDATA, DATA, DATA + 8), struct.pack("<ff", 0.5, 7.0))
    objects = root / "build" / "CMakeFiles" / "link.dir"
    (objects / "src").mkdir(parents=True)
    (objects / "objects1.rsp").write_text("CMakeFiles/link.dir/src/work.c.obj\n")
    (objects / "link.txt").write_text("link.exe /out:link.exe @objects1.rsp\n")
    (objects / "src" / "work.c.obj").write_bytes(
        make_coff_obj(
            _code(0, 0, 8),
            relocs=[(4, 6, "_half"), (9, 6, "_counter"), (15, 6, "_counter")],
            func_symbol="_work",
        )
    )
    built = _code(RDATA + 4, DATA + 0x10, DATA + 0x18) if built_code is None else built_code
    _image(root / "build" / "link.exe", built, struct.pack("<ff", 7.0, half))
    (root / "build" / "link.map").write_text(
        "  Address         Publics by Value              Rva+Base     Lib:Object\n"
        " 0001:00000000       _work                      00401000 f   work.c.obj\n"
        " 0003:00000000       _other                     00403000     work.c.obj\n"
        " 0003:00000010       _counter                   00403010     work.c.obj\n"
    )
    return root


def _run(root: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> Any:
    from rebrew.verify.placement import app

    monkeypatch.chdir(root)
    return CliRunner().invoke(app, ["--operands", "--built", "build/link.exe", *args])


class TestCommand:
    def test_neighbour_is_reported(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = _run(_project(tmp_path), monkeypatch, "--json")
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert (payload["functions"], payload["operands"], payload["variables"]) == (1, 3, 3)
        assert payload["skipped"] == {}
        assert (payload["total"], payload["truncated"]) == (1, False)
        assert payload["findings"] == [
            {
                "kind": "neighbour",
                "symbol": "_counter",
                "variable": "other",
                "variable_va": "0x00403008",
                "variable_size": 4,
                "count": 1,
                "operands": [
                    {
                        "function": "work",
                        "function_va": "0x00401000",
                        "offset": 15,
                        "native": "0x00403008",
                        "expected": "0x00403000",
                        "actual": "0x00403018",
                        "instruction": "mov ecx, dword ptr [0x403008]",
                    }
                ],
            }
        ]

    def test_terminal_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = _run(_project(tmp_path), monkeypatch)
        assert result.exit_code == 1
        assert "_counter for other at 0x00403008" in result.output
        assert "mov ecx, dword ptr [0x403008]" in result.output
        assert "expected 0x00403000  built 0x00403018" in result.output

    def test_accepted_finding_passes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = _run(_project(tmp_path, config=ACCEPTED), monkeypatch, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert (payload["findings"], payload["unused_accepted"]) == ([], [])
        assert payload["accepted"][0]["reason"] == "the original reads past its counter"

    def test_unused_entry_is_named(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = ACCEPTED + ACCEPTED.replace("_counter", "_gone")
        result = _run(_project(tmp_path, config=config), monkeypatch)
        assert result.exit_code == 0, result.output
        assert "accepted entry without a finding: _gone for other" in result.output

    def test_constant_with_another_value(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No other place holds 0.5, so the only operand of ``half`` is in place."""
        result = _run(_project(tmp_path, config=ACCEPTED, half=0.25), monkeypatch, "--json")
        assert result.exit_code == 1, result.output
        (finding,) = cli_payload(result)["findings"]
        assert (finding["kind"], finding["variable"]) == ("content", "half")
        assert finding["native_bytes"].startswith(struct.pack("<f", 0.5).hex())
        assert finding["built_bytes"].startswith(struct.pack("<f", 0.25).hex())

    @pytest.mark.parametrize(("status", "code"), [("RELOC", 1), ("NEAR_MATCHING", 2)])
    def test_stored_match_with_other_linked_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str, code: int
    ) -> None:
        """The build can use another compiler run than the one that gave the verdict."""
        root = _project(tmp_path)
        store = root / "rebrew-functions.toml"
        write_store_fixture(store, store.read_text() + f'status = "{status}"\n')
        _image(root / "game.exe", bytes(20), bytes(8))
        result = _run(root, monkeypatch)
        assert result.exit_code == code, result.output
        assert ("stored RELOC: other code than the target" in result.output) == (code == 1)

    def test_paging(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = _run(_project(tmp_path), monkeypatch, "--json", "--offset", "1")
        assert result.exit_code == 1
        payload = cli_payload(result)
        assert (payload["findings"], payload["total"]) == ([], 1)

    def test_function_that_does_not_match_is_not_compared(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _project(tmp_path)
        _image(root / "game.exe", bytes(20), bytes(8))
        result = _run(root, monkeypatch)
        assert result.exit_code == 2
        assert "no matched function to compare (1 does not match the target)" in result.output

    def test_object_of_another_build_is_not_compared(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = _run(_project(tmp_path, built_code=bytes(20)), monkeypatch)
        assert result.exit_code == 2
        assert "1 object differs from the image" in result.output

    def test_link_map_is_required(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = _project(tmp_path)
        (root / "build" / "link.map").unlink()
        result = _run(root, monkeypatch)
        assert result.exit_code == 2
        assert "needs the link map" in result.output

    @pytest.mark.parametrize("extra", [("--cut", "0x403000"), ("--json", "--fields", "symbol")])
    def test_placement_options_are_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: tuple[str, ...]
    ) -> None:
        result = _run(_project(tmp_path), monkeypatch, *extra)
        assert result.exit_code == 2
        assert "--operands cannot be combined" in result.output
