"""Placement rules, object reader and link model of ``rebrew layout``."""

from __future__ import annotations

import struct
lazy from pathlib import Path

import numpy as np
import pytest
from layout_util import (
    BSS,
    COMDAT,
    DATA,
    DIR32,
    RDATA,
    REL32,
    TEXT,
    Section,
    Symbol,
    coff,
    function,
)

from rebrew.layout.link import LinkModel
from rebrew.layout.objects import ObjectError, ObjectTables, parse_objects
from rebrew.layout.project import parse_link_flags
from rebrew.layout.rules import (
    align_up,
    ascending,
    ascending_lengths,
    common_alignment,
    common_boundary,
    name_bucket,
    section_alignment,
)


def read(*contents: bytes) -> ObjectTables:
    """Parse objects named a.obj, b.obj and so on."""
    return parse_objects([f"{chr(97 + i)}.obj" for i in range(len(contents))], contents)


def placed(model: LinkModel, tables: ObjectTables, section: str, start: int) -> dict[str, int]:
    """Address of every function or variable that keeps its section."""
    address, _ = model.place({section: start})
    return {
        tables.symbol_name(i): int(address[s] + tables.sym_value[i])
        for i, s in enumerate(tables.sym_sec.tolist())
        if s >= 0 and address[s] >= 0 and not tables.sym_marker[i]
    }


class TestRules:
    @pytest.mark.parametrize(
        ("name", "bucket"),
        [("a", 97), ("ab", 97 * 4 + 98 + (97 >> 4)), ("", 0)],
    )
    def test_bucket(self, name: str, bucket: int) -> None:
        assert name_bucket(name) == bucket

    def test_bucket_of_a_long_name_stays_in_the_table(self) -> None:
        assert 0 <= name_bucket("gm_" + "x" * 200) < 1024

    @pytest.mark.parametrize(
        ("size", "alignment"), [(1, 1), (2, 2), (3, 4), (5, 8), (16, 16), (17, 32), (4000, 32)]
    )
    def test_common_alignment(self, size: int, alignment: int) -> None:
        assert common_alignment(size) == alignment

    def test_alignments(self) -> None:
        assert align_up(0x401001, 16) == 0x401010
        assert align_up(0x401010, 16) == 0x401010
        assert section_alignment(TEXT) == 16
        assert section_alignment(DATA) == 4
        assert section_alignment(0) == 16

    def test_ascending(self) -> None:
        assert ascending_lengths([3, 1, 2, 2, 5]) == [1, 1, 2, 3, 4]
        assert ascending([3, 1, 2, 2, 5]) == [1, 2, 3, 4]
        assert ascending([]) == []

    def test_common_starts_where_the_users_turn_around(self) -> None:
        addresses = [0x100, 0x104, 0x108, 0x200, 0x204, 0x208]
        assert common_boundary(addresses, [1, 2, 3, 9, 8, 7]) == 0x200

    def test_the_largest_distance_settles_a_variable_in_doubt(self) -> None:
        # The turning point itself fits both sides.
        addresses = [0x100, 0x104, 0x300, 0x304, 0x308]
        assert common_boundary(addresses, [1, 2, 5, 4, 3]) == 0x300

    def test_too_few_variables_have_no_boundary(self) -> None:
        assert common_boundary([1, 2], [1, 2]) is None


class TestObjects:
    def test_names_sections_and_relocations(self) -> None:
        tables = read(
            coff(
                [
                    Section(
                        ".text", b"\xe8\0\0\0\0\xc3", relocs=[(1, REL32, "_a_function_far_away")]
                    ),
                    Section(".data", b"\1\0\0\0", DATA),
                ],
                [Symbol("_f", 1, function=True), Symbol("_a_long_variable", 2)],
            )
        )
        assert [tables.section_name(i) for i in range(2)] == [".text", ".data"]
        assert tables.section_bytes(1) == b"\1\0\0\0"
        names = [tables.symbol_name(i) for i in range(len(tables.sym_obj))]
        assert names == [".text", ".data", "_f", "_a_long_variable", "_a_function_far_away"]
        assert tables.sym_sec.tolist() == [0, 1, 0, 1, -1]
        assert [tables.symbol_name(i) for i in tables.rel_sym] == ["_a_function_far_away"]
        assert tables.rel_offset.tolist() == [1]

    def test_a_second_object_keeps_its_own_indexes(self) -> None:
        one = coff([Section(".text", b"\xc3")], [Symbol("_f", 1)])
        two = coff(
            [Section(".text", b"\x68\0\0\0\0", relocs=[(1, DIR32, "_v")])],
            [Symbol("_g", 1), Symbol("_v", 0, 4)],
        )
        tables = read(one, two)
        assert tables.sec_obj.tolist() == [0, 1]
        assert tables.symbol_name(tables.rel_sym[0]) == "_v"
        assert tables.sym_obj[tables.rel_sym[0]] == 1

    @pytest.mark.parametrize(
        ("content", "problem"),
        [
            (b"\x4c\x01", "too short"),
            (coff([], [], machine=0x1F2), "not an x86"),
            (struct.pack("<HHIIIHH", 0x14C, 9, 0, 20, 0, 0, 0), "section table"),
            (struct.pack("<HHIIIHH", 0x14C, 0, 0, 20, 99, 0, 0), "symbol table"),
        ],
    )
    def test_damaged_object_is_refused(self, content: bytes, problem: str) -> None:
        with pytest.raises(ObjectError, match=rf"a\.obj: .*{problem}"):
            read(content)

    @pytest.mark.parametrize("cut", range(20, 173, 7))
    def test_a_cut_object_never_reads_outside(self, cut: int) -> None:
        whole = coff(
            [function("_f", b"\xe8\0\0\0\0\xc3", (1, REL32, "_a_function_far_away"))],
            [Symbol("_f", 1)],
        )
        assert cut < len(whole)
        with pytest.raises(ObjectError):
            read(whole[:cut])

    def test_relocation_outside_its_section_is_refused(self) -> None:
        bad = coff([Section(".text", b"\xc3" * 4, relocs=[(400, DIR32, "_v")])], [Symbol("_f", 1)])
        with pytest.raises(ObjectError, match="relocation outside its section"):
            read(bad)

    @pytest.mark.parametrize(("kind", "width"), [(DIR32, 4), (10, 2)])
    def test_a_field_fits_into_its_section(self, kind: int, width: int) -> None:
        def data(size: int) -> bytes:
            relocs = [(0, kind, "_v")]
            return coff([Section(".data", bytes(size), DATA, relocs=relocs)], [])

        assert len(read(data(width)).rel_sec) == 1
        with pytest.raises(ObjectError, match="relocation outside its section"):
            read(data(width - 1))

    def test_associative_section_needs_a_parent(self) -> None:
        bad = coff([Section(".rdata", b"\0" * 4, RDATA | COMDAT, select=5)], [])
        with pytest.raises(ObjectError, match="associative section without a parent"):
            read(bad)

    def test_a_name_ends_in_its_string_table(self) -> None:
        whole = coff([Section(".text", b"\xc3")], [Symbol("_a_long_name", 1)])
        for bad in (whole[:-1] + b"x", whole.replace(b"\0\0\0\0\4\0\0\0", b"\0\0\0\0\x64\0\0\0")):
            assert bad != whole
            with pytest.raises(ObjectError, match=r"a\.obj: name outside the string table"):
                # The next object must not lend its bytes.
                read(bad, whole)

    def test_auxiliary_records_stay_in_their_table(self) -> None:
        last = coff([Section(".text", b"\xc3")], [Symbol("_f", 1)])
        place = last.index(b"_f\0") + 17
        bad = last[:place] + b"\1" + last[place + 1 :]
        with pytest.raises(ObjectError, match=r"a\.obj: auxiliary record"):
            read(bad, last)

    @pytest.mark.parametrize("count", [0, 1 << 20])
    def test_the_long_relocation_count_is_checked(self, count: int) -> None:
        flags = TEXT | 0x1000000
        whole = coff([Section(".text", bytes(8), flags, relocs=[(4, DIR32, "_v")])], [])
        bad = bytearray(whole)
        bad[20 + 32 : 20 + 34] = b"\xff\xff"
        first = struct.unpack_from("<I", whole, 20 + 24)[0]
        bad[first : first + 4] = struct.pack("<I", count)
        with pytest.raises(ObjectError, match="relocations outside the file"):
            read(bytes(bad))
        bad[20 + 24 : 20 + 28] = struct.pack("<I", len(whole) - 4)
        with pytest.raises(ObjectError, match="relocations outside the file"):
            read(bytes(bad), whole)


class TestFlags:
    @pytest.mark.parametrize(
        ("flags", "ref", "icf"),
        [
            ("", True, None),
            ("/DEBUG", False, None),
            ("/OPT:REF /OPT:NOICF", True, False),
            ("/debug /opt:ref,icf=3", True, True),
            ("/OPT:NOREF", False, None),
        ],
    )
    def test_opt(self, tmp_path: Path, flags: str, ref: bool, icf: bool | None) -> None:
        found = parse_link_flags(flags, [], tmp_path)
        assert (found.opt_ref, found.opt_icf) == (ref, icf)


class TestLink:
    def test_functions_follow_the_objects_and_their_alignment(self) -> None:
        tables = read(
            coff(
                [function("_a", b"\x90" * 17), function("_b", b"\xc3")],
                [Symbol("_a", 1, function=True), Symbol("_b", 2, function=True)],
            ),
            coff([function("_c", b"\xc3" * 3)], [Symbol("_c", 1, function=True)]),
        )
        found = placed(LinkModel(tables), tables, ".text", 0x401000)
        assert found == {"_a": 0x401000, "_b": 0x401020, "_c": 0x401030}

    def test_the_first_of_two_equal_comdats_stays(self) -> None:
        text = Section(".rdata", b"hi\0\0", RDATA | COMDAT, select=2)
        one = coff([text], [Symbol("??_C@_02hi@", 1)])
        two = coff(
            [text, Section(".rdata", b"\7\0\0\0", RDATA)],
            [Symbol("??_C@_02hi@", 1), Symbol("_k", 2)],
        )
        tables = read(one, two)
        model = LinkModel(tables)
        assert model.kept.tolist() == [True, False, True]
        assert placed(model, tables, ".rdata", 0x500000)["_k"] == 0x500008
        assert not len(model.duplicates)

    def test_two_definitions_of_one_name_are_reported(self) -> None:
        one = coff([Section(".data", b"\1\0\0\0", DATA)], [Symbol("_v", 1)])
        tables = read(one, one)
        assert [tables.symbol_name(i) for i in LinkModel(tables).duplicates] == ["_v"]

    def test_common_variables_stand_in_reverse(self) -> None:
        one = coff([], [Symbol("_a", 0, 4), Symbol("_b", 0, 1)])
        two = coff([], [Symbol("_c", 0, 40), Symbol("_a", 0, 4)])
        tables = read(one, two)
        model = LinkModel(tables)
        _, common = model.place({".bss": 0x600002})
        found = {tables.names[i]: int(common[i]) for i in model.common}
        assert found == {"_c": 0x600020, "_b": 0x600048, "_a": 0x60004C}

    def test_a_definition_replaces_the_common_variable(self) -> None:
        one = coff([], [Symbol("_a", 0, 4)])
        two = coff([Section(".bss", flags=BSS, size=8)], [Symbol("_a", 1, 4)])
        tables = read(one, two)
        model = LinkModel(tables)
        assert not len(model.common)
        assert placed(model, tables, ".bss", 0x600000)["_a"] == 0x600004

    def test_common_start_leaves_room_for_the_library(self) -> None:
        tables = read(coff([], [Symbol("_a", 0, 4)]))
        _, common = LinkModel(tables).place({".bss": 0x600000}, common_start=0x700000)
        assert common[tables.name_ids[b"_a"]] == 0x700000

    def _used_and_unused(self) -> ObjectTables:
        return read(
            coff(
                [
                    function("_main", b"\xe8\0\0\0\0\xc3", (1, REL32, "_used")),
                    function("_unused", b"\xa1\0\0\0\0\xc3", (1, DIR32, "_only_here")),
                    function("_used", b"\xa1\0\0\0\0\xc3", (1, DIR32, "_v")),
                ],
                [
                    Symbol("_main", 1, function=True),
                    Symbol("_unused", 2, function=True),
                    Symbol("_used", 3, function=True),
                    Symbol("_only_here", 0, 4),
                    Symbol("_v", 0, 4),
                ],
            )
        )

    def test_opt_ref_drops_what_nothing_reaches(self) -> None:
        tables = self._used_and_unused()
        model = LinkModel(tables, opt_ref=True)
        assert placed(model, tables, ".text", 0x401000) == {"_main": 0x401000, "_used": 0x401010}
        assert [tables.names[i] for i in model.common] == ["_v"]

    def test_without_opt_ref_everything_stays(self) -> None:
        tables = self._used_and_unused()
        model = LinkModel(tables)
        assert len(placed(model, tables, ".text", 0x401000)) == 3
        assert len(model.common) == 2

    def test_equal_functions_share_one_address(self) -> None:
        tables = read(
            coff(
                [
                    function(
                        "_main", b"\xe8\0\0\0\0\xe8\0\0\0\0", (1, REL32, "_a"), (6, REL32, "_b")
                    ),
                    function("_a", b"\x33\xc0\xc3"),
                    function("_b", b"\x33\xc0\xc3"),
                ],
                [Symbol(name, i, function=True) for i, name in enumerate(("_main", "_a", "_b"), 1)],
            )
        )
        found = placed(LinkModel(tables, opt_ref=True), tables, ".text", 0x401000)
        assert found["_a"] == found["_b"] == 0x401010
        for model in (LinkModel(tables), LinkModel(tables, opt_ref=True, opt_icf=False)):
            assert placed(model, tables, ".text", 0x401000)["_b"] == 0x401020

    def test_an_associative_section_stays_with_its_parent(self) -> None:
        # Nothing names the children; the second function is dropped.
        code = [function("_main", b"\xc3"), function("_unused", b"\xc3")]
        children = [
            Section(".rdata", bytes(4), RDATA | COMDAT, select=5, parent=parent)
            for parent in (1, 2)
        ]
        symbols = [Symbol("_main", 1, function=True), Symbol("_unused", 2, function=True)]
        model = LinkModel(read(coff([*code, *children], symbols)), opt_ref=True)
        assert model.live.tolist() == [True, False, True, False]

    def test_a_function_that_folds_twice_has_an_address(self) -> None:
        call, plain = b"\xe8\0\0\0\0\xc3", b"\x33\xc0\xc3"
        # _d folds into _c at once; _c and _b are equal only when _y has folded into _x.
        code = {
            "_b": function("_b", call, (1, REL32, "_x")),
            "_c": function("_c", call, (1, REL32, "_y")),
            "_d": function("_d", call, (1, REL32, "_y")),
            "_x": function("_x", plain),
            "_y": function("_y", plain),
        }
        calls = [(5 * i + 1, REL32, name) for i, name in enumerate(code)]
        main = function("_main", b"\xe8\0\0\0\0" * len(code), *calls)
        names = ["_main", *code]
        symbols = [Symbol(name, i, function=True) for i, name in enumerate(names, 1)]
        tables = read(coff([main, *code.values()], symbols))
        found = placed(LinkModel(tables, opt_ref=True), tables, ".text", 0x401000)
        assert found["_b"] == found["_c"] == found["_d"]

    def test_functions_that_differ_in_an_operand_do_not_fold(self) -> None:
        load = b"\xa1\0\0\0\0\xc3"
        tables = read(
            coff(
                [
                    function(
                        "_main", b"\xe8\0\0\0\0\xe8\0\0\0\0", (1, REL32, "_a"), (6, REL32, "_b")
                    ),
                    function("_a", load, (1, DIR32, "_v")),
                    function("_b", load, (1, DIR32, "_w")),
                ],
                [
                    Symbol("_main", 1, function=True),
                    Symbol("_a", 2, function=True),
                    Symbol("_b", 3, function=True),
                    Symbol("_v", 0, 4),
                    Symbol("_w", 0, 4),
                ],
            )
        )
        found = placed(LinkModel(tables, opt_ref=True), tables, ".text", 0x401000)
        assert found["_a"] != found["_b"]

    def test_order_file_comes_first(self) -> None:
        tables = read(
            coff(
                [function("_a", b"\xc3"), function("_b", b"\xc3\x90")],
                [Symbol("_a", 1, function=True), Symbol("_b", 2, function=True)],
            )
        )
        found = placed(LinkModel(tables, order=["_b"]), tables, ".text", 0x401000)
        assert found == {"_b": 0x401000, "_a": 0x401010}

    def test_relocated_fields(self) -> None:
        tables = read(
            coff(
                [
                    function("_f", b"\xa1\4\0\0\0\xe8\0\0\0\0", (1, DIR32, "_v"), (6, REL32, "_g")),
                    function("_g", b"\xc3"),
                    Section(".data", b"\0" * 8, DATA),
                ],
                [
                    Symbol("_f", 1, function=True),
                    Symbol("_g", 2, function=True),
                    Symbol("_v", 3),
                ],
            )
        )
        model = LinkModel(tables)
        address, common = model.place({".text": 0x401000, ".data": 0x402000})
        # The call ends at 0x40100a and _g stands at 0x401010.
        linked = b"\xa1" + struct.pack("<I", 0x402004) + b"\xe8" + struct.pack("<i", 6)
        image = np.frombuffer(b"\0" * 0x1000 + linked, np.uint8)
        used, want, found = model.relocated(address, common, image, 0x400000)
        assert len(used) == 2
        assert want.tolist() == found.tolist() == [0x402004, 6]
