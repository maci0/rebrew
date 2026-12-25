"""Native evidence, comparison, unit check and plan of ``rebrew layout``."""

from __future__ import annotations

import copy
import os
import subprocess
import sys
from dataclasses import replace
lazy from collections.abc import Sequence

import numpy as np
import pytest
from layout_util import (
    BSS,
    DATA,
    DIR32,
    RDATA,
    Linked,
    Section,
    Symbol,
    coff,
    function,
    link,
    objects,
)

from rebrew.layout.compare import Comparison, LayoutComparison
from rebrew.layout.evidence import Evidence
from rebrew.layout.link import LinkModel
from rebrew.layout.native import NativeUnits, Owners
from rebrew.layout.rules import name_bucket
from rebrew.layout.solve import Plan, TargetUnits, read_units
from rebrew.layout.unit import check_unit


def load(variable: str) -> Section:
    """A function that returns a variable."""
    return function(f"_get{variable}", b"\xa1\0\0\0\0\xc3", (1, DIR32, variable))


def source(
    tag: str,
    *,
    data: int = 2,
    zero: int = 3,
    common: int = 3,
    order: Sequence[int] = (),
    swap: tuple[str, str] = ("", ""),
    defines: bool = True,
    more: Sequence[str] = (),
) -> bytes:
    """An object with *data*, ``= 0`` and tentative variables of four bytes and their readers.

    *order* gives the functions another order; the code of the first name in *swap* reads the
    second one. Without *defines* the variables are ``extern``. *more* are other variables.
    """
    initial = [f"_{tag}_data{i}" for i in range(data)]
    zeroed = [f"_{tag}_zero{i}" for i in range(zero)]
    tentative = [f"_{tag}_common{i}" for i in range(common)]
    names = [*initial, *zeroed, *tentative]
    sections = [load(name) for name in names]
    if swap[0]:
        code = sections[names.index(swap[0])]
        code.relocs = [(1, DIR32, swap[1])]
    symbols = [Symbol(f"_get{name}", 0, function=True) for name in names]
    turn = list(order) or range(len(names))
    sections = [sections[i] for i in turn]
    symbols = [symbols[i] for i in turn]
    for number, symbol in enumerate(symbols, 1):
        symbol.section = number
    if defines:
        values = b"".join(bytes([i + 1, 0, 0, 0]) for i in range(data))
        sections += [Section(".data", values, DATA), Section(".bss", flags=BSS, size=4 * zero)]
        symbols += [Symbol(name, len(names) + 1, 4 * i) for i, name in enumerate(initial)]
        symbols += [Symbol(name, len(names) + 2, 4 * i) for i, name in enumerate(zeroed)]
        # CL writes them from the highest bucket down.
        tentative.sort(key=lambda name: name_bucket(name[1:]), reverse=True)
        symbols += [Symbol(name, 0, 4) for name in tentative]
    if more:
        sections.append(Section(".data", bytes(4 * len(more)), DATA))
        symbols += [Symbol(name, len(sections), 4 * i) for i, name in enumerate(more)]
    return coff(sections, symbols)


ONE, TWO = source("one"), source("two")
BOTH = {"one.c.obj": ONE, "two.c.obj": TWO}


@pytest.fixture(scope="module")
def native() -> Linked:
    return link(BOTH)


def evidence(native: Linked, contents: dict[str, bytes]) -> Evidence:
    model = LinkModel(objects(contents))
    return Evidence(model, native.image, native.functions, native.variables)


def compare(native: Linked, contents: dict[str, bytes]) -> Comparison:
    return LayoutComparison(evidence(native, contents), native_opt_ref=False).run()


def kinds(comparison: Comparison) -> list[tuple[str, str]]:
    return [(finding.kind, finding.section) for finding in comparison.findings]


class TestEvidence:
    def test_every_item_finds_its_address(self, native: Linked) -> None:
        found = evidence(native, BOTH)
        assert not found.conflicts
        assert found.equal[found.output == 0].all()
        rows = {row.symbol: row.va for row in (*native.functions, *native.variables)}
        for item in range(len(found.native)):
            if found.native[item] >= 0:
                assert rows[found.name(item)] == found.native[item]

    def test_a_changed_function_is_not_equal(self, native: Linked) -> None:
        name = "_get_one_data0"
        other = coff([function(name, b"\xb8\7\0\0\0\xc3")], [Symbol(name, 1, function=True)])
        found = evidence(native, {"one.c.obj": other})
        assert not found.equal[found.output == 0].any()

    def test_a_part_of_a_function_is_not_equal(self, native: Linked) -> None:
        name = "_get_one_data0"
        part = coff([function(name, b"\xa1")], [Symbol(name, 1, function=True)])
        found = evidence(native, {"one.c.obj": part})
        assert not found.equal[found.output == 0].any()

    def test_an_object_without_symbols(self, native: Linked) -> None:
        bare = bytearray(coff([Section(".data", b"\1\0\0\0", DATA)], []))
        bare[12:16] = bytes(4)
        found = evidence(native, {"bare.obj": bytes(bare[:64])})
        assert found.native.tolist() == [-1]
        assert found.items_at(np.array([-1, 0]), np.array([0, 2])).tolist() == [-1, 0]

    def test_a_variable_that_moves_takes_its_operands_along(self, native: Linked) -> None:
        # A function names _p at data0. Both tables, which are read later, hold data1.
        places = {row.symbol: row.va for row in (*native.functions, *native.variables)}
        image = copy.copy(native.image)
        image.memory = native.image.memory.copy()
        for table in ("_one_zero0", "_one_zero1"):
            at = places[table] - image.base
            image.memory[at : at + 4] = np.array([places["_one_data1"]], "<u4").view(np.uint8)
        readers = {"_get_one_data0": "_p", "_get_one_zero0": "_t", "_get_one_zero1": "_u"}
        goals = {"_p": "_q", "_t": "_p", "_u": "_p"}
        sections = [
            function(name, b"\xa1\0\0\0\0\xc3", (1, DIR32, goal)) for name, goal in readers.items()
        ]
        sections += [
            Section(".data", bytes(4), DATA, relocs=[(0, DIR32, goal)]) for goal in goals.values()
        ]
        symbols = [Symbol(name, i, function=True) for i, name in enumerate(readers, 1)]
        symbols += [Symbol(name, i) for i, name in enumerate(goals, 4)]
        part = coff(sections, [*symbols, Symbol("_q", 0, 4)])
        found = evidence(Linked(image, native.functions, native.variables), {"one.c.obj": part})
        items = {found.name(i): int(found.native[i]) for i in range(len(found.native))}
        assert items["_p"] == places["_one_data1"]
        # The word at data1 is 2, at data0 it is 1.
        assert items["_q"] == 2

    def test_a_table_placed_by_its_row_places_what_it_names(self) -> None:
        # No code names the table.
        table = Section(".data", bytes(4), DATA, relocs=[(0, DIR32, "_goal")])
        goal = Section(".rdata", b"\7\0\0\0", RDATA)
        contents = {"one.c.obj": coff([table, goal], [Symbol("_table", 1), Symbol("_goal", 2)])}
        full = link(contents)
        places = {row.symbol: row.va for row in full.variables}
        rows = [row for row in full.variables if row.symbol == "_table"]
        found = evidence(Linked(full.image, [], rows), contents)
        assert {found.name(i): int(found.native[i]) for i in range(2)} == places
        assert found.equal.all()

    def test_operands_that_name_another_variable(self, native: Linked) -> None:
        places = {row.symbol: row.va for row in (*native.functions, *native.variables)}
        assert evidence(native, BOTH).wrong_operands(places) == set()
        wrong = source("one", swap=("_one_data0", "_one_data1"))
        found = evidence(native, {"one.c.obj": wrong}).wrong_operands(places)
        assert found == {(places["_get_one_data0"], 1)}
        places.pop("_one_data1")  # a name with several rows says nothing
        assert not evidence(native, {"one.c.obj": wrong}).wrong_operands(places)

    def test_regions_of_the_native_data(self, native: Linked) -> None:
        regions = evidence(native, BOTH).regions
        places = {row.symbol: row.va for row in native.variables}
        assert regions.data_start == 0x403000
        assert regions.bss_start == places["_one_zero0"]
        assert regions.common_start == min(va for name, va in places.items() if "common" in name)

    def test_outside_symbols_take_their_address_from_equal_code(self, native: Linked) -> None:
        places = {row.symbol: row.va for row in native.variables if "_two_" in row.symbol}
        found = evidence(native, {"two.c.obj": source("two", defines=False)})
        assert found.outside_symbols() == places


class TestComparison:
    def test_the_native_link_has_no_finding(self, native: Linked) -> None:
        assert kinds(compare(native, BOTH)) == []

    def test_swapped_objects(self, native: Linked) -> None:
        found = compare(native, {"two.c.obj": TWO, "one.c.obj": ONE})
        assert ("object", ".text") in kinds(found) or ("order", ".text") in kinds(found)

    def test_swapped_functions(self, native: Linked) -> None:
        swapped = source("one", order=(1, 0, 2, 3, 4, 5, 6, 7))
        found = compare(native, {"one.c.obj": swapped, "two.c.obj": TWO})
        assert kinds(found) == [("order", ".text")]

    def test_a_variable_in_the_wrong_section(self, native: Linked) -> None:
        # The last tentative variable of the native unit stands behind the ``= 0`` ones here.
        wrong = source("one")
        named = coff([], [Symbol("_one_common0", 0, 4)])
        assert wrong != named
        zeroed = coff(
            [load("_one_common0"), Section(".bss", flags=BSS, size=4)],
            [Symbol("_get_one_common0", 1, function=True), Symbol("_one_common0", 2)],
        )
        found = compare(native, {"one.c.obj": zeroed}).findings
        assert [f.names for f in found if f.kind == "class"] == [["_one_common0"]]

    def test_an_operand_that_reaches_another_variable(self, native: Linked) -> None:
        wrong = source("one", swap=("_one_data0", "_one_data1"))
        found = compare(native, {"one.c.obj": wrong, "two.c.obj": TWO})
        assert "operand" in {kind for kind, _section in kinds(found)}

    def test_unknown_items_of_one_section_keep_their_distance(self) -> None:
        # Nothing names _b and _c: their neighbours place them.
        data = Section(".data", bytes(range(1, 21)), DATA)
        names = ["_a", "_b", "_c"]
        one = coff(
            [load("_a"), data],
            [Symbol("_get_a", 1, function=True)]
            + [Symbol(name, 2, 8 * i) for i, name in enumerate(names)],
        )
        two = coff(
            [load("_z"), Section(".data", b"\7\0\0\0", DATA)],
            [Symbol("_get_z", 1, function=True), Symbol("_z", 2)],
        )
        contents = {"one.c.obj": one, "two.c.obj": two}
        full = link(contents)
        rows = [row for row in full.variables if row.symbol not in {"_b", "_c"}]
        found = evidence(Linked(full.image, full.functions, rows), contents)
        assert not LayoutComparison(found, native_opt_ref=False).run().findings
        places = {row.symbol: row.va for row in full.variables}
        items = {found.name(i): int(found.native[i]) for i in range(len(found.native))}
        assert {name: items[name] for name in names} == {name: places[name] for name in names}

    def test_an_unknown_item_between_two_known_ones(self) -> None:
        names = ["_a", "_b", "_c"]
        data = Section(".data", bytes(range(1, 13)), DATA)
        one = coff(
            [load("_a"), load("_c"), data],
            [Symbol("_get_a", 1, function=True), Symbol("_get_c", 2, function=True)]
            + [Symbol(name, 3, 4 * i) for i, name in enumerate(names)],
        )
        full = link({"one.c.obj": one})
        rows = [row for row in full.variables if row.symbol != "_b"]
        found = evidence(Linked(full.image, full.functions, rows), {"one.c.obj": one})
        assert not LayoutComparison(found, native_opt_ref=False).run().findings

    def test_findings_keep_their_json_fields(self, native: Linked) -> None:
        found = compare(native, {"two.c.obj": TWO, "one.c.obj": ONE}).findings[0].to_dict()
        assert set(found) >= {"kind", "section", "native", "object", "names", "count", "detail"}


class TestUnit:
    def test_a_unit_that_owns_everything_is_equal(self, native: Linked) -> None:
        found, _elsewhere = check_unit(evidence(native, {"one.c.obj": ONE}), native_opt_ref=False)
        assert kinds(found) == []

    def test_a_function_with_other_code(self, native: Linked) -> None:
        other = ONE.replace(b"\xa1", b"\xa3", 1)
        found, _elsewhere = check_unit(evidence(native, {"one.c.obj": other}), native_opt_ref=False)
        assert [f.names for f in found.findings if f.kind == "code"] == [["_get_one_data0"]]

    def test_an_extern_only_this_unit_names(self, native: Linked) -> None:
        extern = {"one.c.obj": source("one", defines=False)}
        found, _elsewhere = check_unit(evidence(native, extern), native_opt_ref=False)
        owners = sorted(f.names[0] for f in found.findings if f.kind == "owner")
        assert owners == sorted(r.symbol for r in native.variables if "_one_" in r.symbol)

    def test_an_object_without_rows_is_refused(self, native: Linked) -> None:
        strange = coff([function("_q", b"\xc3")], [Symbol("_q", 1, function=True)])
        with pytest.raises(ValueError, match="no function of this object"):
            check_unit(evidence(native, {"q.c.obj": strange}), native_opt_ref=False)


def plan(native: Linked, contents: dict[str, bytes], units: str = "") -> Plan:
    found = NativeUnits(evidence(native, contents), opt_ref=False)
    if units:
        ranges, problems = found.listed_units(read_units(units)["T"])
    else:
        ranges, problems = found.derived_units(), []
    return Plan({"T": TargetUnits(found, ranges, Owners(found, ranges, {}), problems)})


UNITS = """unit\ttarget\tfirst\tlast
one.c\tT\t0x401000\t0x40107f
two.c\tT\t0x401080\t0x4010ff
"""


class TestPlan:
    def test_the_native_sources_need_no_edit(self, native: Linked) -> None:
        assert plan(native, BOTH, UNITS).edits == []

    def test_split_files_merge(self, native: Linked) -> None:
        reader = "_get_one_data0"
        rest = source("one").replace(b"", b"")
        parts = {
            "a.c.obj": coff([load("_one_data0")], [Symbol(reader, 1, function=True)]),
            "one.c.obj": rest,
            "two.c.obj": TWO,
        }
        rows = [
            replace(row, file="a.c") if row.symbol == reader else row for row in native.functions
        ]
        found = plan(Linked(native.image, rows, native.variables), parts, UNITS)
        assert [e["files"] for e in found.edits if e["edit"] == "merge"] == [["a.c", "one.c"]]
        assert found.functions["one.c"][:2] == [(reader, "a.c"), ("_get_one_data1", "one.c")]
        assert [v.name for section, v in found.placed["one.c"] if section == ".data"] == [
            "_one_data0",
            "_one_data1",
        ]

    def test_variables_move_to_the_unit_that_owns_them(self, native: Linked) -> None:
        names = ["_one_data0", "_one_data1"]
        more = coff(
            [function("_get_two_data0", b"\xc3"), Section(".data", b"\1\0\0\0\2\0\0\0", DATA)],
            [Symbol("_get_two_data0", 1, function=True)]
            + [Symbol(name, 2, 4 * i) for i, name in enumerate(names)],
        )
        found = plan(native, {"one.c.obj": source("one", defines=False), "two.c.obj": more}, UNITS)
        moved = {e["name"] for e in found.edits if (e["edit"], e["unit"]) == ("move", "one.c")}
        assert moved == {"one_data0", "one_data1"}

    def test_a_library_variable_belongs_to_no_unit(self) -> None:
        library = coff([Section(".data", b"\3\0\0\0", DATA)], [Symbol("__pctype", 1)])
        user = coff([load("__pctype")], [Symbol("_get__pctype", 1, function=True)])
        full = link({"one.c.obj": ONE, "two.c.obj": TWO, "three.c.obj": user, "ctype.obj": library})
        found = plan(full, {**BOTH, "three.c.obj": user})
        names = {v.name for unit in found.placed.values() for _section, v in unit}
        assert "_two_data1" in names
        assert "__pctype" not in names

    def test_a_variable_with_a_project_row_is_no_library_variable(self) -> None:
        library = coff([Section(".data", b"\3\0\0\0", DATA)], [Symbol("_count", 1)])
        user = coff([load("_count")], [Symbol("_get_count", 1, function=True)])
        full = link({"one.c.obj": ONE, "two.c.obj": TWO, "three.c.obj": user, "x.obj": library})
        rows = [
            replace(row, file="three.c") if row.symbol == "_count" else row
            for row in full.variables
        ]
        native = Linked(full.image, full.functions, rows)
        found = plan(native, {**BOTH, "three.c.obj": user})
        assert "_count" in {v.name for unit in found.placed.values() for _section, v in unit}

    def test_static_variables_of_one_name_pair_by_their_object(self) -> None:
        def part(tag: str, value: int) -> bytes:
            names = [Symbol(f"_get_{tag}", 1, function=True), Symbol("_count", 2, external=False)]
            data = Section(".data", bytes([value, 0, 0, 0]), DATA)
            return coff(
                [function(f"_get_{tag}", b"\xa1\0\0\0\0\xc3", (1, DIR32, "_count")), data], names
            )

        both = {"a.c.obj": part("a", 1), "b.c.obj": part("b", 2)}
        # The second target has the objects in the other order.
        targets = {}
        for name, contents in {"T": both, "U": dict(reversed(both.items()))}.items():
            units = NativeUnits(evidence(link(contents), contents), opt_ref=False)
            ranges = units.derived_units()
            targets[name] = TargetUnits(units, ranges, Owners(units, ranges, {}), [])
        found = [v for v in Plan(targets).variables if v.name == "_count"]
        assert len(found) == 2
        for variable in found:
            assert variable.storage.keys() == {"T", "U"}
            owners = {
                targets[name].native.evidence.model.tables.paths[
                    targets[name].native.evidence.object_of(storage.item)
                ]
                for name, storage in variable.storage.items()
            }
            assert len(owners) == 1

    @pytest.mark.parametrize(
        ("text", "problem"),
        [
            ("unit\ttarget\n", "column"),
            ("unit\ttarget\tfirst\tlast\na.c\tT\tx\t0x2\n", "must be addresses"),
        ],
    )
    def test_a_damaged_unit_list_is_refused(self, text: str, problem: str) -> None:
        with pytest.raises(ValueError, match=problem):
            read_units(text)

    def test_the_plan_does_not_depend_on_the_hash_seed(self) -> None:
        code = (
            "import json, test_layout_compare as t\n"
            "parts = {'two.c.obj': t.TWO, 'one.c.obj': t.ONE}\n"
            "print(json.dumps(t.plan(t.link(t.BOTH), parts, t.UNITS).to_dict()))"
        )
        path = os.pathsep.join(sys.path)
        outputs = {
            subprocess.run(
                [sys.executable, "-c", code],
                env={**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": path},
                capture_output=True,
                timeout=60,
                check=True,
            ).stdout
            for seed in ("1", "77")
        }
        assert len(outputs) == 1
        assert outputs != {b""}


def test_only_the_defining_unit_reads_a_narrow_variable_as_32_bits() -> None:
    def narrow(code: bytes, at: int, name: str) -> Section:
        return function(f"_{name}", code, (at, DIR32, "_flag"))

    wide, word = b"\x8b\x0d\0\0\0\0\xc3", b"\x66\x8b\x0d\0\0\0\0\xc3"
    here = [narrow(wide, 2, "wide"), Section(".data", b"\1\0", DATA)]
    names = [Symbol("_wide", 1, function=True), Symbol("_flag", 2)]
    parts = {
        "a.c.obj": coff(here, names),
        "b.c.obj": coff([narrow(word, 3, "word")], [Symbol("_word", 1, function=True)]),
        "c.c.obj": coff([narrow(wide, 2, "other")], [Symbol("_other", 1, function=True)]),
    }
    full = link(parts)
    found = NativeUnits(evidence(full, parts), opt_ref=False)
    flag = next(s for s in found.storages if s.name == "_flag")
    assert [found.functions[index].name for index in flag.wide] == ["wide", "other"]
    starts = [row.va for row in full.functions]
    rows = [(row.file, row.va, row.va) for row in full.functions]
    assert len(starts) == 3
    _units, problems = found.listed_units(rows)
    assert ["a.c, c.c read it as 32 bits" in problem for problem in problems] == [True]


def test_references_find_every_position(native: Linked) -> None:
    places = {row.symbol: row.va for row in native.variables}
    address, position = native.image.references(np.array([places["_one_data0"]]))
    assert address.tolist() == [places["_one_data0"]]
    assert position.tolist() == [0x401001]
