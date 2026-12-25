"""Merging the C files of one unit for ``rebrew layout apply``."""

from __future__ import annotations

import re
from collections import Counter
lazy from collections.abc import Mapping, Sequence
lazy from pathlib import Path
lazy from typing import Any

import pytest

from rebrew.layout.c_items import Item, Signature, SourceReader
from rebrew.layout.merge import (
    Conditions,
    Definition,
    Function,
    UnitMerge,
    _renamed,
    declaration,
)

DEFINES = {"A": {"ALPHA": "1"}, "B": {"BETA": "1"}, "S": {"SERVER": "1"}}
ALL = frozenset(DEFINES)
CLIENTS = frozenset({"A", "B"})


def merge(
    root: Path,
    files: Mapping[str, str],
    order: Sequence[tuple[str, str] | tuple[str, str, str]],
    *,
    unit: str = "src/unit.c",
    rows: Mapping[tuple[str, str], str] | None = None,
    variables: Sequence[Definition] = (),
    data: Mapping[str, frozenset[str]] | None = None,
    staying: Mapping[str, frozenset[str]] | None = None,
    shared: frozenset[str] = frozenset(),
    outside: frozenset[str] = frozenset(),
) -> tuple[str, UnitMerge]:
    """Merge *files*; *order* names ``(function, file)`` or ``(function, file, targets)``.

    A name without targets is a function of both clients. *rows* adds functions that belong to
    other units, *data* targets that have a variable in a file.
    """
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")
    functions = [
        Function(name, path, frozenset(targets[0]) if targets else CLIENTS)
        for name, path, *targets in order
    ]
    table = {(function.path, function.name): function.targets for function in functions}
    table |= {key: frozenset(targets) for key, targets in (rows or {}).items()}
    reader = SourceReader(root, DEFINES, [root / "src"])
    result = UnitMerge(
        reader,
        unit,
        functions,
        rows=table,
        defines=DEFINES,
        variables=variables,
        data=data,
        staying=staying,
        shared=shared,
        outside=outside,
    )
    return result.run(), result


def seen_by(text: str, target: str) -> str:
    """Lines of *text* that a target compiles, with single spaces and without empty lines."""
    active = [True]
    lines: list[str] = []
    for line in text.splitlines():
        words = line.split(None, 1)
        if line.startswith("#if"):
            test = re.sub(r"defined\((\w+)\)", lambda m: str(m[1] in DEFINES[target]), words[1])
            test = test.replace("||", " or ").replace("&&", " and ").replace("!", " not ")
            assert re.fullmatch(r"(?:True|False|or|and|not|[ ()])+", test), test
            values = test.split()
            # Conditions of the merge are one name, one negated name or a list joined by ||.
            result = any(
                (part.split()[-1].strip("()") == "True") != ("not" in part.split())
                for part in " ".join(values).split(" or ")
            )
            active.append(active[-1] and result)
        elif line.startswith("#endif"):
            active.pop()
        elif active[-1] and line.strip():
            lines.append(" ".join(line.split()))
    assert active == [True]
    return "\n".join(lines)


def test_functions_follow_the_native_order(tmp_path: Path) -> None:
    files = {
        "src/b.c": "int two(void)\n{\n\treturn 2;\n}\n",
        "src/a.c": "int three(void)\n{\n\treturn 3;\n}\n\nint one(void)\n{\n\treturn 1;\n}\n",
    }
    order = [("one", "src/a.c"), ("two", "src/b.c"), ("three", "src/a.c")]
    text, result = merge(tmp_path, files, order)
    assert re.findall(r"^int (\w+)\(void\)$", text, re.MULTILINE) == ["one", "two", "three"]
    assert result.lost == []


def test_a_function_used_above_its_definition_gets_a_prototype(tmp_path: Path) -> None:
    files = {
        "src/a.c": "int late(int);\n\nint first(void)\n{\n\treturn late(1);\n}\n",
        "src/b.c": "int late(int x)\n{\n\treturn x;\n}\n",
    }
    order = [("first", "src/a.c"), ("late", "src/b.c")]
    text, _ = merge(tmp_path, files, order)
    assert text.index("int late(int") < text.index("int first(void)")
    assert text.count("int late(int x)\n{") == 1


def test_text_of_one_target_stays_behind_its_condition(tmp_path: Path) -> None:
    files = {
        "src/a.c": "#if defined(ALPHA)\nint one(void)\n{\n\treturn 1;\n}\n#endif\n",
        "src/b.c": "int two(void)\n{\n\treturn 2;\n}\n",
    }
    text, _ = merge(tmp_path, files, [("one", "src/a.c", "A"), ("two", "src/b.c")])
    assert "int one(void)" in seen_by(text, "A")
    assert "int one(void)" not in seen_by(text, "B")
    assert "int two(void)" in seen_by(text, "B")


@pytest.mark.parametrize(
    ("head", "end"),
    [("int f(int x)", ";"), ("#ifdef A\nint f(int x)\n#else\nint f(char x)\n#endif", "\n;")],
)
def test_a_declaration_ends_behind_a_condition(tmp_path: Path, head: str, end: str) -> None:
    (tmp_path / "a.c").write_text(f"{head}\n{{\n\treturn x;\n}}\n", encoding="utf-8")
    reader = SourceReader(tmp_path, {"A": {"A": "1"}, "B": {}})
    item = next(item for item in reader.items("a.c") if item.kind == "func")
    assert declaration(item).text == head + end


def test_a_missing_body_is_reported(tmp_path: Path) -> None:
    files = {"src/a.c": "#if defined(ALPHA)\nint one(void)\n{\n\treturn 1;\n}\n#endif\n"}
    _, result = merge(tmp_path, files, [("one", "src/a.c")])
    assert [(f.name, f.targets) for f in result.lost] == [("one", frozenset("B"))]


def test_a_file_is_compiled_for_the_targets_of_its_variables(tmp_path: Path) -> None:
    # The server uses the text of the unit's own file only; the clients spell it as a macro.
    server = '#if defined(SERVER)\nchar text[] = "x";\n#else\n#define text "x"\n#endif\n'
    files = {
        "src/unit.c": f"{server}\nchar* one(void)\n{{\n\treturn text;\n}}\n",
        "src/b.c": "extern int count;\n\nint two(void)\n{\n\treturn count;\n}\n",
    }
    order = [("one", "src/unit.c", "AB"), ("two", "src/b.c", "AB")]
    without, _ = merge(tmp_path, files, order)
    assert "SERVER" not in without
    text, _ = merge(tmp_path, files, order, data={"src/unit.c": frozenset("ABS")})
    assert text.count("#define text") == text.count("char text[]") == 1
    assert "two" not in seen_by(text, "S")
    assert 'char text[] = "x";' in seen_by(text, "S")
    for target in ("A", "B"):
        seen = seen_by(text, target)
        assert '#define text "x"' in seen
        assert "int two(void)" in seen


def test_functions_without_a_row_follow_their_variables(tmp_path: Path) -> None:
    text = """int one(void)\n{\n\treturn 1;\n}

#if defined(SERVER)
int total = 0;
int get(void)\n{\n\treturn total;\n}
void clear(void)\n{\n\ttotal = 0;\n}
#else
int get(void);
#endif

int two(void)\n{\n\treturn get();\n}
"""
    files = {"src/unit.c": text}
    order = [("one", "src/unit.c", "AB"), ("two", "src/unit.c", "AB")]
    merged, _ = merge(tmp_path, files, order, data={"src/unit.c": frozenset("ABS")})
    seen = seen_by(merged, "S")
    places = [seen.index(part) for part in ("one(", "total = 0;", "get(void)", "clear(", "two(")]
    assert places == sorted(places)


class TestStaying:
    """A file that remains beside the unit keeps its definitions."""

    A = """int count = 2;
static const float half = 0.5f;

float part(int n)
{
	return n * half;
}

static int next(void)
{
	return count + 1;
}

int one(void)
{
	return next() + (int) part(count);
}

int other(void)
{
	return next();
}
"""

    def unit(self, root: Path, staying: Mapping[str, frozenset[str]], **more: Any) -> str:
        rows = {("src/a.c", "other"): "AB"}
        order = [("one", "src/a.c")]
        return merge(root, {"src/a.c": self.A}, order, rows=rows, staying=staying, **more)[0]

    def test_external_names_are_declared(self, tmp_path: Path) -> None:
        text = self.unit(tmp_path, {"src/a.c": frozenset()})
        assert "extern int count;" in text
        assert "float part(int n);" in text
        assert "int count = 2;" not in text
        assert "return n * half;" not in text
        assert text.count("static int next(void)") == 1

    def test_the_last_unit_takes_them(self, tmp_path: Path) -> None:
        text = self.unit(tmp_path, {})
        assert "int count = 2;" in text
        assert "return n * half;" in text

    def test_a_target_can_keep_a_variable_of_the_unit(self, tmp_path: Path) -> None:
        variables = [Definition("count", ".data")]
        data = {"src/a.c": frozenset("ABS")}
        text = self.unit(tmp_path, {"src/a.c": frozenset("S")}, variables=variables, data=data)
        assert "int count = 2;" in seen_by(text, "A")
        assert "int count = 2;" not in seen_by(text, "S")
        assert "extern int count;" in seen_by(text, "S")

    def test_included_code_keeps_the_macros_in_front_of_it(self, tmp_path: Path) -> None:
        (tmp_path / "src").mkdir()
        body = "int used(void)\n{\n\treturn table + other;\n}\n"
        (tmp_path / "src/body.c").write_text(body, encoding="utf-8")
        blocks = "".join(
            f"#if defined({name})\n#define table {value}\n#define other {value}0\n"
            f'#include "body.c"\n{undo}#endif\n'
            for name, value, undo in (
                ("ALPHA", "first", "#undef table\n#undef other\n"),
                ("BETA", "second", ""),
            )
        )
        files = {"src/a.c": "int one(void)\n{\n\treturn 1;\n}\n" + blocks}
        text, _ = merge(tmp_path, files, [("one", "src/a.c")])
        for target, value in (("A", "first"), ("B", "second")):
            seen = seen_by(text, target)
            front = seen[: seen.index("body.c")]
            assert f"#define table {value}" in front
            assert f"#define other {value}0" in front

    def test_a_shared_variable_is_external(self, tmp_path: Path) -> None:
        (tmp_path / "src").mkdir()
        (tmp_path / "src/a.h").write_text("extern float half;\n", encoding="utf-8")
        a = f'#include "a.h"\n#undef half\n{self.A}'
        for shared, text in (
            (frozenset(), "static const float half"),
            ({"half"}, "\nconst float half"),
        ):
            merged, _ = merge(
                tmp_path,
                {"src/a.c": a},
                [("one", "src/a.c")],
                rows={("src/a.c", "other"): "AB"},
                variables=[Definition("half", ".rdata")],
                staying={"src/a.c": frozenset()},
                shared=frozenset(shared),
            )
            assert f"{text} = 0.5f;" in merged
            # VC6 refuses a definition with other qualifiers than its declaration.
            assert "#define half half_in_header" in merged

    def test_a_definition_that_a_condition_splits(self, tmp_path: Path) -> None:
        a = self.A.replace(
            "int count = 2;", "#if defined(ALPHA)\nint count =\n#else\nint count =\n#endif\n\t2;"
        )
        order = [("one", "src/a.c")]
        rows = {("src/a.c", "other"): "AB"}
        text, _ = merge(
            tmp_path, {"src/a.c": a}, order, rows=rows, staying={"src/a.c": frozenset()}
        )
        assert "extern int count;" in text
        assert "extern #" not in text


class TestVariables:
    A = "extern int count;\n\nint one(void)\n{\n\treturn count;\n}\n"

    def test_a_word_read_as_another_word_keeps_its_place(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": self.A,
            "src/b.c": "extern char* count;\n\nint two(void)\n{\n\treturn count[1];\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        assert "return ((char*) count)[1];" in text

    def test_a_write_goes_through_the_address(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": self.A,
            "src/b.c": "extern char* count;\n\nvoid two(char* p)\n{\n\tcount = p;\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        assert "(*(char**) &count) = p;" in text

    def test_a_narrow_read_goes_through_the_address(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": self.A,
            "src/b.c": "extern short count;\n\nint two(void)\n{\n\treturn count;\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        assert "return (*(short*) &count);" in text

    def test_a_moved_definition_stands_in_its_section(self, tmp_path: Path) -> None:
        files = {"src/a.c": self.A, "src/data.c": "int count = 7;\nint rest = 1;\n"}
        reader = SourceReader(tmp_path, DEFINES, [])
        for path, body in files.items():
            (tmp_path / path).parent.mkdir(exist_ok=True)
            (tmp_path / path).write_text(body, encoding="utf-8")
        item = next(i for i in reader.items("src/data.c") if i.name == "count")
        moved = Definition("count", ".data", (item,))
        text, _ = merge(tmp_path, files, [("one", "src/a.c")], variables=[moved])
        assert "int count = 7;" in text
        assert "rest" not in text

    def ordered(self, root: Path, *names: str, **options: Any) -> list[str]:
        """Variables of a unit in order; the plan places *names*."""
        source = (
            "#ifdef BETA\nint first = 1;\n#endif\nint count = 7;\nint total = 0;\nint last = 2;\n"
        )
        source += "\nint one(void)\n{\n\treturn count;\n}\n"
        variables = [Definition(name, ".bss") for name in names]
        text, _ = merge(
            root, {"src/a.c": source}, [("one", "src/a.c")], variables=variables, **options
        )
        return re.findall(r"^int (\w+)[ ;]", text, re.MULTILINE)

    def test_a_target_outside_the_plan_keeps_its_order(self, tmp_path: Path) -> None:
        assert self.ordered(tmp_path, "count")[:2] == ["count", "first"]
        outside = frozenset("B")
        assert self.ordered(tmp_path, "count", outside=outside) == [
            "first",
            "count",
            "total",
            "last",
        ]
        with pytest.raises(ValueError, match=r"src/a\.c: B would get another order of variables"):
            self.ordered(tmp_path, "last", "count", outside=outside)

    def test_the_order_holds_for_every_target_outside_the_plan(self, tmp_path: Path) -> None:
        # S has extra above count, B below it.
        source = "#ifdef SERVER\nint extra = 1;\nint count = 7;\n#else\nint count = 7;\nint extra = 1;\n#endif\n"
        files = {"src/a.c": source + "\nint one(void)\n{\n\treturn count;\n}\n"}
        with pytest.raises(ValueError, match=r"src/a\.c: B would get another order of variables"):
            merge(
                tmp_path,
                files,
                [("one", "src/a.c", "BS")],
                variables=[Definition("count", ".data")],
                outside=frozenset("BS"),
            )

    def test_functions_outside_the_plan_keep_their_order(self, tmp_path: Path) -> None:
        body = "int {}(void)\n{{\n\treturn {};\n}}\n"
        two = f"#ifdef BETA\n{body.format('two', 2)}#endif\n"
        rest = f"#ifndef BETA\n{body.format('two', 2)}#endif\n"
        files = {"src/a.c": body.format("zero", 0) + two + body.format("one", 1) + rest}
        order = [(name, "src/a.c") for name in ("zero", "one", "two")]
        text, _ = merge(tmp_path, files, order, outside=frozenset("B"))
        assert re.findall(r"^int (\w+)\(void\)$", seen_by(text, "B"), re.MULTILINE) == [
            "zero",
            "two",
            "one",
        ]
        assert re.findall(r"^int (\w+)\(void\)$", seen_by(text, "A"), re.MULTILINE) == [
            "zero",
            "one",
            "two",
        ]
        with pytest.raises(ValueError, match=r"src/a\.c: B would get another order of functions"):
            merge(
                tmp_path,
                {"src/a.c": "".join(body.format(n, 1) for n in ("one", "two"))},
                [("two", "src/a.c"), ("one", "src/a.c")],
                outside=frozenset("B"),
            )

    def moved(self, root: Path, source: str, name: str) -> str:
        """The unit with a definition that comes from another file."""
        (root / "src").mkdir()
        (root / "src/data.c").write_text(source, encoding="utf-8")
        items = SourceReader(root, DEFINES, []).items("src/data.c")
        item = next(item for item in items if item.name == name)
        variables = [Definition(name, ".data", (item,))]
        return merge(root, {"src/a.c": self.A}, [("one", "src/a.c")], variables=variables)[0]

    def test_a_definition_brings_its_structure(self, tmp_path: Path) -> None:
        source = "struct Pair { int x; };\nstruct Pair value = {1};\n"
        text = self.moved(tmp_path, source, "value")
        assert text.index("struct Pair { int x; };") < text.index("struct Pair value = {1};")

    def test_structures_that_name_each_other(self, tmp_path: Path) -> None:
        source = "struct B { struct A* a; };\nstruct A { struct B* b; };\nstruct A value = {0};\n"
        text = self.moved(tmp_path, source, "value")
        assert text.count("struct A {") == text.count("struct B {") == 1

    def test_a_table_of_unknown_size_is_not_defined(self, tmp_path: Path) -> None:
        files = {"src/a.c": self.A.replace("extern int count;", "extern int count[];\n#define X")}
        variables = [
            Definition(
                "count", "COMMON", value=lambda _: {"A": "", "B": ""}, sizes={"A": 0, "B": 8}
            )
        ]
        text, result = merge(tmp_path, files, [("one", "src/a.c")], variables=variables)
        assert "count[0]" not in text
        assert "int count[2];" in seen_by(text, "B")
        assert [note.text for note in result.notes if note.kind == "undefined"] == [
            "no data row of A has its size"
        ]

    def test_each_target_has_its_section(self, tmp_path: Path) -> None:
        sections = {"A": "COMMON", "B": ".bss"}
        files = {"src/a.c": f"int count;\n\n{self.A.replace('extern int count;', '')}"}
        variables = [Definition("count", "COMMON", sections=sections)]
        text, _ = merge(tmp_path, files, [("one", "src/a.c")], variables=variables)
        assert "int count;" in seen_by(text, "A")
        assert "int count = 0;" in seen_by(text, "B")


class TestCalls:
    def test_a_call_keeps_the_types_of_its_file(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": "float half(float x)\n{\n\treturn x / 2;\n}\n",
            "src/b.c": "double half(double);\n\ndouble two(void)\n{\n\treturn half(4.0);\n}\n",
        }
        text, _ = merge(tmp_path, files, [("half", "src/a.c"), ("two", "src/b.c")])
        assert "return ((double(*)(double)) half)(4.0);" in text

    def test_a_cast_keeps_the_calling_convention(self, tmp_path: Path) -> None:
        one = "__declspec(dllimport) int __stdcall Beep(int, int);\n\nint one(void)\n{\n\treturn Beep(1, 2);\n}\n"
        two = "__declspec(dllimport) void __stdcall Beep(float, int);\n\nvoid two(void)\n{\n\tBeep(1.0f, 2);\n}\n"
        text, _ = merge(
            tmp_path, {"src/a.c": one, "src/b.c": two}, [("one", "src/a.c"), ("two", "src/b.c")]
        )
        assert "((void(__stdcall*)(float, int)) Beep)(1.0f, 2);" in text

    def test_two_conventions_of_one_function(self, tmp_path: Path) -> None:
        body = "int {}(void)\n{{\n\treturn far(1);\n}}\n"
        files = {
            "src/a.c": "int __stdcall far(int);\n\n" + body.format("one"),
            "src/b.c": "int far(int);\n\n" + body.format("two"),
            "src/c.c": "int WINAPI far(int);\n\n" + body.format("three"),
        }
        order = [("one", "src/a.c"), ("two", "src/b.c"), ("three", "src/c.c")]
        text, _ = merge(tmp_path, files, order)
        assert text.count("return ((int(*)(int)) far)(1);") == 1
        assert text.count("return far(1);") == 2

    def test_a_field_of_an_unknown_structure(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": "int run(int);\n\nint one(void)\n{\n\treturn run(1);\n}\n",
            "src/b.c": "int run(POINT*);\n\nint two(POINT* p)\n{\n\treturn run(p->x);\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        assert "run(p->x);" in text.replace("((int(*)(void*)) run)", "run")

    def test_a_renamed_type_keeps_the_calling_convention(self) -> None:
        sig = Signature("f", "Old*", ("Old",), "__stdcall")
        item = Item("func", "f", "Old* __stdcall f(Old a)", frozenset("A"), sig=sig)
        found = _renamed(item, {"Old": "New"}).sig
        assert found == Signature("f", "New*", ("New",), "__stdcall")

    def test_a_call_without_a_prototype_stays_one(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": "float half(float x)\n{\n\treturn x / 2;\n}\n",
            "src/b.c": "int two(void)\n{\n\treturn half(4);\n}\n",
        }
        text, _ = merge(tmp_path, files, [("half", "src/a.c"), ("two", "src/b.c")])
        assert "return ((int(*)()) half)(4);" in text

    def test_a_float_for_an_int_parameter_is_converted(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": "int run(int count, ...)\n{\n\treturn count;\n}\n",
            "src/b.c": """int run(int, int);
typedef struct { float speed; int count; float place[3]; } UNIT;

void two(float* p, UNIT* u, int n)
{
	float x = p[0], y;

	run(1, x);
	run(2, n);
	run(3, p);
	run(4, &p[1]);
	run(5, n + p[2]);
	run(6, u->speed);
	run(7, u->count);
	run(8, u->place);
	run(9, u->place[1]);
	run(10, *(int*) p);
	run(11, y < x);
}
""",
        }
        text, _ = merge(tmp_path, files, [("run", "src/a.c"), ("two", "src/b.c")])
        converted = re.findall(r"\(\(int\(\*\)\(int, int\)\) run\)\((\d+)", text)
        assert converted == ["1", "5", "6", "9"]
        assert re.findall(r"^\trun\((\d+)", text, re.MULTILINE) == [
            "2",
            "3",
            "4",
            "7",
            "8",
            "10",
            "11",
        ]

    def test_only_the_target_with_another_declaration_gets_a_cast(self, tmp_path: Path) -> None:
        files = {
            "src/a.h": "#if defined(ALPHA)\nfloat half(float);\n#endif\n",
            "src/a.c": '#include "a.h"\n\nfloat half(float x)\n{\n\treturn x / 2;\n}\n',
            "src/b.c": '#include "a.h"\n\nfloat two(void)\n{\n#if defined(ALPHA)\n\treturn half(4.0f);\n#else\n\treturn 1.0f;\n#endif\n}\n',
        }
        text, _ = merge(tmp_path, files, [("half", "src/a.c"), ("two", "src/b.c")])
        assert "return half(4.0f);" in text

    def test_a_condition_between_the_arguments_keeps_the_cast(self, tmp_path: Path) -> None:
        call = "load(\n#ifdef ALPHA\n\t\ta\n#else\n\t\ta + 1\n#endif\n\t)"
        files = {
            "src/a.c": "int load(int);\n\nint one(int a)\n{\n\treturn load(a);\n}\n",
            "src/b.c": f"int load(short);\n\nint two(int a)\n{{\n\treturn {call};\n}}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        assert text.count("return ((int(*)(short)) load)(") == 1


class TestTypes:
    def test_two_structures_of_one_name(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": "typedef struct {\n\tint x;\n} Pos;\n\nint one(Pos* p)\n{\n\treturn p->x;\n}\n",
            "src/b.c": "typedef struct {\n\tint y;\n} Pos;\n\nint two(Pos* p)\n{\n\treturn p->y;\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        names = re.findall(r"^} (\w+);", text, re.MULTILINE)
        assert len(set(names)) == 2
        assert f"int one({names[0]}* p)" in text
        assert f"int two({names[1]}* p)" in text

    def test_equal_structures_stand_once(self, tmp_path: Path) -> None:
        same = "typedef struct {\n\tint x;\n} Pos;\n\n"
        files = {
            "src/a.c": same + "int one(Pos* p)\n{\n\treturn p->x;\n}\n",
            "src/b.c": same + "int two(Pos* p)\n{\n\treturn p->x;\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        assert text.count("} Pos;") == 1


class TestMacros:
    def test_a_macro_with_two_meanings_holds_for_its_file(self, tmp_path: Path) -> None:
        files = {
            "src/a.c": "#define SIZE 4\n\nint one(void)\n{\n\treturn SIZE;\n}\n",
            "src/b.c": "#define SIZE 8\n\nint two(void)\n{\n\treturn SIZE;\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        values: dict[str, str] = {}
        size = ""
        for line in text.splitlines():
            if line.startswith("#define"):
                size = line.split()[2]
            if found := re.match(r"int (\w+)\(void\)", line):
                values[found[1]] = size
        assert values == {"one": "4", "two": "8"}

    def test_a_function_without_a_row_keeps_its_macros(self, tmp_path: Path) -> None:
        source = (
            "#define SIZE {0}\n\nstatic int size(void)\n{{\n\treturn SIZE;\n}}\n\n"
            "int {1}(void)\n{{\n\treturn size();\n}}\n"
        )
        files = {"src/a.c": source.format(4, "one"), "src/b.c": source.format(8, "two")}
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        values = re.findall(
            r"#define SIZE (\d)\nstatic int (\w+)\(void\)\n{\n\treturn SIZE;\n}\n#undef SIZE", text
        )
        assert values == [("4", "size"), ("8", "size_two")]
        assert "return size_two();" in text

    def test_a_keyword_is_no_macro(self, tmp_path: Path) -> None:
        # Nothing in the project tells whether MODERN is defined.
        files = {
            "src/n.h": "#ifndef MODERN\n#define const\n#endif\n",
            "src/a.c": '#include "n.h"\n\nint one(const int* p)\n{\n\treturn *p;\n}\n',
            "src/b.c": "int two(const int* p)\n{\n\treturn *p;\n}\n",
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        assert "define const" not in text
        assert "undef const" not in text

    def test_a_macro_comes_back_for_each_target(self, tmp_path: Path) -> None:
        header = (
            "#ifdef ALPHA\n#define PICK v\n#else\n#define PICK w\n#endif\nextern int u, v, w;\n"
        )
        body = "int {}(void)\n{{\n\treturn PICK;\n}}\n"
        files = {
            "src/n.h": header,
            "src/a.c": '#include "n.h"\n#undef PICK\n#define PICK u\n\n' + body.format("one"),
            "src/b.c": '#include "n.h"\n\n' + body.format("two"),
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        for target, name in (("A", "v"), ("B", "w")):
            front = seen_by(text, target).partition("int two(void)")[0]
            assert re.findall(r"#define PICK (\w)", front)[-1:] == [name]

    def test_macros_stand_around_included_code(self, tmp_path: Path) -> None:
        files = {
            "src/part.c": "int part(void)\n{\n\treturn first;\n}\n",
            "src/names.h": "#if !defined(SERVER)\nextern int first;\n#endif\n",
            "src/a.c": '#include "names.h"\n\nint one(void)\n{\n\treturn first;\n}\n\n'
            '#if defined(SERVER)\nextern int second;\n#define first second\n#include "part.c"\n#endif\n',
            "src/b.c": '#include "names.h"\n\nint two(void)\n{\n\treturn first;\n}\n',
        }
        order = [("one", "src/a.c"), ("two", "src/b.c")]
        text, _ = merge(tmp_path, files, order, rows={("src/a.c", "more"): "S"})
        lines = seen_by(text, "S").splitlines()
        at = lines.index('#include "part.c"')
        assert "#define first second" in lines[:at]
        assert "part.c" not in seen_by(text, "A")

    def test_included_code_gets_its_casts_by_macros(self, tmp_path: Path) -> None:
        files = {
            "src/part.c": "int part(void)\n{\n\treturn count[1];\n}\n",
            "src/a.c": "extern int count;\n\nint one(void)\n{\n\treturn count;\n}\n",
            "src/b.c": "extern char* count;\n\nint two(void)\n{\n\treturn count[0];\n}\n\n"
            '#include "part.c"\n',
        }
        text, _ = merge(tmp_path, files, [("one", "src/a.c"), ("two", "src/b.c")])
        before, _, after = text.partition('#include "part.c"')
        assert before.rstrip().endswith("#define count (*(char**) &count)")
        assert after.lstrip().startswith("#undef count")


class TestOwnFile:
    def test_functions_of_other_units_stay(self, tmp_path: Path) -> None:
        files = {
            "src/unit.c": "int server(void)\n{\n\treturn 9;\n}\n",
            "src/a.c": "int one(void)\n{\n\treturn 1;\n}\n",
        }
        text, result = merge(
            tmp_path, files, [("one", "src/a.c")], rows={("src/unit.c", "server"): "S"}
        )
        assert result.guests == ["server"]
        assert "int server(void)" in seen_by(text, "S")
        assert "int server(void)" not in seen_by(text, "A")
        assert "int one(void)" not in seen_by(text, "S")


class TestConditions:
    conditions = Conditions(DEFINES)

    @pytest.mark.parametrize(
        ("targets", "domain", "test"),
        [
            ("AB", "AB", ""),
            ("ABS", "ABS", ""),
            ("A", "AB", "defined(ALPHA)"),
            ("AB", "ABS", "!defined(SERVER)"),
        ],
    )
    def test_shortest(self, targets: str, domain: str, test: str) -> None:
        found = self.conditions.select(frozenset(targets), frozenset(domain))
        assert found == test


def test_the_text_does_not_depend_on_the_order_of_the_rows(tmp_path: Path) -> None:
    files = {
        f"src/{name}.c": f"extern int v_{name};\n\nint f_{name}(void)\n{{\n\treturn v_{name};\n}}\n"
        for name in "abcdef"
    }
    order = [(f"f_{name}", f"src/{name}.c") for name in "abcdef"]
    first, _ = merge(tmp_path, files, order, rows={("src/a.c", "x"): "A", ("src/b.c", "y"): "B"})
    second, _ = merge(tmp_path, files, order, rows={("src/b.c", "y"): "B", ("src/a.c", "x"): "A"})
    assert first == second
    assert set(Counter(re.findall(r"extern int (\w+);", first)).values()) == {1}
