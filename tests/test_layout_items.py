"""Items of C files and initial values for ``rebrew layout apply``."""

from __future__ import annotations

import struct
lazy from pathlib import Path

import pytest

from rebrew.layout.c_items import Item, SourceReader, identifiers, squeeze, strip_comments
from rebrew.layout.merge import rename_word
from rebrew.layout.values import c_string, element_size, initial_value

DEFINES = {"A": {"ALPHA": "1"}, "B": {"BETA": "1"}}


def read(root: Path, text: str) -> list[Item]:
    (root / "a.c").write_text(text, encoding="utf-8")
    return SourceReader(root, DEFINES).items("a.c")


def summary(items: list[Item]) -> list[tuple[str, str, str]]:
    return [(item.kind, item.name, "".join(sorted(item.targets))) for item in items]


def test_kinds_and_names(tmp_path: Path) -> None:
    text = """#include <stdio.h>
#define SIZE 4
typedef struct Pos { int x; } Pos;
struct Node { int next; };
int proto(int);
extern int count;
int value = 3;
static char* list[2];
int func(int x)
{
	return x;
}
#undef SIZE
"""
    assert summary(read(tmp_path, text)) == [
        ("include", "<stdio.h>", "AB"),
        ("define", "SIZE", "AB"),
        ("type", "Pos", "AB"),
        ("type", "struct Node", "AB"),
        ("proto", "proto", "AB"),
        ("extern", "count", "AB"),
        ("data", "value", "AB"),
        ("data", "list", "AB"),
        ("func", "func", "AB"),
        ("undef", "SIZE", "AB"),
    ]


def test_conditions_give_the_targets(tmp_path: Path) -> None:
    text = """#if defined(ALPHA)
int one;
#elif defined(BETA)
int two;
#else
int three;
#endif
#ifndef ALPHA
int four;
#endif
"""
    assert summary(read(tmp_path, text)) == [
        ("data", "one", "A"),
        ("data", "two", "B"),
        ("data", "four", "B"),
    ]


def test_a_function_head_that_a_condition_splits(tmp_path: Path) -> None:
    text = """#if defined(ALPHA)
int func(int x)
#else
int func(char x)
#endif
{
	return x;
}
"""
    items = [item for item in read(tmp_path, text) if item.kind == "func"]
    assert summary(items) == [("func", "func", "AB")]
    assert items[0].text == text.rstrip()


def test_an_extern_with_several_names(tmp_path: Path) -> None:
    found = [i for i in read(tmp_path, "extern int one, *two, three[4][2];\n") if i.name]
    assert [(i.name, i.type) for i in found] == [
        ("one", "int"),
        ("two", "int*"),
        ("three", "int[4][2]"),
    ]


def test_a_macro_in_front_of_a_structure(tmp_path: Path) -> None:
    text = "#define SHARED const\nstruct Pos { int x; };\nextern SHARED struct Pos origin;\n"
    found = {item.name: item.kind for item in read(tmp_path, text)}
    assert found["origin"] == "extern"
    assert found["struct Pos"] == "type"


def test_the_calling_convention(tmp_path: Path) -> None:
    text = """__declspec(dllimport) int __stdcall Beep(int, int);
int plain(void);
int takes(int (__stdcall* callback)(int));
"""
    found = {i.name: i.sig.convention for i in read(tmp_path, text) if i.sig}
    assert found == {"Beep": "__stdcall", "plain": "", "takes": ""}


def test_switches_of_a_header(tmp_path: Path) -> None:
    text = "#ifndef GUARD_H\n#define GUARD_H\n#if defined(WANT_ALL)\nint all;\n#endif\n#endif\n"
    (tmp_path / "a.h").write_text(text, encoding="utf-8")
    reader = SourceReader(tmp_path, DEFINES)
    assert "WANT_ALL" in reader.switches("a.h")
    assert [i.name for i in reader.items("a.h", frozenset({"WANT_ALL"})) if i.kind == "data"] == [
        "all"
    ]
    assert not [i for i in reader.items("a.h") if i.kind == "data"]


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        ("x + ++y;", "x++ + y;", False),
        ("a - -b", "a-- b", False),
        ("a & &b", "a && b", False),
        ("a / *p", "a /b", False),
        ("a = -b", "a=-b", True),
        ("p -> x == 1", "p->x==1", True),
        ('f( "a  b" )', 'f("a b")', False),
    ],
)
def test_layout_does_not_matter(one: str, other: str, same: bool) -> None:
    assert (squeeze(one) == squeeze(other)) == same


def test_words_in_strings_and_comments_are_no_names() -> None:
    text = "call(one, \"two\"); /* three */ four = 'x'; // five"
    assert identifiers(text) == {"call", "one", "four"}
    assert "three" not in strip_comments(text)
    assert rename_word('one("one", p->one, one)', "one", "two") == 'two("one", p->one, two)'
    assert rename_word("n + 'n'; // n", "n", "count") == "count + 'n'; // n"
    assert squeeze('f( "a  b" ,  "" , \' \' ) /* x */ ;') == 'f("a  b","",\' \');'


@pytest.mark.parametrize(
    ("kind", "data", "text"),
    [
        ("int", struct.pack("<i", 7), "7"),
        ("unsigned char", b"\xff", "0xff"),
        ("short[3]", struct.pack("<3h", 1, 2, 0), "{1, 2, 0}"),
        ("char[4]", b"ab\0\0", '"ab"'),
    ],
)
def test_initial_values(kind: str, data: bytes, text: str) -> None:
    found = initial_value(kind, data, str)
    assert "".join(found.split()) == "".join(text.split())


def test_an_unknown_type_has_no_initial_value() -> None:
    with pytest.raises(ValueError, match="Mystery"):
        initial_value("Mystery", b"\1\0\0\0", str)


def test_strings_keep_their_bytes() -> None:
    assert c_string(b'a"b\\\n') == r'"a\"b\\\n"'
    assert element_size("short") == 2
