"""Tests for rebrew.c_syntax.struct_parser — struct/typedef extraction via tree-sitter."""

lazy from pathlib import Path

import pytest

from rebrew.c_syntax.struct_parser import (
    extract_enums_from_file,
    extract_structs_from_file,
    extract_type_blocks,
    extract_type_definitions,
)


class TestExtractStructsFromFile:
    def test_nonexistent_file_yields_nothing(self, tmp_path: Path) -> None:
        result = list(extract_structs_from_file(tmp_path / "missing.c"))
        assert result == []

    def test_empty_file_yields_nothing(self, tmp_path: Path) -> None:
        f = tmp_path / "empty.c"
        f.write_text("", encoding="utf-8")
        result = list(extract_structs_from_file(f))
        assert result == []

    def test_typedef_struct_extracted(self, tmp_path: Path) -> None:
        f = tmp_path / "types.c"
        f.write_text(
            "typedef struct { int x; int y; } Point;\n",
            encoding="utf-8",
        )
        result = list(extract_structs_from_file(f))
        assert len(result) == 1
        assert "Point" in result[0]
        assert "int x" in result[0]

    def test_standalone_struct_extracted(self, tmp_path: Path) -> None:
        f = tmp_path / "standalone.c"
        f.write_text(
            "struct Foo { int bar; };\n",
            encoding="utf-8",
        )
        result = list(extract_structs_from_file(f))
        assert len(result) == 1
        assert "Foo" in result[0]

    def test_no_struct_in_file(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.c_syntax import struct_parser

        monkeypatch.setattr(
            struct_parser, "parse_c_source", lambda *_: pytest.fail("parsed type-free C")
        )
        f = tmp_path / "funcs.c"
        f.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        result = list(extract_structs_from_file(f))
        assert result == []


class TestExtractEnums:
    def _write(self, tmp_path: Path, content: str) -> Path:
        f = tmp_path / "types.c"
        f.write_text(content, encoding="utf-8")
        return f

    def test_standalone_enum(self, tmp_path: Path) -> None:
        f = self._write(tmp_path, "enum Color { RED, GREEN, BLUE };\nint x;\n")
        out = list(extract_enums_from_file(f))
        assert out == ["enum Color { RED, GREEN, BLUE };"]

    def test_typedef_enum(self, tmp_path: Path) -> None:
        f = self._write(tmp_path, "typedef enum { UP, DOWN } Direction;\n")
        out = list(extract_enums_from_file(f))
        assert out == ["typedef enum { UP, DOWN } Direction;"]

    def test_named_typedef_enum(self, tmp_path: Path) -> None:
        f = self._write(tmp_path, "typedef enum Dir { UP, DOWN } Direction;\n")
        out = list(extract_enums_from_file(f))
        assert out == ["typedef enum Dir { UP, DOWN } Direction;"]

    def test_enum_with_values_and_structs_ignored(self, tmp_path: Path) -> None:
        f = self._write(
            tmp_path,
            "typedef struct { int a; } S;\nenum Bits { A = 1, B = 2 };\n",
        )
        out = list(extract_enums_from_file(f))
        assert out == ["enum Bits { A = 1, B = 2 };"]

    def test_enum_forward_declaration_skipped(self, tmp_path: Path) -> None:
        """enum Color; (no body) is a forward decl, not a definition."""
        f = self._write(tmp_path, "enum Color;\nenum Color { RED };\n")
        out = list(extract_enums_from_file(f))
        assert out == ["enum Color { RED };"]

    def test_no_enums_yields_nothing(self, tmp_path: Path) -> None:
        f = self._write(tmp_path, "int main(void) { return 0; }\n")
        assert list(extract_enums_from_file(f)) == []


class TestExtractTypeDefinitions:
    """extract_type_definitions captures every typedef, including plain ones
    with no struct body — the behavior that distinguishes it from
    extract_structs_from_file."""

    def _write(self, tmp_path: Path, content: str) -> Path:
        f = tmp_path / "types.c"
        f.write_text(content, encoding="utf-8")
        return f

    def test_standalone_typedef_captured(self, tmp_path: Path) -> None:
        f = self._write(tmp_path, "typedef unsigned int uint32_t;\n")
        out = list(extract_type_definitions(f))
        assert len(out) == 1
        assert "uint32_t" in out[0]

    def test_struct_typedef_captured(self, tmp_path: Path) -> None:
        f = self._write(tmp_path, "typedef struct { int x; } Point;\n")
        out = list(extract_type_definitions(f))
        assert len(out) == 1
        assert "Point" in out[0]
        assert "int x" in out[0]

    def test_non_type_code_ignored(self, tmp_path: Path) -> None:
        src = "int counter;\nint add(int a, int b) { return a + b; }\n"
        f = self._write(tmp_path, src)
        assert list(extract_type_definitions(f)) == []

    def test_missing_file_yields_nothing(self, tmp_path: Path) -> None:
        assert list(extract_type_definitions(tmp_path / "missing.c")) == []

    def test_malformed_typedef_does_not_emit_recovered_junk(self, tmp_path: Path) -> None:
        f = self._write(
            tmp_path,
            "typedef int\nint ((( unbalanced;\nstruct A {  };\ntypedef struct A A_t;\n",
        )
        assert list(extract_structs_from_file(f)) == []
        assert list(extract_type_definitions(f)) == []

    def test_cp1252_undefined_byte_in_comment_does_not_crash(self, tmp_path: Path) -> None:
        """0x81+space is not Shift-JIS and is undefined in cp1252; must not raise."""
        f = tmp_path / "legacy.c"
        f.write_bytes(b"typedef struct { int x; /* caf\x81 e */ } S;\n")
        out = list(extract_structs_from_file(f))
        assert len(out) == 1
        assert "S" in out[0]
        assert "caf\x81 e" in out[0]


class TestExtractTypeBlocks:
    """One walk returns the three extractor views in their original order."""

    def test_matches_the_individual_extractors(self, tmp_path: Path) -> None:
        f = tmp_path / "mixed.c"
        f.write_text(
            "typedef unsigned int uint32_t;\n"
            "typedef struct { int x; } Point;\n"
            "struct Bare { int y; };\n"
            "typedef union { int i; float f; } Value;\n"
            "typedef enum { UP, DOWN } Direction;\n"
            "enum Plain { A, B };\n"
            "struct Forward;\n"
            "int add(int a, int b) { return a + b; }\n",
            encoding="utf-8",
        )
        structs, typedefs, enums = extract_type_blocks(f)
        assert structs == list(extract_structs_from_file(f))
        assert typedefs == list(extract_type_definitions(f))
        assert enums == list(extract_enums_from_file(f))

    def test_missing_file_returns_three_empty_lists(self, tmp_path: Path) -> None:
        assert extract_type_blocks(tmp_path / "missing.c") == ([], [], [])

    def test_unreadable_file_raises_with_strict(self, tmp_path: Path) -> None:
        with pytest.raises(OSError):
            extract_type_blocks(tmp_path / "missing.c", strict=True)


class TestDeepSourceTraversal:
    def test_deep_body_does_not_hide_following_types(self, tmp_path: Path) -> None:
        source = tmp_path / "deep.c"
        structure = "typedef struct { int value; } S;"
        enumeration = "enum E { ONE };"
        source.write_text(
            "typedef int I;\nvoid f(void) {"
            + "{" * 1200
            + "int x;"
            + "}" * 1200
            + "}\n"
            + structure
            + "\n"
            + enumeration
            + "\n",
            encoding="utf-8",
        )
        assert extract_type_blocks(source) == (
            [structure],
            ["typedef int I;", structure],
            [enumeration],
        )
