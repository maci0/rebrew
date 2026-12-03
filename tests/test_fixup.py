"""Tests for rebrew.c_syntax.fixup: compilability fixup for raw decompiler output."""

from pathlib import Path
from types import SimpleNamespace

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.c_syntax.fixup import app, fixup_source
from rebrew.c_syntax.pseudo_c import sanitize_tokens


class TestSanitizeTokens:
    def test_pseudo_types(self) -> None:
        out, changes = sanitize_tokens("undefined4 a;\nundefined1 b;\nbyte c;\nqword d;\n")
        assert "int a;" in out
        assert "char b;" in out
        assert "unsigned char c;" in out
        assert "unsigned long long d;" in out
        assert len(changes) == 4

    def test_pseudo_type_in_cast(self) -> None:
        out, _ = sanitize_tokens("x = *(undefined4 *)ptr;")
        assert "*(int *)ptr" in out

    def test_qualified_symbols(self) -> None:
        out, changes = sanitize_tokens('printf("%s", GLIBC_2.2.5::stderr);')
        assert "GLIBC_2.2.5::stderr" not in out
        assert "stderr" in out
        assert changes  # the qualification change was recorded

    @pytest.mark.parametrize(
        "src",
        [
            'const char *label = "std::chrono::steady_clock";\n',
            'const char *label = "éλ日本 std::chrono::steady_clock";\n',
            'const char *label = "\\"std::chrono::steady_clock\\"";\n',
            "int c = 'a::b';\n",
        ],
    )
    def test_qualified_names_in_literals_untouched(self, src: str) -> None:
        out, changes = sanitize_tokens(src)
        assert out == src
        assert changes == []

    def test_nested_qualified_symbols_converge(self) -> None:
        src = 'const char *s = "é std::chrono::steady_clock";\nstd::chrono::now();\n'
        expected = 'const char *s = "é std::chrono::steady_clock";\nnow();\n'
        once, changes = sanitize_tokens(src)
        assert once == expected
        assert changes == ["qualified name 'std::chrono::now' -> 'now'"]
        assert sanitize_tokens(once) == (expected, [])

    def test_sanitize_is_idempotent(self) -> None:
        """fixup output re-fed through fixup must not change again: the CLI
        can be rerun on its own output (source_file == --output), so every
        rewrite must converge."""
        src = (
            'const char *label = "std::chrono::steady_clock";\n'
            "int r = (int)GLIBC_2.2.5::stderr;\n"
            "undefined4 x = dword y;\n"
            "__unaligned int *p;\n"
            "    * FUN_00401000(q);\n"
        )
        once, changes1 = sanitize_tokens(src)
        twice, changes2 = sanitize_tokens(once)
        assert changes1
        assert twice == once
        assert changes2 == []

    def test_junk_specifiers(self) -> None:
        out, _ = sanitize_tokens("__unaligned int *p;\n__ptr32 int *q;")
        assert "__unaligned" not in out
        assert "__ptr32" not in out

    def test_unchanged_source(self) -> None:
        out, changes = sanitize_tokens("int main(void) { return 0; }\n")
        assert out == "int main(void) { return 0; }\n"
        assert changes == []

    def test_never_raises_on_garbage(self) -> None:
        out, changes = sanitize_tokens("#### not c at all\n")
        assert out == "#### not c at all\n"
        assert changes == []


class TestFixupSource:
    def test_inject_undeclared_type(self) -> None:
        src = "void f(void) { mytype x; x = 1; }\n"
        result = fixup_source(src, compile_errors="error: unknown type name 'mytype'")
        assert "typedef int mytype;" in result.source
        assert result.injected == ["typedef int mytype;"]

    def test_inject_implicit_function(self) -> None:
        src = "void f(void) { foo(); }\n"
        result = fixup_source(src, compile_errors="warning: implicit declaration of function 'foo'")
        assert "int foo();" in result.source

    def test_no_redefinition_of_declared_symbol(self) -> None:
        src = "int foo(void);\nvoid f(void) { foo(); }\n"
        result = fixup_source(src, compile_errors="implicit declaration of function 'foo'")
        assert "int foo();" not in result.source
        assert result.injected == []

    def test_sanitize_and_inject_compose(self) -> None:
        src = "void f(void) { undefined4 x; bar(x); }\n"
        result = fixup_source(
            src,
            compile_errors="implicit declaration of function 'bar'; unknown type name 'mytype'",
        )
        assert "int x;" in result.source  # sanitized
        assert "int bar();" in result.source  # injected

    def test_no_errors_skips_injection(self) -> None:
        result = fixup_source("int f(void) { return 0; }\n", compile_errors=None)
        assert result.injected == []
        assert result.iterations == 1


class TestFixupCli:
    def _write(self, tmp_path: Path, src: str) -> Path:
        p = tmp_path / "out.c"
        p.write_text(src, encoding="utf-8")
        return p

    def test_writes_fixed_file(self, tmp_path: Path) -> None:
        p = self._write(tmp_path, "undefined4 x;\n")
        result = CliRunner().invoke(app, [str(p)])
        assert result.exit_code == 0
        fixed = tmp_path / "out.c.fixed.c"
        assert fixed.exists()
        assert "int x;" in fixed.read_text(encoding="utf-8")

    def test_in_place_rerun_preserves_literals(self, tmp_path: Path) -> None:
        src = (
            'const char *label = "é std::chrono::steady_clock";\n'
            "int f(void) { return std::chrono::now(); }\n"
        )
        expected = (
            'const char *label = "é std::chrono::steady_clock";\nint f(void) { return now(); }\n'
        )
        p = self._write(tmp_path, src)
        runner = CliRunner()
        args = ["--output", str(p), "--json", str(p)]
        first = runner.invoke(app, args)
        assert first.exit_code == 0, first.output
        assert p.read_text(encoding="utf-8") == expected
        assert cli_payload(first)["changed"] is True
        second = runner.invoke(app, args)
        assert second.exit_code == 0, second.output
        assert p.read_text(encoding="utf-8") == expected
        assert cli_payload(second)["changed"] is False

    def test_keeps_a_leading_dereference(self, tmp_path: Path) -> None:
        """Only Ghidra's ``* NAME(...);`` idiom loses its star: a statement that starts with
        a dereference keeps it, and so does a comment line (D-engines10-1805)."""
        src = (
            "/*\n"
            " * Stores the count.\n"
            " */\n"
            "void FUN_00401000(int *param_1, int **pp)\n"
            "{\n"
            "  *param_1 = 0;\n"
            "  **pp = 1;\n"
            "  *FUN_00401020(param_1) = 2;\n"
            "  * FUN_00401010(param_1);\n"
            "}\n"
        )
        p = self._write(tmp_path, src)
        result = CliRunner().invoke(app, ["--output", str(p), str(p)])
        assert result.exit_code == 0, result.output
        assert p.read_text(encoding="utf-8") == src.replace(
            "  * FUN_00401010(param_1);", "   FUN_00401010(param_1);"
        )

    def test_dry_run_prints_source(self, tmp_path: Path) -> None:
        p = self._write(tmp_path, "undefined4 x;\n")
        result = CliRunner().invoke(app, ["--dry-run", str(p)])
        assert result.exit_code == 0
        assert "int x;" in result.output
        assert not (tmp_path / "out.c.fixed.c").exists()

    def test_json_output(self, tmp_path: Path) -> None:
        p = self._write(tmp_path, "undefined4 x;\n")
        result = CliRunner().invoke(app, ["--json", str(p)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["changed"] is True
        assert any("undefined4" in c for c in data["changes"])
        assert "wrote" in data

    def test_legacy_encoding_is_decoded_not_replaced(self, tmp_path: Path) -> None:
        """A non-UTF-8 source must round-trip in its own encoding.

        0xA9 is not valid UTF-8, so ``read_source_text`` detects CP1252.  The
        output must keep that encoding: re-encoding as UTF-8 turns one byte
        into two and changes the string literals the byte-match loop
        measures, and a blind ``errors="replace"`` read would leave U+FFFD.
        """
        p = tmp_path / "out.c"
        p.write_bytes("// \xa9 comment\nundefined4 x;\n".encode("latin-1"))
        result = CliRunner().invoke(app, [str(p)])
        assert result.exit_code == 0
        fixed_bytes = (tmp_path / "out.c.fixed.c").read_bytes()
        assert b"\xa9" in fixed_bytes
        fixed = fixed_bytes.decode("cp1252")
        assert "\ufffd" not in fixed
        assert "int x;" in fixed

    def test_json_path_keeps_source_encoding(self, tmp_path: Path) -> None:
        """The --json write path honors the detected encoding too."""
        p = tmp_path / "out.c"
        p.write_bytes('const char *s = "Caf\xe9";\nundefined4 x;\n'.encode("latin-1"))
        result = CliRunner().invoke(app, ["--json", str(p)])
        assert result.exit_code == 0
        wrote = Path(cli_payload(result)["wrote"])
        assert wrote.read_bytes() == b'const char *s = "Caf\xe9";\nint x;\n'

    def test_compile_check_passed(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--compile-check compiles the fixed source; success writes and
        reports the green pass."""
        import rebrew.c_syntax.fixup as fixup

        p = self._write(tmp_path, "undefined4 x;\n")
        monkeypatch.setattr(
            fixup, "require_config", lambda target=None, json_mode=False: SimpleNamespace()
        )
        monkeypatch.setattr(fixup, "_compile_check", lambda cfg, text, hint: None)
        result = CliRunner().invoke(app, ["--compile-check", str(p)])
        assert result.exit_code == 0
        assert "compile check passed" in result.output

    def test_compile_check_failure_banners_and_exits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A fix that still does not compile must never be shipped silently:
        the decisive error is banner-commented into the output and the exit
        code is nonzero."""
        import rebrew.c_syntax.fixup as fixup

        p = self._write(tmp_path, "undefined4 x;\n")
        monkeypatch.setattr(
            fixup, "require_config", lambda target=None, json_mode=False: SimpleNamespace()
        )
        monkeypatch.setattr(
            fixup, "_compile_check", lambda cfg, text, hint: "syntax error before ';'\nline 3"
        )
        result = CliRunner().invoke(app, ["--compile-check", str(p)])
        assert result.exit_code == 2
        assert "still does not compile" in result.output
        fixed = tmp_path / "out.c.fixed.c"
        text = fixed.read_text(encoding="utf-8")
        assert "first error: syntax error before ';'" in text

    def test_compile_check_failure_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.c_syntax.fixup as fixup

        p = self._write(tmp_path, "undefined4 x;\n")
        monkeypatch.setattr(
            fixup, "require_config", lambda target=None, json_mode=False: SimpleNamespace()
        )
        monkeypatch.setattr(
            fixup, "_compile_check", lambda cfg, text, hint: "error C2065: 'x': undeclared"
        )
        result = CliRunner().invoke(app, ["--compile-check", "--json", str(p)])
        assert result.exit_code == 2
        data = cli_payload(result)
        assert data["compile_check"] is True
        assert data["compile_error"] == "error C2065: 'x': undeclared"

    def test_missing_file_errors(self, tmp_path: Path) -> None:
        result = CliRunner().invoke(app, [str(tmp_path / "nope.c")])
        assert result.exit_code == 2
        assert "not found" in result.output


class TestMultiwordBases:
    def test_unsigned_int_declared(self) -> None:
        from rebrew.c_syntax.fixup import _existing_identifiers

        assert "size" in _existing_identifiers("unsigned int size;\n")

    def test_long_long_function_declared(self) -> None:
        from rebrew.c_syntax.fixup import _existing_identifiers

        assert "big" in _existing_identifiers("long long big(void);\n")

    def test_const_pointer_declared(self) -> None:
        from rebrew.c_syntax.fixup import _existing_identifiers

        assert "p" in _existing_identifiers("const unsigned char *p;\n")

    def test_multiword_decl_not_redefined(self) -> None:
        src = "unsigned int size;\nvoid f(void) { size = 1; }\n"
        result = fixup_source(src, compile_errors="'size' undeclared")
        assert result.injected == []
        assert "typedef int size;" not in result.source

    def test_multiword_function_not_redefined(self) -> None:
        src = "unsigned long big(void);\nvoid f(void) { big(); }\n"
        result = fixup_source(src, compile_errors="implicit declaration of function 'big'")
        assert result.injected == []

    def test_parenthesized_declarator_is_not_redefined(self) -> None:
        """``int (*table[4]);`` already names ``table``.

        The parentheses hid the name, so ``'table' undeclared`` injected
        ``typedef int table;`` on top of the array. ``char (*row)[4];``
        is one pointer and stays declared too.
        """
        src = "int (*table[4]);\nvoid f(void) { table[0] = 0; }\n"
        result = fixup_source(src, compile_errors="'table' undeclared")
        assert result.injected == []
        assert "typedef int table;" not in result.source

        row = "char (*row)[4];\nvoid f(void) { row[0] = 0; }\n"
        result = fixup_source(row, compile_errors="'row' undeclared")
        assert result.injected == []
        assert "typedef int row;" not in result.source

    def test_typedef_captures_alias_not_base_type(self) -> None:
        from rebrew.c_syntax.fixup import _existing_identifiers

        ids = _existing_identifiers("typedef int my_t;\n")
        assert "my_t" in ids
        assert "int" not in ids
        result = fixup_source(
            "typedef int my_t;\nvoid f(void) { my_t x; }\n",
            compile_errors="unknown type name 'my_t'",
        )
        assert result.injected == []
        assert "typedef int my_t;\n\n" not in result.source

    def test_prototype_captures_function_name(self) -> None:
        from rebrew.c_syntax.fixup import _existing_identifiers

        ids = _existing_identifiers("int foo(int a);\n")
        assert "foo" in ids
        assert "a" not in ids
        result = fixup_source(
            "int foo(int a);\nvoid f(void) { foo(1); }\n",
            compile_errors="implicit declaration of function 'foo'",
        )
        assert result.injected == []
        assert "int foo();" not in result.source

    def test_cdecl_pointer_array_is_not_redefined(self) -> None:
        """``int (__cdecl *table[2])[3]`` already names ``table``.

        ``__cdecl`` sat before the star, so ``'table' undeclared`` injected
        ``typedef int table;``. ``char (__cdecl *row)[4]`` and
        ``void (__cdecl *cb)(int)`` stay declared too.
        """
        src = "int (__cdecl *table[2])[3];\nvoid f(void) { table[0] = 0; }\n"
        result = fixup_source(src, compile_errors="'table' undeclared")
        assert result.injected == []
        assert "typedef int table;" not in result.source

        row = "char (__cdecl *row)[4];\nvoid f(void) { row[0] = 0; }\n"
        result = fixup_source(row, compile_errors="'row' undeclared")
        assert result.injected == []
        assert "typedef int row;" not in result.source

        cb = "void (__cdecl *cb)(int);\nvoid f(void) { cb(1); }\n"
        result = fixup_source(cb, compile_errors="'cb' undeclared")
        assert result.injected == []
        assert "typedef int cb;" not in result.source
