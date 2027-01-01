"""Tests for rebrew.lint individual rule checks."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

lazy import pytest

from rebrew.lint.metadata_rules import (
    LintResult,
    check_E001_kind,
    check_E002_va,
    check_E013_duplicate_va,
    check_E015_kind_consistency,
    check_W005_blocker,
    check_W015_va_case,
    check_W018_cflags,
)
lazy from rebrew.config import ProjectConfig


def _result() -> LintResult:
    r = LintResult(filepath=Path("x.c"))
    r.binding_line = 3
    return r


class TestRuleChecks:
    def test_E001_invalid_marker(self) -> None:
        r = _result()
        check_E001_kind(r, "NOTAMARKER")
        assert any(e[1] == "E001" for e in r.errors)

    def test_E002_valid_va(self) -> None:
        r = _result()
        va = check_E002_va(r, "10001000")
        assert va == 0x10001000
        assert r.errors == []

    def test_E002_invalid_va(self) -> None:
        r = _result()
        va = check_E002_va(r, "zzz")
        assert va is None
        assert any(e[1] == "E002" for e in r.errors)

    def test_E002_suspicious_va(self) -> None:
        r = _result()
        check_E002_va(r, "10")  # below 0x1000
        assert any(e[1] == "E002" for e in r.errors)

    def test_E013_duplicate_va(self) -> None:
        r = _result()
        seen: dict[int, str] = {}
        check_E013_duplicate_va(r, 0x1000, "1000", Path("a.c"), seen)
        assert r.errors == []
        check_E013_duplicate_va(r, 0x1000, "1000", Path("b.c"), seen)
        assert any(e[1] == "E013" for e in r.errors)

    def test_W018_missing_cflags_warns(self) -> None:
        r = _result()
        check_W018_cflags(r, {}, cast("ProjectConfig", SimpleNamespace(base_cflags="")))
        assert any(w[1] == "W018" for w in r.warnings)

    def test_W018_annotation_suppresses(self) -> None:
        r = _result()
        check_W018_cflags(
            r, {"CFLAGS": "/O2"}, cast("ProjectConfig", SimpleNamespace(base_cflags=""))
        )
        assert r.warnings == []

    def test_E015_library_target_module_mismatch(self) -> None:
        r = _result()
        cfg = cast("ProjectConfig", SimpleNamespace(library_modules={"MSVCRT"}))
        check_E015_kind_consistency(r, "FUNCTION", "MSVCRT", "EXACT", cfg)
        # A LIBRARY-origin module with a FUNCTION marker is inconsistent.
        assert any(e[1] == "E015" for e in r.errors)

    def test_W005_blocker_without_blocker_key(self) -> None:
        r = _result()
        check_W005_blocker(r, "STUB", {})
        # W005 fires when STUB/blocked status lacks a BLOCKER annotation.
        assert any(w[1] == "W005" for w in r.warnings)

    def test_W015_va_lowercase(self) -> None:
        r = _result()
        check_W015_va_case(r, "0x1000Ab")  # mixed-case hex → warn
        assert any(w[1] == "W015" for w in r.warnings)


class TestE015StubStatus:
    """E015's intent is library attribution — FUNCTION+STUB is valid."""

    def _cfg(self) -> Any:
        return SimpleNamespace(library_modules=set())

    def test_function_marker_with_stub_status_ok(self) -> None:
        r = LintResult(filepath=Path("x.c"))
        check_E015_kind_consistency(r, "FUNCTION", "SERVER", "STUB", self._cfg())
        assert r.errors == []

    def test_stub_marker_with_stub_status_ok(self) -> None:
        r = LintResult(filepath=Path("x.c"))
        check_E015_kind_consistency(r, "STUB", "SERVER", "STUB", self._cfg())
        assert r.errors == []

    def test_function_marker_with_library_module_fires(self) -> None:
        r = LintResult(filepath=Path("x.c"))
        cfg = cast("ProjectConfig", SimpleNamespace(library_modules={"MSVCRT"}))
        check_E015_kind_consistency(r, "FUNCTION", "MSVCRT", "EXACT", cfg)
        assert any(e[1] == "E015" for e in r.errors)


class TestW023DefaultFunctionNames:
    """W023 flags exactly the names the shared placeholder rule accepts."""

    def _warnings(self, tmp_path: Path, source: str, *, pedantic: bool = True) -> list[str]:
        from rebrew.lint import lint_file

        path = tmp_path / "f.c"
        path.write_text(source, encoding="utf-8")
        return [w[2] for w in lint_file(path, pedantic=pedantic).warnings if w[1] == "W023"]

    def test_placeholder_definitions_warn(self, tmp_path: Path) -> None:
        source = (
            "int FUN_00401000(void) { return 0; }\n"
            "int fcn_00401010(void) { return 0; }\n"
            "int thunk_CreateWindowA(void) { return 0; }\n"
            "int real_name(void) { return 0; }\n"
            "int sub_menu(void) { return 0; }\n"
        )
        warnings = self._warnings(tmp_path, source)
        assert len(warnings) == 3
        assert all("default name" in w for w in warnings)
        assert any("'fcn_00401010'" in w for w in warnings)
        assert not any("real_name" in w or "sub_menu" in w for w in warnings)

    def test_not_pedantic_is_silent(self, tmp_path: Path) -> None:
        assert self._warnings(tmp_path, "int fcn(void) { return 0; }\n", pedantic=False) == []


class TestLintStoreCacheWriteFailure:
    def test_failed_cache_write_logs_debug_not_silent(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        # The W031/W034 sidecar is best-effort: a failed write must not
        # raise into lint, but the failure stays diagnosable at debug.
        from rebrew.lint.metadata_rules import (
            _LINT_STORE_CACHE_MIN_BYTES,
            _lint_store_cache_path,
            _save_cached_store_lint,
        )

        class _Store:
            def fingerprint(self) -> tuple[tuple[str, int, int, int, int], ...]:
                return (("store", 0, 0, _LINT_STORE_CACHE_MIN_BYTES, 1),)

            def cache_digest(self) -> str:
                return "digest"

        path = tmp_path / "rebrew-functions.toml"
        path.write_text("x", encoding="utf-8")
        cache_path = _lint_store_cache_path(path)
        cache_path.mkdir(parents=True)  # a directory blocks the atomic write
        with caplog.at_level("DEBUG"):
            _save_cached_store_lint(path, _Store(), ["w031"], ["w034"])
        assert "lint store cache write skipped" in caplog.text


class TestLintStoreCacheOnSqlite:
    def test_a_sqlite_store_round_trips_its_problems(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.lint import metadata_rules
        from rebrew.metadata.storage import metadata_store

        monkeypatch.setattr(metadata_rules, "_LINT_STORE_CACHE_MIN_BYTES", 0)
        path = tmp_path / "rebrew-functions.toml"
        store = metadata_store(path, backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        assert metadata_rules.store_cache_digest(store) == store.digest()
        metadata_rules._save_cached_store_lint(path, store, ["w031"], ["w034"])
        assert metadata_rules._load_cached_store_lint(path, store) == (["w031"], ["w034"])
        store.write({"format": 3, "GAME.0x1000": {"size": 4}}, "test")
        assert metadata_rules._load_cached_store_lint(path, store) is None


class TestLazyMetadataEntriesWarns:
    def test_unreadable_metadata_warns_not_silent(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Unreadable metadata must warn, not read as an empty row set.

        Silence would let a lint run skip every metadata rule for the file
        with no hint why.
        """
        import logging
        from types import SimpleNamespace

        from rebrew.lint.source_rules import lazy_metadata_entries

        cfg = SimpleNamespace(metadata_dir=tmp_path / "absent-meta")
        # A missing directory is a legitimately empty store ({}), so force
        # the unreadable path: a ``metadata_dir`` that is a file, not a dir.
        blocker = tmp_path / "blocker"
        blocker.write_text("not a directory")
        cfg = SimpleNamespace(metadata_dir=blocker)
        with caplog.at_level(logging.WARNING, logger="rebrew.lint.source_rules"):
            assert lazy_metadata_entries(cfg, tmp_path / "x.c") is None
        assert "metadata rows unavailable" in caplog.text


class TestNonCSourceLint:
    """C/C++ syntax checks must not misparse Pascal or other non-C sources."""

    def test_pascal_zero_assignment_does_not_trigger_W022_or_W030(self, tmp_path: Path) -> None:
        from rebrew.lint.source_rules import lint_file
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            tmp_path,
            {
                ("MAIN", 0x1000): {
                    "file": "UNIT1.PAS",
                    "name": "FirstProc",
                    "symbol": "FirstProc",
                    "kind": "FUNCTION",
                    "status": "EXACT",
                    "size": 16,
                },
                ("MAIN", 0x2000): {
                    "file": "UNIT1.PAS",
                    "name": "SecondProc",
                    "symbol": "SecondProc",
                    "kind": "FUNCTION",
                    "status": "EXACT",
                    "size": 16,
                },
            },
        )
        pas = tmp_path / "UNIT1.PAS"
        pas.write_text(
            "unit Unit1;\n"
            "interface\n"
            "procedure SecondProc;\n"
            "procedure FirstProc;\n"
            "implementation\n"
            "procedure FirstProc;\n"
            "begin\n"
            "  Total := 0;\n"
            "end;\n"
            "procedure SecondProc;\n"
            "begin\n"
            "  Count := 0;\n"
            "end;\n"
            "end.\n",
            encoding="utf-8",
        )
        cfg = cast(
            "ProjectConfig",
            SimpleNamespace(
                root=tmp_path,
                metadata_dir=tmp_path,
                module="MAIN",
                target_modules={"MAIN"},
                library_modules=set(),
                cflags="-$S-",
                base_cflags="",
                lint_brace_style="new_line",
                lint_indent_style="spaces",
                lint_naming_convention="snake_case",
                lint_max_line_length=120,
            ),
        )
        res = lint_file(pas, cfg=cfg, pedantic=True)
        assert res.errors == []
        codes = {code for _, code, _ in res.warnings}
        assert "W022" not in codes
        assert "W023" not in codes
        assert "W024" not in codes
        assert "W025" not in codes
        assert "W030" not in codes

    def test_pascal_keeps_language_agnostic_style_checks(self, tmp_path: Path) -> None:
        from rebrew.lint.source_rules import lint_file
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            tmp_path,
            {
                ("MAIN", 0x1000): {
                    "file": "UNIT2.PAS",
                    "name": "DoWork",
                    "symbol": "DoWork",
                    "kind": "FUNCTION",
                    "status": "EXACT",
                    "size": 16,
                },
            },
        )
        pas = tmp_path / "UNIT2.PAS"
        pas.write_text(
            "unit Unit2;\n"
            "implementation\n"
            "procedure DoWork;\n"
            "begin\n"
            "\tValue := 0; { brace comment }\n"
            "end;\n"
            "end.\n",
            encoding="utf-8",
        )
        cfg = cast(
            "ProjectConfig",
            SimpleNamespace(
                root=tmp_path,
                metadata_dir=tmp_path,
                module="MAIN",
                target_modules={"MAIN"},
                library_modules=set(),
                cflags="-$S-",
                base_cflags="",
                lint_brace_style="new_line",
                lint_indent_style="spaces",
                lint_naming_convention="snake_case",
                lint_max_line_length=120,
            ),
        )
        res = lint_file(pas, cfg=cfg)
        codes = {code for _, code, _ in res.warnings}
        assert "W026" in codes
        assert "W022" not in codes
        assert "W024" not in codes
        assert "W025" not in codes

    def test_delphi_address_comment_style_skips_c_rules(self, tmp_path: Path) -> None:
        from rebrew.lint.source_rules import lint_file
        from rebrew.metadata.functions import save_metadata

        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\n"
            'default_target = "main"\n'
            "[project.address_comments]\n"
            'style = "delphi"\n'
            "[targets.main]\n"
            'binary = "game.exe"\n'
            'reversed_dir = "."\n'
            'module = "MAIN"\n',
            encoding="utf-8",
        )
        save_metadata(
            tmp_path,
            {
                ("MAIN", 0x1000): {
                    "file": "unit3.src",
                    "name": "ResetAll",
                    "symbol": "ResetAll",
                    "kind": "FUNCTION",
                    "status": "EXACT",
                    "size": 16,
                },
            },
        )
        src = tmp_path / "unit3.src"
        src.write_text(
            "unit Unit3;\n"
            "implementation\n"
            "{ ADDRESS: MAIN 0x00001000 }\n"
            "procedure ResetAll;\n"
            "begin\n"
            "  Count := 0;\n"
            "end;\n"
            "end.\n",
            encoding="utf-8",
        )
        res = lint_file(src)
        assert res.errors == []
        assert not any(code == "W022" for _, code, _ in res.warnings)

    def test_c_file_still_triggers_W022(self, tmp_path: Path) -> None:
        from rebrew.lint.source_rules import lint_file
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            tmp_path,
            {
                ("MAIN", 0x1000): {
                    "file": "a.c",
                    "name": "foo",
                    "symbol": "_foo",
                    "kind": "FUNCTION",
                    "status": "EXACT",
                    "size": 16,
                },
            },
        )
        c_file = tmp_path / "a.c"
        c_file.write_text(
            "int g_zero = 0;\n/* ADDRESS: MAIN 0x00001000 */\nint foo(void) { return g_zero; }\n",
            encoding="utf-8",
        )
        res = lint_file(c_file)
        assert any(code == "W022" for _, code, _ in res.warnings)

    def test_configured_suffix_keeps_c_rules(self, tmp_path: Path) -> None:
        """A project may name its C sources ``.src``; only Pascal opts out."""
        from rebrew.lint.source_rules import lint_file
        from rebrew.metadata.functions import save_metadata

        save_metadata(
            tmp_path,
            {
                ("MAIN", 0x1000): {
                    "file": "a.src",
                    "name": "foo",
                    "symbol": "_foo",
                    "kind": "FUNCTION",
                    "status": "EXACT",
                    "size": 16,
                },
            },
        )
        source = tmp_path / "a.src"
        source.write_text("int g_zero = 0;\nint foo(void) { return g_zero; }\n", encoding="utf-8")
        res = lint_file(source)
        assert any(code == "W022" for _, code, _ in res.warnings)
