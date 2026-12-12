"""Tests for rebrew.c_syntax.types_cli — evidence collection + name resolution."""

from typing import Any
lazy from pathlib import Path

import pytest
from cli_json import cli_payload

from rebrew.c_syntax.types_cli import collect_evidence


class TestCollectEvidence:
    def test_merges_named_evidence(self, tmp_path: Path) -> None:
        a = tmp_path / "a.dec.c"
        a.write_text("PlayerInfo *p;\np->field_0 = 1;\np->field_8 = 2;\n")
        b = tmp_path / "b.dec.c"
        b.write_text("PlayerInfo *q;\nq->field_0 = 1;\n")
        assert collect_evidence([a, b]) == {"PlayerInfo": {0: 4, 8: 4}}

    def test_cp1252_evidence_name_survives(self, tmp_path: Path) -> None:
        # CP1252 bytes read as UTF-8/replace turned the type name into
        # Caf + U+FFFD; detection must keep the declared struct's name.
        dec = tmp_path / "a.dec.c"
        dec.write_bytes("Café *p;\np->field_0 = 1;\n".encode("cp1252"))
        assert collect_evidence([dec]) == {"Café": {0: 4}}

    def test_nfc_and_nfd_spellings_merge(self, tmp_path: Path) -> None:
        a = tmp_path / "a.dec.c"
        a.write_text("Caf\u00e9 *p;\np->field_0 = 1;\n", encoding="utf-8")
        b = tmp_path / "b.dec.c"
        b.write_text("Cafe\u0301 *p;\np->field_0 = 1;\np->field_4 = 1;\n", encoding="utf-8")
        assert collect_evidence([a, b]) == {"Caf\u00e9": {0: 4, 4: 4}}

    def test_missing_file_skipped(self, tmp_path: Path) -> None:
        assert collect_evidence([tmp_path / "nope.dec.c"]) == {}

    def test_empty_dir_input(self) -> None:
        assert collect_evidence([]) == {}


class TestApplyType:
    """The ``rebrew types apply`` command can write in JSON mode and preview in dry-run mode."""

    def _project(self, tmp_path: Path) -> Path:
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "A"\n'
            '[targets.A]\nbinary = "a.exe"\nreversed_dir = "src"\n',
            encoding="utf-8",
        )
        src = tmp_path / "src"
        src.mkdir()
        f = src / "foo.c"
        f.write_text("int foo(int a, int b) { return a + b; }\n", encoding="utf-8")
        return f

    def _invoke(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> Any:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        monkeypatch.chdir(tmp_path)
        return CliRunner().invoke(app, ["types", "apply", *args])

    def _two_function_project(self, tmp_path: Path) -> Path:
        from source_util import write_source

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "A"\n'
            '[targets.A]\nbinary = "a.exe"\nreversed_dir = "src"\nmodule = "GAME"\n',
            encoding="utf-8",
        )
        (tmp_path / "src").mkdir()
        f = tmp_path / "src" / "pair.c"
        write_source(
            f,
            "/* ADDRESS: GAME 0x401000 */\nint first(int a, int b) { return a; }\n\n"
            "/* ADDRESS: GAME 0x401020 */\nint second(int a, int b) { return b; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x401000": {"kind": "FUNCTION"},
                "GAME.0x401020": {"kind": "FUNCTION"},
            },
        )
        return f

    def test_a_va_selects_the_function_at_that_va(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        f = self._two_function_project(tmp_path)
        result = self._invoke(
            tmp_path, monkeypatch, "0x401020", "--param", "1", "--type", "PlayerInfo *", "--json"
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["function"] == "second"
        text = f.read_text(encoding="utf-8")
        assert "int first(int a, int b)" in text
        assert "int second(int a, PlayerInfo *b)" in text

    def test_a_file_with_several_functions_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        f = self._two_function_project(tmp_path)
        before = f.read_text(encoding="utf-8")
        result = self._invoke(
            tmp_path, monkeypatch, str(f), "--param", "1", "--type", "PlayerInfo *", "--json"
        )
        assert result.exit_code != 0
        assert "first, second" in " ".join(result.output.split())
        assert f.read_text(encoding="utf-8") == before

    def test_json_still_writes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        f = self._project(tmp_path)
        result = self._invoke(
            tmp_path, monkeypatch, str(f), "--param", "1", "--type", "PlayerInfo *", "--json"
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["dry_run"] is False
        text = f.read_text(encoding="utf-8")
        assert "PlayerInfo *" in text and "int b" not in text

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        f = self._project(tmp_path)
        before = f.read_text(encoding="utf-8")
        result = self._invoke(
            tmp_path,
            monkeypatch,
            str(f),
            "--param",
            "1",
            "--type",
            "PlayerInfo *",
            "--dry-run",
            "--json",
        )
        assert result.exit_code == 0, result.output
        assert f.read_text(encoding="utf-8") == before

    def test_second_run_is_noop(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        f = self._project(tmp_path)
        args = (str(f), "--param", "1", "--type", "PlayerInfo *", "--json")
        first = self._invoke(tmp_path, monkeypatch, *args)
        assert first.exit_code == 0, first.output
        assert cli_payload(first)["changed"] is True
        once = f.read_text(encoding="utf-8")
        second = self._invoke(tmp_path, monkeypatch, *args)
        assert second.exit_code == 0, second.output
        assert cli_payload(second)["changed"] is False
        assert f.read_text(encoding="utf-8") == once
