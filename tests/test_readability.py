"""Changed-line readability reports require agreement across target contexts."""

import json
import os
import subprocess
from unittest.mock import patch
lazy from pathlib import Path

import pytest
from typer.testing import CliRunner

from rebrew.c_syntax.readability import changed_lines, findings
from rebrew.c_syntax.symbolize import SiteReport
from rebrew.config import ProjectConfig


class TestReadability:
    def test_changed_line_scope(self, tmp_path: Path) -> None:
        source = tmp_path / "file.c"
        source.write_text("int old;\nint before;\nint keep;\n")
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        for args in (["init", "-q"], ["add", "file.c"], ["commit", "-qm", "baseline"]):
            subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True)
        source.write_text("int after;\nint keep;\n")
        new_source = tmp_path / "new.c"
        new_source.write_text("int fresh;\n")
        assert changed_lines(tmp_path, "HEAD") == {source: {1}, new_source: None}

    def test_findings_require_agreement_and_use_only_selected_lines(self, tmp_path: Path) -> None:
        source = tmp_path / "unit.c"
        source.write_text(
            "extern int old;\nextern int fresh;\nint f(void) { return *(int *)0x401000; }\n"
        )
        link = tmp_path / "built.exe"
        link.touch()
        link.with_suffix(".map").touch()
        cfgs = [
            ProjectConfig(root=tmp_path, reversed_dir=tmp_path, target_name=name, raw_link=link)
            for name in ("first", "second")
        ]
        declarations = {
            "source_units": [str(source)],
            "unknown": [],
            "header_duplicates": [
                {"line": 1, "source": str(source), "name": "old", "header": "api.h"},
                {"line": 2, "source": str(source), "name": "fresh", "header": "api.h"},
            ],
        }
        first = SiteReport({"f": {0x401000: "&g"}}, [], [])
        conflict = SiteReport({"f": {0x401000: "&other"}}, [], [])
        with (
            patch("rebrew.c_syntax.readability.audit_contracts", return_value=declarations),
            patch(
                "rebrew.c_syntax.readability.missing_relocations",
                side_effect=[first, first, first, conflict],
            ),
        ):
            report = findings(cfgs, {source: {2, 3}}, image_headers=False)
            assert [(item["kind"], item["line"]) for item in report["items"]] == [
                ("duplicate-declaration", 2),
                ("raw-address", 3),
            ]
            report = findings(cfgs, {source: {2, 3}}, image_headers=False)
            assert [(item["kind"], item["line"]) for item in report["items"]] == [
                ("duplicate-declaration", 2),
            ]


def _cli_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\nname = "x"\ndefault_target = "first"\n'
        '[targets.first]\nbinary = "a.exe"\nreversed_dir = "src"\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "a.exe").touch()
    monkeypatch.chdir(tmp_path)
    return tmp_path


_REPORT = {
    "items": [
        {
            "kind": "duplicate-declaration",
            "file": "src/unit.c",
            "line": 2,
            "name": "fresh",
            "header": "api.h",
        },
        {
            "kind": "raw-address",
            "file": "src/unit.c",
            "line": 3,
            "value": "0x401000",
            "expression": "&g",
        },
    ],
    "unavailable": [{"file": "src/x.c", "reason": "no compiler"}],
    "pairs": 2,
    "complete": False,
}


class TestReadabilityCli:
    """Source check-readability exit codes and line format (CLI layer)."""

    def test_findings_exit_1_and_format_each_kind(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.source.readability_cli import app

        _cli_project(tmp_path, monkeypatch)
        with (
            patch("rebrew.source.readability_cli.changed_lines", return_value={}),
            patch("rebrew.source.readability_cli.findings", return_value=_REPORT),
        ):
            text = CliRunner().invoke(app, [])
            assert text.exit_code == 1, text.output
            assert "src/unit.c:2: fresh in api.h" in text.output
            assert "src/unit.c:3: 0x401000 can use &g" in text.output
            assert "src/x.c: no compiler" in text.output

            as_json = CliRunner().invoke(app, ["--json"])
            assert as_json.exit_code == 1, as_json.output
            payload = json.loads(as_json.output.strip().splitlines()[-1])
            assert payload == _REPORT

    def test_no_findings_exit_0_but_unavailable_still_printed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.source.readability_cli import app

        _cli_project(tmp_path, monkeypatch)
        clean = {
            "items": [],
            "unavailable": [{"file": "src/x.c", "reason": "no compiler"}],
            "pairs": 3,
            "complete": False,
        }
        with (
            patch("rebrew.source.readability_cli.changed_lines", return_value={}),
            patch("rebrew.source.readability_cli.findings", return_value=clean),
        ):
            text = CliRunner().invoke(app, [])
            assert text.exit_code == 0, text.output
            assert "src/x.c: no compiler" in text.output
            assert "incomplete review: 1 of 3 file and target pairs" in text.output
            as_json = CliRunner().invoke(app, ["--json"])
            assert as_json.exit_code == 0, as_json.output
            payload = json.loads(as_json.output.strip().splitlines()[-1])
            assert payload == clean

    def test_changed_lines_failure_is_error_not_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.source.readability_cli import app

        _cli_project(tmp_path, monkeypatch)
        with patch(
            "rebrew.source.readability_cli.changed_lines",
            side_effect=ValueError("bad base rev"),
        ):
            as_json = CliRunner().invoke(app, ["--json"])
            assert as_json.exit_code == 2
            assert json.loads(as_json.output.strip().splitlines()[-1]) == {
                "error": {"kind": "failure", "message": "bad base rev", "hint": ""}
            }
            text = CliRunner().invoke(app, [])
            assert text.exit_code == 2
            assert "bad base rev" in text.output
