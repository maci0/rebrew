"""Changed-line readability reports require agreement across target contexts."""

import os
import subprocess
from unittest.mock import patch
lazy from pathlib import Path

from rebrew.c_syntax.readability import _findings, changed_lines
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
            report = _findings(cfgs, {source: {2, 3}}, image_headers=False)
            assert [(item["kind"], item["line"]) for item in report["items"]] == [
                ("duplicate-declaration", 2),
                ("raw-address", 3),
            ]
            report = _findings(cfgs, {source: {2, 3}}, image_headers=False)
            assert [(item["kind"], item["line"]) for item in report["items"]] == [
                ("duplicate-declaration", 2),
            ]
