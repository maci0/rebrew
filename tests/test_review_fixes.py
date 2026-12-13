"""Imported proposals are previewed before native verification can publish them."""

from difflib import unified_diff
from unittest.mock import patch
lazy from pathlib import Path

import pytest
import yaml
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.config import ProjectConfig
from rebrew.utils import argv_operand

_BEFORE = "int choose(int x) {\n    if (x) return 1;\n    return 0;\n}\n"
_AFTER = _BEFORE.replace("if (x) return 1;", "if (x) { return 1; }")


def _write_tidy(
    proposal: Path, path: Path, old: str, new: str, *, offset: int | None = None
) -> None:
    proposal.write_text(
        yaml.safe_dump(
            {
                "Diagnostics": [
                    {
                        "DiagnosticMessage": {
                            "Replacements": [
                                {
                                    "FilePath": str(path),
                                    "Offset": _BEFORE.index(old) if offset is None else offset,
                                    "Length": len(old),
                                    "ReplacementText": new,
                                }
                            ]
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


class TestLegacyEncoding:
    def test_body_view_survives_cp1252_byte(self) -> None:
        from rebrew.source.review_fixes import _body_view

        raw = b'int f(void){ char *s="Caf\xe9"; return 0; }\n'
        bodies, _outside, static = _body_view(raw)
        assert bodies == [("f", b'{ char *s="Caf\xe9"; return 0; }')]
        assert static == [b'"Caf\xe9"']

    def test_preview_diff_survives_cp1252_byte(self, tmp_path: Path) -> None:
        before = b'int f(void){ char *s="Caf\xe9"; return 0; }\n'
        source = tmp_path / "unit.c"
        source.write_bytes(before)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, target_name="main", module="MAIN")
        (tmp_path / "rebrew-project.toml").write_text("[targets.main]\n")
        proposal = tmp_path / "fixes.yaml"
        _write_tidy(proposal, source, "return 0;", "return 1;")
        doc = yaml.safe_load(proposal.read_text())
        repl = doc["Diagnostics"][0]["DiagnosticMessage"]["Replacements"][0]
        repl["Offset"] = before.index(b"return")
        repl["Length"] = 9
        proposal.write_text(yaml.safe_dump(doc))
        with (
            patch("rebrew.source.review_fixes.require_config", return_value=cfg),
            patch("rebrew.source.review_fixes.load_config", return_value=cfg),
        ):
            result = CliRunner().invoke(
                app, ["source", "review-fixes", str(proposal), "--dry-run", "--json"]
            )
        assert result.exit_code == 0, (result.output, result.exception)
        # Exit 0 + unchanged bytes also pass an empty preview that never
        # decoded the cp1252 body; pin the dry-run document the CLI must emit.
        report = cli_payload(result)
        assert report["applied"] is False
        assert report["total"] == 1
        assert report["scope"] == [["unit.c", "main", "f"]]
        assert len(report["items"]) == 1
        assert report["items"][0]["file"] == "unit.c"
        diff = report["items"][0]["diff"]
        assert '-int f(void){ char *s="Caf' in diff
        assert "return 0; }" in diff
        assert '+int f(void){ char *s="Caf' in diff
        assert "return 1; }" in diff
        assert source.read_bytes() == before


class TestReviewFixes:
    def test_refuses_a_patch_that_changes_file_mode(self, tmp_path: Path) -> None:
        source = tmp_path / "unit.c"
        source.write_text(_BEFORE)
        original_mode = source.stat().st_mode
        proposal = tmp_path / "fixes.patch"
        proposal.write_text("diff --git a/unit.c b/unit.c\nold mode 100644\nnew mode 100755\n")
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, target_name="main", module="MAIN")
        with patch("rebrew.source.review_fixes.require_config", return_value=cfg):
            result = CliRunner().invoke(app, ["source", "review-fixes", str(proposal), "--json"])
        assert result.exit_code == 2 and "without changing paths or modes" in result.output
        assert source.stat().st_mode == original_mode

    @pytest.mark.parametrize("format_name", ["yaml", "patch"])
    def test_preview_and_refuse_a_native_regression(self, tmp_path: Path, format_name: str) -> None:
        source = tmp_path / "unit.c"
        source.write_text(_BEFORE)
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, target_name="main", module="MAIN")
        (tmp_path / "rebrew-project.toml").write_text("[targets.main]\n")
        proposal = tmp_path / f"fixes.{format_name}"
        if format_name == "yaml":
            _write_tidy(proposal, source, "return 1;", "{ return 1; }")
        else:
            proposal.write_text(
                "".join(
                    unified_diff(
                        _BEFORE.splitlines(keepends=True),
                        _AFTER.splitlines(keepends=True),
                        "a/unit.c",
                        "b/unit.c",
                    )
                )
            )
        key = source, "main", 0x401000
        before = {"symbol": "_choose", "status": "EXACT", "object_evidence": {"sha256": "original"}}
        after = {**before, "object_evidence": {"sha256": "different"}}
        args = ["source", "review-fixes", str(proposal), "--json"]
        with (
            patch("rebrew.source.review_fixes.require_config", return_value=cfg),
            patch("rebrew.source.review_fixes.load_config", return_value=cfg),
            patch(
                "rebrew.source.rewrite_gate._measure",
                side_effect=[{key: before}, {key: after}, {key: before}, {key: before}],
            ),
        ):
            preview = CliRunner().invoke(app, [*args, "--dry-run"])
            assert preview.exit_code == 0, (preview.output, preview.exception)
            report = cli_payload(preview)
            assert report["scope"] == [["unit.c", "main", "choose"]]
            assert "+    if (x) { return 1; }" in report["items"][0]["diff"]
            assert source.read_text() == _BEFORE
            apply = [*args, "--expected-digest", report["input_digest"]]
            rejected = CliRunner().invoke(app, apply)
            assert rejected.exit_code == 2 and "Restored unit.c" in rejected.output
            assert source.read_text() == _BEFORE
            accepted = CliRunner().invoke(app, apply)
            assert accepted.exit_code == 0, (accepted.output, accepted.exception)
            assert cli_payload(accepted)["applied"]
            assert source.read_text() == _AFTER

    def test_legacy_encoded_source_preview(self, tmp_path: Path) -> None:
        # cp1252 byte 0xE9 in a comment: bare UTF-8 decode crashed _body_view/diff.
        from rebrew.source.review_fixes import _body_view

        bodies, _outside, _data = _body_view(b"int f(void) { return 1; } // caf\xe9\n")
        assert bodies and b"return 1" in bodies[0][1]

    def test_measure_refuses_a_target_with_no_result_rows(self, tmp_path: Path) -> None:
        """results=[] for one target measured nothing; the other target's
        row satisfied the per-source check and the empty target passed."""
        import json as _json
        import subprocess
        from typing import Any

        from rebrew.source import rewrite_gate

        source = tmp_path / "unit.c"
        source.write_text("int f(void) { return 0; }\n")
        row = {
            "symbol": "_f",
            "status": "EXACT",
            "va": "401000",
            "size": 1,
            "obj_size": 1,
            "match_count": 1,
            "total": 1,
            "reloc_count": 0,
            "mismatches": [],
            "object_evidence": {"sha256": "x"},
        }
        payload = _json.dumps({"targets": {"good": {"results": [row]}, "empty": {"results": []}}})

        seen: list[list[str]] = []

        def fake_run(argv: list[str], **kwargs: Any) -> Any:
            seen.append(argv)
            return subprocess.CompletedProcess([], 0, payload, "")

        with (
            patch.object(rewrite_gate, "run_process_group", fake_run),
            pytest.raises(ValueError, match="invalid or incomplete"),
        ):
            rewrite_gate._measure(tmp_path, [source])
        # A dash-led source name must reach the child as a file operand,
        # not as a rebrew test option (argument injection).
        assert seen and seen[0][seen[0].index("test") + 1] == argv_operand(source)

    def test_static_data_is_outside_the_import_scope(self, tmp_path: Path) -> None:
        cfg = ProjectConfig(root=tmp_path, reversed_dir=tmp_path, target_name="main", module="MAIN")
        (tmp_path / "rebrew-project.toml").write_text("[targets.main]\n")
        source = tmp_path / "unit.c"
        text = "int f(void) { static int value = 1; return value; }\n"
        source.write_text(text)
        proposal = tmp_path / "fixes.yaml"
        _write_tidy(proposal, source, "1", "2", offset=text.index("1"))
        with (
            patch("rebrew.source.review_fixes.require_config", return_value=cfg),
            patch("rebrew.source.review_fixes.load_config", return_value=cfg),
        ):
            result = CliRunner().invoke(app, ["source", "review-fixes", str(proposal), "--json"])
        assert (
            result.exit_code == 2 and "preserve source directives and static data" in result.output
        )
        assert source.read_text() == text
