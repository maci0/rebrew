"""Redundant cast plans preserve the typed AST in every enabled target."""

from unittest.mock import patch
lazy import shutil
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.config import ProjectConfig

pytestmark = pytest.mark.skipif(shutil.which("clang") is None, reason="requires Clang")


class TestDeadCasts:
    def test_review_and_apply_keeps_live_casts_in_other_editions(self, tmp_path: Path) -> None:
        path = tmp_path / "src" / "unit.c"
        path.parent.mkdir()
        original = (
            "#ifdef SECOND\n"
            "typedef short WORD;\n"
            "#else\n"
            "typedef int WORD;\n"
            "#endif\n"
            "int f(WORD x, int y) {\n"
            "    int a = (int)y;\n"
            "    int b = ((WORD)y) + x;\n"
            "    short z = (short)y;\n"
            "    return a + b + z;\n"
            "}\n"
        )
        path.write_text(original)
        (tmp_path / "rebrew-project.toml").write_text("[targets.first]\n[targets.second]\n")
        first = ProjectConfig(
            root=tmp_path, reversed_dir=path.parent, target_name="first", module="FIRST"
        )
        second = ProjectConfig(
            root=tmp_path,
            reversed_dir=path.parent,
            target_name="second",
            module="SECOND",
            defines=["SECOND"],
        )
        with (
            patch("rebrew.source.dead_casts.require_config", return_value=first),
            patch("rebrew.source.dead_casts.load_config", side_effect=[first, second] * 3),
        ):
            args = ["source", "drop-dead-casts", str(path), "--json"]
            checked = CliRunner().invoke(app, [*args, "--check"])
            assert checked.exit_code == 1 and checked.stdout, (checked.output, checked.exception)
            report = cli_payload(checked)
            assert path.read_text() == original
            assert report["total"] == 2
            rejected = CliRunner().invoke(app, [*args, "--expected-digest", "old"])
            assert rejected.exit_code == 2, rejected.output
            assert path.read_text() == original
            applied = CliRunner().invoke(app, [*args, "--expected-digest", report["input_digest"]])
            assert applied.exit_code == 0, applied.output
        assert "(WORD)y" in path.read_text()
        assert "(int)y" not in path.read_text()
        assert "(short)y" not in path.read_text()
