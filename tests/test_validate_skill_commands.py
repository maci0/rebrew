"""Unit tests for tools/validate_skill_commands.py — command extraction."""

import subprocess
from typing import Any
lazy from pathlib import Path

import pytest
import typer
from typer.main import get_command

from tools import validate_skill_commands as vsc


def _md(content: str, tmp_path: Path) -> Path:
    p = tmp_path / "SKILL.md"
    p.write_text(content, encoding="utf-8")
    return p


class TestExtractCommands:
    def test_doc_synopses_and_quoted_diagrams(self, tmp_path: Path) -> None:
        md = _md(
            "`rebrew binsync {push,pull}`\n`rebrew types [--json]`\n"
            '`rebrew = "rebrew.app.main:main"`\n`rebrew …`\n'
            '```mermaid\nN["rebrew toolchain build"]\n```\n',
            tmp_path,
        )
        assert vsc._extract_commands(md) == [
            ("binsync", []),
            ("types", ["--json"]),
            ("toolchain build", []),
        ]

    def test_single_command_with_flags(self, tmp_path: Path) -> None:
        md = _md(
            "```bash\nrebrew test src/f.c --va 0x1000 --symbol _f\nrebrew diff src/f.c --mm\n```\n",
            tmp_path,
        )
        results = vsc._extract_commands(md)
        assert ("test", ["--va", "--symbol"]) in results
        assert ("diff", ["--mm"]) in results

    def test_multi_subcommand_absorbed(self, tmp_path: Path) -> None:
        md = _md("```bash\nrebrew cfg target add --binary x.dll\n```\n", tmp_path)
        results = vsc._extract_commands(md)
        assert ("cfg target add", ["--binary"]) in results

    def test_help_path_checks_the_command_being_documented(self, tmp_path: Path) -> None:
        md = _md("`rebrew help binary ne-compare`\n`rebrew help <command>`\n", tmp_path)
        assert vsc._extract_commands(md) == [("binary ne-compare", [])]

    def test_multi_subcommand_flag_second_token(self, tmp_path: Path) -> None:
        md = _md("```bash\nrebrew cache stats --json\n```\n", tmp_path)
        results = vsc._extract_commands(md)
        # "cache" is a multi-command group: the subsubcommand is absorbed,
        # and --json is validated like any other flag.
        assert ("cache stats", ["--json"]) in results

    def test_skips_placeholders_and_comments(self, tmp_path: Path) -> None:
        md = _md(
            "```bash\n"
            "# a comment\n"
            "rebrew <sub> foo\n"  # placeholder first-sub → skipped
            "rebrew skeleton <VA> --name foo  # inline comment\n"
            "not a rebrew line\n"
            "```\n",
            tmp_path,
        )
        # The placeholder-first line is skipped; the skeleton line survives
        # (its placeholder is in the second token, not the subcommand).
        assert vsc._extract_commands(md) == [("skeleton", ["--name"])]

    def test_skip_flags_filtered(self, tmp_path: Path) -> None:
        md = _md("```bash\nrebrew status --json --target x --help\n```\n", tmp_path)
        results = vsc._extract_commands(md)
        # Only the two flags every command carries are dropped; --json and
        # --target are the ones the skills cite most, so they are checked.
        assert results == [("status", ["--json", "--target"])]

    def test_mermaid_node_commands_are_extracted(self, tmp_path: Path) -> None:
        # The flowchart is what an agent reads first, so a flag that drifts
        # there has to fail the gate the same way a bash block does.
        md = _md(
            "```mermaid\n"
            "graph TD\n"
            "    Pick[Pick a function<br/>rebrew todo --json] --> Lint[rebrew lint --fix]\n"
            "    Bss[Check BSS<br/>rebrew data --bss --json]\n"
            "```\n",
            tmp_path,
        )
        results = vsc._extract_commands(md)
        assert ("todo", ["--json"]) in results
        assert ("lint", ["--fix"]) in results
        assert ("data", ["--bss", "--json"]) in results

    def test_mermaid_placeholder_is_not_a_subcommand(self, tmp_path: Path) -> None:
        md = _md("```mermaid\n    N[rebrew <cmd> 0x1]\n```\n", tmp_path)
        assert vsc._extract_commands(md) == []

    def test_table_description_options_belong_to_its_command(self, tmp_path: Path) -> None:
        md = _md(
            "| Command | Purpose |\n"
            "| `rebrew binary imports list` | Mark import stubs (`--mark`). |\n",
            tmp_path,
        )
        assert ("binary imports list", ["--mark"]) in vsc._extract_commands(md)

    def test_table_alternatives_do_not_inherit_each_others_options(self, tmp_path: Path) -> None:
        md = _md(
            "| `rebrew binary imports list` | Use `rebrew binary imports mark --dry-run`. |\n",
            tmp_path,
        )
        assert vsc._extract_commands(md) == [
            ("binary imports list", []),
            ("binary imports mark", ["--dry-run"]),
        ]

    def test_other_programs_options_are_not_rebrew_options(self, tmp_path: Path) -> None:
        md = _md("| `rebrew binsync pull STATE_DIR` | Runs `git pull --ff-only`. |\n", tmp_path)
        assert vsc._extract_commands(md) == [("binsync pull", [])]


class TestRunHelp:
    def test_known_route_renders_help_without_a_process(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _refuse_spawn(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("help probe spawned a process")

        monkeypatch.setattr(subprocess, "run", _refuse_spawn)
        vsc._command_tree.cache_clear()
        ok, output = vsc._run_help("schema")
        assert ok
        assert "Usage" in output

    def test_missing_route_is_not_ok(self) -> None:
        ok, output = vsc._run_help("not-a-rebrew-command")
        assert not ok
        # The failure must name the route Typer rejected, not merely be
        # non-empty (any of "", a traceback, or wrong-route help qualifies
        # under bare `assert output`).
        assert "not-a-rebrew-command" in output
        assert "No such command" in output

    def test_routes_share_one_command_build(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import typer.main

        builds: list[int] = []
        real = typer.main.get_command

        def _count(typer_instance: Any) -> Any:
            builds.append(1)
            return real(typer_instance)

        monkeypatch.setattr(typer.main, "get_command", _count)
        vsc._command_tree.cache_clear()
        assert vsc._run_help("schema")[0]
        assert vsc._run_help("status")[0]
        assert builds == [1]


class TestProbeFailureMessage:
    def test_timeout_is_not_reported_as_a_stale_skill(self) -> None:
        msg = vsc._probe_failure_message("rebrew-workflow", "data", "<timeout>")
        assert "timeout" in msg
        assert "not a skill defect" in msg
        assert "subcommand not found" not in msg

    def test_missing_subcommand_is_reported_as_missing(self) -> None:
        msg = vsc._probe_failure_message("rebrew-workflow", "data", "Usage: no such command")
        assert msg.endswith("subcommand not found")


class TestMissingSkillsDir:
    def test_missing_skills_dir_fails_loudly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(vsc, "_SKILLS_DIR", tmp_path / "absent")
        assert not vsc.validate()
        assert "ERROR: agent-skills dir not found" in capsys.readouterr().err


class TestDocumentationValidation:
    def test_option_prefix_is_not_the_option(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        skills = tmp_path / "skills"
        skills.mkdir()
        guide = _md("`rebrew test --target`", tmp_path)
        monkeypatch.setattr(vsc, "_REPO_ROOT", tmp_path)
        monkeypatch.setattr(vsc, "_SKILLS_DIR", skills)
        monkeypatch.setattr(vsc, "_current_docs", lambda: [guide])
        monkeypatch.setattr(vsc, "_run_help", lambda sub: (True, "--target-bin"))
        app = typer.Typer()

        @app.callback()
        def main() -> None:
            pytest.fail("validation invoked a command callback")

        @app.command("test")
        def command(target_bin: str | None = typer.Option(None, "--target-bin")) -> None:
            pytest.fail("validation invoked a command callback")

        monkeypatch.setattr(vsc, "_command_tree", lambda: get_command(app))
        assert not vsc.validate(quiet=True, docs=True)
        output = capsys.readouterr().out
        assert "--target" in output and "flag not registered" in output
        assert "1 failure(s)" in output

    def test_docs_flag_checks_guide_flags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        skills = tmp_path / "skills"
        skills.mkdir()
        guide = _md("```bash\nrebrew status --missing-flag\n```\n", tmp_path)
        monkeypatch.setattr(vsc, "_REPO_ROOT", tmp_path)
        monkeypatch.setattr(vsc, "_SKILLS_DIR", skills)
        monkeypatch.setattr(vsc, "_current_docs", lambda: [guide])
        monkeypatch.setattr(vsc, "_run_help", lambda sub: (True, "--json --target"))
        assert not vsc.validate(quiet=True, docs=True)

    def test_prose_does_not_authorize_an_unregistered_option(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        skills = tmp_path / "skills"
        skills.mkdir()
        guide = _md("`rebrew sync watch --json`", tmp_path)
        app = typer.Typer()
        sync = typer.Typer()
        app.add_typer(sync, name="sync")

        @sync.command("watch", help="Terminal only; no --json support")
        def watch() -> None:
            pytest.fail("validation invoked the watch callback")

        monkeypatch.setattr(vsc, "_REPO_ROOT", tmp_path)
        monkeypatch.setattr(vsc, "_SKILLS_DIR", skills)
        monkeypatch.setattr(vsc, "_current_docs", lambda: [guide])
        monkeypatch.setattr(vsc, "_command_tree", lambda: get_command(app))
        monkeypatch.setattr(
            vsc, "_run_help", lambda sub: (True, "Terminal only; no --json support")
        )
        assert not vsc.validate(quiet=True, docs=True)
        assert "sync watch --json — flag not registered" in capsys.readouterr().out

    def test_registered_option_is_checked_independently_of_help_prose(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        skills = tmp_path / "skills"
        skills.mkdir()
        guide = _md("`rebrew status --json`", tmp_path)
        monkeypatch.setattr(vsc, "_REPO_ROOT", tmp_path)
        monkeypatch.setattr(vsc, "_SKILLS_DIR", skills)
        monkeypatch.setattr(vsc, "_current_docs", lambda: [guide])
        monkeypatch.setattr(vsc, "_run_help", lambda sub: (True, "status help"))
        assert vsc.validate(quiet=True, docs=True)

    def test_secondary_option_declarations_are_supported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        app = typer.Typer()

        @app.callback()
        def main() -> None:
            pytest.fail("validation invoked a command callback")

        @app.command("toggle")
        def toggle(enabled: bool = typer.Option(True, "--enabled/--no-enabled")) -> None:
            pytest.fail("validation invoked a command callback")

        monkeypatch.setattr(vsc, "_command_tree", lambda: get_command(app))
        assert vsc._registered_flags("toggle") == {"--enabled", "--no-enabled"}

    def test_failed_help_probe_keeps_its_diagnostic_without_option_lookup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        skills = tmp_path / "skills"
        skills.mkdir()
        guide = _md("`rebrew status --json`", tmp_path)

        def _unexpected(subcommand: str) -> set[str]:
            pytest.fail("failed help probe triggered an option lookup")

        monkeypatch.setattr(vsc, "_REPO_ROOT", tmp_path)
        monkeypatch.setattr(vsc, "_SKILLS_DIR", skills)
        monkeypatch.setattr(vsc, "_current_docs", lambda: [guide])
        monkeypatch.setattr(vsc, "_run_help", lambda sub: (False, "<timeout>"))
        monkeypatch.setattr(vsc, "_registered_flags", _unexpected)
        assert not vsc.validate(quiet=True, docs=True)
        output = capsys.readouterr().out
        assert "probe timeout" in output
        assert "not a skill defect" in output
