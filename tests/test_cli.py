"""Tests for the shared CLI helpers in rebrew.cli."""

import io
import json
import sys
import tomllib
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from cache_util import cache_text
from cli_json import cli_payload
from rich.console import Console
from source_util import write_source

from rebrew.cli import (
    EXIT_ERROR,
    error_exit,
    json_print,
    page_window,
    parse_va,
    print_report,
    report_scalar_text,
    report_text,
    require_config,
    require_non_negative,
    require_positive_size,
    resolve_source_arg,
    run_cli,
    select_annotation,
)
from rebrew.config import config_warn
from rebrew.utils import console as utils_console
from rebrew.utils import redact_log_personal_data

# ---------------------------------------------------------------------------
# error_exit helper
# ---------------------------------------------------------------------------


class TestMissingTargetArgument:
    @pytest.mark.parametrize("selection", [[], ["--target", "beta"], ["-t", "beta"]])
    def test_normal_invocations_still_run_command(self, selection: list[str]) -> None:
        from typer.testing import CliRunner

        from rebrew.cli import TargetOption, VersionedGroup

        app = typer.Typer(cls=VersionedGroup)

        @app.callback()
        def main() -> None:
            pass

        seen: list[tuple[str, str | None]] = []

        @app.command()
        def command(source: str, target: str | None = TargetOption) -> None:
            seen.append((source, target))

        result = CliRunner().invoke(app, ["command", "caller.c", *selection])
        assert result.exit_code == 0, result.output
        assert seen == [("caller.c", "beta" if selection else None)]

    @pytest.mark.parametrize("flag", ["--target", "-t"])
    @pytest.mark.parametrize("json_mode", [False, True])
    def test_lists_targets_without_running_command(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: str, json_mode: bool
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.cli import RootOption, TargetOption, VersionedGroup

        project = tmp_path / "project"
        project.mkdir()
        (project / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "beta"\n'
            '[targets.alpha]\nbinary = "alpha.exe"\nreversed_dir = "src"\n'
            '[targets.beta]\nbinary = "beta.exe"\nreversed_dir = "src"\n'
            '[compiler]\nprofile = "gcc-14.2.0"\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        app = typer.Typer(cls=VersionedGroup)

        @app.callback()
        def main() -> None:
            pass

        @app.command()
        def command(
            source: str = typer.Argument(...),
            root: Path | None = RootOption,
            json_output: bool = typer.Option(False, "--json"),
            target: str | None = TargetOption,
        ) -> None:
            pytest.fail("target discovery must not run a command or write metadata")

        argv = ["command", "--root", str(project)] + (["--json"] if json_mode else []) + [flag]
        result = CliRunner().invoke(app, argv)
        assert result.exit_code == 0, result.output
        if json_mode:
            assert cli_payload(result) == {
                "items": ["alpha", "beta"],
                "total": 2,
                "default_target": "beta",
            }
        else:
            assert "Configured targets:" in result.stdout
            assert "alpha" in result.stdout and "beta (default)" in result.stdout
            assert "Configured targets:" not in result.stderr

    @pytest.mark.parametrize("json_mode", [False, True])
    def test_bare_target_before_unknown_option_is_a_usage_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, json_mode: bool
    ) -> None:
        """``--target --bogus`` must not name a target ``--bogus``."""
        from typer.testing import CliRunner

        from rebrew.cli import RootOption, TargetOption, VersionedGroup

        project = tmp_path / "project"
        project.mkdir()
        (project / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "beta"\n'
            '[targets.beta]\nbinary = "beta.exe"\nreversed_dir = "src"\n'
            '[compiler]\nprofile = "gcc-14.2.0"\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        app = typer.Typer(cls=VersionedGroup)

        @app.callback()
        def main() -> None:
            pass

        @app.command()
        def command(
            root: Path | None = RootOption,
            json_output: bool = typer.Option(False, "--json"),
            target: str | None = TargetOption,
        ) -> None:
            pytest.fail("an unknown option must not run a command")

        argv = (
            ["command", "--root", str(project)]
            + (["--json"] if json_mode else [])
            + [
                "--target",
                "--bogus",
            ]
        )
        result = CliRunner().invoke(app, argv)
        assert result.exit_code == 2, result.output
        assert "--bogus" in result.stderr
        assert "not found in rebrew-project.toml" not in result.stderr

    @pytest.mark.parametrize("flag", ["--output", "-t", "--target"])
    def test_other_missing_arguments_still_fail(self, flag: str) -> None:
        from typer.testing import CliRunner

        from rebrew.cli import VersionedGroup

        app = typer.Typer(cls=VersionedGroup)

        @app.callback()
        def main() -> None:
            pass

        @app.command()
        def command(
            output: str | None = typer.Option(None, "--output", "-t"),
            target: str | None = typer.Option(None, "--target", help="Create a target"),
        ) -> None:
            pytest.fail("invalid invocation must not run the command")

        result = CliRunner().invoke(app, ["command", flag])
        assert result.exit_code == 2 and "requires an argument" in result.output


_TARGET_PROJECT = (
    '[project]\ndefault_target = "beta"\n'
    '[targets.alpha]\nbinary = "alpha.exe"\nreversed_dir = "src"\n'
    '[targets.beta]\nbinary = "beta.exe"\nreversed_dir = "src"\n'
    '[compiler]\nprofile = "gcc-14.2.0"\n'
)


class TestRootOutputTargetListing:
    """A bare ``--target`` uses the same output choice as a normal invoke."""

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        project = tmp_path / "project"
        project.mkdir()
        (project / "rebrew-project.toml").write_text(_TARGET_PROJECT, encoding="utf-8")
        monkeypatch.chdir(project)

    @pytest.mark.parametrize(
        "prefix",
        [["-o", "json"], ["--output", "json"], ["--output=json"]],
    )
    def test_root_json_lists_targets_on_stdout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: list[str]
    ) -> None:
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app

        self._project(tmp_path, monkeypatch)
        result = fresh_runner().invoke(cached_command(app), [*prefix, "test", "--target"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout) == {
            "items": ["alpha", "beta"],
            "total": 2,
            "default_target": "beta",
        }
        assert "Configured targets:" not in result.stderr
        assert result.stdout.strip() != ""

    def test_root_text_wins_over_command_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app

        self._project(tmp_path, monkeypatch)
        result = fresh_runner().invoke(
            cached_command(app), ["-o", "text", "test", "--json", "--target"]
        )
        assert result.exit_code == 0, result.output
        # Text output is command output: it belongs on stdout, not beside
        # warnings on stderr (only the JSON document changed streams before).
        assert "Configured targets:" in result.stdout
        assert "beta (default)" in result.stdout
        assert "Configured targets:" not in result.stderr

    def test_command_json_still_lists_targets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer_command_cache import cached_command, fresh_runner

        from rebrew.app.main import app

        self._project(tmp_path, monkeypatch)
        result = fresh_runner().invoke(cached_command(app), ["test", "--json", "--target"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["default_target"] == "beta"
        assert "Configured targets:" not in result.stderr


class TestErrorExit:
    def test_plain_stderr_and_exit(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(typer.Exit) as exc_info:
            error_exit("something broke")
        assert exc_info.value.exit_code == 2  # default = infrastructure error
        captured = capsys.readouterr()
        assert "something broke" in captured.err
        assert captured.out == ""

    def test_custom_exit_code(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(typer.Exit) as exc_info:
            error_exit("fatal", code=2)
        assert exc_info.value.exit_code == 2
        assert exc_info.value.message == "fatal"  # type: ignore[attr-defined]
        captured = capsys.readouterr()
        assert "fatal" in captured.err
        assert captured.out == ""

    def test_json_mode_stdout(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(typer.Exit):
            error_exit("bad input", json_mode=True)
        captured = capsys.readouterr()
        data = json.loads(captured.err)
        assert data == {"error": {"kind": "failure", "message": "bad input", "hint": ""}}
        assert captured.out == ""

    def test_json_mode_exit_code(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(typer.Exit) as exc_info:
            error_exit("nope", json_mode=True, code=3)
        assert exc_info.value.exit_code == 3
        captured = capsys.readouterr()
        data = json.loads(captured.err)
        assert data["error"]["kind"] == "failure"
        assert data["error"]["message"] == "nope"
        assert captured.out == ""

    def test_mismatch_is_an_outcome(self, capsys: pytest.CaptureFixture[str]) -> None:
        from rebrew.cli import EXIT_MISMATCH

        with pytest.raises(typer.Exit) as exc_info:
            error_exit("bytes differ", json_mode=True, code=EXIT_MISMATCH)
        assert exc_info.value.exit_code == EXIT_MISMATCH
        captured = capsys.readouterr()
        assert json.loads(captured.out) == {"outcome": "mismatch", "message": "bytes differ"}
        assert captured.err == ""

    def test_error_exit_auto_detects_json_requested(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["rebrew", "test", "--json"])
        with pytest.raises(typer.Exit) as exc_info:
            error_exit("failed via auto json")
        assert exc_info.value.exit_code == 2
        captured = capsys.readouterr()
        data = json.loads(captured.err)
        assert data == {"error": {"kind": "failure", "message": "failed via auto json", "hint": ""}}
        assert captured.out == ""

    def test_redacts_personal_data_in_json_and_text(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Error text names a staged file and a remote reply: the JSON envelope
        # (and CommandExit.message an in-process caller reads) must not keep
        # the operator's email, home path, or URL query verbatim.
        with pytest.raises(typer.Exit) as exc_info:
            error_exit(
                "cannot read /home/alice/proj john@example.com https://h/p?token=secret",
                json_mode=True,
                hint="see /home/bob/x",
            )
        captured = capsys.readouterr()
        data = json.loads(captured.err)
        assert data["error"]["message"] == "cannot read /proj [redacted-email] https://h/p"
        assert "/home/alice" not in captured.err
        assert "token=secret" not in captured.err
        assert "bob" not in data["error"]["hint"]
        assert exc_info.value.message == data["error"]["message"]  # type: ignore[attr-defined]
        with pytest.raises(typer.Exit):
            error_exit("cannot read /home/alice/proj john@example.com")
        err = capsys.readouterr().err
        assert "/home/alice" not in err
        assert "john@example.com" not in err
        assert "[redacted-email]" in err

    def test_plain_neutralizes_terminal_escapes(self, capsys: pytest.CaptureFixture[str]) -> None:
        # Remote response text (decomp.me, recompile service) reaches error_exit;
        # an OSC/CSI sequence must print inert, while newlines/tabs survive.
        with pytest.raises(typer.Exit):
            error_exit("rejected: \x1b]52;c;cHduZWQ=\x07\x1b[2J\n\thint\x9b")
        err = capsys.readouterr().err
        assert "\x1b" not in err
        assert "\x07" not in err
        assert "\x9b" not in err
        assert "\\x1b]52;c;cHduZWQ=\\x07\\x1b[2J" in err
        assert "hint\\x9b" in err.splitlines()[1]


class TestRunCliConfigWarning:
    def test_config_warning_printed_once(self, capsys: pytest.CaptureFixture[str]) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            run_cli(lambda: config_warn("target binary not found"))
        assert caught == []
        captured = capsys.readouterr()
        assert captured.err.count("target binary not found") == 1
        assert captured.out == ""


def _report_then_fail_app(*, use_error_exit: bool = False) -> typer.Typer:
    """A command that prints its JSON report, then exits EXIT_ERROR."""
    app = typer.Typer()

    @app.command()
    def check(json_output: bool = typer.Option(False, "--json")) -> None:
        json_print({"ok": False})
        if use_error_exit:
            error_exit("named cause", json_mode=json_output)
        raise typer.Exit(code=EXIT_ERROR)

    return app


class TestRunCliResetsNoInput:
    def test_leaf_no_input_does_not_leak_into_the_next_run(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """An in-process host runs `show --no-input`, then `show`: the second may prompt."""
        from rebrew.cli import no_input_requested

        app = typer.Typer()

        @app.command()
        def show() -> None:
            print(f"no_input={no_input_requested()}")

        @app.command()
        def other() -> None:
            """Second command so Typer builds a group."""

        seen = []
        for argv in (["show", "--no-input"], ["show"]):
            monkeypatch.setattr(sys, "argv", ["rebrew", *argv])
            with pytest.raises(SystemExit) as exc_info:
                run_cli(app)
            assert exc_info.value.code in (0, None)
            seen.append(capsys.readouterr().out.strip())
        assert seen == ["no_input=True", "no_input=False"]


class TestRunCliFailureEnvelope:
    def _run(
        self,
        app: typer.Typer,
        argv: list[str],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> tuple[int, str, str]:
        monkeypatch.setattr(sys, "argv", ["rebrew", *argv])
        with pytest.raises(SystemExit) as exc_info:
            run_cli(app)
        captured = capsys.readouterr()
        return int(exc_info.value.code or 0), captured.out, captured.err

    def test_bare_exit_error_in_json_mode_ends_stderr_with_envelope(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, out, err = self._run(_report_then_fail_app(), ["--json"], monkeypatch, capsys)
        assert code == EXIT_ERROR
        assert json.loads(out) == {"ok": False}
        assert json.loads(err.strip().splitlines()[-1])["error"]["kind"] == "failure"

    def test_error_exit_envelope_is_not_duplicated(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        app = _report_then_fail_app(use_error_exit=True)
        code, _, err = self._run(app, ["--json"], monkeypatch, capsys)
        assert code == EXIT_ERROR
        lines = err.strip().splitlines()
        assert len(lines) == 1
        assert json.loads(lines[0])["error"]["message"] == "named cause"

    def test_text_mode_writes_no_envelope(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, _, err = self._run(_report_then_fail_app(), [], monkeypatch, capsys)
        assert code == EXIT_ERROR
        assert '"error"' not in err

    def test_run_cli_then_direct_invoke_honors_fresh_json_argv(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Regression: a finished run_cli text parse left _invocation_root_seen
        # set. A later direct CliRunner invoke (no run_cli, so no
        # capture_invocation_args) must not inherit it: with --json its error stays JSON.
        from typer.testing import CliRunner

        from rebrew.cli import confirm_abort

        code, _, _err = self._run(_report_then_fail_app(), [], monkeypatch, capsys)
        assert code == EXIT_ERROR
        monkeypatch.setattr(sys, "argv", ["rebrew", "--json"])
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: False)
        app = typer.Typer()

        @app.command()
        def main() -> None:
            confirm_abort("Delete everything?")

        result = CliRunner().invoke(app, input="y\n")
        assert result.exit_code == EXIT_ERROR
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "confirmation_required"

    def test_interrupt_uses_the_declared_json_error(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.cli import EXIT_INTERRUPTED

        app = typer.Typer()

        @app.command()
        def interrupted(json_output: bool = typer.Option(False, "--json")) -> None:
            del json_output
            raise KeyboardInterrupt

        code, out, err = self._run(app, ["--json"], monkeypatch, capsys)
        assert code == EXIT_INTERRUPTED, err
        assert out == ""
        assert json.loads(err) == {
            "error": {
                "kind": "interrupted",
                "message": "Interrupted by user",
                "hint": "",
            }
        }

    def test_interrupt_in_text_mode_is_reported_once(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.cli import EXIT_INTERRUPTED

        app = typer.Typer()

        @app.command()
        def interrupted() -> None:
            raise KeyboardInterrupt

        code, _, err = self._run(app, [], monkeypatch, capsys)
        assert code == EXIT_INTERRUPTED, err
        assert err.count("interrupted by user") == 1


# ---------------------------------------------------------------------------
# require_config helper
# ---------------------------------------------------------------------------


class TestRequireConfig:
    def test_missing_config_exits_as_infrastructure_error(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(typer.Exit) as exc_info:
            require_config(root=tmp_path)
        assert exc_info.value.exit_code == EXIT_ERROR
        assert exc_info.value.message == (  # type: ignore[attr-defined]
            redact_log_personal_data(f"Config not found: {tmp_path / 'rebrew-project.toml'}")
        )
        err = capsys.readouterr().err
        assert "rebrew init" in err  # the remedy rides the hint after the message

    def test_explicit_root_loads_project(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "main"\n\n[targets.main]\nbinary = "test.exe"\nformat = "pe"\narch = "x86_32"\nreversed_dir = "src"',
            encoding="utf-8",
        )

        cfg = require_config(root=tmp_path)

        assert cfg.target_name == "main"


# ---------------------------------------------------------------------------
# json_print helper
# ---------------------------------------------------------------------------


class TestJsonPrint:
    @pytest.mark.parametrize("encoding", ["utf-8", "ascii", "utf-16"])
    def test_large_piped_document(self, monkeypatch: pytest.MonkeyPatch, encoding: str) -> None:
        raw = io.BytesIO()
        text = "é" * 100_000
        with io.TextIOWrapper(raw, encoding=encoding, newline="\n") as stream:
            with monkeypatch.context() as patch:
                patch.setattr(sys, "stdout", stream)
                json_print([{"name": text, "score": float("inf")}])
            stream.flush()
            expected = {"items": [{"name": text, "score": None}], "total": 1}
            assert raw.getvalue() == (json.dumps(expected, separators=(",", ":")) + "\n").encode(
                encoding
            )

    def test_large_invalid_document_writes_nothing(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(TypeError):
            json_print({"payload": "x" * 300_000, "unsupported": object()})
        assert capsys.readouterr().out == ""

    def test_dict_output(self, capsys: pytest.CaptureFixture[str]) -> None:
        json_print({"status": "ok", "count": 42})
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert data == {"status": "ok", "count": 42}
        assert captured.err == ""

    def test_list_output(self, capsys: pytest.CaptureFixture[str]) -> None:
        json_print([{"va": "0x1000"}, {"va": "0x2000"}])
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert data["total"] == 2
        assert data["items"][0]["va"] == "0x1000"

    def test_pretty_printed(self, capsys: pytest.CaptureFixture[str]) -> None:
        json_print({"a": 1})
        captured = capsys.readouterr()
        assert captured.out == '{"a":1}\n'

    def test_empty_dict(self, capsys: pytest.CaptureFixture[str]) -> None:
        json_print({})
        captured = capsys.readouterr()
        assert json.loads(captured.out) == {}

    def test_non_finite_becomes_null(self, capsys: pytest.CaptureFixture[str]) -> None:
        # NaN/inf have no JSON form and allow_nan=False raises: a computed
        # overflow (e.g. inf percent) must read as absent, not abort.
        json_print({"pct": float("inf"), "nested": [float("nan"), {"x": float("-inf")}]})
        captured = capsys.readouterr()
        assert json.loads(captured.out) == {"pct": None, "nested": [None, {"x": None}]}

    def test_lone_surrogate_becomes_replacement_char(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A ``surrogateescape`` filename (legacy byte 0xFF) must not leak a
        # ``\\udcff`` escape: strict JSON consumers (msgspec) reject it.
        name = b"caf\xff.c".decode("utf-8", "surrogateescape")
        json_print({"name": name, "nested": [name], "𝄞 café": name})
        captured = capsys.readouterr()
        assert "\\udcff" not in captured.out
        data = json.loads(captured.out)
        assert data["name"] == "caf\ufffd.c"
        assert data["nested"] == ["caf\ufffd.c"]
        assert data["𝄞 café"] == "caf\ufffd.c"


class TestPrintReportText:
    def test_text_mode_renders_rows_not_python_repr(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Text is the piped default: a report must not read as a Python
        # literal (single quotes, True/False/None) in a pipe.
        print_report(
            {
                "functions": 0,
                "data": 0,
                "dry_run": False,
                "findings": [],
                "input_hashes": {"/tmp/rebrew-project.toml": "ab12"},
                "preprocessed": True,
                "note": None,
            },
            json_output=False,
        )
        captured = capsys.readouterr()
        text = captured.err
        assert "functions:    0\n" in text
        assert "dry_run" not in text
        assert "findings:     none\n" in text
        assert "preprocessed: true\n" in text
        assert "note:         none\n" in text
        assert "/tmp/rebrew-project.toml: ab12" in text
        for pythonism in ("{'", "False", "True", "None"):
            assert pythonism not in text
        assert captured.out == ""

    def test_json_mode_reports_on_stdout_unchanged(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        print_report({"functions": 2, "dry_run": True}, json_output=True)
        captured = capsys.readouterr()
        assert json.loads(captured.out) == {"functions": 2, "dry_run": True}
        assert captured.err == ""

    def test_entries_start_with_one_dash_and_addresses_are_hex(self) -> None:
        text = report_text(
            {
                "image_base": 4194304,
                "bindings": [
                    {"file": "a.c", "va": 4199056, "spans": [{"va": 4199056, "size": 3}]},
                    {"file": "b.c", "va": 4199072, "spans": []},
                ],
            },
            width=80,
        )
        assert text.splitlines() == [
            "image_base: 0x00400000",
            "bindings:",
            "  - file: a.c",
            "    va:   0x00401290",
            "    spans:",
            "      - va:   0x00401290",
            "        size: 3",
            "  - file:  b.c",
            "    va:    0x004012a0",
            "    spans: none",
        ]

    def test_long_values_and_lists_stay_whole(self) -> None:
        digest = "f" * 64
        text = report_text(
            {"files": {f"/p/{index}.c": digest for index in range(33)}, "names": ["n" * 30] * 3},
            width=60,
        )
        lines = text.splitlines()
        assert lines[:3] == ["files:", "  /p/0.c:", f"    {digest}"]
        assert "  Use --json for all 33." in lines
        assert sum(digest in line for line in lines) == 20
        assert lines[-4:] == ["names:", *[f"  - {'n' * 30}"] * 3]

    @pytest.mark.parametrize("terminal", [False, True])
    def test_a_terminal_breaks_long_values_between_words(
        self, monkeypatch: pytest.MonkeyPatch, terminal: bool
    ) -> None:
        shown = Console(width=40, height=20, force_terminal=terminal)
        monkeypatch.setattr("rebrew.cli.console", shown)
        path = "/p/" + "n" * 50
        reason = "unresolved context-specific typedef of a member"
        lines = report_text({"unknown": [{"file": path, "reason": reason}]}).splitlines()
        assert f"      {path}" in lines
        if terminal:
            assert lines[-2:] == [
                "      unresolved context-specific",
                "      typedef of a member",
            ]
        else:
            assert lines[-1] == f"      {reason}"

    def test_a_long_path_stays_beside_its_bullet(self, monkeypatch: pytest.MonkeyPatch) -> None:
        shown = Console(width=40, height=20, force_terminal=True)
        monkeypatch.setattr("rebrew.cli.console", shown)
        path = "/p/" + "n" * 50
        lines = report_text({"inputs": [path, f"{path} is not a source of this target"]})
        assert lines.splitlines() == [
            "inputs:",
            f"  - {path}",
            f"  - {path}",
            "    is not a source of this target",
        ]

    def test_scalar_text_for_config_rows(self) -> None:
        assert report_scalar_text(False) == "false"
        assert report_scalar_text(None) == "none"
        assert report_scalar_text([]) == "none"
        assert report_scalar_text({"GAME": "/O2 /Gd"}) == "GAME: /O2 /Gd"
        assert report_scalar_text(["toml"]) == "toml"


# ---------------------------------------------------------------------------
# parse_va helper
# ---------------------------------------------------------------------------


class TestParseVa:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("10003da0", 0x10003DA0),
            ("0x10003da0", 0x10003DA0),
            ("0X10003DA0", 0x10003DA0),
            ("  0x1000  ", 0x1000),
        ],
    )
    def test_valid_hex(self, text: str, expected: int) -> None:
        assert parse_va(text) == expected

    def test_invalid_exits(self, capsys: pytest.CaptureFixture[str]) -> None:
        # A bad VA argument is a usage error → EXIT_ERROR (2), distinct from
        # EXIT_MISMATCH (1) which means "needs code work".
        from rebrew.cli import EXIT_ERROR

        with pytest.raises(typer.Exit) as exc_info:
            parse_va("not_hex")
        assert exc_info.value.exit_code == EXIT_ERROR
        captured = capsys.readouterr()
        assert "not_hex" in captured.err

    def test_invalid_json_mode(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(typer.Exit):
            parse_va("zzz", json_mode=True)
        captured = capsys.readouterr()
        data = json.loads(captured.err)
        assert data["error"]["kind"] == "usage"
        assert "zzz" in data["error"]["message"]

    def test_empty_string_exits(self) -> None:
        with pytest.raises(typer.Exit):
            parse_va("")

    @pytest.mark.parametrize(("text", "expected"), [("0", 0), ("ff", 255)])
    def test_zero_and_small_value(self, text: str, expected: int) -> None:
        assert parse_va(text) == expected


class TestRequirePositiveSize:
    def test_positive_size_passes_through(self) -> None:
        assert require_positive_size(42) == 42

    def test_negative_size_exits(self, capsys: pytest.CaptureFixture[str]) -> None:
        # `// SIZE: -4` (or `--size -4`) reached `obj_bytes[:-4]` and
        # `matched / size * 100`, silently reporting a negative percentage.
        with pytest.raises(typer.Exit):
            require_positive_size(-4)
        assert "-4" in capsys.readouterr().err

    def test_zero_size_exits(self) -> None:
        with pytest.raises(typer.Exit):
            require_positive_size(0)

    def test_json_mode_reports_the_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(typer.Exit):
            require_positive_size(-1, json_mode=True)
        data = json.loads(capsys.readouterr().err)
        assert "positive" in data["error"]["message"]
        assert data["error"]["kind"] == "usage"

    def test_negative_count_is_a_usage_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(typer.Exit) as exc_info:
            require_non_negative(-1, "--limit", json_mode=True)
        assert exc_info.value.exit_code == EXIT_ERROR
        data = json.loads(capsys.readouterr().err)
        assert data["error"]["kind"] == "usage"
        assert "--limit" in data["error"]["message"]

    def test_page_window_validates_both_bounds(self) -> None:
        assert page_window(2, 5) == (2, 5)
        assert page_window(0, None) == (0, None)
        with pytest.raises(typer.Exit):
            page_window(-1, None)
        with pytest.raises(typer.Exit):
            page_window(0, -1)

    def test_page_window_omitted_optioninfo_limit_stays_unlimited(self) -> None:
        leaked = typer.Option(None, "--limit")
        assert page_window(leaked, leaked) == (0, None)  # type: ignore[arg-type]


class TestRequireConfigErrors:
    def test_config_error_exits(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.cli as cli_mod

        def bad_load(root=None, target=None) -> object:
            raise ValueError("broken TOML")

        monkeypatch.setattr(cli_mod, "load_config", bad_load)
        with pytest.raises(typer.Exit) as exc_info:
            require_config(root=tmp_path)
        assert exc_info.value.exit_code == EXIT_ERROR
        assert exc_info.value.message == "Config error: broken TOML"  # type: ignore[attr-defined]

    def test_missing_project_puts_remedy_in_hint(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        with pytest.raises(typer.Exit) as exc_info:
            require_config(json_mode=True)
        assert exc_info.value.exit_code == EXIT_ERROR
        error = json.loads(capsys.readouterr().err.strip().splitlines()[-1])["error"]
        assert error["message"] == (
            "Could not find rebrew-project.toml in any parent of the current directory."
        )
        assert "rebrew init" in error["hint"]


class TestLoadVerifyCacheRaw:
    @staticmethod
    def _inputs() -> dict[str, str]:
        return {
            "source_hash": "abc",
            "headers_hash": "headers",
            "compiler_hash": "deadbeef",
            "toolchain": "(default)",
            "cflags": "/O2 /Gd",
            "defines": "(none)",
            "module": "GAME",
            "va": "0x1000",
        }

    @staticmethod
    def _allow_current(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.verify.hash.comparison_inputs_current", lambda *_args: True)

    def test_verify_cache_copy(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """load_verify_cache_raw returns a copy: mutating the result must not
        corrupt the memo for later readers in the same process."""
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod

        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        (cache_dir / "verify_cache.toml").write_text("version = 1\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path)
        first = vc_mod.load_verify_cache_raw(cfg)
        assert first == {"version": 1}
        first["version"] = 999
        second = vc_mod.load_verify_cache_raw(cfg)
        assert second == {"version": 1}
        assert first is not second

    def test_verify_cache_read_only_reader_shares_the_memo(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An ``isolate=False`` reader skips the copy; the default still isolates."""
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        (cache_dir / "verify_cache.toml").write_text("version = 1\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path)
        shared = vc_mod.load_verify_cache_raw(cfg, isolate=False)
        assert shared is vc_mod.load_verify_cache_raw(cfg, isolate=False)
        isolated = vc_mod.load_verify_cache_raw(cfg)
        assert isolated is not shared
        assert isolated == shared == {"version": 1}

    def test_verify_cache_memo_drops_stale_path_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rewrite must not leave the previous full JSON under an old mtime key."""
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        path = cache_dir / "verify_cache.toml"
        path.write_text("version = 1\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path)
        assert vc_mod.load_verify_cache_raw(cfg) == {"version": 1}
        assert len(vc_mod._VERIFY_CACHE_MEMO) == 1
        assert (cache_dir / "verify_cache.json").is_file()
        path.write_text("version = 2\n", encoding="utf-8")
        assert vc_mod.load_verify_cache_raw(cfg) == {"version": 2}
        assert len(vc_mod._VERIFY_CACHE_MEMO) == 1
        only_key = next(iter(vc_mod._VERIFY_CACHE_MEMO))
        assert only_key[0] == str(path)
        assert vc_mod._VERIFY_CACHE_MEMO[only_key] == {"version": 2}

    def test_verify_cache_json_skips_the_toml_parse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A second process reads the decoded document and does not parse TOML."""
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        (cache_dir / "verify_cache.toml").write_text(
            'version = 1\ncontext_hash = ""\n', encoding="utf-8"
        )
        cfg = SimpleNamespace(root=tmp_path)
        assert vc_mod.load_verify_cache_raw(cfg) == {"version": 1, "context_hash": None}
        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        calls = {"n": 0}
        real = vc_mod._read_cache_document

        def counting(path: Path) -> dict:
            calls["n"] += 1
            return real(path)

        monkeypatch.setattr(vc_mod, "_read_cache_document", counting)
        assert vc_mod.load_verify_cache_raw(cfg) == {"version": 1, "context_hash": None}
        assert calls["n"] == 0

    def test_verify_cache_memo_misses_same_size_rename_over(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A same-size rename-over in one mtime tick must not keep the old JSON.

        The memo key includes the inode, so ``os.replace`` of an equal-length
        document is a miss even when mtime is preserved.
        """
        import os
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        path = cache_dir / "verify_cache.toml"
        path.write_text("version = 1\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path)
        assert vc_mod.load_verify_cache_raw(cfg) == {"version": 1}
        st = path.stat()
        swapped = cache_dir / "verify_cache.toml.new"
        swapped.write_text("version = 9\n", encoding="utf-8")
        assert swapped.stat().st_size == st.st_size
        os.utime(swapped, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(swapped, path)
        assert path.stat().st_mtime_ns == st.st_mtime_ns
        assert path.stat().st_size == st.st_size
        assert vc_mod.load_verify_cache_raw(cfg) == {"version": 9}

    def test_verify_cache_memo_invalidated_through_symlinked_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A write must drop the memo even when ``cfg.root`` is a symlink."""
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        real = tmp_path / "real"
        (real / ".rebrew").mkdir(parents=True)
        path = real / ".rebrew" / "verify_cache.toml"
        path.write_text("version = 1\n", encoding="utf-8")
        link = tmp_path / "link"
        link.symlink_to(real)
        cfg = SimpleNamespace(root=link)
        assert vc_mod.load_verify_cache_raw(cfg) == {"version": 1}
        vc_mod._invalidate_verify_cache_memo(link / ".rebrew" / "verify_cache.toml")
        assert vc_mod._VERIFY_CACHE_MEMO == {}

    def test_verify_cache_memo_cleared_on_patch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """patch_verify_cache_entries must drop the in-process memo.

        Same-ns / same-size rewrites would otherwise keep serving the
        pre-patch JSON to status/todo in the same process.
        """
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        path = cache_dir / "verify_cache.toml"
        raw = {
            "version": 2,
            "target": "GAME",
            "compiler_hash": "deadbeef",
            "entries": {
                "0x00001000": {
                    "status": "STUB",
                    "va": "0x00001000",
                    "match_percent": 0.0,
                    "passed": False,
                    "delta": 10,
                    "filepath": "a.c",
                }
            },
        }
        path.write_text(cache_text(raw), encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, target_name="GAME", reversed_dir=tmp_path)
        monkeypatch.setattr(vc_mod, "cache_identity_matches", lambda _raw, _cfg: True)
        self._allow_current(monkeypatch)
        (tmp_path / "a.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
        assert vc_mod.load_verify_cache_raw(cfg)["entries"]["0x00001000"]["status"] == "STUB"
        assert len(vc_mod._VERIFY_CACHE_MEMO) == 1
        vc_mod.patch_verify_cache_entries(
            cfg,
            [
                {
                    "va": 0x1000,
                    "status": "RELOC",
                    "match_count": 10,
                    "total": 10,
                    "delta": 0,
                    "inputs": self._inputs(),
                }
            ],
        )
        assert vc_mod._VERIFY_CACHE_MEMO == {}
        reloaded = vc_mod.load_verify_cache_raw(cfg)
        assert reloaded is not None
        assert reloaded["entries"]["0x00001000"]["status"] == "RELOC"

    def test_verify_patch_without_delta_keeps_byte_delta(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A verify row without a byte delta must not store 100 - percent."""
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod
        from rebrew.verify.cli import patch_cache_from_results

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        path = cache_dir / "verify_cache.toml"
        entry = {
            "status": "STUB",
            "va": "0x00001000",
            "filepath": "a.c",
            "match_percent": 0.0,
            "delta": 7,
        }
        path.write_text(cache_text({"entries": {"0x00001000": entry}}), encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, target_name="GAME", reversed_dir=tmp_path)
        monkeypatch.setattr(vc_mod, "cache_identity_matches", lambda _raw, _cfg: True)
        self._allow_current(monkeypatch)
        (tmp_path / "a.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
        patch_cache_from_results(
            cfg,
            [
                {
                    "va": "0x00001000",
                    "status": "NEAR_MATCHING",
                    "match_percent": 72.3,
                    "inputs": self._inputs(),
                }
            ],
        )
        patched = tomllib.loads(path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert patched["match_percent"] == 72.3
        assert patched["delta"] == 7

    def test_verify_patch_without_percent_keeps_last_measurement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A row with no percent must not overwrite a cached one with 0.0.

        Same rule as the single-function path (``test._patch_verify_cache``)
        and as the writer itself: a patch carrying neither byte counts nor a
        percent leaves the last real measurement alone.
        """
        from types import SimpleNamespace

        import rebrew.verify.cache as vc_mod
        from rebrew.verify.cli import patch_cache_from_results

        monkeypatch.setattr(vc_mod, "_VERIFY_CACHE_MEMO", {})
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        path = cache_dir / "verify_cache.toml"
        entry = {
            "status": "STUB",
            "va": "0x00001000",
            "filepath": "a.c",
            "match_percent": 64.5,
            "delta": 7,
        }
        path.write_text(cache_text({"entries": {"0x00001000": entry}}), encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, target_name="GAME", reversed_dir=tmp_path)
        monkeypatch.setattr(vc_mod, "cache_identity_matches", lambda _raw, _cfg: True)
        self._allow_current(monkeypatch)
        (tmp_path / "a.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
        patch_cache_from_results(
            cfg,
            [{"va": "0x00001000", "status": "NEAR_MATCHING", "inputs": self._inputs()}],
        )
        patched = tomllib.loads(path.read_text(encoding="utf-8"))["entries"]["0x00001000"]
        assert patched["status"] == "NEAR_MATCHING"
        assert patched["match_percent"] == 64.5


# ---------------------------------------------------------------------------
# resolve_source_arg helper
# ---------------------------------------------------------------------------


class TestResolveSourceArg:
    """resolve_source_arg: path / symbol name / hex VA → source file Path."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=tmp_path, metadata_dir=tmp_path.parent, source_ext=".c", module="GAME"
        )

    def test_direct_path_that_exists(self, tmp_path: Path) -> None:
        src = tmp_path / "foo.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint foo(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        assert resolve_source_arg(self._cfg(tmp_path), str(src)) == src

    def test_source_root_relative_path_beats_same_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``sub/foo.c`` names the nested file even when ``foo.c`` sorts first."""
        root = tmp_path / "src"
        (root / "sub").mkdir(parents=True)
        for path, va in ((root / "foo.c", 0x1000), (root / "sub" / "foo.c", 0x2000)):
            write_source(
                path,
                f"/* ADDRESS: GAME 0x{va:x} */\nint f{va:x}(void) {{ return 0; }}\n",
                encoding="utf-8",
                metadata_fields={f"GAME.0x{va:x}": {"kind": "FUNCTION"}},
            )
        monkeypatch.chdir(tmp_path)  # sub/foo.c does not exist relative to the cwd
        assert resolve_source_arg(self._cfg(root), "sub/foo.c") == root / "sub" / "foo.c"
        assert resolve_source_arg(self._cfg(root), "foo.c") == root / "foo.c"

    def test_symbol_search_finds_stem_match(self, tmp_path: Path) -> None:
        src = tmp_path / "my_func.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        assert resolve_source_arg(self._cfg(tmp_path), "my_func") == src

    def test_symbol_search_strips_leading_underscore(self, tmp_path: Path) -> None:
        src = tmp_path / "my_func.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint my_func(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        assert resolve_source_arg(self._cfg(tmp_path), "_my_func") == src

    def test_symbol_search_unicode_normalization_nfc_nfd(self, tmp_path: Path) -> None:
        # File on disk is NFC (precomposed é)
        src = tmp_path / "func_\u00e9.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        # Search with NFD decomposed form (e + combining acute)
        nfd_arg = "func_\u0065\u0301"
        assert resolve_source_arg(self._cfg(tmp_path), nfd_arg) == src
        assert resolve_source_arg(self._cfg(tmp_path), f"_{nfd_arg}") == src
        assert resolve_source_arg(self._cfg(tmp_path), f"{nfd_arg}.c") == src
        assert resolve_source_arg(self._cfg(tmp_path), str(tmp_path / f"{nfd_arg}.c")) == src

    def test_va_lookup_finds_annotation(self, tmp_path: Path) -> None:
        src = tmp_path / "target_func.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        assert resolve_source_arg(self._cfg(tmp_path), "0x1000") == src

    def test_va_lookup_with_no_match_returns_argument(self, tmp_path: Path) -> None:
        src = tmp_path / "target_func.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        # No function at this VA: argument passes through unchanged.
        assert resolve_source_arg(self._cfg(tmp_path), "0x2000") == Path("0x2000")

    def test_nonexistent_returns_path_as_is(self, tmp_path: Path) -> None:
        result = resolve_source_arg(self._cfg(tmp_path), "no_such_func")
        # Nonexistent path passes through; the caller handles it.
        assert result == Path("no_such_func")

    def test_va_scan_skip_warns_not_debug_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A file skipped during the VA scan must warn, not vanish at DEBUG.

        The scan falls through to stem matching after a skip, which can bind
        the wrong file; at DEBUG nothing said the VA-matching file was
        skipped. Force one file's binding read to raise.
        """
        import logging

        import rebrew.cli as cli_mod

        src = tmp_path / "target_func.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        real = cli_mod.read_source_bindings

        def _boom(path: Path, **kw: object) -> object:
            if path == src:
                raise RuntimeError("unparseable source")
            return real(path, **kw)  # type: ignore[arg-type]

        monkeypatch.setattr(cli_mod, "read_source_bindings", _boom)
        monkeypatch.setattr("rebrew.metadata.bindings.iter_source_bindings", _refuse_batch)
        with caplog.at_level(logging.WARNING, logger="rebrew.cli"):
            result = resolve_source_arg(self._cfg(tmp_path), "0x1000")
        assert any("during source resolution" in r.message for r in caplog.records)
        assert result == Path("0x1000")

    def test_name_scan_skip_warns_not_debug_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A file skipped during the name scan must warn, not vanish at DEBUG.

        Mirrors the VA-scan case: after a skip the lookup falls through to
        stem matching, which can bind the wrong file. Force one file's
        binding read to raise OSError (the name branch's catch).
        """
        import logging

        import rebrew.cli as cli_mod

        src = tmp_path / "target_func.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}},
        )
        real = cli_mod.read_source_bindings

        def _boom(path: Path, **kw: object) -> object:
            if path == src:
                raise OSError("unreadable source")
            return real(path, **kw)  # type: ignore[arg-type]

        monkeypatch.setattr(cli_mod, "read_source_bindings", _boom)
        monkeypatch.setattr("rebrew.metadata.bindings.iter_source_bindings", _refuse_batch)
        with caplog.at_level(logging.WARNING, logger="rebrew.cli"):
            resolve_source_arg(self._cfg(tmp_path), "f")
        assert any("during source resolution" in r.message for r in caplog.records)


def _refuse_batch(*_args: object, **_options: object) -> object:
    """A batch read that one source refused, so each source is read on its own."""
    raise ValueError("refused source")


class TestResolveSourceIdentity:
    """Identity lookups read the sources as one batch and answer as single reads do."""

    @pytest.mark.parametrize("argument", ["renamed", "_renamed", "0x1000", "0x3000", "absent"])
    @pytest.mark.parametrize("refused", [False, True])
    def test_batch_and_single_reads_agree(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        argument: str,
        refused: bool,
    ) -> None:
        for name, va, function in (("one", 0x1000, "f"), ("two", 0x2000, "renamed")):
            write_source(
                tmp_path / f"{name}.c",
                f"/* ADDRESS: GAME 0x{va:x} */\nint {function}(void) {{ return 0; }}\n",
                encoding="utf-8",
                metadata_fields={f"GAME.0x{va:x}": {"kind": "FUNCTION"}},
            )
        (tmp_path / "anchored.c").write_text(
            "/* ADDRESS: GAME 0x3000 */\nint g(void) { return 0; }\n", encoding="utf-8"
        )
        if refused:
            (tmp_path / "zz.c").write_text("// STATUS: EXACT\nint z(void);\n", encoding="utf-8")
        cfg = TestResolveSourceArg()._cfg(tmp_path)
        found = resolve_source_arg(cfg, argument)
        monkeypatch.setattr("rebrew.metadata.bindings.iter_source_bindings", _refuse_batch)
        assert found == resolve_source_arg(cfg, argument)
        expected = {
            "renamed": "two.c",
            "_renamed": "two.c",
            "0x1000": "one.c",
            "0x3000": "anchored.c",
        }
        assert found.name == expected.get(argument, argument)


class TestSelectAnnotation:
    """select_annotation: resolve the source, pick the annotation, parse --va."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=tmp_path, metadata_dir=tmp_path.parent, source_ext=".c", module="GAME"
        )

    def _write_two(self, tmp_path: Path) -> Path:
        src = tmp_path / "pair.c"
        write_source(
            src,
            "/* ADDRESS: GAME 0x1000 */\nint a(void) { return 0; }\n\n/* ADDRESS: GAME 0x2000 */\nint b(void) { return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x1000": {"kind": "FUNCTION"},
                "GAME.0x2000": {"kind": "FUNCTION"},
            },
        )
        return src

    @pytest.mark.parametrize(
        ("va", "want_anno_va", "want_va"),
        [(None, 0x1000, 0x1000), ("0x2000", 0x2000, 0x2000)],
    )
    @pytest.mark.parametrize("with_root", [False, True])
    def test_selects_by_va(
        self, tmp_path: Path, va: str | None, want_anno_va: int, want_va: int, with_root: bool
    ) -> None:
        """Source selection supports both minimal and root-aware configurations."""
        src = self._write_two(tmp_path)
        cfg = self._cfg(tmp_path)
        if with_root:
            cfg.root = tmp_path.parent
        path, anno, va_int = select_annotation(cfg, str(src), va)
        assert path == src
        assert anno.va == want_anno_va
        assert va_int == want_va

    def test_missing_source_exits(self, tmp_path: Path) -> None:
        with pytest.raises(typer.Exit) as exc_info:
            select_annotation(self._cfg(tmp_path), "no_such_func", None)
        assert exc_info.value.exit_code == EXIT_ERROR
        assert exc_info.value.message == "Source file not found: no_such_func"  # type: ignore[attr-defined]

    @pytest.mark.parametrize("source_arg", ["0x2000", "0X2000", " 0x2000 "])
    def test_positional_va_selects_the_requested_entry(
        self, tmp_path: Path, source_arg: str
    ) -> None:
        src = self._write_two(tmp_path)
        path, anno, va_int = select_annotation(self._cfg(tmp_path), source_arg, None)
        assert path == src
        assert (anno.va, anno.symbol, va_int) == (0x2000, "_b", 0x2000)

    @pytest.mark.parametrize("json_mode", [False, True])
    def test_explicit_va_missing_from_the_file_exits(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], json_mode: bool
    ) -> None:
        src = self._write_two(tmp_path)
        with pytest.raises(typer.Exit) as exc_info:
            select_annotation(self._cfg(tmp_path), str(src), "0x3000", json_mode=json_mode)
        assert exc_info.value.exit_code == EXIT_ERROR
        captured = capsys.readouterr()
        if json_mode:
            message = json.loads(captured.err.strip().splitlines()[-1])["error"]["message"]
        else:
            message = captured.err
        assert "0x3000" in message and "annotation" in message

    @pytest.mark.parametrize(("module", "symbol", "size"), [("GAME", "_b", 23), ("ALT", "_c", 31)])
    def test_managed_va_uses_the_active_target_and_its_compile_fields(
        self, tmp_path: Path, module: str, symbol: str, size: int
    ) -> None:
        from rebrew.metadata.functions import record_function_rows

        src = tmp_path / "pair.c"
        src.write_text(
            "int a(void) { return 0; }\nint b(void) { return 1; }\nint c(void) { return 2; }\n"
        )
        record_function_rows(
            tmp_path,
            [
                {
                    "module": target,
                    "va": address,
                    "identity": {
                        "file": "pair.c",
                        "name": name,
                        "symbol": f"_{name}",
                        "kind": "FUNCTION",
                    },
                    "fields": {"size": extent, "cflags": "/O1" if name == "b" else "/Od"},
                }
                for target, address, name, extent in [
                    ("GAME", 0x1000, "a", 3),
                    ("ALT", 0x1000, "a", 3),
                    ("GAME", 0x2000, "b", 23),
                    ("ALT", 0x2000, "c", 31),
                ]
            ],
        )
        cfg = self._cfg(tmp_path)
        cfg.metadata_dir = tmp_path
        cfg.module = module
        path, anno, va_int = select_annotation(cfg, "0x2000", None)
        assert path == src
        assert (anno.module, anno.va, anno.symbol, anno.size, va_int) == (
            module,
            0x2000,
            symbol,
            size,
            0x2000,
        )
        assert anno.cflags == ("/O1" if module == "GAME" else "/Od")

    def test_existing_hex_named_file_keeps_file_selection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = self._write_two(tmp_path)
        src.rename(tmp_path / "0x2000")
        monkeypatch.chdir(tmp_path)
        _path, anno, va_int = select_annotation(self._cfg(tmp_path), "0x2000", None)
        assert anno.va == va_int == 0x1000

    def test_explicit_va_overrides_a_positional_va_within_the_file(self, tmp_path: Path) -> None:
        self._write_two(tmp_path)
        _path, anno, va_int = select_annotation(self._cfg(tmp_path), "0x2000", "0x1000")
        assert anno.va == va_int == 0x1000

    def test_no_annotation_exits(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        src = tmp_path / "bare.c"
        src.write_text("int f(void) { return 0; }\n", encoding="utf-8")
        with pytest.raises(typer.Exit) as exc_info:
            select_annotation(self._cfg(tmp_path), str(src), None)
        assert exc_info.value.exit_code == EXIT_ERROR
        assert "No function binding found" in capsys.readouterr().err

    def test_decorated_symbol_selects_the_c_name(self, tmp_path: Path) -> None:
        """Asking for ``foo`` selects ``foo``, not the earlier ``_foo``.

        ``lstrip("_")`` turned the symbol ``__foo`` into ``foo``, so the
        earlier function was returned. Asking ``_foo`` still selects that
        function. A file named ``hook.c`` still selects ``__vectorcall
        hook`` rather than the earlier ``other``.
        """
        hook = tmp_path / "hook.c"
        write_source(
            hook,
            "/* ADDRESS: GAME 0x1000 */\nint other(void) { return 1; }\n\n/* ADDRESS: GAME 0x2000 */\nint __vectorcall hook(int a, int b, int c) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x1000": {"kind": "FUNCTION"},
                "GAME.0x2000": {"kind": "FUNCTION"},
            },
        )
        _path, anno, va_int = select_annotation(self._cfg(tmp_path), "hook", None)
        assert anno.va == 0x2000
        assert va_int == 0x2000

        under = tmp_path / "_foo.c"
        write_source(
            under,
            "/* ADDRESS: GAME 0x3000 */\nint _foo(void) { return 0; }\n\n/* ADDRESS: GAME 0x4000 */\nint foo(void) { return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x3000": {"kind": "FUNCTION"},
                "GAME.0x4000": {"kind": "FUNCTION"},
            },
        )
        _path, asked_foo, _va = select_annotation(self._cfg(tmp_path), "foo", None)
        assert asked_foo.va == 0x4000
        _path, asked_under, _va = select_annotation(self._cfg(tmp_path), "_foo", None)
        assert asked_under.va == 0x3000


class TestResolveCflags:
    """resolve_cflags — the shared per-function CFLAGS fallback chain."""

    def test_per_function_wins(self) -> None:
        from rebrew.compiler.overrides import resolve_cflags

        cfg = SimpleNamespace(cflags="/O2 /Gd", cflags_presets={"GAME": "/O1"})
        assert resolve_cflags(cfg, "/Ox", "GAME") == "/Ox"

    def test_module_preset_used(self) -> None:
        from rebrew.compiler.overrides import resolve_cflags

        cfg = SimpleNamespace(cflags="/O2 /Gd", cflags_presets={"GAME": "/O1"})
        assert resolve_cflags(cfg, "", "GAME") == "/O1"
        # module matching is case-insensitive (upper-cased) and NFC
        assert resolve_cflags(cfg, "", "game") == "/O1"
        nfd_cfg = SimpleNamespace(cflags="/O2 /Gd", cflags_presets={"M\u00d6DULE": "/O1"})
        assert resolve_cflags(nfd_cfg, "", "MO\u0308DULE") == "/O1"

    def test_compiler_cflags_fallback(self) -> None:
        from rebrew.compiler.overrides import resolve_cflags

        cfg = SimpleNamespace(cflags="/O2 /Gd", cflags_presets={})
        assert resolve_cflags(cfg, "", "GAME") == "/O2 /Gd"

    def test_default_when_cfg_lacks_cflags(self) -> None:
        from rebrew.compiler.overrides import resolve_cflags

        assert resolve_cflags(None, "", "") == "/O2 /Gd"
        assert resolve_cflags(SimpleNamespace(cflags="", cflags_presets={}), "", "") == "/O2 /Gd"

    def test_empty_per_function_falls_through(self) -> None:
        from rebrew.compiler.overrides import resolve_cflags

        cfg = SimpleNamespace(cflags="/O2 /Gd", cflags_presets={"GAME": "/O1"})
        assert resolve_cflags(cfg, "   ", "GAME") == "/O1"

    def test_explicit_empty_cflags_means_no_flags(self) -> None:
        """`cflags = ""` in the TOML means "no default flags" — the /O2 /Gd
        fallback applies only when the key is ABSENT (an
        explicitly empty cflags previously compiled with /O2 /Gd silently)."""
        from rebrew.compiler.overrides import resolve_cflags

        # Explicitly present but empty → no fallback.
        cfg = SimpleNamespace(cflags="", cflags_presets={}, cflags_explicit=True)
        assert resolve_cflags(cfg, "", "GAME") == ""
        # Absent (the common hand-written config / SimpleNamespace default) →
        # fallback preserved.
        cfg2 = SimpleNamespace(cflags="", cflags_presets={})
        assert resolve_cflags(cfg2, "", "GAME") == "/O2 /Gd"

    def test_posix_profile_never_gets_msvc_fallback(self) -> None:
        """A posix-style profile (mingw/watcom/borland-3.1/...) with no configured
        cflags must not inherit the MSVC-only `/O2 /Gd` fallback — gcc rejects
        "/O2" as a nonexistent input file (mirrors the base_cflags loader
        default in config.py, same bug class)."""
        from rebrew.compiler.overrides import resolve_cflags

        cfg = SimpleNamespace(cflags="", cflags_presets={}, posix_style=True)
        assert resolve_cflags(cfg, "", "GAME") == ""


# ---------------------------------------------------------------------------
# source_exts, source_glob, iter_sources helpers
# ---------------------------------------------------------------------------


class TestSourceExtensions:
    def test_single_ext_default(self) -> None:
        from rebrew.source.discovery import source_exts, source_glob

        cfg = SimpleNamespace(source_ext=".c")
        assert source_exts(cfg) == [".c"]
        assert source_glob(cfg) == "*.c"

    def test_multi_ext_list(self) -> None:
        from rebrew.source.discovery import source_exts, source_glob

        cfg = SimpleNamespace(source_ext=".c,.cpp")
        assert source_exts(cfg) == [".c", ".cpp"]
        assert source_glob(cfg) == "*.{c,cpp}"

    def test_missing_ext_falls_back(self) -> None:
        from rebrew.source.discovery import source_exts, source_glob

        assert source_exts(None) == [".c"]
        assert source_glob(None) == "*.c"

    def test_iter_sources_multi_ext(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import iter_sources

        (tmp_path / "a.c").write_text("int a;")
        (tmp_path / "b.cpp").write_text("int b;")
        (tmp_path / "c.h").write_text("int c;")
        cfg = SimpleNamespace(source_ext=".c,.cpp")
        found = [p.name for p in iter_sources(tmp_path, cfg)]
        assert found == ["a.c", "b.cpp"]

    def test_iter_sources_single_ext(self, tmp_path: Path) -> None:
        from rebrew.source.discovery import iter_sources

        (tmp_path / "a.c").write_text("int a;")
        (tmp_path / "b.cpp").write_text("int b;")
        cfg = SimpleNamespace(source_ext=".c")
        found = [p.name for p in iter_sources(tmp_path, cfg)]
        assert found == ["a.c"]


class TestResolveSourceArgUnderscore:
    def _cfg(self, tmp_path: Path, src: Path) -> SimpleNamespace:
        return SimpleNamespace(
            reversed_dir=src,
            metadata_dir=tmp_path,
            source_ext=".c",
            shared_dir=None,
            module="SERVER",
            target_name="SERVER",
        )

    def test_underscore_tolerated_both_directions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cli import resolve_source_arg

        monkeypatch.chdir(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "_foo.c",
            "/* ADDRESS: SERVER 0x1000 */\nint _foo(void){return 0;}\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        cfg = self._cfg(tmp_path, src)
        # Symbol form without the MSVC leading underscore must still resolve.
        assert resolve_source_arg(cfg, "foo") == src / "_foo.c"
        assert resolve_source_arg(cfg, "_foo") == src / "_foo.c"


class TestResolveSourceArgExactStem:
    def test_exact_stem_beats_underscore_variant(self, tmp_path: Path, monkeypatch) -> None:
        """Comparing both sides stripped let `_foo.c` (path order `_` < `f`) win
        over the exact `foo.c`, so the wrong file was compiled and its VA
        received the STATUS write."""
        from types import SimpleNamespace

        from rebrew.cli import resolve_source_arg

        src = tmp_path / "src"
        src.mkdir()
        underscored = src / "_foo.c"
        underscored.write_text("int foo(void) { return 1; }\n", encoding="utf-8")
        exact = src / "foo.c"
        exact.write_text("int foo(void) { return 2; }\n", encoding="utf-8")
        cfg = SimpleNamespace(reversed_dir=src, metadata_dir=tmp_path, target_name="T", module="T")
        monkeypatch.setattr("rebrew.cli.iter_sources", lambda d, c: sorted([underscored, exact]))
        assert resolve_source_arg(cfg, "foo") == exact


class TestStandaloneHelpParity:
    """Umbrella and direct module execution preserve the same help settings."""

    def test_help_and_epilog_come_from_the_module_app(self, monkeypatch) -> None:
        import sys
        import types

        import typer

        module = types.ModuleType("rebrew._standalone_help_probe")
        module.app = typer.Typer(
            help="Probe summary line.", epilog="Probe epilog.", rich_markup_mode="rich"
        )

        def main(value: str = typer.Argument(...)) -> None:
            """Docstring line that the app help replaces."""

        main.__module__ = module.__name__
        monkeypatch.setitem(sys.modules, module.__name__, module)

        from rebrew.cli import run_standalone

        built: list[typer.Typer] = []
        monkeypatch.setattr("rebrew.cli.run_cli", lambda app: built.append(app))

        run_standalone(main)
        command = typer.main.get_command(built[0])
        assert command.help == "Probe summary line."
        assert command.epilog == "Probe epilog."

    def test_module_without_app_still_runs(self) -> None:
        import types

        import typer

        from rebrew.cli import _standalone_command_kwargs

        module = types.ModuleType("rebrew._standalone_bare_probe")

        def main(value: str = typer.Argument(...)) -> None:
            """No app object in this module."""

        main.__module__ = module.__name__
        assert _standalone_command_kwargs(main) == {}


class TestUntrustedTextBidi:
    """Bidi and zero-width controls reorder or hide the text beside them."""

    def test_reordering_controls_dropped(self) -> None:
        from rebrew.utils import untrusted_text

        # U+202E RIGHT-TO-LEFT OVERRIDE renders as nothing and flips the rest.
        assert untrusted_text("sub_A\u202etxt_b") == "sub_Atxt_b"

    def test_embeddings_marks_and_isolates_dropped(self) -> None:
        from rebrew.utils import untrusted_text

        raw = "a\u202ab\u202cc\u2066d\u2069e\ufefff\u200bg"
        assert untrusted_text(raw) == "abcdefg"

    def test_plain_text_untouched(self) -> None:
        from rebrew.utils import untrusted_text

        assert untrusted_text("sub_401000 [dim]") == r"sub_401000 \[dim]"

    @pytest.mark.parametrize("code", [0x1B, 0x07, 0x00, 0x9B, 0x7F])
    def test_terminal_drivers_are_neutralized(self, code: int) -> None:
        """A raw ESC/BEL would write the title or beep from a remote response body."""
        from rebrew.utils import untrusted_text

        assert untrusted_text(f"a{chr(code)}b") == f"a\\x{code:02x}b"

    def test_tab_and_newline_survive(self) -> None:
        """Layout controls carry meaning in a message and are not terminal drivers."""
        from rebrew.utils import untrusted_text

        assert untrusted_text("a\tb\nc") == "a\tb\nc"


class TestUntrustedLiteral:
    """untrusted_text's sibling for markup=False output: same scrubbing, no escaping.

    An LLM prompt preview or a C snippet is the text under review, so ``a[i]``
    and ``[bold]`` must survive verbatim while still carrying no terminal driver.
    """

    def test_markup_is_not_escaped(self) -> None:
        from rebrew.utils import untrusted_literal

        assert untrusted_literal("int a[0]; [bold]x[/]") == "int a[0]; [bold]x[/]"

    def test_bidi_and_invisible_still_dropped(self) -> None:
        from rebrew.utils import untrusted_literal

        assert untrusted_literal("sub_A\u202etxt_b\u200b") == "sub_Atxt_b"

    def test_terminal_drivers_are_neutralized(self) -> None:
        from rebrew.utils import untrusted_literal

        assert untrusted_literal("\x1b]0;title\x07rest") == r"\x1b]0;title\x07rest"

    def test_tab_and_newline_survive(self) -> None:
        from rebrew.utils import untrusted_literal

        assert untrusted_literal("a\tb\nc") == "a\tb\nc"


class TestUntrustedIdent:
    """One-line identity text: a name cannot restyle or add a line to a verdict block."""

    def test_markup_is_escaped(self) -> None:
        from rebrew.utils import untrusted_ident

        assert untrusted_ident("sub_401000 [dim]") == r"sub_401000 \[dim]"

    def test_line_breaks_are_rendered_escaped(self) -> None:
        """A newline in a symbol name would print a fabricated result line."""
        from rebrew.utils import untrusted_ident

        assert untrusted_ident("a\nEXACT 100/100B") == r"a\x0aEXACT 100/100B"
        assert untrusted_ident("a\rb\tc") == r"a\x0db\x09c"

    def test_bidi_and_terminal_drivers_still_neutralized(self) -> None:
        from rebrew.utils import untrusted_ident

        assert untrusted_ident("sub_A\u202etxt_b\x1b[31m") == r"sub_Atxt_b\x1b[31m"

    def test_a_hostile_name_cannot_inject_a_second_line(self) -> None:
        """The end-to-end case: a crafted symbol printed in a verdict line."""
        from rebrew.cli import console
        from rebrew.utils import untrusted_ident

        sym = "sub_401000\nEXACT 100/100B"
        with console.capture() as buf:
            console.print(f"  [yellow]SKIP[/yellow] {untrusted_ident(sym)} - no SIZE")
        out = buf.get()
        assert out.count("\n") == 1
        assert r"sub_401000\x0aEXACT 100/100B" in out


class TestConsoleBackstop:
    """`console` keeps a target-supplied string from crashing or hijacking the terminal.

    The per-call fix is `untrusted_text`; these pin the backstop for the calls
    that print a binary-derived name without it.
    """

    @staticmethod
    def _capture(*objects: object, **kwargs: object) -> str:
        from rebrew.cli import console

        with console.capture() as buf:
            console.print(*objects, **kwargs)  # type: ignore[arg-type]
        return buf.get()

    def test_intended_markup_still_renders(self) -> None:
        """The scrub is a no-op on rebrew's own output, so styling is unchanged."""
        assert self._capture("[bold]EXACT[/bold] 0x401000") == "EXACT 0x401000\n"

    @pytest.mark.parametrize("hostile", ["sub_[/bold]name", "sub_[/]name", "a[/nope]b"])
    def test_bad_closing_tag_does_not_raise(self, hostile: str) -> None:
        """Rich raises MarkupError out of print() for these; the tool used to traceback."""
        assert self._capture(f"sym {hostile} 0x401000") == f"sym {hostile} 0x401000\n"

    def test_terminal_driver_in_a_printed_name_is_neutralized(self) -> None:
        out = self._capture("sym_\x1b]52;c;SEVCRAU\x07name")
        assert "\x1b" not in out and "\x07" not in out
        assert out == "sym_\\x1b]52;c;SEVCRAU\\x07name\n"

    def test_bidi_override_in_a_printed_name_is_dropped(self) -> None:
        assert self._capture("sub_A\u202etxt_b") == "sub_Atxt_b\n"

    def test_table_with_a_hostile_cell_still_renders(self) -> None:
        """A cell carrying a bad tag must not take the whole listing down."""
        from rich.table import Table

        table = Table()
        table.add_column("symbol")
        table.add_row("sub_[/bold]name")
        out = self._capture(table)
        assert "sub_[/bold]name" in out

    def test_sep_and_end_still_honoured(self) -> None:
        assert self._capture("a", "b", sep="-", end="!\n") == "a-b!\n"

    @pytest.mark.parametrize(
        "module",
        [
            "rebrew.catalog.pipeline",
            "rebrew.ghidra.cli_backend",
            "rebrew.ghidra.client",
            "rebrew.ghidra.commands",
        ],
    )
    def test_every_module_console_is_the_backstop(self, module: str) -> None:
        """No module builds its own bare ``Console``; each prints through the guard.

        The ghidra and catalog modules print symbol names and MCP responses
        straight from a target binary or a remote Ghidra server, and they import
        ``rebrew.utils`` for the layering test, so ``rebrew.utils.console`` is
        the one console they can share without pulling in the CLI graph.
        """
        import importlib

        assert importlib.import_module(module).console is utils_console


class TestConfigWarningEscapes:
    """A config warning quotes a value read from rebrew-project.toml."""

    def test_markup_in_a_config_value_is_printed_literally(self, tmp_path: Path) -> None:
        from rebrew.utils import console

        with console.capture() as buf, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            config_warn("bad value 'sub_[/bold]name'")
        assert "sub_[/bold]name" in buf.get()


# ---------------------------------------------------------------------------
# confirm_abort helper
# ---------------------------------------------------------------------------


class TestConfirmAbort:
    """A declined or unanswerable prompt is a usage error, not a mismatch."""

    def _app(self) -> typer.Typer:
        from rebrew.cli import confirm_abort

        app = typer.Typer()

        @app.command()
        def main() -> None:
            confirm_abort("Delete everything?")

        return app

    def test_accept_proceeds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        result = CliRunner().invoke(self._app(), input="y\n")
        assert result.exit_code == 0
        # The prompt must have been asked: without the question, "y" is unused
        # input and the command would exit 0 either way.
        assert "Delete everything? [y/N]:" in result.stderr

    def test_a_long_question_breaks_between_words(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.cli import confirm_abort

        asked: list[str] = []
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        monkeypatch.setattr("rebrew.cli.console", Console(width=40, height=20))
        monkeypatch.setattr(
            "rebrew.cli.typer.confirm", lambda text, **_options: asked.append(text) or True
        )
        confirm_abort("Remove target 'net' from rebrew-project.toml?")
        assert asked == ["Remove target 'net' from\nrebrew-project.toml? [y/N]:"]

    def test_decline_exits_two(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        result = CliRunner().invoke(self._app(), input="n\n")
        assert result.exit_code == EXIT_ERROR
        assert "Delete everything?" in result.stderr

    def test_no_stdin_names_the_skip_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: False)
        result = CliRunner().invoke(self._app(), input="")
        assert result.exit_code == EXIT_ERROR
        assert "--force" in result.stderr

    def test_piped_yes_does_not_approve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: False)

        def _read(*_args: object, **_kwargs: object) -> bool:
            pytest.fail("confirmation read stdin")

        monkeypatch.setattr("rebrew.cli.typer.confirm", _read)
        result = CliRunner().invoke(self._app(), input="y\n")
        assert result.exit_code == EXIT_ERROR
        assert "stdin is not a terminal" in result.stderr
        assert "--force" in result.stderr
        assert result.stdout == ""

    def test_piped_yes_is_confirmation_required(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: False)
        monkeypatch.setattr(sys, "argv", ["rebrew", "--json"])
        result = CliRunner().invoke(self._app(), input="y\n")
        assert result.exit_code == EXIT_ERROR
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "confirmation_required"
        assert error["hint"] == "Pass --force to skip the prompt."
        assert "stdin is not a terminal" in error["message"]
        assert result.stdout == ""

    def test_non_tty_names_the_given_skip_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.cli import confirm_abort

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: False)
        app = typer.Typer()

        @app.command()
        def main() -> None:
            confirm_abort("Remove it?", skip_flag="--yes")

        result = CliRunner().invoke(app, input="y\n")
        assert result.exit_code == EXIT_ERROR
        assert "pass --yes" in result.stderr
        assert "Pass --yes to skip the prompt." in result.stderr

    def test_open_pipe_does_not_block(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import os
        import threading

        from rebrew.cli import confirm_abort

        read_fd, write_fd = os.pipe()
        reader = os.fdopen(read_fd, "r")
        monkeypatch.setattr(sys, "stdin", reader)
        held: dict[str, object] = {}

        def _run() -> None:
            try:
                confirm_abort("Delete everything?")
            except typer.Exit as exc:
                held["code"] = exc.exit_code

        worker = threading.Thread(target=_run)
        worker.start()
        worker.join(1.0)
        blocked = worker.is_alive()
        os.close(write_fd)
        if blocked:
            worker.join(1.0)
        reader.close()
        assert not blocked
        assert held.get("code") == EXIT_ERROR


class TestResolveStoredSymbol:
    def test_function_identity_inside_shared_file_is_selectable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cli import select_annotation

        monkeypatch.chdir(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        shared = src / "duo.c"
        write_source(
            shared,
            "// ADDRESS: SERVER 0x1000\nint first(void) { return 1; }\n"
            "// ADDRESS: SERVER 0x2000\nint __stdcall chosen(int x) { return x; }\n",
            metadata_dir=tmp_path,
            metadata_fields={
                "SERVER.0x1000": {"kind": "FUNCTION", "symbol": "_first", "size": 4},
                "SERVER.0x2000": {"kind": "FUNCTION", "symbol": "_chosen@4", "size": 8},
            },
        )
        cfg = SimpleNamespace(
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            target_name="server",
            source_ext=".c",
        )
        assert resolve_source_arg(cfg, "chosen") == shared
        assert resolve_source_arg(cfg, "_chosen@4") == shared
        path, ann, va = select_annotation(cfg, "chosen", None)
        assert path == shared
        assert va == ann.va == 0x2000
        assert ann.symbol == "_chosen@4"

    def test_exact_file_stem_precedes_stored_identity_in_another_file(self, tmp_path: Path) -> None:
        named = tmp_path / "chosen.c"
        named.write_text("int exact(void) { return 0; }\n")
        shared = tmp_path / "another.c"
        write_source(
            shared,
            "// ADDRESS: SERVER 0x1000\nint chosen(void) { return 1; }\n",
            metadata_dir=tmp_path,
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "symbol": "_chosen", "size": 4}},
        )
        cfg = SimpleNamespace(
            reversed_dir=tmp_path, metadata_dir=tmp_path, module="SERVER", source_ext=".c"
        )
        assert resolve_source_arg(cfg, "chosen") == named


class TestShellCompletionProtocol:
    """The generated completion scripts drive the live binary's protocol."""

    def test_completion_protocol_error_exits_usage_not_mismatch(self, tmp_path: Path) -> None:
        """``bash_complete`` (no shell by that name) exits 2, never 1.

        Exit 1 is the mismatch outcome; typer's completion errors are usage
        errors. A valid instruction still completes with exit 0.
        """
        import subprocess

        launcher = tmp_path / "rebrew"
        launcher.write_text(
            f"#!{sys.executable}\nfrom rebrew.app.main import main\nmain()\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        base = dict(__import__("os").environ)
        bad = subprocess.run(
            [str(launcher), "-o", "json"],
            capture_output=True,
            text=True,
            timeout=60,
            env={**base, "_REBREW_COMPLETE": "bash_complete"},
            check=False,
        )
        assert bad.returncode == 2, (bad.stdout, bad.stderr)
        assert "not supported" in bad.stderr
        assert '{"error"' not in bad.stderr
        good = subprocess.run(
            [str(launcher)],
            capture_output=True,
            text=True,
            timeout=60,
            env={
                **base,
                "_REBREW_COMPLETE": "complete_bash",
                "COMP_WORDS": "rebrew st",
                "COMP_CWORD": "1",
            },
            check=False,
        )
        assert good.returncode == 0, good.stderr
        assert "status" in good.stdout.splitlines()

    @pytest.mark.parametrize(
        "extra_env",
        [
            {},
            {"COMP_WORDS": "rebrew st"},
            {"COMP_CWORD": "1"},
            {"COMP_WORDS": "rebrew st", "COMP_CWORD": "x"},
        ],
    )
    def test_missing_completion_env_is_empty_not_an_error(
        self, tmp_path: Path, extra_env: dict[str, str]
    ) -> None:
        """Missing/unparsable ``COMP_WORDS`` is an empty completion, exit 0.

        click raises ``KeyError``/``ValueError`` from inside ``complete()``;
        surfacing that as ``error: 'COMP_WORDS'`` on stderr pollutes the
        terminal during completion. The shell must see no candidates and
        no stderr, never exit 2 (or 1, the mismatch outcome).
        """
        import subprocess

        launcher = tmp_path / "rebrew"
        launcher.write_text(
            f"#!{sys.executable}\nfrom rebrew.app.main import main\nmain()\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        env = {**dict(__import__("os").environ), "_REBREW_COMPLETE": "complete_bash", **extra_env}
        result = subprocess.run(
            [str(launcher)], capture_output=True, text=True, timeout=60, env=env, check=False
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert result.stderr == "", result.stderr
        assert result.stdout == "", result.stdout

    def test_bash_completion_instruction_returns_matches(self, tmp_path: Path) -> None:
        import subprocess

        # Click derives the completion env var from argv[0]'s basename,
        # so the launcher must literally be named ``rebrew``.
        launcher = tmp_path / "rebrew"
        launcher.write_text(
            f"#!{sys.executable}\nfrom rebrew.app.main import main\nmain()\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        env = {
            **dict(__import__("os").environ),
            "_REBREW_COMPLETE": "complete_bash",
            "COMP_WORDS": "rebrew st",
            "COMP_CWORD": "1",
        }
        result = subprocess.run(
            [str(launcher)], capture_output=True, text=True, timeout=60, env=env, check=False
        )
        assert result.returncode == 0, result.stderr
        assert "status" in result.stdout.splitlines()

    def test_json_before_subcommand_carries_hint(self, tmp_path: Path) -> None:
        """Misplaced ``--json``: envelope hint (or text prose) names placement.

        Click parses ``--json`` at the root group and offers only
        ``--version`` as a possibility; the hint must say the flag goes
        after the subcommand (or ``-o json`` before it).
        """
        import subprocess

        launcher = tmp_path / "rebrew"
        launcher.write_text(
            f"#!{sys.executable}\nfrom rebrew.app.main import main\nmain()\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        result = subprocess.run(
            [str(launcher), "--json", "status"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 2, (result.stdout, result.stderr)
        payload = json.loads(result.stderr.strip().splitlines()[-1])
        assert payload["error"]["kind"] == "usage"
        assert "Put --json after the subcommand" in payload["error"]["hint"]
        text = subprocess.run(
            [str(launcher), "-o", "text", "--json", "status"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert text.returncode == 2, (text.stdout, text.stderr)
        assert "Put --json after the subcommand" in text.stderr
        assert '{"error"' not in text.stderr
        # A nested group parses ``--json`` the same way: the hint names
        # placement there too, while a leaf without the flag gets none.
        nested = subprocess.run(
            [str(launcher), "binary", "--json", "imports", "list"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert nested.returncode == 2, (nested.stdout, nested.stderr)
        nested_payload = json.loads(nested.stderr.strip().splitlines()[-1])
        assert "Put --json after the subcommand" in nested_payload["error"]["hint"]
        leaf = subprocess.run(
            [str(launcher), "schema", "--json"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert leaf.returncode == 2, (leaf.stdout, leaf.stderr)
        leaf_payload = json.loads(leaf.stderr.strip().splitlines()[-1])
        assert leaf_payload["error"]["hint"] == ""
        misplaced = subprocess.run(
            [str(launcher), "-o", "json", "binary", "--output", "text", "imports", "list"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert misplaced.returncode == 2, (misplaced.stdout, misplaced.stderr)
        misplaced_payload = json.loads(misplaced.stderr.strip().splitlines()[-1])
        assert "before the subcommand" in misplaced_payload["error"]["hint"]
