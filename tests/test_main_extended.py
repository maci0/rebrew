"""Tests for rebrew app/main.py — umbrella CLI registration, logging levels, error paths."""

import json

import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

import rebrew.app.main as main_mod
import rebrew.cli as cli_mod
from rebrew.app.plugin import make_stub_app, make_stub_command
from rebrew.cli import EXIT_ERROR

_real_basic_config = cli_mod.logging.basicConfig


@pytest.fixture
def full_app_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    """Route main() to the module's ``app``: an empty argv (an xdist worker's) takes the root-help fast path."""
    monkeypatch.setattr("sys.argv", ["rebrew", "no-such-command"])


class TestVerbosity:
    def _invoke(self, args: list[str]) -> object:
        levels: list[int] = []
        kwargs_seen: list[dict[str, object]] = []

        def _basicConfig(fmt="", level=0, **kw):
            levels.append(level)
            kwargs_seen.append(kw)

        # The level is computed in rebrew.cli, which records the flags in
        # process-wide state so a group's copy and a subcommand's agree; clear
        # it so each assertion starts from the default.
        cli_mod.reset_verbosity()
        cli_mod.logging.basicConfig = _basicConfig
        try:
            result = CliRunner().invoke(main_mod.app, args)
            return result, levels, kwargs_seen
        finally:
            # restore the real basicConfig (captured before stubbing)
            cli_mod.logging.basicConfig = _real_basic_config

    def test_default_warning(self) -> None:
        result, levels, _kwargs = self._invoke(["skills", "list"])
        assert levels == [cli_mod.logging.WARNING]

    def test_quiet(self) -> None:
        result, levels, _kwargs = self._invoke(["-q", "skills", "list"])
        assert levels == [cli_mod.logging.WARNING]

    def test_verbose_once(self) -> None:
        result, levels, _kwargs = self._invoke(["-v", "skills", "list"])
        assert levels == [cli_mod.logging.INFO]

    def test_verbose_twice(self) -> None:
        result, levels, _kwargs = self._invoke(["-vv", "skills", "list"])
        assert levels == [cli_mod.logging.DEBUG]

    def test_asctime_labeled_utc(self) -> None:
        _result, _levels, kwargs_seen = self._invoke(["skills", "list"])
        assert kwargs_seen
        assert kwargs_seen[0].get("datefmt") == "%Y-%m-%d %H:%M:%S UTC"

    def test_log_lines_redact_personal_data(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Root handler installed by configure_logging drops home paths/emails."""
        import logging

        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        saved_basic = logging.basicConfig
        root.handlers.clear()
        try:
            cli_mod.reset_verbosity()
            cli_mod.configure_logging(0)
            logging.getLogger("rebrew.test").warning(
                "failed at /home/alice/proj/src/f.c john@example.com https://x/p?token=secret"
            )
            out = capsys.readouterr().err
            assert "alice" not in out
            assert "john@" not in out
            assert "token=secret" not in out
            assert "/proj/src/f.c" in out
        finally:
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            logging.basicConfig = saved_basic

    @pytest.mark.parametrize("foreign", [False, True])
    def test_a_flag_after_the_command_changes_the_level(self, foreign: bool) -> None:
        """`rebrew verify -v` logs like `rebrew -v verify`; another program's root is left."""
        import logging

        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        root.handlers[:] = [logging.NullHandler()] if foreign else []
        root.setLevel(logging.ERROR)
        try:
            cli_mod.reset_verbosity()
            cli_mod.configure_logging()
            cli_mod.configure_logging(1)
            assert root.level == (logging.ERROR if foreign else logging.INFO)
        finally:
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            cli_mod.reset_verbosity()

    def test_terminal_log_lines_read_like_warnings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A terminal shows the message; the stamp and the traceback stay in retained logs."""
        import io
        import logging

        from rich.console import Console

        from rebrew import cli_logging

        buffer = io.StringIO()
        monkeypatch.setattr(
            cli_logging,
            "console",
            Console(file=buffer, force_terminal=True, color_system=None, width=200),
        )
        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        root.handlers.clear()
        try:
            cli_mod.reset_verbosity()
            cli_mod.configure_logging(0)
            try:
                raise ValueError("bad [section]")
            except ValueError:
                logging.getLogger("rebrew.test").warning(
                    "%s failed for /home/alice/f.c", "probe", exc_info=True
                )
            cli_mod.configure_logging(1)
            logging.getLogger("rebrew.test").setLevel(logging.INFO)
            root.setLevel(logging.INFO)
            logging.getLogger("rebrew.test").info("three files")
        finally:
            logging.getLogger("rebrew.test").setLevel(logging.NOTSET)
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            cli_mod.reset_verbosity()
        first, second = buffer.getvalue().splitlines()
        assert first.startswith("warning: probe failed for ")
        assert first.endswith("(ValueError: bad [section])")
        assert "alice" not in first and "UTC" not in first
        assert second == "info: rebrew.test: three files"

    def test_log_lines_carry_trace_id_inside_a_span(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A library warning during a traced command pivots to its span.

        The child command's root handler is the only handler that lines
        reach; without the id they join the trace by timestamp alone.
        """
        import logging

        from rebrew import telemetry

        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        saved_basic = logging.basicConfig
        root.handlers.clear()
        try:
            cli_mod.reset_verbosity()
            cli_mod.configure_logging(0)
            with telemetry.span("cmd") as opened:
                logging.getLogger("rebrew.test").warning("inside span")
            logging.getLogger("rebrew.test").warning("outside span")
            out = capsys.readouterr().err
            assert f"trace_id={opened.trace_id}" in out
            assert out.count("trace_id=") == 1
        finally:
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            logging.basicConfig = saved_basic

    def test_warning_lines_redact_personal_data(self, capsys: pytest.CaptureFixture[str]) -> None:
        """``warnings.warn`` egress redacts like log lines, not verbatim stderr."""
        import logging
        import warnings

        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        saved_showwarning = warnings.showwarning
        root.handlers.clear()
        try:
            cli_mod.reset_verbosity()
            cli_mod.configure_logging(0)
            with warnings.catch_warnings():
                warnings.simplefilter("always")
                warnings.warn(
                    "failed at /home/alice/proj/src/f.c john@example.com "
                    "https://x/p?token=secret\nforged line",
                    stacklevel=2,
                )
            out = capsys.readouterr().err
            assert "alice" not in out
            assert "john@" not in out
            assert "token=secret" not in out
            assert "/proj/src/f.c" in out
            assert "\nforged line" not in out
            assert "\\x0a" in out
        finally:
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            warnings.showwarning = saved_showwarning

    def test_a_warning_at_a_terminal_is_one_warning_line(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No file, line number or class name: those stay in redirected output and under -v."""
        import io
        import logging
        import warnings

        from rich.console import Console

        from rebrew import cli_logging

        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        saved_showwarning = warnings.showwarning
        buffer = io.StringIO()
        monkeypatch.setattr(
            cli_logging,
            "console",
            Console(file=buffer, force_terminal=True, color_system=None, width=200),
        )
        root.handlers.clear()
        try:
            for verbose, start in ((0, "warning: m2c failed"), (1, "warning: ")):
                buffer.seek(0)
                buffer.truncate()
                cli_mod.reset_verbosity()
                cli_mod.configure_logging(verbose)
                with warnings.catch_warnings():
                    warnings.simplefilter("always")
                    warnings.warn("m2c failed decompiling 0x00401000: exit 1", stacklevel=1)
                printed = buffer.getvalue()
                assert printed.startswith(start)
                assert "UserWarning" not in printed
                assert ("test_main_extended.py:" in printed) is bool(verbose)
        finally:
            cli_mod.reset_verbosity()
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            warnings.showwarning = saved_showwarning

    def test_log_lines_escape_forged_newlines(self, capsys: pytest.CaptureFixture[str]) -> None:
        """A newline/ESC in a warning argument cannot forge a second log line."""
        import logging

        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        saved_basic = logging.basicConfig
        root.handlers.clear()
        try:
            cli_mod.reset_verbosity()
            cli_mod.configure_logging(0)
            logging.getLogger("rebrew.test").warning(
                "failed for %s", "/tmp/x\n2026 INFO forged\x1b[31m"
            )
            out = capsys.readouterr().err
            assert out.count("\n") == 1
            assert "\\x0a" in out
            assert "\x1b" not in out
        finally:
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            logging.basicConfig = saved_basic


class TestStubRegistration:
    def test_stub_cmd_reports_error(self) -> None:
        console = Console(record=True, width=200)
        stub = make_stub_command("rebrew.nope", ImportError("no module"), console)
        with pytest.raises(typer.Exit) as exc, console.capture() as cap:
            stub()
        assert exc.value.exit_code == EXIT_ERROR
        assert "could not load 'rebrew.nope': no module" in cap.get()

    def test_stub_app_reports_error(self) -> None:
        stub = make_stub_app("rebrew.nope", ImportError("no module"), Console(stderr=True))
        result = CliRunner().invoke(stub, [])
        assert result.exit_code == EXIT_ERROR
        assert "could not load" in result.output

    def test_stub_cmd_escapes_markup(self) -> None:
        """Raw exception text is markup-escaped: a `[bold]` in the error
        must render literally, never as Rich formatting."""
        console = Console(record=True, width=200)
        stub = make_stub_command("rebrew.[bold]evil", ImportError("[red]boom"), console)
        with pytest.raises(typer.Exit), console.capture() as cap:
            stub()
        assert "[bold]evil" in cap.get()
        assert "[red]boom" in cap.get()


@pytest.mark.usefixtures("full_app_argv")
class TestMainEntry:
    def test_value_error_handled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class _BoomApp:
            def __call__(self, *a: object, **k: object) -> None:
                raise ValueError("bad target")

        monkeypatch.setattr(main_mod, "app", _BoomApp())
        # main() must exit cleanly (SystemExit, not an uncaught typer.Exit
        # that would print a traceback and exit 1).
        with pytest.raises(SystemExit) as exc:
            main_mod.main()
        assert exc.value.code == EXIT_ERROR

    def test_keyboard_interrupt_exit_130(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class _InterruptApp:
            def __call__(self, *a: object, **k: object) -> None:
                raise KeyboardInterrupt

        monkeypatch.setattr(main_mod, "app", _InterruptApp())
        with pytest.raises(SystemExit) as exc:
            main_mod.main()
        assert exc.value.code == 130


@pytest.mark.usefixtures("full_app_argv")
class TestMainEntryExitPaths:
    def test_typer_exit_from_subcommand_keeps_code(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """error_exit() raises typer.Exit OUTSIDE click's handler (plain
        entry functions); it must become SystemExit with the code the caller
        chose, not a traceback."""
        import typer

        from rebrew.cli import EXIT_MISMATCH

        class _ExitApp:
            def __call__(self, *a: object, **k: object) -> None:
                raise typer.Exit(code=EXIT_MISMATCH)

        monkeypatch.setattr(main_mod, "app", _ExitApp())
        with pytest.raises(SystemExit) as exc:
            main_mod.main()
        assert exc.value.code == EXIT_MISMATCH


class TestSanitizeColumnsEnv:
    """A forged COLUMNS must not crash Rich help rendering."""

    @pytest.mark.parametrize(
        ("raw", "kept"),
        [
            ("80", True),
            ("10000", True),
            ("10001", False),
            ("99999999999999999999", False),
            ("0", False),
            ("abc", False),
        ],
    )
    def test_sanitize(self, monkeypatch: pytest.MonkeyPatch, raw: str, kept: bool) -> None:
        import os

        monkeypatch.setenv("COLUMNS", raw)
        cli_mod.sanitize_columns_env()
        assert ("COLUMNS" in os.environ) is kept


class TestArgvFormatChoice:
    """Eager callbacks see the same last-root-option rule as normal parsing."""

    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            (["-o", "text", "-o", "json", "--version"], "json"),
            (["-o", "json", "--output=text", "--version"], "text"),
            (["-ojson", "-otext", "--version"], "text"),
            (["-otext", "-ojson", "--version"], "json"),
            (["-o=json", "--version"], "json"),
            (["-o", "text", "-o=json", "--version"], "json"),
            (["-o=json", "-o", "text", "--version"], "text"),
            (["-o", "text", "--json", "--version"], "text"),
            (["-o", "json", "-o", "auto", "--json", "--version"], "auto"),
            (["--output", "json", "status", "-o", "text"], "json"),
            (["--", "--output", "json"], None),
        ],
    )
    def test_root_format_choice(self, argv: list[str], expected: str | None) -> None:
        from rebrew.cli import argv_format_choice

        assert argv_format_choice(argv) == expected

    @pytest.mark.parametrize(
        ("argv", "json_output"),
        [
            (["-o", "text", "-o", "json", "--version"], True),
            (["-o", "json", "-o", "text", "--version"], False),
        ],
    )
    def test_version_honors_the_last_root_format(
        self, monkeypatch: pytest.MonkeyPatch, argv: list[str], json_output: bool
    ) -> None:
        monkeypatch.setattr("sys.argv", ["rebrew", *argv])
        result = CliRunner().invoke(main_mod.app, argv)
        assert result.exit_code == 0, result.output
        if json_output:
            assert json.loads(result.stdout)["name"] == "rebrew"
        else:
            assert result.stdout.startswith("rebrew ")


class TestJsonRequested:
    """_json_requested must match the EXACT --json token.  A substring scan
    matches any argument containing the literal, so a file named x--json.c or
    --cflags "--json" would wrongly switch the error envelope to JSON mode."""

    def test_exact_json_matches(self) -> None:
        from rebrew.cli import _json_requested

        assert _json_requested(["rebrew", "test", "f.c", "--json"])
        # --json takes no value; click rejects --json=<anything> before the
        # command runs, so no such spelling may select JSON error output
        # (accepting only --json=true made the same error print two ways).
        assert not _json_requested(["rebrew", "test", "--json=true"])
        assert not _json_requested(["rebrew", "test", "--json=false"])
        assert not _json_requested(["rebrew", "test", "--json=1"])

    def test_substring_does_not_match(self) -> None:
        from rebrew.cli import _json_requested

        assert not _json_requested(["rebrew", "test", "x--json.c"])
        # A VALUE containing "--json" (e.g. --cflags "--json") is one token
        # and must not match; the old substring scan matched it.
        assert not _json_requested(["rebrew", "match", "--cflags=--json"])
        assert not _json_requested([])

    def test_separate_option_value_is_not_a_format_flag(self) -> None:
        from typer.testing import CliRunner

        from rebrew.cli import error_exit

        probe = typer.Typer()

        @probe.command()
        def command(
            cflags: str = typer.Option(..., "--cflags"),
            json_output: bool = typer.Option(False, "--json"),
        ) -> None:
            del cflags, json_output
            error_exit("bad input")

        result = CliRunner().invoke(probe, ["--cflags", "--json"])
        assert result.exit_code == 2
        assert "bad input" in result.stderr
        assert '"error"' not in result.stderr

    def test_root_json_wins_over_a_json_looking_option_value(self) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        result = CliRunner().invoke(
            app, ["-o", "json", "test", "--cflags", "--json", "--invalid-option"]
        )
        assert result.exit_code == 2
        # The unknown option triggers a Click UsageError after --cflags consumes --json.
        assert json.loads(result.stderr.strip().splitlines()[-1])["error"]["kind"] == "usage"

    def test_usage_error_does_not_append_a_json_envelope(self) -> None:
        import subprocess
        import sys

        result = subprocess.run(
            [sys.executable, "-m", "rebrew.app.main", "test", "--cflags", "--json", "--bad-flag"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert result.returncode == 2
        assert "No such option: --bad-flag" in result.stderr
        assert '"error"' not in result.stderr

    def test_json_value_spellings_report_usage_in_text(self) -> None:
        """Every --json=<value> spelling is the same usage error in text.

        Counting only --json=true as JSON selected a JSON envelope for that
        one rejected spelling while --json=false/=1 reported text.
        """
        import subprocess
        import sys

        for spelling in ("--json=true", "--json=false", "--json=1"):
            result = subprocess.run(
                [sys.executable, "-m", "rebrew.app.main", "status", spelling],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            assert result.returncode == 2, spelling
            assert "does not take a value" in result.stderr, spelling
            assert '"error"' not in result.stderr, spelling

    def test_root_help_offers_no_broken_completion_flags(self) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        result = CliRunner().invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "--show-completion" not in result.stdout
        assert "--install-completion" not in result.stdout
