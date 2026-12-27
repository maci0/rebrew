"""Tests for app/main.py — the umbrella rebrew CLI."""

lazy from pathlib import Path

import pytest
from typer.testing import CliRunner

from rebrew.app.main import app

runner = CliRunner()


class TestUmbrellaCli:
    def test_version(self) -> None:
        r = runner.invoke(app, ["--version"])
        assert r.exit_code == 0
        assert "rebrew " in r.output

    def test_version_matches_module(self) -> None:
        """--version must agree with the module's __version__ (single source
        of truth — drift means a stale wheel/egg-info in the environment)."""
        from rebrew import __version__

        r = runner.invoke(app, ["--version"])
        assert r.exit_code == 0
        assert __version__ in r.output

    def test_version_names_build_mode(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The version line names the build mode (-O strips asserts repo-wide)."""
        import json
        import sys

        expected = "optimized" if sys.flags.optimize else "standard"
        r = runner.invoke(app, ["--version"])
        assert r.exit_code == 0
        assert f"[{expected}]" in r.output
        # JSON mode keys off sys.argv, which CliRunner does not rewrite.
        monkeypatch.setattr(sys, "argv", ["rebrew", "-o", "json", "--version"])
        r = runner.invoke(app, ["-o", "json", "--version"])
        assert r.exit_code == 0
        assert json.loads(r.stdout)["build_mode"] == expected

    def test_help_lists_command_panels(self) -> None:
        r = runner.invoke(app, ["--help"])
        assert r.exit_code == 0
        for cmd in (
            "test",
            "verify",
            "similarity",
            "diagnose",
            "coverage",
            "cfg",
            "cache",
            "skills",
        ):
            assert cmd in r.output

    def test_quiet_help_describes_log_level(self) -> None:
        """Global --quiet cancels --verbose. It does not hide command output."""
        r = runner.invoke(app, ["--help"])
        assert r.exit_code == 0
        assert "Cancel --verbose" in r.output
        assert "Suppress non-essential output" not in r.output

    def test_help_groups_panels(self) -> None:
        r = runner.invoke(app, ["--help"])
        assert r.exit_code == 0
        for panel in ("Project setup", "Development", "Analysis", "Matching", "Export and sync"):
            assert panel in r.output

    def test_unknown_command_fails(self) -> None:
        r = runner.invoke(app, ["definitely-not-a-command"])
        # Usage errors are exit 2 (see test_unknown_command_with_help...);
        # ``!= 0`` also passes exit 1, so a handler change collapsing
        # unknown-command into a generic failure went unnoticed here.
        assert r.exit_code == 2, r.output
        assert "No such command" in r.output
        assert "definitely-not-a-command" in r.output

    def test_unknown_command_with_help_is_a_usage_error(self) -> None:
        """``rebrew stats --help`` must not exit 0 showing root help."""
        r = runner.invoke(app, ["stats", "--help"])
        assert r.exit_code == 2
        assert r.stdout == ""
        assert "No such command 'stats'. Did you mean 'status'?" in r.stderr
        nested = runner.invoke(app, ["cache", "badcmd", "--help"])
        assert nested.exit_code == 2
        assert "No such command 'badcmd'." in nested.stderr
        # Help still wins over bad options on a real command.
        assert runner.invoke(app, ["status", "--bad", "--help"]).exit_code == 0

    @pytest.mark.parametrize(
        ("prefix", "expected_json"),
        [
            (["-o", "json"], True),
            (["-o", "text"], False),
            ([], False),
        ],
    )
    def test_nested_unknown_command_with_help_honors_output_format(
        self,
        prefix: list[str],
        expected_json: bool,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A nested unknown command before ``--help`` renders in the format
        selected before the subcommand: one JSON line, never text usage
        plus a bogus envelope, and never JSON under ``-o text``."""
        import json
        import sys

        from rebrew.app.main import main

        for route in (["binary", "bogus"], ["binary", "asm", "bogus"]):
            monkeypatch.setattr(sys, "argv", ["rebrew", *prefix, *route, "--help"])
            with pytest.raises(SystemExit) as exited:
                main()
            assert exited.value.code == 2, route
            captured = capsys.readouterr()
            assert captured.out == "", route
            if expected_json:
                lines = captured.err.strip().splitlines()
                assert len(lines) == 1, (route, captured.err)
                payload = json.loads(lines[0])
                assert payload["error"]["kind"] == "usage"
                assert "No such command 'bogus'." in payload["error"]["message"]
            else:
                assert "No such command 'bogus'." in captured.err
                assert '"error"' not in captured.err

    def test_missing_option_argument_names_its_command(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """``Option '--x' requires an argument`` carries its Usage/Try lines.

        Click raises that error ctx-less after popping its context stack;
        the rich formatter must still name the innermost command.
        """
        import sys

        from rebrew.app.main import main

        for prefix, expected_json in (([], False), (["-o", "json"], True)):
            monkeypatch.setattr(
                sys, "argv", ["rebrew", *prefix, "binary", "asm", "show", "--format"]
            )
            with pytest.raises(SystemExit) as exited:
                main()
            assert exited.value.code == 2
            captured = capsys.readouterr()
            assert captured.out == ""
            if expected_json:
                assert '"kind":"usage"' in captured.err
                assert "Option '--format' requires an argument." in captured.err
            else:
                assert "binary asm show [OPTIONS] [va]" in captured.err
                assert "binary asm show --help" in captured.err
                assert "Option '--format' requires an argument." in captured.err

    def test_no_input_after_subcommand_is_accepted(self) -> None:
        """Global options parse after the subcommand too (like --no-color)."""
        r = runner.invoke(app, ["status", "--no-input", "--help"])
        assert r.exit_code == 0
        assert "--no-input" in r.stdout

    def test_no_args_shows_root_help(self) -> None:
        r = runner.invoke(app, [])
        assert r.exit_code == 0
        assert r.stdout == runner.invoke(app, ["--help"]).stdout

    @pytest.mark.parametrize(
        "args",
        [
            [],
            ["-v"],
            ["-o", "text"],
            ["-q"],
            ["-vq"],
            ["-qv"],
            ["-qq"],
        ],
    )
    def test_only_global_options_shows_root_help(self, args: list[str]) -> None:
        r = runner.invoke(app, args)
        assert r.exit_code == 0
        assert r.stderr == ""
        assert r.stdout == runner.invoke(app, ["--help"]).stdout

    @pytest.mark.parametrize(
        "args",
        [
            ["-o", "json"],
            ["-vo", "json"],
            ["-vojson"],
        ],
    )
    def test_only_global_options_json_is_missing_command(self, args: list[str]) -> None:
        """``-o json`` alone mirrors a bare group: usage envelope, exit 2."""
        r = runner.invoke(app, args)
        assert r.exit_code == 2
        assert r.stdout == ""
        assert '"kind":"usage"' in r.stderr
        assert "Missing command" in r.stderr

    def test_invalid_output_format_without_command_is_usage_error(self) -> None:
        r = runner.invoke(app, ["-o", "yaml"])
        assert r.exit_code == 2
        assert r.stdout == ""

    @pytest.mark.parametrize(
        "args",
        [["source", "-vq"], ["source", "-qq"], ["binary", "-vq"]],
    )
    def test_bundled_globals_on_bare_group_show_group_help(self, args: list[str]) -> None:
        r = runner.invoke(app, args)
        assert r.exit_code == 0
        assert r.stderr == ""
        assert r.stdout == runner.invoke(app, [*args[:1], "--help"]).stdout

    @pytest.mark.parametrize(
        "argv",
        [
            ["-vo", "json", "status", "--help"],
            ["-vo", "bogus", "status", "--help"],
            ["-vobogus", "status", "--help"],
        ],
    )
    def test_bundled_output_before_command_help(self, argv: list[str]) -> None:
        """A bundled root ``-o`` routes help like ``-o`` and still validates."""
        r = runner.invoke(app, argv)
        if "bogus" in argv or "-vobogus" in argv:
            assert r.exit_code == 2
            assert r.stdout == ""
        else:
            assert r.exit_code == 0
            assert r.stdout == runner.invoke(app, ["status", "--help"]).stdout

    @pytest.mark.parametrize("globals_", [[], ["-o", "json"]])
    def test_help_route_matches_nested_flag(self, globals_: list[str]) -> None:
        result = runner.invoke(app, [*globals_, "help", "binary", "ne-compare"])
        assert result.exit_code == 0
        assert result.stdout == runner.invoke(app, ["binary", "ne-compare", "--help"]).stdout
        missing = runner.invoke(app, ["help", "binary", "missing"])
        assert missing.exit_code == 2
        assert "No such command 'binary missing'" in missing.stderr
        # The usage line names the deepest resolved group, not the root.
        assert " binary [OPTIONS]" in missing.stderr

    @pytest.mark.parametrize("flag", [["--help"], ["-h"]])
    def test_help_route_with_help_flag(
        self,
        flag: list[str],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """``help <command> --help`` through the real entry point.

        CliRunner bypasses run_cli's global-option wrapper, which used
        to reject the leading ``help`` word before _RootGroup could
        rewrite the route.
        """
        import sys

        from rebrew.app.main import main

        def _invoke(*args: str) -> tuple[int, str, str]:
            monkeypatch.setattr(sys, "argv", ["rebrew", *args])
            with pytest.raises(SystemExit) as exited:
                main()
            captured = capsys.readouterr()
            code = exited.value.code if isinstance(exited.value.code, int) else 0
            return code, captured.out, captured.err

        code, out, err = _invoke("help", "status", *flag)
        assert code == 0, err
        assert "Usage:" in out
        code, out, err = _invoke("help", *flag)
        assert code == 0, err
        code, out, err = _invoke("help", "frobnicate", *flag)
        assert code == 2
        assert "No such command 'frobnicate'" in err

    def test_compose_prints_discovery_warnings_via_service(self) -> None:
        """Duplicate-plugin warnings resolve CONSOLE_SERVICE through the
        context instead of the module-global console (bypass)."""
        from rebrew.app.main import app as global_app
        from rebrew.app.main import compose
        from rebrew.app.plugin import CLI_SERVICE, CONSOLE_SERVICE

        before = len(global_app.registered_commands)
        ctx, scope = compose()
        assert ctx.resolve(CLI_SERVICE) is not None
        assert ctx.resolve(CONSOLE_SERVICE) is not None
        added = len(global_app.registered_commands) - before
        assert added > 0
        # Closing the scope reverts every mounted component.
        scope.close()
        assert len(global_app.registered_commands) == before

    def test_module_holds_composed_fiber(self) -> None:
        """The import-time composition's fiber is retained, not dropped.

        ``compose()`` hands the caller the scope — the inverse accumulator
        every mount records its disposer on. The module-load call site must
        hold that tuple; discarding it would leave registrations with an
        inverse nobody holds.
        """
        from rebrew.app import main as main_mod
        from rebrew.app.plugin import CLI_SERVICE

        ctx, scope = main_mod._COMPOSED
        assert not ctx.disposed
        assert not scope._closed
        assert ctx.resolve(CLI_SERVICE) is main_mod.app


class TestClosedStdout:
    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        (tmp_path / "src").mkdir()
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n'
            '[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\n',
            encoding="utf-8",
        )
        return tmp_path

    @pytest.mark.parametrize(
        "argv",
        [
            ["rebrew.app.main", "skills", "list", "--json"],
            # Output past the pipe buffer: the EPIPE hits inside click (JSON)
            # or Rich (markdown), both of which swallow it into exit 1.
            ["rebrew.app.main", "skills", "show", "rebrew-workflow", "--json"],
            ["rebrew.app.main", "skills", "show", "rebrew-workflow"],
            # Fast-dispatch JSON patrons print() block-buffered output; a
            # closed reader must still read as 141, not shutdown's 120.
            ["rebrew.app.main", "status", "--json"],
            ["rebrew.app.main", "todo", "--json"],
            ["rebrew.app.main", "lint", "--json"],
            # Direct module execution keeps the same pipe handling.
            ["rebrew.skills", "show", "rebrew-workflow", "--json"],
        ],
    )
    def test_closed_pipe_exits_like_sigpipe(self, argv: list[str], project: Path) -> None:
        """``rebrew ... | head`` must not warn on stderr or exit 1/120."""
        import os
        import subprocess
        import sys

        read_fd, write_fd = os.pipe()
        os.close(read_fd)  # reader gone before the child writes anything
        try:
            proc = subprocess.run(
                [sys.executable, "-m", *argv],
                cwd=project,
                stdout=write_fd,
                stderr=subprocess.PIPE,
                timeout=120,
                check=False,
            )
        finally:
            os.close(write_fd)
        assert proc.returncode == 141, proc.stderr
        # The pipe failure itself stays silent: no traceback and no
        # shutdown-flush "Exception ignored" line. Other stderr (config
        # warnings) is unrelated to the closed pipe.
        assert b"BrokenPipeError" not in proc.stderr
        assert b"Exception ignored" not in proc.stderr
        assert b"Traceback" not in proc.stderr

    @pytest.mark.parametrize(
        "argv",
        [
            # Text reports go to the shared stderr console; Rich turns the
            # EPIPE there into SystemExit(1), which the fast runner must
            # read as 141, not shutdown's 120.
            ["rebrew.app.main", "status"],
            ["rebrew.app.main", "todo"],
            ["rebrew.app.main", "data", "status"],
            ["rebrew.app.main", "lint"],
        ],
    )
    def test_closed_stderr_pipe_exits_like_sigpipe(self, argv: list[str], project: Path) -> None:
        """``rebrew status 2> >(head -0)`` must exit 141, not 120."""
        import os
        import subprocess
        import sys

        read_fd, write_fd = os.pipe()
        os.close(read_fd)  # reader gone before the child writes anything
        try:
            proc = subprocess.run(
                [sys.executable, "-m", *argv],
                cwd=project,
                stdout=subprocess.PIPE,
                stderr=write_fd,
                timeout=120,
                check=False,
            )
        finally:
            os.close(write_fd)
        assert proc.returncode == 141, proc.stdout
        assert b"Exception ignored" not in proc.stdout
        assert b"Traceback" not in proc.stdout


class TestPlainEntryErrorExit:
    def test_error_exit_outside_click_keeps_its_code(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A plain console-script entry's ``error_exit`` is a clean exit 2, not a traceback."""
        import sys

        from rebrew.app.main import main

        monkeypatch.setattr(sys, "argv", ["rebrew", "objdiff-build"])
        with pytest.raises(SystemExit) as exited:
            main()
        captured = capsys.readouterr()
        assert exited.value.code == 2, captured.err
        assert "Usage:" in captured.err
        assert "objdiff-build" in captured.err
        assert "Traceback" not in captured.err


class TestSingleCommandEntry:
    """main() mounts only the invoked built-in when argv allows it."""

    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            (["test", "--json"], "test"),
            (["-o", "json", "test"], "test"),
            (["--no-input", "test"], "test"),
            (["--output=json", "-vv", "--quiet", "-V", "ops", "serve"], "ops"),
            (["--verbose", "-q", "source", "binding", "--help"], "source"),
            ([], None),
            (["--help"], None),
            (["--version"], None),
            (["-o"], None),
            (["-x", "test"], None),
            (["-ojson", "test"], "test"),
            (["--", "test"], None),
            (["definitely-not-a-command"], None),
        ],
    )
    def test_argv_selects_a_builtin_only_after_root_options(
        self, argv: list[str], expected: str | None
    ) -> None:
        from rebrew.app.main import _invoked_builtin

        component = _invoked_builtin(argv)
        assert (component.name if component else None) == expected

    @pytest.mark.parametrize(
        ("argv", "only_version"),
        [
            (["--version"], True),
            (["-V"], True),
            (["-o", "json", "--version"], True),
            (["-ojson", "--no-input", "--version"], True),
            (["--output=json", "-vv", "-q", "-V"], True),
            (["--version", "--help"], False),
            (["--version", "status"], False),
            (["--verbose"], False),
            ([], False),
        ],
    )
    def test_a_version_request_mounts_nothing_and_answers_as_the_umbrella(
        self, argv: list[str], only_version: bool
    ) -> None:
        from rebrew.app.main import _asks_only_version, _new_root

        assert _asks_only_version(argv) is only_version
        if only_version:
            expected = runner.invoke(app, argv)
            got = runner.invoke(_new_root(), argv)
            assert expected.exit_code == got.exit_code == 0
            assert got.output == expected.output

    @pytest.mark.parametrize(
        "argv",
        [
            ["test", "--help"],  # module command
            ["ops", "--help"],  # module group
            ["source", "--help"],  # domain app
            ["source", "binding", "--help"],  # domain subcommand
            ["match", "--help"],  # domain on a module's own app
        ],
    )
    def test_single_command_help_matches_the_umbrella(self, argv: list[str]) -> None:
        from rebrew.app.main import _invoked_builtin, _single_command_app

        component = _invoked_builtin(argv)
        assert component is not None
        single, _fiber = _single_command_app(component)
        expected = runner.invoke(app, argv)
        got = runner.invoke(single, argv)
        assert expected.exit_code == got.exit_code == 0
        assert got.output == expected.output


class TestSingleDomainSubcommandEntry:
    """Pure-domain invocations mount only the named subcommand, skipping sibling imports."""

    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            (["build", "driver", "--help"], ("build", "driver")),
            (["-o", "json", "source", "rename", "--help"], ("source", "rename")),
            (["-vv", "binary", "pe", "--help"], ("binary", "pe")),
            (["coverage", "serve", "--help"], ("coverage", "serve")),
            (["build", "--help"], None),
            (["source", "not-a-subcommand"], None),
            (["match", "climb", "--help"], None),  # domain with base app
            (["test", "--help"], None),  # top-level command, not a domain
        ],
    )
    def test_argv_selects_pure_domain_subcommand(
        self, argv: list[str], expected: tuple[str, str] | None
    ) -> None:
        from rebrew.app.main import _invoked_builtin, _invoked_domain_subcommand

        component = _invoked_builtin(argv)
        assert component is not None
        sub = _invoked_domain_subcommand(argv, component)
        assert ((sub[0], sub[1].name) if sub else None) == expected

    @pytest.mark.parametrize(
        "argv",
        [
            ["build", "driver", "--help"],
            ["source", "rename", "--help"],
            ["binary", "pe", "--help"],
            ["coverage", "serve", "--help"],
        ],
    )
    def test_single_domain_subcommand_help_matches_umbrella(self, argv: list[str]) -> None:
        from rebrew.app.main import (
            _invoked_builtin,
            _invoked_domain_subcommand,
            _single_domain_command_app,
        )

        component = _invoked_builtin(argv)
        assert component is not None
        domain_sub = _invoked_domain_subcommand(argv, component)
        assert domain_sub is not None
        single, _fiber = _single_domain_command_app(component, *domain_sub)
        expected = runner.invoke(app, argv)
        got = runner.invoke(single, argv)
        assert expected.exit_code == got.exit_code == 0
        assert got.output == expected.output

    def test_domain_subcommand_does_not_import_sibling_modules(self) -> None:
        import json
        import subprocess
        import sys

        code = (
            "import json, sys; "
            "from rebrew.app import main as m; "
            "argv = ['build', 'driver', '--help']; "
            "c = m._invoked_builtin(argv); "
            "ds = m._invoked_domain_subcommand(argv, c); "
            "assert c is not None and ds is not None; "
            "m._single_domain_command_app(c, *ds); "
            "print(json.dumps(sorted(k for k in sys.modules if k.startswith('rebrew.'))))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        loaded = set(json.loads(proc.stdout))
        assert "rebrew.buildsys.cmake_tc" in loaded
        for sibling in (
            "rebrew.buildsys.delphi",
            "rebrew.matching.round_trip",
            "rebrew.buildsys.postlink",
            "rebrew.buildsys.link_sweep",
        ):
            assert sibling not in loaded, f"unexpected sibling module imported: {sibling}"


class TestLazyCliSingletonsConcurrent:
    def test_umbrella_concurrent_first_call_publishes_once(self) -> None:
        """Workers racing the first umbrella build share one Typer root."""
        import threading

        from thread_util import join_all

        import rebrew.app.main as main_mod

        with main_mod._UMBRELLA_LOCK:
            previous = main_mod._UMBRELLA
            main_mod._UMBRELLA = None
        seen: list[object] = []
        errors: list[BaseException] = []
        observed_lock = threading.Lock()

        def _work() -> None:
            try:
                app = main_mod._get_umbrella()
                with observed_lock:
                    seen.append(app)
            except BaseException as exc:  # collected, asserted empty below
                with observed_lock:
                    errors.append(exc)

        try:
            threads = [threading.Thread(target=_work) for _ in range(8)]
            for thread in threads:
                thread.start()
            join_all(threads)
            assert errors == []
            assert len(seen) == 8
            assert all(app is seen[0] for app in seen)
            assert main_mod._UMBRELLA is seen[0]
        finally:
            with main_mod._UMBRELLA_LOCK:
                main_mod._UMBRELLA = previous

    def test_root_group_and_global_options_publish_once(self) -> None:
        """Concurrent first uses of the root class and callback share one each."""
        import threading

        from thread_util import join_all

        import rebrew.app.main as main_mod

        with main_mod._ROOT_GROUP_CLS_LOCK:
            previous_group = main_mod._ROOT_GROUP_CLS
            main_mod._ROOT_GROUP_CLS = None
        with main_mod._GLOBAL_OPTIONS_FN_LOCK:
            previous_options = main_mod._GLOBAL_OPTIONS_FN
            main_mod._GLOBAL_OPTIONS_FN = None
        groups: list[type] = []
        options: list[object] = []
        errors: list[BaseException] = []
        observed_lock = threading.Lock()

        def _work() -> None:
            try:
                group = main_mod._get_root_group_cls()
                option = main_mod._get_global_options_fn()
                with observed_lock:
                    groups.append(group)
                    options.append(option)
            except BaseException as exc:  # collected, asserted empty below
                with observed_lock:
                    errors.append(exc)

        try:
            threads = [threading.Thread(target=_work) for _ in range(8)]
            for thread in threads:
                thread.start()
            join_all(threads)
            assert errors == []
            assert all(cls is groups[0] for cls in groups)
            assert all(fn is options[0] for fn in options)
        finally:
            with main_mod._ROOT_GROUP_CLS_LOCK:
                main_mod._ROOT_GROUP_CLS = previous_group
            with main_mod._GLOBAL_OPTIONS_FN_LOCK:
                main_mod._GLOBAL_OPTIONS_FN = previous_options


class TestVersionFastPath:
    def test_version_fast_path_skips_cli_and_typer(self) -> None:
        import subprocess
        import sys

        code = (
            "import sys; sys.argv = ['rebrew', '--version']; "
            "from rebrew.app import main as m; m.main(); "
            "print('cli', 'rebrew.cli' in sys.modules, 'typer', 'typer' in sys.modules)"
        )
        r = subprocess.run(
            [sys.executable, "-c", code], check=False, capture_output=True, text=True
        )
        assert r.returncode == 0, r.stderr
        assert "rebrew " in r.stdout
        assert "cli False typer False" in r.stdout

    def test_version_fast_path_invalid_output_falls_through(self) -> None:
        import subprocess
        import sys

        r = subprocess.run(
            [sys.executable, "-m", "rebrew.app.main", "-o", "bogus", "--version"],
            check=False,
            capture_output=True,
            text=True,
        )
        assert r.returncode == 2
        assert "must be auto, text, or json" in r.stderr
