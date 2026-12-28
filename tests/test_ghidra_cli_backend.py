"""Tests for the ghidra-cli sync backend."""

import contextlib
import os
import signal
import time
from pathlib import Path

from rebrew.ghidra.cli_backend import _op_to_args, apply_commands_via_cli


def _assert_grandchild_killed(pidfile: Path) -> None:
    """Poll until the pid in *pidfile* is gone or a zombie; kill it on failure.

    A missing or empty *pidfile* means the group kill landed before the
    grandchild recorded itself, so it is already dead.
    """
    text = pidfile.read_text(encoding="utf-8") if pidfile.exists() else ""
    if not text.strip():
        return
    pid = int(text)
    stat = Path(f"/proc/{pid}/stat")

    def _alive() -> bool:
        try:
            return stat.read_text(encoding="utf-8").rsplit(") ", 1)[1][0] != "Z"
        except FileNotFoundError, ProcessLookupError:
            return False

    deadline = time.monotonic() + 5
    try:
        while _alive():
            assert time.monotonic() < deadline, "grandchild outlived the timeout kill"
            time.sleep(0.02)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


class TestOpToArgs:
    """Op translation: the six sync op types map to ghidra-cli argv.

    Keys mirror producer output (``addressOrSymbol``/``labelName``
    from commands.py, ``address`` for create-function, ``location`` for
    set-function-prototype).
    """

    def test_create_function(self) -> None:
        assert _op_to_args({"tool": "create-function", "args": {"address": "0x10001000"}}) == [
            "function",
            "create",
            "0x10001000",
        ]

    def test_create_label(self) -> None:
        assert _op_to_args(
            {"tool": "create-label", "args": {"addressOrSymbol": "0x10001000", "labelName": "_foo"}}
        ) == ["symbol", "create", "0x10001000", "_foo"]

    def test_set_comment_with_type(self) -> None:
        assert _op_to_args(
            {
                "tool": "set-comment",
                "args": {
                    "addressOrSymbol": "0x10001000",
                    "comment": "hi",
                    "commentType": "plate",
                },
            }
        ) == ["comment", "set", "0x10001000", "hi", "--comment-type", "plate"]

    def test_set_bookmark(self) -> None:
        """ghidra-cli 0.2.1 has no `bookmark` subcommand, so the status category
        becomes a plate comment at the address (same marker, e.g. `/rebrew: EXACT`)."""
        assert _op_to_args(
            {
                "tool": "set-bookmark",
                "args": {
                    "addressOrSymbol": "0x10001000",
                    "category": "/rebrew",
                    "comment": "EXACT",
                },
            }
        ) == [
            "comment",
            "set",
            "0x10001000",
            "/rebrew: EXACT",
            "--comment-type",
            "PLATE",
        ]
        # without a comment the category alone is the marker
        assert _op_to_args(
            {
                "tool": "set-bookmark",
                "args": {"addressOrSymbol": "0x10001000", "category": "/rebrew"},
            }
        ) == [
            "comment",
            "set",
            "0x10001000",
            "/rebrew",
            "--comment-type",
            "PLATE",
        ]

    def test_parse_c_structure(self) -> None:
        assert _op_to_args(
            {"tool": "parse-c-structure", "args": {"cDefinition": "typedef int foo;"}}
        ) == ["type", "create", "typedef int foo;"]

    def test_set_function_prototype(self) -> None:
        assert _op_to_args(
            {
                "tool": "set-function-prototype",
                "args": {"location": "0x10001000", "signature": "int foo(int)"},
            }
        ) == ["function", "set-signature", "--target", "0x10001000", "--signature", "int foo(int)"]

    def test_unknown_tool_returns_none(self) -> None:
        assert _op_to_args({"tool": "nope", "args": {}}) is None

    def test_dash_led_binary_text_is_refused(self) -> None:
        """A dash-led label/comment/definition is a ghidra-cli option, not a
        positional: a crafted target-binary name must not smuggle flags."""
        assert (
            _op_to_args(
                {"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "--help"}}
            )
            is None
        )
        assert (
            _op_to_args(
                {"tool": "set-comment", "args": {"addressOrSymbol": "0x1", "comment": "-oEvil"}}
            )
            is None
        )
        assert (
            _op_to_args(
                {"tool": "set-bookmark", "args": {"addressOrSymbol": "0x1", "category": "-x"}}
            )
            is None
        )
        assert _op_to_args({"tool": "parse-c-structure", "args": {"cDefinition": "--help"}}) is None
        # The address slot may carry a symbol name, not only a 0x address,
        # so it gets the same guard in every tool.
        assert _op_to_args({"tool": "create-function", "args": {"address": "--help"}}) is None
        assert (
            _op_to_args(
                {"tool": "create-label", "args": {"addressOrSymbol": "--help", "labelName": "x"}}
            )
            is None
        )
        assert (
            _op_to_args(
                {"tool": "set-bookmark", "args": {"addressOrSymbol": "-x", "category": "rebrew"}}
            )
            is None
        )
        # Flag-value slots are options too: a dash-led --comment-type value
        # or signature must not smuggle a further flag.
        assert (
            _op_to_args(
                {
                    "tool": "set-comment",
                    "args": {"addressOrSymbol": "0x1", "comment": "ok", "commentType": "--help"},
                }
            )
            is None
        )
        assert (
            _op_to_args(
                {
                    "tool": "set-function-prototype",
                    "args": {"location": "--help", "signature": "int f()"},
                }
            )
            is None
        )
        assert (
            _op_to_args(
                {
                    "tool": "set-function-prototype",
                    "args": {"location": "0x1", "signature": "--help"},
                }
            )
            is None
        )
        # Ordinary values in the same slots still translate.
        assert _op_to_args(
            {"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "foo"}}
        ) == ["symbol", "create", "0x1", "foo"]

    def test_real_producer_output_translates(self) -> None:
        """Integration: the kept structural-op producers (bookmarks, function
        creation) must translate to non-empty ghidra-cli argv (regression for
        the addressOrSymbol/labelName key mismatch)."""
        from rebrew.ghidra.commands import build_bookmark_commands, build_new_function_commands

        entry = {
            "va": 0x10001000,
            "name": "my_func",
            "symbol": "_my_func",
            "status": "EXACT",
            "module": "SERVER",
            "size": 64,
            "cflags": "/O2",
            "kind": "FUNCTION",
        }
        bookmark_ops = build_bookmark_commands([entry], "/x.dll")
        assert bookmark_ops, "bookmark producer must emit operations"
        translated = [argv for op in bookmark_ops if (argv := _op_to_args(op)) is not None]
        assert len(translated) == len(bookmark_ops)
        for op, argv in zip(bookmark_ops, translated, strict=False):
            assert argv, "empty argv"
            assert argv[2] not in ("", "None"), f"empty address for {op['tool']}"

        # create-function ops translate too (empty registry → no ops).
        ops = build_new_function_commands({}, "/x.dll")
        assert ops == []


class TestApplyCommandsViaCli:
    def test_success_and_error_counts(self, monkeypatch) -> None:
        calls: list[list[str]] = []

        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            calls.append(argv)
            rc = 0 if "set-signature" not in argv else 1
            return type("P", (), {"returncode": rc, "stdout": "", "stderr": "boom" if rc else ""})()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        commands = [
            {"tool": "create-function", "args": {"address": "0x1"}},
            {"tool": "set-function-prototype", "args": {"location": "0x2", "signature": "int f()"}},
            {"tool": "unknown-thing", "args": {}},
        ]
        ok, errs = apply_commands_via_cli(commands, program="/x.dll")
        assert ok == 1
        assert errs == 2  # one failed op + one unknown op
        assert calls[0][:3] == ["ghidra-cli", "function", "create"]
        assert "--program=/x.dll" in calls[0]

    def test_dash_led_program_stays_one_flag_value(self, monkeypatch) -> None:
        """A dash-led program path rides ``--program=<value>``, one token, so
        ghidra-cli cannot parse it as a new flag."""
        calls: list[list[str]] = []

        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            calls.append(argv)
            return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        ok, errs = apply_commands_via_cli(
            [{"tool": "create-function", "args": {"address": "0x1"}}],
            program="--project=/evil",
            project="--force",
        )
        assert (ok, errs) == (1, 0)
        assert "--program=--project=/evil" in calls[0]
        assert "--project=--force" in calls[0]
        assert "--project=/evil" not in calls[0]

    def test_already_exists_counts_as_success(self, monkeypatch) -> None:
        """Re-applying an existing label errors in Ghidra but succeeds on the
        idempotent MCP path; the cli backend matches MCP."""

        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            return type(
                "P",
                (),
                {"returncode": 1, "stdout": "", "stderr": "DuplicateNameException: already exists"},
            )()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        ok, errs = apply_commands_via_cli(
            [{"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "x"}}],
            program="",
        )
        assert ok == 1
        assert errs == 0

    def test_multiline_stacktrace_already_exists_counts_as_success(self, monkeypatch) -> None:
        """A JVM stack trace (exception on line 1, frames after) still counts as
        idempotent success."""

        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            return type(
                "P",
                (),
                {
                    "returncode": 1,
                    "stdout": "",
                    "stderr": (
                        "ghidra.util.exception.DuplicateNameException: already exists\n"
                        "\tat ghidra.program.database.symbol.SymbolManager.createCodeSymbol(SymbolManager.java:450)\n"
                        "\tat ghidra.app.cmd.label.AddLabelCmd.applyTo(AddLabelCmd.java:65)"
                    ),
                },
            )()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        ok, errs = apply_commands_via_cli(
            [{"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "x"}}],
            program="",
        )
        assert ok == 1
        assert errs == 0

    def test_subprocess_error_counts_as_failure(self, monkeypatch) -> None:
        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            raise OSError("no binary")

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        ok, errs = apply_commands_via_cli(
            [{"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "x"}}],
            program="",
        )
        assert ok == 0
        assert errs == 1

    def test_unrelated_already_exists_counts_as_failure(self, monkeypatch) -> None:
        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            return type(
                "P",
                (),
                {"returncode": 1, "stdout": "", "stderr": "output file already exists on disk"},
            )()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        ok, errs = apply_commands_via_cli(
            [{"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "x"}}],
            program="",
        )
        assert ok == 0
        assert errs == 1

    def test_double_run_matches_single_run(self, monkeypatch) -> None:
        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            return type(
                "P",
                (),
                {"returncode": 1, "stdout": "", "stderr": "DuplicateNameException: already exists"},
            )()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        ops = [{"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "x"}}]
        first = apply_commands_via_cli(ops, program="")
        second = apply_commands_via_cli(ops, program="")
        assert first == (1, 0)
        assert second == first

    def test_timeout_kills_ghidra_cli_grandchildren(self, tmp_path: Path) -> None:
        """A timed-out op is an error, and its JVM-like grandchild dies with it
        rather than outliving the sync loop."""
        pidfile = tmp_path / "grandchild.pid"
        fake_cli = tmp_path / "ghidra-cli"
        fake_cli.write_text(
            f"#!/bin/sh\nsh -c 'echo $$ > \"{pidfile}\"; exec sleep 30' & wait\n",
            encoding="utf-8",
        )
        fake_cli.chmod(0o755)
        ok, errs = apply_commands_via_cli(
            [{"tool": "create-label", "args": {"addressOrSymbol": "0x1", "labelName": "x"}}],
            ghidra_cli=str(fake_cli),
            timeout=1,
        )
        assert (ok, errs) == (0, 1)
        _assert_grandchild_killed(pidfile)


class TestApplyRunSummary:
    """One log record per ghidra-cli run: volume, duration, failure class."""

    def test_failed_run_logs_counts_and_reasons(self, monkeypatch, caplog) -> None:
        import logging

        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            return type("P", (), {"returncode": 1, "stdout": "", "stderr": "boom\nat Ghidra"})()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        with caplog.at_level(logging.ERROR, logger="rebrew.ghidra.cli_backend"):
            ok, errs = apply_commands_via_cli(
                [
                    {"tool": "create-label", "args": {"addressOrSymbol": f"0x{i:x}"}}
                    for i in range(35)
                ]
            )
        assert (ok, errs) == (0, 35)
        summary = [r for r in caplog.records if "35 of 35 operations failed" in r.getMessage()]
        assert len(summary) == 1
        grouped = [
            r.getMessage() for r in caplog.records if "operations failed: " in r.getMessage()
        ]
        assert len(grouped) == 1
        assert "35 operations failed: create-label: exit code 1: at Ghidra" in grouped[0]

    def test_successful_run_logs_duration(self, monkeypatch, caplog) -> None:
        import logging

        def fake_run(argv, capture_output=False, text=False, timeout=None, **_kwargs):
            return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        monkeypatch.setattr("rebrew.ghidra.cli_backend.run_process_group", fake_run)
        with caplog.at_level(logging.INFO, logger="rebrew.ghidra.cli_backend"):
            apply_commands_via_cli([{"tool": "create-label", "args": {"addressOrSymbol": "0x1"}}])
        assert any("1 operation applied in " in r.getMessage() for r in caplog.records)
