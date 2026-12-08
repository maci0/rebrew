"""Tests for the BinSync-primary sync command (ghidra/cli.py) and the
structural MCP op builders (ghidra/commands.py)."""

import json
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload, undocumented_members
from typer.testing import CliRunner

import rebrew.ghidra.cli as sync_cli
from rebrew.ghidra.commands import build_bookmark_commands, build_new_function_commands
from rebrew.status_style import DISPLAY_STATUSES

runner = CliRunner()


class TestJsonContracts:
    def test_watch_json_is_rejected_before_config_or_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(*args, **kwargs):
            raise AssertionError("JSON watch must be rejected before setup")

        monkeypatch.setattr(sync_cli, "require_config", refuse)
        monkeypatch.setattr("rebrew.binsync.export.export_state", refuse)
        monkeypatch.setattr("rebrew.utils.watch_files", refuse)
        state = tmp_path / "state"
        result = runner.invoke(sync_cli.app, ["watch", "--state-dir", str(state), "--json"])
        assert result.exit_code == 2, result.output
        assert "No such option" in result.output
        assert "--json" in result.output
        assert not result.stdout
        assert not state.exists()

    def test_watch_uses_the_configured_state_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _patch_cfg(tmp_path, monkeypatch)
        state = tmp_path / "configured-state"
        cfg.binsync_state_dir = str(state)
        exported: list[Path] = []
        monitored: list[object] = []

        def export(cfg_, out, **kwargs):
            exported.append(out)
            return {}

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        monkeypatch.setattr("rebrew.binsync.serial.require_declib", lambda: None)
        monkeypatch.setattr("rebrew.binsync.export.export_state", export)
        monkeypatch.setattr("rebrew.binsync.export.print_export_result", lambda *args, **kw: None)
        monkeypatch.setattr(
            "rebrew.utils.watch_files", lambda paths, callback, **kw: monitored.append(paths)
        )
        result = runner.invoke(sync_cli.app, ["watch"])
        assert result.exit_code == 0, result.output
        assert exported == [state]
        assert len(monitored) == 1

    def test_pull_data_forwards_json_to_the_writer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cli import json_print

        cfg = _patch_cfg(tmp_path, monkeypatch)
        monkeypatch.setattr(sync_cli, "_probe_program_path", lambda *args: "/x.dll")

        def pull(cfg_, endpoint, program_path, dry_run, *, json_output):
            assert cfg_ is cfg
            assert json_output is True
            assert dry_run is True
            json_print({"output": "header.h", "globals": 0, "written": False, "dry_run": True})

        monkeypatch.setattr(sync_cli, "pull_data_cmd", pull)
        result = runner.invoke(sync_cli.app, ["pull-data", "--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["output"] == "header.h"

    def test_non_terminal_watch_is_rejected_before_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.app.main import app

        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError("Non-interactive watch must be rejected before export")

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(sync_cli, "require_config", refuse)
        monkeypatch.setattr("rebrew.binsync.export.export_state", refuse)
        monkeypatch.setattr("rebrew.utils.watch_files", refuse)
        result = runner.invoke(app, ["-o", "json", "sync", "watch"])
        assert result.exit_code == 2, result.output
        assert result.stdout.strip() == ""
        error = json.loads(result.stderr.splitlines()[-1])["error"]
        assert error["kind"] == "tty_required"
        assert list(tmp_path.iterdir()) == []


def _cfg(tmp_path: Path) -> SimpleNamespace:
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    return SimpleNamespace(
        target_binary=tmp_path / "x.dll",
        reversed_dir=src,
        root=tmp_path,
        target_name="T",
        metadata_dir=tmp_path,
        module="T",
        iat_thunks=[],
        compiler_profile="msvc-6.0",
        source_ext=".c",
    )


def _patch_cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(sync_cli, "require_config", lambda target=None, json_mode=False: cfg)
    # These route tests stub export/import, but execute_sync gates push/pull/
    # summary on declib first, so a sync without the binsync extra would
    # exit 2 before reaching the stub (the watch test below stubs it too).
    monkeypatch.setattr("rebrew.binsync.serial.require_declib", lambda: None)
    return cfg


class TestBuilders:
    def test_bookmark_ops_for_statuses(self) -> None:
        # Entries are to_dict()-shaped annotations: data markers ride along
        # as is_data (the builder does not re-spell the marker sets).
        entries = [
            {"va": 0x1000, "status": "EXACT", "kind": "FUNCTION", "is_data": False},
            {"va": 0x2000, "status": "STUB", "kind": "FUNCTION", "is_data": False},
            {"va": 0x3000, "status": "EXACT", "kind": "DATA", "is_data": True},  # excluded
            {"va": 0x4000, "status": "", "kind": "FUNCTION", "is_data": False},  # no status
        ]
        ops = build_bookmark_commands(entries, "/x.dll")
        assert len(ops) == 2
        assert all(o["tool"] == "set-bookmark" for o in ops)
        assert ops[0]["args"]["addressOrSymbol"] == "0x00001000"
        assert ops[0]["args"]["category"] == "rebrew"
        assert ops[0]["args"]["comment"] == "EXACT"

    def test_bookmark_status_change_targets_same_bookmark(self) -> None:
        """Ghidra's setBookmark replaces on (address, type, category): a rerun
        after STUB → EXACT must hit that key, not add a second bookmark."""
        before = build_bookmark_commands([{"va": 0x1000, "status": "STUB"}], "/x.dll")
        after = build_bookmark_commands([{"va": 0x1000, "status": "EXACT"}], "/x.dll")

        def key(op: dict) -> tuple[str, str, str]:
            a = op["args"]
            return (a["addressOrSymbol"], a["type"], a["category"])

        assert key(before[0]) == key(after[0])
        assert after[0]["args"]["comment"] == "EXACT"

    def test_bookmark_covers_every_display_status(self) -> None:
        """PROVEN is a persisted user classification: a proven function must
        overwrite its STUB bookmark, not leave the stale one behind."""
        ops = build_bookmark_commands(
            [{"va": 0x1000 + i, "status": s} for i, s in enumerate(DISPLAY_STATUSES)],
            "/x.dll",
        )
        assert [o["args"]["comment"] for o in ops] == list(DISPLAY_STATUSES)

    def test_create_functions_empty_registry(self) -> None:
        assert build_new_function_commands({}, "/x.dll") == []

    def test_bookmark_at_va_zero(self) -> None:
        """16-bit targets place functions at VA 0; dropping it loses the bookmark."""
        entries = [{"va": 0, "status": "EXACT", "kind": "FUNCTION"}]
        ops = build_bookmark_commands(entries, "/x.dll")
        assert len(ops) == 1
        assert ops[0]["args"]["addressOrSymbol"] == "0x00000000"

    def test_create_functions_for_every_sized_inventory_function(self) -> None:
        """The registry has no Ghidra source, so every sized inventory function is
        requested; Ghidra answers "already exists" for one it has (D-engines10-1007)."""
        registry = {
            0x1000: {"detected_by": ["list"], "canonical_size": 64},
            0x2000: {"detected_by": ["list"], "canonical_size": 32},
            0x3000: {"detected_by": ["list"], "canonical_size": 0},
            0x4000: {"detected_by": ["exports"], "canonical_size": 0},
            0x5000: {"detected_by": ["list"], "canonical_size": 6},
        }
        ops = build_new_function_commands(registry, "/x.dll", iat_thunks={0x5000})
        assert [op["tool"] for op in ops] == ["create-function"] * 2
        assert [op["args"]["address"] for op in ops] == ["0x00001000", "0x00002000"]


class TestTypeImport:
    @pytest.mark.parametrize("error_type", [PermissionError, OSError])
    def test_unreadable_header_is_preserved(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error_type: type[OSError]
    ) -> None:
        import rebrew.utils as utils
        from rebrew.binsync.importer import import_type_definitions

        cfg = _cfg(tmp_path)
        header = cfg.reversed_dir / "binsync_types.h"
        original = b"typedef int ExistingType;\n"
        header.write_bytes(original)
        real_read = utils.read_source_text
        failure = error_type("cannot read existing types")

        def _read(path: Path) -> tuple[str, str]:
            if path == header:
                raise failure
            return real_read(path)

        monkeypatch.setattr(utils, "read_source_text", _read)
        with pytest.raises(error_type) as caught:
            import_type_definitions(
                cfg,
                {"NewType": {"type": "int", "definition": "typedef int NewType;"}},
                dry_run=False,
                proposed=[],
            )
        assert caught.value is failure
        assert header.read_bytes() == original

    @pytest.mark.parametrize("existing", ["", "typedef int ExistingType;\n"])
    def test_import_creates_or_extends_header(self, tmp_path: Path, existing: str) -> None:
        from rebrew.binsync.importer import import_type_definitions

        cfg = _cfg(tmp_path)
        header = cfg.reversed_dir / "binsync_types.h"
        if existing:
            header.write_text(existing, encoding="utf-8")
        applied = import_type_definitions(
            cfg,
            {"NewType": {"type": "int", "definition": "typedef int NewType;"}},
            dry_run=False,
            proposed=[],
        )
        assert applied == 1
        text = header.read_text(encoding="utf-8")
        assert existing in text
        assert "typedef int NewType;" in text


class TestSyncCli:
    def test_missing_operation_suggests_help(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        r = runner.invoke(sync_cli.app, [])
        assert r.exit_code == 2
        assert "Usage:" in r.output
        assert "Missing command" in r.output
        assert "--help" in r.output

    def test_push_requires_state_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        r = runner.invoke(sync_cli.app, ["push"])
        assert r.exit_code == 2
        assert "--state-dir" in r.output

    def test_removed_pull_mode_flag_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        r = runner.invoke(sync_cli.app, ["push", "--pull", "--state-dir", "x"])
        assert r.exit_code == 2
        assert "No such option: --pull" in r.output

    def test_accept_flags_mutually_exclusive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        r = runner.invoke(
            sync_cli.app, ["pull", "--state-dir", "x", "--accept-binsync", "--accept-local"]
        )
        assert r.exit_code == 2
        assert "mutually exclusive" in r.output

    def test_push_routes_to_export_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        calls: dict = {}

        def _fake_export(cfg_, out, **kw):
            calls["out"] = out
            calls["kw"] = kw
            return {"outdir": str(out), "functions": 3, "globals": 1, "structs": 1, "empty": False}

        def _fake_print(result, *, json_output, dry_run):
            calls["printed"] = True

        monkeypatch.setattr("rebrew.binsync.export.export_state", _fake_export)
        monkeypatch.setattr("rebrew.binsync.export.print_export_result", _fake_print)
        state = tmp_path / "state"
        r = runner.invoke(sync_cli.app, ["push", "--state-dir", str(state)])
        assert r.exit_code == 0
        assert calls["out"] == state
        assert calls["kw"]["dry_run"] is False
        assert calls["printed"]

    def test_endpoint_validation(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        r = runner.invoke(
            sync_cli.app,
            ["create-functions", "--endpoint", "not-a-url"],
        )
        assert r.exit_code != 0
        assert "--endpoint must be an http(s) URL" in r.output

    def test_pull_routes_to_import_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        calls: dict = {}

        def _fake_import(cfg_, src, **kw):
            calls["src"] = src
            calls["kw"] = kw
            return {"state_dir": str(src), "applied_names": 2, "touched_vas": [0x1000]}

        def _fake_print(result, *, json_output, dry_run):
            calls["printed"] = True

        monkeypatch.setattr("rebrew.binsync.importer.import_state", _fake_import)
        monkeypatch.setattr("rebrew.binsync.importer.print_import_result", _fake_print)
        state = tmp_path / "state"
        r = runner.invoke(sync_cli.app, ["pull", "--state-dir", str(state), "--create-missing"])
        assert r.exit_code == 0
        assert calls["src"] == state
        assert calls["kw"]["create_missing"] is True
        assert calls["printed"]

    def test_pull_create_functions_chains_mcp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Option-1 chain: imported VAs are created in Ghidra via MCP."""
        _patch_cfg(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "rebrew.binsync.importer.import_state",
            lambda cfg_, src, **kw: {"created_vas": [0x1000, 0x2000]},
        )
        monkeypatch.setattr(
            "rebrew.binsync.importer.print_import_result", lambda result, **kw: None
        )
        monkeypatch.setattr("rebrew.ghidra.cli._probe_program_path", lambda ep, pp, j: pp)
        applied: list[dict] = []

        def _fake_apply(ops, endpoint):
            applied.extend(ops)
            return len(ops), 0

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _fake_apply)
        state = tmp_path / "state"
        r = runner.invoke(sync_cli.app, ["pull", "--state-dir", str(state), "--create-functions"])
        assert r.exit_code == 0
        assert len(applied) == 2
        assert all(o["tool"] == "create-function" for o in applied)
        assert applied[0]["args"]["address"] == "0x00001000"

    def test_create_functions_standalone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        monkeypatch.setattr("rebrew.ghidra.cli._probe_program_path", lambda ep, pp, j: pp)
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda _cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda *a, **k: {
                0x1000: {"detected_by": ["list"], "canonical_size": 8, "size_by_tool": {"list": 8}}
            },
        )
        applied: list[dict] = []

        def _fake_apply(ops, endpoint):
            applied.extend(ops)
            return len(ops), 0

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _fake_apply)
        r = runner.invoke(sync_cli.app, ["create-functions"])
        assert r.exit_code == 0
        assert len(applied) == 1
        assert applied[0]["tool"] == "create-function"

    def test_create_functions_cli_backend_needs_no_mcp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """ghidra_backend = "cli" applies the ops without contacting MCP."""
        cfg = _patch_cfg(tmp_path, monkeypatch)
        cfg.ghidra_backend = "cli"

        def _must_not_probe(*_a, **_k):
            raise AssertionError("the ghidra-cli backend must not probe MCP")

        monkeypatch.setattr(sync_cli, "_probe_program_path", _must_not_probe)
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda _cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda *a, **k: {
                0x1000: {"detected_by": ["list"], "canonical_size": 8, "size_by_tool": {"list": 8}}
            },
        )
        applied: list[list[dict]] = []
        monkeypatch.setattr(
            "rebrew.ghidra.cli_backend.resolve_ghidra_cli", lambda _cfg: "ghidra-cli"
        )
        monkeypatch.setattr(
            "rebrew.ghidra.cli_backend.apply_commands_via_cli",
            lambda ops, **kw: applied.append(ops) or (len(ops), 0),
        )
        r = runner.invoke(sync_cli.app, ["create-functions"])
        assert r.exit_code == 0
        assert len(applied) == 1
        assert applied[0][0]["tool"] == "create-function"

    def test_create_functions_dry_run_does_not_apply(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--dry-run previews the MCP ops: no POST, and no Ghidra round-trip."""
        _patch_cfg(tmp_path, monkeypatch)

        def _must_not_probe(*_a, **_k):
            raise AssertionError("dry run must not contact Ghidra")

        monkeypatch.setattr(sync_cli, "_probe_program_path", _must_not_probe)
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda _cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda *a, **k: {
                0x1000: {"detected_by": ["list"], "canonical_size": 8, "size_by_tool": {"list": 8}}
            },
        )
        applied: list[dict] = []

        def _fake_apply(ops, endpoint):
            applied.extend(ops)
            return len(ops), 0

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _fake_apply)
        r = runner.invoke(sync_cli.app, ["create-functions", "--dry-run"])
        assert r.exit_code == 0
        assert applied == []
        assert "Would apply 1 operation(s)" in r.output

    def test_bookmarks_dry_run_does_not_apply(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--dry-run on --bookmarks must not set bookmarks in Ghidra."""
        _patch_cfg(tmp_path, monkeypatch)

        def _must_not_probe(*_a, **_k):
            raise AssertionError("dry run must not contact Ghidra")

        monkeypatch.setattr(sync_cli, "_probe_program_path", _must_not_probe)
        monkeypatch.setattr(
            "rebrew.catalog.scan_reversed_dir",
            lambda *_a, **_k: [{"va": 0x1000, "status": "EXACT", "kind": "FUNCTION"}],
        )
        applied: list[dict] = []

        def _fake_apply(ops, endpoint):
            applied.extend(ops)
            return len(ops), 0

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _fake_apply)
        r = runner.invoke(sync_cli.app, ["bookmarks", "--dry-run"])
        assert r.exit_code == 0
        assert applied == []
        assert "Would apply 1 operation(s)" in r.output

    def test_bookmarks_dry_run_json_reports_zero_operations(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        monkeypatch.setattr("rebrew.catalog.scan_reversed_dir", lambda *_a, **_k: [])
        result = runner.invoke(sync_cli.app, ["bookmarks", "--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {"dry_run": True, "operations": 0}
        assert result.stdout.count("{") == 1

    def test_create_functions_apply_error_exits_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        monkeypatch.setattr(sync_cli, "_probe_program_path", lambda ep, pp, j: pp)
        monkeypatch.setattr("rebrew.catalog.cached_function_list", lambda _cfg: [])
        monkeypatch.setattr(
            "rebrew.catalog.build_function_registry",
            lambda *a, **k: {
                0x1000: {"detected_by": ["list"], "canonical_size": 8, "size_by_tool": {"list": 8}}
            },
        )

        def _fake_apply(ops: list[dict], endpoint: str) -> tuple[int, int]:
            return 0, 1

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _fake_apply)
        result = runner.invoke(sync_cli.app, ["create-functions", "--json"])
        assert result.exit_code == 2, result.output
        payload = cli_payload(result)
        assert payload == {"applied": 0, "errors": 1, "operations": 1}
        assert result.stdout.count("{") == 1

    def test_pull_create_functions_json_is_one_document(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        monkeypatch.setattr(sync_cli, "_probe_program_path", lambda ep, pp, j: pp)

        def _import(cfg_: object, src: Path, **kwargs: object) -> dict:
            return {"state_dir": str(src), "created_vas": [0x1000]}

        monkeypatch.setattr("rebrew.binsync.importer.import_from_repo", _import)

        def _fake_apply(ops: list[dict], endpoint: str) -> tuple[int, int]:
            return 1, 1

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _fake_apply)
        state = tmp_path / "state"
        result = runner.invoke(
            sync_cli.app,
            ["pull", "--state-dir", str(state), "--create-functions", "--json"],
        )
        assert result.exit_code == 2, result.output
        payload = cli_payload(result)
        assert payload["state_dir"] == str(state)
        assert payload["create_functions"] == {"applied": 1, "errors": 1, "operations": 1}
        assert undocumented_members(payload, "sync pull") == []
        import json

        text = result.stdout.strip()
        _doc, end = json.JSONDecoder().raw_decode(text)
        assert text[end:].strip() == ""

    def test_summary_previews_export(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch_cfg(tmp_path, monkeypatch)
        calls: dict = {}

        def _fake_export(cfg_, out, **kw):
            calls["dry_run"] = kw.get("dry_run")
            return {"outdir": str(out), "functions": 0, "globals": 0, "structs": 0, "empty": True}

        monkeypatch.setattr("rebrew.binsync.export.export_state", _fake_export)
        monkeypatch.setattr(
            "rebrew.binsync.export.print_export_result",
            lambda result, **kw: (_ for _ in ()).throw(SystemExit(0)),
        )
        state = tmp_path / "state"
        r = runner.invoke(sync_cli.app, ["summary", "--state-dir", str(state)])
        assert calls["dry_run"] is True  # summary is a dry-run preview
        assert r.exit_code == 0


class TestMcpApplyFallback:
    """_mcp_apply falls back MCP->cli only when nothing was applied; after
    partial application it errors instead of re-applying."""

    def _ops(self) -> list[dict]:
        return [
            {"tool": "create-function", "args": {"address": "0x1000"}},
            {"tool": "create-function", "args": {"address": "0x2000"}},
        ]

    def test_clean_failure_falls_back_to_cli(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Transport dead before anything landed: CLI backend applies the ops."""

        cfg = _cfg(tmp_path)
        monkeypatch.setattr(
            "rebrew.ghidra.client.apply_commands_via_mcp",
            lambda ops, endpoint: (_ for _ in ()).throw(OSError("conn refused")),
        )
        applied: list[list[dict]] = []
        monkeypatch.setattr(
            "rebrew.ghidra.cli_backend.apply_commands_via_cli",
            lambda ops, **kw: applied.append(ops) or (len(ops), 0),
        )
        sync_cli._mcp_apply(self._ops(), "http://x", "/prog", False, cfg)
        assert applied == [self._ops()]

    def test_partial_application_errors_instead(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """McpApplyAborted (ops landed): error, never re-apply via CLI."""
        from typer import Exit

        from rebrew.ghidra.client import McpApplyAborted

        def _boom(ops: list[dict], endpoint: str) -> tuple[int, int]:
            raise McpApplyAborted("transport failed at op 2/2", applied=2, errors=1)

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _boom)
        cli_calls: list[list[dict]] = []
        monkeypatch.setattr(
            "rebrew.ghidra.cli_backend.apply_commands_via_cli",
            lambda ops, **kw: cli_calls.append(ops) or (0, 0),
        )
        with pytest.raises(Exit) as excinfo:
            sync_cli._mcp_apply(self._ops(), "http://x", "/prog", False, None)
        assert excinfo.value.exit_code == 2
        assert cli_calls == [], "CLI fallback must not re-apply partial ops"
        assert "may have been applied" in capsys.readouterr().err

    def test_partial_application_json_error(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """A partial apply exits 2 and emits the structured JSON error on stderr."""
        import json

        from typer import Exit

        from rebrew.ghidra.client import McpApplyAborted

        def _boom(ops: list[dict], endpoint: str) -> tuple[int, int]:
            raise McpApplyAborted("transport failed at op 2/2", applied=2, errors=1)

        monkeypatch.setattr("rebrew.ghidra.client.apply_commands_via_mcp", _boom)
        with pytest.raises(Exit) as excinfo:
            sync_cli._mcp_apply(self._ops(), "http://x", "/prog", True, None)
        assert excinfo.value.exit_code == 2
        data = json.loads(capsys.readouterr().err)
        assert data["error"]["kind"] == "failure"
        assert "may have been applied" in data["error"]["message"]
