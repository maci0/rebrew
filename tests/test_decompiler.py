"""Tests for rebrew.decompiler backend dispatch and helpers."""

import contextlib
import importlib.util
import json
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self
from unittest.mock import MagicMock, patch
lazy from collections.abc import Iterator

import pytest

from rebrew.config import ConfigWarning, ProjectConfig
from rebrew.decompiler import (
    _BACKEND_MAP,
    BACKEND_HELP_CHOICES,
    _clean_output,
    _find_re_tool,
    fetch_decompilation,
    fetch_ghidra,
    fetch_r2dec,
    fetch_r2ghidra,
)
from rebrew.ghidra.client import DEFAULT_MCP_ENDPOINT

_FIXTURES = Path(__file__).parent / "fixtures"


class TestAngrBackend:
    def test_only_unused_unicorn_diagnostic_is_filtered_during_import(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging

        from rebrew.angr_analysis import import_angr

        logger = logging.getLogger("angr.state_plugins.unicorn_engine")
        startup = 'failed loading "%s", unicorn support disabled (%s)'
        level, filters = logger.level, logger.filters.copy()

        def failed_import(name: str) -> None:
            assert name == "angr"
            logger.error(startup, "unicornlib.so", "during import")
            logger.error("engine error")
            raise ImportError("broken install")

        monkeypatch.setattr(importlib, "import_module", failed_import)
        with pytest.raises(ImportError, match="broken install"):
            import_angr()
        logger.error(startup, "unicornlib.so", "after import")
        assert [r.getMessage() for r in caplog.records if r.name == logger.name] == [
            "engine error",
            'failed loading "unicornlib.so", unicorn support disabled (after import)',
        ]
        assert (logger.level, logger.filters) == (level, filters)

    def test_explicit_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import angr_analysis, decompiler

        assert "angr" in decompiler.complete_backends("")
        assert "angr" not in decompiler._AUTO_PROBE_BACKENDS
        monkeypatch.setattr(angr_analysis, "angr_available", lambda: False)
        assert decompiler._check("angr", None).reason == "no-angr"

    @pytest.mark.skipif(importlib.util.find_spec("angr") is None, reason="requires [prove]")
    @pytest.mark.parametrize("binary", ["mini_pe.exe", "mini_mips32.elf"])
    def test_fixture_entry(self, binary: str, tmp_path: Path) -> None:
        code, backend = fetch_decompilation("angr", _FIXTURES / binary, 0x401000, tmp_path)
        assert backend == "angr"
        assert code and "{" in code and "}" in code

    @pytest.mark.skipif(importlib.util.find_spec("angr") is None, reason="requires [prove]")
    def test_unsupported_ne(self, tmp_path: Path) -> None:
        assert fetch_decompilation("angr", _FIXTURES / "mini_ne.exe", 0x10000, tmp_path) == (
            None,
            "angr",
        )

    def test_no_output(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        from rebrew import angr_analysis

        function = object()
        graph = SimpleNamespace(kb=SimpleNamespace(functions={0x401000: function}), model=object())
        decompile = MagicMock(return_value=SimpleNamespace(codegen=None))
        image = SimpleNamespace(
            cfg=graph,
            mapped=lambda va: va + 0x400000,
            project=SimpleNamespace(
                loader=SimpleNamespace(main_object=SimpleNamespace(contains_addr=lambda va: True)),
                analyses=SimpleNamespace(Decompiler=decompile),
            ),
        )
        monkeypatch.setattr(angr_analysis, "AngrImage", lambda path: image)
        for va in (0x1000, 0x2000):
            assert fetch_decompilation("angr", tmp_path / "game", va, tmp_path) == (None, "angr")

        decompile.assert_called_once_with(function, cfg=graph.model)
        decompile.side_effect = RuntimeError("codegen failed")
        assert fetch_decompilation("angr", tmp_path / "game", 0x1000, tmp_path) == (None, "angr")


class TestCleanOutput:
    def test_strips_and_trims(self) -> None:
        text = "\n\n\x1b[32mint main() {\x1b[0m\n  return 0;\n}\n\n"
        assert _clean_output(text) == "int main() {\n  return 0;\n}"

    def test_basic_escape(self) -> None:
        assert _clean_output("\x1b[31mhello\x1b[0m") == "hello"

    def test_no_escape(self) -> None:
        assert _clean_output("plain text") == "plain text"

    def test_multiple_escapes(self) -> None:
        assert _clean_output("\x1b[1m\x1b[32mint\x1b[0m x;") == "int x;"

    def test_empty_input(self) -> None:
        assert _clean_output("") is None

    def test_only_whitespace(self) -> None:
        assert _clean_output("\n  \n  \n") is None


class TestBackendDispatch:
    @pytest.fixture(autouse=True)
    def _no_project_cache(self) -> Iterator[None]:
        """The rizin project cache is module state; drop it around every test.

        ``fetch_r2ghidra`` registers a project dir on success, so a test that
        fails before its own cleanup would leak the entry into the next one.
        """
        import rebrew.decompiler as dc

        dc._clear_re_projects()
        yield
        dc._clear_re_projects()

    def test_busy_project_dir_stays_queued(self, tmp_path, monkeypatch, caplog) -> None:
        """A failed project delete stays queued for the next clear, and warns."""
        import logging

        import rebrew.decompiler as dc

        proj = tmp_path / "proj"
        proj.mkdir()

        def busy_remove(path) -> None:
            raise PermissionError("device busy")

        monkeypatch.setattr(dc, "remove_tree", busy_remove)
        with caplog.at_level(logging.WARNING, logger="rebrew.decompiler"):
            dc._re_remove_project_dir(str(proj))
        assert "could not remove r2 project dir" in caplog.text
        assert "device busy" in caplog.text
        assert dc._re_unremoved == [str(proj)]
        assert proj.is_dir()
        monkeypatch.undo()
        dc._re_flush_unremoved()
        assert not proj.exists()
        assert dc._re_unremoved == []

    def test_help_choices_name_every_selectable_backend(self) -> None:
        """Every registered backend is spelled in the shared --decompiler help.

        ``m2c`` shipped selectable on all four commands while three of the four
        help strings omitted it, so the help is pinned to the map.
        """
        listed = {name.strip() for name in BACKEND_HELP_CHOICES.split(",")}
        assert set(_BACKEND_MAP) <= listed
        assert "auto" in listed

    @pytest.mark.parametrize("command", ["decompile", "types recover", "skeleton"])
    def test_command_help_spells_every_backend(self, command: str) -> None:
        """The rendered ``--help`` of each command that takes a backend.

        Drives the real entry point, so a command re-spelling the list by hand
        (and drifting from the constant again) fails here.
        """
        from typer.testing import CliRunner

        from rebrew.app.main import app

        result = CliRunner().invoke(app, [*command.split(), "--help"])
        assert result.exit_code == 0, result.output
        rendered = " ".join(result.output.split())
        for name in _BACKEND_MAP:
            assert name in rendered, f"{command} --help omits backend {name}"

    @patch("rebrew.decompiler.shutil.which", return_value=None)
    def test_r2ghidra_no_tool(self, mock_which) -> None:
        result = fetch_r2ghidra(Path("/fake/binary"), 0x1000, Path("/fake"))
        assert result is None

    @patch("rebrew.decompiler.shutil.which", return_value=None)
    def test_r2dec_no_tool(self, mock_which) -> None:
        result = fetch_r2dec(Path("/fake/binary"), 0x1000, Path("/fake"))
        assert result is None

    def test_unknown_backend(self, capsys) -> None:
        code, name = fetch_decompilation("nonexistent", Path("/f"), 0x1000, Path("/f"))
        assert code is None
        assert name == "nonexistent"
        captured = capsys.readouterr()
        assert "unknown backend" in captured.err

    @patch.dict("rebrew.decompiler._states", clear=True)
    @patch("rebrew.decompiler._plugin_loaded", return_value=True)
    @patch(
        "rebrew.decompiler.shutil.which", side_effect=lambda x: "/usr/bin/r2" if x == "r2" else None
    )
    @patch("rebrew.decompiler.run_process_group")
    def test_r2ghidra_uses_r2(self, mock_run, _mock_which, _loaded, tmp_path: Path) -> None:
        binary = tmp_path / "target.bin"
        binary.write_bytes(b"MZ")

        def run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "-p" not in argv:
                project = Path(argv[3].removeprefix("aaa; Ps ").removesuffix("; q"))
                assert project.parent.is_dir()
                assert not project.exists()
                project.write_text("project script", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "int foo() {\n  return 1;\n}\n", "")

        mock_run.side_effect = run

        result = fetch_r2ghidra(binary, 0x1000, tmp_path)

        assert result == "int foo() {\n  return 1;\n}"
        # Session reuse: one full-analysis call (aaa + Ps persist), then the
        # cheap query reopens the project (-p) with no re-analysis.
        assert mock_run.call_count == 2
        init_args, init_kwargs = mock_run.call_args_list[0]
        assert init_args[0][:3] == ["r2", "-q", "-c"]
        assert init_args[0][3].startswith("aaa; Ps ") and init_args[0][3].endswith("; q")
        assert init_args[0][4] == str(binary)
        assert init_kwargs["cwd"] == tmp_path
        query_args, query_kwargs = mock_run.call_args_list[1]
        assert query_args[0][0] == "r2"
        assert query_args[0][2:4] == [
            "-p",
            init_args[0][3].removeprefix("aaa; Ps ").removesuffix("; q"),
        ]
        assert "aaa" not in query_args[0][5]
        assert "s 0x00001000; af; pdg" in query_args[0][5]
        assert query_args[0][6] == str(binary)
        assert query_kwargs["cwd"] == tmp_path
        assert query_kwargs["timeout"] == 120

    @patch.dict("rebrew.decompiler._states", clear=True)
    @patch("rebrew.decompiler._plugin_loaded", return_value=True)
    @patch(
        "rebrew.decompiler.shutil.which", side_effect=lambda x: "/usr/bin/rz" if x == "rz" else None
    )
    @patch("rebrew.decompiler.run_process_group")
    def test_r2ghidra_uses_rz(self, mock_run, _mock_which, _loaded, tmp_path: Path) -> None:
        binary = tmp_path / "target.bin"
        binary.write_bytes(b"MZ")
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="int bar() {\n  return 2;\n}\n",
            stderr="",
        )

        result = fetch_r2ghidra(binary, 0x1000, tmp_path)

        assert result == "int bar() {\n  return 2;\n}"
        args, _kwargs = mock_run.call_args
        assert args[0][0] == "rz"
        query_path = Path(args[0][3])
        assert query_path.name == "analysis.rzdb"
        assert f"Ps {query_path};" in mock_run.call_args_list[0].args[0][3]


class TestFindReTool:
    @patch("rebrew.decompiler.shutil.which", return_value=None)
    def test_neither_installed(self, _mock_which) -> None:
        assert _find_re_tool() is None

    @patch(
        "rebrew.decompiler.shutil.which", side_effect=lambda x: "/usr/bin/r2" if x == "r2" else None
    )
    def test_only_r2(self, _mock_which) -> None:
        assert _find_re_tool() == "r2"

    @patch(
        "rebrew.decompiler.shutil.which", side_effect=lambda x: "/usr/bin/rz" if x == "rz" else None
    )
    def test_only_rz(self, _mock_which) -> None:
        assert _find_re_tool() == "rz"

    @patch(
        "rebrew.decompiler.shutil.which",
        side_effect=lambda x: f"/usr/bin/{x}" if x in ("rz", "r2") else None,
    )
    def test_both_prefers_rz(self, _mock_which) -> None:
        assert _find_re_tool() == "rz"


class TestAutoFallback:
    @patch.dict(
        "rebrew.decompiler._BACKEND_MAP",
        {
            "r2ghidra": lambda *a, **kw: None,
            "r2dec": lambda *a, **kw: None,
            "ghidra": lambda *a, **kw: None,
        },
    )
    def test_all_fail(self) -> None:
        code, name = fetch_decompilation("auto", Path("/f"), 0x1000, Path("/f"))
        assert code is None
        assert name == "auto"

    @patch.dict(
        "rebrew.decompiler._BACKEND_MAP",
        {
            "r2ghidra": lambda *a, **kw: None,
            "r2dec": lambda *a, **kw: "int x;",
            "ghidra": lambda *a, **kw: None,
        },
    )
    def test_r2dec_fallback(self) -> None:
        code, name = fetch_decompilation("auto", Path("/f"), 0x1000, Path("/f"))
        assert code == "int x;"
        assert name == "r2dec"

    @patch.dict(
        "rebrew.decompiler._BACKEND_MAP",
        {
            "r2ghidra": lambda *a, **kw: "void f() {}",
            "r2dec": lambda *a, **kw: None,
            "ghidra": lambda *a, **kw: None,
        },
    )
    def test_r2ghidra_first(self) -> None:
        code, name = fetch_decompilation("auto", Path("/f"), 0x1000, Path("/f"))
        assert code == "void f() {}"
        assert name == "r2ghidra"

    @patch.dict(
        "rebrew.decompiler._BACKEND_MAP",
        {"r2ghidra": lambda *a, **kw: "void f() {}"},
    )
    def test_explicit_backend(self) -> None:
        code, name = fetch_decompilation("r2ghidra", Path("/f"), 0x1000, Path("/f"))
        assert code == "void f() {}"
        assert name == "r2ghidra"


class TestGenerateSkeletonWithDecomp:
    """Test that generate_skeleton embeds decompilation correctly."""

    def test_no_decomp_default(self) -> None:
        """Without decomp_code, skeleton has TODO placeholder."""
        from rebrew.skeleton import generate_skeleton

        cfg = ProjectConfig(root=Path("/fake"))
        cfg.cflags_presets = {"GAME": "/O2 /Gd"}
        cfg.target_binary = Path("/fake/bin")

        result = generate_skeleton(cfg, 0x10001000, "FUN_10001000", "GAME")
        assert "/* TODO:" in result
        assert "Decompilation" not in result

    def test_with_decomp_code(self) -> None:
        """With decomp_code, skeleton embeds the decompilation block."""
        from rebrew.skeleton import generate_skeleton

        cfg = ProjectConfig(root=Path("/fake"))
        cfg.cflags_presets = {"GAME": "/O2 /Gd"}
        cfg.target_binary = Path("/fake/bin")

        result = generate_skeleton(
            cfg,
            0x10001000,
            "FUN_10001000",
            "GAME",
            decomp_code="int foo() { return 42; }",
            decomp_backend="r2ghidra",
        )
        assert "/* === Decompilation (r2ghidra) === */" in result
        assert "int foo() { return 42; }" in result
        assert "/* === End decompilation === */" in result
        # No TODO placeholder when decomp is present
        assert "/* TODO:" not in result.split("/* === End decompilation === */")[-1]

    def test_msvcrt_with_decomp(self) -> None:
        """MSVCRT origin also embeds decompilation."""
        from rebrew.skeleton import generate_skeleton

        cfg = ProjectConfig(root=Path("/fake"))
        cfg.cflags_presets = {"MSVCRT": "/O1"}
        cfg.target_binary = Path("/fake/bin")

        result = generate_skeleton(
            cfg,
            0x1001E000,
            "crt_init",
            "MSVCRT",
            decomp_code="void crt_init() {}",
            decomp_backend="r2dec",
        )
        assert "/* === Decompilation (r2dec) === */" in result
        assert "void crt_init() {}" in result


_real_import_module = __import__("importlib").import_module


def _make_sync_import_mock() -> Any:
    """Build an importlib.import_module side_effect that returns real sync module."""
    from rebrew import ghidra as _sync_mod

    def _side_effect(name: str) -> Any:
        if name == "rebrew.ghidra":
            return _sync_mod
        return _real_import_module(name)

    return _side_effect


def _mock_httpx_client(response_json: dict | None, status_code: int = 200) -> MagicMock:
    """Build a mock httpx.Client context manager returning *response_json*."""
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.headers = {"Mcp-Session-Id": "test-session", "content-type": "application/json"}
    if response_json is not None:
        mock_resp.json.return_value = response_json
        mock_resp.text = "{}"
        body = json.dumps(response_json).encode()
    else:
        mock_resp.json.side_effect = ValueError
        mock_resp.text = ""
        body = b""
    mock_resp.iter_bytes.side_effect = lambda: iter([body])
    mock_client = MagicMock()
    mock_client.post.return_value = mock_resp
    # tools/call streams; record it in post's call list beside initialize.
    mock_client.stream.side_effect = lambda _method, url, **kw: contextlib.nullcontext(
        mock_client.post(url, **kw)
    )
    mock_client.__enter__ = lambda self: mock_client
    mock_client.__exit__ = lambda self, *a: None
    return mock_client


def _mcp_result(text_content: str) -> dict:
    """Wrap *text_content* in the MCP JSON-RPC result envelope."""
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": text_content}],
        },
    }


class TestGhidraBackend:
    def test_requests_get_decompilation_for_the_address(self) -> None:
        """The ReVa tool name and argument keys are the whole contract with
        Ghidra; a canned-response mock would hide a typo in either."""
        import json

        mock_client = _mock_httpx_client(_mcp_result(json.dumps("int foo(void) { return 42; }")))

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            assert fetch_ghidra(Path("/fake/target.dll"), 0x1000) == "int foo(void) { return 42; }"

        calls = [c for c in mock_client.post.call_args_list if c.kwargs.get("json")]
        methods = [c.kwargs["json"].get("method") for c in calls]
        assert methods == ["initialize", "tools/call"], methods
        assert calls[0].args[0] == "http://localhost:8080/mcp/message"
        assert calls[1].args[0] == "http://localhost:8080/mcp/message"
        assert calls[1].kwargs["json"]["params"] == {
            "name": "get-decompilation",
            "arguments": {"programPath": "/target.dll", "functionNameOrAddress": "0x00001000"},
        }

    def test_explicit_program_path_and_endpoint_are_forwarded(self) -> None:
        import json

        mock_client = _mock_httpx_client(_mcp_result(json.dumps("int bar(void) { return 1; }")))

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            fetch_ghidra(
                Path("/fake/target.dll"),
                0x20,
                program_path="/srv/target.dll",
                endpoint="http://g:9999/mcp",
            )

        urls = {c.args[0] for c in mock_client.post.call_args_list if c.args}
        assert urls == {"http://g:9999/mcp"}, urls
        tool_call = next(
            c
            for c in mock_client.post.call_args_list
            if c.kwargs.get("json", {}).get("method") == "tools/call"
        )
        assert tool_call.kwargs["json"]["params"]["arguments"] == {
            "programPath": "/srv/target.dll",
            "functionNameOrAddress": "0x00000020",
        }

    def test_returns_string_result(self) -> None:
        import json

        mock_client = _mock_httpx_client(_mcp_result(json.dumps("int foo() {\n  return 42;\n}")))

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000)

        assert result == "int foo() {\n  return 42;\n}"

    def test_returns_dict_with_decompilation_key(self) -> None:
        import json

        mock_client = _mock_httpx_client(
            _mcp_result(json.dumps({"decompilation": "void bar() {}"}))
        )

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000)

        assert result == "void bar() {}"

    def test_returns_dict_with_text_key(self) -> None:
        import json

        mock_client = _mock_httpx_client(_mcp_result(json.dumps({"text": "int baz();"})))

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000)

        assert result == "int baz();"

    def test_returns_none_on_empty_response(self) -> None:
        mock_client = _mock_httpx_client(None, status_code=200)

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000)

        assert result is None

    def test_returns_none_on_connection_error(self) -> None:
        import warnings

        mock_client = MagicMock()
        mock_client.__enter__ = MagicMock(side_effect=ConnectionError("refused"))
        mock_client.__exit__ = lambda *a: None

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
            warnings.catch_warnings(record=True) as caught,
        ):
            warnings.simplefilter("always")
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000)

        assert result is None
        assert any(
            issubclass(w.category, UserWarning) and "0x00001000" in str(w.message) for w in caught
        )

    def test_uses_custom_endpoint(self) -> None:
        import json

        mock_client = _mock_httpx_client(_mcp_result(json.dumps("int x;")))

        custom_ep = "http://myhost:9999/mcp/message"
        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000, endpoint=custom_ep)

        assert result == "int x;"
        post_calls = mock_client.post.call_args_list
        assert post_calls
        assert all(custom_ep in str(call) for call in post_calls)

    def test_uses_default_endpoint(self) -> None:
        import json

        mock_client = _mock_httpx_client(_mcp_result(json.dumps("int x;")))

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000)

        assert result == "int x;"
        post_calls = mock_client.post.call_args_list
        assert post_calls
        assert all(DEFAULT_MCP_ENDPOINT in str(call) for call in post_calls)

    def test_sends_correct_program_path(self) -> None:
        import json

        mock_client = _mock_httpx_client(_mcp_result(json.dumps("int x;")))

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/some/dir/LEGO1.DLL"), 0xABCD)

        assert result == "int x;"
        post_calls = mock_client.post.call_args_list
        tool_call = [c for c in post_calls if "get-decompilation" in str(c)]
        assert len(tool_call) == 1
        payload = tool_call[0][1]["json"] if "json" in tool_call[0][1] else tool_call[0][0][1]
        assert payload["params"]["arguments"]["programPath"] == "/LEGO1.DLL"
        assert payload["params"]["arguments"]["functionNameOrAddress"] == "0x0000ABCD"

    def test_dispatch_passes_endpoint_for_ghidra(self) -> None:
        mock_fn = MagicMock(return_value="int x;")
        with patch.dict("rebrew.decompiler._BACKEND_MAP", {"ghidra": mock_fn}):
            code, name = fetch_decompilation(
                "ghidra", Path("/f"), 0x1000, Path("/f"), endpoint="http://custom:8080/mcp"
            )
        assert code == "int x;"
        assert name == "ghidra"
        mock_fn.assert_called_once_with(
            Path("/f"),
            0x1000,
            root=Path("/f"),
            endpoint="http://custom:8080/mcp",
            program_path=None,
        )

    def test_dispatch_forwards_endpoint_to_every_backend(self) -> None:
        # fetch_decompilation forwards endpoint/program_path uniformly;
        # only fetch_ghidra consumes endpoint (others take **_kwargs), so
        # r2ghidra must also receive it. A dispatcher that special-cased
        # r2 to drop kwargs would fail here — and only here; the r2ghidra
        # backend itself is covered through _fetch_re/fetch_r2ghidra tests.
        mock_fn = MagicMock(return_value="int y;")
        with patch.dict("rebrew.decompiler._BACKEND_MAP", {"r2ghidra": mock_fn}):
            code, name = fetch_decompilation(
                "r2ghidra", Path("/f"), 0x1000, Path("/f"), endpoint="http://unused"
            )
        assert code == "int y;"
        assert name == "r2ghidra"
        mock_fn.assert_called_once_with(
            Path("/f"), 0x1000, root=Path("/f"), endpoint="http://unused", program_path=None
        )

    def test_cleans_ansi_from_mcp_response(self) -> None:
        import json

        raw = "\x1b[32mint foo() {\x1b[0m\n  return 1;\n}\n"
        mock_client = _mock_httpx_client(_mcp_result(json.dumps(raw)))

        with (
            patch(
                "rebrew.decompiler.importlib.import_module",
                side_effect=_make_sync_import_mock(),
            ),
            patch("httpx.Client", return_value=mock_client),
        ):
            result = fetch_ghidra(Path("/fake/target.dll"), 0x1000)

        assert result == "int foo() {\n  return 1;\n}"


class TestRunRe:
    def test_disallowed_command_raises(self, tmp_path: Path) -> None:
        from rebrew.decompiler import _run_re

        with pytest.raises(ValueError, match="disallowed radare2 command"):
            _run_re(tmp_path / "x", 0x1000, "rm -rf", tmp_path)

    def test_no_tool_returns_none(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: None)
        assert dc._run_re(tmp_path / "x", 0x1000, "pdg", tmp_path) is None

    def test_success_returns_cleaned_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")
        monkeypatch.setattr(
            dc,
            "run_process_group",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="\x1b[0m  int f(void) {}\n"),
        )
        out = dc._run_re(tmp_path / "x", 0x1000, "pdg", tmp_path)
        assert out == "  int f(void) {}"  # _clean_output trims blank lines, not indent

    def test_nonzero_returns_none(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")
        monkeypatch.setattr(
            dc,
            "run_process_group",
            lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="bad binary\n"),
        )
        with pytest.warns(UserWarning, match="exited 1 analyzing x: bad binary"):
            assert dc._run_re(tmp_path / "x", 0x1000, "pdg", tmp_path) is None

    def test_timeout_warns(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import subprocess

        import rebrew.decompiler as dc

        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")

        def _boom(*a: object, **k: object) -> object:
            raise subprocess.TimeoutExpired("rz", 120)

        monkeypatch.setattr(dc, "run_process_group", _boom)
        with pytest.warns(UserWarning, match="timed out"):
            assert dc._run_re(tmp_path / "x", 0x1000, "pdg", tmp_path) is None

    def test_oserror_warns(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")

        def _boom(*a: object, **k: object) -> object:
            raise OSError("rz missing")

        monkeypatch.setattr(dc, "run_process_group", _boom)
        try:
            # Analysis runs first: the OSError surfaces as an analysis warning
            # and no query is attempted.
            with pytest.warns(UserWarning, match="failed analyzing"):
                assert dc._run_re(tmp_path / "x", 0x1000, "pdg", tmp_path) is None
        finally:
            dc._clear_re_projects()

    def test_query_oserror_warns(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """OSError on the query (analysis healthy) warns 'failed decompiling'."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")
        state = {"n": 0}

        def _flaky(*a: object, **k: object) -> object:
            state["n"] += 1
            if state["n"] == 1:  # analysis succeeds
                cmd = a[0]
                assert isinstance(cmd, list)
                proj = cmd[3].split("Ps ", 1)[1].split(";", 1)[0].strip()
                Path(proj).write_bytes(b"database")
                Path(Path(proj).parent, "rebrew_tool.sha256").write_text("rz\n", encoding="utf-8")
                return SimpleNamespace(returncode=0, stdout="")
            raise OSError("rz missing")

        monkeypatch.setattr(dc, "run_process_group", _flaky)
        try:
            with pytest.warns(UserWarning, match="failed decompiling"):
                assert dc._run_re(tmp_path / "x", 0x1000, "pdg", tmp_path) is None
        finally:
            dc._clear_re_projects()


class TestFetchBackends:
    def test_missing_binary_returns_none(self, tmp_path: Path) -> None:
        from rebrew.decompiler import fetch_r2dec, fetch_r2ghidra

        assert fetch_r2ghidra(tmp_path / "nope", 0x1000, tmp_path) is None
        assert fetch_r2dec(tmp_path / "nope", 0x1000, tmp_path) is None


class TestKunaBackend:
    def test_fetch_kuna_absent_binary(self) -> None:
        from rebrew.decompiler import fetch_kuna

        assert fetch_kuna(Path("/nonexistent.bin"), 0x401000, Path("/tmp")) is None

    def test_fetch_kuna_no_tool(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(dc.shutil, "which", lambda n: None)
        assert dc.fetch_kuna(binary, 0x401000, tmp_path) is None

    def test_fetch_kuna_parses_stdout(self, tmp_path: Path, monkeypatch) -> None:

        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")

        class _R:
            returncode = 0
            stdout = "\n\n  /* Kuna v1.0 */\nint FUN_00401000(void) { return 0; }\n\n"
            stderr = ""

        monkeypatch.setattr(dc.shutil, "which", lambda n: "/usr/bin/kuna")

        def _run(cmd, **kw):
            assert cmd[0] == "/usr/bin/kuna"
            assert cmd[1] == "decompile"
            assert cmd[3] == "0x401000"
            assert "--addr" in cmd
            return _R()

        monkeypatch.setattr(dc, "run_process_group", _run)
        out = dc.fetch_kuna(binary, 0x401000, tmp_path)
        assert out is not None
        assert "Kuna v1.0" in out
        assert "FUN_00401000" in out

    def test_fetch_kuna_failure_returns_none(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")

        class _R:
            returncode = 1
            stdout = ""
            stderr = "boom"

        monkeypatch.setattr(dc.shutil, "which", lambda n: "/usr/bin/kuna")
        monkeypatch.setattr(dc, "run_process_group", lambda *a, **k: _R())
        with pytest.warns(UserWarning, match="boom"):
            assert dc.fetch_kuna(binary, 0x401000, tmp_path) is None

    def test_fetch_kuna_blank_output_is_reported(self, tmp_path: Path, monkeypatch) -> None:
        """Exit 0 with nothing printed is no decompilation, and says so."""
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        self._fake_kuna(monkeypatch, returncode=0, stdout="\n  \n", stderr="note: no function\n")
        with pytest.warns(UserWarning, match=r"kuna printed no code for 0x00401000 .*no function"):
            assert dc.fetch_kuna(binary, 0x401000, tmp_path) is None

    # Recorded from `kuna decompile tests/fixtures/mini_pe.exe 0x40104c --addr` (the IAT slot of GetTickCount).
    _KUNA_160_IMPORT = "// 0x40104c: external symbol -- no code at this address in this module\n"
    _KUNA_993_IMPORT_STDERR = (
        'error: selector "0x40104c" identifies import GetTickCount at 0x40104c; '
        "the IAT slot contains a loader-written pointer, not a function body\n"
    )

    def _fake_kuna(self, monkeypatch, *, returncode: int, stdout: str, stderr: str):
        import rebrew.decompiler as dc

        class _R:
            pass

        _R.returncode, _R.stdout, _R.stderr = returncode, stdout, stderr
        monkeypatch.setattr(dc.shutil, "which", lambda n: "/usr/bin/kuna")
        monkeypatch.setattr(dc, "run_process_group", lambda *a, **k: _R())

    def test_kuna_import_refusal_is_a_typed_no_body(self, tmp_path: Path, monkeypatch) -> None:
        """v1.993+ exits 1 on an IAT import; that is 'no body here', not an unnamed failure."""
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        self._fake_kuna(monkeypatch, returncode=1, stdout="", stderr=self._KUNA_993_IMPORT_STDERR)
        with pytest.raises(dc.KunaNoBodyError, match="GetTickCount"):
            dc.fetch_kuna(binary, 0x40104C, tmp_path)
        with pytest.raises(ValueError, match="no function body"):
            dc.kuna_seed_source(binary, 0x40104C, tmp_path)

    def test_kuna_import_refusal_is_no_decompilation_for_a_named_backend(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        self._fake_kuna(monkeypatch, returncode=1, stdout="", stderr=self._KUNA_993_IMPORT_STDERR)
        assert dc.fetch_decompilation("kuna", binary, 0x40104C, tmp_path) == (None, "kuna")

    def test_kuna_160_import_comment_is_still_rejected_as_a_seed(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        self._fake_kuna(monkeypatch, returncode=0, stdout=self._KUNA_160_IMPORT, stderr="")
        with pytest.raises(ValueError, match="Kuna output rejected"):
            dc.kuna_seed_source(binary, 0x40104C, tmp_path)

    def test_a_real_kuna_error_is_reported_not_swallowed(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        self._fake_kuna(monkeypatch, returncode=1, stdout="", stderr="error: out of memory\n")
        with pytest.warns(UserWarning, match="out of memory"):
            assert dc.fetch_kuna(binary, 0x401000, tmp_path) is None

    def test_fetch_kuna_leaves_spec_lookup_to_kuna(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without KUNA_SPECS, kuna runs on the inherited environment: it carries its own specs.

        rebrew used to inject the first pypcode or rizin ``x86/data/languages`` directory it found,
        which kuna v1.993+ rejects ("it holds no Ghidra/Processors tree"), so a working kuna
        failed whenever one of those was installed.
        """
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(dc.shutil, "which", lambda n: "/usr/bin/kuna")
        monkeypatch.delenv("KUNA_SPECS", raising=False)
        seen: dict = {}

        class _R:
            returncode = 0
            stdout = "int f(void) { return 0; }\n"
            stderr = ""

        def _run(cmd, **kw):
            seen.update(kw)
            return _R()

        monkeypatch.setattr(dc, "run_process_group", _run)
        assert dc.fetch_kuna(binary, 0x401000, tmp_path) == "int f(void) { return 0; }"
        assert seen["env"] is None

    def test_fetch_kuna_drops_a_blank_specs_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``KUNA_SPECS='  '`` is unset, not an override: kuna must not be handed it."""
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(dc.shutil, "which", lambda n: "/usr/bin/kuna")
        monkeypatch.setenv("KUNA_SPECS", "  ")
        seen: dict = {}

        class _R:
            returncode = 0
            stdout = "int f(void) { return 0; }\n"
            stderr = ""

        def _run(cmd, **kw):
            seen.update(kw)
            return _R()

        monkeypatch.setattr(dc, "run_process_group", _run)
        assert dc.fetch_kuna(binary, 0x401000, tmp_path) == "int f(void) { return 0; }"
        assert "KUNA_SPECS" not in seen["env"]
        assert seen["env"]["PATH"]

    def test_fetch_kuna_honors_explicit_specs(self, tmp_path: Path, monkeypatch) -> None:
        """An explicit KUNA_SPECS directory is inherited as is."""
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        explicit = tmp_path / "custom-specs"
        explicit.mkdir()
        monkeypatch.setattr(dc.shutil, "which", lambda n: "/usr/bin/kuna")
        monkeypatch.setenv("KUNA_SPECS", str(explicit))

        seen: dict = {}

        class _R:
            returncode = 0
            stdout = "int f(void) { return 0; }\n"
            stderr = ""

        def _run(cmd, **kw):
            seen.update(kw)
            return _R()

        monkeypatch.setattr(dc, "run_process_group", _run)
        assert dc.fetch_kuna(binary, 0x401000, tmp_path) == "int f(void) { return 0; }"
        assert seen.get("env") is None

    def test_fetch_kuna_drops_a_specs_override_that_is_not_a_directory(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A KUNA_SPECS left pointing at a moved dir is reported, not honored.

        Handed to kuna it fails every decompile ("no SLEIGH specs at ..."); without it kuna
        reads its own specs.
        """
        import rebrew.decompiler as dc

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(dc.shutil, "which", lambda n: "/usr/bin/kuna")
        monkeypatch.setenv("KUNA_SPECS", str(tmp_path / "moved"))

        seen: dict = {}

        class _R:
            returncode = 0
            stdout = "int f(void) { return 0; }\n"
            stderr = ""

        def _run(cmd, **kw):
            seen.update(kw)
            return _R()

        monkeypatch.setattr(dc, "run_process_group", _run)
        with pytest.warns(ConfigWarning, match="KUNA_SPECS"):
            assert dc.fetch_kuna(binary, 0x401000, tmp_path) == "int f(void) { return 0; }"
        assert "KUNA_SPECS" not in seen["env"]

    def test_kuna_specs_relative_override_is_dropped(self, tmp_path: Path, monkeypatch) -> None:
        """A relative KUNA_SPECS must not resolve specs against the cwd.

        ``rebrew cfg effective`` refuses it as non-absolute; the decompiler
        honored it whenever a like-named dir sat under the cwd.
        """
        import rebrew.decompiler as dc

        monkeypatch.chdir(tmp_path)
        specs = tmp_path / "relative" / "specs"
        specs.mkdir(parents=True)
        monkeypatch.setenv("KUNA_SPECS", "relative/specs")
        monkeypatch.setattr(dc, "_WARNED_KUNA_SPECS", {})
        with pytest.warns(ConfigWarning, match="must be an absolute path"):
            assert dc._kuna_specs_override() is None

    def test_warned_kuna_specs_registry_is_bounded(self, tmp_path: Path, monkeypatch) -> None:
        """Distinct bad KUNA_SPECS paths cannot grow the warn-once latch forever."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc, "_WARNED_KUNA_SPECS", {})
        monkeypatch.setattr(dc, "_WARNED_KUNA_SPECS_MAX", 4)
        for i in range(10):
            monkeypatch.setenv("KUNA_SPECS", str(tmp_path / f"bad-{i}"))
            dc._kuna_specs_override()
        assert len(dc._WARNED_KUNA_SPECS) == 4
        assert str(tmp_path / "bad-9") in dc._WARNED_KUNA_SPECS
        assert str(tmp_path / "bad-0") not in dc._WARNED_KUNA_SPECS

    @pytest.mark.skipif(
        shutil.which("kuna") is None, reason="requires the optional Kuna executable"
    )
    def test_real_kuna_decompiles_with_no_specs_configured(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.decompiler as dc

        monkeypatch.delenv("KUNA_SPECS", raising=False)
        code = dc.fetch_kuna(_FIXTURES / "mini_pe.exe", 0x401000, tmp_path)
        assert code is not None and "sub_401000" in code

    @pytest.mark.skipif(
        shutil.which("kuna") is None, reason="requires the optional Kuna executable"
    )
    def test_real_kuna_refusal_of_a_specs_dir_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An explicit KUNA_SPECS without kuna's spec tree fails the decompile with kuna's reason."""
        import rebrew.decompiler as dc

        languages = tmp_path / "languages"
        languages.mkdir()
        monkeypatch.setenv("KUNA_SPECS", str(languages))
        with pytest.warns(UserWarning, match=r"kuna failed decompiling 0x00401000 .*KUNA_SPECS"):
            assert dc.fetch_kuna(_FIXTURES / "mini_pe.exe", 0x401000, tmp_path) is None

    def test_kuna_seed_source_fixes_pseudo_types(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(
            dc,
            "fetch_kuna",
            lambda b, va, root: "undefined4 FUN_00401000(void) { return 1; }\n",
        )
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert "int FUN_00401000(void)" in seed  # pseudo-type fixed

    def test_kuna_seed_source_rejects_garbage(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc, "fetch_kuna", lambda b, va, root: "#### not c ####")
        with pytest.raises(ValueError, match="Kuna output rejected"):
            dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)

    def test_kuna_seed_drops_the_annotations_to_fit_the_budget(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """kuna v1.994's `// reg | stack` variable annotations are 1.6 KB of this seed.

        The recorded v1.994 text of test_sse2.exe 0x401000 gave an 8992-char seed with them, over
        MAX_SEED_CHARS (8000), and 7368 without.
        """
        import rebrew.decompiler as dc
        from rebrew.matching.llm_seed import MAX_SEED_CHARS

        text = (
            Path(__file__).parent / "fixtures/kuna/test_sse2_sub_401000_kuna_1.994.c"
        ).read_text(encoding="utf-8")
        monkeypatch.setattr(dc, "fetch_kuna", lambda b, va, root: text)
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert "//" not in seed
        assert len(seed) <= MAX_SEED_CHARS
        assert all(line == line.rstrip() for line in seed.splitlines())

    def test_kuna_seed_keeps_slashes_inside_string_literals(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import rebrew.decompiler as dc

        text = (
            "int sub_401000(void) // return-dupe\n{\n  char *v1; // eax\n"
            '  v1 = "http://a.b/c"; // note\n  return 0;\n}\n'
        )
        monkeypatch.setattr(dc, "fetch_kuna", lambda b, va, root: text)
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert '"http://a.b/c"' in seed
        assert "return-dupe" not in seed and "// eax" not in seed and "// note" not in seed

    def test_kuna_seed_with_a_trigraph_literal_is_left_untouched(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Comment masking also applies trigraphs, which would rewrite a `"??="` literal: skip it."""
        import rebrew.decompiler as dc

        text = 'int sub_401000(void)\n{\n  char *v1; // eax\n  v1 = "??=";\n  return 0;\n}\n'
        monkeypatch.setattr(dc, "fetch_kuna", lambda b, va, root: text)
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert '"??="' in seed

    def test_kuna_seed_keeps_unicode_line_separator_inside_literal(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """U+2028 inside a C literal is content, not a line break (C ends lines at LF only).

        ``str.splitlines`` also breaks on U+2028/U+0085/VT/FF, so stripping
        annotations by split-and-join would rewrite ``"a\\u2028b"`` to a
        two-line literal. ``split_source_lines`` keeps it one line.
        """
        import rebrew.decompiler as dc

        text = 'int sub_401000(void)\n{\n  char *v1; // eax\n  v1 = "a\u2028b";\n  return 0;\n}\n'
        monkeypatch.setattr(dc, "fetch_kuna", lambda b, va, root: text)
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert '"a\u2028b"' in seed
        assert "// eax" not in seed

    def test_kuna_seed_source_none_when_fetch_fails(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc, "fetch_kuna", lambda b, va, root: None)
        assert dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path) is None

    def test_kuna_seed_declares_address_labels(self, tmp_path: Path, monkeypatch) -> None:
        """Kuna's s_/dat_/sub_ labels must be declared or the seed cannot build."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(
            dc,
            "fetch_kuna",
            lambda b, va, root: (
                "int sub_401000(void) {\n  dat_401100 = 1;\n  return sub_401200(s_401300);\n}\n"
            ),
        )
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert "extern int dat_401100;" in seed
        assert "extern char s_401300[];" in seed
        assert "int sub_401200();" in seed

    def test_kuna_seed_assignment_is_not_a_declaration(self, tmp_path: Path, monkeypatch) -> None:
        """`dat_x = ...` at statement level must still get a declaration."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(
            dc,
            "fetch_kuna",
            lambda b, va, root: "int sub_401000(void) { dat_401100 = 1; return 0; }\n",
        )
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert "extern int dat_401100;" in seed

    def test_kuna_seed_leaves_own_declaration_alone(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.decompiler as dc

        monkeypatch.setattr(
            dc,
            "fetch_kuna",
            lambda b, va, root: (
                "extern int dat_401100;\nint sub_401000(void) { dat_401100 = 1; return 0; }\n"
            ),
        )
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert seed.count("extern int dat_401100;") == 1

    def test_kuna_seed_keeps_external_pointer_array_declarations(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A pointer array named ``dat_`` is already a declaration.

        The name sat inside parentheses, so the seed added
        ``extern int dat_00401100`` beside the definition.
        ``__cdecl`` and ``const`` stay declared too.
        """
        import rebrew.decompiler as dc

        samples = [
            "extern char (__cdecl *dat_00401100)[4];\nint sub_401000(void) { return dat_00401100[0][0]; }\n",
            "extern int (*dat_00401100[2])[3];\nint sub_401000(void) { return dat_00401100[0][0]; }\n",
            "extern int (* const dat_00401100[2])[3];\nint sub_401000(void) { return 0; }\n",
            "extern void (__cdecl *sub_00401200)(int);\nint sub_401000(void) { return 0; }\n",
        ]
        for source in samples:
            monkeypatch.setattr(dc, "fetch_kuna", lambda b, va, root, source=source: source)
            seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
            assert seed is not None
            assert "extern int dat_00401100;" not in seed
            assert "int sub_00401200();" not in seed
            assert source.split(";", 1)[0] in seed

    def test_kuna_declarations_ignore_a_use_on_a_static_line(self) -> None:
        """A one-line static body does not declare the labels it uses."""
        import rebrew.decompiler as dc

        source = "static int sub_401000(void) { return dat_401100; }\n"
        assert dc._kuna_declarations(source) == ["extern int dat_401100;"]

    def test_kuna_declarations_ignore_an_initializer_use(self) -> None:
        import rebrew.decompiler as dc

        source = "static int dat_401100 = sub_401200();\n"
        assert dc._kuna_declarations(source) == ["int sub_401200();"]

    def test_kuna_declarations_keep_every_name_on_one_extern(self) -> None:
        """Both labels on one extern line count as declared."""
        import rebrew.decompiler as dc

        source = (
            "extern int dat_401100, dat_401200;\n"
            "int sub_401000(void) { return dat_401100 + dat_401200; }\n"
        )
        assert dc._kuna_declarations(source) == []

    def test_kuna_seed_maps_c99_isms(self, tmp_path: Path, monkeypatch) -> None:
        """msvc-6.0 is C89: `bool`, `true`/`false` and `NULL` must be spelled out."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(
            dc,
            "fetch_kuna",
            lambda b, va, root: (
                "int sub_401000(void) {\n"
                "  bool v1;\n"
                "  v1 = (NULL != 0) ? true : false;\n"
                "  return v1;\n"
                "}\n"
            ),
        )
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert "int v1;" in seed
        assert "NULL" not in seed
        assert "true" not in seed
        assert "false" not in seed

    def test_kuna_seed_rewrites_indirect_call(self, tmp_path: Path, monkeypatch) -> None:
        """A cast-to-int applied to a dereferenced pointer then called is not C."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(
            dc,
            "fetch_kuna",
            lambda b, va, root: (
                "int sub_401000(void) {\n"
                "  int v1;\n"
                "  v1 = (int)(**(void **)(sub_401100 * 4))();\n"
                "  return v1;\n"
                "}\n"
            ),
        )
        seed = dc.kuna_seed_source(tmp_path / "x.exe", 0x401000, tmp_path)
        assert seed is not None
        assert "((int (*)())(*(void **)(sub_401100 * 4)))(" in seed


# Synthetic MIPS function (big-endian) used across the m2c tests:
#   beq $zero, $zero, +4 ; nop (delay slot) ; li $v0, 1 ; jr $ra ; addiu $sp, $sp, 8
_MIPS_BE_BYTES = bytes.fromhex("10000001000000002402000103e0000827bd0008")


def _mips_info(raw: bytes = _MIPS_BE_BYTES) -> SimpleNamespace:
    return SimpleNamespace(
        arch="mips32",
        endian="big",
        format="elf",
        image_base=0,
        sections={},
        text_va=0x1000,
        text_size=len(raw),
        text_raw_offset=0,
        data=raw,
    )


class TestM2CBackend:
    def test_target_map(self) -> None:
        from rebrew.decompiler import _m2c_target

        assert _m2c_target(SimpleNamespace(arch="mips32", endian="big")) == "mips-ido-c"
        assert _m2c_target(SimpleNamespace(arch="mips32", endian="little")) == "mipsel-gcc-c"
        assert _m2c_target(SimpleNamespace(arch="mips32")) == "mips-ido-c"  # BE default
        assert _m2c_target(SimpleNamespace(arch="mips64")) == "mipsee-gcc-c"
        assert _m2c_target(SimpleNamespace(arch="ppc32")) == "ppc-mwcc-c"
        assert _m2c_target(SimpleNamespace(arch="sh2")) == "sh2-gcc-c"
        assert _m2c_target(SimpleNamespace(arch="x86_32")) is None

    def test_render_mips_asm_labels_and_noreorder(self) -> None:
        from rebrew.decompiler import _render_m2c_asm

        asm = _render_m2c_asm(_mips_info(), 0x1000, _MIPS_BE_BYTES)
        assert asm is not None
        lines = asm.splitlines()
        assert lines[0] == ".set noat"
        assert lines[1] == ".set noreorder"
        assert lines[2] == "func_1000:"
        # Branch target inside the function becomes a local label.
        assert "b loc_1008" in asm
        assert "loc_1008:" in asm
        # Jump terminator keeps its delay slot in the body.
        assert "jr $ra" in asm
        assert "addiu $sp, $sp, 8" in asm

    def test_render_external_call_symbol(self) -> None:
        from rebrew.decompiler import _render_m2c_asm

        # jal 0x1234 (outside the function) → func_1234 symbol, not a literal.
        raw = bytes.fromhex("0c0480000000000003e0000800000000")  # jal 0x12000; nop; jr $ra; nop
        info = _mips_info(raw)
        asm = _render_m2c_asm(info, 0x1000, raw)
        assert asm is not None
        assert "func_12000" in asm
        assert "func_1000:" in asm

    def test_m2c_not_installed_returns_none(self, tmp_path: Path, monkeypatch) -> None:

        from rebrew.decompiler import fetch_m2c

        bin_path = tmp_path / "x.elf"
        bin_path.write_bytes(b"\x7fELF")
        monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
        assert fetch_m2c(bin_path, 0x1000, tmp_path) is None

    def test_x86_returns_none(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.formats.binary_loader as bl
        from rebrew.decompiler import fetch_m2c

        bin_path = tmp_path / "x.exe"
        bin_path.write_bytes(b"MZ")
        monkeypatch.setattr(
            bl,
            "load_binary",
            lambda p: SimpleNamespace(arch="x86_32", endian="little", format="pe"),
        )
        assert fetch_m2c(bin_path, 0x1000, tmp_path) is None

    def test_fetch_runs_m2c_with_stdin_asm(self, tmp_path: Path, monkeypatch) -> None:

        import rebrew.formats.binary_loader as bl
        from rebrew.decompiler import fetch_m2c

        bin_path = tmp_path / "x.elf"
        bin_path.write_bytes(b"\x7fELF")
        monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
        monkeypatch.setattr(bl, "load_binary", lambda p: _mips_info())
        monkeypatch.setattr(bl, "extract_bytes_at_va", lambda info, va, size, **kw: _MIPS_BE_BYTES)
        monkeypatch.setattr(
            bl, "function_extent_from_disasm", lambda p, va, **kw: len(_MIPS_BE_BYTES)
        )

        captured: dict[str, Any] = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["input"] = kwargs.get("input")
            return subprocess.CompletedProcess(
                cmd, 0, stdout="s32 func_1000(void) { return 1; }\n", stderr=""
            )

        monkeypatch.setattr("rebrew.decompiler.run_process_group", fake_run)
        code = fetch_m2c(bin_path, 0x1000, tmp_path)
        assert code == "s32 func_1000(void) { return 1; }"
        assert "--target" in captured["cmd"]
        assert captured["cmd"][captured["cmd"].index("--target") + 1] == "mips-ido-c"
        assert captured["cmd"][-1] == "-"  # asm piped on stdin
        assert ".set noreorder" in captured["input"]
        assert "func_1000:" in captured["input"]

    def test_fetch_passes_ctx_when_present(self, tmp_path: Path, monkeypatch) -> None:

        import rebrew.formats.binary_loader as bl
        from rebrew.decompiler import fetch_m2c

        (tmp_path / "ctx.c").write_text("struct Foo { int x; };\n", encoding="utf-8")
        bin_path = tmp_path / "x.elf"
        bin_path.write_bytes(b"\x7fELF")
        monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
        monkeypatch.setattr(bl, "load_binary", lambda p: _mips_info())
        monkeypatch.setattr(bl, "extract_bytes_at_va", lambda info, va, size, **kw: _MIPS_BE_BYTES)
        monkeypatch.setattr(
            bl, "function_extent_from_disasm", lambda p, va, **kw: len(_MIPS_BE_BYTES)
        )

        captured: dict[str, Any] = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return subprocess.CompletedProcess(
                cmd, 0, stdout="s32 f(void) { return 1; }\n", stderr=""
            )

        monkeypatch.setattr("rebrew.decompiler.run_process_group", fake_run)
        assert fetch_m2c(bin_path, 0x1000, tmp_path) == "s32 f(void) { return 1; }"
        assert "--context" in captured["cmd"]

    @pytest.mark.skipif(importlib.util.find_spec("m2c") is None, reason="m2c extra not installed")
    def test_m2c_end_to_end(self, tmp_path: Path, monkeypatch) -> None:
        """Real m2c subprocess on a synthetic MIPS function (integration)."""

        import rebrew.formats.binary_loader as bl
        from rebrew.decompiler import fetch_m2c

        bin_path = tmp_path / "x.elf"
        bin_path.write_bytes(b"\x7fELF")
        monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
        monkeypatch.setattr(bl, "load_binary", lambda p: _mips_info())
        monkeypatch.setattr(bl, "extract_bytes_at_va", lambda info, va, size, **kw: _MIPS_BE_BYTES)
        monkeypatch.setattr(
            bl, "function_extent_from_disasm", lambda p, va, **kw: len(_MIPS_BE_BYTES)
        )
        code = fetch_m2c(bin_path, 0x1000, tmp_path)
        assert code is not None
        assert "func_1000" in code


# nop; blr — big-endian PPC.  Little-endian mode misdecodes blr as subfic.
_PPC_BE_BYTES = bytes.fromhex("600000004e800020")


class TestM2CPpc:
    def test_render_ppc_blr(self) -> None:
        from rebrew.decompiler import _render_m2c_asm

        info = SimpleNamespace(arch="ppc32", endian="big", format="elf")
        asm = _render_m2c_asm(info, 0x1000, _PPC_BE_BYTES)
        assert asm is not None
        assert "nop" in asm
        assert "blr" in asm

    def test_fetch_ppc_uses_mwcc_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.formats.binary_loader as bl
        from rebrew.decompiler import fetch_m2c

        bin_path = tmp_path / "x.elf"
        bin_path.write_bytes(b"\x7fELF")
        info = SimpleNamespace(arch="ppc32", endian="big", format="elf")
        monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
        monkeypatch.setattr(bl, "load_binary", lambda p: info)
        monkeypatch.setattr(bl, "extract_bytes_at_va", lambda i, va, size, **kw: _PPC_BE_BYTES)
        monkeypatch.setattr(
            bl, "function_extent_from_disasm", lambda p, va, **kw: len(_PPC_BE_BYTES)
        )

        captured: dict[str, Any] = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["input"] = kwargs.get("input")
            return subprocess.CompletedProcess(
                cmd, 0, stdout="s32 f(void) { return 1; }\n", stderr=""
            )

        monkeypatch.setattr("rebrew.decompiler.run_process_group", fake_run)
        assert fetch_m2c(bin_path, 0x1000, tmp_path) == "s32 f(void) { return 1; }"
        assert captured["cmd"][captured["cmd"].index("--target") + 1] == "ppc-mwcc-c"
        assert "blr" in captured["input"]


class TestReSessionReuse:
    def _setup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[list[list[str]], Path]:
        import rebrew.decompiler as dc

        dc._clear_re_projects()
        binary = tmp_path / "target.bin"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> object:
            calls.append(cmd)
            if "Ps" in cmd[3]:
                (Path(cmd[3].split("Ps ", 1)[1].split(";", 1)[0].strip())).write_bytes(b"database")
                # Marker is `tool\ndigest\n`; digest is empty because `shutil.which`
                # is stubbed to a bare name `_re_analysis_key` cannot hash, and
                # `_re_cached_digest_ok` compares it before reusing the project.
                Path(
                    Path(cmd[3].split("Ps ", 1)[1].split(";", 1)[0].strip()).parent,
                    "rebrew_tool.sha256",
                ).write_text("rz\n\n", encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="int f(void) {}\n")

        monkeypatch.setattr("rebrew.decompiler.run_process_group", fake_run)
        return calls, binary

    def test_unsafe_tmpdir_project_path_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A TMPDIR with r2/shell metacharacters must not reach the ``-c`` script."""
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        unsafe = tmp_path / "tmp; rm -rf ~"
        unsafe.mkdir()
        monkeypatch.setattr(
            dc.tempfile,
            "mkdtemp",
            lambda prefix="", dir=None, suffix="": str(unsafe / f"{prefix}x"),  # ruff: ignore[builtin-lambda-parameter-shadowing] -- mkdtemp signature uses dir=; lambda must match
        )
        try:
            with pytest.warns(UserWarning, match="rz skipped project reuse"):
                assert dc._re_init_project(binary, "rz", tmp_path) is None
            assert not list(unsafe.iterdir()), "refused project dir leaked"
        finally:
            dc._clear_re_projects()
        assert calls == [], "r2 must not run with an unsafe project path"

    def test_analysis_runs_once_across_calls(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two decompilations of one binary pay full aaa analysis once."""
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) == "int f(void) {}"
        finally:
            dc._clear_re_projects()
        inits = [c for c in calls if "-p" not in c]
        queries = [c for c in calls if "-p" in c]
        assert len(inits) == 1
        assert inits[0][inits[0].index("-c") + 1].split(";")[0] == "aaa"
        assert [c[c.index("-c") + 1] for c in queries] == [
            "s 0x00001000; af; pdg",
            "s 0x00002000; af; pdg",
        ]
        project_dir = queries[0][queries[0].index("-p") + 1]
        assert queries[1][queries[1].index("-p") + 1] == project_dir

    def test_failed_query_drops_stale_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stale cached project is dropped so the next call re-analyzes."""
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            assert dc._RE_PROJECT_DIRS, "project should be cached after success"
            # Next query fails: drop + re-analyze on the call after.
            state = {"n": 0}

            def flaky_run(cmd: list[str], **kwargs: object) -> object:
                calls.append(cmd)
                if "Ps" in cmd[3]:  # (re-)analysis always succeeds
                    return SimpleNamespace(returncode=0, stdout="")
                state["n"] += 1
                if state["n"] == 1:  # the next real query fails
                    return SimpleNamespace(returncode=1, stdout="")
                return SimpleNamespace(returncode=0, stdout="int f(void) {}\n")

            monkeypatch.setattr("rebrew.decompiler.run_process_group", flaky_run)
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) is None
            assert not dc._RE_PROJECT_DIRS, "stale project must be dropped"
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) == "int f(void) {}"
            assert [c for c in calls if "Ps" in c[3]], "must have re-analyzed"
        finally:
            dc._clear_re_projects()

    def test_failed_query_removes_the_project_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Dropping a stale project must delete its directory: mkdtemp dirs
        are untracked once popped, so only rmtree keeps them from leaking."""
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            proj_dir = next(iter(dc._RE_PROJECT_DIRS.values()))
            assert Path(proj_dir).is_dir()
            monkeypatch.setattr(
                "rebrew.decompiler.run_process_group",
                lambda cmd, **kw: SimpleNamespace(returncode=1, stdout=""),
            )
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) is None
            assert not dc._RE_PROJECT_DIRS
            assert not Path(proj_dir).exists(), "orphaned project dir leaked"
        finally:
            dc._clear_re_projects()

    def test_tool_upgrade_removes_the_stale_project_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A digest mismatch re-inits the project; the old dir must go too."""
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            first = next(iter(dc._RE_PROJECT_DIRS.values()))
            assert Path(first).is_dir()
            monkeypatch.setattr(dc, "_re_cached_digest_ok", lambda *a, **k: False)
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) == "int f(void) {}"
            second = next(iter(dc._RE_PROJECT_DIRS.values()))
            assert second != first
            assert not Path(first).exists(), "stale project dir leaked on tool upgrade"
        finally:
            dc._clear_re_projects()

    def test_marker_without_binary_fingerprint_is_stale(self, tmp_path: Path) -> None:
        """A pre-fingerprint marker must not reuse an analysis of rebuilt bytes."""
        import rebrew.decompiler as dc

        binary = tmp_path / "target.bin"
        binary.write_bytes(b"MZ")
        project_dir = tmp_path / "project"
        project_dir.mkdir()
        marker = project_dir / "rebrew_tool.sha256"
        fingerprint = dc.binary_fingerprint(binary)

        marker.write_text("rz\n\n", encoding="utf-8")
        assert not dc._re_cached_digest_ok(str(project_dir), "rz", "", binary, fingerprint)

        marker.write_text(f"rz\n\n{fingerprint}\n", encoding="utf-8")
        assert dc._re_cached_digest_ok(str(project_dir), "rz", "", binary, fingerprint)

        marker.write_text("rz\n\nstale\n", encoding="utf-8")
        assert not dc._re_cached_digest_ok(str(project_dir), "rz", "", binary, fingerprint)

    def test_project_dir_cap_evicts_oldest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Batch decomp of many binaries must not retain every rizin DB forever."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc, "_RE_PROJECT_DIRS_MAX", 2)
        calls, _ = self._setup(tmp_path, monkeypatch)
        binaries = []
        try:
            for i in range(3):
                b = tmp_path / f"target{i}.bin"
                b.write_bytes(b"MZ")
                binaries.append(b)
                assert dc._run_re(b, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            assert len(dc._RE_PROJECT_DIRS) == 2
            # First binary's project dir was evicted and removed.
            first_key = dc._re_project_key(binaries[0], "rz")
            assert first_key not in dc._RE_PROJECT_DIRS
        finally:
            dc._clear_re_projects()
        assert len([c for c in calls if "Ps" in c[3]]) == 3

    def test_eviction_leaves_a_borrowed_project_dir_alone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Eviction must keep a project directory alive while a query uses it.

        Batch decomp runs ``r2 -p <dir>`` on one thread while another
        binary's analysis lands and hits the LRU cap; rmtree-ing the first
        dir mid-query made rizin read a half-deleted database and fail, and
        the resulting failure drop the dir a peer had just published.
        """
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc, "_RE_PROJECT_DIRS_MAX", 2)
        calls, first_binary = self._setup(tmp_path, monkeypatch)
        try:
            assert dc._run_re(first_binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            in_use = next(iter(dc._RE_PROJECT_DIRS.values()))
            # Stand in for a query still running on that dir.
            dc._re_borrow_locked(in_use)
            for i in range(3):
                other = tmp_path / f"other{i}.bin"
                other.write_bytes(b"MZ")
                assert dc._run_re(other, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            assert Path(in_use).is_dir(), "borrowed project dir was deleted under a live query"
            # Skipped by every eviction, so it is still the cached project.
            assert dc._RE_PROJECT_DIRS[dc._re_project_key(first_binary, "rz")] == in_use
            dc._re_release_project(in_use)
        finally:
            dc._clear_re_projects()
        assert not Path(in_use).exists()

    def test_failed_query_keeps_a_peers_fresh_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stale-query failure must not drop the project a peer re-analyzed."""
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            stale = next(iter(dc._RE_PROJECT_DIRS.values()))
            fresh = tmp_path / "fresh"
            fresh.mkdir()
            (fresh / "rebrew_tool.sha256").write_text(
                f"rz\n\n{dc.binary_fingerprint(binary)}\n", encoding="utf-8"
            )

            def peer_reanalyzes(cmd: list[str], **kwargs: object) -> object:
                # A peer evicts the stale project and publishes a re-analyzed
                # one for the same key while this query still runs on the old.
                with dc._RE_PROJECT_DIRS_LOCK:
                    key = dc._re_project_key(binary, "rz")
                    dropped = dc._re_discard_locked(dc._RE_PROJECT_DIRS.pop(key))
                    dc._RE_PROJECT_DIRS[key] = str(fresh)
                if dropped is not None:
                    dc.shutil.rmtree(dropped, ignore_errors=True)
                return SimpleNamespace(returncode=1, stdout="")

            monkeypatch.setattr("rebrew.decompiler.run_process_group", peer_reanalyzes)
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) is None
            assert dc._RE_PROJECT_DIRS[dc._re_project_key(binary, "rz")] == str(fresh)
        finally:
            dc._clear_re_projects()
        assert not Path(stale).exists(), "orphaned project dir leaked"

    def test_concurrent_callers_share_one_analysis(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Parallel decompiles of one binary must not each run a full aaa.

        Batch skeleton and name-decomp fan out over worker threads; without a
        singleflight every one of them ran its own multi-minute analysis and
        built its own full rizin database for the same answer.
        """
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        entered = threading.Event()
        release = threading.Event()
        real_init = dc._re_init_project

        def slow_init(b: Path, tool: str, root: Path) -> str | None:
            entered.set()
            assert release.wait(10), "analysis gate never released"
            return real_init(b, tool, root)

        monkeypatch.setattr(dc, "_re_init_project", slow_init)
        results: list[str | None] = []
        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [
                    pool.submit(dc._run_re, binary, 0x1000 + 0x100 * i, "pdg", tmp_path)
                    for i in range(4)
                ]
                assert entered.wait(10), "no caller started the analysis"
                release.set()
                results = [f.result(timeout=30) for f in futures]
        finally:
            dc._clear_re_projects()
        assert results == ["int f(void) {}"] * 4
        assert len([c for c in calls if "Ps" in c[3]]) == 1
        assert len([c for c in calls if "-p" in c]) == 4

    def test_digest_check_runs_outside_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Hit-path marker reads must not run under ``_RE_PROJECT_DIRS_LOCK``.

        The cache used to call ``_re_cached_digest_ok`` (a marker file read)
        while holding that lock. Workers sharing the project map must still
        converge with validation outside it.
        """
        import rebrew.decompiler as dc

        calls, binary = self._setup(tmp_path, monkeypatch)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            held_during_digest: list[bool] = []
            real_ok = dc._re_cached_digest_ok

            def _ok(*args: object, **kwargs: object) -> bool:
                held_during_digest.append(dc._RE_PROJECT_DIRS_LOCK.locked())
                return real_ok(*args, **kwargs)

            monkeypatch.setattr(dc, "_re_cached_digest_ok", _ok)
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) == "int f(void) {}"
            assert held_during_digest
            assert not any(held_during_digest)
        finally:
            dc._clear_re_projects()
        assert len([c for c in calls if "Ps" in c[3]]) == 1


class TestReToolDigestInvalidation:
    def test_tool_change_reanalyses(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The marker records a hash of the tool binary, but it was written and
        never read: a tool upgrade kept serving the old ``aaa`` results."""
        import rebrew.decompiler as dc

        dc._clear_re_projects()
        binary = tmp_path / "target.bin"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> object:
            calls.append(cmd)
            if "Ps" in cmd[3]:
                proj = cmd[3].split("Ps ", 1)[1].split(";", 1)[0].strip()
                Path(proj).write_bytes(b"database")
                Path(Path(proj).parent, "rebrew_tool.sha256").write_text("rz\n\n", encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="int f(void) {}\n")

        monkeypatch.setattr("rebrew.decompiler.run_process_group", fake_run)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            # The tool binary changed under the same name.
            monkeypatch.setattr(dc, "_re_analysis_key", lambda tool: "upgraded")
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) == "int f(void) {}"
        finally:
            dc._clear_re_projects()
        assert len([c for c in calls if "Ps" in c[3]]) == 2

    def test_binary_change_reanalyses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Modifying or rebuilding the target binary invalidates the cached project."""
        import rebrew.decompiler as dc

        dc._clear_re_projects()
        binary = tmp_path / "target.bin"
        binary.write_bytes(b"MZ1")
        monkeypatch.setattr(dc.shutil, "which", lambda *a, **k: "rz")
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> object:
            calls.append(cmd)
            if "Ps" in cmd[3]:
                proj = cmd[3].split("Ps ", 1)[1].split(";", 1)[0].strip()
                Path(proj).write_bytes(b"database")
            return SimpleNamespace(returncode=0, stdout="int f(void) {}\n")

        monkeypatch.setattr("rebrew.decompiler.run_process_group", fake_run)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "int f(void) {}"
            # Rebuild the binary (new bytes)
            binary.write_bytes(b"MZ2_rebuilt")
            assert dc._run_re(binary, 0x2000, "pdg", tmp_path) == "int f(void) {}"
        finally:
            dc._clear_re_projects()
        assert len([c for c in calls if "Ps" in c[3]]) == 2


class TestProjectSweepAtexit:
    def test_hook_armed_once_and_sweeps_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The atexit sweep arms with the first cached project dir (not at
        import), at most once, and disposing removes the dirs idempotently."""
        import rebrew.decompiler as dc

        registered: list[tuple] = []
        monkeypatch.setattr(dc.atexit, "register", lambda fn, *a: registered.append((fn, a)))
        monkeypatch.setattr(dc, "_RE_PROJECT_ATEXIT_REGISTERED", False)
        monkeypatch.setattr(dc, "_RE_PROJECT_DIRS", {})
        proj = tmp_path / "proj"
        proj.mkdir()
        monkeypatch.setattr(dc, "_re_init_project", lambda *a: str(proj))
        binary = tmp_path / "game.bin"
        binary.write_bytes(b"MZ")

        assert dc._re_cached_project(binary, "rz", tmp_path) == str(proj)
        assert len(registered) == 1, "one atexit hook for every project dir"
        dc._re_release_project(str(proj))
        # A second creation miss must not arm the hook again.
        monkeypatch.setattr(dc, "_RE_PROJECT_DIRS", {})
        dc._re_cached_project(binary, "rz", tmp_path)
        assert len(registered) == 1
        fn, args = registered[0]
        fn(*args)
        assert dc._RE_PROJECT_DIRS == {}
        # A dir a caller is still querying outlives the sweep, and goes on release.
        assert proj.exists()
        dc._re_release_project(str(proj))
        assert not proj.exists()
        fn(*args)  # inverse is idempotent


class TestConcurrentRegistryRefresh:
    def test_auto_probe_synchronizes_with_a_refresh_in_flight(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An auto probe must not read a half-published backend refresh.

        ``refresh_backends`` rebinds the backend map and the auto-probe list
        together.  A reader landing between the two stores saw the new probe
        list beside the old map and raised ``KeyError`` on a backend it had just
        been told to try, so the reader takes the publishing lock and reads one
        consistent generation.
        """
        import rebrew.decompiler as dc

        real_lock = dc._BACKEND_REFRESH_LOCK
        # Set when the reader reaches the lock or, lock-free, walks the probe list.
        arrived = threading.Event()
        walked = threading.Event()

        class SignallingLock:
            def __enter__(self) -> bool:
                arrived.set()
                return real_lock.__enter__()

            def __exit__(self, *exc: object) -> None:
                real_lock.__exit__(*exc)

        class RecordingProbeList(list[str]):
            def __iter__(self) -> Iterator[str]:
                walked.set()
                arrived.set()
                return super().__iter__()

        monkeypatch.setattr(dc, "_BACKEND_REFRESH_LOCK", SignallingLock())
        monkeypatch.setattr(dc, "_AUTO_PROBE_BACKENDS", RecordingProbeList(dc._AUTO_PROBE_BACKENDS))

        def _probe() -> tuple[str | None, str]:
            return fetch_decompilation("auto", Path("/f"), 0x1000, Path("/f"))

        with ThreadPoolExecutor(max_workers=1) as reader:
            with real_lock:
                probed = reader.submit(_probe)
                assert arrived.wait(timeout=10)
                assert not walked.is_set(), "auto probe read a half-published refresh"
            # The lock is released before the pool joins: the reader thread
            # needs it to finish.
            assert probed.result(timeout=10)[1] == "auto"
        assert walked.is_set()

    def test_concurrent_refresh_never_torn_for_auto_probe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Refreshing while other threads auto-probe must never raise."""
        import rebrew.decompiler as dc

        monkeypatch.setattr(dc, "_BACKEND_MAP", {"r2ghidra": lambda *a, **kw: "int x;"})
        monkeypatch.setattr(dc, "_AUTO_PROBE_BACKENDS", ("r2ghidra", "plugin_only"))

        def churning_merge() -> tuple[dict[str, Any], tuple[str, ...]]:
            return (
                {"r2ghidra": lambda *a, **kw: "int x;", "plugin_only": None},
                ("r2ghidra", "plugin_only"),
            )

        monkeypatch.setattr(dc, "_merge_entry_point_backends", churning_merge)

        def work(i: int) -> str:
            if i % 3 == 0:
                dc.refresh_backends()
            code, name = fetch_decompilation("auto", Path("/f"), 0x1000, Path("/f"))
            # A torn pair raises KeyError on the probe name instead of
            # returning, so reaching this line is the assertion.
            assert code == "int x;" and name == "r2ghidra"
            return name

        with ThreadPoolExecutor(max_workers=8) as pool:
            assert set(pool.map(work, range(200))) == {"r2ghidra"}


class TestSingleflightClaimOwnership:
    def test_finishing_leader_keeps_a_successors_claim(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A leader must retire only its own singleflight claim.

        The atexit sweep (and the test hook) can drop every claim while an
        analysis is still running, after which the next caller registers a new
        event for the same key.  Popping by key then retired that successor's
        claim, so the singleflight was gone and every later caller started its
        own multi-minute analysis.
        """
        import rebrew.decompiler as dc

        dc._clear_re_projects()
        proj = tmp_path / "proj"
        proj.mkdir()
        binary = tmp_path / "game.bin"
        binary.write_bytes(b"MZ")
        successor = threading.Event()

        def init_then_get_succeeded(b: Path, tool: str, root: Path) -> str:
            # The sweep lands mid-analysis; the next caller claims the key.
            dc._clear_re_projects()
            with dc._RE_PROJECT_DIRS_LOCK:
                dc._RE_PROJECT_INFLIGHT[(str(binary), tool)] = successor
            return str(proj)

        monkeypatch.setattr(dc, "_re_init_project", init_then_get_succeeded)
        try:
            assert dc._re_cached_project(binary, "rz", tmp_path) == str(proj)
            assert dc._RE_PROJECT_INFLIGHT.get((str(binary), "rz")) is successor, (
                "the leader retired the claim of a caller that is not itself"
            )
        finally:
            dc._clear_re_projects()


class TestReProjectDatabasePath:
    @pytest.mark.parametrize("tool", ["rz", "rizin", "r2"])
    def test_save_and_load_use_the_tool_project_format(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str
    ) -> None:
        import rebrew.decompiler as dc

        dc._clear_re_projects()
        binary = tmp_path / "target.bin"
        binary.write_bytes(b"MZ")
        monkeypatch.setattr(dc.shutil, "which", lambda name: tool if name == tool else None)
        saved: list[Path] = []

        def run(cmd, **kwargs):
            if "-p" not in cmd:
                project = Path(cmd[3].split("Ps ", 1)[1].split(";", 1)[0])
                assert project.suffix == (".r2" if tool == "r2" else ".rzdb")
                assert not project.exists()
                project.write_bytes(b"saved project")
                saved.append(project)
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            project = Path(cmd[cmd.index("-p") + 1])
            assert project == saved[0]
            assert project.is_file()
            return SimpleNamespace(returncode=0, stdout="void callback(void) {}", stderr="")

        monkeypatch.setattr(dc, "run_process_group", run)
        try:
            assert dc._run_re(binary, 0x1000, "pdg", tmp_path) == "void callback(void) {}"
        finally:
            dc._clear_re_projects()
        assert not saved[0].exists(), "project artifacts leaked after cache retirement"

    def test_zero_exit_database_failure_is_not_c(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.decompiler as dc

        project = tmp_path / "project"
        project.mkdir()
        dropped = []
        monkeypatch.setattr(dc, "_find_re_tool", lambda: "rizin")
        monkeypatch.setattr(dc, "_re_cached_project", lambda *a: str(project))
        monkeypatch.setattr(dc, "_re_drop_project", lambda *a: dropped.append(a))
        monkeypatch.setattr(
            dc,
            "run_process_group",
            lambda *a, **k: SimpleNamespace(
                returncode=0, stdout="  failed to read database file\n", stderr=""
            ),
        )
        with pytest.warns(UserWarning, match="failed to read database file"):
            assert dc._run_re(tmp_path / "target", 0x1000, "pdg", tmp_path) is None
        assert dropped == [(tmp_path / "target", "rizin", str(project))]


class TestBackendState:
    """Which packaged backends can run here, as the engine and the CLI read it."""

    def test_concurrent_expired_checks_share_one_probe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import decompiler

        class ObservedLock:
            def __init__(self) -> None:
                self._inner = threading.Lock()
                self._count_lock = threading.Lock()
                self._lookups = 0
                self.all_looked_up = threading.Event()

            def __enter__(self) -> Self:
                with self._count_lock:
                    self._lookups += 1
                    if self._lookups == 4:
                        self.all_looked_up.set()
                self._inner.acquire()
                return self

            def __exit__(self, *_args: object) -> None:
                self._inner.release()

        lock = ObservedLock()
        release = threading.Event()
        calls: list[str] = []

        def check(name: str, endpoint: str | None) -> decompiler.BackendState:
            calls.append(name)
            assert release.wait(timeout=2)
            return decompiler.BackendState(name, "available")

        monkeypatch.setattr(decompiler, "_states", {})
        monkeypatch.setattr(decompiler, "_state_inflight", {})
        monkeypatch.setattr(decompiler, "_states_lock", lock)
        monkeypatch.setattr(decompiler, "_check", check)
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [
                pool.submit(decompiler.backend_state, "ghidra", endpoint="http://ghidra/mcp")
                for _ in range(4)
            ]
            assert lock.all_looked_up.wait(timeout=2)
            release.set()
            assert all(future.result(timeout=2).state == "available" for future in futures)
        assert calls == ["ghidra"]

    @pytest.mark.parametrize(
        ("stdout", "state"),
        [
            ("\x1b[36mUsage: \x1b[0mpdg[?]   # Native Ghidra decompiler\n", "available"),
            ("", "not-installed"),
        ],
    )
    def test_a_plugin_backend_needs_a_plugin_serving_its_command(
        self, monkeypatch: pytest.MonkeyPatch, stdout: str, state: str
    ) -> None:
        from rebrew import decompiler

        asked: list[list[str]] = []

        def run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            asked.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

        monkeypatch.setattr(decompiler, "_states", {})
        monkeypatch.setattr(decompiler, "_find_re_tool", lambda: "rizin")
        monkeypatch.setattr(decompiler, "run_process_group", run)
        result = decompiler.backend_state("r2ghidra", endpoint=None)
        assert result.state == state
        assert asked == [["rizin", "-qc", "pdg?", "--"]]
        # Kept for the window: a second read probes nothing.
        decompiler.backend_state("r2ghidra", endpoint=None)
        assert len(asked) == 1

    def test_a_plugin_backend_that_is_missing_never_analyses_the_binary(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """r2ghidra without its plugin ran a full ``aaa`` analysis before ``pdg`` failed."""
        from rebrew import decompiler

        monkeypatch.setattr(decompiler, "_states", {})
        monkeypatch.setattr(decompiler, "_find_re_tool", lambda: "rizin")
        monkeypatch.setattr(decompiler, "_plugin_loaded", lambda _tool, _command: False)

        def analysed(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("the binary was analysed")

        monkeypatch.setattr(decompiler, "_re_cached_project", analysed)
        binary = tmp_path / "t.bin"
        binary.write_bytes(b"MZ")
        assert decompiler.fetch_r2ghidra(binary, 0x1000, tmp_path) is None

    def test_a_ghidra_endpoint_that_refuses_is_unreachable_and_logged_bounded(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import socket

        from rebrew import decompiler

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        monkeypatch.setattr(decompiler, "_states", {})
        endpoint = f"http://127.0.0.1:{port}/mcp/message"
        with caplog.at_level("WARNING", logger="rebrew.decompiler"):
            result = decompiler.backend_state("ghidra", endpoint=endpoint)
        assert (result.state, result.reason) == ("unreachable", "endpoint-unreachable")
        assert all(len(record.getMessage()) < 300 for record in caplog.records)
        assert any("did not answer" in record.getMessage() for record in caplog.records)

    def test_waiter_behind_stuck_probe_times_out_without_ghidra_reason(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A waiter on a non-Ghidra backend must not be told a Ghidra endpoint failed."""
        import threading
        import time

        from rebrew import decompiler

        release = threading.Event()
        started = threading.Event()
        real_check = decompiler._check

        def stuck_check(name: str, endpoint: str | None) -> decompiler.BackendState:
            started.set()
            release.wait(30)
            return real_check(name, endpoint)

        monkeypatch.setattr(decompiler, "_states", {})
        monkeypatch.setattr(decompiler, "_state_inflight", {})
        monkeypatch.setattr(decompiler, "_check", stuck_check)
        monkeypatch.setattr(decompiler, "_STATE_WAIT_TIMEOUT_S", 0.2)
        monkeypatch.setattr(decompiler, "_STATE_WAIT_DEADLINE_S", 0.3)
        leader_result: list[decompiler.BackendState] = []

        def leader() -> None:
            leader_result.append(decompiler.backend_state("m2c", endpoint=None))

        thread = threading.Thread(target=leader, daemon=True)
        thread.start()
        assert started.wait(5)
        t0 = time.monotonic()
        waiter = decompiler.backend_state("m2c", endpoint=None)
        assert time.monotonic() - t0 < 5
        release.set()
        thread.join(5)
        assert (waiter.state, waiter.reason) == ("unreachable", "probe-timed-out")
        reason = waiter.reason
        assert reason is not None and "probe did not finish" in decompiler.REASON_TEXT[reason]
        assert leader_result and leader_result[0].reason != "probe-timed-out"

    def test_state_memo_is_bounded_per_endpoint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """300 distinct endpoints must not retain 300 rows for the process life.

        Expiry alone keeps fresh rows forever; the FIFO bound evicts the
        oldest (re-probed on next ask) while the newest stays cached.
        """
        from rebrew import decompiler

        monkeypatch.setattr(decompiler, "_states", {})
        monkeypatch.setattr(
            decompiler,
            "_check",
            lambda name, endpoint: decompiler.BackendState(name, "available"),
        )
        for i in range(300):
            decompiler.backend_state("ghidra", endpoint=f"http://127.0.0.1:{8000 + i}/mcp")
        assert len(decompiler._states) <= decompiler._STATES_MAX
        assert ("ghidra", "http://127.0.0.1:8299/mcp") in decompiler._states
        assert ("ghidra", "http://127.0.0.1:8000/mcp") not in decompiler._states

    def test_ghidra_without_an_endpoint_is_not_installed(self) -> None:
        from rebrew import decompiler

        result = decompiler.backend_state("ghidra", endpoint=None)
        assert (result.state, result.reason) == ("not-installed", "no-endpoint")

    def test_an_endpoint_that_is_not_a_url_fails_loud(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import decompiler
        from rebrew.config import ConfigError

        monkeypatch.setenv("REBREW_GHIDRA_MCP_ENDPOINT", "ghidra:8080")
        with pytest.raises(ConfigError):
            decompiler.configured_ghidra_endpoint()


class TestBackendStatePairing:
    """A state/reason pairing the producers never emit is refused at construction."""

    @pytest.mark.parametrize(
        ("state", "reason"),
        [
            ("available", "no-rizin"),
            ("not-installed", "endpoint-unreachable"),
            ("not-installed", "probe-timed-out"),
            ("not-installed", None),
            ("unreachable", "no-rizin"),
            ("unreachable", "no-endpoint"),
            ("unreachable", None),
        ],
    )
    def test_state_reason_pairing_is_enforced(self, state: str, reason: str | None) -> None:
        from rebrew import decompiler

        with pytest.raises(ValueError, match="backend state"):
            decompiler.BackendState("ghidra", state, reason)  # ty: ignore[invalid-argument-type]
