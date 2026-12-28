"""Tests for rebrew sync pull-data (Ghidra data label fetching)."""

import json
import re
import sys
from types import SimpleNamespace, TracebackType
from typing import Any, Self, cast

import pytest

from rebrew.ghidra.commands import pull_data
lazy from rebrew.config import ProjectConfig


class _FakeClient:
    def __init__(self, timeout: float, trust_env: bool = False) -> None:
        self.timeout = timeout
        self.trust_env = trust_env

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    def post(self, *args: Any, **kwargs: Any) -> Any:
        return SimpleNamespace(headers={"Mcp-Session-Id": "sess123"})

    def delete(self, *args: Any, **kwargs: Any) -> Any:
        # Session teardown (end_mcp_session) runs on every exit path; the
        # fake client answers it so no real httpx is ever needed.
        return SimpleNamespace()


def _mock_httpx(monkeypatch: Any) -> None:
    fake_httpx = SimpleNamespace(
        Client=lambda timeout, trust_env=False: _FakeClient(timeout, trust_env),
        RequestError=RuntimeError,
        HTTPError=RuntimeError,
    )
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)


def _runpull_data(
    monkeypatch: Any,
    tmp_path: Any,
    symbols: list[dict[str, Any]],
    data_by_addr: dict[str, dict[str, Any]],
    *,
    dry_run: bool = False,
    json_output: bool = False,
    sections: list[dict[str, Any]] | None = None,
) -> None:
    _mock_httpx(monkeypatch)

    def _fake_init(client: Any, endpoint: str) -> str:
        _ = client, endpoint
        return "session-1"

    def _fake_fetch_raw(
        client: Any,
        endpoint: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_id: int,
        session_id: str = "",
    ) -> Any:
        _ = client, endpoint, request_id, session_id
        if tool_name == "get-symbols-count":
            return {"count": len(symbols)}
        if tool_name == "get-symbols":
            start = int(arguments["startIndex"])
            max_count = int(arguments["maxCount"])
            return symbols[start : start + max_count]
        if tool_name == "get-data":
            return data_by_addr.get(str(arguments["addressOrSymbol"]))
        raise AssertionError(f"unexpected tool call: {tool_name}")

    monkeypatch.setattr("rebrew.ghidra.commands.init_mcp_session", _fake_init)
    monkeypatch.setattr("rebrew.ghidra.commands.fetch_mcp_tool_raw", _fake_fetch_raw)

    if sections is not None:
        sec_objs = {
            sec["name"]: SimpleNamespace(
                name=sec["name"],
                va=sec["va"],
                size=sec["size"],
                raw_size=sec.get("raw_size", sec["size"]),
            )
            for sec in sections
        }

        def _fake_load_binary(path: Any, fmt: str = "auto") -> Any:
            _ = path, fmt
            return SimpleNamespace(sections=sec_objs)

        monkeypatch.setitem(
            sys.modules,
            "rebrew.formats.binary_loader",
            SimpleNamespace(load_binary=_fake_load_binary),
        )

    cfg = cast(
        "ProjectConfig",
        SimpleNamespace(
            reversed_dir=tmp_path,
            target_binary=tmp_path / "target.exe",
            format="pe",
        ),
    )
    pull_data(
        cfg, "http://localhost:8080/mcp/message", "/target.exe", dry_run, json_output=json_output
    )


class TestPullDataJson:
    def test_writes_one_stdout_document_and_reports_unchanged(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        symbols = [{"name": "count", "address": "0x403010", "isFunction": False}]
        details = {"0x403010": {"address": "0x403010", "dataType": "int", "length": 4}}
        for written in [True, False]:
            _runpull_data(monkeypatch, tmp_path, symbols, details, json_output=True)
            payload = json.loads(capsys.readouterr().out)
            assert payload == {
                "output": str(tmp_path / "rebrew_globals.h"),
                "globals": 1,
                "written": written,
                "dry_run": False,
            }

    def test_preview_and_empty_results_are_json(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        symbols = [{"name": "count", "address": "0x403010", "isFunction": False}]
        details = {"0x403010": {"address": "0x403010", "dataType": "int", "length": 4}}
        _runpull_data(monkeypatch, tmp_path, symbols, details, dry_run=True, json_output=True)
        payload = json.loads(capsys.readouterr().out)
        assert payload["dry_run"] is True
        assert payload["globals"] == 1
        assert payload["written"] is False
        assert not (tmp_path / "rebrew_globals.h").exists()

        _runpull_data(monkeypatch, tmp_path, [], {}, json_output=True)
        payload = json.loads(capsys.readouterr().out)
        assert payload["globals"] == 0
        assert payload["written"] is False

    def test_connection_failure_has_a_json_result(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        _mock_httpx(monkeypatch)

        def fail(*args: Any, **kwargs: Any) -> str:
            raise RuntimeError("offline")

        monkeypatch.setattr("rebrew.ghidra.commands.init_mcp_session", fail)
        cfg = cast(
            "ProjectConfig",
            SimpleNamespace(reversed_dir=tmp_path, target_binary=tmp_path / "missing.exe"),
        )
        pull_data(cfg, "http://localhost:8080/mcp/message", "/target.exe", False, json_output=True)
        payload = json.loads(capsys.readouterr().out)
        assert payload["written"] is False
        assert payload["globals"] == 0
        assert "offline" in payload["error"]


class TestPullDataGlobalsHeader:
    def test_generates_header_file(self, tmp_path: Any, monkeypatch: Any) -> None:
        symbols = [
            {"name": "g_playerCount", "address": "0x00403010", "isFunction": False},
            {"name": "g_windowTitle", "address": "0x00403014", "isFunction": False},
        ]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": "g_playerCount",
            },
            "0x00403014": {
                "address": "0x00403014",
                "dataType": "pointer",
                "length": 4,
                "symbolName": "g_windowTitle",
            },
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)

        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "Auto-generated by rebrew sync pull-data" in header
        assert "extern int g_playerCount;" in header
        assert "extern void* g_windowTitle;" in header

    def test_non_ascii_symbols_do_not_collide(self, tmp_path: Any, monkeypatch: Any) -> None:
        """Two symbols that sanitize to one C identifier get distinct names.

        Every non-ASCII code point becomes ``_``, so ``α_table`` and ``β_table``
        both reduce to ``_table``; the header declares each name once, so the
        second would be a redefinition the project cannot compile.
        """
        symbols = [
            {"name": "α_table", "address": "0x00403010", "isFunction": False},
            {"name": "β_table", "address": "0x00403014", "isFunction": False},
            {"name": "γ", "address": "0x00403018", "isFunction": False},
        ]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": "α_table",
            },
            "0x00403014": {
                "address": "0x00403014",
                "dataType": "int",
                "length": 4,
                "symbolName": "β_table",
            },
            "0x00403018": {
                "address": "0x00403018",
                "dataType": "int",
                "length": 4,
                "symbolName": "γ",
            },
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)

        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        declared = re.findall(r"^extern \w+ \*?(\w+);", header, re.MULTILINE)
        assert len(declared) == len(set(declared)) == 3

    def test_regeneration_is_idempotent(self, tmp_path: Any, monkeypatch: Any) -> None:
        """Re-running ``rebrew sync pull-data`` must not rewrite when only Generated: would change."""
        symbols = [
            {"name": "g_playerCount", "address": "0x00403010", "isFunction": False},
        ]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": "g_playerCount",
            },
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        out = tmp_path / "rebrew_globals.h"
        first = out.read_text(encoding="utf-8")
        assert "Generated:" in first
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        assert out.read_text(encoding="utf-8") == first

    @pytest.mark.parametrize(
        ("name", "address", "data_type", "length", "expected"),
        [
            ("g_value", "0x00403010", "int", 4, "extern int g_value;"),
            ("g_ptr", "0x00403010", "pointer32", 4, "extern void* g_ptr;"),
            # Ghidra arrays of undefined bytes must map to unsigned char like the
            # scalar case, not leak `extern undefined g_blob[16];`.
            ("g_blob", "0x00403010", "undefined4", 4, "extern unsigned char g_blob[4];"),
            ("g_blob", "0x00405000", "undefined[16]", 16, "extern unsigned char g_blob[16];"),
            ("g_name", "0x00405000", "char[32]", 32, "extern char g_name[32];"),
        ],
    )
    def test_type_mapping(
        self,
        tmp_path: Any,
        monkeypatch: Any,
        name: str,
        address: str,
        data_type: str,
        length: int,
        expected: str,
    ) -> None:
        symbols = [{"name": name, "address": address, "isFunction": False}]
        data_by_addr = {
            address: {
                "address": address,
                "dataType": data_type,
                "length": length,
                "symbolName": name,
            }
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert expected in header
        assert "extern undefined" not in header

    def test_type_mapping_float(self, tmp_path: Any, monkeypatch: Any) -> None:
        symbols = [
            {"name": "g_f", "address": "0x00403010", "isFunction": False},
            {"name": "g_d", "address": "0x00403018", "isFunction": False},
        ]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "float",
                "length": 4,
                "symbolName": "g_f",
            },
            "0x00403018": {
                "address": "0x00403018",
                "dataType": "double",
                "length": 8,
                "symbolName": "g_d",
            },
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern float g_f;" in header
        assert "extern double g_d;" in header

    def test_filters_function_symbols(self, tmp_path: Any, monkeypatch: Any) -> None:
        symbols = [
            {"name": "real_fn", "address": "0x00401000", "isFunction": True},
            {"name": "g_ok", "address": "0x00403010", "isFunction": False},
        ]
        requests: list[str] = []

        def _fake_init(client: Any, endpoint: str) -> str:
            _ = client, endpoint
            return "session-1"

        def _fake_fetch_raw(
            client: Any,
            endpoint: str,
            tool_name: str,
            arguments: dict[str, Any],
            request_id: int,
            session_id: str = "",
        ) -> Any:
            _ = client, endpoint, request_id, session_id
            if tool_name == "get-symbols-count":
                return {"count": len(symbols)}
            if tool_name == "get-symbols":
                start = int(arguments["startIndex"])
                max_count = int(arguments["maxCount"])
                return symbols[start : start + max_count]
            if tool_name == "get-data":
                addr = str(arguments["addressOrSymbol"])
                requests.append(addr)
                return {
                    "address": addr,
                    "dataType": "int",
                    "length": 4,
                    "symbolName": "g_ok",
                }
            raise AssertionError(f"unexpected tool call: {tool_name}")

        _mock_httpx(monkeypatch)
        monkeypatch.setattr("rebrew.ghidra.commands.init_mcp_session", _fake_init)
        monkeypatch.setattr("rebrew.ghidra.commands.fetch_mcp_tool_raw", _fake_fetch_raw)
        cfg = cast(
            "ProjectConfig",
            SimpleNamespace(
                reversed_dir=tmp_path,
                target_binary=tmp_path / "target.exe",
                format="pe",
            ),
        )

        pull_data(cfg, "http://localhost:8080/mcp/message", "/target.exe", False)

        assert requests == ["0x00403010"]

    def test_dry_run_no_write(self, tmp_path: Any, monkeypatch: Any, capsys: Any) -> None:
        symbols = [{"name": "g_value", "address": "0x00403010", "isFunction": False}]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": "g_value",
            }
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr, dry_run=True)

        assert not (tmp_path / "rebrew_globals.h").exists()
        out = capsys.readouterr().err
        assert "Dry run: would write" in out

    def test_empty_symbols_no_file(self, tmp_path: Any, monkeypatch: Any) -> None:
        _runpull_data(monkeypatch, tmp_path, [], {}, dry_run=False)
        assert not (tmp_path / "rebrew_globals.h").exists()

    def test_header_has_include_guard(self, tmp_path: Any, monkeypatch: Any) -> None:
        symbols = [{"name": "g_value", "address": "0x00403010", "isFunction": False}]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": "g_value",
            }
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "#ifndef REBREW_GLOBALS_H" in header
        assert "#define REBREW_GLOBALS_H" in header
        assert "#endif /* REBREW_GLOBALS_H */" in header

    def test_hostile_section_name_cannot_break_out(self, tmp_path: Any, monkeypatch: Any) -> None:
        """A PE section name is attacker-controlled, so ``*/`` in one must not
        close the section comment and inject C into a header the next
        ``rebrew test`` compiles."""
        symbols = [{"name": "g_data", "address": "0x00403010", "isFunction": False}]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": "g_data",
            },
        }
        sections = [
            {"name": '.weird*/ system("pwned"); /*', "va": 0x00403000, "size": 0x1000},
        ]

        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr, sections=sections)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "*/ system(" not in header
        assert ".weird* / system(" in header

    def test_hostile_data_type_cannot_inject_c(self, tmp_path: Any, monkeypatch: Any) -> None:
        """A Ghidra ``dataType`` comes from the analysed program, so a name
        carrying a ``;`` must not reach the compiled header as a second
        declaration."""
        symbols = [{"name": "g_evil", "address": "0x00403010", "isFunction": False}]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": 'int; system("pwned")',
                "length": 4,
                "symbolName": "g_evil",
            },
        }

        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern unsigned char g_evil;" in header
        assert "extern int; system(" not in header

    def test_hostile_array_bound_cannot_inject_c(self, tmp_path: Any, monkeypatch: Any) -> None:
        """The array bound is spliced into the declarator the same way."""
        symbols = [{"name": "g_evil", "address": "0x00405000", "isFunction": False}]
        data_by_addr = {
            "0x00405000": {
                "address": "0x00405000",
                "dataType": 'char[4]; system("pwned")]',
                "length": 4,
                "symbolName": "g_evil",
            },
        }

        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern unsigned char g_evil[];" in header
        assert "char[4]; system(" not in header

    def test_qualified_pointer_type_is_kept(self, tmp_path: Any, monkeypatch: Any) -> None:
        """The grammar accepts real declarators, not just bare words."""
        symbols = [{"name": "g_msg", "address": "0x00405000", "isFunction": False}]
        data_by_addr = {
            "0x00405000": {
                "address": "0x00405000",
                "dataType": "char * const",
                "length": 4,
                "symbolName": "g_msg",
            },
        }

        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern char * const g_msg;" in header

    def test_section_grouping(self, tmp_path: Any, monkeypatch: Any) -> None:
        symbols = [
            {"name": "g_data", "address": "0x00403010", "isFunction": False},
            {"name": "g_const", "address": "0x00405010", "isFunction": False},
            {"name": "g_bss", "address": "0x00406010", "isFunction": False},
        ]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": "g_data",
            },
            "0x00405010": {
                "address": "0x00405010",
                "dataType": "char[16]",
                "length": 16,
                "symbolName": "g_const",
            },
            "0x00406010": {
                "address": "0x00406010",
                "dataType": "int",
                "length": 4,
                "symbolName": "g_bss",
            },
        }
        sections = [
            {"name": ".data", "va": 0x00403000, "size": 0x1000},
            {"name": ".rdata", "va": 0x00405000, "size": 0x1000},
            {"name": ".bss", "va": 0x00406000, "size": 0x1000},
        ]

        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr, sections=sections)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "/* .data section globals */" in header
        assert "/* .rdata section globals */" in header
        assert "/* .bss section globals */" in header

    def test_unicode_normalization_nfc_nfd_symbol_name(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        # NFD symbol name: e + combining acute
        nfd_name = "g_item_\u0065\u0301"
        symbols = [{"name": nfd_name, "address": "0x00403010", "isFunction": False}]
        data_by_addr = {
            "0x00403010": {
                "address": "0x00403010",
                "dataType": "int",
                "length": 4,
                "symbolName": nfd_name,
            }
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        # Under NFC normalization, é (\u00e9) becomes _ under [^A-Za-z0-9_] -> g_item__
        # Without normalization, NFD leaves 'e' and replaces \u0301 with _ -> g_item_e_
        assert "g_item__" in header


class TestPullDataCountsDroppedSymbols:
    def test_malformed_get_data_reply_is_counted_not_silently_dropped(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        """A symbol asked for and not written is a loss, and must be counted.

        The ``get-data`` reply for the second symbol is missing, which is the
        shape a dropped symbol takes.  Counting it as a failure is what puts it
        in the closing tally; counted silently the run reported every label it
        wrote and the generated header quietly omitted a global.
        """
        symbols = [
            {"name": "g_playerCount", "address": "0x00403010", "isFunction": False},
            {"name": "g_windowTitle", "address": "0x00403014", "isFunction": False},
        ]
        data_by_addr = {
            "0x00403010": {"address": "0x00403010", "symbolName": "g_playerCount", "length": 4},
            # "0x00403014" absent: the reply is not a symbol dict.
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)

        out = capsys.readouterr().err
        assert "holds 1 of 2 data labels" in out, out
        # The header is what the compiler reads, so the loss is in the file too.
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "g_windowTitle" not in header

    def test_unparseable_address_is_counted(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        """A reply whose address will not parse is the same loss, and is named."""
        symbols = [
            {"name": "g_playerCount", "address": "0x00403010", "isFunction": False},
        ]
        data_by_addr = {
            "0x00403010": {
                "address": "0xZZZZ",
                "symbolName": "g_playerCount",
                "length": 4,
            }
        }
        _runpull_data(monkeypatch, tmp_path, symbols, data_by_addr)

        out = capsys.readouterr().err
        assert "unparseable address" in out, out
        assert "1 symbol failed to pull and none succeeded" in out, out


#: Ghidra type names and whether the generated header may declare them.
_TYPE_CASES = [
    ("int", True),
    ("unsigned char * const *", True),
    ("int**", True),
    ("int * *", True),
    ("char const", True),
    ("const char *", True),
    ("int * const volatile *", True),
    ("a b c d *", True),
    ("int  **  const", True),
    ("struct x *volatile*", False),
    ("int *&", False),
    ("*", False),
]


def test_c_type_names_are_recognized() -> None:
    from rebrew.ghidra.commands import _C_TYPE_RE

    assert [bool(_C_TYPE_RE.fullmatch(text)) for text, _ in _TYPE_CASES] == [
        expected for _, expected in _TYPE_CASES
    ]


def test_a_run_of_stars_does_not_backtrack() -> None:
    """A run of ``*`` split every way under the old nested repetition, hanging ``ghidra pull-data``.

    The match runs in a child with a timeout, so a pattern that backtracks fails this test rather than hanging it.
    """
    import subprocess

    code = "from rebrew.ghidra.commands import _C_TYPE_RE\nassert not _C_TYPE_RE.fullmatch('int ' + '*' * 40 + '!')\n"
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)


class TestPullDataThreadedFetch:
    def test_every_get_data_job_runs_once(self, tmp_path: Any, monkeypatch: Any) -> None:
        """The threaded ``get-data`` pool runs each pending symbol exactly once.

        ``pull_data`` fetches addressed symbols through a
        ``ThreadPoolExecutor`` map, then folds names sequentially in the
        mapped order so sanitised collisions keep the first winner. A job
        dropped or duplicated by the pool would lose or repeat a global
        in the header.
        """
        import threading

        symbols = [
            {"name": f"g_sym{i}", "address": f"0x004030{i:02x}", "isFunction": False}
            for i in range(25)
        ]
        seen: list[str] = []
        seen_lock = threading.Lock()
        fetch_threads: set[int] = set()

        def _fetch_raw(
            client: Any,
            endpoint: str,
            tool_name: str,
            arguments: dict[str, Any],
            request_id: int,
            session_id: str = "",
        ) -> Any:
            _ = client, endpoint, session_id
            if tool_name == "get-symbols-count":
                return {"count": len(symbols)}
            if tool_name == "get-symbols":
                return symbols
            if tool_name == "get-data":
                addr = str(arguments["addressOrSymbol"])
                with seen_lock:
                    seen.append(addr)
                    fetch_threads.add(threading.get_ident())
                return {
                    "address": addr,
                    "dataType": "int",
                    "length": 4,
                    "symbolName": next(s["name"] for s in symbols if s["address"] == addr),
                }
            raise AssertionError(f"unexpected tool call: {tool_name}")

        _mock_httpx(monkeypatch)
        monkeypatch.setattr(
            "rebrew.ghidra.commands.init_mcp_session", lambda client, endpoint: "session-1"
        )
        monkeypatch.setattr("rebrew.ghidra.commands.fetch_mcp_tool_raw", _fetch_raw)
        cfg = cast(
            "ProjectConfig",
            SimpleNamespace(
                reversed_dir=tmp_path,
                target_binary=tmp_path / "target.exe",
                format="pe",
            ),
        )
        pull_data(cfg, "http://localhost:8080/mcp/message", "/target.exe", False)

        # Every job ran exactly once, whatever order the workers finished in.
        assert sorted(seen) == sorted(s["address"] for s in symbols)
        assert len(seen) == len(set(seen)) == len(symbols)
        # Banded proof: fetches ran off the main thread. Without this a
        # silent serial fallback compares the one-thread path with itself.
        assert fetch_threads - {threading.get_ident()}, "banded fetch used no worker threads"
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        for sym in symbols:
            assert f"extern int {sym['name']};" in header

    def test_pool_caps_at_available_cpus_and_runs_each_once(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        """The fetch pool must not exceed the CPUs this process may run on.

        ``pull_data`` sizes its pool from ``utils.available_cpus``
        (affinity-aware), capped at ``_GET_DATA_WORKERS``. A pinned
        process (one CPU) must run a one-worker pool yet still fetch
        every symbol exactly once — dropping the cap would spawn eight
        threads on one core, and a dropped job would lose a global.
        """
        import threading

        import rebrew.ghidra.commands as cmds

        symbols = [
            {"name": f"g_sym{i}", "address": f"0x004030{i:02x}", "isFunction": False}
            for i in range(9)
        ]
        seen: list[str] = []
        seen_lock = threading.Lock()

        def _fetch_raw(
            client: Any,
            endpoint: str,
            tool_name: str,
            arguments: dict[str, Any],
            request_id: int,
            session_id: str = "",
        ) -> Any:
            _ = client, endpoint, session_id
            if tool_name == "get-symbols-count":
                return {"count": len(symbols)}
            if tool_name == "get-symbols":
                return symbols
            if tool_name == "get-data":
                addr = str(arguments["addressOrSymbol"])
                with seen_lock:
                    seen.append(addr)
                return {
                    "address": addr,
                    "dataType": "int",
                    "length": 4,
                    "symbolName": next(s["name"] for s in symbols if s["address"] == addr),
                }
            raise AssertionError(f"unexpected tool call: {tool_name}")

        max_workers_seen: list[int] = []
        from rebrew.utils import ContextThreadPoolExecutor as _RealPool

        class _RecordingPool(_RealPool):  # type: ignore[misc, valid-type]
            def __init__(self, max_workers: int = 1, **kw: Any) -> None:
                max_workers_seen.append(max_workers)
                super().__init__(max_workers=max_workers, **kw)

        _mock_httpx(monkeypatch)
        monkeypatch.setattr(
            "rebrew.ghidra.commands.init_mcp_session", lambda client, endpoint: "session-1"
        )
        monkeypatch.setattr("rebrew.ghidra.commands.fetch_mcp_tool_raw", _fetch_raw)
        monkeypatch.setattr(cmds, "available_cpus", lambda: 1)
        monkeypatch.setattr(cmds, "context_thread_pool", lambda n: _RecordingPool(max_workers=n))
        cfg = cast(
            "ProjectConfig",
            SimpleNamespace(
                reversed_dir=tmp_path,
                target_binary=tmp_path / "target.exe",
                format="pe",
            ),
        )
        pull_data(cfg, "http://localhost:8080/mcp/message", "/target.exe", False)

        assert max_workers_seen == [1]
        assert sorted(seen) == sorted(s["address"] for s in symbols)
        assert len(seen) == len(set(seen)) == len(symbols)
        # Planted fault: dropping the first job must fail the every-job compare.
        assert sorted(seen) != sorted(s["address"] for s in symbols[1:])

    def test_reversed_completion_keeps_first_name_winner(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        """Reverse-order fetch completion must not flip a sanitised winner.

        ``pull_data`` fetches ``get-data`` concurrently, then folds names
        sequentially in the mapped (pending) order so the first symbol
        that sanitises to a name keeps it.  Gate the fetches to finish in
        exact reverse pending order on worker threads; the header must
        still name the first pending symbol plain and fold the second.
        A completion-order fold would swap the plain name to the second
        symbol -- the one-thread order is the contract.
        """
        import threading
        import time

        symbols = [
            {"name": "α_table", "address": "0x00403010", "isFunction": False},
            {"name": "β_table", "address": "0x00403014", "isFunction": False},
            {"name": "g_plain", "address": "0x00403018", "isFunction": False},
        ]
        index_of = {s["address"]: i for i, s in enumerate(symbols)}
        fetch_threads: set[int] = set()
        lock = threading.Lock()
        last_done = threading.Event()

        def _fetch_raw(
            client: Any,
            endpoint: str,
            tool_name: str,
            arguments: dict[str, Any],
            request_id: int,
            session_id: str = "",
        ) -> Any:
            _ = client, endpoint, session_id
            if tool_name == "get-symbols-count":
                return {"count": len(symbols)}
            if tool_name == "get-symbols":
                return symbols
            if tool_name == "get-data":
                addr = str(arguments["addressOrSymbol"])
                with lock:
                    fetch_threads.add(threading.get_ident())
                # Later pending jobs finish first: reverse completion.
                # The first pending job waits for the last to finish, so
                # completion order is reverse regardless of scheduling.
                if index_of[addr] == 0:
                    assert last_done.wait(timeout=5)
                elif index_of[addr] == len(symbols) - 1:
                    last_done.set()
                time.sleep(0.01 * (len(symbols) - index_of[addr]))
                return {
                    "address": addr,
                    "dataType": "int",
                    "length": 4,
                    "symbolName": next(s["name"] for s in symbols if s["address"] == addr),
                }
            raise AssertionError(f"unexpected tool call: {tool_name}")

        _mock_httpx(monkeypatch)
        monkeypatch.setattr(
            "rebrew.ghidra.commands.init_mcp_session", lambda client, endpoint: "session-1"
        )
        monkeypatch.setattr("rebrew.ghidra.commands.fetch_mcp_tool_raw", _fetch_raw)
        cfg = cast(
            "ProjectConfig",
            SimpleNamespace(
                reversed_dir=tmp_path,
                target_binary=tmp_path / "target.exe",
                format="pe",
            ),
        )
        pull_data(cfg, "http://localhost:8080/mcp/message", "/target.exe", False)

        assert fetch_threads - {threading.get_ident()}, "fetches used no worker threads"
        header = (tmp_path / "rebrew_globals.h").read_text(encoding="utf-8")
        declared = re.findall(r"^extern \w+ \*?(\w+);", header, re.MULTILINE)
        assert len(declared) == len(set(declared)) == 3
        # First pending symbol (α_table) keeps the plain folded name.
        assert "extern int __table;" in header
        assert "extern int __table_403014;" in header
        assert "extern int g_plain;" in header
        # Planted fault: a completion-order fold swaps the plain name to the
        # second symbol; that header must not carry it.
        assert "extern int __table_403010;" not in header
