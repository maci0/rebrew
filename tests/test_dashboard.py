"""Tests for rebrew coverage serve: read-only web dashboard over a live project view.

The default view derives from project inputs; portable mode reads one
``coverage-<target>.toml`` per target (see :mod:`rebrew.coverage.toml`). Live-view
fixtures use ``_write_config`` + the ``catalog`` fixture; ``_write_document``
supplies shapes a real catalog never emits (a history row with no
``old_status``, an aggregate past its section size).
"""

import contextlib
import copy
import gzip
import hashlib
import json
import logging
import math
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import replace
from functools import cache
from pathlib import Path
from typing import Any, override
lazy from collections.abc import Generator, Iterator, Mapping

import pytest
from cli_json import cli_payload, cli_reference_text
from typer.testing import CliRunner

from rebrew.coverage import dashboard as dashboard_module
from rebrew.coverage.dashboard import (
    _BOOTSTRAP_FUNCTION_LIMIT,
    _DEFAULT_LIMIT,
    APP_JS_VERSION,
    APP_JS_WIRE,
    FAVICON_VERSION,
    SOCIAL_VERSION,
    VIEWS_JS_VERSION,
    VIEWS_JS_WIRE,
    Dashboard,
    _DashboardServer,
    _files_display,
    _Handler,
)
from rebrew.coverage.dashboard_assets import (
    APP_JS,
    APP_JS_URL,
    BOOT_GUARD_JS,
    ENTRY_PATHS,
    VIEWS_JS_URL,
)
from rebrew.coverage.db import write_coverage
from rebrew.coverage.toml import (
    CoverageSnapshot,
    CoverageTomlError,
    Function,
    Global,
    snapshot_from_document,
)
from rebrew.status_style import STATUS_HEX
from rebrew.theme import paint

#: Access/error log stamp shape; compile once for the UTC-stamp contract test.
_UTC_LOG_STAMP = re.compile(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) UTC")


@pytest.fixture(autouse=True)
def _request_context_per_test(monkeypatch: pytest.MonkeyPatch) -> None:
    # Handler tests run on the pytest thread, which outlives the simulated request.
    monkeypatch.setattr(dashboard_module, "_REQUEST_LOCAL", threading.local())


class _NullWFile:
    """Swallow the response body of a handler built without a socket."""

    def write(self, data: bytes) -> int:
        return len(data)


class _Collector:
    """An OTLP/HTTP collector that keeps the first span for each name."""

    def __init__(self) -> None:
        import http.server

        self.spans: dict[str, dict[str, Any]] = {}
        self.received = threading.Condition()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = self.headers.get("Content-Length", "0")
                body = json.loads(self.rfile.read(int(length)))
                assert self.path == "/v1/traces"
                with outer.received:
                    for resource in body["resourceSpans"]:
                        for scope in resource["scopeSpans"]:
                            for span in scope["spans"]:
                                outer.spans.setdefault(span["name"], span)
                    outer.received.notify_all()
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self._thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()

    def named(self, name: str) -> dict[str, Any]:
        with self.received:
            assert self.received.wait_for(lambda: name in self.spans, timeout=10), (
                f"no span {name!r}; saw {list(self.spans)}"
            )
            return self.spans[name]

    def close(self) -> None:
        """Stop ``serve_forever`` and join before releasing the socket."""
        self.server.shutdown()
        self._thread.join(timeout=5)
        self.server.server_close()


@pytest.fixture
def collector() -> Any:
    sink = _Collector()
    yield sink
    sink.close()


def _run_script(
    script: str,
    *,
    core_only: bool = False,
    args: tuple[str, ...] = (),
    **env: str,
) -> None:
    """Run a tests/dashboard_*.mjs interaction script against the dashboard JS.

    The scripts use only ``node:`` built-ins, so stock Node.js runs them; CI
    pins bun to exercise the binary contributors install. Prefer bun (CI
    parity), fall back to node, skip only when neither is on PATH.
    """
    bun = shutil.which("bun") or shutil.which("node")
    if bun is None:
        pytest.skip(
            "SKIPPED-dashboard-js: bun or node not on PATH; dashboard interaction tests not run "
            "(install bun 1.5.0 or Node.js; CI installs bun)"
        )
    environ = os.environ.copy()
    environ.update(env)
    result = subprocess.run(
        [bun, str(Path(__file__).with_name(script)), *args],
        input=APP_JS_WIRE if core_only else VIEWS_JS_WIRE + "\n" + APP_JS_WIRE,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
        env=environ,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def _js_list(body: str, name: str) -> list[str]:
    """Names in a JS array or flat object literal, sorted.

    Matches a ``const`` binding or an ``Object.assign`` property (chunk-shared
    state like ``viewLoaded`` is published on ``globalThis``, not as ``const``).
    """
    match = re.search(
        rf"(?:const {name}\s*=|{name}\s*:)\s*[\{{\[]+(.*?)[\}}\]]+(?:;|,)",
        body,
        re.DOTALL,
    )
    assert match, f"{name} literal not found"
    return sorted(a or b for a, b in re.findall(r'"([^"]+)"|([A-Za-z_]\w*)\s*:', match.group(1)))


def _catalog_data() -> dict[str, Any]:
    """One catalog's coverage dict, in the shape ``build_catalog_data`` returns.

    ``coverage export`` renders that function in-process, so a fixture hands the
    writer this dict, not a ``data_*.json`` snapshot. A test needing an extra row
    edits its copy and registers it on the ``catalog`` fixture, so it still
    asserts on the written document.
    """
    return {
        "functions": {
            "0x10001000": {
                "name": "func_a",
                "vaStart": "0x10001000",
                "size": 64,
                "status": "EXACT",
                "module": "SERVER",
                "symbol": "_func_a",
                "files": ["a.c"],
                "markerType": "FUNCTION",
            },
            "0x10002000": {
                "name": "func_b",
                "vaStart": "0x10002000",
                "size": 32,
                "status": "STUB",
                "module": "SERVER",
                "symbol": "_func_b",
                "files": ["b.c"],
                "markerType": "FUNCTION",
            },
        },
        "globals": {
            "0x50001000": {
                "name": "g_flag",
                "decl": "int g_flag;",
                "size": 4,
                "module": "SERVER",
            }
        },
        "sections": {
            ".text": {
                "va": 0x10001000,
                "size": 128,
                "fileOffset": 0x400,
                "unitBytes": 16,
                "columns": 8,
                "cells": [
                    {
                        "start": 0x10001000,
                        "end": 0x10001040,
                        "span": 16,
                        "state": "exact",
                        "functions": [{"va": 0x10001000}],
                    },
                    {
                        "start": 0x10001040,
                        "end": 0x10001060,
                        "span": 16,
                        "state": "stub",
                        "functions": [{"va": 0x10002000}],
                    },
                    {
                        "start": 0x10001060,
                        "end": 0x10001070,
                        "span": 16,
                        "state": "proven",
                        "functions": [],
                    },
                    {
                        "start": 0x10001070,
                        "end": 0x10001080,
                        "span": 16,
                        "state": "size_mismatch",
                        "functions": [],
                    },
                    {
                        "start": 0x10001080,
                        "end": 0x10001090,
                        "span": 16,
                        "state": "compile_error",
                        "functions": [],
                    },
                ],
            },
            ".data": {
                "va": 0x50001000,
                "size": 16,
                "fileOffset": 0x1000,
                "unitBytes": 4,
                "columns": 4,
                "cells": [
                    {
                        "start": 0x50001000,
                        "end": 0x50001004,
                        "span": 4,
                        "state": "data",
                        "functions": [],
                    }
                ],
            },
        },
        "summary": {"total_functions": 2, "total_bytes": 128},
        "paths": {"a.c": "src/a.c"},
    }


class FakeCatalog:
    """Stands in for ``build_catalog_data``; the writer has no other input.

    The catalog is the test seam: *data* is every target's dict; *per_target*
    overrides one.
    """

    def __init__(self) -> None:
        self.data: dict[str, Any] = _catalog_data()
        self.per_target: dict[str, dict[str, Any]] = {}

    def build(self, cfg: Any) -> dict[str, Any]:
        return {"data": copy.deepcopy(self.per_target.get(cfg.target_name, self.data))}


@pytest.fixture
def catalog(monkeypatch: pytest.MonkeyPatch) -> FakeCatalog:
    fake = FakeCatalog()
    monkeypatch.setattr("rebrew.catalog.pipeline.build_catalog_data", fake.build)
    return fake


def _write_config(root_dir: Path, *targets: str) -> Path:
    """A project config naming *targets*; the documents are built from it.

    The live view reads this config; a fixture declares its targets here.
    """
    root_dir.mkdir(parents=True, exist_ok=True)
    body = f'[project]\nname = "testbin"\ndefault_target = "{targets[0]}"\n\n'
    for name in targets:
        body += f'[targets."{name}"]\nmodule = "GAME"\nbinary = "orig/{name}.dll"\n\n'
    path = root_dir / "rebrew-project.toml"
    path.write_text(body, encoding="utf-8")
    return path


def _write_document(db_dir: Path, target: str, body: str = "") -> Path:
    """Write one ``coverage-<target>.toml`` in ``db_dir`` from literal TOML.

    Supplies rows the writer never emits (absent ``old_status``, an aggregate
    past its section size). ``snapshot_from_document`` requires ``version``
    and ``target``.
    """
    db_dir.mkdir(parents=True, exist_ok=True)
    path = db_dir / f"coverage-{target}.toml"
    path.write_text(f'version = 1\ntarget = "{target}"\n{body}', encoding="utf-8")
    return path


@pytest.fixture
def dashboard(tmp_path: Path, catalog: FakeCatalog) -> Dashboard:
    _write_config(tmp_path, "server_dll")
    write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
    return Dashboard(tmp_path / "db", snapshots=True)


@pytest.fixture
def empty_dashboard(tmp_path: Path) -> Dashboard:
    """A coverage DIRECTORY holding no readable document.

    The target list is empty, and ``/api/health`` returns 500
    ``database_error``. See ``rebrew coverage serve --help``.
    """
    return Dashboard(tmp_path / "db", snapshots=True)


def _history_page_reads_within_budget(reads: int) -> bool:
    """True when a 3-row history page read its rows and no more than them."""
    return 0 < reads <= 3


class TestQueryLayer:
    def test_function_pages_reuse_snapshot_order(self, tmp_path: Path) -> None:
        scans = 0

        class CountedRows(tuple[Function, ...]):
            __slots__ = ()

            @override
            def __iter__(self) -> Iterator[Function]:
                nonlocal scans
                scans += 1
                return super().__iter__()

        snapshot = snapshot_from_document(
            tmp_path,
            {
                "version": 1,
                "target": "t",
                "functions": [
                    {"va": 3, "name": "last", "markerType": "FUNCTION"},
                    {"va": 1, "name": "first", "markerType": "FUNCTION"},
                    {"va": 2, "name": "data", "markerType": "GLOBAL"},
                    {"va": 4, "name": "second", "markerType": "FUNCTION"},
                ],
            },
            "t",
        )
        snapshot = replace(snapshot, functions=CountedRows(snapshot.functions))
        dashboard = Dashboard(tmp_path, load=lambda _: {"t": snapshot})
        scans = 0

        for _ in range(3):
            page = dashboard.functions("t", limit=2)
            assert page["total"] == 3
            assert [row[1] for row in page["functions"]] == ["first", "last"]
        assert dashboard.functions("t", offset=2)["functions"][0][1] == "second"
        assert dashboard.functions("t", q="data")["total"] == 0
        assert scans == 0

    def test_global_pages_reuse_snapshot_order(self, tmp_path: Path) -> None:
        scans = 0

        class CountedGlobals(tuple[Global, ...]):
            __slots__ = ()

            @override
            def __iter__(self) -> Iterator[Global]:
                nonlocal scans
                scans += 1
                return super().__iter__()

            @override
            def __getitem__(self, index: Any) -> Any:
                if isinstance(index, slice):
                    raw = tuple.__getitem__(self, index)
                    return tuple(raw[i] for i in range(len(raw)))
                return tuple.__getitem__(self, index)

        snapshot = snapshot_from_document(
            tmp_path,
            {
                "version": 1,
                "target": "t",
                "globals": [
                    {"va": 30, "name": "last"},
                    {"va": 10, "name": "first"},
                    {"va": 15, "name": "second"},
                    {"va": 20, "name": "middle"},
                ],
            },
            "t",
        )
        object.__setattr__(  # ruff: ignore[unnecessary-dunder-call] -- frozen snapshot; bypass its __setattr__
            snapshot, "ordered_globals", CountedGlobals(snapshot.ordered_globals)
        )
        dashboard = Dashboard(tmp_path, load=lambda _: {"t": snapshot})
        scans = 0

        for _ in range(3):
            page = dashboard.globals("t", limit=2)
            assert page["total"] == 4
            assert [row[1] for row in page["globals"]] == ["first", "second"]
        assert dashboard.globals("t", offset=2, limit=2)["globals"][0][1] == "middle"
        assert scans == 0
        assert [row[1] for row in dashboard.globals("t", q="last")["globals"]] == ["last"]

    def test_targets(self, dashboard: Dashboard) -> None:
        assert dashboard.targets() == ["server_dll"]

    def test_one_response_reads_one_snapshot(self, dashboard: Dashboard) -> None:
        """Every collection in one response comes from one load of the directory.

        The loader can re-parse per call, so two calls in one response could
        pair one build's targets with the next build's rows. The snapshot scope
        replaces the SQLite reader's single read transaction; a route calling
        another route still reads one build.
        """
        real_load = dashboard._load
        calls = {"n": 0}

        def counting(db_dir: Path) -> Mapping[str, CoverageSnapshot]:
            calls["n"] += 1
            return real_load(db_dir)

        dashboard._load = counting  # type: ignore[method-assign]
        for call in (
            lambda: dashboard.bootstrap(),
            lambda: dashboard.handle("GET", "/api/functions", {"target": ["server_dll"]}),
            lambda: dashboard.handle("GET", "/api/summary", {"target": ["server_dll"]}),
        ):
            calls["n"] = 0
            call()
            assert calls["n"] == 1

    def test_missing_directory_serves_an_empty_target_list(self, tmp_path: Path) -> None:
        """An absent snapshot directory yields an empty target list and bootstrap.

        Target-scoped lookups 404; the health probe requires a readable snapshot.
        """
        dashboard = Dashboard(tmp_path / "db", snapshots=True)
        status, _, body = dashboard.handle("GET", "/api/targets", {})
        assert status == 200
        assert json.loads(body)["targets"] == []
        status, _, body = dashboard.handle("GET", "/api/bootstrap", {})
        assert status == 200
        assert json.loads(body)["targets"] == []
        assert json.loads(body)["summary"] is None
        # A target-scoped route has no document to find, so it is unknown.
        status, _, body = dashboard.handle("GET", "/api/functions", {"target": ["t"]})
        assert status == 404
        assert json.loads(body)["code"] == "unknown_target"

    def test_summary(self, dashboard: Dashboard) -> None:
        s = dashboard._summary_lookup("server_dll")
        assert s is not None
        assert s["function_stats"]["total"] == 2
        assert s["function_stats"]["by_status"] == {"EXACT": 1, "STUB": 1}
        # Headline coverage counts only MATCHED (EXACT/RELOC) bytes: 64/128 = 50%.
        # STUB counts toward identified_pct (96/128 = 75%), so all-STUB is not ~100%.
        assert s["coverage_pct"] == 50.0
        assert s["identified_pct"] == 75.0

    def test_summary_unknown_target(self, dashboard: Dashboard) -> None:
        assert dashboard._summary_lookup("nope") is None

    def test_unparseable_document_is_an_unknown_target(
        self, tmp_path: Path, catalog: FakeCatalog
    ) -> None:
        """A document that does not parse is 404, not 500.

        ``function_stats`` derives from stored function rows
        (``coverage_toml._derive_function_stats``), so no unreadable aggregate
        can answer 500 ``corrupt_function_stats``. The loader logs and skips the
        unreadable DOCUMENT and serves the rest; the target is just absent.
        """
        db_dir = tmp_path / "db"
        _write_config(tmp_path, "server_dll")
        write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
        (db_dir / "coverage-broken.toml").write_text(
            "version = 1\ntarget = 'broken", encoding="utf-8"
        )
        dashboard = Dashboard(db_dir, snapshots=True)

        assert dashboard._summary_lookup("broken") is None
        assert dashboard.targets() == ["server_dll"]
        for path in ("/api/summary", "/api/functions", "/api/sections", "/api/globals"):
            status, _, body = dashboard.handle("GET", path, {"target": ["broken"]})
            assert status == 404, path
            assert json.loads(body)["code"] == "unknown_target", path

    def test_a_byte_count_past_the_text_section_is_capped_and_logged(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A stale SIZE field must not divide to a 102% coverage card.

        The share caps at a full section and the excess is logged with its target.
        """
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "cap",
            """
[[functions]]
va = 4096
name = "func_big"
status = "EXACT"
markerType = "FUNCTION"
size = 64

[sections.".text"]
va = 4096
size = 32
cells = []
""",
        )
        dashboard = Dashboard(db_dir, snapshots=True)
        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            summary = dashboard._summary_lookup("cap")
        assert summary is not None
        assert summary["coverage_pct"] == 100.0
        # One line per byte count the summary divides by, both named.
        assert [r.getMessage() for r in caplog.records] == [
            "- trace_id=- function_stats for 'cap': matched_bytes is 64, past the 32-byte .text; capping",
            "- trace_id=- function_stats for 'cap': covered_bytes is 64, past the 32-byte .text; capping",
        ]

    def test_summary_no_text_section_is_zero_percent_not_hundred(self, tmp_path: Path) -> None:
        """Matched bytes with no ``.text`` size are 0%, not total.

        With no ``.text`` section ``total_bytes`` is 0, so the ratio is
        floor_pct's no-denominator 0.0, not ``matched/matched`` = 100% (the old
        fallback, which reported a complete binary).
        """
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "cap",
            """
[[functions]]
va = 4096
name = "func_big"
status = "EXACT"
markerType = "FUNCTION"
size = 64
""",
        )
        dashboard = Dashboard(db_dir, snapshots=True)
        summary = dashboard._summary_lookup("cap")
        assert summary is not None
        assert summary["function_stats"]["total_bytes"] == 0
        assert summary["coverage_pct"] == 0.0
        assert summary["identified_pct"] == 0.0

    def test_functions_all(self, dashboard: Dashboard) -> None:
        data = dashboard.functions("server_dll")
        assert data["total"] == 2
        assert data["cols"] == ["va", "name", "symbol", "size", "status", "module", "files"]
        assert data["functions"][0][0] == "0x10001000"
        assert data["functions"][0][6] == "a.c"

    def test_files_display_joins_the_decoded_names(self) -> None:
        """``_files_display`` gets the ``files`` tuple the reader decoded.

        The document's TOML array decodes as a tuple of strings.
        """
        assert _files_display(()) == ""
        assert _files_display(("a.c",)) == "a.c"
        assert _files_display(("a.c", "b.h")) == "a.c, b.h"
        assert _files_display((r"dir\file.c",)) == r"dir\file.c"

    def test_functions_status_filter(self, dashboard: Dashboard) -> None:
        data = dashboard.functions("server_dll", status="STUB")
        assert data["count"] == 1
        assert data["total"] == 1
        assert data["functions"][0][1] == "func_b"
        assert data["functions"][0][4] == "STUB"

    def test_functions_module_filter(self, dashboard: Dashboard) -> None:
        data = dashboard.functions("server_dll", module="SERVER")
        assert data["count"] == 2
        assert data["total"] == 2
        assert {row[5] for row in data["functions"]} == {"SERVER"}
        empty = dashboard.functions("server_dll", module="NOPE")
        assert empty["count"] == 0
        assert empty["total"] == 0
        assert empty["functions"] == []

    def test_functions_search(self, dashboard: Dashboard) -> None:
        data = dashboard.functions("server_dll", q="func_a")
        assert data["count"] == 1
        assert data["functions"][0][2] == "_func_a"

    def test_search_folds_each_row_once(self, dashboard: Dashboard) -> None:
        """A second query must not fold names again. Wall clock is not the check."""
        import rebrew.coverage.dashboard as dash

        dash._FOLDED.clear()
        calls = 0
        real = dash._fold

        def counting(text: str) -> str:
            nonlocal calls
            calls += 1
            return real(text)

        dash._fold = counting
        try:
            dashboard.functions("server_dll", q="func")
            first = calls
            dashboard.functions("server_dll", q="FUNC")
            dashboard.functions("server_dll", q="nope")
            second = calls
        finally:
            dash._fold = real
        assert first > 0
        # The needle fold now goes through _fold too (+1 per query).
        assert second - first == 2

    def test_functions_search_by_address(self, dashboard: Dashboard) -> None:
        """A hex address finds the function when the name does not contain it."""
        for q in ("0x10001000", "0X10001000", "10001000", "010001000"):
            data = dashboard.functions("server_dll", q=q)
            assert data["total"] == 1, q
            assert data["functions"][0][1] == "func_a"
        # The address filter composes with status: func_a is EXACT, not STUB.
        assert dashboard.functions("server_dll", status="STUB", q="0x10001000")["total"] == 0
        assert dashboard.functions("server_dll", status="EXACT", q="0x10001000")["total"] == 1
        # Three hex digits stay a name search, so ``add`` is not address 0xadd.
        assert dashboard.functions("server_dll", q="add")["total"] == 0

    def test_sections(self, dashboard: Dashboard) -> None:
        payload = dashboard.sections("server_dll")
        sections = payload["sections"]
        assert payload["count"] == len(sections)
        assert payload["total"] == len(sections)
        # Rows ship positionally; name every column through ``cols``.
        named = [dict(zip(payload["cols"], row, strict=True)) for row in sections]
        by_name = {row["name"]: row for row in named}
        assert by_name[".text"]["exact"] == 1
        assert by_name[".text"]["stub"] == 1
        assert by_name[".text"]["size"] == 128
        assert by_name[".data"]["data"] == 1
        # All 14 view columns surface, including proven/size_mismatch/other.
        assert by_name[".text"]["proven"] == 1
        assert by_name[".text"]["size_mismatch"] == 1
        assert by_name[".text"]["other"] == 1
        assert by_name[".text"]["total_cells"] == (
            by_name[".text"]["exact"]
            + by_name[".text"]["reloc"]
            + by_name[".text"]["near_match"]
            + by_name[".text"]["stub"]
            + by_name[".text"]["padding"]
            + by_name[".text"]["data"]
            + by_name[".text"]["thunk"]
            + by_name[".text"]["none"]
            + by_name[".text"]["proven"]
            + by_name[".text"]["size_mismatch"]
            + by_name[".text"]["other"]
        )

    def test_globals(self, dashboard: Dashboard) -> None:
        data = dashboard.globals("server_dll")
        assert data["count"] == 1
        assert data["total"] == 1
        assert data["globals"][0][1] == "g_flag"
        assert data["globals"][0][0] == "0x50001000"
        assert data["cols"] == ["va", "name", "decl", "size", "module"]

    def test_globals_search_by_address(self, dashboard: Dashboard) -> None:
        for q in ("0x50001000", "50001000"):
            data = dashboard.globals("server_dll", q=q)
            assert data["total"] == 1, q
            assert data["globals"][0][1] == "g_flag"

    def test_history_empty(self, dashboard: Dashboard) -> None:
        hist = dashboard.history("server_dll")
        assert hist["history"] == []
        assert hist["count"] == 0
        assert hist["total"] == 0

    def test_history_reads_only_requested_page(self, tmp_path: Path) -> None:
        snapshot = snapshot_from_document(
            tmp_path, {"version": 1, "history": [{"va": i} for i in range(100)]}, "t"
        )
        reads = 0

        class CountedHistory(tuple[Mapping[str, Any], ...]):
            __slots__ = ()

            def __reversed__(self) -> Iterator[Mapping[str, Any]]:
                return (self[i] for i in reversed(range(len(self))))

            @override
            def __iter__(self) -> Iterator[Mapping[str, Any]]:
                return (self[i] for i in range(len(self)))

            @override
            def __getitem__(self, key: int | slice) -> Any:
                nonlocal reads
                result = super().__getitem__(key)
                reads += len(result) if isinstance(key, slice) else 1
                return result

        counted = replace(snapshot, history=CountedHistory(snapshot.history))
        dashboard = Dashboard(tmp_path, load=lambda _: {"t": counted})
        page = dashboard.history("t", offset=70, limit=3)
        assert [int(row[0], 16) for row in page["history"]] == [29, 28, 27]
        assert page["total"] == 100
        assert _history_page_reads_within_budget(reads)

    def test_planted_full_history_scan_and_empty_page_fail_the_budget(self) -> None:
        # Planted slowdown: reading every row to serve a 3-row page, and
        # zero reads (the page never reached the history), must both fail
        # the same comparison the live gate uses.
        assert _history_page_reads_within_budget(3)
        assert not _history_page_reads_within_budget(100)
        assert not _history_page_reads_within_budget(0)

    def test_history_rows_carry_function_name(self, tmp_path: Path) -> None:
        """History rows name the current function and ship newest-first.

        The writer appends deltas oldest-first; the dashboard reverses them.
        Names come from ``snapshot.functions_by_va``; a VA removed since the
        transition keeps an empty name.
        """
        import tomllib

        from rebrew.coverage.toml import render_coverage_toml

        db_dir = tmp_path / "db"
        db_dir.mkdir(parents=True)
        data = _catalog_data()
        target = "server_dll"
        first = render_coverage_toml(target, data)
        # Second build: func_b moves STUB -> EXACT (one transition recorded).
        data["functions"]["0x10002000"]["status"] = "EXACT"
        second = render_coverage_toml(target, data, previous=tomllib.loads(first))
        # Third build: func_b gone, func_a EXACT -> STUB; func_b's row carries
        # forward with no current function to name.
        data["functions"].pop("0x10002000")
        data["functions"]["0x10001000"]["status"] = "STUB"
        text = render_coverage_toml(target, data, previous=tomllib.loads(second))
        (db_dir / f"coverage-{target}.toml").write_text(text, encoding="utf-8")

        rows = Dashboard(db_dir, snapshots=True).history(target)["history"]
        # Newest-first: the exact reverse of the order the document stores.
        stored = [row["va"] for row in tomllib.loads(text)["history"]]
        assert [int(row[0], 16) for row in rows] == list(reversed(stored))
        assert {row[1] for row in rows} == {"func_a", ""}
        assert {(row[2], row[3]) for row in rows} == {("STUB", "EXACT"), ("EXACT", "STUB")}
        assert all(re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*", row[4]) for row in rows), rows

    def test_history_null_status_is_an_empty_string(self, tmp_path: Path) -> None:
        """A VA's first recorded transition has no ``old_status``.

        TOML has no null and the writer never emits a first transition, so
        this hand-edited row is why ``_history_text`` exists: every text column
        under ``cols`` is a string, so clients need no null-check here.
        """
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "server_dll",
            """
[[functions]]
va = 268439552
name = "func_a"
status = "EXACT"
markerType = "FUNCTION"
size = 64

[[history]]
va = 268439552
new_status = "EXACT"
changed_at = "2026-01-01T00:00:00Z"
""",
        )
        rows = Dashboard(db_dir, snapshots=True).history("server_dll")["history"]
        assert rows == [["0x10001000", "func_a", "", "EXACT", "2026-01-01T00:00:00Z"]]

    def test_history_query_matches_name_or_exact_va(self, tmp_path: Path) -> None:
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "server_dll",
            """
[[functions]]
va = 268439552
name = "func_a"
status = "EXACT"
markerType = "FUNCTION"
size = 64

[[functions]]
va = 268439744
name = "func_b"
status = "STUB"
markerType = "FUNCTION"
size = 64

[[history]]
va = 268439552
new_status = "EXACT"
changed_at = "2026-01-01T00:00:00Z"

[[history]]
va = 268439744
new_status = "STUB"
changed_at = "2026-01-02T00:00:00Z"
""",
        )
        dash = Dashboard(db_dir, snapshots=True)
        by_name = dash.history("server_dll", q="FUNC_A")
        assert by_name["total"] == 1
        assert by_name["history"][0][1] == "func_a"
        by_va = dash.history("server_dll", q="0x10001000")
        assert by_va["total"] == 1
        assert by_va["history"][0][1] == "func_a"
        assert dash.history("server_dll", q="nope")["total"] == 0
        assert dash.history("server_dll")["total"] == 2
        # Visible Old/New status columns are searchable: typing a shown EXACT finds rows.
        assert dash.history("server_dll", q="EXACT")["total"] == 1
        assert dash.history("server_dll", q="stub")["total"] == 1

    def test_rows_come_back_in_va_order_not_document_order(self, tmp_path: Path) -> None:
        """A hand-edited document's row order is not a fact.

        The dashboard sorts rows by VA, even when a hand-edited file lists them out of order.
        """
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "t",
            """
[[functions]]
va = 4096
name = "second"
status = "STUB"
markerType = "FUNCTION"
size = 16

[[functions]]
va = 2048
name = "first"
status = "STUB"
markerType = "FUNCTION"
size = 16

[[globals]]
va = 4096
name = "g_second"
size = 4

[[globals]]
va = 2048
name = "g_first"
size = 4
""",
        )
        dashboard = Dashboard(db_dir, snapshots=True)
        assert [row[1] for row in dashboard.functions("t")["functions"]] == ["first", "second"]
        assert [row[1] for row in dashboard.globals("t")["globals"]] == ["g_first", "g_second"]

    def test_functions_total_excludes_global_markers(
        self, tmp_path: Path, catalog: FakeCatalog
    ) -> None:
        """total must apply the same markerType filter as the row query."""
        db_dir = tmp_path / "db"
        # Inject a GLOBAL row so an unfiltered count would over-report.
        data = _catalog_data()
        data["functions"]["0x50002000"] = {
            "name": "g_extra",
            "vaStart": "0x50002000",
            "size": 4,
            "status": "STUB",
            "module": "SERVER",
            "symbol": "_g_extra",
            "files": [],
            "markerType": "GLOBAL",
        }
        catalog.per_target["server_dll"] = data
        _write_config(tmp_path, "server_dll")
        write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
        assert Dashboard(db_dir, snapshots=True).functions("server_dll")["total"] == 2

    def test_vtable_and_string_markers_are_not_functions(
        self, tmp_path: Path, catalog: FakeCatalog
    ) -> None:
        """VTABLE/STRING rows are data: neither listed nor counted in function_stats."""
        db_dir = tmp_path / "db"
        data = _catalog_data()
        for va, marker in (("0x50003000", "VTABLE"), ("0x50004000", "STRING")):
            data["functions"][va] = {
                "name": f"d_{marker.lower()}",
                "vaStart": va,
                "size": 16,
                "status": "EXACT",
                "module": "SERVER",
                "files": ["d.c"],
                "markerType": marker,
            }
        catalog.per_target["server_dll"] = data
        _write_config(tmp_path, "server_dll")
        write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
        dash = Dashboard(db_dir, snapshots=True)
        listed = dash.functions("server_dll")
        assert [row[1] for row in listed["functions"]] == ["func_a", "func_b"]
        assert listed["total"] == 2
        summary = dash._summary_lookup("server_dll")
        assert summary is not None
        assert summary["function_stats"]["total"] == 2
        assert summary["function_stats"]["covered_bytes"] == 96


class TestSummaryRequests:
    def test_latest_summary_wins(self) -> None:
        _run_script("dashboard_summary.mjs")


class TestHashState:
    def test_reload_restores_target_view_and_filters(self) -> None:
        _run_script("dashboard_hash_state.mjs")

    def test_restored_target_loads_summary_functions_and_view_in_parallel(self) -> None:
        _run_script("dashboard_parallel_boot.mjs")

    def test_restored_lazy_view_engages_before_summary_lands(self) -> None:
        _run_script("dashboard_lazy_boot_parallel.mjs")

    def test_back_returns_to_the_view_left_behind(self) -> None:
        _run_script("dashboard_back_nav.mjs")


class TestFocusManagement:
    def test_show_more_keeps_keyboard_focus(self) -> None:
        _run_script("dashboard_focus.mjs")

    def test_back_leaves_focus_on_the_content_it_rebuilt(self) -> None:
        _run_script("dashboard_back_focus.mjs")

    def test_empty_state_clear_keeps_focus_on_the_search_box(self) -> None:
        _run_script("dashboard_empty_clear.mjs")


class TestTablistKeyboard:
    def test_arrows_home_and_end_move_focus_and_switch_view(self) -> None:
        _run_script("dashboard_tablist_keys.mjs")


class TestListReset:
    def test_fresh_load_drops_stale_rows_and_title_names_the_target(self) -> None:
        _run_script("dashboard_list_reset.mjs")


class TestViewSwitch:
    def test_pending_search_debounce_does_not_load_the_view_left_behind(self) -> None:
        _run_script("dashboard_view_switch.mjs")

    def test_hidden_function_results_keep_their_own_filter_context(self) -> None:
        _run_script("dashboard_hidden_filter_state.mjs")


class TestLoadErrors:
    def test_error_messages_carry_the_server_reason(self) -> None:
        _run_script("dashboard_errors.mjs")

    def test_enter_searches_once_and_a_failure_clears_its_hint(self) -> None:
        _run_script("dashboard_search_and_failure.mjs")

    def test_escape_clear_never_announces_an_interim_zero(self) -> None:
        _run_script("dashboard_escape_clear.mjs")

    def test_summary_retry_reloads_saved_function_filters(self) -> None:
        _run_script("dashboard_summary_filter_retry.mjs")

    def test_a_failed_page_load_keeps_the_count_of_the_rows_left(self) -> None:
        _run_script("dashboard_stalled_append.mjs")


class TestHistoryClock:
    def test_zone_less_instants_and_fallback_hour(self) -> None:
        _run_script("dashboard_time.mjs", TZ="America/New_York")


class TestReload:
    def test_reload_rereads_the_coverage_documents(self) -> None:
        _run_script("dashboard_reload.mjs")

    def test_reload_discards_a_page_append_started_before_it(self) -> None:
        _run_script("dashboard_reload_race.mjs")

    def test_no_targets_offers_reload(self) -> None:
        _run_script("dashboard_no_targets.mjs")

    def test_lazy_chunk_failure_is_visible_and_retryable(self) -> None:
        _run_script("dashboard_lazy_chunk_failure.mjs", core_only=True)

    def test_lazy_chunk_warms_on_first_intent(self) -> None:
        _run_script("dashboard_lazy_warm.mjs", core_only=True)

    def test_status_reference_repaints_when_chunk_arrives(self, tmp_path: Path) -> None:
        """A chunk landing via a tab switch must paint the status meanings.

        The disclosure toggle repaints on open, but a reference already
        open when the chunk arrives (the tab-switch path) kept its
        Loading… row forever.
        """
        views = tmp_path / "views.js"
        views.write_text(VIEWS_JS_WIRE, encoding="utf-8")
        _run_script(
            "dashboard_status_reference_arrival.mjs",
            core_only=True,
            args=(str(views),),
        )

    def test_lazy_chunk_sees_core_globals_across_the_import_boundary(self, tmp_path: Path) -> None:
        """Classic core const/let must be on globalThis for the module chunk.

        The usual harness concatenates core+chunk into one module, which would
        hide a regression that breaks production ``import('/views.js')``.
        """
        views = tmp_path / "views.js"
        views.write_text(VIEWS_JS_WIRE, encoding="utf-8")
        _run_script(
            "dashboard_lazy_boundary.mjs",
            core_only=True,
            args=(str(views),),
        )


class TestHandle:
    def test_index_html(self, dashboard: Dashboard) -> None:
        status, content_type, body = dashboard.handle("GET", "/", {})
        assert status == 200
        assert "text/html" in content_type
        assert "Rebrew coverage" in body

    def test_index_html_is_valid_to_a_parser(self, dashboard: Dashboard, tmp_path: Path) -> None:
        """The shell parses; a screen reader reads the tree a parser builds.

        Other assertions match source text, which a misnested element or a
        parser-dropped attribute would pass while changing what assistive
        technology receives.
        """
        from html_validate import assert_valid

        _, _, body = dashboard.handle("GET", "/", {})
        shell = tmp_path / "index.html"
        shell.write_text(body, encoding="utf-8")
        assert_valid([shell])

    def test_index_html_has_accessible_structure(self, dashboard: Dashboard) -> None:
        _, _, html = dashboard.handle("GET", "/", {})
        _, _, js = dashboard.handle("GET", "/app.js", {})
        _, _, views_js = dashboard.handle("GET", VIEWS_JS_URL, {})
        body = html + js + views_js
        assert (
            f'<script src="/app.js?v={APP_JS_VERSION}" defer fetchpriority="high"></script>' in html
        )
        assert f'rel="preload" href="/app.js?v={APP_JS_VERSION}" as="script"' in html
        # No modulepreload: a Functions-only visit fetches entry assets and the
        # preloaded bootstrap; the lazy chunk waits for first intent (lazy-tab
        # hover/focus, opening the Status reference, switching views).
        assert "modulepreload" not in html
        assert VIEWS_JS_URL not in html
        assert 'fetchpriority="high"' in html
        assert "content-visibility:auto" in html
        # $ is published on globalThis for the lazy /views.js module import
        # (classic const would be invisible across that boundary).
        assert "{$:(id)=>" in js
        assert '<main id="main" tabindex="-1">' in body
        assert 'href="#main"' in body
        assert "Skip to content" in body
        assert 'lang="en"' in body
        from rebrew.theme import TOKENS

        assert f'<meta name="theme-color" content="{TOKENS["ink"]}">' in html
        # No description/og/twitter block: a loopback shell has no crawler or link preview.
        assert 'name="description"' not in html
        assert "byte-matched function verdicts per target" not in html
        assert 'property="og:' not in html
        assert 'name="twitter:' not in html
        assert '<label for="q">Search name, symbol, or address</label>' in body
        assert '<label for="module">Module</label>' in body
        assert '<label for="gq">Search name or address</label>' in body
        assert 'role="group" aria-label="Coverage filters"' in body
        assert 'role="group" aria-label="Function coverage metrics"' in body
        assert 'id="boot-status" role="status"' in body
        # Failed targets offer the same inline Reload as other empty states.
        # boot-status uses textContent, so target/error go in raw (esc() would
        # double-encode &, <, > in path-bearing errors).
        assert "empty-r-boot" in body
        assert "esc(target)" not in body and "esc(error)" not in body
        assert '<label for="hq">Search name, address, or status</label>' in body
        # Live-typing + Escape-clear is keyboard-only behavior: name it in
        # each search box's description (WCAG 3.3.2, 2.1.1). The hint is
        # also visible text, so a sighted user discovers the live-search
        # and Escape affordances without a screen reader.
        for hint_id in ("q-hint", "gq-hint", "hq-hint"):
            assert f'aria-describedby="{hint_id}"' in body, hint_id
            assert f'id="{hint_id}"' in body, hint_id
            assert f'class="visually-hidden" id="{hint_id}"' not in body, hint_id
        assert "try another query" in body
        # Without JS the shell must not sit on "Loading coverage…" forever.
        assert "<noscript><style>#boot-status{display:none}</style></noscript>" in body
        assert '<noscript><p id="no-script">The dashboard needs JavaScript' in body
        assert 'role="status" aria-live="polite"' in body
        # Each empty state is a polite live region (WCAG 4.1.3) speaking the
        # next action. The live span is plain text; its Clear/Reload control is
        # a sibling in the hidden wrapper, never focusable inside the region.
        # Lazy empty states ship in /views.js (body includes it) with
        # single-quoted attributes; shell ids use double quotes.
        for empty_id in ("empty-state", "no-targets"):
            assert f'id="{empty_id}" role="status"' in body, empty_id
        for empty_id in ("sections-empty", "globals-empty", "history-empty"):
            assert f"id='{empty_id}' role='status'" in body, empty_id
        for wrapper_id in ("empty-fn", "empty-targets", "boot-action"):
            assert f'id="{wrapper_id}" hidden' in body, wrapper_id
        for wrapper_id in ("empty-sections", "empty-gq", "empty-hq"):
            assert f"id='{wrapper_id}' hidden" in body, wrapper_id
        assert 'id="boot-status" role="status"' in body
        # Static (in-markup) Reloads: sections (lazy chunk) + no-targets (shell).
        assert 'id="empty-r-targets" class="link-button"' in body
        assert "id='empty-r-sections' class='link-button'" in body
        assert "function announceEmpty" in body
        # Live regions mutated while hidden can be dropped (WCAG 4.1.3):
        # announceEmpty re-asserts after the reveal, and the boot-status
        # writes reveal before they write (the wire copy drops the spaces).
        assert "live.textContent=live.textContent" in js
        assert """el.querySelector('[role="status"]')""" in js
        # boot-status reveal precedes its textContent writes on the wire
        # (the init reset clears text while hidden, then failures reveal).
        assert (
            '$("boot-status").hidden=!1;$("boot-status").textContent=Object.entries(boot.failures)'
            in js
        )
        assert 'id="dashboard-error" role="alert" hidden' in body
        assert '<caption class="visually-hidden">' in body
        assert body.count('scope="col"') >= 7
        assert 'aria-label="Function results"' in body
        assert "aria-label='Section results'" in body
        assert "aria-label='Global results'" in body
        assert "aria-label='History results'" in body
        # aria-busy defaults false: the attribute ships only when set true
        # by whileBusy, so no static false rides the cold flight.
        assert body.count('aria-busy="false"') + body.count("aria-busy='false'") == 0
        # Buttons carry no redundant type="button": the page is formless
        # (form-action 'none'), so the attribute never changes behavior.
        assert "type='button'" not in body and 'type="button"' not in body
        assert "type=button" not in body
        assert 'aria-selected="true"' in body
        assert 'role="tablist"' in body
        # APG tabs: panels contain focusable tables, so they are not tab stops.
        assert body.count('role="tabpanel" tabindex="-1"') == 4
        assert "aria-pressed" in body
        assert "ArrowRight" in body  # tablist keyboard nav
        assert 'aria-label="Reload and retry"' in body
        assert 'id="reload"' in body  # re-reads the coverage documents without a page reload
        # A reload drops the previous boot's loaded marks, else a revisited view keeps stale rows.
        assert "viewLoaded[name]=!1" in js  # wire copy: ``false`` rides as ``!1``
        # The reset covers every view only if both lists name the same views;
        # a view in one only would never load again. viewLoaded rides
        # Object.assign (for the lazy chunk), not a const binding.
        views = _js_list(body, "VIEWS")
        loaded = re.search(r"viewLoaded:\{([^}]+)\}", js)
        assert loaded, "viewLoaded object literal not found"
        assert views == sorted(re.findall(r"(\w+):", loaded.group(1)))
        assert (
            f"border:1px solid {paint('line')}" in body
        )  # WCAG 1.4.11 non-text contrast; warm espresso line
        assert "#ccc" not in body
        assert ".s-EXACT" in html  # same marks as the report
        assert STATUS_HEX["STUB"] in html
        assert STATUS_HEX["EXACT"] in html
        assert "#e74c3c" not in body
        assert "#9b59b6" not in body
        # A status mark has two classes ("st s-EXACT"); unquoted, the value ends
        # at the space and the colour class is lost (default ink everywhere).
        assert "class=st" not in js
        assert "forced-colors" in body
        # Disabled controls stay labelled and readable (WCAG 1.4.3 exception
        # noted; the label must not vanish into the pressed ground).
        assert "button:disabled" in html and "#544940" in html
        # No transition/animation exists, so no reduced-motion guard (dead cold-flight bytes).
        assert "prefers-reduced-motion" not in html
        assert "transition:" not in html and "animation:" not in html
        # The empty state's inline clear-search button is padded: the inherited
        # 16px line box is under the 24px target minimum.
        assert ".link-button{background:none;border:none;padding:.3rem 0" in html
        assert 'name="viewport"' in body
        assert "setStatusOptions" in body
        assert "setModuleOptions" in body
        assert 'id="no-targets"' in body
        assert 'id="boot-status"' in body
        assert 'id="empty-state"' in body
        assert "Showing " in body and "of " in body  # truncation copy in JS
        assert "aria-busy only" in APP_JS  # loading via aria-busy, not live-region chatter
        assert "Loading functions…" not in body
        assert "class=value" in body
        assert 'id="clear-filters"' in body
        assert 'id="show-more"' in body
        assert "id='show-more-globals'" in body
        assert "id='show-more-history'" in body
        assert "id='globals-hint'" in body
        assert "id='history-hint'" in body
        assert "formatWhen" in body
        # Zone-less ISO datetimes get Z (UTC) so a DST-zone browser cannot parse
        # them as local; Date.parse treats "T", "t", and space separators as local.
        assert 'raw+="Z"' in body
        assert "[Tt ]" in body
        # The fall-back hour is labeled (EDT vs EST); dateStyle carries no zone
        # name, so the formatter spells fields out.
        assert 'timeZoneName:"short"' in body
        assert "Reload dashboard" in body
        # One boot-recovery action: the shared Reload hides while the summary
        # error shows its own Reload dashboard button.
        assert "bootFailed" in body
        assert "!bootFailed" in body
        assert 'retry-summary").focus()' in body
        assert "No status changes recorded for this target yet" in body
        assert "No section stats for this target yet" in body
        # The empty Sections dead end names the command that fills it.
        assert "coverage export --output snapshots/" in body
        # …and no other: the static report writes HTML, not the snapshots
        # Sections reads, so offering it beside Reload looped the reader
        # back to the same empty state.
        assert "rebrew coverage report</code> for the static site" not in body
        # The unfiltered functions empty state names its filling command in one
        # sentence ("No functions for this target yet. Match work, run ..." read as two).
        assert "No functions recorded for this target yet" in body
        # An empty result says whether the filters or the target emptied it.
        assert '(filtered?" match":" yet")' in body
        assert "setGlobalsEmptyMessage" in body
        assert "setFunctionsEmptyMessage" in body
        assert 'id="retry-summary"' in body
        assert 'id="views"' in body
        assert 'data-view="sections"' in body
        assert 'data-view="globals"' in body
        assert 'data-view="history"' in body
        assert "setLoadError" in body
        assert "data-status" in body
        assert 'id="status-reference"' in body
        # The painters ride the lazy chunk with the meanings: the core keeps
        # only the loading row, the statuses handoff and the toggle gate (the
        # call sites stay in /app.js; the definitions move to /views.js).
        assert "function renderStatusReference" not in js
        assert "function loadStatusReference" not in js
        assert "function renderStatusReference" in views_js
        assert "function loadStatusReference" in views_js
        assert "__STATUS_REFERENCE__" not in body
        # Meanings ride the lazy chunk, not the cold entry: the closed disclosure
        # never paints, so they wait for first intent (opening it, hovering/focusing
        # a lazy tab, switching).
        _, _, app_js_body = dashboard.handle("GET", APP_JS_URL, {})
        assert "ontoggle" in app_js_body
        assert "warmLazyViews" not in app_js_body
        assert "requestIdleCallback" not in app_js_body
        assert "Compiled bytes match the target exactly" not in app_js_body
        _, _, lazy_js_body = dashboard.handle("GET", VIEWS_JS_URL, {})
        assert "STATUS_REFERENCE" in lazy_js_body
        assert "Compiled bytes match the target exactly" in lazy_js_body
        assert "Use Show more below" in body
        assert "display stops at" in body
        assert "Old status" in body and "New status" in body
        assert body.index('id="results"') < body.index('id="show-more-wrap"')
        assert body.index("id='globals-results'") < body.index("id='globals-show-more-wrap'")
        assert body.index("id='history-results'") < body.index("id='history-show-more-wrap'")
        assert 'clear-filters").disabled' in body
        assert (
            "share of .text bytes in byte-matched functions and identified libraries "
            "(cards below filter the Functions view). Alignment padding is not included."
        ) in body
        assert "Retry sections" in body
        assert "Retry globals" in body
        assert "Retry history" in body
        assert "total for this target (cards below filter the Functions view)" in body
        assert "class=card-hint" in body
        assert (
            '"<span class=visually-hidden>, "' not in body
        )  # non-status card hints are visible, not hidden
        assert "/api/bootstrap" in body
        assert "/api/sections" in body
        assert "/api/globals" in body
        assert "/api/history" in body
        assert "loadGlobalsWhenReady({append:!0})" in body  # wire ``!0``, see above
        assert "loadHistoryWhenReady({append:!0})" in body
        assert "loadedGlobalsCount" in body
        assert "Retry summary" in body
        # Errors announce via role=alert only (no double-speaking with status).
        # role=alert speaks on every write and syncError runs per view switch,
        # so an unchanged message is left alone (WCAG 4.1.3).
        assert 'results-status").textContent = message' not in body
        assert "message!==box.textContent" in body

    def test_index_html_heading_outline(self, dashboard: Dashboard) -> None:
        """One h1, then h2s only: a heading outline a screen reader can walk.

        Each of the four view panels needs a heading, or heading navigation
        stops at the h1 and misses the bulk content (WCAG 1.3.1, 2.4.6).
        """
        _, _, html = dashboard.handle("GET", "/", {})
        _, _, views_js = dashboard.handle("GET", VIEWS_JS_URL, {})
        outline = [
            (int(level), re.sub(r"<[^>]+>", "", text).strip())
            for level, text in re.findall(r"<h([1-6])[^>]*>(.*?)</h\1>", html, re.DOTALL)
        ]
        assert [text for level, text in outline if level == 1] == ["Rebrew coverage"]
        assert [level for level, _ in outline[1:]] == [2] * (len(outline) - 1)
        # Every view panel is named, so tab switches stay in the outline. The
        # Functions heading rides the shell; lazy panels' headings ride /views.js
        # (injected on first load, asserted there); the shell keeps only empty
        # hidden view-* stubs.
        assert '<h2 class="visually-hidden">Functions</h2>' in html
        assert re.search(
            r'id="view-functions"[^>]*>\s*<h2 class="visually-hidden">Functions</h2>', html
        )
        for stub, view in (
            ("sections", "Sections"),
            ("globals", "Globals"),
            ("history", "Status history"),
        ):
            assert f"<h2 class='visually-hidden'>{view}</h2>" in views_js
            assert f'id="view-{stub}"' in html
        # The card row survives tab switches; its heading names what it counts: functions.
        assert '<h2 id="summary-heading">Function coverage</h2>' in html

    def test_app_js_route(self, dashboard: Dashboard) -> None:
        status, content_type, body = dashboard.handle("GET", "/app.js", {})
        assert status == 200
        assert "javascript" in content_type
        assert body is APP_JS_WIRE
        assert 'get("/api/bootstrap")' in body
        # Comments stay off the wire: full-line ones drop whole, trailing ones
        # are cut at the marker. The client has no ``//`` in string literals, so
        # the wire copy has none. Leading indentation drops too, safe only
        # while the client has no template literal.
        assert "// Hash" in APP_JS
        assert "//" not in body
        assert chr(96) not in body
        # The wire copy is the source minus comments and indentation, with
        # punctuation-adjacent spaces squeezed (see
        # test_script_for_wire_squeezes_spaces_outside_strings_and_regexes),
        # keeping every statement in order and string bytes intact. Compare
        # token streams: joining without a separator glues tokens across dropped newlines.
        from rebrew.coverage.dashboard_assets import script_for_wire

        assert body == script_for_wire(APP_JS)
        # No string literal's bytes change (the bun harness runs the wire copy
        # for the rest). A naive quote scan misreads the regex literal, so pin
        # the one regex-bearing line.
        assert "/[&<>\"']/" in body
        assert "ESCAPE_RE=/[&<>\"']/" in body
        assert '"No functions match this search."' in body

    def test_boot_guard_is_inline_and_runs_after_the_client(self, dashboard: Dashboard) -> None:
        """The guard is inline but still ordered after the deferred client."""
        from rebrew.coverage.dashboard import BOOT_GUARD_HASH

        _, _, html = dashboard.handle("GET", "/", {})
        assert f'<script src="{APP_JS_URL}" defer fetchpriority="high"></script>' in html
        # The guard rides the wire copy (comments/indentation stripped);
        # its CSP hash covers those served bytes.
        from rebrew.coverage.dashboard_assets import script_for_wire

        assert f"<script>{script_for_wire(BOOT_GUARD_JS)}</script>" in html
        # Deferred scripts run before DOMContentLoaded, so the guard follows the
        # client with no second cold-path request.
        assert "DOMContentLoaded" in BOOT_GUARD_JS
        assert "/boot-guard.js" not in html
        # Without this the guard would report a failure on a healthy load.
        assert "__rebrewBooted = true" in APP_JS
        assert "globalThis.__rebrewBooted) return" in BOOT_GUARD_JS
        # A stuck client leaves the user a message, not a permanent spinner.
        assert 'getElementById("boot-status")' in BOOT_GUARD_JS
        assert "Reload to retry" in BOOT_GUARD_JS
        # ...and a working control, since the client that reveals Reload is what failed.
        assert 'getElementById("reload")' in BOOT_GUARD_JS
        assert "location.reload()" in BOOT_GUARD_JS
        # Inline, but the policy names only this script, not 'unsafe-inline'.
        assert BOOT_GUARD_HASH.startswith("sha256-")
        assert "onerror" not in html

    def test_csp_hash_covers_the_served_inline_guard(self, dashboard: Dashboard) -> None:
        """A hash that drifts from the shell's bytes blocks the guard silently."""
        import base64
        import hashlib
        import re
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import (
            BOOT_GUARD_HASH,
            INDEX_HTML,
            _Handler,
            allowed_hosts_for,
        )

        match = re.search(r"<script>(.*?)</script>", INDEX_HTML, re.DOTALL)
        assert match is not None
        served = (
            "sha256-" + base64.b64encode(hashlib.sha256(match.group(1).encode()).digest()).decode()
        )
        assert served == BOOT_GUARD_HASH

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler.path = "/"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = BytesIO()
        handler._respond("GET")
        csp = dict(call.args for call in handler.send_header.call_args_list)[
            "Content-Security-Policy"
        ]
        assert f"script-src 'self' '{BOOT_GUARD_HASH}'" in csp
        assert "unsafe-inline" not in csp.split("style-src")[0]
        # No surface paints a data: image, so img-src stays 'self'; data: would
        # cost uncompressed bytes per response for nothing.
        assert "img-src 'self';" in csp
        assert "data:" not in csp

    def test_api_bootstrap(self, dashboard: Dashboard) -> None:
        """Cold start packs targets + first target summary/functions in one response."""
        status, content_type, body = dashboard.handle("GET", "/api/bootstrap", {})
        assert status == 200
        assert "application/json" in content_type
        payload = json.loads(body)
        assert payload["targets"] == ["server_dll"]
        assert payload["target"] == "server_dll"
        assert payload["count"] == 1
        assert payload["summary"] is not None
        assert payload["summary"]["target"] == "server_dll"
        assert payload["functions"] is not None
        assert payload["functions"]["count"] == 2
        assert payload["functions"]["total"] == 2
        assert payload["functions"]["limit"] == _BOOTSTRAP_FUNCTION_LIMIT
        # A first-paint page sharing the cold connection with the shell and
        # /app.js; paging continues from it.
        assert _BOOTSTRAP_FUNCTION_LIMIT < _DEFAULT_LIMIT
        # Compact JSON: no space after colon/comma in the wire body.
        assert body == json.dumps(payload, separators=(",", ":"))

    def test_target_without_functions_is_discoverable(
        self, tmp_path: Path, catalog: FakeCatalog
    ) -> None:
        data = _catalog_data()
        data["functions"] = {}
        catalog.per_target["empty"] = data
        _write_config(tmp_path, "empty")
        write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
        dashboard = Dashboard(tmp_path / "db", snapshots=True)

        status, _, body = dashboard.handle("GET", "/api/summary", {"target": ["empty"]})
        assert status == 200
        assert json.loads(body)["function_stats"]["total"] == 0

        status, _, body = dashboard.handle("GET", "/api/targets", {})
        assert status == 200
        assert json.loads(body) == {
            "targets": ["empty"],
            "count": 1,
            "total": 1,
            "limit": 1,
            "offset": 0,
            "paged": False,
        }

        status, _, body = dashboard.handle("GET", "/api/bootstrap", {})
        assert status == 200
        payload = json.loads(body)
        assert payload["targets"] == ["empty"]
        assert payload["target"] == "empty"
        assert payload["summary"]["function_stats"]["total"] == 0
        assert payload["functions"]["functions"] == []
        assert payload["functions"]["count"] == payload["functions"]["total"] == 0

    def test_api_targets(self, dashboard: Dashboard) -> None:
        status, content_type, body = dashboard.handle("GET", "/api/targets", {})
        assert status == 200
        assert "application/json" in content_type
        payload = json.loads(body)
        assert payload["targets"] == ["server_dll"]
        assert payload["count"] == 1
        assert payload["total"] == 1
        assert payload["limit"] == 1
        assert payload["offset"] == 0

    def test_api_summary_missing_target_404(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle("GET", "/api/summary", {"target": ["nope"]})
        assert status == 404
        assert "unknown target" in body

    def test_api_missing_target_param_400(self, dashboard: Dashboard) -> None:
        for path in (
            "/api/summary",
            "/api/functions",
            "/api/sections",
            "/api/globals",
            "/api/history",
        ):
            status, _, body = dashboard.handle("GET", path, {})
            assert status == 400, path
            assert "target" in json.loads(body)["error"]

    def test_api_blank_target_param_400(self, dashboard: Dashboard) -> None:
        """Whitespace-only target is missing, not an unknown name."""
        for path in (
            "/api/summary",
            "/api/functions",
            "/api/sections",
            "/api/globals",
            "/api/history",
        ):
            status, _, body = dashboard.handle("GET", path, {"target": ["  "]})
            assert status == 400, path
            assert "target" in json.loads(body)["error"]

    def test_api_unknown_target_404_all_scoped(self, dashboard: Dashboard) -> None:
        for path in (
            "/api/summary",
            "/api/functions",
            "/api/sections",
            "/api/globals",
            "/api/history",
        ):
            status, _, body = dashboard.handle("GET", path, {"target": ["nope"]})
            assert status == 404, path
            assert "unknown target" in json.loads(body)["error"]

    def test_error_envelope_redacts_personal_data_in_echoed_values(
        self, dashboard: Dashboard
    ) -> None:
        """An unknown ``target``/``status``/query name is caller-supplied.

        The error envelope interpolates it into the ``error`` prose; an
        email or home path there must not be reflected verbatim into a
        retained response (or a log recording the body). The stable
        ``code`` and the unknown-target wording are unchanged.
        """
        for path in ("/api/summary", "/api/functions", "/api/sections"):
            status, _, body = dashboard.handle("GET", path, {"target": ["alice@example.com"]})
            assert status == 404, path
            assert "alice@example.com" not in body, path
            assert "alice" not in json.loads(body)["error"], path
            assert json.loads(body)["code"] == "unknown_target", path
        status, _, body = dashboard.handle(
            "GET", "/api/summary", {"target": ["/home/alice/secret.c"]}
        )
        assert status == 404
        assert "/home/alice" not in body
        # A normal unknown target still names itself.
        status, _, body = dashboard.handle("GET", "/api/summary", {"target": ["nope"]})
        assert status == 404
        assert json.loads(body)["error"] == "unknown target 'nope'"

    def test_every_known_route_dispatches_to_its_own_payload(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A served path answers with its own resource, never a neighbour's.

        ``_KNOWN_ROUTES`` decides 404 vs 405, so a new ``_TARGET_ROUTES`` entry
        reaches the dispatcher without its own branch; with branches ending in
        ``/api/history`` it silently answered 200 with history rows. Each
        route's key pins dispatch, and a path added to the known set here 404s
        rather than borrow a payload.
        """
        unscoped = [
            ("/api/health", "status", "targets[]"),
            ("/api/targets", "targets", "summary"),
            ("/api/bootstrap", "summary", None),
        ]
        for path, key, absent in unscoped:
            status, _, body = dashboard.handle("GET", path, {})
            assert status == 200, path
            payload = json.loads(body)
            assert key in payload, path
            if absent is not None:
                assert absent not in payload, path
        for path in ("/", "/app.js"):
            assert dashboard.handle("GET", path, {})[0] == 200, path
        for path, key in (
            ("/api/summary", "function_stats"),
            ("/api/functions", "functions"),
            ("/api/sections", "sections"),
            ("/api/globals", "globals"),
            ("/api/history", "history"),
        ):
            status, _, body = dashboard.handle("GET", path, {"target": ["server_dll"]})
            assert status == 200, path
            assert key in json.loads(body), path
        # A path with no dispatcher branch answers 404 `not_found`, never 500
        # `internal_error` or another route's payload.
        assert dashboard.handle("GET", "/api/wide", {"target": ["server_dll"]})[0] == 404
        status, _, body = dashboard.handle("GET", "/api/wide", {"target": ["server_dll"]})
        assert json.loads(body)["code"] == "not_found"
        # Regression: a known path with no branch fell through to the last
        # branch, answering 200 with ``/api/history``'s rows.
        monkeypatch.setattr(
            dashboard_module, "_KNOWN_ROUTES", dashboard_module._KNOWN_ROUTES | {"/api/wide"}
        )
        monkeypatch.setattr(
            dashboard_module, "_TARGET_ROUTES", dashboard_module._TARGET_ROUTES | {"/api/wide"}
        )
        status, _, body = dashboard.handle("GET", "/api/wide", {"target": ["server_dll"]})
        assert (status, json.loads(body)["code"]) == (404, "not_found")

    def test_every_error_body_carries_a_code(self, dashboard: Dashboard) -> None:
        """A client branches on ``code``; ``error`` stays the human text."""
        cases = [
            ("GET", "/api/summary", {}, 400, "missing_target"),
            ("GET", "/api/summary", {"target": ["nope"]}, 404, "unknown_target"),
            ("GET", "/api/nope", {}, 404, "not_found"),
            ("POST", "/api/targets", {}, 405, "method_not_allowed"),
            (
                "GET",
                "/api/functions",
                {"target": ["server_dll"], "status": ["NOPE"]},
                400,
                "invalid_status",
            ),
        ]
        for method, path, query, expected_status, expected_code in cases:
            status, _, body = dashboard.handle(method, path, query)
            assert status == expected_status, path
            payload = json.loads(body)
            assert payload["code"] == expected_code, path
            assert payload["error"], path

    def test_api_functions_unknown_query_parameter_400(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle(
            "GET", "/api/functions", {"target": ["server_dll"], "statsu": ["STUB"]}
        )
        assert status == 400
        payload = json.loads(body)
        assert payload["code"] == "invalid_status"
        assert "statsu" in payload["error"]
        assert (
            dashboard.has_representation(
                "/api/functions", {"target": ["server_dll"], "statsu": ["STUB"]}
            )
            is False
        )
        status, _, _ = dashboard.handle(
            "GET",
            "/api/functions",
            {
                "target": ["server_dll"],
                "status": ["STUB"],
                "module": ["SERVER"],
                "q": ["func"],
                "limit": ["10"],
                "offset": ["0"],
            },
        )
        assert status == 200

    def test_paged_list_routes_unknown_query_parameter_400(self, dashboard: Dashboard) -> None:
        """Globals/history reject a typo'd filter like functions does."""
        for path, typo, known in (
            ("/api/globals", "modul", {"module": ["SERVER"], "q": ["x"], "limit": ["10"]}),
            ("/api/history", "limti", {"q": ["x"], "limit": ["10"], "offset": ["0"]}),
            # ``status`` is functions-only: on history it is outside the vocabulary.
            ("/api/history", "status", {}),
        ):
            query = {"target": ["server_dll"], typo: ["x"]}
            status, _, body = dashboard.handle("GET", path, query)
            assert status == 400, path
            payload = json.loads(body)
            assert payload["code"] == "invalid_status", path
            assert typo in payload["error"], path
            assert dashboard.has_representation(path, query) is False, path
            status, _, _ = dashboard.handle("GET", path, {"target": ["server_dll"], **known})
            assert status == 200, path

    def test_api_functions_unknown_status_400(self, dashboard: Dashboard) -> None:
        """A typo in ``status`` is a client error, not an empty result page."""
        status, _, body = dashboard.handle(
            "GET", "/api/functions", {"target": ["server_dll"], "status": ["STTUB"]}
        )
        assert status == 400
        payload = json.loads(body)
        assert payload["code"] == "invalid_status"
        assert "STTUB" in payload["error"]
        # Every real status still filters (case- and alias-folded).
        for known in ("STUB", "stub", "exact", "NEAR_MATCHING", "UNKNOWN"):
            status, _, _ = dashboard.handle(
                "GET", "/api/functions", {"target": ["server_dll"], "status": [known]}
            )
            assert status == 200, known

    def test_revalidation_matches_the_get_it_stands_in_for(self, dashboard: Dashboard) -> None:
        """A 304 may only stand in for a GET that would have answered 200.

        ``has_representation`` replays every precondition a route rejects on,
        or a held validator turns a rejected query into a stale body shown as current.
        """
        cases = [
            ({"target": ["server_dll"]}, True),
            ({"target": ["server_dll"], "status": ["STUB"]}, True),
            ({"target": ["server_dll"], "status": [" stub "]}, True),
            # A blank status does not filter, so it filters nothing and 200s.
            ({"target": ["server_dll"], "status": [""]}, True),
            ({"target": ["server_dll"], "status": ["STTUB"]}, False),
            ({"target": ["nope"]}, False),
            ({"target": [""]}, False),
            ({}, False),
        ]
        for query, expected in cases:
            assert dashboard.has_representation("/api/functions", query) is expected, query
        # Other target-scoped routes take no status; a known target is the whole precondition.
        for path in ("/api/sections", "/api/globals", "/api/history"):
            assert dashboard.has_representation(path, {"target": ["server_dll"]}) is True
            assert dashboard.has_representation(path, {"target": ["nope"]}) is False
        # The GET the 304 stands in for really is the status a client sees.
        status, _, _ = dashboard.handle("GET", "/api/functions", {"target": ["server_dll"]})
        assert status == 200
        status, _, body = dashboard.handle(
            "GET", "/api/functions", {"target": ["server_dll"], "status": ["STTUB"]}
        )
        assert status == 400
        assert json.loads(body)["code"] == "invalid_status"

    def test_list_envelopes_declare_paging(self, dashboard: Dashboard) -> None:
        """``paged`` says whether ``limit`` is a page size or the row count."""
        for path, paged in (
            ("/api/functions", True),
            ("/api/globals", True),
            ("/api/history", True),
            ("/api/sections", False),
            ("/api/targets", False),
        ):
            status, _, body = dashboard.handle("GET", path, {"target": ["server_dll"]})
            assert status == 200, path
            payload = json.loads(body)
            assert payload["paged"] is paged, path
            assert payload["offset"] == 0, path
        status, _, body = dashboard.handle("GET", "/api/bootstrap", {})
        assert json.loads(body)["paged"] is False
        # The nested functions page of bootstrap carries its own flag.
        assert json.loads(body)["functions"]["paged"] is True

    def test_api_functions_with_query(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle(
            "GET", "/api/functions", {"target": ["server_dll"], "status": ["STUB"]}
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["count"] == 1
        assert payload["total"] == 1
        assert payload["functions"][0][1] == "func_b"
        assert payload["functions"][0][4] == "STUB"

    def test_api_functions_status_case_insensitive(self, dashboard: Dashboard) -> None:
        """Status query parameter accepts lower-case and aliases."""
        status, _, body = dashboard.handle(
            "GET", "/api/functions", {"target": ["server_dll"], "status": ["stub"]}
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["count"] == 1
        assert payload["functions"][0][1] == "func_b"
        assert payload["functions"][0][4] == "STUB"

    def test_api_globals_module_filter(self, dashboard: Dashboard) -> None:
        """Globals endpoint supports module filtering like functions."""
        status, _, body = dashboard.handle(
            "GET", "/api/globals", {"target": ["server_dll"], "module": ["SERVER"]}
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["count"] == 1
        assert payload["globals"][0][1] == "g_flag"

        status, _, body = dashboard.handle(
            "GET", "/api/globals", {"target": ["server_dll"], "module": ["CLIENT"]}
        )
        assert status == 200
        assert json.loads(body)["count"] == 0

    def test_blank_module_matches_summary_counts(
        self, tmp_path: Path, catalog: FakeCatalog
    ) -> None:
        """A blank module is its own summary bucket and ``module=`` selects it."""
        from io import BytesIO

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        data = _catalog_data()
        data["functions"]["0x10001000"].pop("module")
        data["functions"]["0x10002000"]["module"] = "GAME"
        data["globals"]["0x50001000"].pop("module")
        data["globals"]["0x50002000"] = {
            "name": "g_game",
            "decl": "int g_game;",
            "size": 4,
            "module": "GAME",
        }
        catalog.per_target["mod"] = data
        _write_config(tmp_path, "mod")
        write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
        dash = Dashboard(tmp_path / "db", snapshots=True)

        status, _, body = dash.handle("GET", "/api/summary", {"target": ["mod"]})
        assert status == 200
        assert json.loads(body)["function_stats"]["by_module_counts"] == {"": 1, "GAME": 1}

        status, _, body = dash.handle("GET", "/api/functions", {"target": ["mod"], "module": [""]})
        rows = json.loads(body)["functions"]
        assert status == 200
        assert [row[1] for row in rows] == ["func_a"]
        assert rows[0][5] == ""

        status, _, body = dash.handle(
            "GET", "/api/functions", {"target": ["mod"], "module": [" GAME "]}
        )
        assert [row[1] for row in json.loads(body)["functions"]] == ["func_b"]

        status, _, body = dash.handle("GET", "/api/functions", {"target": ["mod"]})
        assert json.loads(body)["total"] == 2

        status, _, body = dash.handle("GET", "/api/globals", {"target": ["mod"], "module": [""]})
        assert [row[1] for row in json.loads(body)["globals"]] == ["g_flag"]
        status, _, body = dash.handle(
            "GET", "/api/globals", {"target": ["mod"], "module": ["GAME"]}
        )
        assert [row[1] for row in json.loads(body)["globals"]] == ["g_game"]

        def _get(path: str) -> dict[str, object]:
            handler = _Handler.__new__(_Handler)
            handler.headers = {"Host": "127.0.0.1:8000"}
            handler.path = path
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dash
            sent: list[int] = []
            handler.send_response = lambda code: sent.append(code)  # type: ignore[method-assign]
            handler.send_header = lambda *_args: None  # type: ignore[method-assign]
            handler.end_headers = lambda: None  # type: ignore[method-assign]
            buf = BytesIO()
            handler.wfile = buf
            handler._respond("GET")
            assert sent == [200], path
            parsed: dict[str, object] = json.loads(buf.getvalue())
            return parsed

        # parse_qs drops a bare module= unless keep_blank_values is set.
        blank = _get("/api/functions?target=mod&module=")
        functions = blank["functions"]
        assert isinstance(functions, list)
        assert [row[1] for row in functions] == ["func_a"]
        everyone = _get("/api/functions?target=mod")
        assert everyone["total"] == 2
        globals_blank = _get("/api/globals?target=mod&module=%20")
        globals_rows = globals_blank["globals"]
        assert isinstance(globals_rows, list)
        assert [row[1] for row in globals_rows] == ["g_flag"]

    def test_module_filter_is_case_insensitive(self, tmp_path: Path, catalog: FakeCatalog) -> None:
        """``?module=game`` selects the rows stored under ``GAME``."""
        data = _catalog_data()
        data["functions"]["0x10002000"]["module"] = "GAME"
        data["globals"]["0x50002000"] = {
            "name": "g_game",
            "decl": "int g_game;",
            "size": 4,
            "module": "GAME",
        }
        catalog.per_target["mod"] = data
        _write_config(tmp_path, "mod")
        write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
        dash = Dashboard(tmp_path / "db", snapshots=True)

        status, _, body = dash.handle(
            "GET", "/api/functions", {"target": ["mod"], "module": ["game"]}
        )
        assert status == 200
        assert [row[1] for row in json.loads(body)["functions"]] == ["func_b"]

        status, _, body = dash.handle(
            "GET", "/api/globals", {"target": ["mod"], "module": ["game"]}
        )
        assert status == 200
        assert [row[1] for row in json.loads(body)["globals"]] == ["g_game"]

    def test_va_zero_formatted_properly(self, tmp_path: Path) -> None:
        """VA 0 is a valid address and must format as 0x00000000, not ???."""
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "t",
            """
[[functions]]
va = 0
name = "f_zero"
symbol = "sym_zero"
status = "EXACT"
markerType = "FUNCTION"
size = 16
module = "MOD"

[[globals]]
va = 0
name = "g_zero"
decl = "int g_zero;"
size = 4
module = "MOD"

[[history]]
va = 0
old_status = "WIP"
new_status = "EXACT"
changed_at = "2026-01-01T00:00:00Z"
""",
        )
        d = Dashboard(db_dir, snapshots=True)
        fn_data = d.functions("t")
        assert fn_data["functions"][0][0] == "0x00000000"

        gl_data = d.globals("t")
        assert gl_data["globals"][0][0] == "0x00000000"

        hi_data = d.history("t")
        assert hi_data["history"][0][0] == "0x00000000"

    def test_functions_pages_do_not_repeat_rows(self, dashboard: Dashboard) -> None:
        pages = []
        for offset in (0, 1):
            status, _, body = dashboard.handle(
                "GET",
                "/api/functions",
                {"target": ["server_dll"], "limit": ["1"], "offset": [str(offset)]},
            )
            assert status == 200
            page = json.loads(body)
            assert page["count"] == 1
            assert page["total"] == 2
            assert page["limit"] == 1
            assert page["offset"] == offset
            pages.extend(page["functions"])
        assert pages == dashboard.functions("server_dll")["functions"]

    def test_functions_offset_past_end_keeps_total(self, dashboard: Dashboard) -> None:
        data = dashboard.functions("server_dll", limit=1, offset=50)
        assert data["count"] == 0
        assert data["total"] == 2
        assert data["offset"] == 50

    def test_offset_beyond_va_max_is_empty_page(self, dashboard: Dashboard) -> None:
        huge = str(10**30)
        for path in ("/api/functions", "/api/globals", "/api/history"):
            status, _, body = dashboard.handle(
                "GET", path, {"target": ["server_dll"], "offset": [huge]}
            )
            assert status == 200, path
            page = json.loads(body)
            assert page["count"] == 0, path
            assert page["offset"] == 2**63 - 1, path

    def test_api_functions_nonpositive_limit_uses_default(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle(
            "GET", "/api/functions", {"target": ["server_dll"], "limit": ["0"]}
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["count"] == 2
        assert payload["total"] == 2
        assert payload["limit"] == 100
        assert payload["offset"] == 0

    def test_api_functions_offset_past_page_size_cap(self, dashboard: Dashboard) -> None:
        """offset must not be clamped to _MAX_LIMIT (page size ≠ skip)."""
        from rebrew.coverage.dashboard import _MAX_LIMIT

        status, _, body = dashboard.handle(
            "GET",
            "/api/functions",
            {
                "target": ["server_dll"],
                "limit": ["1"],
                "offset": [str(_MAX_LIMIT + 100)],
            },
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["offset"] == _MAX_LIMIT + 100
        assert payload["count"] == 0
        assert payload["total"] == 2

    def test_api_globals_honors_offset(self, dashboard: Dashboard) -> None:
        """globals must apply limit+offset like functions (not silently drop offset)."""
        status, _, body = dashboard.handle(
            "GET",
            "/api/globals",
            {"target": ["server_dll"], "limit": ["1"], "offset": ["0"]},
        )
        assert status == 200
        first = json.loads(body)
        assert first["count"] == 1
        assert first["total"] == 1
        assert first["offset"] == 0
        assert first["globals"][0][1] == "g_flag"

        status, _, body = dashboard.handle(
            "GET",
            "/api/globals",
            {"target": ["server_dll"], "limit": ["1"], "offset": ["1"]},
        )
        assert status == 200
        past = json.loads(body)
        assert past["count"] == 0
        assert past["total"] == 1
        assert past["offset"] == 1
        assert past["globals"] == []

    def test_api_history_honors_offset(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle(
            "GET",
            "/api/history",
            {"target": ["server_dll"], "limit": ["1"], "offset": ["50"]},
        )
        assert status == 200
        payload = json.loads(body)
        assert payload["offset"] == 50
        assert payload["count"] == 0
        assert payload["total"] == 0

    def test_api_sections_includes_count_total(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle("GET", "/api/sections", {"target": ["server_dll"]})
        assert status == 200
        payload = json.loads(body)
        assert payload["count"] == len(payload["sections"])
        assert payload["total"] == payload["count"]
        assert payload["count"] >= 1

    @pytest.mark.parametrize(
        ("path", "rows_key"),
        [
            ("/api/functions", "functions"),
            ("/api/sections", "sections"),
            ("/api/globals", "globals"),
            ("/api/history", "history"),
        ],
    )
    def test_list_rows_are_arrays_named_by_cols(
        self, dashboard: Dashboard, path: str, rows_key: str
    ) -> None:
        """Every list route ships positional rows, and ``cols`` names each cell.

        A projection adding a column without growing ``cols`` would silently
        shift every later cell.
        """
        status, _, body = dashboard.handle("GET", path, {"target": ["server_dll"]})
        assert status == 200
        payload = json.loads(body)
        cols = payload["cols"]
        assert len(set(cols)) == len(cols)
        for row in payload[rows_key]:
            assert isinstance(row, list)
            assert len(row) == len(cols)

    def test_bootstrap_rows_match_their_own_routes(self, dashboard: Dashboard) -> None:
        """``/api/bootstrap`` embeds the same payloads the dedicated routes serve.

        Cold start pages functions at ``_BOOTSTRAP_FUNCTION_LIMIT``, not the
        interactive default, so the route is asked for that same page: the embedded rows must be the rows it serves.
        """
        _, _, body = dashboard.handle("GET", "/api/bootstrap", {})
        boot = json.loads(body)
        _, _, funcs = dashboard.handle(
            "GET",
            "/api/functions",
            {
                "target": ["server_dll"],
                "limit": [str(_BOOTSTRAP_FUNCTION_LIMIT)],
            },
        )
        assert boot["functions"] == json.loads(funcs)
        assert boot["summary"]["target"] == boot["target"] == "server_dll"

    def test_post_rejected(self, dashboard: Dashboard) -> None:
        status, content_type, body = dashboard.handle("POST", "/api/targets", {})
        assert status == 405
        assert "application/json" in content_type
        err = json.loads(body)["error"]
        assert "method not allowed" in err
        assert "HEAD" in err

    def test_put_rejected(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle("PUT", "/api/targets", {})
        assert status == 405
        assert "method not allowed" in json.loads(body)["error"]

    def test_patch_rejected(self, dashboard: Dashboard) -> None:
        status, content_type, body = dashboard.handle("PATCH", "/api/targets", {})
        assert status == 405
        assert "application/json" in content_type
        assert "method not allowed" in json.loads(body)["error"]

    def test_unserved_path_is_404_for_every_method(self, dashboard: Dashboard) -> None:
        """405 is about a resource's methods; an unserved path has no resource.

        ``Allow: GET, HEAD`` on a 405 for ``/api/nope`` would advertise a
        nonexistent resource; a GET of it answers 404.
        """
        for method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
            status, _, body = dashboard.handle(method, "/api/nope", {})
            assert status == 404, method
            assert json.loads(body) == {
                "error": "no such endpoint",
                "code": "not_found",
            }

    def test_page_aliases_serve_the_shell_not_raw_json(self, dashboard: Dashboard) -> None:
        """A typed ``/index.html`` (or a browser's ``/favicon.ico`` probe) is a
        person in a browser, not an API client: the unserved-path JSON envelope
        renders as raw JSON with no way back to the dashboard, so the
        page-like spellings serve the shell. ``/api/…`` typos stay JSON."""
        for alias in ("/index.html", "/favicon.ico"):
            for method in ("GET", "HEAD"):
                status, content_type, body = dashboard.handle(method, alias, {})
                assert (status, method, alias) == (200, method, alias)
                assert "text/html" in content_type
                assert body.startswith("<!doctype html>"), alias
            status, _, body = dashboard.handle("POST", alias, {})
            assert status == 405, alias
            assert json.loads(body)["code"] == "method_not_allowed"
        assert dashboard.handle("GET", "/nope", {})[0] == 404

    def test_page_aliases_carry_the_shell_etag_and_revalidate(self, dashboard: Dashboard) -> None:
        """The aliases serve the shell representation, so they carry its validator.

        An empty ``ETag`` is not a validator: a client holding the shell from
        ``/`` could not revalidate it at the typed ``/index.html`` spelling,
        and ``If-None-Match: *`` answered a full 200 where ``/`` answered 304.
        Alias and canonical spelling now share ``INDEX_ETAG`` and the 304
        short-circuit; ``/`` is pinned unchanged by the gzip/ETag test.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import INDEX_ETAG, _Handler, allowed_hosts_for

        def raw(method: str, alias: str, extra: str = "") -> bytes:
            handler = _Handler.__new__(_Handler)
            handler.rfile = BytesIO(
                f"{method} {alias} HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n{extra}\r\n".encode()
            )
            handler.wfile = BytesIO()
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.log_message = Mock()
            handler.handle()
            return handler.wfile.getvalue()

        for alias in ("/index.html", "/favicon.ico"):
            for method in ("GET", "HEAD"):
                wire = raw(method, alias)
                assert wire.startswith(b"HTTP/1.1 200 "), (method, alias)
                etag_line = [ln for ln in wire.split(b"\r\n") if ln.startswith(b"ETag:")]
                assert etag_line == [f"ETag: {INDEX_ETAG}".encode()], (method, alias)
            for inm in (INDEX_ETAG, "*"):
                wire = raw("GET", alias, f"If-None-Match: {inm}\r\n")
                assert wire.startswith(b"HTTP/1.1 304 "), (alias, inm)

    def test_every_response_carries_the_log_request_id(self, dashboard: Dashboard) -> None:
        """``X-Request-Id`` is the id the access and error log lines carry.

        A caller with a 500 hands the operator this token instead of a guessed
        timestamp and path.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        ids: set[str] = set()
        for method, path in (("GET", "/api/targets"), ("POST", "/api/targets")):
            handler = _Handler.__new__(_Handler)
            handler.rfile = BytesIO(
                f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n".encode()
            )
            handler.wfile = BytesIO()
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.log_message = Mock()
            handler.handle()
            headers = handler.wfile.getvalue().split(b"\r\n\r\n", 1)[0]
            found = [line for line in headers.split(b"\r\n") if line.startswith(b"X-Request-Id:")]
            assert len(found) == 1
            ids.add(found[0].split(b":", 1)[1].strip().decode())
        # One id per request, never the pre-request placeholder.
        assert len(ids) == 2
        assert all(value.startswith("r") and value[1:].isdigit() for value in ids)

    def test_head_allowed_for_reads(self, dashboard: Dashboard) -> None:
        status, content_type, body = dashboard.handle("HEAD", "/api/targets", {})
        assert status == 200
        assert "application/json" in content_type
        # handle() still returns the body; the HTTP layer omits writing it.
        assert json.loads(body)["targets"] == ["server_dll"]

    def test_unknown_endpoint_404(self, dashboard: Dashboard) -> None:
        status, _, _ = dashboard.handle("GET", "/api/nope", {})
        assert status == 404

    def test_a_directory_that_is_only_a_readme_is_an_empty_project(self, tmp_path: Path) -> None:
        """Only ``coverage-*.toml`` is a target; the directory is never mutated.

        Unrelated files in the directory leave the target list empty.
        """
        db_dir = tmp_path / "db"
        db_dir.mkdir()
        (db_dir / "README.txt").write_text("not a coverage document", encoding="utf-8")
        assert Dashboard(db_dir, snapshots=True).targets() == []

    def test_directory_name_with_reserved_characters_still_reads(self, tmp_path: Path) -> None:
        """A coverage directory whose path holds ``?``/``#`` is opened, not a URI.

        The reader opens the directory through a plain filesystem path.
        """
        weird = tmp_path / "cov erage?#"
        _write_document(
            weird,
            "t",
            """
[[functions]]
va = 1
name = "f"
status = "STUB"
markerType = "FUNCTION"
size = 1
""",
        )
        assert Dashboard(weird, snapshots=True).targets() == ["t"]


class TestCli:
    def test_json_requires_print_url_before_config_or_server_setup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.app.main import app

        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError("Invalid JSON mode must stop before reading config or binding")

        monkeypatch.setattr("rebrew.coverage.dashboard.require_root", refuse)
        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer", refuse)
        result = CliRunner().invoke(app, ["coverage", "serve", "--json"])
        assert result.exit_code == 2, result.output
        assert cli_payload(result) == {
            "error": "--json requires --print-url; omit --json to start the server",
            "code": 2,
        }

    @pytest.mark.parametrize(
        "host,url", [("localhost", "http://localhost:9123"), ("::1", "http://[::1]:9123")]
    )
    def test_print_url_is_plain_text_and_never_opens_a_socket(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str, url: str
    ) -> None:
        from rebrew.coverage.dashboard import app

        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError("Printing a URL must not bind a listening socket")

        _write_document(tmp_path / "db", "t")
        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer", refuse)
        result = CliRunner().invoke(
            app,
            ["--snapshots", str(tmp_path / "db"), "--print-url", "--host", host, "--port", "9123"],
        )
        assert result.exit_code == 0, result.output
        assert result.stdout == url + "\n"
        assert result.stderr == ""

    def test_print_url_refuses_unreadable_coverage_before_binding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.coverage.dashboard import app

        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError("Unreadable coverage must not start a server")

        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer", refuse)
        result = CliRunner().invoke(
            app, ["--snapshots", str(tmp_path / "db"), "--print-url", "--json"]
        )
        assert result.exit_code == 2, result.output
        assert "no readable coverage targets" in cli_payload(result)["error"]

    def test_missing_db_errors(self, tmp_path: Path) -> None:
        """An empty coverage directory fails fast, naming what to run."""
        from rebrew.coverage.dashboard import app

        result = CliRunner().invoke(app, ["--snapshots", str(tmp_path / "db")])
        assert result.exit_code == 2
        assert "no readable coverage targets" in result.output
        assert "readable coverage targets" in result.output

    def test_target_option_is_not_advertised(self) -> None:
        """`--target` is not an option: it was silently ignored, since every target is served via per-request ?target=."""
        from rebrew.coverage.dashboard import app

        result = CliRunner().invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "--target" not in result.output

    def test_print_url_json_exits_without_serving(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``--print-url --json`` prints the URL and coverage source, then exits
        (never ``serve_forever``)."""

        from rebrew.coverage.dashboard import app

        db_dir = tmp_path / "db"
        _write_document(db_dir, "t")

        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError("Printing a URL must not bind a listening socket")

        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer", refuse)

        result = CliRunner().invoke(
            app, ["--snapshots", str(tmp_path / "db"), "--print-url", "--json", "--port", "9123"]
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload == {
            "url": "http://127.0.0.1:9123",
            "coverage_source": str(db_dir),
        }
        assert "serving" not in result.output.lower()
        assert "Rebrew dashboard" not in result.output

    def test_serve_warms_entry_precompression_before_serving(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Startup builds the shell/client blobs, off the first cold flight."""
        from rebrew.coverage.dashboard import app

        _write_document(tmp_path / "db", "t")
        warmed: list[str] = []

        def _spy(name: str) -> Any:
            def _warm() -> bytes:
                warmed.append(name)
                return b""

            return _warm

        for name in (
            "index_html_zstd",
            "index_html_br",
            "index_html_gzip",
            "app_js_zstd",
            "app_js_br",
            "app_js_gzip",
        ):
            monkeypatch.setattr(dashboard_module, name, _spy(name))
        monkeypatch.setattr(
            dashboard_module.telemetry, "configure_from_env", lambda *_a, **_k: lambda: None
        )

        def _stop(self: object) -> None:
            raise KeyboardInterrupt

        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer.serve_forever", _stop)
        result = CliRunner().invoke(app, ["--snapshots", str(tmp_path / "db"), "--port", "0"])
        assert result.exit_code == 0, result.output
        assert warmed == [
            "index_html_zstd",
            "index_html_br",
            "index_html_gzip",
            "app_js_zstd",
            "app_js_br",
            "app_js_gzip",
        ]

    def test_invalid_telemetry_closes_the_bound_listener(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A configuration failure after bind must not strand the listening socket."""
        from rebrew.coverage.dashboard import _DashboardServer, app

        _write_document(tmp_path / "db", "t")
        servers: list[_DashboardServer] = []
        real_server = _DashboardServer

        def tracked_server(*args: Any, **kwargs: Any) -> _DashboardServer:
            server = real_server(*args, **kwargs)
            servers.append(server)
            return server

        def invalid_telemetry(*_args: Any) -> Any:
            raise ValueError("bad collector")

        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer", tracked_server)
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.telemetry.configure_from_env", invalid_telemetry
        )
        result = CliRunner().invoke(app, ["--snapshots", str(tmp_path / "db"), "--port", "0"])
        assert result.exit_code == 2, result.output
        assert len(servers) == 1
        assert servers[0].socket.fileno() == -1

    def test_port_in_use_names_port_and_fix(self, tmp_path: Path) -> None:
        """A taken port says which one and how to pick another, not a bare errno."""
        import socket

        from rebrew.coverage.dashboard import app

        _write_document(tmp_path / "db", "t")

        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            result = CliRunner().invoke(
                app, ["--snapshots", str(tmp_path / "db"), "--port", str(port)]
            )
        assert result.exit_code == 2
        assert f"Port {port} on 127.0.0.1 is already in use" in result.output
        assert "pick a free port with --port" in result.output


class TestIntParam:
    """limit query parsing: non-positive / invalid → default, else clamp."""

    def test_missing_and_invalid(self) -> None:
        from rebrew.coverage.dashboard import _DEFAULT_LIMIT, _MAX_LIMIT, _int_param

        assert _int_param({}, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT
        assert _int_param({"limit": [""]}, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT
        assert _int_param({"limit": ["abc"]}, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT
        assert _int_param({"limit": ["0"]}, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT
        assert _int_param({"limit": ["-3"]}, "limit", 100) == 100
        assert _int_param({"limit": ["50"]}, "limit", _DEFAULT_LIMIT) == 50
        assert _int_param({"limit": [str(_MAX_LIMIT + 1)]}, "limit", _DEFAULT_LIMIT) == _MAX_LIMIT

    def test_only_ascii_digits_name_a_page_size(self) -> None:
        """A value ``int`` reads as a number is not a number on the wire.

        ``int("1_0")`` is 10 and ``int("٣")`` is 3, giving clients an unrequested
        page size and an envelope ``limit`` disagreeing with the request. A
        value outside the parameter's schema gets the documented fallback.
        """
        from rebrew.coverage.dashboard import _DEFAULT_LIMIT, _MAX_LIMIT, _int_param

        for raw in (
            "1_0",
            "10_00",
            "+5",
            "٥",
            "1e3",
            "0x10",
            "5 5",
            " 5 x",
            "3.0",
            "5\x1f",
            "\x1c5",
        ):
            assert _int_param({"limit": [raw]}, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT, raw
        # A huge number still clamps to the page-size cap, not the fallback.
        assert _int_param({"limit": ["9" * 40]}, "limit", _DEFAULT_LIMIT) == _MAX_LIMIT
        # A too-long negative value is non-positive, so it uses the default;
        # clamping it answered a 5000-row page to a negative request.
        assert _int_param({"limit": ["-" + "9" * 40]}, "limit", _DEFAULT_LIMIT) == _DEFAULT_LIMIT
        # Surrounding whitespace is still tolerated, as elsewhere in the query:
        # a space from an encoding bug does not change the number.
        assert _int_param({"limit": [" 5 "]}, "limit", _DEFAULT_LIMIT) == 5


class TestOffsetParam:
    """offset query parsing: zero valid, not clamped to page-size max."""

    def test_missing_invalid_and_large(self) -> None:
        from rebrew.coverage.dashboard import _MAX_LIMIT, _offset_param

        assert _offset_param({}) == 0
        assert _offset_param({"offset": [""]}) == 0
        assert _offset_param({"offset": ["abc"]}) == 0
        assert _offset_param({"offset": ["-1"]}) == 0
        assert _offset_param({"offset": ["0"]}) == 0
        assert _offset_param({"offset": ["50"]}) == 50
        # Page-size cap must not apply: otherwise rows past _MAX_LIMIT are unreachable.
        past_cap = _MAX_LIMIT + 1
        assert _offset_param({"offset": [str(past_cap)]}) == past_cap

    def test_only_ascii_digits_name_a_skip(self) -> None:
        """The same rule ``limit`` follows, for the same reason.

        ``offset=1_0`` skipping ten rows and ``offset=1_000_000`` skipping a
        million are the two failure directions: a skip the client did not ask
        for, and one past ``VA_MAX`` that parses at all.
        """
        from rebrew.coverage.dashboard import _offset_param
        from rebrew.workspace.va import VA_MAX

        for raw in ("1_0", "1_000_000", "+5", "٥", "1e3", "0x10"):
            assert _offset_param({"offset": [raw]}) == 0, raw
        assert _offset_param({"offset": [" 5 "]}) == 5
        # A plain run of digits is a number however long: past the ceiling it
        # clamps, which is an empty page rather than a 500.
        assert _offset_param({"offset": ["9" * 40]}) == VA_MAX
        # The same run of digits under a minus sign is not a skip at all, and
        # the clamp that answers a positive one is the wrong answer here: it
        # sent the page past the end of the table, an empty page that reads as
        # "this target has no rows", where the contract says 0.
        assert _offset_param({"offset": ["-" + "9" * 40]}) == 0


class TestLiteralSearch:
    """A search term is matched literally.

    The dashboard uses a folded substring match. Percent signs, underscores,
    and backslashes are literal characters.
    """

    @pytest.fixture
    def literal_dashboard(self, tmp_path: Path) -> Dashboard:
        db_dir = tmp_path / "db"
        rows = (
            ("func_a", "_func_a"),
            ("funcXa", ""),
            ("100%_done", ""),
            ("a\\b", ""),
            ("no_symbol", ""),
            ("ss", ""),
            ("my_FUNC_thing", ""),
            ("ÄBC", ""),
        )
        body = "".join(
            f"[[functions]]\nva = {4096 + index * 4}\nname = {json.dumps(name)}\n"
            + (f"symbol = {json.dumps(symbol)}\n" if symbol else "")
            + 'status = "EXACT"\nmarkerType = "FUNCTION"\nsize = 4\n\n'
            for index, (name, symbol) in enumerate(rows)
        )
        _write_document(db_dir, "t", body)
        return Dashboard(db_dir, snapshots=True)

    def test_wildcards_match_literally(self, literal_dashboard: Dashboard) -> None:
        dashboard = literal_dashboard
        assert dashboard.functions("t", q="func_a")["total"] == 1
        # ``_`` and ``%`` are characters, not patterns.
        assert dashboard.functions("t", q="func_")["total"] == 2
        assert dashboard.functions("t", q="funcX")["total"] == 1
        assert dashboard.functions("t", q="f%a")["total"] == 0
        assert dashboard.functions("t", q="100%")["total"] == 1
        assert dashboard.functions("t", q=r"a\b")["total"] == 1
        # An absent symbol folds to the empty string and matches no non-empty term.
        assert dashboard.functions("t", q="_no_symbol")["total"] == 0

    def test_search_folds_ascii_only(self, literal_dashboard: Dashboard) -> None:
        """Search case-folds (NFC + casefold), including non-ASCII text."""
        dashboard = literal_dashboard
        assert dashboard.functions("t", q="FUNC_A")["total"] == 1
        # casefold expands ß to ss, so the ss row matches (fold_ident semantics).
        assert dashboard.functions("t", q="ß")["total"] == 1
        assert dashboard.functions("t", q="FUNC")["total"] == 3
        assert dashboard.functions("t", q="my_FUNC_thing")["total"] == 1
        assert dashboard.functions("t", q="Äbc")["total"] == 1
        assert dashboard.functions("t", q="äbc")["total"] == 1

    def test_fold_cache_rejects_identity_collision(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace

        import rebrew.coverage.dashboard as dash

        monkeypatch.setattr(dash, "id", lambda _: 1, raising=False)
        monkeypatch.setattr(dash, "_FOLDED", {})
        monkeypatch.setattr(dash, "_FOLDED_GLOBALS", {})

        class Snapshot(SimpleNamespace):
            @property
            def ordered_globals(self) -> list[SimpleNamespace]:
                return self.globals  # CoverageSnapshot orders by VA; these stubs are in order

        first = Snapshot(
            code_functions=[SimpleNamespace(name="OLD", symbol="X")],
            globals=[],
            ordered_globals=[],
        )
        second_globals = [SimpleNamespace(name="NEW")]
        second = Snapshot(
            code_functions=[
                SimpleNamespace(name="NEW", symbol="Y"),
                SimpleNamespace(name="TWO", symbol="Z"),
            ],
            globals=second_globals,
            ordered_globals=second_globals,
        )
        assert dash._folded_functions(first) == (("old", "x"),)
        assert dash._folded_globals(first) == ()
        assert dash._folded_functions(second) == (("new", "y"), ("two", "z"))
        assert dash._folded_globals(second) == ("new",)

    def test_fold_caches_do_not_retain_snapshots(self) -> None:
        import gc
        import weakref
        from types import SimpleNamespace

        import rebrew.coverage.dashboard as dash

        class Snapshot(SimpleNamespace):
            @property
            def ordered_globals(self) -> list[SimpleNamespace]:
                return self.globals  # CoverageSnapshot orders by VA; these stubs are in order

        dash._FOLDED.clear()
        dash._FOLDED_GLOBALS.clear()
        snap_globals = [SimpleNamespace(name="OLD")]
        snapshot = Snapshot(
            code_functions=[SimpleNamespace(name="OLD", symbol="OLD")],
            globals=snap_globals,
            ordered_globals=snap_globals,
        )
        ref = weakref.ref(snapshot)
        dash._folded_functions(snapshot)
        dash._folded_globals(snapshot)
        del snapshot
        gc.collect()
        assert ref() is None

    def test_fold_cache_keeps_the_newest_entries(self) -> None:
        """Overflow drops the oldest snapshot, not every cached one."""
        from types import SimpleNamespace

        import rebrew.coverage.dashboard as dash

        class Snapshot(SimpleNamespace):
            @property
            def ordered_globals(self) -> list[SimpleNamespace]:
                return self.globals  # CoverageSnapshot orders by VA; these stubs are in order

        dash._FOLDED.clear()
        dash._FOLDED_GLOBALS.clear()
        snapshots = [
            Snapshot(
                code_functions=[SimpleNamespace(name=f"FN{index}", symbol="S")],
                globals=[SimpleNamespace(name=f"G{index}")],
                ordered_globals=[SimpleNamespace(name=f"G{index}")],
            )
            for index in range(10)
        ]
        for snapshot in snapshots:
            dash._folded_functions(snapshot)
            dash._folded_globals(snapshot)
        assert len(dash._FOLDED) == 8
        assert len(dash._FOLDED_GLOBALS) == 8
        # The two oldest are gone; the newest is served from the cache.
        assert id(snapshots[0]) not in dash._FOLDED
        assert id(snapshots[1]) not in dash._FOLDED
        assert dash._folded_functions(snapshots[-1]) == (("fn9", "s"),)
        assert dash._folded_globals(snapshots[-1]) == ("g9",)

    def test_request_ids_are_unique_across_threads(self) -> None:
        """Concurrent requests never share a correlation id."""
        from concurrent.futures import ThreadPoolExecutor

        import rebrew.coverage.dashboard as dash

        with ThreadPoolExecutor(max_workers=8) as pool:
            minted = list(pool.map(lambda _: dash._next_request_id(), range(400)))
        assert len(set(minted)) == len(minted)

    def test_blob_builds_once_across_threads(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Concurrent first hits share one max-effort compression, not one each."""
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor

        import rebrew.coverage.dashboard_assets as assets

        builds = 0
        builds_lock = threading.Lock()

        def _slow_precompress(raw: bytes, encoding: Any) -> bytes:
            nonlocal builds
            with builds_lock:
                builds += 1
            time.sleep(0.05)
            return b"compressed"

        monkeypatch.setattr(assets, "precompress", _slow_precompress)
        blob = assets._blob(b"x" * 100, "gzip")
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: blob(), range(8)))
        assert builds == 1
        assert results == [b"compressed"] * 8

    def test_a_wildcard_term_matches_nothing_through_the_route(self, dashboard: Dashboard) -> None:
        assert dashboard.functions("server_dll", q="func%")["total"] == 0
        assert dashboard.functions("server_dll", q="func_")["total"] == 2
        assert dashboard.functions("server_dll", q="func_a")["total"] == 1


class TestFold:
    def test_non_ascii_casefold_and_nfd(self) -> None:
        from rebrew.coverage.dashboard import _fold

        assert _fold("CAFÉ") == _fold("café")
        assert _fold("CAFE\u0301") == _fold("café")
        assert _fold("STRASSE") == _fold("straße")
        assert _fold("") == ""


class TestVaQuery:
    """Address-shaped search terms parse to the same integer the table shows."""

    def test_equivalent_spellings(self) -> None:
        from rebrew.coverage.dashboard import _va_query

        assert _va_query("0x10001000") == 0x10001000
        assert _va_query("0X10001000") == 0x10001000
        assert _va_query("10001000") == 0x10001000
        assert _va_query("00401000") == 0x401000
        assert _va_query("0x401000") == 0x401000
        assert _va_query("  0x10001000  ") == 0x10001000

    def test_name_fragments_are_not_addresses(self) -> None:
        from rebrew.coverage.dashboard import _va_query

        assert _va_query("func_a") is None
        assert _va_query("add") is None
        assert _va_query("0x") is None
        assert _va_query("0x123") is None
        assert _va_query("g_flag") is None
        assert _va_query("f" * 16) is None
        assert _va_query("f" * 17) is None


class TestHttpMethods:
    @pytest.mark.parametrize(
        "method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND"]
    )
    @pytest.mark.parametrize(
        "path",
        [
            "/",
            "/app.js",
            "/api/bootstrap",
            "/api/targets",
            "/api/summary",
            "/api/functions",
            "/api/sections",
            "/api/globals",
            "/api/history",
        ],
    )
    def test_unsupported_methods_return_json(self, method: str, path: str) -> None:
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.rfile = BytesIO(
            f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n".encode()
        )
        handler.wfile = BytesIO()
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.log_message = Mock()

        handler.handle_one_request()

        headers, body = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
        assert headers.startswith(b"HTTP/1.1 405 ")
        assert b"Content-Type: application/json; charset=utf-8\r\n" in headers
        assert b"Allow: GET, HEAD" in headers
        assert b"Cache-Control: no-store\r\n" in headers
        assert json.loads(body) == {
            "error": "method not allowed (read-only; GET, HEAD only)",
            "code": "method_not_allowed",
        }

    def test_http11_keeps_connection_for_pipelined_gets(self, dashboard: Dashboard) -> None:
        """HTTP/1.1 responses leave the socket open so shell + bootstrap share one TCP."""
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        assert _Handler.protocol_version == "HTTP/1.1"
        # Two GETs on one connection (browser: document, then /api/bootstrap).
        handler.rfile = BytesIO(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n"
            b"GET /api/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n"
        )
        handler.wfile = BytesIO()
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.log_message = Mock()
        handler.handle()
        raw = handler.wfile.getvalue()
        assert raw.count(b"HTTP/1.1 200 ") == 2
        # Persistent framing: no Connection: close on either response.
        assert b"Connection: close" not in raw
        # Shell HTML + bootstrap JSON on one connection (no Accept-Encoding → uncompressed).
        assert b"Rebrew coverage" in raw
        assert b"Content-Type: text/html" in raw
        assert b'"targets"' in raw
        assert b"Content-Type: application/json" in raw

    def test_request_body_closes_connection(self, dashboard: Dashboard) -> None:
        """An unread request body must not be parsed as the next pipelined request."""
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.rfile = BytesIO(
            b"POST /api/targets HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n"
            b"Content-Length: 18\r\n\r\n"
            b"GET /x HTTP/1.1\r\n\r\n"
            b"GET /api/targets HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n"
        )
        handler.wfile = BytesIO()
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.log_message = Mock()
        handler.handle()
        raw = handler.wfile.getvalue()
        assert raw.startswith(b"HTTP/1.1 405 ")
        assert b"Connection: close\r\n" in raw
        # The body's bytes were never answered as a request of their own.
        assert raw.count(b"HTTP/1.1 ") == 1

    def test_malformed_request_line_returns_json(self) -> None:
        """http.server's own parse errors use the JSON envelope, not its HTML page."""
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.rfile = BytesIO(b"GET / HTTP/9.9\r\nHost: 127.0.0.1:8000\r\n\r\n")
        handler.wfile = BytesIO()
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.log_message = Mock()
        handler.handle()

        headers, body = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
        assert headers.startswith(b"HTTP/1.1 505 ")
        assert b"Content-Type: application/json; charset=utf-8\r\n" in headers
        assert b"Connection: close\r\n" in headers
        assert b"Cache-Control: no-store\r\n" in headers
        assert json.loads(body) == {
            "error": "Invalid HTTP version (9.9)",
            "code": "http_version_not_supported",
        }

    def test_parse_error_body_scrubs_bidi_formatting(self) -> None:
        """A pre-routing error body is scrubbed like every routed one.

        http.server quotes the request line in the 400 message; a crafted RLO
        would return to the client as formatting text.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        rlo = "\u202e"  # RIGHT-TO-LEFT OVERRIDE
        handler = _Handler.__new__(_Handler)
        # Two words: the request-line arity check, not the version check.
        handler.rfile = BytesIO(f"GET /{rlo} HTTP\r\n\r\n".encode())
        handler.wfile = BytesIO()
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.log_message = Mock()
        handler.handle()

        headers, body = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
        assert headers.startswith(b"HTTP/1.1 400 ")
        error = json.loads(body)
        assert error["code"] == "bad_request"
        assert rlo not in error["error"]
        assert rlo.encode() not in body


def test_coverage_etag_tolerates_undecodable_filename(tmp_path: Path) -> None:
    # A non-UTF-8 coverage file name arrives as surrogateescape code points;
    # the ETag hash encodes them back to bytes, not UnicodeEncodeError.
    import os

    import pytest

    from rebrew.coverage.dashboard import _coverage_etag
    from rebrew.coverage.toml import CoverageTomlError

    weird = os.fsdecode(b"coverage-bad\xff.toml")
    (tmp_path / weird).write_bytes(b"x")
    etag = _coverage_etag(tmp_path)
    # Length alone passes a constant tag or one skipping the name: pin hex
    # shape, stability on an unchanged tree, and sensitivity to the file's stat.
    assert len(etag) == 16
    int(etag, 16)
    assert etag == _coverage_etag(tmp_path)
    # A missing source is the documented empty view, so it hashes as empty;
    # a source that exists but cannot be listed (here: a file used as a
    # directory) is an error, not the empty hash: returning "" would let a
    # conditional request revalidate as 304 against a stale body.
    assert _coverage_etag(tmp_path / "absent") == hashlib.sha256(b"").hexdigest()[:16]
    with pytest.raises(CoverageTomlError):
        _coverage_etag(tmp_path / weird)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _coverage_etag(empty) != etag
    (tmp_path / weird).write_bytes(b"second write, different size")
    assert _coverage_etag(tmp_path) != etag


def test_coverage_etag_closes_scandir_iterator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The dashboard is long-lived and hashes per request: the directory
    # handle must close deterministically, not on iterator collection.
    import os
    from typing import Self

    import rebrew.coverage.dashboard as dashboard

    (tmp_path / "coverage-a.toml").write_bytes(b"x")
    real_scandir = os.scandir
    closed: list[bool] = []

    class _TrackingScandir:
        def __init__(self, path: object) -> None:
            self._entries = real_scandir(path)  # type: ignore[arg-type]

        def __iter__(self) -> _TrackingScandir:
            return self

        def __next__(self) -> os.DirEntry[str]:
            return next(self._entries)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            self.close()

        def close(self) -> None:
            closed.append(True)
            self._entries.close()

    monkeypatch.setattr(dashboard.os, "scandir", _TrackingScandir)
    assert len(dashboard._coverage_etag(tmp_path)) == 16
    assert closed == [True]


class TestEncodingNegotiation:
    @pytest.mark.parametrize(
        ("accept", "encoding"),
        [
            ("", None),
            ("br", "br"),
            ("br, zstd", "zstd"),
            ("br;q=0.8, gzip;q=0.9", "gzip"),
            ("zstd;q=0, br;q=0.8", "br"),
            ("br;q=0", None),
            ("gzip", "gzip"),
            ("identity;q=0, gzip", "gzip"),
            ("GZIP; Q=0.5", "gzip"),
            ("gzip;q=0", None),
            ("gzip; q=0.000", None),
            ("zstd;q=0", None),
            ("*", "zstd"),
            # Explicit gzip;q=0 still allows zstd via *.
            ("gzip;q=0, *", "zstd"),
            ("*, gzip;q=0", "zstd"),
            ("*;q=0, gzip;q=0.5", "gzip"),
            ("*;q=0, zstd;q=0.5", "zstd"),
            ("gzip, zstd", "zstd"),
            ("gzip;q=1, zstd;q=0.5", "gzip"),
            ("zstd;q=0.8, gzip;q=0.9", "gzip"),
            ("gzip;q=invalid", None),
            ("gzip;q=nan", None),
            ("gzip;q=inf", None),
            # float() reads "0.9_9" as 0.99; an HTTP q-value never does.
            ("gzip;q=0.9_9", None),
            ("gzip;q=0.9_9, zstd;q=0.5", "zstd"),
            ("gzip;q=2", None),
            ("gzip;q=-1", None),
            ("zstd;q=invalid", None),
        ],
    )
    @pytest.mark.parametrize("path", ["/", "/app.js", "/api/bootstrap"])
    def test_response_encoding(
        self, dashboard: Dashboard, accept: str, encoding: str | None, path: str
    ) -> None:
        import gzip
        from compression.zstd import decompress as zstd_decompress
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000", "Accept-Encoding": accept}
        handler.path = path
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = BytesIO()

        handler._respond("GET")

        handler.send_response.assert_called_once_with(200)
        headers = dict(call.args for call in handler.send_header.call_args_list)
        body = handler.wfile.getvalue()
        assert headers.get("Content-Encoding") == encoding
        assert headers["Vary"] == "Accept-Encoding"
        assert int(headers["Content-Length"]) == len(body)
        expected = dashboard.handle("GET", path, {})[2].encode("utf-8")
        if encoding == "gzip":
            assert gzip.decompress(body) == expected
        elif encoding == "zstd":
            assert zstd_decompress(body) == expected
        elif encoding == "br":
            import brotli

            assert brotli.decompress(body) == expected
        else:
            assert body == expected

    def test_refused_encodings_answer_406(self, dashboard: Dashboard) -> None:
        """A client that refuses identity and accepts no coding gets 406.

        ``identity;q=0`` (or ``*;q=0``) without gzip or zstd leaves no sendable
        representation, so the answer is the ``not_acceptable`` error envelope,
        not identity bytes. Accepting any coding, or not refusing identity,
        keeps the 200.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        for accept, expected in (
            ("identity;q=0", 406),
            ("gzip;q=0, identity;q=0", 406),
            ("*;q=0", 406),
            ("identity;q=0, gzip", 200),
            ("gzip;q=0", 200),
            ("", 200),
        ):
            handler = _Handler.__new__(_Handler)
            handler.headers = {"Host": "127.0.0.1:8000", "Accept-Encoding": accept}
            handler.path = "/api/targets"
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.send_response = Mock()
            handler.send_header = Mock()
            handler.end_headers = Mock()
            handler.wfile = BytesIO()
            handler._respond("GET")
            assert handler.send_response.call_args_list[-1].args[0] == expected, accept
            if expected == 406:
                assert json.loads(handler.wfile.getvalue())["code"] == "not_acceptable", accept

    def test_metrics_without_totals_keeps_its_404_under_refused_encoding(
        self, dashboard: Dashboard
    ) -> None:
        """Routing precedes encoding on the one conditional route.

        A dashboard built without server totals answers ``not_found`` on
        ``/api/metrics`` (the spec's NotFound case); refusing identity must
        not mask that resource outcome with 406. The page aliases are routed
        shell spellings, so they do take the 406 gate like ``/``.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        refused = {"Host": "127.0.0.1:8000", "Accept-Encoding": "identity;q=0"}
        for path, expected in (("/api/metrics", 404), ("/index.html", 406), ("/favicon.ico", 406)):
            handler = _Handler.__new__(_Handler)
            handler.headers = refused
            handler.path = path
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.send_response = Mock()
            handler.send_header = Mock()
            handler.end_headers = Mock()
            handler.wfile = BytesIO()
            handler._respond("GET")
            assert handler.send_response.call_args_list[-1].args[0] == expected, path

    def test_zstd_preferred_over_gzip_when_both_listed(self, dashboard: Dashboard) -> None:
        """Modern browsers list zstd; prefer it for the smaller wire body."""
        from compression.zstd import decompress as zstd_decompress
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import (
            INDEX_HTML_BYTES,
            _Handler,
            allowed_hosts_for,
            index_html_zstd,
        )

        assert index_html_zstd()
        handler = _Handler.__new__(_Handler)
        handler.headers = {
            "Host": "127.0.0.1:8000",
            "Accept-Encoding": "gzip, deflate, br, zstd",
        }
        handler.path = "/"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = BytesIO()
        handler._respond("GET")
        headers = dict(call.args for call in handler.send_header.call_args_list)
        body = handler.wfile.getvalue()
        assert headers["Content-Encoding"] == "zstd"
        assert body == index_html_zstd()
        assert zstd_decompress(body) == INDEX_HTML_BYTES
        assert len(body) < len(INDEX_HTML_BYTES)

    def test_boot_guard_rides_the_precompressed_shell(self, dashboard: Dashboard) -> None:
        """The inline guard costs no second request, only shell bytes."""
        import gzip
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000", "Accept-Encoding": "gzip"}
        handler.path = "/"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = BytesIO()
        handler._respond("GET")
        headers = dict(call.args for call in handler.send_header.call_args_list)
        body = gzip.decompress(handler.wfile.getvalue())
        assert headers["Content-Encoding"] == "gzip"
        from rebrew.coverage.dashboard_assets import script_for_wire

        assert script_for_wire(BOOT_GUARD_JS).encode() in body

    @pytest.mark.parametrize("accept", ["gzip", "br", "zstd"])
    def test_entry_assets_fit_initial_congestion_window(
        self, dashboard: Dashboard, accept: str
    ) -> None:
        """Cold-load wire bytes stay inside a 10-segment initcwnd (RFC 6928).

        Past it, cold first paint costs an extra round trip. The budget is the
        window minus a per-response header reserve, so each added entry asset
        pays for its headers.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import (
            _ENTRY_WIRE_BUDGET_BYTES,
            _Handler,
            allowed_hosts_for,
        )

        wire = 0
        for path in ENTRY_PATHS:
            handler = _Handler.__new__(_Handler)
            handler.headers = {"Host": "127.0.0.1:8000", "Accept-Encoding": accept}
            handler.path = path
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.send_response = Mock()
            handler.send_header = Mock()
            handler.end_headers = Mock()
            handler.wfile = BytesIO()
            handler._respond("GET")
            headers = dict(call.args for call in handler.send_header.call_args_list)
            assert headers["Content-Encoding"] == accept
            wire += len(handler.wfile.getvalue())
        assert wire <= _ENTRY_WIRE_BUDGET_BYTES, (
            f"entry assets {wire} B over {_ENTRY_WIRE_BUDGET_BYTES} B budget"
        )

    @pytest.mark.parametrize("accept", ["gzip", "br", "zstd"])
    def test_cold_flight_fits_the_window_against_measured_headers(
        self, dashboard: Dashboard, accept: str
    ) -> None:
        """The window claim is checked against the headers actually sent.

        The budget's fixed 500 B per entry response cannot notice a growing
        security header, so this measures the served status line and headers:
        entry assets must fit RFC 6928's 10-segment initial window with them.

        ``/api/bootstrap``, the third cold-flight response, is reported, not
        asserted: entry assets carry first paint and the bootstrap body has its
        own budget. The failure message prints it so the unreserved tail shows in a diff.
        """
        from http import HTTPStatus
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import (
            _INITCWND_BYTES,
            _Handler,
            allowed_hosts_for,
        )

        def flight_bytes(path: str) -> tuple[int, int]:
            handler = _Handler.__new__(_Handler)
            handler.headers = {"Host": "127.0.0.1:8000", "Accept-Encoding": accept}
            handler.path = path
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.send_response = Mock()
            handler.send_header = Mock()
            handler.end_headers = Mock()
            handler.wfile = BytesIO()
            handler._respond("GET")
            status = handler.send_response.call_args.args[0]
            head = f"HTTP/1.1 {int(status)} {HTTPStatus(status).phrase}\r\n"
            head += "".join(
                f"{call.args[0]}: {call.args[1]}\r\n" for call in handler.send_header.call_args_list
            )
            return len(head.encode()) + 2, len(handler.wfile.getvalue())

        entry_head = entry_body = 0
        for path in ENTRY_PATHS:
            head, body = flight_bytes(path)
            entry_head += head
            entry_body += body
        boot_head, boot_body = flight_bytes("/api/bootstrap")
        assert entry_body + entry_head <= _INITCWND_BYTES, (
            f"entry assets {entry_body} B of body + {entry_head} B of headers over the "
            f"{_INITCWND_BYTES} B initial window; whole flight with /api/bootstrap is "
            f"{entry_body + boot_body + entry_head + boot_head} B "
            f"({entry_body} + {boot_body} body, {entry_head} + {boot_head} headers)"
        )

    def test_script_for_wire_squeezes_spaces_outside_strings_and_regexes(self) -> None:
        """Punctuation-adjacent spaces go; string and regex bytes stay.

        ``script_for_wire`` (the cold-flight minifier) never squeezes inside a
        quoted string or regex literal (a character class can hold ``/`` and
        spaces), keeps the space making ``return /re/`` a regex, not a
        division, and is a fixed point.
        """
        from rebrew.coverage.dashboard_assets import script_for_wire

        source = (
            'let a = "x = y, z";\n'
            "const r = /[/] =/g;\n"
            "function f() { return /a b/; }\n"
            "let q = a / b;\n"
            'let s = "a" + "b";\n'
            "let t = x ? y : z;\n"
            "if (ok) { return 1; }\n"
        )
        wire = script_for_wire(source)
        assert '"x = y, z"' in wire
        assert "/[/] =/g" in wire
        assert "return /a b/" in wire
        assert "let a=" in wire
        assert '"a"+"b"' in wire
        assert "x?y:z" in wire
        assert "if (ok){" in wire
        assert script_for_wire(wire) == wire

    def test_script_for_wire_merges_adjacent_declarations(self) -> None:
        """Adjacent same-kind declarations join; everything else stays split.

        ``let a=1;let b=2`` and ``const a=1;const b=2`` (destructuring and
        object-literal initializers included) become one comma list, the
        cold-flight wire form. A ``;let`` inside a string or regex literal,
        a non-declaration predecessor and a ``for`` header never merge,
        and the result is a fixed point.
        """
        from rebrew.coverage.dashboard_assets import script_for_wire

        source = (
            "let a = 1;\n"
            "let b = a + 1;\n"
            "const { signal } = opts;\n"
            "const o = { x: 1 };\n"
            "const p = 2;\n"
            'let s = "y;let b";\n'
            "let t = 2;\n"
            "const r = /a;let b/;\n"
            "const q = 1;\n"
            "x = 1;\n"
            "let y = 2;\n"
            "let z = 3;\n"
            "for (let i = 0; i < 3; i++) tick(i);\n"
        )
        wire = script_for_wire(source)
        assert "let a=1,b=a+1;" in wire
        assert "const{signal}=opts,o={x:1},p=2;" in wire
        assert '"y;let b",t=2;' in wire
        assert "/a;let b/,q=1;" in wire
        assert "x=1;let y=2,z=3;" in wire
        assert "for (let i=0;i<3;i++)" in wire
        assert script_for_wire(wire) == wire

    def test_script_for_wire_trims_dead_code(self) -> None:
        """``;`` before ``}``, block-close newlines and boolean literals go.

        The wire copy drops the empty statement before a block close, the
        newline after a block-closing brace (never an object literal's,
        where it can carry ASI), and rewrites ``true``/``false`` as
        ``!0``/``!1`` -- except as a property name, object key or member
        base, and never inside a string or regex. Fixed point.
        """
        from rebrew.coverage.dashboard_assets import script_for_wire

        source = (
            "function f() { return true; }\n"
            "if (ok) { done(false); }\n"
            "const o = { a: 1 }\n"
            "foo();\n"
            "bar();\n"
            'const s = "true";\n'
            "const r = /true/;\n"
            "x.true = 1;\n"
            "const k = { true: 1 };\n"
            "const y = true.x;\n"
        )
        wire = script_for_wire(source)
        # Second application squeezes ``return !0`` to ``return!0`` (the
        # ``!`` terminates the keyword); both spellings parse identically.
        assert "return !0}" in wire or "return!0}" in wire
        assert "done(!1)}" in wire
        assert "const o={a:1}\nfoo();bar();const s=" in wire
        assert '"true"' in wire
        assert "/true/" in wire
        assert "x.true=1;" in wire
        assert "{true:1}" in wire
        assert "true.x" in wire
        assert script_for_wire(wire) == wire

    def test_script_for_wire_strips_block_comments(self) -> None:
        """``/* ... */`` comments go; string and regex bytes stay.

        The lazy chunk's one inline block comment rode the wire verbatim:
        only ``//`` comments were stripped. An opener inside a string or
        regex literal is content, a comment between word characters leaves
        the separating space the parser saw, an apostrophe in a ``//``
        comment never swallows a later opener, and the result is a fixed
        point.
        """
        from rebrew.coverage.dashboard_assets import script_for_wire

        source = (
            "function f() { /* counts stay */ return 1; }\n"
            'const s = "a /* kept */ b";\n'
            "const r = /a\\/*/;\n"
            "let n = return/*x*/2;\n"
            "// it's a note /* later\n"
            "const q = 1; /* trailing */\n"
        )
        wire = script_for_wire(source)
        assert "counts stay" not in wire
        assert "return 1" in wire or "return 1;" in wire
        assert '"a /* kept */ b"' in wire
        assert "/a\\/*/" in wire
        assert "return 2" in wire or "return/*x*/2" not in wire
        assert "const q=1;" in wire
        assert script_for_wire(wire) == wire

    # ids name only the encoding: the default "<accept>-<expected_body>" form
    # renames the nodeid per asset edit, stranding the old id in lastfailed
    # (never pruned by a partial run) and sending `make test-failed` down its
    # stale-refusal path for a test that still exists.
    @pytest.mark.parametrize(
        ("accept", "expected_body"),
        [("zstd", 11936), ("br", 10618), ("gzip", None)],
        ids=["zstd", "br", "gzip"],
    )
    def test_the_documented_entry_flight_matches_the_wire(
        self, accept: str, expected_body: int | None
    ) -> None:
        """Check the current entry sizes in ``docs/PERFORMANCE.md``.

        Packaged zstd/br checkpoints are exact. Gzip uses the host's zlib, whose
        size can change without asset edits, so it is held to the advertised
        wire budget, not one host's byte count.
        """
        import rebrew.coverage.dashboard as dashboard_module
        from rebrew.coverage.dashboard import (
            _ENTRY_WIRE_BUDGET_BYTES,
            _precompressed_static,
        )

        wire = 0
        for path in ENTRY_PATHS:
            is_index = path == "/"
            raw = dashboard_module.INDEX_HTML_BYTES if is_index else dashboard_module.APP_JS_BYTES
            zstd_blob = (
                dashboard_module.index_html_zstd if is_index else dashboard_module.app_js_zstd
            )
            br_blob = dashboard_module.index_html_br if is_index else dashboard_module.app_js_br
            gzip_blob = (
                dashboard_module.index_html_gzip if is_index else dashboard_module.app_js_gzip
            )
            body, encoding = _precompressed_static(
                accept, zstd_blob=zstd_blob, br_blob=br_blob, gzip_blob=gzip_blob, raw=raw
            )
            assert encoding == accept
            wire += len(body)
        if expected_body is None:
            assert wire <= _ENTRY_WIRE_BUDGET_BYTES
            return
        assert wire == expected_body, (
            f"entry assets now {wire} B {accept}, not the documented {expected_body} B; "
            f"slack against the {_ENTRY_WIRE_BUDGET_BYTES} B budget is "
            f"{_ENTRY_WIRE_BUDGET_BYTES - wire} B. Update docs/PERFORMANCE.md to match."
        )

    def test_append_chunk_and_show_more_step_stay_bounded(self) -> None:
        """Throttled Show-more must not re-grow into a single long layout task.

        A 500-row step with 50-row slices, and later a 250- then 100- then
        50-row step, still recorded a long task on every narrow 4×-CPU
        sample (docs/PERFORMANCE.md). The wire copy keeps the 25-row step
        (one cold APPEND_CHUNK) so a later edit cannot silently undo that.
        The first filtered page stays at PAGE_LIMIT (100). Growing tables
        shrink the slice (15 at 100 rows, 10 at 250, 5 at 400) and yield
        once before the first insert so the Show-more loading label paints
        instead of sharing the click task with layout.
        """
        from rebrew.coverage.dashboard import APP_JS_WIRE

        # PAGE_STEP is published on globalThis so the lazy /views.js module
        # import can read the same binding (classic const alone is invisible).
        assert "globalThis.PAGE_STEP=PAGE_STEP;" in APP_JS_WIRE
        assert "PAGE_STEP=25," in APP_JS_WIRE
        assert "PAGE_LIMIT=100," in APP_JS_WIRE
        assert "const APPEND_CHUNK=25;" in APP_JS_WIRE
        assert "function appendChunkSize(existingCount)" in APP_JS_WIRE
        assert "existingCount>=400" in APP_JS_WIRE
        assert "existingCount>=250" in APP_JS_WIRE
        assert "existingCount>=100" in APP_JS_WIRE
        assert "existing>0) await yieldForPaint()" in APP_JS_WIRE
        assert "async function yieldForPaint()" in APP_JS_WIRE
        assert "scheduler.yield" in APP_JS_WIRE
        # The yield fires only when input is pending; otherwise paint (rAF)
        # comes first, so the Show-more label is not starved behind a task.
        assert "isInputPending" in APP_JS_WIRE

    def test_entry_assets_carry_no_vendor_or_superseded_css(self) -> None:
        """The entry budget forbids decorative CSS and superseded prefixes.

        ``-webkit-overflow-scrolling: touch`` only reached iOS Safari 12 and
        older, which cannot run the stylesheet's ``content-visibility`` and
        ``:focus-visible`` rules: a cold-path cost per load for nothing.
        ``/app.js`` gates interactivity, so a compatibility branch there costs
        the same.
        """
        from rebrew.coverage.dashboard import APP_JS_WIRE, INDEX_HTML

        for asset in (INDEX_HTML, APP_JS_WIRE):
            assert "-webkit-overflow-scrolling" not in asset

    def test_va_cells_do_not_wrap_mid_address(self) -> None:
        """The address column is the one cell the scroll container may not split.

        Every ``th`` is ``white-space: nowrap`` and ``table`` is ``width:
        100%``, so the header row sets a minimum width and the panel scrolls.
        ``overflow-wrap: anywhere`` on ``th, td`` keeps long demangled names
        from stretching rows, but lets the VA column (shortest header) shrink
        below its content, splitting ``0x00401000`` across two lines.
        """
        from rebrew.coverage.dashboard import INDEX_HTML

        # One rule carries font-family and nowrap (two selectors cost a cold-flight
        # repeat of ``td.va{`` for no gain once the properties share a block).
        va_rule = INDEX_HTML.split("td.va{")[1].split("}")[0]
        assert "font-family:" in va_rule and "white-space:nowrap" in va_rule
        # No template (shell, app.js, views.js) paints <code>, so the mono rule
        # is td.va only; a dead "code" alternative cost 5 B per cold shell per encoding.
        assert ",code{" not in INDEX_HTML
        # It is inert on `th`, which is nowrap, so it shares the rule with `td`.
        assert "th,td{" in INDEX_HTML
        assert "overflow-wrap:anywhere}" in INDEX_HTML

    def test_hidden_wins_over_every_author_display_rule(self) -> None:
        """``hidden`` must hide, on every element the client toggles it on.

        Filter controls use ``display: flex``; ``[hidden]`` needs ``!important``
        to override that more specific selector and leave the tab order.
        """
        from rebrew.coverage.dashboard import INDEX_HTML

        assert "[hidden]{display:none !important}" in INDEX_HTML
        # Keep the shared reset important so it beats normal author display rules.
        assert not re.search(r"\[hidden\]\s*\{\s*display:\s*none;\s*\}", INDEX_HTML)

    def test_selected_card_and_tab_do_not_resize(self) -> None:
        """Selecting a card or a tab must not re-lay out the row around it.

        The selection marker is a box-shadow ring; a thicker border would grow
        the box, shifting later cards and tabs and, on a wrapped tab strip, the
        control under the pointer.
        """
        from rebrew.coverage.dashboard import INDEX_HTML

        active = INDEX_HTML.split("button.card.active")[1].split("}")[0]
        assert "box-shadow:0 0 0 2px" in active
        assert "border-width" not in active

    def test_shell_pins_native_controls_and_selection_to_the_chrome(self) -> None:
        """UA defaults must not paint a second palette over the tokens.

        Without a ``color-scheme``, scrollbars and the search cancel control
        take the OS dark palette against the warm ``sunken`` ground; without
        ``::selection``, selections use platform blue, not the link accent.
        Both rules read shared tokens, so shell and report cannot drift.
        """
        from rebrew.coverage.dashboard import INDEX_HTML
        from rebrew.theme import TOKENS

        assert ":root{color-scheme:light dark}" in INDEX_HTML
        assert "scroll-behavior" not in INDEX_HTML  # UA default is auto
        assert f"::selection{{background:{paint('accent')};color:{paint('surface')}}}" in (
            INDEX_HTML
        )
        # The Reload button sits on the h1 band, where the brass accent
        # alone is 2.88:1 (WCAG 1.4.11); the band needs the brass-soft ring.
        assert f"h1 :focus-visible{{outline-color:{TOKENS['accent-soft']}}}" in INDEX_HTML

    def test_busy_veil_is_viewport_pinned_not_centred_in_the_table(self) -> None:
        """A busy table's "Loading…" sits where the reader is, not mid-table.

        The scroll region can hold thousands of rows (100 first-page, then
        stepped appends), so a centred veil lands far from the triggering
        Show-more, search box, or tab, and the click reads as dead. A fixed
        viewport-corner pill is visible from anywhere.
        """
        from rebrew.coverage.dashboard import INDEX_HTML

        veil = INDEX_HTML.split('.table-scroll[aria-busy="true"]::after{')[1].split("}")[0]
        assert "position:fixed" in veil
        assert "inset:auto 1rem 1rem auto" in veil
        assert "position:absolute" not in veil

    def test_small_viewport_caps_the_table_and_keeps_the_title_band(self) -> None:
        """Every viewport bounds table height; phone also keeps the title band.

        An uncapped table pushes Show more a full scroll away and forces
        layout of every row; the capped region is the content-visibility
        scrollport and keeps Show more on screen. Phone width also pins the
        title band.
        """
        from rebrew.coverage.dashboard import INDEX_HTML

        # Height cap is on the base rule (all viewports), not only the phone
        # media query: desktop used to grow unbounded and still hit long tasks.
        scroll = INDEX_HTML.split(".table-scroll{")[1].split("}")[0]
        assert "max-height:60vh" in scroll
        assert "overflow-y:auto" in scroll
        # Focused disclosures inside the cap land under the sticky th on Tab;
        # the base rule clears the header row (WCAG 2.4.11), not only phones.
        assert "scroll-padding-top:2.75rem" in scroll
        # Margin/padding and sticky share one phone-width ``h1`` rule (a second
        # ``h1{`` block cost a cold-flight repeat of the selector).
        assert (
            "h1{margin:-1rem -1rem 1rem;padding:.75rem 1rem;position:sticky;top:0;z-index:1}"
            in INDEX_HTML
        )
        # The ~3.5rem sticky band (1.5rem padding + title): focused controls scroll clear (WCAG 2.4.11).
        assert "html{scroll-padding-top:5rem;scroll-padding-bottom:5rem}" in INDEX_HTML
        # Page padding does not apply inside the capped region, so it needs the
        # same focus clearance under the sticky band.
        assert ".table-scroll{scroll-padding-top:6rem}" in INDEX_HTML
        # Sticky header row: otherwise column names scroll away (Sections has
        # 15 columns). Its opaque ground hides rows passing under it.
        header = INDEX_HTML.split("th{")[1].split("}")[0]
        assert "position:sticky;top:0" in header, header

    def test_page_hint_never_renders_an_absent_tip(self) -> None:
        """A view with no Show more button supplies no tip; the hint must omit it.

        ``setListPageMessage`` appends the tip to the count. Unpaged Sections
        passes neither ``tip`` nor ``tipCapped``, so the count stands alone,
        not ending in ``undefined``.
        """
        from rebrew.coverage.dashboard import APP_JS_WIRE

        assert "hint.textContent=tail?msg" in APP_JS_WIRE

    def test_history_rows_are_positional_only(self) -> None:
        """``historyRowHtml`` takes the ``cols`` array, not the old object row.

        ``/api/history`` answers positional arrays under ``cols`` (see
        ``test_functions_omit_unused_kind``); an object-row branch is
        unreachable cold-path weight.
        """
        from rebrew.coverage.dashboard import VIEWS_JS_WIRE

        assert "historyRowHtml=(r)=>" in VIEWS_JS_WIRE
        assert "Array.isArray(h)" not in VIEWS_JS_WIRE

    def test_bootstrap_json_compresses_at_max_effort(self) -> None:
        """The preloaded cold-start body pays max effort, later routes do not.

        ``/api/bootstrap`` shares the initial window with the shell and
        ``/app.js`` and is a 304 after the first load, so it uses the static
        blobs' levels. Filter and paging routes rebuild per interaction and
        stay at mid effort.
        """
        from compression.zstd import decompress as zstd_decompress

        from rebrew.compression import (
            GZIP_PRECOMPRESS_LEVEL,
            ZSTD_PRECOMPRESS_LEVEL,
        )
        from rebrew.coverage.dashboard import _GZIP_LEVEL, _ZSTD_LEVEL, _maybe_compress

        # Cold-start first page: 100 functions.
        body = json.dumps(
            {
                "targets": ["t"],
                "functions": [
                    [f"0x{0x401000 + i * 8:08x}", f"Sub_render_state_{i:05d}", i * 3, "EXACT"]
                    for i in range(100)
                ],
            },
            separators=(",", ":"),
        ).encode()
        assert len(body) > 256

        for accept, effort, max_effort in (
            ("gzip", _GZIP_LEVEL, GZIP_PRECOMPRESS_LEVEL),
            ("zstd", _ZSTD_LEVEL, ZSTD_PRECOMPRESS_LEVEL),
        ):
            mid, encoding = _maybe_compress(body, accept)
            cold, cold_encoding = _maybe_compress(body, accept, cold_start=True)
            assert encoding == cold_encoding == accept
            # Max effort has to actually pay, or the CPU is pure waste.
            assert len(cold) < len(mid), f"{accept}: max effort {len(cold)} >= {len(mid)}"
            assert effort < max_effort
            # Both decompress back to the served body.
            decode = gzip.decompress if accept == "gzip" else zstd_decompress
            assert decode(mid) == decode(cold) == body

    def test_bootstrap_max_effort_blob_is_cached_by_content(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A repeat cold visit reuses the max-effort blob; a changed body cannot.

        The body is rebuilt per request but stays identical until coverage
        changes, so brotli-11 (~3 ms on a 40-row page) runs once per body. The
        cache key is the body hash: a changed body recompresses, never serving
        a stale blob.
        """
        import rebrew.coverage.dashboard as dashboard_module
        from rebrew.compression import precompress

        calls: list[bytes] = []
        real_precompress = dashboard_module.precompress

        def counting(body: bytes, encoding: object) -> bytes | None:
            calls.append(body)
            return real_precompress(body, encoding)  # type: ignore[arg-type]

        monkeypatch.setattr(dashboard_module, "precompress", counting)
        body = json.dumps({"targets": ["cache-probe"], "pad": "x" * 900}).encode()
        changed = json.dumps({"targets": ["cache-probe"], "pad": "y" * 900}).encode()

        first, encoding = dashboard_module._maybe_compress(body, "br", cold_start=True)
        second, _ = dashboard_module._maybe_compress(body, "br", cold_start=True)
        assert encoding == "br"
        assert second == first == precompress(body, "br")
        assert calls == [body]

        other, _ = dashboard_module._maybe_compress(changed, "br", cold_start=True)
        assert other == precompress(changed, "br")
        assert other != first
        assert calls == [body, changed]

    @pytest.mark.parametrize("accept", ["gzip", "zstd"])
    def test_bootstrap_stays_inside_its_wire_budget(
        self, dashboard: Dashboard, accept: str
    ) -> None:
        """The preloaded cold-start body stays inside its own ceiling.

        ``/api/bootstrap`` shares the cold connection with the shell and
        ``/app.js``, which spend most of the entry window, so nothing absorbs
        a growing first page. The full interactive page measured 1083 B (zstd),
        over the ceiling.
        """
        from rebrew.coverage.dashboard import _BOOTSTRAP_WIRE_BUDGET_BYTES, _maybe_compress

        # Measure the served body; ``bootstrap()`` returns frozen mappings, not JSON.
        payload = json.loads(dashboard.handle("GET", "/api/bootstrap", {})[2])
        # A real target's first page, at the width the cold start sends.
        payload["functions"]["functions"] = [
            [
                f"0x{0x401000 + i * 0x40:08x}",
                f"Some::Sub_{chr(65 + i % 26)}_{i}",
                "?Some@@YAXH@Z",
                24 + i % 300,
                ("STUB", "NEAR_MATCHING", "EXACT", "RELOC", "PROVEN")[i % 5],
                "dllmain.c",
                "src/dllmain.c",
            ]
            for i in range(_BOOTSTRAP_FUNCTION_LIMIT)
        ]
        payload["functions"]["count"] = _BOOTSTRAP_FUNCTION_LIMIT
        payload["functions"]["total"] = 9000
        body = json.dumps(payload, separators=(",", ":")).encode()

        wire, encoding = _maybe_compress(body, accept, cold_start=True)
        assert encoding == accept
        assert len(wire) <= _BOOTSTRAP_WIRE_BUDGET_BYTES, (
            f"bootstrap {len(wire)} B over {_BOOTSTRAP_WIRE_BUDGET_BYTES} B budget"
        )

    def test_bootstrap_paginates_past_its_first_page(self, dashboard: Dashboard) -> None:
        """Bootstrap uses its configured limit; the function page reports its row count and a total at least that large."""
        payload = dashboard.bootstrap()
        assert payload["functions"]["limit"] == _BOOTSTRAP_FUNCTION_LIMIT

        page = dashboard.functions(payload["target"], limit=_BOOTSTRAP_FUNCTION_LIMIT)
        assert page["count"] == len(page["functions"])
        assert page["total"] >= page["count"]


class TestServerTiming:
    """``Server-Timing`` reports route cost on every 200, entry assets included.

    The Network panel separates query from transfer. The cold-flight budget
    is checked against real headers
    (``test_cold_flight_fits_the_window_against_measured_headers``), so the
    entry assets' ~25 B each comes from measured slack.
    """

    @staticmethod
    def _headers(dashboard: Dashboard, path: str) -> dict[str, str]:
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000", "Accept-Encoding": "gzip"}
        handler.path = path
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.send_response = Mock()
        handler.send_header = Mock()
        handler.end_headers = Mock()
        handler.wfile = BytesIO()
        handler._respond("GET")
        return dict(call.args for call in handler.send_header.call_args_list)

    def test_api_response_reports_route_duration(self, dashboard: Dashboard) -> None:

        timing = self._headers(dashboard, "/api/targets")["Server-Timing"]
        assert timing.startswith("route;dur=")
        # Positive infinity passes the lower-bound check, so check finiteness too.
        duration = float(timing.removeprefix("route;dur="))
        assert math.isfinite(duration)
        assert duration >= 0.0
        # The shell and content-hashed client carry it too, so a cold-flight
        # regression (slow ETag read, compression miss) shows in the Network
        # panel, not as latency. The measured initial window still fits it.
        for path in ("/", APP_JS_URL):
            entry_timing = self._headers(dashboard, path)["Server-Timing"]
            assert entry_timing.startswith("route;dur="), path
            assert math.isfinite(float(entry_timing.removeprefix("route;dur="))), path

    def test_route_duration_tracks_the_query(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The reported duration is the time the route actually took.

        A fake clock, not a flaky sleep: ``perf_counter`` returns 0 at
        ``route_started`` and 0.075 at the header write, so the duration is
        exactly 75.0 ms; a timer from the wrong point (or none) fails.
        """
        import rebrew.coverage.dashboard as dashboard_module

        real_handle = dashboard.handle
        real_etag = dashboard.response_etag

        def slow_handle(*args: object, **kwargs: object) -> tuple[int, str, str]:
            return real_handle(*args, **kwargs)  # type: ignore[arg-type]

        def slow_etag(*args: object, **kwargs: object) -> str:
            return real_etag(*args, **kwargs)

        dashboard.handle = slow_handle  # type: ignore[method-assign]
        dashboard.response_etag = slow_etag  # type: ignore[method-assign]
        ticks = iter([0.0, 0.075])
        monkeypatch.setattr(
            dashboard_module.time,
            "perf_counter",
            lambda: next(ticks, 0.075),
        )
        try:
            timing = self._headers(dashboard, "/api/targets")["Server-Timing"]
        finally:
            dashboard.handle = real_handle  # type: ignore[method-assign]
            dashboard.response_etag = real_etag  # type: ignore[method-assign]
        assert float(timing.removeprefix("route;dur=")) == pytest.approx(75.0)

    def test_route_duration_omits_backwards_clock(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A backwards clock cannot provide a measured route duration."""
        import rebrew.coverage.dashboard as dashboard_module

        ticks = iter([10.0, 9.0])
        monkeypatch.setattr(
            dashboard_module.time,
            "perf_counter",
            lambda: next(ticks, 9.0),
        )
        assert "Server-Timing" not in self._headers(dashboard, "/api/targets")


class TestHostValidation:
    """Requests with a foreign Host header must be rejected (DNS rebinding)."""

    def test_loopback_bind_accepts_aliases(self) -> None:
        from rebrew.coverage.dashboard import _host_allowed, allowed_hosts_for

        allowed = allowed_hosts_for("127.0.0.1", 8000)
        assert "127.0.0.1:8000" in allowed
        assert "localhost:8000" in allowed
        assert "[::1]:8000" in allowed
        assert _host_allowed("LOCALHOST:8000", allowed)
        assert not _host_allowed("evil.example:8000", allowed)
        assert not _host_allowed("", allowed)

    def test_port_80_allows_bare_host(self) -> None:
        from rebrew.coverage.dashboard import _host_allowed, allowed_hosts_for

        allowed = allowed_hosts_for("127.0.0.1", 80)
        assert _host_allowed("localhost", allowed)
        assert _host_allowed("127.0.0.1", allowed)

    def test_non_loopback_bind_rejects_aliases(self) -> None:
        from rebrew.coverage.dashboard import _host_allowed, allowed_hosts_for

        allowed = allowed_hosts_for("192.168.1.10", 8000)
        assert _host_allowed("192.168.1.10:8000", allowed)
        assert not _host_allowed("localhost:8000", allowed)
        assert not _host_allowed("127.0.0.1:8000", allowed)

    def test_wildcard_bind_accepts_loopback_and_local_ips(self) -> None:
        """`--host 0.0.0.0` answers `localhost`, `127.0.0.1`, and the machine's address; an allow-list of only the wildcard 403'd them all."""
        from rebrew.coverage.dashboard import _host_allowed, _local_interface_ips, allowed_hosts_for

        allowed = allowed_hosts_for("0.0.0.0", 8000)
        assert _host_allowed("0.0.0.0:8000", allowed)
        assert _host_allowed("localhost:8000", allowed)
        assert _host_allowed("127.0.0.1:8000", allowed)
        assert not _host_allowed("evil.example:8000", allowed)
        for ip in _local_interface_ips():
            display = f"[{ip}]" if ":" in ip else ip
            assert _host_allowed(f"{display}:8000", allowed), ip

    def test_local_interface_ips_threaded_resolver_paths(self) -> None:
        """Success yields the resolved addresses, failure no loopback widening; threaded and direct results agree.

        ``_local_interface_ips`` runs ``getaddrinfo`` on a helper thread with a
        bounded join (a hung resolver must not pin startup). Swapping in the
        fallback, or widening on error, would pass the live-hostname test above
        yet break the fallback contract. Slot exhaustion (every slot held by a
        hung lookup) falls back without a new thread.
        """
        import socket as _socket
        from unittest import mock

        import rebrew.coverage.dashboard as dashboard
        from rebrew.coverage.dashboard import _local_interface_ips

        def _up(*_args: Any, **_kwargs: Any) -> Any:
            return [
                (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("192.0.2.7", 0)),
                (_socket.AF_INET6, _socket.SOCK_STREAM, 6, "", ("2001:db8::7", 0, 0, 0)),
            ]

        def _down(*_args: Any, **_kwargs: Any) -> Any:
            raise _socket.gaierror("down")

        with mock.patch.object(_socket, "getaddrinfo", _up):
            assert _local_interface_ips() == {"192.0.2.7", "2001:db8::7"}
        with mock.patch.object(_socket, "getaddrinfo", _down):
            assert _local_interface_ips() == set()
        # Every slot held: no new resolver thread, empty fallback.
        held = dashboard._DNS_SLOTS
        exhausted = threading.BoundedSemaphore(0)
        try:
            dashboard._DNS_SLOTS = exhausted  # type: ignore[attr-defined]
            with mock.patch.object(_socket, "getaddrinfo", _up):
                assert _local_interface_ips() == set()
        finally:
            dashboard._DNS_SLOTS = held  # type: ignore[attr-defined]

    def test_local_interface_ips_start_failure_releases_slot_once(self) -> None:
        """A resolver thread that ran before ``start`` raised releases its DNS slot once, not twice.

        ``_resolve`` releases in ``finally``; the ``start`` failure path used
        to release again, inflating the ``BoundedSemaphore`` past its cap (or
        raising ``ValueError`` that masked the start failure). A never-run
        thread must still release exactly once via the failure path.
        """
        import socket as _socket
        from unittest import mock

        import rebrew.coverage.dashboard as dashboard
        from rebrew.coverage.dashboard import _local_interface_ips

        def _up(*_args: Any, **_kwargs: Any) -> Any:
            return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("192.0.2.7", 0))]

        def _run_then_raise(self: threading.Thread) -> None:
            target = getattr(self, "_target", None)
            if target is not None:
                target()
            raise RuntimeError("start failed after run")

        def _raise_without_run(self: threading.Thread) -> None:
            raise RuntimeError("can't start new thread")

        for start_impl, label in ((_run_then_raise, "ran"), (_raise_without_run, "never-ran")):
            held = dashboard._DNS_SLOTS
            slots = threading.BoundedSemaphore(1)
            try:
                dashboard._DNS_SLOTS = slots  # type: ignore[attr-defined]
                with (
                    mock.patch.object(_socket, "getaddrinfo", _up),
                    mock.patch.object(threading.Thread, "start", start_impl),
                    pytest.raises(RuntimeError, match="start failed|can't start"),
                ):
                    _local_interface_ips()
                assert slots._value == 1, label
            finally:
                dashboard._DNS_SLOTS = held  # type: ignore[attr-defined]

    def test_handler_rejects_foreign_host(self) -> None:
        """A request whose Host is not the bound host gets 403 before reading coverage data."""
        from rebrew.coverage.dashboard import Dashboard, _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)  # bypass __init__: no socket needed
        handler.headers = {"Host": "attacker.example:8000"}
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        sent: list[tuple] = []

        def fake_send_response(status: int) -> None:
            sent.append(("status", status))

        def fake_send_header(name: str, value: str) -> None:
            sent.append((name, value))

        def fake_end_headers() -> None:
            sent.append(("end", None))

        handler.send_response = fake_send_response
        handler.send_header = fake_send_header
        handler.end_headers = fake_end_headers
        written = []

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()
        handler._respond("GET")
        statuses = [v for k, v in sent if k == "status"]
        assert statuses == [403]
        assert b"not allowed" in bytes(written[0])
        header_names = {k for k, _ in sent if isinstance(k, str)}
        assert "X-Content-Type-Options" in header_names
        assert "X-Frame-Options" in header_names
        assert "Content-Security-Policy" in header_names
        assert "Referrer-Policy" in header_names
        assert "Permissions-Policy" in header_names
        assert ("Strict-Transport-Security", "max-age=31536000") in sent
        assert ("Cache-Control", "no-store") in sent

    def test_rejected_host_is_a_warning_naming_the_host(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A refused Host is one INFO 403 in an access stream, so it needs a level.

        Operators must tell a client reaching the server by name from ordinary
        traffic, and pivot to the request by correlation id.
        """
        from rebrew.coverage.dashboard import Dashboard, _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)  # bypass __init__: no socket needed
        handler.headers = {"Host": "attacker.example:8000"}
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler._request_id = "r77"
        handler.requestline = "GET /api/targets HTTP/1.1"
        handler.send_response = lambda status, message=None: None
        handler.send_header = lambda name, value: None
        handler.end_headers = lambda: None

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                return len(data)

        handler.wfile = _FakeWFile()

        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            handler._respond("GET")

        records = [r for r in caplog.records if "rejected request with Host" in r.message]
        assert len(records) == 1
        assert records[0].levelno == logging.WARNING
        assert "r77" in records[0].message
        assert "attacker.example:8000" in records[0].message

    def test_handler_gzip_and_etag_on_index(self, dashboard: Dashboard) -> None:
        """HTML/JSON over Accept-Encoding: gzip shrink on the wire; ETag enables 304."""
        import gzip

        from rebrew.coverage.dashboard import INDEX_ETAG, _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.headers = {
            "Host": "127.0.0.1:8000",
            "Accept-Encoding": "gzip, deflate",
        }
        handler.path = "/"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        sent: list[tuple] = []
        written: list[bytes] = []

        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [200]
        assert ("Content-Encoding", "gzip") in sent
        assert ("ETag", INDEX_ETAG) in sent
        assert ("Vary", "Accept-Encoding") in sent
        assert ("Cache-Control", "private, no-cache") in sent
        raw = b"".join(written)
        plain = gzip.decompress(raw)
        assert b"Rebrew coverage" in plain
        assert len(raw) < len(plain)

        # Revalidate with If-None-Match → empty 304 (no body re-download).
        sent.clear()
        written.clear()
        handler.headers = {
            "Host": "127.0.0.1:8000",
            "If-None-Match": INDEX_ETAG,
        }
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [304]
        assert written == []

    def test_handler_deflate_only_client_gets_compressed_static(self, dashboard: Dashboard) -> None:
        """A deflate-only client must not get the raw shell uncompressed.

        Static assets precompress zstd/br/gzip; negotiation also accepts
        deflate (legacy HTTP/1.1 clients), and dynamic JSON already serves
        it. Serving raw bytes under a deflate-only ``Accept-Encoding``
        shipped 11402 B where deflate carries 3658 B.
        """
        import zlib

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000", "Accept-Encoding": "deflate"}
        handler.path = "/"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        sent: list[tuple] = []
        written: list[bytes] = []

        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [200]
        assert ("Content-Encoding", "deflate") in sent
        raw = b"".join(written)
        plain = zlib.decompress(raw, wbits=-15)
        assert b"Rebrew coverage" in plain
        assert len(raw) < len(plain)

    @pytest.mark.parametrize(
        ("path", "cache_control"),
        [
            (f"/app.js?v={APP_JS_VERSION}", "private, max-age=31536000, immutable"),
            ("/app.js?v=stale", "private, no-cache"),
            ("/app.js", "private, no-cache"),
            (f"/favicon.svg?v={FAVICON_VERSION}", "private, max-age=31536000, immutable"),
            ("/favicon.svg?v=stale", "private, no-cache"),
            ("/favicon.svg", "private, no-cache"),
            (f"/og.svg?v={SOCIAL_VERSION}", "private, max-age=31536000, immutable"),
            ("/og.svg?v=stale", "private, no-cache"),
            ("/og.svg", "private, no-cache"),
            ("/", "private, no-cache"),
        ],
    )
    def test_handler_caches_only_hashed_client_urls_immutable(
        self, dashboard: Dashboard, path: str, cache_control: str
    ) -> None:
        """The shell's hashed client URLs skip revalidation; other URLs revalidate."""
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.path = path
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        sent: list[tuple] = []
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                return len(data)

        handler.wfile = _FakeWFile()
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [200]
        assert ("Cache-Control", cache_control) in sent

        sent.clear()
        handler.headers = {
            "Host": "127.0.0.1:8000",
            "If-None-Match": dashboard.response_etag(path),
        }
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [304]
        assert ("Cache-Control", cache_control) in sent

    def test_index_html_links_the_served_favicon(self, dashboard: Dashboard) -> None:
        """A linked mark prevents the /favicon.ico request without 443 B of data URI in the budgeted document; its content-hashed URL is fetched once, not revalidated."""
        _, _, html = dashboard.handle("GET", "/", {})
        assert (
            f'<link rel="icon" href="/favicon.svg?v={FAVICON_VERSION}" type="image/svg+xml"'
            ' sizes="any" fetchpriority="low">' in html
        )
        assert f'<img src="/favicon.svg?v={FAVICON_VERSION}"' in html
        assert "data:image/svg+xml" not in html

    def test_icon_does_not_queue_ahead_of_the_painting_assets(self, dashboard: Dashboard) -> None:
        """The mark is the one head-discovered request that is not first paint.

        Shell, preloaded client, and bootstrap share the cold connection; a
        default-priority icon would spend initial-window bytes and header
        reserve before the painting assets arrive."""
        _, _, html = dashboard.handle("GET", "/", {})
        icon = re.search(r'<link rel="icon"[^>]*>', html)
        bootstrap = re.search(r'<link rel="preload" href="/api/bootstrap"[^>]*>', html)
        assert icon is not None and bootstrap is not None
        assert 'fetchpriority="low"' in icon.group(0)
        assert 'fetchpriority="low"' not in bootstrap.group(0)
        assert 'fetchpriority="high"' in bootstrap.group(0)

    def test_favicon_route_serves_the_theme_mark(self, dashboard: Dashboard) -> None:
        """The route serves the same mark the report inlines, so they cannot drift."""
        from rebrew.theme import FAVICON_SVG

        status, content_type, body = dashboard.handle("GET", "/favicon.svg", {})
        assert (status, content_type) == (200, "image/svg+xml")
        assert body == FAVICON_SVG

    def test_social_card_route_serves_the_theme_card(self, dashboard: Dashboard) -> None:
        """The route serves the same card the report writes beside its pages."""
        from rebrew.theme import SOCIAL_SVG

        status, content_type, body = dashboard.handle("GET", "/og.svg", {})
        assert (status, content_type) == (200, "image/svg+xml")
        assert body == SOCIAL_SVG

    def test_social_card_hash_matches_the_served_bytes(self, dashboard: Dashboard) -> None:
        """The version in the hashed URL is the hash of the body behind it."""
        from rebrew.coverage.dashboard import SOCIAL_SVG_BYTES

        assert hashlib.sha256(SOCIAL_SVG_BYTES).hexdigest()[:16] == SOCIAL_VERSION

    def test_favicon_hash_matches_the_served_bytes(self, dashboard: Dashboard) -> None:
        """The icon URL version is its body hash: a changed mark changes the URL, keeping the immutable header true."""
        from rebrew.coverage.dashboard import FAVICON_SVG_BYTES

        assert hashlib.sha256(FAVICON_SVG_BYTES).hexdigest()[:16] == FAVICON_VERSION

    def test_handler_304_skips_the_route_query(self, dashboard: Dashboard) -> None:
        """A matching If-None-Match on a JSON route answers 304 without querying."""
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.path = "/api/functions?target=server_dll"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        etag = dashboard.response_etag(handler.path)
        handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": etag}
        sent: list[tuple] = []
        written: list[bytes] = []
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()

        def _no_query(*_args: object, **_kwargs: object) -> tuple[int, str, str]:
            raise AssertionError("revalidation must not run the query")

        dashboard.handle = _no_query  # type: ignore[method-assign]
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [304]
        assert ("ETag", etag) in sent
        assert written == []

        # Unrouted paths never 304, even with a matching validator.
        del dashboard.handle
        sent.clear()
        handler.path = "/nope"
        handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": "*"}
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [404]

        # A target-scoped route without ?target= keeps its 400, even for "*".
        for path in ("/api/functions", "/api/summary?target=%20"):
            sent.clear()
            handler.path = path
            handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": "*"}
            handler._respond("GET")
            assert [v for k, v in sent if k == "status"] == [400]

        # An unknown status keeps its 400: a 304 stands in only for a would-be 200.
        for inm in ("*", etag):
            sent.clear()
            handler.path = "/api/functions?target=server_dll&status=STTUB"
            handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": inm}
            handler._respond("GET")
            assert [v for k, v in sent if k == "status"] == [400]

        # The route with a real status still revalidates to 304 ("*": the
        # earlier etag covers path+query, and a different filter has its own).
        sent.clear()
        handler.path = "/api/functions?target=server_dll&status=STUB"
        handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": "*"}
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [304]

        # An unknown target's 404 beats "*" and a replayed snapshot-wide ETag.
        for inm in ("*", etag):
            sent.clear()
            handler.path = "/api/summary?target=nope"
            handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": inm}
            handler._respond("GET")
            assert [v for k, v in sent if k == "status"] == [404]

    def test_handler_304_does_not_mask_a_500_on_non_target_routes(
        self, dashboard: Dashboard
    ) -> None:
        """A 304 may not stand in for a GET whose coverage read fails.

        ``/api/bootstrap`` and ``/api/targets`` have no target/status
        precondition, so ``has_representation`` said yes unconditionally,
        turning the 500 ``database_error`` of an unreadable source into a stale
        304. Revalidation replays the route's own read.
        """
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        sent: list[tuple] = []
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                return len(data)

        handler.wfile = _FakeWFile()
        for path in ("/api/targets", "/api/bootstrap"):
            sent.clear()
            handler.path = path
            handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": "*"}
            handler._respond("GET")
            assert [v for k, v in sent if k == "status"] == [304], path

        def _boom(_source: object) -> dict[str, object]:
            raise OSError("coverage source unreadable")

        original = dashboard._load
        dashboard._load = _boom  # type: ignore[method-assign]
        try:
            assert dashboard.has_representation("/api/targets", {}) is False
            assert dashboard.has_representation("/api/bootstrap", {}) is False
            for path in ("/api/targets", "/api/bootstrap"):
                sent.clear()
                handler.path = path
                handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": "*"}
                handler._respond("GET")
                assert [v for k, v in sent if k == "status"] == [500], path
        finally:
            dashboard._load = original  # type: ignore[method-assign]

    def test_revalidation_failure_warning_carries_request_and_trace(
        self, dashboard: Dashboard, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The revalidation warning pivots to its request, like sibling warnings.

        A plain ``log.warning`` here carried no ids: the dashboard logger's
        own formatter is not the correlated one, so the line joined no
        access line or span. Via ``_warn_request`` it names both, and keeps
        the traceback (``exc_info``) the plain call already carried.
        """
        from rebrew.coverage.dashboard import _stamp_request

        def _boom(_source: object) -> dict[str, object]:
            raise OSError("coverage source unreadable")

        original = dashboard._load
        dashboard._load = _boom  # type: ignore[method-assign]
        _stamp_request("r4242", "GET /api/targets")
        try:
            with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
                assert dashboard.has_representation("/api/targets", {}) is False
        finally:
            dashboard._load = original  # type: ignore[method-assign]
            _stamp_request("-", "")
        assert len(caplog.records) == 1
        record = caplog.records[0]
        assert record.levelno == logging.WARNING
        message = record.getMessage()
        assert message.startswith("r4242 trace_id=")
        assert (
            "dashboard revalidation read failed for /api/targets: coverage source unreadable"
            in message
        )
        assert record.exc_info is not None
        assert record.exc_info[0] is OSError

    def test_handler_etag_read_before_query(self, dashboard: Dashboard) -> None:
        """Coverage rebuilt mid-query must not tag the old body with the new ETag."""
        import os

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.path = "/api/targets"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.headers = {"Host": "127.0.0.1:8000"}
        before = dashboard.response_etag(handler.path)
        sent: list[tuple] = []
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                return len(data)

        handler.wfile = _FakeWFile()
        real_handle = dashboard.handle

        def _handle_then_rebuild(*args: object, **kwargs: object) -> tuple[int, str, str]:
            result = real_handle(*args, **kwargs)  # type: ignore[arg-type]
            # The weak validator hashes the document's stat, so aging the file ages the tag.
            doc = dashboard.source / "coverage-server_dll.toml"
            st = doc.stat()
            os.utime(doc, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
            return result

        dashboard.handle = _handle_then_rebuild  # type: ignore[method-assign]
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [200]
        assert dashboard.response_etag(handler.path) != before
        assert ("ETag", before) in sent

    def test_etag_separates_targets_and_filters(self, dashboard: Dashboard) -> None:
        """One validator per representation, not one per coverage directory."""
        bare = dashboard.response_etag("/api/targets")
        assert bare.startswith('W/"')
        targets = dashboard.response_etag("/api/summary?target=server_dll")
        assert targets != dashboard.response_etag("/api/summary?target=other_dll")
        assert targets != dashboard.response_etag("/api/summary?target=server_dll&limit=5")
        # A different route on the same target answers a different body.
        assert targets != dashboard.response_etag("/api/functions?target=server_dll")
        # A query-less route has nothing to scope, so it keeps the bare tag.
        assert dashboard.response_etag("/api/bootstrap") == bare
        # Fixed-size tag: the live stamp truncates like the portable and
        # static stamps, so every dynamic response (and its 304
        # revalidation) carries 16 stamp chars, not the full 64-char digest.
        assert len(bare) == len('W/""') + 16
        # The bare tag covers EVERY document's stat, so a rebuild moves it.
        doc = dashboard.source / "coverage-server_dll.toml"
        st = doc.stat()
        os.utime(doc, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
        assert dashboard.response_etag("/api/targets") != bare

    def test_etag_moves_on_same_size_same_mtime_rebuild(self, dashboard: Dashboard) -> None:
        """A document replaced at the same size and mtime still moves the tag.

        The writer replaces by rename, so a same-length rebuild within one
        timestamp tick keeps mtime and size; only the inode differs, and
        without it the old tag revalidates to 304 with pre-rebuild rows.
        """
        import os

        doc = dashboard.source / "coverage-server_dll.toml"
        before = dashboard.response_etag("/api/targets")
        st = doc.stat()
        original = doc.read_bytes()
        # Same byte count, same mtime, new inode (the writer's rename-over).
        replacement = doc.with_name(doc.name + ".tmp")
        replacement.write_bytes(original)
        os.utime(replacement, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(replacement, doc)
        assert doc.stat().st_size == st.st_size
        assert doc.stat().st_mtime_ns == st.st_mtime_ns
        assert dashboard.response_etag("/api/targets") != before

    def test_etag_of_one_route_does_not_304_another(self, dashboard: Dashboard) -> None:
        """A validator held from one route must not stand in for another."""
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        sent: list[tuple] = []
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                return len(data)

        handler.wfile = _FakeWFile()
        held = dashboard.response_etag("/api/functions?target=server_dll")
        handler.path = "/api/summary?target=server_dll"
        handler.headers = {"Host": "127.0.0.1:8000", "If-None-Match": held}
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [200]
        assert ("ETag", dashboard.response_etag(handler.path)) in sent

    def test_functions_omit_unused_kind(self, dashboard: Dashboard) -> None:
        """The table never reads markerType; keep it off the JSON wire."""
        row = dashboard.functions("server_dll")["functions"][0]
        assert dashboard.functions("server_dll")["cols"] == [
            "va",
            "name",
            "symbol",
            "size",
            "status",
            "module",
            "files",
        ]
        assert isinstance(row, list)
        assert len(row) == 7
        assert dashboard.globals("server_dll")["cols"] == [
            "va",
            "name",
            "decl",
            "size",
            "module",
        ]
        assert dashboard.history("server_dll")["cols"] == [
            "va",
            "name",
            "old_status",
            "new_status",
            "changed_at",
        ]

    def test_index_html_bootstraps_in_one_round_trip(self, dashboard: Dashboard) -> None:
        """Cold start uses /api/bootstrap; target changes still parallel-fetch."""
        _, _, html = dashboard.handle("GET", "/", {})
        _, _, js = dashboard.handle("GET", "/app.js", {})
        assert 'get("/api/bootstrap")' in js
        assert 'rel="preload" href="/api/bootstrap" as="fetch" crossorigin' in html
        assert 'fetchpriority="high"' in html
        assert f'rel="preload" href="/app.js?v={APP_JS_VERSION}" as="script"' in html
        assert f'src="/app.js?v={APP_JS_VERSION}" defer fetchpriority="high"' in html
        # preload crossorigin=anonymous uses credentials "same-origin"; any other
        # fetch mode misses the preload and downloads bootstrap twice.
        assert "await fetch(path,{signal})" in js
        assert "credentials:" not in js
        assert "Promise.all([loadSummary()," in js
        assert "loadFunctions()" in js
        # Bootstrap reuses the functionsLoad slot so chunked inserts are awaited
        # with summary/view (a bare renderFunctions call would float).
        assert "functionsLoad=renderFunctions(boot.functions," in js
        assert "loadCurrentView(!0)" in js  # wire copy: ``true`` rides as ``!0``
        assert "renderSummary" in js
        assert "renderFunctions" in js
        # Lazy-view renderers ride /views.js (first-use import), not the cold entry script.
        _, _, views_js = dashboard.handle("GET", VIEWS_JS_URL, {})
        assert "renderSections" in views_js
        assert "renderGlobals" in views_js
        assert "renderHistory" in views_js
        assert "renderSections" not in js
        assert f'import("{VIEWS_JS_URL}")' in js
        # First intent raises the chunk fetch to high priority: ensureLazyViews
        # inserts a modulepreload link (fetchpriority=high) for the hashed URL
        # before importing, since import() itself takes no priority. The shell
        # carries no modulepreload (asserted above), so a Functions-only visit
        # still downloads none of the chunk.
        assert 'link.rel="modulepreload"' in js
        assert f'link.href="{VIEWS_JS_URL}"' in js
        assert 'link.setAttribute("fetchpriority","high")' in js
        assert "preloadLazyViews()" in js

    @pytest.mark.parametrize(
        ("path", "accept", "encoding", "prefix", "raw_attr"),
        [
            ("/", "gzip", "gzip", "index_html", "INDEX_HTML_BYTES"),
            ("/", "gzip,zstd", "zstd", "index_html", "INDEX_HTML_BYTES"),
            ("/", "br", "br", "index_html", "INDEX_HTML_BYTES"),
            ("/app.js", "zstd;q=0.1,gzip;q=0.9", "gzip", "app_js", "APP_JS_BYTES"),
            ("/app.js", "zstd", "zstd", "app_js", "APP_JS_BYTES"),
            ("/app.js", "identity", None, "app_js", "APP_JS_BYTES"),
            ("/favicon.svg", "gzip", "gzip", "favicon", "FAVICON_SVG_BYTES"),
            ("/favicon.svg", "identity", None, "favicon", "FAVICON_SVG_BYTES"),
            ("/og.svg", "br", "br", "social", "SOCIAL_SVG_BYTES"),
            ("/og.svg", "zstd", "zstd", "social", "SOCIAL_SVG_BYTES"),
        ],
    )
    def test_handler_serves_precompressed_static(
        self,
        dashboard: Dashboard,
        monkeypatch: pytest.MonkeyPatch,
        path: str,
        accept: str,
        encoding: str | None,
        prefix: str,
        raw_attr: str,
    ) -> None:
        """Only the selected asset encoding reaches its cached compressor."""
        import gzip
        from compression.zstd import decompress as zstd_decompress
        from unittest.mock import Mock

        import rebrew.coverage.dashboard as dash
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        raw_bytes = getattr(dash, raw_attr)
        blob = getattr(dash, f"{prefix}_{encoding}")() if encoding else raw_bytes
        factories = {}
        for coding in ("gzip", "br", "zstd"):
            attr = f"{prefix}_{coding}"
            factory = Mock(wraps=getattr(dash, attr))
            monkeypatch.setattr(dash, attr, factory)
            factories[coding] = factory

        handler = _Handler.__new__(_Handler)
        handler.headers = {
            "Host": "127.0.0.1:8000",
            "Accept-Encoding": accept,
        }
        handler.path = path
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        sent: list[tuple] = []
        written: list[bytes] = []

        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()
        handler._respond("GET")
        raw = b"".join(written)
        assert dict(sent).get("Content-Encoding") == encoding
        assert raw == blob
        for coding, factory in factories.items():
            assert factory.call_count == int(coding == encoding)
        if encoding == "gzip":
            assert gzip.decompress(raw) == raw_bytes
            # mtime=0: the body is a pure function of the uncompressed bytes.
            assert int.from_bytes(raw[4:8], "little") == 0
        elif encoding == "zstd":
            assert zstd_decompress(raw) == raw_bytes

    @pytest.mark.parametrize("control", ["\x1b", "\n", "\r", "\x7f", "\x9b"])
    def test_handler_log_escapes_controls(
        self, control: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import _Handler

        output = StringIO()
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.console",
            Console(file=output, width=200, color_system=None, highlight=False),
        )
        handler = _Handler.__new__(_Handler)
        handler.client_address = ("127.0.0.1", 8000)
        handler.log_message('"%s" %s', f"GET /before{control}after HTTP/1.1", 200)
        rendered = output.getvalue()
        assert f"before\\x{ord(control):02x}after" in rendered
        assert rendered.count("\n") == 1
        # No peer address: a non-loopback bind would log every visitor's IP.
        assert "127.0.0.1" not in rendered
        assert "200" in rendered

    def test_handler_log_stamps_utc_not_host_local(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Access and error lines share one UTC stamp whatever TZ the host has.

        A summer Europe/Warsaw host is +02:00; localtime stamps would put the
        streams an hour apart and repeat one on a fall-back night.
        """
        from datetime import UTC, datetime
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import _attach_server_log_handler, _Handler

        # TZ set by hand: monkeypatch restores only after the body, leaving
        # later tests on Warsaw time.
        previous_tz = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Warsaw"
        time.tzset()
        try:
            access_out = StringIO()
            monkeypatch.setattr(
                "rebrew.coverage.dashboard.console",
                Console(file=access_out, width=200, color_system=None, highlight=False),
            )
            handler = _Handler.__new__(_Handler)
            handler.client_address = ("127.0.0.1", 8000)
            handler.log_message('"%s" %s', "GET / HTTP/1.1", 200)

            error_out = StringIO()
            restore_log = _attach_server_log_handler()
            server_log = logging.getLogger("rebrew.coverage.dashboard")
            attached = [h for h in server_log.handlers if h.get_name() == "rebrew-dashboard"]
            try:
                for h in attached:
                    h.stream = error_out
                server_log.error("boom")
            finally:
                restore_log()
        finally:
            if previous_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = previous_tz
            time.tzset()

        instants = []
        for rendered, level in ((access_out.getvalue(), "INFO"), (error_out.getvalue(), "ERROR")):
            match = _UTC_LOG_STAMP.search(rendered)
            assert match is not None, rendered
            assert f" {level}" in rendered
            yyyy, mo, dd, hh, mm, ss = (int(part) for part in match.groups())
            instants.append(datetime(yyyy, mo, dd, hh, mm, ss, tzinfo=UTC))
        # Both streams are UTC (not Warsaw) and seconds apart. Compare them to
        # each other, not to a later clock read (fails on loaded runners).
        access_at, error_at = instants
        assert abs((error_at - access_at).total_seconds()) < 5

    def test_log_handler_dispose_restores_the_logger(self) -> None:
        """Detaching restores level, propagation, and handlers, so a host logging after serving keeps no handler on the finished run's console."""
        from rebrew.coverage.dashboard import _attach_server_log_handler

        server_log = logging.getLogger("rebrew.coverage.dashboard")
        before_level, before_propagate = server_log.level, server_log.propagate
        before_handlers = list(server_log.handlers)

        restore = _attach_server_log_handler()
        assert [h for h in server_log.handlers if h.get_name() == "rebrew-dashboard"]
        restore()

        assert server_log.level == before_level
        assert server_log.propagate == before_propagate
        assert server_log.handlers == before_handlers

    def test_client_disconnect_reaches_the_server_log_at_cli_default_level(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The dashboard's INFO lines print under the CLI's WARNING root level."""
        import socket
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import _attach_server_log_handler

        out = StringIO()
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.console",
            Console(file=out, width=200, color_system=None, highlight=False),
        )
        root = logging.getLogger()
        monkeypatch.setattr(root, "level", logging.WARNING)
        server = _DashboardServer(("127.0.0.1", 0), _Handler)
        restore = _attach_server_log_handler()
        try:
            with socket.socket() as request:
                try:
                    raise ConnectionResetError
                except ConnectionResetError:
                    server.handle_error(request, ("127.0.0.1", 1))
        finally:
            restore()
            server.server_close()
        assert "client disconnected" in out.getvalue()

    def test_log_handler_dispose_is_idempotent(self) -> None:
        from rebrew.coverage.dashboard import _attach_server_log_handler

        server_log = logging.getLogger("rebrew.coverage.dashboard")
        package_log = logging.getLogger("rebrew")
        before_handlers = list(server_log.handlers)
        before_package_handlers = list(package_log.handlers)
        restore = _attach_server_log_handler()
        restore()
        restore()  # the inverse fires at most once
        assert server_log.handlers == before_handlers
        assert package_log.handlers == before_package_handlers

    def test_log_handler_attach_rolls_back_when_package_install_fails(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failure after the module logger is swapped must not leave that swap."""
        from rebrew.coverage.dashboard import _attach_server_log_handler

        server_log = logging.getLogger("rebrew.coverage.dashboard")
        package_log = logging.getLogger("rebrew")
        before_level, before_propagate = server_log.level, server_log.propagate
        before_handlers = list(server_log.handlers)
        before_package = list(package_log.handlers)
        before_package_propagate = package_log.propagate
        real_add = logging.Logger.addHandler
        calls = 0

        def add_handler(self: logging.Logger, handler: logging.Handler) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("package handler failed")
            real_add(self, handler)

        monkeypatch.setattr(logging.Logger, "addHandler", add_handler)
        with pytest.raises(RuntimeError, match="package handler failed"):
            _attach_server_log_handler()

        assert server_log.level == before_level
        assert server_log.propagate == before_propagate
        assert server_log.handlers == before_handlers
        assert package_log.handlers == before_package
        assert package_log.propagate == before_package_propagate

    def test_package_warning_joins_the_stamped_stream(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A warning from library code on the request path lands on the access log.

        The coverage loader, the one library module a request runs, warns when
        a document stops parsing: the only record of the missing target. On
        the root logger it printed in another format without the request id,
        so the client's X-Request-Id never led back to it.
        """
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import _attach_server_log_handler, _stamp_request

        output = StringIO()
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.console",
            Console(file=output, width=200, color_system=None, highlight=False),
        )
        restore = _attach_server_log_handler()
        package_log = logging.getLogger("rebrew")
        for attached in package_log.handlers:
            attached.stream = output
        try:
            _stamp_request("r7", "GET /api/targets HTTP/1.1")
            logging.getLogger("rebrew.coverage.toml").warning("skipping %s: %s", "a\tb", "bad")
        finally:
            _stamp_request("-", "")
            restore()

        rendered = output.getvalue()
        assert "r7" in rendered
        assert "skipping a\\x09b: bad" in rendered  # control char escaped
        assert "WARNING" in rendered
        assert rendered.count("\n") == 1
        assert " UTC" in rendered

    def test_package_handler_dispose_restores_the_package_logger(self) -> None:
        from rebrew.coverage.dashboard import _attach_server_log_handler

        package_log = logging.getLogger("rebrew")
        before_handlers = list(package_log.handlers)
        before_propagate = package_log.propagate

        restore = _attach_server_log_handler()
        assert [h for h in package_log.handlers if h.get_name() == "rebrew-dashboard-package"]
        assert package_log.propagate is False
        restore()

        assert package_log.handlers == before_handlers
        assert package_log.propagate is before_propagate

    def test_handler_unexpected_error_answers_500(self) -> None:
        """An unexpected route error must answer 500 JSON, not reset the connection."""
        from rebrew.coverage.dashboard import Dashboard, _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)  # bypass __init__: no socket needed
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler.path = "/api/targets"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        # Simulate any unexpected failure inside a route (bug, OSError, ...).
        handler.dashboard.handle = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))  # type: ignore[method-assign]
        sent: list[tuple] = []

        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]
        written: list[bytes] = []

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()
        handler._respond("GET")
        statuses = [v for k, v in sent if k == "status"]
        assert statuses == [500]
        body = b"".join(written)
        assert b"internal server error" in body

    def test_handler_database_error_hides_details(self, caplog: pytest.LogCaptureFixture) -> None:
        """An unreadable coverage directory answers a generic 500.

        Loader details and paths stay in the server log; the client gets the stable ``database_error`` code.
        """
        from rebrew.coverage.dashboard import Dashboard, _Handler, allowed_hosts_for
        from rebrew.coverage.toml import CoverageTomlError

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler.path = "/api/targets\x1b"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.dashboard.handle = lambda *a, **k: (_ for _ in ()).throw(  # type: ignore[method-assign]
            CoverageTomlError("/srv/private/db: no readable coverage targets")
        )
        sent: list[tuple] = []
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]
        written: list[bytes] = []

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()
        with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
            handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [500]
        body = b"".join(written)
        assert b'"database error"' in body
        assert b"no readable coverage targets" not in body
        assert b"/srv/private/db" not in body
        reported = caplog.records[-1].getMessage()
        assert "\x1b" not in reported
        assert "/unknown" in reported
        assert "no readable coverage targets" in reported

    def test_live_project_that_lost_its_config_answers_500_database_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A live server whose ``rebrew-project.toml`` went away answers, not resets.

        The ETag reads the project before the route, so it fails into the same ``database_error`` the route would.
        An unknown path needs no coverage and stays a 404.
        """
        import http.client

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        _write_config(tmp_path, "server_dll").unlink()
        server = _DashboardServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        monkeypatch.setattr(_Handler, "dashboard", Dashboard(tmp_path), raising=False)
        monkeypatch.setattr(
            _Handler, "allowed_hosts", allowed_hosts_for("127.0.0.1", server.server_port)
        )
        serve = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        serve.start()
        try:
            for path, status, code in (
                ("/api/health", 500, "database_error"),
                ("/api/targets", 500, "database_error"),
                ("/nope", 404, "not_found"),
            ):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                conn.request("GET", path, headers={"Host": f"127.0.0.1:{server.server_port}"})
                response = conn.getresponse()
                assert (path, response.status) == (path, status)
                assert json.loads(response.read())["code"] == code
                conn.close()
            # The shell and its assets read no coverage: the shell's own
            # boot-failure screen is what reports the 500s above.
            for path in ("/", "/app.js", "/views.js", "/favicon.svg", "/og.svg"):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                conn.request("GET", path, headers={"Host": f"127.0.0.1:{server.server_port}"})
                response = conn.getresponse()
                response.read()
                assert (path, response.status) == (path, 200)
                conn.close()
        finally:
            server.shutdown()
            serve.join(timeout=5)
            server.server_close()

    def test_handler_health_database_error_answers_500(self) -> None:
        """The probe's unreadable directory is a 500 JSON, not a reset.

        ``/api/health`` is the one route that reads through
        ``_readable_snapshots``, so it is the one that raises; ``_respond`` is
        what turns that into the envelope.
        """
        from rebrew.coverage.dashboard import Dashboard, _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler.path = "/api/health"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        sent: list[tuple] = []
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]
        written: list[bytes] = []

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

        handler.wfile = _FakeWFile()
        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [500]
        assert b'"database error"' in b"".join(written)

    def test_handler_unexpected_error_logs_traceback(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A handler bug must leave a traceback, not just the wire's 500."""
        from rebrew.coverage.dashboard import Dashboard, _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)  # bypass __init__: no socket needed
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler.path = "/api/targets"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.dashboard.handle = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))  # type: ignore[method-assign]
        handler._request_id = "r7"
        handler.send_response = lambda status: None  # type: ignore[method-assign]
        handler.send_header = lambda name, value: None  # type: ignore[method-assign]
        handler.end_headers = lambda: None  # type: ignore[method-assign]
        handler.wfile = _NullWFile()

        with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
            handler._respond("GET")

        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1
        text = errors[0].getMessage()
        assert "dashboard handler failed for /api/targets" in text
        assert "RuntimeError: boom" in text
        assert "Traceback" in text
        assert text.split()[0] == handler._request_id

    def test_handler_unexpected_error_is_reported_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One failure, one line on the server stream.

        The access log and the log handler share the console's file, so a
        second print of the same exception puts two lines about one request on
        the stream, and only the log one carries the correlation id and stamp.
        """
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import (
            Dashboard,
            _attach_server_log_handler,
            _Handler,
            allowed_hosts_for,
        )

        output = StringIO()
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.console",
            Console(file=output, width=200, color_system=None, highlight=False),
        )
        handler = _Handler.__new__(_Handler)  # bypass __init__: no socket needed
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler.path = "/api/targets"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.dashboard.handle = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))  # type: ignore[method-assign]
        handler._request_id = "r7"
        handler.send_response = lambda status: None  # type: ignore[method-assign]
        handler.send_header = lambda name, value: None  # type: ignore[method-assign]
        handler.end_headers = lambda: None  # type: ignore[method-assign]
        handler.wfile = _NullWFile()

        restore_log = _attach_server_log_handler()
        try:
            handler._respond("GET")
        finally:
            restore_log()

        rendered = output.getvalue()
        assert rendered.count("dashboard handler failed") == 1
        assert "r7 dashboard handler failed" in rendered

    def test_route_level_500_is_logged_with_the_request(
        self, dashboard: Dashboard, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A route that answers 500 on its own still names the failing request.

        A stubbed route returns a 500 directly to exercise the handler's
        logging path for responses produced without an exception.
        """
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.headers = {"Host": "127.0.0.1:8000"}
        handler.path = "/api/summary?target=server_dll"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.dashboard.handle = lambda *a, **k: (  # type: ignore[method-assign]
            500,
            "application/json; charset=utf-8",
            '{"error":"database error","code":"database_error"}',
        )
        handler.send_response = lambda status: None  # type: ignore[method-assign]
        handler.send_header = lambda name, value: None  # type: ignore[method-assign]
        handler.end_headers = lambda: None  # type: ignore[method-assign]
        handler.wfile = _NullWFile()

        with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
            handler._respond("GET")

        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert [r.getMessage() for r in errors] == [
            "- dashboard GET /api/summary returned 500 trace_id=-"
        ]

    def test_failed_request_log_escapes_control_chars(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The traceback carries remote text, so it is escaped like the request line."""
        from rebrew.coverage.dashboard import _log_failed_request

        with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
            try:
                raise RuntimeError("no such table: secrets\x1b")
            except RuntimeError as exc:
                _log_failed_request(
                    "dashboard query failed", "/api/functions?q=jane.doe\x1b", exc, "r3"
                )

        text = caplog.records[-1].getMessage()
        assert "\x1b" not in text
        assert "/api/functions" in text
        assert "jane.doe" not in text
        assert "secrets\\x1b" in text
        assert text.startswith("r3 dashboard query failed")


class TestAccessLog:
    """The access line has to answer status and how long the handler took."""

    def test_request_line_carries_handler_time(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import _Handler

        output = StringIO()
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.console",
            Console(file=output, width=40, color_system=None, highlight=False),
        )
        handler = _Handler.__new__(_Handler)
        handler.client_address = ("127.0.0.1", 8000)
        handler.requestline = "GET /api/summary?target=server_dll HTTP/1.1"
        handler._request_started = time.perf_counter() - 0.25
        handler.log_request(200, 1024)
        rendered = output.getvalue()
        assert '"GET /api/summary" 200 1024' in rendered
        assert "ms" in rendered
        # width=40: a wrapped line would break log parsing.
        assert rendered.count("\n") == 1

    def test_each_request_on_a_connection_restamps_the_clock(self) -> None:
        """A keep-alive handler serves many requests; the clock must reset each time."""
        from io import BytesIO

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.rfile = BytesIO(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n"
            b"GET /api/targets HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n"
        )
        handler.wfile = BytesIO()
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
        for _ in range(2):
            stale = time.perf_counter() - 60.0
            handler._request_started = stale
            handler.handle_one_request()
            assert handler._request_started > stale

    def test_each_request_gets_its_own_correlation_id(self) -> None:
        """The id has to advance per request, or an error line cannot be pivoted."""
        from io import BytesIO

        from rebrew.coverage.dashboard import Dashboard, _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.rfile = BytesIO(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n")
        handler.wfile = BytesIO()
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = Dashboard(Path("/nonexistent"), snapshots=True)
        handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
        handler.handle_one_request()
        first = handler._request_id
        assert first.startswith("r")
        handler._request_started = time.perf_counter()
        handler.handle_one_request()
        assert handler._request_id != first


class TestParseRejectionLog:
    """A request rejected before routing still has to name itself in the log."""

    @staticmethod
    def _handler() -> _Handler:
        handler = _Handler.__new__(_Handler)  # bypass __init__: no socket needed
        handler.command = "GET"
        handler.requestline = "GET /x\x1b HTTP/1.1"
        handler._request_id = "r51"
        handler.send_response = lambda *a, **k: None  # type: ignore[method-assign]
        handler.send_header = lambda *a, **k: None  # type: ignore[method-assign]
        handler.end_headers = lambda *a, **k: None  # type: ignore[method-assign]
        handler.wfile = _NullWFile()
        return handler

    def test_rejected_request_logs_at_warning_with_its_id(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            self._handler().send_error(400, "Bad request syntax")
        # The refusal runs under a span, so its line now carries that span's
        # trace id (was trace_id=- before routing: no span existed to join).
        assert next((r.levelname, r.getMessage()) for r in caplog.records)[0] == "WARNING"
        message = caplog.records[0].getMessage()
        assert message.startswith(
            "r51 rejected GET /unknown: code 400, message Bad request syntax trace_id="
        )
        assert not message.endswith("trace_id=-")

    def test_server_side_rejection_logs_at_error(self, caplog: pytest.LogCaptureFixture) -> None:

        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            self._handler().send_error(500, "Internal error")
        assert [r.levelname for r in caplog.records] == ["ERROR"]

    def test_control_chars_in_the_message_are_escaped(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            self._handler().send_error(400, "Bad request syntax\x1b")
        assert "\x1b" not in caplog.records[0].getMessage()

    def test_personal_data_in_the_message_is_redacted_from_the_body(self) -> None:
        """The stdlib message quotes the raw request line.

        It reaches the response body, so an email or home path in it must
        not be reflected verbatim (the log line already escapes it).
        """
        handler = self._handler()
        bodies: list[bytes] = []

        class _Sink:
            def write(self, data: bytes) -> int:
                bodies.append(data)
                return len(data)

        handler.wfile = _Sink()  # type: ignore[assignment]
        handler.send_error(400, "bad alice@example.com /home/alice/x.c")
        body = b"".join(bodies).decode("utf-8")
        assert "alice@example.com" not in body
        assert "/home/alice" not in body
        assert json.loads(body)["code"] == "bad_request"


class TestLifecycleLines:
    """Bind, warning, and shutdown lines share the access log's stamp."""

    @staticmethod
    def _invoke_free_port(app: Any, args: list[str], attempts: int = 5) -> tuple[Any, int]:
        """Run *app* on a kernel-assigned port, retrying a lost race.

        A probe socket is closed before the app binds, so the port is free
        only at that instant; another process (or a parallel worker) can take
        it in the gap and the run then dies of EADDRINUSE, which reads as a
        product fault rather than a scheduling accident.
        """
        for attempt in range(attempts):
            import socket

            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            marker = "{port}"  # ruff: ignore[possibly-missing-f-string-prefix] -- placeholder compared verbatim, not an f-string
            result = CliRunner().invoke(app, [str(port) if a == marker else a for a in args])
            taken = "already in use" in str(result.output)
            if not taken or attempt == attempts - 1:
                return result, port
        raise AssertionError("unreachable")

    def test_notice_carries_the_stamp_and_level(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import _server_notice

        output = StringIO()
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.console", Console(file=output, width=200, color_system=None)
        )
        _server_notice("WARNING", "bound wide open")
        rendered = output.getvalue()
        assert re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC WARNING  bound wide open", rendered)

    def test_server_side_rejection_warns_once_at_bind(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from io import StringIO

        from rich.console import Console

        from rebrew.coverage.dashboard import app

        _write_document(tmp_path / "db", "t")
        output = StringIO()
        monkeypatch.setattr(
            "rebrew.coverage.dashboard.console", Console(file=output, width=200, color_system=None)
        )

        def _stop(self: object) -> None:
            raise KeyboardInterrupt

        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer.serve_forever", _stop)
        result, port = self._invoke_free_port(
            app, ["--snapshots", str(tmp_path / "db"), "--host", "0.0.0.0", "--port", "{port}"]
        )
        assert result.exit_code == 0, result.output
        rendered = output.getvalue()
        assert "WARNING  warning:" in rendered
        assert f"INFO     Rebrew dashboard on http://0.0.0.0:{port}" in rendered
        assert "INFO     Dashboard stopped." in rendered
        assert (
            "INFO     served 0 requests (0 revalidated), 0 server errors, "
            "0 client errors, 0 timeouts, 0 busy refusals, 0 slow, slowest 0.0ms, "
            "0 trace spans dropped, 0 trace spans failed" in rendered
        )

    def test_a_crashed_run_is_reported_on_the_server_stream(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A fault in the accept loop must not read as a clean shutdown."""

        from rebrew.coverage.dashboard import _attach_server_log_handler, app

        _write_document(tmp_path / "db", "t")

        def _crash(self: object) -> None:
            raise RuntimeError("accept loop died")

        monkeypatch.setattr("rebrew.coverage.dashboard._DashboardServer.serve_forever", _crash)

        restore_log = _attach_server_log_handler()
        server_log = logging.getLogger("rebrew.coverage.dashboard")
        # The run turns propagation off (that is the point of the attach), so
        # caplog's handler is bound to the server logger directly: the record
        # must reach the server's own stream, not the root logger's.
        server_log.addHandler(caplog.handler)
        try:
            with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
                result, _port = self._invoke_free_port(
                    app, ["--snapshots", str(tmp_path / "db"), "--port", "{port}"]
                )
        finally:
            # The run attached its own handler and restored this one on the way
            # out; the disposer is what removes the one this test added.
            server_log.removeHandler(caplog.handler)
            restore_log()

        assert result.exit_code != 0
        assert "RuntimeError: accept loop died" in caplog.text


class TestServedCounters:
    """The access log also feeds the lifetime totals printed on shutdown."""

    def test_requests_errors_and_slowest_are_counted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.coverage.dashboard import _Handler

        monkeypatch.setattr(_Handler, "_requests", 0)
        monkeypatch.setattr(_Handler, "_server_errors", 0)
        monkeypatch.setattr(_Handler, "_slowest_ms", 0.0)
        handler = _Handler.__new__(_Handler)
        handler.client_address = ("127.0.0.1", 8000)
        handler.requestline = "GET /api/targets HTTP/1.1"
        handler._request_id = "r1"
        handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
        handler._request_started = time.perf_counter() - 0.05
        handler.log_request(200, 1024)
        handler._request_started = time.perf_counter()
        handler.log_request(500, 64)
        assert _Handler._requests == 2
        assert _Handler._server_errors == 1
        assert _Handler._slowest_ms >= 50.0

    def test_client_errors_and_revalidations_are_counted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """4xx and 304 are outcomes the totals must name, not absorb.

        A run whose every request 404s reported no error at all, and a rebuild
        that invalidated every ETag looked like one that did not.
        """
        from rebrew.coverage.dashboard import _Handler, served_totals

        monkeypatch.setattr(_Handler, "_requests", 0)
        monkeypatch.setattr(_Handler, "_server_errors", 0)
        monkeypatch.setattr(_Handler, "_client_errors", 0)
        monkeypatch.setattr(_Handler, "_not_modified", 0)
        handler = _Handler.__new__(_Handler)
        handler.client_address = ("127.0.0.1", 8000)
        handler.requestline = "GET /api/functions?target=none HTTP/1.1"
        handler._request_id = "r1"
        handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
        handler._request_started = time.perf_counter()
        handler.log_request(404, 64)
        handler.log_request(405, 64)
        handler.log_request(304, 0)
        handler.log_request(200, 128)
        totals = served_totals()
        assert totals["requests"] == 4
        assert totals["client_errors"] == 2
        assert totals["not_modified"] == 1
        assert totals["server_errors"] == 0

    def test_latency_buckets_count_each_request_once(self) -> None:
        """Histogram buckets give percentiles the mean/max cannot.

        Without buckets a route degraded to p95-only is invisible behind
        one outlier pinning ``slowest_ms``.
        """
        from rebrew.coverage.dashboard import LATENCY_BUCKETS_MS, _Handler, served_totals

        _Handler.reset_served_totals()
        try:
            handler = _Handler.__new__(_Handler)
            handler.client_address = ("127.0.0.1", 8000)
            handler.requestline = "GET /api/targets HTTP/1.1"
            handler._request_id = "r1"
            handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
            handler._request_started = time.perf_counter() - 0.05
            handler.log_request(200, 1024)
            handler._request_started = time.perf_counter() - 20.0
            handler.log_request(200, 1024)
            totals = served_totals()
            buckets = totals["latency_buckets"]
            assert len(buckets) == len(LATENCY_BUCKETS_MS)
            assert sum(buckets) == 2
            assert buckets[0] >= 1  # 50ms lands in the first bound
            assert buckets[3] == 1  # 20s lands in the 60000ms bound
        finally:
            _Handler.reset_served_totals()

    def test_reset_zeroes_every_total(self) -> None:
        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler._client_errors = 7
        _Handler._not_modified = 9
        _Handler.reset_served_totals()
        totals = served_totals()
        assert totals["client_errors"] == 0
        assert totals["not_modified"] == 0

    def test_latency_avg_refuses_fractional_counts(self) -> None:
        """A fractional request count is corrupt, not a denominator.

        ``100.0 / 0.5`` reported twice the total as the mean and ``2.9``
        invented a sample count; integral floats and ints still average.
        """
        from rebrew.coverage.dashboard import _latency_avg_ms

        assert _latency_avg_ms(100.0, 0.5) == 0.0
        assert _latency_avg_ms(100.0, 2.9) == 0.0
        assert _latency_avg_ms(100.0, 4) == 25.0
        assert _latency_avg_ms(100.0, 4.0) == 25.0

    def test_per_route_counters_refuse_corrupt_counts(self) -> None:
        """Bare int() truncated 2.9 to 2 and raised on inf in the snapshot.

        A corrupt/torn per-route entry must read its counters as 0 (like
        ``ops.http._finite_count``), not truncate a fractional count into
        an invented one or crash ``served_totals`` mid-snapshot.
        """
        from rebrew.coverage.dashboard import _finite_count, _Handler, served_totals

        assert _finite_count(2.9) == 0
        assert _finite_count(float("inf")) == 0
        assert _finite_count(True) == 0
        assert _finite_count(-3) == 0
        assert _finite_count(4.0) == 4
        assert _finite_count(7) == 7
        _Handler.reset_served_totals()
        try:
            _Handler._per_route["/unknown"] = {
                "requests": 2.9,
                "server_errors": float("inf"),
                "client_errors": True,
                "latency_ns_total": 0,
                "latency_ms_max": 0.0,
                "slow_requests": "x",
                "latency_samples": 0,
                "unmeasured_latency": 1.5,
            }
            entry = served_totals()["per_route"]["/unknown"]
            assert entry["requests"] == 0
            assert entry["server_errors"] == 0
            assert entry["client_errors"] == 0
            assert entry["slow_requests"] == 0
            assert entry["unmeasured_latency"] == 0
        finally:
            _Handler.reset_served_totals()


class TestSlowRequestLine:
    """A route that starts costing a second has to say so on the stream."""

    @staticmethod
    def _handler(elapsed_s: float) -> Any:
        from rebrew.coverage.dashboard import _Handler

        handler = _Handler.__new__(_Handler)
        handler.client_address = ("127.0.0.1", 8000)
        handler.requestline = "GET /api/summary?target=server_dll HTTP/1.1\x1b"
        handler._request_id = "r51"
        handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
        handler._request_started = time.perf_counter() - elapsed_s
        return handler

    def test_slow_request_is_named_with_its_id(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.coverage.dashboard import _SLOW_REQUEST_MS, _Handler

        monkeypatch.setattr(_Handler, "_requests", 0)
        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            self._handler(_SLOW_REQUEST_MS / 1000.0 + 0.05).log_request(200, 1024)

        assert len(caplog.records) == 1
        message = caplog.records[0].getMessage()
        assert message.startswith("r51 slow request ")
        assert " trace_id=-:" in message
        assert "GET /api/summary" in message
        assert "server_dll" not in message
        assert "\x1b" not in message

    def test_latency_ns_total_rounds_to_nearest(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """int(ms * 1e6) shaved 1ns off 1.005ms samples (float product a
        hair below 1005000ns); the integer-ns accumulation must round."""
        import rebrew.coverage.dashboard as dashboard
        from rebrew.coverage.dashboard import _Handler

        _Handler.reset_served_totals()
        try:
            handler = self._handler(0.0)
            started = handler._request_started
            monkeypatch.setattr(dashboard.time, "perf_counter", lambda: started + 0.001005)
            handler.log_request(200, 1024)
            assert _Handler._latency_ns_total == 1_005_000
        finally:
            _Handler.reset_served_totals()

    def test_snapshot_converts_each_latency_total_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import patch

        from rebrew import telemetry
        from rebrew.coverage.dashboard import _Handler, served_totals

        monkeypatch.setattr(_Handler, "_latency_ns_total", 8_000_000)
        monkeypatch.setattr(
            _Handler,
            "_per_route",
            {
                "/api/summary": {
                    "requests": 2,
                    "latency_ns_total": 8_000_000,
                    "latency_ms_max": 5.0,
                    "server_errors": 0,
                    "client_errors": 0,
                    "slow_requests": 0,
                }
            },
        )
        with patch.object(
            telemetry, "latency_ms_from_ns", wraps=telemetry.latency_ms_from_ns
        ) as convert:
            stats = served_totals()["per_route"]["/api/summary"]
        assert convert.call_count == 2  # One server total and one route total.
        assert stats["latency_ms_total"] == 8.0
        assert stats["latency_ms_avg"] == 4.0

    def test_an_ordinary_request_is_not_reported(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.coverage.dashboard import _Handler

        monkeypatch.setattr(_Handler, "_requests", 0)
        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            self._handler(0.02).log_request(200, 1024)

        assert caplog.records == []

    def test_slow_requests_are_counted_not_just_the_worst(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The worst case alone cannot show a route that degraded everywhere.

        One outlier pins ``slowest_ms`` for the whole run, and a route that
        sits just under the threshold on every request never moves it, so the
        probe needs the count to see either.
        """
        from rebrew.coverage.dashboard import _SLOW_REQUEST_MS, _Handler, served_totals

        _Handler.reset_served_totals()
        try:
            for _ in range(3):
                self._handler(_SLOW_REQUEST_MS / 1000.0 + 0.05).log_request(200, 1024)
            self._handler(0.01).log_request(200, 1024)
            totals = served_totals()
            assert totals["requests"] == 4
            assert totals["slow_requests"] == 3
            assert totals["latency_ms_total"] >= 3 * _SLOW_REQUEST_MS
            assert totals["latency_ms_avg"] >= _SLOW_REQUEST_MS / 2
            # Handler has no ``path`` in this unit harness, so all traffic
            # lands in /unknown and still carries a per-route breakdown.
            unknown = totals["per_route"]["/unknown"]
            assert unknown["requests"] == 4
            assert unknown["slow_requests"] == 3
            assert unknown["latency_ms_max"] >= _SLOW_REQUEST_MS
            assert unknown["latency_ms_avg"] >= _SLOW_REQUEST_MS / 2
        finally:
            _Handler.reset_served_totals()

    def test_reset_zeroes_the_slow_count(self) -> None:
        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler._slow_requests = 4
        _Handler.reset_served_totals()
        assert served_totals()["slow_requests"] == 0

    def test_backwards_or_nonfinite_clock_reads_as_unmeasured(self) -> None:
        """A clock step must not poison lifetime latency totals forever.

        perf_counter going backwards (or a NaN/inf start) made the mean
        negative/NaN and served_totals emit invalid JSON; the ops server
        already drops such samples to 0.0 while counting the request.
        """
        import math

        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler.reset_served_totals()
        try:
            handler = self._handler(0.0)
            handler._request_started = time.perf_counter() + 3600  # backwards step
            handler.log_request(200, 1024)
            handler._request_started = float("nan")
            handler.log_request(200, 1024)
            handler._request_started = float("-inf")
            handler.log_request(200, 1024)
            # Corrupt non-numeric/bool/huge-int starts: subtracting them
            # raised out of the access log, and ``perf_counter() - True``
            # invented a whole-uptime phantom slow sample.
            handler._request_started = True  # type: ignore[assignment]
            handler.log_request(200, 1024)
            handler._request_started = 10**400  # type: ignore[assignment]
            handler.log_request(200, 1024)
            handler._request_started = "x"  # type: ignore[assignment]
            handler.log_request(200, 1024)
            totals = served_totals()
            assert totals["requests"] == 6
            # Per-route counters are ints, not floats that freeze at 2**53.
            assert type(_Handler._per_route["/unknown"]["requests"]) is int
            assert totals["latency_ms_total"] == 0.0
            assert totals["latency_ms_avg"] == 0.0
            assert totals["slowest_ms"] == 0.0
            assert math.isfinite(totals["latency_ms_avg"])
        finally:
            _Handler.reset_served_totals()

    def test_huge_latency_and_corrupt_ns_total_saturate_finite(self) -> None:
        """A finite 1e308ms sample overflows ``round(ms*1e6)`` to inf, and a
        corrupt ns total past float range raises ``OverflowError`` on
        snapshot: both must saturate finite, not crash the health probe."""
        import math
        import sys

        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler.reset_served_totals()
        try:
            handler = self._handler(0.0)
            handler._request_started = time.perf_counter() - 1e305  # 1e308 ms
            handler.log_request(200, 1024)
            totals = served_totals()
            assert totals["requests"] == 1
            assert math.isfinite(totals["latency_ms_total"])
            _Handler._latency_ns_total = 10**400
            _Handler._per_route["/unknown"]["latency_ns_total"] = 10**400
            totals = served_totals()
            assert totals["latency_ms_total"] == sys.float_info.max
            assert totals["per_route"]["/unknown"]["latency_ms_total"] == round(
                sys.float_info.max, 1
            )
            # Negative and bool totals read as unmeasured 0.0.
            _Handler._latency_ns_total = -5_000_000
            _Handler._per_route["/unknown"]["latency_ns_total"] = -5_000_000
            totals = served_totals()
            assert totals["latency_ms_total"] == 0.0
            assert totals["latency_ms_avg"] == 0.0
            assert totals["per_route"]["/unknown"]["latency_ms_total"] == 0.0
            _Handler._per_route["/unknown"]["latency_ns_total"] = True
            totals = served_totals()
            assert totals["per_route"]["/unknown"]["latency_ms_total"] == 0.0
        finally:
            _Handler.reset_served_totals()

    def test_json_body_never_emits_nonfinite_tokens(self) -> None:
        # A corrupt stored measurement reaching _json must read as 0.0,
        # not a bare NaN/Infinity token strict JSON parsers reject.
        import json

        from rebrew.coverage.dashboard import Dashboard

        _, _, body = Dashboard._json(
            200, {"x": float("inf"), "y": [float("nan")], "z": float("-inf")}
        )
        assert json.loads(body, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c))) == {
            "x": 0.0,
            "y": [0.0],
            "z": 0.0,
        }


class TestConnectionTimeoutLine:
    """A dropped connection names its request and reaches the probe.

    ``handle_one_request`` reports a read or write that ran past the idle
    timeout through ``log_error``.  On the default path that prints an INFO
    line with no request id, and the request never reaches ``log_request``, so
    a client that stopped reading mid-response left no trace anywhere: no
    pivotable id, and no total for the probe to read.
    """

    @staticmethod
    def _handler() -> Any:
        from rebrew.coverage.dashboard import _Handler

        handler = _Handler.__new__(_Handler)
        handler.client_address = ("127.0.0.1", 8000)
        handler._request_id = "r77"
        return handler

    def test_timeout_is_a_warning_carrying_its_id(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.coverage.dashboard import _Handler

        monkeypatch.setattr(_Handler, "_timeouts", 0)
        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            self._handler().log_error("Request timed out: %r", TimeoutError("timed out"))

        assert len(caplog.records) == 1
        assert caplog.records[0].levelno == logging.WARNING
        message = caplog.records[0].getMessage()
        assert message.startswith("r77 Request timed out:")
        assert " trace_id=-:" in message
        assert "timed out" in message

    def test_timeout_is_counted_where_the_probe_reads_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No status means no other total sees it, so it needs its own."""
        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler.reset_served_totals()
        self._handler().log_error("Request timed out: %r", TimeoutError("timed out"))
        assert served_totals()["timeouts"] == 1
        assert served_totals()["requests"] == 0
        assert served_totals()["client_errors"] == 0
        _Handler.reset_served_totals()
        assert served_totals()["timeouts"] == 0

    def test_health_reports_the_timeout_total(self, dashboard: Dashboard) -> None:
        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler.reset_served_totals()
        try:
            _Handler._timeouts = 4
            _Handler._slow_requests = 2
            served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
            payload = json.loads(served.handle("GET", "/api/health", {})[2])
            assert payload["timeouts"] == 4
            assert payload["slow_requests"] == 2
        finally:
            _Handler.reset_served_totals()

    def test_busy_refusal_is_counted_where_the_probe_reads_it(self) -> None:
        """A cap refusal never reaches a handler, so exits count it or nobody does."""
        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler.reset_served_totals()
        with _Handler._stats_lock:
            _Handler._busy_refusals += 1
        assert served_totals()["busy_refusals"] == 1
        assert served_totals()["requests"] == 0
        _Handler.reset_served_totals()
        assert served_totals()["busy_refusals"] == 0

    def test_health_reports_the_busy_refusal_total(self, dashboard: Dashboard) -> None:
        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler.reset_served_totals()
        try:
            _Handler._busy_refusals = 3
            served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
            payload = json.loads(served.handle("GET", "/api/health", {})[2])
            assert payload["busy_refusals"] == 3
        finally:
            _Handler.reset_served_totals()


class TestRouteWarningCorrelation:
    """A route's own warning names the request whose response it explains.

    A route can return 200 after clamping a byte count to the section size.
    The request ID connects that response to the warning.
    """

    @staticmethod
    def _dashboard(tmp_path: Path) -> Dashboard:
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "broken",
            """
[[functions]]
va = 4096
name = "func_big"
status = "EXACT"
markerType = "FUNCTION"
size = 64

[sections.".text"]
va = 4096
size = 32
cells = []
""",
        )
        return Dashboard(db_dir, snapshots=True)

    def test_summary_warning_carries_the_request_id(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.coverage.dashboard import _stamp_request

        dashboard = self._dashboard(tmp_path)
        _stamp_request("r52", "GET /api/summary?target=broken HTTP/1.1")
        try:
            with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
                status, _, _ = dashboard.handle("GET", "/api/summary", {"target": ["broken"]})
        finally:
            _stamp_request("-", "")

        assert status == 200
        assert [r.getMessage() for r in caplog.records] == [
            "r52 trace_id=- function_stats for 'broken': matched_bytes is 64, past the 32-byte .text; capping",
            "r52 trace_id=- function_stats for 'broken': covered_bytes is 64, past the 32-byte .text; capping",
        ]

    def test_off_the_server_the_id_is_a_dash(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The CLI reaches the same Dashboard with no request in flight."""
        from rebrew.coverage.dashboard import _stamp_request

        dashboard = self._dashboard(tmp_path)
        _stamp_request("-", "")
        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
            status, _, _ = dashboard.handle("GET", "/api/summary", {"target": ["broken"]})

        assert status == 200
        assert (
            caplog.records[-1].getMessage().startswith("- trace_id=- function_stats for 'broken'")
        )


class TestThreadFaults:
    """socketserver's default handle_error prints an unstampable traceback."""

    @staticmethod
    def _server() -> _DashboardServer:
        # handle_error reports through the module logger and _Handler's
        # counters only, so a server with no bound socket reports just as well.
        return _DashboardServer.__new__(_DashboardServer)

    def test_fault_is_logged_with_the_request_id(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.coverage.dashboard import _Handler, _stamp_request

        monkeypatch.setattr(_Handler, "_server_errors", 0)
        _stamp_request("r42", "GET /api/targets HTTP/1.1\x1b")
        with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
            try:
                raise RuntimeError("boom")
            except RuntimeError:
                self._server().handle_error(None, ("127.0.0.1", 51234))  # type: ignore[arg-type]

        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1
        text = errors[0].getMessage()
        assert text.startswith("r42 unhandled RuntimeError serving ")
        assert " trace_id=-\n" in text
        assert "GET /api/targets" in text
        assert "RuntimeError: boom" in text
        assert _Handler._server_errors == 1

    def test_client_disconnect_is_info_and_not_a_server_error(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.coverage.dashboard import _Handler, _stamp_request

        monkeypatch.setattr(_Handler, "_server_errors", 0)
        _stamp_request("r43", "GET /api/functions HTTP/1.1")
        with caplog.at_level(logging.INFO, logger="rebrew.coverage.dashboard"):
            try:
                raise BrokenPipeError(32, "Broken pipe")
            except BrokenPipeError:
                self._server().handle_error(None, ("127.0.0.1", 51235))  # type: ignore[arg-type]

        assert [r.getMessage() for r in caplog.records] == [
            "r43 client disconnected serving GET /api/functions trace_id=-: BrokenPipeError"
        ]
        assert _Handler._server_errors == 0

    def test_a_peer_that_aborts_is_also_a_disconnect(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A client that closes rather than resets is the same event.

        It raises ``ConnectionAbortedError``, which the reset/broken-pipe pair
        did not match, so it was reported as an unhandled fault with a
        traceback and counted against the 5xx total a probe reads.
        """
        from rebrew.coverage.dashboard import _Handler, _stamp_request

        monkeypatch.setattr(_Handler, "_server_errors", 0)
        _stamp_request("r45", "GET /api/summary HTTP/1.1")
        with caplog.at_level(logging.INFO, logger="rebrew.coverage.dashboard"):
            try:
                raise ConnectionAbortedError(103, "Software caused connection abort")
            except ConnectionAbortedError:
                self._server().handle_error(None, ("127.0.0.1", 51237))  # type: ignore[arg-type]

        assert [r.getMessage() for r in caplog.records] == [
            "r45 client disconnected serving GET /api/summary trace_id=-: ConnectionAbortedError"
        ]
        assert _Handler._server_errors == 0

    def test_a_stalled_write_is_a_timeout_not_a_server_error(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The client stopped reading a body it asked for, so it is the slow one.

        A write that ran past the per-handler timeout raised through here and
        was logged as an unhandled fault with a traceback, counted as a 5xx.
        """
        from rebrew.coverage.dashboard import _Handler, _stamp_request, served_totals

        _Handler.reset_served_totals()
        _stamp_request("r46", "GET /api/globals HTTP/1.1")
        try:
            with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
                try:
                    raise TimeoutError(110, "Connection timed out")
                except TimeoutError:
                    self._server().handle_error(  # type: ignore[arg-type]
                        None, ("127.0.0.1", 51238)
                    )
            assert [r.getMessage() for r in caplog.records] == [
                "r46 client stopped reading serving GET /api/globals trace_id=-: TimeoutError"
            ]
            assert served_totals()["timeouts"] == 1
            assert served_totals()["server_errors"] == 0
        finally:
            _Handler.reset_served_totals()

    def test_request_line_is_stamped_for_the_next_request(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A keep-alive thread must not blame the previous request's line."""
        from io import BytesIO

        from rebrew.coverage.dashboard import _Handler, _stamp_request

        _stamp_request("r44", "GET /api/globals HTTP/1.1")
        handler = _Handler.__new__(_Handler)
        handler.rfile = BytesIO(b"")  # no request: the handler returns at once
        handler.handle_one_request()
        with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
            try:
                raise RuntimeError("boom")
            except RuntimeError:
                self._server().handle_error(None, ("127.0.0.1", 51236))  # type: ignore[arg-type]
        text = caplog.records[-1].getMessage()
        assert text.startswith(f"{handler._request_id} unhandled RuntimeError")
        assert "serving - trace_id=-\n" in text

    def test_fault_on_a_live_connection_names_its_request(
        self, dashboard: Dashboard, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The whole wiring, on a real socket: request line, id, and ERROR level."""
        import http.client
        import threading

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        class _FaultingHandler(_Handler):
            def _respond(self, method: str) -> None:
                super()._respond(method)
                raise RuntimeError("boom after the response")

        server = _DashboardServer(("127.0.0.1", 0), _FaultingHandler)
        server.daemon_threads = True
        _FaultingHandler.dashboard = dashboard
        _FaultingHandler.allowed_hosts = allowed_hosts_for("127.0.0.1", server.server_port)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            with caplog.at_level(logging.ERROR, logger="rebrew.coverage.dashboard"):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                conn.request("GET", "/", headers={"Host": f"127.0.0.1:{server.server_port}"})
                assert conn.getresponse().status == 200
                conn.close()
                # The fault is reported on the handler thread after the response
                # is written, so the log line arrives a moment later.
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not caplog.records:
                    time.sleep(0.02)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
        assert not thread.is_alive()
        errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1
        assert "unhandled RuntimeError" in errors[0]
        assert "serving GET / trace_id=-\n" in errors[0]
        assert "RuntimeError: boom after the response" in errors[0]


class TestRequestSpans:
    """One span per dashboard request, continuing the caller's trace.

    The dashboard is the second long-running server beside ``rebrew ops serve``;
    without a span its log lines carry a correlation id but no trace id, so the
    MELT investigative path breaks at the dashboard.  Mirrors ``test_telemetry``:
    a ``KIND_SERVER`` span named ``<method> <route>``, carrying the request id
    and the response status, failing the span on a 5xx, and exported over
    OTLP/HTTP when ``REBREW_OTLP_ENDPOINT`` is configured.
    """

    TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
    PARENT_ID = "00f067aa0ba902b7"

    @staticmethod
    def _attributes(wire: dict[str, Any]) -> dict[str, Any]:
        return {a["key"]: next(iter(a["value"].values())) for a in wire["attributes"]}

    @staticmethod
    @contextlib.contextmanager
    def _traced_server(
        dashboard: Dashboard, collector: Any, monkeypatch: pytest.MonkeyPatch
    ) -> Generator[int]:
        from rebrew import telemetry
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        stop = telemetry.configure(collector.url, "relumea-rebrew", "1.2.3")
        server = _DashboardServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        monkeypatch.setattr(_Handler, "dashboard", dashboard, raising=False)
        monkeypatch.setattr(
            _Handler, "allowed_hosts", allowed_hosts_for("127.0.0.1", server.server_port)
        )
        serve = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        serve.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            serve.join(timeout=5)
            server.server_close()
            stop()

    def test_request_is_a_span_in_the_callers_trace(
        self, dashboard: Dashboard, collector: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import http.client

        inbound = f"00-{self.TRACE_ID}-{self.PARENT_ID}-01"
        with self._traced_server(dashboard, collector, monkeypatch) as port:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "GET",
                "/api/health",
                headers={"Host": f"127.0.0.1:{port}", "traceparent": inbound},
            )
            response = conn.getresponse()
            assert response.status == 200
            request_id = response.getheader("X-Request-Id") or ""
            response.read()
            conn.close()
            wire = collector.named("GET /api/health")
        assert (wire["traceId"], wire["parentSpanId"], wire["kind"]) == (
            self.TRACE_ID,
            self.PARENT_ID,
            2,
        )
        attributes = self._attributes(wire)
        assert attributes["http.response.status_code"] == "200"
        assert attributes["http.route"] == "/api/health"
        assert attributes["rebrew.request_id"] == request_id
        assert request_id.startswith("r")

    def test_route_failure_is_an_error_span(
        self, empty_dashboard: Dashboard, collector: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import http.client

        with self._traced_server(empty_dashboard, collector, monkeypatch) as port:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/health", headers={"Host": f"127.0.0.1:{port}"})
            response = conn.getresponse()
            assert response.status == 500
            response.read()
            conn.close()
            wire = collector.named("GET /api/health")
        assert wire.get("status") == {"code": 2, "message": "status 500"}
        assert self._attributes(wire)["http.response.status_code"] == "500"

    def test_an_unknown_path_is_not_a_route_label(
        self, dashboard: Dashboard, collector: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import http.client

        with self._traced_server(dashboard, collector, monkeypatch) as port:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/no/such/route", headers={"Host": f"127.0.0.1:{port}"})
            assert conn.getresponse().status == 404
            conn.close()
            wire = collector.named("GET /unknown")
        assert self._attributes(wire)["http.route"] == "/unknown"
        assert self._attributes(wire)["http.response.status_code"] == "404"

    def test_parse_error_is_a_span_not_trace_id_dash(
        self, dashboard: Dashboard, collector: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A malformed request line runs under one span (was trace_id=-, no span)."""
        import socket

        with self._traced_server(dashboard, collector, monkeypatch) as port:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"BADREQUEST\r\n\r\n")
                data = b""
                while chunk := sock.recv(4096):
                    data += chunk
            assert data.startswith(b"HTTP/1.1 400 ")
            wire = collector.named("BADREQUEST /unknown")
            assert collector.spans == {"BADREQUEST /unknown": wire}, list(collector.spans)
        attributes = self._attributes(wire)
        assert attributes["http.route"] == "/unknown"
        assert attributes["http.response.status_code"] == "400"
        assert attributes["rebrew.request_id"].startswith("r")


class TestHealthRoute:
    """The probe must prove the coverage documents are readable, not just that we are up."""

    def test_health_reports_targets(self, dashboard: Dashboard) -> None:
        status, content_type, body = dashboard.handle("GET", "/api/health", {})
        assert status == 200
        assert content_type.startswith("application/json")
        payload = json.loads(body)
        assert payload["status"] == "ok"
        # Secure default: a bare Dashboard withholds the absolute path
        # until the loopback serve path opts in explicitly.
        assert "coverage_source" not in payload
        assert payload["targets"] == len(dashboard.targets())

    def test_health_withholds_the_path_off_loopback(
        self, tmp_path: Path, catalog: FakeCatalog
    ) -> None:
        """A wildcard bind has no auth, so the probe must not hand every LAN
        client the operator's absolute project path."""
        from rebrew.coverage.dashboard import Dashboard

        _write_config(tmp_path, "server_dll")
        write_coverage(tmp_path, tmp_path / "db", target=None, json_output=False)
        dashboard = Dashboard(tmp_path / "db", expose_paths=False, snapshots=True)
        status, _content_type, body = dashboard.handle("GET", "/api/health", {})
        assert status == 200
        payload = json.loads(body)
        assert "coverage_source" not in payload
        assert payload["status"] == "ok"

    def test_health_reports_the_running_totals(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A run that fails queries must not probe "ok" with no error count."""
        from rebrew.coverage.dashboard import Dashboard, _Handler, served_totals

        monkeypatch.setattr(_Handler, "_requests", 12)
        monkeypatch.setattr(_Handler, "_server_errors", 3)
        monkeypatch.setattr(_Handler, "_slowest_ms", 41.26)
        served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
        payload = json.loads(served.handle("GET", "/api/health", {})[2])
        assert payload["requests"] == 12
        assert payload["server_errors"] == 3
        assert payload["slowest_ms"] == 41.3

    def test_health_omits_totals_off_the_server(self, dashboard: Dashboard) -> None:
        """A query-layer Dashboard serves no request, so it has no totals."""
        payload = json.loads(dashboard.handle("GET", "/api/health", {})[2])
        assert "requests" not in payload

    def test_degraded_health_answers_503_not_200(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Probes read the status code: degraded on a 200 routes traffic to a
        server already failing live targets and pages nobody."""
        monkeypatch.setattr(dashboard, "failures", lambda: {"game": "unreadable"})
        status, _, body = dashboard.handle("GET", "/api/health", {})
        assert status == 503
        payload = json.loads(body)
        assert payload["status"] == "degraded"
        assert payload["failures"]

    def test_trace_loss_degrades_health_until_an_export_is_accepted(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failing collector degrades the probe; the lifetime total does not
        keep it degraded once the collector accepts a batch again."""
        import queue
        import threading

        import httpx

        from rebrew import telemetry

        exporter = telemetry._Exporter.__new__(telemetry._Exporter)
        exporter._lock = threading.Lock()
        exporter._client_lock = threading.Lock()
        exporter._export_failed = 0
        exporter._dropped = 0
        exporter._losing = False
        exporter._queue = queue.Queue(1)
        exporter._url = "http://collector.invalid/v1/traces"
        exporter._resource = {}
        monkeypatch.setattr(telemetry, "_exporter", exporter)
        batch = [telemetry.Span("s", telemetry.KIND_INTERNAL, "a" * 32, "b" * 16, "", 0)]

        class _Collector:
            up = False

            def post(self, *_args: object, **_kwargs: object) -> object:
                if not self.up:
                    raise httpx.ConnectError("collector down")
                return httpx.Response(200, request=httpx.Request("POST", exporter._url))

        collector = _Collector()
        exporter._client = collector
        exporter._post(batch)
        status, _, body = dashboard.handle("GET", "/api/health", {})
        assert (status, json.loads(body)["status"]) == (503, "degraded")
        collector.up = True
        exporter._post(batch)
        status, _, body = dashboard.handle("GET", "/api/health", {})
        payload = json.loads(body)
        assert (status, payload["status"], payload["trace_spans_failed"]) == (200, "ok", 1)

    def test_metrics_exposes_the_running_totals_as_prometheus_text(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A scrape alerts on the same totals the health body carries."""
        from rebrew.coverage.dashboard import Dashboard, _Handler, served_totals

        _Handler.reset_served_totals()
        monkeypatch.setattr(_Handler, "_requests", 12)
        monkeypatch.setattr(_Handler, "_server_errors", 3)
        monkeypatch.setattr(_Handler, "_slowest_ms", 41.26)
        served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
        status, content_type, body = served.handle("GET", "/api/metrics", {})
        assert status == 200
        assert content_type.startswith("text/plain")
        assert "rebrew_dashboard_requests_total 12" in body
        assert "rebrew_dashboard_server_errors_total 3" in body
        assert "rebrew_dashboard_latency_ms_max 41.3" in body
        assert "rebrew_dashboard_trace_spans_failed_total" in body
        assert "rebrew_dashboard_trace_spans_queued" in body
        assert "# TYPE rebrew_dashboard_latency histogram" in body
        assert "rebrew_dashboard_latency_count " in body

    def test_metrics_exemplar_names_the_slowest_request_trace(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The +Inf bucket carries the slowest measured request's ids."""
        from rebrew.coverage.dashboard import _Handler, served_totals

        _Handler.reset_served_totals()
        monkeypatch.setattr(_Handler, "_slowest_ms", 41.26)
        monkeypatch.setattr(_Handler, "_slowest_exemplar", ("a" * 32, "b" * 16))
        served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
        status, _content_type, body = served.handle("GET", "/api/metrics", {})
        assert status == 200
        inf_line = next(
            line
            for line in body.splitlines()
            if line.startswith('rebrew_dashboard_latency_bucket{le="+Inf"}')
        )
        assert f'# {{trace_id="{"a" * 32}",span_id="{"b" * 16}"}}' in inf_line

    def test_metrics_404_off_the_server(self, dashboard: Dashboard) -> None:
        """Without wired totals there is nothing truthful to expose."""
        status, _, _ = dashboard.handle("GET", "/api/metrics", {})
        assert status == 404

    def test_health_is_not_an_etag_route(self) -> None:
        """A 304 on the probe would report a stale 'healthy' for unreadable coverage."""
        from rebrew.coverage.dashboard import _ROUTES

        assert "/api/health" not in _ROUTES

    def test_health_carries_no_validator_and_is_not_stored(self, dashboard: Dashboard) -> None:
        """The probe's 200 hands out no ETag and forbids storing the body.

        The route is outside ``_ROUTES``, so the server ignores
        ``If-None-Match`` itself; without the header a client (or a proxy) can
        still replay the validator by hand and read a stored "ok" long after
        the coverage read that produced it stopped working.
        """
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        handler = _Handler.__new__(_Handler)
        handler.path = "/api/health"
        handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
        handler.dashboard = dashboard
        handler.headers = {
            "Host": "127.0.0.1:8000",
            "If-None-Match": dashboard.response_etag(handler.path),
        }
        sent: list[tuple] = []

        class _FakeWFile:
            def write(self, data: bytes) -> int:
                return len(data)

        handler.wfile = _FakeWFile()
        handler.send_response = lambda status: sent.append(("status", status))  # type: ignore[method-assign]
        handler.send_header = lambda name, value: sent.append((name, value))  # type: ignore[method-assign]
        handler.end_headers = lambda: sent.append(("end", None))  # type: ignore[method-assign]

        handler._respond("GET")
        assert [v for k, v in sent if k == "status"] == [200]
        assert not [v for k, v in sent if k == "ETag"]
        assert ("Cache-Control", "no-store") in sent

    def test_health_propagates_a_directory_with_no_document(self, tmp_path: Path) -> None:
        """The probe's read must raise, which _respond turns into 500 database_error.

        A missing directory and a directory whose every document is unreadable
        are the same answer here: nothing to serve.  One unreadable document
        BESIDE readable ones is not -- the loader skips it and the probe
        stays 200.
        """
        from rebrew.coverage.dashboard import Dashboard

        empty = Dashboard(tmp_path / "db", snapshots=True)
        with pytest.raises(CoverageTomlError):
            empty.handle("GET", "/api/health", {})

        db_dir = tmp_path / "mixed"
        _write_document(db_dir, "server_dll")
        (db_dir / "coverage-broken.toml").write_text("not = [toml", encoding="utf-8")
        status, _, body = Dashboard(db_dir, snapshots=True).handle("GET", "/api/health", {})
        assert status == 200
        assert json.loads(body)["targets"] == 1

    def test_health_rejects_writes(self, dashboard: Dashboard) -> None:
        status, _, body = dashboard.handle("POST", "/api/health", {})
        assert status == 405
        assert json.loads(body)["code"] == "method_not_allowed"


class TestKeepAliveTimeout:
    """Idle keep-alive clients must not pin a handler thread forever."""

    def test_idle_connection_is_closed_by_server(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import socket
        import threading
        from http.server import ThreadingHTTPServer

        from rebrew.coverage.dashboard import _KEEPALIVE_IDLE_TIMEOUT_S, _Handler

        assert _Handler.timeout == _KEEPALIVE_IDLE_TIMEOUT_S
        monkeypatch.setattr(_Handler, "timeout", 0.05)
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        serve = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        serve.start()
        try:
            with socket.create_connection(server.server_address[:2], timeout=5) as client:
                # Send nothing: the server must hang up once its idle timeout
                # fires, well before the client's own 5s guard.
                assert client.recv(1) == b""
        finally:
            server.shutdown()
            serve.join(timeout=5)
            server.server_close()


class TestConnectionCap:
    """Each accepted socket costs a thread and a descriptor, so admission is bounded."""

    @staticmethod
    @contextlib.contextmanager
    def _server(
        dashboard: Dashboard, cap: int, monkeypatch: pytest.MonkeyPatch
    ) -> Generator[_DashboardServer]:
        from rebrew.coverage.dashboard import allowed_hosts_for

        server = _DashboardServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        server._max_active_connections = cap
        # monkeypatch, not a plain assignment: _Handler is the production class,
        # and a dashboard from a deleted tmp_path would outlive the test.
        monkeypatch.setattr(_Handler, "dashboard", dashboard, raising=False)
        monkeypatch.setattr(
            _Handler, "allowed_hosts", allowed_hosts_for("127.0.0.1", server.server_port)
        )
        serve = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        serve.start()
        try:
            yield server
        finally:
            server.shutdown()
            serve.join(timeout=5)
            server.server_close()
            assert not serve.is_alive()

    def test_connection_past_the_cap_is_refused_with_the_error_envelope(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A held-open connection must not buy a second thread and a second fd.

        The refusal is a 503, not a bare close: a client that sees the
        connection drop has to guess between "the server died" and "try
        again", while 503 plus ``Retry-After`` says both, in the same error
        envelope every routed failure uses.
        """
        import socket

        monkeypatch.setattr(_Handler, "timeout", 5.0)
        with (
            self._server(dashboard, 1, monkeypatch) as server,
            socket.create_connection(server.server_address[:2], timeout=5) as first,
        ):
            # Say nothing: the first handler thread stays parked in readline,
            # so the cap is spent for as long as the peer holds the socket.
            with socket.create_connection(server.server_address[:2], timeout=5) as second:
                second.settimeout(5.0)
                raw = b""
                while b"\r\n\r\n" not in raw:
                    chunk = second.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                head, _, body = raw.partition(b"\r\n\r\n")
                assert head.startswith(b"HTTP/1.1 503 "), head
                headers = {}
                for line in head.decode("ascii").split("\r\n")[1:]:
                    name, _, value = line.partition(": ")
                    headers[name] = value
                assert headers["Retry-After"] == "1"
                # RFC 9110 IMF-fixdate, English names: the C library's
                # LC_TIME would localize the day/month abbreviations.
                assert re.fullmatch(
                    r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} "
                    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} "
                    r"\d{2}:\d{2}:\d{2} GMT",
                    headers["Date"],
                ), headers["Date"]
                assert headers["Content-Type"] == "application/json; charset=utf-8"
                assert headers["Cache-Control"] == "no-store"
                assert headers["X-Content-Type-Options"] == "nosniff"
                assert headers["X-Request-Id"].startswith("r")
                assert json.loads(body)["code"] == "server_busy"
                assert "1 of 1" in json.loads(body)["error"]
                # The response is complete: the length is the body it sent.
                assert int(headers["Content-Length"]) == len(body)
            # Proves the parked socket gets no reply: a short wait can only let a broken build pass.
            first.settimeout(0.05)
            with pytest.raises(TimeoutError):
                first.recv(1)

    def test_refusing_connection_carries_a_trace_id(
        self,
        dashboard: Dashboard,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An over-cap refusal mints no handler thread, so nothing else opens
        its span: without one its warning reads ``trace_id=-`` and the
        saturation line an operator pages on joins no trace. Twin of the ops
        server's refusal: one ``/unknown`` server span carrying the request id.
        """
        import socket

        _Handler.reset_served_totals()
        with self._server(dashboard, 0, monkeypatch) as server:

            class _FakeSocket(socket.socket):
                def sendall(self, data: bytes) -> None:
                    pass

            with caplog.at_level(logging.WARNING, logger="rebrew.coverage.dashboard"):
                server.process_request(_FakeSocket(), ("127.0.0.1", 0))
            messages = [record.getMessage() for record in caplog.records]
            assert messages
            assert "refusing connection trace_id=" in messages[0]
            assert not messages[0].endswith("trace_id=-")
            assert "trace_id=-:" not in messages[0]

    def test_a_refused_connection_counts_as_a_server_error(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A run that is shedding clients is a run the error total must show.

        The refusal is written without a handler, so it never reaches
        ``log_request``; without the explicit count, ``/api/health`` reported
        a clean run while every client it had was being turned away.
        """
        import socket

        from rebrew.coverage.dashboard import served_totals

        monkeypatch.setattr(_Handler, "timeout", 5.0)
        _Handler.reset_served_totals()
        with self._server(dashboard, 1, monkeypatch) as server:
            assert served_totals()["server_errors"] == 0
            with (
                socket.create_connection(server.server_address[:2], timeout=5),
                socket.create_connection(server.server_address[:2], timeout=5) as second,
            ):
                second.settimeout(5.0)
                while second.recv(4096):
                    pass
            assert served_totals()["server_errors"] == 1
            # The refusal is a request the client made and the server answered,
            # so the volume total has to show it: otherwise a run that turned
            # every client away reported zero requests served.
            assert served_totals()["requests"] == 1

    def test_slot_comes_back_when_the_handler_thread_ends(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import http.client

        with self._server(dashboard, 1, monkeypatch) as server:
            for _ in range(2):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                host = f"127.0.0.1:{server.server_port}"
                conn.request("GET", "/api/health", headers={"Host": host})
                assert conn.getresponse().status == 200
                conn.close()
                # The handler thread ends once the peer closes, not at once.
                deadline = time.monotonic() + 5.0
                while dashboard_module.active_connections() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert dashboard_module.active_connections() == 0

    def test_slot_and_descriptor_come_back_when_the_thread_cannot_start(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A refused thread must not cost the run a slot or a descriptor.

        ``ThreadingMixIn.process_request`` has no cleanup of its own around
        ``t.start()``, and thread pressure is exactly what the cap exists for.
        ``_handle_request_noblock`` closes the accepted socket around this
        call, so both are this server's to account for.
        """
        import socket

        monkeypatch.setattr(_Handler, "timeout", 5.0)
        with self._server(dashboard, 1, monkeypatch) as server:
            shut: list[object] = []
            real_shutdown = server.shutdown_request

            def _record(request: object) -> None:
                shut.append(request)
                real_shutdown(request)

            def _no_threads(self: object, request: object, client_address: object) -> None:
                raise RuntimeError("can't start new thread")

            server.shutdown_request = _record  # type: ignore[method-assign]
            with monkeypatch.context() as inner:
                inner.setattr(
                    "socketserver.ThreadingMixIn.process_request", _no_threads, raising=True
                )
                with socket.create_connection(server.server_address[:2], timeout=5) as conn:
                    deadline = time.monotonic() + 5.0
                    while not shut and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert dashboard_module.active_connections() == 0, (
                        "the refused slot must come back"
                    )
                    assert len(shut) == 1, "the accepted socket must be closed, not leaked"
                    conn.settimeout(2.0)
                    assert conn.recv(4096) == b"", "the peer must see the close"

    def test_health_reports_the_in_flight_connection_gauge(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A probe can only see saturation building if the probe reports it.

        A run at the in-flight cap logs a refusal per connection, which is
        after the fact; without the count in the body a client watching the
        probe has nothing between a quiet run and the first 503.
        """
        import http.client
        import socket

        from rebrew.coverage.dashboard import served_totals

        monkeypatch.setattr(_Handler, "timeout", 5.0)
        served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
        with self._server(served, 4, monkeypatch) as server:
            assert served_totals()["active_connections"] == 0
            with socket.create_connection(server.server_address[:2], timeout=5):
                deadline = time.monotonic() + 5.0
                while served_totals()["active_connections"] != 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert served_totals()["active_connections"] == 1
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                conn.request(
                    "GET", "/api/health", headers={"Host": f"127.0.0.1:{server.server_port}"}
                )
                response = conn.getresponse()
                assert response.status == 200
                # The probe's own connection holds a slot while it answers.
                assert json.loads(response.read())["active_connections"] == 2
                conn.close()
            deadline = time.monotonic() + 5.0
            while served_totals()["active_connections"] and time.monotonic() < deadline:
                time.sleep(0.02)
            assert served_totals()["active_connections"] == 0


class TestResponseFraming:
    """The cold-load response is one segment, with no interpreter banner.

    Headers and body are written separately, so Nagle would hold the body's
    first segment until the header block is acknowledged.  The stdlib
    ``Server`` banner adds 38 bytes to every response against the
    per-response header reserve and names the interpreter patch level.
    """

    def test_nagle_is_disabled(self) -> None:
        from rebrew.coverage.dashboard import _Handler

        assert _Handler.disable_nagle_algorithm is True

    def test_no_server_banner(self, dashboard: Dashboard) -> None:
        import socket
        import threading
        from http.server import ThreadingHTTPServer

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        class Bound(_Handler):
            allowed_hosts: frozenset[str] = frozenset()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Bound)
        server.daemon_threads = True
        Bound.dashboard = dashboard
        Bound.allowed_hosts = allowed_hosts_for("127.0.0.1", server.server_address[1])
        serve = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        serve.start()
        try:
            with socket.create_connection(server.server_address[:2], timeout=5) as client:
                client.sendall(
                    b"GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                    b"Accept-Encoding: gzip\r\nConnection: close\r\n\r\n" % server.server_address[1]
                )
                chunks = []
                while chunk := client.recv(65536):
                    chunks.append(chunk)
        finally:
            server.shutdown()
            serve.join(timeout=5)
            server.server_close()
        head = b"".join(chunks).partition(b"\r\n\r\n")[0].decode()
        assert "Server:" not in head
        assert head.startswith("HTTP/1.1 200 OK")
        assert "Date:" in head


class TestInvisibleControlScrub:
    """API text must not carry bidi or zero-width controls into the DOM."""

    def test_nested_payload_scrubbed(self) -> None:
        from rebrew.coverage.dashboard import _scrub_invisible

        payload = {
            "target": "server\u202e_dll",
            "functions": [["0x1", "sub_A\u202etxt", None, 12, "EXACT", "", None]],
            "total": 1,
        }
        assert _scrub_invisible(payload) == {
            "target": "server_dll",
            "functions": [["0x1", "sub_Atxt", None, 12, "EXACT", "", None]],
            "total": 1,
        }

    def test_lone_surrogate_becomes_replacement_char(self) -> None:
        # A surrogateescape byte from a binary name: msgspec refuses it,
        # so the scrub replaces it (U+FFFD) like cli._json_safe instead
        # of the whole _json answer raising UnicodeEncodeError.
        import msgspec

        from rebrew.coverage.dashboard import _scrub_invisible

        assert _scrub_invisible({"bad\udcff": "bad\udcff"}) == {"bad\ufffd": "bad\ufffd"}
        status, _, body = Dashboard._json(200, {"name": "bad\udcff"})
        assert status == 200
        assert msgspec.json.decode(body.encode("utf-8")) == {"name": "bad\ufffd"}

    def test_api_response_is_scrubbed(self, dashboard: Dashboard) -> None:
        import json
        from urllib.parse import parse_qs

        from rebrew.utils import _BIDI_FORMAT_CHARS

        _, _, body = dashboard.handle(
            "GET", "/api/functions", parse_qs("target=server_dll&limit=1")
        )
        assert not _BIDI_FORMAT_CHARS.intersection(body)
        assert json.loads(body)["functions"]

    def test_bootstrap_scrubs_once(
        self, dashboard: Dashboard, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(dashboard, "failures", lambda: {"bad\u202e": "un\u200breadable"})
        direct = dashboard.bootstrap()
        scrub = dashboard_module._scrub_invisible
        passes = 0

        def count_bootstrap(value: Any) -> Any:
            nonlocal passes
            if isinstance(value, dict) and "summary" in value and "targets" in value:
                passes += 1
            return scrub(value)

        monkeypatch.setattr(dashboard_module, "_scrub_invisible", count_bootstrap)
        status, _, body = dashboard.handle("GET", "/api/bootstrap", {})
        assert status == 200
        assert passes == 1
        # bootstrap() scrubs only failures now; the route scrubs the rest.
        # Compare against the fully-scrubbed direct payload.
        assert body == json.dumps(scrub(direct), separators=(",", ":"))
        assert direct["failures"] == {"bad": "unreadable"}


_SPEC = Path(__file__).resolve().parents[1] / "docs" / "dashboard-api.yaml"


@cache
def _spec() -> dict:
    """The parsed spec, once per process (a YAML parse cost ~0.6 G per call); callers only read it."""
    import yaml

    return yaml.safe_load(_SPEC.read_text(encoding="utf-8"))


@cache
def _dashboard_source() -> str:
    """``coverage/dashboard.py`` body; the error-code gate reads it once."""
    from rebrew.coverage import dashboard

    return Path(dashboard.__file__).read_text(encoding="utf-8")


@cache
def _coverage_doc() -> str:
    """``COVERAGE_DOCUMENT.md`` body; endpoint-table gates re-read it."""
    return (Path(__file__).resolve().parents[1] / "docs" / "COVERAGE_DOCUMENT.md").read_text(
        encoding="utf-8"
    )


class TestOpenApiSpec:
    """The published contract is checked against the code, not trusted."""

    def test_spec_lists_exactly_the_served_routes(self) -> None:
        from rebrew.coverage.dashboard import _KNOWN_ROUTES

        assert set(_spec()["paths"]) == set(_KNOWN_ROUTES)

    def test_no_schema_key_has_a_null_value(self) -> None:
        """A comma inside a flow-mapping ``description:`` splits it into a
        sibling key with a ``None`` value, so codegen clients lose the text
        and gain schema keys the spec never declares.  No served schema
        carries one."""
        nulls: list[str] = []

        def walk(node: object, path: str) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if value is None and key != "nullable":
                        nulls.append(f"{path}/{key}")
                    walk(value, f"{path}/{key}")
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, f"{path}[{index}]")

        walk(_spec()["components"]["schemas"], "schemas")
        assert nulls == []

    def test_every_route_is_get_and_head_only(self) -> None:
        for path, item in _spec()["paths"].items():
            assert set(item) == {"get", "head"}, path
            # A HEAD response carries the same headers as its GET, so the
            # documented statuses and parameters must match.
            assert set(item["get"]["responses"]) == set(item["head"]["responses"]), path
            assert item["get"].get("parameters") == item["head"].get("parameters"), path

    def test_status_vocabulary_matches(self) -> None:
        """The documented filter set is the coverage status vocabulary, so a
        status the summary renders as a card can always be filtered on."""
        from rebrew.workspace.status import COVERAGE_DB_STATUSES

        declared = _spec()["components"]["schemas"]["FilterStatus"]["enum"]
        assert sorted(declared) == sorted(COVERAGE_DB_STATUSES)

    def test_documented_status_alias_is_the_one_the_route_accepts(self) -> None:
        """A legacy spelling the route folds in has to be in the schema.

        The enum is the coverage status vocabulary, so the alias is declared
        beside it.  A client generated from a schema that omits it can neither
        send the value nor recognise it as valid, and a client that does send
        it gets 200 while its own validator says the request was impossible.
        """
        from rebrew.metadata.functions import canonical_status

        schema = _spec()["components"]["parameters"]["Status"]["schema"]
        branches = [ref["$ref"].rsplit("/", 1)[-1] for ref in schema["anyOf"]]
        assert branches == ["FilterStatus", "StatusAlias"]
        alias = _spec()["components"]["schemas"]["StatusAlias"]["const"]
        assert alias == "NEAR_MATCH"
        # The declared alias is exactly the fold the route applies: an accepted
        # value that lands inside the vocabulary, not a second spelling of its own.
        assert canonical_status(alias) in _spec()["components"]["schemas"]["FilterStatus"]["enum"]
        assert alias not in _spec()["components"]["schemas"]["FilterStatus"]["enum"]

    def test_cache_busted_assets_declare_the_buster(self) -> None:
        """Every asset served ``immutable`` at a ``?v=`` URL declares ``v``.

        The hashed assets are the only routes whose ``Cache-Control`` depends
        on a query parameter, and a client that cannot send the value the shell
        links pays a revalidation on every load while believing it holds a
        pinned URL.  The version constants are the server's, so an asset that
        gains a hashed URL without a spec entry fails here.
        """
        from rebrew.coverage.dashboard import (
            APP_JS_VERSION,
            CACHE_IMMUTABLE,
            SOCIAL_VERSION,
            _success_cache_control,
        )

        spec = _spec()
        for path, version in (
            ("/app.js", APP_JS_VERSION),
            ("/views.js", VIEWS_JS_VERSION),
            ("/favicon.svg", FAVICON_VERSION),
            ("/og.svg", SOCIAL_VERSION),
        ):
            assert _success_cache_control(path, {"v": [version]}) == CACHE_IMMUTABLE, path
            for method in ("get", "head"):
                parameters = spec["paths"][path][method]["parameters"]
                assert [p["$ref"].rsplit("/", 1)[-1] for p in parameters] == ["CacheBuster"], (
                    path,
                    method,
                )
            assert "immutable" in spec["paths"][path]["get"]["description"], path

    def test_views_js_declares_timed_responses_and_json_406(self) -> None:
        """`/views.js` is timed like the API routes.

        The handler sends ``Server-Timing`` on every 200, entry assets
        included; declaring the untimed ``ScriptOk``/``AssetHeadOk`` hid a
        header every generated client then dropped.  The GET 406 carries the
        JSON ``not_acceptable`` body like every sibling GET, not the bodyless
        HEAD refusal.
        """
        spec = _spec()
        views = spec["paths"]["/views.js"]
        responses = spec["components"]["responses"]
        assert views["get"]["responses"]["406"] == {"$ref": "#/components/responses/NotAcceptable"}
        for method in ("get", "head"):
            ok = views[method]["responses"]["200"]
            name = ok["$ref"].rsplit("/", 1)[-1]
            declared = responses.get(name, ok)
            assert "Server-Timing" in declared.get("headers", {}), (method, name)

    def test_every_200_declares_server_timing(self) -> None:
        """Every 200 response component declares ``Server-Timing``.

        The handler sends it on every 200, entry assets included, and
        omits it on every error and on 304.  A component that omits it
        hides a header every generated client then drops; one that
        declares it on an error promises a header the server never sends.
        """
        spec = _spec()
        responses = spec["components"]["responses"]

        def declared_headers(response: dict[str, Any]) -> dict[str, Any]:
            if "$ref" in response:
                return responses[response["$ref"].rsplit("/", 1)[-1]].get("headers", {})
            return response.get("headers", {})

        for path_item in spec["paths"].values():
            for operation in path_item.values():
                assert "Server-Timing" in declared_headers(operation["responses"]["200"])

    def test_health_degraded_declares_no_server_timing(self) -> None:
        spec = _spec()
        responses = spec["components"]["responses"]
        assert "Server-Timing" not in responses["HealthDegraded"]["headers"]
        assert spec["paths"]["/api/health"]["get"]["responses"]["503"] == {
            "$ref": "#/components/responses/HealthDegraded"
        }
        assert spec["paths"]["/api/health"]["head"]["responses"]["503"] == {
            "$ref": "#/components/responses/HealthDegraded"
        }

    def test_error_codes_are_all_reachable(self) -> None:
        """A documented code the server can never emit is a lie to branch on.

        Every declared code must be emitted through ``_error`` (or the
        pre-routing http.server fallback), not merely mentioned in a
        string somewhere: ``"code": "server_busy"`` in prose would pass a
        source-text check while no route ever returns it.
        """
        from rebrew.coverage import dashboard

        from_http = set(dashboard._HTTP_ERROR_CODES.values()) | {"request_error", "server_busy"}
        source = _dashboard_source()
        # Codes passed as the code argument to _error(...), plus the
        # http.server fallback table above. A bare ``"<code>"`` literal
        # elsewhere (a comment, the info description) does not count.
        emitted = set(re.findall(r'_error\([^,]+,\s*"([a-z_]+)"', source)) | from_http
        declared = _spec()["components"]["schemas"]["ErrorCode"]["enum"]
        for code in declared:
            assert code in emitted, code

    def test_history_timestamp_column_declares_only_what_the_server_serves(
        self, tmp_path: Path
    ) -> None:
        """``changed_at`` is a plain string column, like every other text one.

        The writer always records an RFC 3339 instant, and the writer's own
        test pins the shape of what it writes.  A hand-edited document can
        record none, and the row is then served as ``""`` rather than a
        fabricated time, so the schema declares neither ``format: date-time``
        nor a minimum length: a constraint the server can break is one a
        generated client's own validator rejects the response on.
        """
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "t",
            """
[[functions]]
va = 4096
name = "f_one"
symbol = "sym_one"
status = "EXACT"
markerType = "FUNCTION"
size = 16
module = "MOD"

[[history]]
va = 4096
old_status = "WIP"
new_status = "EXACT"
""",
        )
        row = Dashboard(db_dir, snapshots=True).history("t")["history"][0]
        assert row[4] == ""

        column = _spec()["components"]["schemas"]["History"]["allOf"][1]["properties"]["history"][
            "items"
        ]["prefixItems"][4]
        assert column["type"] == "string"
        assert "format" not in column
        assert "minLength" not in column

    def test_documented_envelope_fields_match_the_query_layer(self, dashboard: Dashboard) -> None:
        """The fields a schema declares are the fields the server populates."""
        schemas = _spec()["components"]["schemas"]
        for path, schema_name, payload in (
            ("/api/functions", "Functions", dashboard.functions("server_dll")),
            ("/api/sections", "Sections", dashboard.sections("server_dll")),
            ("/api/globals", "Globals", dashboard.globals("server_dll")),
            ("/api/history", "History", dashboard.history("server_dll")),
        ):
            declared = set(schemas[schema_name]["allOf"][1]["properties"])
            meta = set(schemas["ListMeta"]["properties"])
            assert declared | meta == set(payload), path
            assert declared <= set(payload), path

    def test_documented_health_envelope_matches(self, dashboard: Dashboard) -> None:
        """The probe's running totals are part of its body, so the schema must
        declare them: a field the server sends and the schema omits is
        invisible to a generated client, which then cannot read the error
        rate the totals exist to report.

        Equality holds only for the unconditional fields.  ``coverage_dir`` is
        declared but optional, since a non-loopback bind withholds it; see
        :meth:`test_health_coverage_dir_is_optional_and_withheld_off_loopback`.
        """
        from rebrew.coverage.dashboard import served_totals

        schemas = _spec()["components"]["schemas"]
        served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
        status, _, body = served.handle("GET", "/api/health", {})
        assert status == 200
        payload = json.loads(body)
        assert set(payload) <= set(schemas["Health"]["properties"])
        assert set(schemas["Health"]["required"]) <= set(payload)

    def test_health_coverage_dir_is_optional_and_withheld_off_loopback(
        self, dashboard: Dashboard
    ) -> None:
        """``coverage_dir`` is the one probe field a bind can withhold.

        A non-loopback ``--host`` serves the probe without it, so declaring it
        required would fail a generated client's own validator on exactly the
        deployments that most need a probe (a LAN analyst box), while removing
        it from ``properties`` would hide it from a client that reads it.  It
        stays declared and optional, and every other required field is present
        either way.
        """
        from rebrew.coverage.dashboard import served_totals

        schemas = _spec()["components"]["schemas"]
        health = schemas["Health"]
        assert "coverage_source" in health["properties"]
        assert "coverage_source" not in health["required"]

        for expose_paths in (True, False):
            served = Dashboard(
                dashboard.source, served=served_totals, expose_paths=expose_paths, snapshots=True
            )
            status, _, body = served.handle("GET", "/api/health", {})
            assert status == 200
            payload = json.loads(body)
            assert set(health["required"]) <= set(payload), expose_paths
            assert set(payload) <= set(health["properties"]), expose_paths
            assert ("coverage_source" in payload) is expose_paths

    def test_human_summary_names_the_served_health_keys(self, dashboard: Dashboard) -> None:
        """``COVERAGE_DOCUMENT.md``'s endpoint table restates the probe body.

        The table is the page a reader reaches before the OpenAPI file, so a key
        it names that the server stopped sending sends them looking for the old
        ``db`` spelling forever.  The row has to name every key the probe
        answers with, so the loopback body, which is the widest one, is the
        reference.
        """
        from rebrew.coverage.dashboard import served_totals

        doc = _coverage_doc()
        row = next(
            line for line in doc.splitlines() if line.startswith("| `GET`, `HEAD` | `/api/health`")
        )
        served = Dashboard(dashboard.source, served=served_totals, snapshots=True)
        payload = json.loads(served.handle("GET", "/api/health", {})[2])
        for key in payload:
            assert f'"{key}"' in row, key
        assert '"db"' not in row

    def test_documented_byte_counts_match_the_validated_ones(self) -> None:
        """The summary response schema describes every byte count the handler validates."""
        from rebrew.coverage import dashboard as module

        description = _spec()["components"]["schemas"]["Summary"]["properties"]["function_stats"][
            "description"
        ]
        for name in module._FUNCTION_STAT_BYTE_COUNTS:
            assert name in description, name

    def test_every_route_declares_the_cross_cutting_statuses(self) -> None:
        """A status the server can answer on any route is documented on any
        route.  A client generated from a spec that omits one has no branch
        for it and treats the response as an unlisted failure.
        """
        from rebrew.coverage.dashboard import _UNCACHEABLE_ROUTES

        spec = _spec()
        for path, item in spec["paths"].items():
            for method in ("get", "head"):
                responses = item[method]["responses"]
                uncacheable = path in _UNCACHEABLE_ROUTES
                assert ("304" in responses) is not uncacheable, (path, method)
                for status in ("403", "405", "406", "500", "503"):
                    assert status in responses, (path, method, status)
        # The 405 documents the methods it refuses by; a client that cannot
        # read the Allow header has no way to know which verb to use.
        allow = spec["components"]["responses"]["MethodNotAllowed"]["headers"]
        assert "Allow" in allow

    def test_every_error_response_declares_the_headers_the_server_sends(
        self, dashboard: Dashboard
    ) -> None:
        """A rejection is the response a client most wants to correlate.

        ``send_response`` stamps ``X-Request-Id`` on every status and the
        hardening set rides ``Cache-Control: no-store`` on every error, so a
        caller holding a 400 or a 500 hands the operator one token instead of
        guessing at a timestamp.  A response component that declares neither
        documents a wire the server never writes, and a generated client
        cannot read the id off the failure it needs to quote.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        for name in ("MissingTarget", "InvalidRequest", "UnknownTarget", "DatabaseError"):
            headers = _spec()["components"]["responses"][name]["headers"]
            assert "X-Request-Id" in headers, name
            assert "Cache-Control" in headers, name

        # The same two headers on the wire, for the two statuses a client can
        # provoke without a fault injected into a route.
        for path in ("/api/summary", "/api/nope"):
            handler = _Handler.__new__(_Handler)
            handler.rfile = BytesIO(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n".encode())
            handler.wfile = BytesIO()
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.log_message = Mock()
            handler.handle()
            headers = handler.wfile.getvalue().split(b"\r\n\r\n", 1)[0]
            assert b"Cache-Control: no-store\r\n" in headers, path
            assert b"X-Request-Id: r" in headers, path

    def test_pre_routing_rejections_are_named_and_close_the_connection(
        self, dashboard: Dashboard
    ) -> None:
        """A request http.server rejects never reaches a route, so no path in
        the spec can declare its status: the `info` block states them, and a
        code it omits is one a client cannot branch on.

        The connection closes with them, because the unread remainder of a
        request the server could not parse is not the start of a next one.
        """
        from io import BytesIO
        from unittest.mock import Mock

        from rebrew.coverage import dashboard as module
        from rebrew.coverage.dashboard import _Handler, allowed_hosts_for

        description = _spec()["info"]["description"]
        for code in (*module._HTTP_ERROR_CODES.values(), "request_error"):
            assert f"`{code}`" in description, code

        for request_line, status, code in (
            (
                b"GET / HTTP/9.9\r\nHost: 127.0.0.1:8000\r\n\r\n",
                b"505 ",
                "http_version_not_supported",
            ),
            (b"not a request line at all\r\n\r\n", b"400 ", "bad_request"),
        ):
            handler = _Handler.__new__(_Handler)
            handler.rfile = BytesIO(request_line)
            handler.wfile = BytesIO()
            handler.allowed_hosts = allowed_hosts_for("127.0.0.1", 8000)
            handler.dashboard = dashboard
            handler.log_message = Mock()
            handler.handle_one_request()
            raw = handler.wfile.getvalue()
            headers, body = raw.split(b"\r\n\r\n", 1)
            assert headers.startswith(b"HTTP/1.1 " + status), code
            assert b"Connection: close\r\n" in headers, code
            assert json.loads(body)["code"] == code
            # A handler left open would read the leftover bytes as a request.
            assert handler.close_connection is True

    def test_documented_cols_match_the_row_layout(self, dashboard: Dashboard) -> None:
        from rebrew.coverage import dashboard as module

        schemas = _spec()["components"]["schemas"]
        for schema_name, key, cols in (
            ("Functions", "functions", module._FUNCTION_COLS),
            ("Sections", "sections", module._SECTION_COLS),
            ("Globals", "globals", module._GLOBAL_COLS),
            ("History", "history", module._HISTORY_COLS),
        ):
            body = schemas[schema_name]["allOf"][1]["properties"]
            assert tuple(body["cols"]["const"]) == cols
            row = body[key]["items"]
            assert row["minItems"] == row["maxItems"] == len(cols)

    def test_served_rows_hold_no_null_in_a_column_the_schema_forbids(self, tmp_path: Path) -> None:
        """A column declared plain ``string``/``integer`` is never sent as null.

        The reverse of the null-check contract: a row that answers ``null``
        where the schema allows only a scalar fails a generated client's
        validator, and a schema that admits ``null`` for a ``NOT NULL`` column
        makes one null-check every reader has to write for nothing.

        The document is hand-written so every one of the four lists is
        non-empty: an empty list would pass the check without reading a row.
        """
        schemas = _spec()["components"]["schemas"]
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "t",
            """
[[functions]]
va = 4096
name = "func_a"
status = "EXACT"
markerType = "FUNCTION"
size = 16
module = "MOD"
files = ["a.c"]

[[globals]]
va = 4096
name = "g_flag"
decl = "int g_flag;"
size = 4
module = "MOD"

[[history]]
va = 4096
old_status = "STUB"
new_status = "EXACT"
changed_at = "2026-01-01T00:00:00Z"

[sections.".text"]
va = 4096
size = 16
cells = []
""",
        )
        dashboard = Dashboard(db_dir, snapshots=True)
        for schema_name, key, payload in (
            ("Functions", "functions", dashboard.functions("t")),
            ("Sections", "sections", dashboard.sections("t")),
            ("Globals", "globals", dashboard.globals("t")),
            ("History", "history", dashboard.history("t")),
        ):
            cols = schemas[schema_name]["allOf"][1]["properties"]["cols"]["const"]
            declared = schemas[schema_name]["allOf"][1]["properties"][key]["items"]["prefixItems"]
            assert payload[key], schema_name
            for row in payload[key]:
                for col, cell, schema in zip(cols, row, declared, strict=True):
                    if isinstance(schema.get("type"), list):
                        continue  # declared nullable
                    assert cell is not None, (schema_name, col, row)

    def test_bootstrap_and_targets_envelopes_match(self, dashboard: Dashboard) -> None:
        schemas = _spec()["components"]["schemas"]
        _, _, body = dashboard.handle("GET", "/api/bootstrap", {})
        payload = json.loads(body)
        assert set(schemas["Bootstrap"]["properties"]) - {"failures"} == set(payload)
        _, _, body = dashboard.handle("GET", "/api/targets", {})
        assert set(schemas["Targets"]["properties"]) - {"failures"} == set(json.loads(body))

    def test_documented_module_spelling_is_the_one_the_route_compares(self, tmp_path: Path) -> None:
        """The `module` filter folds to the stored spelling, and the spec says so.

        Both sides of the comparison go through ``preset_module_key`` (NFC, then
        upper), so ``?module=server`` selects the ``SERVER`` rows.  A spec that
        documented the value "as stored" would promise an exact match and hand
        a client a hand-typed lower-case name that silently returns nothing,
        which reads as "this target has no rows in that module".
        """
        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "t",
            """
[[functions]]
va = 4096
name = "f_one"
symbol = "sym_one"
status = "EXACT"
markerType = "FUNCTION"
size = 16
module = "SERVER"

[[globals]]
va = 4096
name = "g_one"
decl = "int g_one"
size = 4
module = "SERVER"
""",
        )
        served = Dashboard(db_dir, snapshots=True)
        for path in ("/api/functions", "/api/globals"):
            for spelling in ("SERVER", "server", "Server"):
                status, _, body = served.handle(
                    "GET", path, {"target": ["t"], "module": [spelling]}
                )
                assert status == 200, (path, spelling)
                assert json.loads(body)["total"] == 1, (path, spelling)

        description = _spec()["components"]["parameters"]["Module"]["description"]
        assert "preset_module_key" in description

    def test_every_ref_resolves(self) -> None:
        """A dangling `$ref` makes the spec unusable for a generated client.

        Nothing else in this class resolves the pointers, so a renamed
        response or schema would pass every check here and fail only in the
        consumer's code generator.
        """
        spec = _spec()

        def resolve(ref: str) -> object:
            node: object = spec
            for part in ref.removeprefix("#/").split("/"):
                assert isinstance(node, dict), ref
                assert part in node, ref
                node = node[part]
            return node

        def walk(node: object) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "$ref":
                        assert isinstance(value, str) and value.startswith("#/"), value
                        resolve(value)
                    else:
                        walk(value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        # Count the refs the spec carries: an empty spec (or a walk that
        # stops descending) resolved nothing and would pass vacuously.
        refs: list[str] = []

        def collect(node: object) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "$ref" and isinstance(value, str):
                        refs.append(value)
                    collect(value)
            elif isinstance(node, list):
                for item in node:
                    collect(item)

        collect(spec)
        assert refs, "no $ref found in the spec; the resolve walk above was vacuous"
        walk(spec)

    def test_query_folding_is_documented_as_casefold_not_ascii(self, dashboard: Dashboard) -> None:
        """``_fold`` is Unicode ``casefold``; the spec once said ASCII-only.

        A client that ASCII-folds its ``q`` term never sends ``café`` for
        ``CAFÉ`` and reports "no rows" for rows the server would have
        matched.  The description has to name the fold the code applies.
        """
        from rebrew.coverage.dashboard import _fold

        assert _fold("CAFÉ") == _fold("café") == "café"
        assert _fold("STRASSE") == _fold("straße") == "strasse"
        description = _spec()["components"]["parameters"]["Query"]["description"]
        assert "ASCII-only" not in description
        assert "casefold" in description

    def test_unpaged_routes_document_limit_as_ignored(self, dashboard: Dashboard) -> None:
        """``/api/targets`` ignores ``limit``; ``/api/sections`` refuses it.

        Neither route pages, so the spec must not promise a parameter it
        does not declare. ``/api/targets`` is not target-scoped and ignores
        a sent ``limit``, reporting the row count. ``/api/sections`` is
        target-scoped, so like the paged list routes it answers 400
        ``invalid_status`` for a parameter outside its ``target``-only
        vocabulary, which the operation documents.
        """
        spec = _spec()
        for path in ("/api/targets", "/api/sections"):
            for method in ("get", "head"):
                names = [
                    p["$ref"].rsplit("/", 1)[-1]
                    for p in spec["paths"][path][method].get("parameters", [])
                ]
                assert "Limit" not in names and "Offset" not in names, (path, method)
        assert "ignored" in spec["paths"]["/api/targets"]["get"]["description"]
        assert "invalid_status" in spec["paths"]["/api/sections"]["get"]["description"]
        for path, query in (
            ("/api/targets", {"limit": ["1"]}),
            ("/api/sections", {"target": ["server_dll"], "limit": ["1"]}),
        ):
            status, _, body = dashboard.handle("GET", path, query)
            if path == "/api/targets":
                assert status == 200, path
            else:
                assert status == 400, path
                assert json.loads(body)["code"] == "invalid_status", path

    def test_function_stats_declares_no_extra_keys(self) -> None:
        """``function_stats`` sends exactly its six keys.

        ``additionalProperties: true`` beside "exactly these" prose let a
        generated client accept a seventh key this server never sends,
        hiding a server-side schema change until a reader dropped a field.
        """
        stats = _spec()["components"]["schemas"]["Summary"]["properties"]["function_stats"]
        assert stats["additionalProperties"] is False
        assert set(stats["properties"]) == set(stats["required"])

    def test_every_route_declares_a_500(self) -> None:
        """Every route declares a GET error envelope and a bodyless HEAD 500."""
        responses = _spec()["components"]["responses"]
        for path, item in _spec()["paths"].items():
            get = item["get"]["responses"]["500"]["$ref"].rsplit("/", 1)[-1]
            head = item["head"]["responses"]["500"]["$ref"].rsplit("/", 1)[-1]
            assert (
                responses[get]["content"]["application/json"]["schema"]["$ref"]
                == "#/components/schemas/Error"
            ), path
            assert "content" not in responses[head], path
            assert responses[get]["headers"] == responses[head]["headers"], path

    def test_documented_4xx_name_every_code_the_route_answers(self, dashboard: Dashboard) -> None:
        """A status the server answers two ways must document both codes.

        ``/api/functions`` answers 400 for a missing ``target`` and for a
        ``status`` outside the vocabulary, and every route answers 404 both
        for an unknown target and (on an unserved path) with ``not_found``.
        A generated client reads the published description, not the handler,
        so a code missing from it is a branch with no documented meaning.
        """
        spec = _spec()
        responses = spec["components"]["responses"]

        def documented(path: str, status: int) -> str:
            ref = spec["paths"][path]["get"]["responses"][str(status)]["$ref"]
            return str(responses[ref.rsplit("/", 1)[-1]]["description"])

        for path, query, status, code in (
            ("/api/functions", {}, 400, "missing_target"),
            (
                "/api/functions",
                {"target": ["server_dll"], "status": ["NOPE"]},
                400,
                "invalid_status",
            ),
            ("/api/globals", {}, 400, "missing_target"),
            (
                "/api/globals",
                {"target": ["server_dll"], "modul": ["SERVER"]},
                400,
                "invalid_status",
            ),
            ("/api/globals", {"target": ["nope"]}, 404, "unknown_target"),
            ("/api/history", {"target": ["server_dll"], "limti": ["10"]}, 400, "invalid_status"),
            (
                "/api/summary",
                {"target": ["server_dll"], "limti": ["10"]},
                400,
                "invalid_status",
            ),
            (
                "/api/sections",
                {"target": ["server_dll"], "bogus": ["1"]},
                400,
                "invalid_status",
            ),
        ):
            answered, _, body = dashboard.handle("GET", path, query)
            assert answered == status, path
            assert json.loads(body)["code"] == code, path
            assert code in documented(path, status), (path, code)
        # Every route that declares a 404 also answers 404 `not_found` on an
        # unserved path, so its description has to carry both codes.  A route
        # left out of this list is a route whose 404 description can lose the
        # `not_found` mention without anything here noticing.
        for path in (
            "/api/summary",
            "/api/functions",
            "/api/sections",
            "/api/globals",
            "/api/history",
        ):
            assert "404" in spec["paths"][path]["get"]["responses"], path
            assert "not_found" in documented(path, 404), path
            answered, _, body = dashboard.handle("GET", path, {"target": ["nope"]})
            assert (answered, json.loads(body)["code"]) == (404, "unknown_target"), path
        # `/api/metrics` is the one path whose 404 is never `unknown_target`:
        # it takes no `target`, and without server totals it answers
        # `not_found`.  Its declared response must name that code, or a
        # generated client branches on a code this route never sends.
        assert "not_found" in documented("/api/metrics", 404)
        assert "unknown_target" not in documented("/api/metrics", 404)
        answered, _, body = dashboard.handle("GET", "/api/metrics", {})
        assert (answered, json.loads(body)["code"]) == (404, "not_found")

    def test_va_pattern_accepts_a_64_bit_address(self, tmp_path: Path) -> None:
        """A `va` past 32 bits serializes to more than eight hex digits.

        The query layer pads to eight with ``:08x``, which is a minimum and
        not a width, and ``VA_MAX`` is the int64 range.  A pattern pinned to
        exactly eight digits would reject a perfectly valid response from a
        64-bit target and break a generated client's validator.
        """
        import re

        db_dir = tmp_path / "db"
        _write_document(
            db_dir,
            "t",
            """
[[functions]]
va = 5368713216
name = "func_high"
status = "EXACT"
markerType = "FUNCTION"
size = 16
""",
        )
        dashboard = Dashboard(db_dir, snapshots=True)
        pattern = re.compile(_spec()["components"]["schemas"]["Va"]["pattern"])
        rows = dashboard.functions("t")["functions"]
        # The literal survived the round trip through the document and the wire.
        rendered = {row[1]: row[0] for row in rows}["func_high"]
        assert rendered == "0x140001000"
        assert pattern.fullmatch(rendered), rendered
        # The 32-bit rows the dashboard actually serves still match, and the
        # zero address is one of them rather than a "no address" sentinel: a
        # client generated against a pattern that admits `???` writes a branch
        # for a value no route can send, and misses that a row with nothing
        # stored still reports an address.
        assert pattern.fullmatch("0x10001000")
        assert pattern.fullmatch("0x00000000")
        assert not pattern.fullmatch("???")


@cache
def _cli_dashboard_section() -> str:
    """The `rebrew coverage serve` section of ``CLI.md``, from its heading to the next one."""
    text = cli_reference_text()
    start = text.index("### `rebrew coverage serve`")
    end = text.index("\n## ", start)
    return text[start:end]


class TestHumanReadableContract:
    """The prose pages restate the contract, so they are pinned to the code.

    ``dashboard-api.yaml`` is machine-checked above; these two pages are what
    a reader actually opens, and a sentence there that names two assets when
    the server hashes three is the same drift a generated client would catch,
    one page later.
    """

    def test_cli_page_names_every_served_path(self, dashboard: Dashboard) -> None:
        """A path the server serves is on the page that lists them.

        The endpoint list is prose, so a route added to ``_KNOWN_ROUTES`` and
        to the spec can be missing from ``CLI.md`` without either failing: the
        reader is left looking for a 404 they cannot cause.
        """
        section = _cli_dashboard_section()
        for path in dashboard_module._KNOWN_ROUTES:
            assert path in section, path

    def test_help_names_every_served_path(self) -> None:
        """A path the server serves is in ``rebrew coverage serve --help``.

        The epilog is a third copy of the endpoint list, checked by neither the
        spec gate above nor the ``CLI.md`` gate beside it, so a route could be
        added to ``_KNOWN_ROUTES`` and to the spec while the page a reader runs
        ``--help`` on omits it.
        """
        rendered = CliRunner().invoke(dashboard_module.app, ["--help"]).output
        for path in dashboard_module._KNOWN_ROUTES:
            assert path in rendered, path

    def test_module_docstring_names_every_served_path(self) -> None:
        """A path the server serves is in the module's own endpoint list.

        Same drift as the epilog, one page earlier: the docstring is what a
        reader of ``dashboard.py`` reads to learn what the server answers.
        """
        docstring = dashboard_module.__doc__ or ""
        endpoints = docstring[docstring.index("Endpoints\n---------") :]
        for path in dashboard_module._KNOWN_ROUTES:
            assert path in endpoints, path

    @pytest.mark.parametrize("route", ["/api/functions", "/api/globals", "/api/history"])
    def test_help_and_docstring_name_q_on_every_searchable_route(self, route: str) -> None:
        """Each route that reads ``?q=`` lists it among its parameters."""
        rendered = CliRunner().invoke(dashboard_module.app, ["--help"]).output
        docstring = dashboard_module.__doc__ or ""
        for text in (rendered, docstring):
            line = next(line for line in text.splitlines() if f"{route}?target=" in line)
            assert "q/limit/offset" in line, line

    def test_human_summary_names_every_content_hashed_asset(self, dashboard: Dashboard) -> None:
        """The ETag sentence names every asset the server tags by content hash.

        The strong tag is computed per path, so the set is the code's, not a
        hand-kept list: an asset that joins the hashed set without being named
        here leaves a reader believing it revalidates.
        """
        block = _coverage_note_block()
        sentence = _sentence_containing(block, "carries an `ETag`")
        strong = {
            path
            for path in dashboard_module._KNOWN_ROUTES
            if not dashboard.response_etag(path).startswith("W/")
        }
        # Non-vacuity: exact set, so a response_etag regression making
        # every tag weak (or strong) cannot pass by checking nothing.
        assert strong == {"/", "/app.js", "/views.js", "/favicon.svg", "/og.svg"}, strong
        for path in strong:
            assert path in sentence, path

    def test_human_summary_names_every_immutable_url(self) -> None:
        """The Cache-Control sentence names every ``?v=`` URL served immutable.

        The hashed URLs are the only ones whose freshness depends on a query
        parameter, and a page that names ``/app.js`` alone reads as a favicon
        that revalidates on every load.
        """
        from rebrew.coverage.dashboard import CACHE_IMMUTABLE, _success_cache_control

        sentence = _sentence_containing(_coverage_note_block(), "`Cache-Control` is")
        for path, version in (
            ("/app.js", APP_JS_VERSION),
            ("/views.js", VIEWS_JS_VERSION),
            ("/favicon.svg", FAVICON_VERSION),
            ("/og.svg", SOCIAL_VERSION),
        ):
            assert _success_cache_control(path, {"v": [version]}) == CACHE_IMMUTABLE, path
            assert path in sentence, path

    def test_bootstrap_null_case_is_the_empty_directory(self, empty_dashboard: Dashboard) -> None:
        """A listed target has a document, so only an empty directory nulls.

        ``targets()`` and the summary read the same pinned snapshot, so the
        first target listed always has a document to summarise.  A page that
        documents the null case as "one broken target" sends a client looking
        for a state the server cannot produce, and misses the one it can: the
        directory with nothing readable in it.
        """
        _, _, body = empty_dashboard.handle("GET", "/api/bootstrap", {})
        payload = json.loads(body)
        assert payload["targets"] == []
        assert payload["summary"] is None
        assert payload["functions"] is None

        _write_document(
            empty_dashboard.source,
            "t",
            """
[[functions]]
va = 4096
name = "func_a"
status = "EXACT"
markerType = "FUNCTION"
size = 16
""",
        )
        _, _, body = empty_dashboard.handle("GET", "/api/bootstrap", {})
        payload = json.loads(body)
        assert payload["targets"] == ["t"]
        assert payload["summary"] is not None
        assert payload["functions"] is not None


@cache
def _coverage_note_block() -> str:
    """The block-quoted note under the endpoint table in ``COVERAGE_DOCUMENT.md``."""
    lines = _coverage_doc().splitlines()
    table = next(i for i, line in enumerate(lines) if line.startswith("| `GET`, `HEAD` | `/"))
    start = next(i for i in range(table, len(lines)) if lines[i].startswith(">"))
    block = []
    for line in lines[start:]:
        if not line.startswith(">"):
            break
        block.append(line[1:].lstrip())
    return " ".join(" ".join(block).split())


def _sentence_containing(block: str, needle: str) -> str:
    """The one sentence of *block* holding *needle*."""
    sentences = block.split(". ")
    matches = [sentence for sentence in sentences if needle in sentence]
    assert len(matches) == 1, needle
    return matches[0]


class TestSummaryAggregateContract:
    """``function_stats`` is a typed object, not a bag of undeclared keys."""

    def test_documented_keys_match_the_derivation(self, dashboard: Dashboard) -> None:
        """The schema names every key the summary populates, and no others.

        An object typed only ``additionalProperties: true`` tells a generated
        client nothing it can read: every field is untyped, so a client cannot
        sum ``by_status`` without hand-parsing JSON and cannot treat
        ``matched_bytes`` as the integer ``coverage_pct`` is computed from.
        Declaring the keys makes the aggregate a contract, and pinning it to the
        derivation keeps the declaration honest: a seventh key the summary
        starts sending, or a renamed one, fails here.
        """
        stats_schema = _spec()["components"]["schemas"]["Summary"]["properties"]["function_stats"]
        _, _, body = dashboard.handle("GET", "/api/summary", {"target": ["server_dll"]})
        assert set(stats_schema["properties"]) == set(json.loads(body)["function_stats"])
        # Derived from the document's own rows, so a client may rely on all six
        # being present rather than probing for each.
        assert set(stats_schema["required"]) <= set(stats_schema["properties"])
        # The count maps are keyed by an open vocabulary (a status or module
        # name), so the value type is pinned and the key is not an enum.
        for key in ("by_status", "by_module_counts"):
            inner = stats_schema["properties"][key]["additionalProperties"]
            assert inner == {"type": "integer", "minimum": 0}, key

    def test_byte_counts_are_declared_as_the_guard_leaves_them(self) -> None:
        """Every derived count is a non-negative integer, as ``_byte_count`` enforces.

        ``_byte_count`` raises on a negative or non-integer count, so a schema
        saying ``number`` (or leaving the floor off) would let a client's own
        validator accept an aggregate the route has already refused.
        """
        stats_schema = _spec()["components"]["schemas"]["Summary"]["properties"]["function_stats"]
        for name in ("total", "covered_bytes", "matched_bytes", "total_bytes"):
            declared = stats_schema["properties"][name]
            assert declared["type"] == "integer", name
            assert declared["minimum"] == 0, name
            assert declared["description"], name

    def test_unpaged_routes_document_the_parameters_they_refuse(self) -> None:
        """A route that reads no paging parameter says so in prose.

        ``/api/sections`` and ``/api/targets`` answer ``paged: false`` and read
        no paging parameters. A client that sends one to ``/api/targets``
        gets it silently ignored and an envelope whose ``limit`` is the row
        count it never asked to change; sending one to the target-scoped
        ``/api/sections`` answers 400 ``invalid_status`` like the paged
        list routes. The prose is what tells it not to.
        """
        spec = _spec()
        for path in ("/api/targets", "/api/sections"):
            operation = spec["paths"][path]["get"]
            description = operation["description"]
            assert "are not parameters here" in description, path
            if path == "/api/targets":
                assert "ignored" in description, path
            else:
                assert "invalid_status" in description, path
            # Only ``target``: the paging parameters every list route declares
            # are refused here, and a spec that listed them would invite the
            # client to send the one its envelope cannot honour.
            declared = [ref["$ref"].rsplit("/", 1)[-1] for ref in operation.get("parameters") or []]
            assert declared == (["Target"] if path == "/api/sections" else []), path


@pytest.mark.parametrize("route", ["/api/targets", "/api/health"])
def test_targets_and_failures_come_from_one_project_view(
    route: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rebuild between two reads must not list one target as readable and failed."""
    from rebrew.coverage.project import ProjectCoverageView

    before = ProjectCoverageView(
        snapshots={"game": object()},  # only the keys are read
        failures={},
        refused={},
        versions=(),
    )
    after = replace(before, snapshots={}, failures={"game": "unreadable"})
    views = iter([before])
    monkeypatch.setattr(
        dashboard_module, "load_project_coverage", lambda *_a, **_k: next(views, after)
    )
    status, _, body = Dashboard(tmp_path).handle("GET", route, {})
    payload = json.loads(body)
    readable = ["game"] if route == "/api/targets" else 1
    assert (status, payload["targets"], payload.get("failures")) == (200, readable, None)


class TestStaticBrandAssets:
    """The checked-in brand pages are the only other browser-served HTML.

    Their bytes are static-site bytes: a BMP-compressed ICO or a 16-bit
    PNG inlined as base64 costs the visitor the full payload on every
    load, and eager below-fold images compete with the hero for the
    first congestion window.
    """

    def test_favicon_ico_carries_png_frames_not_bmp(self) -> None:
        import struct

        ico = (Path(__file__).resolve().parents[1] / "assets" / "web" / "favicon.ico").read_bytes()
        _, kind, count = struct.unpack("<HHH", ico[:6])
        assert (kind, count) == (1, 7)
        sizes = []
        for i in range(count):
            width, height, _colors, _res, _planes, _bpp, size, offset = struct.unpack(
                "<BBBBHHII", ico[6 + i * 16 : 22 + i * 16]
            )
            sizes.append(width or 256)
            assert height == width or (width == 0 and height == 0)
            # PNG-compressed frames start with the PNG signature; a BMP
            # frame would start with a BITMAPINFOHEADER size (40).
            assert ico[offset : offset + 8] == b"\x89PNG\r\n\x1a\n"
            assert size == len(
                (
                    Path(__file__).resolve().parents[1]
                    / "assets"
                    / "web"
                    / f"favicon-{width or 256}.png"
                ).read_bytes()
            )
        assert sizes == [16, 24, 32, 48, 64, 128, 256]
        # PNG frames are the served favicon-*.png bytes verbatim, so the
        # .ico can never outweigh their sum plus the directory.
        assert len(ico) < 32_000

    def test_assets_index_defers_below_fold_images(self) -> None:
        html = (Path(__file__).resolve().parents[1] / "assets" / "index.html").read_text(
            encoding="utf-8"
        )
        imgs = re.findall(r"<img [^>]*>", html)
        assert imgs
        # Hero (espresso.svg) is embedded as <object>, not <img>: an SVG loaded
        # via <img> runs SMIL in a sealed context where the page can neither
        # apply prefers-reduced-motion nor pause it (WCAG 2.2.2). The object
        # stays eager at high priority; every gallery image defers.
        hero = re.search(r"<object[^>]*espresso\.svg[^>]*>(.*?)</object>", html, re.DOTALL)
        assert hero and 'fetchpriority="high"' in hero.group(0)
        # <picture>/<source> cannot substitute for <object> content (a picture
        # without an <img> is inert), so the poster rides as the object's
        # fallback <img>: shown only when the SVG fails, decorative beside the
        # object's aria-label. Without JavaScript nothing pauses the object,
        # so a <noscript> poster (descriptive alt) replaces hero and toggle.
        assert "<picture" not in html
        assert 'espresso-poster.png" width="1280" height="720" alt=""' in hero.group(1)
        # The fallback poster defers: it paints only when the SVG object
        # fails, so its eager fetch would compete with the high-priority
        # hero for the first window. The noscript poster stays eager (it
        # is the visible hero without JavaScript).
        assert 'loading="lazy"' in hero.group(1) and 'fetchpriority="low"' in hero.group(1)
        assert "<noscript>" in html and 'alt="The Rebrew barista' in html
        posters = [t for t in imgs if "espresso-poster" in t]
        gallery = [t for t in imgs if "espresso-poster" not in t]
        assert len(posters) == 2
        eager = [t for t in gallery if 'loading="lazy"' not in t]
        assert eager == []
        for tag in gallery:
            assert 'decoding="async"' in tag
            assert 'width="' in tag and 'height="' in tag
        for tag in posters:
            assert 'width="' in tag and 'height="' in tag
        # Motion controls: a real button the keyboard and AT can reach, plus
        # a still-image alternative. The name flips Pause/Play to state the
        # next action; no aria-pressed rides along, which would announce the
        # same flip a second time as a pressed state (WCAG 4.1.2).
        # prefers-reduced-motion users get the paused first frame via script.
        assert 'id="espresso-toggle"' in html and "aria-pressed" not in html
        assert "Pause animation" in html and "Play animation" in html
        assert "prefers-reduced-motion" in html

    def test_brand_index_inlined_pngs_are_eight_bit(self) -> None:
        import base64

        html = (Path(__file__).resolve().parents[1] / "brand" / "index.html").read_text(
            encoding="utf-8"
        )
        pngs = re.findall(r'src="data:image/png;base64,([^"]+)"', html)
        assert len(pngs) == 2
        for encoded in pngs:
            raw = base64.b64decode(encoded)
            # IHDR: width(4) height(4) bit_depth(1) color_type(1)
            assert raw[24] == 8, "inlined PNG must be 8-bit, not 16-bit"
        imgs = re.findall(r"<img [^>]*>", html)
        assert imgs
        lazy = [t for t in imgs if 'loading="lazy"' in t]
        # Hero stays eager at high priority; the gallery defers.
        assert len(lazy) == len(imgs) - 1
        assert 'fetchpriority="high"' in imgs[0]
        assert len(html.encode()) < 1_200_000
        # Screen readers need a language and a name per image (WCAG 3.1.1,
        # 1.1.1): the page declares English and every <img> carries alt.
        # Favicon size specimens carry alt="" on purpose: they are decorative
        # renditions beside a named banner/logo, not separate content.
        assert '<html lang="en">' in html
        for tag in imgs:
            assert 'alt="' in tag, tag[:120]
        favicons = [t for t in imgs if 'alt="Rebrew favicon' in t or 'alt=""' in t]
        assert favicons and all('alt=""' in t for t in favicons)
        # Each edition section is a labelled landmark (WCAG 1.3.1).
        for section in re.findall(r"<section[^>]*>", html):
            assert 'aria-labelledby="brand-' in section, section

    def test_verify_progress_disabled_off_tty(self) -> None:
        """Rich ``Progress`` redraws in place; off-TTY it must stay disabled.

        A piped or dumb-terminal run gets control-byte redraws a screen
        reader cannot follow (WCAG 2.2.2-adjacent terminal motion). The
        JSON flag alone did not cover pipes.
        """
        source = (
            Path(__file__).resolve().parents[1] / "src" / "rebrew" / "verify" / "cli.py"
        ).read_text(encoding="utf-8")
        assert "not console.is_terminal" in source
        assert "console.is_dumb_terminal" in source
