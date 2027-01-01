"""Tests for rebrew coverage report — static HTML documentation site generation."""

import json
import re
import struct
from pathlib import Path
from typing import Any

import pytest
from bin_util import make_pe
from cli_json import cli_payload
from source_util import SourceFixture, write_source, write_store_fixture
from typer.testing import CliRunner

from rebrew.binary.analysis import StringEntry, Xref
from rebrew.coverage.report import app
from rebrew.formats.import_table import parse_import_table
from rebrew.status_style import (
    STATUS_HEX,
    STATUS_LEGEND_ORDER,
    STATUS_SUMMARIES,
    status_legend_rows,
)
from rebrew.theme import DARK, paint
from rebrew.workspace.status import COVERAGE_DB_STATUSES

runner = CliRunner()

_TOML = """\
[project]
default_target = "server"
output_dir = "output"

[targets.server]
binary = "game.exe"
reversed_dir = "src"
module = "SERVER"
"""

_FUNC_A = SourceFixture(
    "/* ADDRESS: SERVER 0x10001000 */\n\n\nint func_a(void) { return 0; }\n",
    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 100, "cflags": "/O2 /Gd"}},
)

_FUNC_B = SourceFixture(
    "/* ADDRESS: SERVER 0x10002000 */\n\nint func_b(void) { return 1; }\n",
    {"SERVER.0x10002000": {"kind": "FUNCTION", "size": 200}},
)

# STATUS lives in rebrew-functions.toml, not inline.
_METADATA_TOML = 'format = 3\n["SERVER.0x10001000"]\nstatus = "EXACT"\n["SERVER.0x10002000"]\nstatus = "NEAR_MATCHING"\n'


def _write_project(tmp_path: Path, pe_bytes: bytes | None = None) -> None:
    """Create a minimal rebrew project (toml + optional binary + annotated sources)."""
    write_source(tmp_path / "rebrew-project.toml", _TOML, encoding="utf-8")
    if pe_bytes is not None:
        (tmp_path / "game.exe").write_bytes(pe_bytes)
    write_source(tmp_path / "rebrew-functions.toml", _METADATA_TOML, encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    write_source(src / "func_a.c", _FUNC_A, encoding="utf-8")
    write_source(src / "func_b.c", _FUNC_B, encoding="utf-8")


def _write_library_header_project(tmp_path: Path, header: str = "library_msvcrt.h") -> Any:
    """A game function plus a library_*.h row, as ``rebrew library identify`` writes it."""
    from types import SimpleNamespace

    src = tmp_path / "src"
    src.mkdir()
    write_source(
        src / "game.c",
        "/* ADDRESS: SERVER 0x1000 */\nint a(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        metadata_dir=tmp_path,
    )
    write_source(
        src / header,
        "\n// _malloc\n\n",
        encoding="utf-8",
        metadata_fields={
            "SERVER.0x2000": {
                "kind": "LIBRARY",
                "size": 64,
                "name": "malloc",
                "symbol": "_malloc",
            }
        },
        metadata_dir=tmp_path,
    )
    return SimpleNamespace(
        root=tmp_path,
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        target_name="T",
        target_binary=tmp_path / "x.dll",
        source_ext=".c",
        arch="x86_32",
    )


def _write_paginated_extras(tmp_path: Path, count: int) -> None:
    """Append *count* stub functions in one .c file so the function table spills past page 1."""
    c_lines: list[str] = []
    meta_lines = [
        'format = 3\n["SERVER.0x10001000"]\nstatus = "EXACT"\n',
        '["SERVER.0x10002000"]\nstatus = "NEAR_MATCHING"\n',
    ]
    for i in range(count):
        va = 0x10003000 + i * 0x10
        c_lines.append(f"/* ADDRESS: SERVER 0x{va:08x} */\nint extra_{i}(void) {{ return 0; }}\n")
        meta_lines.append(f'["SERVER.0x{va:08x}"]\nstatus = "STUB"\n')
    write_source(tmp_path / "src" / "extras.c", "\n".join(c_lines), encoding="utf-8")
    write_store_fixture(tmp_path / "rebrew-functions.toml", "".join(meta_lines), encoding="utf-8")


class TestReportCli:
    def test_report_help_leaves_templates_unloaded(self) -> None:
        import subprocess
        import sys

        code = (
            "import sys\n"
            "from typer.testing import CliRunner\n"
            "from rebrew.coverage.report import app\n"
            "help_page = CliRunner().invoke(app, ['--help'])\n"
            "assert help_page.exit_code == 0, help_page.output\n"
            "assert 'jinja2' not in sys.modules\n"
        )
        subprocess.run([sys.executable, "-c", code], check=True, timeout=60)

    def test_generates_all_four_pages(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """All four pages exist and index.html carries the project's functions."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output

        # The out directory is created and contains all four pages.
        assert site.is_dir()
        for page in ("index.html", "strings.html", "imports.html", "graph.html"):
            assert (site / page).is_file()

        index = (site / "index.html").read_text(encoding="utf-8")
        assert "server" in index  # target name in the header
        assert "func_a" in index
        assert "func_b" in index
        assert "EXACT" in index
        assert "NEAR_MATCHING" in index
        assert "0x10001000" in index
        assert "CFLAGS" in index
        assert "/O2 /Gd" in index
        assert "table-scroll" in index
        assert "flex-wrap" in index
        assert "aria-current='page'" in index
        # The bold form of each label holds its link's width, so none moves
        # from page to page.
        assert index.count("data-label='Imports'") == 2
        assert "content:attr(data-label)" in index
        assert "scope='col'" in index
        assert "Skip to content" in index
        assert "aria-label='Report pages'" in index
        # The heading carries the count; the map, its key and the counts follow.
        assert "<h2>2 functions</h2><p>1 cell per function, in address order</p>" in index
        assert "reversed functions." not in index
        assert "tabindex='-1'" in index  # skip-link focus target (WCAG 2.4.1)
        assert DARK["stub"] in index  # the dark-scheme mark of a stub
        assert "#94a3b8" not in index
        assert "min-height:2.75rem" in index  # nav link touch target (WCAG 2.5.8)
        assert f"inset 0 -1px 0 {paint('line')}" in index  # the rule under the table head
        assert "var(--rb-" not in index  # theme.TOKENS resolved at build time
        assert "#e2e8f0" not in index
        assert "#64748b" not in index  # no raw Tailwind slate chrome
        assert "text-transform:uppercase" not in index
        assert "prefers-reduced-motion" not in index  # nothing animates
        assert "@media print" in index  # print shows every deferred row (1.4.10)
        assert "forced-colors" in index
        assert "text-decoration:underline" in index  # nav links not color-only (1.4.1)
        assert "max-width:40rem" in index  # narrow-viewport reflow (1.4.10)
        assert "content-visibility:auto" in index  # defer rendering off-screen rows
        # A focused row lands clear of the pinned table head (WCAG 2.4.11).
        assert "html{scroll-padding-block-start:3.5rem}" in index
        from rebrew.coverage.dashboard_assets import FAVICON_VERSION
        from rebrew.theme import FAVICON_SVG, SOCIAL_SVG

        # Prevent per-load /favicon.ico 404, and ship the mark rather than a
        # blank icon.  Linked, not inlined: a data URI would put 443 B of
        # percent-encoded payload in every page and could not be cached apart.
        # Content-hashed like the dashboard mark, so a static server can cache
        # it long-term and a changed mark is a new URL, never a stale icon.

        assert (
            f"<link rel='icon' href='favicon.svg?v={FAVICON_VERSION}' type='image/svg+xml' sizes='any' fetchpriority='low'>"
            in index
        )
        assert f'url("favicon.svg?v={FAVICON_VERSION}")' in index
        assert "data:image/svg+xml," not in index
        from rebrew.theme import TOKENS

        assert f"<meta name='theme-color' content='{TOKENS['band']}'>" in index
        # No og/twitter block: its relative og:image was ignored by scrapers,
        # so it was dead weight on every page.
        assert "<title>Functions | server</title>" in index
        assert "<meta name='description' content='Rebrew report of server: " in index
        assert "property='og:" not in index
        assert "name='twitter:" not in index
        assert (site / "favicon.svg").read_text(encoding="utf-8") == FAVICON_SVG
        assert (site / "og.svg").read_text(encoding="utf-8") == SOCIAL_SVG
        # Dark-header link colors must not reach the pager nav on the light
        # body: white hover text and a pale focus ring fail 1.4.3 / 1.4.11.
        assert "\nnav a" not in index
        assert f"header nav a:hover,footer nav a:hover{{color:{paint('on-band')}}}" in index
        assert (
            "header nav a:focus-visible,footer nav a:focus-visible"
            f"{{outline-color:{paint('accent-soft')}}}" in index
        )
        # The nav repeats in the footer: a 250-row table pushes the header
        # nav off screen, and the bottom pager alone has no page links.
        assert "<footer><nav aria-label='Report pages, footer'>" in index
        graph = (site / "graph.html").read_text(encoding="utf-8")
        assert "<h2>No call edges</h2>" in graph
        assert "An edge appears when the source of one function calls another." in graph
        assert "<details class='source'><summary>Mermaid source</summary>" in graph
        imports_html = (site / "imports.html").read_text(encoding="utf-8")
        assert "<h2>Imports</h2>" in imports_html
        assert "<h3>" not in imports_html
        strings_html = (site / "strings.html").read_text(encoding="utf-8")
        assert "<h2>Strings</h2>" in strings_html

    def test_index_shows_source_file(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The function table names the source file each function came from."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        index = (site / "index.html").read_text(encoding="utf-8")
        assert ">File</th>" in index
        assert "<td class='file'>func_a.c</td>" in index
        assert "<td class='file'>func_b.c</td>" in index
        # An address, a size and a status are never broken; a long CFLAGS value is.
        assert "td.va,td.num,td.st,td.fit{white-space:nowrap}" in index
        assert "td.mono,td.name,td.va,code{" in index
        assert "<td class='va'>0x10001000</td><td class='num size'>100</td>" in index
        assert "th.num,td.num{text-align:end;font-variant-numeric:tabular-nums}" in index

    def test_index_shows_blockers(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The function table's Blocker column surfaces near-diag blockers."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        # Metadata at the project root (the default metadata_dir).
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["SERVER.0x10002000"]\nblocker = "NEAR_MATCHING — REGISTER (57% of delta) — try: mut_swap_register_keywords"\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        index = (site / "index.html").read_text(encoding="utf-8")
        assert "Blocker" in index
        assert "NEAR_MATCHING — REGISTER" in index
        assert "mut_swap_register_keywords" in index

        graph = (site / "graph.html").read_text(encoding="utf-8")
        assert "graph LR" in graph  # mermaid block
        # Wide source must be keyboard-scrollable and named.
        assert (
            "class='mermaid-scroll' tabindex='0' role='region' aria-label='Mermaid source'" in graph
        )
        assert "adjacency.txt" in graph  # sidecar link, not inlined
        # Two functions stay under the inline budget; the spill file is absent.
        assert "callgraph.mmd" not in graph
        assert not (site / "callgraph.mmd").exists()
        adjacency = (site / "adjacency.txt").read_text(encoding="utf-8")
        assert "2 nodes" in adjacency  # plain-text adjacency fallback

    def test_default_out_dir_under_output_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without --output the site lands in <output_dir>/report."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, [])
        assert result.exit_code == 0, result.output
        assert (tmp_path / "output" / "report" / "index.html").is_file()

    def test_cli_invocation_with_temp_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CliRunner invocation from a temp cwd prints the page count, the directory and the page to open."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(app, [])
        assert result.exit_code == 0, result.output
        output = " ".join(result.output.split())
        assert "Wrote 4 pages to " in output
        assert "Open " in output and output.endswith("index.html")

    def test_json_output_shape(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--json prints {out, pages, summary} with totals from the status report."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--json", "--output", str(site)])
        assert result.exit_code == 0, result.output

        payload = cli_payload(result)
        assert payload["out"] == str(site)
        assert payload["pages"] == ["index.html", "strings.html", "imports.html", "graph.html"]
        summary = payload["summary"]
        assert summary["total_functions"] == 2
        assert summary["covered_functions"] == 2
        assert summary["coverage_pct"] == 100.0
        assert summary["matched_pct"] == 50.0
        assert summary["status_counts"] == {"EXACT": 1, "NEAR_MATCHING": 1}

    def test_no_data_sections_degrades_gracefully(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A binary with only .text yields empty strings/imports pages, not a crash."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))  # .text only, no data sections
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output

        strings_html = (site / "strings.html").read_text(encoding="utf-8")
        assert "no .rdata, .data or .rodata section" in strings_html
        assert "then regenerate this report" in strings_html
        imports_html = (site / "imports.html").read_text(encoding="utf-8")
        assert "No import table" in imports_html
        assert "then regenerate this report" in imports_html
        # The other pages are still written.
        assert (site / "index.html").is_file()
        assert (site / "graph.html").is_file()

    def test_imports_page_lists_apis(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A PE with an import table and jmp [IAT] stub shows both on imports.html."""
        imports = [("KERNEL32.dll", ["MessageBoxA"])]
        # LIEF's iat_address is not byte-exact with the hand-rolled layout, so
        # the IAT slot VA is learned from a probe build with identical length.
        probe = tmp_path / "probe.exe"
        probe.write_bytes(make_pe(b"\x90" * 8, imports=imports))
        table = parse_import_table(probe)
        iat_va = min(table)
        stub = b"\xff\x25" + struct.pack("<I", iat_va) + b"\x90\x90"
        _write_project(tmp_path, pe_bytes=make_pe(stub, imports=imports))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output

        imports_html = (site / "imports.html").read_text(encoding="utf-8")
        assert "MessageBoxA" in imports_html
        assert "KERNEL32.dll" in imports_html
        assert "<h2>1 imported function</h2>" in imports_html
        assert "<h2>1 import stub</h2>" in imports_html


def _ascii_string(va: int, text: str) -> StringEntry:
    return StringEntry(va, len(text), text, "ascii", ".rdata")


class TestAdjacencyListLabels:
    def test_truncated_string_cells_expose_full_text(self) -> None:
        """Long strings and xref lists truncate into a keyboard-operable <details>,
        not a title tooltip that keyboard and touch users cannot open."""
        from rebrew.coverage.report import _string_rows_html

        long_text = "A" * 100
        xrefs = [Xref("push", 0x1000 + i, 0x2000) for i in range(7)]
        row = _string_rows_html([(_ascii_string(0x2000, long_text), xrefs)])
        assert "title=" not in row
        # Each summary names the string it expands (WCAG 4.1.2). The prefix
        # rides in a visually-hidden span, never aria-label: an aria-labelled
        # <summary> loses its expanded state in some AT (WCAG 4.1.2), while
        # name-from-content keeps it and the visible preview, so voice
        # commands naming on-screen text match (WCAG 2.5.3).
        preview = "A" * 80 + "…"
        assert "aria-label" not in row
        assert (
            f"<summary><span class='visually-hidden'>Show full string at 0x00002000: </span>"
            f"{preview}</summary>" in row
        )
        assert f"{long_text}</details>" in row
        # The first five are in the summary; opening it adds the rest once.
        assert "<td class='num'>7</td>" in row
        assert (
            "<summary>0x00001000, 0x00001001, 0x00001002, 0x00001003, 0x00001004"
            "<span class='sep'>,</span> <span class='more'>and 2 more<span class='visually-hidden'> references to the "
            "string at 0x00002000</span></span></summary>0x00001005, 0x00001006</details>" in row
        )
        # One reference more than the summary holds takes the room of "and 1 more".
        row = _string_rows_html([(_ascii_string(0x2000, "short"), xrefs[:6])])
        assert "0x00001004, 0x00001005</td>" in row
        assert "<details>" not in row

    def test_string_rows_scrub_bidi_and_controls(self) -> None:
        """Binary string text must not reorder its label for AT (WCAG 1.3.1)."""
        from rebrew.coverage.report import _string_rows_html

        row = _string_rows_html([(_ascii_string(0x2000, "x\u202e\x07y"), [])])
        assert "\u202e" not in row and "\x07" not in row
        assert r"x\x07y" in row

    def test_short_string_cells_stay_plain(self) -> None:
        from rebrew.coverage.report import _string_rows_html

        row = _string_rows_html([(_ascii_string(0x2000, "a<b"), [])])
        assert "<details>" not in row
        assert "<td class='mono text'>a&lt;b</td>" in row
        # No reference: the count says so, the list stays empty.
        assert "<td class='num'>0</td><td class='mono from'></td>" in row

    def test_failed_ref_scan_is_not_a_zero(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed xref scan must not render as '0 refs' (a faked healthy zero)."""
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod

        (tmp_path / "game.exe").write_bytes(b"MZ")
        monkeypatch.setattr(report_mod, "load_binary", lambda path: SimpleNamespace())
        monkeypatch.setattr(
            report_mod,
            "iter_strings",
            lambda info, min_len: [
                SimpleNamespace(va=0x2000, section=".rdata", kind="ascii", text="hello")
            ],
        )

        def _boom(info: object, strings: object) -> None:
            raise ValueError("bad section")

        monkeypatch.setattr(report_mod, "string_refs", _boom)
        cfg = SimpleNamespace(target_name="T", target_binary=tmp_path / "game.exe")
        ((_, page),) = report_mod._render_strings(cfg)
        assert "The code references to these strings could not be read." in page
        assert "References</th>" not in page
        assert "Referenced from" not in page
        assert "class='num'>" not in page
        assert "no code reference found" not in page

    def test_failed_ref_scan_note_reaches_every_strings_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No page has the reference columns, so every page says why."""
        from types import SimpleNamespace
        from unittest.mock import patch

        from jinja2 import Template

        import rebrew.coverage.report as report_mod

        (tmp_path / "game.exe").write_bytes(b"MZ")
        monkeypatch.setattr(report_mod, "load_binary", lambda path: SimpleNamespace())
        monkeypatch.setattr(
            report_mod,
            "iter_strings",
            lambda info, min_len: [
                SimpleNamespace(va=0x2000 + i, section=".rdata", kind="ascii", text=f"string{i}")
                for i in range(report_mod._TABLE_PAGE_SIZE + 1)
            ],
        )

        def _boom(info: object, strings: object) -> None:
            raise ValueError("bad section")

        monkeypatch.setattr(report_mod, "string_refs", _boom)
        cfg = SimpleNamespace(target_name="T", target_binary=tmp_path / "game.exe")
        with patch.object(
            Template, "new_context", autospec=True, side_effect=Template.new_context
        ) as contexts:
            pages = dict(report_mod._render_strings(cfg))
        assert contexts.call_count <= 8 * len(pages)
        assert "strings-p2.html" in pages
        for name in ("strings.html", "strings-p2.html"):
            assert "could not be read" in pages[name], name

    def test_strings_page_says_a_shared_value_once(self, monkeypatch, tmp_path) -> None:
        """The heading has the count; a kind, a section or a missing reference
        that every row shares is in the line beside it, not in a column."""
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod

        (tmp_path / "game.exe").write_bytes(b"MZ")
        monkeypatch.setattr(report_mod, "load_binary", lambda path: SimpleNamespace())
        monkeypatch.setattr(report_mod, "string_refs", lambda info, s: {})
        monkeypatch.setattr(
            report_mod,
            "iter_strings",
            lambda info, min_len: [
                SimpleNamespace(va=0x2000 + i, section=".rdata", kind="ascii", text=f"s{i}")
                for i in range(3)
            ],
        )
        cfg = SimpleNamespace(target_name="T", target_binary=tmp_path / "game.exe")
        pages = dict(report_mod._render_strings(cfg))
        page = pages["strings.html"]
        assert (
            "<h2>3 strings</h2><p>At least 4 printable ASCII characters, from .rdata, "
            "no code reference found</p>" in page
        )
        assert (
            "<th scope='col' class='va'>Address</th><th scope='col' class='text'>Text</th></tr>"
            in page
        )

        monkeypatch.setattr(
            report_mod,
            "iter_strings",
            lambda info, min_len: [
                SimpleNamespace(va=0x2000, section=".rdata", kind="ascii", text="only"),
                SimpleNamespace(va=0x3000, section=".data", kind="utf16", text="wide"),
            ],
        )
        monkeypatch.setattr(
            report_mod, "string_refs", lambda info, s: {0x3000: [Xref("push", 0x1000, 0x3000)]}
        )
        page = dict(report_mod._render_strings(cfg))["strings.html"]
        assert "<p>At least 4 printable characters, from .rdata and .data</p>" in page
        assert "<td class='fit kind'>UTF-16</td>" in page
        assert "<td class='fit section'>.data</td>" in page
        assert "<td class='num'>1</td><td class='mono from'>0x00001000</td>" in page

    def test_prints_symbols_not_internal_keys(self) -> None:
        """Node keys are `va:0x…`/`sym:…` internal identifiers; the adjacency
        fallback must print the symbol (mermaid/dot already do)."""
        from rebrew.coverage.report import _adjacency_list

        nodes = {
            "va:0x00001000": {"symbol": "func_a", "status": "EXACT", "va": 0x1000},
            "va:0x00002000": {"symbol": "func_b", "status": "STUB", "va": 0x2000},
        }
        edges = [("va:0x00001000", "va:0x00002000")]
        out = _adjacency_list(nodes, edges, [])
        assert "func_a [EXACT] 0x00001000 -> func_b" in out
        assert "va:0x00001000" not in out

    def test_ne_ranges_use_node_keys(self, monkeypatch) -> None:
        """The NE call-graph augmentation must key ranges like build_graph's
        nodes (`va:0x…`), not `fcn_…` (phantom nodes)."""
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod

        monkeypatch.setattr(
            "rebrew.formats.ne_loader.enumerate_ne_functions",
            lambda info: [SimpleNamespace(va=0x1000, size=0x20)],
        )
        assert report_mod._ne_ranges(None) == [(0x1000, 0x1020, "va:0x00001000")]


class TestDecompDevUnitNames:
    def test_same_basename_files_get_distinct_unit_names(self, tmp_path: Path) -> None:
        """`rel_display_path(path)` with no base gave bare basenames, so two
        `pool.c` under different directories collided in report.json."""
        from types import SimpleNamespace

        from rebrew.coverage.report import generate_decomp_dev_report

        src = tmp_path / "src"
        (src / "engine").mkdir(parents=True)
        (src / "ui").mkdir()
        write_source(
            src / "engine" / "pool.c",
            "/* ADDRESS: SERVER 0x1000 */\n\nint pool_init(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "size": 8}},
            metadata_dir=tmp_path,
        )
        write_source(
            src / "ui" / "pool.c",
            "/* ADDRESS: SERVER 0x2000 */\n\nint pool_draw(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "FUNCTION", "size": 8}},
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            target_name="T",
            target_binary=tmp_path / "x.dll",
            source_ext=".c",
            arch="x86_32",
        )
        out = tmp_path / "report.json"
        generate_decomp_dev_report(cfg, out)
        doc = json.loads(out.read_text(encoding="utf-8"))
        assert sorted(u["name"] for u in doc["units"]) == ["engine/pool.c", "ui/pool.c"]


class TestFunctionSizes:
    @pytest.mark.parametrize(
        ("status", "stored", "listed", "expected"),
        [
            ("RELOC", 66, 1680, 66),
            ("STUB", 583, 632, 583),
            ("RELOC", 768, 40, 768),
            ("STUB", 768, 40, 40),
            ("STUB", 0, 47, 47),
        ],
    )
    def test_a_row_has_the_size_of_the_coverage_document(
        self, tmp_path: Path, status: str, stored: int, listed: int, expected: int
    ) -> None:
        """The report read SIZE and the dashboard the function list: 66 and 1,680 bytes."""
        from rebrew.coverage.report import _collect_functions

        cfg = _write_library_header_project(tmp_path)
        size = {"size": stored} if stored else {}
        write_source(
            tmp_path / "src" / "game.c",
            "/* ADDRESS: SERVER 0x1000 */\nint a(void) { return 0; }\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "status": status, **size}},
            metadata_dir=tmp_path,
        )
        inventory = [
            {"va": 0x1000, "size": listed, "name": "a"},
            {"va": 0x2000, "size": 80, "name": "malloc"},
        ]
        (tmp_path / "src" / "function_structure.json").write_text(json.dumps(inventory))
        sizes = {row["va"]: row["size"] for row in _collect_functions(cfg)}
        # Either source can cut a library function short: the longer of 64 and 80 stands.
        assert sizes == {0x1000: expected, 0x2000: 80}


class TestLibraryHeaderRows:
    def test_library_header_entries_appear_in_the_table(self, tmp_path: Path) -> None:
        """``rebrew library identify`` writes library_*.h entries that the summary cards
        count (collect_status scans the headers), but the function table only
        scanned iter_sources, so they were missing from it."""
        from rebrew.coverage.report import _collect_functions

        cfg = _write_library_header_project(tmp_path)
        rows = _collect_functions(cfg)
        lib_rows = [r for r in rows if r["va"] == 0x2000]
        assert len(lib_rows) == 1
        assert "malloc" in lib_rows[0]["name"]
        assert lib_rows[0]["file"] == "library_msvcrt.h"

    def test_library_header_entries_are_graph_nodes(self, tmp_path: Path) -> None:
        """The call graph must show library-header functions too (the summary
        and the table do); graph.html previously omitted them entirely."""
        from rebrew.depgraph import build_graph

        cfg = _write_library_header_project(tmp_path)
        nodes, _edges, _dispatch = build_graph(cfg.reversed_dir, cfg=cfg)
        assert "va:0x00002000" in nodes
        assert nodes["va:0x00002000"]["file"] == "library_msvcrt.h"

    def test_a_header_listed_nfd_keeps_its_library_rows(self, tmp_path: Path) -> None:
        """Stored identities are NFC; a header listed NFD must still find its row in
        the table, the call graph and the status cards."""
        import unicodedata

        from rebrew.coverage.report import _collect_functions
        from rebrew.depgraph import build_graph
        from rebrew.metadata.functions import load_metadata
        from rebrew.status.collect import collect_status

        header = unicodedata.normalize("NFD", "library_café.h")
        cfg = _write_library_header_project(tmp_path, header)
        assert [path.name for path in cfg.reversed_dir.iterdir() if path.suffix == ".h"] == [header]
        entries = load_metadata(tmp_path, deepcopy=False)
        assert any(row["va"] == 0x2000 for row in _collect_functions(cfg))
        nodes, _edges, _dispatch = build_graph(cfg.reversed_dir, cfg=cfg, function_entries=entries)
        assert "va:0x00002000" in nodes
        # The cards count a library row apart from the functions (total_functions leaves it out).
        assert collect_status(cfg).library_identified == 1


class TestReportPayloadShape:
    def test_writes_precompressed_gzip_sidecars(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Static pages ship .gz/.br/.zst sidecars so servers can skip per-request compression."""
        import gzip
        from compression.zstd import decompress as zstd_decompress

        import brotli

        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        for name in ("index.html", "strings.html", "imports.html", "graph.html", "favicon.svg"):
            plain = site / name
            gz_path = Path(str(plain) + ".gz")
            br_path = Path(str(plain) + ".br")
            zst_path = Path(str(plain) + ".zst")
            assert gz_path.is_file(), name
            assert br_path.is_file(), name
            assert zst_path.is_file(), name
            raw = plain.read_bytes()
            gzipped = gz_path.read_bytes()
            brotli_blob = br_path.read_bytes()
            zstd = zst_path.read_bytes()
            assert len(gzipped) < len(raw)
            assert len(brotli_blob) < len(raw)
            assert len(zstd) < len(raw)
            assert gzip.decompress(gzipped) == raw
            assert brotli.decompress(brotli_blob) == raw
            assert zstd_decompress(zstd) == raw

    def test_large_function_table_paginates(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Index pages beyond _TABLE_PAGE_SIZE spill to index-pN.html for first paint."""
        import rebrew.coverage.report as report_mod
        from rebrew.config import load_config
        from rebrew.coverage.report import generate_report

        monkeypatch.setattr(report_mod, "_TABLE_PAGE_SIZE", 20)
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        _write_paginated_extras(tmp_path, 20)
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        cfg = load_config(tmp_path)
        result = generate_report(cfg, site)
        assert (site / "index.html").is_file()
        assert (site / "index-p2.html").is_file()
        index = (site / "index.html").read_text(encoding="utf-8")
        page2 = (site / "index-p2.html").read_text(encoding="utf-8")
        # The pager names this page's addresses so the reader can pick the
        # page containing a VA without opening every file.
        assert "<p>1 to 20 of 22 functions, <span>0x10001000 to 0x10003110</span></p>" in index
        assert "<p>21 to 22 of 22 functions, <span>0x10003120 to 0x10003130</span></p>" in page2
        assert "Next" in index
        assert "Previous" in page2
        assert "<div class='pager' aria-label='Table pages' role='group'>" in index
        assert "aria-label='Next page of functions'" in index
        assert "aria-label='Previous page of functions'" in page2
        assert "index-p2.html" in result["pages"]
        # Page 1 must not embed every row (first-paint budget).
        assert index.count("<tr>") < 20 + 5
        assert "extra_0" in index
        assert "extra_19" in page2
        # The pager repeats below the table so a reader at the bottom can move on.
        assert index.count("aria-label='Next page of functions'") == 2
        assert "aria-label='Table pages, bottom'" in index
        # That copy sits under a full page of rows, so it stays in the flow:
        # pinned to the viewport it covered the rows scrolling behind it.
        assert index.count("class='pager pager-end'") == 1
        assert index.count("class='pager'") == 1
        assert ".pager-end{margin:.75rem 0 0}" in index
        # Every page of the table prints the coloured Status column, so every
        # page carries the key that explains it.
        assert index.count("class='legend'") == 1
        assert page2.count("class='legend'") == 1
        assert "Not implemented yet." in page2
        # Both pages open with the count; the map and its counts are on page 1.
        assert "<h2>22 functions</h2>" in index
        assert "<h2>22 functions</h2>" in page2
        assert "class='map'" in index
        assert "class='map'" not in page2
        assert "<title>Functions, page 2 of 2 | server</title>" in page2

    def test_pager_offers_first_and_last_on_middle_pages(self) -> None:
        from rebrew.coverage.report import _TABLE_PAGE_SIZE, _page_va_span, _pager_nav

        total = _TABLE_PAGE_SIZE * 5
        middle = _pager_nav("index", 3, 5, total, "functions")
        assert "<a href='index.html' aria-label='First page of functions'>First</a>" in middle
        assert "<a href='index-p5.html' aria-label='Last page of functions'>Last</a>" in middle
        # Numbered links jump to a page by its address span; the current page
        # is a label, and the window stays at two pages either side.
        assert "aria-current='page'>Page 3 of 5</span>" in middle
        # Page 1 and page 5 are already First and Last on a middle page.
        assert "aria-label='Page 1 of 5 of functions'" not in middle
        assert "aria-label='Page 5 of 5 of functions'" not in middle
        assert "aria-label='Page 2 of 5 of functions'" in middle
        assert ">4</a>" in middle
        # Adjacent to an end, First/Last would duplicate Previous/Next.
        second = _pager_nav("index", 2, 5, total, "functions")
        assert "First</a>" not in second
        assert "Last</a>" in second
        assert "aria-current='page'>Page 2 of 5</span>" in second
        last = _pager_nav("index", 5, 5, total, "functions")
        assert "Last</a>" not in last
        assert "Next</a>" not in last
        assert "aria-current='page'>Page 5 of 5</span>" in last
        # A long report marks each run of skipped pages, so "Previous 3"
        # on page 5 of 10 does not read as consecutive pages; a short
        # report whose window reaches both ends shows no gap.
        long_middle = _pager_nav("index", 5, 10, _TABLE_PAGE_SIZE * 10, "functions")
        assert long_middle.count("class='gap'") == 2
        assert "<span class='visually-hidden'>more pages, </span>…</span>" in long_middle
        long_first = _pager_nav("index", 1, 10, _TABLE_PAGE_SIZE * 10, "functions")
        assert long_first.count("class='gap'") == 1
        assert "<a href='index-p10.html'" in long_first
        assert "class='gap'" not in middle
        spanned = _pager_nav("index", 3, 5, total, "functions", span="0x10001000 to 0x10002000")
        assert "functions, <span>0x10001000 to 0x10002000</span></p>" in spanned
        assert _page_va_span([0x10001000]) == "0x10001000"
        assert _page_va_span([0x10002000, 0x10001000]) == "0x10001000 to 0x10002000"

    def test_a_page_that_stops_compressing_loses_its_sidecars(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A page that stops compressing must not keep the previous sidecar."""
        from rebrew.config import load_config
        from rebrew.coverage import report as report_mod

        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        cfg = load_config(tmp_path)
        site = tmp_path / "site"
        kinds = report_mod.generate_report(cfg, site)["kinds"]
        sidecars = [site / f"index.html{suffix}" for suffix in (".gz", ".br", ".zst")]
        assert all(path.is_file() for path in sidecars)
        assert all(kinds[path.name] == ["none"] for path in sidecars)
        assert int.from_bytes(sidecars[0].read_bytes()[4:8], "little") == 0
        monkeypatch.setattr(report_mod, "precompress", lambda raw, encoding: None)
        for name in kinds:
            if not name.endswith((".gz", ".br", ".zst")):
                (site / name).write_bytes(b"an older page")
        kinds = report_mod.generate_report(cfg, site)["kinds"]
        assert not any(path.exists() for path in sidecars)
        assert set(kinds) == {path.name for path in site.iterdir()}
        assert not any(name.endswith((".gz", ".br", ".zst")) for name in kinds)

    def test_an_unchanged_page_keeps_its_sidecars_without_recompressing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config
        from rebrew.coverage import report as report_mod

        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        cfg = load_config(tmp_path)
        site = tmp_path / "site"
        first = report_mod.generate_report(cfg, site)
        files = {path.name: path.read_bytes() for path in site.iterdir()}
        (site / "index.html.br").write_bytes(b"damaged")
        compressed: list[str] = []
        precompress = report_mod.precompress

        def _recorded(raw: bytes, encoding: Any) -> bytes | None:
            compressed.append(encoding)
            return precompress(raw, encoding)

        monkeypatch.setattr(report_mod, "precompress", _recorded)
        assert report_mod.generate_report(cfg, site) == first
        assert {path.name: path.read_bytes() for path in site.iterdir()} == files
        assert compressed.count("br") == 1

    def test_regenerate_removes_pages_it_no_longer_writes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Owned leftovers from a larger report are deleted; other files stay."""
        import gzip

        from rebrew.config import load_config
        from rebrew.coverage.report import generate_report

        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        site.mkdir()
        stale = [
            site / "index-p2.html",
            site / "index-p2.html.gz",
            site / "index-p2.html.br",
            site / "index-p2.html.zst",
            site / "import-stubs.html",
            site / "import-stubs.html.gz",
            site / "import-stubs.html.br",
            site / "callgraph.mmd",
            site / "callgraph.mmd.zst",
            site / "callgraph.mmd.br",
        ]
        for path in stale:
            path.write_bytes(b"stale previous report")
        kept = site / "notes.txt"
        kept.write_text("leave me", encoding="utf-8")
        generate_report(load_config(tmp_path), site)
        for path in stale:
            assert not path.exists(), path.name
        assert kept.read_text(encoding="utf-8") == "leave me"
        raw = (site / "index.html").read_bytes()
        blob = Path(str(site / "index.html") + ".gz").read_bytes()
        assert int.from_bytes(blob[4:8], "little") == 0
        assert gzip.decompress(blob) == raw

    def test_imports_table_paginates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A long import table does not land entirely on imports.html."""
        from types import SimpleNamespace
        from unittest.mock import patch

        from jinja2 import Template

        import rebrew.coverage.report as report_mod
        from rebrew.coverage.report import _TABLE_PAGE_SIZE

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        imports = [
            {"dll": "KERNEL32.dll", "name": f"Api{i:04d}", "iat_va": 0x1000 + i}
            for i in range(_TABLE_PAGE_SIZE + 3)
        ]
        monkeypatch.setattr(report_mod, "parse_imports", lambda path: imports)
        monkeypatch.setattr(report_mod, "find_import_stubs", lambda path: {})
        cfg = SimpleNamespace(target_name="T", target_binary=binary)
        with patch.object(
            Template, "new_context", autospec=True, side_effect=Template.new_context
        ) as contexts:
            pages = report_mod._render_imports(cfg)
        assert contexts.call_count <= 8 * len(pages)
        names = [name for name, _ in pages]
        assert names == ["imports.html", "imports-p2.html"]
        first = pages[0][1]
        second = pages[1][1]
        assert "Api0000" in first
        assert "Api0249" in first
        assert "Api0250" not in first
        assert "Api0250" in second
        assert first.count("<tr>") < _TABLE_PAGE_SIZE + 5
        assert "<h2>253 imported functions</h2>" in first
        assert "aria-label='Next page of imported functions'" in first
        assert "import stub" not in first
        # Three overflow rows stay off the entry document.
        assert second.count("<tr>") == 4

    def test_an_ne_import_table_lists_modules(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A 16-bit NE file names the modules it loads, without a function or a slot."""
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod

        binary = tmp_path / "ski.exe"
        binary.write_bytes(b"MZ")
        rows = [{"dll": dll, "name": "", "iat_va": 0} for dll in ("KERNEL", "GDI", "USER")]
        monkeypatch.setattr(report_mod, "parse_imports", lambda path: rows)
        monkeypatch.setattr(report_mod, "find_import_stubs", lambda path: {})
        cfg = SimpleNamespace(target_name="T", target_binary=binary)
        page = dict(report_mod._render_imports(cfg))["imports.html"]
        assert "<h2>3 imported modules</h2>" in page
        assert "<thead><tr><th scope='col'>Module</th></tr></thead>" in page
        assert "<tr><td class='mono'>KERNEL</td></tr>" in page
        assert "0x00000000" not in page

    def test_stubs_survive_an_unreadable_import_table(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Stubs still reach the page when the import table yields no records.

        ``parse_imports`` and ``find_import_stubs`` use different parsers, so
        an image one cannot read gets its stubs from the other.  The inline
        table belongs on imports.html whichever table produced rows.
        """
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        stubs = {0x2000 + i: f"Stub{i:02d}" for i in range(3)}
        monkeypatch.setattr(report_mod, "parse_imports", lambda path: [])
        monkeypatch.setattr(report_mod, "find_import_stubs", lambda path: stubs)
        cfg = SimpleNamespace(target_name="T", target_binary=binary)
        pages = dict(report_mod._render_imports(cfg))
        imports_html = pages["imports.html"]
        assert "No import table" in imports_html
        assert "<h2>3 import stubs</h2>" in imports_html
        for i in range(3):
            assert f"Stub{i:02d}" in imports_html
        # The stub table is on this page, so no link sends the reader from
        # the table to itself.
        assert "import-stubs.html" not in imports_html
        # The stub table IS the import data this parser found, so the note does
        # not send the reader to fix a binary path the stubs proved readable.
        assert "points at the intended PE binary" not in imports_html

    def test_long_stub_list_leaves_the_imports_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Stubs past the row budget move to import-stubs.html."""
        from types import SimpleNamespace
        from unittest.mock import patch

        from jinja2 import Template

        import rebrew.coverage.report as report_mod
        from rebrew.coverage.report import _TABLE_PAGE_SIZE

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        imports = [{"dll": "KERNEL32.dll", "name": "MessageBoxA", "iat_va": 0x1000}]
        stubs = {0x2000 + i: f"Stub{i:04d}" for i in range(_TABLE_PAGE_SIZE + 1)}
        monkeypatch.setattr(report_mod, "parse_imports", lambda path: imports)
        monkeypatch.setattr(report_mod, "find_import_stubs", lambda path: stubs)
        cfg = SimpleNamespace(target_name="T", target_binary=binary)
        with patch.object(
            Template, "new_context", autospec=True, side_effect=Template.new_context
        ) as contexts:
            pages = dict(report_mod._render_imports(cfg))
        assert contexts.call_count <= 8 * len(pages)
        assert "MessageBoxA" in pages["imports.html"]
        assert "Stub0000" not in pages["imports.html"]
        assert "import-stubs.html" in pages["imports.html"]
        assert "Stub0000" in pages["import-stubs.html"]
        assert "Stub0250" in pages["import-stubs-p2.html"]
        assert "<p><a href='import-stubs.html'>251 import stubs</a></p>" in pages["imports.html"]
        for name in ("import-stubs.html", "import-stubs-p2.html"):
            assert "<p><a href='imports.html'>1 imported function</a></p>" in pages[name], name
        # Stub pages are not the Imports section: no nav link claims current
        # (the pager's own page marker is separate).
        assert "class='active' aria-current='page'>Imports</a>" not in pages["import-stubs.html"]
        assert "class='active' aria-current='page'>Imports</a>" not in pages["import-stubs-p2.html"]
        assert pages["imports.html"].count("class='active' aria-current='page'>Imports</a>") == 2
        assert pages["import-stubs.html"].count("<tr>") < _TABLE_PAGE_SIZE + 5

    def test_stub_only_long_list_stays_reachable_from_imports_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stub-only Imports page links to the spilled stub pages.

        With no import rows the long-stub shape has no inline table and no
        imports pager, so without the link the stub pages are generated but
        linked from nowhere.
        """
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod
        from rebrew.coverage.report import _TABLE_PAGE_SIZE

        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ")
        stubs = {0x2000 + i: f"Stub{i:04d}" for i in range(_TABLE_PAGE_SIZE + 1)}
        monkeypatch.setattr(report_mod, "parse_imports", lambda path: [])
        monkeypatch.setattr(report_mod, "find_import_stubs", lambda path: stubs)
        cfg = SimpleNamespace(target_name="T", target_binary=binary)
        pages = dict(report_mod._render_imports(cfg))
        imports_html = pages["imports.html"]
        assert "import-stubs.html" in imports_html
        assert "Stub0000" not in imports_html
        assert "points at the intended PE binary" not in imports_html
        assert "Stub0000" in pages["import-stubs.html"]

    def test_large_mermaid_source_leaves_the_html_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A call graph over the inline budget is a sibling file, not the HTML."""
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod

        src = tmp_path / "src"
        src.mkdir()
        count = 900
        nodes = {
            f"va:0x{i:08x}": {"symbol": f"func_{i}", "status": "STUB", "va": i}
            for i in range(count)
        }
        edges = [(f"va:0x{i:08x}", f"va:0x{i + 1:08x}") for i in range(count - 1)]
        monkeypatch.setattr(report_mod, "build_graph", lambda path, cfg=None: (nodes, edges, []))
        cfg = SimpleNamespace(target_name="T", reversed_dir=src)
        html, adjacency, spilled = report_mod._render_graph(cfg)
        assert spilled is not None
        assert len(spilled.encode()) > report_mod._MERMAID_INLINE_MAX
        assert "callgraph.mmd" in html
        assert "graph LR" not in html
        # The table keeps the page budget; every inner function has two edges, so
        # the first ones by address are shown and the last one is not.
        assert html.count("<tr>") == report_mod._TABLE_PAGE_SIZE + 1
        assert "func_1<" in html
        assert "func_899" not in html
        assert "The 250 functions with the most edges, of 900." in html
        assert "func_899" in spilled
        assert adjacency is not None and "func_899" in adjacency
        assert len(html.encode()) < len(spilled.encode())

    def test_graph_page_states_the_graph_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Both graph pages report nodes and edges; a spilled source is not a reason to drop them."""
        from types import SimpleNamespace

        import rebrew.coverage.report as report_mod

        src = tmp_path / "src"
        src.mkdir()
        nodes = {
            f"va:0x{i:08x}": {"symbol": f"func_{i}", "status": "STUB", "va": i} for i in range(3)
        }
        edges = [("va:0x00000000", "va:0x00000001")]
        monkeypatch.setattr(report_mod, "build_graph", lambda path, cfg=None: (nodes, edges, []))
        cfg = SimpleNamespace(target_name="T", reversed_dir=src)

        inline, _, spilled = report_mod._render_graph(cfg)
        assert spilled is None
        assert "<h2>1 call edge between 2 functions</h2>" in inline
        assert "<a href='adjacency.txt'>adjacency.txt</a></p>" in inline
        assert "<summary>Mermaid source</summary>" in inline
        # Caller and callee name each other; the function without an edge has no row.
        assert (
            "<td class='mono calls'><span>func_1</span></td><td class='mono callers'></td>"
            in inline
        )
        assert (
            "<td class='mono calls'></td><td class='mono callers'><span>func_0</span></td>"
            in inline
        )
        assert "func_2</td>" not in inline

        recursive = [("va:0x00000000", "va:0x00000000")]
        monkeypatch.setattr(report_mod, "build_graph", lambda *_a, **_k: (nodes, recursive, []))
        assert "<h2>1 call edge in 1 function</h2>" in report_mod._render_graph(cfg)[0]

        monkeypatch.setattr(
            report_mod,
            "build_graph",
            lambda path, cfg=None: (nodes, edges, [("va:0x00000001", "va:0x00000002")]),
        )
        dispatched, _, _ = report_mod._render_graph(cfg)
        assert "<h2>1 call edge and 1 dispatch edge between 3 functions</h2>" in dispatched
        assert "<span>func_2 (dispatch)</span>" in dispatched

        many = {
            f"va:0x{i:08x}": {"symbol": f"func_{i}", "status": "STUB", "va": i} for i in range(900)
        }
        many_edges = [(f"va:0x{i:08x}", f"va:0x{i + 1:08x}") for i in range(len(many) - 1)]
        monkeypatch.setattr(
            report_mod, "build_graph", lambda path, cfg=None: (many, many_edges, [])
        )
        over, _, spilled = report_mod._render_graph(cfg)
        assert spilled is not None
        assert "<h2>899 call edges between 900 functions</h2>" in over
        assert "<a href='callgraph.mmd'>callgraph.mmd</a> (Mermaid, " in over
        assert "<pre" not in over

        # A failed graph is a dead end unless the note names the next action,
        # as every sibling empty note does ("then regenerate this report").
        def _boom(path: object, cfg: object = None) -> object:
            raise ValueError("bad binding")

        monkeypatch.setattr(report_mod, "build_graph", _boom)
        failed, _, _ = report_mod._render_graph(cfg)
        assert "Call graph generation failed" in failed
        assert "then regenerate this report" in failed
        # The note is the page's only content until the report is regenerated,
        # so it names the sibling page that still works, as the stubs pages do.
        assert "<a href='index.html'>function index</a> lists every function" in failed

    def test_table_intros_agree_with_their_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One row reads "1 import stub", not "1 import stubs"; thousands are grouped."""
        from rebrew.coverage.report import _count_phrase

        assert _count_phrase(1, "import stub", "import stubs") == "1 import stub"
        assert _count_phrase(0, "import stub", "import stubs") == "0 import stubs"
        assert _count_phrase(1200, "import stub", "import stubs") == "1,200 import stubs"


def _fact(page: str, label: str) -> str:
    """The value beside *label* in the line of counts."""
    head = f"<div><dt>{label}</dt><dd>"
    assert page.count(head) == 1, label
    return page.split(head)[1].split("</dd>", maxsplit=1)[0]


class TestCounts:
    def test_counts_pair_each_label_with_its_value(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The counts are a <dl> so assistive tech reads each label with its value."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        page = (site / "index.html").read_text(encoding="utf-8")
        assert "<dl class='counts'>" in page
        assert "<dt class='st s-EXACT c-EXACT'>EXACT</dt><dd>1</dd>" in page
        assert _fact(page, "Matched") == "1 of 2 (50.0%)"
        # A state nobody has is not listed, and the heading has the total.
        assert "s-PROVEN c-PROVEN" not in page
        assert "Total functions" not in page
        assert "With source" not in page

    def test_matched_code_names_its_measure(self) -> None:
        """Bytes of the code section with their share; the functions stay a count."""
        from rebrew.coverage.dashboard_assets import VIEWS_JS
        from rebrew.coverage.report import _SHARE_MEANINGS, _render_index
        from rebrew.status import StatusReport

        known = StatusReport(
            target="T",
            total_functions=4,
            covered_functions=2,
            status_counts={"EXACT": 1, "RELOC": 1},
            matched_bytes=50,
            total_text_bytes=200,
            padding_bytes=10,
        )
        page = _render_index("T", known, [])[0][1]
        # The dashboard prints the same share under the same words.
        assert _fact(page, "Matched code") == "50 of 200 bytes (25.0%)"
        assert _fact(page, "With alignment fill") == "60 bytes (30.0%)"
        [(share, meaning)] = _SHARE_MEANINGS
        assert f"<dt>{share}</dt><dd>{meaning}</dd>" in page
        assert f'["{share}", "{meaning}"]' in VIEWS_JS
        assert _fact(page, "Matched") == "2 of 4 (50.0%)"
        assert _fact(page, "With source") == "2 of 4"

        unknown = StatusReport(
            target="T",
            total_functions=4,
            covered_functions=2,
            status_counts={"EXACT": 1, "RELOC": 1},
        )
        page = _render_index("T", unknown, [])[0][1]
        assert _fact(page, "Matched code") == "not measured"
        assert "and shares" not in page

        over = StatusReport(
            target="T",
            total_functions=1,
            covered_functions=1,
            status_counts={"EXACT": 1},
            matched_bytes=300,
            total_text_bytes=200,
            padding_bytes=0,
        )
        page = _render_index("T", over, [])[0][1]
        assert _fact(page, "Matched code") == "300 of 200 bytes (100%+)"
        assert "With alignment fill" not in page
        assert "libraries are more than the 200 bytes of the .text section. Check" in page

    def test_a_share_that_exists_is_not_zero_percent(self) -> None:
        from rebrew.coverage.report import _share

        assert _share(1, 23094, 0.0) == "1 of 23,094 (<0.1%)"
        assert _share(0, 23094, 0.0) == "0 of 23,094 (0.0%)"

    def test_byte_coverage_clips_annotation_to_text_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An oversized annotation covers only the bytes inside .text."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32, image_base=0x10000000))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        page = (site / "index.html").read_text(encoding="utf-8")
        assert _fact(page, "Matched code").endswith(" bytes (100.0%)")
        assert "312.5%" not in page
        assert "100%+" not in page

    def test_byte_coverage_within_text_size_is_a_plain_percentage(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Accounted bytes inside .text keep the plain percentage.

        The image base puts the fixtures' 0x10001000/0x10002000 spans inside
        .text, and 0xC3 filler is code no function covers rather than the
        0x90 alignment fill that would fill the section on its own.
        """
        _write_project(tmp_path, pe_bytes=make_pe(b"\xc3" * 8192, image_base=0x10000000))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        page = (site / "index.html").read_text(encoding="utf-8")
        assert "100%+" not in page
        # func_a's 100 of 8192, floored
        assert _fact(page, "Matched code") == "100 of 8,192 bytes (1.2%)"

    def test_alignment_fill_excludes_annotations_outside_text(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Out-of-section annotations add no bytes beside the alignment fill."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 4096))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        page = (site / "index.html").read_text(encoding="utf-8")
        assert _fact(page, "With alignment fill").endswith(" bytes (100.0%)")
        assert "102.4%" not in page
        assert "100%+" not in page


class TestStatusLegend:
    """The index explains the status tokens its counts and table print."""

    def test_every_status_a_report_can_print_is_explained(self) -> None:
        """A new STATUS reaches the report; the reference must follow it."""
        assert set(COVERAGE_DB_STATUSES) == set(STATUS_SUMMARIES)
        assert set(COVERAGE_DB_STATUSES) == set(STATUS_LEGEND_ORDER)
        assert set(STATUS_SUMMARIES) == set(STATUS_HEX) - {
            "DISPATCH",
            "INTERNAL_ERROR",
            "NOT_RUN",
            "LIBRARY",
        }
        assert status_legend_rows(set(COVERAGE_DB_STATUSES)) == [
            (status, STATUS_SUMMARIES[status]) for status in STATUS_LEGEND_ORDER
        ]
        assert status_legend_rows({"NOPE"}) == []
        assert status_legend_rows({"LIBRARY", "LIVE"}) == []

    def test_mark_groups_cover_every_hex_status_except_dispatch(self) -> None:
        from rebrew.status_style import status_mark_groups

        groups = status_mark_groups()
        grouped = [status for statuses, _ in groups for status in statuses]
        assert sorted(grouped) == sorted(set(STATUS_HEX) - {"DISPATCH"})
        assert len(grouped) == len(set(grouped)), "a status in two groups would get two colours"
        for statuses, color in groups:
            for status in statuses:
                assert color.startswith(f"light-dark({STATUS_HEX[status]},")
        assert len({color for _, color in groups}) == len(groups)

    def test_mark_groups_collapse_the_error_red_family(self) -> None:
        from rebrew.status_style import status_mark_groups

        error_group = next(
            statuses
            for statuses, color in status_mark_groups()
            if color.startswith(f"light-dark({STATUS_HEX['COMPILE_ERROR']},")
        )
        assert set(error_group) == {
            "SIZE_MISMATCH",
            "COMPILE_ERROR",
            "EXTRACT_ERROR",
            "MISSING_FILE",
            "MISSING_SIZE",
            "INVALID_VA",
            "INTERNAL_ERROR",
            "NOT_RUN",
        }

    def test_text_css_one_rule_per_group_with_unknown_unbolded(self) -> None:
        from rebrew.status_style import status_mark_groups, status_text_css

        css = status_text_css()
        lines = css.splitlines()
        assert len(lines) == len(status_mark_groups())
        for line in lines:
            assert line.startswith(".s-")
            assert " { color: " in line
        unknown = next(line for line in lines if ".s-UNKNOWN" in line)
        assert "font-weight" not in unknown
        assert all("font-weight: 600;" in line for line in lines if ".s-UNKNOWN" not in line)
        error_line = next(line for line in lines if ".s-COMPILE_ERROR" in line)
        for status in (
            "EXTRACT_ERROR",
            "MISSING_FILE",
            "MISSING_SIZE",
            "INVALID_VA",
            "INTERNAL_ERROR",
            "NOT_RUN",
        ):
            assert f".s-{status}" in error_line
        assert "DISPATCH" not in css

    def test_text_css_indent_prefixes_every_rule(self) -> None:
        from rebrew.status_style import status_text_css

        indented = status_text_css("  ")
        plain = status_text_css()
        assert indented.splitlines() == [f"  {line}" for line in plain.splitlines()]
        assert all(line.startswith("  ") for line in indented.splitlines())

    def test_legend_explains_every_status_the_page_shows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        page = (site / "index.html").read_text(encoding="utf-8")
        # Closed by default, so the reference does not push the table down.
        assert "<details class='legend'><summary>What the states and shares mean</summary>" in page
        # The two the fixture's metadata holds.
        assert "<dt class='st s-EXACT'>EXACT</dt>" in page
        assert "Compiled bytes match the target exactly." in page
        assert "<dt class='st s-NEAR_MATCHING'>NEAR_MATCHING</dt>" in page
        # A status no function has gets no line of its own (the stylesheet
        # still carries a mark rule for every status, so the check is on the
        # legend's <dt>, not on the class anywhere in the page).
        assert "<dt class='st s-PROVEN'>" not in page
        assert "<dt class='st s-COMPILE_ERROR'>" not in page

    def test_legend_lists_an_error_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A status outside the usual five is counted, so it also gets a line."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["SERVER.0x10001000"]\nstatus = "EXACT"\n["SERVER.0x10002000"]\nstatus = "COMPILE_ERROR"\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        page = (site / "index.html").read_text(encoding="utf-8")
        assert "<dt class='st s-COMPILE_ERROR'>COMPILE_ERROR</dt>" in page
        assert "The source did not compile." in page

    def test_empty_index_has_no_legend_or_map(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without a function there is no state to count, draw or explain."""
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        write_store_fixture(tmp_path / "rebrew-functions.toml", "format = 3\n", encoding="utf-8")
        for source in (tmp_path / "src").glob("*.c"):
            source.write_text("int nothing(void) { return 0; }\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        page = (site / "index.html").read_text(encoding="utf-8")
        assert "No functions recorded under <code>src</code> yet." in page
        assert "<details class='legend'>" not in page
        assert "class='map'" not in page
        assert "Matched</dt>" not in page

    def test_empty_project_names_the_directory_it_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The reversed-directory note must not echo the config key.

        The note carries the path the loader read, from the project root, so a
        reader can tell an empty directory from the wrong one and a published
        report does not name the directories above the project.
        """
        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        write_store_fixture(tmp_path / "rebrew-functions.toml", "format = 3\n", encoding="utf-8")
        for source in (tmp_path / "src").glob("*.c"):
            source.write_text("int nothing(void) { return 0; }\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        result = runner.invoke(app, ["--output", str(site)])
        assert result.exit_code == 0, result.output
        for page in ("index.html", "graph.html"):
            text = (site / page).read_text(encoding="utf-8")
            assert "No functions recorded under <code>src</code> yet." in text, page
            assert str(tmp_path) not in text, page
            assert "the project's reversed directory" not in text, page
            # The empty page names the commands that fill it, as the dashboard does.
            assert "rebrew source register" in text, page
            assert "rebrew verify" in text, page
            assert "coverage report" in text, page


class TestChromeTokens:
    """Both HTML surfaces render the shared rebrew.theme token set."""

    def test_disclosure_toggle_clears_the_target_minimum(self) -> None:
        """The ``<details>`` toggle in a cell is a pointer target.

        It is the only way to read a full string or every referring address, and
        at the 14px cell font its line box is under the 24px threshold
        (WCAG 2.2 SC 2.5.8), so the padding is pinned rather than incidental.
        Only the strings and call-graph tables have one.
        """
        from rebrew.coverage.report import _stylesheet

        rule = "td summary{cursor:pointer;padding:0.15rem 0}"
        for variant in ("strings", "graph"):
            assert rule in _stylesheet(variant)
            # A finger gets 44px.
            assert "td summary{padding-block:.75rem}" in _stylesheet(variant)
        for variant in ("index", "continuation", "imports", "note"):
            assert "td summary" not in _stylesheet(variant)

    def test_stylesheet_carries_no_comments(self) -> None:
        """The inlined report stylesheet ships without its template comments.

        ``_stylesheet`` strips them at build, like the dashboard's
        ``script_for_wire``: the template keeps them for editors, but every page
        inlines the stylesheet, paying for each comment per page.
        """
        from rebrew.coverage.report import _stylesheet

        assert "/*" not in _stylesheet()

    def test_stylesheet_variants_drop_the_rules_no_body_matches(self) -> None:
        """Every page inlines its stylesheet, so each kind has only its own parts."""
        from rebrew.compression import precompress
        from rebrew.coverage.report import _VARIANT_DROPS, _stylesheet

        parts = {
            ".map{": {"index"},
            ".c-EXACT": {"index"},
            ".counts{": {"index"},
            ".legend{": {"index", "continuation"},
            ".s-EXACT": {"index", "continuation", "graph"},
            ".functions tr{": {"index", "continuation"},
            ".strings tr{": {"strings"},
            ".graph tr{": {"graph"},
            ".pair{": {"imports"},
            "pre.mermaid{": {"graph"},
            ".source{": {"graph"},
            ".note{": {"index", "strings", "imports", "note"},
            ".pager{": {"index", "continuation", "strings", "imports"},
            "table{": {"index", "continuation", "strings", "imports", "graph"},
            ".lead{": {"index", "continuation", "strings", "imports", "note", "graph"},
        }
        for rule, kinds in parts.items():
            assert {name for name in _VARIANT_DROPS if rule in _stylesheet(name)} == kinds, rule

        sizes = {
            name: len(precompress(_stylesheet(name).encode(), "gzip") or b"")
            for name in _VARIANT_DROPS
        }
        assert max(sizes, key=sizes.__getitem__) == "index"
        assert min(sizes, key=sizes.__getitem__) == "note"

    def test_a_dropped_prefix_ends_at_a_whole_name(self) -> None:
        """``.st`` is the status word; ``.strings`` is a table of its own."""
        from rebrew.coverage.report import _drop_prefix_rules

        css = ".st{a:b}.st::before{a:b}.strings{a:b}.s-EXACT{a:b}td.st,td.mono{a:b}"
        assert _drop_prefix_rules(css, (".st", "td.st", ".s-")) == ".strings{a:b}td.mono{a:b}"

    def test_css_selectors_tolerates_unbalanced_tail(self) -> None:
        """An unbalanced brace stops collection instead of indexing past EOF."""
        from rebrew.coverage.report import _css_selectors, _reduce_rules

        assert _css_selectors("a{b:c}") == {"a"}
        assert _css_selectors("a{b:c") == set()
        assert _css_selectors("a{}b{") == {"a"}
        assert _css_selectors("@media x{a{b:c}") == set()
        assert _css_selectors("@media x{a{b:c}}") == {"a"}
        assert _reduce_rules("@media x{a{b:c}b{d:e}", lambda s: s) == ""
        assert _reduce_rules("@media x{a{b:c}}", lambda s: s) == "@media x{a{b:c}}"
        nested = "@supports y{@media x{a{b:c}d{e:f}}}"
        assert _css_selectors(nested) == {"a", "d"}
        assert (
            _reduce_rules(nested, lambda s: None if s == "d" else s)
            == "@supports y{@media x{a{b:c}}}"
        )

    def test_every_stylesheet_variant_keeps_focus_and_target_rules(self) -> None:
        """No variant silently drops the rules keyboard and pointer users need.

        Every page has the skip link and focusable links or disclosures, so
        ``:focus-visible`` (WCAG 2.4.7), the skip-link reveal, and the 2.75rem
        touch-target floor (WCAG 2.5.8) survive in every variant;
        ``_stylesheet`` also fails the build on any unclassified selector loss.
        """
        from rebrew.coverage.report import _VARIANT_DROPS, _stylesheet

        for variant in map(_stylesheet, _VARIANT_DROPS):
            assert ":focus-visible{outline:3px solid" in variant
            assert ".skip-link:focus-visible{" in variant
            assert "min-height:2.75rem" in variant

    def test_legend_stacks_on_narrow_viewports_on_both_surfaces(self) -> None:
        """At phone width the status reference is one column on both shells.

        Two columns squeeze the meaning beside a long token such as
        SIZE_MISMATCH; stacking keeps it readable on the narrow viewport both
        surfaces reflow for.
        """
        from rebrew.coverage.dashboard import INDEX_HTML
        from rebrew.coverage.dashboard_assets import VIEWS_JS_WIRE
        from rebrew.coverage.report import _stylesheet

        report = _stylesheet()
        report_narrow = report[report.find("@media screen and (max-width:40rem)") :]
        assert ".legend dl{grid-template-columns:1fr" in report_narrow
        # Dashboard: the open-contents rules ride the lazy chunk with the
        # meanings; the cold shell keeps only the closed chrome.
        assert ".legend dl{" not in INDEX_HTML
        assert ".legend dl{display:grid" in VIEWS_JS_WIRE
        assert "@media (max-width:40rem){.legend dl{grid-template-columns:1fr" in VIEWS_JS_WIRE

    def test_code_shows_the_characters_it_has(self) -> None:
        """The first code font joins ``!=`` and ``://`` into one glyph unless told not to."""
        from rebrew.coverage.dashboard import INDEX_HTML
        from rebrew.coverage.report import _stylesheet

        for variant in ("index", "continuation", "strings", "imports", "graph"):
            css = _stylesheet(variant)
            # A page kind without names or code drops those selectors.
            rule = css.split("{font-variant-ligatures:none}")[0].rpartition("}")[2]
            assert {"h1", "h2", "td.mono", "td.va"} <= set(rule.split(",")), variant
            # A later ``font`` shorthand would reset it.
            assert not re.search(r"[{;]font:", css), variant
        page = re.sub(r"\s+", "", INDEX_HTML)
        for selector in ("h1,h2{", "td.va,td.name,td.mono,code{"):
            assert "font-variant-ligatures:none" in page.split(selector)[1].split("}")[0]

    def test_a_folded_list_prints_as_one_list(self) -> None:
        """Paper hides "and N more", so a comma has to join the two parts of the list."""
        from rebrew.coverage.report import _folded, _stylesheet

        plain = _folded(list("abcde"), 2, "refs")
        assert plain.startswith(
            "<details><summary>a, b<span class='sep'>,</span> <span class='more'>"
        )
        assert plain.endswith("</summary>c, d, e</details>")
        spans = _folded(list("abcde"), 2, "refs", whole=True)
        assert (
            "<span>a,</span> <span>b<span class='sep'>,</span></span> <span class='more'>" in spans
        )
        assert spans.endswith("</summary><span>c,</span> <span>d,</span> <span>e</span></details>")
        assert _folded(["a", "b"], 2, "refs", whole=True) == "<span>a,</span> <span>b</span>"
        assert _folded([], 2, "refs", whole=True) == ""
        for variant in ("strings", "graph"):
            screen, paper = _stylesheet(variant).split("@supports selector(::details-content)")
            assert ".sep{display:none}" in screen, variant
            assert ".sep{display:inline}" in paper, variant
            # A pruned page drops selectors at each comma, one inside ``:is()`` included.
            assert ":is(" not in paper, variant
            assert (screen + paper).count("(") == (screen + paper).count(")"), variant
            # A cell's `pretty` would leave a short line in the middle of a long list.
            assert "{text-wrap:wrap}" in screen, variant

    def test_the_pager_words_stand_at_one_distance(self) -> None:
        from rebrew.coverage.report import _stylesheet

        css = _stylesheet("index")
        assert ".pager a,.pager .here,.pager .gap{min-height:2.75rem;padding-inline:.5rem;" in css
        assert ".pager .number,.pager .gap{min-width:1.75rem;padding-inline:0}" in css
        # Each link of the header keeps room for its bold form: one side for all, or the gaps differ.
        assert "@media (min-width:30rem){header nav a{justify-items:end}}" in css
        # A blocker's last line is not one short word.
        assert "text-wrap:pretty}" in css.split("td{border-bottom")[1].split("}")[0] + "}"
        assert "@media (pointer:coarse){.pager .number{min-width:2.75rem}}" in css
        # The outer padding stands outside the text edges.
        assert ".pager>:last-child{margin-inline-end:-.5rem}" in css

    def test_tokens_resolve_in_the_report_css(self) -> None:
        from rebrew.coverage import progress_svg
        from rebrew.coverage.dashboard import INDEX_HTML
        from rebrew.coverage.report import _stylesheet
        from rebrew.theme import TOKENS

        report = _stylesheet() + _stylesheet("graph")
        for shell in (report, INDEX_HTML):
            assert "var(--rb-" not in shell
        both = report + INDEX_HTML
        svg = Path(progress_svg.__file__).read_text(encoding="utf-8")
        for name, value in TOKENS.items():
            # The served copy is squeezed, so a multi-part token (the font
            # stacks) renders without the spaces after its commas.
            assert value.replace(", ", ",") in both or f'_px("{name}")' in svg, (
                f"{name} is declared but never rendered"
            )

    def test_no_colour_or_size_literal_outside_the_token_set(self) -> None:
        """A surface may not hardcode a colour or a font size.

        Chrome values come only from the token set; a literal means drift.
        Exception: status marks and the cells of the function map come from the
        verdict palette, shared by the CLI and both surfaces. The print root
        size is a share of the reader's own.
        """
        import re

        from rebrew.coverage.dashboard import INDEX_HTML
        from rebrew.coverage.report import _stylesheet
        from rebrew.status_style import STATUS_HEX
        from rebrew.theme import CELL, CELL_DARK, TOKENS, TOKENS_DARK

        allowed = {
            value
            for palette in (TOKENS, TOKENS_DARK, STATUS_HEX, DARK, CELL, CELL_DARK)
            for value in palette.values()
        } | {"80"}
        for name, shell in (("report", _stylesheet()), ("dashboard", INDEX_HTML)):
            literals = set(re.findall(r"#[0-9a-fA-F]{3,8}\b", shell)) | set(
                re.findall(r"font-size:([0-9][0-9a-z.]*)", shell)
            )
            assert not literals - allowed, f"{name}: {sorted(literals - allowed)}"

    def test_status_class_comes_from_the_vocabulary(self) -> None:
        """A status the vocabulary does not know gets no mark selector.

        The class name is what the stylesheet colours, so a token carrying
        whitespace or a stray quote would paint the cell with a mark it does
        not name. The dashboard validates its token the same way.
        """
        from rebrew.coverage.dashboard import APP_JS_WIRE
        from rebrew.coverage.report import _function_rows_html

        def row(status: str) -> dict[str, object]:
            return {
                "name": "f",
                "va": 0x401000,
                "file": "a.c",
                "status": status,
                "size": 1,
                "cflags": "",
                "blocker": "",
            }

        assert "class='st s-EXACT'" in _function_rows_html([row("EXACT")])
        unknown = _function_rows_html([row("FOO BAR")])
        assert "class='st'" in unknown
        assert "s-FOO" not in unknown
        # The served client keeps the same rule for the dashboard tables.
        assert "/^[A-Z][A-Z0-9_]*$/" in APP_JS_WIRE


class TestFunctionMap:
    """One cell per function, drawn as one dashed path per state."""

    @staticmethod
    def _cells(svg: str) -> dict[tuple[int, int], str]:
        """``{(column, row): state}`` read back from the runs of every state path."""
        import re

        found: dict[tuple[int, int], str] = {}
        for cls, inset, d in re.findall(
            r"<path class='c-(\w+)' stroke-width='([\d.]+)' stroke-dasharray='[\d. ]+' d='([^']+)'",
            svg,
        ):
            for x, y, length in re.findall(r"M([\d.]+) ([\d.]+)h([\d.]+)", d):
                for step in range(round(float(length) + 1 - float(inset))):
                    key = (int(float(x)) + step, int(float(y)))
                    assert key not in found
                    found[key] = cls
        return found

    @pytest.mark.parametrize("count", [1, 47, 48, 49, 193, 1097, 5200])
    @pytest.mark.parametrize("kind", ["wide", "narrow"])
    def test_every_function_has_its_cell_in_address_order(self, count: int, kind: str) -> None:
        from rebrew.coverage.report import _map_svg

        vocabulary = ("EXACT", "RELOC", "STUB", "PROVEN", "UNKNOWN")
        states = [vocabulary[(i * i // 7) % 5] for i in range(count)]
        svg = _map_svg(states, kind)
        columns = round(float(svg.split("viewBox='0 0 ")[1].split()[0]) + 0.3)
        cells = self._cells(svg)
        assert len(cells) == count
        assert [cells[i % columns, i // columns] for i in range(count)] == states

    def test_a_map_stays_low_and_shapes_need_room(self) -> None:
        from rebrew.coverage.report import _MAP_HEIGHT, _map_svg

        for count in (10, 300, 1500, 4000):
            box = _map_svg(["RELOC"] * count, "wide").split("viewBox='0 0 ")[1].split("'")[0]
            width, height = map(float, box.split())
            assert height / width * 1392 <= _MAP_HEIGHT
        assert "class='hole'" in _map_svg(["RELOC"] * 60, "wide")
        assert "class='hole'" not in _map_svg(["RELOC"] * 60 + ["STUB"] * 4000, "narrow")
        assert "class='hole'" in _map_svg(["PROVEN"] * 60, "wide")
        assert "class='hole'" not in _map_svg(["EXACT"] * 60, "wide")

    @pytest.mark.parametrize("variant", ["index", "strings", "graph"])
    def test_an_empty_cell_of_a_stacked_row_prints_no_label(self, variant: str) -> None:
        """An empty cell is out of the flow, so its label would land on the next row."""
        import re

        from rebrew.coverage.report import _stylesheet

        labels = re.findall(r'([^{}]+)\{content:"[^"\\]*[A-Za-z][^"]*"', _stylesheet(variant))
        assert labels
        assert all(":not(:empty)::" in selector for selector in labels), labels

    def test_map_colors_reach_both_schemes(self) -> None:
        from rebrew.coverage.report import _stylesheet
        from rebrew.theme import CELL, CELL_DARK

        css = _stylesheet()
        assert f".c-EXACT{{--c:light-dark({CELL['exact']},{CELL_DARK['exact']})}}" in css
        assert ".map path{fill:none;stroke:var(--c)}" in css

    def test_a_state_outside_the_vocabulary_is_drawn_as_unknown(self) -> None:
        from rebrew.coverage.report import _map_svg

        svg = _map_svg(["<b>'"], "wide")
        assert "class='c-UNKNOWN'" in svg
        assert "<b>" not in svg

    def test_library_names_are_not_cells(self, tmp_path: Path) -> None:
        """A header entry without a verdict names an address; no count includes it."""
        from rebrew.coverage.report import _render_index
        from rebrew.status import StatusReport

        report = StatusReport(
            target="T", total_functions=1, covered_functions=1, status_counts={"STUB": 1}
        )
        row = {"size": 4, "cflags": "", "file": "a.c", "blocker": ""}
        functions = [
            {**row, "name": "a", "va": 0x1000, "status": "STUB"},
            {**row, "name": "_malloc", "va": 0x2000, "status": "UNKNOWN", "name_only": True},
        ]
        page = _render_index("T", report, functions)[0][1]
        assert "<h2>1 function</h2><p>1 cell per function, in address order</p>" in page
        assert _fact(page, "Names from library headers") == "1"
        assert "<dt class='st s-UNKNOWN c-UNKNOWN'>" not in page
        assert "class='c-UNKNOWN'" not in page
        assert "_malloc" in page
        # The table still shows the status, so the legend explains it.
        assert "<dt class='st s-UNKNOWN'>UNKNOWN</dt>" in page


class TestTables:
    def test_a_sourced_function_without_a_verdict_is_a_stub(self, tmp_path: Path) -> None:
        """The rows follow ``rebrew status``, which counts it as STUB."""
        from rebrew.coverage.report import _collect_functions

        cfg = _write_library_header_project(tmp_path)
        rows = {fn["name"]: fn for fn in _collect_functions(cfg)}
        assert rows["a"]["status"] == "STUB"
        # A header entry with a record is a function of the count, like in status.
        assert not rows["_malloc"].get("name_only")

    def test_intake_blocker_is_not_a_blocker(self) -> None:
        """What intake writes for untouched code repeats STUB; other text stays."""
        from rebrew.coverage.report import _blocker_text
        from rebrew.intake import blocker_reason
        from rebrew.workspace.status import PENDING_BLOCKERS

        assert blocker_reason("msvc6", 100, "") in PENDING_BLOCKERS
        for pending in PENDING_BLOCKERS:
            assert _blocker_text(pending) == ""
        assert _blocker_text("register swap") == "register swap"
        assert _blocker_text(None) == ""

    def test_columns_that_say_one_thing_are_left_out(self) -> None:
        from rebrew.coverage.report import _render_index
        from rebrew.status import StatusReport

        report = StatusReport(
            target="T", total_functions=2, covered_functions=2, status_counts={"STUB": 2}
        )
        row = {"name": "f", "status": "STUB", "size": 4, "file": "a.c", "blocker": ""}
        same = [{**row, "va": va, "cflags": "/O2 /Gd"} for va in (0x1000, 0x2000)]
        page = _render_index("T", report, same)[0][1]
        assert _fact(page, "CFLAGS") == "<code>/O2 /Gd</code>"
        assert ">CFLAGS</th>" not in page
        assert ">Blocker</th>" not in page
        mixed = [same[0], {**same[1], "cflags": "/O1", "blocker": "register swap"}]
        page = _render_index("T", report, mixed)[0][1]
        assert "<dt>CFLAGS</dt>" not in page
        assert ">CFLAGS</th>" in page
        assert "<td class='blocker'>register swap</td>" in page

    def test_seven_columns_print_on_a_wide_sheet(self) -> None:
        """An upright sheet leaves the blocker about five letters a line."""
        from rebrew.coverage.report import _render_index, _stylesheet
        from rebrew.status import StatusReport

        report = StatusReport(
            target="T", total_functions=2, covered_functions=2, status_counts={"STUB": 2}
        )
        row = {"name": "f", "status": "STUB", "size": 4, "file": "a.c"}
        for flags, blocker, wide in (
            ("/O1", "swap", True),
            ("/O2", "swap", False),
            ("/O1", "", False),
        ):
            rows = [
                {**row, "va": 0x1000, "cflags": "/O2", "blocker": ""},
                {**row, "va": 0x2000, "cflags": flags, "blocker": blocker},
            ]
            page = _render_index("T", report, rows)[0][1]
            assert ("size:landscape" in page) is wide, (flags, blocker)
        # Only a screen stacks the rows: paper repeats the table's head.
        assert "@media screen and (max-width:63.99rem)" in _stylesheet("index")

    def test_long_names_break_between_words(self) -> None:
        from rebrew.coverage.report import _breakable

        assert _breakable("ReadArchiveDirectory") == "ReadArchiveDirectory"
        assert (
            _breakable("_LoadArchiveEntryDirectory@4")
            == "_Load<wbr>Archive<wbr>Entry<wbr>Directory@4"
        )
        # A leading "_", a last capital and a number after "@" stay with their word.
        assert _breakable("CreateFontIndirectW", 14) == "Create<wbr>Font<wbr>IndirectW"
        assert _breakable("_?Run@CWinApp@@UAEHXZ", 14) == "_?Run@<wbr>CWin<wbr>App@@<wbr>UAEHXZ"
        assert _breakable("src/engine/audio/mixer_core.c").count("<wbr>") == 4
        # An entity stays whole, and a run without a word end still breaks.
        mangled = "&lt;" + "q" * 60
        assert _breakable(mangled).replace("<wbr>", "") == mangled
        assert max(map(len, _breakable(mangled).split("<wbr>"))) <= 27

    @pytest.mark.parametrize("variant", ["index", "graph"])
    def test_a_name_that_fits_stays_on_one_line(self, variant: str) -> None:
        """A wide page breaks only a name over 44 characters.

        Chromium breaks at a ``<wbr>`` even under ``nowrap``, so the break points go too.
        """
        from rebrew.coverage.report import _name_cell, _stylesheet

        assert _name_cell("_LoadArchiveEntryDirectory@4").startswith("<td class='name'>")
        assert _name_cell("q" * 44).startswith("<td class='name'>")
        assert _name_cell("q" * 45).startswith("<td class='name long'>")
        # An entity is one character on the page.
        assert _name_cell("&lt;" + "q" * 43).startswith("<td class='name'>")
        wide = _stylesheet(variant).split("@media (min-width:64rem){")[1].split("@media")[0]
        for rule in (
            "td.name{white-space:nowrap}",
            "td.name wbr{display:none}",
            "td.long{white-space:normal}",
            "td.long wbr{display:inline}",
        ):
            assert rule in wide

    def test_a_printed_page_names_its_target_and_number(self) -> None:
        from rebrew.coverage.report import _page

        page = _page("T", 'a"}</style><b>', "index.html", "<p>x</p>", variant="note")
        style = page.split("<style>")[1].split("</style>")[0]
        assert style.count("{") == style.count("}")
        assert '@bottom-right{content:"Page " counter(page) " of " counter(pages)' in style
        assert "@bottom-left{content:" in style
        assert "<b>" not in page.split("</head>")[0]


def _strings_page() -> str:
    """A strings page carrying every cell shape the table can render.

    The stub PE a CLI test builds carries no data section, so
    ``rebrew coverage report`` writes a note instead of the table.  This is the
    table, with a plain cell, a cell that escapes its text, a long cell
    collapsed into a ``<details>`` disclosure and a ref list long enough to
    collapse.
    """
    from rebrew.coverage.report import _data_table, _lead, _page, _string_rows_html

    xrefs = [Xref("push", 0x1000 + i, 0x2030) for i in range(7)]
    rows = _string_rows_html(
        [
            (_ascii_string(0x2000, "short"), []),
            (_ascii_string(0x2010, "a<b"), []),
            (_ascii_string(0x2020, "A" * 100), []),
            (_ascii_string(0x2030, "referenced"), xrefs),
        ]
    )
    table = _data_table(
        "Strings",
        [("Address", "va"), "Kind", "Text", "Section", ("References", "num"), "Referenced from"],
        rows,
        kind="strings",
    )
    return _page("Strings", "server", "strings.html", _lead("4 strings") + table, variant="strings")


class TestGeneratedMarkup:
    """The pages a reader's browser parses, checked by a parser."""

    def test_every_page_validates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """One site covering every page shape, linted by Biome.

        The other assertions match source text, so a misnested table, stray
        attribute or broken inline stylesheet passes them yet changes the
        accessibility tree.  The fixture reaches every markup branch: a
        paginated function table, a string collapsing into ``<details>``, an
        import table, and the call-graph page inline and spilled.
        """
        from html_validate import assert_valid

        from rebrew.config import load_config
        from rebrew.coverage.report import _graph_body, _page, generate_report

        # Every page beyond the first of a table has the same markup branches.
        monkeypatch.setattr("rebrew.coverage.report._TABLE_PAGE_SIZE", 20)
        code = b"\x90" * 16 + b"REBREW-LONG-STRING-" + b"S" * 90 + b"\x00" * 8
        _write_project(tmp_path, pe_bytes=make_pe(code, imports=[("KERNEL32.dll", ["HeapCreate"])]))
        _write_paginated_extras(tmp_path, 20)
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        generate_report(load_config(tmp_path), site)

        # Both call-graph shapes: the inline page, and the one that links the
        # source in callgraph.mmd and shows part of the functions.
        nodes: Any = {
            f"a{i}": {"symbol": f"a{i}", "status": "STUB", "va": 0x1000 + i} for i in range(1200)
        }
        edges = [(f"a{i}", f"a{(i * 7) % 90}") for i in range(1200)]
        mermaid = "graph TD\n" + "".join(f"  {a}-->{b}\n" for a, b in edges)
        (site / "graph-spilled.html").write_text(
            _page(
                "Call graph",
                "server",
                "graph.html",
                _graph_body(mermaid, spilled=True, nodes=nodes, edges=edges, dispatch_edges=[]),
                variant="graph",
            ),
            encoding="utf-8",
        )

        pages = sorted(site.glob("*.html"))
        page_names = {page.name for page in pages}
        # >=6 alone passes if e.g. strings.html vanished but pagination added
        # a page; every primary shape must be present by name.
        assert {"index.html", "strings.html", "imports.html", "graph.html"} <= page_names, sorted(
            page_names
        )
        assert any(name.startswith("index-p") for name in page_names), sorted(page_names)
        # The shapes the other cases only assert on, so the markup check below
        # really did see them.
        index = (site / "index.html").read_text(encoding="utf-8")
        assert "<thead>" in (site / "imports.html").read_text(encoding="utf-8")
        assert "aria-label='Next page of functions'" in index
        spilled = (site / "graph-spilled.html").read_text(encoding="utf-8")
        assert "<h2>1,200 call edges between 1,200 functions</h2>" in spilled
        assert " more<span class='visually-hidden'> calling</span></span></summary>" in spilled
        (site / "strings-disclosure.html").write_text(_strings_page(), encoding="utf-8")
        assert_valid([*pages, site / "strings-disclosure.html"])

    @pytest.mark.parametrize(
        ("style", "body", "diagnostic"),
        [
            ("", "<p><div>Text</div></p>", "implicitly closes"),
            ("", "<table><div>Text</div></table>", "invalid inside"),
            ("", '<p id="one" ID="two">Text</p>', "duplicate attribute"),
            ("<style>p { colour: red; }</style>", "<p>Text</p>", "noUnknownProperty"),
        ],
    )
    def test_invalid_markup_fails(
        self, tmp_path: Path, style: str, body: str, diagnostic: str
    ) -> None:
        from html_validate import assert_valid

        page = tmp_path / "invalid.html"
        page.write_text(
            f'<!doctype html><html lang="en"><head><title>Report</title>{style}</head>'
            f"<body>{body}</body></html>",
            encoding="utf-8",
        )
        with pytest.raises(AssertionError, match=diagnostic):
            assert_valid([page])


class TestDisplayName:
    def test_decorated_symbol_uses_the_c_name(self) -> None:
        """An empty C name still displays the function, not the decoration.

        ``lstrip("_")`` left ``hook@@12`` and ``@keeps@4`` on the report,
        and it turned ``__foo`` into ``foo``. A stored name wins. A missing
        symbol still uses the file stem.
        """
        from rebrew.coverage.report import _display_name
        from rebrew.metadata.bindings import SourceBinding

        src = Path("hook.c")
        assert _display_name(SourceBinding(name="", symbol="hook@@12"), src) == "hook"
        assert _display_name(SourceBinding(name="", symbol="@keeps@4"), src) == "keeps"
        assert _display_name(SourceBinding(name="", symbol="_sleepish@4"), src) == "sleepish"
        assert _display_name(SourceBinding(name="", symbol="__foo"), src) == "_foo"
        assert _display_name(SourceBinding(name="", symbol="_foo"), src) == "foo"
        assert _display_name(SourceBinding(name="kept", symbol="hook@@12"), src) == "kept"
        assert _display_name(SourceBinding(name="", symbol=""), src) == "hook"


class TestSiteDataKinds:
    """Every file the site writes states what it carries; one that does not fails the build."""

    def test_every_written_file_is_declared(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config
        from rebrew.coverage.report import generate_report

        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        site = tmp_path / "site"
        kinds = generate_report(load_config(tmp_path), site)["kinds"]
        assert set(kinds) == {path.name for path in site.iterdir()}
        assert kinds["graph.html"] == ["call_graph"]
        assert kinds["strings.html"] == ["cross_references"]
        assert kinds["index.html"] == kinds["imports.html"] == ["none"]

    def test_an_undeclared_page_fails_the_build(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config
        from rebrew.coverage import report as report_mod

        _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
        monkeypatch.chdir(tmp_path)
        declare = report_mod._write_page

        def forgetful(path: Path, content: Any, kinds: Any, declared: Any) -> bytes:
            return declare(path, content, kinds, {} if path.name == "imports.html" else declared)

        monkeypatch.setattr(report_mod, "_write_page", forgetful)
        with pytest.raises(RuntimeError, match=r"imports\.html"):
            report_mod.generate_report(load_config(tmp_path), tmp_path / "site")

    @pytest.mark.parametrize("kinds", [(), ("none", "call_graph")])
    def test_none_stands_alone(self, tmp_path: Path, kinds: Any) -> None:
        from rebrew.coverage.report import _write_page

        with pytest.raises(ValueError, match="kinds"):
            _write_page(tmp_path / "page.html", "x", kinds, {})
        assert not (tmp_path / "page.html").exists()

    def test_prune_strips_every_codec_suffix(self, tmp_path: Path) -> None:
        """A double-suffixed sidecar (``.gz.br``) is owned and pruned."""
        from rebrew.coverage.report import _owned_report_name, _prune_stale_report_files

        assert _owned_report_name("index.html.gz.br") == "index.html"
        assert _owned_report_name("index.html.br.zst") == "index.html"
        assert _owned_report_name("keep.txt.gz") is None
        assert _owned_report_name("index.html.gz.txt") is None
        (tmp_path / "index.html").write_text("stale", encoding="utf-8")
        (tmp_path / "index.html.gz.br").write_text("stale", encoding="utf-8")
        (tmp_path / "graph.html").write_text("kept", encoding="utf-8")
        (tmp_path / "keep.txt").write_text("kept", encoding="utf-8")
        _prune_stale_report_files(tmp_path, {"graph.html"})
        assert sorted(path.name for path in tmp_path.iterdir()) == ["graph.html", "keep.txt"]


def _site_snapshot(site: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(site.iterdir()) if p.is_file()}


def test_report_write_pool_matches_one_worker_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Banded report writes must equal the one-worker bytes, job for job.

    ``generate_report`` fans (page, codec) sidecar jobs over a pool sized by
    ``available_cpus`` (capped at 8) and records each sidecar's kinds on the
    main thread.  A dropped, duplicated or misrouted job leaves a stale or
    missing sidecar behind a plausible summary.  Both runs target pre-filled
    sites (noise in every owned page and sidecar, so an unwritten one shows),
    compare every byte, and the banded run must compress on worker threads
    (else it compares the one-worker path with itself).
    """
    import threading

    from rebrew.config import load_config
    from rebrew.coverage import report as report_mod

    _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
    monkeypatch.chdir(tmp_path)
    cfg = load_config(tmp_path)

    snapshots: dict[int, dict[str, bytes]] = {}
    worker_threads: set[int] = set()
    lock = threading.Lock()
    real_precompress = report_mod.precompress

    def _recording_precompress(raw: bytes, encoding: Any) -> bytes | None:
        with lock:
            worker_threads.add(threading.get_ident())
        return real_precompress(raw, encoding)

    monkeypatch.setattr(report_mod, "precompress", _recording_precompress)
    main_thread = threading.get_ident()
    for workers, label in ((1, "serial"), (4, "banded")):
        site = tmp_path / label
        site.mkdir()
        # Pre-filled noise: an unwritten page or sidecar keeps these bytes and fails.
        for page in ("index.html", "strings.html", "imports.html", "graph.html"):
            for name in (page, *(page + suffix for suffix in (".gz", ".br", ".zst"))):
                (site / name).write_bytes(b"STALE-NOISE-" + name.encode())
        monkeypatch.setattr(report_mod, "available_cpus", lambda _w=workers: _w)
        worker_threads.clear()
        report_mod.generate_report(cfg, site)
        if label == "banded":
            assert worker_threads - {main_thread}, "banded run used no worker threads"
        snapshots[workers] = _site_snapshot(site)

    serial, banded = snapshots[1], snapshots[4]
    assert set(banded) == set(serial)
    for name in sorted(serial):
        assert banded[name] == serial[name], name
        assert not banded[name].startswith(b"STALE-NOISE-"), name
    # Planted fault: dropping the first serial page must fail the compare.
    first = next(iter(serial))
    assert banded != {name: body for name, body in serial.items() if name != first}


def test_collect_bound_sources_banded_matches_one_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Banded inventory binding must equal the one-thread list, file for file.

    ``_collect_bound_sources`` shards at >=256 sources when more than one CPU
    is available. A dropped, duplicated or reordered chunk invents or drops
    anchor bindings on the coverage report. An odd size (257) spans empty
    tail slots across 4 bands; the banded run must open a pool (else it
    compares the one-thread path with itself). Dropping the first serial
    file is a planted fault the compare must reject.
    """
    import concurrent.futures
    import threading

    from rebrew.coverage import report as report_mod

    sources: list[Path] = []
    for i in range(257):
        path = tmp_path / f"f{i:03d}.c"
        path.write_text(
            f"/* ADDRESS: SERVER 0x{0x10000000 + i * 0x10:08x} */\n"
            f"int f{i}(void) {{ return {i}; }}\n",
            encoding="utf-8",
        )
        sources.append(path)

    monkeypatch.setattr(report_mod, "available_cpus", lambda: 1)
    serial = report_mod._collect_bound_sources(
        sources,
        target=None,
        metadata_dir=None,
        project_root=tmp_path,
        function_entries=None,
    )

    pool_workers: list[int] = []
    worker_threads: set[int] = set()
    lock = threading.Lock()

    class _RecordingPool(concurrent.futures.ThreadPoolExecutor):
        def __init__(self, max_workers: int = 1, **kw: Any) -> None:
            pool_workers.append(max_workers)
            super().__init__(max_workers=max_workers, **kw)

        def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Any:  # type: ignore[override]
            def _wrap(*a: Any, **k: Any) -> Any:
                with lock:
                    worker_threads.add(threading.get_ident())
                return fn(*a, **k)

            return super().submit(_wrap, *args, **kwargs)

    monkeypatch.setattr(report_mod, "context_thread_pool", lambda n: _RecordingPool(max_workers=n))
    monkeypatch.setattr(report_mod, "available_cpus", lambda: 4)
    banded = report_mod._collect_bound_sources(
        sources,
        target=None,
        metadata_dir=None,
        project_root=tmp_path,
        function_entries=None,
    )
    assert pool_workers == [4], "banded path did not open a 4-worker pool"
    assert worker_threads - {threading.get_ident()}, "banded path used no worker threads"
    assert [path for path, _ in banded] == [path for path, _ in serial] == sources
    assert [annos for _, annos in banded] == [annos for _, annos in serial]
    assert [annos for _, annos in banded] != [annos for _, annos in serial[1:]]


def test_report_write_pool_caps_workers_at_available_cpus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The report writer pool sizes from affinity, not host CPU count."""
    import concurrent.futures

    from rebrew.config import load_config
    from rebrew.coverage import report as report_mod

    _write_project(tmp_path, pe_bytes=make_pe(b"\x90" * 32))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(report_mod, "available_cpus", lambda: 1)

    seen: list[int] = []

    class _RecordingPool(concurrent.futures.ThreadPoolExecutor):
        def __init__(self, max_workers: int = 1, **kw: Any) -> None:
            seen.append(max_workers)
            super().__init__(max_workers=max_workers, **kw)

    # generate_report opens its pool via rebrew.utils.context_thread_pool;
    # patch the report module's binding so the recording pool observes the call.
    monkeypatch.setattr(report_mod, "context_thread_pool", lambda n: _RecordingPool(max_workers=n))
    report_mod.generate_report(load_config(tmp_path), tmp_path / "site")
    assert seen == [1]


def test_available_cpus_falls_through_zero_and_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every rung of the affinity ladder falls through on 0 or ``None``.

    ``utils.available_cpus`` (sole sizing source for the report writer and
    warm-sessions pools) tries ``os.process_cpu_count()``,
    ``os.sched_getaffinity``, then ``os.cpu_count``.  A first-rung 0 is not
    "no CPUs"; a raising ``sched_getaffinity`` must not mask the host count.
    """
    import os as _os

    from rebrew.utils import available_cpus

    monkeypatch.setattr(_os, "cpu_count", lambda: 16)
    monkeypatch.setattr(_os, "process_cpu_count", lambda: 0)
    monkeypatch.setattr(_os, "sched_getaffinity", lambda pid: {0, 1})
    assert available_cpus() == 2
    monkeypatch.setattr(_os, "process_cpu_count", lambda: None)

    def _raising(pid: int) -> set[int]:
        raise OSError("no affinity")

    monkeypatch.setattr(_os, "sched_getaffinity", _raising)
    assert available_cpus() == 16
    monkeypatch.setattr(_os, "sched_getaffinity", lambda pid: set())
    assert available_cpus() == 16
    monkeypatch.delattr(_os, "sched_getaffinity", raising=False)
    monkeypatch.setattr(_os, "cpu_count", lambda: None)
    assert available_cpus() == 1
