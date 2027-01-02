"""Tests for rebrew.depgraph graph building and rendering."""

import json
from types import SimpleNamespace
lazy from pathlib import Path
lazy from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source

from rebrew.data.scan import DispatchEntry, DispatchTable
from rebrew.depgraph import (
    NodeInfo,
    _focus_graph,
    _sanitize_id,
    build_graph,
    render_dot,
    render_mermaid,
    render_summary,
)


class TestExtractCallees:
    """Extern callees surface as graph edges through ``build_graph``."""

    def _edges(self, tmp_path, externs: list[str]) -> list[tuple[str, str]]:
        lines = [f"extern int __cdecl {ext}(void);" for ext in externs]
        lines.extend(
            [
                "/* ADDRESS: SERVER 0x10001000 */",
                f"int __cdecl FuncA(void) {{ {' '.join(ext + '();' for ext in externs)} return 0; }}",
            ]
        )
        write_source(
            tmp_path / "FuncA.c",
            "\n".join(lines),
            metadata_fields={
                "SERVER.0x10001000": {
                    "size": 100,
                    "symbol": "_FuncA",
                    "status": "RELOC",
                }
            },
        )
        cfg = SimpleNamespace(metadata_dir=tmp_path, module=None, source_ext=".c", shared_dir=None)
        _, edges, _ = build_graph(tmp_path, cfg=cfg)
        return edges

    def test_basic_extern(self, tmp_path) -> None:
        edges = self._edges(tmp_path, ["FooBar", "BazQux"])
        callees = {b for _, b in edges}
        assert "FooBar" in callees
        assert "BazQux" in callees

    def test_filters_stdlib(self, tmp_path) -> None:
        edges = self._edges(tmp_path, ["malloc", "strlen", "MyFunc"])
        callees = {b for _, b in edges}
        assert "malloc" not in callees
        assert "strlen" not in callees
        assert "MyFunc" in callees

    def test_no_extern(self, tmp_path) -> None:
        write_source(
            tmp_path / "FuncA.c",
            "/* ADDRESS: SERVER 0x10001000 */\nint __cdecl FuncA(void) { return 0; }\n",
            metadata_fields={
                "SERVER.0x10001000": {"size": 100, "symbol": "_FuncA", "status": "RELOC"}
            },
        )
        cfg = SimpleNamespace(metadata_dir=tmp_path, module=None, source_ext=".c", shared_dir=None)
        _, edges, _ = build_graph(tmp_path, cfg=cfg)
        assert edges == []


class TestBuildGraph:
    def _cfg(self, d) -> SimpleNamespace:
        """Minimal cfg so build_graph overlays the per-dir metadata."""
        return SimpleNamespace(metadata_dir=d, module=None, source_ext=".c", shared_dir=None)

    def _make_c_file(self, d, name, va, status, origin, externs=None) -> None:
        """Helper to create a minimal .c file with annotations."""
        lines = [f"extern int __cdecl {ext}(void);" for ext in externs or []]
        lines.extend(
            [
                f"/* ADDRESS: SERVER 0x{va:08x} */",
                f"int __cdecl {name}(void) {{ {' '.join(ext + '();' for ext in externs or [])} return 0; }}",
            ]
        )
        write_source(
            d / f"{name}.c",
            "\n".join(lines),
            metadata_fields={
                f"SERVER.0x{va:08x}": {
                    "size": 100,
                    "cflags": "/O2 /Gd",
                    "symbol": f"_{name}",
                    "status": status,
                }
            },
        )

    def _va_key(self, va: int) -> str:
        return f"va:0x{va:08x}"

    def test_basic_graph(self, tmp_path) -> None:
        self._make_c_file(tmp_path, "FuncA", 0x10001000, "RELOC", "GAME", ["FuncB"])
        self._make_c_file(tmp_path, "FuncB", 0x10002000, "STUB", "GAME")
        nodes, edges, dispatch_edges = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        assert self._va_key(0x10001000) in nodes
        assert self._va_key(0x10002000) in nodes
        assert nodes[self._va_key(0x10001000)]["symbol"] == "_FuncA"
        assert (self._va_key(0x10001000), self._va_key(0x10002000)) in edges
        assert dispatch_edges == []

    def test_symbol_spellings_share_one_node(self, tmp_path) -> None:
        """``_foo`` and ``foo`` spellings key one VA node, not two."""
        self._make_c_file(tmp_path, "foo", 0x10001000, "RELOC", "GAME", ["_foo"])
        nodes, edges, _ = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        assert list(nodes) == [self._va_key(0x10001000)]
        assert edges == []  # the extern resolves to the same node: no self-edge

    def test_unknown_callee(self, tmp_path) -> None:
        self._make_c_file(tmp_path, "FuncA", 0x10001000, "RELOC", "GAME", ["UnknownFunc"])
        nodes, edges, dispatch_edges = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        assert "UnknownFunc" in nodes
        assert nodes["UnknownFunc"]["status"] == "UNKNOWN"
        assert (self._va_key(0x10001000), "UnknownFunc") in edges

    def test_address_zero_and_an_unaddressed_callee_are_distinct(self, tmp_path) -> None:
        self._make_c_file(tmp_path, "Entry", 0, "STUB", "GAME", ["UnknownFunc"])
        nodes, edges, _ = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        assert nodes[self._va_key(0)]["va"] == 0
        assert nodes["UnknownFunc"]["va"] is None
        assert (self._va_key(0), "UnknownFunc") in edges

    def test_no_self_edges(self, tmp_path) -> None:
        self._make_c_file(tmp_path, "FuncA", 0x10001000, "RELOC", "GAME", ["FuncA"])
        _, edges, _ = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        assert edges == []

    def test_merged_tu_externs_stay_with_their_block(self, tmp_path) -> None:
        """Each annotation block contributes only its own externs: no false
        FuncA -> Helper edge from FuncB's block in a merged TU."""
        write_source(
            tmp_path / "merged.c",
            "extern int __cdecl Other(void);\nextern int __cdecl Helper(void);\n/* ADDRESS: SERVER 0x10001000 */\nint __cdecl FuncA(void) { return Other(); }\n/* ADDRESS: SERVER 0x10002000 */\nint __cdecl FuncB(void) { return Helper(); }\n",
            metadata_fields={
                "SERVER.0x10001000": {"status": "RELOC"},
                "SERVER.0x10002000": {"status": "STUB"},
            },
        )
        _, edges, _ = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        by_caller = {a for a, _ in edges}
        assert self._va_key(0x10001000) in by_caller
        assert self._va_key(0x10002000) in by_caller
        callees_a = {b for a, b in edges if a == self._va_key(0x10001000)}
        callees_b = {b for a, b in edges if a == self._va_key(0x10002000)}
        assert "Other" in callees_a
        assert "Helper" not in callees_a
        assert "Helper" in callees_b
        assert "Other" not in callees_b

    def test_sparse_uses_keep_declaration_order_and_global_callees(self, tmp_path: Path) -> None:
        lines = [f"extern int __cdecl Imported{i}(void);" for i in range(20)]
        lines.extend(
            [
                "int (*global_fn)(void) = Imported7;",
                "/* ADDRESS: SERVER 0x10001000 */",
                "int __cdecl FuncA(void) { return Imported12() + Imported2(); }",
                "/* ADDRESS: SERVER 0x10002000 */",
                "int __cdecl FuncB(void) { return 0; }",
            ]
        )
        write_source(
            tmp_path / "merged.c",
            "\n".join(lines),
            metadata_fields={
                "SERVER.0x10001000": {"status": "RELOC"},
                "SERVER.0x10002000": {"status": "STUB"},
            },
        )
        _, edges, _ = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        assert edges == [
            (self._va_key(0x10001000), "Imported2"),
            (self._va_key(0x10001000), "Imported7"),
            (self._va_key(0x10001000), "Imported12"),
            (self._va_key(0x10002000), "Imported7"),
        ]

    def test_multi_function_file(self, tmp_path) -> None:
        """build_graph captures ALL annotations of a multi-function file.

        Regression: using parse_c_file (single) instead of read_source_bindings
        processed only the first annotation.
        """
        write_source(
            tmp_path / "multi.c",
            "/* ADDRESS: SERVER 0x10001000 */\nint __cdecl FirstFunc(void) { return 0; }\n/* ADDRESS: SERVER 0x10002000 */\nint __cdecl SecondFunc(void) { return 0; }\n",
            metadata_fields={
                "SERVER.0x10001000": {"status": "RELOC"},
                "SERVER.0x10002000": {"status": "STUB"},
            },
        )
        nodes, _, _ = build_graph(tmp_path, cfg=self._cfg(tmp_path))
        assert self._va_key(0x10001000) in nodes, (
            "First annotation in multi-function file should be captured"
        )
        assert self._va_key(0x10002000) in nodes, (
            "Second annotation in multi-function file should be captured"
        )
        assert nodes[self._va_key(0x10001000)]["status"] == "RELOC"
        assert nodes[self._va_key(0x10002000)]["status"] == "STUB"

    def test_dispatch_tables_add_nodes_and_edges(self, tmp_path) -> None:
        """build_graph folds dispatch table entries into dispatch_edges."""
        self._make_c_file(tmp_path, "FuncA", 0x10001000, "RELOC", "GAME")
        self._make_c_file(tmp_path, "FuncB", 0x10002000, "EXACT", "GAME")

        tbl = DispatchTable(
            va=0x20000000,
            section=".rdata",
            entries=[
                DispatchEntry(target_va=0x10001000, name="_FuncA", status="RELOC"),
                DispatchEntry(target_va=0x10002000, name="_FuncB", status="EXACT"),
                # Unresolved target: becomes a VA-based placeholder node
                DispatchEntry(target_va=0x10003000, name="", status=""),
            ],
        )

        nodes, edges, dispatch_edges = build_graph(
            tmp_path, cfg=self._cfg(tmp_path), dispatch_tables=[tbl]
        )

        dispatch_node = "dispatch_0x20000000"
        assert dispatch_node in nodes
        assert nodes[dispatch_node]["status"] == "DISPATCH"
        assert nodes[dispatch_node]["va"] == 0x20000000

        # dispatch_edges connect the virtual node to every entry target
        dispatch_targets = {b for a, b in dispatch_edges if a == dispatch_node}
        assert self._va_key(0x10001000) in dispatch_targets
        assert self._va_key(0x10002000) in dispatch_targets
        # Unresolved entry resolves to VA-based placeholder
        assert "fn_0x10003000" in dispatch_targets

    def test_no_dispatch_when_tables_none(self, tmp_path) -> None:
        """dispatch_tables=None (default) produces empty dispatch_edges."""
        self._make_c_file(tmp_path, "FuncA", 0x10001000, "EXACT", "GAME")
        _, _, dispatch_edges = build_graph(tmp_path, cfg=self._cfg(tmp_path), dispatch_tables=None)
        assert dispatch_edges == []

    def test_multiple_dispatch_tables(self, tmp_path) -> None:
        """Multiple dispatch tables each get their own virtual node."""
        self._make_c_file(tmp_path, "FuncX", 0x10001000, "EXACT", "GAME")

        tbl1 = DispatchTable(
            va=0x20000000,
            section=".rdata",
            entries=[
                DispatchEntry(target_va=0x10001000, name="_FuncX", status="EXACT"),
                DispatchEntry(target_va=0x10001000, name="_FuncX", status="EXACT"),
                DispatchEntry(target_va=0x10001000, name="_FuncX", status="EXACT"),
            ],
        )
        tbl2 = DispatchTable(
            va=0x20001000,
            section=".data",
            entries=[
                DispatchEntry(target_va=0x10001000, name="_FuncX", status="EXACT"),
                DispatchEntry(target_va=0x10001000, name="_FuncX", status="EXACT"),
                DispatchEntry(target_va=0x10001000, name="_FuncX", status="EXACT"),
            ],
        )

        nodes, _, dispatch_edges = build_graph(
            tmp_path, cfg=self._cfg(tmp_path), dispatch_tables=[tbl1, tbl2]
        )

        assert "dispatch_0x20000000" in nodes
        assert "dispatch_0x20001000" in nodes
        dispatchers = {a for a, _ in dispatch_edges}
        assert "dispatch_0x20000000" in dispatchers
        assert "dispatch_0x20001000" in dispatchers


def test_call_in_an_outer_tail_keeps_the_outer_caller(monkeypatch) -> None:
    """A short range nested in a longer one must not drop calls past it."""
    from rebrew.binary.analysis import Xref
    from rebrew.depgraph import binary_call_edges

    monkeypatch.setattr(
        "rebrew.binary.analysis.scan_references",
        lambda info: [Xref(kind="call", from_va=0x1200, to_va=0x2000)],
    )
    edges = binary_call_edges(
        None,
        [(0x1000, 0x1300, "outer"), (0x1100, 0x1120, "inner"), (0x2000, 0x2010, "callee")],
    )
    assert edges == [("outer", "callee")]


def test_sanitize_id_avoids_collisions() -> None:
    assert _sanitize_id("foo-bar") != _sanitize_id("foo bar")


class TestFocusGraph:
    def test_focus(self) -> None:
        nodes: dict[str, NodeInfo] = {
            "A": {"status": "RELOC", "va": 1, "file": "a.c"},
            "B": {"status": "STUB", "va": 2, "file": "b.c"},
            "C": {"status": "EXACT", "va": 3, "file": "c.c"},
        }
        edges = [("A", "B"), ("B", "C")]
        fn, _, _ = _focus_graph(nodes, edges, "B", depth=1)
        assert "A" in fn
        assert "B" in fn
        assert "C" in fn

    def test_single_hop_retains_edges_between_neighbours(self) -> None:
        nodes: dict[str, NodeInfo] = {
            name: {"status": "RELOC", "va": i, "file": ""}
            for i, name in enumerate(("A", "B", "C", "D"))
        }
        calls = [("A", "B"), ("B", "C"), ("C", "D")]
        dispatch = [("C", "A"), ("D", "B")]
        subgraph, call_edges, dispatch_edges = _focus_graph(nodes, calls, "A", 1, dispatch)
        assert list(subgraph) == ["A", "B", "C"]
        assert call_edges == [("A", "B"), ("B", "C")]
        assert dispatch_edges == [("C", "A")]

    def test_focus_depth_0(self) -> None:
        nodes: dict[str, NodeInfo] = {
            "A": {"status": "RELOC", "va": 1, "file": "a.c"},
            "B": {"status": "STUB", "va": 2, "file": "b.c"},
        }
        edges = [("A", "B")]
        fn, _, _ = _focus_graph(nodes, edges, "A", depth=0)
        assert "A" in fn
        assert "B" not in fn

    def test_focus_not_found(self) -> None:
        nodes: dict[str, NodeInfo] = {"A": {"status": "RELOC", "va": 1, "file": ""}}
        fn, _, _ = _focus_graph(nodes, [], "NONEXISTENT")
        assert fn == {}

    def test_focus_includes_dispatch_neighbours(self) -> None:
        """_focus_graph BFS traverses dispatch edges when finding neighbours.

        Graph:
          dispatch_0x20000000 --dispatch--> FuncA  (depth 1 from FuncA)
          dispatch_0x20000000 --dispatch--> FuncB  (depth 2 from FuncA)

        At depth=1 the focus BFS reaches the dispatch node (1 hop).
        At depth=2 it additionally reaches FuncB (via dispatch node -> FuncB).
        """
        nodes: dict[str, NodeInfo] = {
            "FuncA": {"status": "RELOC", "va": 1, "file": "a.c"},
            "dispatch_0x20000000": {"status": "DISPATCH", "va": 0x20000000, "file": ""},
            "FuncB": {"status": "EXACT", "va": 2, "file": "b.c"},
        }
        edges: list[tuple[str, str]] = []
        dispatch_edges = [("dispatch_0x20000000", "FuncA"), ("dispatch_0x20000000", "FuncB")]

        # depth=1: only the dispatch node is reachable (1 hop)
        fn1, _, _ = _focus_graph(nodes, edges, "FuncA", depth=1, dispatch_edges=dispatch_edges)
        assert "FuncA" in fn1
        assert "dispatch_0x20000000" in fn1
        assert "FuncB" not in fn1  # 2 hops away — beyond depth=1

        # depth=2: dispatch node and FuncB both reachable
        fn2, _, fde2 = _focus_graph(nodes, edges, "FuncA", depth=2, dispatch_edges=dispatch_edges)
        assert "FuncA" in fn2
        assert "dispatch_0x20000000" in fn2
        assert "FuncB" in fn2
        # Dispatch edge to FuncB should be preserved in the filtered set
        assert ("dispatch_0x20000000", "FuncB") in fde2


class TestRenderers:
    def _sample(self) -> tuple[dict[str, NodeInfo], list[tuple[str, str]]]:
        nodes: dict[str, NodeInfo] = {
            "FuncA": {"status": "RELOC", "va": 1, "file": "a.c"},
            "FuncB": {"status": "STUB", "va": 2, "file": "b.c"},
            "Unknown": {"status": "UNKNOWN", "va": 0, "file": ""},
        }
        edges = [("FuncA", "FuncB"), ("FuncA", "Unknown")]
        return nodes, edges

    def test_mermaid_output(self) -> None:
        nodes, edges = self._sample()
        result = render_mermaid(nodes, edges)
        assert "graph LR" in result
        assert "FuncA" in result
        assert "FuncB" in result
        assert "n_FuncA_" in result
        assert "n_FuncB_" in result
        assert "classDef exact" in result

    def test_hostile_symbol_cannot_close_the_label(self) -> None:
        """A symbol name is read out of the binary, so a quote in one must not
        end the Mermaid node label and append graph statements."""
        nodes = {
            "FuncA": {
                "status": "EXACT",
                "va": 1,
                "file": "",
                "symbol": 'evil"]:::exact\n    click A "javascript:alert(1)"',
            }
        }
        result = render_mermaid(nodes, [])
        # The quote is neutralized and the newline folded to a space, so the
        # text stays one escaped label instead of a second graph statement.
        assert "&quot;" in result
        assert 'evil"]:::' not in result
        assert "click A &quot;javascript" in result
        assert "\n    click A" not in result

    def test_hostile_symbol_cannot_close_a_dot_label(self) -> None:
        """Same name, Graphviz DOT branch: it must not append an attribute."""
        nodes = {
            "FuncA": {
                "status": "EXACT",
                "va": 1,
                "file": "",
                "symbol": 'evil", shape=box, URL="javascript:alert(1)',
            }
        }
        result = render_dot(nodes, [])
        assert 'URL=\\"javascript' in result
        assert 'evil", shape' not in result

    def test_hostile_status_cannot_close_a_label(self) -> None:
        """Both renderers escape status text inside the node label."""
        nodes = {
            "FuncA": {
                "status": 'EXACT", URL="javascript:alert(1)',
                "va": 1,
                "file": "",
                "symbol": "FuncA",
            }
        }
        mermaid, dot = render_mermaid(nodes, []), render_dot(nodes, [])
        # Each renderer has its own escape, and the other renderer's escape
        # in the wrong output would still close the label there: a Mermaid
        # label carrying \" ends the quoted string and the javascript: URL
        # becomes a live attribute again (and vice versa for DOT).
        for result in (mermaid, dot):
            assert 'URL="javascript' not in result
        # Pin the escaped label text itself, not the whole document: the
        # Mermaid header legitimately carries \" in its theme JSON.
        assert "EXACT&quot;, URL=&quot;javascript:alert(1)" in mermaid
        assert 'EXACT\\", URL=\\"javascript:alert(1)' in dot

    def test_carriage_return_is_folded_out_of_a_dot_label(self) -> None:
        """A CR is a line break to some renderers; DOT folds both."""
        nodes = {"FuncA": {"status": "EXACT", "va": 1, "file": "", "symbol": "a\rb"}}
        assert "\r" not in render_dot(nodes, [])

    def test_graph_chrome_comes_from_the_token_set(self) -> None:
        """Node stroke, node label and the dispatch mark read rebrew.theme.

        The exported graph ships beside the report, so its chrome is the same
        chrome; a literal here would drift the moment a token changes.
        """
        from rebrew.status_style import STATUS_HEX
        from rebrew.theme import TOKENS

        nodes, edges = self._sample()
        nodes["Jtbl"] = {"status": "DISPATCH", "va": 3, "file": ""}
        edges.append(("FuncA", "Jtbl"))
        mermaid = render_mermaid(nodes, edges)
        dot = render_dot(nodes, edges)
        for chrome in (f"stroke:{TOKENS['ink']}", f"color:{TOKENS['surface']}"):
            assert chrome in mermaid
        assert f'color="{TOKENS["ink"]}"' in dot
        assert f'fontcolor="{TOKENS["surface"]}"' in dot
        assert f"fill:{STATUS_HEX['DISPATCH']}" in mermaid

    def test_mermaid_opens_in_the_report_chrome_not_the_stock_theme(self) -> None:
        """The init directive paints the file, so no viewer supplies a default.

        Without it a viewer falls back to Mermaid's own theme: Trebuchet
        labels in HTML foreignObjects and its own edge grey, neither of which
        is in the token set. DOT has no directive, so its font and edge colour
        are set on the graph itself.
        """
        from rebrew.theme import TOKENS

        nodes, edges = self._sample()
        first = render_mermaid(nodes, edges).splitlines()[0]
        # Mermaid 11 and 13 refuse the whole file when the word "init:" is missing.
        assert first.startswith("%%{init: ") and first.endswith("}%%")
        init = json.loads(first[len("%%{init: ") : -3])
        assert init["theme"] == "base"
        assert init["themeVariables"]["fontFamily"] == TOKENS["mono"]
        assert init["themeVariables"]["lineColor"] == TOKENS["line"]
        assert init["themeVariables"]["nodeBorder"] == TOKENS["ink"]
        # HTML labels would put the token font nowhere: it is a foreignObject.
        assert init["flowchart"]["htmlLabels"] is False

        dot = render_dot(nodes, edges)
        dot_font = TOKENS["mono"].split(",", 1)[0].strip().strip('"')
        assert f'fontname="{dot_font}"' in dot
        assert f'edge [color="{TOKENS["line"]}"];' in dot

    def test_mermaid_dispatch_style(self) -> None:
        """Dispatch edges render as dashed arrows (..>) in mermaid output."""
        nodes: dict[str, NodeInfo] = {
            "dispatch_0x20000000": {"status": "DISPATCH", "va": 0x20000000, "file": ""},
            "FuncA": {"status": "EXACT", "va": 1, "file": "a.c"},
        }
        edges: list[tuple[str, str]] = []
        dispatch_edges = [("dispatch_0x20000000", "FuncA")]
        result = render_mermaid(nodes, edges, dispatch_edges)
        assert "..>" in result
        assert "classDef dispatch" in result

    def test_mermaid_no_dispatch_edges_when_empty(self) -> None:
        """No dashed arrows appear when dispatch_edges is empty or None."""
        nodes, edges = self._sample()
        for de in (None, []):
            result = render_mermaid(nodes, edges, de)
            assert "..>" not in result

    def test_dot_output(self) -> None:
        nodes, edges = self._sample()
        result = render_dot(nodes, edges)
        assert "digraph G" in result
        assert "FuncA" in result
        assert "->" in result

    @pytest.mark.parametrize(("render", "arrow"), [(render_dot, "->"), (render_mermaid, "-->")])
    def test_repeated_implicit_endpoints_share_an_id(self, render: Any, arrow: str) -> None:
        nodes, _ = self._sample()
        edges = [("FuncA", "external.target"), ("FuncB", "external.target")]
        result = render(nodes, [*edges, edges[0]], [edges[0]])
        for source, target in edges:
            edge = f"{_sanitize_id(source)} {arrow} {_sanitize_id(target)}"
            assert result.count(edge) == 1

    def test_dot_matching_reloc_color(self) -> None:
        """NEAR_MATCHING uses the report amber, with surface type (AA on that fill)."""
        from rebrew.status_style import STATUS_HEX
        from rebrew.theme import TOKENS

        nodes: dict[str, NodeInfo] = {"FuncM": {"status": "NEAR_MATCHING", "va": 1, "file": "m.c"}}
        result = render_dot(nodes, [])
        assert STATUS_HEX["NEAR_MATCHING"] in result
        assert f'fontcolor="{TOKENS["surface"]}"' in result
        assert "#f39c12" not in result

    def test_dot_dispatch_style(self) -> None:
        """Dispatch edges render with style=dashed in DOT output."""
        nodes: dict[str, NodeInfo] = {
            "dispatch_0x20000000": {"status": "DISPATCH", "va": 0x20000000, "file": ""},
            "FuncA": {"status": "EXACT", "va": 1, "file": "a.c"},
        }
        edges: list[tuple[str, str]] = []
        dispatch_edges = [("dispatch_0x20000000", "FuncA")]
        result = render_dot(nodes, edges, dispatch_edges)
        assert "style=dashed" in result

    def test_dot_dispatch_node_color(self) -> None:
        """Dispatch nodes use the report header ink, not a purple chart default."""
        from rebrew.status_style import STATUS_HEX

        nodes: dict[str, NodeInfo] = {
            "dispatch_0x20000000": {"status": "DISPATCH", "va": 0x20000000, "file": ""},
        }
        result = render_dot(nodes, [])
        assert STATUS_HEX["DISPATCH"] in result
        assert "#9b59b6" not in result

    def test_status_fills_match_report_marks(self) -> None:
        """Graph fills are the report marks. STUB is slate, not an error red."""
        from rebrew.status_style import STATUS_HEX
        from rebrew.theme import TOKENS

        nodes: dict[str, NodeInfo] = {
            "FuncA": {"status": "EXACT", "va": 1, "file": "a.c"},
            "FuncB": {"status": "STUB", "va": 2, "file": "b.c"},
        }
        mermaid = render_mermaid(nodes, [])
        dot = render_dot(nodes, [])
        assert f"fill:{STATUS_HEX['EXACT']}" in mermaid
        assert f"fill:{STATUS_HEX['STUB']}" in mermaid
        assert f"stroke:{TOKENS['ink']}" in mermaid
        assert STATUS_HEX["STUB"] in dot
        for stale in ("#e74c3c", "#2ecc71", "#9b59b6", "#3498db", "#f39c12"):
            assert stale not in mermaid
            assert stale not in dot

    def test_machine_verdict_nodes_get_their_own_mark(self) -> None:
        """A COMPILE_ERROR node is a verdict in both renderers, not UNKNOWN gray.

        DOT fills from STATUS_HEX directly; Mermaid needs a classDef of its
        own or it silently falls back to the UNKNOWN fill.
        """
        from rebrew.status_style import STATUS_HEX

        nodes: dict[str, NodeInfo] = {
            "Broken": {"status": "COMPILE_ERROR", "va": 1, "file": "b.c"},
            "NotRun": {"status": "NOT_RUN", "va": 2, "file": "n.c"},
            "Unknown": {"status": "UNKNOWN", "va": 0, "file": ""},
        }
        mermaid = render_mermaid(nodes, [])
        assert "classDef tooling_error" in mermaid
        assert ":::tooling_error" in mermaid
        assert f"fill:{STATUS_HEX['COMPILE_ERROR']}" in mermaid
        # One classDef per class name, however many statuses share it.
        class_defs = [ln for ln in mermaid.splitlines() if ln.strip().startswith("classDef")]
        assert len(class_defs) == len({ln.split()[1] for ln in class_defs})
        assert STATUS_HEX["COMPILE_ERROR"] in render_dot(nodes, [])
        assert STATUS_HEX["NOT_RUN"] in render_dot(nodes, [])

    def test_summary_output(self) -> None:
        nodes, edges = self._sample()
        result = render_summary(nodes, edges)
        assert "Nodes:" in result
        assert "Edges:" in result
        assert "RELOC" in result
        assert "STUB" in result
        # Verify actual counts (3 nodes, 2 edges in sample). The status
        # buckets also print 1s and 2s, so a bare digit check would pass on
        # any summary at all: pin the counts to their labelled lines.
        assert "Nodes: 3 (" in result
        assert "Edges: 2" in result
        assert "  RELOC: 1" in result
        assert "  STUB: 1" in result
        assert "  UNKNOWN: 1" in result

    def test_summary_with_dispatch(self) -> None:
        """Summary reports dispatch node and edge counts when present."""
        nodes: dict[str, NodeInfo] = {
            "FuncA": {"status": "EXACT", "va": 1, "file": "a.c"},
            "dispatch_0x20000000": {"status": "DISPATCH", "va": 0x20000000, "file": ""},
        }
        edges: list[tuple[str, str]] = []
        dispatch_edges = [("dispatch_0x20000000", "FuncA")]
        result = render_summary(nodes, edges, dispatch_edges)
        assert "dispatch" in result
        assert "DISPATCH" in result

    def test_summary_blockers_keep_first_edge_order_at_the_limit(self) -> None:
        targets = [f"unresolved_{i}" for i in reversed(range(12))]
        nodes: dict[str, NodeInfo] = {
            name: {"status": "UNKNOWN", "va": None, "file": ""} for name in targets
        }
        edges = [("caller", name) for name in targets]
        dispatch = [("table", targets[-1])]
        result = render_summary(nodes, edges, dispatch)
        ranking = result.split("Top unreversed blockers (called by most):\n", 1)[1]
        assert [line.strip().split(":", 1)[0] for line in ranking.splitlines()] == [
            f"- {name}" for name in [targets[-1], *targets[:9]]
        ]

    def test_summary_with_non_standard_statuses(self) -> None:
        """Summary reports non-standard statuses such as SKIP and SIZE_MISMATCH."""
        nodes: dict[str, NodeInfo] = {
            "FuncA": {"status": "SKIP", "va": 1, "file": "a.c"},
            "FuncB": {"status": "SIZE_MISMATCH", "va": 2, "file": "b.c"},
        }
        result = render_summary(nodes, [])
        assert "SKIP: 1" in result
        assert "SIZE_MISMATCH: 1" in result


class TestEdgeCases:
    def test_sanitize_id_empty_fallback(self) -> None:
        # Exact: a fallback prefix alone also passes "n_node_<anything>",
        # including a constant suffix that collides every all-punctuation
        # name onto one graph node.
        assert _sanitize_id("!!!") == "n_node_000000c6"
        assert _sanitize_id("") == "n_node_00000000"
        assert _sanitize_id("!!!") != _sanitize_id("???")

    def test_unreadable_source_skipped(self, tmp_path) -> None:
        """A listed source vanished from disk: no edges, no crash (leaf)."""
        write_source(
            tmp_path / "FuncA.c",
            "extern int __cdecl FooBar(void);\n/* ADDRESS: SERVER 0x10001000 */\nint __cdecl FuncA(void) { return FooBar(); }\n",
            metadata_fields={
                "SERVER.0x10001000": {"size": 100, "symbol": "_FuncA", "status": "RELOC"}
            },
        )
        (tmp_path / "FuncA.c").unlink()
        cfg = SimpleNamespace(metadata_dir=tmp_path, module=None, source_ext=".c", shared_dir=None)
        _, edges, _ = build_graph(tmp_path, cfg=cfg)
        assert edges == []

    def test_sanitize_id_stable(self) -> None:
        res1 = _sanitize_id("func_a")
        res2 = _sanitize_id("func_a")
        assert res1 == res2
        # Exact hash suffix: a prefix check passes any (or a constant)
        # suffix, letting "func_a" and "func_b" collapse onto one node.
        assert res1 == "n_func_a_00000847"
        assert _sanitize_id("func_b") != res1


class TestBinaryCallEdges:
    """--binary edge extraction maps call sites inside function ranges."""

    def test_cached_caller_stops_at_the_next_range_start(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binary.analysis import Xref
        from rebrew.depgraph import binary_call_edges

        refs = [
            Xref(kind="call", from_va=0x1001, to_va=0x2000),
            Xref(kind="call", from_va=0x1020, to_va=0x2004),
            Xref(kind="jmp", from_va=0x1100, to_va=0x2000),
            Xref(kind="call", from_va=0x1120, to_va=0x2004),
            Xref(kind="call", from_va=0x1400, to_va=0x2000),
        ]
        monkeypatch.setattr("rebrew.binary.analysis.scan_references", lambda info: refs)
        ranges = [
            (0x1000, 0x1300, "outer"),
            (0x1100, 0x1120, "inner"),
            (0x2000, 0x2004, "callee_a"),
            (0x2004, 0x2010, "callee_b"),
        ]
        assert binary_call_edges(None, ranges) == [
            ("outer", "callee_a"),
            ("outer", "callee_b"),
            ("inner", "callee_a"),
        ]

    def test_ne_binary_edges(self, tmp_path) -> None:
        from bin_util import make_ne

        from rebrew.depgraph import binary_call_edges
        from rebrew.formats.binary_loader import load_binary
        from rebrew.formats.ne_loader import enumerate_ne_functions

        # Two function bodies after the segment marker. A near call in fn1 targets fn2.
        code = bytes.fromhex(
            "55 8b ec e8 0a 00 5d c3"  # fn1 @ code+0: push bp; mov bp,sp; call +0x0a; pop bp; ret
            "90 90 90 90"  # padding
            "55 8b ec 33 c0 5d c3"  # fn2 @ code+0x0C: push bp; mov bp,sp; xor ax,ax; pop bp; ret
        )
        raw = make_ne(segments=[(b"\x01\x00" + code, 0x00)])
        p = tmp_path / "app.ne"
        p.write_bytes(raw)
        info = load_binary(p)
        funcs = enumerate_ne_functions(info)
        assert len(funcs) == 2
        ranges = [(f.va, f.va + f.size, f"fcn_{f.va:08x}") for f in funcs]
        edges = binary_call_edges(info, ranges)
        assert edges == [(ranges[0][2], ranges[1][2])]  # fn1 -> fn2, only edge

    def test_ne_from_binary_edges_reach_annotated_nodes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An enumerated NE function with a source node is that node, not an UNKNOWN twin."""
        from bin_util import make_ne
        from typer.testing import CliRunner

        from rebrew.depgraph import app
        from rebrew.formats.binary_loader import load_binary
        from rebrew.formats.ne_loader import enumerate_ne_functions

        code = bytes.fromhex("55 8b ec e8 0a 00 5d c390 90 90 9055 8b ec 33 c0 5d c3")
        binary = tmp_path / "app.ne"
        binary.write_bytes(make_ne(segments=[(b"\x01\x00" + code, 0x00)]))
        caller, callee = enumerate_ne_functions(load_binary(binary))[:2]
        key = f"va:0x{callee.va:08x}"
        node: NodeInfo = {
            "status": "EXACT",
            "va": callee.va,
            "size": callee.size,
            "file": "b.c",
            "symbol": "_b",
        }
        monkeypatch.setattr(
            "rebrew.depgraph.require_config",
            lambda **kw: SimpleNamespace(reversed_dir=tmp_path, target_binary=binary),
        )
        monkeypatch.setattr("rebrew.depgraph.build_graph", lambda *a, **kw: ({key: node}, [], []))
        result = CliRunner().invoke(app, ["--from-binary", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert sorted(data["nodes"]) == sorted([key, f"fcn_{caller.va:08x}"])
        assert data["edges"] == [{"caller": f"fcn_{caller.va:08x}", "callee": key}]

    def test_unsorted_ranges_resolve(self, tmp_path) -> None:
        """Range lookup sorts internally: shuffled input still maps call
        sites to the right function (the bisect path)."""
        from bin_util import make_ne

        from rebrew.depgraph import binary_call_edges
        from rebrew.formats.binary_loader import load_binary
        from rebrew.formats.ne_loader import enumerate_ne_functions

        code = bytes.fromhex("55 8b ec e8 0a 00 5d c390 90 90 9055 8b ec 33 c0 5d c3")
        raw = make_ne(segments=[(b"\x01\x00" + code, 0x00)])
        p = tmp_path / "app.ne"
        p.write_bytes(raw)
        info = load_binary(p)
        funcs = enumerate_ne_functions(info)
        assert len(funcs) == 2
        ranges = [(f.va, f.va + f.size, f"fcn_{f.va:08x}") for f in funcs]
        forward = binary_call_edges(info, ranges)
        backward = binary_call_edges(info, list(reversed(ranges)))
        assert forward == backward == [(ranges[0][2], ranges[1][2])]


class TestFormatValidation:
    """--format is a usage error, checked before any scanning."""

    def test_unknown_format_exits_two_before_loading_config(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No rebrew-project.toml on disk: only an early check can pass here."""
        from typer.testing import CliRunner

        from rebrew.depgraph import app

        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["--format", "bogus"])
        assert result.exit_code == 2
        assert "Invalid value" in result.output
        assert all(value in result.output for value in ("mermaid", "dot", "summary"))

    def test_unknown_format_is_a_parser_error_even_with_json(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.depgraph import app

        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["--format", "bogus", "--json"])
        assert result.exit_code == 2
        assert result.stdout == ""
        assert "Invalid value" in result.stderr
        assert "--format" in result.stderr


class TestGraphArtifacts:
    @pytest.mark.parametrize("fmt", ["mermaid", "dot", "summary"])
    @pytest.mark.parametrize("json_output", [False, True])
    def test_output_is_independent_of_json_logging(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: str, json_output: bool
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.depgraph import app

        nodes: dict[str, NodeInfo] = {
            "A": {"status": "EXACT", "va": 0x1000, "size": 10, "file": "a.c", "symbol": "_A"},
            "B": {"status": "STUB", "va": 0x2000, "size": 12, "file": "b.c", "symbol": "_B"},
        }
        edges = [("A", "B")]
        monkeypatch.setattr(
            "rebrew.depgraph.require_config", lambda **kw: SimpleNamespace(reversed_dir=tmp_path)
        )
        monkeypatch.setattr("rebrew.depgraph.build_graph", lambda *a, **kw: (nodes, edges, []))
        output = tmp_path / f"graph.{fmt}"
        args = ["--format", fmt, "--output", str(output)]
        if json_output:
            args.append("--json")
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        render = {"mermaid": render_mermaid, "dot": render_dot, "summary": render_summary}[fmt]
        assert output.read_text(encoding="utf-8") == render(nodes, edges, []) + "\n"
        if json_output:
            data = cli_payload(result)
            assert data["output"] == str(output)
            assert data["total_nodes"] == 2
            assert data["edges"] == [{"caller": "A", "callee": "B"}]
            assert data["nodes"]["A"] == {
                "status": "EXACT",
                "va": "0x00001000",
                "file": "a.c",
                "symbol": "_A",
            }
        else:
            assert result.stdout == ""

    def test_json_node_without_address_has_null_va(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.depgraph import app

        node: NodeInfo = {"status": "EXTERN", "va": None, "size": 0, "file": "", "symbol": "_ext"}
        monkeypatch.setattr(
            "rebrew.depgraph.require_config", lambda **kw: SimpleNamespace(reversed_dir=tmp_path)
        )
        monkeypatch.setattr(
            "rebrew.depgraph.build_graph", lambda *a, **kw: ({"sym:_ext": node}, [], [])
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["nodes"]["sym:_ext"]["va"] is None

    def test_failed_artifact_write_returns_json_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.depgraph import app

        monkeypatch.setattr(
            "rebrew.depgraph.require_config", lambda **kw: SimpleNamespace(reversed_dir=tmp_path)
        )
        node: NodeInfo = {
            "status": "EXACT",
            "va": 0x1000,
            "size": 10,
            "file": "a.c",
            "symbol": "_A",
        }
        monkeypatch.setattr("rebrew.depgraph.build_graph", lambda *a, **kw: ({"A": node}, [], []))
        result = CliRunner().invoke(app, ["--output", str(tmp_path), "--json"])
        assert result.exit_code == 2, result.output
        assert "Cannot write graph" in cli_payload(result)["error"]
