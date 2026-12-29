"""Tests for the shared diagnostics and reviewed transformations from Guild."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from typing import Any
lazy from pathlib import Path

import pytest
from bin_util import make_coff_obj, make_pe
from cli_json import cli_payload
from hash_seeds import outputs_under_hash_seeds
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.buildsys import artifact_checks
from rebrew.c_syntax.operand_rewrite import rewrite_code_operands
from rebrew.config import load_config
from rebrew.cross_import import evidence
from rebrew.cross_import.evidence import Instructions, pairing_candidates
from rebrew.formats.binary_loader import cache_pe_layouts, load_binary
from rebrew.source import check_symbol_rewrites as rewrite_audit


def _project(tmp_path: Path, content: bytes, *, section: str = ".text") -> Path:
    tmp_path.mkdir(exist_ok=True)
    (tmp_path / "rebrew-project.toml").write_text(
        """[project]
default_target = "game"
shared_dir = ""
[targets.game]
binary = "game.exe"
reversed_dir = "src"
module = "GAME"
"""
    )
    (tmp_path / "game.exe").write_bytes(make_pe(content, section_name=section))
    sources = tmp_path / "src"
    sources.mkdir()
    return sources


class TestArtifacts:
    def test_compare_uses_relocation_names_and_reports_both_missing_sides(
        self, tmp_path: Path
    ) -> None:
        before = tmp_path / "before"
        after = tmp_path / "after"
        before.mkdir()
        after.mkdir()
        obj = make_coff_obj(b"\xe8\0\0\0\0\xc3", relocs=[(1, 20, "_old")])
        (before / "same.obj").write_bytes(obj)
        stamped = bytearray(obj)
        stamped[4:8] = (123).to_bytes(4, "little")
        (after / "same.obj").write_bytes(stamped)
        (before / "changed.obj").write_bytes(obj)
        (after / "changed.obj").write_bytes(
            make_coff_obj(b"\xe8\0\0\0\0\xc3", relocs=[(1, 20, "_other")])
        )
        (before / "removed.obj").write_bytes(obj)
        (after / "added.obj").write_bytes(obj)
        result = CliRunner().invoke(
            app, ["build", "compare-objects", str(before), str(after), "--json"]
        )
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert payload["same"] == 1
        assert [(r["file"], r["state"]) for r in payload["items"]] == [
            ("added.obj", "added"),
            ("changed.obj", "changed"),
            ("removed.obj", "removed"),
        ]

    def test_link_map_retains_project_and_library_member(self, tmp_path: Path) -> None:
        link_map = tmp_path / "game.map"
        link_map.write_text(
            " 0001:00000010       _stub           00401010 f   abi_stubs.c.obj\n"
            " 0001:00000030       _provided       00401030 f   runtime:member.obj\n"
        )
        result = CliRunner().invoke(
            app,
            [
                "build",
                "link-providers",
                str(link_map),
                "--scaffold-object",
                "abi_stubs.c.obj",
                "--symbol",
                "_provid*",
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["scaffold_symbols"] == 1
        assert [r["provider"] for r in cli_payload(result)["items"]] == [
            "abi_stubs.c.obj",
            "runtime:member.obj",
        ]

    @pytest.mark.parametrize(
        "wine_output", ["resolved Init\nresolved Exit\n", "", "resolved Init\nmissing Exit\n"]
    )
    def test_wine_requires_every_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wine_output: str
    ) -> None:
        binary = tmp_path / "game.dll"
        binary.write_bytes(make_pe(b"\xc3"))
        import shutil

        monkeypatch.setattr(shutil, "which", lambda tool: tool)
        calls = []

        def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            root = kwargs["cwd"]
            assert (root / "target.dll").read_bytes() == binary.read_bytes()
            assert kwargs["timeout"] == 60
            calls.append(root)
            output = wine_output if args[0] == "wine" else ""
            return subprocess.CompletedProcess(args, 0, output, "")

        monkeypatch.setattr(artifact_checks, "run_process_group", run)
        result = CliRunner().invoke(
            app, ["build", "wine-load", str(binary), "Init", "Exit", "--json"]
        )
        assert result.exit_code == (0 if wine_output.endswith("resolved Exit\n") else 1), (
            result.output
        )
        assert len(calls) == 2 and all(not root.exists() for root in calls)


class TestSymbolRewrites:
    def test_source_use_requires_an_equal_gain_in_external_relocations(
        self, tmp_path: Path
    ) -> None:
        obj = tmp_path / "unit.obj"
        obj.write_bytes(make_coff_obj(b"\xa1\0\0\0\0\xc3", relocs=[(1, 6, "_variable")]))
        external, local = rewrite_audit._coff_references(obj)["myfunc"]
        assert (
            rewrite_audit.check_reference_counts(1, 0, external["variable"], local["variable"])
            is None
        )
        assert rewrite_audit.check_reference_counts(2, 0, external["variable"], local["variable"])
        assert rewrite_audit.check_reference_counts(1, 0, 1, 1)
        counts = rewrite_audit._identifier_counts(
            'int f(void) { /* variable */ return variable + g("variable"); }'
        )
        assert counts["f"]["variable"] == 1

    def test_native_bindings_refuse_missing_or_duplicate_rows(self, tmp_path: Path) -> None:
        """Fewer result lines than cases, or two rows for one symbol,
        collapsed into one dict entry and read as complete evidence."""
        import json as _json
        import subprocess

        from rebrew.config.project import ProjectConfig

        cfg = ProjectConfig(target_name="game", root=tmp_path)
        unit = tmp_path / "unit.c"

        def run_with(stdout: str) -> Any:
            return lambda *a, **k: subprocess.CompletedProcess([], 0, stdout, "")

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(
                rewrite_audit,
                "run_process_group",
                run_with(_json.dumps({"results": []})),
            )
            with pytest.raises(ValueError, match="no result rows"):
                rewrite_audit._native_bindings(cfg, unit)
        dup = _json.dumps(
            {
                "results": [
                    {"symbol": "_f", "relocation_bindings": []},
                    {"symbol": "_f", "relocation_bindings": []},
                ]
            }
        )
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(rewrite_audit, "run_process_group", run_with(dup))
            with pytest.raises(ValueError, match="duplicate rows"):
                rewrite_audit._native_bindings(cfg, unit)

    def test_function_addresses_and_import_calls_respect_ast_and_shadowing(self) -> None:
        source = (
            "int f(void) { call(0x401000); return (*(Fn*)0x402000)(1); }\n"
            "int g(void) { int (*native)(int); return (*(Fn*)0x402000)(native); }\n"
        )
        code, hits = rewrite_code_operands(
            source, {"f": {0x401000: "callback"}}, imports=False, skipped=set()
        )
        assert "call((int) callback)" in code and len(hits) == 1
        imports, hits = rewrite_code_operands(
            source,
            {"f": {0x402000: "native"}, "g": {0x402000: "native"}},
            imports=True,
            skipped=set(),
        )
        assert "return native(1);" in imports and len(hits) == 1
        assert "(*(Fn*)0x402000)(native)" in imports
        assert (
            rewrite_code_operands(
                "int f(void) { return (*(Fn*)0x402000 + 1)(2); }",
                {"f": {0x402000: "native"}},
                imports=True,
                skipped=set(),
            )[1]
            == []
        )

    def test_inline_raw_strings_uses_project_wide_uniqueness_and_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = _project(tmp_path, b"hello\0shared\0asmref\0", section=".rdata")
        unit = source / "f.c"
        unit.write_text(
            "void f(void) {\n __asm { mov eax, 0x40100d }\n"
            " puts((const char*)0x401000); puts((char*)0x401006); puts((char*)0x40100d); }\n"
        )
        header = source / "common.h"
        header.write_text("#define SHARED ((char*)0x401006)\n")
        monkeypatch.chdir(tmp_path)
        cli = CliRunner()
        args = ["source", "inline-strings", "--raw-addresses", "--files", "src/f.c", "--json"]
        preview = cli.invoke(app, args)
        assert preview.exit_code == 0, preview.output
        receipt = cli_payload(preview)
        assert receipt["items"] == [{"file": "src/f.c", "va": "0x401000", "literal": '"hello"'}]
        header.write_text(header.read_text() + "/* later */\n")
        stale = cli.invoke(app, [*args, "--expected-digest", receipt["input_digest"]])
        assert stale.exit_code == 2 and "0x401000" in unit.read_text()
        current = cli.invoke(app, args)
        applied = cli.invoke(
            app, [*args, "--expected-digest", cli_payload(current)["input_digest"]]
        )
        assert applied.exit_code == 0, applied.output
        assert 'puts("hello")' in unit.read_text() and "0x401006" in unit.read_text()

    def test_inline_raw_strings_names_the_first_changed_input_in_every_process(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The project's sources and headers were read in a set's order, which differs per process."""
        source = _project(tmp_path / "p", b"hello\0", section=".rdata")
        (source / "f.c").write_text("void f(void) { puts((const char*)0x401000); }\n")
        for k in range(6):
            (source / f"h{k}.h").write_text(f"int h{k};\n")
        # The children read the layouts stored here instead of importing LIEF each.
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
        with cache_pe_layouts():
            load_binary(load_config(tmp_path / "p").target_binary)
        script = (
            "import sys\n"
            "from pathlib import Path\n"
            "from rebrew.config import load_config\n"
            "from rebrew.formats.binary_loader import cache_pe_layouts\n"
            "from rebrew.metadata import coordinated\n"
            "from rebrew.source.inline_strings import inline_raw_addresses\n"
            "root = Path(sys.stdin.read())\n"
            "unit = root / 'src' / 'f.c'\n"
            "real = coordinated.coordinated_inputs\n"
            "def changed_headers(*args, **kwargs):\n"
            "    snapshots = real(*args, **kwargs)\n"
            "    return {p: d if p == str(unit.resolve()) else '0' * 64 for p, d in snapshots.items()}\n"
            "coordinated.coordinated_inputs = changed_headers\n"
            "try:\n"
            "    with cache_pe_layouts():\n"
            "        inline_raw_addresses(load_config(root), [unit], None)\n"
            "except ValueError as error:\n"
            "    print(Path(str(error).rsplit(': ', 1)[1]).name)\n"
        )
        outputs = outputs_under_hash_seeds(script, str(tmp_path / "p"))
        assert outputs[0] == "h0.h\n"
        assert set(outputs) == {outputs[0]}


class TestPairingAndInventory:
    def test_global_search_reports_only_mutual_unique_pairs(self) -> None:
        one = Instructions(("ret",), (b"\xc3",), ((),), 1)
        other = Instructions(("nop",), (b"\x90",), ((),), 1)
        items = pairing_candidates(
            {10: one, 20: one, 30: other},
            {100: other, 300: one},
            set(),
            [],
            min_score=90,
            min_gap=5,
            global_search=True,
        )
        assert [(item["source_va"], item["destination_va"], item["method"]) for item in items] == [
            ("0x1e", "0x64", "global-mnemonics")
        ]

    def test_gap_and_global_scores_are_sequence_matcher_ratios(self) -> None:
        # CLRS's ABCBDAB/BDCABA pair: the longest common subsequence is 4 (8/13),
        # Ratcliff/Obershelp matching blocks give 3 (6/13).
        def insns(*mnemonics: str) -> Instructions:
            return Instructions(
                mnemonics,
                tuple(m.encode() for m in mnemonics),
                ((),) * len(mnemonics),
                len(mnemonics),
            )

        a, b, c, d = "push", "mov", "call", "pop"
        destination = insns(a, b, c, b, d, a, b)
        donor = insns(b, d, c, a, b, a)
        gap = pairing_candidates(
            {0x20: donor},
            {0x200: destination},
            {(0x10, 0x100), (0x40, 0x400)},
            [],
            min_score=40,
            min_gap=5,
        )
        found = pairing_candidates(
            {0x20: donor},
            {0x200: destination},
            set(),
            [],
            min_score=40,
            min_gap=5,
            global_search=True,
        )
        assert [(r["method"], r["score"]) for r in gap] == [("gap", 46.153846)]
        assert [(r["method"], r["score"]) for r in found] == [("global-mnemonics", 46.153846)]

    def test_global_search_zero_size_never_perfect_match(self) -> None:
        # 0.8*0 <= 0 <= 1.25*0 passes the size gate and SequenceMatcher
        # scores two empty mnemonic lists 1.0; an empty function matches
        # nothing.
        zero = Instructions((), (), (), 0)
        assert (
            pairing_candidates(
                {10: zero}, {100: zero}, set(), [], min_score=0, min_gap=0, global_search=True
            )
            == []
        )

    def test_callers_keep_conflicts_and_link_order_pairs_balanced_siblings(self) -> None:
        body = Instructions(("ret",), (b"\xc3",), ((),), 1)

        def caller(va: int) -> Instructions:
            return Instructions(("call",), (b"\xe8\0\0\0\0",), (((0, va),),), 5)

        items = pairing_candidates(
            {20: body, 30: body},
            {200: body, 300: body},
            {(10, 100), (40, 400)},
            [(caller(20), caller(200)), (caller(20), caller(300))],
            min_score=95,
            min_gap=5,
        )
        votes = [r for r in items if r["method"] == "caller-references"]
        assert len(votes) == 2 and all(r["conflict"] for r in votes)
        assert [
            (r["source_va"], r["destination_va"]) for r in items if r["method"] == "link-order"
        ] == [("0x14", "0xc8"), ("0x1e", "0x12c")]

    def test_disputed_anchor_still_bounds_link_order_and_csv_rejects_missing_cells(
        self, tmp_path: Path
    ) -> None:
        anchors = tmp_path / "pairs.csv"
        anchors.write_text("source_va,destination_va\n10,100\n30,300\n50,500\n")
        pairs = set(evidence._reviewed_anchors(anchors))
        anchors.write_text(anchors.read_text() + "70\n")
        with pytest.raises(ValueError, match="row 5 needs both addresses"):
            evidence._reviewed_anchors(anchors)
        one = Instructions(("ret",), (b"\xc3",), ((),), 1)
        other = Instructions(("nop",), (b"\x90",), ((),), 1)
        from_caller = Instructions(("call",), (b"\xe8",), (((0, 0x30),),), 1)
        to_caller = Instructions(("call",), (b"\xe8",), (((0, 0x200),),), 1)
        report = pairing_candidates(
            {0x20: one, 0x30: one, 0x40: other},
            {0x200: other, 0x400: one},
            pairs,
            [(from_caller, to_caller)],
            min_score=95,
            min_gap=5,
        )
        assert all(item["method"] != "link-order" for item in report)
        assert report[0]["conflict"]

    def test_resolve_reports_only_allocations_containing_the_full_access(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import save_data_metadata

        _project(tmp_path, b"\xc3")
        save_data_metadata(
            tmp_path,
            {
                ("GAME", 0x403000): {"name": "table", "size": 8},
                ("GAME", 0x403002): {
                    "name": "view",
                    "size": 4,
                    "storage_kind": "alias",
                    "backing": "table",
                },
                ("GAME", 0x403007): {"name": "overlap", "size": 2},
            },
            expected_hash=None,
        )
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(
            app, ["data", "resolve", "0x403002", "0x403006", "--width", "4", "--json"]
        )
        assert result.exit_code == 0, result.output
        rows = cli_payload(result)["items"]
        assert rows[0]["owners"][0]["name"] == "table"
        assert rows[0]["owners"][0]["offset"] == 2
        assert rows[1]["state"] == "unresolved"

    def test_library_headers_preserve_titles_and_refuse_real_headers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import save_metadata

        sources = _project(tmp_path, b"\xc3")
        header = sources / "runtime.h"
        header.write_text(
            "/* Runtime.\n * Generated by scripts/gen_library_headers.py. */\n\n// stale row\n"
        )
        save_metadata(
            tmp_path,
            {
                ("GAME", 0x401000): {
                    "file": "src/runtime.h",
                    "name": "f",
                    "symbol": "_f",
                    "size": 1,
                    "kind": "LIBRARY",
                }
            },
        )
        monkeypatch.chdir(tmp_path)
        args = ["library", "headers", str(header), "--json"]
        preview = CliRunner().invoke(app, [*args, "--dry-run"])
        assert preview.exit_code == 0, preview.output
        assert "stale row" in header.read_text()
        applied = CliRunner().invoke(app, args)
        assert applied.exit_code == 0, applied.output
        assert header.read_text().startswith("/* Runtime.")
        assert "// GAME 0x00401000 1 _f" in header.read_text()
        header.write_text("int f(void);\n")
        refused = CliRunner().invoke(app, args)
        assert refused.exit_code == 2, refused.output
        assert header.read_text() == "int f(void);\n"

    def test_extent_preview_distinguishes_padding_trailing_code_and_stale_receipts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code = b"\xc3\x90\xc3\x31\xc0\xc3"
        source = _project(tmp_path, code)
        inventory = source / "function_structure.json"
        inventory.write_text(json.dumps([{"va": 0x401000, "size": 2}, {"va": 0x401002, "size": 3}]))
        status = {"kind": "FUNCTION", "status": "EXACT", "size": 1}
        verification = {
            "status": "EXACT",
            "reference_size": "1",
            "reference_hash": hashlib.sha256(b"\xc3").hexdigest(),
        }
        rows = {
            ("GAME", 0x401000): {**status, "verification": verification},
            ("GAME", 0x401002): {**status, "verification": verification},
            ("GAME", 0x401005): {
                **status,
                "verification": {**verification, "reference_hash": "wrong"},
            },
        }
        monkeypatch.setattr("rebrew.metadata.functions.load_metadata", lambda *args, **kwargs: rows)
        before = inventory.read_bytes()
        monkeypatch.chdir(tmp_path)
        run = CliRunner().invoke(app, ["binary", "preview-extents", "--json"])
        assert run.exit_code == 0, run.output
        result = cli_payload(run)
        assert [r["state"] for r in result["items"]] == [
            "padding",
            "review-trailing-code",
            "unverified",
        ]
        assert result["items"][1]["trailing_start"] == "0x401003"
        assert inventory.read_bytes() == before

        shown = CliRunner().invoke(app, ["binary", "preview-extents"]).output
        assert re.sub(r"  +", "  ", shown).splitlines() == [
            "VA  Inventory  Matched  Finding",
            "0x00401000  2 B  1 B  only padding behind the match",
            "0x00401002  3 B  1 B  code behind the match, 0x00401003 to 0x00401005",
            "0x00401005  -  -  no stored match of these bytes",
            "3 extent differences",
            "rebrew binary repair-extents 0xVA=SIZE --reason TEXT changes a row.",
        ]

    def test_extent_preview_shrinks_an_enclosing_inventory_row(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The verified function at 0x401002 sits inside the inventory row at
        # 0x401000 (size 5 reaches 0x401005): the preview must shrink that
        # container to end at the function, via the backward container scan.
        code = b"\xc3\x90\xc3\x31\xc0\xc3"
        source = _project(tmp_path, code)
        inventory = source / "function_structure.json"
        inventory.write_text(json.dumps([{"va": 0x401000, "size": 5}, {"va": 0x401002, "size": 3}]))
        verification = {
            "status": "EXACT",
            "reference_size": "1",
            "reference_hash": hashlib.sha256(b"\xc3").hexdigest(),
        }
        rows = {
            ("GAME", 0x401002): {
                "kind": "FUNCTION",
                "status": "EXACT",
                "size": 1,
                "verification": verification,
            }
        }
        monkeypatch.setattr("rebrew.metadata.functions.load_metadata", lambda *args, **kwargs: rows)
        monkeypatch.chdir(tmp_path)
        run = CliRunner().invoke(app, ["binary", "preview-extents", "--json"])
        assert run.exit_code == 0, run.output
        result = cli_payload(run)
        assert len(result["items"]) == 1
        item = result["items"][0]
        assert item["va"] == "0x401002"
        assert item["updates"] == {"0x401002": 1, "0x401000": 2}
