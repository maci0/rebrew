"""Tests for rebrew binary analyze: the one-shot intelligence dossier."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source, write_store_fixture
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.binary.analyze import build_dossier
from rebrew.utils import redact_log_personal_data

FIXTURES = Path(__file__).parent / "fixtures"


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(
        root=Path("/nonexistent"),
        target_binary=FIXTURES / "mini_pe.exe",
        reversed_dir=Path("/nonexistent"),
    )


def _write_project(root: Path, binary: str = "mini_pe.exe") -> Path:
    """Scaffold a one-target project whose target binary is *binary*.

    The fixture named by *binary* is copied into ``original/`` when it exists;
    a name with no fixture (e.g. ``missing.exe``) leaves the binary absent.
    """
    (root / "original").mkdir(parents=True)
    (root / "src" / "S").mkdir(parents=True)
    (root / "bin" / "S").mkdir(parents=True)
    fixture = FIXTURES / binary
    if fixture.exists():
        (root / "original" / binary).write_bytes(fixture.read_bytes())
    (root / "rebrew-project.toml").write_text(
        f"""\
[project]
name = "p"
default_target = "S"
jobs = 1

[targets."S"]
binary = "original/{binary}"
format = "pe"
arch = "x86_32"
reversed_dir = "src/S"
bin_dir = "bin/S"
module = "S"

[compiler]
profile = "mingw-16.2.0"
command = "i686-w64-mingw32-gcc"
includes = ""
libs = ""
cflags = "-O2"
base_cflags = ""
timeout = 60
""",
        encoding="utf-8",
    )
    return root


def _patch_load_data(
    monkeypatch: pytest.MonkeyPatch, annotations: dict[int, dict[str, object]]
) -> None:
    """Serve a two-function inventory and *annotations* from rebrew.naming.load_data."""

    class _F:
        def __init__(self, va: int, size: int) -> None:
            self.va = va
            self.size = size

    def _fake_load_data(cfg, **kw):
        return ([_F(0x401000, 100), _F(0x401020, 30)], annotations, {})

    monkeypatch.setattr("rebrew.naming.load_data", _fake_load_data)


class TestFunctionListStats:
    def test_corrupt_float_size_reads_zero_not_truncated(self, monkeypatch) -> None:
        """12.9 must not count as 12 bytes; inf must not raise OverflowError."""
        from rebrew.binary.analyze import _function_list_stats

        monkeypatch.setattr(
            "rebrew.catalog.cached_function_list",
            lambda _cfg: [
                {"va": 1, "size": 12.9},
                {"va": 2, "size": float("inf")},
                {"va": 3, "size": True},
                {"va": 4, "size": 32},
            ],
        )
        assert _function_list_stats(object()) == (4, 32)


class TestCollectFunctions:
    def test_ghidra_functions_preferred(self, tmp_path: Path, monkeypatch) -> None:
        """A Ghidra export takes precedence for functions.total."""
        from rebrew.binary.analyze import _collect_functions

        cfg = SimpleNamespace(
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path / "src",
        )
        (tmp_path / "src").mkdir(exist_ok=True)

        _patch_load_data(monkeypatch, {0x401000: {"filename": "a.c"}, 0x401020: {}})
        out = _collect_functions(cfg)
        # The Ghidra list drives total and total_bytes; the inventory fallback
        # is what the sibling test pins.
        assert out["total"] == 2
        assert out["total_bytes"] == 130
        assert out["covered"] == 2

    def test_annotations_outside_the_inventory_do_not_inflate_covered(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """covered is the intersection, so it can never exceed total."""
        from rebrew.binary.analyze import _collect_functions

        cfg = SimpleNamespace(
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path / "src",
        )
        (tmp_path / "src").mkdir(exist_ok=True)

        _patch_load_data(monkeypatch, {0x401000: {}, 0x401020: {}, 0x409000: {}})
        out = _collect_functions(cfg)
        assert out["covered"] == 2
        assert out["covered"] <= out["total"]
        assert out["unlisted"] == 1

    def test_inventory_fallback(self, tmp_path: Path) -> None:
        """Without a Ghidra export, functions.total comes from the discovery
        inventory (regression: an inventory-only project reported total=0)."""
        import json as _json

        from rebrew.binary.analyze import _collect_functions

        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x00401000, "size": 32, "name": "f1"},
                    {"va": 0x00401020, "size": 64, "name": "f2"},
                ]
            ),
            encoding="utf-8",
        )
        out = _collect_functions(
            SimpleNamespace(
                reversed_dir=tmp_path / "src",
                metadata_dir=tmp_path / "src",
                module="S",
                source_ext=".c",
            )
        )
        assert out["total"] == 2
        assert out["total_bytes"] == 96


class TestBuildDossier:
    def test_pe_dossier_sections(self) -> None:
        d = build_dossier(_cfg(), FIXTURES / "mini_pe.exe")
        assert d["meta"]["format"] == "pe"
        assert d["meta"]["image_base"] == 0x400000
        assert d["meta"]["text_va"] == 0x401000
        names = [s["name"] for s in d["meta"]["sections"]]
        assert ".text" in names
        # Toolchain detection always produces a ToolchainInfo-shaped dict.
        assert set(d["toolchain"]) == {
            "family",
            "version_hint",
            "confidence",
            "detected_by",
            "flags",
            "opt_level",
            "evidence",
        }
        # The fixture imports exactly one API.
        assert d["imports"]["count"] == 1
        assert d["imports"]["entries"][0]["name"] == "GetTickCount"

    def test_near_match_section(self, tmp_path: Path) -> None:
        """The dossier's near_match section carries blockers + mutations."""
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["T.0x10002000"]\nstatus = "NEAR_MATCHING"\nblocker = "NEAR_MATCHING — REGISTER (57% of delta) — try: mut_swap_register_keywords"\n',
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            target_binary=FIXTURES / "mini_pe.exe",
            metadata_dir=tmp_path,
        )
        d = build_dossier(cfg, FIXTURES / "mini_pe.exe")
        nm = d["near_match"]
        assert nm and nm[0]["va"] == "0x10002000"
        assert "mut_swap_register_keywords" in nm[0]["blocker"]

    def test_near_match_alias_reaches_dossier(self, tmp_path: Path) -> None:
        """Legacy NEAR_MATCH spelling must still populate the near_match section."""
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["T.0x10002000"]\nstatus = "NEAR_MATCH"\nblocker = "legacy alias"\n',
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            target_binary=FIXTURES / "mini_pe.exe",
            metadata_dir=tmp_path,
        )
        d = build_dossier(cfg, FIXTURES / "mini_pe.exe")
        nm = d["near_match"]
        assert nm and nm[0]["va"] == "0x10002000"
        assert nm[0]["blocker"] == "legacy alias"

    def test_near_match_lists_the_target_alone(self, tmp_path: Path) -> None:
        """The metadata file is shared: another target's functions came along."""
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["GAME.0x10002000"]\nstatus = "NEAR_MATCHING"\n'
            '["SERVER.0x10003000"]\nstatus = "NEAR_MATCHING"\n',
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            root=tmp_path,
            target_binary=FIXTURES / "mini_pe.exe",
            metadata_dir=tmp_path,
            module="game",
        )
        d = build_dossier(cfg, FIXTURES / "mini_pe.exe")
        assert [row["va"] for row in d["near_match"]] == ["0x10002000"]

    def test_near_match_none_without_metadata(self) -> None:
        d = build_dossier(_cfg(), FIXTURES / "mini_pe.exe")
        assert d["near_match"] is None  # mock cfg has no metadata_dir
        assert d["imports"]["entries"][0]["dll"] == "KERNEL32.dll"
        # Strings / references / dispatch are lists or counts when their scans ran,
        # even when mini_pe.exe has nothing to report.
        assert d["strings"]["count"] == 0
        assert d["references"]["total"] == 1
        assert d["dispatch_tables"] == []
        assert d["unread"] == []
        assert d["functions"] is None
        # No flirt_sigs in this project → FLIRT section skipped (null).
        assert d["flirt"] is None

    def test_signatures_that_do_not_compile_leave_flirt_unread(self, tmp_path: Path) -> None:
        """python-flirt panics on an empty pattern; the section fails, not the dossier."""
        import struct

        name = b"probe"
        header = b"IDASGN" + struct.pack("<BBIHHHHH", 10, 0, 0xFFFF, 0xFFFF, 0xFFFF, 0, 1, 0)
        header += bytes(12) + struct.pack("<BH", len(name), 0) + struct.pack("<IHH", 1, 32, 0)
        (tmp_path / "flirt_sigs").mkdir()
        # A zero body parses as one signature with an empty pattern.
        (tmp_path / "flirt_sigs" / "probe.sig").write_bytes(header + name + bytes(64))
        cfg = SimpleNamespace(root=tmp_path, target_binary=FIXTURES / "mini_pe.exe")
        d = build_dossier(cfg, FIXTURES / "mini_pe.exe")
        assert "flirt" in [entry["section"] for entry in d["unread"]]
        assert d["flirt"] is None
        assert d["meta"]["format"] == "pe"

    def test_an_unreadable_signature_file_is_named_once(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Two parts of the dossier read the same signature files."""
        (tmp_path / "flirt_sigs").mkdir()
        (tmp_path / "flirt_sigs" / "junk.sig").write_bytes(b"junk")
        cfg = SimpleNamespace(root=tmp_path, target_binary=FIXTURES / "mini_pe.exe")
        d = build_dossier(cfg, FIXTURES / "mini_pe.exe")
        assert d["flirt"] is None and "library" in d
        assert capsys.readouterr().err.count("unreadable signature") == 1

    def test_elf_dossier(self) -> None:
        d = build_dossier(_cfg(), FIXTURES / "mini.elf")
        assert d["meta"]["format"] == "elf"
        assert d["meta"]["image_base"] == 0x400000

    def test_strings_found_in_fixture(self) -> None:
        """mini_pe.exe has no printable strings, but the census still runs."""
        d = build_dossier(_cfg(), FIXTURES / "mini_pe.exe")
        assert d["strings"] == {"count": 0, "top": []}

    def test_float_const_text_shortest_round_trip(self) -> None:
        """A float32 0.1 spells ``0.1``, not its widened-double repr.

        repr(float32 0.1) is ``0.10000000149011612``; re-parsing that as a
        double literal yields different bytes than the stored constant.
        The dossier text must pack back to the stored float32 bytes.
        """
        import struct as _struct

        from rebrew.binary.analyze import _float_const_text

        for raw in (0.1, 3.5, 1e20, 1 / 3):
            stored = _struct.unpack("<f", _struct.pack("<f", raw))[0]
            text = _float_const_text(stored, 4)
            assert _struct.pack("<f", float(text)) == _struct.pack("<f", stored)
        assert _float_const_text(_struct.unpack("<f", _struct.pack("<f", 0.1))[0], 4) == "0.1"

    def test_missing_binary_raises(self) -> None:
        with pytest.raises(FileNotFoundError):
            build_dossier(_cfg(), FIXTURES / "nope.exe")


class TestAnalyzeCli:
    def test_json_purity_and_schema(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The dossier CLI emits pure JSON with the expected top-level keys."""
        root = _write_project(tmp_path / "proj")
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "analyze", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)  # pure JSON, no preamble
        # Key presence alone also passes null/wrong-typed sections that a
        # serializer drift would still advertise under the same names.
        assert payload["binary"].endswith("mini_pe.exe")
        assert payload["meta"]["format"] == "pe"
        assert set(payload["toolchain"]) == {
            "family",
            "version_hint",
            "confidence",
            "detected_by",
            "flags",
            "opt_level",
            "evidence",
        }
        assert payload["imports"]["count"] == 1
        assert payload["imports"]["entries"][0]["name"] == "GetTickCount"
        assert isinstance(payload["strings"], dict)
        assert isinstance(payload["references"], dict)
        assert isinstance(payload["functions"], dict)
        assert isinstance(payload["dispatch_tables"], list)
        assert payload["unread"] == []

    def test_missing_binary_errors_as_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _write_project(tmp_path / "proj", binary="missing.exe")
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["binary", "analyze", "--json"])
        assert result.exit_code == 2  # error_exit convention
        assert cli_payload(result) == {
            "error": redact_log_personal_data(
                f"Analyze failed: Binary not found: {root / 'original' / 'missing.exe'}"
            ),
            "code": 2,
        }

    def test_standalone_mode_without_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """analyze <binary> works outside a project: binary-driven dossier.

        The whole point of the dossier is intelligence on an *unknown*
        binary; requiring a project first would force setup before
        analysis.  Project-scoped sections (flirt/near_match/functions)
        are null and library is left out, instead of aborting.
        """
        monkeypatch.chdir(tmp_path)  # no rebrew-project.toml anywhere
        binary = FIXTURES / "mini_pe.exe"
        result = CliRunner().invoke(app, ["binary", "analyze", str(binary), "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)  # pure JSON
        assert payload["binary"].endswith("mini_pe.exe")
        assert payload["meta"]["format"] == "pe"
        assert payload["flirt"] is None  # no project sig dir
        assert "library" not in payload  # needs a project
        assert payload["unread"] == []  # nothing failed; project sections are null
        assert "warning:" not in result.stderr  # project backends degrade silently

    def test_standalone_output_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Standalone --output writes a Markdown report without warnings."""
        monkeypatch.chdir(tmp_path)
        out = tmp_path / "report.md"
        result = CliRunner().invoke(
            app, ["binary", "analyze", str(FIXTURES / "mini_pe.exe"), "--output", str(out)]
        )
        assert result.exit_code == 0, result.output
        assert out.exists()
        text = out.read_text(encoding="utf-8")
        assert text.startswith("# mini_pe.exe\n")
        assert str(FIXTURES) not in text
        assert "warning:" not in result.stderr

    def test_standalone_requires_binary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No project + no binary -> a clear error, not a crash."""
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["binary", "analyze", "--json"])
        assert result.exit_code == 2
        assert "no binary given" in cli_payload(result)["error"]


class TestAnalyzeV2:
    """Markdown output and single-function analysis."""

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        root = _write_project(tmp_path / "proj")
        monkeypatch.chdir(root)
        return root

    def test_output_writes_markdown(self, tmp_path: Path, monkeypatch) -> None:
        root = self._project(tmp_path, monkeypatch)
        report = root / "report.md"
        result = CliRunner().invoke(app, ["binary", "analyze", "--output", str(report)])
        assert result.exit_code == 0, result.output
        text = report.read_text(encoding="utf-8")
        # The report leaves the machine: a path starts at the project root.
        assert text.startswith("# mini_pe.exe\n\n- File: `original/mini_pe.exe`\n")
        assert str(root) not in text
        assert not re.search(r"\) \(|\w confidence\)", text)
        for heading in ("## Sections", "## Toolchain", "## Strings", "## Imports"):
            assert heading in text
        assert ".text" in text

    def test_function_drill_in_report(self, tmp_path: Path, monkeypatch) -> None:
        root = self._project(tmp_path, monkeypatch)
        report = root / "report.md"
        result = CliRunner().invoke(
            app, ["binary", "analyze", "--function", "0x401000", "--output", str(report)]
        )
        assert result.exit_code == 0, result.output
        text = report.read_text(encoding="utf-8")
        drill = text.split("\n## Function ", 1)[1]
        assert "- Address: `0x00401000`" in drill
        # Rows are cells with hex addresses; they were Python dicts with decimal ones.
        assert "{'" not in drill
        assert re.search(r"This function has no [a-z ]+\.", drill)

    def test_output_conflicts_with_json(self, tmp_path: Path, monkeypatch) -> None:
        root = self._project(tmp_path, monkeypatch)
        result = CliRunner().invoke(
            app, ["binary", "analyze", "--json", "--output", str(root / "r.md")]
        )
        assert result.exit_code == 2
        assert "cannot be combined" in result.output


class TestDispatchTablesShape:
    """Corpus regression: analyze must not assume DispatchTable internals."""

    def test_collect_dispatch_uses_real_fields(self, monkeypatch, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.binary.analyze import _collect_dispatch
        from rebrew.data.scan import DispatchEntry, DispatchTable

        tables = [
            DispatchTable(
                va=0x5000,
                section=".rdata",
                entries=[
                    DispatchEntry(target_va=0x401000, name="f1"),
                    DispatchEntry(target_va=0x402000),  # unresolved
                ],
            )
        ]
        monkeypatch.setattr("rebrew.data.scan.find_dispatch_tables", lambda *a, **k: tables)
        cfg = SimpleNamespace(
            reversed_dir=tmp_path / "src",
            metadata_dir=None,
            target_binary=tmp_path / "t.dll",
            module="SERVER",
            source_ext=".c",
            iat_thunks=[],
        )
        out = _collect_dispatch(SimpleNamespace(data=b"", sections={}), cfg)
        assert out == [{"va": "0x00005000", "section": ".rdata", "entries": 2, "resolved": 1}]

    def test_known_functions_reach_the_scanner(self, monkeypatch, tmp_path: Path) -> None:
        """The dossier must hand the table scanner the project's known names.

        Passing ``{}`` made every entry name empty, so `resolved` was always 0
        even for tables whose targets are annotated.
        """
        from types import SimpleNamespace

        from rebrew.binary.analyze import _collect_dispatch

        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "f.c",
            "/* ADDRESS: SERVER 0x401000 */\n\nint f1(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION", "size": 8}},
            metadata_dir=None,
        )
        seen: dict[str, object] = {}

        def _fake(data, sections, known, **kwargs):
            seen["known"] = known
            return []

        monkeypatch.setattr("rebrew.data.scan.find_dispatch_tables", _fake)
        cfg = SimpleNamespace(
            reversed_dir=src,
            metadata_dir=None,
            target_binary=tmp_path / "t.dll",
            module="SERVER",
            source_ext=".c",
            iat_thunks=[],
        )
        _collect_dispatch(SimpleNamespace(data=b"", sections={}), cfg)
        assert 0x401000 in seen["known"]  # type: ignore[operator]


class TestLibrarySection:
    """The dossier includes library linkage details."""

    def test_dossier_includes_library(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.binary.analyze import build_dossier
        from rebrew.library.identify import LibCandidate

        monkeypatch.setattr(
            "rebrew.library.identify.collect_candidates",
            lambda cfg, **_kw: [
                LibCandidate(
                    0x40DCE0, "DirectDrawCreate", "DDRAW", "import", 0.3, modules=("DDRAW",)
                )
            ],
        )
        d = build_dossier(_cfg(), FIXTURES / "mini_pe.exe")
        assert d["library"] == [
            {
                "va": "0x0040dce0",
                "name": "DirectDrawCreate",
                "module": "DDRAW",
                "kind": "import",
                "confidence": 0.3,
                "modules": ["DDRAW"],
                "more_modules": 0,
            }
        ]

    def test_render_floors_or_zeroes_confidence(self) -> None:
        # ``{:.2f}`` rounds 0.8499 up to the 0.85 auto-write gate the JSON
        # row floors below, and renders inf/nan verbatim (or raises on a
        # huge int). Text/Markdown must read the floored finite value.
        from rebrew.binary.analyze import _render_markdown

        base = {
            "binary": "b.exe",
            "meta": {
                "format": "PE",
                "image_base": 0x400000,
                "text_va": 0x1000,
                "text_size": 1,
                "sections": [],
            },
            "toolchain": None,
            "unread": [],
            "strings": None,
            "imports": None,
            "references": None,
            "functions": None,
            "dispatch_tables": [],
            "flirt": None,
        }
        for conf, shown in (
            (0.8499, "| 0.84 |"),
            (float("inf"), "| 0.00 |"),
            (10**400, "| 0.00 |"),
        ):
            dossier = {
                **base,
                "library": [
                    {
                        "va": "0x1000",
                        "name": "x",
                        "module": "M",
                        "kind": "crt",
                        "confidence": conf,
                    }
                ],
            }
            # One row: every column stays in the table.
            assert shown in re.sub(r" +", " ", _render_markdown(dossier, None))


class TestImportsOfAnElfFile:
    """An ELF library has one import record of its own, which is no import."""

    @pytest.fixture
    def imports(self, tmp_path: Path) -> dict[str, Any]:
        from bin_util import make_elf

        from rebrew.binary.analyze import _collect_imports

        path = tmp_path / "game.elf"
        path.write_bytes(
            make_elf(
                b"\x55\x8b\xec\x5d\xc3\x90" * 8,
                image_base=0x8048000,
                text_va=0x8049000,
                needed_libraries=("libc.so.6", "libm.so.6"),
                imported_symbols=(
                    ("printf", "libc.so.6", "GLIBC_2.0"),
                    ("puts", "libc.so.6", "GLIBC_2.0"),
                    ("plain_sym", "", ""),
                ),
            )
        )
        return _collect_imports(path)

    def test_only_named_records_count(self, imports: dict[str, Any]) -> None:
        assert imports["count"] == 3
        assert [e["name"] for e in imports["entries"]] == ["printf", "puts", "plain_sym"]

    def test_a_library_without_a_function_stays_listed(self, imports: dict[str, Any]) -> None:
        assert imports["dlls"] == [
            {"dll": "libc.so.6", "count": 2},
            {"dll": "", "count": 1},
            {"dll": "libm.so.6", "count": 0},
        ]

    def test_the_markdown_report_counts_functions(self, imports: dict[str, Any]) -> None:
        from rebrew.binary.analyze import _render_markdown

        dossier = TestMarkdownReport._dossier(imports=imports)
        dossier["meta"]["format"] = "elf"
        shown = re.sub(r" +", " ", _render_markdown(dossier, None))
        assert "3 functions" in shown
        assert "| `libc.so.6` | 2 |" in shown
        assert "| not recorded | 1 |" in shown
        assert "| `libm.so.6` | 0 |" in shown


class TestMarkdownReport:
    """`_render_markdown` on the values a binary can hold."""

    @staticmethod
    def _dossier(**parts: Any) -> dict[str, Any]:
        return {
            "binary": "/work/proj/bin/app.exe",
            "meta": {
                "format": "pe",
                "image_base": 0x400000,
                "text_va": 0x401000,
                "text_size": 71948,
                "sections": [],
            },
            "toolchain": None,
            "unread": [],
            "strings": None,
            "imports": None,
            "references": None,
            "functions": None,
            "dispatch_tables": [],
            "flirt": None,
            **parts,
        }

    @staticmethod
    def _cells(line: str) -> list[str]:
        """The cells GitHub reads: an escaped pipe does not end one."""
        return [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]

    def test_names_cannot_break_a_table_or_start_markup(self) -> None:
        from rebrew.binary.analyze import _render_markdown

        texts = ["a|b", "tick ` tick", "two\nlines", "<img src=x>", "`", " lead"]
        md = _render_markdown(
            self._dossier(
                strings={
                    "count": 6,
                    "top": [
                        {"va": "0x00402000", "size": 3, "kind": "ascii", "refs": 1, "text": text}
                        for text in texts
                    ],
                },
                near_match=[{"va": "0x00401000", "blocker": "a|b <b>x</b> [t](http://x) *y*"}],
                library=[
                    {
                        "va": "0x00401000",
                        "name": "f|g",
                        "module": "M|N",
                        "kind": "crt",
                        "confidence": 0.5,
                    }
                ],
            ),
            None,
        )
        tables = re.findall(r"(?:^\|.*\n)+", md, re.MULTILINE)
        assert tables
        for table in tables:
            assert len({len(self._cells(line)) for line in table.splitlines()}) == 1, table
        cells = [self._cells(line)[-1] for line in md.splitlines() if "`0x00402000`" in line]
        assert cells == [
            r"`a\|b`",
            "``tick ` tick``",
            r"`two\x0alines`",
            "`<img src=x>`",
            "`` ` ``",
            "`  lead `",
        ]
        assert r"a\|b \<b>x\</b> [t]\(http://x) \*y\*" in md

    def test_an_encoding_has_its_name(self) -> None:
        """The table had the JSON values ``ascii`` and ``utf16``."""
        from rebrew.binary.analyze import _render_markdown

        rows = [
            {"va": f"0x0040{n}000", "size": 8, "kind": kind, "refs": n, "text": "Text"}
            for n, kind in ((1, "ascii"), (2, "utf16"))
        ]
        md = _render_markdown(self._dossier(strings={"count": 2, "top": rows}), None)
        cells = [self._cells(line)[2] for line in md.splitlines() if "`Text`" in line]
        assert cells == ["ASCII", "UTF-16"]
        md = _render_markdown(self._dossier(strings={"count": 1, "top": rows[:1] * 2}), None)
        assert "Encoding: ASCII." in md

    def test_numbers_align_right_and_a_constant_is_said_once(self) -> None:
        from rebrew.binary.analyze import _render_markdown

        rows = [
            {
                "va": f"0x0040{n}000",
                "name": f"f{n}",
                "module": lib,
                "kind": "import",
                "confidence": 0.3,
            }
            for n, lib in ((1, "USER32"), (2, "GDI32"))
        ]
        md = _render_markdown(
            self._dossier(
                library=rows,
                imports={"count": 1234, "dlls": [{"dll": "A.dll", "count": 1234}], "iat_stubs": 1},
            ),
            None,
        )
        assert "\n2 functions. Kind: import. Confidence: 0.30.\n" in md
        assert "| Address      | Name | Library |\n" in md
        assert "\n1,234 functions and 1 import stub.\n" in md
        assert "| DLL     | Functions |\n|:--------|----------:|\n| `A.dll` |     1,234 |\n" in md
        assert "- Code: 71,948 bytes at `0x00401000`" in md

    def test_a_failed_scan_is_named_once(self) -> None:
        from rebrew.binary.analyze import _render_markdown

        md = _render_markdown(
            self._dossier(unread=[{"section": "strings", "reason": "scan-failed"}]), None
        )
        assert "## Strings" not in md
        assert md.count("`strings`") == 1
        assert md.endswith("## Not read\n\nThe scans of these parts failed:\n\n- `strings`\n")

    def test_sources_without_a_function_list_are_no_share(self) -> None:
        """137 sources and no list read ``137/0 covered (0 bytes)``."""
        from rebrew.binary.analyze import _render_markdown

        md = _render_markdown(
            self._dossier(functions={"covered": 137, "total": 0, "total_bytes": 0}), None
        )
        assert "- With source: 137. The project has no function list." in md
        md = _render_markdown(
            self._dossier(functions={"covered": 154, "total": 1170, "total_bytes": 61336}), None
        )
        assert "- Function list: 1,170 functions, 61,336 bytes\n- With source: 154 of 1,170\n" in md

    def test_sources_outside_the_function_list_are_named(self) -> None:
        """The dossier said 66 functions where the report and the dashboard said 67."""
        from rebrew.binary.analyze import _render_markdown

        functions = {"covered": 66, "total": 66, "unlisted": 1, "total_bytes": 18280}
        md = _render_markdown(self._dossier(functions=functions), None)
        assert "- With source: 66 of 66, and 1 function outside the list\n" in md

    @pytest.mark.parametrize(
        ("functions", "said"),
        [
            (
                {"covered": 66, "total": 1170, "unlisted": 1, "total_bytes": 18280},
                "With source: 66 of 1,170 functions (18,280 B in the function list), "
                "and 1 function outside the list",
            ),
            (
                {"covered": 137, "total": 0, "total_bytes": 0},
                "With source: 137 functions. The project has no function list.",
            ),
        ],
    )
    def test_the_terminal_counts_sources_and_not_matches(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        functions: dict[str, int],
        said: str,
    ) -> None:
        """A placeholder source counted as "Reversed"."""
        monkeypatch.setattr(
            "rebrew.binary.analyze.build_dossier",
            lambda *_a, **_k: self._dossier(functions=functions),
        )
        binary = tmp_path / "game"
        binary.write_bytes(b"MZ")
        out = CliRunner().invoke(app, ["binary", "analyze", str(binary)], env={"COLUMNS": "150"})
        assert said in out.output and "Reversed" not in out.output

    def test_a_string_keeps_its_brackets_on_the_terminal(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Rich took ``[options]`` for a style and the word was gone."""
        top = [
            {
                "va": "0x00402000",
                "size": 27,
                "kind": "ascii",
                "refs": 1,
                "text": "tool [options] in",
            }
        ]
        monkeypatch.setattr(
            "rebrew.binary.analyze.build_dossier",
            lambda *_a, **_k: self._dossier(strings={"count": 1, "top": top}),
        )
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["binary", "analyze", str(FIXTURES / "mini_pe.exe")])
        assert "  0x00402000 (1 reference): 'tool [options] in'\n" in result.output

    def test_terminal_drill_prints_cells(self, capsys: pytest.CaptureFixture[str]) -> None:
        from rebrew.binary.analyze import _render_function_terminal

        _render_function_terminal(
            {
                "va": 0x401000,
                "name": "f",
                "size": 87,
                "status": "RELOC",
                "callers": [{"from_va": 0x407833, "name": "main"}],
                "callees": None,
                "unread": [{"section": "callees", "reason": "scan-failed"}],
            }
        )
        shown = capsys.readouterr().err
        assert "  0x00407833  main\n" in shown
        assert "from_va" not in shown
        assert "Callees:\n  not read (its scan failed)\n" in shown
        assert "Strings:\n  none\n" in shown


class TestFarCalls:
    """_collect_far_calls catalogs distinct lcall targets for NE binaries."""

    def test_ne_far_call_catalog(self, tmp_path: Path) -> None:
        from bin_util import make_ne

        from rebrew.binary.analyze import _collect_far_calls

        # Code: marker + push bp; mov bp,sp; lcall 1:2 twice; pop bp; ret
        code = bytes.fromhex("55 8b ec 9a 02 00 01 00 9a 02 00 01 00 5d c3")
        raw = make_ne(segments=[(b"\x01\x00" + code, 0x00)], autodata=1)
        p = tmp_path / "app.ne"
        p.write_bytes(raw)
        out = _collect_far_calls(p)
        assert out is not None
        # One distinct target, counted twice, mapped to segment 1 (selector
        # <= the segment count follows Borland's index convention).
        assert len(out) == 1
        assert out[0]["selector"] == "0x0001"
        assert out[0]["count"] == 2
        assert out[0]["segment"] == 1

    def test_pe_returns_none(self, tmp_path: Path) -> None:
        from rebrew.binary.analyze import _collect_far_calls

        p = tmp_path / "app.exe"
        p.write_bytes(b"MZ" + b"\x00" * 0x40 + b"\x00" * 0x40 + b"PE\x00\x00")
        assert _collect_far_calls(p) is None
