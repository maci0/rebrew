"""Tests for diagnose probe, match qualifiers, diagnose gap, and build residue."""

lazy from pathlib import Path

import pytest
from cli_json import cli_payload


class TestQualSweepVariants:
    def test_variants_rewrite_declaration(self) -> None:
        from rebrew.matching.qual_sweep import variants

        out = variants("int x;")
        assert out, "expected at least one qualifier rewrite"
        labels = [label for label, _ in out]
        assert len(set(labels)) == len(labels)
        for _, text in out:
            assert text != "int x;"

    def test_variants_ignore_string_contents(self) -> None:
        from rebrew.matching.qual_sweep import _strip_literals

        assert _strip_literals('char *s = "int x;";') == 'char *s = "";'

    def test_is_decl(self) -> None:
        from rebrew.matching.qual_sweep import _is_decl

        assert _is_decl("int x;")
        assert _is_decl("int x = 1;")
        assert _is_decl("char g[sizeof(wchar_t[3])];")
        assert _is_decl("char g[2][4];")
        assert not _is_decl("x = 1;")
        assert not _is_decl("int f(void) { return 1; }")

    def test_pointer_to_array_is_a_declaration(self) -> None:
        """``char (*g)[4];`` is a declaration. The name sits inside parentheses.

        The sweep skipped it, so no qualifier was tried on that local.
        A function body stays excluded.
        """
        from rebrew.matching.qual_sweep import _is_decl

        assert _is_decl("char (*g)[4];")
        assert _is_decl("char (**g)[4];")
        assert _is_decl("unsigned char (*g_wide)[sizeof(wchar_t[3])];")
        assert _is_decl("static char (*row)[4];")
        assert not _is_decl("int f(void) { return 1; }")

    def test_pointer_array_is_a_declaration(self) -> None:
        """``int *table[4];`` and ``int (*table[4]);`` are declarations.

        The star is glued to the name, or the brackets sit inside the
        parentheses, so the sweep skipped them. A function body stays
        excluded.
        """
        from rebrew.matching.qual_sweep import _is_decl

        assert _is_decl("int *table[4];")
        assert _is_decl("int **ptrs[2];")
        assert _is_decl("int (*table[4]);")
        assert _is_decl("int (table[4]);")
        assert _is_decl("const int *table[4] = {0};")
        assert not _is_decl("int f(void) { return 1; }")
        assert not _is_decl("x = 1;")

    def test_cdecl_pointer_array_is_a_declaration(self) -> None:
        """``int (__cdecl *table[2])[3];`` is a declaration.

        ``__cdecl`` sat before the star, and ``const`` sat between the
        star and the name, so the sweep skipped them. A parameter list
        sat before the semicolon. A function body stays excluded.
        """
        from rebrew.matching.qual_sweep import _is_decl

        assert _is_decl("int (__cdecl *table[2])[3];")
        assert _is_decl("int (* const table[2])[3];")
        assert _is_decl("char (__cdecl *row)[4];")
        assert _is_decl("void (*cbs[4])(int);")
        assert _is_decl("void (__cdecl * const hooks[4])(int);")
        assert _is_decl("void (*cb)(int);")
        assert _is_decl("int (*table[2])[3];")
        assert not _is_decl("int f(void) { return 1; }")
        assert not _is_decl("x = 1;")

    def test_function_span(self) -> None:
        from rebrew.matching.qual_sweep import function_span

        lines = ["int f(void) {", "  return 1;", "}", "int g(void) {", "}"]
        assert function_span(lines, "f") == (0, 3)


class TestQualSweepCandidateFiles:
    def test_candidates_live_in_private_dir_removed_after_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.matching import qual_sweep

        src = tmp_path / "f.c"
        src.write_text("int f(void) {\n  int a;\n  int b;\n  return a + b;\n}\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path)
        monkeypatch.setattr(qual_sweep, "require_config", lambda **_: cfg)
        monkeypatch.setattr(
            qual_sweep,
            "select_annotation",
            lambda *_a, **_k: (src, SimpleNamespace(symbol="f", size=16), 0x1000),
        )
        sweep_root = tmp_path / ".rebrew" / "qualsweep"
        seen: list[tuple[Path, str]] = []

        def _score(_cfg: object, path: Path, *_a: object) -> tuple[float, int]:
            if path != src:
                seen.append((path.parent, path.read_text(encoding="utf-8")))
            return 0.0, 16

        monkeypatch.setattr(qual_sweep, "score_fn", _score)
        r = CliRunner().invoke(qual_sweep.app, ["--rounds", "1", "--jobs", "2", "f.c"])
        assert r.exit_code == 0, r.output
        assert len(seen) == 2, r.output
        # Each candidate was compiled from its own rewrite, in a per-run
        # directory rather than a path a concurrent sweep could share.
        assert {p for p, _ in seen} != {sweep_root}
        assert all(p.parent == sweep_root for p, _ in seen)
        assert sorted(t.count("volatile") for _, t in seen) == [1, 1]
        assert list(sweep_root.iterdir()) == []


class TestQualSweepCompileOverrides:
    def test_scores_with_per_function_toolchain_and_cflags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The sweep compiles with the function's TOML TOOLCHAIN/CFLAGS, not
        the project default: scoring under another compiler optimizes the
        source for flags ``rebrew test``/``verify`` never use."""
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.formats.binary_loader
        from rebrew.matching import qual_sweep

        src = tmp_path / "f.c"
        src.write_text("int f(void) {\n  int a;\n  return a;\n}\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, cflags="/O2 /Gd", target_binary=tmp_path / "t.bin")
        sel = SimpleNamespace(
            symbol="f", size=16, module="SERVER", toolchain="msvc-4.2", cflags="/O1"
        )
        monkeypatch.setattr(qual_sweep, "require_config", lambda **_: cfg)
        monkeypatch.setattr(qual_sweep, "select_annotation", lambda *_a, **_k: (src, sel, 0x1000))
        monkeypatch.setattr(
            rebrew.formats.binary_loader, "extract_raw_bytes", lambda *_a: b"\x90" * 16
        )
        seen: list[tuple[object, object]] = []

        def _compare(*args: object, toolchain: object = None, **_k: object) -> SimpleNamespace:
            seen.append((toolchain, args[4]))
            return SimpleNamespace(match_percent=0.0, obj_bytes=b"\x90" * 16, full_obj_size=16)

        monkeypatch.setattr(qual_sweep, "compile_and_compare", _compare)
        r = CliRunner().invoke(qual_sweep.app, ["--rounds", "1", "--jobs", "1", "f.c"])
        assert r.exit_code == 0, r.output
        assert seen
        assert set(seen) == {("msvc-4.2", "/O1")}


class TestGapTraceHelpers:
    def test_masked_key_reloc(self) -> None:
        from rebrew.compare.gap_trace import _masked_key

        assert _masked_key(b"\x12\x34", True, "mov") == b"\x00\x00"

    def test_masked_key_branch(self) -> None:
        from rebrew.compare.gap_trace import _BRANCHES, _masked_key

        branch = next(iter(_BRANCHES))
        assert _masked_key(b"\x74\x05", False, branch) == b"\x74\x00"

    def test_masked_key_accepts_bytearray(self) -> None:
        """Capstone hands back bytearray, and difflib rejects an unhashable key."""
        from rebrew.compare.gap_trace import _BRANCHES, _masked_key

        branch = next(iter(_BRANCHES))
        keys = [
            _masked_key(bytearray(b"\x74\x05"), False, branch),
            _masked_key(bytearray(b"\x12\x34"), True, "mov"),
            _masked_key(bytearray(b"\x90\x90"), False, "nop"),
        ]
        # Exact: branch operand blanked, reloc slot zeroed, plain bytes kept.
        # A vacuous `len(set(keys)) >= 1` passed even if masking was dropped.
        assert keys == [b"\x74\x00", b"\x00\x00", b"\x90\x90"]
        assert all(type(key) is bytes for key in keys)

    @pytest.mark.parametrize(
        ("sections", "symbols", "expected"),
        [
            (
                [(".text", b"\x90" * 8), (".text", b"\x55\x8b\xec")],
                [(1, False), (2, True)],
                b"\x55\x8b\xec",
            ),
            ([(".text", b"\x90" * 4), (".rdata", b"\x01")], [], b"\x90" * 4),
        ],
        ids=["function-section", "first-text-fallback"],
    )
    def test_obj_text_selects_text_section(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        sections: list[tuple[str, bytes]],
        symbols: list[tuple[int, bool]],
        expected: bytes,
    ) -> None:
        from types import SimpleNamespace

        import lief

        from rebrew.compare import gap_trace

        binary = SimpleNamespace(
            sections=[
                SimpleNamespace(name=name, content=content, relocations=[])
                for name, content in sections
            ],
            symbols=[
                SimpleNamespace(section_idx=section_idx, is_function=is_function)
                for section_idx, is_function in symbols
            ],
        )
        monkeypatch.setattr(lief, "parse", lambda _path: binary)
        body, _rels = gap_trace._obj_text(str(tmp_path / "fake.obj"))
        assert body == expected

    def test_first_fault_skips_equal_prefix(self) -> None:
        from rebrew.compare.gap_trace import first_fault

        ref = [(0, b"\x90", "nop", ""), (1, b"\x40", "inc", "eax")]
        obj = [(0, b"\x90", "nop", ""), (1, b"\x48", "dec", "eax")]
        fault = first_fault(ref, obj)
        assert fault is not None and fault["ref_off"] == 1
        assert fault["reference"]["mnemonic"] == "inc"
        assert fault["object"]["mnemonic"] == "dec"

    def test_first_fault_none_when_streams_agree(self) -> None:
        from rebrew.compare.gap_trace import first_fault

        same = [(0, b"\xc3", "ret", "")]
        assert first_fault(same, same) is None

    def test_trace_gaps_reports_lcs_events_and_gap_shifts(self) -> None:
        """``trace_gaps`` is the length-hypothesis instrument: a gap that
        only fires on the first equal block (or never fires) hides the very
        drift ``diagnose gap`` exists to name. Pin replace/delete/insert
        shapes and the gap value at the shifted block, not just non-empty."""
        from rebrew.compare.gap_trace import trace_gaps

        def insn(off: int, key: bytes, mn: str, op: str = "") -> tuple[int, bytes, str, str]:
            return (off, key, mn, op)

        ref = [insn(0, b"\x90", "nop"), insn(1, b"\x40", "inc", "eax"), insn(2, b"\xc3", "ret")]
        # Identical streams: one initial gap-0 event, no edits.
        assert trace_gaps(ref, list(ref)) == [
            {"type": "gap", "gap": 0, "ref_off": 0, "obj_off": 0, "mnemonic": "nop", "op_str": ""}
        ]
        # Both empty: no events at all.
        assert trace_gaps([], []) == []
        # Replace: same offsets, different key at index 1.
        obj = [insn(0, b"\x90", "nop"), insn(1, b"\x48", "dec", "eax"), insn(2, b"\xc3", "ret")]
        events = trace_gaps(ref, obj)
        assert {
            "type": "replace",
            "ref_range": [1, 2],
            "obj_range": [1, 2],
            "ref_off": 1,
            "obj_off": 1,
        } in events
        # Delete: object drops the inc, ret shifts from off 2 to off 2 (same VA window here keys align on ret).
        obj_del = [insn(0, b"\x90", "nop"), insn(2, b"\xc3", "ret")]
        events = trace_gaps(ref, obj_del)
        assert {
            "type": "delete",
            "ref_range": [1, 2],
            "obj_range": [1, 1],
            "ref_off": 1,
            "obj_off": 2,
        } in events
        # Insert of an extra nop shifts ret obj_off by +1: a gap event must name it.
        ref_small = [insn(0, b"\x90", "nop"), insn(1, b"\xc3", "ret")]
        obj_ins = [insn(0, b"\x90", "nop"), insn(1, b"\x90", "nop"), insn(2, b"\xc3", "ret")]
        events = trace_gaps(ref_small, obj_ins)
        assert {
            "type": "insert",
            "ref_range": [1, 1],
            "obj_range": [1, 2],
            "ref_off": 1,
            "obj_off": 1,
        } in events
        gaps = [e for e in events if e["type"] == "gap"]
        assert gaps[-1] == {
            "type": "gap",
            "gap": 1,
            "ref_off": 1,
            "obj_off": 2,
            "mnemonic": "ret",
            "op_str": "",
        }

    def test_masked_key_plain(self) -> None:
        from rebrew.compare.gap_trace import _masked_key

        assert _masked_key(b"\x89\xd8", False, "mov") == b"\x89\xd8"

    def test_diagnose_gap_keeps_bytearray_stream_hashable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Equal branch runs keyed by capstone's bytearray must not crash.

        ``diagnose gap`` masks instruction bytes before aligning the two
        streams. Capstone hands the object side a ``bytearray``; slicing one
        left the masked branch key unhashable, so the aligner raised
        ``TypeError`` instead of reporting a gap.
        """
        from types import SimpleNamespace
        from typing import cast

        from typer.testing import CliRunner

        import rebrew.compare.gap_trace as gap_trace
        from rebrew.app.main import app
        from rebrew.binary.analysis import Insn

        src = tmp_path / "f.c"
        src.write_text("int f(void) { return 0; }\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, target_binary=tmp_path / "t.bin")
        sel = SimpleNamespace(toolchain=None, cflags=None, module=None)
        monkeypatch.setattr(gap_trace, "require_config", lambda **_kw: cfg)
        monkeypatch.setattr(gap_trace, "select_annotation", lambda *_a, **_kw: (src, sel, 0x1000))
        monkeypatch.setattr(gap_trace, "reference_window", lambda *_a: 3)
        monkeypatch.setattr(gap_trace, "load_binary", lambda *_a: SimpleNamespace())

        ref = [
            Insn(0x1000, 1, "nop", "", cast("bytes", bytearray(b"\x90"))),
            Insn(0x1001, 2, "je", "0x1005", cast("bytes", bytearray(b"\x74\x03"))),
        ]
        obj = [
            SimpleNamespace(address=0x1000, bytes=bytearray(b"\x90"), mnemonic="nop", op_str=""),
            SimpleNamespace(
                address=0x1001, bytes=bytearray(b"\x74\x03"), mnemonic="je", op_str="0x1005"
            ),
        ]
        monkeypatch.setattr(gap_trace, "iter_instructions", lambda *_a: ref)
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides", lambda *_a, **_kw: (None, "/O2")
        )
        monkeypatch.setattr(
            gap_trace, "compile_to_obj", lambda *_a, **_kw: (tmp_path / "f.obj", None)
        )
        monkeypatch.setattr(gap_trace, "_obj_text", lambda *_a: (b"", set()))
        monkeypatch.setattr(
            "rebrew.binary.analysis.capstone_for",
            lambda *_a: SimpleNamespace(disasm=lambda *_a: iter(obj)),
        )

        result = CliRunner().invoke(app, ["diagnose", "gap", "f.c", "--va", "0x1000", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["va"] == "0x1000"
        assert payload["reference_insns"] == 2
        assert payload["object_insns"] == 2
        assert payload["fault"] is None


class TestResidueHelpers:
    def test_residue_report_identical(self) -> None:
        import struct

        from rebrew.buildsys.residue import residue_report

        def _pe_with_text() -> bytes:
            raw = bytearray(0x400)
            raw[0:2] = b"MZ"
            raw[0x3C:0x40] = struct.pack("<I", 0x80)
            raw[0x80:0x84] = b"PE\x00\x00"
            raw[0x80 + 6 : 0x80 + 8] = struct.pack("<H", 1)
            raw[0x80 + 20 : 0x80 + 22] = struct.pack("<H", 0xE0)
            off = 0x80 + 24 + 0xE0
            raw[off : off + 8] = b".text\x00\x00\x00"
            # (vsize, va, raw_size, raw_ptr) per _sections unpack order
            raw[off + 8 : off + 24] = struct.pack("<IIII", 0x100, 0x1000, 0x100, 0x200)
            return bytes(raw)

        ref = _pe_with_text()
        report = residue_report(ref, ref, [], 0)
        assert report["text_differing"] == 0

    def test_sections_accepts_non_utf8_name(self) -> None:
        """PE section names are 8 raw bytes — a high byte must not crash.

        Concrete input: name bytes ``b'.xyz\\xff\\x00...'``.  Bare
        ``.decode()`` (UTF-8 strict) raises; latin1 matches pe_headers.
        """
        import struct

        from rebrew.buildsys.residue import _sections

        raw = bytearray(0x400)
        raw[0:2] = b"MZ"
        raw[0x3C:0x40] = struct.pack("<I", 0x80)
        raw[0x80:0x84] = b"PE\x00\x00"
        raw[0x80 + 6 : 0x80 + 8] = struct.pack("<H", 1)
        raw[0x80 + 20 : 0x80 + 22] = struct.pack("<H", 0xE0)
        off = 0x80 + 24 + 0xE0
        raw[off : off + 8] = b".xyz\xff\x00\x00"
        raw[off + 8 : off + 24] = struct.pack("<IIII", 0x10, 0x1000, 0x10, 0x200)
        sections = _sections(bytes(raw))
        assert ".xyz\xff" in sections

    @pytest.mark.parametrize("first_size", [4, 8, 12])
    def test_residue_report_attributes_until_next_start(
        self, monkeypatch: pytest.MonkeyPatch, first_size: int
    ) -> None:
        from rebrew.buildsys.residue import residue_report

        monkeypatch.setattr(
            "rebrew.buildsys.residue._sections", lambda raw: {".text": (0x1000, 16, 0, 16)}
        )
        report = residue_report(
            b"\x01" * 16, bytes(16), [(0, first_size, "first"), (8, 4, "last")], 0x400000
        )
        assert report["text_differing"] == 16
        assert report["inside_nonmatching"] == 12
        assert report["outside"] == 4
        assert report["functions"] == [
            {"name": "first", "bytes": 8, "first_diff_va": "0x401000"},
            {"name": "last", "bytes": 4, "first_diff_va": "0x401008"},
            {
                "name": "<outside the non-matching functions>",
                "bytes": 4,
                "first_diff_va": "0x40100c",
            },
        ]

    def test_nonmatching_from_cache_parses_entries_and_guards_target(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from rebrew.buildsys.residue import _nonmatching_from_cache

        cfg = SimpleNamespace(target_name="client")
        cache_data = {
            "version": 2,
            "target": "client",
            "entries": {
                "0x00401000": {
                    "va": "0x00401000",
                    "size": 32,
                    "name": "foo",
                    "passed": False,
                    "delta": 10,
                },
                "0x00401020": {
                    "va": 0x00401020,
                    "size": 64,
                    "name": "bar",
                    "passed": True,
                    "delta": 0,
                },
            },
        }
        monkeypatch.setattr("rebrew.verify.cache.load_verify_cache_raw", lambda _cfg: cache_data)
        res = _nonmatching_from_cache(cfg, image_base=0x400000, text_rva=0x1000)
        assert res == [(0, 32, "foo")]

        # Mismatched target returns empty to avoid cross-target bleed
        cfg_server = SimpleNamespace(target_name="server")
        assert _nonmatching_from_cache(cfg_server, image_base=0x400000, text_rva=0x1000) == []

        # Outdated schema version returns empty
        cache_data["version"] = 1
        assert _nonmatching_from_cache(cfg, image_base=0x400000, text_rva=0x1000) == []


class TestCommandWiring:
    def test_commands_mounted(self) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        # (mounted path, usage fragment, help purpose fragment): exit 0 alone
        # also passes a help page mounted for a different command, so pin
        # that each path shows its own command.
        cases = (
            ("diagnose probe", "diagnose probe", "Measure one function"),
            ("match qualifiers", "match qualifiers", "Sweep declaration qualifiers"),
            ("diagnose gap", "diagnose gap", "Trace length-gap drift"),
        )
        for cmd, usage, purpose in cases:
            r = CliRunner().invoke(app, [*cmd.split(), "--help"])
            assert r.exit_code == 0, (cmd, r.output)
            assert usage in r.output, (cmd, r.output)
            assert purpose in r.output, (cmd, r.output)

    def test_residue_defaults_to_target_build_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.buildsys.residue import app

        root = tmp_path
        (root / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\n',
            encoding="utf-8",
        )
        monkeypatch.chdir(root)
        r = CliRunner().invoke(app, ["--json"])
        assert r.exit_code == 2
        assert cli_payload(r)["error"] == f"Built image not found: {root / 'build' / 'game'}"

    def test_residue_rejects_unloadable_layout_package(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.buildsys.residue import app

        root = tmp_path
        (root / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\n',
            encoding="utf-8",
        )
        (root / "build").mkdir()
        (root / "build" / "game").write_bytes(b"MZ")
        layout = root / "layout" / "game"
        layout.mkdir(parents=True)
        monkeypatch.chdir(root)
        r = CliRunner().invoke(app, ["--json"])
        assert r.exit_code == 2
        error = cli_payload(r)["error"]
        assert error.startswith(f"cannot load layout package {layout}:")
        assert "rebrew-layout.toml" in error

    @staticmethod
    def _residue_project(root: Path, reference: bytes, built: bytes) -> None:
        """A project whose layout package is extracted from *reference*."""
        from test_postlink import write_pkg

        (root / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n[targets.game]\nbinary = "game.dll"\nreversed_dir = "src"\n',
            encoding="utf-8",
        )
        (root / "game.dll").write_bytes(reference)
        (root / "build").mkdir()
        (root / "build" / "game").write_bytes(built)
        (root / "layout").mkdir()
        write_pkg(root / "layout", reference, "game")

    def test_residue_tracks_input_and_reference_data_copy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from test_postlink import make_full_pe
        from typer.testing import CliRunner

        from rebrew.buildsys.residue import app

        ref = make_full_pe(data=b"A")
        self._residue_project(tmp_path, ref, make_full_pe(data=b"B"))
        monkeypatch.chdir(tmp_path)
        runner = CliRunner()
        result = runner.invoke(app, ["--json", "--new-baseline", "baseline.json"])
        assert result.exit_code == 0, result.output
        report = cli_payload(result)
        assert report["stage"] == "postlink"
        stages = report["measurements"]
        assert stages["input"]["whole_file_equal"] is False
        assert stages["input"]["sections"][".data"]["differing"] == 1
        assert stages["postlink"]["whole_file_equal"] is True
        assert stages["postlink"]["sections"][".data"]["differing"] == 0
        data = next(f for f in report["fixers"] if f["fixer"] == "data")
        assert data["section_changes"][".data"]["differing"] == 1

        (tmp_path / "layout").rename(tmp_path / "unused")
        (tmp_path / "build/game").write_bytes(ref + b"overlay")
        result = runner.invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        report = cli_payload(result)
        assert report["stage"] == "input"
        assert report["fixers"] == []
        (measurement,) = report["measurements"].values()
        assert measurement["whole_file_equal"] is False
        assert all(s["differing"] == 0 for s in measurement["sections"].values())
        result = runner.invoke(app, ["--json", "--baseline", "baseline.json"])
        assert result.exit_code == 2
        assert "baseline measures postlink" in cli_payload(result)["error"]

    def test_residue_reports_a_refused_fixer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A fixer that refuses the built image ends the run with its error,
        not a traceback, and no residue is reported for a part-fixed image."""
        from test_postlink import make_full_pe
        from typer.testing import CliRunner

        from rebrew.buildsys.residue import app

        reference = make_full_pe(imports=[("KERNEL32.dll", ["GetLocalTime"])])
        self._residue_project(
            tmp_path, reference, make_full_pe(imports=[("USER32.dll", ["MessageBoxA"])])
        )
        monkeypatch.chdir(tmp_path)
        r = CliRunner().invoke(app, ["--json"])
        assert r.exit_code == 2, r.exception
        assert cli_payload(r)["error"].startswith(
            "postlink fixer imports failed: import sets differ"
        )
        assert r.stdout == ""

    def test_residue_warns_when_coverage_cannot_be_measured(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``map_coverage`` refuses a package without ``.rdata`` with
        ``ValueError``: residue prints the coverage warning, then exits with
        the data fixer's error for the same package."""
        from test_postlink import apply_package_edit, make_full_pe
        from typer.testing import CliRunner

        from rebrew.buildsys.residue import app

        reference = make_full_pe()
        self._residue_project(tmp_path, reference, reference)
        apply_package_edit(
            tmp_path / "layout" / "game", ("layout", ("layout", "sections", 1, "name"), ".rdat2")
        )
        monkeypatch.chdir(tmp_path)
        r = CliRunner().invoke(app, ["--json"])
        assert r.exit_code == 2, r.exception
        assert "layout-map coverage unavailable: layout package has no .rdata section" in r.stderr
        assert (
            cli_payload(r)["error"]
            == "postlink fixer data failed: layout package has no .rdata section"
        )

    @pytest.mark.parametrize(
        ("baseline", "problem"),
        [
            pytest.param("[]", "must be a JSON object, got list", id="array"),
            pytest.param("{", "cannot read baseline", id="not-json"),
            pytest.param('{"text_differing": "x"}', "text_differing must be an integer", id="text"),
            pytest.param('{"functions": 5}', "functions must be an array", id="functions"),
            pytest.param('{"functions": [5]}', "functions[0] must be an object", id="row"),
            pytest.param(
                '{"functions": [{"name": "f", "bytes": "x"}]}',
                "functions[0] must be an object with a string name and integer bytes",
                id="bytes",
            ),
        ],
    )
    def test_residue_refuses_a_malformed_baseline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, baseline: str, problem: str
    ) -> None:
        """``--baseline`` is a user-supplied file: anything but a residue report
        names the file and the bad field instead of raising out of the command."""
        from test_postlink import make_full_pe
        from typer.testing import CliRunner

        from rebrew.buildsys.residue import app

        reference = make_full_pe()
        self._residue_project(tmp_path, reference, reference)
        path = tmp_path / "old.json"
        path.write_text(baseline, encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        r = CliRunner().invoke(app, ["--json", "--baseline", str(path)])
        assert r.exit_code == 2, r.exception
        error = cli_payload(r)["error"]
        assert str(path) in error
        assert problem in error

    def test_residue_baseline_is_read_before_new_baseline_writes_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The same path for ``--baseline`` and ``--new-baseline`` compares
        against the previous report, then replaces it."""
        import json

        from test_postlink import make_full_pe
        from typer.testing import CliRunner

        from rebrew.buildsys.residue import app

        reference = make_full_pe()
        self._residue_project(tmp_path, reference, reference)
        path = tmp_path / "base.json"
        path.write_text(json.dumps({"text_differing": 7, "functions": []}), encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        r = CliRunner().invoke(
            app, ["--json", "--baseline", str(path), "--new-baseline", str(path)]
        )
        assert r.exit_code == 0, r.exception
        delta = cli_payload(r)["delta_vs_baseline"]
        assert delta["text_before"] == 7
        assert delta["text_delta"] == -7
        assert json.loads(path.read_text(encoding="utf-8"))["text_differing"] == 0
