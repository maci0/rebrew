"""Tests for rebrew.binary.pdb_info — PDB compiler/flags/function extraction."""

from __future__ import annotations

from types import SimpleNamespace
lazy from pathlib import Path

from rebrew.binary.pdb_info import extract_pdb_info
from rebrew.formats.pdb import parse_compile3 as _parse_compile3
from rebrew.formats.pdb import parse_procs as _parse_procs


class TestParseCompile3:
    def test_msvc_flags(self) -> None:
        text = (
            " 123 | S_COMPILE3 [size = 200]\n"
            "        frontend = 14.00.24210, backend = 14.00.24210\n"
            "        flags = /O1 /MT /Gd\n"
        )
        frontend, backend, flags = _parse_compile3(text)
        assert frontend == "14.00.24210"
        assert backend == "14.00.24210"
        assert flags == ["/O1", "/MT", "/Gd"]

    def test_no_flags(self) -> None:
        text = (
            "S_COMPILE3 [size = 132]\n frontend = 20.1.2.0, backend = 20012.0.0.0\n flags = none\n"
        )
        frontend, backend, flags = _parse_compile3(text)
        assert frontend == "20.1.2.0"
        assert flags == []

    def test_no_record(self) -> None:
        assert _parse_compile3("no records here") == ("", "", [])

    def test_compile_flags_stop_at_the_next_record(self) -> None:
        text = (
            "S_COMPILE3 [size = 132]\n"
            " frontend = 14.00.24210, backend = 14.00.24210\n"
            "\n \t\n"
            " S_ENVBLOCK [size = 40]\n"
            " flags = unrelated\n"
        )
        assert _parse_compile3(text) == ("14.00.24210", "14.00.24210", [])


class TestParseProcs:
    def test_detail_block_names(self) -> None:
        text = (
            " 100 | S_GPROC32 [size = 64]\n"
            "        type = 0x1001 (int ()), debug start = 0x401000, debug end = 0x401020\n"
            "        flags = none, name = 'do_thing'\n"
            " 200 | S_LPROC32 [size = 32]\n"
            "        type = 0x1002, debug start = 0x401020, debug end = 0x401040\n"
            "        flags = none, name = 'helper'\n"
        )
        funcs = _parse_procs(text)
        assert len(funcs) == 2
        assert funcs[0]["name"] == "do_thing"
        assert funcs[0]["start"] == "0x401000"
        assert funcs[1]["name"] == "helper"

    def test_inline_names(self) -> None:
        text = "S_LPROC32 [size = 20] `main`\n"
        funcs = _parse_procs(text)
        assert len(funcs) == 1
        assert funcs[0]["name"] == "main"

    def test_none(self) -> None:
        assert _parse_procs("nothing") == []

    def test_record_kind_in_name_is_not_a_record_boundary(self) -> None:
        text = (
            " 0 | S_GPROC32 [size = 64]\n"
            "        flags = none, name = 'S_GPROC32'\n"
            " 100 | S_LPROC32_ID [size = 32]\n"
            "        flags = none, name = 'S_LPROC32_ID'\n"
        )
        assert [entry["name"] for entry in _parse_procs(text)] == ["S_GPROC32", "S_LPROC32_ID"]

    def test_missing_proc_name_does_not_take_another_records_name(self) -> None:
        text = (
            " 0 | S_GPROC32 [size = 64]\n"
            "        flags = none\n"
            " 100 | S_GDATA32 [size = 32]\n"
            "        name = 'global_value'\n"
        )
        assert _parse_procs(text) == []

    def test_incomplete_inline_name_keeps_the_next_record_independent(self) -> None:
        text = (
            " 100 | S_GPROC32 [size = 64] `partial\n"
            "        name = 'first'\n"
            " 200 | S_LPROC32 [size = 32] `second`\n"
        )
        assert _parse_procs(text) == [{"name": "first"}, {"name": "second"}]


class TestExtract:
    def _mock(self, monkeypatch, syms: str = "", mods: str = "") -> None:
        monkeypatch.setattr(
            "shutil.which", lambda name: "/usr/bin/llvm-pdbutil" if name == "llvm-pdbutil" else None
        )
        monkeypatch.setattr(
            "pathlib.Path.exists", lambda self: str(self).endswith(".pdb"), raising=False
        )

        def _fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            if "-modules" in cmd:
                return SimpleNamespace(returncode=0, stdout=mods, stderr="")
            return SimpleNamespace(returncode=0, stdout=syms, stderr="")

        monkeypatch.setattr("rebrew.binary.pdb_info.run_process_group", _fake_run)

    def test_no_pdb_returns_none(self, monkeypatch, tmp_path: Path) -> None:
        monkeypatch.setattr("shutil.which", lambda name: None)
        assert extract_pdb_info(tmp_path / "prog.exe") is None

    def test_zig_pdb(self, monkeypatch, tmp_path: Path) -> None:
        self._mock(
            monkeypatch,
            syms="S_COMPILE3 [size = 132]\n frontend = 20.1.2.0, backend = 20012.0.0.0\n flags = none\n",
            mods="/home/user/.zig-cache/o/abc/prog.obj",
        )
        info = extract_pdb_info(tmp_path / "prog.exe")
        assert info is not None
        assert info.toolchain == "zig"
        assert info.frontend == "20.1.2.0"

    def test_msvc_pdb(self, monkeypatch, tmp_path: Path) -> None:
        self._mock(
            monkeypatch,
            syms=(
                "S_COMPILE3 [size = 200]\n frontend = 14.00.24210, backend = 14.00.24210\n flags = /O1 /MT\n"
                "S_GPROC32 [size = 64]\n type = 0x1001, debug start = 0x401000, debug end = 0x401020\n"
                " flags = none, name = 'main'\n"
            ),
        )
        info = extract_pdb_info(tmp_path / "prog.exe")
        assert info is not None
        assert info.toolchain == "MSVC 8.0"  # 14.00 frontend
        assert info.flags == ["/O1", "/MT"]
        assert len(info.functions) == 1
        assert info.functions[0]["name"] == "main"

    def test_pdbutil_crash_graceful(self, monkeypatch, tmp_path: Path) -> None:
        def _boom(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(
            "shutil.which", lambda name: "/usr/bin/llvm-pdbutil" if name == "llvm-pdbutil" else None
        )
        monkeypatch.setattr(
            "pathlib.Path.exists", lambda self: str(self).endswith(".pdb"), raising=False
        )
        monkeypatch.setattr("rebrew.binary.pdb_info.run_process_group", _boom)
        info = extract_pdb_info(tmp_path / "prog.exe")
        assert info is not None
        # Empty pdbutil output is the unsupported/crash path: reported, not
        # raised, and carries no half-parsed compiler evidence.
        assert info.error == (
            "llvm-pdbutil unavailable or failed (classic VC2-6 PDBs unsupported; VC7 may crash it)"
        )
        assert (info.frontend, info.backend, info.flags, info.toolchain, info.functions) == (
            "",
            "",
            [],
            "",
            [],
        )


class TestSymbolicCompileFlags:
    def test_pipe_separated_switches_split(self) -> None:
        """llvm-pdbutil prints the CodeView CompileSym3Flags bitmask as
        `none` or a ` | `-joined symbolic list — never a command line."""
        text = (
            "S_COMPILE3 [size = 132]\n"
            " frontend = 19.29.30152, backend = 19.29.30152\n"
            " flags = sdl | pgo | ltcg\n"
        )
        _frontend, _backend, flags = _parse_compile3(text)
        assert flags == ["sdl", "pgo", "ltcg"]


class TestProcIdRecords:
    def test_id_variants_are_parsed(self) -> None:
        """LLVM/clang and modern MSVC emit S_GPROC32_ID/S_LPROC32_ID; the pattern
        required `S_GPROC32 ` and yielded zero functions for them."""
        text = (
            " 100 | S_GPROC32_ID [size = 64]\n"
            "        type = 0x1001 (int ()), debug start = 0x401000, debug end = 0x401020\n"
            "        flags = none, name = 'do_thing'\n"
            " 200 | S_LPROC32_ID [size = 32]\n"
            "        type = 0x1002, debug start = 0x401020, debug end = 0x401040\n"
            "        flags = none, name = 'helper'\n"
        )
        funcs = _parse_procs(text)
        assert [f["name"] for f in funcs] == ["do_thing", "helper"]
