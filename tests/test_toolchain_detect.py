"""Tests for rebrew.toolchain_detect (layered toolchain detection).

Pure helpers and each backend with mocked subprocess/backends; orchestration
on real binaries runs via `rebrew doctor`'s alignment check and the decomp
projects.
"""

from __future__ import annotations

import re
import struct
from functools import cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar
lazy from collections.abc import Iterator

import pytest
from parse_util import package_py_text

from rebrew.toolchain_detect import (
    ToolchainInfo,
    compatible_profiles,
    detect_toolchain,
    detect_with_die,
    detect_with_pdb,
    diec_version_hint,
    gcc_era_hint,
    profile_matches_detection,
    suggest_profile,
)


class TestGccEraHint:
    def test_old_style_majority(self) -> None:
        assert "pre-8" in gcc_era_hint(count_modern=2, count_old=50)

    def test_modern_style_majority(self) -> None:
        assert "modern" in gcc_era_hint(count_modern=50, count_old=2)

    def test_too_few_samples(self) -> None:
        assert gcc_era_hint(count_modern=1, count_old=2) == ""


class TestDiecVersionHint:
    def test_msvc_version_mapping(self) -> None:
        dets = [{"values": [{"name": "Microsoft Visual C/C++", "version": "12.00.9782"}]}]
        assert diec_version_hint(dets) == "MSVC 6.0"

    def test_delphi_version(self) -> None:
        dets = [{"values": [{"name": "Borland Delphi", "version": "2"}]}]
        assert diec_version_hint(dets) == "Borland Delphi 2"

    def test_mingw_without_version(self) -> None:
        dets = [{"values": [{"name": "MinGW", "version": ""}]}]
        assert diec_version_hint(dets) == "MinGW GCC"

    def test_gcc_version_names_the_compiler_once(self) -> None:
        dets = [{"values": [{"name": "MinGW", "version": "GCC: (GNU) 13-win32"}]}]
        assert diec_version_hint(dets) == "GCC 13-win32"
        dets = [{"values": [{"name": "GNU C", "version": "(Ubuntu 13.3.0) 13.3.0"}]}]
        assert diec_version_hint(dets) == "GCC (Ubuntu 13.3.0) 13.3.0"
        dets = [{"values": [{"name": "MinGW", "version": "13.2.0"}]}]
        assert diec_version_hint(dets) == "GCC 13.2.0"

    def test_no_compiler(self) -> None:
        assert diec_version_hint([]) == ""

    def test_linker_fallback(self) -> None:
        # Win2K explorer.exe has only a Linker record; its version gives the era.
        dets = [{"values": [{"name": "Microsoft Linker", "version": "5.12.9049"}]}]
        assert diec_version_hint(dets) == "MSVC 5.0 (linker 5.12.9049)"

    def test_linker_fallback_unmapped_era(self) -> None:
        dets = [{"values": [{"name": "Microsoft Linker", "version": "9.00.30729"}]}]
        assert diec_version_hint(dets) == "MSVC 9.0 (linker 9.00.30729)"

    def test_linker_fallback_msvc10_and_11(self) -> None:
        # VC 10.0/11.0 linkers report 10.00 / 11.00; the era map stopped at 9.
        dets = [{"values": [{"name": "Microsoft Linker", "version": "10.00.40219"}]}]
        assert diec_version_hint(dets) == "MSVC 10.0 (linker 10.00.40219)"
        dets = [{"values": [{"name": "Microsoft Linker", "version": "11.00.51106"}]}]
        assert diec_version_hint(dets) == "MSVC 11.0 (linker 11.00.51106)"


class TestProfileMatches:
    def test_msvc_profile_matches_msvc(self) -> None:
        info = ToolchainInfo(family="msvc")
        aligned, expl = profile_matches_detection("msvc-6.0", info)
        assert aligned is True
        assert expl is None

    def test_msvc5_profile_matches_msvc(self) -> None:
        """Corpus regression: bind-rebrew (VC5.0) must not fail doctor."""
        info = ToolchainInfo(family="msvc")
        aligned, expl = profile_matches_detection("msvc-5.0", info)
        assert aligned is True
        assert expl is None

    def test_mingw_matches_mingw(self) -> None:
        info = ToolchainInfo(family="mingw")
        aligned, expl = profile_matches_detection("mingw-16.2.0", info)
        assert aligned is True

    def test_msvc_6_0_does_not_match_mingw(self) -> None:
        info = ToolchainInfo(family="mingw")
        aligned, expl = profile_matches_detection("msvc-6.0", info)
        assert aligned is False
        assert expl == (
            "Set the compiler profile to mingw-16.2.0. 'msvc-6.0' does not build MinGW GCC code "
            "(the rebrew repo's docs/TOOLCHAIN.md)."
        )

    def test_delphi_profile_mismatch(self) -> None:
        # Only delphi-1.0 compares Delphi NE spans; another 16-bit-capable
        # profile is also the wrong compiler for the span.
        info = ToolchainInfo(family="delphi")
        aligned, expl = profile_matches_detection("msvc-6.0", info)
        assert aligned is False
        assert "delphi-1.0" in (expl or "")

    def test_delphi_1_0_matches_delphi(self) -> None:
        info = ToolchainInfo(family="delphi", arch="x86_16")
        aligned, expl = profile_matches_detection("delphi-1.0", info)
        assert aligned is True

    def test_delphi_1_0_rejects_32bit_binary(self) -> None:
        info = ToolchainInfo(family="delphi", arch="x86_32")
        aligned, _ = profile_matches_detection("delphi-1.0", info)
        assert aligned is False

    def test_msvc152_profile_matches_msvc(self) -> None:
        info = ToolchainInfo(family="msvc")
        aligned, expl = profile_matches_detection("msvc-1.52", info)
        assert aligned is True

    def test_watcom_profile_matches_watcom(self) -> None:
        """Open Watcom has a profile: doctor alignment passes."""
        info = ToolchainInfo(family="watcom")
        aligned, expl = profile_matches_detection("watcom-2.0-win32", info)
        assert aligned is True

    def test_symantec_never_matches(self) -> None:
        info = ToolchainInfo(family="symantec")
        aligned, expl = profile_matches_detection("msvc-6.0", info)
        assert aligned is False
        assert expl == "Document the functions as blockers: no profile builds Symantec C++ code."

    def test_zig_is_structural_caveat(self) -> None:
        info = ToolchainInfo(family="zig")
        aligned, expl = profile_matches_detection("mingw-16.2.0", info)
        assert aligned is True
        assert expl is not None and "Zig" in expl and "structurally" in expl

    def test_unknown_family_not_second_guessed(self) -> None:
        info = ToolchainInfo(family="unknown")
        aligned, expl = profile_matches_detection("msvc-6.0", info)
        assert aligned is True

    def test_watcom_never_matches(self) -> None:
        info = ToolchainInfo(family="watcom")
        aligned, expl = profile_matches_detection("msvc-6.0", info)
        assert aligned is False
        assert "'msvc-6.0' does not build Watcom C/C++ code" in (expl or "")

    def test_borlandc_never_matches(self) -> None:
        info = ToolchainInfo(family="borlandc")
        aligned, expl = profile_matches_detection("mingw-16.2.0", info)
        assert aligned is False
        assert "'mingw-16.2.0' does not build Borland C/C++ code" in (expl or "")


class TestDetectionText:
    def test_no_string_the_detector_writes_holds_an_em_dash(self) -> None:
        """Every evidence line, version hint and explanation is a literal of this module.

        Users read them in the compiler panel, where an em-dash clause reads as
        a dangling aside. Docstrings and comments are not output.
        """
        import ast

        from stmt_walk import iter_statements

        import rebrew.toolchain_detect as detect

        tree = ast.parse(package_py_text(Path(detect.__file__)))
        # Docstring owners are statements (plus the module root); collecting
        # them through the statement walk avoids a first full ``ast.walk``
        # over every expression just to name those constants.
        docstrings = {
            id(node.body[0].value)
            for node in (tree, *iter_statements(tree))
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        dashed = [
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and "\u2014" in node.value
            and id(node) not in docstrings
        ]
        assert dashed == []


class TestDetectWithDie:
    def test_diec_missing_reports_status(self, monkeypatch) -> None:
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: None)
        info = detect_with_die(Path("x.exe"))
        assert info is not None
        assert info.family == "unknown"
        assert info.evidence == ["Detect It Easy not available"]

    def test_msvc_compiler_detection(self, monkeypatch) -> None:
        dets = [
            {
                "values": [
                    {
                        "type": "linker",
                        "name": "Microsoft Linker",
                        "string": "Linker: Microsoft Linker(5.12.8034)",
                    },
                    {
                        "type": "compiler",
                        "name": "Microsoft Visual C/C++",
                        "version": "12.00.9782",
                        "string": "Compiler: Microsoft Visual C/C++(12.00.9782)[C]",
                    },
                ]
            }
        ]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        info = detect_with_die(Path("x.exe"))
        assert info is not None
        assert info.family == "msvc"
        assert info.confidence == "high"
        assert info.version_hint == "MSVC 6.0"
        assert info.detected_by == "die"
        assert info.evidence == [
            "Detect It Easy: linker Microsoft Linker(5.12.8034)",
            "Detect It Easy: compiler Microsoft Visual C/C++(12.00.9782)[C]",
        ]

    @pytest.mark.parametrize(
        ("string", "evidence"),
        [
            (
                "Compiler: GCC ((Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0)",
                "Detect It Easy: compiler GCC (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
            ),
            (
                "Compiler: GCC((GNU) 4.8.5)[EXEC AMD64-64]",
                "Detect It Easy: compiler GCC (GNU) 4.8.5[EXEC AMD64-64]",
            ),
            ("compiler: GCC(13.3.0)", "Detect It Easy: compiler GCC(13.3.0)"),
            (
                "Compiler: MinGW (GCC: (GNU) 13-win32)",
                "Detect It Easy: compiler MinGW (GCC 13-win32)",
            ),
            ("Compiler: GCC (GCC: (GNU) 13-win32)", "Detect It Easy: compiler GCC (GNU) 13-win32"),
            ("", "Detect It Easy: compiler GCC"),
        ],
    )
    def test_compiler_evidence_names_the_type_once(
        self, monkeypatch, string: str, evidence: str
    ) -> None:
        dets = [{"values": [{"type": "compiler", "name": "GCC", "string": string}]}]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        info = detect_with_die(Path("x"))
        assert info is not None
        assert info.evidence == [evidence]

    @pytest.mark.parametrize(
        ("version", "hint"),
        [
            ("(GNU) 4.8.5", "GCC 4.8.5"),
            ("(Debian 12.2.0-14) 12.2.0", "GCC (Debian 12.2.0-14) 12.2.0"),
        ],
    )
    def test_a_gcc_version_outside_pe_has_no_gnu(
        self, monkeypatch, version: str, hint: str
    ) -> None:
        dets = [{"values": [{"type": "compiler", "name": "GCC", "version": version}]}]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        info = detect_with_die(Path("x"))
        assert info is not None
        assert (info.family, info.version_hint) == ("gcc", hint)

    @pytest.mark.parametrize("name", ["GCC", "MinGW"])
    def test_gcc_for_windows_keeps_its_version(self, monkeypatch, name: str) -> None:
        """The report of a MinGW program read "GCC GCC: (GNU) 13-win32"."""
        value = {
            "type": "compiler",
            "name": name,
            "version": "GCC: (GNU) 13-win32",
            "string": f"Compiler: {name} (13-win32)",
        }
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.diec._is_pe", lambda path: True)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.run_diec", lambda *a, **k: [{"values": [value]}]
        )
        info = detect_with_die(Path("x.exe"))
        assert info is not None
        assert (info.family, info.version_hint) == ("mingw", "GCC 13-win32")
        assert info.evidence == [f"Detect It Easy: compiler {name} (13-win32)"]

    def test_a_range_of_versions_is_written_small(self, monkeypatch) -> None:
        value = {
            "type": "compiler",
            "name": "GCC",
            "version": "3.X",
            "string": "Compiler: GCC (3.X)",
        }
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr(
            "rebrew.toolchain_detect.run_diec", lambda *a, **k: [{"values": [value]}]
        )
        info = detect_with_die(Path("x"))
        assert info is not None
        assert info.version_hint == "GCC 3.x"
        assert info.evidence == ["Detect It Easy: compiler GCC (3.x)"]

    def test_delphi_detection(self, monkeypatch) -> None:
        dets = [
            {
                "values": [
                    {
                        "type": "compiler",
                        "name": "Borland Delphi",
                        "version": "2",
                        "string": "Compiler: Borland Delphi(2)",
                    }
                ]
            }
        ]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        info = detect_with_die(Path("x.exe"))
        assert info is not None
        assert info.family == "delphi"
        assert info.confidence == "high"
        assert info.version_hint == "Borland Delphi 2"
        assert info.detected_by == "die"

    def test_no_signature_stays_unknown(self, monkeypatch) -> None:
        dets = [
            {"values": [{"type": "Heur", "name": "Debug data", "string": "Debug data: Contains"}]}
        ]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        info = detect_with_die(Path("x.exe"))
        assert info is not None
        assert info.family == "unknown"
        assert info.confidence == "low"
        assert info.version_hint == ""
        assert info.detected_by == "die"


class TestDetectWithPdb:
    def _mock_pdbutil(self, monkeypatch, output: str, modules: str = "") -> None:
        monkeypatch.setattr(
            "shutil.which", lambda name: "/usr/bin/llvm-pdbutil" if name == "llvm-pdbutil" else None
        )
        monkeypatch.setattr(
            "pathlib.Path.exists", lambda self: str(self).endswith(".pdb"), raising=False
        )

        def _fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            if "-modules" in cmd:
                return SimpleNamespace(returncode=0, stdout=modules, stderr="")
            return SimpleNamespace(returncode=0, stdout=output, stderr="")

        monkeypatch.setattr("rebrew.toolchain_detect.run_process_group", _fake_run)

    def test_zig_pdb(self, monkeypatch, tmp_path: Path) -> None:
        self._mock_pdbutil(
            monkeypatch,
            "S_COMPILE3 [size = 132]\n frontend = 20.1.2.0, backend = 20012.0.0.0\n flags = none\n",
            modules="/home/user/.zig-cache/o/abc/prog.obj",
        )
        info = detect_with_pdb(tmp_path / "prog.exe")
        assert info is not None
        assert info.family == "zig"
        assert info.confidence == "high"
        assert info.version_hint == "Zig/LLVM 20.1.2.0"
        assert info.detected_by == "pdb"

    def test_msvc_pdb_with_flags(self, monkeypatch, tmp_path: Path) -> None:
        self._mock_pdbutil(
            monkeypatch,
            "S_COMPILE3 [size = 200]\n frontend = 14.00.24210, backend = 14.00.24210\n flags = /O1 /MT /Gd\n",
        )
        info = detect_with_pdb(tmp_path / "prog.exe")
        assert info is not None
        assert info.family == "msvc"
        assert info.confidence == "medium"
        assert info.version_hint == "MSVC frontend 14.00.24210"
        assert info.flags == ["/O1", "/MT", "/Gd"]
        assert info.detected_by == "pdb"

    def test_no_pdb_returns_none(self, monkeypatch, tmp_path: Path) -> None:
        monkeypatch.setattr("shutil.which", lambda name: None)
        assert detect_with_pdb(tmp_path / "prog.exe") is None


class TestOrchestration:
    def test_die_wins_over_heuristics(self, monkeypatch, tmp_path: Path) -> None:
        """When DIE identifies the family, heuristics don't override it."""
        dets = [
            {
                "values": [
                    {
                        "type": "compiler",
                        "name": "Borland Delphi",
                        "version": "2",
                        "string": "Compiler: Borland Delphi(2)",
                    }
                ]
            }
        ]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)

        # load_binary fails on this minimal file; DIE already decided the family.
        exe = tmp_path / "prog.exe"
        exe.write_bytes(b"MZ" + b"\x00" * 128)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: (_ for _ in ()).throw(Exception("no parse")),
        )
        info = detect_toolchain(exe)
        assert info.family == "delphi"
        assert info.detected_by == "die"

    def test_die_watcom_compiler(self, monkeypatch) -> None:
        dets = [
            {
                "values": [
                    {
                        "type": "compiler",
                        "name": "Watcom C/C++",
                        "version": "11.0",
                        "string": "Compiler: Watcom C/C++(11.0)[C]",
                    }
                ]
            }
        ]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        info = detect_with_die(Path("x.exe"))
        assert info.family == "watcom"
        assert "Watcom C/C++" in info.version_hint

    def test_die_borlandc_compiler(self, monkeypatch) -> None:
        dets = [
            {
                "values": [
                    {
                        "type": "compiler",
                        "name": "Borland C++",
                        "version": "5.5",
                        "string": "Compiler: Borland C++(5.5)[C]",
                    }
                ]
            }
        ]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        info = detect_with_die(Path("x.exe"))
        assert info.family == "borlandc"


class TestConfidenceMerge:
    def test_pe_meta_high_not_demoted(self, monkeypatch, tmp_path: Path) -> None:
        """``max()`` on raw strings is lexicographic ('high' < 'low' <
        'medium'), so a coarse backend's 'low' demoted the high-confidence
        PE-meta verdict."""
        exe = tmp_path / "prog.exe"
        exe.write_bytes(b"MZ" + b"\x00" * 64)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_with_die",
            lambda *a, **k: ToolchainInfo(family="msvc", confidence="low", detected_by="die"),
        )
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.detect_with_pe_meta",
            lambda *a, **k: ToolchainInfo(
                family="msvc", confidence="high", msvc_version="12.00.8168"
            ),
        )
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: (_ for _ in ()).throw(Exception("no parse")),
        )
        info = detect_toolchain(exe)
        assert info.confidence == "high"


class _FakeSection:
    def __init__(self, name: str) -> None:
        self.name = name


def _fake_binary(
    sections: list[str],
    dlls: list[str] | None = None,
    text: bytes = b"",
) -> SimpleNamespace:
    """A BinaryInfo-shaped fake for the heuristics backend.

    *text* is the .text payload (text_va=0x1000, text_size=len(text)) for
    the codegen/fingerprint scan.
    """
    return SimpleNamespace(
        sections={n: _FakeSection(n) for n in sections},
        imports=[SimpleNamespace(dll=d) for d in (dlls or [])],
        text_va=0x1000 if text else 0,
        text_size=len(text),
        data=text,
    )


class TestHeuristicsFamilies:
    def test_watcom_sections_and_strings(self, monkeypatch, tmp_path: Path) -> None:
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary(["_TEXT", "_DATA", "_BSS"]),
        )
        monkeypatch.setattr(
            "rebrew.toolchain_detect.scan_strings", lambda *a, **k: ["Open Watcom C/C++"]
        )
        info = detect_toolchain(tmp_path / "prog.exe")
        assert info.family == "watcom"
        assert info.confidence == "high"
        assert info.detected_by == "heuristics"

    def test_watcom_sections_without_strings(self, monkeypatch, tmp_path: Path) -> None:
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary(["_TEXT", "_DATA"]),
        )
        monkeypatch.setattr("rebrew.toolchain_detect.scan_strings", lambda *a, **k: [])
        info = detect_toolchain(tmp_path / "prog.exe")
        assert info.family == "watcom"
        assert info.confidence == "medium"

    def test_borlandc_runtime_imports(self, monkeypatch, tmp_path: Path) -> None:
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        # CODE/DATA/BSS without Delphi strings + a C++Builder runtime import.
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary(["CODE", "DATA", "BSS"], dlls=["CW32.DLL"]),
        )
        monkeypatch.setattr("rebrew.toolchain_detect.scan_strings", lambda *a, **k: [])
        info = detect_toolchain(tmp_path / "prog.exe")
        assert info.family == "borlandc"
        assert info.confidence == "medium"

    def test_borlandc_strings_without_delphi(self, monkeypatch, tmp_path: Path) -> None:
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary(["CODE", "DATA", "BSS"], dlls=["KERNEL32.dll"]),
        )
        monkeypatch.setattr(
            "rebrew.toolchain_detect.scan_strings", lambda *a, **k: ["Borland C++ Runtime Library"]
        )
        info = detect_toolchain(tmp_path / "prog.exe")
        assert info.family == "borlandc"
        assert info.confidence == "high"

    def test_borland_sections_without_any_strings_stays_unknown(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary(["CODE", "DATA", "BSS"], dlls=["KERNEL32.dll"]),
        )
        monkeypatch.setattr("rebrew.toolchain_detect.scan_strings", lambda *a, **k: [])
        info = detect_toolchain(tmp_path / "prog.exe")
        assert info.family == "unknown"

    def test_symantec_strings_detected(self, monkeypatch, tmp_path: Path) -> None:
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary(["CODE", "DATA"]),
        )
        monkeypatch.setattr(
            "rebrew.toolchain_detect.scan_strings",
            lambda *a, **k: ["Symantec C++ Runtime"],
        )
        info = detect_toolchain(tmp_path / "prog.exe")
        assert info.family == "symantec"
        assert info.confidence == "medium"


class TestNEStringDetection:
    """16-bit NE binaries (unparseable by load_binary) are identified from
    embedded strings, e.g. the Borland Delphi 1.0 card game family."""

    def test_ne_delphi_detected_from_strings(self, tmp_path: Path) -> None:
        from rebrew.toolchain_detect import detect_toolchain

        # MZ+NE header; the Delphi copyright string sits past scan_strings'
        # 256-string cap, exercising the byte scan.
        ne = tmp_path / "game.ne"
        data = bytearray(0x4000)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        data[0x2000 : 0x2000 + 16] = b"Borland Delphi"
        ne.write_bytes(bytes(data))

        info = detect_toolchain(ne)
        assert info.family == "delphi"
        assert info.confidence == "medium"
        assert any("Borland Delphi" in e for e in info.evidence)

    def test_ne_without_delphi_stays_unknown(self, tmp_path: Path) -> None:
        from rebrew.toolchain_detect import detect_toolchain

        ne = tmp_path / "plain.ne"
        data = bytearray(0x200)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        data[0x120:0x130] = b"just a 16-bit app"
        ne.write_bytes(bytes(data))

        info = detect_toolchain(ne)
        assert info.family == "unknown"

    def test_ne_borland_markers_detected(self, tmp_path: Path, monkeypatch) -> None:
        """A real Borland NE (segments prefixed ``[index\\x00][name]``) is
        identified from segment markers (the 16-bit holiday.exe path)."""
        from rebrew.toolchain_detect import detect_toolchain

        ne = tmp_path / "app.ne"
        data = bytearray(0x4000)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        # One segment: [index=1][\x00][name="UNIT"][code]
        seg = bytes([1, 0, 4]) + b"UNIT" + bytes.fromhex("55 8b ec 5d c3")
        data[0x200 : 0x200 + len(seg)] = seg
        data[0x11C:0x11E] = (1).to_bytes(2, "little")  # segment count
        data[0x132:0x134] = (4).to_bytes(2, "little")  # sector shift
        data[0x122:0x124] = (0x40).to_bytes(2, "little")  # segment table offset
        data[0x140:0x148] = (
            (0x20).to_bytes(2, "little")  # sector offset of segment data
            + (len(seg)).to_bytes(2, "little")  # length
            + (1).to_bytes(2, "little")  # flags (code)
            + (len(seg)).to_bytes(2, "little")  # minimum allocation
        )
        ne.write_bytes(bytes(data))

        monkeypatch.setattr("rebrew.toolchain_detect.scan_strings", lambda *a, **k: [])
        info = detect_toolchain(ne)
        assert info.family == "delphi"
        assert info.confidence == "high"
        assert "segment markers" in info.version_hint

    def test_ne_markerless_with_segments_is_msvc(self, tmp_path: Path, monkeypatch) -> None:
        """A markerless NE with real segment content (16-bit MSVC, e.g. the
        original 1991 SkiFree) reports MSVC-style."""
        from rebrew.toolchain_detect import detect_toolchain

        ne = tmp_path / "app.ne"
        data = bytearray(0x4000)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (0x100).to_bytes(4, "little")
        data[0x100:0x102] = b"NE"
        seg = bytes.fromhex("1e 58 90 45 55 8b ec 83 ec 02 5d c3")  # MSVC 16-bit entry
        data[0x200 : 0x200 + len(seg)] = seg
        data[0x11C:0x11E] = (1).to_bytes(2, "little")  # segment count
        data[0x132:0x134] = (4).to_bytes(2, "little")  # sector shift
        data[0x122:0x124] = (0x40).to_bytes(2, "little")  # segment table offset
        data[0x140:0x148] = (
            (0x20).to_bytes(2, "little")
            + (len(seg)).to_bytes(2, "little")
            + (1).to_bytes(2, "little")
            + (len(seg)).to_bytes(2, "little")
        )
        ne.write_bytes(bytes(data))

        monkeypatch.setattr("rebrew.toolchain_detect.scan_strings", lambda *a, **k: [])
        info = detect_toolchain(ne)
        assert info.family == "msvc"
        assert "MSVC" in info.version_hint

    def test_16bit_ne_rejects_32bit_profile(self) -> None:
        """skifree16 regression: msvc-6.0 (32-bit) on a 16-bit NE binary fails
        alignment (every function would be COMPILE_ERROR)."""
        info = ToolchainInfo(family="msvc", arch="x86_16")
        aligned, expl = profile_matches_detection("msvc-6.0", info)
        assert aligned is False
        assert "msvc-1.52" in (expl or "")

    def test_16bit_ne_accepts_msvc152(self) -> None:
        info = ToolchainInfo(family="msvc", arch="x86_16")
        aligned, _ = profile_matches_detection("msvc-1.52", info)
        assert aligned is True

    def test_32bit_pe_rejects_msvc152(self) -> None:
        """16-bit msvc-1.52 cannot match a 32-bit PE."""
        info = ToolchainInfo(family="msvc", arch="x86_32")
        aligned, expl = profile_matches_detection("msvc-1.52", info)
        assert aligned is False
        assert "msvc-6.0" in (expl or "")

    def test_unknown_arch_not_second_guessed(self) -> None:
        """PE/ELF detection sets no arch; existing projects keep passing doctor."""
        info = ToolchainInfo(family="msvc", arch="")
        aligned, _ = profile_matches_detection("msvc-6.0", info)
        assert aligned is True

    def test_watcom_32bit_not_rejected(self) -> None:
        """wcc386 is 32-bit, so a Watcom 32-bit binary passes alignment
        (regression: watcom in the 16-bit-only set false-failed doctor on
        Watcom PE targets)."""
        info = ToolchainInfo(family="watcom", arch="x86_32")
        aligned, expl = profile_matches_detection("watcom-2.0-win32", info)
        assert aligned is True, expl

    def test_watcom_unknown_arch_not_rejected(self) -> None:
        info = ToolchainInfo(family="watcom", arch="")
        aligned, expl = profile_matches_detection("watcom-2.0-win32", info)
        assert aligned is True, expl


class TestCrtLinkage:
    """CRT-linkage detection from PE imports (msvcrt.dll -> /MD)."""

    _MSVC_DETS: ClassVar[list[dict]] = [
        {
            "values": [
                {
                    "type": "compiler",
                    "name": "Microsoft Visual C/C++",
                    "version": "11.00",
                    "string": "Compiler: Microsoft Visual C/C++(11.00)",
                }
            ]
        }
    ]

    def _detect(self, monkeypatch, tmp_path: Path, dlls: list[str]) -> ToolchainInfo:
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: self._MSVC_DETS)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary([".text", ".data", ".rdata"], dlls=dlls),
        )
        monkeypatch.setattr("rebrew.toolchain_detect.scan_strings", lambda *a, **k: [])
        return detect_toolchain(tmp_path / "prog.exe")

    def test_dynamic_crt_msvcrt(self, monkeypatch, tmp_path: Path) -> None:
        info = self._detect(monkeypatch, tmp_path, ["msvcrt.dll", "KERNEL32.dll", "USER32.dll"])
        assert info.crt == "msvcrt.dll"
        assert info.crt_linkage == "dynamic"
        assert info.base_cflags == "/MD"

    def test_dynamic_crt_crtdll(self, monkeypatch, tmp_path: Path) -> None:
        info = self._detect(monkeypatch, tmp_path, ["crtdll.dll", "KERNEL32.dll"])
        assert info.crt == "crtdll.dll"
        assert info.crt_linkage == "dynamic"
        assert info.base_cflags == "/MD"

    @pytest.mark.parametrize("dll", ["msvcrt.dll", "crtdll.dll"])
    @pytest.mark.parametrize(
        ("name", "family"),
        [("MinGW", "mingw"), ("Borland C++", "borlandc"), ("Watcom C/C++", "watcom")],
    )
    def test_only_msvc_gets_the_crt_flag(
        self, monkeypatch, tmp_path: Path, name: str, family: str, dll: str
    ) -> None:
        """MinGW links msvcrt.dll as well; /MD is a flag of cl."""
        dets = [{"values": [{"type": "compiler", "name": name, "version": "13"}]}]
        monkeypatch.setattr(self, "_MSVC_DETS", dets)
        monkeypatch.setattr("rebrew.toolchain_detect.diec._is_pe", lambda path: True)
        info = self._detect(monkeypatch, tmp_path, [dll, "KERNEL32.dll"])
        assert info.family == family
        assert (info.crt, info.crt_linkage, info.base_cflags) == (dll, "dynamic", "")
        assert f"{dll} imported (dynamic C runtime)" in info.evidence

    @pytest.mark.parametrize("section", [".buildid", ".eh_frame", ".eh_fram"])
    def test_heuristics_give_mingw_no_crt_flag(
        self, monkeypatch, tmp_path: Path, section: str
    ) -> None:
        """A MinGW program with unwind tables and no build id was taken for MSVC."""
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: None)
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.toolchain_detect.load_binary",
            lambda *a, **k: _fake_binary([".text", section], dlls=["msvcrt.dll"]),
        )
        monkeypatch.setattr("rebrew.toolchain_detect.scan_strings", lambda *a, **k: [])
        info = detect_toolchain(tmp_path / "prog.exe")
        assert (info.family, info.crt, info.base_cflags) == ("mingw", "msvcrt.dll", "")

    def test_static_crt_provider_is_unknown(self, monkeypatch, tmp_path: Path) -> None:
        info = self._detect(monkeypatch, tmp_path, ["KERNEL32.dll", "USER32.dll"])
        assert info.crt == ""
        assert info.crt_linkage == "static"
        assert info.base_cflags == ""

    def test_minimal_imports_no_crt_claim(self, monkeypatch, tmp_path: Path) -> None:
        info = self._detect(monkeypatch, tmp_path, ["KERNEL32.dll"])
        assert info.crt == ""
        assert info.crt_linkage == ""

    def test_standalone_no_crt_claim(self, monkeypatch, tmp_path: Path) -> None:
        info = self._detect(monkeypatch, tmp_path, [])
        assert info.crt == ""
        assert info.base_cflags == ""


class TestOptLevelFingerprint:
    """detect_toolchain infers MSVC /O1 vs /O2 from wrapper codegen and flags
    mixed per-file /O builds, where no project-wide flag is right."""

    @staticmethod
    def _msvc_die() -> ToolchainInfo:
        return ToolchainInfo(family="msvc", confidence="high", detected_by="die")

    def _run(
        self,
        monkeypatch: object,
        text_bytes: bytes,
        exclude: list[tuple[int, int]] | None = None,
    ) -> ToolchainInfo:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(td, "run_diec", lambda *a, **k: None)
        monkeypatch.setattr(td, "detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(td, "detect_with_die", lambda *a, **k: self._msvc_die())
        monkeypatch.setattr(
            td, "load_binary", lambda *a, **k: _fake_binary([".text"], text=text_bytes)
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda binfo, va, size: text_bytes[:size],
        )
        from rebrew.toolchain_detect import detect_toolchain

        return detect_toolchain(Path("/tmp/nonexistent-prog.exe"), exclude_ranges=exclude)

    def test_o2_style(self, monkeypatch: object, tmp_path: Path) -> None:
        wrapper = bytes.fromhex("8b 44 24 04 50 e8 00 00 00 00 83 c4 04 c3")
        info = self._run(monkeypatch, wrapper * 6)
        assert info.opt_level == "/O2"

    def test_o1_style(self, monkeypatch: object, tmp_path: Path) -> None:
        wrapper = bytes.fromhex("ff 74 24 04 e8 00 00 00 00 59 c3")
        info = self._run(monkeypatch, wrapper * 6)
        assert info.opt_level == "/O1"

    def test_mixed_flags(self, monkeypatch: object, tmp_path: Path) -> None:
        o1 = bytes.fromhex("ff 74 24 04 e8 00 00 00 00 59 c3")
        o2 = bytes.fromhex("8b 44 24 04 50 e8 00 00 00 00 83 c4 04 c3")
        info = self._run(monkeypatch, (o1 + o2) * 4)
        assert info.opt_level.startswith("mixed")

    def test_library_band_does_not_make_the_program_mixed(
        self, monkeypatch: object, tmp_path: Path
    ) -> None:
        o1 = bytes.fromhex("ff 74 24 04 e8 00 00 00 00 59 c3")
        o2 = bytes.fromhex("8b 44 24 04 50 e8 00 00 00 00 83 c4 04 c3")
        text = o1 * 4 + o2 * 4
        # text_va is 0x1000. The /O1 copies occupy the first band.
        info = self._run(monkeypatch, text, exclude=[(0x1000, 0x1000 + len(o1) * 4 - 1)])
        assert info.opt_level == "/O2"
        assert info.o1_wrapper_sites == []
        assert len(info.o2_wrapper_sites) == 4

    def test_empty_pattern_advances_past_excluded_positions(self) -> None:
        from rebrew.toolchain_detect import iter_masked

        matches = iter_masked(b"ab", b"", 0x1000, [(0x1001, 0x1001)])
        assert next(matches) == 0x1000
        assert next(matches) == 0x1002
        assert next(matches, None) is None

    def test_opt_level_without_library_keeps_program_style(self) -> None:
        from rebrew.toolchain_detect import opt_level_without_library

        # 3 /O2 sites, one of them in the CRT; all 4 /O1 sites in the CRT.
        assert opt_level_without_library(3, 4, 1, 4) == "/O2"
        assert opt_level_without_library(4, 3, 4, 1) == "/O1"
        assert opt_level_without_library(4, 4, 4, 4) == ""
        assert opt_level_without_library(3, 4, 0, 0) is None
        assert opt_level_without_library(4, 4, 1, 1) == "mixed (/O1 + /O2)"

    def test_no_wrapper_evidence_inconclusive(self, monkeypatch: object, tmp_path: Path) -> None:
        info = self._run(monkeypatch, b"\x55\x8b\xec" * 10)
        assert info.opt_level is None

    def test_non_msvc_skips_fingerprint(self, monkeypatch: object, tmp_path: Path) -> None:
        import rebrew.toolchain_detect as td

        monkeypatch.setattr(td, "run_diec", lambda *a, **k: None)
        monkeypatch.setattr(td, "detect_with_pdb", lambda *a, **k: None)
        monkeypatch.setattr(
            td, "detect_with_die", lambda *a, **k: ToolchainInfo(family="mingw", confidence="high")
        )
        monkeypatch.setattr(td, "load_binary", lambda *a, **k: _fake_binary([".text"]))
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda binfo, va, size: bytes.fromhex("ff 74 24 04 e8") * 6,
        )
        info = detect_toolchain(Path("/tmp/nonexistent-prog.exe"))
        assert info.opt_level is None


@cache
def _packaged_corpus() -> dict[str, Any]:
    """The ``codegen_corpus.json`` the wheel ships, as parsed JSON."""
    import json
    from importlib.resources import files

    corpus: dict[str, Any] = json.loads(
        files("rebrew").joinpath("codegen_corpus.json").read_bytes()
    )
    return corpus


# An absolute POSIX path with at least two components, or a Windows drive path.
# Single-component strings such as the "/O2" flag do not match.
_HOST_PATH = re.compile(r"(?:^|[\s:])/[\w.-]+/|\b[A-Za-z]:[\\/]|~/")


class TestCodegenCorpusContents:
    """The packaged corpus is public data: it must not name the builder's host."""

    def test_no_absolute_or_home_paths(self) -> None:
        def strings(value: Any) -> Iterator[str]:
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for key, item in value.items():
                    yield key
                    yield from strings(item)
            elif isinstance(value, list):
                for item in value:
                    yield from strings(item)

        found = [
            s
            for s in strings(_packaged_corpus())
            if ("/" in s or ":" in s) and _HOST_PATH.search(s)
        ]
        assert found == []

    def test_host_path_pattern_flags_paths_and_spares_flags(self) -> None:
        assert _HOST_PATH.search("/home/user/x.obj: no symbols")
        assert _HOST_PATH.search("unclassified: /srv/build/a.o")
        assert _HOST_PATH.search(r"C:\build\a.obj")
        assert _HOST_PATH.search("~/probe/a.obj")
        for kept in ("/O2", "/O2 /G5", "/arch:SSE2", ".cache/fp_probe/out5/a.obj: no symbols"):
            assert not _HOST_PATH.search(kept), kept


class TestCodegenCorpusOptLevel:
    """The packaged ``codegen_corpus.json`` states the rule the functions apply.

    Other detectors pin that file instead of porting thresholds; a one-sided
    threshold, pattern or case change fails here.
    """

    @staticmethod
    def _opt_level() -> dict[str, Any]:
        corpus = _packaged_corpus()
        assert corpus["schema_version"] == 1
        return corpus["opt_level"]

    def test_wrapper_patterns_and_thresholds_match_the_detector(self) -> None:
        import rebrew.toolchain_detect as td

        rule = self._opt_level()
        assert [bytes.fromhex(p) for p in rule["o2_wrappers"]] == list(td.O2_WRAPPERS)
        assert [bytes.fromhex(p) for p in rule["o1_wrappers"]] == list(td.O1_WRAPPERS)
        sites, ratio = rule["min_sites"], rule["dominance_ratio"]
        assert sites == td.OPT_MIN_SITES
        assert td.opt_level_from_counts(sites, 0) == "/O2"
        assert td.opt_level_from_counts(sites - 1, 0) == ""
        assert td.opt_level_from_counts(sites * ratio, sites) == "/O2"
        assert td.opt_level_from_counts(sites * ratio - 1, sites).startswith("mixed")

    def test_level_cases(self) -> None:
        from rebrew.toolchain_detect import opt_level_from_counts

        cases = self._opt_level()["level_cases"]
        assert cases
        for case in cases:
            assert opt_level_from_counts(case["o2"], case["o1"]) == case["level"], case

    def test_program_cases(self) -> None:
        from rebrew.toolchain_detect import opt_level_without_library

        cases = self._opt_level()["program_cases"]
        assert cases
        for case in cases:
            got = opt_level_without_library(
                case["o2"], case["o1"], case["library_o2"], case["library_o1"]
            )
            assert got == case["level"], case


class TestBackendDisplayName:
    """User-facing backend names: doctor/analyze must not leak internal ids
    ("die" for diec, "pdb", "heuristics")."""

    def test_known_backends(self) -> None:
        from rebrew.toolchain_detect import backend_display_name

        assert "diec" in backend_display_name("die")
        assert backend_display_name("pdb") == "PDB"
        assert "heuristics" in backend_display_name("heuristics")

    def test_unknown_backend_passthrough(self) -> None:
        from rebrew.toolchain_detect import backend_display_name

        assert backend_display_name("mystery") == "mystery"
        assert backend_display_name("") == ""


class TestBorlandAndWatcomProfileCompat:
    """borlandc/watcom families now have byte-matchable profiles."""

    def test_borland_3_1_matches_borlandc(self) -> None:
        info = ToolchainInfo(family="borlandc")
        aligned, expl = profile_matches_detection("borland-3.1", info)
        assert aligned is True
        assert expl is None

    def test_borlandc55_matches_borlandc(self) -> None:
        info = ToolchainInfo(family="borlandc")
        aligned, _ = profile_matches_detection("borland-5.5", info)
        assert aligned is True

    def test_every_packaged_borland_profile_matches_borlandc(self) -> None:
        from rebrew.compiler.toolchain import registry_snapshot

        toolchains, _origins = registry_snapshot()
        borland = sorted(name for name in toolchains if name.startswith("borland-"))
        assert "borland-5.0" in borland
        info = ToolchainInfo(family="borlandc")
        for name in borland:
            aligned, expl = profile_matches_detection(name, info)
            assert aligned is True, (name, expl)

    def test_watcom_2_0_win16_matches_watcom(self) -> None:
        info = ToolchainInfo(family="watcom")
        aligned, _ = profile_matches_detection("watcom-2.0-win16", info)
        assert aligned is True


class TestTc16BuiltBinary:
    """A real Turbo C++ 3.1 + TLINK DOS executable (built in DOSBox with the
    vendored toolchain) detects as borlandc and aligns with borland-3.1/borland-5.5."""

    def test_detect_borland_3_1_binary(self) -> None:
        from rebrew.toolchain_detect import detect_toolchain, profile_matches_detection

        binary = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
        if not binary.exists():
            import pytest

            pytest.skip("tc16_hello.exe fixture not present")
        info = detect_toolchain(str(binary))
        assert info.family == "borlandc"
        assert "Borland" in (info.version_hint or "")
        assert info.arch == "x86_16"  # an MZ binary is always 16-bit
        aligned, _ = profile_matches_detection("borland-3.1", info)
        assert aligned is True
        # borland-5.5 (32-bit bcc32) fails the arch check on 16-bit; borland-3.1 passes.
        aligned, _ = profile_matches_detection("borland-5.5", info)
        assert aligned is False
        aligned, _ = profile_matches_detection("msvc-6.0", info)
        assert aligned is False

    def test_detect_lzexe_packed(self) -> None:
        """An LZEXE-packed MZ reports the packer and warns to unpack first;
        the decompressor stub must not set the family."""
        from rebrew.toolchain_detect import detect_toolchain

        packed = Path(__file__).parent / "fixtures" / "tc16_hello_lzexe.exe"
        if not packed.exists():
            import pytest

            pytest.skip("tc16_hello_lzexe.exe fixture not present")
        info = detect_toolchain(str(packed))
        assert (info.packed, info.packer) == (True, "lzexe 0.91")
        assert any("packed with LZEXE" in e for e in info.evidence)

    def test_detect_pklite_packed(self) -> None:
        """A PKLITE MZ reports the packer (PKWARE banner near the header), so
        the family is not trusted blindly."""
        from rebrew.toolchain_detect import detect_toolchain

        packed = Path(__file__).parent / "fixtures" / "tc16_hello_pklite.exe"
        if not packed.exists():
            import pytest

            pytest.skip("tc16_hello_pklite.exe fixture not present")
        info = detect_toolchain(str(packed))
        assert (info.packed, info.packer) == (True, "pklite")
        assert any("PKLITE" in e for e in info.evidence)


def test_every_msvc6_image_in_the_binary_map_has_a_spec() -> None:
    """A docker image with no spec is invisible to --toolchain.

    Regression: `rebrew/msvc:6.0-win9x-win32` shipped without a
    ToolchainSpec, so service-pack sweeps silently covered eight of nine
    MSVC6 code generators; the ninth needed manual docker. Its C2.DLL md5
    (3c21de2c) matches none of the others: a genuinely different backend.
    """
    from rebrew.compiler.toolchain_data import BUILTIN_TOOLCHAINS, IMAGE_ENTRYPOINTS

    spec_images = {s.image for s in BUILTIN_TOOLCHAINS.values()}
    msvc6_images = {i for i in IMAGE_ENTRYPOINTS if i.startswith("rebrew/msvc:6.0")}
    assert msvc6_images, "no msvc6 images registered at all"
    assert msvc6_images <= spec_images, sorted(msvc6_images - spec_images)


class TestDiecPath:
    """Detect It Easy 4.0 prints nothing, exit 0, for a path through a symlinked directory,
    so rebrew hands diec the resolved path."""

    def test_diec_gets_the_resolved_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import subprocess

        from rebrew.toolchain_detect import run_diec

        real = tmp_path / "real"
        real.mkdir()
        (real / "x.exe").write_bytes(b"MZ")
        (tmp_path / "link").symlink_to(real, target_is_directory=True)
        seen: list[list[str]] = []

        def _run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout='{"detects": []}', stderr="")

        monkeypatch.setattr("rebrew.toolchain_detect.run_process_group", _run)
        run_diec(tmp_path / "link" / "x.exe", diec=Path("/opt/diec"))
        assert seen[0][-1] == str((real / "x.exe").resolve())

    def test_installed_diec_reads_a_file_behind_a_symlinked_directory(self, tmp_path: Path) -> None:
        import shutil

        from rebrew.toolchain_detect import run_diec

        if shutil.which("diec") is None:
            pytest.skip("no diec on PATH")
        link = tmp_path / "link"
        link.symlink_to(Path(__file__).parent / "fixtures", target_is_directory=True)
        # The resolved path yields a non-empty list of dicts; an unresolved
        # symlinked path makes diec print nothing (None).
        dets = run_diec(link / "mini_pe.exe")
        assert dets
        assert all(isinstance(d, dict) for d in dets)

    def test_installed_diec_names_the_family(self) -> None:
        """Detect It Easy 4.0 reports types in lowercase (``compiler``, ``linker``); the
        backend must classify from that, not only from the version hint."""
        import shutil

        if shutil.which("diec") is None:
            pytest.skip("no diec on PATH")
        info = detect_with_die(Path(__file__).parent / "fixtures" / "tc16_hello.exe")
        assert info is not None
        assert (info.family, info.detected_by, info.confidence) == ("borlandc", "die", "high")


class TestDiecMalformedOutput:
    @pytest.mark.parametrize(
        "output",
        [
            '{"detects": true}',
            '{"detects": "bad"}',
            '{"detects": {"values": []}}',
            '{"detects": [null]}',
            '{"detects": [{"values": [null]}]}',
            '{"detects": [{"values": [42]}]}',
        ],
    )
    def test_malformed_records_fall_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
    ) -> None:
        import subprocess

        monkeypatch.setattr(
            "rebrew.toolchain_detect.run_process_group",
            lambda *a, **k: subprocess.CompletedProcess([], 0, stdout=output, stderr=""),
        )
        info = detect_with_die(tmp_path / "bad.exe", diec=Path("/opt/diec"))
        assert info is not None
        assert info.family == "unknown"
        assert info.confidence == "low"


class TestLinkerEraHint:
    """Linker-fallback prefix boundaries: ``7.1`` beats the generic ``7.``
    arm (order is the bug surface); unknown majors (``12.``) stay silent
    rather than guess an era that pins the wrong profile."""

    def test_prefix_table(self) -> None:
        from rebrew.toolchain_detect.diec import linker_era_hint

        assert linker_era_hint("5.10.7303") == "MSVC 5.0"
        assert linker_era_hint("5.11") == "MSVC 5.0"
        assert linker_era_hint("5.12.1") == "MSVC 5.0"
        assert linker_era_hint("5.13") == ""
        assert linker_era_hint("6.00.8447") == "MSVC 6.0"
        assert linker_era_hint("7.10") == "MSVC 7.1"
        assert linker_era_hint("7.0") == "MSVC 7.0"
        assert linker_era_hint("8.00") == "MSVC 8.0"
        assert linker_era_hint("9.00") == "MSVC 9.0"
        assert linker_era_hint("10.00") == "MSVC 10.0"
        assert linker_era_hint("11.00") == "MSVC 11.0"

    def test_unknown_and_empty_stay_silent(self) -> None:
        from rebrew.toolchain_detect.diec import linker_era_hint

        assert linker_era_hint("12.00") == ""
        assert linker_era_hint("2.8") == ""
        assert linker_era_hint("") == ""


class TestElfNoDelphiFalsePositive:
    """ARM32 Qt4/C++ ELF binaries often contain substrings like ``ClassType``
    or ``MethodAddress`` that match Windows Delphi RTL markers; ELF targets
    must never be classified as Borland Delphi."""

    @staticmethod
    def _write_arm32_elf(path: Path, payload: bytes) -> None:
        import struct

        # Minimal 32-bit little-endian ARM (EM_ARM=40) ELF header (52 bytes)
        # with one PT_LOAD segment so load_binary parses format="elf", arch="arm".
        ehdr = struct.pack(
            "<16sHHIIIIIHHHHHH",
            b"\x7fELF\x01\x01\x01" + b"\x00" * 9,  # e_ident: ELF32 LE
            2,  # ET_EXEC
            40,  # EM_ARM
            1,  # EV_CURRENT
            0x00010000,  # e_entry
            52,  # e_phoff
            0,  # e_shoff
            0x05000200,  # e_flags (EABI5 soft-float)
            52,  # e_ehsize
            32,  # e_phentsize
            1,  # e_phnum
            0,  # e_shentsize
            0,  # e_shnum
            0,  # e_shstrndx
        )
        total = 52 + 32 + len(payload)
        phdr = struct.pack(
            "<IIIIIIII",
            1,  # PT_LOAD
            0,  # p_offset
            0x00010000,  # p_vaddr
            0x00010000,  # p_paddr
            total,  # p_filesz
            total,  # p_memsz
            5,  # PF_R | PF_X
            0x1000,  # p_align
        )
        path.write_bytes(ehdr + phdr + payload)

    def test_arm32_qt4_elf_with_delphi_like_strings_is_not_delphi(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.toolchain_detect import detect_toolchain

        elf = tmp_path / "firmwareExe"
        self._write_arm32_elf(
            elf,
            b"\x00QObject\x00ClassType\x00MethodAddress\x00NewInstance\x00InheritsFrom\x00",
        )
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_die", lambda _p: None)
        info = detect_toolchain(elf)
        assert info.family == "unknown"
        assert info.arch == "arm32"
        assert not any("Delphi" in e for e in info.evidence)

    def test_doctor_alignment_skips_arm32_qt4_elf(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from rebrew.doctor import check_toolchain_alignment
        from rebrew.doctor.checks import SKIP

        elf = tmp_path / "firmwareExe"
        self._write_arm32_elf(elf, b"\x00ClassType\x00EOutOfMemory\x00")
        monkeypatch.setattr("rebrew.toolchain_detect.detect_with_die", lambda _p: None)
        cfg = SimpleNamespace(
            target_binary=elf,
            compiler_profile="arm-linaro-gcc53",
        )
        result = check_toolchain_alignment(cfg)
        assert result.status == SKIP


class TestGccOutsidePe:
    """MinGW is GCC for Windows. GCC on any other file is the family ``gcc``, with Linux
    profiles for x86-64 ELF and no suggestion for another architecture or format."""

    VERSION = "(Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"

    def _detect(
        self, monkeypatch, path: Path, name: str = "GCC", version: str = VERSION
    ) -> ToolchainInfo:
        string = f"Compiler: {name} ({version})" if version else f"Compiler: {name}"
        record = {"type": "compiler", "name": name, "version": version, "string": string}
        dets = [{"values": [record]}]
        monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
        monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: dets)
        return detect_toolchain(path)

    @staticmethod
    def _elf(tmp_path: Path, machine: int, bits: int) -> Path:
        """An ELF header with nothing behind it."""
        wide = bits == 64
        head = b"\x7fELF" + bytes((2 if wide else 1, 1, 1)) + b"\0" * 9
        entry = struct.pack("<QQQ" if wide else "<III", 0, 0, 0)
        sizes = struct.pack("<IHHHHHH", 0, 64 if wide else 52, 0, 0, 0, 0, 0)
        path = tmp_path / f"machine{machine}"
        path.write_bytes(head + struct.pack("<HHI", 2, machine, 1) + entry + sizes)
        return path

    def test_x86_64_gets_a_linux_gcc_profile(self, monkeypatch, tmp_path: Path) -> None:
        path = self._elf(tmp_path, 62, 64)
        info = self._detect(monkeypatch, path)
        assert (info.family, info.confidence, info.arch) == ("gcc", "high", "x86_64")
        assert info.version_hint == f"GCC {self.VERSION}"
        assert suggest_profile(info, path) == "gcc-14.2.0"
        for profile in ("gcc-16.2.0", "gcc-14.2.0", "gcc-12.3.0"):
            assert profile_matches_detection(profile, info) == (True, None)
        assert profile_matches_detection("mingw-16.2.0", info)[0] is False

    @pytest.mark.parametrize(
        ("family", "hint", "profile"),
        [
            ("gcc", "GCC 12.2.0", "gcc-12.3.0"),
            ("gcc", "GCC (Debian 12.2.0-14) 12.2.0", "gcc-12.3.0"),
            ("gcc", "GCC 14.2.1", "gcc-14.2.0"),
            ("gcc", "GCC 16.1.0", "gcc-16.2.0"),
            ("clang", "Clang 16.0.6", "clang-16.0.4"),
            ("clang", "Clang 23.1.0", "clang-23.1.4"),
            # No profile of the same major version: the default stays.
            ("gcc", "GCC 1.2", "gcc-14.2.0"),
            ("gcc", "GCC 11.4.0", "gcc-14.2.0"),
            ("gcc", "GCC 13.3.0", "gcc-14.2.0"),
            ("gcc", "GCC 15.1.0", "gcc-14.2.0"),
            ("gcc", "GCC 12 or later", "gcc-14.2.0"),
            ("gcc", "", "gcc-14.2.0"),
            ("clang", "Clang 17.0.6", "clang-18.1.8"),
        ],
    )
    def test_the_profile_has_the_major_version_of_the_binary(
        self, family: str, hint: str, profile: str
    ) -> None:
        info = ToolchainInfo(family=family, version_hint=hint, arch="x86_64", format="elf")
        assert suggest_profile(info) == profile

    def test_a_version_moves_no_other_target(self) -> None:
        info = ToolchainInfo(family="gcc", version_hint="GCC 12.2.0", arch="arm32", format="elf")
        assert suggest_profile(info) is None
        info = ToolchainInfo(family="mingw", version_hint="GCC 12.2.0", arch="x86_32", format="pe")
        assert suggest_profile(info) == "mingw-16.2.0"

    def test_pe_stays_mingw(self, monkeypatch, tmp_path: Path) -> None:
        path = tmp_path / "game.exe"
        path.write_bytes(b"MZ".ljust(60, b"\0") + struct.pack("<I", 64) + b"PE\0\0")
        for name in ("GCC", "MinGW"):
            assert self._detect(monkeypatch, path, name).family == "mingw"

        info = ToolchainInfo(family="mingw", confidence="high", arch="x86_32")
        assert suggest_profile(info) == "mingw-16.2.0"
        assert profile_matches_detection("gcc-14.2.0", info)[0] is False

    @pytest.mark.parametrize(
        ("cpu", "arch"), [(0x01000007, "x86_64"), (0x0100000C, "arm64"), (18, "ppc32")]
    )
    def test_macho_is_gcc_without_a_suggestion(
        self, monkeypatch, tmp_path: Path, cpu: int, arch: str
    ) -> None:
        wide = cpu >= 0x01000000
        path = tmp_path / "tool"
        path.write_bytes(
            struct.pack(
                "<8I" if wide else ">7I",
                *(0xFEEDFACF if wide else 0xFEEDFACE, cpu, 0, 2, 0, 0, 0),
                *((0,) if wide else ()),
            )
        )
        # Detect It Easy 4.0 finds libgcc_s in a Mach-O file and gives no version.
        info = self._detect(monkeypatch, path, "gcc", "")
        assert (info.family, info.arch, info.format) == ("gcc", arch, "macho")
        assert info.evidence[0] == "Detect It Easy: compiler gcc"
        assert compatible_profiles(info) is None
        assert suggest_profile(info, path) is None
        aligned, why = profile_matches_detection("gcc-14.2.0", info)
        assert aligned is False
        assert (why or "").startswith(f"Choose a profile for GCC on {arch} Mach-O (")

    @pytest.mark.parametrize(("machine", "bits"), [(40, 32), (3, 32), (183, 64)])
    def test_another_architecture_gets_no_suggestion(
        self, monkeypatch, tmp_path: Path, machine: int, bits: int
    ) -> None:
        path = self._elf(tmp_path, machine, bits)
        info = self._detect(monkeypatch, path)
        assert info.family == "gcc"
        assert info.arch not in (None, "", "x86_64")
        assert compatible_profiles(info) is None
        assert suggest_profile(info, path) is None
        for profile in ("msvc-6.0", "mingw-16.2.0", "gcc-14.2.0"):
            aligned, why = profile_matches_detection(profile, info)
            assert aligned is False
            assert (why or "").startswith(f"Choose a profile for GCC on {info.arch}")
        # The table does not know which console or embedded GCC fits, so it accepts one.
        assert profile_matches_detection("gcc-2.95.2-ps1", info) == (True, None)
