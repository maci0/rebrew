"""Tests for rebrew.verify.test result-dict builders and reloc helpers."""

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import typer
from cli_json import cli_payload
from source_util import write_source, write_store_fixture
from status_util import accept_status_batch, refuse_status_batch

from rebrew.compiler.compile import CompareResult
from rebrew.verify.test import (
    _expand_reloc_offsets,
    _select_annotation_for_va,
    build_result_dict_from_compare,
)


class TestExpandRelocOffsets:
    def test_expands_4byte_windows(self) -> None:
        assert _expand_reloc_offsets([0, 8], limit=20) == {0, 1, 2, 3, 8, 9, 10, 11}

    def test_clamps_to_limit(self) -> None:
        assert _expand_reloc_offsets([6], limit=8) == {6, 7}

    def test_empty(self) -> None:
        assert _expand_reloc_offsets([], limit=10) == set()


class TestSelectAnnotationForVa:
    """--va selects the annotation AT that VA (was lint_annos[0], silently
    testing the wrong function in a multi-function file)."""

    @staticmethod
    def _annos() -> list[object]:
        from types import SimpleNamespace as NS

        return [
            NS(va=0x1000, symbol="_f1", size=12, module="S"),
            NS(va=0x2000, symbol="_f2", size=16, module="S"),
        ]

    def test_selects_matching_annotation(self) -> None:
        ann = _select_annotation_for_va(self._annos(), "0x2000", False)
        assert ann is not None
        assert ann.va == 0x2000
        assert ann.symbol == "_f2"

    def test_first_annotation_not_chosen_for_second_va(self) -> None:
        # Regression: the SECOND function's VA returned the FIRST annotation.
        ann = _select_annotation_for_va(self._annos(), "0x2000", False)
        assert ann.symbol != "_f1"

    def test_returns_none_when_no_annotation_matches(self) -> None:
        assert _select_annotation_for_va(self._annos(), "0x9999", False) is None

    def test_empty_annotation_list(self) -> None:
        assert _select_annotation_for_va([], "0x1000", False) is None


class TestBuildResultDictFromCompare:
    def test_matched_exact(self) -> None:
        cmp = CompareResult(
            matched=True,
            status="EXACT",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x55",
            reloc_offsets=[],
            message="match",
        )
        d = build_result_dict_from_compare("f.c", "_f", "0x1000", 1, cmp, b"\x55")
        assert d["status"] == "EXACT"
        assert d["match_count"] == 1
        assert d["total"] == 1
        assert d["mismatches"] == []

    def test_reloc_status(self) -> None:
        cmp = CompareResult(
            matched=True,
            status="RELOC",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x55\x89",
            reloc_offsets=[0],
            message="reloc",
        )
        d = build_result_dict_from_compare("f.c", "_f", "0x1000", 2, cmp, b"\x55\x89")
        assert d["status"] == "RELOC"
        assert d["match_count"] == 2
        assert d["reloc_count"] == 1

    def test_partial_near_matching(self) -> None:
        cmp = CompareResult(
            matched=False,
            status="NEAR_MATCHING",
            match_percent=80.0,
            delta=1,
            obj_bytes=b"\x55\x89",
            reloc_offsets=[],
            message="diff",
        )
        d = build_result_dict_from_compare("f.c", "_f", "0x1000", 2, cmp, b"\x55\x90")
        assert d["status"] == "NEAR_MATCHING"
        assert d["match_count"] == 1  # floor(0.8 * 2): a partial percent must not credit a byte
        assert len(d["mismatches"]) == 1  # offset 1 differs

    def test_error_status(self) -> None:
        cmp = CompareResult(
            matched=False,
            status="COMPILE_ERROR",
            match_percent=0.0,
            delta=0,
            obj_bytes=None,
            reloc_offsets=None,
            message="syntax",
        )
        d = build_result_dict_from_compare("f.c", "_f", "", 0, cmp, b"")
        assert d["status"] == "COMPILE_ERROR"
        assert d["obj_size"] == 0
        assert d["mismatches"] == []

    def test_size_mismatch_reports_full_obj_size(self) -> None:
        """SIZE_MISMATCH truncates cmp.obj_bytes to the target length; JSON
        total/obj_size report the full compiled size so --fix-sizes output
        is self-consistent."""
        cmp = CompareResult(
            matched=False,
            status="SIZE_MISMATCH",
            match_percent=100.0,
            delta=3,
            obj_bytes=b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00",  # truncated (orig 12B)
            reloc_offsets=[5],
            message="SIZE_MISMATCH",
            full_obj_size=12,
        )
        d = build_result_dict_from_compare(
            "f.c", "_f", "0x1000", 9, cmp, b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01"
        )
        assert d["status"] == "SIZE_MISMATCH"
        assert d["obj_size"] == 12
        assert d["total"] == 12
        # 9 compared bytes matched; scaling 100% to 12B invents 3 matches.
        assert d["match_count"] == 9
        assert d["size"] == 9  # the annotation value passed through

    def test_size_mismatch_partial_does_not_scale_to_full_obj(self) -> None:
        """Partial match% must not be scaled by full_obj_size.

        Concrete: 5 of 10 common bytes match, object is 13B → match_count is 5,
        not round(0.5 * 13) = 6.
        """
        cmp = CompareResult(
            matched=False,
            status="SIZE_MISMATCH",
            match_percent=50.0,
            delta=8,
            obj_bytes=b"\x00" * 10,  # truncated common prefix
            reloc_offsets=[],
            message="SIZE_MISMATCH",
            full_obj_size=13,
        )
        d = build_result_dict_from_compare("f.c", "_f", "0x1000", 10, cmp, b"\x00" * 10)
        assert d["total"] == 13
        assert d["match_count"] == 5
        assert d["obj_size"] == 13

    def test_fixed_size_match_dict(self) -> None:
        """After --fix-sizes reclassifies as matched: corrected status, full sizes."""
        cmp = CompareResult(
            matched=True,
            status="RELOC",
            match_percent=100.0,
            delta=0,
            obj_bytes=b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00",  # truncated view
            reloc_offsets=[5],
            message="RELOC-NORM MATCH (1 relocs)",
            full_obj_size=12,
        )
        d = build_result_dict_from_compare(
            "f.c", "_f", "0x1000", 12, cmp, b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01"
        )
        assert d["status"] == "RELOC"
        assert d["total"] == 12
        assert d["match_count"] == 12
        assert d["obj_size"] == 12


class TestSizePersistence:
    """`rebrew test --va --size` persists the resolved SIZE so diff and
    near-diag need not re-supply it."""

    def test_unmarked_function_records_a_measured_body(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A function with no recorded STATUS reads as STUB; a written body of
        another length replaces that with SIZE_MISMATCH."""
        import shutil

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\nmodule = "SERVER"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "single.c",
            "/* ADDRESS: SERVER 0x1000 */\nint f1(void) { return 1; }\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )

        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=False,
                status="SIZE_MISMATCH",
                match_percent=90.0,
                delta=4,
                obj_bytes=b"\xc3\xc3\xc3\xc3",
                reloc_offsets=[],
            ),
        )
        result = CliRunner().invoke(
            umbrella, ["test", "src/x/single.c", "--size", "4", "--symbol", "_f1"]
        )
        # Exit 1: SIZE_MISMATCH fails the gate, and the verdict is recorded.
        assert result.exit_code == 1, result.output
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert "size = 4" in meta
        assert 'status = "SIZE_MISMATCH"' in meta, meta

    @pytest.mark.parametrize(
        ("stored_size", "explicit_size", "va", "expected_size_writes"),
        [
            (0, 4, 0x1000, 1),
            (8, 4, 0x1000, 1),
            (4, 4, 0x1000, 0),
            (4, None, 0x1000, 0),
            (4, 4, 0x2000, 1),
        ],
    )
    def test_persists_size_on_promote(
        self,
        tmp_path: Path,
        monkeypatch: Any,
        stored_size: int,
        explicit_size: int | None,
        va: int,
        expected_size_writes: int,
    ) -> None:
        import shutil

        from typer.testing import CliRunner

        import rebrew.verify.test as testmod
        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.functions import get_entry

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        fields = {"kind": "FUNCTION"}
        if stored_size:
            fields["size"] = stored_size
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: X 0x1000 */\nint f(void) { return 1; }\n",
            metadata_fields={"X.0x1000": fields},
        )

        def _fake_compile(*a, **k):
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\xc3",
                reloc_offsets=[],
            )

        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", _fake_compile)
        size_writes: list[int] = []
        update_field = testmod.update_field

        def record_field(directory, address, key, value, module, **kwargs):
            if key == "size":
                size_writes.append(value)
            return update_field(directory, address, key, value, module, **kwargs)

        monkeypatch.setattr(testmod, "update_field", record_field)
        args = ["test", "src/x/f.c", "--va", hex(va), "--symbol", "_f"]
        if explicit_size is not None:
            args.extend(["--size", str(explicit_size)])
        result = CliRunner().invoke(
            umbrella,
            args,
        )
        assert result.exit_code == 0, result.output
        entry = get_entry(tmp_path, va, "X")
        assert entry["size"] == 4
        assert entry["status"] == "EXACT"
        assert size_writes == [4] * expected_size_writes

    def test_size_write_failure_blocks_status_promotion(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A SIZE write that raises must exit, not warn-continue into a STATUS
        promotion recorded against a size the store never accepted."""
        import shutil

        from typer.testing import CliRunner

        import rebrew.verify.test as testmod
        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.functions import get_entry

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: X 0x1000 */\nint f(void) { return 1; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
        )
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\xc3",
                reloc_offsets=[],
            ),
        )

        def fail_size(*_a: Any, **_k: Any) -> None:
            raise OSError("read-only metadata store")

        monkeypatch.setattr(testmod, "update_field", fail_size)
        result = CliRunner().invoke(
            umbrella, ["test", "src/x/f.c", "--va", "0x1000", "--size", "4"]
        )
        assert result.exit_code == 2, result.output
        assert "Could not persist SIZE" in result.output
        entry = get_entry(tmp_path, 0x1000, "X")
        assert entry.get("status") != "EXACT", entry

    @pytest.mark.parametrize("selector", [["--va", "0x2000"], []])
    def test_va_promotes_under_selected_module_not_first(
        self, tmp_path: Path, monkeypatch: Any, selector: list[str]
    ) -> None:
        """`rebrew test multi.c --va 0x2000` on a multi-module file writes
        SIZE/CFLAGS/STATUS under the SECOND function's module (lint_annos[0]
        wrote a phantom (first_module, 0x2000) entry; the real one stayed
        stale). An empty marker keeps every module in the file."""
        import shutil

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        module = "CLIENT" if selector else "SERVER"
        marker = "" if selector else "SERVER"
        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            f'[targets.x]\nbinary = "original/x.exe"\nmodule = "{marker}"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "multi.c",
            f"/* ADDRESS: SERVER 0x1000 */\nint f1(void) {{ return 1; }}\n\n/* ADDRESS: {module} 0x2000 */\nint f2(void) {{ return 2; }}\n",
            metadata_fields={
                "SERVER.0x1000": {"kind": "FUNCTION"},
                f"{module}.0x2000": {"kind": "FUNCTION"},
            },
        )

        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\xc3",
                reloc_offsets=[],
            ),
        )
        result = CliRunner().invoke(
            umbrella,
            ["test", "src/x/multi.c", *selector, "--size", "8", "--symbol", "_f2"],
        )
        assert result.exit_code == 0, result.output
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        # The CLIENT entry got the SIZE + EXACT status; no phantom SERVER.0x2000.
        assert f"{module}.0x00002000" in meta
        assert "size = 8" in meta
        assert 'status = "EXACT"' in meta
        if selector:
            assert "SERVER.0x00002000" not in meta
        # The first function's entry is untouched.
        assert 'status = "STUB"' in meta

    def test_no_promote_skips_size_write(self, tmp_path: Path, monkeypatch: Any) -> None:
        import shutil

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: TEST 0x1000 */\nint f(void) { return 1; }\n",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )

        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\xc3",
                reloc_offsets=[],
            ),
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x1000",
                "--size",
                "4",
                "--symbol",
                "_f",
                "--no-promote",
            ],
        )
        assert result.exit_code == 0, result.output
        from rebrew.metadata.functions import get_entry

        # --no-promote records no measured size: the entry keeps write_source's
        # seed (no size field).
        assert "size" not in get_entry(tmp_path, 0x1000, "TEST")


class TestFixSize:
    """`rebrew test --fix-sizes` corrects a stale SIZE when ALL common bytes
    match (compiled size is definitive), never on a real byte difference."""

    def _project(self, tmp_path: Path, monkeypatch: Any) -> None:
        import shutil

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid __stdcall f(int a) { g = a; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
        )

    def _size_mismatch_result(self, match_percent: float) -> CompareResult:
        return CompareResult(
            matched=False,
            status="SIZE_MISMATCH",
            match_percent=match_percent,
            delta=3,
            # Truncated to the (stale) annotated size 9; full compiled size 12.
            obj_bytes=b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00",
            reloc_offsets=[5],
            message="SIZE_MISMATCH",
            full_obj_size=12,
            full_obj_bytes=b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x04\x00",
        )

    @staticmethod
    def _real_binary_bytes() -> bytes:
        # 12-byte real function at 0x1000; the stale 9-byte annotation misses
        # `ret 4`. Reloc slot 5-8: compiled a3 00000000, binary a3 20 da 03 01.
        return b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xc2\x04\x00"

    def test_fixes_size_and_promotes(self, tmp_path: Path, monkeypatch: Any) -> None:
        from unittest.mock import Mock

        from typer.testing import CliRunner

        import rebrew.verify.test as testmod
        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: self._size_mismatch_result(100.0),
        )
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: self._real_binary_bytes()[:size],
        )
        size_writer = Mock(wraps=testmod.update_field)
        monkeypatch.setattr(testmod, "update_field", size_writer)
        result = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x1000",
                "--size",
                "9",
                "--symbol",
                "_f@4",
                "--fix-sizes",
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert "size = 12" in meta
        assert 'status = "RELOC"' in meta
        assert size_writer.call_count == 1

    def test_differing_tail_not_fixed_even_when_extent_agrees(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The binary ends `ret 8`, the compile `ret 4`: the disassembly
        extent equals the compiled size, but the tail bytes differ."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        binary = self._real_binary_bytes()[:9] + b"\xc2\x08\x00"
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: self._size_mismatch_result(100.0),
        )
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes", lambda binpath, va, size: binary[:size]
        )
        monkeypatch.setattr("rebrew.verify.test._disasm_extent", lambda cfg, va: 12)
        result = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x1000",
                "--size",
                "9",
                "--symbol",
                "_f@4",
                "--fix-sizes",
                "--json",
            ],
        )
        assert result.exit_code == 1, result.output
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert "size = 12" not in meta
        assert 'status = "RELOC"' not in meta

    def test_padding_inside_last_instruction_not_fixed(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The compile ended `eb 90` (jmp short) and the object parser trimmed
        the 0x90; the binary's `eb cc` tail is not padding to shrink past."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        binary = bytes.fromhex("8b 44 24 04 c2 04 00 eb cc")
        trimmed = binary[:-1]
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=False,
                status="SIZE_MISMATCH",
                match_percent=100.0,
                delta=1,
                obj_bytes=trimmed,
                reloc_offsets=[],
                message="SIZE_MISMATCH",
                full_obj_size=len(trimmed),
                full_obj_bytes=trimmed,
            ),
        )
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes", lambda binpath, va, size: binary[:size]
        )
        monkeypatch.setattr("rebrew.verify.test._disasm_extent", lambda cfg, va: len(binary))
        result = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x1000",
                "--size",
                "9",
                "--symbol",
                "_f@4",
                "--fix-sizes",
                "--json",
            ],
        )
        assert result.exit_code == 1, result.output
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert "size = 8" not in meta
        assert 'status = "EXACT"' not in meta

    def test_real_mismatch_not_fixed(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        # 90% common-prefix match: real byte differences → --fix-sizes no-op.
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: self._size_mismatch_result(90.0),
        )
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: self._real_binary_bytes()[:size],
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x1000",
                "--size",
                "9",
                "--symbol",
                "_f",
                "--fix-sizes",
                "--json",
            ],
        )
        assert result.exit_code == 1, result.output
        from rebrew.metadata.functions import get_entry

        assert "size" not in get_entry(tmp_path, 0x1000, "X")

    @pytest.mark.parametrize(
        ("size", "percent", "reason"),
        [
            (12, 90.0, "1 shared byte differs"),
            (15, 100.0, "the bytes after the shared part do not confirm the compiled size"),
            (9, 100.0, "the compiled size is the recorded one"),
        ],
    )
    def test_a_size_that_stays_says_why(
        self, tmp_path: Path, monkeypatch: Any, size: int, percent: float, reason: str
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        compared = self._size_mismatch_result(percent)
        compared.full_obj_size = size
        compared.full_obj_bytes = (compared.full_obj_bytes or b"").ljust(size, b"\x40")[:size]
        if size == 9:
            compared.status = "NEAR_MATCHING"
        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", lambda *a, **k: compared)
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, count: self._real_binary_bytes()[:count],
        )
        options = ["--va", "0x1000", "--size", "9", "--symbol", "_f", "--fix-sizes", "--dry-run"]
        result = CliRunner().invoke(umbrella, ["test", "src/x/f.c", *options])
        assert f"SIZE kept: {reason}" in " ".join(result.stderr.split())

    def test_dry_run_previews_without_writing(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: self._size_mismatch_result(100.0),
        )
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: self._real_binary_bytes()[:size],
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x1000",
                "--size",
                "9",
                "--symbol",
                "_f",
                "--fix-sizes",
                "--dry-run",
            ],
        )
        assert result.exit_code == 0, result.output
        assert "Dry run: would change SIZE of 0x00001000 from 9 to 12" in result.output
        from rebrew.metadata.functions import get_entry

        assert "size" not in get_entry(tmp_path, 0x1000, "X")

    def test_fix_sizes_writes_the_va_selected_module(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Multi-marker file: `--va` picks the addressed module, so the
        corrected SIZE lands under B, never the first module A."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        # `marker = ""` keeps both modules A and B (neither is the target marker).
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\nmodule = ""\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src = tmp_path / "src" / "x" / "f.c"
        write_source(
            src,
            "/* ADDRESS: A 0x1000 */\nvoid __stdcall f(int a) { g = a; }\n/* ADDRESS: B 0x2000 */\nvoid __stdcall f2(int a) { g = a; }\n",
            metadata_fields={"A.0x1000": {"kind": "FUNCTION"}, "B.0x2000": {"kind": "FUNCTION"}},
        )
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: self._size_mismatch_result(100.0),
        )
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: self._real_binary_bytes()[:size],
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x2000",
                "--size",
                "9",
                "--fix-sizes",
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert '"B.0x00002000"' in meta
        assert "size = 12" in meta
        assert "A.0x00002000" not in meta


class TestUnchangedStatusCachePatch:
    """A refused same-status promotion still carries fresh metrics: the
    single-file path patches the verify cache so status/todo see the improved
    match_percent (the batch path patches every result)."""

    def test_single_path_patches_unchanged_status(self, tmp_path: Path, monkeypatch: Any) -> None:
        import shutil

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: X 0x1000 */\nint f(void) { return 1; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
        )
        # Same status as the compile: should_promote_status refuses; only the
        # cache patch runs.
        write_store_fixture(
            tmp_path / "src" / "rebrew-functions.toml",
            'format = 3\n["X.0x00001000"]\nstatus = "NEAR_MATCHING"\n',
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=False,
                status="NEAR_MATCHING",
                match_percent=50.0,
                delta=3,
                obj_bytes=b"\x90\x90\x90\x90",
                reloc_offsets=[],
            ),
        )
        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: b"\x90\x90\x90\x90"[:size],
        )
        monkeypatch.setattr("rebrew.verify.test.update_source_status", lambda *a, **k: True)
        patched: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        monkeypatch.setattr(
            "rebrew.verify.test._patch_verify_cache",
            lambda *a, **k: patched.append((a, k)),
        )

        result = CliRunner().invoke(
            umbrella,
            ["test", "src/x/f.c", "--va", "0x1000", "--size", "4", "--symbol", "_f", "--json"],
        )
        assert result.exit_code == 1, result.output
        assert len(patched) == 1
        args, kwargs = patched[0]
        assert args[1] == 0x1000
        assert args[2] == "NEAR_MATCHING"
        assert args[3] == 2  # 50% of 4 bytes
        assert args[4] == 4
        assert kwargs["delta"] == 3


class TestMultiUnchangedStatusCachePatch:
    """Multi-function path must mirror the single-file refused-promotion
    cache patch so status/todo see an improved match_percent."""

    def test_multi_path_patches_unchanged_status(self, tmp_path: Path, monkeypatch: Any) -> None:
        from types import SimpleNamespace as NS

        import typer

        import rebrew.verify.test as testmod
        from rebrew.metadata.bindings import SourceBinding

        write_source(
            tmp_path / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid f(int a) { g = a; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        (tmp_path / "x.bin").write_bytes(b"\x90" * 12)
        ann = SourceBinding(
            kind="FUNCTION",
            module="X",
            va=0x1000,
            size=12,
            symbol="_f",
            status="NEAR_MATCHING",
            source="void f(int a) { g = a; }",
        )

        monkeypatch.setattr(
            testmod,
            "compile_to_obj",
            lambda *a, **k: (str(tmp_path / "f.obj"), ""),
        )
        # 3 of 12 bytes differ, matching the smart_reloc_compare stub; classify
        # recomputes percent and delta from the diff (identical bytes pin delta=0).
        monkeypatch.setattr(
            testmod,
            "parse_obj_symbol_and_relocs",
            lambda *a, **k: (b"\x90" * 9 + b"\x00" * 3, {}, []),
        )
        # Same status as the annotation → should_promote_status refuses.
        monkeypatch.setattr(
            testmod,
            "smart_reloc_compare",
            lambda *a, **k: (False, 9, 12, [], []),
        )
        monkeypatch.setattr(testmod, "update_statuses_batch", accept_status_batch)
        monkeypatch.setattr(testmod, "extract_raw_bytes", lambda *a, **k: b"\x90" * 12)
        patched: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        monkeypatch.setattr(
            testmod,
            "_patch_verify_cache",
            lambda *a, **k: patched.append((a, k)),
        )

        with pytest.raises(typer.Exit):
            testmod._test_multi(cfg, str(tmp_path / "f.c"), [ann], None)

        assert len(patched) == 1, "unchanged-status multi path must still patch the cache"
        args, kwargs = patched[0]
        assert args[1] == 0x1000
        assert args[2] == "NEAR_MATCHING"
        assert args[3] == 9  # 9 of 12 bytes match
        assert args[4] == 12
        assert kwargs["delta"] == 3
        assert kwargs["match_percent"] == 75.0


class TestRefusedPromotionSkipsCache:
    """A refused STATUS write must not patch the verify cache.

    The cached verdict outranks metadata STATUS, so caching a refused
    promotion makes `rebrew status`/`rebrew todo` report a STATUS
    `rebrew-functions.toml` never accepted.
    """

    def test_multi_leaves_cache_alone_when_the_store_refuses(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod
        from rebrew.metadata.bindings import SourceBinding

        write_source(
            tmp_path / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid f(int a) { g = a; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        (tmp_path / "x.bin").write_bytes(b"\x90" * 12)
        ann = SourceBinding(
            kind="FUNCTION",
            module="X",
            va=0x1000,
            size=12,
            symbol="_f",
            source="void f(int a) { g = a; }",
        )

        monkeypatch.setattr(
            testmod, "compile_to_obj", lambda *a, **k: (str(tmp_path / "f.obj"), "")
        )
        monkeypatch.setattr(
            testmod, "parse_obj_symbol_and_relocs", lambda *a, **k: (b"\x90" * 12, {}, [])
        )
        monkeypatch.setattr(testmod, "smart_reloc_compare", lambda *a, **k: (False, 9, 12, [], []))
        # The promotion policy refused (parked SKIP / documented STUB).
        monkeypatch.setattr(testmod, "update_statuses_batch", refuse_status_batch)
        monkeypatch.setattr(testmod, "extract_raw_bytes", lambda *a, **k: b"\x90" * 12)
        patched: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        monkeypatch.setattr(testmod, "_patch_verify_cache", lambda *a, **k: patched.append((a, k)))

        with pytest.raises(typer.Exit):
            testmod._test_multi(cfg, str(tmp_path / "f.c"), [ann], None)

        assert patched == [], "a refused promotion must leave the verify cache alone"


class TestCflagsPersistence:
    """`rebrew test --cflags` persists the override so verify recompiles with
    the matching flags (else project defaults demote an /O1 EXACT to
    NEAR_MATCHING)."""

    def _run(self, tmp_path: Path, monkeypatch: Any, *extra: str) -> None:
        import shutil

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: X 0x1000 */\nint f(void) { return 1; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\xc3",
                reloc_offsets=[],
            ),
        )
        result = CliRunner().invoke(
            umbrella,
            ["test", "src/x/f.c", "--va", "0x1000", "--size", "4", "--symbol", "_f", *extra],
        )
        assert result.exit_code == 0, result.output

    def test_persists_explicit_cflags(self, tmp_path: Path, monkeypatch: Any) -> None:
        self._run(tmp_path, monkeypatch, "--cflags", "/O1")
        meta = (tmp_path / "rebrew-functions.toml").read_text()
        assert 'cflags = "/O1"' in meta

    def test_no_cflags_no_persist(self, tmp_path: Path, monkeypatch: Any) -> None:
        self._run(tmp_path, monkeypatch)
        from rebrew.utils import load_tomllib

        assert "cflags" not in load_tomllib(tmp_path / "rebrew-functions.toml")["X.0x00001000"]


class TestCliSizeLintSuppression:
    """`rebrew test --va --size` must not report "Invalid SIZE: 0" for a
    function without stored size (CLI size is authoritative for lint)."""

    def test_cli_size_suppresses_lint_error(self, tmp_path: Path, monkeypatch: Any) -> None:
        import shutil

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: TEST 0x1000 */\nint f(void) { return 1; }\n",
            metadata_fields={"TEST.0x1000": {"kind": "FUNCTION"}},
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\xc3",
                reloc_offsets=[],
            ),
        )
        result = CliRunner().invoke(
            umbrella,
            ["test", "src/x/f.c", "--va", "0x1000", "--size", "4", "--symbol", "_f"],
        )
        assert result.exit_code == 0, result.output
        assert "Invalid SIZE" not in result.output


class TestMultiFixSize:
    """The multi-function path (`rebrew test multi.c`, no --va/--size) honors
    --fix-sizes: SIZE_MISMATCHes whose common bytes all match write the
    compiled size and promote."""

    @staticmethod
    def _ann(size: int = 9) -> Any:
        from rebrew.metadata.bindings import SourceBinding

        return SourceBinding(
            kind="FUNCTION",
            module="X",
            va=0x1000,
            size=size,
            symbol="_f",
            source="void f(int a) { g = a; }",
        )

    def test_fixes_size_in_multi_path(self, tmp_path: Path, monkeypatch: Any) -> None:
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod

        write_source(
            tmp_path / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid f(int a) { g = a; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        # 12-byte real function: 9-byte annotation slice is stale (missing ret 4).
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xc2\x04\x00")

        writes: list[tuple[str, int, int]] = []
        batches: list[int] = []

        def _fake_compile(
            cfg_,
            src,
            cflags,
            workdir,
            obj_name=None,
            toolchain=None,
            context=None,
            backend_errors=None,
        ):
            return str(tmp_path / "f.obj"), ""

        def _fake_parse(obj_path, sym):
            # Full compiled 12 bytes; reloc at offset 5.
            from rebrew.matcher.parsers import CoffRelocRecord

            return (
                b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x04\x00",
                {5: "_g"},
                [CoffRelocRecord(offset=5, type=6, symbol="_g")],
            )

        def _fake_compare(obj, tgt, relocs, **kw):
            return True, 9, 9, [5], []

        def _fake_set_fields(metadata_dir, updates):
            batches.append(len(updates))
            for u in updates:
                writes.append((u["module"], u["va"], u["fields"]["size"]))
            return len(updates)

        monkeypatch.setattr(testmod, "compile_to_obj", _fake_compile)
        monkeypatch.setattr(testmod, "parse_obj_symbol_and_relocs", _fake_parse)
        monkeypatch.setattr(testmod, "smart_reloc_compare", _fake_compare)
        monkeypatch.setattr(testmod, "set_fields_batch", _fake_set_fields)

        # Slice by size: the evidence check re-extracts at full compiled size.
        def _fake_extract(binpath, va, size):
            return (tmp_path / "x.bin").read_bytes()[:size]

        monkeypatch.setattr(testmod, "extract_raw_bytes", _fake_extract)
        # Suppress promotion side effects (covered by single-path CLI tests).
        monkeypatch.setattr(testmod, "update_statuses_batch", accept_status_batch)
        monkeypatch.setattr(testmod, "_patch_verify_cache", lambda *a, **k: None)

        testmod._test_multi(
            cfg,
            str(tmp_path / "f.c"),
            [self._ann(), replace(self._ann(), symbol="_g")],
            None,
            fix_sizes=True,
        )
        # Two stale sizes, one metadata write for the whole file.
        assert batches == [2]
        assert writes == [("X", 0x1000, 12), ("X", 0x1000, 12)]

    def test_no_fix_without_flag(self, tmp_path: Path, monkeypatch: Any) -> None:
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod

        write_source(
            tmp_path / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid f(int a) { g = a; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xc2\x04\x00")

        writes: list[tuple[str, int, int]] = []

        def _fake_compile(
            cfg_,
            src,
            cflags,
            workdir,
            obj_name=None,
            toolchain=None,
            context=None,
            backend_errors=None,
        ):
            return str(tmp_path / "f.obj"), ""

        def _fake_parse(obj_path, sym):
            from rebrew.matcher.parsers import CoffRelocRecord

            return (
                b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x04\x00",
                {5: "_g"},
                [CoffRelocRecord(offset=5, type=6, symbol="_g")],
            )

        def _fake_compare(obj, tgt, relocs, **kw):
            return True, 9, 9, [5], []

        monkeypatch.setattr(testmod, "compile_to_obj", _fake_compile)
        monkeypatch.setattr(testmod, "parse_obj_symbol_and_relocs", _fake_parse)
        monkeypatch.setattr(testmod, "smart_reloc_compare", _fake_compare)
        monkeypatch.setattr(
            testmod,
            "set_fields_batch",
            lambda metadata_dir, updates: (
                writes.extend((u["module"], u["va"], u["fields"]["size"]) for u in updates)
                or len(updates)
            ),
        )
        monkeypatch.setattr(
            testmod,
            "extract_raw_bytes",
            lambda binpath, va, size: (tmp_path / "x.bin").read_bytes()[:size],
        )
        monkeypatch.setattr(testmod, "update_statuses_batch", accept_status_batch)
        monkeypatch.setattr(testmod, "_patch_verify_cache", lambda *a, **k: None)

        with pytest.raises(typer.Exit) as exc_info:
            testmod._test_multi(
                cfg,
                str(tmp_path / "f.c"),
                [self._ann()],
                None,
                fix_sizes=False,
            )
        # SIZE_MISMATCH is unmatched → exit 1 per the documented contract.
        assert exc_info.value.exit_code == 1
        assert writes == []

    def test_overlong_candidate_is_size_mismatch_not_stub(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A 20B compile against an 8B annotation is an over-long
        SIZE_MISMATCH, not an 8B stub: the classifier needs pre-truncation
        lengths."""
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod

        write_source(
            tmp_path / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid f(void) { g(); }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01")

        def _fake_parse(obj_path, sym):
            # 20 compiled bytes; the 8B annotation truncates the common prefix.
            return (bytes(range(20)), {}, [])

        def _fake_compare(obj, tgt, relocs, **kw):
            return True, len(obj), len(obj), [], []

        captured: list[Any] = []

        monkeypatch.setattr(
            testmod, "compile_to_obj", lambda *a, **k: (str(tmp_path / "f.obj"), "")
        )
        monkeypatch.setattr(testmod, "parse_obj_symbol_and_relocs", _fake_parse)
        monkeypatch.setattr(testmod, "smart_reloc_compare", _fake_compare)
        monkeypatch.setattr(
            testmod,
            "extract_raw_bytes",
            lambda b, va, size: (tmp_path / "x.bin").read_bytes()[:size],
        )
        monkeypatch.setattr(testmod, "update_statuses_batch", accept_status_batch)
        monkeypatch.setattr(testmod, "_patch_verify_cache", lambda *a, **k: None)
        monkeypatch.setattr(testmod, "json_print", lambda payload: captured.append(payload))

        ann = self._ann(size=8)
        with pytest.raises(typer.Exit):
            testmod._test_multi(
                cfg,
                str(tmp_path / "f.c"),
                [ann],
                None,
                json_output=True,
                fix_sizes=False,
            )
        row = captured[0]["results"][0]
        assert row["status"] == "SIZE_MISMATCH", row
        assert row["obj_size"] == 20, row
        assert row["total"] == 20, row


class TestFixSizeEvidence:
    """--fix-sizes's evidence gate refuses when the region past the common
    prefix hides a mismatch (false-fix hazard)."""

    @pytest.mark.parametrize("native_address,expected", [(0x1000, True), (0x2000, False)])
    def test_known_binding_checks_cover_the_extended_reference(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native_address: int, expected: bool
    ) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, relocation_binding_evidence
        from rebrew.verify.test import _fix_size_evidence_ok

        cfg = self._cfg(tmp_path)
        cfg.check_known_bindings = True
        obj = b"abcd" + bytes(4)
        target = b"abcd"
        native = target + native_address.to_bytes(4, "little")
        evidence = relocation_binding_evidence(
            obj, target, [CoffRelocRecord(4, 6, "_known")], {"_known": 0x1000}
        )
        monkeypatch.setattr("rebrew.verify.test.extract_raw_bytes", lambda *_args: native)
        monkeypatch.setattr("rebrew.verify.test.build_iat_region", lambda _cfg: frozenset())
        assert (
            _fix_size_evidence_ok(
                cfg,
                0x1000,
                obj,
                target,
                [4],
                relocation_bindings=evidence,
            )
            is expected
        )

    @staticmethod
    def _cfg(tmp_path: Path) -> Any:
        from types import SimpleNamespace as NS

        return NS(target_binary=str(tmp_path / "x.bin"))

    def test_extension_tail_matches(self, tmp_path: Path, monkeypatch: Any) -> None:
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xc2\x04\x00")
        # compiled 12B > annotated 9B; tail (ret 4) matches the binary.
        from rebrew.verify.test import _fix_size_evidence_ok

        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: Path(binpath).read_bytes()[:size],
        )
        ok = _fix_size_evidence_ok(
            self._cfg(tmp_path),
            0x1000,
            b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x04\x00",  # reloc at 5
            b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01",
            [5],
        )
        assert ok is True

    def test_extension_tail_differs_refuses(self, tmp_path: Path, monkeypatch: Any) -> None:
        # Short annotated slice AND differing tail: a fix would hide unreproduced code.
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xeb\x05\x00")
        from rebrew.verify.test import _fix_size_evidence_ok

        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: Path(binpath).read_bytes()[:size],
        )
        ok = _fix_size_evidence_ok(
            self._cfg(tmp_path),
            0x1000,
            b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x04\x00",
            b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01",
            [5],
        )
        assert ok is False

    def test_annotation_extra_padding_allowed(self, tmp_path: Path) -> None:
        # SourceBinding 12B > compiled 9B; extra bytes are int3 padding.
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xcc\xcc\xcc")
        from rebrew.verify.test import _fix_size_evidence_ok

        ok = _fix_size_evidence_ok(
            self._cfg(tmp_path),
            0x1000,
            b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00",
            b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xcc\xcc\xcc",
            [5],
        )
        assert ok is True

    def test_annotation_extra_real_code_refuses(self, tmp_path: Path) -> None:
        # SourceBinding 12B > compiled 9B; extra bytes are REAL code (shrinking
        # would false-EXACT).
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xe8\x00\x00")
        from rebrew.verify.test import _fix_size_evidence_ok

        ok = _fix_size_evidence_ok(
            self._cfg(tmp_path),
            0x1000,
            b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00",
            b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xe8\x00\x00",
            [5],
        )
        assert ok is False

    def test_equal_lengths_trivially_ok(self, tmp_path: Path) -> None:
        (tmp_path / "x.bin").write_bytes(b"\x55\x8b\xec")
        from rebrew.verify.test import _fix_size_evidence_ok

        assert (
            _fix_size_evidence_ok(self._cfg(tmp_path), 0x1000, b"\x55\x8b\xec", b"\x55\x8b\xec", [])
            is True
        )


class TestFixSizeDisasmFallback:
    """--fix-sizes's evidence gate falls back to the disassembly extent when
    padding/extension checks refuse: discovery merged the NEXT function into
    the annotation (real code past the compiled end)."""

    def test_merged_boundary_allowed_when_extent_matches(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew.verify.test import _fix_size_evidence_ok

        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: b"",
        )
        monkeypatch.setattr(
            "rebrew.verify.test._disasm_extent",
            lambda cfg, va: 10,  # matches compiled
        )
        from types import SimpleNamespace as NS

        cfg = NS(target_binary=str(tmp_path / "x.bin"))
        # annotation 22B, compiled 10B, extra bytes are REAL code (e8...)
        compiled = bytes.fromhex("8b 44 24 04 83 c0 01 c2 04 00")
        target = compiled + bytes.fromhex("e8 00 00 00 00 e9 00 00 00 00 00 00")
        ok = _fix_size_evidence_ok(cfg, 0x1000, compiled, target, [])
        assert ok is True

    def test_merged_boundary_refused_when_extent_mismatches(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew.verify.test import _fix_size_evidence_ok

        monkeypatch.setattr(
            "rebrew.verify.test.extract_raw_bytes",
            lambda binpath, va, size: b"",
        )
        monkeypatch.setattr(
            "rebrew.verify.test._disasm_extent",
            lambda cfg, va: 22,  # function continues
        )
        from types import SimpleNamespace as NS

        cfg = NS(target_binary=str(tmp_path / "x.bin"))
        target = b"\x8b\x44\x24\x04\xc2\x04\x00" + b"\xe8\x00\x00\x00\x00" * 3
        ok = _fix_size_evidence_ok(cfg, 0x1000, b"\x8b\x44\x24\x04\xc2\x04\x00", target, [])
        assert ok is False

    def test_extent_none_refuses(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.verify.test import _fix_size_evidence_ok

        monkeypatch.setattr("rebrew.verify.test.extract_raw_bytes", lambda *a, **k: b"")
        monkeypatch.setattr("rebrew.verify.test._disasm_extent", lambda cfg, va: None)
        from types import SimpleNamespace as NS

        cfg = NS(target_binary=str(tmp_path / "x.bin"))
        target = b"\x8b\x44\x24\x04\xc2\x04\x00" + b"\xe8\x00\x00\x00\x00" * 3
        ok = _fix_size_evidence_ok(cfg, 0x1000, b"\x8b\x44\x24\x04\xc2\x04\x00", target, [])
        assert ok is False


class TestMultiCachePatchDelta:
    """`_test_multi` must patch the verify cache with the real byte delta.

    `total - match_count` is 0 for a SIZE_MISMATCH (object truncated to the
    target length), which `todo` reads as a "0B diff, try flag sweep" quick-win.
    """

    def test_multi_patch_receives_the_byte_delta(self, tmp_path: Path, monkeypatch: Any) -> None:
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod
        from rebrew.metadata.bindings import SourceBinding

        write_source(
            tmp_path / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid f(int a) { g = a; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        (tmp_path / "x.bin").write_bytes(b"\x8b\x44\x24\x04\xa3\x20\xda\x03\x01\xc2\x04\x00")
        ann = SourceBinding(
            kind="FUNCTION",
            module="X",
            va=0x1000,
            size=12,
            symbol="_f",
            source="void f(int a) { g = a; }",
        )

        def _fake_compile(
            cfg_,
            src,
            cflags,
            workdir,
            obj_name=None,
            toolchain=None,
            context=None,
            backend_errors=None,
        ):
            return str(tmp_path / "f.obj"), ""

        def _fake_parse(obj_path, sym):
            return (b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x04\x00", {}, [])

        # 9 of 12 bytes match: NEAR_MATCHING with a real byte delta.
        _obj = b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x04\x00"
        # Target differs in 2 bytes → the compare's real byte delta is 2.
        _tgt = b"\x8b\x44\x24\x04\xa3\x00\x00\x00\x00\xc2\x99\x99"

        def _fake_compare(obj, tgt, relocs, **kw):
            return False, 9, 12, [], []

        captured: list[dict[str, Any]] = []

        def _fake_patch(cfg_, va, status, match_count, total, **kwargs):
            captured.append({"va": va, "status": status, **kwargs})

        import typer

        monkeypatch.setattr(testmod, "compile_to_obj", _fake_compile)
        monkeypatch.setattr(testmod, "parse_obj_symbol_and_relocs", _fake_parse)
        monkeypatch.setattr(testmod, "smart_reloc_compare", _fake_compare)
        monkeypatch.setattr(testmod, "update_statuses_batch", accept_status_batch)
        monkeypatch.setattr(testmod, "_patch_verify_cache", _fake_patch)
        monkeypatch.setattr(testmod, "extract_raw_bytes", lambda *a, **k: _tgt)

        # A NEAR_MATCHING result exits 1 by the documented contract.
        with pytest.raises(typer.Exit):
            testmod._test_multi(cfg, str(tmp_path / "f.c"), [ann], None)

        assert captured, "the multi path did not patch the verify cache"
        # Real byte delta, not `total - match_count` (0: object truncated).
        assert captured[0]["delta"] == 2, captured


class TestRunTest:
    """``run_test()`` is the importable form of ``rebrew test <src> --json``."""

    def _project(self, tmp_path: Path, monkeypatch: Any) -> Path:
        import shutil

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: X 0x1000 */\n\nint f(void) { return 1; }\n",
            metadata_fields={"X.0x1000": {"kind": "FUNCTION", "size": 4}},
        )
        monkeypatch.chdir(tmp_path)
        return tmp_path

    def _stub_compare(self, monkeypatch: Any) -> None:
        from rebrew.compiler.compile import CompareResult

        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=False,
                status="NEAR_MATCHING",
                match_percent=50.0,
                delta=2,
                obj_bytes=b"\x90\x90",
                reloc_offsets=[],
            ),
        )

    def test_returns_the_mismatch_object_like_the_cli(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.config import load_config
        from rebrew.verify.test import run_test

        root = self._project(tmp_path, monkeypatch)
        self._stub_compare(monkeypatch)

        result = run_test(load_config(root), "src/x/f.c", no_promote=True, json_output=True)
        cli = CliRunner().invoke(umbrella, ["test", "src/x/f.c", "--no-promote", "--json"])

        # A mismatch is a result (exit 1), not an error: both return the object.
        assert cli.exit_code == 1, cli.output
        assert result == cli_payload(cli)
        assert result["status"] == "NEAR_MATCHING"

    def test_uses_prototype_calling_convention_when_stored_symbol_is_stale(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew.config import load_config
        from rebrew.verify.test import run_test

        root = self._project(tmp_path, monkeypatch)
        source = root / "src/x/f.c"
        source.write_text(
            "/* ADDRESS: X 0x1000 */\n"
            "int __fastcall f(int a, int b, int c) { return a + b + c; }\n",
            encoding="utf-8",
        )
        write_source(
            source,
            source.read_text(encoding="utf-8"),
            metadata_fields={"X.0x1000": {"kind": "FUNCTION", "size": 4}},
        )
        from rebrew.compiler.compile import CompareResult

        captured: list[tuple[str, int]] = []

        def record(*args: Any, **kwargs: Any) -> CompareResult:
            captured.append((args[2], args[3]))
            return CompareResult(
                matched=False,
                status="NEAR_MATCHING",
                match_percent=50.0,
                delta=2,
                obj_bytes=b"\x90\x90",
                reloc_offsets=[],
            )

        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", record)
        run_test(load_config(root), "src/x/f.c", no_promote=True, json_output=True)
        assert captured and captured[0][0] == "@f@12"

    def test_explicit_symbol_overrides_selected_va_without_promoting(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        root = self._project(tmp_path, monkeypatch)
        self._stub_compare(monkeypatch)
        cli = CliRunner().invoke(
            umbrella,
            [
                "test",
                "src/x/f.c",
                "--va",
                "0x1000",
                "--symbol",
                "_other",
                "--size",
                "3",
                "--json",
            ],
        )
        assert cli.exit_code == 1, cli.output
        result = cli_payload(cli)
        assert result["symbol"] == "_other"
        assert result["size"] == 3
        assert 'status = "STUB"' in (root / "rebrew-functions.toml").read_text()

    def test_address_target_bin_uses_blob_without_promoting(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        root = self._project(tmp_path, monkeypatch)
        blob = root / "control.bin"
        blob.write_bytes(b"\x01\x02\x03\x04")
        seen: list[bytes] = []

        def record(*args: Any, **kwargs: Any) -> CompareResult:
            seen.append(args[3])
            return CompareResult(
                matched=False,
                status="NEAR_MATCHING",
                match_percent=0.0,
                delta=4,
                obj_bytes=b"\x90" * 4,
                reloc_offsets=[],
            )

        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", record)
        cli = CliRunner().invoke(
            umbrella,
            [
                "test",
                "0x1000",
                "--target-bin",
                str(blob),
                "--json",
            ],
        )
        assert cli.exit_code == 1, cli.output
        assert seen == [blob.read_bytes()]
        assert 'status = "STUB"' in (root / "rebrew-functions.toml").read_text()

    def test_target_bin_rejects_fix_sizes(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        root = self._project(tmp_path, monkeypatch)
        blob = root / "control.bin"
        blob.write_bytes(b"\x01")
        cli = CliRunner().invoke(
            umbrella,
            ["test", "0x1000", "--target-bin", str(blob), "--fix-sizes", "--json"],
        )
        assert cli.exit_code == 2
        assert "--fix-sizes cannot use --target-bin" in cli.output

    def test_no_promote_writes_no_metadata(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.config import load_config
        from rebrew.verify.test import run_test

        root = self._project(tmp_path, monkeypatch)
        self._stub_compare(monkeypatch)

        run_test(load_config(root), "src/x/f.c", no_promote=True, json_output=True)
        meta_path = root / "rebrew-functions.toml"
        assert 'status = "STUB"' in meta_path.read_text()


class TestMissingSizeHint:
    """A SIZE-less stub whose VA is in the inventory names the fix."""

    def _project(self, tmp_path: Path, monkeypatch: Any) -> Path:
        import json as _json
        import shutil

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n',
            encoding="utf-8",
        )
        src_dir = tmp_path / "src" / "x"
        src_dir.mkdir(parents=True)
        write_source(
            src_dir / "f.c",
            "/* ADDRESS: X 0x1000 */\nvoid f(void) {}\n",
            encoding="utf-8",
            metadata_fields={"X.0x1000": {"kind": "STUB"}},
        )
        (src_dir / "function_structure.json").write_text(
            _json.dumps([{"va": 0x1000, "size": 32, "name": "f"}]),
            encoding="utf-8",
        )
        return tmp_path

    def test_hint_names_inventory_size(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        monkeypatch.setenv("COLUMNS", "200")
        result = CliRunner().invoke(umbrella, ["test", "src/x/f.c"])
        assert result.exit_code == 2, result.output
        assert "SIZE 32" in result.output
        assert "rebrew coverage catalog --fix-sizes" in result.output

    def test_hint_uses_positive_size_after_zero_size_duplicate(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import json

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        inventory = tmp_path / "src" / "x" / "function_structure.json"
        inventory.write_text(
            json.dumps([{"va": 0x1000, "size": 0}, {"va": 0x1000, "size": 32}]),
            encoding="utf-8",
        )
        result = CliRunner().invoke(umbrella, ["test", "src/x/f.c"])
        assert result.exit_code == 2, result.output
        assert "inventory has SIZE 32" in result.output

    def test_no_hint_without_inventory_entry(self, tmp_path: Path, monkeypatch: Any) -> None:
        import json as _json

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        (tmp_path / "src" / "x" / "function_structure.json").write_text(
            _json.dumps([{"va": 0x2000, "size": 32, "name": "other"}]),
            encoding="utf-8",
        )
        result = CliRunner().invoke(umbrella, ["test", "src/x/f.c"])
        assert result.exit_code == 2, result.output
        assert "inventory has SIZE" not in result.output

    def test_no_promote_compares_at_the_inventory_size(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.compile import CompareResult

        self._project(tmp_path, monkeypatch)
        extracted: list[tuple[int, int]] = []

        def extract(binary: Path, va: int, size: int) -> bytes:
            extracted.append((va, size))
            return b"\x90" * size

        monkeypatch.setattr("rebrew.verify.test.extract_raw_bytes", extract)
        monkeypatch.setattr(
            "rebrew.verify.test.compile_and_compare",
            lambda *a, **k: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"\x90" * 32,
                reloc_offsets=[],
                message="",
            ),
        )
        result = CliRunner().invoke(
            umbrella, ["test", "src/x/f.c", "--va", "0x1000", "--no-promote", "--json"]
        )
        assert result.exit_code == 0, result.output
        assert extracted == [(0x1000, 32)]
        assert "Specify either" not in result.output


class TestPrintTestSummary:
    """Batch summary must mirror should_promote_status (SKIP parked, PROVEN not)."""

    def test_transitions_follow_promotion_policy(self, capsys: pytest.CaptureFixture[str]) -> None:
        from types import SimpleNamespace as NS

        from rebrew.verify.test import print_test_summary

        deferred = [
            (NS(status="PROVEN"), "EXACT", 0),
            (NS(status="PROVEN"), "NEAR_MATCHING", 4),
            (NS(status="SKIP"), "EXACT", 0),
            (NS(status="NEAR_MATCHING"), "RELOC", 0),
        ]
        print_test_summary(deferred, total_files=2)
        out = capsys.readouterr().err
        assert "PROVEN → EXACT" in out
        assert "NEAR_MATCHING → RELOC" in out
        # Parked SKIP stays put; PROVEN yields to the byte verdict.
        assert "SKIP →" not in out
        assert "PROVEN → NEAR_MATCHING" in out


class TestSizeMismatchMatchPercentNone:
    def test_size_mismatch_with_none_match_percent_does_not_crash(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.compiler.compile import CompareResult
        from rebrew.verify.test import _print_compare_result

        cmp = CompareResult(
            matched=False,
            status="SIZE_MISMATCH",
            match_percent=None,  # type: ignore[arg-type]
            delta=2,
            obj_bytes=b"\x90\x90",
            reloc_offsets=None,
            full_obj_size=2,
        )
        # Must not raise TypeError: must be real number, not NoneType
        _print_compare_result(cmp, b"\x90\x90\x90\x90")
        out = capsys.readouterr().err
        assert "SIZE_MISMATCH" in out
        assert "--fix-sizes" not in out

    def test_large_diff_listing_matches_scalar_scan(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """At >=4096 bytes with no invalid relocs, the NumPy diff listing
        (first 20 non-reloc mismatches) equals the scalar scan lane-for-lane.

        ``_print_compare_result`` switches to ``np.flatnonzero`` lanes at
        4096; a lane drift (off-by-one index, reloc filter dropped) would
        list wrong offsets. Compare the printed listing against an
        independent scalar recomputation, with mismatches inside and
        outside a reloc span and past the 20-line cap.
        """
        from rebrew.compiler.compile import CompareResult
        from rebrew.verify.test import _expand_reloc_offsets, _print_compare_result

        n = 5000
        target = bytearray(b"\x90" * n)
        obj = bytearray(target)
        for i in (0, 1, 5, 100, 4095, 4096, 4999):
            obj[i] = 0x00
        for i in range(200, 230):
            obj[i] = 0x01
        relocs = [5, 200]  # spans [5,9) and [200,204) are masked out
        cmp = CompareResult(
            matched=False,
            status="SIZE_MISMATCH",
            match_percent=0.0,
            delta=0,
            obj_bytes=bytes(obj),
            reloc_offsets=list(relocs),
            full_obj_size=n,
        )
        _print_compare_result(cmp, bytes(target))
        out = capsys.readouterr().err
        reloc_set = _expand_reloc_offsets(list(relocs), n)
        want = [
            f"  0x{i:04x}  {target[i]:02x} → {obj[i]:02x}"
            for i in range(n)
            if target[i] != obj[i] and i not in reloc_set
        ][:20]
        assert len(want) == 20
        for line in want:
            assert line in out
        assert "  0x0005  " not in out
        assert "  0x00c8  " not in out

    def test_diff_listing_forced_vector_and_fallback_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Forced NumPy and no-numpy diff listings are byte-identical.

        ``_print_compare_result`` takes the ``np.flatnonzero`` lane at
        >=4096 bytes and the scalar walk below it; the large test above
        runs whichever lane the process selected and never sets invalid
        relocs, so an inv-reloc leg dropped (or order/mask drift) in the
        unused lane stays silent.  Seeding the probe forces each form on
        short and long batches: a byte equal at an inv-reloc site, a
        reloc byte also in inv (reloc wins), mismatches inside/outside
        reloc spans, out-of-range relocs, and past the 20-line cap.
        Order must match exactly; dropping one listed site is a planted
        fault the compare must reject.
        """
        import random

        import rebrew.utils as utils
        from rebrew.compiler.compile import CompareResult
        from rebrew.verify.test import _expand_reloc_offsets, _print_compare_result

        def _listing(n: int) -> list[str]:
            rng = random.Random(n)
            target = bytearray(rng.randbytes(n))
            obj = bytearray(target)
            # Mismatches at the cap boundary and past it, plus an equal
            # inv-reloc site (index 7) and a reloc/inv overlap (index 20).
            for i in (0, 3, 20, 21, 22, 30, n - 1):
                if 0 <= i < n:
                    obj[i] ^= 0xFF
            for i in range(min(25, n)):
                if i % 3 == 0:
                    obj[i] ^= 0x5A
            cmp = CompareResult(
                matched=False,
                status="SIZE_MISMATCH",
                match_percent=0.0,
                delta=0,
                obj_bytes=bytes(obj),
                reloc_offsets=[20, 1000, -4, n - 2],
                inv_reloc_offsets=[7, 8, 20, 1001, n - 1],
                full_obj_size=n,
            )
            _print_compare_result(cmp, bytes(target))
            out = capsys.readouterr().err
            lines = [line for line in out.splitlines() if line.startswith("  0x")]
            reloc_set = _expand_reloc_offsets(list(cmp.reloc_offsets or []), n)
            inv_set = _expand_reloc_offsets(list(cmp.inv_reloc_offsets or []), n)
            want = [
                f"  0x{i:04x}  {target[i]:02x} → {obj[i]:02x}"
                for i in range(n)
                if (target[i] != obj[i] or i in inv_set) and i not in reloc_set
            ][:20]
            return lines, want

        # Scalar lane: probe empty (also below the 4096 gate).
        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        for n in (64, 4095, 4096, 5000):
            lines, want = _listing(n)
            assert lines == want, n
            if want:
                assert lines != want[:-1], n

        # Vector lane: probe live; long batches take np.flatnonzero.
        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        for n in (4096, 5000, 8192):
            lines, want = _listing(n)
            assert lines == want, n
            # Planted fault: dropping the first listed site must fail.
            if len(want) > 1:
                assert lines != want[1:], n

    def test_size_mismatch_with_approximate_100_percent_shows_hint(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from rebrew.compiler.compile import CompareResult
        from rebrew.verify.test import _print_compare_result

        cmp = CompareResult(
            matched=False,
            status="SIZE_MISMATCH",
            match_percent=99.99999999,
            delta=2,
            obj_bytes=b"\x90\x90",
            reloc_offsets=None,
            full_obj_size=2,
        )
        _print_compare_result(cmp, b"\x90\x90\x90\x90")
        out = capsys.readouterr().err
        assert "SIZE_MISMATCH: 2 of 2 shared bytes match. Built 2 B shorter." in out
        assert "\n\n  0x0002 to 0x0003  target only  9090\n" in out
        assert "--fix-sizes writes the compiled size" in out

    def test_size_mismatch_one_mismatch_in_large_prefix_no_hint(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A percent within float tolerance of 100.0 (99.99999% of a 10M-byte
        # prefix) must not claim all common bytes matched when one differs.
        # The gate reads match_count, not the size, so a small prefix with the
        # same near-100 percent exercises it without wrapping megabytes of hex.
        from rebrew.compiler.compile import CompareResult
        from rebrew.verify.test import _print_compare_result

        n = 10_000
        obj = bytearray(b"\x90" * (n - 1))
        obj[5000] = 0
        cmp = CompareResult(
            matched=False,
            status="SIZE_MISMATCH",
            match_percent=99.999999,
            delta=2,
            obj_bytes=bytes(obj),
            reloc_offsets=None,
            full_obj_size=len(obj),
            match_count=n - 2,
        )
        _print_compare_result(cmp, b"\x90" * n)
        out = capsys.readouterr().err
        assert "--fix-sizes" not in out


class TestMissingSourceArgument:
    """An unresolvable positional names the missing file, not a downstream symptom."""

    def _project(self, tmp_path: Path, monkeypatch: Any) -> Path:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "x"\n'
            '[targets.x]\nbinary = "x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n',
            encoding="utf-8",
        )
        (tmp_path / "x.exe").write_bytes(b"MZ")
        return tmp_path

    def test_human_output(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        result = CliRunner().invoke(umbrella, ["test", "nope.c"])
        assert result.exit_code == 2, result.output
        assert "Source file not found: nope.c" in result.output

    def test_json_envelope(self, tmp_path: Path, monkeypatch: Any) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        result = CliRunner().invoke(umbrella, ["test", "nope.c", "--json"])
        assert result.exit_code == 2, result.output
        payload = cli_payload(result)
        assert payload["code"] == 2
        assert "Source file not found" in payload["error"]


class TestMultiBlockerSource:
    def test_reads_actual_nested_source_when_annotation_has_only_basename(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod
        from rebrew.metadata.bindings import SourceBinding

        source = tmp_path / "nested" / "f.c"
        source.parent.mkdir()
        source.write_text("void f(void) {}")
        cfg = NS(
            target_binary=tmp_path / "x.bin",
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        ann = SourceBinding(
            kind="FUNCTION",
            module="X",
            va=0x1000,
            size=1,
            symbol="_f",
            status="NEAR_MATCHING",
            filepath="f.c",
        )
        monkeypatch.setattr(testmod, "compile_to_obj", lambda *a, **k: ("f.obj", ""))
        monkeypatch.setattr(testmod, "parse_obj_symbol_and_relocs", lambda *a, **k: (b"x", {}, []))
        monkeypatch.setattr(testmod, "extract_raw_bytes", lambda *a, **k: b"x")
        monkeypatch.setattr(testmod, "smart_reloc_compare", lambda *a, **k: (True, 1, 1, [], []))
        monkeypatch.setattr(testmod, "_patch_verify_cache", lambda *a, **k: None)
        writes: list[dict[str, Any]] = []

        def _capture_status_batch(
            _metadata_dir: Any,
            updates: list[dict[str, Any]],
            *,
            status_outcomes: list[bool] | None = None,
        ) -> int:
            writes.extend(updates)
            if status_outcomes is not None:
                status_outcomes[:] = [True] * len(updates)
            return len(updates)

        monkeypatch.setattr(testmod, "update_statuses_batch", _capture_status_batch)
        testmod._test_multi(cfg, str(source), [ann], None)
        assert writes[0]["clear_blockers"] is True


class TestMultiRemoteRefusalIsNotRun:
    """A multi-function file whose remote compile is refused without a verdict
    (jobs owner's spent budget) reads NOT_RUN per function and exits 2 (was a
    whole-file COMPILE ERROR)."""

    def test_every_function_of_the_refused_group_is_not_run(
        self, tmp_path: Path, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod
        from rebrew.compiler.recompile_client import RecompileError
        from rebrew.metadata.bindings import SourceBinding

        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        spent = RecompileError(
            "recompile service returned HTTP 403: compile budget exhausted",
            kind="http",
            status_code=403,
        )

        def refused(*_a: Any, backend_errors: list[Any], **_k: Any) -> tuple[None, str]:
            # What compile_to_obj answers when the remote compile is refused.
            backend_errors.append(spent)
            return None, f"recompile service error: {spent}"

        monkeypatch.setattr(testmod, "compile_to_obj", refused)
        writes: list[Any] = []
        monkeypatch.setattr(testmod, "update_statuses_batch", lambda *a, **k: writes.append(a))
        anns = [
            SourceBinding(kind="FUNCTION", module="X", va=va, size=12, symbol=sym, status="STUB")
            for va, sym in ((0x1000, "_f"), (0x2000, "_g"))
        ]

        with pytest.raises(typer.Exit) as exited:
            testmod._test_multi(cfg, str(tmp_path / "f.c"), anns, None, json_output=True)

        assert exited.value.exit_code == 2
        rows = json.loads(capsys.readouterr().out)["results"]
        assert [(r["va"], r["status"]) for r in rows] == [
            ("0x00001000", "NOT_RUN"),
            ("0x00002000", "NOT_RUN"),
        ]
        assert all(r["message"].startswith("not run (service unavailable): ") for r in rows)
        assert all(r["error"]["status_code"] == 403 for r in rows)
        assert writes == []

    def test_a_failed_group_without_sizes_is_no_success(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The missing SIZE read SKIPPED, so the rejected compile exited 0."""
        import json
        from types import SimpleNamespace as NS

        import rebrew.verify.test as testmod
        from rebrew.cli import run_for_each_target
        from rebrew.metadata.bindings import SourceBinding

        cfg = NS(
            target_binary=str(tmp_path / "x.bin"),
            metadata_dir=tmp_path,
            reversed_dir=tmp_path,
            module="X",
            default_jobs=1,
            compile_timeout=60,
        )
        monkeypatch.setattr(testmod, "compile_to_obj", lambda *_a, **_k: (None, "error C2065"))
        anns = [
            SourceBinding(kind="FUNCTION", module="X", va=va, size=0, symbol=sym, status="STUB")
            for va, sym in ((0x1000, "_f"), (0x2000, ""))
        ]
        printed: list[str] = []
        monkeypatch.setattr("rebrew.cli._emit_json_text", printed.append)
        code = run_for_each_target(
            ["x"],
            lambda _: testmod._test_multi(cfg, str(tmp_path / "f.c"), anns, None, json_output=True),
            json_mode=True,
        )
        assert code == 2
        rows = json.loads(printed[0])["targets"]["x"]["result"]["results"]
        assert [(r["symbol"], r["status"]) for r in rows] == [
            ("_f", "COMPILE_ERROR"),
            ("", "COMPILE_ERROR"),
        ]


class TestTargetSweepReportsRejectedEditions:
    """A target whose compiler rejects the shared source keeps its rows in the
    sweep's JSON; it had only an error, which a comparison read as unchanged."""

    @pytest.mark.parametrize("names", [["f"], ["f", "g"]], ids=["one-function", "two-functions"])
    def test_each_bound_function_reads_compile_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, names: list[str]
    ) -> None:
        import json
        import shutil

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        (tmp_path / "original").mkdir()
        shutil.copy(fixture, tmp_path / "original" / "x.exe")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "a"\n'
            '[targets.a]\nbinary = "original/x.exe"\nmodule = "A"\n'
            '[targets.b]\nbinary = "original/x.exe"\nmodule = "B"\n'
            '[compiler]\nprofile = "msvc-6.0"\n',
            encoding="utf-8",
        )
        (tmp_path / "src").mkdir()
        text = "".join(
            f"/* ADDRESS: B 0x{0x1000 * (i + 1):x} */\nint {name}(void) {{ return 0; }}\n"
            for i, name in enumerate(names)
        )
        write_source(
            tmp_path / "src" / "shared.c",
            text,
            metadata_fields={
                f"B.0x{0x1000 * (i + 1):x}": {"kind": "FUNCTION", "size": 3, "status": "STUB"}
                for i in range(len(names))
            },
        )
        diagnostic = "shared.c(2) : fatal error C1189: #error :  x"

        def rejected(*_a: Any, **_k: Any) -> tuple[None, str]:
            return None, diagnostic

        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", rejected)
        monkeypatch.setattr("rebrew.verify.test.compile_to_obj", rejected)
        before = (tmp_path / "rebrew-functions.toml").read_text()
        command = ["test", "src/shared.c", "--source-targets", "--json"]
        result = CliRunner().invoke(umbrella, command)

        assert result.exit_code == 2, result.output
        targets = json.loads(result.stdout)["targets"]
        assert "skipped" in targets["a"]
        report = targets["b"]["result"]
        rows = report.get("results", [report])
        assert [(row["symbol"], row["status"]) for row in rows] == [
            (f"_{name}", "COMPILE_ERROR") for name in names
        ]
        assert all(diagnostic in row["message"] for row in rows)
        assert (tmp_path / "rebrew-functions.toml").read_text() == before
