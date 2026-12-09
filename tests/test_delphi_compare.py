"""Delphi 1.0 per-function verdicts compare a target function with the same span of a build."""

import struct
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

from bin_util import make_ne
lazy import pytest

from rebrew.compiler.compile import compile_and_compare, precompile_batch
from rebrew.compiler.delphi_compare import compare_ne_function, program_inputs_digest
from rebrew.compiler.toolchain import RunResult
from rebrew.verify.hash import entry_headers_fp

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig

HAS_RELOCATIONS = 0x0100
FAR_POINTER = 3
#: push bp; mov bp,sp; call far 0000:0000 (fixup at offset 4); pop bp; retf
BODY = b"\x55\x8b\xec\x9a\x00\x00\x00\x00\x5d\xcb"
FIXUP_AT = 4
FUNCTION_VA = 0x0002


def _segment(code: bytes, link: bytes = b"\xff\xff\x00\x00") -> tuple[bytes, int, bytes]:
    """Segment 1 with two pad bytes, *code* at offset 2, and one far-pointer fixup chain."""
    content = bytearray(b"\x00\x00" + code)
    location = 2 + FIXUP_AT
    content[location : location + 4] = link
    record = struct.pack("<BBHHH", FAR_POINTER, 0, location, 1, 0)
    return bytes(content), HAS_RELOCATIONS, struct.pack("<H", 1) + record


def _ne(code: bytes = BODY, link: bytes = b"\xff\xff\x00\x00") -> bytes:
    return make_ne(segments=[_segment(code, link)])


class TestCompareNeFunction:
    def test_identical_span_is_exact(self) -> None:
        result = compare_ne_function(_ne(), _ne(), FUNCTION_VA, len(BODY))
        assert result.status == "EXACT"

    def test_difference_inside_fixup_only_is_reloc(self) -> None:
        # The packager stores the offset in the file where DCC leaves a chain link.
        result = compare_ne_function(_ne(), _ne(link=b"\xc1\x12\x00\x00"), FUNCTION_VA, len(BODY))
        assert result.status == "RELOC"
        assert result.reloc_offsets == [FIXUP_AT]

    def test_difference_outside_fixups_is_a_mismatch(self) -> None:
        built = _ne(BODY.replace(b"\x5d\xcb", b"\x5d\xc3"))
        result = compare_ne_function(built, _ne(), FUNCTION_VA, len(BODY))
        assert not result.matched
        assert "1 byte diffs" in result.message

    def test_build_segment_ending_inside_the_function_is_a_size_mismatch(self) -> None:
        built = _ne(BODY[:-1])
        result = compare_ne_function(built, _ne(), FUNCTION_VA, len(BODY))
        assert result.status == "SIZE_MISMATCH"

    def test_target_span_past_its_segment_is_an_extract_error(self) -> None:
        result = compare_ne_function(_ne(), _ne(), FUNCTION_VA, len(BODY) + 1)
        assert result.status == "EXTRACT_ERROR"

    def test_missing_target_segment_is_an_extract_error(self) -> None:
        result = compare_ne_function(_ne(), _ne(), 0x10000, 4)
        assert result.status == "EXTRACT_ERROR"


def _project(tmp_path: Path, target: bytes) -> tuple[Any, Path]:
    src = tmp_path / "src"
    src.mkdir()
    (src / "GAME.DPR").write_text("program Game; uses Unit1; begin end.")
    unit = src / "UNIT1.PAS"
    unit.write_text("unit Unit1; interface implementation end.")
    binary = tmp_path / "game.exe"
    binary.write_bytes(target)
    cfg = SimpleNamespace(
        root=tmp_path,
        reversed_dir=src,
        target_binary=binary,
        compiler_profile="delphi-1.0",
        base_cflags="",
        compile_timeout=60,
        execution_backend="",
    )
    return cfg, unit


def _fake_dcc(monkeypatch: pytest.MonkeyPatch, built: bytes) -> list[list[str]]:
    calls: list[list[str]] = []

    def run(
        spec: Any, args: list[str], *, workdir: Path, timeout: int, execution_backend: str | None
    ) -> RunResult:
        calls.append(args)
        (workdir / f"{Path(args[-1]).stem.upper()}.EXE").write_bytes(built)
        return RunResult(0, "", "", backend="docker")

    monkeypatch.setattr("rebrew.compiler.delphi16.run_toolchain", run)
    return calls


class TestCompileAndCompare:
    def test_builds_the_program_and_compares_the_function_span(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, unit = _project(tmp_path, _ne(link=b"\xc1\x12\x00\x00"))
        calls = _fake_dcc(monkeypatch, _ne())
        result = compile_and_compare(
            cast("ProjectConfig", cfg),
            unit,
            "",
            BODY,
            ["-$S-"],
            section_va=FUNCTION_VA,
            use_cache=False,
        )
        assert result.status == "RELOC"
        assert calls == [["-B", "-$S-", "GAME.DPR"]]

    def test_two_programs_beside_the_unit_is_a_compile_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, unit = _project(tmp_path, _ne())
        (unit.parent / "OTHER.DPR").write_text("program Other; begin end.")
        calls = _fake_dcc(monkeypatch, _ne())
        result = compile_and_compare(
            cast("ProjectConfig", cfg),
            unit,
            "",
            BODY,
            [],
            section_va=FUNCTION_VA,
            use_cache=False,
        )
        assert result.status == "COMPILE_ERROR"
        assert "exactly one .dpr" in result.message
        assert calls == []


class TestPrecompileBatch:
    def test_one_build_serves_every_entry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, unit = _project(tmp_path, _ne())
        (unit.parent / "UNIT2.PAS").write_text("unit Unit2; interface implementation end.")
        calls = _fake_dcc(monkeypatch, _ne())
        entries = [
            SimpleNamespace(filepath=name, toolchain="", cflags="", module="GAME")
            for name in ("UNIT1.PAS", "UNIT2.PAS")
        ]
        out = precompile_batch(cast("ProjectConfig", cfg), entries)
        assert len(calls) == 1
        assert {id(e) for e in entries} == set(out)
        assert Path(out[id(entries[0])]).read_bytes() == _ne()


class TestInputFingerprint:
    def test_any_unit_edit_changes_every_entry_fingerprint(self, tmp_path: Path) -> None:
        cfg, unit = _project(tmp_path, _ne())
        other = unit.parent / "UNIT2.PAS"
        other.write_text("unit Unit2; interface implementation end.")
        before = entry_headers_fp(cast("ProjectConfig", cfg), unit, "")
        assert before == program_inputs_digest(unit) != ""
        other.write_text("unit Unit2; interface procedure P; implementation end.")
        assert entry_headers_fp(cast("ProjectConfig", cfg), unit, "") != before

    def test_unreadable_program_marks_the_entry_stale(self, tmp_path: Path) -> None:
        cfg, unit = _project(tmp_path, _ne())
        (unit.parent / "GAME.DPR").unlink()
        assert entry_headers_fp(cast("ProjectConfig", cfg), unit, "") == ""
