"""Delphi 1.0 per-function verdicts compare a target function with the same span of a build."""

import struct
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

from bin_util import make_ne
lazy import pytest

from rebrew.compiler.compile import compile_and_compare, precompile_batch
from rebrew.compiler.delphi_compare import compare_ne_function, program_inputs_digest
from rebrew.compiler.toolchain import RunResult, ToolchainError
from rebrew.verify.hash import entry_fingerprint, entry_headers_fp

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig

HAS_RELOCATIONS = 0x0100
SELECTOR = 2
FAR_POINTER = 3
IMPORT_ORDINAL = 1
CHAIN_END = b"\xff\xff"
#: push bp; mov bp,sp; call far 0000:0000 (fixup at offset 4); pop bp; retf
BODY = b"\x55\x8b\xec\x9a\x00\x00\x00\x00\x5d\xcb"
FIXUP_AT = 4
FUNCTION_VA = 0x0002
#: (source, flags, offset in BODY, target1, target2, bytes stored at the offset)
Fixup = tuple[int, int, int, int, int, bytes]
#: DCC's spelling of ``call far 1:0002``: one far-pointer fixup over a chain link.
DCC_CALL: Fixup = (FAR_POINTER, 0, FIXUP_AT, 1, 0x0002, CHAIN_END + b"\x00\x00")
#: The packager's spelling of the same call: the offset stored, a selector fixup after it.
PACKED_CALL: Fixup = (SELECTOR, 0, FIXUP_AT + 2, 1, 0, CHAIN_END)


def _ne(
    code: bytes = BODY, fixups: tuple[Fixup, ...] = (DCC_CALL,), modules: list[str] | None = None
) -> bytes:
    """A one-segment NE with two pad bytes, *code* at offset 2, and *fixups* in *code*."""
    content = bytearray(b"\x00\x00" + code)
    records = b""
    for source, flags, at, target1, target2, stored in fixups:
        location = 2 + at
        content[location : location + len(stored)] = stored
        records += struct.pack("<BBHHH", source, flags, location, target1, target2)
    table = struct.pack("<H", len(fixups)) + records
    return make_ne(segments=[(bytes(content), HAS_RELOCATIONS, table)], modules=modules)


class TestCompareNeFunction:
    def test_identical_span_is_exact(self) -> None:
        result = compare_ne_function(_ne(), _ne(), FUNCTION_VA, len(BODY))
        assert result.status == "EXACT"
        assert result.message == "EXACT MATCH"

    def test_differently_spelled_fixup_to_the_same_target_is_exact(self) -> None:
        packed = BODY[:FIXUP_AT] + b"\x02\x00" + BODY[FIXUP_AT + 2 :]
        result = compare_ne_function(_ne(), _ne(packed, (PACKED_CALL,)), FUNCTION_VA, len(BODY))
        assert result.status == "EXACT"
        assert "1 fixups resolve to the same targets" in result.message

    def test_fixup_to_another_target_is_reloc(self) -> None:
        elsewhere = (FAR_POINTER, 0, FIXUP_AT, 1, 0x0004, CHAIN_END + b"\x00\x00")
        result = compare_ne_function(_ne(fixups=(elsewhere,)), _ne(), FUNCTION_VA, len(BODY))
        assert result.status == "RELOC"
        assert result.reloc_offsets == [FIXUP_AT]

    def test_import_resolves_by_name_whatever_the_module_order(self) -> None:
        def call(module: int) -> Fixup:
            return (FAR_POINTER, IMPORT_ORDINAL, FIXUP_AT, module, 7, CHAIN_END + b"\x00\x00")

        built = _ne(fixups=(call(2),), modules=["KERNEL", "USER"])
        target = _ne(fixups=(call(1),), modules=["USER", "KERNEL"])
        other = _ne(fixups=(call(1),), modules=["KERNEL", "USER"])
        assert compare_ne_function(built, target, FUNCTION_VA, len(BODY)).status == "EXACT"
        assert compare_ne_function(other, target, FUNCTION_VA, len(BODY)).status == "RELOC"

    def test_difference_outside_fixups_is_a_mismatch(self) -> None:
        built = _ne(BODY.replace(b"\x5d\xcb", b"\x5d\xc3"))
        result = compare_ne_function(built, _ne(), FUNCTION_VA, len(BODY))
        assert not result.matched
        assert "1 byte differs" in result.message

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
        cfg, unit = _project(
            tmp_path, _ne(BODY[:FIXUP_AT] + b"\x02\x00" + BODY[FIXUP_AT + 2 :], (PACKED_CALL,))
        )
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
        assert result.status == "EXACT"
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

    def test_a_configured_recompile_service_is_not_bypassed_by_a_local_build(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, unit = _project(tmp_path, _ne())
        calls = _fake_dcc(monkeypatch, _ne())
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:9")
        result = compile_and_compare(
            cast("ProjectConfig", cfg),
            unit,
            "",
            BODY,
            [],
            section_va=FUNCTION_VA,
            use_cache=False,
        )
        assert result.status == "NOT_RUN"
        assert isinstance(result.error, ToolchainError)
        assert result.error.kind == "validation"
        assert "recompile service" in result.message
        assert calls == []

    def test_a_toolchain_that_cannot_run_gives_no_verdict_on_the_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, unit = _project(tmp_path, _ne())
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)

        def run(spec: Any, args: list[str], **kwargs: Any) -> RunResult:
            raise ToolchainError(
                "docker is not available to run toolchain images", kind="docker", name="delphi-1.0"
            )

        monkeypatch.setattr("rebrew.compiler.delphi16.run_toolchain", run)
        result = compile_and_compare(
            cast("ProjectConfig", cfg),
            unit,
            "",
            BODY,
            [],
            section_va=FUNCTION_VA,
            use_cache=False,
        )
        assert result.status == "NOT_RUN"
        assert isinstance(result.error, ToolchainError)
        assert result.error.kind == "docker"
        assert "docker is not available" in result.message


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

    def test_batch_sandbox_is_owned_by_scoped_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A default-base sandbox subdir is swept from its parent only after
        # _SANDBOX_KEEP newer builds and fully only by the 24 h stale sweep;
        # a long-lived verify loop would leak one tree per program. The
        # batch path must register it so ``cleanup_batch_obj_dirs(only=...)``
        # (verify's scoped cleanup) removes it.
        from rebrew.compiler.compile import cleanup_batch_obj_dirs

        cfg, unit = _project(tmp_path, _ne())
        (unit.parent / "UNIT2.PAS").write_text("unit Unit2; interface implementation end.")
        _fake_dcc(monkeypatch, _ne())
        entries = [
            SimpleNamespace(filepath=name, toolchain="", cflags="", module="GAME")
            for name in ("UNIT1.PAS", "UNIT2.PAS")
        ]
        lasting: list[Path] = []
        out = precompile_batch(cast("ProjectConfig", cfg), entries, lasting=lasting)
        sandbox = Path(out[id(entries[0])]).parent
        assert sandbox in lasting
        assert sandbox.is_dir()
        cleanup_batch_obj_dirs(only=lasting)
        assert not sandbox.exists()


class TestInputFingerprint:
    def test_any_unit_edit_changes_every_entry_fingerprint(self, tmp_path: Path) -> None:
        cfg, unit = _project(tmp_path, _ne())
        other = unit.parent / "UNIT2.PAS"
        other.write_text("unit Unit2; interface implementation end.")
        before = entry_headers_fp(cast("ProjectConfig", cfg), unit, "")
        assert before == program_inputs_digest(unit) != ""
        other.write_text("unit Unit2; interface procedure P; implementation end.")
        assert entry_headers_fp(cast("ProjectConfig", cfg), unit, "") != before

    def test_a_function_overridden_to_delphi_fingerprints_its_program(self, tmp_path: Path) -> None:
        cfg, unit = _project(tmp_path, _ne())
        cfg.compiler_profile = "msvc-1.52"
        other = unit.parent / "UNIT2.PAS"
        other.write_text("unit Unit2; interface implementation end.")
        entry = SimpleNamespace(
            filepath="UNIT1.PAS", toolchain="delphi-1.0", cflags="", module="GAME", size=10
        )
        before = entry_fingerprint(cast("ProjectConfig", cfg), entry)
        assert before is not None
        assert before.headers_fp == program_inputs_digest(unit) != ""
        other.write_text("unit Unit2; interface procedure P; implementation end.")
        after = entry_fingerprint(cast("ProjectConfig", cfg), entry)
        assert after is not None
        assert after.headers_fp != before.headers_fp

    def test_unreadable_program_marks_the_entry_stale(self, tmp_path: Path) -> None:
        cfg, unit = _project(tmp_path, _ne())
        (unit.parent / "GAME.DPR").unlink()
        assert entry_headers_fp(cast("ProjectConfig", cfg), unit, "") == ""
