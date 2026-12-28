"""Tests for rebrew.compare.diff: run_diff branches and CLI main."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.cli import EXIT_ERROR, EXIT_MISMATCH


def _params(**overrides: object) -> SimpleNamespace:
    defaults: dict = {
        "seed_src": "int f(void) { return 0; }",
        "seed_c": Path("/tmp/f.c"),
        "cl": "cl.exe",
        "inc": [],
        "cflags": "/O2",
        "symbol": "_f",
        "msvc_env": {},
        "cc": None,
        "timeout": 30,
        "cfg": SimpleNamespace(metadata_dir=Path("/tmp/meta"), compile_timeout=30),
        "va_int": 0x1000,
        "target_bytes": b"\x55\x8b\xec\x5d\xc3",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _summary(**overrides: object) -> dict:
    s: dict = {
        "instructions": [],
        "summary": {"structural": 0, "total": 4, "exact": 4},
    }
    s.update(overrides)
    return s


def _patch_matcher(
    monkeypatch: pytest.MonkeyPatch,
    *,
    obj: bytes = b"\x55\x8b\xec\x5d\xc3",
    summary: dict | None = None,
    sim: object | None = None,
) -> None:
    import rebrew.matcher as matcher
    from rebrew.matcher import compiler

    def _build(*_a: object, **_k: object) -> object:
        return SimpleNamespace(ok=True, obj_bytes=obj, reloc_offsets=[], error_msg="")

    monkeypatch.setattr(compiler, "build_candidate_obj_only", _build)
    monkeypatch.setattr(
        matcher,
        "diff_functions",
        lambda *a, **k: summary if summary is not None else _summary(),
    )
    if sim is None:
        sim = SimpleNamespace(
            total_insns=4,
            exact=4,
            reloc_only=0,
            register_only=0,
            structural=0,
            mnemonic_match_ratio=1.0,
            structural_ratio=1.0,
            flag_sensitive=False,
        )
    monkeypatch.setattr(matcher, "structural_similarity", lambda *a, **k: sim)


def _call_run_diff(
    monkeypatch: pytest.MonkeyPatch,
    *,
    mismatches_only: bool = False,
    register_aware: bool = False,
    csv_output: bool = False,
    fix_blocker: bool = False,
    json_output: bool = False,
    summary: dict | None = None,
    obj: bytes = b"\x55\x8b\xec\x5d\xc3",
    sim: object | None = None,
) -> None:
    from rebrew.compare.diff import run_diff

    _patch_matcher(monkeypatch, obj=obj, summary=summary, sim=sim)
    run_diff(
        mismatches_only,
        register_aware,
        csv_output,
        fix_blocker,
        json_output,
        _params(),
    )


class TestRunDiff:
    @pytest.mark.parametrize("has_reloc", [False, True])
    def test_xtensa_diff_links_relocations_before_decoding(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, has_reloc: bool
    ) -> None:
        from rebrew.compare import coff_reloc
        from rebrew.compare.coff_reloc import CoffRelocRecord
        from rebrew.compare.diff import run_diff
        from rebrew.compiler import compile as compile_driver
        from rebrew.compiler import xtensa
        from rebrew.matcher import compiler

        target = b"\x89\x12"
        object_code = b"\x89\x02" if has_reloc else target
        va = 0x32001000
        bindings = {"callee": 0x32002000}
        records = [CoffRelocRecord(0, 20, "callee", "elf-xtensa")] if has_reloc else []
        monkeypatch.setattr(compiler, "docker_backed_profiles", lambda: {"xcc"})
        monkeypatch.setattr(
            compiler, "parse_obj_symbol_and_relocs", lambda *_: (object_code, {}, records)
        )

        def compile_to_obj(_cfg, _source, _flags, workdir, **_kwargs):
            obj = workdir / "cand.obj"
            obj.write_bytes(object_code)
            return obj, ""

        monkeypatch.setattr(compile_driver, "compile_to_obj", compile_to_obj)
        monkeypatch.setattr(coff_reloc, "build_name_to_va", lambda _: bindings)
        link_calls: list[int] = []

        def link(_cfg, obj, symbol, address, names, profile):
            assert obj.read_bytes() == object_code
            assert (symbol, address, names, profile) == ("probe", va, bindings, "xcc")
            link_calls.append(address)
            return target

        monkeypatch.setattr(xtensa, "link_xtensa_function", link)
        monkeypatch.setattr(
            xtensa,
            "disassemble_xtensa",
            lambda _cfg, code, address: [
                xtensa.XtensaInstruction(address, code, "s32i.n", "a8, a2, 4")
            ],
        )
        params = _params(
            target_bytes=target,
            symbol="probe",
            va_int=va,
            cfg=SimpleNamespace(arch="xtensa", compiler_profile="xcc", compile_timeout=30),
        )
        run_diff(False, False, False, False, True, params)

        report = json.loads(capsys.readouterr().out)
        assert report["summary"]["exact"] == 1
        assert link_calls == ([va] if has_reloc else [])

    def test_xtensa_json_similarity_uses_native_instruction_boundaries(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        from rebrew.compare.diff import run_diff
        from rebrew.compiler import xtensa
        from rebrew.matcher import compiler

        code = bytes.fromhex("3641001df0")
        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *args, **kwargs: SimpleNamespace(ok=True, obj_bytes=code, reloc_offsets=[]),
        )

        def disassemble(_cfg: object, raw: bytes, va: int) -> list[xtensa.XtensaInstruction]:
            return [
                xtensa.XtensaInstruction(va, raw[:3], "entry", "a1, 32"),
                xtensa.XtensaInstruction(va + 3, raw[3:], "retw.n", ""),
            ]

        monkeypatch.setattr(xtensa, "disassemble_xtensa", disassemble)
        params = _params(target_bytes=code, cfg=SimpleNamespace(arch="xtensa", compile_timeout=30))
        run_diff(False, False, False, False, True, params)

        report = json.loads(capsys.readouterr().out)
        assert report["summary"]["exact"] == 2
        assert report["structural_similarity"]["total_insns"] == 2
        assert report["structural_similarity"]["exact"] == 2

    def test_fix_blocker_keeps_a_blocker_while_unnamed_structural_rows_remain(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """``add`` against ``sub`` matches no blocker pattern but still mismatches."""
        from rebrew.compare.diff import run_diff
        from rebrew.matcher import compiler
        from rebrew.metadata.functions import get_entry

        seed = tmp_path / "f.c"
        write_source(
            seed,
            "/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "GAME.0x1000": {"kind": "FUNCTION", "blocker": "hand-written: needs inline asm"}
            },
            metadata_dir=tmp_path,
        )
        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(
                ok=True, obj_bytes=b"\x83\xe8\x01\xc3", reloc_offsets={}, typed_relocs=[]
            ),
        )
        params = _params(
            seed_c=seed,
            target_bytes=b"\x83\xc0\x01\xc3",
            cfg=SimpleNamespace(metadata_dir=tmp_path, root=tmp_path, compile_timeout=30),
        )
        with pytest.raises(typer.Exit) as exc:
            run_diff(False, False, False, True, True, params)
        assert exc.value.exit_code == EXIT_MISMATCH
        report = json.loads(capsys.readouterr().out)
        # add eax,1 vs sub eax,1: one structural row beside the shared ret.
        # ``structural > 0`` also passes counting both rows as structural.
        assert report["summary"] == {
            "exact": 1,
            "reloc": 0,
            "reg": 0,
            "structural": 1,
            "invalid": 0,
            "total": 2,
        }
        assert report["blocker"]["cleared"] is False
        assert get_entry(tmp_path, 0x1000, "GAME")["blocker"] == "hand-written: needs inline asm"

    def test_noop_relocation_does_not_hide_different_bytes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture,
    ) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord
        from rebrew.compare.diff import run_diff
        from rebrew.matcher import compiler

        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(
                ok=True,
                obj_bytes=b"\xb8\0\0\0\0\xc3",
                reloc_offsets={1: "_data"},
                typed_relocs=[CoffRelocRecord(1, 0, "_data")],
            ),
        )
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.build_name_to_va", lambda cfg: {"_data": 0x2000}
        )
        with pytest.raises(typer.Exit) as exc:
            run_diff(False, False, False, False, True, _params(target_bytes=b"\xb8\x01\0\0\0\xc3"))
        assert exc.value.exit_code == EXIT_MISMATCH
        report = json.loads(capsys.readouterr().out)
        assert report["summary"]["structural"] == 1
        assert report["summary"]["reloc"] == 0

    @pytest.mark.parametrize("output_format", ["human", "json", "csv"])
    @pytest.mark.parametrize(
        ("kind", "bound", "invalid", "iat"),
        [
            (0x14, -1, True, False),
            (0x14, 0x3000, True, False),
            (0x14, 0x2000, False, False),
            (0x14, None, False, False),
            (0x06, 0x3000, True, False),
            (0x06, 0x3000, False, True),
        ],
    )
    def test_diff_checks_native_operand_bindings(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture,
        output_format: str,
        kind: int,
        bound: int | None,
        invalid: bool,
        iat: bool,
    ) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord
        from rebrew.compare.diff import run_diff
        from rebrew.matcher import compiler

        opcode = b"\xe8" if kind == 0x14 else b"\xa1"
        value = 0x2000 - 0x1005 if kind == 0x14 else 0x2000
        target = opcode + value.to_bytes(4, "little") + b"\xc3"
        candidate = opcode + b"\0" * 4 + b"\xc3"
        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *a, **k: SimpleNamespace(
                ok=True,
                obj_bytes=candidate,
                reloc_offsets={1: "_callee"},
                typed_relocs=[CoffRelocRecord(1, kind, "_callee")],
            ),
        )
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.build_name_to_va",
            lambda cfg: {"unrelated": 0x4000} if bound is None else {"_callee": bound},
        )
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.build_iat_region",
            lambda cfg: frozenset({0x2000}) if iat else frozenset(),
        )
        writes = []

        def record_blocker(params, blockers, *args, **kwargs):
            writes.append(blockers)
            return {"written": True, "cleared": False}

        monkeypatch.setattr("rebrew.compare.diff._write_blocker", record_blocker)
        json_output = output_format == "json"
        csv_output = output_format == "csv"
        params = _params(
            target_bytes=target,
            cfg=SimpleNamespace(
                metadata_dir=Path("/tmp/meta"), compile_timeout=30, check_known_bindings=True
            ),
        )
        if invalid:
            with pytest.raises(typer.Exit) as exc:
                run_diff(True, False, csv_output, True, json_output, params)
            assert exc.value.exit_code == EXIT_MISMATCH
            assert writes == [["invalid relocation binding"]]
        else:
            run_diff(True, False, csv_output, False, json_output, params)
        output = capsys.readouterr()
        if json_output:
            report = json.loads(output.out)
            assert bool(report["summary"]["invalid"]) is invalid
            assert bool("invalid relocation binding" in report.get("blockers", [])) is invalid
            if invalid:
                assert report["structural_similarity"]["flag_sensitive"] is False
        elif csv_output and invalid:
            assert "XX" in output.out
        elif invalid:
            assert "XX" in output.err

    @pytest.mark.parametrize("candidate_size", [3, 8, 100])
    def test_json_reports_unclipped_candidate_size(
        self,
        candidate_size: int,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture,
    ) -> None:
        from rebrew.compare.diff import run_diff

        _patch_matcher(
            monkeypatch,
            obj=b"\x90" * candidate_size,
            summary=_summary(target_size=8, candidate_size=min(candidate_size, 8)),
        )
        run_diff(False, False, False, False, True, _params(target_bytes=b"\x90" * 8))

        report = json.loads(capsys.readouterr().out)
        assert report["target_size"] == 8
        assert report["candidate_size"] == candidate_size
        assert report["candidate_instructions"] == candidate_size
        assert report["target_instructions"] == 8
        assert report["aligned_pairs"] == min(8, candidate_size)
        pairs = min(8, candidate_size)
        total = 8 + candidate_size
        # Floored unit-interval (6dp), matching align_texts.
        assert report["similarity"] == (2_000_000 * pairs // total) / 1_000_000
        # Byte-weighted percent: every nop pairs at L0, one byte per side.
        assert report["graded_similarity"] == (200_000_000 * pairs // total) / 1_000_000
        assert report["graded"]["level_pairs"] == [pairs, 0, 0, 0]

    def test_human_report_uses_unclipped_candidate_size(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        from rebrew.compare.diff import run_diff

        _patch_matcher(
            monkeypatch,
            obj=b"\x90" * 100,
            summary=_summary(target_size=8, candidate_size=8),
        )
        run_diff(False, False, False, False, False, _params(target_bytes=b"\x90" * 8))

        assert "Target 8 B, candidate 100 B" in capsys.readouterr().err

    def test_build_failure_exits_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        from rebrew.compare.diff import run_diff
        from rebrew.matcher import compiler

        # run_diff resolves the seam as rebrew.matcher.compiler.* (see
        # _patch_matcher); patching rebrew.matcher.build_candidate_obj_only
        # let the real compiler run, so this exercised "no cl.exe" instead.
        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *a, **kw: SimpleNamespace(ok=False, obj_bytes=None, error_msg="cl crashed"),
        )
        with pytest.raises(typer.Exit) as exc:
            run_diff(False, False, False, False, False, _params())
        assert exc.value.exit_code == EXIT_ERROR
        assert getattr(exc.value, "message", None) == "Build failed: cl crashed"
        assert "Build failed: cl crashed" in capsys.readouterr().err

    def test_obj_truncated_to_target(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: dict = {}

        import rebrew.matcher as matcher
        from rebrew.compare.diff import run_diff
        from rebrew.matcher import compiler

        def _diff(target, obj, relocs, **kw):
            seen["obj_len"] = len(obj)
            return _summary()

        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *a, **kw: SimpleNamespace(
                ok=True, obj_bytes=b"\x00" * 100, reloc_offsets=[], error_msg=""
            ),
        )
        monkeypatch.setattr(matcher, "diff_functions", _diff)
        monkeypatch.setattr(
            matcher,
            "structural_similarity",
            lambda *a, **k: SimpleNamespace(
                total_insns=0,
                exact=0,
                reloc_only=0,
                register_only=0,
                structural=0,
                mnemonic_match_ratio=0.0,
                structural_ratio=0.0,
                flag_sensitive=False,
            ),
        )
        run_diff(False, False, False, False, False, _params(target_bytes=b"\x00" * 8))
        assert seen["obj_len"] == 8

    def test_json_output_with_blockers(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        summary = _summary(
            instructions=[
                {
                    "match": "RR",
                    "target": {"disasm": "mov eax, ebx"},
                    "candidate": {"disasm": "mov eax, ecx"},
                }
            ]
        )
        _call_run_diff(monkeypatch, json_output=True, summary=summary)
        out = json.loads(capsys.readouterr().out)
        assert out["blockers"] == ["register allocation"]
        assert "structural_similarity" in out

    def test_run_diff_passes_reloc_widths_from_typed_relocs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: dict = {}

        import rebrew.matcher as matcher
        from rebrew.compare.diff import run_diff
        from rebrew.matcher import compiler

        def _diff(*_a: object, **kw: object) -> dict:
            seen["diff_widths"] = kw.get("reloc_widths")
            return _summary()

        def _sim(*_a: object, **kw: object) -> object:
            seen["sim_widths"] = kw.get("reloc_widths")
            return SimpleNamespace(
                total_insns=0,
                exact=0,
                reloc_only=0,
                register_only=0,
                structural=0,
                mnemonic_match_ratio=0.0,
                structural_ratio=0.0,
                flag_sensitive=False,
            )

        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *a, **kw: SimpleNamespace(
                ok=True,
                obj_bytes=b"\x55\x8b\xec\x5d\xc3",
                reloc_offsets=[],
                typed_relocs=[SimpleNamespace(offset=3, width=2)],
                error_msg="",
            ),
        )
        monkeypatch.setattr(matcher, "diff_functions", _diff)
        monkeypatch.setattr(matcher, "structural_similarity", _sim)
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_name_to_va", lambda _cfg: {})
        monkeypatch.setattr("rebrew.compare.coff_reloc.build_iat_region", lambda _cfg: frozenset())
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.smart_reloc_compare",
            lambda *a, **k: (True, 0, 0, [3], []),
        )
        monkeypatch.setattr(
            "rebrew.compare.coff_reloc.relocation_binding_evidence", lambda *a, **k: []
        )
        run_diff(False, False, False, False, False, _params())
        assert seen["diff_widths"] == {3: 2}
        assert seen["sim_widths"] == {3: 2}

    def test_json_missing_tail_summary(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """A short candidate (target-only rows) gains a missing_tail summary:
        the not-yet-decompiled instruction count + first/last target insn."""
        summary = _summary(
            instructions=[
                {
                    "match": "==",
                    "target": {"disasm": "mov eax, 1"},
                    "candidate": {"disasm": "mov eax, 1"},
                },
                {"match": "**", "target": {"disasm": "call 0xcf26"}, "candidate": None},
                {"match": "**", "target": {"disasm": "ret"}, "candidate": None},
            ]
        )
        _call_run_diff(monkeypatch, json_output=True, summary=summary)
        out = json.loads(capsys.readouterr().out)
        assert out["missing_tail"] == {
            "count": 2,
            "first": "call 0xcf26",
            "last": "ret",
        }

    def test_missing_tail_names_the_whole_instruction(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """Rich reads ``[rdi + 4]`` as a style: the operand was gone from the sentence."""
        summary = _summary(
            instructions=[
                {
                    "match": "**",
                    "target": {"disasm": "mov eax, dword ptr [rdi + 4]"},
                    "candidate": None,
                }
            ]
        )
        _call_run_diff(monkeypatch, summary=summary)
        shown = " ".join(capsys.readouterr().err.split())
        assert "1 target instruction has no counterpart in the build, first:" in shown
        assert "first: mov eax, dword ptr [rdi + 4]" in shown

    def test_a_short_build_names_both_lengths(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        """One built ``ret`` is no recovered byte of the target."""
        missing = {"match": "**", "target": {"disasm": "ret"}, "candidate": None}
        _call_run_diff(
            monkeypatch,
            obj=b"\xc3",
            summary=_summary(instructions=[missing, missing]),
        )
        shown = " ".join(capsys.readouterr().err.split())
        assert "Built 1 B, target 5 B. 2 target instructions have no counterpart" in shown
        assert "covers" not in shown and "decompiled" not in shown

    def test_missing_tail_absent_when_no_gap(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        summary = _summary(
            instructions=[
                {
                    "match": "==",
                    "target": {"disasm": "mov eax, 1"},
                    "candidate": {"disasm": "mov eax, 1"},
                }
            ]
        )
        _call_run_diff(monkeypatch, json_output=True, summary=summary)
        out = json.loads(capsys.readouterr().out)
        assert "missing_tail" not in out

    def test_csv_output(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
    ) -> None:
        summary = _summary(
            instructions=[
                {
                    "index": 0,
                    "match": "**",
                    "target": {"bytes": "55", "disasm": "push ebp"},
                    "candidate": {"bytes": "90", "disasm": "nop"},
                },
                {
                    "index": 1,
                    "match": "==",
                    "target": {"bytes": "c3", "disasm": "ret"},
                    "candidate": {"bytes": "c3", "disasm": "ret"},
                },
            ]
        )
        _call_run_diff(monkeypatch, csv_output=True, mismatches_only=True, summary=summary)
        out = capsys.readouterr().out
        lines = out.strip().splitlines()
        assert lines[0].startswith("Index,Match")
        assert len(lines) == 2  # header + only the ** row
        assert "push ebp" in lines[1]

    def test_terminal_output_with_blockers(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        summary = _summary(
            instructions=[
                {
                    "match": "**",
                    "target": {"disasm": "jg short loc"},
                    "candidate": {"disasm": "jl short loc"},
                }
            ]
        )
        _call_run_diff(monkeypatch, summary=summary)  # must not raise
        captured = capsys.readouterr()
        output = captured.out + captured.err
        assert "Auto-classified blockers:" in output
        assert "jump condition swap" in output

    def test_fix_blocker_writes_metadata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compare.diff import run_diff
        from rebrew.metadata.functions import get_entry

        meta_dir = tmp_path
        seed = tmp_path / "f.c"
        write_source(
            seed,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=meta_dir,
        )
        p = _params(seed_c=seed, cfg=SimpleNamespace(metadata_dir=meta_dir, compile_timeout=30))
        summary = _summary(
            instructions=[
                {
                    "match": "RR",
                    "target": {"disasm": "mov eax, ebx"},
                    "candidate": {"disasm": "mov eax, ecx"},
                }
            ]
        )
        _patch_matcher(monkeypatch, summary=summary, obj=b"\x90\x8b\xec\x5d\xc3")
        run_diff(False, False, False, True, False, p)
        entry = get_entry(meta_dir, 0x1000, "SERVER")
        assert entry.get("blocker") == "register allocation"
        # Default target ``55 8b ec 5d c3`` vs obj ``90 8b ec 5d c3``: one
        # leading-byte mismatch. ``blocker_delta > 0`` also passes a delta
        # that counted the whole five-byte body.
        assert entry.get("blocker_delta") == 1

    def test_fix_blocker_delta_counts_length_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``blocker_delta`` prices the pre-clipping length gap, not just bytes.

        ``run_diff`` clips the candidate to the target length before calling
        ``_write_blocker`` and passes the full object size separately, so the
        word-XOR mismatch count over the overlap must be added to
        ``abs(len(target) - obj_size)``.  The end-to-end cases above use
        equal-length buffers, where swapping ``obj_size`` for the clipped
        length is invisible; a longer candidate would then undercount the
        stored delta.  Pin the delta against a scalar walk in both length
        directions (exact integer contract: the value is persisted).
        """
        import random

        from rebrew.compare.diff import _write_blocker

        meta_dir = tmp_path
        seed = tmp_path / "f.c"
        write_source(
            seed,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=meta_dir,
        )
        rng = random.Random(11)
        cases: list[tuple[bytes, bytes]] = [
            (b"\x55\x8b\xec\x5d\xc3", b"\x90\x8b\xec\x5d\xc3\xc3\xc3"),  # longer obj
            (b"\x55\x8b\xec\x5d\xc3", b"\x90\x8b\xec\x5d"),  # shorter obj
            (b"\x55\x8b\xec\x5d\xc3", b"\x55\x8b\xec\x5d\xc3"),  # identical, delta 0
            (b"", b"\x90\x90\x90"),  # empty target, clipped to nothing
            (b"\x55\x8b", b""),  # empty candidate
            (rng.randbytes(300), rng.randbytes(200)),
            (rng.randbytes(300), rng.randbytes(400)),
        ]
        for target, obj in cases:
            clipped = obj[: len(target)] if len(obj) > len(target) else obj
            want = sum(a != b for a, b in zip(target, clipped, strict=False)) + abs(
                len(target) - len(obj)
            )
            p = _params(
                seed_c=seed,
                target_bytes=target,
                cfg=SimpleNamespace(metadata_dir=meta_dir, root=meta_dir),
            )
            out = _write_blocker(
                p,
                ["register allocation"],
                clipped,
                True,
                True,
                obj_size=len(obj),
                structural=False,
            )
            assert out["delta"] == want, (len(target), len(obj))
            # Planted fault: dropping the length term must fail the compare.
            if len(target) != len(obj):
                assert out["delta"] != sum(a != b for a, b in zip(target, clipped, strict=False))

    def test_fix_blocker_clears_when_no_blockers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compare.diff import run_diff
        from rebrew.metadata.functions import get_entry, update_field

        meta_dir = tmp_path
        seed = tmp_path / "f.c"
        write_source(
            seed,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=meta_dir,
        )
        update_field(meta_dir, 0x1000, "blocker", "old blocker", "SERVER")
        update_field(meta_dir, 0x1000, "blocker_delta", 7, "SERVER")
        p = _params(seed_c=seed, cfg=SimpleNamespace(metadata_dir=meta_dir, compile_timeout=30))
        _patch_matcher(monkeypatch, summary=_summary())
        run_diff(False, False, False, True, False, p)
        entry = get_entry(meta_dir, 0x1000, "SERVER")
        assert entry.get("blocker", "") == ""
        assert entry.get("blocker_delta") is None

    def test_fix_blocker_dry_run_does_not_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
    ) -> None:
        """--fix-blocker --dry-run must preview without touching metadata."""
        from rebrew.compare.diff import run_diff
        from rebrew.metadata.functions import get_entry

        meta_dir = tmp_path
        seed = tmp_path / "f.c"
        write_source(
            seed,
            "/* ADDRESS: SERVER 0x1000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
            metadata_dir=meta_dir,
        )
        p = _params(seed_c=seed, cfg=SimpleNamespace(metadata_dir=meta_dir, compile_timeout=30))
        summary = _summary(
            instructions=[
                {
                    "match": "RR",
                    "target": {"disasm": "mov eax, ebx"},
                    "candidate": {"disasm": "mov eax, ecx"},
                }
            ]
        )
        _patch_matcher(monkeypatch, summary=summary, obj=b"\x90\x8b\xec\x5d\xc3")
        run_diff(False, False, False, True, False, p, dry_run=True)
        # Blockers were classified but nothing was written.
        entry = get_entry(meta_dir, 0x1000, "SERVER")
        assert not entry.get("blocker")
        assert entry.get("blocker_delta") is None
        # The preview is future-tense and names the blocker.
        captured = capsys.readouterr()
        assert "Dry run: would set BLOCKER" in captured.out + captured.err
        assert "register allocation" in captured.out + captured.err

    def test_structural_diffs_exit_mismatch(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        summary = _summary(summary={"structural": 2, "total": 4, "exact": 2})
        with pytest.raises(typer.Exit) as exc:
            _call_run_diff(monkeypatch, summary=summary)
        assert exc.value.exit_code == EXIT_MISMATCH
        # The exit must come from the structural count, not an early error:
        # the human summary line naming 2 structural differences is printed first.
        captured = capsys.readouterr()
        assert "2 structural differences" in captured.out + captured.err

    def test_clean_diff_no_exit(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _call_run_diff(monkeypatch, summary=_summary())  # no structural → no exit
        captured = capsys.readouterr()
        output = captured.out + captured.err
        # A perfect diff must not classify blockers or report structural loss.
        assert "Auto-classified blockers" not in output
        assert "Structural similarity" not in output
        assert output.endswith("\n4 exact matches\n")


class TestDiffCli:
    @pytest.mark.parametrize("json_output", [False, True])
    def test_dry_run_requires_a_metadata_write_before_loading_or_compiling(
        self, monkeypatch: pytest.MonkeyPatch, json_output: bool
    ) -> None:
        from rebrew.app.main import app

        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError("Invalid dry-run must stop before config loading or compilation")

        monkeypatch.setattr("rebrew.compare.diff.require_config", refuse)
        monkeypatch.setattr("rebrew.compare.diff.run_diff", refuse)
        args = ["f.c", "--dry-run"] + (["--json"] if json_output else [])
        result = CliRunner().invoke(app, ["diff", *args])
        assert result.exit_code == EXIT_ERROR, result.output
        if json_output:
            assert cli_payload(result) == {
                "error": "--dry-run requires --fix-blocker",
                "code": EXIT_ERROR,
            }
        else:
            assert "--dry-run requires --fix-blocker" in result.output

    def test_direct_callback_omitted_flags_keep_their_boolean_defaults(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compare.diff import main

        monkeypatch.setattr(
            "rebrew.compare.diff.require_config", lambda **kwargs: SimpleNamespace()
        )
        monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, source: Path(source))
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_build_params", lambda *a, **kw: _params()
        )
        seen: list[tuple[bool, bool]] = []
        monkeypatch.setattr(
            "rebrew.compare.diff.run_diff",
            lambda mm, rr, csv, fix, js, params, **kw: seen.append((fix, kw["dry_run"])),
        )
        main(
            seed_c="f.c",
            mismatches_only=False,
            register_aware=False,
            fmt="terminal",
            ignore_lint=False,
            watch=False,
            json_output=False,
            target=None,
        )
        assert seen == [(False, False)]

    def test_fix_blocker_preview_is_forwarded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.app.main import app

        monkeypatch.setattr(
            "rebrew.compare.diff.require_config", lambda **kwargs: SimpleNamespace()
        )
        monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, source: Path(source))
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_build_params", lambda *a, **kw: _params()
        )
        seen: list[tuple[bool, bool]] = []
        monkeypatch.setattr(
            "rebrew.compare.diff.run_diff",
            lambda mm, rr, csv, fix, js, params, **kw: seen.append((fix, kw["dry_run"])),
        )
        result = CliRunner().invoke(app, ["diff", "f.c", "--fix-blocker", "--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        assert seen == [(True, True)]

    def test_invalid_format_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compare.diff import app

        monkeypatch.setattr("rebrew.compare.diff.require_config", lambda **kw: SimpleNamespace())
        result = CliRunner().invoke(app, ["--format", "xml", "f.c"])
        assert result.exit_code == 2
        message = " ".join(result.output.split())
        assert "--format" in message and "xml" in message
        assert "not one of" in message
        assert "terminal" in message and "csv" in message

    def test_csv_and_json_are_mutually_exclusive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two machine formats, no precedence: refuse instead of dropping one.

        Silently emitting JSON for `--format csv --json` fed a .csv consumer
        a document it cannot parse, and the exit code said the diff succeeded.
        """
        from rebrew.compare.diff import app

        monkeypatch.setattr("rebrew.compare.diff.require_config", lambda **kw: SimpleNamespace())
        for args in (["--format", "csv", "--json", "f.c"], ["--json", "--format", "csv", "f.c"]):
            result = CliRunner().invoke(app, args)
            assert result.exit_code == EXIT_ERROR, args
            assert cli_payload(result) == {
                "error": "--format csv and --json select different output formats; pass one.",
                "code": EXIT_ERROR,
            }

    def test_dispatch_to_run_diff(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compare.diff import app

        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.compare.diff.require_config", lambda **kw: cfg)
        seen: dict = {}
        monkeypatch.setattr(
            "rebrew.matching.sweep.resolve_build_params",
            lambda *a, **k: _params(),
        )

        def _run_diff(mm, rr, csv, fix, json_out, p, **kwargs):
            seen.update(mm=mm, csv=csv)

        monkeypatch.setattr("rebrew.compare.diff.run_diff", _run_diff)
        result = CliRunner().invoke(app, ["--mismatches-only", "--format", "csv", "f.c"])
        assert result.exit_code == 0
        assert seen["mm"] is True
        assert seen["csv"] is True

    def test_watch_enters_watch_mode_and_retests(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compare.diff import app

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.compare.diff.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, source: Path(source))
        monkeypatch.setattr("rebrew.matching.sweep.resolve_build_params", lambda *a, **k: _params())

        seen: dict = {}

        def _run_diff(mm, rr, csv, fix, json_out, p, **kwargs):
            seen.update(csv=csv, json_out=json_out)

        monkeypatch.setattr("rebrew.compare.diff.run_diff", _run_diff)
        captured: dict = {}
        monkeypatch.setattr(
            "rebrew.utils.watch_files",
            lambda paths, retest: captured.update(paths=paths, retest=retest),
        )
        result = CliRunner().invoke(app, ["--watch", "f.c"])
        assert result.exit_code == 0
        # First invocation must enter watch mode, not run the diff itself.
        assert seen == {}
        (watched,) = captured["paths"]
        assert watched == _params().seed_c.resolve()
        # Re-invoking the retest re-enters main() with watch=False.
        captured["retest"]()
        assert seen["json_out"] is False
        assert seen["csv"] is False

    def test_watch_va_reentry_keeps_va_targeting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Watch re-entry from a bare-VA positional must keep VA targeting.

        Previously the retest re-entered main() with the resolved path, so a
        multi-function file lost the VA and fell back to its first annotation.
        """
        from rebrew.compare.diff import app

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.compare.diff.require_config", lambda **kw: cfg)
        # resolve_source_arg is imported inside main() from rebrew.cli.
        monkeypatch.setattr("rebrew.cli.resolve_source_arg", lambda cfg, arg: "src/dir/f.c")

        va_calls: list[str | None] = []

        def _resolve_build_params(
            cfg, seed_c, cl, inc, cflags, symbol, target_va, target_size, ignore_lint, json_output
        ):
            va_calls.append(target_va)
            return _params()

        monkeypatch.setattr("rebrew.matching.sweep.resolve_build_params", _resolve_build_params)
        monkeypatch.setattr("rebrew.compare.diff.run_diff", lambda *a, **k: None)
        captured: dict = {}
        monkeypatch.setattr(
            "rebrew.utils.watch_files",
            lambda paths, retest: captured.update(paths=paths, retest=retest),
        )
        result = CliRunner().invoke(app, ["--watch", "0x1000"])
        assert result.exit_code == 0
        assert va_calls == ["0x1000"]  # first pass targets the VA
        captured["retest"]()  # watch re-entry must target the VA too
        assert va_calls == ["0x1000", "0x1000"]


class TestMissingGlobalHints:
    def test_detects_zero_operand(self) -> None:
        from rebrew.compare.diff import _missing_global_hints

        rows = [
            {
                "target": {"disasm": "mov eax, dword ptr [0x10034640]"},
                "candidate": {"disasm": "mov eax, dword ptr [0]"},
            },
            {"target": {"disasm": "push ebp"}, "candidate": {"disasm": "push ebp"}},
        ]
        hints = _missing_global_hints(rows)
        assert len(hints) == 1
        assert hints[0]["candidate"] == "mov eax, dword ptr [0]"
        assert "0x10034640" in hints[0]["target"]

    def test_dedupes_and_ignores_clean(self) -> None:
        from rebrew.compare.diff import _missing_global_hints

        rows = [
            {"target": {"disasm": "a"}, "candidate": {"disasm": "mov ecx, dword ptr [0]"}},
            {"target": {"disasm": "b"}, "candidate": {"disasm": "mov ecx, dword ptr [0]"}},
            {"target": {"disasm": "c"}, "candidate": {"disasm": "xor eax, eax"}},
        ]
        hints = _missing_global_hints(rows)
        assert len(hints) == 1  # deduped
        assert "xor eax, eax" not in [h["candidate"] for h in hints]


class TestResolveGlobalNames:
    def test_rewrites_known_addresses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compare.diff import _resolve_global_names

        cfg = SimpleNamespace(
            metadata_dir=Path("/tmp/meta"),
            reversed_dir=Path("/tmp/src"),
            module="SERVER",
            source_ext=".c",
            target_name="SERVER",
        )
        rows = [
            {
                "target": {"disasm": "mov eax, dword ptr [0x10027078]"},
                "candidate": {"disasm": "mov eax, dword ptr [0]"},
            }
        ]
        # build_name_to_va needs a real data scan; patch the map builder.
        # monkeypatch restores it: a bare assignment leaked the fake map
        # into every later test in the worker.
        import rebrew.compare.diff as diff_mod

        monkeypatch.setattr(
            diff_mod, "_global_name_map", lambda cfg: {0x10027078: "g_log_level_table"}
        )
        _resolve_global_names(rows, cfg)
        assert rows[0]["target"]["disasm"] == "mov eax, dword ptr [g_log_level_table]"
        assert rows[0]["candidate"]["disasm"] == "mov eax, dword ptr [0]"


class TestFixBlockerTargetsDiffedVa:
    def test_multi_marker_seed_writes_only_the_diffed_va(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The diffed VA is authoritative: taking `annos[0].va` wrote the
        blocker onto the seed file's first function when a later VA was diffed."""
        from rebrew.compare.diff import run_diff
        from rebrew.metadata.functions import get_entry

        meta_dir = tmp_path
        seed = tmp_path / "f.c"
        write_source(
            seed,
            "/* ADDRESS: SERVER 0x1000 */\nint f1(void) { return 0; }\n/* ADDRESS: SERVER 0x2000 */\nint f2(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "FUNCTION"},
                "SERVER.0x2000": {"kind": "FUNCTION"},
            },
            metadata_dir=meta_dir,
        )
        p = _params(
            seed_c=seed,
            va_int=0x2000,
            cfg=SimpleNamespace(metadata_dir=meta_dir, compile_timeout=30),
        )
        summary = _summary(
            instructions=[
                {
                    "match": "RR",
                    "target": {"disasm": "mov eax, ebx"},
                    "candidate": {"disasm": "mov eax, ecx"},
                }
            ]
        )
        _patch_matcher(monkeypatch, summary=summary, obj=b"\x90\x8b\xec\x5d\xc3")
        run_diff(False, False, False, True, False, p)
        # Membership also passes a prefixed/suffixed label; the auto-classifier
        # writes the bare category for an RR-only summary.
        assert get_entry(meta_dir, 0x2000, "SERVER").get("blocker") == "register allocation"
        assert get_entry(meta_dir, 0x1000, "SERVER").get("blocker", "") == ""
