"""Unit tests for ``rebrew sync-twins``, ``rebrew sig-build``, and ``rebrew sig-scan``."""

from __future__ import annotations

import json
import struct
import types
from io import StringIO
lazy from pathlib import Path

from rich.console import Console
from rich.style import Style
from typer.testing import CliRunner
lazy import pytest

from rebrew.metadata.functions import load_metadata, update_statuses_batch
from rebrew.status_style import STATUS_COLORS
from rebrew.twins import (
    BinaryFunction,
    find_twins,
    normalize_function_bytes,
    normalized_hash,
    sig_build_app,
    sig_scan_app,
    sync_twins_app,
)


def _thumb_bl(imm: int) -> bytes:
    """Encode a 32-bit Thumb-2 BL instruction with two 11-bit immediate halves (simplified)."""
    hi = 0xF000 | ((imm >> 12) & 0x07FF)
    lo = 0xF800 | ((imm >> 1) & 0x07FF)
    return struct.pack("<HH", hi, lo)


def _thumb_bw(imm: int) -> bytes:
    """Encode a 32-bit Thumb-2 unconditional B.W instruction."""
    hi = 0xF000 | ((imm >> 12) & 0x07FF)
    lo = 0x9000 | ((imm >> 1) & 0x07FF)
    return struct.pack("<HH", hi, lo)


class TestRelocationNormalizer:
    def test_thumb2_bl_bw_and_literal_pool_normalize_identically(self) -> None:
        # push {r3, lr}; ldr r0, [pc, #8]; bl <target>; pop {r3, pc}; b.w <tail>; .word <addr>
        # Offsets: 0: push (2B), 2: ldr r0,[pc,#8] -> base=(2+4)&~3=4, pool=4+8=12 (2B),
        #          4: bl (4B), 8: b.w (4B), 12: literal pool word (4B)
        push_r3_lr = struct.pack("<H", 0xB508)
        ldr_r0_pc8 = struct.pack("<H", 0x4802)  # imm8=2 -> +8 from aligned(2+4)=4 => offset 12
        fn_a = (
            push_r3_lr
            + ldr_r0_pc8
            + _thumb_bl(0x100)
            + _thumb_bw(0x200)
            + struct.pack("<I", 0x20001000)
        )
        fn_b = (
            push_r3_lr
            + ldr_r0_pc8
            + _thumb_bl(0x450)
            + _thumb_bw(0x780)
            + struct.pack("<I", 0x2000ABCD)
        )

        assert fn_a != fn_b
        assert normalize_function_bytes(fn_a, "arm32-thumb") == normalize_function_bytes(
            fn_b, "arm32-thumb"
        )
        assert normalized_hash(fn_a, "arm32-thumb") == normalized_hash(fn_b, "arm32-thumb")

    def test_arm32_bl_and_literal_pool_normalize_identically(self) -> None:
        # ldr r0, [pc, #4] (pool at 0+8+4=12); bl <off>; bx lr; .word <addr>
        ldr_r0 = struct.pack("<I", 0xE59F0004)
        bx_lr = struct.pack("<I", 0xE12FFF1E)
        fn_a = ldr_r0 + struct.pack("<I", 0xEB000010) + bx_lr + struct.pack("<I", 0x08001111)
        fn_b = ldr_r0 + struct.pack("<I", 0xEB000234) + bx_lr + struct.pack("<I", 0x08009999)

        assert fn_a != fn_b
        assert normalize_function_bytes(fn_a, "arm32") == normalize_function_bytes(fn_b, "arm32")

    def test_x86_call_and_jmp_rel32_normalize_identically(self) -> None:
        # push ebp; mov ebp, esp; call rel32; pop ebp; jmp rel32
        prologue = b"\x55\x89\xe5"
        epilogue = b"\x5d"
        fn_a = (
            prologue
            + b"\xe8"
            + struct.pack("<i", 0x1234)
            + epilogue
            + b"\xe9"
            + struct.pack("<i", -0x40)
        )
        fn_b = (
            prologue
            + b"\xe8"
            + struct.pack("<i", 0x5678)
            + epilogue
            + b"\xe9"
            + struct.pack("<i", -0x90)
        )

        assert fn_a != fn_b
        norm_a = normalize_function_bytes(fn_a, "x86")
        norm_b = normalize_function_bytes(fn_b, "x86")
        assert norm_a == norm_b
        # Non-relocated prologue bytes stay intact.
        assert norm_a[:3] == prologue


class TestTwinMatching:
    def test_finds_exact_and_reloc_1to1_twins_and_skips_ambiguous(self) -> None:
        exact_code = bytes(range(16))
        push_r3_lr = struct.pack("<H", 0xB508)
        pop_r3_pc = struct.pack("<H", 0xBD08)
        nop = struct.pack("<H", 0xBF00)
        reloc_a = push_r3_lr + _thumb_bl(0x100) + nop + nop + pop_r3_pc + nop
        reloc_b = push_r3_lr + _thumb_bl(0x900) + nop + nop + pop_r3_pc + nop
        dup_code = b"\x00\xbf" * 8

        from_funcs = [
            BinaryFunction(
                va=0x1000,
                size=16,
                name="exact_fn",
                raw_bytes=exact_code,
                status="EXACT",
                file="src/a.c",
            ),
            BinaryFunction(
                va=0x1020,
                size=len(reloc_a),
                name="reloc_fn",
                raw_bytes=reloc_a,
                status="RELOC",
                file="src/b.c",
            ),
            BinaryFunction(va=0x1040, size=16, name="dup_fn", raw_bytes=dup_code, status="EXACT"),
            BinaryFunction(
                va=0x1060, size=4, name="too_small", raw_bytes=b"\x70\x47\x00\xbf", status="EXACT"
            ),
        ]
        to_funcs = [
            BinaryFunction(va=0x2000, size=16, name="fcn_2000", raw_bytes=exact_code),
            BinaryFunction(va=0x2020, size=len(reloc_b), name="fcn_2020", raw_bytes=reloc_b),
            # Two identical copies in targetB -> ambiguous, must NOT match 1:1.
            BinaryFunction(va=0x2040, size=16, name="fcn_2040", raw_bytes=dup_code),
            BinaryFunction(va=0x2060, size=16, name="fcn_2060", raw_bytes=dup_code),
            BinaryFunction(va=0x2080, size=4, name="fcn_2080", raw_bytes=b"\x70\x47\x00\xbf"),
        ]

        twins = find_twins(from_funcs, to_funcs, arch="arm32-thumb", min_size=12)
        assert [(t.from_va, t.to_va, t.name, t.match_kind) for t in twins] == [
            (0x1000, 0x2000, "exact_fn", "EXACT"),
            (0x1020, 0x2020, "reloc_fn", "RELOC"),
        ]


class TestCliSyncTwinsAndSigPack:
    def test_sync_twins_cli_json_dry_run_and_apply_non_clobber(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code_a = bytes(range(16))
        code_b = bytes(range(16, 32))
        cfg_from = types.SimpleNamespace(metadata_dir=tmp_path, module="MCU", arch="arm32-thumb")
        cfg_to = types.SimpleNamespace(metadata_dir=tmp_path, module="EBOARD", arch="arm32-thumb")

        # Pre-seed an existing matched row at EBOARD 0x2000 that must NOT be clobbered.
        update_statuses_batch(
            tmp_path,
            [
                {
                    "module": "EBOARD",
                    "va": 0x2000,
                    "new_status": "EXACT",
                    "updated_by": "match",
                    "fields": {"size": 16},
                    "identity": {"name": "keep_me", "kind": "FUNCTION", "file": "src/keep.c"},
                }
            ],
        )

        monkeypatch.setattr(
            "rebrew.twins.require_config",
            lambda target=None, **_kw: cfg_from if target == "mainboard" else cfg_to,
        )
        monkeypatch.setattr(
            "rebrew.twins.load_binary_functions",
            lambda cfg, verified_only=False: (
                [
                    BinaryFunction(
                        va=0x1000,
                        size=16,
                        name="fn_existing",
                        raw_bytes=code_a,
                        status="EXACT",
                        file="src/a.c",
                    ),
                    BinaryFunction(
                        va=0x1020,
                        size=16,
                        name="fn_new",
                        raw_bytes=code_b,
                        status="EXACT",
                        file="src/b.c",
                    ),
                ]
                if cfg.module == "MCU"
                else [
                    BinaryFunction(va=0x2000, size=16, name="fcn_2000", raw_bytes=code_a),
                    BinaryFunction(va=0x2020, size=16, name="fcn_2020", raw_bytes=code_b),
                ]
            ),
        )

        runner = CliRunner()
        res_dry = runner.invoke(
            sync_twins_app, ["--from", "mainboard", "--to", "eboard", "--dry-run", "--json"]
        )
        assert res_dry.exit_code == 0, res_dry.output
        dry = json.loads(res_dry.output)
        assert dry["twins"] == 2
        assert dry["applied"] == 0
        assert dry["dry_run"] is True

        res_apply = runner.invoke(
            sync_twins_app, ["--from", "mainboard", "--to", "eboard", "--apply", "--json"]
        )
        assert res_apply.exit_code == 0, res_apply.output
        applied = json.loads(res_apply.output)
        assert applied["applied"] == 1
        assert applied["skipped_existing"] == 1

        meta = load_metadata(tmp_path, deepcopy=False)
        assert meta[("EBOARD", 0x2000)]["name"] == "keep_me"
        assert meta[("EBOARD", 0x2000)]["file"] == "src/keep.c"
        assert meta[("EBOARD", 0x2020)]["name"] == "fn_new"
        assert meta[("EBOARD", 0x2020)]["status"] == "EXACT"

    def test_table_colors_the_match_like_every_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        code = bytes(range(16))
        monkeypatch.setattr(
            "rebrew.twins.require_config",
            lambda target=None, **_kw: types.SimpleNamespace(
                metadata_dir=tmp_path, module=target, arch="arm32-thumb"
            ),
        )
        monkeypatch.setattr(
            "rebrew.twins.load_binary_functions",
            lambda cfg, verified_only=False: [
                BinaryFunction(va=0x1000, size=16, name="fn", raw_bytes=code, status="EXACT")
            ],
        )
        output = StringIO()
        monkeypatch.setattr(
            "rebrew.twins.console",
            Console(
                file=output,
                force_terminal=True,
                color_system="truecolor",
                no_color=False,
                width=100,
            ),
        )
        result = CliRunner().invoke(sync_twins_app, ["--from", "A", "--to", "B"])
        assert result.exit_code == 0, result.output
        styled = Style.parse(STATUS_COLORS["EXACT"]).render("EXACT")
        assert styled in output.getvalue()

    def test_sig_build_and_sig_scan_round_trip(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        obj = tmp_path / "lib.o"
        obj.write_bytes(b"\x7fELF" + b"\x00" * 32)
        pack_path = tmp_path / "lib.sig.json"

        exact_code = bytes(range(20))
        push_r3_lr = struct.pack("<H", 0xB508)
        nop = struct.pack("<H", 0xBF00)
        pop_r3_pc = struct.pack("<H", 0xBD08)
        obj_reloc_code = push_r3_lr + _thumb_bl(0x0) + nop * 4 + pop_r3_pc
        tgt_reloc_code = push_r3_lr + _thumb_bl(0x340) + nop * 4 + pop_r3_pc

        sym_data = {
            "memcpy": (exact_code, {}, []),
            "__libc_init_array": (obj_reloc_code, {2: "callee"}, []),
        }
        monkeypatch.setattr("rebrew.twins._list_obj_functions", lambda _p: list(sym_data))
        monkeypatch.setattr(
            "rebrew.twins.parse_obj_symbol_and_relocs",
            lambda _p, sym: sym_data[sym],
        )

        runner = CliRunner()
        res_build = runner.invoke(
            sig_build_app,
            [
                "--archive",
                str(obj),
                "--output",
                str(pack_path),
                "--arch",
                "arm32-thumb",
                "--library",
                "newlib-nano 10.3.1",
                "--json",
            ],
        )
        assert res_build.exit_code == 0, res_build.output
        built = json.loads(res_build.output)
        assert built["entry_count"] == 2
        assert pack_path.is_file()

        cfg = types.SimpleNamespace(metadata_dir=tmp_path, module="MCU", arch="arm32-thumb")
        monkeypatch.setattr("rebrew.twins.require_config", lambda **_kw: cfg)
        monkeypatch.setattr(
            "rebrew.twins.load_binary_functions",
            lambda _cfg, verified_only=False: [
                BinaryFunction(
                    va=0x8007AC0, size=len(exact_code), name="fcn_08007ac0", raw_bytes=exact_code
                ),
                BinaryFunction(
                    va=0x8007A78,
                    size=len(tgt_reloc_code),
                    name="fcn_08007a78",
                    raw_bytes=tgt_reloc_code,
                ),
            ],
        )

        res_scan = runner.invoke(sig_scan_app, ["--pack", str(pack_path), "--apply", "--json"])
        assert res_scan.exit_code == 0, res_scan.output
        scanned = json.loads(res_scan.output)
        assert scanned["matched"] == 2
        assert scanned["exact"] == 1
        assert scanned["reloc"] == 1
        assert scanned["applied"] == 2

        meta = load_metadata(tmp_path, deepcopy=False)
        assert meta[("MCU", 0x8007AC0)]["kind"] == "LIBRARY"
        assert meta[("MCU", 0x8007AC0)]["status"] == "EXACT"
        assert meta[("MCU", 0x8007AC0)]["note"] == "newlib-nano 10.3.1"
        assert meta[("MCU", 0x8007A78)]["kind"] == "LIBRARY"
        assert meta[("MCU", 0x8007A78)]["status"] == "RELOC"
        assert meta[("MCU", 0x8007A78)]["name"] == "__libc_init_array"
