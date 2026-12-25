"""Tests for architecture presets, detection, function extents, relocation tables,
and non-x86 discovery and jump-table gates. Cases use synthetic bytes and a
checked-in MIPS ELF fixture.

These tests assert public behavior (load_config values, detect/discover
results, reloc application), never private table contents.
"""

import struct
from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest


def _CS(name: str) -> int:
    import capstone

    return int(getattr(capstone, name))


# Public load_config populates the per-arch values the pipeline reads.


def _make_project(tmp_path: Path, arch: str) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "T"\n'
        '[targets.T]\nbinary = "x.bin"\nreversed_dir = "src"\n'
        f'arch = "{arch}"\n'
    )
    return tmp_path


class TestArchPresets:
    """Per-arch values surface on load_config (public), driving capstone props."""

    @pytest.mark.parametrize(
        ("arch", "capstone_arch", "capstone_mode", "pointer_size"),
        [
            ("mips32", "CS_ARCH_MIPS", "CS_MODE_MIPS32", 4),
            ("ppc32", "CS_ARCH_PPC", "CS_MODE_32", 4),
            ("sh2", "CS_ARCH_SH", "CS_MODE_SH2", 4),
            ("x86_32", "CS_ARCH_X86", "CS_MODE_32", 4),
            ("x86_64", "CS_ARCH_X86", "CS_MODE_64", 8),
        ],
    )
    def test_load_config_arch_values(
        self, tmp_path: Path, arch: str, capstone_arch: str, capstone_mode: str, pointer_size: int
    ) -> None:
        from rebrew.config import ProjectConfig, load_config

        cfg = load_config(_make_project(tmp_path, arch))
        assert cfg.pointer_size == pointer_size
        cap = SimpleNamespace(arch=cfg.arch)
        assert ProjectConfig.capstone_arch.__get__(cap) == _CS(capstone_arch)
        # No image header: MIPS/PPC/SH2 default to big-endian. Capstone
        # defaults to little-endian, and the preset's base mode name omits that bit.
        expected_mode = _CS(capstone_mode)
        if arch in ("mips32", "mips64", "ppc32", "ppc64", "sh2"):
            expected_mode |= _CS("CS_MODE_BIG_ENDIAN")
        assert ProjectConfig.capstone_mode.__get__(cap) == expected_mode

    def test_mips_padding_is_zero_byte(self, tmp_path: Path) -> None:
        from rebrew.config import load_config

        assert 0x00 in load_config(_make_project(tmp_path, "mips32")).padding_bytes

    def test_unknown_arch_raises(self, tmp_path: Path) -> None:
        from rebrew.config import load_config

        with pytest.raises(ValueError, match="unknown arch 'notanarch'"):
            load_config(_make_project(tmp_path, "notanarch"))


class TestArchDetection:
    def test_detect_pe_i386_end_to_end(self) -> None:
        """The checked-in mini PE detects as (pe, x86_32) via the public API."""
        from pathlib import Path as _Path

        from rebrew.formats.binary_loader import detect_format_and_arch

        fmt, arch = detect_format_and_arch(_Path(__file__).parent / "fixtures" / "mini_pe.exe")
        assert fmt == "pe"
        assert arch == "x86_32"

    def test_detect_unknown_format_raises(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import detect_format_and_arch

        blob = tmp_path / "x.bin"
        blob.write_bytes(b"\x00" * 64)
        with pytest.raises(ValueError, match="Cannot detect"):
            detect_format_and_arch(blob)

    def test_detect_missing_file_raises(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import detect_format_and_arch

        with pytest.raises(FileNotFoundError):
            detect_format_and_arch(tmp_path / "nope.exe")

    def test_load_binary_sets_arch(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.formats.binary_loader as bl

        bin_path = tmp_path / "x.elf"
        bin_path.write_bytes(b"\x7fELF")
        fake = SimpleNamespace(
            arch="mips32",
            format="elf",
            image_base=0,
            sections={},
            text_va=0,
            text_size=0,
            text_raw_offset=0,
        )
        monkeypatch.setattr(bl, "_parse_regular", lambda p, f: fake)
        info = bl.load_binary(bin_path)
        assert info.arch == "mips32"


class TestExtentWalker:
    @pytest.mark.parametrize("endian", ["little", "big"])
    @pytest.mark.parametrize(
        ("terminator", "kind"), [(0x000B, "ret"), (0xA7FF, "jmp"), (0x402B, "jmp")]
    )
    @pytest.mark.parametrize("with_kind", [False, True])
    def test_sh2_extent_includes_the_executed_delay_slot(
        self, endian: str, terminator: int, kind: str, with_kind: bool
    ) -> None:
        from rebrew.formats.binary_loader import function_extent_from_bytes

        # nop; RTS/BRA/JMP; add #1,r0 (delay slot); a later function.
        data = b"".join(
            word.to_bytes(2, endian)
            for word in (0x0009, terminator, 0x7001, 0x0009, 0x000B, 0x0009)
        )
        info = SimpleNamespace(arch="sh2", endian=endian, format="elf")
        extent = function_extent_from_bytes(info, data, 0x1000, with_kind=with_kind)
        assert extent == ((6, kind) if with_kind else 6)

    @pytest.mark.parametrize("endian", ["little", "big"])
    @pytest.mark.parametrize("with_kind", [False, True])
    @pytest.mark.parametrize(
        ("words", "size", "kind"),
        [
            ((0xE1A00000, 0xE12FFF1E), 8, "ret"),  # nop; bx lr
            ((0xE1A00000, 0xE12FFF10), 8, "jmp"),  # nop; bx r0
            ((0xE1A00000, 0xE8BD8010), 8, "ret"),  # nop; pop {r4, pc}
            ((0xE1A00000, 0xE8BD0010, 0xE1A00000, 0xE12FFF1E), 16, "ret"),
        ],
    )
    def test_arm_return_detection_uses_the_branch_register_or_pop_list(
        self, endian: str, with_kind: bool, words: tuple[int, ...], size: int, kind: str
    ) -> None:
        from rebrew.formats.binary_loader import function_extent_from_bytes

        data = b"".join(word.to_bytes(4, endian) for word in words)
        info = SimpleNamespace(arch="arm32", endian=endian, format="elf")
        assert function_extent_from_bytes(info, data, 0x1000, with_kind=with_kind) == (
            (size, kind) if with_kind else size
        )

    def _extent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arch: str, fmt: str, raw: bytes
    ) -> int:
        import rebrew.formats.binary_loader as bl

        bin_path = tmp_path / "x.bin"
        bin_path.write_bytes(raw)
        info = SimpleNamespace(
            arch=arch,
            format=fmt,
            image_base=0,
            sections={},
            text_va=0x1000,
            text_size=len(raw),
            text_raw_offset=0,
            data=raw,
        )
        monkeypatch.setattr(bl, "load_binary", lambda p: info)
        monkeypatch.setattr(bl, "extract_bytes_at_va", lambda info, va, size, **kw: raw)
        return bl.function_extent_from_disasm(bin_path, 0x1000)

    def test_x86_ret_regression(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # `ret` (c3) — the historical x86 walker still terminates at 1.
        assert self._extent(tmp_path, monkeypatch, "x86_32", "pe", b"\xb8\x01\x00\x00\x00\xc3") == 6

    def test_mips_jr_ra(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        raw = bytes.fromhex("00000000 03e00008 00000000")  # nop; jr $ra; nop
        assert self._extent(tmp_path, monkeypatch, "mips32", "elf", raw) == 12

    def test_ppc_blr(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # `nop; blr` (60000000 4e800020).
        assert (
            self._extent(tmp_path, monkeypatch, "ppc32", "elf", b"\x60\x00\x00\x00\x4e\x80\x00\x20")
            == 8
        )

    def test_sh2_rts(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        raw = bytes.fromhex("000b0009")  # Big-endian RTS followed by its delay slot.
        assert self._extent(tmp_path, monkeypatch, "sh2", "elf", raw) == 4

    def test_ppc_capstone_decodes_blr_big_endian(self) -> None:
        import capstone

        from rebrew.formats.binary_loader import capstone_config_for

        info = SimpleNamespace(arch="ppc32", endian="big", format="elf")
        cs_arch, mode = capstone_config_for(info)
        insns = list(capstone.Cs(cs_arch, mode).disasm(bytes.fromhex("4e800020"), 0x80000000))
        assert [(insn.mnemonic, insn.op_str) for insn in insns] == [("blr", "")]

    def test_arm_big_endian_image_sets_the_bit(self) -> None:
        import capstone

        from rebrew.formats.binary_loader import capstone_config_for

        info = SimpleNamespace(arch="arm32", endian="big", format="elf")
        _arch, mode = capstone_config_for(info)
        assert mode & capstone.CS_MODE_BIG_ENDIAN
        insns = list(capstone.Cs(_arch, mode).disasm(bytes.fromhex("e3a00001"), 0))
        assert [(insn.mnemonic, insn.op_str) for insn in insns] == [("mov", "r0, #1")]

    @pytest.mark.parametrize("arch", ["arm32-thumb", "thumb"])
    def test_thumb_presets_and_capstone_config(self, tmp_path: Path, arch: str) -> None:
        import capstone

        from rebrew.config import ARCH_PRESETS, ProjectConfig
        from rebrew.formats.binary_loader import capstone_config_for

        assert ARCH_PRESETS[arch]["capstone_arch"] == "CS_ARCH_ARM"
        assert ARCH_PRESETS[arch]["capstone_mode"] == "CS_MODE_THUMB"
        assert ARCH_PRESETS[arch]["pointer_size"] == 4

        cs_arch, mode = capstone_config_for(
            SimpleNamespace(arch=arch, endian="little", format="elf")
        )
        assert cs_arch == capstone.CS_ARCH_ARM
        assert mode == capstone.CS_MODE_THUMB

        cs_arch_be, mode_be = capstone_config_for(
            SimpleNamespace(arch=arch, endian="big", format="elf")
        )
        assert cs_arch_be == capstone.CS_ARCH_ARM
        assert mode_be == (capstone.CS_MODE_THUMB | capstone.CS_MODE_BIG_ENDIAN)

        cfg = ProjectConfig(root=tmp_path, arch=arch)
        assert cfg.capstone_arch == capstone.CS_ARCH_ARM
        assert cfg.capstone_mode == capstone.CS_MODE_THUMB

    @pytest.mark.parametrize(
        ("arch", "va"),
        [
            ("arm32-thumb", 0x41B2D8C6),
            ("thumb", 0x41B2D8C6),
            ("arm32", 0x41B2D8C7),  # odd VA bit 0 selects Thumb interworking mode
        ],
    )
    def test_thumb2_extent_pop_pc_and_ldr_pc_sp(self, arch: str, va: int) -> None:
        from rebrew.formats.binary_loader import function_extent_from_bytes

        # push {r4, lr}; movs r4, #1; ldr r3, [r1]; lsls r4, r0;
        # bic.w r3, r3, r4; lsls r2, r0; orrs r3, r2; str r3, [r1]; pop {r4, pc}
        can_clk_control = bytes.fromhex("10b501240b68844023ea0403824013430b6010bd")
        info = SimpleNamespace(arch=arch, endian="little", format="elf")
        assert function_extent_from_bytes(info, can_clk_control, va, with_kind=True) == (20, "ret")

        # ldr r3, [pc, #0x18]; push {r0-r2, lr}; ...; add sp, #0xc; ldr pc, [sp], #4; nop
        ldr_pc_func = bytes.fromhex("064b07b53f210093012305481a461cf032fc002003b05df804fb00bf")
        assert function_extent_from_bytes(info, ldr_pc_func, va, with_kind=True) == (26, "ret")

    def test_thumb_extent_from_disasm_arch_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.formats.binary_loader as bl
        from rebrew.formats.binary_model import BinaryInfo

        raw = bytes.fromhex("10b501240b68844023ea0403824013430b6010bd")
        bin_path = tmp_path / "optee.elf"
        bin_path.write_bytes(raw)
        # ELF EM_ARM reports arch="arm32"; passing arch="arm32-thumb" switches to Thumb mode.
        info = BinaryInfo(path=bin_path, format="elf", arch="arm32", endian="little")
        monkeypatch.setattr(bl, "load_binary", lambda _p: info)
        monkeypatch.setattr(bl, "extract_bytes_at_va", lambda _info, _va, _size, **_kw: raw)
        assert bl.function_extent_from_disasm(bin_path, 0x41B2D8C6, arch="arm32-thumb") == 20
        assert bl.function_extent_from_disasm(bin_path, 0x41B2D8C7) == 20

    def test_asm_hex_view_decodes_thumb2_for_preset_and_odd_va(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.formats.binary_loader as bl
        from rebrew.binary.asm import _hex_view
        from rebrew.config import ProjectConfig

        raw = bytes.fromhex("10b501240b68844023ea0403824013430b6010bd")
        bin_path = tmp_path / "optee.elf"
        bin_path.write_bytes(raw)
        monkeypatch.setattr(bl, "load_binary", lambda _p: (_ for _ in ()).throw(ValueError("stub")))
        monkeypatch.setattr(bl, "extract_raw_bytes", lambda _p, _va, _sz: raw)

        for arch, va in (("arm32-thumb", 0x41B2D8C6), ("arm32", 0x41B2D8C7)):
            cfg = ProjectConfig(
                root=tmp_path, arch=arch, target_binary=bin_path, binary_format="elf"
            )
            view = _hex_view(
                cfg,
                va,
                len(raw),
                annotate=False,
                resolve_imports=False,
                resolve_strings=False,
                pattern_hints=False,
                json_output=True,
            )
            mnems = [insn.mnemonic for insn in view.insn_list]
            assert mnems == ["push", "movs", "ldr", "lsls", "bic.w", "lsls", "orrs", "str", "pop"]

    def test_little_endian_mips_image_clears_the_default(self, tmp_path: Path) -> None:
        import capstone

        from rebrew.config import ProjectConfig

        blob = bytearray(16)
        blob[:4] = b"\x7fELF"
        blob[5] = 1  # ELFDATA2LSB
        path = tmp_path / "psx.elf"
        path.write_bytes(bytes(blob))
        cfg = ProjectConfig(root=tmp_path, arch="mips32", target_binary=path, binary_format="elf")
        assert not cfg.capstone_mode & capstone.CS_MODE_BIG_ENDIAN
        insns = list(
            capstone.Cs(cfg.capstone_arch, cfg.capstone_mode).disasm(
                bytes.fromhex("0800e003"), 0x80000000
            )
        )
        assert [(insn.mnemonic, insn.op_str) for insn in insns] == [("jr", "$ra")]

    def test_mips_tail_jump(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        raw = bytes.fromhex("08000800 00000000")  # j 0x2000; nop
        ext, kind = self._extent_kind(tmp_path, monkeypatch, "mips32", "elf", raw)
        assert ext == 8
        assert kind == "jmp"

    def _extent_kind(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arch: str, fmt: str, raw: bytes
    ) -> tuple[int, str]:
        import rebrew.formats.binary_loader as bl

        bin_path = tmp_path / "x.bin"
        bin_path.write_bytes(raw)
        info = SimpleNamespace(
            arch=arch,
            format=fmt,
            image_base=0,
            sections={},
            text_va=0x1000,
            text_size=len(raw),
            text_raw_offset=0,
            data=raw,
        )
        monkeypatch.setattr(bl, "load_binary", lambda p: info)
        monkeypatch.setattr(bl, "extract_bytes_at_va", lambda info, va, size, **kw: raw)
        return bl.function_extent_from_disasm(bin_path, 0x1000, with_kind=True)


class TestRelocTables:
    def _apply(self, relocs, table: str) -> bytes:
        from rebrew.compare.coff_reloc import apply_coff_relocations

        return apply_coff_relocations(
            b"\x00\x00\x00\x00",
            relocs,
            lambda sym: 0x2000,
            section_va=0x1000,
            reloc_table=table,
        )

    def test_elf_mips_abs32(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord

        out = self._apply([CoffRelocRecord(0, 2, "sym")], "elf-mips")  # R_MIPS_32
        assert out == (0x2000).to_bytes(4, "big")

    def test_elf_ppc_abs32(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord

        out = self._apply([CoffRelocRecord(0, 1, "sym")], "elf-ppc")  # R_PPC_ADDR32
        assert out == (0x2000).to_bytes(4, "big")

    def test_coff_abs32_stays_little_endian(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord

        out = self._apply([CoffRelocRecord(0, 0x0006, "sym")], "coff-i386")  # DIR32
        assert out == (0x2000).to_bytes(4, "little")

    def test_big_endian_addend_is_read_in_target_order(self) -> None:
        """An R_MIPS_32 slot holding addend 0x10 must read as 0x10, not 0x10000000."""
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        text = (0x10).to_bytes(4, "big")
        out = apply_coff_relocations(
            text,
            [CoffRelocRecord(0, 2, "sym")],
            lambda sym: 0x2000,
            section_va=0x1000,
            reloc_table="elf-mips",
        )
        assert out == (0x2010).to_bytes(4, "big")

    def test_elf_mips_26_jump(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        # `jal 0` (0x0C000000) patched to target 0x80012340 -> instr_index = (0x80012340 >> 2) & 0x03FFFFFF = 0x00048D0
        word = (0x0C000000).to_bytes(4, "big")
        out = apply_coff_relocations(
            word,
            [CoffRelocRecord(0, 4, "callee")],  # R_MIPS_26
            lambda _sym: 0x80012340,
            section_va=0x80010000,
            reloc_table="elf-mips",
        )
        assert int.from_bytes(out, "big") == (0x0C000000 | ((0x80012340 >> 2) & 0x03FFFFFF))

    def test_elf_mips_26_rela_zero_addend_ignores_inline_field(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        # RELA: explicit addend 0 links to the target itself; the slot's inline
        # field (0x10 << 2) is a placeholder the linker ignores, not an addend.
        word = (0x08000010).to_bytes(4, "big")
        out = apply_coff_relocations(
            word,
            [CoffRelocRecord(0, 4, "callee", "elf-mips", addend_explicit=True)],
            lambda _sym: 0x1000,
            section_va=0,
        )
        assert int.from_bytes(out, "big") == 0x08000400
        # REL (default): addend 0 still reads the inline field.
        out_rel = apply_coff_relocations(
            word,
            [CoffRelocRecord(0, 4, "callee", "elf-mips")],
            lambda _sym: 0x1000,
            section_va=0,
        )
        assert int.from_bytes(out_rel, "big") == 0x08000410

    def test_elf_ppc_rel24_rela_zero_addend_ignores_inline_field(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        word = ((18 << 26) | (0x100 << 2)).to_bytes(4, "big")
        out = apply_coff_relocations(
            word,
            [CoffRelocRecord(0, 10, "callee", "elf-ppc", addend_explicit=True)],
            lambda _sym: 0x1000,
            section_va=0x1000,
        )
        assert int.from_bytes(out, "big") == (18 << 26)

    def test_elf_mips_hi16_lo16_pair_with_sign_carry(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        # Target 0x80008000 has signed negative low half (-0x8000), so HI16 gets 0x8001
        # lui $t0, 0 (0x3C080000); lw $t0, 0($t0) (0x8D080000)
        code = (0x3C080000).to_bytes(4, "big") + (0x8D080000).to_bytes(4, "big")
        relocs = [
            CoffRelocRecord(0, 5, "g_buf"),  # R_MIPS_HI16
            CoffRelocRecord(4, 6, "g_buf"),  # R_MIPS_LO16
        ]
        out = apply_coff_relocations(
            code,
            relocs,
            lambda _sym: 0x80008000,
            section_va=0x80000000,
            reloc_table="elf-mips",
        )
        hi = int.from_bytes(out[:4], "big")
        lo = int.from_bytes(out[4:8], "big")
        assert hi == 0x3C088001
        assert lo == 0x8D088000

    def test_elf_ppc_rel24(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        # `nop; bl .+0` at 0x1004 calling 0x1020 -> delta = +0x1C -> 0x4800001D
        code = (0x60000000).to_bytes(4, "big") + (0x48000001).to_bytes(4, "big")
        out = apply_coff_relocations(
            code,
            [CoffRelocRecord(4, 10, "callee")],  # R_PPC_REL24
            lambda _sym: 0x1020,
            section_va=0x1000,
            reloc_table="elf-ppc",
        )
        assert int.from_bytes(out[4:8], "big") == 0x4800001D

    def test_unsupported_mips_type_raises(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        with pytest.raises(NotImplementedError):
            apply_coff_relocations(
                b"\x00\x00\x00\x00",
                [CoffRelocRecord(0, 9, "sym")],  # R_MIPS_GOT16
                lambda sym: 0x2000,
                section_va=0x1000,
                reloc_table="elf-mips",
            )

    def test_mips_scoring_skips_x86_pattern_normalization(self) -> None:
        import capstone

        from rebrew.matcher.scoring import score_candidate

        # 0x0c100400 (`jal 0x401000`) + `nop` — non-x86 bytes must not be damaged by x86 heuristics
        target = bytes.fromhex("24820001 0c100400 00000000 03e00008 00000000")
        cand = bytes.fromhex("24820002 0c100400 00000000 03e00008 00000000")
        sc = score_candidate(
            target,
            cand,
            cs_arch=capstone.CS_ARCH_MIPS,
            cs_mode=capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN,
        )
        assert sc.reloc_score == 1.0
        assert sc.mnemonic_score == 0.0

    def test_real_ido_reloc_types_mask_in_compare(self) -> None:
        """IDO 7.1 objects carry HI16/LO16 (global data) and GOT16/CALL16
        (external calls, O32 GOT convention) — the *compare* path must mask
        these slots (they hold link-time addresses), never raise.  Verified
        against a real `rebrew/ido:7.1-linux` object: relocs at 0x0/0x4
        (sym 6), 0xc (sym 3), 0x28 (sym 5), 0x3c (sym 3)."""
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        obj = bytearray(0x40)
        target = bytearray(0x40)
        for off in (0x0, 0x4, 0xC, 0x28, 0x3C):
            target[off : off + 4] = b"\x12\x34\x56\x78"  # link-time addresses
        relocs = [
            CoffRelocRecord(0x0, 5, "g_counter"),  # R_MIPS_HI16
            CoffRelocRecord(0x4, 6, "g_counter"),  # R_MIPS_LO16
            CoffRelocRecord(0xC, 9, "ext_fn"),  # R_MIPS_GOT16
            CoffRelocRecord(0x28, 11, "ext_fn"),  # R_MIPS_CALL16
            CoffRelocRecord(0x3C, 9, "ext_fn"),  # R_MIPS_GOT16
        ]
        matched, _mcount, _total, valid, invalid = smart_reloc_compare(
            bytes(obj),
            bytes(target),
            relocs,
            name_to_va={"g_counter": 0x80001000, "ext_fn": 0x80002000},
            section_va=0x80000100,
            reloc_table="elf-mips",
        )
        assert matched
        assert len(valid) == 5
        assert invalid == []

    @pytest.mark.parametrize(
        ("rtype", "candidate", "target", "matches"),
        [
            (7, 0xAF820000, 0x8F827FF0, False),  # GPREL16: sw $v0 vs lw $v0
            (9, 0x8F830000, 0x8F827FF0, False),  # GOT16: lw $v1 vs lw $v0
            (11, 0x8F990000, 0x8F997FF0, True),  # CALL16: only the offset differs
            (7, 0x8F820000, 0x8F827FF0, True),  # GPREL16: only the offset differs
        ],
    )
    def test_mips_16_bit_fixup_masks_only_its_field(
        self, rtype: int, candidate: int, target: int, matches: bool
    ) -> None:
        """A GP/GOT-relative fixup masks the immediate, never the opcode or registers."""
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        matched, _count, _total, _valid, _invalid = smart_reloc_compare(
            candidate.to_bytes(4, "big"),
            target.to_bytes(4, "big"),
            [CoffRelocRecord(0, rtype, "g", "elf-mips")],
            name_to_va={"g": 0x80001000},
        )
        assert matched is matches

    def test_mips_16_bit_fixup_is_no_whole_word_binding(self) -> None:
        """No gp or GOT model binds the immediate, so the evidence claims no conflict."""
        from rebrew.compare.coff_reloc import (
            CoffRelocRecord,
            binding_summary,
            relocation_binding_evidence,
            smart_reloc_compare,
        )

        candidate, target = (0x8F820000).to_bytes(4, "big"), (0x8F827FF0).to_bytes(4, "big")
        relocs = [CoffRelocRecord(0, 7, "gvar", "elf-mips")]  # R_MIPS_GPREL16
        names = {"gvar": 0x80001000}
        assert smart_reloc_compare(candidate, target, relocs, name_to_va=names)[0]
        evidence = relocation_binding_evidence(candidate, target, relocs, names)
        assert [(row["kind"], row["status"]) for row in evidence] == [("mips_imm16", "UNSUPPORTED")]
        assert binding_summary(evidence) == ""


class TestNonX86Gates:
    def test_discover_non_x86_minimal_sweep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.binary.discover as d

        info = SimpleNamespace(
            arch="mips32",
            format="elf",
            data=b"\x00" * 16,
            sections={
                "S1": SimpleNamespace(name=".text", size=16, raw_size=16, file_offset=0, va=0x1000)
            },
            text_va=0x1000,
            text_size=16,
        )
        monkeypatch.setattr(d, "load_binary", lambda p: info)
        monkeypatch.setattr(d, "iter_decoded", lambda info, va, size: [])
        funcs = d._capstone_sweep(tmp_path / "x.elf")
        assert funcs == [(0x1000, 0, "fcn.00001000")]  # .text base only

    def test_arm_blx_target_is_a_function_start(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An ARM BLX immediate is a direct call. Capstone prints it as ``blx #0xNNNN``."""
        import rebrew.binary.discover as d

        # BLX at 0x1000, H=0, imm=2: target = 0x1000 + 8 + 8 = 0x1010. Then a callee.
        code = (
            (0xFA000002).to_bytes(4, "little") + b"\x00\x00\xa0\xe1" * 3 + bytes.fromhex("1eff2fe1")
        )
        info = SimpleNamespace(
            arch="arm32",
            endian="little",
            format="elf",
            data=code,
            sections={
                ".text": SimpleNamespace(
                    name=".text", size=len(code), file_offset=0, raw_size=len(code), va=0x1000
                )
            },
            text_va=0x1000,
            text_size=len(code),
            text_raw_offset=0,
        )
        monkeypatch.setattr(d, "load_binary", lambda _path: info)
        funcs = d._capstone_sweep(tmp_path / "arm.elf")
        assert 0x1010 in [va for va, _size, _name in funcs]

    def test_sh2_bsr_target_is_a_function_start(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """SH2 BSR is a direct call. The mnemonic is ``bsr``, not ``bl`` or ``jal``."""
        import rebrew.binary.discover as d

        # bsr from 0x1000 to 0x1008: disp = (0x1008 - (0x1000+4)) / 2 = 2. Opcode B002.
        code = bytes.fromhex("b0020000000000000900")
        info = SimpleNamespace(
            arch="sh2",
            endian="big",
            format="elf",
            data=code,
            sections={
                ".text": SimpleNamespace(
                    name=".text", size=len(code), file_offset=0, raw_size=len(code), va=0x1000
                )
            },
            text_va=0x1000,
            text_size=len(code),
            text_raw_offset=0,
        )
        monkeypatch.setattr(d, "load_binary", lambda _path: info)
        funcs = d._capstone_sweep(tmp_path / "sh.elf")
        assert 0x1008 in [va for va, _size, _name in funcs]

    def test_is_jump_table_non_x86_no_prefix_skip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A MIPS-style table whose first bytes look like x86 padding must NOT
        have them skipped as an alignment prefix (multi-arch gate)."""
        from rebrew.catalog.registry import is_jump_table

        # 0x90 0x90 0x90 0x90 then two .text pointers at 0x1000.
        data = b"\x90\x90\x90\x90" + (0x1000).to_bytes(4, "little") * 2
        # x86: the 4-byte 0x90 run is skipped, pointers land aligned → True.
        assert is_jump_table(data, 0x1000, 0x100, arch="x86_32") is True
        # mips: no prefix skip; the table starts with 0x90909090 (not a .text
        # pointer) → False.
        assert is_jump_table(data, 0x1000, 0x100, arch="mips32") is False


class TestMipsElfEndToEnd:
    """Real checked-in ``tests/fixtures/mini_mips32.elf`` pipeline checks."""

    def test_mips32_fixture_detect_discover_extent_and_cfg(self) -> None:
        from pathlib import Path as _Path

        import capstone

        from rebrew.binary.cfg_ged import build_cfg, cfg_similarity
        from rebrew.binary.discover import _capstone_sweep
        from rebrew.formats.binary_loader import (
            detect_format_and_arch,
            extract_bytes_at_va,
            function_extent_from_disasm,
            load_binary,
        )

        fixture = _Path(__file__).parent / "fixtures" / "mini_mips32.elf"
        fmt, arch = detect_format_and_arch(fixture)
        assert (fmt, arch) == ("elf", "mips32")

        info = load_binary(fixture)
        assert info.endian == "big"
        assert info.text_va == 0x00401000

        swept = _capstone_sweep(fixture)
        assert [va for va, _s, _n in swept] == [0x00401000]
        assert function_extent_from_disasm(fixture, 0x00401000) == 12
        assert function_extent_from_disasm(fixture, 0x00401010) == 28

        fn1 = extract_bytes_at_va(info, 0x00401000, 12)
        fn2 = extract_bytes_at_va(info, 0x00401010, 28)
        mode = capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN
        cfg1 = build_cfg(fn1, 0x00401000, cs_mode=mode, cs_arch=capstone.CS_ARCH_MIPS)
        assert len(cfg1["blocks"]) == 1
        sim = cfg_similarity(fn2, fn2, 0x00401010, cs_mode=mode, cs_arch=capstone.CS_ARCH_MIPS)
        assert sim["overall"] == 100.0


class TestMipsObjectComparison:
    @pytest.mark.parametrize(("triple", "order"), [("mips", "big"), ("mipsel", "little")])
    def test_linked_jump_compares_opcode_and_destination(
        self, tmp_path: Path, triple: str, order: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shutil
        import subprocess

        from rebrew.compare import coff_reloc
        from rebrew.compiler.compile import compile_and_compare
        from rebrew.matcher import compiler
        from rebrew.matcher.core import EXACT_SCORE_THRESHOLD, BuildResult
        from rebrew.matcher.parsers import parse_obj_symbol_and_relocs
        from rebrew.matching.ga import BinaryMatchingGA

        clang = shutil.which("clang")
        if clang is None:
            pytest.skip("clang is needed to assemble the MIPS fixture")
        source = tmp_path / "caller.s"
        source.write_text(
            ".text\n.set noreorder\n.globl caller\n.type caller,@function\n"
            "caller:\n jal callee\n nop\n.size caller, .-caller\n"
        )
        obj = tmp_path / "caller.o"
        compiled = subprocess.run(
            [
                clang,
                f"--target={triple}-linux-gnu",
                "-fno-pic",
                "-mno-abicalls",
                "-c",
                str(source),
                "-o",
                str(obj),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if "unknown target triple" in compiled.stderr:
            pytest.skip(compiled.stderr)
        assert compiled.returncode == 0, compiled.stderr

        code, offsets, typed = parse_obj_symbol_and_relocs(obj, "caller")
        assert code is not None
        assert typed
        monkeypatch.setattr(coff_reloc, "build_name_to_va", lambda _cfg: {"callee": 0x2000})
        monkeypatch.setattr(compiler, "generate_flag_combinations", lambda **_: [""])
        monkeypatch.setattr(
            compiler,
            "build_candidate_obj_only",
            lambda *args, **kwargs: BuildResult(
                ok=True, obj_bytes=code, reloc_offsets=offsets, typed_relocs=typed
            ),
        )
        for check_known_bindings in (False, True):
            cfg = SimpleNamespace(
                arch="mips32",
                target_binary=tmp_path / "absent",
                check_known_bindings=check_known_bindings,
            )
            for instruction, matches in [
                (0x0C000800, True),
                (0x08000800, False),
                (0x0C000801, False),
            ]:
                result = compile_and_compare(
                    cfg,
                    source,
                    "caller",
                    instruction.to_bytes(4, order) + bytes(4),
                    "",
                    _precompiled_obj=str(obj),
                    _accept_batch=False,
                    name_to_va={"callee": 0x2000},
                    section_va=0x1000,
                )
                assert result.matched is matches
                if matches:
                    assert result.status == "RELOC"

                if not check_known_bindings:
                    reference = instruction.to_bytes(4, order) + bytes(4)
                    with BinaryMatchingGA(
                        "", reference, "", "", "", "caller", tmp_path, cfg=cfg
                    ) as ga:
                        build = BuildResult(
                            ok=True, obj_bytes=code, reloc_offsets=offsets, typed_relocs=typed
                        )
                        assert (
                            ga._compute_fitness(build, "seed", "") < EXACT_SCORE_THRESHOLD
                        ) is matches
                    [(score, _)] = compiler.flag_sweep("", reference, "", "", "", "caller", cfg=cfg)
                    assert (score < EXACT_SCORE_THRESHOLD) is matches


_MIPS_PAIR_SOURCE = """\
.text
.set noreorder
.globl caller
.type caller,@function
caller:
 jal helper
 nop
 jal ext
 nop
.size caller, .-caller
.type helper,@function
helper:
 jr $ra
 nop
.size helper, .-helper
.globl load
.type load,@function
load:
 lui $v0, %hi(g_var)
 addiu $v0, $v0, %lo(g_var)
 jr $ra
 nop
.size load, .-load
"""


def _assemble_mips(tmp_path: Path, triple: str) -> Path:
    import shutil
    import subprocess

    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is needed to assemble the MIPS fixture")
    source = tmp_path / "pair.s"
    source.write_text(_MIPS_PAIR_SOURCE)
    obj = tmp_path / "pair.o"
    compiled = subprocess.run(
        [clang, f"--target={triple}-linux-gnu", "-fno-pic", "-mno-abicalls", "-c"]
        + [str(source), "-o", str(obj)],
        capture_output=True,
        text=True,
        check=False,
    )
    if "unknown target triple" in compiled.stderr:
        pytest.skip(compiled.stderr)
    assert compiled.returncode == 0, compiled.stderr
    return obj


def _mips_words(order: str, *words: int) -> bytes:
    return b"".join(word.to_bytes(4, order) for word in words)


class TestMipsHalfWordAndLocalJumps:
    """HI16/LO16 patch 16 bits; a jal to a static function names the section symbol."""

    _G_VAR = 0x80129000  # %lo is negative, so %hi carries to 0x8013
    _LUI_V0, _LUI_V1, _ADDIU_V0, _LW_V0 = 0x3C020000, 0x3C030000, 0x24420000, 0x8C420000
    _JR_RA = 0x03E00008

    def _compare(self, tmp_path: Path, triple: str, symbol: str, target: bytes, **cfg: Any) -> Any:
        from rebrew.compiler.compile import compile_and_compare

        obj = _assemble_mips(tmp_path, triple)
        config = SimpleNamespace(arch="mips32", target_binary=tmp_path / "absent", **cfg)
        return compile_and_compare(
            config,
            tmp_path / "pair.s",
            symbol,
            target,
            "",
            _precompiled_obj=str(obj),
            _accept_batch=False,
            name_to_va={"g_var": self._G_VAR, "ext": 0x2000},
            section_va=0x1000,
        )

    @pytest.mark.parametrize(("triple", "order"), [("mips", "big"), ("mipsel", "little")])
    @pytest.mark.parametrize("check_known_bindings", [False, True])
    def test_linked_hi_lo_pair_matches(
        self, tmp_path: Path, triple: str, order: str, check_known_bindings: bool
    ) -> None:
        target = _mips_words(order, self._LUI_V0 | 0x8013, self._ADDIU_V0 | 0x9000, self._JR_RA, 0)
        result = self._compare(
            tmp_path, triple, "load", target, check_known_bindings=check_known_bindings
        )
        assert result.matched, result.message
        assert result.status == "RELOC"
        assert [row["status"] for row in result.relocation_bindings] == ["VALIDATED"] * 2

    @pytest.mark.parametrize(("triple", "order"), [("mips", "big"), ("mipsel", "little")])
    @pytest.mark.parametrize(
        ("hi", "lo"),
        [
            (0x3C030000 | 0x8013, 0x24420000 | 0x9000),  # lui $v1, not $v0
            (0x3C020000 | 0x8013, 0x8C420000 | 0x9000),  # lw, not addiu
        ],
    )
    def test_hi_lo_opcode_and_register_bits_are_compared(
        self, tmp_path: Path, triple: str, order: str, hi: int, lo: int
    ) -> None:
        target = _mips_words(order, hi, lo, self._JR_RA, 0)
        assert not self._compare(tmp_path, triple, "load", target).matched

    @pytest.mark.parametrize(("triple", "order"), [("mips", "big"), ("mipsel", "little")])
    def test_known_binding_rejects_wrong_hi_lo_address(
        self, tmp_path: Path, triple: str, order: str
    ) -> None:
        target = _mips_words(order, self._LUI_V0 | 0x8013, self._ADDIU_V0 | 0x9004, self._JR_RA, 0)
        result = self._compare(tmp_path, triple, "load", target, check_known_bindings=True)
        assert not result.matched
        assert [row["status"] for row in result.relocation_bindings] == [
            "VALIDATED",
            "CONFLICT",
        ]

    @pytest.mark.parametrize(("triple", "order"), [("mips", "big"), ("mipsel", "little")])
    def test_jal_to_an_uncatalogued_callee_is_masked_like_other_unbound_operands(
        self, tmp_path: Path, triple: str, order: str
    ) -> None:
        """Nothing binds ``ext`` (no function of that name reversed yet): the 26-bit field is
        masked when the opcode agrees, as an x86 call or a MIPS %hi/%lo is, and refused under
        strict (D-engines10-1201)."""
        from rebrew.compare.coff_reloc import smart_reloc_compare
        from rebrew.compiler.compile import compile_and_compare
        from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

        obj = _assemble_mips(tmp_path, triple)
        config = SimpleNamespace(arch="mips32", target_binary=tmp_path / "absent")
        catalog = {"g_var": self._G_VAR}

        def compare(target: bytes) -> Any:
            return compile_and_compare(
                config,
                tmp_path / "pair.s",
                "caller",
                target,
                "",
                _precompiled_obj=str(obj),
                _accept_batch=False,
                name_to_va=catalog,
                section_va=0x1000,
            )

        target = _mips_words(order, 0x0C000404, 0, 0x0C000ABC, 0)
        result = compare(target)
        assert result.matched, result.message
        assert result.status == "RELOC"
        # j (opcode 2) where the object has jal (3): the opcode bits still compare.
        assert not compare(_mips_words(order, 0x0C000404, 0, 0x08000ABC, 0)).matched
        code, _offsets, typed = parse_obj_symbol_and_relocs(obj, "caller")
        strict = smart_reloc_compare(
            code, target, typed, name_to_va=catalog, section_va=0x1000, strict=True
        )
        assert not strict[0]

    @pytest.mark.parametrize(("triple", "order"), [("mips", "big"), ("mipsel", "little")])
    def test_jal_to_static_function_binds_through_section_offset(
        self, tmp_path: Path, triple: str, order: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compare import coff_reloc
        from rebrew.compare.coff_reloc import binding_evidence_current
        from rebrew.matcher.core import EXACT_SCORE_THRESHOLD, BuildResult
        from rebrew.matcher.parsers import parse_obj_symbol_and_relocs
        from rebrew.matching.ga import BinaryMatchingGA

        # caller at 0x1000, helper 0x10 bytes after it, ext at 0x2000
        target = _mips_words(order, 0x0C000404, 0, 0x0C000800, 0)
        result = self._compare(tmp_path, triple, "caller", target, check_known_bindings=True)
        assert result.matched, result.message
        rows = result.relocation_bindings
        assert [row["status"] for row in rows] == ["VALIDATED"] * 2
        assert binding_evidence_current(rows, {"g_var": self._G_VAR, "ext": 0x2000})

        wrong = _mips_words(order, 0x0C000405, 0, 0x0C000800, 0)
        assert not self._compare(tmp_path, triple, "caller", wrong).matched

        # The GA scores without the function VA: the local destination is masked.
        code, offsets, typed = parse_obj_symbol_and_relocs(tmp_path / "pair.o", "caller")
        cfg = SimpleNamespace(arch="mips32", target_binary=tmp_path / "absent")
        monkeypatch.setattr(coff_reloc, "build_name_to_va", lambda _cfg: {"ext": 0x2000})
        with BinaryMatchingGA("", target, "", "", "", "caller", tmp_path, cfg=cfg) as ga:
            build = BuildResult(ok=True, obj_bytes=code, reloc_offsets=offsets, typed_relocs=typed)
            assert ga._compute_fitness(build, "seed", "") < EXACT_SCORE_THRESHOLD


class TestElfI386Calls:
    """An i386 ELF ``call`` is ``R_386_PC32``: checked as PC-relative, not as an absolute
    address (D-engines10-1204)."""

    _VA, _EXT, _OTHER = 0x8048000, 0x8049000, 0x804A000

    @staticmethod
    def _assemble(tmp_path: Path) -> tuple[Path, Path]:
        """``caller: call ext; ret`` as an i386 ELF object: (source, object)."""
        import shutil
        import subprocess

        clang = shutil.which("clang")
        if clang is None:
            pytest.skip("clang is needed to assemble the i386 fixture")
        source = tmp_path / "call386.s"
        source.write_text(
            ".text\n.globl caller\n.type caller,@function\ncaller:\n call ext\n ret\n"
            ".size caller, .-caller\n"
        )
        obj = tmp_path / "call386.o"
        command = [clang, "--target=i386-linux-gnu", "-c", str(source), "-o", str(obj)]
        subprocess.run(command, check=True, capture_output=True)
        return source, obj

    def test_round_trip_links_the_call(self, tmp_path: Path) -> None:
        """Round-trip's splice (the object's records through ``apply_coff_relocations``)
        gives the linked call: the slot holds ``R_386_PC32``'s S + A - P (D-engines10-1205)."""
        from rebrew.compare.coff_reloc import apply_coff_relocations
        from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

        _, obj = self._assemble(tmp_path)
        text, _, relocs = parse_obj_symbol_and_relocs(obj, "caller")
        assert text is not None
        patched = apply_coff_relocations(
            bytes(text), relocs, {"ext": self._EXT}.get, section_va=self._VA
        )
        assert patched == b"\xe8" + struct.pack("<i", self._EXT - (self._VA + 5)) + b"\xc3"

    @pytest.mark.parametrize("callee", ["right", "wrong"])
    @pytest.mark.parametrize("check_known_bindings", [False, True])
    def test_a_call_binds_its_callee(
        self, tmp_path: Path, callee: str, check_known_bindings: bool
    ) -> None:
        from rebrew.compiler.compile import compile_and_compare

        source, obj = self._assemble(tmp_path)
        dest = self._EXT if callee == "right" else self._OTHER
        target = b"\xe8" + struct.pack("<i", dest - (self._VA + 5)) + b"\xc3"
        config = SimpleNamespace(
            arch="x86_32",
            target_binary=tmp_path / "absent",
            check_known_bindings=check_known_bindings,
        )
        result = compile_and_compare(
            config,
            source,
            "caller",
            target,
            "",
            _precompiled_obj=str(obj),
            _accept_batch=False,
            name_to_va={"ext": self._EXT, "other": self._OTHER},
            section_va=self._VA,
        )
        assert result.matched is (callee == "right"), result.message
        if check_known_bindings:
            rows = [(row["kind"], row["status"]) for row in result.relocation_bindings]
            status = "VALIDATED" if callee == "right" else "CONFLICT"
            assert rows == [("rel32", status)]


_PPC_NOP = 0x60000000
_PPC_NAME_TO_VA = {"g": 0x80400000, "h": 0x80400100, "callee": 0x80003200}
_PPC_SECTION_VA = 0x80003100


class TestPpcRelocationFields:
    """Each R_PPC_* relocation masks the bits it writes; the opcode and registers compare.

    The relocated instruction sits between two others and, separately, last in
    the function, where a halfword relocation's ``r_offset`` (the instruction
    + 2) leaves less than four bytes.
    """

    def _compare(
        self, tmp_path: Path, rtype: int, at: int, obj_word: int, target: int, last: bool
    ) -> Any:
        from bin_util import make_ppc_obj

        from rebrew.compiler.compile import compile_and_compare

        tail = [] if last else [_PPC_NOP]
        obj = make_ppc_obj(tmp_path / "f.o", [_PPC_NOP, obj_word, *tail], [(4 + at, rtype, "g")])
        return compile_and_compare(
            SimpleNamespace(arch="ppc32", check_known_bindings=False),
            tmp_path / "f.c",
            "f",
            b"".join(word.to_bytes(4, "big") for word in [_PPC_NOP, target, *tail]),
            "",
            _precompiled_obj=str(obj),
            _accept_batch=False,
            name_to_va=_PPC_NAME_TO_VA,
            section_va=_PPC_SECTION_VA,
        )

    @pytest.mark.parametrize(
        ("rtype", "at", "obj_word", "target", "status"),
        [
            # 24-bit branch field, bits 2-25: AA and LK compare.
            (10, 0, 0x48000001, 0x480000FD, "RELOC"),  # REL24: bl callee
            (10, 0, 0x48000001, 0x480000FC, None),  # REL24: b, not bl
            (2, 0, 0x48000003, 0x48001003, "RELOC"),  # ADDR24: bla
            (2, 0, 0x48000003, 0x48001002, None),  # ADDR24: ba, not bla
            (18, 0, 0x48000001, 0x480000FD, "RELOC"),  # PLTREL24
            (18, 0, 0x48000001, 0x480000FC, None),
            (23, 0, 0x48000001, 0x480000FD, "RELOC"),  # LOCAL24PC
            (23, 0, 0x48000001, 0x4C0000FD, None),  # another primary opcode
            # 14-bit conditional branch field, bits 2-15: BO, BI, AA, LK compare.
            (11, 0, 0x41820000, 0x41820040, "RELOC"),  # REL14: beq
            (11, 0, 0x41820000, 0x40820040, None),  # REL14: bne, not beq
            (7, 0, 0x41820002, 0x41820402, "RELOC"),  # ADDR14: beqa
            (7, 0, 0x41820002, 0x41860402, None),  # ADDR14: cr1, not cr0
            # The BRTAKEN/BRNTAKEN forms also write the branch hint, bit 10.
            (12, 0, 0x41820000, 0x41A20040, "RELOC"),  # REL14_BRTAKEN: beq+
            (12, 0, 0x41820000, 0x40A20040, None),
            (13, 0, 0x41A20000, 0x41820040, "RELOC"),  # REL14_BRNTAKEN: beq-
            (13, 0, 0x41A20000, 0x41820041, None),  # LK set
            (8, 0, 0x41820002, 0x41A20402, "RELOC"),  # ADDR14_BRTAKEN
            (8, 0, 0x41820002, 0x41A20400, None),  # AA clear
            (9, 0, 0x41A20002, 0x41820402, "RELOC"),  # ADDR14_BRNTAKEN
            (9, 0, 0x41A20002, 0x41860402, None),
            # Halfword fields: r_offset is the immediate, the instruction + 2.
            (6, 2, 0x3C600000, 0x3C608040, "RELOC"),  # ADDR16_HA: lis r3
            (6, 2, 0x3C600000, 0x3C808040, None),  # lis r4, not r3
            (4, 2, 0x38630000, 0x38631234, "RELOC"),  # ADDR16_LO: addi r3,r3
            (4, 2, 0x38630000, 0x80631234, None),  # lwz, not addi
            (5, 2, 0x3C600000, 0x3C608040, "RELOC"),  # ADDR16_HI: lis r3
            (5, 2, 0x3C600000, 0x3C648040, None),  # addis r3,r4, not lis
            (3, 2, 0x38600000, 0x38601234, "RELOC"),  # ADDR16: li r3
            (3, 2, 0x38600000, 0x38801234, None),  # li r4, not r3
            (14, 2, 0x807E0000, 0x807E0010, "RELOC"),  # GOT16: lwz r3,(r30)
            (14, 2, 0x807E0000, 0x809E0010, None),  # lwz r4
            (15, 2, 0x807E0000, 0x807E0010, "RELOC"),  # GOT16_LO
            (15, 2, 0x807E0000, 0x907E0010, None),  # stw, not lwz
            (16, 2, 0x3C7E0000, 0x3C7E0001, "RELOC"),  # GOT16_HI
            (16, 2, 0x3C7E0000, 0x3C9E0001, None),
            (17, 2, 0x3C7E0000, 0x3C7E0001, "RELOC"),  # GOT16_HA
            (17, 2, 0x3C7E0000, 0x3C7F0001, None),
            (32, 2, 0x386D0000, 0x386D8010, "RELOC"),  # SDAREL16: addi r3,r13
            (32, 2, 0x386D0000, 0x388D8010, None),
            # A halfword relocation at a word boundary relocates the high half.
            (3, 0, 0x00001234, 0x80401234, "RELOC"),
            (3, 0, 0x00001234, 0x80401235, None),
            # EMB_SDA21 writes rA and the 16-bit displacement (the low 21 bits).
            (109, 2, 0x80600000, 0x806D8010, "RELOC"),  # lwz r3,g@sda21(r13)
            (109, 2, 0x80600000, 0x906D8010, None),  # stw, not lwz
            (109, 2, 0x80600000, 0x808D8010, None),  # lwz r4, not r3
            # ADDR32 is a whole word bound to its symbol in big-endian order.
            (1, 0, 0x00000000, 0x80400000, "RELOC"),
            (1, 0, 0x00000000, 0x80400100, None),  # the catalogued h, not g
            # No field model: the bytes compare as they are.
            (26, 0, 0x00000000, 0x00000010, None),  # REL32
            (37, 0, 0x00000000, 0x00000004, None),  # ADDR30
            (37, 0, 0x00000004, 0x00000004, "EXACT"),
        ],
    )
    @pytest.mark.parametrize("last", [False, True])
    def test_relocation_masks_only_its_field(
        self,
        tmp_path: Path,
        rtype: int,
        at: int,
        obj_word: int,
        target: int,
        status: str | None,
        last: bool,
    ) -> None:
        result = self._compare(tmp_path, rtype, at, obj_word, target, last)
        assert result.matched is (status is not None), result.message
        if status is not None:
            assert result.status == status

    @pytest.mark.parametrize("rtype", [3, 4, 5, 6, 14, 15, 16, 17, 32, 109])
    def test_halfword_relocation_leaves_the_next_instruction_compared(
        self, tmp_path: Path, rtype: int
    ) -> None:
        from bin_util import make_ppc_obj

        from rebrew.compiler.compile import compile_and_compare

        # lwz r3,0(r3) then nop; the target's next instruction is li r3,0.
        obj = make_ppc_obj(tmp_path / "f.o", [0x80630000, _PPC_NOP], [(2, rtype, "g")])
        result = compile_and_compare(
            SimpleNamespace(arch="ppc32", check_known_bindings=False),
            tmp_path / "f.c",
            "f",
            (0x80630010_38600000).to_bytes(8, "big"),
            "",
            _precompiled_obj=str(obj),
            _accept_batch=False,
            name_to_va=_PPC_NAME_TO_VA,
            section_va=_PPC_SECTION_VA,
        )
        assert not result.matched, result.message

    def test_strict_comparison_refuses_an_unbound_field(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        matched, _count, _total, valid, invalid = smart_reloc_compare(
            (0x48000001).to_bytes(4, "big"),
            (0x480000FD).to_bytes(4, "big"),
            [CoffRelocRecord(0, 10, "callee", "elf-ppc")],
            name_to_va=_PPC_NAME_TO_VA,
            section_va=_PPC_SECTION_VA,
            strict=True,
        )
        assert not matched
        assert (valid, invalid) == ([], [0])

    def test_round_trip_links_a_branch_in_the_records_byte_order(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        linked = apply_coff_relocations(
            (0x48000001).to_bytes(4, "big"),
            [CoffRelocRecord(0, 10, "callee", "elf-ppc")],
            _PPC_NAME_TO_VA.get,
            section_va=_PPC_SECTION_VA,
        )
        assert linked == (0x48000101).to_bytes(4, "big")


_PPC_BLR = 0x4E800020


def _compare_ppc_object(tmp_path: Path, obj: Path, target: int) -> Any:
    """Compare ``f``, three words with *target* in the middle, against *obj*."""
    return _compare_ppc_object_words(tmp_path, obj, [_PPC_NOP, target, _PPC_BLR])


def _compare_ppc_object_words(tmp_path: Path, obj: Path, words: list[int]) -> Any:
    """Compare ``f`` in *obj* with the big-endian *words*."""
    from rebrew.compiler.compile import compile_and_compare

    return compile_and_compare(
        SimpleNamespace(arch="ppc32", check_known_bindings=False),
        tmp_path / "f.c",
        "f",
        b"".join(word.to_bytes(4, "big") for word in words),
        "",
        _precompiled_obj=str(obj),
        _accept_batch=False,
        name_to_va=_PPC_NAME_TO_VA,
        section_va=_PPC_SECTION_VA,
    )


class TestPpcCoffRelocationFields:
    """``IMAGE_REL_PPC_*`` relocations of a POWERPCBE COFF object mask only their field."""

    def _compare(
        self, tmp_path: Path, relocs: list[tuple[int, int]], obj_word: int, target: int
    ) -> Any:
        from bin_util import make_coff_obj

        code = b"".join(word.to_bytes(4, "big") for word in [_PPC_NOP, obj_word, _PPC_BLR])
        obj = tmp_path / "f.obj"
        obj.write_bytes(
            make_coff_obj(
                code,
                relocs=[(4 + at, rtype, "g") for at, rtype in relocs],
                func_symbol="f",
                machine=0x01F2,
            )
        )
        return _compare_ppc_object(tmp_path, obj, target)

    @pytest.mark.parametrize(
        ("rtype", "at", "obj_word", "target", "status"),
        [
            (0x06, 0, 0x48000001, 0x480000FD, "RELOC"),  # REL24: bl
            (0x06, 0, 0x48000001, 0x480000FC, None),  # b, not bl
            (0x06, 0, 0x48000001, 0x48000103, None),  # bla, not bl
            (0x03, 0, 0x48000003, 0x48001003, "RELOC"),  # ADDR24: bla
            (0x03, 0, 0x48000003, 0x48001002, None),  # ba, not bla
            (0x07, 0, 0x41820000, 0x41820040, "RELOC"),  # REL14: beq
            (0x07, 0, 0x41820000, 0x40820040, None),  # bne, not beq
            (0x07, 0, 0x41820000, 0x41A20040, None),  # the hint, with no BRTAKEN flag
            (0x0207, 0, 0x41820000, 0x41A20040, "RELOC"),  # REL14 | BRTAKEN: the hint too
            (0x0207, 0, 0x41820000, 0x40A20040, None),
            (0x05, 0, 0x41820002, 0x41820402, "RELOC"),  # ADDR14
            (0x05, 0, 0x41820002, 0x41860402, None),  # cr1, not cr0
            (0x0405, 0, 0x41A20002, 0x41820402, "RELOC"),  # ADDR14 | BRNTAKEN
            (0x0405, 0, 0x41A20002, 0x40820402, None),
            (0x09, 0, 0x80620000, 0x80620010, "RELOC"),  # TOCREL14
            (0x09, 0, 0x80620000, 0x80620011, None),  # the low two bits are not the field
            # 16-bit immediates, recorded on the instruction or on its low halfword.
            (0x10, 0, 0x3C600000, 0x3C608040, "RELOC"),  # REFHI: lis r3
            (0x10, 0, 0x3C600000, 0x3C808040, None),  # lis r4
            (0x11, 2, 0x38630000, 0x38631234, "RELOC"),  # REFLO: addi r3,r3
            (0x11, 2, 0x38630000, 0x80631234, None),  # lwz, not addi
            (0x04, 0, 0x38600000, 0x38601234, "RELOC"),  # ADDR16: li r3
            (0x04, 2, 0x38600000, 0x38801234, None),  # li r4
            (0x08, 0, 0x80620000, 0x80621234, "RELOC"),  # TOCREL16
            (0x08, 0, 0x80620000, 0x90621234, None),
            (0x0F, 0, 0x386D0000, 0x386D0010, "RELOC"),  # SECREL16
            (0x0F, 0, 0x386D0000, 0x388D0010, None),
            (0x13, 2, 0x386D0000, 0x386D0010, "RELOC"),  # SECRELLO
            (0x13, 2, 0x386D0000, 0x386C0010, None),
            (0x14, 0, 0x3C6D0000, 0x3C6D0001, "RELOC"),  # SECRELHI
            (0x14, 0, 0x3C6D0000, 0x3C8D0001, None),
            (0x15, 2, 0x806D0000, 0x806D8010, "RELOC"),  # GPREL
            (0x15, 2, 0x806D0000, 0x906D8010, None),
            (0x10, 1, 0x3C600000, 0x3C608040, None),  # an odd offset has no field
            # Whole words.
            (0x02, 0, 0x00000000, 0x80400000, "RELOC"),  # ADDR32 bound to g
            (0x02, 0, 0x00000000, 0x80400100, None),  # the catalogued h
            (0x0B, 0, 0x00000000, 0x00001234, "RELOC"),  # SECREL
            (0x0A, 0, 0x00000000, 0x00401234, "RELOC"),  # ADDR32NB
            # No patch, or no field model: the bytes compare as they are.
            (0x00, 0, 0x48000001, 0x480000FD, None),  # ABSOLUTE
            (0x00, 0, 0x48000001, 0x48000001, "EXACT"),
            (0x01, 0, 0x00000000, 0x00000004, None),  # ADDR64
            (0x0C, 0, 0x00000000, 0x00000001, None),  # SECTION
            (0x16, 0, 0x00000000, 0x00000001, None),  # TOKEN
        ],
    )
    def test_relocation_masks_only_its_field(
        self, tmp_path: Path, rtype: int, at: int, obj_word: int, target: int, status: str | None
    ) -> None:
        result = self._compare(tmp_path, [(at, rtype)], obj_word, target)
        assert result.matched is (status is not None), result.message
        if status is not None:
            assert result.status == status

    @pytest.mark.parametrize("rtype", [0x04, 0x08, 0x0F, 0x10, 0x11, 0x13, 0x14, 0x15])
    def test_halfword_relocation_leaves_the_next_instruction_compared(
        self, tmp_path: Path, rtype: int
    ) -> None:
        from bin_util import make_coff_obj

        # lwz r3,0(r3), recorded on its halfword, then nop; the target's next is li r3,0.
        code = b"".join(word.to_bytes(4, "big") for word in [0x80630000, _PPC_NOP, _PPC_BLR])
        obj = tmp_path / "f.obj"
        obj.write_bytes(
            make_coff_obj(code, relocs=[(2, rtype, "g")], func_symbol="f", machine=0x01F2)
        )
        result = _compare_ppc_object_words(tmp_path, obj, [0x80630010, 0x38600000, _PPC_BLR])
        assert not result.matched, result.message

    def test_pair_after_refhi_writes_nothing(self, tmp_path: Path) -> None:
        relocs = [(0, 0x10), (0, 0x12)]  # REFHI, then its PAIR on the same instruction
        assert self._compare(tmp_path, relocs, 0x3C600000, 0x3C608040).status == "RELOC"
        assert not self._compare(tmp_path, relocs, 0x3C600000, 0x3C808040).matched

    def test_round_trip_refuses_a_type_it_cannot_link(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

        with pytest.raises(NotImplementedError, match="coff-ppc"):
            apply_coff_relocations(
                (0x48000001).to_bytes(4, "big"),
                [CoffRelocRecord(0, 0x06, "callee", "coff-ppc")],
                _PPC_NAME_TO_VA.get,
                section_va=_PPC_SECTION_VA,
            )


class TestPpcMachoRelocationFields:
    """``PPC_RELOC_*`` relocations of a PowerPC Mach-O object mask only their field."""

    _LONG, _PREDICTED, _SHORT = 2, 3, 1  # r_length

    def _compare(
        self,
        tmp_path: Path,
        relocs: list[tuple[int, int, str | int | None, int]],
        obj_word: int,
        target: int,
    ) -> Any:
        from bin_util import make_macho_ppc_obj

        obj = make_macho_ppc_obj(tmp_path / "f.o", [_PPC_NOP, obj_word, _PPC_BLR], relocs)
        return _compare_ppc_object(tmp_path, obj, target)

    @pytest.mark.parametrize(
        ("r_type", "r_length", "obj_word", "target", "status"),
        [
            (3, 2, 0x48000001, 0x480000FD, "RELOC"),  # BR24: bl
            (3, 2, 0x48000001, 0x480000FC, None),  # b, not bl
            (3, 2, 0x48000001, 0x48000103, None),  # bla, not bl
            (2, 2, 0x41820000, 0x41820040, "RELOC"),  # BR14: beq
            (2, 2, 0x41820000, 0x41A20040, None),  # the hint: ld keeps it
            (2, 2, 0x41820000, 0x40820040, None),  # bne, not beq
            (2, 3, 0x41820000, 0x41A20040, "RELOC"),  # predicted BR14: ld may flip the hint
            (2, 3, 0x41820000, 0x40820040, None),
            (7, 2, 0x80620000, 0x80620010, "RELOC"),  # LO14
            (7, 2, 0x80620000, 0x80620011, None),
            # A 4-byte VANILLA is an address, bound to its symbol.
            (0, 2, 0x00000000, 0x80400000, "RELOC"),
            (0, 2, 0x00000000, 0x80400100, None),  # the catalogued h
            (0, 1, 0x00000000, 0x80400000, None),  # a 2-byte VANILLA has no field model
            (9, 2, 0x00000000, 0x80400000, None),  # PB_LA_PTR
            (13, 2, 0x48000001, 0x480000FD, None),  # JBSR
        ],
    )
    def test_relocation_masks_only_its_field(
        self,
        tmp_path: Path,
        r_type: int,
        r_length: int,
        obj_word: int,
        target: int,
        status: str | None,
    ) -> None:
        result = self._compare(tmp_path, [(4, r_type, "_g", r_length)], obj_word, target)
        assert result.matched is (status is not None), result.message
        if status is not None:
            assert result.status == status

    @pytest.mark.parametrize(
        ("r_type", "obj_word", "target", "matches"),
        [
            (6, 0x3C600000, 0x3C608040, True),  # HA16: lis r3
            (6, 0x3C600000, 0x3C808040, False),  # lis r4
            (4, 0x3C600000, 0x3C608040, True),  # HI16
            (4, 0x3C600000, 0x3C648040, False),  # addis r3,r4
            (5, 0x38630000, 0x38631234, True),  # LO16: addi r3,r3
            (5, 0x38630000, 0x80631234, False),  # lwz, not addi
        ],
    )
    @pytest.mark.parametrize("scattered", [False, True])
    def test_halfword_and_its_pair(
        self,
        tmp_path: Path,
        r_type: int,
        obj_word: int,
        target: int,
        matches: bool,
        scattered: bool,
    ) -> None:
        """A PAIR's r_address is the other half of the value, never masked as an address.

        Scattered, the same types are the _SECTDIFF forms (HA16 12, HI16 10, LO16 11).
        """
        sectdiff = {6: 12, 4: 10, 5: 11}
        relocs: list[tuple[int, int, str | int | None, int]] = (
            [(4, sectdiff[r_type], 0x200, 2), (8, 1, 0x100, 2)]
            if scattered
            else [(4, r_type, "_g", 2), (8, 1, None, 2)]
        )
        result = self._compare(tmp_path, relocs, obj_word, target)
        assert result.matched is matches, result.message
        if matches:
            assert result.reloc_offsets == [4]  # not the PAIR's 8, the blr

    @pytest.mark.parametrize(("r_type", "r_length"), [(8, 2), (15, 2), (14, 2), (8, 1)])
    def test_sectdiff_words(self, tmp_path: Path, r_type: int, r_length: int) -> None:
        """SECTDIFF and LOCAL_SECTDIFF write a 4-byte word; LO14_SECTDIFF bits 2-15."""
        relocs: list[tuple[int, int, str | int | None, int]] = [
            (4, r_type, 0x200, r_length),
            (0x100, 1, 0x100, r_length),
        ]
        if r_type == 14:
            assert self._compare(tmp_path, relocs, 0x80620000, 0x80620010).status == "RELOC"
            assert not self._compare(tmp_path, relocs, 0x80620000, 0x80620011).matched
        elif r_length == 2:
            assert self._compare(tmp_path, relocs, 0x00000000, 0x00001234).status == "RELOC"
        else:
            assert not self._compare(tmp_path, relocs, 0x00000000, 0x00001234).matched
