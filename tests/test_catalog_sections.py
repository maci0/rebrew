"""Tests for rebrew.binary.sections: section parsing, globals scan, x86 utils."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from source_util import SourceFixture, write_source

from rebrew.binary.sections import (
    get_globals,
    get_text_section_size,
    has_back_jumps,
    is_all_padding,
    trim_trailing_padding,
)


class TestTrimTrailingPadding:
    @pytest.mark.parametrize(
        ("data", "expected"),
        [(b"\x55\x89\xe5\xcc\xcc", 3), (b"\xcc\xcc\xcc", 0), (b"\x55", 1), (b"", 0)],
    )
    def test_trailing_padding_length(self, data: bytes, expected: int) -> None:
        assert trim_trailing_padding(data) == expected


class TestIsAllPadding:
    @pytest.mark.parametrize(
        ("data", "expected"), [(b"\xcc\x90\xcc", True), (b"\xcc\x00", False), (b"", True)]
    )
    def test_all_padding(self, data: bytes, expected: bool) -> None:
        assert is_all_padding(data) is expected

    def test_custom_padding(self) -> None:
        assert is_all_padding(b"\xcc\x00", (0xCC, 0x00)) is True
        assert is_all_padding(b"\xcc\x00", b"\xcc") is False


class TestHasBackJumps:
    def test_near_jmp_back_into_range(self) -> None:
        # E9 rel=-5 at offset 0 with base 0x1000 → target 0x1000 (in range).
        assert has_back_jumps(b"\xe9\xfb\xff\xff\xff", 0x1000, 0x1005, 0x1000) is True

    def test_short_jmp_forward_out_of_range(self) -> None:
        # EB rel=+0 → target 0x1002 (outside [0x1000, 0x1001)).
        assert has_back_jumps(b"\xeb\x00", 0x1000, 0x1001, 0x1000) is False

    def test_near_jcc_back_into_range(self) -> None:
        # 0F 85 rel=-6 at offset 0 with base 0x1000 → target 0x1000.
        assert has_back_jumps(b"\x0f\x85\xfa\xff\xff\xff", 0x1000, 0x1006, 0x1000) is True

    def test_short_jcc_back_into_range(self) -> None:
        # 75 rel=-2 → target base+0+2-2 = base.
        assert has_back_jumps(b"\x75\xfe", 0x1000, 0x1002, 0x1000) is True

    @pytest.mark.parametrize("target", [0, 5, 9, 0x0A])
    def test_jump_back_near_section_start(self, target: int) -> None:
        # A tail at section offset 0x20 jumps back into a function at offset 0;
        # capstone prints targets of 9 or less in decimal.
        rel = (target - (0x20 + 5)) & 0xFFFFFFFF
        assert has_back_jumps(b"\xe9" + rel.to_bytes(4, "little"), 0, 0x20, 0x20) is True

    def test_no_jumps(self) -> None:
        assert has_back_jumps(b"\x55\x89\xe5", 0x1000, 0x1003, 0x1000) is False

    def test_jump_byte_inside_immediate_is_not_a_jump(self) -> None:
        # mov eax, 0xfffffbe9. The E9 is the immediate, not a near jmp.
        data = b"\xb8\xe9\xfb\xff\xff\xff"
        assert has_back_jumps(data, 0x1000, 0x1006, 0x1000) is False

    def test_jmp_after_another_instruction(self) -> None:
        # mov eax, 1; jmp rel32 back to the base.
        data = b"\xb8\x01\x00\x00\x00" + b"\xe9\xf6\xff\xff\xff"
        assert has_back_jumps(data, 0x1000, 0x100A, 0x1000) is True

    def test_opcode_filter_matches_capstone(self) -> None:
        import random

        from capstone.x86 import X86_OP_IMM

        from rebrew.binary.analysis import capstone_for

        def oracle(data: bytes) -> bool:
            return any(
                insn.mnemonic.startswith("j")
                and insn.mnemonic not in {"jcxz", "jecxz", "jrcxz"}
                and any(op.type == X86_OP_IMM and 0 <= op.imm < 0x2000 for op in insn.operands)
                for insn in capstone_for().disasm(data, 0x1000)
            )

        rng = random.Random(63)
        prefixes = [b"", b"\x66", b"\x67", b"\xf2", b"\x2e", b"\x66\x67"]
        jumps = [bytes([opcode, 0xFE]) for opcode in range(0x70, 0x80)]
        jumps += [b"\xeb\xfe", b"\xe9\xfb\xff\xff\xff"]
        jumps += [bytes([0x0F, opcode, 0xFA, 0xFF, 0xFF, 0xFF]) for opcode in range(0x80, 0x90)]
        samples = [prefix + jump for prefix in prefixes for jump in jumps]
        samples += [rng.randbytes(rng.randrange(1, 128)) for _ in range(2000)]
        for data in samples:
            assert has_back_jumps(data, 0, 0x2000, 0x1000) == oracle(data)

    def test_jecxz_is_not_a_back_jump(self) -> None:
        assert has_back_jumps(b"\xe3\xfe", 0x1000, 0x1002, 0x1000) is False


class TestGetTextSectionSize:
    def test_returns_text_size(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda _p: SimpleNamespace(text_size=0x1234),
        )
        assert get_text_section_size(Path("/tmp/fake.dll")) == 0x1234

    def test_failure_returns_zero(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda _p: (_ for _ in ()).throw(RuntimeError("bad")),
        )
        assert get_text_section_size(Path("/tmp/nope.dll")) == 0


class TestGetGlobals:
    def _scan(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, src: str) -> dict[int, dict]:
        f = tmp_path / "data.c"
        write_source(f, src, encoding="utf-8")
        return get_globals(tmp_path)

    def test_int_global(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        globals_dict = self._scan(
            tmp_path,
            monkeypatch,
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint g_counter;\n",
                {"SERVER.0x10001000": {"kind": "GLOBAL"}},
            ),
        )
        assert globals_dict[0x10001000]["name"] == "g_counter"
        assert globals_dict[0x10001000]["module"] == "SERVER"
        assert globals_dict[0x10001000]["size"] == 4

    def test_stored_extent_skips_the_type_estimator(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.data.scan import GlobalEntry

        entry = GlobalEntry(
            name="g_sized", va=0x1000, type_str="char[17]", module="GAME", annotated=True
        )
        unbound = GlobalEntry(name="g_unbound", va=0x2000, type_str="int")
        monkeypatch.setattr(
            "rebrew.data.scan.scan_globals",
            lambda *_args: SimpleNamespace(globals={entry.name: entry, unbound.name: unbound}),
        )
        monkeypatch.setattr(
            "rebrew.metadata.data.load_data_metadata",
            lambda *_args, **_kwargs: {("GAME", 0x1000): {"size": 40}},
        )
        monkeypatch.setattr(
            "rebrew.data.layout.estimate_type_size",
            lambda *_args: pytest.fail("stored extent should supply the size"),
        )
        rows = get_globals(tmp_path)
        assert list(rows) == [0x1000]
        assert rows[0x1000]["size"] == 40

    def test_char_array_global(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        globals_dict = self._scan(
            tmp_path,
            monkeypatch,
            SourceFixture(
                "/* ADDRESS: SERVER 0x10002000 */\nchar g_name[32];\n",
                {"SERVER.0x10002000": {"kind": "GLOBAL"}},
            ),
        )
        assert globals_dict[0x10002000]["name"] == "g_name"
        assert globals_dict[0x10002000]["size"] == 32

    def test_short_and_double_sizes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        src = SourceFixture(
            "/* ADDRESS: SERVER 0x10003000 */\nshort g_s;\n/* ADDRESS: SERVER 0x10004000 */\ndouble g_d;\n",
            {"SERVER.0x10003000": {"kind": "GLOBAL"}, "SERVER.0x10004000": {"kind": "GLOBAL"}},
        )
        globals_dict = self._scan(tmp_path, monkeypatch, src)
        assert globals_dict[0x10003000]["size"] == 2
        assert globals_dict[0x10004000]["size"] == 8

    def test_duplicate_va_merges_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        f1 = tmp_path / "a.c"
        f2 = tmp_path / "b.c"
        write_source(
            f1,
            "/* ADDRESS: SERVER 0x10005000 */\nint g;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10005000": {"kind": "GLOBAL"}},
        )
        write_source(
            f2,
            "/* ADDRESS: SERVER 0x10005000 */\nextern int g;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10005000": {"kind": "GLOBAL"}},
        )
        globals_dict = get_globals(tmp_path)
        assert sorted(globals_dict[0x10005000]["files"]) == ["a.c", "b.c"]

    def test_missing_decl_defaults_unknown(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        globals_dict = self._scan(
            tmp_path,
            monkeypatch,
            SourceFixture("\n", {"GAME.0x10006000": {"kind": "GLOBAL", "name": "unknown"}}),
        )
        assert globals_dict[0x10006000]["name"] == "unknown"
        assert globals_dict[0x10006000]["size"] == 4

    def test_other_target_module_is_omitted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint g_server;\n/* ADDRESS: GOLD 0x401000 */\nint g_client;\n/* ADDRESS: MSVCRT 0x10030000 */\nint __argc;\n",
                {
                    "SERVER.0x10001000": {"kind": "GLOBAL"},
                    "GOLD.0x401000": {"kind": "GLOBAL"},
                    "MSVCRT.0x10030000": {"kind": "GLOBAL"},
                },
            )
        )
        f = tmp_path / "data.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x10001000 */\nint g_server;\n/* ADDRESS: GOLD 0x401000 */\nint g_client;\n/* ADDRESS: MSVCRT 0x10030000 */\nint __argc;\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x10001000": {"kind": "GLOBAL"},
                "GOLD.0x401000": {"kind": "GLOBAL"},
                "MSVCRT.0x10030000": {"kind": "GLOBAL"},
            },
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            module="SERVER",
            target_modules={"SERVER", "GOLD"},
            source_ext=".c",
            metadata_dir=tmp_path,
        )
        globals_dict = get_globals(tmp_path, cfg)  # type: ignore[arg-type]
        assert set(globals_dict) == {0x10001000, 0x10030000}


class TestBackJumpsForward:
    def test_near_jmp_forward_out_of_range(self) -> None:
        from rebrew.binary.sections import has_back_jumps

        # E9 rel32 jmp far forward → target 0x1060+5+0x100=0x1165 (outside range)
        data = b"\xe9\x00\x01\x00\x00"
        assert has_back_jumps(data, 0x1060, 0x1080, base_offset=0x1060) is False

    def test_near_jcc_forward_out_of_range(self) -> None:
        from rebrew.binary.sections import has_back_jumps

        # 0F 85 rel32 = jnz far forward → target outside the range
        data = b"\x0f\x85\x00\x01\x00\x00"
        assert has_back_jumps(data, 0x1060, 0x1080, base_offset=0x1060) is False


class TestGetGlobalsSizes:
    def _scan(self, tmp_path: Path, decl: str) -> dict:
        from rebrew.binary.sections import get_globals

        p = tmp_path / "g.c"
        write_source(
            p,
            f"/* ADDRESS: SERVER 0x1000 */\n{decl}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        return get_globals(tmp_path)

    @pytest.mark.parametrize(
        ("decl", "size"),
        [
            ("extern char g_buf[16];", 16),
            ("extern short g_s;", 2),
            ("extern char g_c;", 1),
            ("extern double g_d;", 8),
            ("extern int g_i;", 4),
        ],
    )
    def test_decl_size(self, tmp_path: Path, decl: str, size: int) -> None:
        globals_dict = self._scan(tmp_path, decl)
        assert globals_dict[0x1000]["size"] == size

    def test_sizes_match_shared_estimator(self, tmp_path: Path) -> None:
        """get_globals must size through data_layout.estimate_type_size —
        the single source of truth (a second heuristic here drifts)."""
        from rebrew.binary.sections import get_globals
        from rebrew.data.layout import estimate_type_size

        decls = [
            "int g_a;",
            "extern short g_b;",
            "char g_c[16];",
            "extern double g_d;",
            "extern char *g_e;",
            "unsigned long g_f;",
            "int g_g[0x10];",
            "extern DWORD g_h;",
            "struct Foo g_i;",
            "int g_shorty;",
        ]
        src = "".join(
            SourceFixture(
                f"/* ADDRESS: SERVER 0x{4096 + i * 256:x} */\n{d}\n",
                {f"SERVER.0x{4096 + i * 256:x}": {"kind": "GLOBAL"}},
            )
            for i, d in enumerate(decls)
        )
        p = tmp_path / "g.c"
        write_source(p, src, encoding="utf-8")
        globals_dict = get_globals(tmp_path)
        assert len(globals_dict) == len(decls)
        for i, d in enumerate(decls):
            assert globals_dict[0x1000 + i * 0x100]["size"] == estimate_type_size(d)


class TestSectionsFromInfo:
    """The .data → .data + .bss split mirrors the loader's BSS model."""

    @staticmethod
    def _info(**sections: object) -> Any:
        from rebrew.formats.binary_model import BinaryInfo, SectionInfo

        info = BinaryInfo(path=Path("/fake/x.dll"), format="pe")
        for name, (va, size, raw, off) in sections.items():
            info.sections[name] = SectionInfo(
                name=name, va=va, size=size, file_offset=off, raw_size=raw
            )
        return info

    def test_data_without_bss_tail_passes_through(self) -> None:
        from rebrew.binary.sections import sections_from_info

        info = self._info(
            **{".text": (0x1000, 0x40, 0x40, 0x400), ".data": (0x2000, 0x20, 0x20, 0x800)}
        )
        sections = sections_from_info(info)
        assert set(sections) == {".text", ".data"}
        assert sections[".data"] == {"va": 0x2000, "size": 0x20, "fileOffset": 0x800}

    def test_data_splits_bss_zero_fill_tail(self) -> None:
        from rebrew.binary.sections import sections_from_info

        # raw 0x10 of 0x30 virtual: 0x20 zero-fill tail becomes .bss.
        info = self._info(**{".data": (0x2000, 0x30, 0x10, 0x800)})
        sections = sections_from_info(info)
        assert sections[".data"] == {"va": 0x2000, "size": 0x10, "fileOffset": 0x800}
        assert sections[".bss"] == {"va": 0x2010, "size": 0x20, "fileOffset": 0}

    def test_raw_larger_than_virtual_never_splits(self) -> None:
        from rebrew.binary.sections import sections_from_info

        info = self._info(**{".data": (0x2000, 0x10, 0x30, 0x800)})
        assert set(sections_from_info(info)) == {".data"}
