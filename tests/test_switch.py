"""Tests for rebrew.binary.switch — jump-table switch dispatch decoding."""

import struct
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from bin_util import make_pe

from rebrew.binary.switch import find_switches
from rebrew.formats.binary_model import BinaryInfo, SectionInfo

IMAGE_BASE = 0x400000
TEXT_VA = 0x401000


def _switch_pe(table_entries: list[int], bounds: int) -> bytes:
    """PE whose .text starts with a bounds-checked jump-table dispatch.

    Layout: cmp ecx, bounds; ja default; mov edx, ecx; jmp [edx*4 + TABLE];
    default: ret; then the TABLE of handler VAs.  Returns the PE bytes.
    """
    code = bytearray()
    code += bytes([0x83, 0xF9, bounds])  # cmp ecx, <bounds>
    # ja → the ret after the jmp
    code += bytes([0x77, 0x09])
    code += bytes([0x8B, 0xD1])  # mov edx, ecx (index copy)
    table_va = TEXT_VA + len(code) + 7 + 1  # table sits after the jmp + ret
    code += bytes([0xFF, 0x24, 0x95]) + struct.pack("<I", table_va)
    code += bytes([0xC3])  # default: ret
    for entry in table_entries:
        code += struct.pack("<I", entry)
    # Pad so virtual size covers handler VAs (entries must point into the
    # image to count as cases). Capped: out-of-image garbage entries
    # (sparse-table tests) never pad.
    pad_to = max([h - TEXT_VA + 1 for h in table_entries if TEXT_VA <= h < TEXT_VA + 0x1000] + [0])
    if len(code) < pad_to:
        code += bytes([0xC3]) * (pad_to - len(code))
    return make_pe(bytes(code))


def _switch_pe64(table_entries: list[int], bounds: int) -> bytes:
    """64-bit PE with a bounds-checked qword dispatch (cmp rcx; mov rax,rcx; jmp [rax*8+TABLE])."""
    import lief

    code = bytearray()
    code += bytes([0x48, 0x83, 0xF9, bounds])  # cmp rcx, <bounds>
    code += bytes([0x77, 0x0E])  # ja default
    code += bytes([0x48, 0x89, 0xC8])  # mov rax, rcx
    table_va = TEXT_VA + 0x11  # table after cmp + ja + mov + jmp + ret
    code += bytes([0xFF, 0x24, 0xC5]) + struct.pack("<I", table_va)
    code += bytes([0xC3])  # default: ret
    for entry in table_entries:
        code += struct.pack("<Q", entry)
    pe = make_pe(bytes(code))
    # Flip the machine to AMD64 so load_binary reports x86_64.
    blob = bytearray(pe)
    struct.pack_into("<H", blob, 0x80 + 4, 0x8664)
    assert lief.PE.parse(bytes(blob)) is not None
    # Pad so the virtual size covers the handler VAs (entries must point
    # into the image to count as cases).
    pad_to = max([h - TEXT_VA + 1 for h in table_entries if h >= TEXT_VA] + [0])
    if len(code) < pad_to:
        code += bytes([0xC3]) * (pad_to - len(code))
        pe = make_pe(bytes(code))
        blob = bytearray(pe)
        struct.pack_into("<H", blob, 0x80 + 4, 0x8664)
    return bytes(blob)


def _cfg(pe_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        target_binary=pe_path,
        root=pe_path.parent,
        reversed_dir=pe_path.parent / "src" / "SERVER",
        target_name="SERVER",
        arch="x86_32",
    )


def _cfg64(pe_path: Path) -> SimpleNamespace:
    cfg = _cfg(pe_path)
    cfg.arch = "x86_64"
    return cfg


class TestFindSwitches:
    def test_decodes_bounds_checked_dispatch(self, tmp_path: Path) -> None:
        handlers = [0x401020, 0x401025, 0x401030, 0x401035]
        pe = tmp_path / "switch.exe"
        pe.write_bytes(_switch_pe(handlers, 3))
        switches = find_switches(_cfg(pe), TEXT_VA)
        assert len(switches) == 1
        sw = switches[0]
        assert sw["table_va"] == 0x40100F
        assert sw["bounds"] == 3
        assert sw["entries"] == 4
        assert sw["cases"] == [(i, h) for i, h in enumerate(handlers)]

    def test_bounded_zero_slot_is_not_the_end_of_the_table(self, tmp_path: Path) -> None:
        """A known bound skips a zero slot the way it skips any other
        out-of-image entry. A zero dword used to end the 32-bit read."""
        handlers = [0, TEXT_VA + 0x20, TEXT_VA + 0x21]
        pe = tmp_path / "zero.exe"
        pe.write_bytes(_switch_pe(handlers, 2))
        sw = find_switches(_cfg(pe), TEXT_VA)[0]
        assert sw["bounds"] == 2
        assert sw["cases"] == [(1, TEXT_VA + 0x20), (2, TEXT_VA + 0x21)]

    def test_bounds_limits_entry_count(self, tmp_path: Path) -> None:
        """The bounds check caps the table read even when more data follows."""
        handlers = [0x401020, 0x401025]
        pe = tmp_path / "switch.exe"
        pe.write_bytes(_switch_pe(handlers, 1))
        sw = find_switches(_cfg(pe), TEXT_VA)[0]
        assert sw["entries"] == 2
        assert sw["cases"] == [(0, 0x401020), (1, 0x401025)]

    def test_no_dispatch_returns_empty(self, tmp_path: Path) -> None:
        """A plain function with no indirect jmp → empty result."""
        code = bytes.fromhex("55 8b ec 83 ec 08 b8 01 00 00 00 c9 c3")
        pe = tmp_path / "plain.exe"
        pe.write_bytes(make_pe(code))
        assert find_switches(_cfg(pe), TEXT_VA) == []

    def test_missing_binary_returns_empty(self, tmp_path: Path) -> None:
        pe = tmp_path / "absent.exe"  # does not exist
        assert find_switches(_cfg(pe), TEXT_VA) == []

    def test_missing_binary_warns_not_debug_only(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An unreadable binary must warn at the default level.

        A DEBUG-only record is dropped at WARNING, so the CLI printed the
        same "No jump-table dispatch found" for a failed read as for a
        readable function with none — an exhaustive negative that never ran.
        """
        import logging

        pe = tmp_path / "absent.exe"
        with caplog.at_level(logging.WARNING, logger="rebrew.binary.switch"):
            assert find_switches(_cfg(pe), TEXT_VA) == []
        assert any("switch dispatch read failed" in r.message for r in caplog.records)

    @pytest.mark.parametrize("window", ["0", "-1"])
    def test_cli_rejects_non_positive_window(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, window: str
    ) -> None:
        """--window 0/-1 can scan no bytes; exit 2, not "no dispatch" exit 0."""
        from typer.testing import CliRunner

        import rebrew.binary.switch as switch

        pe = tmp_path / "switch.exe"
        pe.write_bytes(_switch_pe([TEXT_VA + 0x20], 0))
        monkeypatch.setattr(switch, "require_config", lambda **kwargs: _cfg(pe))
        result = CliRunner().invoke(switch.app, ["--window", window, "--json", hex(TEXT_VA)])
        assert result.exit_code == 2, result.output
        assert "Invalid value for '--window'" in result.output, result.output


class TestDispatchHeaderWidth:
    """The human header must show the operand the tool actually decoded, not a
    hardcoded dword/*4 (wrong on 64-bit and 16-bit targets)."""

    def _run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry_width: int, index_reg: str
    ) -> str:
        from typer.testing import CliRunner

        import rebrew.binary.switch as sw_mod

        binary = tmp_path / "x.exe"
        binary.write_bytes(b"MZ")
        cfg = _cfg(binary)
        cfg.arch = "x86_64" if entry_width == 8 else "x86_32"
        monkeypatch.setattr(sw_mod, "require_config", lambda target=None, json_mode=False: cfg)
        monkeypatch.setattr(
            sw_mod,
            "find_switches",
            lambda c, va, window=512: [
                {
                    "jmp_va": 0x401010,
                    "index_reg": index_reg,
                    "table_va": 0x401020,
                    "bounds": 2,
                    "cases": [],
                    "entries": 0,
                    "entry_width": entry_width,
                }
            ],
        )
        return CliRunner().invoke(sw_mod.app, ["0x401000"]).output

    def test_64bit_header_shows_qword_scale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out = self._run(tmp_path, monkeypatch, 8, "rax")
        assert "qword ptr [rax*8 + 0x00401020]" in out
        assert "dword ptr" not in out

    def test_32bit_header_keeps_dword_scale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out = self._run(tmp_path, monkeypatch, 4, "edx")
        assert "dword ptr [edx*4 + 0x00401020]" in out

    def test_16bit_header_shows_base_form(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out = self._run(tmp_path, monkeypatch, 2, "bx")
        assert "word ptr [bx + 0x00401020]" in out


class TestScanAll:
    @pytest.mark.parametrize("address", [0, 0x01031150])
    def test_scan_all_console_no_double_prefix(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        address: int,
    ) -> None:
        import json as _json

        from rebrew.binary.switch import _scan_all

        (tmp_path / "function_structure.json").write_text(
            _json.dumps([{"va": address, "size": 144, "name": f"fcn.{address:08x}"}]),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.exe",
            root=tmp_path,
            reversed_dir=tmp_path,
            target_name="SERVER",
        )
        monkeypatch.setattr(
            "rebrew.binary.switch.find_switches",
            lambda c, va, window=512: [{"entries": 3}] if va == address else [],
        )
        import contextlib

        from typer import Exit

        with contextlib.suppress(Exit):
            _scan_all(cfg, 512, False)
        out = capsys.readouterr().err  # console → stderr
        assert f"0x{address:08x}" in out
        assert "0x0x" not in out

    @pytest.mark.parametrize(
        ("plain_size", "switch_size", "found"),
        [
            # The table starts at the end of the switch function, outside its size.
            (6, 15, [TEXT_VA + 16]),
            # Without a size the window is the limit, so the plain function reaches its neighbor.
            (0, 0, [TEXT_VA, TEXT_VA + 16]),
            (6, 0, [TEXT_VA + 16]),
        ],
    )
    def test_all_reads_a_function_up_to_its_size(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        plain_size: int,
        switch_size: int,
        found: list[int],
    ) -> None:
        import json as _json

        from cli_json import cli_payload
        from typer.testing import CliRunner

        import rebrew.binary.switch as switch

        start = TEXT_VA + 16
        plain = b"\xb8\x01\x00\x00\x00\xc3".ljust(16, b"\x90")  # mov eax, 1; ret
        dispatch = b"\x83\xf9\x02\x77\x09\x8b\xd1\xff\x24\x95" + struct.pack("<I", start + 15)
        table = struct.pack("<I", start + 14) * 3
        pe = tmp_path / "two.exe"
        pe.write_bytes(make_pe(plain + dispatch + b"\xc3" + table))
        rows = [
            {"va": TEXT_VA, "name": "plain", "size": plain_size},
            {"va": start, "name": "sw", "size": switch_size},
        ]
        (tmp_path / "function_structure.json").write_text(_json.dumps(rows), encoding="utf-8")
        cfg = _cfg(pe)
        cfg.reversed_dir = tmp_path
        monkeypatch.setattr(switch, "require_config", lambda **_kw: cfg)
        payload = cli_payload(CliRunner().invoke(switch.app, ["--all", "--json"]))
        assert [int(row["va"], 16) for row in payload["with_dispatches"]] == found
        assert payload["count"] == len(found)
        assert all(row["cases"] == 3 for row in payload["with_dispatches"])

    @pytest.mark.parametrize(
        ("size", "options", "found", "said"),
        [
            (6, [], 0, "No jump-table dispatch found in the 6 B of the function at 0x00401000."),
            (6, ["--window", "64"], 1, ""),
            (0, ["--window", "8"], 0, "found in the first 8 B at 0x00401000."),
            (
                600,
                ["--window", "8"],
                0,
                "in the first 8 B at 0x00401000; the function has 600 B. hint: --window 600",
            ),
            (0, [], 1, ""),
        ],
    )
    def test_one_function_is_read_up_to_its_size(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        size: int,
        options: list[str],
        found: int,
        said: str,
    ) -> None:
        import json as _json

        from cli_json import cli_payload
        from typer.testing import CliRunner

        import rebrew.binary.switch as switch

        start = TEXT_VA + 16
        plain = b"\xb8\x01\x00\x00\x00\xc3".ljust(16, b"\x90")  # mov eax, 1; ret
        dispatch = b"\x83\xf9\x02\x77\x09\x8b\xd1\xff\x24\x95" + struct.pack("<I", start + 15)
        pe = tmp_path / "two.exe"
        pe.write_bytes(make_pe(plain + dispatch + b"\xc3" + struct.pack("<I", start + 14) * 3))
        rows = [{"va": TEXT_VA, "name": "plain", "size": size}]
        (tmp_path / "function_structure.json").write_text(_json.dumps(rows), encoding="utf-8")
        cfg = _cfg(pe)
        cfg.reversed_dir = tmp_path
        monkeypatch.setattr(switch, "require_config", lambda **_kw: cfg)
        args = [*options, hex(TEXT_VA)]
        payload = cli_payload(CliRunner().invoke(switch.app, ["--json", *args]))
        assert len(payload["switches"]) == found
        text = " ".join(CliRunner().invoke(switch.app, args).stderr.split())
        assert said in text
        assert ("No jump-table dispatch" in text) is (found == 0)

    def test_stops_at_non_image_entry_despite_bounds(self, tmp_path: Path) -> None:
        """A bounded table omits slots whose targets fall outside the image."""
        # bounds=5 but only 2 real handlers; entries 2-5 are out-of-image.
        handlers = [TEXT_VA + 0x30, TEXT_VA + 0x31, 0x00000100, 0xDEADBEEF, 0, 0]
        pe = tmp_path / "switch.exe"
        pe.write_bytes(_switch_pe(handlers, 5))
        sw = find_switches(_cfg(pe), TEXT_VA)[0]
        assert sw["entries"] == 2
        assert sw["cases"] == [(0, TEXT_VA + 0x30), (1, TEXT_VA + 0x31)]


class TestMaskBoundedDispatch:
    """MSVC memcpy/memmove byte-tail dispatches bound the index with
    `and reg, mask` (not `cmp`) and leave slot 0 of the table dead (the
    alignment guard makes the index >= 1) — the slot overlaps the preceding
    jmp's displacement and reads as an out-of-image pointer."""

    def _mask_pe(self, mask: int, dead_slot: int) -> bytes:
        code = bytearray()
        code += bytes([0x83, 0xE0, mask])  # and eax, <mask>
        table_va = TEXT_VA + 0x0A  # table right after the jmp
        code += bytes([0xFF, 0x24, 0x85]) + struct.pack("<I", table_va)
        # table: dead slot 0 + three real handlers (code right after the table)
        handlers = [TEXT_VA + 0x1A, TEXT_VA + 0x1B, TEXT_VA + 0x1C]
        code += struct.pack("<I", dead_slot)
        for h in handlers:
            code += struct.pack("<I", h)
        for _ in range(3):
            code += bytes([0xC3])  # handlers: ret
        return make_pe(bytes(code))

    def test_mask_bounds_decode_dead_slot_zero(self, tmp_path: Path) -> None:
        """`and eax, 3` bounds the table and the dead leading slot is
        skipped, not treated as the end of the table.  Regression: these
        dispatches reported `entries: 0` (found across win2k-sndrec32,
        win2k-pinball, win2k-sndvol32)."""
        pe = tmp_path / "mask.exe"
        pe.write_bytes(self._mask_pe(3, 0x900100D1))
        sw = find_switches(_cfg(pe), TEXT_VA)[0]
        assert sw["bounds"] == 3
        assert sw["entries"] == 3
        assert sw["cases"] == [
            (1, TEXT_VA + 0x1A),
            (2, TEXT_VA + 0x1B),
            (3, TEXT_VA + 0x1C),
        ]

    def test_non_mask_and_not_a_bound(self, tmp_path: Path) -> None:
        """`and eax, 0x40` (a flag test, not an index mask) must not bound
        the dispatch — the table read stays unbounded and stops at the
        out-of-image dead slot."""
        pe = tmp_path / "flag.exe"
        pe.write_bytes(self._mask_pe(0x40, 0x900100D1))
        sw = find_switches(_cfg(pe), TEXT_VA)[0]
        assert sw["bounds"] is None
        assert sw["entries"] == 0

    def test_64bit_rax_mask_bounds_the_table(self, tmp_path: Path) -> None:
        """``and rax, 3`` is the same index mask on a qword dispatch."""
        code = bytearray()
        code += bytes([0x48, 0x83, 0xE0, 0x03])  # and rax, 3
        table_va = TEXT_VA + len(code) + 7
        code += bytes([0xFF, 0x24, 0xC5]) + struct.pack("<I", table_va)
        handlers = [TEXT_VA + 0x30, TEXT_VA + 0x31, TEXT_VA + 0x32]
        code += struct.pack("<Q", 0x900100D1)  # dead slot 0, outside the image
        for handler in handlers:
            code += struct.pack("<Q", handler)
        pad_to = max(handler - TEXT_VA + 1 for handler in handlers)
        if len(code) < pad_to:
            code += bytes([0xC3]) * (pad_to - len(code))
        blob = bytearray(make_pe(bytes(code)))
        struct.pack_into("<H", blob, 0x80 + 4, 0x8664)
        pe = tmp_path / "mask64.exe"
        pe.write_bytes(blob)
        sw = find_switches(_cfg64(pe), TEXT_VA)[0]
        assert sw["bounds"] == 3
        assert sw["cases"] == [(index, handler) for index, handler in enumerate(handlers, start=1)]


class TestArchDerivedMode:
    """The disassembler mode and entry width follow the target arch."""

    def test_64bit_qword_dispatch(self, tmp_path: Path) -> None:
        handlers = [0x401020, 0x401028, 0x401030]
        pe = tmp_path / "sw64.exe"
        pe.write_bytes(_switch_pe64(handlers, 2))
        switches = find_switches(_cfg64(pe), TEXT_VA)
        assert len(switches) == 1
        sw = switches[0]
        # Dataflow: `cmp rcx, 2` feeds the scaled rax via `mov rax, rcx`.
        assert sw["bounds"] == 2
        assert sw["cases"] == [(i, h) for i, h in enumerate(handlers)]

    def test_32bit_ignores_qword_scale(self, tmp_path: Path) -> None:
        """A *8-scaled dispatch is not a 32-bit jump table."""
        handlers = [0x401020, 0x401028]
        pe = tmp_path / "sw64.exe"
        pe.write_bytes(_switch_pe64(handlers, 1))
        assert find_switches(_cfg(pe), TEXT_VA) == []


class TestBoundDataflow:
    """The bound compare must feed the table index register."""

    def _unrelated_cmp_pe(self) -> bytes:
        code = bytearray()
        code += bytes([0x83, 0xF8, 0x05])  # cmp eax, 5 (unrelated register)
        code += bytes([0x8B, 0xD1])  # mov edx, ecx (index copy)
        table_va = TEXT_VA + 0x0D  # table after cmp + mov + jmp + ret
        code += bytes([0xFF, 0x24, 0x95]) + struct.pack("<I", table_va)
        for h in (TEXT_VA + 0x20, TEXT_VA + 0x21):
            code += struct.pack("<I", h)
        code += bytes([0xC3, 0xC3])
        return make_pe(bytes(code))

    def test_unrelated_cmp_rejected(self, tmp_path: Path) -> None:
        pe = tmp_path / "unrel.exe"
        pe.write_bytes(self._unrelated_cmp_pe())
        sw = find_switches(_cfg(pe), TEXT_VA)[0]
        assert sw["bounds"] is None

    def test_copied_index_cmp_accepted(self, tmp_path: Path) -> None:
        """`cmp ecx, N` + `mov edx, ecx` + `jmp [edx*4+table]` binds."""
        handlers = [TEXT_VA + 0x20, TEXT_VA + 0x21]
        pe = tmp_path / "copy.exe"
        code = bytearray()
        code += bytes([0x83, 0xF9, 0x01])  # cmp ecx, 1
        code += bytes([0x8B, 0xD1])  # mov edx, ecx
        table_va = TEXT_VA + 0x0D  # table after cmp + mov + jmp + ret
        code += bytes([0xFF, 0x24, 0x95]) + struct.pack("<I", table_va)
        code += bytes([0xC3])
        for h in handlers:
            code += struct.pack("<I", h)
        code += bytes([0xC3]) * 0x20  # cover the handler VAs (in-image rule)
        pe.write_bytes(make_pe(bytes(code)))
        sw = find_switches(_cfg(pe), TEXT_VA)[0]
        assert sw["bounds"] == 1
        assert sw["cases"] == [(0, handlers[0]), (1, handlers[1])]


class TestVaInImageVirtualSize:
    """``section_at_va`` (the production containment check) honors the
    virtual extent, falling back to raw size when virtual size is zero."""

    def _info(self, size: int, raw_size: int) -> BinaryInfo:
        return BinaryInfo(
            path=Path("synthetic.pe"),
            format="pe",
            sections={
                ".text": SectionInfo(
                    name=".text", va=0x401000, size=size, file_offset=0, raw_size=raw_size
                ),
            },
        )

    def test_virtual_extent_counts(self) -> None:
        from rebrew.formats.binary_model import section_at_va

        info = self._info(size=0x1000, raw_size=0x200)
        assert section_at_va(info, 0x401800) is not None
        assert section_at_va(info, 0x402000) is None

    def test_zero_virtual_falls_back_to_raw(self) -> None:
        from rebrew.formats.binary_model import section_at_va

        info = self._info(size=0, raw_size=0x200)
        assert section_at_va(info, 0x401100) is not None
        assert section_at_va(info, 0x401300) is None


def test_an_unmapped_elf_section_is_no_handler() -> None:
    """``.comment`` lies at address 0, so a zero after the table looked like a handler."""
    from rebrew.binary.switch import _read_table

    table = 0x402000
    data = struct.pack("<3Q", 0x401000, 0x401010, 0)
    info = BinaryInfo(
        path=Path("game"),
        format="elf",
        arch="x86_64",
        sections={
            ".text": SectionInfo(".text", 0x401000, 0x20, 0x20, 0x20),
            ".rodata": SectionInfo(".rodata", table, len(data), 0, len(data)),
            ".comment": SectionInfo(".comment", 0, 0x20, 0, 0x20),
        },
        _data=data,
    )
    cases = _read_table(SimpleNamespace(arch="x86_64"), table, None, 8, info=info)
    assert cases == [(0, 0x401000), (1, 0x401010)]


class TestNearestBound:
    def test_earlier_cmp_does_not_override_switch_bound(self, tmp_path: Path) -> None:
        """Two compares on the index register: the switch's own (nearest) bound
        must win over an earlier range check on the same register."""
        handlers = [0x401020, 0x401025, 0x401030, 0x401035]
        code = bytearray()
        code += bytes([0x83, 0xF9, 0x0F])  # cmp ecx, 15  (earlier range check)
        code += bytes([0x83, 0xF9, 0x03])  # cmp ecx, 3   (switch bound)
        code += bytes([0x77, 0x09])  # ja default
        code += bytes([0x8B, 0xD1])  # mov edx, ecx
        table_va = TEXT_VA + len(code) + 7 + 1
        code += bytes([0xFF, 0x24, 0x95]) + struct.pack("<I", table_va)
        code += bytes([0xC3])  # default: ret
        for entry in handlers:
            code += struct.pack("<I", entry)
        pad_to = max(h - TEXT_VA + 1 for h in handlers)
        if len(code) < pad_to:
            code += bytes([0xC3]) * (pad_to - len(code))
        pe = tmp_path / "twocmp.exe"
        pe.write_bytes(make_pe(bytes(code)))

        switches = find_switches(_cfg(pe), TEXT_VA)
        assert len(switches) == 1
        sw = switches[0]
        assert sw["bounds"] == 3
        assert len(sw["cases"]) == 4


class TestRegisterCompareIsNotABound:
    def test_register_operand_rejected(self) -> None:
        """`cmp ecx, edx` has no immediate bound; the old pattern read "ed" as
        0xed and pulled unrelated handler addresses into the case list."""
        from rebrew.binary.jump_table import _CMP_IMM_RE

        assert _CMP_IMM_RE.search("ecx, edx") is None
        assert _CMP_IMM_RE.search("ecx, dword ptr [eax]") is None
        m = _CMP_IMM_RE.search("ecx, 0xf")
        assert m is not None
        assert m.group(2) == "0xf"


class TestAngrFallback:
    def test_relative_table_via_cli(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import json

        from typer.testing import CliRunner

        import rebrew.binary.switch as switch

        pytest.importorskip("angr")
        binary = tmp_path / "relative.exe"
        handlers = [TEXT_VA + 26 + i * 6 for i in range(4)]
        table_va = TEXT_VA + 50
        # Load a signed offset from the table, add its base, then jump through EAX.
        code = bytes.fromhex("8b4c2404 83f903 770e 8b048d") + struct.pack("<I", table_va)
        code += b"\x05" + struct.pack("<I", table_va) + bytes.fromhex("ffe0 31c0c3")
        code += b"".join(b"\xb8" + struct.pack("<I", n) + b"\xc3" for n in range(4))
        code += b"".join(struct.pack("<i", va - table_va) for va in handlers)
        binary.write_bytes(make_pe(code))
        cfg = _cfg(binary)
        monkeypatch.setattr(switch, "require_config", lambda **kwargs: cfg)
        assert not find_switches(cfg, TEXT_VA)
        runner = CliRunner()
        result = runner.invoke(switch.app, ["--angr", "--json", hex(TEXT_VA)])
        assert result.exit_code == 0, result.output
        (row,) = json.loads(result.stdout)["switches"]
        assert row["jmp_va"] == TEXT_VA + 21
        assert row["table_va"] == table_va
        assert row["entry_width"] == 4
        assert row["entries_guessed"] is False
        assert row["entry_encoding"] == "table-relative"
        assert row["source"] == "angr"
        assert row["cases"] == [[i, va] for i, va in enumerate(handlers)]
        result = runner.invoke(switch.app, ["--angr", "--window", "21", "--json", hex(TEXT_VA)])
        assert result.exit_code == 0 and json.loads(result.stdout)["switches"] == []

    def test_pie_reports_linked_dispatch_table_and_handlers(self, tmp_path: Path) -> None:
        from bin_util import make_elf

        from rebrew.angr_analysis import AngrImage
        from rebrew.binary.switch import _angr_switches

        pytest.importorskip("angr")
        # call/pop supplies the runtime PC; all table slots are negative table-relative offsets.
        code = bytes.fromhex(
            "8b4c2404 83f903 7713 e800000000 5a 81c2 29000000 8b048a 01d0 ffe0 31c0c3"
        )
        handlers = [0x101F + i * 6 for i in range(4)]
        table = 0x1037
        code += b"".join(b"\xb8" + struct.pack("<I", i) + b"\xc3" for i in range(4))
        code += b"".join(struct.pack("<i", va - table) for va in handlers)
        raw = bytearray(make_elf(code, image_base=0, text_va=0x1000))
        struct.pack_into("<H", raw, 16, 3)  # ET_DYN
        binary = tmp_path / "switch.elf"
        binary.write_bytes(raw)
        image = AngrImage(binary)
        assert image.mapped(0x1000) != 0x1000
        (row,) = _angr_switches(image, 0x1000, 512)
        assert row["jmp_va"] == 0x101A
        assert row["table_va"] == table
        assert row["cases"] == list(enumerate(handlers))
        assert row["entry_encoding"] == "table-relative"
        assert not _angr_switches(image, 0x1000, 27)  # Ends inside the two-byte jmp.
        assert _angr_switches(image, 0x1000, 28) == [row]
        assert not _angr_switches(image, image.mapped(0x1000), 512)  # Caller supplied an MVA.
        assert not _angr_switches(image, 0x101C, 512)  # Default block, not the function entry.

    def test_all_reuses_one_lazy_image(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from typer.testing import CliRunner

        import rebrew.angr_analysis as analysis
        import rebrew.binary.switch as switch
        from rebrew import catalog

        cfg = _cfg(tmp_path / "game.exe")
        native = {"entries": 2}
        recovered = {"entries": 4}
        monkeypatch.setattr(switch, "require_config", lambda **kwargs: cfg)
        monkeypatch.setattr(
            catalog, "cached_function_list", lambda _: [{"va": va} for va in (100, 200, 300)]
        )
        monkeypatch.setattr(
            switch, "find_switches", lambda _, va, window: [native] if va == 100 else []
        )
        images: list[Path] = []

        def _record(path: Path) -> object:
            images.append(path)
            return object()

        monkeypatch.setattr(analysis, "AngrImage", _record)
        fallback_calls: list[int] = []

        def _fallback(_cfg: object, va: int, window: int) -> list[object]:
            fallback_calls.append(va)
            return [recovered]

        monkeypatch.setattr(switch, "_angr_switches", _fallback)
        runner = CliRunner()
        plain = runner.invoke(switch.app, ["--all", "--json"])
        assert plain.exit_code == 0, plain.output
        assert len(json.loads(plain.stdout)["with_dispatches"]) == 1
        assert not images
        result = runner.invoke(switch.app, ["--all", "--angr", "--json"])
        assert result.exit_code == 0, result.output
        assert [r["cases"] for r in json.loads(result.stdout)["with_dispatches"]] == [2, 4, 4]
        assert images == [cfg.target_binary]
        assert fallback_calls == [200, 300]


class TestHighHalfTableVa:
    """Capstone signs absolute disp >= 0x80000000; keep the unsigned VA."""

    def test_text_operand_folds_subtracted_high_half(self) -> None:
        from rebrew.binary.jump_table import dispatch_operand

        # Capstone prints table 0x81234567 as ``- 0x7edcba99``.
        assert dispatch_operand("dword ptr [edx*4 - 0x7edcba99]", 4) == ("edx", 0x81234567)
        assert dispatch_operand("qword ptr [rax*8 - 0x7edcba99]", 8) == ("rax", 0x81234567)
        assert dispatch_operand("dword ptr [edx*4 + 0x401000]", 4) == ("edx", 0x401000)
        assert dispatch_operand("word ptr [bx - 0x7fff]", 2) == ("bx", 0x8001)

    def test_detail_operand_keeps_unsigned_high_half(self) -> None:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        from rebrew.binary.jump_table import dispatch_operand_insn

        # jmp dword ptr [edx*4 + 0x81234567]
        code = bytes.fromhex("ff249567452381")
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        insn = next(md.disasm(code, 0x401000))
        assert insn.operands[0].mem.disp < 0
        assert dispatch_operand_insn(insn, 4) == ("edx", 0x81234567)


class TestUnreadableTableWarns:
    def test_unreadable_table_load_warns_not_debug_only(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A failed table load must warn at the default level.

        A DEBUG-only record is dropped at WARNING, so an unreadable binary
        read as a dispatch table with no entries — a negative that never ran.
        """
        import logging

        from rebrew.binary.switch import _read_table

        cfg = _cfg(tmp_path / "absent.exe")
        with caplog.at_level(logging.WARNING, logger="rebrew.binary.switch"):
            assert _read_table(cfg, TEXT_VA, 3) == []
        assert "switch table load failed" in caplog.text
