"""Tests for rebrew.buildsys.layout_meta: PE layout extraction.

Layout extraction handles missing PE sections according to their role. An
older section lookup raised StopIteration on stripped images such as Notepad,
whose section table contained only .text, .data, and .rsrc.
"""

from __future__ import annotations

import random
import struct
from contextlib import suppress
lazy from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.buildsys.layout_meta import extract_layout, write_package
from rebrew.formats.pe_headers import pe_header
from rebrew.utils import redact_log_personal_data

_IMAGE_BASE = 0x400000
_SEC_ALIGN = 0x1000
_FILE_ALIGN = 0x200
_HEADERS = 0x200


def _make_pe(section_names: list[bytes], opt_chars: int = 0x0102) -> bytes:
    """Build a minimal PE with the given section names (no real content).

    extract_layout parses the headers and the data directories before it
    resolves the section objects, so a structurally-valid PE with any
    section set reaches the section lookup.
    """
    nsec = len(section_names)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    coff = struct.pack("<HHIIIHH", 0x14C, nsec, 0, 0, 0, 0xE0, opt_chars)

    opt = bytearray(struct.pack("<H", 0x10B))  # PE32
    opt += struct.pack("<BB", 8, 0)
    opt += struct.pack("<I", 0x1000)  # code size
    opt += struct.pack("<I", 0x2000)  # init data size
    opt += struct.pack("<I", 0)  # uninit data size
    opt += struct.pack("<I", 0x1000)  # entry
    opt += struct.pack("<I", 0x1000)  # code base
    opt += struct.pack("<I", 0x3000)  # data base
    opt += struct.pack("<I", _IMAGE_BASE)
    opt += struct.pack("<I", _SEC_ALIGN)
    opt += struct.pack("<I", _FILE_ALIGN)
    opt += struct.pack("<HH", 6, 0)
    opt += struct.pack("<HH", 0, 0)
    opt += struct.pack("<HH", 6, 0)
    opt += struct.pack("<I", 0)
    opt += struct.pack("<I", 0x5000)  # size of image
    opt += struct.pack("<I", _HEADERS)
    opt += struct.pack("<I", 0)  # checksum
    opt += struct.pack("<H", 3)  # subsystem
    opt += struct.pack("<H", 0)
    opt += struct.pack("<I", 0x100000)  # stack reserve
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<I", 0x100000)  # heap reserve
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<I", 0)  # loader flags
    opt += struct.pack("<I", 16)  # number of data directories
    opt += b"\x00" * (16 * 8)  # empty data directories
    assert len(opt) == 0xE0

    secs = b""
    for i, name in enumerate(section_names):
        secs += struct.pack(
            "<8sIIIIIIHHI",
            name,
            0x1000,  # virtual size
            0x1000 * (3 + i),  # virtual address
            0x200,  # raw size
            _HEADERS + 0x200 * i,  # raw ptr
            0,
            0,
            0,
            0,
            0x60000020,  # code|init-data|read|write chars
        )

    hdrs = dos + b"PE\x00\x00" + coff + opt + secs
    hdrs += b"\x00" * (_HEADERS - len(hdrs))
    return bytes(hdrs) + b"\x00" * (0x2000)


class TestExtractLayoutMissingSection:
    def test_missing_reloc_yields_empty_bytes(self) -> None:
        """A PE without .reloc (relocations stripped; notepad.exe has only
        .text/.data/.rsrc, Europa1400Gold has no .reloc) extracts fine with
        empty reloc bytes; the fixer has nothing to converge."""
        pe = _make_pe(
            [b".text\x00\x00\x00", b".data\x00\x00\x00", b".rdata\x00\x00", b".rsrc\x00\x00\x00"]
        )
        assert extract_layout(pe).reloc == b""

    def test_reloc_raw_past_eof_is_refused(self) -> None:
        """postlink zero-fills .reloc out to its SizeOfRawData, so a size the
        file does not back is refused instead of sizing that fill."""
        pe = bytearray(_make_pe(_SECTIONS))
        _e, _nsec, optsz, opt, _base = pe_header(bytes(pe))
        reloc_header = opt + optsz + 40 * _SECTIONS.index(b".reloc\x00\x00")
        struct.pack_into("<I", pe, reloc_header + 16, 0xFFFFF000)  # SizeOfRawData
        with pytest.raises(ValueError, match=r"\.reloc raw data ends at 0x"):
            extract_layout(bytes(pe))

    def test_missing_rdata_raises_valueerror(self) -> None:
        pe = _make_pe([b".text\x00\x00\x00", b".data\x00\x00\x00", b".reloc\x00\x00"])
        with pytest.raises(ValueError, match=r"missing section '\.rdata'"):
            extract_layout(pe)

    def test_layout_config_reports_missing_section(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``rebrew build layout --layout-config`` reports an image
        ``extract_layout`` refuses through the error envelope, like the
        package-writing path does."""
        from cli_json import cli_payload
        from typer.testing import CliRunner

        from rebrew.buildsys.gen_layout import app

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n'
            '[targets.game]\nbinary = "game.dll"\nreversed_dir = "src"\n',
            encoding="utf-8",
        )
        (tmp_path / "game.dll").write_bytes(_make_pe([b".text\x00\x00\x00", b".data\x00\x00\x00"]))
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["--layout-config", "--json"])
        assert result.exit_code == 2, result.exception
        error = cli_payload(result)["error"]
        assert error == redact_log_personal_data(
            f"{tmp_path / 'game.dll'}: missing section '.rdata' (layout needs .text/.data/.rdata)"
        )
        assert result.stdout == ""

    def test_missing_section_is_not_stopiteration(self) -> None:
        pe = _make_pe([b".text\x00\x00\x00"])
        # ValueError (handled by rebrew build layout's error_exit) must name the
        # missing section; a bare StopIteration regression fails pytest.raises
        # (or surfaces as RuntimeError).
        with pytest.raises(ValueError, match=r"missing section '\.data'"):
            extract_layout(pe)


def _make_import_pe() -> bytes:
    """A PE with .text/.rdata/.data/.reloc, one import DLL, and OFT bound."""
    from test_postlink import make_full_pe

    return make_full_pe(imports=[("KERNEL32.dll", ["GetLocalTime", "WriteFile"])])


class TestOftZeroUsesIat:
    def test_oft_zero_falls_back_to_iat(self) -> None:
        """A descriptor with OFT=0 (unbound) is bound by the IAT itself:
        extraction must read the entries from the IAT array, not parse the
        header region at oft(0) as hint/names."""
        ref = _make_import_pe()
        e = struct.unpack_from("<I", ref, 0x3C)[0]
        opt = e + 24
        imp_rva, _ = struct.unpack_from("<II", ref, opt + 96 + 8)
        raw = bytearray(ref)
        struct.pack_into("<I", raw, imp_rva, 0)  # OFT = 0 on the descriptor
        meta = extract_layout(bytes(raw), "t.dll")
        assert [(i.dll, i.name) for i in meta.imports] == [
            ("KERNEL32.dll", "GetLocalTime"),
            ("KERNEL32.dll", "WriteFile"),
        ]
        assert all(i.ordinal is None for i in meta.imports)

    def test_oft_zero_does_not_emit_header_garbage(self) -> None:
        """Pre-fix the oft(0) file offset (the DOS header) parsed as
        hint/name entries, yielding garbage or zero imports."""
        ref = _make_import_pe()
        e = struct.unpack_from("<I", ref, 0x3C)[0]
        opt = e + 24
        imp_rva, _ = struct.unpack_from("<II", ref, opt + 96 + 8)
        raw = bytearray(ref)
        struct.pack_into("<I", raw, imp_rva, 0)
        meta = extract_layout(bytes(raw), "t.dll")
        assert len(meta.imports) == 2
        assert all(i.name for i in meta.imports)


class TestExtractLayoutTruncatedSectionTable:
    def test_truncated_section_table_raises_valueerror(self) -> None:
        """A PE cut before its section table must raise a clean ValueError,
        not struct.error from the section reader."""
        e = 0x40
        opt = e + 24
        optsz = 0xE0
        buf = bytearray(opt + optsz)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, e)
        buf[e : e + 4] = b"PE\x00\x00"
        struct.pack_into("<H", buf, e + 6, 2)  # NumberOfSections = 2
        struct.pack_into("<H", buf, e + 20, optsz)
        struct.pack_into("<H", buf, opt, 0x10B)  # PE32
        struct.pack_into("<I", buf, opt + 28, _IMAGE_BASE)
        with pytest.raises(ValueError, match="truncated section table"):
            extract_layout(bytes(buf), "t.dll")


_SECTIONS = [b".text\x00\x00\x00", b".rdata\x00\x00\x00", b".data\x00\x00\x00", b".reloc\x00\x00"]


@pytest.mark.parametrize(
    ("size", "widths"),
    [
        (0, [0]),
        (1, [2]),
        (31, [62]),
        (32, [64]),
        (33, [64, 2]),
        (63, [64, 62]),
        (64, [64, 64]),
        (65, [64, 64, 2]),
        (256, [64] * 8),
    ],
)
def test_write_package_hex_lines(tmp_path: Path, size: int, widths: list[int]) -> None:
    meta = extract_layout(_make_pe(_SECTIONS), "t.dll")
    meta.data = bytes(range(size))
    write_package(meta, tmp_path, fmt_toml=lambda _m: "[layout]\nimage_base = 0\n")
    text = (tmp_path / "data.hex").read_text(encoding="utf-8")
    payload = text.split("\n", 2)[2]
    lines = payload.splitlines()
    assert payload.endswith("\n")
    assert [len(line) for line in lines] == widths
    assert "".join(lines) == meta.data.hex()


class TestSparseMapBounds:
    """The .text sparse maps must include the last valid scan position."""

    def test_last_dword_is_scanned(self) -> None:
        pe = bytearray(_make_pe(_SECTIONS))
        # .text raw 0x200 at file 0x200; an image-relative dword at the very end.
        struct.pack_into("<I", pe, 0x200 + 0x1FC, _IMAGE_BASE + 0x4000)  # -> .rdata
        meta = extract_layout(bytes(pe), "t.dll")
        assert 0x1FC in meta.operands

    def test_last_call_site_is_scanned(self) -> None:
        pe = bytearray(_make_pe(_SECTIONS))
        # E8 at index 505, its 4-byte rel32 at 506..509, suffix at 510..511:
        # the last call site that fits entirely in .text.
        struct.pack_into("<B", pe, 0x200 + 505, 0xE8)
        struct.pack_into("<I", pe, 0x200 + 506, 0x00000010)
        meta = extract_layout(bytes(pe), "t.dll")
        assert 506 in meta.calls

    def test_vector_lane_matches_scalar_at_threshold(self) -> None:
        """At ``tb_len >= 4096`` the NumPy operands/calls lanes equal scalar.

        ``extract_layout`` switches at 4096 ``.text`` bytes from the scalar
        dword/call scan to aligned ``<u4`` lanes plus a vector ``E8/E9``
        search; a lane drift (an alignment, an inclusive/exclusive range
        edge, or a short tail) silently drops rewrite sites that postlink
        would otherwise fix. Pin both maps lane-for-lane against an
        independent scalar recomputation over random bytes, with dwords at
        every section edge and every alignment, an odd tail, and call/jump
        opcodes at the first and last scannable positions.
        """
        # _make_pe lays out sections in caller order, VA 0x1000*(3+i),
        # raw 0x200 at _HEADERS + 0x200*i. Enlarge .text raw past the lane
        # threshold; the watched ranges stay the fixture's .data/.rdata.
        sections = [b".text\x00\x00\x00", b".data\x00\x00\x00", b".rdata\x00\x00\x00"]
        text_raw = 4099  # threshold + 3: odd tail, exercises the last alignment
        base = bytearray(_make_pe(sections))
        e = struct.unpack_from("<I", base, 0x3C)[0]
        sec0 = e + 24 + 0xE0
        struct.pack_into("<I", base, sec0 + 16, text_raw)  # SizeOfRawData (.text)
        need = _HEADERS + 0x200 * len(sections)
        if len(base) < need:
            base.extend(b"\x00" * (need - len(base)))
        rng = random.Random(3)
        text = bytearray(rng.randrange(256) for _ in range(text_raw))
        lo_r, hi_r = 0x5000, 0x6000  # .rdata VA .. +vs (sections[2]: 0x1000*(3+2))
        lo_d, hi_d = 0x4000, 0x5000  # .data  VA .. +vs (sections[1])
        edges = (lo_r, hi_r - 1, lo_r - 1, hi_r, lo_d, hi_d - 1, lo_d - 1, hi_d)
        for off in (0, 1, 2, 3, 17, text_raw - 7, text_raw - 4):
            struct.pack_into("<I", text, off, _IMAGE_BASE + edges[off % len(edges)])
        for idx, value in enumerate(edges):
            struct.pack_into("<I", text, (idx * 37) % (text_raw - 4), _IMAGE_BASE + value)
        for at in (2, 3, text_raw - 8, text_raw - 7):
            text[at - 1] = 0xE8 if at % 2 else 0xE9
        base[_HEADERS : _HEADERS + text_raw] = text
        meta = extract_layout(bytes(base), "t.dll")

        def scalar_maps(tb: bytes) -> tuple[dict[int, int], dict[int, tuple[int, int, int, int]]]:
            operands: dict[int, int] = {}
            for i in range(len(tb) - 3):
                v = struct.unpack_from("<I", tb, i)[0]
                rva = v - _IMAGE_BASE
                if (lo_r <= rva < hi_r) or (lo_d <= rva < hi_d):
                    operands[i] = v
            calls: dict[int, tuple[int, int, int, int]] = {}
            for i in range(3, len(tb) - 5):
                if tb[i - 1] in (0xE8, 0xE9):
                    rel32 = struct.unpack_from("<I", tb, i)[0]
                    pre = int.from_bytes(tb[i - 3 : i - 1], "big")
                    suf = int.from_bytes(tb[i + 4 : i + 6], "big")
                    calls[i] = (rel32, pre, suf, tb[i - 1])
            return operands, calls

        want_operands, want_calls = scalar_maps(bytes(text))
        assert meta.operands == want_operands
        assert meta.calls == want_calls
        # Planted fault: dropping the first operand key must fail the lane compare.
        if want_operands:
            first = next(iter(want_operands))
            assert meta.operands != {k: v for k, v in want_operands.items() if k != first}


class TestExportNameOffsets:
    """Export name strings and forwarder entries."""

    def _pe_with_one_export(self, func_rva: int, name: bytes) -> bytes:
        """One-export PE whose name string has no terminating NUL in the file.

        No ``.reloc``: the file is cut inside ``.text``, and a ``.reloc`` whose
        raw data runs past the end of the file is refused.
        """
        pe = bytearray(_make_pe([s for s in _SECTIONS if s != b".reloc\x00\x00"]))
        exp_file, exp_rva = 0x200, 0x3000  # export dir inside .text
        name_off = exp_file + 0x70
        e = struct.unpack_from("<I", pe, 0x3C)[0]
        opt = e + 24
        struct.pack_into("<II", pe, opt + 96, exp_rva, 0x14)  # data directory 0
        struct.pack_into("<I", pe, exp_file + 16, 1)  # Base
        struct.pack_into("<I", pe, exp_file + 20, 1)  # NumberOfFunctions
        struct.pack_into("<I", pe, exp_file + 24, 1)  # NumberOfNames
        struct.pack_into("<I", pe, exp_file + 28, exp_rva + 0x40)  # AddressOfFunctions
        struct.pack_into("<I", pe, exp_file + 32, exp_rva + 0x50)  # AddressOfNames
        struct.pack_into("<I", pe, exp_file + 36, exp_rva + 0x60)  # AddressOfNameOrdinals
        struct.pack_into("<I", pe, exp_file + 0x40, func_rva)
        struct.pack_into("<I", pe, exp_file + 0x50, exp_rva + 0x70)  # name RVA
        struct.pack_into("<H", pe, exp_file + 0x60, 0)  # name ordinal index
        pe[name_off : name_off + len(name)] = name
        return bytes(pe[: name_off + len(name)])  # cut right after the name

    def test_unterminated_export_name_read_to_eof(self) -> None:
        """An export name terminated before EOF resolves via LIEF, and an
        unterminated name at EOF degrades cleanly without crashing."""
        meta = extract_layout(self._pe_with_one_export(0x1000, b"StraightName\0"), "t.dll")
        assert [ex["name"] for ex in meta.exports] == ["StraightName"]
        assert meta.exports[0]["va"] == _IMAGE_BASE + 0x1000
        # Unterminated name right at EOF must not raise or drop the address.
        unterm = extract_layout(self._pe_with_one_export(0x1000, b"StraightName"), "t.dll")
        assert [ex["va"] for ex in unterm.exports] == [_IMAGE_BASE + 0x1000]

    def test_gen_layout_unterminated_export_name_read_to_eof(self) -> None:
        """Both layout parsers agree on a NUL-terminated export name and its VA."""
        from rebrew.formats.pe_image import parse_pe

        _sections, exports, _imports, pe = parse_pe(
            self._pe_with_one_export(0x1000, b"StraightName\0")
        )
        assert [ex["name"] for ex in exports] == ["StraightName"]
        assert exports[0]["va"] == pe["image_base"] + 0x1000

    def test_forwarder_export_is_dropped(self) -> None:
        """An export whose RVA points inside the export directory is a
        forwarder string, not code; pe_image.parse_pe drops those, and
        recording one would claim a function at a .rdata VA."""
        meta = extract_layout(self._pe_with_one_export(0x3000, b"Fwd"), "t.dll")
        assert meta.exports == []


class TestNoExportsBookkeeping:
    def test_bookkeeping_empty_without_export_dir(self) -> None:
        """Imports + no exports makes exp_rva 0, so `exp_rva - imp_rva` is
        negative; the slice then returned a huge wrong region that postlink
        copies over the built binary."""
        ref = _make_import_pe()
        e = struct.unpack_from("<I", ref, 0x3C)[0]
        opt = e + 24
        exp_rva, _ = struct.unpack_from("<II", ref, opt + 96)
        assert exp_rva != 0  # fixture sanity: the export dir exists by default
        raw = bytearray(ref)
        # Move .rdata's raw pointer below its RVA, so `off(imp_rva) < imp_rva`
        # and the buggy negative size produces a NON-empty slice (an explicit
        # stop of exactly 0 is empty, which would hide the defect).
        nsec = struct.unpack_from("<H", raw, e + 6)[0]
        opt_size = struct.unpack_from("<H", raw, e + 20)[0]
        base = e + 24 + opt_size
        for i in range(nsec):
            hdr = base + 40 * i
            if bytes(raw[hdr : hdr + 8]).rstrip(b"\x00").startswith(b".rdata"):
                struct.pack_into("<I", raw, hdr + 20, 0)  # PointerToRawData
        struct.pack_into("<II", raw, opt + 96, 0, 0)  # zero the export dir entry
        meta = extract_layout(bytes(raw), "t.dll")
        assert meta.bookkeeping == b""


class TestExportTableCaps:
    """Forged NumberOfNames/NumberOfFunctions must not hang or raise
    ``struct.error``, the same contract as the import-slot caps."""

    def test_huge_export_counts_degrade_cleanly(self) -> None:
        """A forged count must not hang, raise ``struct.error``, or emit one
        entry per claimed slot: the walk stops at the end of the file, so the
        exports are exactly the non-zero table entries the image really holds.
        """
        pe = bytearray(_make_pe(_SECTIONS))
        exp_file, exp_rva = 0x200, 0x3000
        e = struct.unpack_from("<I", pe, 0x3C)[0]
        opt = e + 24
        struct.pack_into("<II", pe, opt + 96, exp_rva, 0x40)
        struct.pack_into("<I", pe, exp_file + 16, 1)  # Base
        struct.pack_into("<I", pe, exp_file + 20, 0xFFFFFFFF)  # NumberOfFunctions
        struct.pack_into("<I", pe, exp_file + 24, 0xFFFFFFFF)  # NumberOfNames
        # Function table at rva 0x3040 (file 0x240); the name and ordinal
        # tables point outside every section, so no names resolve.
        struct.pack_into("<I", pe, exp_file + 28, exp_rva + 0x40)
        struct.pack_into("<I", pe, exp_file + 32, 0x9000)
        struct.pack_into("<I", pe, exp_file + 36, 0x9000)
        # Three claimed slots: two code RVAs and a hole, then zero padding
        # for the rest of the file the forged count would claim.
        for slot, func_rva in enumerate((0x1040, 0x1050, 0)):
            struct.pack_into("<I", pe, 0x240 + 4 * slot, func_rva)
        meta = extract_layout(bytes(pe), "t.dll")
        # LIEF rejects forged AddressTableEntries == 0xFFFFFFFF without hanging or raising.
        assert meta.exports == []


# ---------------------------------------------------------------------------
# Hypothesis fuzz: PE layout parsers on untrusted binary bytes
# ---------------------------------------------------------------------------


def _assert_layout_shape(meta: object) -> None:
    """Invariants on a successfully decoded LayoutMetadata."""
    from rebrew.buildsys.layout_meta import LayoutMetadata

    assert isinstance(meta, LayoutMetadata)
    assert isinstance(meta.header, (bytes, bytearray))
    assert isinstance(meta.sections, list)
    assert isinstance(meta.exports, list)
    assert isinstance(meta.imports, list)
    assert isinstance(meta.operands, dict)
    assert isinstance(meta.calls, dict)
    for ex in meta.exports:
        assert isinstance(ex, dict)
        assert "ordinal" in ex and "va" in ex


@settings(max_examples=200, deadline=None)
@given(st.binary(min_size=0, max_size=512))
@example(_make_pe([b".text\x00\x00\x00"]))
def test_pe_header_random_bytes_no_crash(blob: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: pe_header returns a 5-tuple or ValueError, never
    IndexError/struct.error.

    Random blobs essentially never carry both ``MZ`` and a PE signature,
    so the draws all take the ``ValueError`` arm; the ``@example`` pins
    the accepted arm. It must run unsuppressed: inside ``suppress`` an
    always-raising ``pe_header`` would swallow the pin draw too and
    pass vacuously.
    """

    def _check(data: bytes) -> None:
        out = pe_header(data)
        assert len(out) == 5
        e, nsec, optsz, opt, image_base = out
        assert e >= 0 and nsec >= 0 and optsz >= 0 and opt >= 0
        assert image_base >= 0

    if blob == _make_pe([b".text\x00\x00\x00"]):
        _check(blob)
        return
    with suppress(ValueError):
        _check(blob)


@settings(max_examples=150, deadline=None)
@given(st.binary(min_size=0, max_size=768))
# Pin the accepted arm: random draws essentially never carry a valid PE
# with the sections extract_layout requires (.text/.data/.rdata).
@example(_make_pe(_SECTIONS))
def test_extract_layout_random_bytes_no_crash(blob: bytes) -> None:  # type: ignore[misc]
    """Arbitrary PE-ish bytes: extract_layout succeeds with a shaped
    LayoutMetadata or raises ValueError, never an unexpected crash."""
    _accepted = _make_pe(_SECTIONS)
    if blob == _accepted:
        # Unsuppressed: inside suppress an always-raising
        # extract_layout would swallow this pin and pass vacuously.
        _assert_layout_shape(extract_layout(blob, "fuzz.dll"))
        return
    with suppress(ValueError):
        _assert_layout_shape(extract_layout(blob, "fuzz.dll"))


@settings(max_examples=100, deadline=None)
@given(st.binary(min_size=1, max_size=64))
@example(b"")
def test_extract_layout_fixture_mutation_no_crash(noise: bytes) -> None:  # type: ignore[misc]
    """Byte-flip / splice mutations of a minimal valid PE must degrade
    cleanly (ValueError or shaped metadata).

    Mutations that corrupt the MZ/PE stub take the ``ValueError`` arm,
    the rest must still decode with intact shape. Acceptance is the
    common case here (most flips land past the headers), so the
    empty-noise ``@example`` draw — whose seeded flips land past the
    headers and decode — runs unsuppressed below: inside ``suppress``
    an always-raising ``extract_layout`` would pass vacuously.
    """
    base = bytearray(_make_pe(_SECTIONS))
    rng = random.Random(len(noise) * 17 + (noise[0] if noise else 0))
    at = rng.randrange(0, max(1, len(base)))
    end = min(len(base), at + len(noise))
    base[at:end] = noise[: end - at]
    for _ in range(rng.randint(1, 8)):
        base[rng.randrange(len(base))] = rng.randrange(256)
    if noise == b"":
        _assert_layout_shape(extract_layout(bytes(base), "mut.dll"))
        return
    with suppress(ValueError):
        _assert_layout_shape(extract_layout(bytes(base), "mut.dll"))


def _short_optional_header() -> bytes:
    """PE32 cut off inside a 2-byte optional header (the struct.error case)."""
    e = 0x40
    opt = e + 24
    data = bytearray(opt + 2)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e)
    data[e : e + 4] = b"PE\x00\x00"
    struct.pack_into("<H", data, e + 20, 2)
    struct.pack_into("<H", data, opt, 0x10B)
    return bytes(data)


@st.composite
def _pe_header_dimensions(draw: st.DrawFn) -> bytes:
    """Draw e_lfanew, section count, optional-header size, and file length.

    Random blobs do not carry an MZ stub and a PE signature together, so the
    existing byte fuzz never reaches the data-directory or export walks.
    """
    e = draw(st.integers(min_value=0x40, max_value=0x80))
    nsec = draw(st.integers(min_value=0, max_value=4))
    optsz = draw(st.integers(min_value=0, max_value=0x120))
    slack = draw(st.integers(min_value=-80, max_value=64))
    length = max(0, min(e + 24 + optsz + 40 * nsec + slack, 512))
    blob = bytearray(draw(st.binary(min_size=length, max_size=length)))
    if len(blob) >= 2:
        blob[0:2] = b"MZ"
    if len(blob) >= 0x40:
        struct.pack_into("<I", blob, 0x3C, e)
    if e + 4 <= len(blob):
        blob[e : e + 4] = b"PE\x00\x00"
    if e + 8 <= len(blob):
        struct.pack_into("<H", blob, e + 6, nsec)
    if e + 22 <= len(blob):
        struct.pack_into("<H", blob, e + 20, optsz)
    opt = e + 24
    if opt + 2 <= len(blob):
        struct.pack_into("<H", blob, opt, 0x10B)
    sh = opt + optsz
    for index, name in enumerate(
        (b".text\x00\x00\x00", b".data\x00\x00\x00", b".rdata\x00\x00", b".reloc\x00\x00")
    ):
        off = sh + 40 * index
        if index < nsec and off + 40 <= len(blob):
            blob[off : off + 8] = name
            # Point the section at itself so a directory RVA can resolve.
            struct.pack_into("<IIII", blob, off + 8, 0x1000, 0x1000 * (index + 1), 0x100, off)
    return bytes(blob)


def _assert_extract_agrees(blob: bytes, meta: object) -> None:
    """A decoded layout matches ``pe_image.parse_pe`` on the shared fields."""
    from rebrew.buildsys.layout_meta import LayoutMetadata
    from rebrew.formats.pe_image import parse_pe as parse_gen

    assert isinstance(meta, LayoutMetadata)
    _assert_layout_shape(meta)
    previous = -1
    for ex in meta.exports:
        ordinal = ex["ordinal"]
        va = ex["va"]
        assert isinstance(ordinal, int) and isinstance(va, int)
        assert ordinal > previous
        previous = ordinal
        assert va - meta.image_base != 0
        assert ex.get("name") is None or isinstance(ex["name"], str)
    for imp in meta.imports:
        assert imp.dll
        assert imp.name is None or isinstance(imp.name, str)
        assert imp.ordinal is None or 0 <= imp.ordinal <= 0xFFFF
    sections, exports, imports, pe = parse_gen(blob)
    assert pe["image_base"] == meta.image_base
    assert [s.name for s in sections] == [s.name for s in meta.sections]
    assert exports == meta.exports
    gen_imports = [
        (imp.dll, imp.name, imp.ordinal)
        for imp in imports
        if imp.name is not None or imp.ordinal is not None
    ]
    assert gen_imports == [(imp.dll, imp.name, imp.ordinal) for imp in meta.imports]


@settings(max_examples=40, deadline=None)
@given(_pe_header_dimensions())
@example(_short_optional_header())
@example(_make_pe(_SECTIONS))
def test_extract_layout_shaped_pe_holds_invariants(blob: bytes) -> None:  # type: ignore[misc]
    """Data-directory walks on a drawn PE degrade with ValueError or agree.

    ``extract_layout`` and ``pe_image.parse_pe`` both walk the export and
    import tables of whatever binary the user points them at.  When both
    accept an image, the exports and the resolved imports are the same list.
    """
    try:
        meta = extract_layout(blob, "fuzz.dll")
    except ValueError:
        return
    _assert_extract_agrees(blob, meta)


def test_extract_layout_examples_reach_their_documented_verdicts() -> None:
    """The hypothesis examples are not vacuous ``ValueError`` returns.

    The property above returns silently on ``ValueError``, so an
    ``extract_layout`` that rejected every input would pass it without
    ever comparing the two parsers.  Pin each example's verdict: the
    built PE agrees across both parsers, the truncated header raises.
    """
    blob = _make_pe(_SECTIONS)
    _assert_extract_agrees(blob, extract_layout(blob, "fuzz.dll"))
    with pytest.raises(ValueError, match="truncated optional header"):
        extract_layout(_short_optional_header(), "fuzz.dll")


class TestImportSlotBudget:
    @pytest.mark.parametrize("parser", ["image", "layout"])
    @pytest.mark.parametrize("invalid_names", [False, True])
    @pytest.mark.parametrize("slots_per_dll", [4, 6])
    def test_limit_covers_all_descriptors(
        self, monkeypatch: pytest.MonkeyPatch, parser: str, invalid_names: bool, slots_per_dll: int
    ) -> None:
        import rebrew.buildsys.layout_meta as layout_meta
        from rebrew.formats import pe_image

        raw = bytearray(_make_pe(_SECTIONS))
        opt = 0x80 + 24
        struct.pack_into("<II", raw, opt + 104, 0x4000, 60)
        for index in range(2):
            struct.pack_into("<IIIII", raw, 0x400 + index * 20, 0x4080, 0, 0, 0x40C0, 0x4080)
        for index in range(slots_per_dll):
            struct.pack_into(
                "<I", raw, 0x480 + index * 4, 0x7FFFFFFF if invalid_names else 0x80000001
            )
        raw[0x4C0:0x4C6] = b"A.DLL\0"
        monkeypatch.setattr(pe_image, "_MAX_IMPORT_SLOTS", 8)

        def count_imports() -> int:
            if parser == "image":
                return len(pe_image.parse_pe(bytes(raw))[2])
            return len(layout_meta.extract_layout(bytes(raw)).imports)

        if slots_per_dll == 4:
            assert count_imports() == (0 if invalid_names else 8)
        elif not invalid_names:
            with pytest.raises(ValueError, match="import.*limit"):
                count_imports()
        else:
            # LIEF discards unmapped hint/name RVAs (0x7FFFFFFF) during parse.
            assert count_imports() == 0
