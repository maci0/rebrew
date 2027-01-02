"""Tests for rebrew.formats.binary_loader: data classes and format detection."""

from pathlib import Path

import pytest
from bin_util import make_pe_stub

from rebrew.formats.binary_loader import (
    detect_format_and_arch,
    extract_bytes_at_va,
    va_to_file_offset,
)
from rebrew.formats.binary_model import BinaryInfo, SectionInfo

# -------------------------------------------------------------------------
# SectionInfo
# -------------------------------------------------------------------------


class TestDecodeBinaryName:
    """A byte name from the binary is decoded with the project's legacy chain."""

    def test_ascii_names_are_unchanged(self) -> None:
        from rebrew.formats.binary_loader import decode_binary_name

        assert decode_binary_name(b"CODE") == "CODE"
        assert decode_binary_name(b".rdata") == ".rdata"
        assert decode_binary_name("already str") == "already str"

    def test_cp1252_name_keeps_its_accent(self) -> None:
        from rebrew.formats.binary_loader import decode_binary_name

        assert decode_binary_name(b"Caf\xe9") == "Caf\u00e9"

    def test_shift_jis_name_decodes(self) -> None:
        from rebrew.formats.binary_loader import decode_binary_name

        assert decode_binary_name(b"\x83e\x83X\x83g") == "\u30c6\u30b9\u30c8"

    def test_utf8_name_still_wins(self) -> None:
        from rebrew.formats.binary_loader import decode_binary_name

        assert decode_binary_name(b"caf\xc3\xa9") == "caf\u00e9"

    def test_no_byte_is_ever_replaced(self) -> None:
        """Whatever the guess, the fallback keeps every byte recoverable.

        Pin the exact decoded value, not just absence of U+FFFD: a decoder
        that dropped bytes (``b"\\xff\\xfe"`` reads as empty UTF-16) or swapped
        a byte would pass the old check. Only ``\\xff\\xfe`` is pinned loosely
        (it is a BOM, so empty is the correct reading); every other case
        must round-trip byte-for-byte through Latin-1/CP1252.
        """
        from rebrew.formats.binary_loader import decode_binary_name

        cases = (
            (b"\x81", "\x81"),
            (b"\xff\xfe", ""),
            (b"\xe9\xff", "\xe9\xff"),
            (b"\x00\x81", "\x00\x81"),
        )
        for raw, want in cases:
            got = decode_binary_name(raw)
            assert "\ufffd" not in got, raw
            assert got == want, raw

    def test_surrogateescape_str_name_recovers_byte(self) -> None:
        """A str carrying U+DC80..U+DCFF must not reach TOML as a lone surrogate."""
        from rebrew.formats.binary_loader import decode_binary_name

        decoded = decode_binary_name("Caf\udce9")
        assert decoded == "Caf\u00e9"
        assert decoded.encode("utf-8") == b"Caf\xc3\xa9"


class TestSectionInfo:
    def test_absent_exec_flag_is_distinct_from_data(self) -> None:
        """`is_code` is three-state: True, False, or unstated by the format."""
        unstated = SectionInfo(name=".text", va=0x1000, size=0x10, file_offset=0, raw_size=0x10)
        assert unstated.is_code is None
        assert unstated.is_code_section is True
        data = SectionInfo(name=".rdata", va=0x2000, size=0x10, file_offset=0, raw_size=0x10)
        assert data.is_code_section is False

    def test_stated_flag_overrides_the_name(self) -> None:
        """A `.text` alias a loader deliberately did not flag is not code."""
        alias = SectionInfo(
            name=".text", va=0x1000, size=0x10, file_offset=0, raw_size=0x10, is_code=False
        )
        assert alias.is_code_section is False
        flagged = SectionInfo(
            name=".init", va=0x3000, size=0x10, file_offset=0, raw_size=0x10, is_code=True
        )
        assert flagged.is_code_section is True

    def test_unstated_flag_folds_case_and_normalization(self) -> None:
        """An unstated `.TEXT`/`code` spelling resolves as code; flags still win."""
        for name in (".TEXT", "TEXT", "code", "CODE", "__TEXT"):
            section = SectionInfo(name=name, va=0x1000, size=0x10, file_offset=0, raw_size=0x10)
            assert section.is_code_section is True, name
        flagged_off = SectionInfo(
            name=".TEXT", va=0x1000, size=0x10, file_offset=0, raw_size=0x10, is_code=False
        )
        assert flagged_off.is_code_section is False


# -------------------------------------------------------------------------
# BinaryInfo
# -------------------------------------------------------------------------


def _pe_info(
    path: Path = Path("/tmp/test"),
    *,
    size: int = 0x1000,
    raw_size: int | None = None,
) -> BinaryInfo:
    """A PE image with one ``.text`` section at 0x10001000, file offset 0x400."""
    return BinaryInfo(
        path=path,
        format="pe",
        image_base=0x10000000,
        text_va=0x10001000,
        text_size=size,
        text_raw_offset=0x400,
        sections={
            ".text": SectionInfo(
                name=".text",
                va=0x10001000,
                size=size,
                file_offset=0x400,
                raw_size=size if raw_size is None else raw_size,
            )
        },
    )


class TestBinaryInfo:
    def test_data_lazy_load(self, tmp_path: Path) -> None:
        f = tmp_path / "test.bin"
        f.write_bytes(b"\x00" * 100)
        info = BinaryInfo(path=f, format="pe")
        assert info._data is None
        first = info.data
        assert len(first) == 100
        assert info.data is first  # cached, not reloaded

    def test_section_index_publishes_atomically(self) -> None:
        """Concurrent rebuilds never pair a new key with a stale index."""
        import threading

        from rebrew.formats.binary_model import section_at_va

        def _section(va: int) -> SectionInfo:
            return SectionInfo(name=".data", va=va, size=0x100, file_offset=va, raw_size=0x100)

        from thread_util import join_all

        info = BinaryInfo(path=Path("/tmp/test"), format="pe", sections={".data": _section(0x2000)})
        stop = threading.Event()
        errors: list[str] = []
        errors_lock = threading.Lock()

        def _mutate() -> None:
            while not stop.is_set():
                info.sections = {".data": _section(0x9000)}
                info.sections = {".data": _section(0x2000)}

        def _read() -> None:
            try:
                while not stop.is_set():
                    published = info._section_index
                    if published is not None:
                        index, _key = published
                        starts, _ends, rows = index
                        if tuple(s.va for s in rows) != starts:
                            with errors_lock:
                                errors.append("torn index")
                            return
            except Exception as exc:
                with errors_lock:
                    errors.append(repr(exc))

        threads = [
            threading.Thread(target=_mutate),
            *[threading.Thread(target=_read) for _ in range(4)],
        ]
        for thread in threads:
            thread.start()
        try:
            for _ in range(2000):
                section_at_va(info, 0x2050)
        finally:
            stop.set()
            join_all(threads, timeout=10)
        assert errors == []
        info.sections = {".data": _section(0x2000)}
        assert section_at_va(info, 0x2050) is info.sections[".data"]
        assert section_at_va(info, 0x9050) is None

    @pytest.mark.parametrize("key", [".data", "data-alias"])
    def test_section_index_rebuilds_after_replacing_a_row(self, key: str) -> None:
        from rebrew.formats.binary_model import section_at_va

        old = SectionInfo(name=".data", va=0x2000, size=0x100, file_offset=0, raw_size=0x100)
        new = SectionInfo(name=".data", va=0x2040, size=0x100, file_offset=0, raw_size=0x100)
        info = BinaryInfo(path=Path("/tmp/test"), format="pe", sections={key: old})
        assert section_at_va(info, 0x2050) is old

        info.sections[key] = new

        assert section_at_va(info, 0x2050) is new
        assert section_at_va(info, 0x2010) is None

    def test_section_index_is_not_reused_for_a_mapping_at_a_freed_address(self) -> None:
        """A replacement can take the address of the mapping the index was built for."""
        from rebrew.formats.binary_model import section_at_va

        def _sections(va: int) -> dict[str, SectionInfo]:
            row = SectionInfo(name=".data", va=va, size=0x100, file_offset=va, raw_size=0x100)
            return {".data": row}

        info = BinaryInfo(path=Path("/tmp/test"), format="pe", sections=_sections(0x2000))
        for _ in range(50):
            assert section_at_va(info, 0x2050) is info.sections[".data"]
            info.sections = _sections(0x5000)
            info.sections = _sections(0x9000)
            assert section_at_va(info, 0x9050) is info.sections[".data"]
            info.sections = _sections(0x5000)
            info.sections = _sections(0x2000)


# -------------------------------------------------------------------------
# extract_bytes_at_va
# -------------------------------------------------------------------------


class TestExtractBytesAtVa:
    @pytest.mark.parametrize("va", [0x10001000, 0x10003000])
    @pytest.mark.parametrize("size", [-1, -2])
    def test_raw_read_rejects_negative_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, va: int, size: int
    ) -> None:
        from rebrew.formats import binary_loader

        binary = tmp_path / "test.bin"
        binary.write_bytes(b"x" * 0x3000)
        monkeypatch.setattr(binary_loader, "load_binary", lambda path: _pe_info(binary))
        with pytest.raises(ValueError, match="size"):
            binary_loader.extract_raw_bytes(binary, va, size)

    def test_basic_extraction(self, tmp_path: Path) -> None:
        f = tmp_path / "test.bin"
        content = b"\x00" * 0x400 + b"\xab\xcd\xef\x12" + b"\x00" * 100
        f.write_bytes(content)

        info = _pe_info(f)

        result = extract_bytes_at_va(info, 0x10001000, 4)
        assert result is not None
        assert len(result) == 4
        assert result == b"\xab\xcd\xef\x12"

    def test_clamps_to_raw_size(self, tmp_path: Path) -> None:
        """extract_bytes_at_va should not read beyond section raw_size."""
        f = tmp_path / "test.bin"
        # 0x400 bytes of header + 0x100 bytes of real section data + sentinel
        content = b"\x00" * 0x400 + b"\xaa" * 0x100 + b"\xbb" * 0x100
        f.write_bytes(content)

        # A virtual size past raw_size is the BSS tail.
        info = _pe_info(f, raw_size=0x100)
        # Request 0x200 bytes but only 0x100 of raw data available
        result = extract_bytes_at_va(info, 0x10001000, 0x200)
        assert result is not None
        assert len(result) == 0x100  # clamped to raw_size
        assert result == b"\xaa" * 0x100  # sentinel 0xBB past raw_size must not leak in

    def test_trim_padding_default(self, tmp_path: Path) -> None:
        """Default behavior strips trailing 0xCC/0x90 padding bytes."""
        f = tmp_path / "test.bin"
        # 4 real bytes + 4 INT3 padding bytes
        content = b"\x00" * 0x400 + b"\x55\x8b\xec\xc3" + b"\xcc" * 4
        f.write_bytes(content)

        info = _pe_info(f)
        result = extract_bytes_at_va(info, 0x10001000, 8)
        assert result is not None
        assert result == b"\x55\x8b\xec\xc3"  # padding stripped

    def test_trim_padding_false_preserves_bytes(self, tmp_path: Path) -> None:
        """trim_padding=False returns exact bytes including trailing padding.

        Callers doing byte-level scoring
        need exact fidelity, not trimmed output.
        """
        f = tmp_path / "test.bin"
        content = b"\x00" * 0x400 + b"\x55\x8b\xec\xc3" + b"\xcc" * 4
        f.write_bytes(content)

        info = _pe_info(f)
        result = extract_bytes_at_va(info, 0x10001000, 8, trim_padding=False)
        assert result is not None
        assert len(result) == 8
        assert result == b"\x55\x8b\xec\xc3" + b"\xcc" * 4  # padding preserved

    @pytest.mark.parametrize("tail", [b"\x90" * 4, b"\xcc" * 4])
    def test_raw_read_preserves_requested_tail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tail: bytes
    ) -> None:
        from rebrew.formats import binary_loader

        binary = tmp_path / "test.bin"
        code = b"\x55\x8b\xec\xc3" + tail
        binary.write_bytes(b"\x00" * 0x400 + code)
        info = _pe_info(binary)
        monkeypatch.setattr(binary_loader, "load_binary", lambda path: info)
        assert binary_loader.extract_raw_bytes(binary, 0x10001000, len(code)) == code

    def test_raw_read_excludes_overlay_at_unmapped_address(self, tmp_path: Path) -> None:
        from bin_util import make_pe

        from rebrew.formats.binary_loader import extract_raw_bytes, load_binary

        binary = tmp_path / "test.exe"
        binary.write_bytes(make_pe(b"\xc3") + b"overlay")
        section = load_binary(binary).sections[".text"]
        assert extract_raw_bytes(binary, section.va, 1) == b"\xc3"
        assert extract_raw_bytes(binary, section.va + section.raw_size, 7) == b""

    def test_many_matches_raw_per_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """extract_bytes_many is byte-identical to per-request extract_raw_bytes."""
        from rebrew.formats import binary_loader

        binary = tmp_path / "test.bin"
        content = b"\x00" * 0x800 + b"\xaa" * 0x100 + b"\xbb" * 0x100
        binary.write_bytes(content)
        info = BinaryInfo(
            path=binary,
            format="pe",
            image_base=0x10000000,
            text_va=0x10001000,
            text_size=0x100,
            text_raw_offset=0x400,
            sections={
                ".rdata": SectionInfo(
                    name=".rdata", va=0x10002000, size=0x100, file_offset=0x500, raw_size=0x100
                ),
                ".text": SectionInfo(
                    name=".text",
                    va=0x10001000,
                    size=0x200,
                    file_offset=0x400,
                    raw_size=0x100,
                ),
            },
        )
        loads = 0

        def counting_load(path: Path) -> BinaryInfo:
            nonlocal loads
            loads += 1
            return info

        monkeypatch.setattr(binary_loader, "load_binary", counting_load)
        requests = [
            (0x10001000, 4),
            (0x10001080, 8),
            (0x10001100, 8),
            (0x10002000, 4),
            (0x10003000, 4),
            (0x10001000, 0),
        ]
        expected = [binary_loader.extract_raw_bytes(binary, va, size) for va, size in requests]
        loads = 0
        assert binary_loader.extract_bytes_many(binary, requests) == expected
        assert loads == 1

    def test_many_matches_raw_with_overlapping_sections(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A VA past a section nested inside another reads the outer one, and an oversized
        request raises, on both paths (D-engines12-305)."""
        from rebrew.formats import binary_loader

        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 0x400 + bytes(range(256)) * 4)
        info = BinaryInfo(
            path=binary,
            format="pe",
            image_base=0x10000000,
            text_va=0x10001000,
            text_size=0x400,
            text_raw_offset=0x400,
            sections={
                ".text": SectionInfo(
                    name=".text", va=0x10001000, size=0x400, file_offset=0x400, raw_size=0x400
                ),
                ".inner": SectionInfo(
                    name=".inner", va=0x10001100, size=0x10, file_offset=0x500, raw_size=0x10
                ),
            },
        )
        monkeypatch.setattr(binary_loader, "load_binary", lambda path: info)
        requests = [(0x10001200, 4), (0x10001104, 4)]
        expected = [binary_loader.extract_raw_bytes(binary, va, size) for va, size in requests]
        assert expected[0] == bytes(range(4))
        assert binary_loader.extract_bytes_many(binary, requests) == expected
        oversized = [(0x10001000, binary_loader.MAX_BINARY_SIZE + 1)]
        with pytest.raises(ValueError, match="too large"):
            binary_loader.extract_raw_bytes(binary, *oversized[0])
        with pytest.raises(ValueError, match="too large"):
            binary_loader.extract_bytes_many(binary, oversized)

    def test_many_rejects_negative_size(self, tmp_path: Path) -> None:
        from rebrew.formats import binary_loader

        with pytest.raises(ValueError, match="size"):
            binary_loader.extract_bytes_many(tmp_path / "x.bin", [(0x1000, -1)])

    def test_many_empty_requests_loads_nothing(self, tmp_path: Path) -> None:
        from rebrew.formats import binary_loader

        assert binary_loader.extract_bytes_many(tmp_path / "missing.bin", []) == []

    def test_va_not_in_section(self, tmp_path: Path) -> None:
        f = tmp_path / "test.bin"
        f.write_bytes(b"\x00" * 100)
        info = BinaryInfo(
            path=f,
            format="pe",
            image_base=0x10000000,
            text_va=0x10001000,
            text_size=0x10,
            text_raw_offset=0x10,
        )
        # VA way outside known sections
        result = extract_bytes_at_va(info, 0x90000000, 4)
        assert result is None


# -------------------------------------------------------------------------
# va_to_file_offset
# -------------------------------------------------------------------------


class TestVaToFileOffset:
    def test_basic(self) -> None:
        assert va_to_file_offset(_pe_info(size=0x5000), 0x10001000) == 0x400

    def test_with_offset(self) -> None:
        assert va_to_file_offset(_pe_info(size=0x5000), 0x10001100) == 0x500

    def test_virtual_size_authoritative(self) -> None:
        """Containment uses the virtual size: a VA past raw_size but inside
        virtual size maps (same rule as extract_bytes_at_va)."""
        assert va_to_file_offset(_pe_info(raw_size=0x100), 0x10001800) == 0xC00

    def test_zero_virtual_falls_back_to_raw(self) -> None:
        info = _pe_info(size=0x100)
        info.sections[".text"].size = 0
        assert va_to_file_offset(info, 0x10001080) == 0x480

    def test_extract_and_offset_agree(self, tmp_path: Path) -> None:
        """extract_bytes_at_va and va_to_file_offset accept the same VAs."""
        f = tmp_path / "test.bin"
        f.write_bytes(b"\x00" * 0x400 + b"\xaa" * 0x100)
        info = _pe_info(f, raw_size=0x100)
        # Inside virtual, past raw: extraction clamps to b"" (no file bytes
        # for the BSS tail) while the offset still maps.
        assert extract_bytes_at_va(info, 0x10001800, 4) == b""
        assert va_to_file_offset(info, 0x10001800) == 0xC00
        # Past the virtual extent: both refuse.
        assert extract_bytes_at_va(info, 0x10002000, 4) is None


# ---------------------------------------------------------------------------
# PE .text resolution
# ---------------------------------------------------------------------------


class TestPeTextSection:
    """The code section is found by name first, then by the EXECUTE flag.

    Borland, Delphi and Watcom name it `CODE` rather than `.text`; without the
    executable-flag fallback those images kept `text_va == image_base` and
    `text_size == 0`, so every consumer of the code region (FLIRT scan, the
    jump-table probe) saw an empty image.
    """

    def _load(self, tmp_path: Path, section_name: str) -> BinaryInfo:
        from bin_util import make_pe

        from rebrew.formats.binary_loader import load_binary

        f = tmp_path / "test.exe"
        f.write_bytes(make_pe(b"\xc3" * 0x10, section_name=section_name))
        return load_binary(f)

    def test_dot_text_is_used_directly(self, tmp_path: Path) -> None:
        info = self._load(tmp_path, ".text")
        assert info.text_va == 0x400000 + 0x1000
        assert info.text_size == 0x10
        assert info.sections[".text"].va == info.text_va
        assert info.sections[".text"].is_code is True
        assert info.sections[".text"].is_code_section is True

    @pytest.mark.parametrize("name,executable", [("HOT", True), ("CODE", False), (".text", False)])
    def test_pe_flags_classify_sections_before_names(
        self, tmp_path: Path, name: str, executable: bool
    ) -> None:
        import struct

        from bin_util import make_pe

        from rebrew.formats.binary_loader import load_binary
        from rebrew.formats.pe_headers import pe_layout

        data = bytearray(make_pe(b"\x90\xc3", section_name=name))
        layout = pe_layout(data)
        assert layout is not None
        section = layout.sections[0]
        if not executable:
            struct.pack_into(
                "<I", data, section.header_offset + 36, section.characteristics & ~0x20000000
            )
        path = tmp_path / "flagged.exe"
        path.write_bytes(data)
        info = load_binary(path)
        assert info.sections[name].is_code is executable
        assert info.sections[name].is_code_section is executable
        assert [s.name for s in info.sections.values() if s.is_code_section] == (
            [name] if executable else []
        )

    def test_executable_section_is_aliased_as_text(self, tmp_path: Path) -> None:
        info = self._load(tmp_path, "CODE")
        code = info.sections["CODE"]
        assert ".text" in info.sections
        # The alias is not flagged code, so an is_code walk does not visit
        # the same bytes twice under both names.
        assert info.sections[".text"].is_code is False
        assert info.sections[".text"].va == code.va
        assert info.text_va == code.va
        assert info.text_size == code.size
        assert info.text_raw_offset == code.file_offset

    def test_unnamed_section_is_skipped(self, tmp_path: Path) -> None:
        """An all-NUL section name is skipped, as ``_load_elf`` skips unnamed sections.

        Keyed as ``""`` it broke the name-keyed map: a second unnamed section
        replaced the first. An executable one still backs the ``.text`` alias,
        so the image keeps its code region.
        """
        info = self._load(tmp_path, "")
        assert "" not in info.sections
        assert all(info.sections), info.sections
        assert info.text_va == 0x400000 + 0x1000
        assert info.text_size == 0x10
        assert info.sections[".text"].va == info.text_va

    def test_data_only_image_keeps_no_text(self, tmp_path: Path) -> None:
        from bin_util import append_pe_section, make_pe

        from rebrew.formats.binary_loader import load_binary

        f = tmp_path / "data.exe"
        f.write_bytes(append_pe_section(make_pe(b"\xc3" * 0x10), ".rdata", b"\x00" * 0x40))
        info = load_binary(f)
        # `.text` is present under its own name, so nothing is aliased.
        assert info.sections[".text"].va == 0x400000 + 0x1000
        assert ".rdata" in info.sections


# -------------------------------------------------------------------------
# detect_format_and_arch
# -------------------------------------------------------------------------


class TestDetectFormat:
    def test_pe_header_beyond_the_first_64_kib(self, tmp_path: Path) -> None:
        import struct

        from bin_util import make_pe

        from rebrew.formats.binary_loader import load_binary

        binary = tmp_path / "large-dos-stub.exe"
        raw = bytearray(make_pe(b"\xc3"))
        pe = struct.unpack_from("<I", raw, 0x3C)[0]
        optional = pe + 24
        section = optional + struct.unpack_from("<H", raw, pe + 20)[0]
        padding = bytes(0x10000)
        for offset in (0x3C, optional + 60, section + 20):
            old = struct.unpack_from("<I", raw, offset)[0]
            struct.pack_into("<I", raw, offset, old + len(padding))
        binary.write_bytes(raw[:pe] + padding + raw[pe:])

        assert detect_format_and_arch(binary) == ("pe", "x86_32")
        info = load_binary(binary)
        assert extract_bytes_at_va(info, info.text_va, 1, trim_padding=False) == b"\xc3"

    def test_pe(self, tmp_path: Path) -> None:
        f = make_pe_stub(tmp_path / "test.exe")
        fmt, arch = detect_format_and_arch(f)
        assert fmt == "pe"

    def test_elf(self, tmp_path: Path) -> None:
        f = tmp_path / "test.elf"
        f.write_bytes(b"\x7fELF" + b"\x00" * 100)
        fmt, arch = detect_format_and_arch(f)
        assert fmt == "elf"

    def test_unknown(self, tmp_path: Path) -> None:
        f = tmp_path / "test.bin"
        f.write_bytes(b"\x00" * 100)
        with pytest.raises(ValueError):
            detect_format_and_arch(f)


# ---------------------------------------------------------------------------
# load_binary bounded cache
# ---------------------------------------------------------------------------


class TestLoadBinaryCache:
    def setup_method(self) -> None:
        from rebrew.formats import binary_loader
        from rebrew.formats.binary_loader import _iat_slot_cache, _load_binary_cache

        _load_binary_cache.clear()
        binary_loader._load_binary_cache_bytes = 0
        _iat_slot_cache.clear()

    def teardown_method(self) -> None:
        from rebrew.formats import binary_loader
        from rebrew.formats.binary_loader import _iat_slot_cache, _load_binary_cache

        _load_binary_cache.clear()
        binary_loader._load_binary_cache_bytes = 0
        _iat_slot_cache.clear()

    def test_cache_hit(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import load_binary

        f = make_pe_stub(tmp_path / "test.exe")
        info1 = load_binary(f)
        info2 = load_binary(f)
        assert info1 is info2

    def test_cache_stores_entry(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import _load_binary_cache, load_binary

        f = make_pe_stub(tmp_path / "test.exe")
        load_binary(f)
        assert len(_load_binary_cache) == 1

    def test_cache_eviction(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import (
            _LOAD_BINARY_CACHE_MAX,
            _load_binary_cache,
            load_binary,
        )

        paths = []
        for i in range(_LOAD_BINARY_CACHE_MAX):
            p = make_pe_stub(tmp_path / f"test_{i}.exe")
            paths.append(p)
            load_binary(p)
        assert len(_load_binary_cache) == _LOAD_BINARY_CACHE_MAX
        overflow = make_pe_stub(tmp_path / "overflow.exe")
        load_binary(overflow)
        assert len(_load_binary_cache) == _LOAD_BINARY_CACHE_MAX
        first_key = (str(paths[0].resolve()), "auto")
        assert first_key not in _load_binary_cache
        overflow_key = (str(overflow.resolve()), "auto")
        assert overflow_key in _load_binary_cache

    def test_cache_holds_at_most_its_byte_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.formats import binary_loader
        from rebrew.formats.binary_loader import _load_binary_cache, load_binary

        stubs = [make_pe_stub(tmp_path / f"test_{i}.exe") for i in range(5)]
        size = stubs[0].stat().st_size
        monkeypatch.setattr(binary_loader, "_LOAD_BINARY_CACHE_MAX_BYTES", 3 * size)
        for stub in stubs:
            assert len(load_binary(stub).data) == size
        assert [Path(key[0]).name for key in _load_binary_cache] == [
            stub.name for stub in stubs[2:]
        ]

        large = tmp_path / "large.exe"
        large.write_bytes(stubs[0].read_bytes() + bytes(3 * size))
        assert load_binary(large).data
        assert (str(large.resolve()), "auto") not in _load_binary_cache
        assert len(_load_binary_cache) == 3

    def test_same_size_rename_over_same_mtime_reloads(self, tmp_path: Path) -> None:
        """A same-size rename-over in one mtime tick must not serve the old image.

        ``atomic_write_bytes`` replaces the inode and can land in the same
        mtime slot with the same length.  mtime+size alone would keep the
        previous section map and file bytes.
        """
        import os

        from rebrew.formats.binary_loader import load_binary

        f = make_pe_stub(tmp_path / "test.exe")
        info1 = load_binary(f)
        old = info1.data
        st = f.stat()
        swapped = bytearray(old)
        swapped[-1] ^= 0xFF
        assert len(swapped) == len(old)
        tmp = tmp_path / "test.exe.new"
        tmp.write_bytes(swapped)
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, f)
        assert f.stat().st_mtime_ns == st.st_mtime_ns
        assert f.stat().st_size == st.st_size
        assert f.stat().st_ino != st.st_ino
        info2 = load_binary(f)
        assert info2 is not info1
        assert info2.data == bytes(swapped)
        assert info2.data != old

    def test_lazy_data_refuses_bytes_from_a_replaced_image(self, tmp_path: Path) -> None:
        """Lazy bytes must belong to the image whose sections were parsed."""
        import os

        from rebrew.formats.binary_loader import load_binary

        binary = make_pe_stub(tmp_path / "test.exe")
        stale = load_binary(binary)
        assert stale._data is None
        changed = bytearray(binary.read_bytes())
        changed[-1] ^= 0xFF
        replacement = tmp_path / "replacement.exe"
        replacement.write_bytes(changed)
        os.replace(replacement, binary)

        with pytest.raises(ValueError, match="changed after it was loaded"):
            _ = stale.data
        current = load_binary(binary)
        assert current is not stale
        assert current.data == bytes(changed)

    def test_windows_stat_uses_change_time_for_the_cache_and_lazy_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Windows reports creation time by path and change time by descriptor."""
        import os

        from rebrew.formats import binary_loader

        binary = make_pe_stub(tmp_path / "test.exe")
        expected = binary.read_bytes()
        old_mtime = 1_600_000_000_000_000_000
        os.utime(binary, ns=(old_mtime, old_mtime))
        real_stat = Path.stat

        def path_stat(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            stat = real_stat(path, follow_symlinks=follow_symlinks)
            if path != binary:
                return stat
            return os.stat_result(
                stat,
                {"st_mtime_ns": stat.st_mtime_ns, "st_ctime_ns": old_mtime - 100},
            )

        monkeypatch.setattr(Path, "stat", path_stat)
        monkeypatch.setattr(binary_loader, "_WINDOWS", True)
        parsed = binary_loader.load_binary(binary)
        assert parsed.data == expected
        assert binary_loader.load_binary(binary) is parsed

    def test_load_binary_rejects_an_image_replaced_during_parse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A parse that straddled a rebuild must not be published under the old identity."""
        import os

        from rebrew.formats import binary_loader

        binary = make_pe_stub(tmp_path / "test.exe")
        parse = binary_loader._parse_regular

        def replace_after_parse(path: Path, fmt: str) -> BinaryInfo:
            result = parse(path, fmt)
            changed = bytearray(path.read_bytes())
            changed[-1] ^= 0xFF
            replacement = tmp_path / "replacement.exe"
            replacement.write_bytes(changed)
            os.replace(replacement, path)
            return result

        monkeypatch.setattr(binary_loader, "_parse_regular", replace_after_parse)
        with pytest.raises(ValueError, match="changed while it was loaded"):
            binary_loader.load_binary(binary)
        assert (str(binary.resolve()), "auto") not in binary_loader._load_binary_cache

    def test_load_binary_never_publishes_a_foreign_fingerprint(self, tmp_path: Path) -> None:
        """An entry a racing loader published for another image is not reused.

        The publish path used to return whatever sat under the key without
        re-checking its stat tag, so a thread that parsed before a rebuild
        could hand a caller the pre-rebuild image after the caller had already
        stat'ed the new one.
        """
        from rebrew.formats.binary_loader import _load_binary_cache, load_binary

        f = make_pe_stub(tmp_path / "test.exe")
        st = f.stat()
        foreign = load_binary(make_pe_stub(tmp_path / "other.exe"))
        foreign._cache_mtime_ns = st.st_mtime_ns - 1
        foreign._cache_fsize = st.st_size
        foreign._cache_ino = st.st_ino
        key = (str(f.resolve()), "auto")
        _load_binary_cache[key] = foreign

        info = load_binary(f)
        assert info is not foreign
        assert info._cache_mtime_ns == st.st_mtime_ns

    def test_iat_slot_vas_returns_a_private_set(self, tmp_path: Path) -> None:
        """A caller's in-place edit must not rewrite the memo.

        The result is the memo's own ``frozenset``, so a per-function call
        site cannot edit it and the batch path pays no copy.
        """
        from rebrew.formats.binary_loader import iat_slot_vas

        f = make_pe_stub(tmp_path / "test.exe")
        first = iat_slot_vas(f)
        assert isinstance(first, frozenset)
        assert iat_slot_vas(f) == first

    def test_iat_cache_misses_same_size_rename_over(self, tmp_path: Path) -> None:
        """IAT slot memo must not keep slots from the pre-replace image."""
        import os

        from rebrew.formats.binary_loader import _iat_slot_cache, iat_slot_vas

        f = make_pe_stub(tmp_path / "test.exe")
        assert iat_slot_vas(f) == set()
        assert len(_iat_slot_cache) == 1
        old_key = next(iter(_iat_slot_cache))
        st = f.stat()
        swapped = bytearray(f.read_bytes())
        swapped[-1] ^= 0xFF
        tmp = tmp_path / "test.exe.new"
        tmp.write_bytes(swapped)
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, f)
        assert iat_slot_vas(f) == set()
        # The fingerprint is part of the key, so the pre-replace entry stays
        # until eviction but is not the one a lookup of the new inode hits.
        # While the stat is racily fresh the key also carries the content
        # digest, so match on the stat prefix rather than the whole key.
        st2 = f.stat()
        live_prefix = (
            f"{f.resolve()}:{st2.st_mtime_ns}:{st2.st_ctime_ns}:{st2.st_size}:{st2.st_ino}"
        )
        assert old_key != live_prefix
        live_keys = [key for key in _iat_slot_cache if key.startswith(live_prefix)]
        assert live_keys
        assert all(_iat_slot_cache[key] == set() for key in live_keys)


class TestMalformedInputRobustness:
    """Arbitrary bytes must never crash load_binary: a clean ValueError /
    FileNotFoundError, or a usable BinaryInfo (LIEF leniency on partial
    headers)."""

    @pytest.mark.parametrize(
        ("data", "accepted"),
        [
            (b"", False),
            (b"\x00" * 64, False),
            (b"\xff" * 64, False),
            (b"MZ" + b"\x00" * 62, False),
            (b"\x7fELF" + b"\x00" * 60, True),
            (b"PK\x03\x04" + b"\x00" * 60, False),
            (b"<html><body>not a binary</body></html>", False),
        ],
    )
    def test_garbage_bytes_no_crash(self, tmp_path: Path, data: bytes, accepted: bool) -> None:
        from rebrew.formats.binary_loader import load_binary

        p = tmp_path / "garbage.bin"
        p.write_bytes(data)
        if not accepted:
            # Clean rejection is the contract for non-binary garbage: any
            # other exception (IndexError, struct.error) fails here.
            with pytest.raises((ValueError, FileNotFoundError)):
                load_binary(p)
            return
        info = load_binary(p)
        # LIEF tolerates the truncated ELF header: the result must be
        # usable, with its empty shape pinned so a loader that fabricates
        # a section or address from zeroed header bytes cannot pass here.
        # A regression that rejects the truncated ELF instead would skip
        # these asserts entirely (the old try/except returned silently).
        assert isinstance(info, BinaryInfo)
        assert info.format == "elf"
        assert info.sections == {}
        assert info.image_base == 0
        assert info.text_size == 0

    def test_hypothesis_random_bytes_no_crash(self, tmp_path: Path) -> None:
        """Property: random bytes (incl. truncated PE/ELF/Mach-O headers)
        never crash load_binary."""
        from hypothesis import given, settings
        from hypothesis import strategies as st

        from rebrew.formats.binary_loader import load_binary

        @given(st.binary(min_size=0, max_size=512))
        @settings(max_examples=100, deadline=None)
        def _probe(data: bytes) -> None:
            p = tmp_path / f"fuzz_{len(data)}.bin"
            p.write_bytes(data)
            try:
                info = load_binary(p)
            except ValueError, FileNotFoundError:
                return
            # Accepted random bytes must still honour the BinaryInfo
            # contract: a loader fabricating a section or address from
            # zeroed/forged header bytes (negative size, offset past EOF,
            # text shortcut disagreeing with the section table) passes a
            # bare isinstance/_ check and must fail here.
            assert isinstance(info, BinaryInfo)
            assert info.path == p
            assert isinstance(info.format, str) and info.format
            assert info.endian in ("", "little", "big")
            assert info.pointer_size in (0, 4, 8)
            assert info.image_base >= 0
            assert info.text_size >= 0
            assert isinstance(info.sections, dict)
            for name, section in info.sections.items():
                assert isinstance(name, str) and name
                assert section.name == name
                assert section.va >= 0
                assert section.size >= 0
                assert section.raw_size >= 0
                assert section.file_offset >= 0
                assert section.file_offset + section.raw_size <= max(len(data), 1) or (
                    section.raw_size == 0
                )
            if info.text_size:
                assert any(
                    section.va == info.text_va and section.size >= info.text_size
                    for section in info.sections.values()
                ), "text shortcut disagrees with the section table"

        _probe()


class TestNEDetection:
    """16-bit Windows NE executables are detected and parsed natively
    (Borland Delphi / Turbo Pascal Windows targets)."""

    @staticmethod
    def _write_ne(tmp_path: Path, e_lfanew: int = 0x100) -> Path:
        p = tmp_path / "sixteen.ne"
        data = bytearray(0x200)
        data[0:2] = b"MZ"
        data[0x3C:0x40] = e_lfanew.to_bytes(4, "little")
        data[e_lfanew : e_lfanew + 2] = b"NE"
        p.write_bytes(bytes(data))
        return p

    def test_is_ne_recognizes_mz_ne(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import is_ne

        assert is_ne(self._write_ne(tmp_path)) is True
        assert is_ne(tmp_path / "missing.bin") is False

    def test_is_ne_rejects_pe(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import is_ne

        pe = tmp_path / "real_pe.exe"
        pe.write_bytes(b"MZ" + b"\x00" * 0x40 + b"\x00" * 0x40 + b"PE\x00\x00")
        assert is_ne(pe) is False

    def test_signature_at_end_of_file_is_ne_not_plain_mz(self, tmp_path: Path) -> None:
        """A file ending right after "NE" is NE for both sniffs, never also plain MZ."""
        from rebrew.formats.binary_loader import is_mz, is_ne

        path = tmp_path / "truncated.ne"
        path.write_bytes(self._write_ne(tmp_path).read_bytes()[: 0x100 + 2])
        assert is_ne(path) is True
        assert is_mz(path) is False

    def test_load_binary_parses_ne(self, tmp_path: Path) -> None:
        """A minimal NE loads as format='ne' with parsed tables (the old
        behavior rejected NE outright; the 16-bit path is now supported)."""
        from rebrew.formats.binary_loader import load_binary
        from rebrew.formats.binary_model import BinaryInfo

        ne = self._write_ne(tmp_path)
        info = load_binary(ne)
        assert isinstance(info, BinaryInfo)
        assert info.format == "ne"
        assert info.sections == {}


class TestFunctionExtentFromDisasm:
    """function_extent_from_disasm finds the authoritative function end:
    the disassembly terminator, independent of discovery-derived sizes."""

    @pytest.mark.parametrize(("operation", "opcode"), [("ret", "0800e003"), ("jmp", "00080008")])
    def test_mips_needs_the_entire_delay_slot(
        self, tmp_path: Path, operation: str, opcode: str
    ) -> None:
        from rebrew.formats.binary_loader import function_extent_from_bytes

        info = BinaryInfo(tmp_path / "program.elf", "elf", arch="mips32", endian="little")
        terminator = bytes.fromhex(opcode)
        assert function_extent_from_bytes(info, terminator + bytes(4), 0x1000, with_kind=True) == (
            8,
            operation,
        )
        assert (
            function_extent_from_bytes(info, terminator + bytes(2), 0x1000, with_kind=True) is None
        )

    def _run(self, monkeypatch, text: bytes, tmp_path: Path) -> int | None:
        import rebrew.formats.binary_loader as bl

        exe = tmp_path / "x.exe"
        exe.write_bytes(b"MZ" + text)
        monkeypatch.setattr(
            bl,
            "load_binary",
            lambda *a, **k: BinaryInfo(exe, "pe", arch="x86"),
        )
        monkeypatch.setattr(
            bl,
            "extract_bytes_at_va",
            lambda info, va, size, trim_padding=True: text[:size],
        )
        return bl.function_extent_from_disasm(exe, 0x1000)

    def test_thunk_ends_at_tail_jmp(self, monkeypatch, tmp_path: Path) -> None:
        # mov ecx,0x103d9d8; jmp 0x1014469  → 10 bytes
        text = bytes.fromhex("b9 d8 d9 03 01 e9 8a 0f 00 00")
        assert self._run(monkeypatch, text, tmp_path) == 10

    def test_plain_function_ends_at_ret(self, monkeypatch, tmp_path: Path) -> None:
        # mov eax,[esp+4]; push 1; push eax; call; add esp,8; ret → 16 bytes
        text = bytes.fromhex("8b 44 24 04 6a 01 50 e8 00 00 00 00 83 c4 08 c3")
        assert self._run(monkeypatch, text, tmp_path) == 16

    def test_ret_n_terminator(self, monkeypatch, tmp_path: Path) -> None:
        # mov eax,[esp+4]; mov [g],eax; ret 4 → 12 bytes (0x103da20)
        text = bytes.fromhex("8b 44 24 04 a3 20 da 03 01 c2 04 00")
        assert self._run(monkeypatch, text, tmp_path) == 12

    def test_conditional_branch_continues_to_ret(self, monkeypatch, tmp_path: Path) -> None:
        # cmp [esp+4],0 (5); je +2 (2); mov eax,1 (5); ret (1) → 13 bytes
        text = bytes.fromhex("83 7c 24 04 00 74 02 b8 01 00 00 00 c3")
        assert self._run(monkeypatch, text, tmp_path) == 13

    def test_forward_branch_past_early_return(self, monkeypatch, tmp_path: Path) -> None:
        # test eax,eax; jne late; xor eax,eax; ret; mov eax,1; ret; padding.
        text = bytes.fromhex("85 c0 75 03 31 c0 c3 b8 01 00 00 00 c3 90 90")
        assert self._run(monkeypatch, text, tmp_path) == 13

    def test_nested_forward_branches_past_returns(self, monkeypatch, tmp_path: Path) -> None:
        # Both later blocks are reachable; the middle return is not the end.
        text = bytes.fromhex("85 c0 75 01 c3 85 c9 75 01 c3 b8 01 00 00 00 c3 90")
        assert self._run(monkeypatch, text, tmp_path) == 16

    def test_forward_target_outside_window_refuses(self, monkeypatch, tmp_path: Path) -> None:
        text = bytes.fromhex("85 c0 75 20 c3 90")
        assert self._run(monkeypatch, text, tmp_path) is None

    def test_forward_target_after_truncated_block_refuses(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        # The target is in the window, but the later block has no terminator.
        text = bytes.fromhex("85 c0 75 01 c3 90 90")
        assert self._run(monkeypatch, text, tmp_path) is None

    def test_backward_conditional_loop_keeps_final_return(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        text = bytes.fromhex("49 75 fd c3 90")
        assert self._run(monkeypatch, text, tmp_path) == 4

    def test_int3_padding_terminates(self, monkeypatch, tmp_path: Path) -> None:
        text = bytes.fromhex("c3 cc cc cc")
        assert self._run(monkeypatch, text, tmp_path) == 1

    def test_unterminated_returns_none(self, monkeypatch, tmp_path: Path) -> None:
        text = bytes.fromhex("90 90 90 90")
        assert self._run(monkeypatch, text, tmp_path) is None

    def test_with_kind_returns_terminator_kind(self, monkeypatch, tmp_path: Path) -> None:
        """with_kind=True returns (extent, kind) so callers can distinguish a
        real epilogue from a branch-merge jmp."""
        from rebrew.formats.binary_loader import function_extent_from_disasm

        # plain function → ret
        ret_text = bytes.fromhex("8b 44 24 04 c3")
        # A path that is absent, so the load-time early return is the
        # only thing that can produce the None. tmp_path itself is a
        # directory, and the loader would reach its parse handler for that.
        absent = tmp_path / "absent.exe"
        assert function_extent_from_disasm(absent, 0x1000, with_kind=True) is None  # absent file
        exe = tmp_path / "y.exe"
        exe.write_bytes(b"MZ" + ret_text)
        # thunk → jmp
        jmp_text = bytes.fromhex("b9 d8 d9 03 01 e9 8a 0f 00 00")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda *a, **k: BinaryInfo(exe, "pe", arch="x86"),
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda info, va, size, trim_padding=True: ret_text[:size],
        )
        assert function_extent_from_disasm(exe, 0x1000, with_kind=True) == (5, "ret")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda info, va, size, trim_padding=True: jmp_text[:size],
        )
        assert function_extent_from_disasm(exe, 0x1000, with_kind=True) == (10, "jmp")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda info, va, size, trim_padding=True: b"\xcc\x90\x90",
        )
        assert function_extent_from_disasm(exe, 0x1000) == 1
        assert function_extent_from_disasm(exe, 0x1000, with_kind=True) == (1, "padding")


def test_mz_extent_uses_16bit_disasm() -> None:
    """function_extent_from_disasm must disassemble MZ code in 16-bit mode:
    parsing it as 32-bit mis-decodes instructions and truncates the extent
    at a bogus early `ret` (a DOS function's real `ret N` epilogue is
    reached only in 16-bit mode)."""
    from rebrew.formats.binary_loader import function_extent_from_disasm

    fixture = Path(__file__).parent / "fixtures" / "tc16_hello.exe"
    # `add` at VA 0x291 is 13 bytes; the `eb 00` jmp idiom (offset 9) is
    # the first terminator the walk sees, so the extent is conservatively
    # 11 (kind jmp): a sane 16-bit result.  The 32-bit misparse that this
    # fix prevents decoded the same bytes into a bogus early `ret` (the
    # regression this test guards against).
    extent = function_extent_from_disasm(fixture, 0x291, with_kind=True)
    assert extent == (11, "jmp"), f"got {extent}"


def test_mz_file_size_exact_512_multiple(tmp_path: Path) -> None:
    """An MZ whose size is an exact multiple of 512 (cblp == 0) must not
    undercount by one page: cp=2/cblp=0 means a full 1024-byte file, not
    512."""
    import struct

    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary, parse_mz_header

    data = bytearray(1024)
    data[0:2] = b"MZ"
    struct.pack_into("<H", data, 4, 2)  # cp = 2 pages
    struct.pack_into("<H", data, 8, 2)  # cparhdr = 32 bytes
    data[32:37] = bytes.fromhex("55 8b ec 5d c3")
    exe = tmp_path / "mz1024.exe"
    exe.write_bytes(bytes(data))

    h = parse_mz_header(exe)
    assert h["code_offset"] + h["code_size"] == 1024
    info = load_binary(exe)
    code = extract_bytes_at_va(info, 0, 5)
    assert code == bytes.fromhex("55 8b ec 5d c3")


def test_mz_load_module_starts_at_header_paragraphs(tmp_path: Path) -> None:
    """DOS loads from e_cparhdr * 16 even when the relocation table runs past it."""
    import struct

    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    data = bytearray(1024)
    data[0:2] = b"MZ"
    struct.pack_into("<H", data, 4, 2)  # cp = 2 pages
    struct.pack_into("<H", data, 6, 4)  # crlc = 4 entries, 0x1C..0x2C
    struct.pack_into("<H", data, 8, 2)  # cparhdr = 0x20 bytes
    struct.pack_into("<H", data, 0x18, 0x1C)  # lfarlc
    data[0x20:0x30] = bytes(range(0x10, 0x20))
    exe = tmp_path / "mzreloc.exe"
    exe.write_bytes(bytes(data))
    assert extract_bytes_at_va(load_binary(exe), 0, 16) == bytes(range(0x10, 0x20))


def test_mz_code_size_clamped_to_truncated_file(tmp_path: Path) -> None:
    """A header claiming more pages than the file holds (truncated copy) must
    not report a code region past EOF."""
    import struct

    from rebrew.formats.binary_loader import parse_mz_header

    data = bytearray(600)
    data[0:2] = b"MZ"
    struct.pack_into("<H", data, 4, 4)  # cp = 4 pages (2048 bytes claimed)
    struct.pack_into("<H", data, 8, 2)  # cparhdr = 32 bytes
    exe = tmp_path / "mz_trunc.exe"
    exe.write_bytes(bytes(data))

    h = parse_mz_header(exe)
    assert h["code_offset"] + h["code_size"] == 600


def test_mz_code_spans_probe_a_bounded_number_of_spans(tmp_path: Path) -> None:
    """Spans named only by a relocation are probed up to ``MZ_PROBED_SPANS_MAX``;
    later ones are not counted as code, however code-like."""
    from bin_util import make_mz

    from rebrew.formats.binary_loader import MZ_PROBED_SPANS_MAX, load_binary, mz_code_spans

    entry_span, span = 0x400, 0x40
    count = MZ_PROBED_SPANS_MAX + 2
    image = bytearray(b"\x90" * entry_span)
    relocations = []
    for i in range(count):
        word = 0x100 + 2 * i
        image[word : word + 2] = ((entry_span + i * span) // 16).to_bytes(2, "little")
        relocations.append((0, word))
        image += b"\x55\x8b\xec\x33\xc0\x5d\xc3".ljust(span, b"\x90")  # push bp ... ret
    exe = tmp_path / "many.exe"
    exe.write_bytes(make_mz(bytes(image), relocations))

    assert mz_code_spans(load_binary(exe)) == [(0, entry_span + MZ_PROBED_SPANS_MAX * span)]


# -------------------------------------------------------------------------
# LIEF logger silencing
# -------------------------------------------------------------------------


class TestLiefLoggingSilenced:
    """rebrew must silence LIEF's internal logger: LIEF logs recoverable
    conditions (e.g. "Can't read delay_imports.names_table[0]") at
    CRITICAL level to stderr on every parse of such binaries, polluting
    tool output even though the parse succeeds."""

    def test_lief_logger_disabled(self) -> None:
        import lief

        import rebrew.formats.binary_loader as bl

        # Silencing happens on first LIEF use (import is deferred): touch
        # the lazy alias to force it, then check the level.
        assert bl.lief is lief
        assert lief.logging.get_level() == lief.logging.LEVEL.OFF

    def test_load_pe_stderr_clean(self, tmp_path) -> None:
        """Loading a PE must not leak LIEF stderr noise."""
        import contextlib
        import io
        import struct

        from rebrew.formats.binary_loader import load_binary

        # minimal PE that LIEF parses cleanly
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        pe = 0x80
        data[pe : pe + 4] = b"PE\x00\x00"
        struct.pack_into("<H", data, pe + 4, 0x14C)  # i386
        struct.pack_into("<H", data, pe + 6, 1)  # sections
        struct.pack_into("<I", data, pe + 8, 0x1111)  # timestamp
        struct.pack_into("<H", data, pe + 0x18, 0x20)  # optional header size
        struct.pack_into("<H", data, pe + 0x1C, 0x010F)  # characteristics
        opt = pe + 0x18
        struct.pack_into("<H", data, opt, 0x10B)  # PE32
        struct.pack_into("<I", data, opt + 0x1C, 0x1000)  # image base
        struct.pack_into("<I", data, opt + 0x38, 0x1000)  # entry
        exe = tmp_path / "mini.exe"
        exe.write_bytes(bytes(data))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            load_binary(exe)
        assert "Can't read" not in err.getvalue()
        assert "delay_imports" not in err.getvalue()


def test_mz_entry_wraps_negative_code_segment(tmp_path: Path) -> None:
    """A COM-to-EXE conversion (CS:IP = FFF0:0100) enters at the first image
    byte: real-mode ``segment*16 + offset`` wraps at 1 MiB."""
    import struct

    from rebrew.formats.binary_loader import parse_mz_header

    data = bytearray(1024)
    data[0:2] = b"MZ"
    struct.pack_into("<H", data, 4, 2)  # cp = 2 pages
    struct.pack_into("<H", data, 8, 2)  # cparhdr = 32 bytes
    struct.pack_into("<H", data, 0x14, 0x100)  # e_ip
    struct.pack_into("<H", data, 0x16, 0xFFF0)  # e_cs = -16 paragraphs
    exe = tmp_path / "com2exe.exe"
    exe.write_bytes(bytes(data))

    assert parse_mz_header(exe)["entry_va"] == 0


class TestExtractorIdentityConcurrency:
    """The extractor digest lazy fill must compute exactly once under threads."""

    def test_concurrent_first_call_computes_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys
        import threading

        from thread_util import join_all

        from rebrew.formats import binary_loader

        monkeypatch.setattr(binary_loader, "_extractor_digest", None)
        reads: list[str] = []
        reads_lock = threading.Lock()
        real_open = Path.open

        def counting(self: Path, *args: object, **kwargs: object) -> object:
            if self.name == "binary_loader.py":
                with reads_lock:
                    reads.append(str(self))
            return real_open(self, *args, **kwargs)  # ty: ignore[no-matching-overload] -- counting wrapper forwards caller args verbatim

        monkeypatch.setattr(Path, "open", counting)
        results: list[str] = []
        results_lock = threading.Lock()
        old_interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:

            def _worker() -> None:
                identity = binary_loader._extractor_identity()
                with results_lock:
                    results.append(identity)

            threads = [threading.Thread(target=_worker) for _ in range(16)]
            for thread in threads:
                thread.start()
            join_all(threads)
        finally:
            sys.setswitchinterval(old_interval)

        assert len(set(results)) == 1
        assert len(reads) == 1


class TestLiefStaysQuiet:
    """Every rebrew entry into LIEF parses with LIEF's own logger disabled."""

    @pytest.mark.parametrize(
        "call",
        [
            "from rebrew.formats.binary_loader import load_binary; load_binary(p)",
            "from rebrew.formats.import_table import parse_imports; parse_imports(p)",
        ],
    )
    def test_first_parse_prints_no_lief_warning(self, tmp_path: Path, call: str) -> None:
        from python_server import run_python

        stub = make_pe_stub(tmp_path / "stub.exe")
        script = tmp_path / "parse.py"
        script.write_text(
            f"from pathlib import Path\nfrom rebrew.errors import RebrewError\np = Path({str(stub)!r})\ntry:\n    {call}\nexcept (RebrewError, ValueError):\n    pass\n",
            encoding="utf-8",
        )
        out = run_python([str(script)], preload=("lief", "rebrew.errors"), timeout=60)
        assert out.returncode == 0, out.stderr
        assert "SizeOfOptionalHeader" not in out.stderr, out.stderr
