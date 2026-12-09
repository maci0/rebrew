"""Tests for parse_obj_relocs_full: type-aware COFF relocation extraction."""

import struct
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.matcher.parsers import (
    CoffRelocRecord,
    parse_obj_relocs_full,
    parse_obj_symbol_and_relocs,
)


def test_matcher_build_preserves_typed_relocations(tmp_path: Path) -> None:
    from rebrew.matcher.compiler import _obj_result

    obj = tmp_path / "call.obj"
    obj.write_bytes(_make_coff_blob(b"\xe8\0\0\0\0\xc3", 1, 0x14, "_extern_var"))
    result = _obj_result(obj, "_myfunc")
    assert result.ok
    assert result.typed_relocs == [CoffRelocRecord(1, 0x14, "_extern_var")]


def _make_coff_blob(code: bytes, reloc_offset: int, reloc_type: int, sym: str) -> bytes:
    """Build a minimal valid COFF .obj blob in memory.

    Layout (little-endian, IMAGE_FILE_MACHINE_I386 = 0x014C):

      [0x00]  File header        (20 bytes)
      [0x14]  Section header     (40 bytes)  — one .text section
      [0x3C]  Section data       (len(code) bytes, padded to 4-byte boundary)
      [0x3C + pad_code]  Reloc records  (10 bytes each)
      [0x3C + pad_code + reloc_bytes]  Symbol table (18 bytes × num_syms)
      [...]  String table        (4-byte length prefix + strings)

    Symbols:
      0: _myfunc  — EXTERNAL, section 1, value 0 (function defined in .text)
      1: _extern_var — EXTERNAL, section 0 (undefined), value 0 (external ref)

    Reloc record (10 bytes):
      VirtualAddress  4
      SymbolTableIndex 4
      Type            2
    """
    # Sizes and counts
    num_sections = 1
    num_syms = 2

    # Pad code to 4-byte alignment
    pad_len = (4 - len(code) % 4) % 4
    padded_code = code + b"\x00" * pad_len

    # _myfunc fits inline. _extern_var uses the string table, which starts
    # with its total size and stores NUL-terminated names.
    strtab_strings = b"_extern_var\x00"
    strtab_size = 4 + len(strtab_strings)
    strtab = struct.pack("<I", strtab_size) + strtab_strings
    extern_var_strtab_offset = 4  # offset of "_extern_var" within the string table

    # Offsets
    off_file_hdr = 0
    off_sec_hdr = off_file_hdr + 20
    off_sec_data = off_sec_hdr + 40
    off_relocs = off_sec_data + len(padded_code)
    num_relocs = 1
    reloc_bytes = num_relocs * 10
    off_symtab = off_relocs + reloc_bytes

    # --- File Header (IMAGE_FILE_HEADER, 20 bytes) ---
    file_hdr = struct.pack(
        "<HHIIIHH",
        0x014C,  # Machine: IMAGE_FILE_MACHINE_I386
        num_sections,
        0,  # TimeDateStamp
        off_symtab,  # PointerToSymbolTable
        num_syms,  # NumberOfSymbols
        0,  # SizeOfOptionalHeader
        0,  # Characteristics
    )
    assert len(file_hdr) == 20

    # --- Section Header (.text, 40 bytes) ---
    TEXT_CHARS = 0x60000020  # CODE | EXECUTE | READ | CNT_CODE
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",  # Name (8 bytes, null-padded)
        0,  # VirtualSize
        0,  # VirtualAddress
        len(padded_code),  # SizeOfRawData
        off_sec_data,  # PointerToRawData
        off_relocs,  # PointerToRelocations
        0,  # PointerToLinenumbers
        num_relocs,  # NumberOfRelocations
        0,  # NumberOfLinenumbers
        TEXT_CHARS,  # Characteristics
    )
    assert len(sec_hdr) == 40

    # --- Relocation Record (10 bytes) ---
    reloc_rec = struct.pack(
        "<IIH",
        reloc_offset,  # VirtualAddress = byte offset inside section
        1,  # SymbolTableIndex = 1 (_extern_var)
        reloc_type,  # Type
    )
    assert len(reloc_rec) == 10

    # --- Symbol Table Records (18 bytes each, COFF symbol record) ---

    # Symbol 0: _myfunc (7 chars, fits inline)
    sym0_name = b"_myfunc\x00"  # exactly 8 bytes
    sym0 = struct.pack(
        "<8sIhHBB",
        sym0_name,
        0,  # Value (offset 0 in section)
        1,  # SectionNumber (1-based, section 1 = .text)
        0x20,  # Type: function
        2,  # StorageClass: EXTERNAL
        0,  # NumberOfAuxSymbols
    )
    assert len(sym0) == 18

    # Symbol 1: _extern_var (11 chars, must use string table)
    sym1 = struct.pack(
        "<IIIhHBB",
        0,  # Name[0:4] = 0 means use string table
        extern_var_strtab_offset,  # Name[4:8] = offset in string table
        0,  # Value
        0,  # SectionNumber = 0 (undefined external)
        0,  # Type
        2,  # StorageClass: EXTERNAL
        0,  # NumberOfAuxSymbols
    )
    assert len(sym1) == 18

    return file_hdr + sec_hdr + padded_code + reloc_rec + sym0 + sym1 + strtab


def _build_coff_with_one_dir32_reloc(tmp_path: Path) -> Path:
    """Drop a real MSVC-style COFF .obj on disk containing one DIR32 reloc.

    We bake the bytes directly because lief.COFF doesn't have a builder; the
    layout below is the minimum a LIEF parse will accept:
        - File header (machine=I386, 1 section, 2 symbols, no opt header)
        - One .text section, 8 bytes of code, 1 relocation entry
        - String table with the external symbol name "_extern_var"
    """
    obj = tmp_path / "fixture.obj"
    code = b"\x90\x90\xa1\x00\x00\x00\x00\xc3"  # nop;nop; mov eax,[0]; ret
    obj.write_bytes(_make_coff_blob(code, reloc_offset=2, reloc_type=0x0006, sym="_extern_var"))
    return obj


def test_parse_obj_relocs_full_returns_typed_records(tmp_path: Path) -> None:
    obj = _build_coff_with_one_dir32_reloc(tmp_path)
    records = parse_obj_relocs_full(obj, "_myfunc")
    assert len(records) == 1
    r = records[0]
    assert isinstance(r, CoffRelocRecord)
    assert r.offset == 2
    assert r.type == 0x0006  # IMAGE_REL_I386_DIR32
    assert r.symbol == "_extern_var"


def test_parse_obj_relocs_full_unknown_symbol_returns_empty(tmp_path: Path) -> None:
    obj = _build_coff_with_one_dir32_reloc(tmp_path)
    assert parse_obj_relocs_full(obj, "_does_not_exist") == []


# ---------------------------------------------------------------------------
# OMF objects (Open Watcom wcc386), converted to COFF via vendored objconv
# ---------------------------------------------------------------------------

_FIXTURES = Path(__file__).parent / "fixtures"


def _require_objconv() -> None:
    """Skip when neither the vendored objconv nor a PATH one is present.

    ``tools/objconv`` is gitignored (a third-party binary), so a fresh
    checkout — CI included — has no OMF→COFF converter: without a
    vendored binary these tests run in no gate, local or CI, and the
    skip reason must say so rather than read as a plain missing tool."""
    import shutil

    vendored = Path(__file__).resolve().parents[2] / "tools" / "objconv" / "objconv"
    if shutil.which("objconv") is None and not vendored.exists():
        pytest.skip(
            "objconv not present: these OMF-to-COFF tests run in no gate"
            " without it (CI installs no objconv; tools/objconv is gitignored); "
            "clone github.com/gitGNU/objconv, then run "
            "'mkdir -p tools/objconv && g++ -O2 <objconv-checkout>/src/objconv.cpp "
            "-o tools/objconv/objconv' "
            "or put objconv on PATH; see CONTRIBUTING.md prerequisites)"
        )


def test_omf_format_detected() -> None:
    from rebrew.matcher.parsers import detect_obj_format

    omf = _FIXTURES / "tg_watcom.o"
    assert omf.exists()
    assert detect_obj_format(str(omf)) == "omf"


def test_omf_converted_and_parsed() -> None:
    """A raw Watcom OMF object is converted to COFF via objconv and yields
    the same reloc offsets as the direct COFF parse — the e8/a1 slots of
    `callg_` (push 4; call __CHK; call f_; add eax,[_g]; ret)."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    _require_objconv()

    omf = _FIXTURES / "tg_watcom.o"
    code, relocs, records = parse_obj_symbol_and_relocs(omf, "callg_")
    assert code is not None
    assert code[:2] == bytes.fromhex("68 04")  # push 4
    assert code[-1] == 0xC3  # ret
    assert relocs == {6: "__CHK", 11: "f_", 17: "_g"}
    assert sorted(r.offset for r in records) == [6, 11, 17]


def test_watcom_trailing_underscore_symbol_matches() -> None:
    """The annotation layer derives MSVC-style `_name` symbols, but wcc386
    emits trailing underscores (`callg_`) — the lookup must try the
    compiler conventions."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    _require_objconv()

    omf = _FIXTURES / "tg_watcom.o"
    code, relocs, records = parse_obj_symbol_and_relocs(omf, "_callg")
    assert code is not None
    assert relocs == {6: "__CHK", 11: "f_", 17: "_g"}


def test_msvc16_omf_code_extraction() -> None:
    """MSVC 1.52's 16-bit OMF (objconv crashes on it) decodes via the
    built-in parser — _add/_main extract with correct function bytes."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    obj = _FIXTURES / "tg_msvc16.obj"
    assert obj.exists()
    code, relocs, recs = parse_obj_symbol_and_relocs(obj, "_add")
    assert code is not None
    assert code[:2] == bytes.fromhex("55 8b")  # push bp; mov bp,sp
    assert code[-1] == 0xC3  # ret
    # reloc slots: the __aNchkstk prolog call (e8 at 6) and the tail jmp (e9)
    assert relocs == {7: "rel16", 18: "rel16"}
    code_main, relocs_main, _ = parse_obj_symbol_and_relocs(obj, "_main")
    assert code_main is not None
    assert code_main != code  # distinct function bodies
    assert 7 in relocs_main  # the prolog chkstk call slot


def test_msvc16_omf_data_segment_is_not_code() -> None:
    """Initialised data is LEDATA of segment 2 (_DATA, class DATA) at offset 0:
    it must not overwrite the code of segment 1 (_TEXT, class CODE), and a
    public of the data segment is not a function."""
    from rebrew.formats.omf16 import parse_omf16
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    obj = _FIXTURES / "tg_msvc16_data.obj"
    code, _relocs, _ = parse_obj_symbol_and_relocs(obj, "_add")
    assert code is not None
    assert code.hex() == "558becb80000e8000056578b460403460603060200e900005f5e8be55dc3"
    assert parse_omf16(obj.read_bytes()).publics == {"_add": 0, "_main": 0x1E}
    optimized = parse_omf16((_FIXTURES / "tg_msvc16_data_o1.obj").read_bytes())
    assert optimized.code == b"".join(optimized.code_records)
    assert optimized.publics == {}


def test_msvc16_omf_optimized_dialect_code_extraction() -> None:
    """MSVC 1.52 compiled with /O1 switches to a different OMF dialect
    (0xC2 code records + 0x96/0xCA name lists) that also crashes objconv —
    the parser must decode it too (this is what the GA flag sweep emits)."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    obj = _FIXTURES / "tg_msvc16_o1.obj"
    assert obj.exists()

    # int f(void) { return g; } -> mov ax,[g]; ret
    code_f, relocs_f, _ = parse_obj_symbol_and_relocs(obj, "_f")
    assert code_f is not None
    assert code_f.hex() == "a10000c3"
    assert relocs_f == {1: "disp16"}  # the mov ax,[g] absolute operand

    # int callg(void) { return f() + g; } -> call f; add ax,[g]; ret
    code_c, relocs_c, _ = parse_obj_symbol_and_relocs(obj, "_callg")
    assert code_c is not None
    assert code_c.hex() == "e8000003060000c3"
    assert relocs_c == {1: "rel16", 5: "disp16"}  # call f slot + add ax,[g] disp


def test_msvc16_omf_optimized_dialect_static_and_publics() -> None:
    """The optimized dialect's 0xCA (static) + 0x96 (public) name records
    map to 0xC2 code records in stream order."""
    from rebrew.formats.omf16 import Omf16Module, parse_omf16

    data = (_FIXTURES / "tg_msvc16_o1.obj").read_bytes()
    mod = parse_omf16(data)
    assert isinstance(mod, Omf16Module)
    assert mod.names == ["_f", "_callg"]
    assert [r.hex() for r in mod.code_records] == ["a10000c3", "e8000003060000c3"]
    assert mod.code == b"".join(mod.code_records)


def test_msvc16_omf_far_code_model() -> None:
    """MSVC 1.52 far-code models (/AM medium, /AL large) name the code
    segment SRC_TEXT and use a 7-byte 0xC2 header — retf endings and
    lcall/ljmp patch slots.  This is the dialect 16-bit Windows games
    (e.g. skifree16's NE target) are built with."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    obj = _FIXTURES / "tg_msvc16_far.obj"
    assert obj.exists()

    # int f(void) { return g; } -> mov ax,[g]; retf
    code_f, relocs_f, _ = parse_obj_symbol_and_relocs(obj, "_f")
    assert code_f is not None
    assert code_f.hex() == "a10000cb"  # retf, not ret
    assert relocs_f == {1: "disp16"}

    # int callg(void) { return f() + g; } -> lcall f; add ax,[g]; retf
    code_c, relocs_c, _ = parse_obj_symbol_and_relocs(obj, "_callg")
    assert code_c is not None
    assert code_c.hex() == "9a0000000003060000cb"  # lcall + patch slot
    assert relocs_c == {1: "far16", 7: "disp16"}


def test_parse_obj_symbol_bytes_handles_omf() -> None:
    """parse_obj_symbol_bytes must route OMF (16-bit MSVC) through the
    built-in parser — the GA flag sweep for msvc-1.52 depends on it."""
    from rebrew.matcher.parsers import parse_obj_symbol_bytes

    obj = _FIXTURES / "tg_msvc16.obj"
    code, relocs = parse_obj_symbol_bytes(obj, "_add")
    assert code is not None
    assert code[:2] == bytes.fromhex("55 8b")
    assert relocs == {7: "rel16", 18: "rel16"}


def test_msvc16_omf16_dialects_parse() -> None:
    """The MSVC 1.52 O1/far COMDAT fixtures parse through the omf16 decoder
    when queried with their real symbols (the far `lcall` model + the
    rel16/disp16 slots)."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    far = _FIXTURES / "tg_msvc16_far.obj"
    code, relocs, records = parse_obj_symbol_and_relocs(far, "_callg")
    assert code == bytes.fromhex("9a 00 00 00 00 03 06 00 00 cb")  # lcall 0:0; add ax,[6]; retf
    assert sorted(relocs) == [1, 7]
    code, relocs, records = parse_obj_symbol_and_relocs(far, "_f")
    assert code == bytes.fromhex("a1 00 00 cb")  # mov ax,[0000]; retf
    assert sorted(relocs) == [1]


def test_bcc50_ledata_stops_at_the_segment_length() -> None:
    """Borland C++ 5.0 writes a zero LEDATA checksum, which does not sum the
    record to 0 mod 256; the code ends at the SEGDEF length, not at the
    checksum byte.

    Fixture: ``bcc -c`` in ``rebrew/borland:5.0-win32`` of
    ``void g(int *a, int b); void fcn_0046733d(int *p, int b) { g(p, b); }``
    with ``g`` named ``fcn_00467bd8``.
    """
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    code, _relocs, _records = parse_obj_symbol_and_relocs(
        _FIXTURES / "tg_bcc50.obj", "_fcn_0046733d"
    )
    # push ebp; mov ebp,esp; push [ebp+0xc]; push [ebp+8]; call; add esp,8; pop ebp; ret
    assert code == bytes.fromhex("558bec ff750c ff7508 e800000000 83c408 5d c3")


def test_omf16_failure_falls_through_to_objconv(monkeypatch) -> None:
    """When the omf16 decoder cannot extract code (an unsupported dialect),
    the parse falls through to the objconv→COFF path instead of returning
    None outright."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    _require_objconv()

    import rebrew.formats.omf16 as omf16_mod

    def _no_code(*args, **kwargs):
        return None, {}

    monkeypatch.setattr(omf16_mod, "parse_obj_omf16", _no_code)
    omf = _FIXTURES / "tg_msvc16_far.obj"
    # objconv converts (fixed build: code) or raises/returns None (stock
    # build); never a bare AttributeError from the fall-through.
    try:
        code, relocs, records = parse_obj_symbol_and_relocs(omf, "_callg")
    except ValueError, OSError:
        return  # stock objconv: conversion failed loudly — acceptable
    # Exactly the two documented outcomes; any other shape (code without
    # relocs, wrong bytes, records for a code-less result) fails, including
    # records in both branches.
    if code is None:
        assert relocs is None, "fall-through must not return code-less relocs"
        assert records == [], records
    else:
        assert code == bytes.fromhex("9a 00 00 00 00 03 06 00 00 cb")
        assert relocs is not None
        assert sorted(relocs) == [1, 3, 7]
        # objconv builds differ in relocation table order.
        assert sorted(r.offset for r in records) == [1, 3, 7], records


def test_omf_to_coff_failed_conversion_raises(monkeypatch, tmp_path: Path) -> None:
    """A failed objconv run must raise loudly instead of leaving an empty
    tempfile that LIEF would silently parse as None.

    ``shutil.which`` is pointed at any existing file so the branch is reached
    without the gitignored objconv binary; ``subprocess.run`` is stubbed."""
    import sys

    from rebrew.matcher import parsers as parsers_mod

    class _Fail:
        returncode = 1
        stdout = ""
        stderr = "Error 2316: Incompatible relocation method"

    monkeypatch.setattr("rebrew.utils.run_process_group", lambda *a, **k: _Fail())
    monkeypatch.setattr("shutil.which", lambda _name: sys.executable)
    out = tmp_path / "out.coff"
    out.write_bytes(b"")  # caller pre-creates the tempfile
    with pytest.raises(ValueError, match="objconv failed"):
        parsers_mod._omf_to_coff(_FIXTURES / "tg_watcom.o", out)


# ---------------------------------------------------------------------------
# Hypothesis fuzz: object file symbol and relocation parsing
# ---------------------------------------------------------------------------


@settings(max_examples=150, deadline=None)
@given(st.binary(min_size=0, max_size=1024), st.text(max_size=32))
def test_parse_obj_random_bytes_no_crash(blob: bytes, sym: str) -> None:
    """Arbitrary bytes into parse_obj_symbol_and_relocs and parse_obj_relocs_full
    must return shaped outputs or clean empty results — never unhandled exceptions.
    """
    with tempfile.NamedTemporaryFile(suffix=".obj", delete=False) as fh:
        fh.write(blob)
        tmp = Path(fh.name)
    try:
        code, reloc_dict, records = parse_obj_symbol_and_relocs(tmp, sym)
        full_records = parse_obj_relocs_full(tmp, sym)

        # Differential consistency: both APIs must yield the exact same records
        assert records == full_records

        if code is not None:
            assert isinstance(code, (bytes, bytearray))
        if reloc_dict is not None:
            assert isinstance(reloc_dict, dict)
            for off, name in reloc_dict.items():
                assert isinstance(off, int)
                assert off >= 0
                assert isinstance(name, str)

        assert isinstance(records, list)
        for r in records:
            assert isinstance(r, CoffRelocRecord)
            assert isinstance(r.offset, int) and r.offset >= 0
            assert isinstance(r.type, int) and 0 <= r.type <= 0xFFFF
            assert isinstance(r.symbol, str)
    finally:
        tmp.unlink(missing_ok=True)


@settings(max_examples=100, deadline=None)
@given(
    st.binary(min_size=1, max_size=64),
    st.integers(min_value=1, max_value=8),
)
def test_parse_obj_fixture_mutation_no_crash(noise: bytes, n_flips: int) -> None:
    """Mutations of a valid synthetic COFF object must preserve invariants or
    fail cleanly."""
    base = bytearray(
        _make_coff_blob(b"\x90" * 32, reloc_offset=4, reloc_type=0x0006, sym="_extern_var")
    )
    for i, b in enumerate(noise[:n_flips]):
        idx = (b + i * 17) % len(base)
        base[idx] ^= 0xFF if (b & 1) else (b or 1)
    if len(noise) >= 2 and (noise[0] & 0x40):
        cut = noise[1] % max(1, len(base) // 2)
        del base[len(base) - cut :]

    with tempfile.NamedTemporaryFile(suffix=".obj", delete=False) as fh:
        fh.write(bytes(base))
        tmp = Path(fh.name)
    try:
        code, reloc_dict, records = parse_obj_symbol_and_relocs(tmp, "_myfunc")
        full_records = parse_obj_relocs_full(tmp, "_myfunc")
        assert records == full_records

        if code is not None:
            assert isinstance(code, (bytes, bytearray))
        if reloc_dict is not None:
            assert isinstance(reloc_dict, dict)
            for off in reloc_dict:
                assert isinstance(off, int) and off >= 0
        for r in records:
            assert isinstance(r, CoffRelocRecord)
            assert isinstance(r.offset, int) and r.offset >= 0
            assert isinstance(r.type, int) and 0 <= r.type <= 0xFFFF
            assert isinstance(r.symbol, str)
    finally:
        tmp.unlink(missing_ok=True)


def test_reloc_name_decodes_a_legacy_encoded_symbol() -> None:
    """A CP1252 symbol name keeps its accent instead of becoming U+FFFD."""
    from types import SimpleNamespace

    from rebrew.matcher.parsers import _extract_reloc_name

    reloc = SimpleNamespace(symbol=SimpleNamespace(name=b"initCaf\xe9"))
    assert _extract_reloc_name(reloc) == "initCafé"


def test_bcc50_use32_segment_infers_rel32_slots() -> None:
    """A USE32 code segment (SEGDEF ACBP P bit) decodes as 32-bit code: the
    near call's 4-byte displacement is the relocation slot, not 2 bytes."""
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    _code, relocs, _records = parse_obj_symbol_and_relocs(
        _FIXTURES / "tg_bcc50.obj", "_fcn_0046733d"
    )
    assert relocs == {10: "rel32"}


def test_bcc50_cpp_mangled_symbol_matches_its_c_name() -> None:
    """``bcc -P`` (C++) emits ``@fcn_0046733d$qpii``; the stored C symbol
    ``_fcn_0046733d`` must still find it.

    Fixture: the ``tg_bcc50.obj`` source compiled as ``f.cpp`` with ``bcc -c -P``.
    """
    from rebrew.compiler.compile import _extract_and_compare

    target = bytes.fromhex("558bec ff750c ff7508 e88d080000 83c408 5d c3")
    result = _extract_and_compare(
        str(_FIXTURES / "tg_bcc50_cpp.obj"),
        "_fcn_0046733d",
        target,
        name_to_va={"_fcn_00467bd8": 0x467BD8},
        section_va=0x46733D,
    )
    assert result.status == "RELOC", result


def test_bcc50_fixupp_marks_an_indexed_table_address() -> None:
    """``mov eax, [eax*4 + table]`` has no base register, so operand decoding
    cannot tell the table address from a constant; the FIXUPP32 record names it.

    Fixture: ``bcc -c`` in ``rebrew/borland:5.0-win32`` of
    ``extern int table[]; int lookup(int i) { return table[i] + 0x44; }``.
    """
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    code, relocs, _records = parse_obj_symbol_and_relocs(
        _FIXTURES / "tg_bcc50_fixupp.obj", "_lookup"
    )
    assert code == bytes.fromhex("558bec 8b4508 8b048500000000 83c044 5d c3")
    assert relocs == {9: "disp32"}
