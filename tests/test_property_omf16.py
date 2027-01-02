"""Property-based fuzz tests for the hand-written 16-bit OMF reader.

``omf16`` walks raw ``.obj`` record bytes (LIEF and objconv cannot read the
MSVC 1.52 dialect), so a truncated or crafted object reaches length and
offset arithmetic directly.  These tests draw record streams from the types
the parser dispatches on, plus raw bytes, and check that it either decodes
or raises ``Omf16Error``, never anything else.
"""

from __future__ import annotations

import struct

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.formats.omf16 import (
    Omf16Error,
    Omf16Module,
    code_relocs,
    is_omf16,
    parse_obj_omf16,
    parse_omf16,
)

_RECORD_TYPES = (0xA0, 0xC2, 0x90, 0x96, 0xCA, 0x80, 0x88, 0x8A)
_NEAR_C2_HEADER = 9


def _record(rtype: int, body: bytes) -> bytes:
    """One OMF record: ``[type][len:2 LE][body][checksum]``."""
    raw = bytes([rtype]) + struct.pack("<H", len(body) + 1) + body
    return raw + bytes([-sum(raw) & 0xFF])


def _name_list(names: list[bytes]) -> bytes:
    return b"".join(bytes([len(n)]) + n for n in names)


_name = st.binary(min_size=1, max_size=12)
_ascii_name = st.text(
    alphabet=st.characters(min_codepoint=33, max_codepoint=126), min_size=1, max_size=12
).map(str.encode)
#: An LNAMES body: an optional leading empty name, then segment or arbitrary names.
_LNAMES_PREFIX = st.sampled_from((b"\x00", b""))
_LNAMES = st.lists(st.sampled_from((b"_TEXT", b"SRC_TEXT")) | _name, max_size=4)


@st.composite
def _record_body(draw: st.DrawFn, rtype: int) -> bytes:
    """A body shaped like what *rtype* expects, or arbitrary bytes."""
    if draw(st.booleans()):
        return draw(st.binary(max_size=48))
    if rtype == 0xA0:
        return (
            bytes([1])
            + struct.pack("<H", draw(st.integers(0, 0x200)))
            + draw(st.binary(max_size=32))
        )
    if rtype == 0xC2:
        return draw(st.binary(min_size=0, max_size=40))
    if rtype == 0x90:
        pairs = draw(st.lists(st.tuples(_name, st.integers(0, 0xFFFF)), max_size=4))
        return b"".join(bytes([len(n)]) + n + struct.pack("<H", off) for n, off in pairs)
    if rtype == 0x96:
        return draw(_LNAMES_PREFIX) + _name_list(draw(_LNAMES))
    if rtype == 0xCA:
        return _name_list(draw(st.lists(_name, max_size=4)))
    return draw(st.binary(max_size=16))


#: ``_record_body`` for each record type the stream draws.
_RECORD_BODY = {rtype: _record_body(rtype) for rtype in _RECORD_TYPES}


@st.composite
def _omf_stream(draw: st.DrawFn) -> bytes:
    """A record stream, optionally truncated or with one byte flipped."""
    out = b""
    for rtype in draw(st.lists(st.sampled_from(_RECORD_TYPES), max_size=8)):
        out += _record(rtype, draw(_RECORD_BODY[rtype]))
    if out and draw(st.booleans()):
        cut = draw(st.integers(0, len(out)))
        out = out[:cut]
    if out and draw(st.booleans()):
        i = draw(st.integers(0, len(out) - 1))
        out = out[:i] + bytes([out[i] ^ draw(st.integers(1, 255))]) + out[i + 1 :]
    return out


def _parse_or_none(data: bytes) -> Omf16Module | None:
    try:
        return parse_omf16(data)
    except Omf16Error:
        return None


class TestParseOmf16Robust:
    @given(st.binary(max_size=256))
    def test_raw_bytes_decode_or_raise_omf16error(self, data: bytes) -> None:  # type: ignore[misc]
        # is_omf16 must agree with parse_omf16 both ways, spelled out: a bare
        # ``(mod is not None) == is_omf16(data)`` passes when both are False for a
        # truncated-but-valid stream, hiding a parser that rejects every record stream.
        mod = _parse_or_none(data)
        assert is_omf16(data) == (mod is not None), (data, mod)
        if mod is not None:
            assert isinstance(mod, Omf16Module)

    @given(_omf_stream())
    @example(
        data=_record(0x96, b"\x00" + _name_list([b"_TEXT"]))
        + _record(0x96, _name_list([b"func"]))
        + _record(0xC2, b"\xaa" * _NEAR_C2_HEADER + b"\x90\xc3")
    )
    def test_record_stream_decode_or_raise_omf16error(self, data: bytes) -> None:  # type: ignore[misc]
        mod = _parse_or_none(data)
        assert (mod is not None) == is_omf16(data)
        if mod is None:
            return
        assert all(isinstance(n, str) and n.isascii() for n in mod.names)
        assert all(0 <= off <= 0xFFFF for off in mod.publics.values())
        # 0xC2 code records are concatenated after any 0xA0 code.
        assert mod.code.endswith(b"".join(mod.code_records))

    # A LEDATA offset near 0xFFFF pads the segment to 64 KiB, and the reloc
    # scan disassembles the whole span: ~200 ms per lookup, over the default
    # deadline on a loaded host while bounded by the 16-bit segment size.
    @settings(deadline=None)
    @given(_omf_stream(), _ascii_name)
    @example(
        data=_record(0x96, b"\x00" + _name_list([b"_TEXT"]))
        + _record(0x96, _name_list([b"func"]))
        + _record(0xC2, b"\xaa" * _NEAR_C2_HEADER + b"\x90\xc3"),
        symbol=b"func",
    )
    def test_symbol_lookup_never_crashes(self, data: bytes, symbol: bytes) -> None:  # type: ignore[misc]
        """Symbol lookup surfaces only shaped hits/misses.

        The ``@example`` pin keeps the parse-success arm non-vacuous:
        without it a parser rejecting every stream passed on the
        ``mod is None: return`` arm.
        """
        from pathlib import Path

        mod = _parse_or_none(data)
        if mod is None:
            return
        for name in [symbol.decode(), *mod.names, *mod.publics]:
            code, relocs = parse_obj_omf16(Path("fuzz.obj"), name, data=data)
            if code is None:
                assert relocs == {}
                continue
            assert all(0 <= off < max(len(code), 1) for off in relocs)


class TestParseOmf16Decode:
    @given(
        st.lists(
            st.tuples(_ascii_name, st.binary(min_size=1, max_size=24)), min_size=1, max_size=4
        ),
        st.booleans(),
    )
    def test_optimized_dialect_maps_names_to_code_records(  # type: ignore[misc]
        self, funcs: list[tuple[bytes, bytes]], far: bool
    ) -> None:
        header_len = 7 if far else _NEAR_C2_HEADER
        seg = b"SRC_TEXT" if far else b"_TEXT"
        data = _record(0x96, b"\x00" + _name_list([seg]))
        data += _record(0x96, _name_list([n for n, _ in funcs]))
        for _, code in funcs:
            data += _record(0xC2, b"\xaa" * header_len + code)
        mod = parse_omf16(data)
        assert mod.names == [n.decode() for n, _ in funcs]
        assert mod.code_records == [code for _, code in funcs]

    @settings(deadline=None)
    @given(_omf_stream(), _ascii_name)
    @example(
        data=_record(0x96, b"\x00" + _name_list([b"_TEXT"]))
        + _record(0x96, _name_list([b"func"]))
        + _record(0xC2, b"\xaa" * _NEAR_C2_HEADER + b"\x90\xc3"),
        symbol=b"func",
    )
    def test_parse_obj_omf16_never_crashes(self, data: bytes, symbol: bytes) -> None:  # type: ignore[misc]
        """The file-path entry point (with data=) must surface only
        Omf16Error, and a hit's reloc offsets lie inside the returned code.

        The ``@example`` pin (a built valid stream naming ``func``)
        keeps the accepted arm non-vacuous: random record streams
        almost never name the drawn symbol, so without it a parser
        that always raised ``Omf16Error`` passed on the
        ``except: return`` arm alone.
        """
        from pathlib import Path

        name = symbol.decode()
        try:
            code, relocs = parse_obj_omf16(Path("fuzz.obj"), name, data=data)
        except Omf16Error:
            return
        if code is None:
            assert relocs == {}
            return
        assert isinstance(code, bytes)
        assert all(0 <= off < max(len(code), 1) for off in relocs)
        # Pair: the memoized decode of the same bytes agrees.
        again, again_relocs = parse_obj_omf16(Path("fuzz.obj"), name, data=data)
        assert again == code and again_relocs == relocs

    @given(st.binary(min_size=1, max_size=32), st.integers(0, 0x100), st.booleans())
    def test_unoptimized_dialect_places_code_at_offset(  # type: ignore[misc]
        self, code: bytes, off: int, checksummed: bool
    ) -> None:
        body = bytes([1]) + struct.pack("<H", off) + code
        rec = bytes([0xA0]) + struct.pack("<H", len(body) + (1 if checksummed else 0)) + body
        if checksummed:
            rec += bytes([-sum(rec) & 0xFF])
        elif sum(rec) % 256 == 0:
            return  # indistinguishable from a checksummed record
        mod = parse_omf16(rec + _record(0x90, b"\x05_main" + struct.pack("<H", off)))
        assert mod.code[off:] == code
        assert mod.publics == {"_main": off}


class TestOmf16BranchRelocations:
    @pytest.mark.parametrize("opcode", [0xE8, 0xE9])
    @pytest.mark.parametrize("instruction", [0xB8, 0x68])
    def test_immediate_bytes_are_not_branch_relocations(
        self, opcode: int, instruction: int
    ) -> None:
        from pathlib import Path

        code = bytes([instruction, opcode, 0x00, 0x90, 0x90, 0xC3])
        data = _record(0x96, _name_list([b"_main"]))
        data += _record(0xC2, b"\xaa" * _NEAR_C2_HEADER + code)
        actual, relocs = parse_obj_omf16(Path("immediate.obj"), "main", data=data)
        assert actual == code
        assert relocs == {}

    @pytest.mark.parametrize("opcode", [0xE8, 0xE9])
    def test_near_branches_keep_their_displacement_relocations(self, opcode: int) -> None:
        from pathlib import Path

        code = bytes([opcode, 0x00, 0x00, 0xC3])
        data = _record(0x96, _name_list([b"_main"]))
        data += _record(0xC2, b"\xaa" * _NEAR_C2_HEADER + code)
        actual, relocs = parse_obj_omf16(Path("branch.obj"), "main", data=data)
        assert actual == code
        assert relocs == {1: "rel16"}

        relocs.clear()
        assert parse_obj_omf16(Path("branch.obj"), "main", data=data) == (code, {1: "rel16"})
        rewritten = b"\x90" * len(code)
        replacement = _record(0x96, _name_list([b"_main"]))
        replacement += _record(0xC2, b"\xaa" * _NEAR_C2_HEADER + rewritten)
        assert parse_obj_omf16(Path("branch.obj"), "main", data=replacement) == (rewritten, {})


def test_omf16_prefixed_far_slot_starts_after_opcode() -> None:
    code = bytes.fromhex("2e 66 9a 78 56 34 12 9a bc")
    assert code_relocs(code, 0, len(code)) == {3: "far32"}


@pytest.mark.parametrize(
    ("use32", "encoding", "slots"),
    [
        (True, "e8 78 56 34 12", {1: "rel32"}),
        (True, "66 e9 34 12", {2: "rel16"}),
        (True, "67 e8 78 56 34 12", {2: "rel32"}),
        (False, "66 e8 78 56 34 12", {2: "rel32"}),
        (False, "67 a1 78 56 34 12", {2: "disp32"}),
        (True, "66 a1 78 56 34 12", {2: "disp32"}),
        (True, "67 8b 06 34 12", {3: "disp16"}),
        (True, "8b 04 25 78 56 34 12", {3: "disp32"}),
        (True, "f2 0f 38 f0 05 78 56 34 12", {5: "disp32"}),
        (True, "9a 78 56 34 12 9a bc", {1: "far32"}),
        (True, "66 ea 78 56 9a bc", {2: "far16"}),
        (True, "8b 80 78 56 34 12", {}),
        (True, "8b 04 85 78 56 34 12", {}),
        (True, "b8 e8 e9 9a ea", {}),
        (True, "e8 78 56", {}),
    ],
)
def test_omf_relocation_slots_follow_encoded_width_and_slice(
    use32: bool, encoding: str, slots: dict[int, str]
) -> None:
    code = bytes.fromhex(encoding)
    padded = b"\x90\x90" + code + b"\x00\x00"
    assert code_relocs(padded, 2, 2 + len(code), use32=use32) == slots


def test_use32_slots_produce_the_same_flirt_lead_after_linking() -> None:
    from rebrew.library.gen_flirt_pat import bytes_to_pat_line

    before = bytes.fromhex("55 8b ec e8 00 00 00 00 a1 00 00 00 00 9a 00 00 00 00 00 00 5d c3")
    after = bytes.fromhex("55 8b ec e8 78 56 34 12 a1 21 43 65 87 9a 12 34 56 78 ba dc 5d c3")
    widths = {"rel32": 4, "disp32": 4, "far32": 6}
    slots = code_relocs(before, 0, len(before), use32=True)
    offsets = {
        index for offset, kind in slots.items() for index in range(offset, offset + widths[kind])
    }
    pattern = bytes_to_pat_line("f", before, offsets)
    assert pattern.startswith("558BECE8........A1........9A............5DC3")
    assert bytes_to_pat_line("f", after, offsets) == pattern


class TestOmfRecordLength:
    @pytest.mark.parametrize("rtype,body", [(0xA0, b"\x01\0\0\xc3"), (0xC2, b"\0" * 9 + b"\xc3")])
    def test_high_bit_length_does_not_admit_a_truncated_record(
        self, rtype: int, body: bytes
    ) -> None:
        data = bytes([rtype]) + struct.pack("<H", 0x8000 | len(body)) + body
        assert not is_omf16(data)
        with pytest.raises(Omf16Error):
            parse_omf16(data)

    @pytest.mark.parametrize(
        "name", ["tg_watcom.o", "tg_msvc16.obj", "tg_msvc16_o1.obj", "tg_msvc16_far.obj"]
    )
    def test_native_record_framing_reaches_exact_eof(self, name: str) -> None:
        from pathlib import Path

        data = (Path(__file__).parent / "fixtures" / name).read_bytes()
        pos = 0
        records = 0
        while pos < len(data):
            assert pos + 3 <= len(data)
            length = int.from_bytes(data[pos + 1 : pos + 3], "little")
            assert length > 0 and pos + 3 + length <= len(data)
            pos += 3 + length
            records += 1
        assert pos == len(data) and records > 0
