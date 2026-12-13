"""Property-based fuzz tests for the ar-archive and COFF symbol parsers.

Both ``formats.archives.parse_archive`` and ``formats.coff._coff_symbol_names``
walk raw, attacker-controlled bytes: static archives span untrusted ``.lib`` /
``.a`` files and COFF symbol tables are read verbatim from object files.
"""

from __future__ import annotations

import codecs
import os
import struct
import tempfile
from pathlib import Path

from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.formats.archives import parse_archive, stock_lib_valid
from rebrew.formats.binary_loader import decode_binary_name
from rebrew.formats.coff import _coff_symbol_names

#: Every (BOM, encoding) `decode_binary_name` may read a byte name as.
_NAME_ENCODINGS = (
    (b"", "utf-8"),
    (b"", "shift_jis"),
    (b"", "cp932"),
    (b"", "cp1252"),
    (b"", "latin-1"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
)


def _archive_bodies_fit(data: bytes) -> bool:
    """Independent structural check mirroring ``stock_lib_valid``'s walk.

    Deliberately recomputed from the bytes (not by calling the code under
    test) so an always-True implementation fails the agreement check.
    """
    if not data.startswith(b"!<arch>\n"):
        return False
    size = len(data)
    position = 8
    while position < size:
        if position % 2:
            position += 1
        if position >= size:
            break
        if position + 60 > size:
            return False
        try:
            member_size = int(data[position + 48 : position + 58].strip())
        except ValueError:
            return False
        if member_size < 0:
            return False
        position += 60
        if position + member_size > size:
            return False
        position += member_size
    return True


def _parse_archive_bytes(data: bytes) -> list[tuple[str, bytes]]:
    """Run parse_archive on *data* via a temp file; only ValueError escapes."""
    fd, name = tempfile.mkstemp(suffix=".lib")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return list(parse_archive(name))
    finally:
        os.unlink(name)


#: Member names covering a plain name, the long-name table, and its offsets.
_AR_MEMBER_NAME = st.sampled_from(
    (b"a.obj/", b"//", b"/0", b"/9999", b"b.o/", b"", b"/", b"/SYM64/", b"/1x")
)


class TestParseArchiveRobust:
    @settings(max_examples=50, deadline=None)
    @given(st.binary(max_size=512))
    @example(
        data=b"!<arch>\n"
        b"a.obj/          "
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + b"5".ljust(10, b" ")
        + b"`\n"
        + b"hello"
    )
    def test_raw_bytes_never_crashes_archive(self, data: bytes) -> None:  # type: ignore[misc]
        """Raw bytes decode or raise ``ValueError`` only.

        The ``@example`` pin keeps the accepted arm non-vacuous:
        random bytes almost never start with the ar magic, so without
        it an always-rejecting parser passed on ``except: return``.
        """
        try:
            members = _parse_archive_bytes(data)
        except ValueError:
            return
        # Any successful parse yields (str, bytes) pairs with sane names.
        for name, body in members:
            assert isinstance(name, str) and name
            assert isinstance(body, bytes)
            # Member data must be a suffix of the input (no invented bytes).
            assert body in data or body == b""

    @settings(max_examples=50, deadline=None)
    @given(st.binary(min_size=8, max_size=512))
    def test_stock_lib_valid_never_crashes(self, data: bytes) -> None:  # type: ignore[misc]
        fd, name = tempfile.mkstemp(suffix=".lib")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            valid = stock_lib_valid(Path(name))
            assert isinstance(valid, bool)
            # Agreement: a True must be structurally sound, not merely a
            # bool.  Always-True would pass the isinstance check but accept
            # truncated archives (the exact failure the cache guard exists
            # to prevent); always-False would reject the known-good roundtrip.
            if valid:
                assert data.startswith(b"!<arch>\n")
                assert valid == (len(data) == 8 or _archive_bodies_fit(data))
            if not data.startswith(b"!<arch>\n"):
                assert valid is False
        finally:
            os.unlink(name)

    @st.composite
    def _ar_stream(self: st.DrawFn) -> bytes:  # type: ignore[misc]
        """A structured ar stream: valid magic + forged headers/bodies."""
        out = b"!<arch>\n"
        for _ in range(self(st.integers(0, 3))):
            name = self(_AR_MEMBER_NAME)
            body = self(st.binary(max_size=16))
            size = self(st.integers(0, len(body) + 8))
            size_field = self(st.sampled_from((str(size).encode(), b"4x", b"-1")))
            # Header layout: name[16] mtime[12] uid[6] gid[6] mode[8] size[10] "`\n"
            hdr = (
                name.ljust(16, b" ")[:16]
                + b"0".ljust(12, b" ")
                + b"0".ljust(6, b" ")
                + b"0".ljust(6, b" ")
                + b"100644".ljust(8, b" ")
                + size_field.ljust(10, b" ")
                + b"`\n"
            )
            out += hdr + body[:size]
            if size % 2 == 1 and len(body) >= size:
                out += b"\n"
        # Occasionally truncate mid-header or mid-body.
        if out and self(st.booleans()):
            cut = self(st.integers(0, len(out)))
            out = out[:cut]
        return out

    @given(_ar_stream())
    @example(
        data=b"!<arch>\n"
        b"a.obj/          "
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + b"5".ljust(10, b" ")
        + b"`\n"
        + b"hello"
    )
    def test_structured_archive_never_crashes(self, data: bytes) -> None:  # type: ignore[misc]
        """Structured ar bytes decode or raise ``ValueError`` only.

        The ``@example`` pin (a valid one-member archive) keeps the
        accepted arm non-vacuous: forged size fields and truncation
        make most drawn streams raise, so without it a parser that
        rejected every archive passed on the ``except: return`` arm
        without ever exercising the walker-agreement check below.
        """
        try:
            members = _parse_archive_bytes(data)
        except ValueError:
            return
        for name, body in members:
            assert isinstance(name, str) and name
            assert isinstance(body, bytes)
            assert not name.startswith("/SYM")
        # The two walkers agree: a parsed archive is one the cache would keep,
        # so a malformed header never silently drops the members after it.
        fd, lib = tempfile.mkstemp(suffix=".lib")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            assert stock_lib_valid(Path(lib))
        finally:
            os.unlink(lib)

    @settings(max_examples=50)
    @given(
        st.just(
            b"!<arch>\n"
            b"a.obj/          "
            + b"0".ljust(12, b" ")
            + b"0".ljust(6, b" ")
            + b"0".ljust(6, b" ")
            + b"100644".ljust(8, b" ")
            + b"5".ljust(10, b" ")
            + b"`\n"
            + b"hello"
        )
    )
    def test_valid_archive_roundtrip(self, data: bytes) -> None:  # type: ignore[misc]
        members = _parse_archive_bytes(data)
        assert members == [("a.obj", b"hello")]


class TestCoffSymbolNamesRobust:
    @given(st.binary(max_size=512))
    def test_raw_bytes_never_crashes_coff(self, data: bytes) -> None:  # type: ignore[misc]
        names = _coff_symbol_names(data)
        assert isinstance(names, list)
        assert all(isinstance(n, str) for n in names)
        # Derivable invariant, not just shaping: too-short input and any
        # table declared before the header or running past the buffer
        # refuse to []. A bug clipping offset/count instead of refusing
        # invents names from header bytes and fails here.
        if len(data) < 20:
            assert names == []
        else:
            offset, count = struct.unpack_from("<II", data, 8)
            if offset < 20 or offset + count * 18 + 4 > len(data):
                assert names == []

    @st.composite
    def _coff_blob(self: st.DrawFn) -> bytes:  # type: ignore[misc]
        """A COFF-ish blob: 20-byte header + forged string-table geometry."""
        offset = self(st.integers(0, 64))
        count = self(st.integers(0, 8))
        # Header: machine[2] sections[2] time[4] symptr[4]=offset count[4] optlen[2] char[2]
        hdr = struct.pack("<HHIIIHH", 0x14C, 1, 0, offset, count, 0, 0)
        pad = self(st.binary(max_size=32))
        str_len = self(st.integers(0, 64))
        trailer = struct.pack("<I", str_len) + self(st.binary(max_size=32))
        return hdr + pad + trailer

    # Hypothesis found it: name bytes 01 01 01 01 01 80 decode as CP1252 ("\x01" * 5 + "€").
    @example(
        b"L\x01\x01\x00\x00\x00\x00\x00\x1b\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x01\x01\x01\x01\x01\x80\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    )
    @given(_coff_blob())
    def test_structured_coff_never_crashes(self, data: bytes) -> None:  # type: ignore[misc]
        names = _coff_symbol_names(data)
        assert isinstance(names, list)
        assert all(isinstance(n, str) for n in names)
        # No name may contain bytes absent from the input: a bad
        # string-table slice that fabricates or copies foreign bytes fails.
        # decode_binary_name reads non-ASCII bytes as UTF-8, Shift-JIS,
        # CP1252, Latin-1 or BOM-marked UTF-16/32: some spelling of the name
        # in those must be input bytes that decode back to exactly the name.
        for name in names:
            spellings = []
            for bom, encoding in _NAME_ENCODINGS:
                try:
                    spellings.append(bom + name.encode(encoding))
                except UnicodeEncodeError:
                    continue  # not a spelling this encoding can produce
            assert name == "" or any(
                raw in data and decode_binary_name(raw) == name for raw in spellings
            ), name

    @settings(max_examples=50)
    @given(st.integers(0, 0x10000), st.binary(min_size=1, max_size=8))
    def test_coff_no_invented_names(self, count_hint: int, name_bytes: bytes) -> None:  # type: ignore[misc]
        # No valid table geometry can be conjured from a hint; result must be
        # a list of strings derived only from the input slice.
        data = struct.pack("<HHIIIHH", 0x14C, 0, 0, 20, 1, 0, 0)
        entry = name_bytes.ljust(8, b"\x00")[:8] + b"\x00" * 9 + bytes([count_hint & 0xFF])
        table = struct.pack("<I", 4 + len(name_bytes)) + name_bytes
        blob = data + entry + table
        names = _coff_symbol_names(blob)
        assert isinstance(names, list)
        # With one entry the name must be either the inline name or "".
        if names:
            assert names[0] in (decode_binary_name(name_bytes.split(b"\x00", 1)[0]), "")
