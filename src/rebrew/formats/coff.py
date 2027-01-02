"""LIEF COFF parsing with canonical symbol names and retained object ownership."""

from __future__ import annotations

lazy import io
lazy import struct
lazy from typing import TYPE_CHECKING

lazy from rebrew.formats.binary_loader import decode_binary_name

if TYPE_CHECKING:
    import lief


def _coff_symbol_names(data: bytes) -> list[str]:
    """Resolve standard COFF names, including suffixes shared in the string table."""
    if len(data) < 20:
        return []
    offset, count = struct.unpack_from("<II", data, 8)
    end = offset + count * 18
    if offset < 20 or end + 4 > len(data):
        return []
    u32 = struct.Struct("<I").unpack_from
    length = u32(data, end)[0]
    strings = data[end : end + length]
    strings_len = len(strings)
    names = []
    index = 0
    while index < count:
        entry = offset + index * 18
        if u32(data, entry)[0] == 0:
            start = u32(data, entry + 4)[0]
            if 4 <= start < strings_len:
                nul = strings.find(b"\0", start)
                raw = strings[start:nul] if nul != -1 else strings[start:]
            else:
                raw = b""
        else:
            raw = data[entry : entry + 8]
            nul = raw.find(b"\0")
            if nul != -1:
                raw = raw[:nul]
        names.append(decode_binary_name(raw))
        index += 1 + data[entry + 17]
    return names


def load_coff(obj_data: bytes) -> tuple[lief.COFF.Binary, list[lief.COFF.Symbol], list[str]] | None:
    """Parse a COFF object with LIEF; return the binary, its symbols, and their names.

    ``None`` when the bytes are too short or LIEF rejects them.  A name LIEF
    leaves empty (a suffix shared in the string table) is read from the raw
    symbol table.  Stock MSVC tcmap members have machine=0 and one empty
    ``.text`` section; LIEF rejects that machine, so only the in-memory parser
    input is normalized.  The library on disk and the linker's inputs remain
    untouched.  The symbols are views into the binary: keep the binary
    referenced while they are used, or LIEF frees them under the caller.
    """
    from rebrew.formats.binary_loader import lief

    if len(obj_data) < 20:
        return None
    parse_data = b"\x4c\x01" + obj_data[2:] if obj_data[:4] == b"\0\0\x01\0" else obj_data
    coff = lief.COFF.parse(io.BytesIO(parse_data))
    if coff is None:
        return None
    symbols = list(coff.symbols)
    names = [str(sym.name) for sym in symbols]
    if "" in names:
        raw_names = _coff_symbol_names(obj_data)
        if len(raw_names) == len(names):
            names = [name or raw for name, raw in zip(names, raw_names, strict=True)]
    return coff, symbols, names
