"""Lossless decoding of the Delphi 1 TPF0 form-stream subset observed in NE images.

Unknown value types are reported explicitly. Forms retain property order and
wire types; successful decoding does not establish recovery of event bodies.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, override
lazy import bisect
lazy from collections.abc import Iterator

from rebrew.errors import RebrewError
lazy from rebrew.formats.ne_loader import segment_file_ranges
lazy from rebrew.utils import counted

_PACK_I8 = struct.Struct("<b").pack
_PACK_I16 = struct.Struct("<h").pack
_PACK_I32 = struct.Struct("<i").pack
_PACK_U32 = struct.Struct("<I").pack
_UNPACK_I16 = struct.Struct("<h").unpack_from
_UNPACK_I32 = struct.Struct("<i").unpack_from
_UNPACK_U32 = struct.Struct("<I").unpack_from
_LEN_BYTES = tuple(bytes((i,)) for i in range(256))

_TYPE_INT8, _TYPE_INT16, _TYPE_INT32 = 0x02, 0x03, 0x04
_TYPE_STR, _TYPE_IDENT, _TYPE_FALSE, _TYPE_TRUE = 0x06, 0x07, 0x08, 0x09
_TYPE_BINARY, _TYPE_SET = 0x0A, 0x0B
_INDENT = "  "


class DfmError(RebrewError, ValueError):
    """The byte stream is not a form this decoder understands."""


def _require_int(value: int, lo: int, hi: int, label: str) -> int:
    """Signed *label* value or DfmError: bools/floats must not coerce/truncate."""
    if type(value) is not int or not lo <= value <= hi:
        raise DfmError(f"{label} value is outside its signed range")
    return value


@dataclass(slots=True)
class Component:
    """One ``object Name: Class`` block with ordered properties and children."""

    cls: str
    name: str
    props: list[tuple[str, Value]] = field(default_factory=list)
    kids: list[Component] = field(default_factory=list)

    def walk(self) -> Iterator[Component]:
        """Yield self, then each descendant depth-first in declaration order."""
        yield self
        for kid in self.kids:
            yield from kid.walk()

    def events(self) -> list[tuple[str, str]]:
        """The `On...` handlers this component wires up, with their names."""
        return [
            (p, v.value) for p, v in self.props if p.startswith("On") and isinstance(v, Identifier)
        ]


#: Bytes cp1252 leaves undefined; a latin1 decode keeps them lossless.
_CP1252_UNDEFINED = frozenset((0x81, 0x8D, 0x8F, 0x90, 0x9D))
#: Latin-1 code points in 0x80..0x9F that cp1252 maps to distinct Unicode characters.
_LATIN1_TO_CP1252: dict[int, str] = {
    byte: bytes((byte,)).decode("cp1252")
    for byte in range(0x80, 0xA0)
    if byte not in _CP1252_UNDEFINED
}


def _decode_ansi(raw: bytes) -> str:
    """Decode AnsiString bytes: cp1252, undefined bytes as latin1 code points.

    Delphi 1 ``AnsiString`` values carry the system codepage (cp1252 on a
    western install), not latin1: byte 0x93 is a left double quote, 0x80 a
    euro sign.  Latin1 turned those into C1 controls (U+0093) that render
    invisibly and cannot be re-encoded from their printed form.  The five
    cp1252-undefined bytes keep their latin1 code point so every byte value
    round-trips.
    """
    if raw.isascii():
        return raw.decode("ascii")
    try:
        return raw.decode("cp1252")
    except UnicodeDecodeError:
        return raw.decode("latin1").translate(_LATIN1_TO_CP1252)


def _encode_ansi(text: str) -> bytes:
    if text.isascii():
        return text.encode("ascii")
    try:
        return text.encode("cp1252")
    except UnicodeEncodeError:
        out = bytearray()
        for char in text:
            code = ord(char)
            if 0x80 <= code <= 0x9F:
                # A C1 control character (from a latin1 decode) names its byte.
                out.append(code)
            else:
                out += char.encode("cp1252")
        return bytes(out)


def _short_string(text: str, *, ansi: bool = False) -> bytes:
    try:
        raw = _encode_ansi(text) if ansi else text.encode("latin1")
    except UnicodeEncodeError as exc:
        what = "Latin-1 or Windows-1252" if ansi else "Latin-1"
        raise DfmError(f"Delphi 1 short strings must be {what}") from exc
    if len(raw) > 255:
        raise DfmError("Delphi 1 short strings cannot exceed 255 bytes")
    return _LEN_BYTES[len(raw)] + raw


class Value:
    """A property value that remembers the type byte it was written with, so a
    decoded form encodes back to the exact bytes it came from."""

    type_byte: int = 0

    def encode(self) -> bytes:
        """Payload bytes (type byte excluded); bare ``Value`` has no wire form."""
        raise DfmError(f"cannot encode a bare value of type {type(self).__name__!r}")


class Int8(Value):
    """Signed 8-bit integer property value."""

    type_byte = _TYPE_INT8

    def __init__(self, value: int) -> None:
        self.value = value

    @override
    def encode(self) -> bytes:
        """Little-endian signed byte; range-checked."""
        return _PACK_I8(_require_int(self.value, -128, 127, "Int8"))


class Int16(Value):
    """Signed 16-bit integer property value."""

    type_byte = _TYPE_INT16

    def __init__(self, value: int) -> None:
        self.value = value

    @override
    def encode(self) -> bytes:
        """Little-endian signed short; range-checked."""
        return _PACK_I16(_require_int(self.value, -32768, 32767, "Int16"))


class Int32(Value):
    """Signed 32-bit integer property value."""

    type_byte = _TYPE_INT32

    def __init__(self, value: int) -> None:
        self.value = value

    @override
    def encode(self) -> bytes:
        """Little-endian signed int; range-checked."""
        return _PACK_I32(_require_int(self.value, -2147483648, 2147483647, "Int32"))


class Str(Value):
    """Delphi short-string property value (AnsiString, one length byte)."""

    type_byte = _TYPE_STR

    def __init__(self, value: str) -> None:
        self.value = value

    @override
    def encode(self) -> bytes:
        """Length-prefixed AnsiString (cp1252) bytes."""
        return _short_string(self.value, ansi=True)


class Identifier(Str):
    """An enum member or a sibling-component reference: written bare."""

    type_byte = _TYPE_IDENT

    @override
    def encode(self) -> bytes:
        """Length-prefixed Latin-1 bytes (identifiers carry no cp1252 punctuation)."""
        return _short_string(self.value)


class Bool(Value):
    """A boolean property; its wire type byte distinguishes False from True."""

    def __init__(self, value: bool, type_byte: int | None = None) -> None:
        self.value = value
        self.type_byte = (_TYPE_TRUE if value else _TYPE_FALSE) if type_byte is None else type_byte

    @override
    def encode(self) -> bytes:
        """No payload; the wire type byte carries the boolean."""
        # The wire type byte is the value: keep it in sync so a mutated
        # ``value`` re-encodes as the other boolean, not the old byte.
        self.type_byte = _TYPE_TRUE if self.value else _TYPE_FALSE
        return b""


class Binary(Value):
    """A `{ ... }` hex blob (icons, pictures)."""

    type_byte = _TYPE_BINARY

    def __init__(self, data: bytes) -> None:
        self.data = data

    @override
    def encode(self) -> bytes:
        """Length-word-prefixed raw bytes."""
        return _PACK_U32(len(self.data)) + self.data


class SetOfIdentifiers(Value):
    """A Delphi set literal: ordered identifiers terminated by a zero byte."""

    type_byte = _TYPE_SET

    def __init__(self, items: list[str]) -> None:
        self.items = items

    @override
    def encode(self) -> bytes:
        """Zero-terminated short strings, one per identifier."""
        return b"".join(_short_string(item) for item in self.items) + b"\x00"


def _encode_into(comp: Component, out: bytearray) -> None:
    out += _short_string(comp.cls)
    out += _short_string(comp.name)
    for name, value in comp.props:
        out += _short_string(name)
        payload = value.encode()
        out.append(value.type_byte)
        out += payload
    out.append(0)
    for kid in comp.kids:
        _encode_into(kid, out)
    out.append(0)


def encode(comp: Component) -> bytes:
    """A component and its children as the byte stream the linker appended."""
    out = bytearray()
    _encode_into(comp, out)
    return bytes(out)


def quote(text: str) -> str:
    """Delphi single-quoted string literal; an embedded quote is doubled."""
    return "'" + text.replace("'", "''") + "'"


def render_value(value: Value, pad: str) -> str:
    """Delphi's text form: `Name = Value`, with enums and event handlers bare."""
    if isinstance(value, Identifier):
        return value.value
    if isinstance(value, Bool):
        return "True" if value.value else "False"
    if isinstance(value, SetOfIdentifiers):
        return "[" + ", ".join(value.items) + "]"
    if isinstance(value, Binary):
        prefix = pad + _INDENT
        data = value.data
        body = "\n".join(
            prefix + data[i : i + 16].hex(" ").upper() for i in range(0, len(data), 16)
        )
        return "{\n" + body + "\n" + pad + "}"
    if isinstance(value, Str):
        return quote(value.value)
    if isinstance(value, (Int8, Int16, Int32)):
        return str(value.value)
    raise DfmError(f"cannot render {value!r}")


def render(comp: Component, depth: int = 0) -> str:
    """Delphi text form: ``object``/``end`` blocks nested by *depth*."""
    pad = _INDENT * depth
    lines = [f"{pad}object {comp.name}: {comp.cls}"]
    prop_pad = pad + _INDENT
    for prop, value in comp.props:
        lines.append(f"{prop_pad}{prop} = {render_value(value, prop_pad)}")
    for kid in comp.kids:
        lines.append(render(kid, depth + 1))
    lines.append(f"{pad}end")
    return "\n".join(lines) + "\n"


False_ = Bool(False, _TYPE_FALSE)
True_ = Bool(True, _TYPE_TRUE)


class Reader:
    """A bounds-checked reader of Delphi 1 component/property streams."""

    def __init__(self, data: bytes, start: int) -> None:
        if not 0 <= start <= len(data):
            raise DfmError(f"form offset {start} is outside the input")
        self.data = data
        self.pos = start

    def _take(self, length: int) -> bytes:
        if length < 0 or self.pos + length > len(self.data):
            raise DfmError(f"truncated {length}-byte value at {self.pos}")
        result = self.data[self.pos : self.pos + length]
        self.pos += length
        return result

    def _peek(self) -> int:
        if self.pos >= len(self.data):
            raise DfmError(f"truncated component at {self.pos}")
        return self.data[self.pos]

    def short_string(self, *, ansi: bool = False) -> str:
        """Read one length-prefixed string (latin1, or AnsiString when *ansi*)."""
        data = self.data
        pos = self.pos
        if pos >= len(data):
            raise DfmError(f"truncated 1-byte value at {pos}")
        length = data[pos]
        pos += 1
        end = pos + length
        if end > len(data):
            self.pos = pos
            raise DfmError(f"truncated {length}-byte value at {pos}")
        self.pos = end
        raw = data[pos:end]
        return _decode_ansi(raw) if ansi else raw.decode("latin1")

    def value(self, type_byte: int) -> Value:
        """Read one supported property value without losing its wire type."""
        data = self.data
        pos = self.pos
        if type_byte == _TYPE_INT8:
            if pos >= len(data):
                raise DfmError(f"truncated 1-byte value at {pos}")
            raw_val = data[pos]
            self.pos = pos + 1
            return Int8(raw_val - 256 if raw_val >= 128 else raw_val)
        if type_byte == _TYPE_INT16:
            if pos + 2 > len(data):
                raise DfmError(f"truncated 2-byte value at {pos}")
            self.pos = pos + 2
            return Int16(_UNPACK_I16(data, pos)[0])
        if type_byte == _TYPE_INT32:
            if pos + 4 > len(data):
                raise DfmError(f"truncated 4-byte value at {pos}")
            self.pos = pos + 4
            return Int32(_UNPACK_I32(data, pos)[0])
        if type_byte == _TYPE_STR:
            return Str(self.short_string(ansi=True))
        if type_byte == _TYPE_IDENT:
            return Identifier(self.short_string())
        if type_byte in (_TYPE_FALSE, _TYPE_TRUE):
            return Bool(type_byte == _TYPE_TRUE)
        if type_byte == _TYPE_BINARY:
            if pos + 4 > len(data):
                raise DfmError(f"truncated 4-byte value at {pos}")
            size = _UNPACK_U32(data, pos)[0]
            self.pos = pos + 4
            return Binary(self._take(size))
        if type_byte == _TYPE_SET:
            items = []
            while self._peek():
                items.append(self.short_string())
            self.pos += 1
            return SetOfIdentifiers(items)
        raise DfmError(f"unsupported value type {type_byte:#04x} at {self.pos}")

    def component(self, depth: int = 0) -> Component:
        """Read a complete tree, refusing unterminated or excessively nested input."""
        if depth >= 128:
            raise DfmError("component nesting exceeds 128 levels")
        cls = self.short_string()
        name = self.short_string()
        if not cls:
            raise DfmError(f"component has no class at {self.pos}")
        component = Component(cls, name)
        data = self.data
        data_len = len(data)
        props = component.props
        while True:
            pos = self.pos
            if pos >= data_len:
                raise DfmError(f"truncated component at {pos}")
            if data[pos] == 0:
                self.pos = pos + 1
                break
            prop = self.short_string()
            tpos = self.pos
            if tpos >= data_len:
                raise DfmError(f"truncated 1-byte value at {tpos}")
            type_byte = data[tpos]
            self.pos = tpos + 1
            props.append((prop, self.value(type_byte)))
        kids = component.kids
        while True:
            pos = self.pos
            if pos >= data_len:
                raise DfmError(f"truncated component at {pos}")
            if data[pos] == 0:
                self.pos = pos + 1
                break
            kids.append(self.component(depth + 1))
        return component


def parse_form(data: bytes, offset: int = 0) -> tuple[Component, int]:
    """Decode a TPF0 stream at offset, returning its root and exclusive end."""
    if offset < 0 or data[offset : offset + 4] != b"TPF0":
        raise DfmError(f"missing TPF0 signature at {offset}")
    reader = Reader(data, offset + 4)
    root = reader.component()
    return root, reader.pos


def _outside_merged_ranges(starts: tuple[int, ...], ends: tuple[int, ...], offset: int) -> bool:
    """True when *offset* lies outside every merged ``[start, end)`` file range."""
    if not starts:
        return True
    index = bisect.bisect_right(starts, offset) - 1
    return index < 0 or offset >= ends[index]


def form_offsets(data: bytes) -> list[int]:
    """TPF0 candidates outside NE segment bytes, or in a standalone stream/container."""
    starts: tuple[int, ...] = ()
    ends: tuple[int, ...] = ()
    if data[:2] == b"MZ":
        try:
            ranges = segment_file_ranges(data)
        except ValueError:
            ranges = []
        if ranges:
            # Merge overlapping / abutting segment ranges once; each TPF0 hit
            # then probes with bisect instead of scanning every segment.
            ordered = sorted(ranges)
            merged_starts: list[int] = []
            merged_ends: list[int] = []
            cur_start, cur_end = ordered[0]
            for lo, hi in ordered[1:]:
                if lo <= cur_end:
                    cur_end = max(cur_end, hi)
                    continue
                merged_starts.append(cur_start)
                merged_ends.append(cur_end)
                cur_start, cur_end = lo, hi
            merged_starts.append(cur_start)
            merged_ends.append(cur_end)
            starts, ends = tuple(merged_starts), tuple(merged_ends)
    offsets = []
    start = 0
    while (offset := data.find(b"TPF0", start)) >= 0:
        if _outside_merged_ranges(starts, ends, offset):
            offsets.append(offset)
        start = offset + 4
    return offsets


def scan_forms(data: bytes) -> tuple[list[tuple[int, Component, int]], list[dict[str, Any]]]:
    """Validated form streams and explicit failures at remaining candidate markers.

    A TPF0 sequence inside a validated binary property is part of that property,
    not another form. Unsupported candidates remain visible instead of making
    a partial scan look complete.
    """
    forms = []
    errors = []
    end = 0
    for offset in form_offsets(data):
        if offset < end:
            continue
        try:
            root, end = parse_form(data, offset)
        except DfmError as exc:
            errors.append({"offset": offset, "error": str(exc)})
            continue
        forms.append((offset, root, end))
    return forms, errors


def parse_forms(data: bytes) -> list[tuple[int, Component, int]]:
    """Return validated forms, raising when candidate streams are unsupported or truncated."""
    forms, errors = scan_forms(data)
    if errors:
        raise DfmError(
            f"{counted(len(errors), 'form candidate')} could not be decoded: {errors[0]['error']}"
        )
    return forms


def roundtrip(data: bytes) -> tuple[int, list[str]]:
    """Re-encode every decoded stream; unsupported input is never a passing round trip."""
    forms = parse_forms(data)
    failures = [root.cls for offset, root, end in forms if encode(root) != data[offset + 4 : end]]
    return len(forms), failures
