"""Property-based fuzz tests for the hand-written Delphi 1 TPF0 form reader.

``dfm`` walks untrusted bytes embedded in NE images: class/name short
strings, property values dispatched on a wire type byte, counted binary
blobs, terminated identifier sets, and recursively nested components.
These tests draw raw bytes and structure-aware form streams, and check
that decoding either succeeds or raises ``DfmError``, never anything
else, plus the roundtrip invariant across the decode/encode boundary.
"""

from __future__ import annotations

import struct

from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.formats.dfm import (
    Binary,
    Component,
    DfmError,
    Identifier,
    Int8,
    Int16,
    Int32,
    SetOfIdentifiers,
    Str,
    encode,
    parse_form,
    parse_forms,
    roundtrip,
    scan_forms,
)

_MAX_EXAMPLES = 100

#: A one-to-eight byte latin-1 short string: a property or identifier name.
_SHORT_NAME = st.binary(min_size=1, max_size=8).map(lambda b: b.decode("latin1"))
_SET_ITEMS = st.lists(_SHORT_NAME, max_size=3)
_BOOL = st.sampled_from((True, False))


_Value = (
    Int8 | Int16 | Int32 | Str | Identifier | Binary | SetOfIdentifiers | bool | tuple[int, bytes]
)


@st.composite
def _value(draw: st.DrawFn) -> _Value:
    """A supported property value, or an unknown type byte's payload."""
    kind = draw(st.integers(0, 8))
    if kind == 0:
        return Int8(draw(st.integers(-128, 127)))
    if kind == 1:
        return Int16(draw(st.integers(-32768, 32767)))
    if kind == 2:
        return Int32(draw(st.integers(-2147483648, 2147483647)))
    if kind in (3, 4):
        text = draw(st.binary(min_size=0, max_size=16)).decode("latin1")
        return Str(text) if kind == 3 else Identifier(text)
    if kind == 5:
        return Binary(draw(st.binary(min_size=0, max_size=32)))
    if kind == 6:
        return SetOfIdentifiers(draw(_SET_ITEMS))
    if kind == 7:
        return draw(_BOOL)
    payload = draw(st.binary(min_size=0, max_size=8))
    return (draw(st.integers(0, 255)), payload)


_PROPS = st.lists(st.tuples(_SHORT_NAME, _value()), max_size=3)


def _short(text: str) -> bytes:
    raw = text.encode("latin1")
    return bytes([len(raw)]) + raw


#: Deepest component nesting level ``_component`` generates.
_MAX_DEPTH = 3


@st.composite
def _component(draw: st.DrawFn, depth: int = 0) -> bytes:
    """A component subtree encoded exactly as ``encode`` would write it."""
    cls = draw(st.binary(min_size=1, max_size=8)).decode("latin1")
    name = draw(st.binary(min_size=1, max_size=8)).decode("latin1")
    props = draw(_PROPS)
    out = bytearray(_short(cls) + _short(name))
    for prop, value in props:
        if isinstance(value, tuple):
            type_byte, payload = value
            out += _short(prop)
            out.append(type_byte)
            out += payload
        elif isinstance(value, bool):
            out += _short(prop)
            out.append(0x09 if value else 0x08)
        else:
            out += _short(prop)
            out.append(value.type_byte)
            out += value.encode()
    out.append(0)
    if depth < _MAX_DEPTH:
        for _ in range(draw(st.integers(0, 2))):
            out += draw(_COMPONENT_AT_DEPTH[depth + 1])
    out.append(0)
    return bytes(out)


#: ``_component`` at each nesting level, index by depth.
_COMPONENT_AT_DEPTH = tuple(_component(depth=d) for d in range(_MAX_DEPTH + 1))


@st.composite
def _form_stream(draw: st.DrawFn) -> bytes:
    """A TPF0 stream, optionally truncated, byte-flipped, or deep-nested."""
    style = draw(st.integers(0, 3))
    if style == 0:
        stream = b"TPF0" + draw(_COMPONENT_AT_DEPTH[0])
    elif style == 1:
        # Valid-ish prolog with an unsupported/oversized payload.
        cls = draw(st.binary(min_size=1, max_size=4)).decode("latin1")
        size = draw(st.sampled_from([0, 1, 0xFFFFFFFF, draw(st.integers(0, 0x10000))]))
        stream = (
            b"TPF0"
            + _short(cls)
            + _short("M")
            + _short("P")
            + bytes([0x0A])
            + struct.pack("<I", size & 0xFFFFFFFF)
            + draw(st.binary(max_size=16))
        )
    elif style == 2:
        depth = draw(st.integers(0, 140))
        header = b"\x01T\x01x\x00"
        stream = b"TPF0" + header * depth + bytes(depth) + draw(st.binary(max_size=8))
    else:
        stream = b"TPF0" + draw(_COMPONENT_AT_DEPTH[0])
        if stream and draw(st.booleans()):
            cut = draw(st.integers(0, len(stream)))
            stream = stream[:cut]
        if stream and draw(st.booleans()):
            i = draw(st.integers(0, len(stream) - 1))
            stream = stream[:i] + bytes([stream[i] ^ draw(st.integers(1, 255))]) + stream[i + 1 :]
    return stream


def test_known_form_roundtrips_exactly() -> None:
    """Anchor: a known-good TPF0 stream decodes and re-encodes exactly.

    The fuzz harnesses below return silently on ``DfmError`` (and
    ``test_roundtrip_never_crashes`` only claims ``count >= 0``), so a
    decoder rejecting every stream, or a roundtrip scanning nothing,
    would pass them.  This pins the accepted path in-file.
    """
    from rebrew.formats.dfm import Component

    data = b"TPF0" + encode(
        Component("TForm", "Main", props=[("Width", Int16(100)), ("Caption", Str("Hi"))])
    )
    root, end = parse_form(data)
    assert end == len(data)
    assert root.cls == "TForm"
    assert root.name == "Main"
    assert [name for name, _ in root.props] == ["Width", "Caption"]
    assert encode(root) == data[4:end]
    assert roundtrip(data) == (1, [])


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(st.binary(max_size=512))
@example(data=b"TPF0" + encode(Component("TForm", "Main", props=[])) + b"junkjunk")
def test_raw_bytes_decode_or_raise_dfmerror(data: bytes) -> None:  # type: ignore[misc]
    """Non-vacuity: random bytes yield no forms in ``scan_forms`` (0/200)
    and only rarely an error entry, so the ``all(...)`` checks were vacuous;
    the ``@example`` pins a found form at offset 0 with an exact re-encode."""
    try:
        forms, errors = scan_forms(data)
    except DfmError:
        return
    assert all(0 <= offset < len(data) for offset, _, _ in forms)
    assert all(offset + 4 <= end <= len(data) for offset, _, end in forms)
    assert all(set(error) == {"offset", "error"} for error in errors)
    for offset, root, end in forms:
        assert encode(root) == data[offset + 4 : end]
    if data.startswith(b"TPF0"):
        # A TPF0-headed scan reports the form at 0, or an error at 0 when
        # the stream is truncated — never silently nothing.
        assert (forms and forms[0][0] == 0) or (
            any(error.get("offset") == 0 for error in errors)
        ), (forms, errors)


def _check_form_stream_decode_or_raise_dfmerror(data: bytes) -> None:  # type: ignore[misc]
    try:
        root, end = parse_form(data)
    except DfmError:
        return
    assert 4 < end <= len(data)
    assert root.cls
    # Pair assertion across the decode/encode boundary.
    assert encode(root) == data[4:end]


def _check_roundtrip_never_crashes(data: bytes) -> None:  # type: ignore[misc]
    """Non-vacuity: ``count >= 0`` passes for a roundtrip scanning nothing;
    the ``@example`` valid form must roundtrip exactly one form."""
    try:
        count, failures = roundtrip(data)
    except DfmError:
        return
    assert count >= 0
    assert failures == []
    if data.startswith(b"TPF0"):
        # A stream roundtrip accepts must have found the form at offset 0.
        assert count == 1 and failures == [], (count, failures)


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(_form_stream())
@example(data=b"TPF0" + encode(Component("TForm", "Main", props=[("Width", Int16(100))])))
def test_generated_form_streams(data: bytes) -> None:
    """Decode and round trip of the same drawn stream."""
    _check_form_stream_decode_or_raise_dfmerror(data)
    _check_roundtrip_never_crashes(data)


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(st.binary(min_size=0, max_size=256), st.integers(0, 0x10000))
def test_parse_form_at_arbitrary_offset(data: bytes, offset: int) -> None:  # type: ignore[misc]
    try:
        root, end = parse_form(data, offset)
    except DfmError:
        return
    assert offset + 4 < end <= len(data)
    assert encode(root) == data[offset + 4 : end]


@settings(max_examples=_MAX_EXAMPLES, deadline=None)
@given(_form_stream(), _form_stream())
@example(
    a=b"TPF0" + encode(Component("TForm", "Main", props=[])),
    b=b"TPF0" + encode(Component("TForm", "Other", props=[])),
)
def test_scan_concat_never_crashes(a: bytes, b: bytes) -> None:  # type: ignore[misc]
    """Non-vacuity: random concatenations yield no forms (0/300), so the
    ``all(...)`` check passed over an empty list; structured streams plus
    the two-form ``@example`` pin offsets, ends, and re-encoding."""
    try:
        forms = parse_forms(a + b)
    except DfmError:
        return
    if (a + b).startswith(b"TPF0"):
        assert forms, "a TPF0-headed accepted concatenation must contain a form"
    assert all(0 <= offset < len(a + b) for offset, _, _ in forms)
    assert all(offset + 4 <= end <= len(a + b) for offset, _, end in forms)
    for offset, root, end in forms:
        assert encode(root) == (a + b)[offset + 4 : end]
