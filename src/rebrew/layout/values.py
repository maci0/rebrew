"""C text for the initial values the native image holds."""

from __future__ import annotations

import re
import struct
lazy from collections.abc import Callable

from rebrew.data.layout import typed_array_literal

_SHORT = {
    "unsignedint": "uint",
    "unsigned": "uint",
    "unsignedchar": "uchar",
    "unsignedshort": "ushort",
}
QUALIFIER = re.compile(r"\b(const|struct|union|enum|register|volatile|extern|static)\b")
#: Bytes of the number types whose values need no declaration.
_SIZES = {
    **dict.fromkeys(("char", "uchar", "signedchar", "BYTE"), 1),
    **dict.fromkeys(("short", "ushort", "WORD"), 2),
    **dict.fromkeys(("int", "uint", "long", "unsignedlong", "DWORD", "BOOL", "float"), 4),
    "double": 8,
}

_PRINTABLE = frozenset(range(32, 127)) | {9, 10, 13}


def plain(kind: str) -> str:
    """Type without qualifiers and blanks, with short names of the unsigned types."""
    text = QUALIFIER.sub("", kind)
    base = text.rstrip("* ")
    stars = text[len(base) :].replace(" ", "")
    base = re.sub(r"\s+", "", base)
    return _SHORT.get(base, base) + stars


def element_size(kind: str) -> int:
    """Bytes of one element of an array type; ValueError when a declaration decides."""
    base, _, rest = kind.partition("[")
    size = 4 if base.rstrip().endswith("*") else _SIZES.get(plain(base))
    if size is None or rest.count("["):
        raise ValueError(f"the size of {kind} needs its layout")
    return size


def c_string(text: bytes) -> str:
    """C literal of *text*."""
    named = {ord('"'): '\\"', ord("\\"): "\\\\", 10: "\\n", 13: "\\r", 9: "\\t"}
    body = "".join(
        named.get(byte) or (chr(byte) if 32 <= byte < 127 else f"\\{byte:03o}") for byte in text
    )
    return f'"{body}"'


def initial_value(kind: str, data: bytes, pointer: Callable[[int], str]) -> str:
    """C initialiser of a variable of type *kind* that holds *data*.

    *pointer* turns an address into an expression. Only numbers, pointers, characters and arrays
    of them have one form; ValueError names every other type.
    """
    base, bracket, _ = kind.partition("[")
    if "(" in kind:
        raise ValueError(f"the initial value of {kind} needs its layout")
    size = element_size(kind)
    if not data or len(data) % size:
        raise ValueError(f"{len(data):,} bytes do not fit {kind}")
    text = data.rstrip(b"\0")
    if base.rstrip().endswith("*"):
        values = [pointer(word) for word in struct.unpack(f"<{len(data) // 4}I", data)]
    elif bracket and plain(base) in {"char", "uchar"} and text and _PRINTABLE.issuperset(text):
        return c_string(text)
    else:
        literal, _count = typed_array_literal(base.strip(), data)
        words = literal.strip("{}\n").replace("\n", " ").split(",")
        values = [word.strip() for word in words if word.strip()]
    if not bracket:
        if len(values) != 1:
            raise ValueError(f"{len(data):,} bytes do not fit {kind}")
        return values[0]
    lines = [", ".join(values[at : at + 12]) for at in range(0, len(values), 12)]
    return "{" + ",\n    ".join(lines) + "}"
