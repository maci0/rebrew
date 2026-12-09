"""Encode the flat Win16 resource records consumed by Delphi 1."""

from __future__ import annotations

lazy import struct


def encode_resource(
    name: str | int, data: bytes, resource_type: int = 10, flags: int = 0x1030
) -> bytes:
    """Encode one named or ordinal resource, preserving flags and payload bytes."""
    for field in (resource_type, flags):
        if type(field) is not int or not 0 <= field <= 0xFFFF:
            raise ValueError("Win16 resource type and flags must fit in a word")
    if type(name) is int and 0 <= name <= 0xFFFF:
        identifier = b"\xff" + struct.pack("<H", name)
    elif isinstance(name, str) and name and "\0" not in name and name.isascii():
        identifier = name.encode("ascii") + b"\0"
    else:
        raise ValueError("Win16 resource name must be nonempty ASCII or a word ordinal")
    if len(data) > 0xFFFFFFFF:
        raise ValueError("Win16 resource payload does not fit in a doubleword")
    return (
        b"\xff"
        + struct.pack("<H", resource_type)
        + identifier
        + struct.pack("<HI", flags, len(data))
        + data
    )
