"""COFF objects with several sections for the tests of ``rebrew layout``."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import numpy as np

from rebrew.layout.evidence import NativeFunction, NativeImage, NativeVariable
from rebrew.layout.link import LinkModel
from rebrew.layout.objects import ObjectTables, parse_objects
from rebrew.layout.rules import align_up

if TYPE_CHECKING:
    from rebrew.formats.binary_model import BinaryInfo

TEXT = 0x60500020  # code, align 16
RDATA = 0x40400040  # initialised, align 8
DATA = 0xC0300040  # initialised, read and write, align 4
BSS = 0xC0300080  # uninitialised, align 4
COMDAT = 0x1000

DIR32 = 6
REL32 = 20


@dataclass
class Section:
    """One section with its relocations as ``(offset, type, symbol name)``."""

    name: str
    data: bytes = b""
    flags: int = TEXT
    size: int = 0
    relocs: list[tuple[int, int, str]] = field(default_factory=list)
    #: COMDAT selection of the section symbol, and the 1-based parent of an associative one.
    select: int = 0
    parent: int = 0


@dataclass
class Symbol:
    """One symbol; section 0 with a value is a COMMON variable of that size."""

    name: str
    section: int = 0
    value: int = 0
    external: bool = True
    function: bool = False


def function(name: str, code: bytes, *relocs: tuple[int, int, str]) -> Section:
    """A function in its own COMDAT, as ``/Gy`` writes it."""
    return Section(".text", code, TEXT | COMDAT, relocs=list(relocs), select=1)


def coff(sections: list[Section], symbols: list[Symbol], *, machine: int = 0x14C) -> bytes:
    """Return an x86 COFF object; undefined names of relocations are added at the end."""
    strings = b""

    def short(name: str) -> bytes:
        nonlocal strings
        raw = name.encode("latin-1")
        if len(raw) <= 8:
            return raw.ljust(8, b"\0")
        offset = 4 + len(strings)
        strings += raw + b"\0"
        return struct.pack("<II", 0, offset)

    records: list[bytes] = []
    index: dict[str, int] = {}
    for number, section in enumerate(sections, 1):
        records.append(short(section.name) + struct.pack("<IhHBB", 0, number, 0, 3, 1))
        length = section.size or len(section.data)
        records.append(
            struct.pack(
                "<IHHIhB3x", length, len(section.relocs), 0, 0, section.parent, section.select
            )
        )
    wanted = [name for section in sections for *_, name in section.relocs]
    names = {symbol.name for symbol in symbols}
    extra = [Symbol(name) for name in dict.fromkeys(wanted) if name not in names]
    for symbol in [*symbols, *extra]:
        index[symbol.name] = len(records)
        kind, storage = 0x20 if symbol.function else 0, 2 if symbol.external else 3
        records.append(
            short(symbol.name)
            + struct.pack("<IhHBB", symbol.value, symbol.section, kind, storage, 0)
        )

    position = 20 + 40 * len(sections)
    headers = body = b""
    for section in sections:
        size = section.size or len(section.data)
        raw = position + len(body) if section.data else 0
        body += section.data
        relocs = position + len(body) if section.relocs else 0
        for offset, kind, name in section.relocs:
            body += struct.pack("<IIH", offset, index[name], kind)
        headers += section.name.encode().ljust(8, b"\0") + struct.pack(
            "<IIIIIIHHI", 0, 0, size, raw, relocs, 0, len(section.relocs), 0, section.flags
        )
    table = position + len(body)
    head = struct.pack("<HHIIIHH", machine, len(sections), 0, table, len(records), 0, 0)
    tail = b"".join(records) + struct.pack("<I", 4 + len(strings)) + strings
    return head + headers + body + tail


@dataclass
class Linked:
    """A native image with its rows, linked by the model from test objects."""

    image: NativeImage
    functions: list[NativeFunction]
    variables: list[NativeVariable]


def native_image(sections: dict[str, tuple[int, bytes, int]], base: int = 0x400000) -> NativeImage:
    """Map ``name: (address, raw bytes, size)`` as :class:`NativeImage` reads a PE file."""
    data = b"".join(raw for _va, raw, _size in sections.values())
    offset, table = 0, {}
    for name, (va, raw, size) in sections.items():
        table[name] = SimpleNamespace(va=va, size=size, raw_size=len(raw), file_offset=offset)
        offset += len(raw)
    return NativeImage(
        cast("BinaryInfo", SimpleNamespace(image_base=base, data=data, sections=table))
    )


def objects(contents: dict[str, bytes]) -> ObjectTables:
    """Parse objects by path."""
    return parse_objects(list(contents), list(contents.values()))


def link(contents: dict[str, bytes]) -> Linked:
    """Link objects ``source.c.obj`` at fixed section addresses; every symbol gets a row."""
    tables = objects(contents)
    model = LinkModel(tables)
    starts = {".text": 0x401000, ".rdata": 0x402000, ".data": 0x403000}
    address, _ = model.place(starts)
    used = [int(i) for i in model.contributions(".data") if tables.sec_size[i]]
    raw_end = max((int(address[i] + tables.sec_size[i]) for i in used), default=0x403000)
    starts[".bss"] = align_up(raw_end, 32)
    # The library's own variables stand in between.
    address, common = model.place(starts, common_start=0x403800)
    memory = np.zeros(0x4000, np.uint8)
    for section in np.flatnonzero(address >= 0).tolist():
        code = np.frombuffer(tables.section_bytes(section), np.uint8)
        at = int(address[section]) - 0x400000
        memory[at : at + len(code)] = code
    fields, want, _found = model.relocated(address, common, memory, 0x400000)
    for field_, value in zip(fields.tolist(), want.tolist(), strict=True):
        at = int(address[tables.rel_sec[field_]] + tables.rel_offset[field_]) - 0x400000
        memory[at : at + 4] = np.frombuffer(struct.pack("<I", value), np.uint8)
    functions, variables = [], []
    for symbol, section in enumerate(tables.sym_sec.tolist()):
        if tables.sym_marker[symbol] or section < 0 or address[section] < 0:
            continue
        name, value = tables.symbol_name(symbol), int(tables.sym_value[symbol])
        inside = [
            int(tables.sym_value[other])
            for other in np.flatnonzero(tables.sym_sec == section).tolist()
            if tables.sym_value[other] > value
        ]
        size = min([*inside, int(tables.sec_size[section])]) - value
        place = int(address[section]) + value
        if tables.section_name(section) == ".text":
            file = tables.paths[int(tables.sym_obj[symbol])].removesuffix(".obj")
            functions.append(NativeFunction(place, size, name, name[1:], file))
        else:
            variables.append(NativeVariable(place, size, name, name[1:]))
    for name in model.common.tolist():
        text = tables.names[name]
        size = int(model.common_size[name])
        variables.append(NativeVariable(int(common[name]), size, text, text[1:]))
    text, rdata, rest = (memory[at : at + 0x1000].tobytes() for at in (0x1000, 0x2000, 0x3000))
    data = rest[: raw_end - 0x403000]
    image = native_image(
        {
            ".text": (0x401000, text, 0x1000),
            ".rdata": (0x402000, rdata, 0x1000),
            ".data": (0x403000, data, 0x1000),
        }
    )
    return Linked(
        image,
        sorted(functions, key=lambda row: row.va),
        sorted(variables, key=lambda row: row.va),
    )
