"""Read the tables of many COFF objects at once.

LIEF builds one Python object per symbol, which costs about nine times the cycles of the whole
link model on a game client (4,000 objects). This reader keeps sections, symbols and relocations
of all objects in NumPy columns. It reads x86 COFF only; other formats go through
``rebrew.formats.coff``.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy from collections.abc import Sequence
lazy from pathlib import Path

lazy import numpy as np

from rebrew.errors import RebrewError

CODE = 0x20
UNINITIALIZED = 0x80
LINK_INFO = 0x200
LINK_REMOVE = 0x800
COMDAT = 0x1000
RELOC_OVERFLOW = 0x1000000
DISCARDABLE = 0x2000000

EXTERNAL = 2
STATIC = 3
FUNCTION = 0x20
NO_DUPLICATES = 1
ASSOCIATIVE = 5

DIR32 = 6
REL32 = 20
SECTION_INDEX = 10

#: ``sym_sec`` of an undefined or COMMON symbol, and of an absolute or debug symbol.
NO_SECTION = -1
ABSOLUTE = -2


class ObjectError(RebrewError, ValueError):
    """An object file that is not a readable x86 COFF object."""


@dataclass(slots=True)
class ObjectTables:
    """Columns over all sections, symbols and relocations of a list of objects."""

    paths: list[str]
    raw: bytes
    start: np.ndarray
    names: list[str]
    name_ids: dict[bytes, int]
    # one row per section
    sec_first: np.ndarray
    sec_obj: np.ndarray
    sec_name: np.ndarray
    sec_size: np.ndarray
    sec_flags: np.ndarray
    sec_raw: np.ndarray
    sec_select: np.ndarray
    sec_parent: np.ndarray
    sec_key: np.ndarray
    # one row per symbol, without auxiliary records
    sym_first: np.ndarray
    sym_obj: np.ndarray
    sym_name: np.ndarray
    sym_value: np.ndarray
    sym_sec: np.ndarray
    sym_type: np.ndarray
    sym_class: np.ndarray
    sym_marker: np.ndarray
    # one row per relocation
    rel_sec: np.ndarray
    rel_offset: np.ndarray
    rel_sym: np.ndarray
    rel_type: np.ndarray

    def section_name(self, section: int) -> str:
        """Name of one section."""
        return self.names[self.sec_name[section]]

    def symbol_name(self, symbol: int) -> str:
        """Linker name of one symbol."""
        return self.names[self.sym_name[symbol]]

    def section_bytes(self, section: int) -> bytes:
        """Raw bytes of one section; empty for uninitialised data."""
        begin = int(self.sec_raw[section])
        return b"" if begin < 0 else self.raw[begin : begin + int(self.sec_size[section])]


@dataclass(frozen=True, slots=True)
class Externals:
    """External names of one object, as the linker resolves them."""

    #: Names a second object must not define too (LNK2005).
    single: frozenset[str] = frozenset()
    #: Every defined name, with COMMON variables and shared literals.
    defined: frozenset[str] = frozenset()
    #: Names another object or a library has to define.
    needed: frozenset[str] = frozenset()


def externals(tables: ObjectTables) -> list[Externals]:
    """The external names of every object of *tables*."""
    t = tables
    external = t.sym_class == EXTERNAL
    placed = t.sym_sec != NO_SECTION
    inside = t.sym_sec >= 0
    shared = np.zeros(len(t.sym_obj), bool)
    section = t.sym_sec[inside]
    shared[inside] = ((t.sec_flags[section] & COMDAT) != 0) & (
        t.sec_select[section] != NO_DUPLICATES
    )
    defined = placed | (t.sym_value > 0)

    def names(chosen: np.ndarray) -> list[set[str]]:
        found: list[set[str]] = [set() for _ in t.paths]
        rows = np.flatnonzero(external & chosen)
        for owner, name in zip(t.sym_obj[rows].tolist(), t.sym_name[rows].tolist(), strict=True):
            found[owner].add(t.names[name])
        return found

    columns = (names(placed & ~shared), names(defined), names(~defined))
    return [Externals(*map(frozenset, row)) for row in zip(*columns, strict=True)]


def spans(start: np.ndarray, count: np.ndarray) -> np.ndarray:
    """Concatenate the ranges ``start[i] .. start[i] + count[i]``."""
    total = int(count.sum())
    ends = np.cumsum(count)
    return np.repeat(start - (ends - count), count) + np.arange(total)


def _records(raw: bytes, positions: np.ndarray, dtype: np.dtype) -> np.ndarray:
    """Read one *dtype* record at every byte position."""
    if not len(positions):
        return np.empty(0, dtype)
    view = np.ndarray((len(raw) - dtype.itemsize + 1,), dtype, raw, strides=(1,))
    return view[positions]


def _require(valid: np.ndarray, owner: np.ndarray, paths: list[str], problem: str) -> None:
    if not valid.all():
        raise ObjectError(f"{paths[int(owner[int(np.argmin(valid))])]}: {problem}")


def read_objects(paths: Sequence[Path]) -> ObjectTables:
    """Read the object files in *paths*, which stay in this order."""
    return parse_objects([str(path) for path in paths], [path.read_bytes() for path in paths])


def parse_objects(paths: list[str], contents: Sequence[bytes]) -> ObjectTables:
    """Parse the bytes of several objects into one set of columns."""
    header = np.dtype(
        [("machine", "<u2"), ("sections", "<u2"), ("time", "<u4"), ("table", "<u4")]
        + [("symbols", "<u4"), ("optional", "<u2"), ("flags", "<u2")]
    )
    section = np.dtype(
        [("name", "S8"), ("vsize", "<u4"), ("vaddr", "<u4"), ("size", "<u4"), ("raw", "<u4")]
        + [("relocs", "<u4"), ("lines", "<u4"), ("nreloc", "<u2"), ("nline", "<u2")]
        + [("flags", "<u4")]
    )
    symbol = np.dtype(
        [("name", "S8"), ("value", "<u4"), ("section", "<i2"), ("type", "<u2")]
        + [("class", "u1"), ("aux", "u1")]
    )
    relocation = np.dtype([("offset", "<u4"), ("symbol", "<u4"), ("type", "<u2")])
    auxiliary = np.dtype(
        [("size", "<u4"), ("nreloc", "<u2"), ("nline", "<u2"), ("sum", "<u4")]
        + [("number", "<i2"), ("select", "u1")]
    )

    length = np.array([len(content) for content in contents], np.int64)
    everyone = np.arange(len(paths))
    _require(length >= header.itemsize, everyone, paths, "too short for a COFF object")
    # The padding lets a record view start at the last byte of the last object.
    raw = b"".join((*contents, bytes(64)))
    start = np.cumsum(length) - length
    head = _records(raw, start, header)
    _require(head["machine"] == 0x14C, everyone, paths, "not an x86 COFF object")

    # Sections.
    nsec = head["sections"].astype(np.int64)
    sec_obj = np.repeat(everyone, nsec)
    sec_first = np.cumsum(nsec) - nsec
    first_header = start + header.itemsize + head["optional"]
    _require(
        first_header + nsec * section.itemsize <= start + length,
        everyone,
        paths,
        "section table outside the file",
    )
    order = np.arange(len(sec_obj)) - np.repeat(sec_first, nsec)
    secs = _records(raw, first_header[sec_obj] + order * section.itemsize, section)
    size = secs["size"].astype(np.int64)
    flags = secs["flags"].astype(np.int64)
    empty = ((flags & UNINITIALIZED) != 0) | (secs["raw"] == 0)
    _require(
        empty | (secs["raw"] + size <= length[sec_obj]), sec_obj, paths, "section outside the file"
    )
    sec_raw = np.where(empty, -1, secs["raw"] + start[sec_obj])

    # Symbols. Auxiliary records are skipped, so raw indexes need a map.
    nsym = head["symbols"].astype(np.int64)
    table = start + head["table"]
    strings = table + nsym * symbol.itemsize
    _require(strings <= start + length, everyone, paths, "symbol table outside the file")
    # The string table starts with its own size; an object without long names may omit it.
    ends = start + length
    table_size = _records(raw, np.minimum(strings, ends), np.dtype("<u4")).astype(np.int64)
    _require(
        (strings == ends) | ((strings + 4 <= ends) & (strings + table_size <= ends)),
        everyone,
        paths,
        "string table outside the file",
    )
    raw_first = np.cumsum(nsym) - nsym
    raw_obj = np.repeat(everyone, nsym)
    raw_index = np.arange(len(raw_obj)) - np.repeat(raw_first, nsym)
    position = table[raw_obj] + raw_index * symbol.itemsize
    records = _records(raw, position, symbol)
    keep = _primary(records["aux"])
    keep_index = np.flatnonzero(keep)
    syms, sym_obj, sym_pos = records[keep], raw_obj[keep], position[keep]
    _require(
        raw_index[keep] + syms["aux"] < nsym[sym_obj],
        sym_obj,
        paths,
        "auxiliary record outside the symbol table",
    )
    to_symbol = np.full(len(raw_obj) + 1, -1)
    to_symbol[keep_index] = np.arange(len(keep_index))
    number = syms["section"].astype(np.int64)
    _require(number <= nsec[sym_obj], sym_obj, paths, "symbol in a section that does not exist")
    sym_sec = np.where(
        number > 0, sec_first[sym_obj] + number - 1, np.where(number == 0, NO_SECTION, ABSOLUTE)
    )

    names: list[str] = []
    name_ids: dict[bytes, int] = {}
    long_names = _LongNames(raw, paths, strings, strings + np.where(strings < ends, table_size, 0))
    sec_name = _intern(secs["name"], _slash_names(secs["name"]), long_names, sec_obj, name_ids)
    long = _records(raw, sym_pos, np.dtype([("zero", "<u4"), ("offset", "<u4")]))
    offsets = np.where(long["zero"] == 0, long["offset"].astype(np.int64), -1)
    sym_name = _intern(syms["name"], offsets, long_names, sym_obj, name_ids)
    names.extend(name.decode("latin-1") for name in name_ids)

    # COMDAT selection stands in the auxiliary record of the section symbol.
    sym_class = syms["class"].astype(np.int64)
    marker = (sym_class == STATIC) & (syms["aux"] > 0) & (syms["value"] == 0) & (sym_sec >= 0)
    marker &= syms["type"] == 0
    marker[marker] = sym_name[marker] == sec_name[sym_sec[marker]]
    sec_select = np.zeros(len(sec_obj), np.int64)
    sec_parent = np.full(len(sec_obj), -1)
    aux = _records(raw, sym_pos[marker] + symbol.itemsize, auxiliary)
    owner = sym_sec[marker]
    sec_select[owner] = np.where(flags[owner] & COMDAT, aux["select"], 0)
    linked = aux["select"] == ASSOCIATIVE
    _require(
        ~linked | ((aux["number"] > 0) & (aux["number"] <= nsec[sec_obj[owner]])),
        sec_obj[owner],
        paths,
        "associative section without a parent",
    )
    sec_parent[owner] = np.where(linked, sec_first[sec_obj[owner]] + aux["number"] - 1, -1)
    sec_key = np.full(len(sec_obj), -1)
    named = np.flatnonzero((sym_sec >= 0) & ~marker)[::-1]
    sec_key[sym_sec[named]] = named  # the first symbol is written last
    sec_key[(flags & COMDAT) == 0] = -1

    # Relocations.
    nrel = secs["nreloc"].astype(np.int64)
    rel_start = start[sec_obj] + secs["relocs"]
    many = ((flags & RELOC_OVERFLOW) != 0) & (nrel == 0xFFFF)
    _require(
        ~many | (rel_start + relocation.itemsize <= ends[sec_obj]),
        sec_obj,
        paths,
        "relocations outside the file",
    )
    for index in np.flatnonzero(many):  # the first record holds the real count
        nrel[index] = int(_records(raw, rel_start[index : index + 1], relocation)["offset"][0]) - 1
        rel_start[index] += relocation.itemsize
    _require(
        (nrel == 0) | ((nrel > 0) & (rel_start + nrel * relocation.itemsize <= ends[sec_obj])),
        sec_obj,
        paths,
        "relocations outside the file",
    )
    rel_sec = np.repeat(np.arange(len(sec_obj)), nrel)
    within = np.arange(len(rel_sec)) - np.repeat(np.cumsum(nrel) - nrel, nrel)
    rels = _records(raw, rel_start[rel_sec] + within * relocation.itemsize, relocation)
    rel_obj = sec_obj[rel_sec]
    _require(rels["symbol"] < nsym[rel_obj], rel_obj, paths, "relocation without a symbol")
    offset = rels["offset"].astype(np.int64) - secs["vaddr"][rel_sec]
    width = np.where(rels["type"] == SECTION_INDEX, 2, 4)
    _require(
        (offset >= 0) & (offset + width <= size[rel_sec]),
        rel_obj,
        paths,
        "relocation outside its section",
    )
    rel_sym = to_symbol[raw_first[rel_obj] + rels["symbol"]]
    _require(rel_sym >= 0, rel_obj, paths, "relocation against an auxiliary record")

    return ObjectTables(
        paths=paths,
        raw=raw,
        start=start,
        names=names,
        name_ids=name_ids,
        sec_first=sec_first,
        sec_obj=sec_obj,
        sec_name=sec_name,
        sec_size=size,
        sec_flags=flags,
        sec_raw=sec_raw,
        sec_select=sec_select,
        sec_parent=sec_parent,
        sec_key=sec_key,
        sym_first=np.searchsorted(sym_obj, everyone),
        sym_obj=sym_obj,
        sym_name=sym_name,
        sym_value=syms["value"].astype(np.int64),
        sym_sec=sym_sec,
        sym_type=syms["type"].astype(np.int64),
        sym_class=sym_class,
        sym_marker=marker,
        rel_sec=rel_sec,
        rel_offset=offset,
        rel_sym=rel_sym,
        rel_type=rels["type"].astype(np.int64),
    )


def _primary(aux: np.ndarray) -> np.ndarray:
    """Mark the symbol records that are not auxiliary records of an earlier one."""
    keep = np.ones(len(aux), bool)
    after = 0
    for index in np.flatnonzero(aux).tolist():
        if index >= after:
            after = index + 1 + int(aux[index])
            keep[index + 1 : after] = False
    return keep


def _slash_names(short: np.ndarray) -> np.ndarray:
    """String table offsets of section names written as ``/123``, else -1."""
    offsets = np.full(len(short), -1)
    for index in np.flatnonzero(np.char.startswith(short, b"/")).tolist():
        digits = short[index][1:]
        if digits.isdigit():
            offsets[index] = int(digits)
    return offsets


@dataclass(frozen=True, slots=True)
class _LongNames:
    """String tables of all objects."""

    raw: bytes
    paths: list[str]
    begin: np.ndarray
    end: np.ndarray


def _intern(
    short: np.ndarray,
    offsets: np.ndarray,
    tables: _LongNames,
    owner: np.ndarray,
    ids: dict[bytes, int],
) -> np.ndarray:
    """Return one id per name; a name with an offset is read from the string table of its owner."""
    names: list[bytes] = short.tolist()
    raw, find = tables.raw, tables.raw.find
    long = np.flatnonzero(offsets >= 0)
    owners = owner[long]
    columns = (long, tables.begin[owners] + offsets[long], tables.end[owners], owners)
    for index, begin, limit, home in zip(*(c.tolist() for c in columns), strict=True):
        end = find(b"\0", begin, limit)
        if end < 0:
            raise ObjectError(f"{tables.paths[home]}: name outside the string table")
        names[index] = raw[begin:end]
    for name in dict.fromkeys(names):
        ids.setdefault(name, len(ids))
    return np.fromiter(map(ids.__getitem__, names), np.int64, len(names))
