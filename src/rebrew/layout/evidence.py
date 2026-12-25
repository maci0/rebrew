"""Native addresses of everything a list of objects defines.

A function that equals the native code except for its relocated fields also says where the native
image keeps each variable, string and constant it uses: the native fields hold their addresses.
Initialised data that equals the image gives more addresses the same way. Nothing is searched by
content.
"""

from __future__ import annotations

import itertools
from collections import Counter, defaultdict
from dataclasses import dataclass
lazy from collections.abc import Iterable, Mapping, Sequence

lazy import numpy as np

from rebrew.layout.link import SECTIONS, LinkModel, dwords
from rebrew.layout.objects import DIR32, EXTERNAL, FUNCTION, NO_SECTION, REL32, spans
from rebrew.layout.rules import common_boundary
lazy from rebrew.formats.binary_model import BinaryInfo

#: Rounds of :meth:`Evidence._follow_operands` in which an address may still change.
_ROUNDS = 64
COMMON = "COMMON"
#: Where C code and data can stand, in image order.
CLASSES = (*SECTIONS, COMMON)
UNKNOWN = -1


@dataclass(frozen=True, slots=True)
class NativeFunction:
    """One function row of the target."""

    va: int
    size: int
    symbol: str
    name: str = ""
    file: str = ""
    library: bool = False


@dataclass(frozen=True, slots=True)
class NativeVariable:
    """One storage row of the target."""

    va: int
    size: int
    symbol: str
    name: str = ""
    type: str = ""
    file: str = ""


class NativeImage:
    """The mapped target image, with zeros behind the raw data of each section."""

    def __init__(self, info: BinaryInfo) -> None:
        """Map the sections of *info*."""
        self.base = info.image_base
        self.sections = {
            name: (
                section.va,
                section.size,
                min(section.raw_size, section.size or section.raw_size),
            )
            for name, section in info.sections.items()
        }
        end = max((va + size for va, size, _raw in self.sections.values()), default=self.base)
        self.memory = np.zeros(end - self.base + 4, np.uint8)
        for section in info.sections.values():
            offset = section.va - self.base
            count = min(section.raw_size, section.size or section.raw_size)
            raw = np.frombuffer(info.data, np.uint8, count, section.file_offset)
            self.memory[offset : offset + count] = raw

    def read(self, va: int, size: int) -> bytes:
        """Return *size* bytes at *va*."""
        return self.memory[va - self.base : va - self.base + size].tobytes()

    def references(self, addresses: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Find the code that names any of *addresses*: ``(address, position)``, both ascending.

        Every byte position of ``.text`` is read as an address, so an instruction can contain a
        chance match; a few of them do not matter to the callers.
        """
        start, _size, raw = self.sections.get(".text", (self.base, 0, 0))
        wanted = np.unique(addresses)
        code = self.memory[start - self.base : start - self.base + raw]
        if not len(wanted) or len(code) < 4:
            return np.empty(0, np.int64), np.empty(0, np.int64)
        values = np.ndarray((len(code) - 3,), "<u4", code, strides=(1,))
        near = np.flatnonzero((values >= wanted[0]) & (values <= wanted[-1]))
        found = values[near].astype(np.int64)
        index = np.searchsorted(wanted, found)
        hit = wanted[index] == found
        order = np.lexsort((near[hit], found[hit]))
        return found[hit][order], near[hit][order] + start

    def wide_reads(self, addresses: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Find ``mov r32, [address]`` for any of *addresses*: ``(address, position)``."""
        found, position = self.references(addresses)
        code = self.memory
        at = position - self.base
        first, second, third = (code[np.maximum(at - back, 0)] for back in (1, 2, 3))
        short = (first == 0xA1) & (second != 0x66)
        long = (second == 0x8B) & (first & 0xC7 == 0x05) & (third != 0x66)
        return found[short | long], position[short | long]

    def used_by(
        self, addresses: np.ndarray, functions: Sequence[NativeFunction]
    ) -> tuple[np.ndarray, np.ndarray]:
        """Find the functions that name any of *addresses*: ``(address, index in functions)``.

        *functions* ascend by address. Each pair occurs once, both columns ascend.
        """
        found, position = self.references(addresses)
        if not functions or not len(found):
            return np.empty(0, np.int64), np.empty(0, np.int64)
        starts = np.array([row.va for row in functions], np.int64)
        ends = np.array([row.va + row.size for row in functions], np.int64)
        index = np.searchsorted(starts, position, side="right") - 1
        inside = (index >= 0) & (position < ends[index])
        pairs = np.unique(np.stack((found[inside], index[inside])), axis=1)
        return pairs[0], pairs[1]

    def pointers(self, addresses: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Find the initialised data that holds any of *addresses*: ``(address, position)``."""
        wanted = np.unique(addresses)
        found: list[tuple[np.ndarray, np.ndarray]] = []
        for name in (".rdata", ".data"):
            start, _size, raw = self.sections.get(name, (self.base, 0, 0))
            values = self.memory[start - self.base :][: raw & ~3].view("<u4").astype(np.int64)
            if not len(wanted) or not len(values):
                continue
            index = np.minimum(np.searchsorted(wanted, values), len(wanted) - 1)
            hit = np.flatnonzero(wanted[index] == values)
            found.append((values[hit], hit * 4 + start))
        if not found:
            return np.empty(0, np.int64), np.empty(0, np.int64)
        address, position = (np.concatenate(columns) for columns in zip(*found, strict=True))
        order = np.lexsort((position, address))
        return address[order], position[order]

    def section_of(self, va: int) -> str:
        """Name of the section that holds *va*, or an empty string."""
        return next((n for n, (at, size, _) in self.sections.items() if at <= va < at + size), "")

    def raw_end(self, name: str) -> int:
        """Address behind the bytes the file holds for section *name*."""
        va, _size, raw = self.sections.get(name, (0, 0, 0))
        return va + raw


@dataclass(frozen=True, slots=True)
class Regions:
    """Where ``.bss`` and the COMMON variables start inside the native ``.data``."""

    data_start: int
    bss_start: int
    common_start: int
    end: int

    def classify(self, addresses: np.ndarray, image: NativeImage) -> np.ndarray:
        """Return the class of each address as an index into CLASSES; -1 outside the sections."""
        result = np.full(len(addresses), UNKNOWN)
        for number, name in enumerate(SECTIONS[:2]):
            at, size, _raw = image.sections.get(name, (0, 0, 0))
            result[(addresses >= at) & (addresses < at + size)] = number
        inside = (addresses >= self.data_start) & (addresses < self.end)
        places = np.array([self.bss_start, self.common_start])
        result[inside] = 2 + np.searchsorted(places, addresses[inside], side="right")
        return result


def native_regions(
    image: NativeImage, functions: Sequence[NativeFunction], variables: Sequence[NativeVariable]
) -> Regions:
    """Find the parts of the native ``.data`` from its bytes and the rows, both in address order.

    LINK 6 writes no section for ``.bss``: it starts behind the last byte that is not zero.
    """
    start, size, _raw = image.sections.get(".data", (image.base, 0, 0))
    end = start + size
    used = np.flatnonzero(image.memory[start - image.base : image.raw_end(".data") - image.base])
    floor = start + (int(used[-1]) + 1 if len(used) else 0)
    places = np.array([row.va for row in variables if floor <= row.va < end], np.int64)
    if not len(places):
        return Regions(start, floor, end, end)
    own = [row for row in functions if row.file and row.size and not row.library]
    address, user = image.used_by(places, own)
    place, first = np.unique(address, return_index=True)
    users = [own[index].va for index in user[first].tolist()]
    common = common_boundary(place.tolist(), users)
    return Regions(start, int(places.min()), end if common is None else common, end)


@dataclass(frozen=True, slots=True)
class Conflict:
    """Two native addresses for one symbol: some operand names the wrong variable."""

    item: int
    native: int
    count: int
    section: int
    offset: int


class Evidence:
    """Items (functions, variables, literals) of a link with their native addresses."""

    def __init__(
        self,
        model: LinkModel,
        image: NativeImage,
        functions: Iterable[NativeFunction],
        variables: Iterable[NativeVariable] = (),
        *,
        regions: Regions | None = None,
    ) -> None:
        """Split the sections of *model* at their symbols and look up every address.

        *regions* are those of the target when the caller has them already.
        """
        self.model = model
        self.image = image
        self.functions = sorted(functions, key=lambda row: row.va)
        self.variables = sorted(variables, key=lambda row: row.va)
        self._split()
        self.native = np.full(len(self.section), UNKNOWN)
        self.conflicts: list[Conflict] = []
        self.regions = regions or native_regions(image, self.functions, self.variables)
        self._place_functions()
        self._follow_operands()

    # -- items

    def _split(self) -> None:
        """One item per symbol of a placed section, then one per COMMON variable."""
        t, model = self.model.tables, self.model
        order = [model.contributions(output) for output in SECTIONS]
        placed = np.concatenate(order)
        rank = np.full(len(t.sec_obj), -1)
        rank[placed] = np.arange(len(placed))
        output = np.full(len(t.sec_obj), -1)
        for number, chosen in enumerate(order):
            output[chosen] = number
        # Labels inside a function start no item.
        inside = np.flatnonzero((t.sym_sec >= 0) & ~t.sym_marker)
        inside = inside[rank[t.sym_sec[inside]] >= 0]
        code = output[t.sym_sec[inside]] == 0
        labels = np.fromiter((n.startswith("$L") for n in t.names), bool, len(t.names))
        real = (t.sym_type[inside] == FUNCTION) | (~code & ~labels[t.sym_name[inside]])
        inside = inside[real]
        # The start of a section is an item even without a symbol there.
        section = np.concatenate((t.sym_sec[inside], placed))
        offset = np.concatenate((t.sym_value[inside], np.zeros(len(placed), np.int64)))
        symbol = np.concatenate((inside, np.full(len(placed), UNKNOWN)))
        hidden = np.append(t.sym_class, UNKNOWN)[symbol] != EXTERNAL
        by_place = np.lexsort((symbol == UNKNOWN, hidden, offset, rank[section]))
        section, offset, symbol = section[by_place], offset[by_place], symbol[by_place]
        fresh = np.ones(len(section), bool)
        fresh[1:] = (section[1:] != section[:-1]) | (offset[1:] != offset[:-1])
        section, offset, symbol = section[fresh], offset[fresh], symbol[fresh]
        end = t.sec_size[section]
        same = section[1:] == section[:-1]
        end[:-1][same] = offset[1:][same]
        names = model.common
        first = np.full(len(t.names), UNKNOWN)
        first[t.sym_name[model.tentative[::-1]]] = model.tentative[::-1]
        nothing = np.full(len(names), UNKNOWN)
        self.section = np.concatenate((section, nothing))
        self.offset = np.concatenate((offset, np.zeros(len(names), np.int64)))
        self.size = np.concatenate((end - offset, model.common_size[names]))
        self.symbol = np.concatenate((symbol, first[names]))
        #: Index into SECTIONS; ``len(SECTIONS)`` for a COMMON variable.
        self.output = np.concatenate((output[section], np.full(len(names), len(SECTIONS))))
        self._common_item = np.full(len(t.names), UNKNOWN)
        self._common_item[names] = np.arange(len(section), len(section) + len(names))
        self._keys = rank[section] * (1 << 32) + offset
        self._rank = np.append(rank, UNKNOWN)  # the last one is for no section

    def items_at(self, section: np.ndarray, offset: np.ndarray) -> np.ndarray:
        """Item that covers each offset of a section; -1 when the section is not in the image."""
        rank = self._rank[np.maximum(section, UNKNOWN)]
        found = np.searchsorted(self._keys, rank * (1 << 32) + offset, side="right") - 1
        return np.where(rank >= 0, found, UNKNOWN)

    def name(self, item: int) -> str:
        """Linker name of an item."""
        t = self.model.tables
        symbol = int(self.symbol[item])
        if symbol >= 0:
            return t.symbol_name(symbol)
        return f"{t.section_name(int(self.section[item]))}+0x{int(self.offset[item]):x}"

    def object_of(self, item: int) -> int:
        """Index of the object that defines an item."""
        t = self.model.tables
        section = int(self.section[item])
        return int(t.sec_obj[section] if section >= 0 else t.sym_obj[self.symbol[item]])

    def output_name(self, item: int) -> str:
        """Output section of an item, ``COMMON`` for a variable without storage in its object."""
        return CLASSES[self.output[item]]

    def outside_symbols(self) -> dict[str, int]:
        """Native addresses of the data symbols no object of the link defines."""
        t, model = self.model.tables, self.model
        symbol = t.rel_sym
        open_ones = (model.target_section[symbol] == NO_SECTION) & (model.target_common[symbol] < 0)
        used = np.flatnonzero(open_ones & (t.rel_type == DIR32))
        source = self.items_at(t.rel_sec[used], t.rel_offset[used])
        ready = source >= 0
        ready[ready] = self.equal[source[ready]]
        used, source = used[ready], source[ready]
        place = self.native[source] + t.rel_offset[used] - self.offset[source]
        address = dwords(self.image.memory, place - self.image.base) - self._addends(used)
        votes: dict[str, Counter[int]] = defaultdict(Counter)
        for name, value in zip(t.sym_name[symbol[used]].tolist(), address.tolist(), strict=True):
            votes[t.names[name]][value & 0xFFFFFFFF] += 1
        return {
            name: min(count, key=lambda value: (-count[value], value))
            for name, count in votes.items()
        }

    def wrong_operands(self, places: Mapping[str, int]) -> set[tuple[int, int]]:
        """Operands of equal functions that name another symbol than the native code.

        *places* gives the native address of every symbol with one row. Each operand is the
        address of its function and its offset there.
        """
        t = self.model.tables
        wanted = np.fromiter((places.get(name, UNKNOWN) for name in t.names), np.int64)
        used = np.flatnonzero((t.rel_type == DIR32) | (t.rel_type == REL32))
        used = used[wanted[t.sym_name[t.rel_sym[used]]] >= 0]
        source = self.items_at(t.rel_sec[used], t.rel_offset[used])
        ready = np.isin(source, np.fromiter(self.row, np.int64, len(self.row)))
        ready &= self.equal[source]
        used, source = used[ready], source[ready]
        within = t.rel_offset[used] - self.offset[source]
        at = self.native[source] + within
        found = dwords(self.image.memory, at - self.image.base) - self._addends(used)
        found += np.where(t.rel_type[used] == REL32, at + 4, 0)
        wrong = found & 0xFFFFFFFF != wanted[t.sym_name[t.rel_sym[used]]]
        return set(zip(self.native[source[wrong]].tolist(), within[wrong].tolist(), strict=True))

    # -- addresses

    def _addends(self, relocations: np.ndarray) -> np.ndarray:
        """Signed addend each relocated field holds in its object."""
        t = self.model.tables
        place = t.sec_raw[t.rel_sec[relocations]] + t.rel_offset[relocations]
        return (dwords(np.frombuffer(t.raw, np.uint8), place) ^ 0x80000000) - 0x80000000

    def _place_functions(self) -> None:
        """Take the address of each function from its row."""
        t = self.model.tables
        rows: dict[str, list[NativeFunction]] = defaultdict(list)
        names = frozenset(t.names)
        for row in self.functions:
            if row.symbol in names:
                rows[row.symbol].append(row)
        self.row: dict[int, NativeFunction] = {}
        for item in np.flatnonzero((self.output == 0) & (self.symbol >= 0)).tolist():
            found = rows.get(t.symbol_name(int(self.symbol[item])), [])
            if len(found) > 1:
                path = t.paths[self.object_of(item)]
                found = [row for row in found if is_object_of(path, row.file)]
            if len(found) == 1:
                self.row[item] = found[0]
                self.native[item] = found[0].va
        self._by_row = self.native.copy()
        #: Address of variables that no operand of matched code places, from their data row.
        self._by_data = np.full(len(self.native), UNKNOWN)

    def _follow_operands(self) -> None:
        """Read addresses from native fields until none changes."""
        t, model = self.model.tables, self.model
        used = np.flatnonzero((t.rel_type == DIR32) | (t.rel_type == REL32))
        source = self.items_at(t.rel_sec[used], t.rel_offset[used])
        used, source = used[source >= 0], source[source >= 0]
        symbol = t.rel_sym[used]
        addend = self._addends(used)
        # An operand against a section symbol names its variable by the addend.
        marker = t.sym_marker[symbol]
        section, value = model.target_section[symbol], model.target_value[symbol]
        goal = self.items_at(section, value + np.where(marker, addend, 0))
        shared = model.target_common[symbol]
        goal = np.where(shared >= 0, self._common_item[shared], goal)
        known = goal >= 0
        within = np.where(shared >= 0, 0, value - self.offset[goal])
        self.uses = (source[known], goal[known], used[known])
        relative = t.rel_type[used] == REL32
        place = t.rel_offset[used] - self.offset[source]
        self.equal = np.zeros(len(self.section), bool)
        self._compared = np.zeros(len(self.section), bool)
        masked = np.zeros(len(t.raw), bool)
        masked[(t.sec_raw[t.rel_sec] + t.rel_offset)[:, None] + np.arange(4)] = True
        #: Address each operand gives its goal, and the place of its item when it was read.
        address = np.full(len(used), UNKNOWN)
        read_at = np.full(len(used), UNKNOWN)
        voting = np.zeros(len(used), bool)
        for number in itertools.count():
            self._compare_bytes(masked)
            ready = known & self.equal[source]
            fresh = np.flatnonzero(ready & (read_at != self.native[source]))
            if not len(fresh) and np.array_equal(ready, voting):
                if self._use_variable_rows():
                    continue  # these variables hold operands too
                break
            voting = ready
            read_at[fresh] = self.native[source[fresh]]
            at = read_at[fresh] + place[fresh]
            found = dwords(self.image.memory, at - self.image.base) - addend[fresh]
            found += np.where(relative[fresh], at + 4, 0)
            address[fresh] = (found - within[fresh]) & 0xFFFFFFFF
            self._vote(goal[voting], address[voting], used[voting], keep=number >= _ROUNDS)

    def _compare_bytes(self, masked: np.ndarray) -> None:
        """Mark the placed items whose bytes equal the image outside relocated fields."""
        t = self.model.tables
        fresh = np.flatnonzero((self.native >= 0) & ~self._compared)
        self._compared[fresh] = True
        stored = self.section[fresh]
        fresh = fresh[(stored >= 0) & (t.sec_raw[stored] >= 0)]
        size = self.size[fresh].copy()
        for index, item in enumerate(fresh.tolist()):
            row = self.row.get(item)
            if row is not None and row.size:  # code behind the function is padding
                size[index] = row.size if size[index] >= row.size else 0
        keep = (size > 0) & (self.native[fresh] >= self.image.base)
        keep &= self.native[fresh] + size <= self.image.base + len(self.image.memory)
        fresh, size = fresh[keep], size[keep]
        if not len(fresh):
            return
        ours = spans(t.sec_raw[self.section[fresh]] + self.offset[fresh], size)
        theirs = spans(self.native[fresh] - self.image.base, size)
        raw = np.frombuffer(t.raw, np.uint8)
        differs = (raw[ours] != self.image.memory[theirs]) & ~masked[ours]
        starts = np.cumsum(size) - size
        self.equal[fresh] = np.add.reduceat(differs, starts, dtype=np.int64) == 0

    def _vote(
        self, goal: np.ndarray, address: np.ndarray, relocation: np.ndarray, *, keep: bool
    ) -> None:
        """Give each item the address most operands agree on, the lowest of equally frequent ones.

        An item that moves is compared again. With *keep* an item that has an address stays there.
        """
        order = np.lexsort((address, goal))
        goal, address, relocation = goal[order], address[order], relocation[order]
        fresh = np.ones(len(goal), bool)
        fresh[1:] = (goal[1:] != goal[:-1]) | (address[1:] != address[:-1])
        begin = np.flatnonzero(fresh)
        votes = np.diff(np.append(begin, len(goal)))
        goal, address, relocation = goal[begin], address[begin], relocation[begin]
        best = np.lexsort((address, -votes, goal))
        winner = np.ones(len(best), bool)
        winner[1:] = goal[best][1:] != goal[best][:-1]
        chosen = best[winner]
        native = np.full(len(self.native), UNKNOWN)
        native[goal[chosen]] = address[chosen]
        fixed = self.native if keep else self._by_row
        native = np.where(fixed >= 0, fixed, native)
        native = np.where(native >= 0, native, self._by_data)
        moved = native != self.native
        self.native = native
        self._compared &= ~moved
        self.equal &= ~moved
        t = self.model.tables
        self.conflicts = [
            Conflict(
                int(goal[index]),
                int(address[index]),
                int(votes[index]),
                int(t.rel_sec[relocation[index]]),
                int(t.rel_offset[relocation[index]]),
            )
            for index in np.flatnonzero(address != self.native[goal]).tolist()
        ]

    def _use_variable_rows(self) -> bool:
        """Place variables no matched code names by their data row; tell whether there are any."""
        t = self.model.tables
        rows: dict[str, list[int]] = defaultdict(list)
        names = frozenset(t.names)
        for row in self.variables:
            if row.symbol in names:
                rows[row.symbol].append(row.va)
        placed = False
        for item in np.flatnonzero((self.native < 0) & (self.symbol >= 0)).tolist():
            found = rows.get(t.symbol_name(int(self.symbol[item])), ())
            if len(found) == 1 and self.output[item] != 0:
                self.native[item] = self._by_data[item] = found[0]
                placed = True
        return placed


def is_object_of(path: str, source: str) -> bool:
    """Whether *path* is the object of *source*: ``dir/a.c.obj``, or ``a.obj`` of a flat build."""
    if not source:
        return False
    parts = path.replace("\\", "/").lower().split("/")
    wanted = source.replace("\\", "/").lower().split("/")
    stem = parts[-1].rpartition(".")[0]
    if stem == wanted[-1]:
        return parts[-len(wanted) : -1] == wanted[:-1]
    return stem == wanted[-1].rpartition(".")[0]


def native_functions(
    rows: Mapping[tuple[str, int], Mapping[str, object]], module: str
) -> list[NativeFunction]:
    """Function rows of *module*."""
    return [
        NativeFunction(
            va,
            int(row.get("size") or 0),  # ty: ignore[invalid-argument-type]
            str(row.get("symbol") or f"_{row.get('name') or ''}"),
            str(row.get("name") or ""),
            str(row.get("file") or ""),
            row.get("source") == "library" or row.get("kind") == "LIBRARY",
        )
        for (row_module, va), row in rows.items()
        if row_module == module
    ]
