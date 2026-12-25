"""What one native image says about its original units.

An object writes its initialised variables first and the strings and constants of its functions
behind them, in the order of the functions. A variable behind a literal therefore starts another
object, and the first users of the literals around it bound the function where that object starts.
Together with the users of each variable this gives the unit that owned it, or a short list.
"""

from __future__ import annotations

import bisect
import itertools
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath
lazy from collections.abc import Mapping, Sequence

lazy import numpy as np

from rebrew.layout.evidence import CLASSES, UNKNOWN
from rebrew.layout.objects import COMDAT, EXTERNAL
from rebrew.layout.rules import align_up, ascending, common_alignment
lazy from rebrew.layout.evidence import Evidence, NativeFunction

RDATA, DATA, BSS, COMMON = range(1, len(CLASSES))
_TEXT = frozenset({9, 10, 13, *range(32, 127), *range(160, 256)})


@dataclass(slots=True)
class Storage:
    """One variable, string or constant of the native image."""

    va: int
    size: int
    name: str
    place: int
    literal: bool
    type: str = ""
    item: int = UNKNOWN
    users: list[int] = field(default_factory=list)
    #: Users that read a variable of one or two bytes as 32 bits. CL does so only where it knows
    #: that the offset in the section is a multiple of four: in the file that defines it.
    wide: list[int] = field(default_factory=list)
    pointed: bool = False

    @property
    def end(self) -> int:
        """Address behind the storage."""
        return self.va + max(self.size, 1)

    def alignment(self) -> int:
        """Alignment CL and LINK give a storage of this size."""
        if self.place == COMMON:
            return common_alignment(self.size)
        if (
            self.size >= 64
            or "double" in self.type
            or (self.name.startswith("__real@") and self.size == 8)
        ):
            return 8
        return min(4, common_alignment(self.size))


@dataclass(frozen=True, slots=True)
class Start:
    """An object starts at a function in ``(low, high]``; *names* are its first variables."""

    low: int
    high: int
    names: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UnitRange:
    """Functions ``[first, last)`` of one original unit in one target."""

    name: str
    first: int
    last: int


class NativeUnits:
    """Functions and storages of one target with the evidence for its original objects."""

    def __init__(self, evidence: Evidence, *, opt_ref: bool) -> None:
        """Collect the storages of *evidence* and where objects must start."""
        self.evidence = evidence
        self.opt_ref = opt_ref
        self._collect_functions()
        self._collect_storages()
        #: Variables that stand like a literal of the first function that uses them.
        self.like_literal: set[int] = set()
        #: Every storage with the form of a literal.
        self._possible: set[int] = set()
        self.starts = self._object_starts()

    # -- facts

    def _collect_functions(self) -> None:
        e = self.evidence
        items = sorted(e.row, key=lambda item: e.row[item].va)
        self.function_items = items
        self.functions: list[NativeFunction] = [e.row[item] for item in items]
        self.addresses = [row.va for row in self.functions]

    def _collect_storages(self) -> None:
        """One storage per address: items of the objects first, then rows no object defines."""
        e = self.evidence
        t = e.model.tables
        sizes = {row.va: row for row in e.variables}
        found: dict[int, Storage] = {}
        data = np.flatnonzero((e.output > 0) & (e.native >= 0))
        classes = e.regions.classify(e.native, e.image)
        for item in data.tolist():
            va, place = int(e.native[item]), int(classes[item])
            if place < RDATA or va in found:
                continue
            section, symbol = int(e.section[item]), int(e.symbol[item])
            shared = section >= 0 and bool(t.sec_flags[section] & COMDAT)
            row = sizes.get(va)
            found[va] = Storage(
                va,
                row.size if row is not None and row.size and not shared else int(e.size[item]),
                e.name(item),
                place,
                shared and symbol >= 0 and int(t.sym_class[symbol]) == EXTERNAL,
                row.type if row is not None else "",
                item,
            )
        ordered = sorted(found.values(), key=lambda s: s.va)
        starts = [s.va for s in ordered]
        for row in e.variables:  # a row inside a larger storage is a view of it
            index = bisect.bisect_right(starts, row.va) - 1
            if index >= 0 and row.va < ordered[index].end:
                continue
            place = int(e.regions.classify(np.array([row.va]), e.image)[0])
            if place >= RDATA:
                literal = row.symbol.startswith(("??_C@", "__real@"))
                found[row.va] = Storage(row.va, row.size, row.symbol, place, literal, row.type)
        ordered = sorted(found.values(), key=lambda s: s.va)
        library = self._from_libraries(ordered)
        self.storages = [s for s in ordered if s.va not in library]
        self._attach_users()

    def _from_libraries(self, storages: list[Storage]) -> set[int]:
        """Addresses of variables that library objects define; those stand behind the project's."""
        own = {row.va for row in self.evidence.variables if row.file.lower().endswith(".c")}
        outside = set(self.evidence.outside_symbols().values()) - own
        found = {s.va for s in storages if s.item < 0 and s.va in outside}
        for place in range(RDATA, COMMON + 1):
            region = [s for s in reversed(storages) if s.place == place]
            tail = {
                s.va for s in itertools.takewhile(lambda s: s.item < 0 and s.va not in own, region)
            }
            if tail & outside:
                found |= tail
        return found

    def _attach_users(self) -> None:
        e = self.evidence
        by_address = {s.va: s for s in self.storages}
        by_item = {s.item: s for s in self.storages if s.item >= 0}
        position = {item: index for index, item in enumerate(self.function_items)}
        users: dict[int, set[int]] = defaultdict(set)
        source, goal, _relocation = e.uses
        pairs = np.unique(np.stack((goal, source)), axis=1) if len(goal) else np.empty((2, 0), int)
        equal = e.equal
        for into, code in zip(*pairs.tolist(), strict=True):
            storage = by_item.get(into)
            if storage is None:  # another copy of a string has the same address
                storage = by_address.get(int(e.native[into]))
            index = position.get(code)
            if storage is not None and index is not None and equal[code]:
                users[storage.va].add(index)
        places = np.array([s.va for s in self.storages], np.int64)
        for address, index in zip(
            *(column.tolist() for column in e.image.used_by(places, self.functions)), strict=True
        ):
            users[address].add(index)
        for va, found in users.items():
            by_address[va].users = sorted(found)
        narrow = np.array(
            [
                s.va
                for s in self.storages
                if s.place in {DATA, BSS} and s.size in {1, 2} and s.va % 4 == 0 and not s.literal
            ],
            np.int64,
        )
        for address, position in zip(
            *(column.tolist() for column in e.image.wide_reads(narrow)), strict=True
        ):
            index = bisect.bisect_right(self.addresses, position) - 1
            if index in users[address] and index not in by_address[address].wide:
                by_address[address].wide.append(index)
        for address in e.image.pointers(places)[0].tolist():
            by_address[address].pointed = True

    def region(self, place: int) -> list[Storage]:
        """Storages of one class in address order."""
        return [s for s in self.storages if s.place == place]

    # -- where objects start

    def _may_be_literal(self, storage: Storage, end: int) -> bool:
        """Whether a storage has the form of a string literal or a floating point constant."""
        if storage.literal:
            return True
        if storage.place == RDATA:
            return end - storage.va in (4, 8) and storage.type in ("", "float", "double")
        if storage.place != DATA or storage.va % 4:
            return False
        raw = self.evidence.image.read(storage.va, min(end - storage.va, 4096))
        text = raw.split(b"\0")[0]
        return (
            3 < len(text) < len(raw)
            and len(raw) - len(text) <= 4
            and not raw[len(text) :].strip(b"\0")
            and _TEXT.issuperset(text)
        )

    def _runs(self, place: int) -> list[tuple[int, int, list[Storage]]]:
        """Variables between literals: ``(function before, function behind, variables)``."""
        items = self.region(place)
        ends = [s.va for s in items[1:]] + [items[-1].end] if items else []
        free = [
            index
            for index, (s, end) in enumerate(zip(items, ends, strict=True))
            if s.users and self._may_be_literal(s, end)
        ]
        candidates = set(free)
        self._possible |= {items[index].va for index in free}
        first = [s.users[0] if s.users else UNKNOWN for s in items]
        good = {free[k] for k in ascending([first[index] for index in free])}
        # Literals of one function directly in front of a variable belong to the object behind it.
        following = [len(items)] * (len(items) + 1)
        for index in range(len(items) - 1, -1, -1):
            following[index] = index if index in good else following[index + 1]
        for index in range(len(items)):
            if index in candidates or first[index] < 0:
                continue
            after = following[index]
            while after < len(items) and after not in good:
                after = following[after + 1]
            back = index - 1
            while back >= 0 and after < len(items):
                if back in good and first[back] != first[after]:
                    break
                good.discard(back)
                back -= 1
        self.like_literal |= {items[index].va for index in good if not items[index].literal}
        runs: list[tuple[int, int, list[Storage]]] = []
        run: list[Storage] = []
        last = UNKNOWN
        for index, storage in enumerate(items):
            if index not in good:
                run.append(storage)
                continue
            if run and last >= 0:
                runs.append((last, first[index], run))
            run = []
            last = first[index]
        return runs

    def _object_starts(self) -> list[Start]:
        """Return the fewest object starts that explain every variable behind a literal."""
        found: list[tuple[int, int, list[Storage]]] = []
        for place in (DATA, RDATA):
            for low, high, run in self._runs(place):
                if low == high:
                    continue
                # /OPT:REF leaves the literals of a removed function where that function stood.
                if self.opt_ref and all(s.va in self._possible for s in run):
                    continue
                if all(s.literal and s.name.startswith("__real@") for s in run):
                    continue
                found.append((low, high, run))
        starts: list[Start] = []
        for low, high, run in sorted(found, key=lambda x: (x[1], x[0])):
            names = tuple(s.name for s in run)
            if starts and low < starts[-1].high:
                last = starts[-1]
                starts[-1] = Start(max(last.low, low), last.high, last.names + names)
            else:
                starts.append(Start(low, high, names))
        return starts

    # -- units

    def derived_units(self) -> list[UnitRange]:
        """Units from the object starts alone, named after the file of their first function.

        A start with several possible functions takes the first one where the present sources
        change the folder, then the first where they change the file, then the last one.
        """
        cuts = [0]
        for start in self.starts:
            choices = range(max(start.low + 1, cuts[-1] + 1), start.high + 1)
            paths = {k: PurePosixPath(self.functions[k].file) for k in (start.low, *choices)}
            folder = [k for k in choices if paths.get(k - 1, paths[k]).parent != paths[k].parent]
            file = [k for k in choices if paths.get(k - 1, paths[k]) != paths[k]]
            if choices:
                cuts.append((folder or file or [choices[-1]])[0])
        ends = [*cuts[1:], len(self.functions)]
        names: dict[str, int] = {}
        units: list[UnitRange] = []
        for first, last in zip(cuts, ends, strict=True):
            if first >= last:
                continue
            name = self.functions[first].file or f"unit_{self.functions[first].va:08x}.c"
            names[name] = names.get(name, 0) + 1
            units.append(
                UnitRange(name if names[name] == 1 else f"{name}#{names[name]}", first, last)
            )
        return units

    def listed_units(
        self, rows: Sequence[tuple[str, int, int]]
    ) -> tuple[list[UnitRange], list[str]]:
        """Units given by address ranges; return them with the problems of the list."""
        units: list[UnitRange] = []
        problems: list[str] = []
        end = 0
        for name, low, high in sorted(rows, key=lambda row: row[1]):
            first = bisect.bisect_left(self.addresses, low)
            last = bisect.bisect_right(self.addresses, high)
            if first >= last:
                problems.append(f"{name}: no function in 0x{low:08x} to 0x{high:08x}")
                continue
            if first < end:
                problems.append(f"{name}: starts inside {units[-1].name}")
                continue
            if first > end:
                problems.append(f"{first - end} functions before {name} are in no unit")
                units.append(UnitRange("", end, first))
            units.append(UnitRange(name, first, last))
            end = last
        if end < len(self.functions):
            units.append(UnitRange("", end, len(self.functions)))
        firsts = [unit.first for unit in units]
        for storage in self.storages:
            homes = {units[bisect.bisect_right(firsts, index) - 1].name for index in storage.wide}
            if len(homes) > 1:
                problems.append(
                    f"{storage.name}: {', '.join(sorted(homes))} read it as 32 bits, which only "
                    "the unit that defines it does"
                )
        return units, problems

    def contradicted_starts(self, units: Sequence[UnitRange]) -> list[Start]:
        """Object starts that no unit of the list has."""
        firsts = [unit.first for unit in units]
        return [
            start
            for start in self.starts
            if bisect.bisect_right(firsts, start.high) == bisect.bisect_right(firsts, start.low)
        ]

    # -- room nobody names

    def holes(self, place: int) -> list[tuple[Storage, Storage, int, int]]:
        """``(before, after, address, size)`` of native bytes that no storage covers."""
        items = self.region(place)
        found = []
        for before, after in itertools.pairwise(items):
            if not before.size:
                continue
            expected = align_up(before.va + before.size, after.alignment())
            if after.va > expected and after.va >= align_up(before.va + before.size, 8):
                found.append((before, after, expected, after.va - expected))
        return found


class Owners:
    """The units that can own each storage of one target."""

    def __init__(
        self, native: NativeUnits, units: Sequence[UnitRange], pins: Mapping[str, str]
    ) -> None:
        """Place every storage among *units*; *pins* names the unit of single variables."""
        self.native = native
        self.units = list(units)
        self._firsts = [unit.first for unit in units]
        self._pins = {
            name: index
            for name, wanted in pins.items()
            for index, unit in enumerate(units)
            if unit.name == wanted
        }
        self.range: dict[int, tuple[int, int]] = {}
        #: Storages that stand outside the only unit that uses them: address to that unit.
        self.outside: dict[int, int] = {}
        for place in (RDATA, DATA, BSS):
            self._place(native.region(place))
        self._place(native.region(COMMON)[::-1])

    def unit_of(self, function: int) -> int:
        """Index of the unit that holds a function."""
        return bisect.bisect_right(self._firsts, function) - 1

    def _is_literal(self, storage: Storage) -> bool:
        return storage.literal or storage.va in self.native.like_literal

    def _place(self, items: list[Storage]) -> None:
        """Bound the owner of each storage; *items* are in the order of the objects.

        A storage only one unit uses belongs to it as long as the order allows that. Every other
        one lies between its neighbours. The variables of an object stand before its literals.
        """
        if not items:
            return
        last = len(self.units) - 1
        users = {s.va: {self.unit_of(user) for user in s.wide or s.users} for s in items}
        key: dict[int, tuple[int, int]] = {}
        for s in items:
            if self._is_literal(s) and s.users:
                key[s.va] = (self.unit_of(s.users[0]), 1)
            elif len(users[s.va]) == 1:
                key[s.va] = (min(users[s.va]), 0)
        known = [s for s in items if s.va in key]
        good = {known[k].va for k in ascending([key[s.va][0] * 2 + key[s.va][1] for s in known])}
        low, left = (0, 0), {}
        for s in items:
            if s.va in good:
                low = key[s.va]
            left[s.va] = low[0] + (1 if low[1] and not self._is_literal(s) else 0)
        high = last
        for s in reversed(items):
            if s.va in good:
                high = key[s.va][0]
                found = (high, high)
            else:
                found = (min(left[s.va], high), high)
            self.range[s.va] = self._narrow(users[s.va], *found)
        self._settle(items)
        for s in items:
            if s.va in key and s.va not in good and self.range[s.va][0] != key[s.va][0]:
                self.outside[s.va] = key[s.va][0]

    @staticmethod
    def _narrow(users: set[int], low: int, high: int) -> tuple[int, int]:
        """Limit a range to the units that use the storage, as far as any is inside."""
        inside = [unit for unit in users if low <= unit <= high]
        return (min(inside), max(inside)) if inside else (low, high)

    def _settle(self, items: list[Storage]) -> None:
        """Let every settled owner bound its neighbours until nothing changes."""
        last = len(self.units) - 1
        while True:
            settled = [s for s in items if self.range[s.va][0] == self.range[s.va][1]]
            fixed = {settled[k].va for k in ascending([self.range[s.va][0] for s in settled])}
            low, lows = 0, {}
            for s in items:
                if s.va in fixed:
                    low = self.range[s.va][0]
                lows[s.va] = max(low, self.range[s.va][0])
            high, changed = last, False
            for s in reversed(items):
                own = self.range[s.va]
                if s.va in fixed:
                    high = own[0]
                    continue
                if own[0] == own[1]:
                    continue
                new = (lows[s.va], min(high, own[1]))
                if new[0] > new[1]:
                    new = own
                pin = self._pins.get(s.name, self._pins.get(s.name.removeprefix("_")))
                if pin is not None and new[0] <= pin <= new[1]:
                    new = (pin, pin)
                if new != own:
                    self.range[s.va] = new
                    changed = True
            if not changed:
                return
