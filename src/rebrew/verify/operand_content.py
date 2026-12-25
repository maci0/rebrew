"""Compare the data that matched code reaches in the target and in the linked image.

Operand placement proves that all operands of one variable reach one place in
the link, not that this place holds the target's data. Here the data behind
each operand is compared:

- A plain access compares its own width.
- A pushed or loaded address of a text compares the text.
- An index or another address compares the bytes from there up to the next
  address that native code refers to. A reference that the link has at the same
  distance inside the same symbol names a field or element and does not end the
  comparison. Row sizes do not limit it, because a row that is too small would
  hide the rest of its table.

Pointers are equal when they lead to one function or variable, to functions of
equal bytes (the linker folds those), or to equal texts.
"""

from __future__ import annotations

import bisect
import re
from collections import defaultdict
from dataclasses import dataclass, field
lazy from collections.abc import Collection, Iterable, Mapping, Sequence
lazy from typing import Any

from rebrew.verify.operand_placement import MAX_PADDING, Operand, Variable, VariableIndex
lazy from rebrew.formats.binary_loader import extract_bytes_at_va
lazy from rebrew.formats.binary_model import BinaryInfo

_WIDTH = re.compile(r"\b(byte|word|dword|qword|xword|xmmword) ptr\b")
_WIDTHS = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xword": 10, "xmmword": 16}
_BLOCK = 4096
_SHOWN = 16


class Memory:
    """The mapped data of one image, with zeros behind the file's bytes."""

    def __init__(self, info: BinaryInfo) -> None:
        """Copy the sections of *info*."""
        self._sections: list[tuple[int, int, bytes, bool]] = []
        for section in sorted(info.sections.values(), key=lambda row: row.va):
            size = max(section.size, section.raw_size)
            raw = extract_bytes_at_va(info, section.va, size, trim_padding=False) or b""
            self._sections.append(
                (section.va, section.va + size, raw.ljust(size, b"\0"), section.is_code_section)
            )
        self._starts = [row[0] for row in self._sections]
        read_only = info.sections.get(".rdata")
        self._read_only = (
            range(read_only.va, read_only.va + read_only.size) if read_only else range(0)
        )

    def _section(self, va: int) -> tuple[int, int, bytes, bool] | None:
        index = bisect.bisect_right(self._starts, va) - 1
        return self._sections[index] if index >= 0 and va < self._sections[index][1] else None

    def end(self, va: int) -> int:
        """Return the end of the section at *va*, or *va* outside every section."""
        section = self._section(va)
        return section[1] if section else va

    def is_data(self, va: int) -> bool:
        """Whether *va* is in a section without code."""
        section = self._section(va)
        return section is not None and not section[3]

    def is_writable(self, va: int) -> bool:
        """Whether *va* is data outside the read-only ``.rdata`` section."""
        return self.is_data(va) and va not in self._read_only

    def read(self, va: int, size: int) -> bytes:
        """Return up to *size* bytes at *va*, cut at the end of the section."""
        section = self._section(va)
        return section[2][va - section[0] : va - section[0] + size] if section else b""

    def text(self, va: int) -> bytes:
        """Return the printable text that starts at *va*, or nothing."""
        cache = self.__dict__.setdefault("_text_cache", {})
        cached = cache.get(va)
        if cached is not None:
            return cached
        section = self._section(va)
        if section is None or section[3]:
            result = b""
        else:
            start = va - section[0]
            end = section[2].find(b"\0", start)
            raw = section[2][start:end] if end >= 0 else b""
            result = raw if all(32 <= c < 127 or c in b"\t\n\r" or c >= 0xA0 for c in raw) else b""
        cache[va] = result
        return result


@dataclass
class ContentCheck:
    """Compare operand targets of two images.

    *functions* maps a target function to its link symbol and size,
    *placements* a link symbol to its addresses in the image. *references* are
    all data addresses in native code, matched or not. *library* names the
    symbols that a linked library defines.
    """

    target: Memory
    built: Memory
    index: VariableIndex
    functions: Mapping[int, tuple[str, int]]
    placements: Mapping[str, set[int]]
    references: Iterable[int]
    operands: Sequence[Operand]
    library: Collection[str] = ()
    _shifts: dict[int, set[int]] = field(init=False)
    _stops: list[int] = field(init=False)
    _symbols: list[int] = field(init=False)
    _stop_runs: dict[int, dict[int, int]] = field(init=False)
    _pointer_eq: dict[tuple[int, int], bool] = field(init=False)

    def __post_init__(self) -> None:
        """Collect where the link moves each referenced address."""
        self._shifts = defaultdict(set)
        for operand in self.operands:
            self._shifts[operand.native].add(operand.delta)
        self._stops = sorted({*self.references, *self._shifts})
        self._symbols = sorted({va for places in self.placements.values() for va in places})
        self._stop_runs = {}
        self._pointer_eq = {}
        # Backward pass: for each stop index, record the first later stop that
        # does not share delta (so _window_end jumps in O(1) instead of scanning).
        if self._stops:
            next_break: dict[int, int] = {}
            stops = self._stops
            shifts = self._shifts
            n_stops = len(stops)
            for idx in range(n_stops - 1, -1, -1):
                stop_va = stops[idx]
                if idx + 1 < n_stops:
                    next_shifts = shifts.get(stops[idx + 1])
                    if next_shifts:
                        row = {
                            d: next_break.get(d, stops[idx + 1])
                            for d in next_shifts
                            if d in (shifts.get(stop_va) or ())
                        }
                        # For any delta not in next_shifts, the break is stops[idx + 1].
                        next_break = row
                        self._stop_runs[idx] = row
                    else:
                        next_break = {}
                else:
                    next_break = {}

    def _same_pointer(self, native: int, built: int) -> bool:
        """Whether two stored addresses lead to one function, variable or text."""
        key = (native, built)
        cached = self._pointer_eq.get(key)
        if cached is not None:
            return cached
        function = self.functions.get(native)
        if function is not None:
            symbol, size = function
            if built in self.placements.get(symbol, ()):
                result = True
            else:
                code = self.target.read(native, size)
                result = bool(code) and code == self.built.read(built, size)
        elif not self.target.is_data(native) or not self.built.is_data(built):
            result = False
        elif built - native in self._shifts.get(native, ()):
            result = True
        else:
            owner = self.index.owner(native)
            if owner is not None and any(
                place + native - owner.va == built
                for place in self.placements.get(owner.link_symbol, ())
            ):
                result = True
            else:
                text = self.target.text(native)
                result = bool(text) and text == self.built.text(built)
        self._pointer_eq[key] = result
        return result

    def _window_end(self, native: int, delta: int) -> int:
        """Return the native address where the data at *native* ends for one operand."""
        following = bisect.bisect_right(self._symbols, native + delta)
        symbol_end = self._symbols[following] if following < len(self._symbols) else None
        end = self.target.end(native)
        pos = bisect.bisect_right(self._stops, native)
        if pos >= len(self._stops):
            return end
        first_stop = self._stops[pos]
        if symbol_end is not None and first_stop + delta >= symbol_end:
            return min(end, first_stop)
        if delta not in self._shifts.get(first_stop, ()):
            return min(end, first_stop)
        # first_stop shares delta; jump to the precomputed first stop lacking delta.
        stop_break = self._stop_runs.get(pos, {}).get(delta)
        if symbol_end is None:
            return end if stop_break is None else min(end, stop_break)
        # Limit by the first stop where stop + delta >= symbol_end.
        sym_limit_pos = bisect.bisect_left(self._stops, symbol_end - delta, lo=pos)
        sym_stop = self._stops[sym_limit_pos] if sym_limit_pos < len(self._stops) else None
        if stop_break is None and sym_stop is None:
            return end
        if stop_break is None:
            assert sym_stop is not None
            return min(end, sym_stop)
        if sym_stop is None:
            return min(end, stop_break)
        return min(end, stop_break, sym_stop)

    def _difference(self, native: int, delta: int, size: int) -> int | None:
        """Return the first native address in the span whose data differs in the link."""
        old, new = self.target.read(native, size), self.built.read(native + delta, size)
        if old == new:
            return None
        size = min(len(old), len(new))
        old_mv = memoryview(old)
        new_mv = memoryview(new)
        place = resume = 0
        while place < size:
            if (
                place % _BLOCK == 0
                and old_mv[place : place + _BLOCK] == new_mv[place : place + _BLOCK]
            ):
                place += _BLOCK
                continue
            if old[place] == new[place]:
                place += 1
                continue
            for start in range(max(resume, place - 3), place + 1):
                if start + 4 <= size and self._same_pointer(
                    int.from_bytes(old_mv[start : start + 4], "little"),
                    int.from_bytes(new_mv[start : start + 4], "little"),
                ):
                    place = resume = start + 4
                    break
            else:
                return native + place
        return None

    def _compare(self, operand: Operand) -> tuple[int, bool] | None:
        """Return ``(first differing address, behind a library's variable)`` of one operand."""
        native, delta = operand.native, operand.delta
        if operand.immediate:
            if operand.ordered or operand.instruction.startswith(("cmp ", "sub ")):
                return None
        elif not operand.indexed:
            width = _WIDTH.search(operand.instruction)
            place = self._difference(native, delta, _WIDTHS[width[1]] if width else 1)
            return None if place is None else (place, False)
        elif operand.addend < 0:
            native = operand.base  # ``table[i - 1]`` encodes an address before the table.
        row = self.index.owner(native)
        end = self._window_end(native, delta)
        if operand.immediate and (text := self.target.text(native)):
            # Behind a text only its row tells that more belongs to it.
            end = min(end, max(native + len(text) + 1, row.end if row else 0))
        place = self._difference(native, delta, end - native)
        if place is None:
            return None
        if end - place <= MAX_PADDING and not any(self.target.read(place, end - place)):
            return None
        behind = (
            operand.immediate
            and operand.symbol in self.library
            and row is not None
            and place >= row.end > row.va + 1
        )
        return place, behind

    def findings(self, skip: Iterable[tuple[int, int]] = ()) -> tuple[list[dict[str, Any]], int]:
        """Return ``(findings, operands that differ only behind a library's variable)``.

        A linked library defines its variables whole, and what follows them
        depends on the members the link takes. A difference behind the row of
        such a variable is only counted when the code takes its address. *skip*
        holds ``(function, offset)`` of operands with a placement finding.
        """
        skipped = set(skip)
        behind = 0
        grouped: dict[tuple[str, int, int], list[Operand]] = defaultdict(list)
        results: dict[tuple[int, int, str, int], tuple[int, bool] | None] = {}
        for operand in self.operands:
            if operand.delta == 0 and operand.immediate:
                continue  # The same number in both images may be no address.
            if (operand.function_va, operand.offset) in skipped:
                continue
            key = (operand.native, operand.delta, operand.instruction, operand.addend)
            if key not in results:
                results[key] = self._compare(operand)
            result = results[key]
            if result is None:
                continue
            if result[1]:
                behind += 1
                continue
            grouped[operand.symbol, result[0], operand.delta].append(operand)
        rows = [
            self._finding(symbol, place, delta, members)
            for (symbol, place, delta), members in grouped.items()
        ]
        rows.sort(key=lambda row: (row["difference"], row["symbol"]))
        return rows, behind

    def _finding(
        self, symbol: str, place: int, delta: int, operands: Sequence[Operand]
    ) -> dict[str, Any]:
        """Describe one difference from the start of the dword that holds it."""
        place &= ~3
        first = min(operands, key=lambda row: (row.function_va, row.offset))
        variable = (
            self.index.owner(place)
            or self.index.owner(first.native)
            or Variable(first.base, 0, symbol, symbol)
        )
        return {
            "kind": "content",
            "symbol": symbol,
            "variable": variable.name or f"0x{variable.va:08x}",
            "variable_va": f"0x{variable.va:08x}",
            "variable_size": variable.size,
            "count": len(operands),
            "difference": f"0x{place:08x}",
            "native_bytes": self.target.read(place, _SHOWN).hex(),
            "built_bytes": self.built.read(place + delta, _SHOWN).hex(),
            "operands": [
                {
                    "function": row.function,
                    "function_va": f"0x{row.function_va:08x}",
                    "offset": row.offset,
                    "native": f"0x{row.native:08x}",
                    "actual": f"0x{row.built:08x}",
                    "instruction": row.instruction,
                }
                for row in sorted(operands, key=lambda row: (row.function_va, row.offset))
            ],
        }
