"""List what keeps a link from having the native layout, without linking.

The items of a link stand in the order LINK gives them. Their native addresses must ascend in that
order and leave no room between neighbours beyond the alignment. Each place where that fails is one
finding, so the number of findings falls as the source approaches the original, while the number of
equal bytes at equal offsets says nothing before the last difference is gone.
"""

from __future__ import annotations

import bisect
import itertools
from collections import Counter
from dataclasses import dataclass, field
lazy from typing import Any

lazy import numpy as np

from rebrew.layout.evidence import CLASSES, COMMON, UNKNOWN
from rebrew.layout.link import SECTIONS
from rebrew.layout.objects import COMDAT
from rebrew.layout.rules import (
    align_up,
    ascending,
    common_alignment,
    name_bucket,
)
lazy from rebrew.layout.evidence import Evidence, Regions

KINDS = ("class", "object", "order", "hole", "overlap", "absent", "operand", "owner", "code")
_NAMED = 6  # names one finding lists


@dataclass(slots=True)
class Finding:
    """One contradiction between the predicted and the native layout."""

    kind: str
    section: str
    native: int
    object: str
    names: list[str]
    detail: str
    count: int = 1
    size: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON row."""
        row: dict[str, Any] = {
            "kind": self.kind,
            "section": self.section,
            "native": f"0x{self.native:08x}" if self.native >= 0 else None,
            "object": self.object,
            "names": self.names,
            "count": self.count,
            "detail": self.detail,
        }
        if self.size:
            row["size"] = self.size
        return row


@dataclass(slots=True)
class Comparison:
    """Findings and totals of one target."""

    findings: list[Finding]
    sections: list[dict[str, Any]]
    regions: Regions
    by_kind: Counter[str] = field(default_factory=Counter)


class LayoutComparison:
    """Compares the items of one :class:`Evidence` with the native image."""

    def __init__(
        self, evidence: Evidence, *, native_opt_ref: bool, skip: np.ndarray | None = None
    ) -> None:
        """Prepare a comparison without the items marked in *skip*.

        *native_opt_ref* says that LINK dropped unreferenced COMDATs of the native image.
        """
        self.evidence = evidence
        self.used = np.ones(len(evidence.native), bool) if skip is None else ~skip
        self.native_opt_ref = native_opt_ref
        self.paths = evidence.model.tables.paths
        self.findings: list[Finding] = []
        #: Native class of every item, as an index into CLASSES.
        self.native_class = evidence.regions.classify(evidence.native, evidence.image)

    # -- names

    def label(self, item: int) -> str:
        """Readable name of an item: the text of a string, else its linker name."""
        e = self.evidence
        name = e.name(item)
        if name.startswith("??_C@") and e.native[item] >= 0:
            text = e.image.read(int(e.native[item]), 40).split(b"\0")[0]
            return repr(text.decode("latin-1"))
        return name

    def object_path(self, item: int) -> str:
        """Path of the object that defines an item."""
        return self.paths[self.evidence.object_of(item)]

    def _add(self, kind: str, items: list[int], native: int, detail: str, size: int = 0) -> None:
        e = self.evidence
        self.findings.append(
            Finding(
                kind,
                e.output_name(items[0]),
                native,
                self.object_path(items[0]),
                [self.label(item) for item in items[:_NAMED]],
                detail,
                len(items),
                size,
            )
        )

    # -- the comparison

    def run(self) -> Comparison:
        """Return every finding in address order."""
        self._operands()
        self._classes()
        sections = [self._section(number) for number in range(len(CLASSES))]
        order = {name: rank for rank, name in enumerate(CLASSES)}
        self.findings.sort(
            key=lambda f: (order.get(f.section, 9), f.native < 0, f.native, f.kind, f.names)
        )
        for row in sections:
            mine = [f for f in self.findings if f.section == row["section"]]
            row["findings"] = len(mine)
            row["first"] = f"0x{mine[0].native:08x}" if mine and mine[0].native >= 0 else None
        return Comparison(
            self.findings,
            sections,
            self.evidence.regions,
            Counter(f.kind for f in self.findings),
        )

    def add(self, finding: Finding) -> None:
        """Add a finding of a caller; :meth:`run` sorts it in."""
        self.findings.append(finding)

    def _operands(self) -> None:
        e = self.evidence
        t = e.model.tables
        for conflict in e.conflicts:
            source = int(e.items_at(np.array([conflict.section]), np.array([conflict.offset]))[0])
            other = self._name_at(conflict.native)
            detail = (
                f"{conflict.count} operands name it for the native 0x{conflict.native:08x}"
                f"{f' ({other})' if other else ''}, first in {e.name(source)} "
                f"+0x{conflict.offset - int(e.offset[source]):x}; the others reach "
                f"0x{int(e.native[conflict.item]):08x}"
            )
            self._add("operand", [conflict.item], conflict.native, detail)
            self.findings[-1].object = self.paths[int(t.sec_obj[conflict.section])]

    def _name_at(self, address: int) -> str:
        """Name of the variable or function row that holds a native address."""
        e = self.evidence
        for rows in (e.variables, e.functions):
            index = bisect.bisect_right(rows, address, key=lambda row: row.va) - 1
            if index >= 0 and address < rows[index].va + max(rows[index].size, 1):
                return rows[index].name or rows[index].symbol
        return ""

    def _classes(self) -> None:
        e = self.evidence
        wrong = np.flatnonzero(
            self.used & (self.native_class >= 0) & (self.native_class != e.output)
        )
        for item in wrong.tolist():
            native = CLASSES[self.native_class[item]]
            detail = f"{_CLASS_HELP[native]}; here it is in {e.output_name(item)}"
            self._add("class", [item], int(e.native[item]), detail)

    def _section(self, number: int) -> dict[str, Any]:
        """Compare the order and the distances of the items of one class."""
        e = self.evidence
        items = np.flatnonzero(self.used & (e.output == number))
        right = items[(self.native_class[items] == number)]
        native = e.native[right].tolist()
        good = np.zeros(len(right), bool)
        good[ascending(native)] = True
        kept, moved = right[good].tolist(), right[~good].tolist()
        self._moves(number, kept, moved)
        by_order = self._distances(number, items.tolist(), set(kept), right)
        absent = [i for i in items.tolist() if e.native[i] < 0 and i not in by_order]
        self._absent(number, absent)
        return {
            "section": CLASSES[number],
            "items": len(items),
            "placed": len(right) + len(by_order),
            "in_order": len(kept) + len(by_order),
            "moved": len(moved),
            "without_address": len(absent),
        }

    def _moves(self, number: int, kept: list[int], moved: list[int]) -> None:
        """Report items that stand elsewhere in the native image, one finding per run."""
        e = self.evidence
        places = e.native[np.array(kept, np.int64)].tolist() if kept else []
        runs: list[tuple[tuple[int, int], list[int]]] = []
        for item in moved:
            key = (e.object_of(item), bisect.bisect_right(places, int(e.native[item])))
            if runs and runs[-1][0] == key:
                runs[-1][1].append(item)
            else:
                runs.append((key, [item]))
        for (owner, place), run in runs:
            before = kept[place - 1] if place else None
            after = kept[place] if place < len(kept) else None
            sides = [e.object_of(i) for i in (before, after) if i is not None]
            inner = bool(sides) and all(side == owner for side in sides)
            where = " and ".join(
                f"{word} {self.label(i)} of {self.object_path(i)}"
                for word, i in (("behind", before), ("before", after))
                if i is not None
            )
            detail = f"stands {where} in the native image"
            if CLASSES[number] == COMMON and inner and before is not None:
                name = e.name(run[0])
                detail += "; " + self._bucket_help(name, before, after)
            native = min(int(e.native[i]) for i in run)
            self._add("order" if inner else "object", run, native, detail)

    def _bucket_help(self, name: str, before: int, after: int | None) -> str:
        low = name_bucket(self.evidence.name(before).removeprefix("_"))
        high = (
            name_bucket(self.evidence.name(after).removeprefix("_")) if after is not None else 1023
        )
        have = name_bucket(name.removeprefix("_"))
        return f"its name has bucket {have}, the place needs {low} to {high}"

    def _distances(
        self, number: int, items: list[int], kept: set[int], right: np.ndarray
    ) -> set[int]:
        """Compare the distance of native neighbours; return items placed by their neighbours."""
        e = self.evidence
        t = e.model.tables
        native, size, offset, section = (
            column.tolist() for column in (e.native, e.size, e.offset, e.section)
        )
        flags = t.sec_flags.tolist()

        def start(cursor: int, item: int) -> int:
            """Address of *item* when it follows *cursor* as LINK places it."""
            home = section[item]
            if home < 0:
                return align_up(cursor, common_alignment(size[item]))
            power = flags[home] >> 20 & 15
            return align_up(cursor, 1 << power - 1 if power else 16) + offset[item]

        # Neighbours in the link that are also native neighbours must match exactly.
        ranked = sorted(right.tolist(), key=lambda i: (native[i], i))
        follows = dict(itertools.pairwise(ranked))
        exact: set[int] = set()
        by_order: set[int] = set()
        previous = UNKNOWN
        between: list[int] = []
        for item in items:
            if native[item] < 0:
                between.append(item)
                continue
            if item not in kept:
                continue
            if previous >= 0 and follows.get(previous) == item:
                same = section[item] >= 0 and section[item] == section[previous]
                expected = (
                    native[previous] + offset[item] - offset[previous]
                    if same
                    else start(native[previous] + size[previous], item)
                )
                if between and not same and native[item] != expected:
                    places = []
                    last, place = previous, native[previous]
                    for unknown in (*between, item):
                        if section[unknown] >= 0 and section[unknown] == section[last]:
                            place += offset[unknown] - offset[last]
                        else:
                            place = start(place + size[last], unknown)
                        places.append(place)
                        last = unknown
                    if places.pop() == native[item]:
                        by_order.update(between)
                        e.native[between] = places
                        expected = native[item]
                exact.add(previous)
                if native[item] != expected:
                    self._gap(number, previous, item, expected)
            previous = item
            between = []
        for before, after in itertools.pairwise(ranked):
            if before in exact or native[before] == native[after]:
                continue
            end = native[before] + size[before]
            if offset[after] or section[after] < 0:
                expected = align_up(end, min(8, common_alignment(size[after])))
            else:
                expected = start(end, after)
            if native[after] > expected or native[after] + 8 <= end:
                self._gap(number, before, after, expected)
        return by_order

    def _gap(self, number: int, before: int, after: int, expected: int) -> None:
        e = self.evidence
        native = int(e.native[after])
        size = native - expected
        if size < 0:
            detail = (
                f"{self.label(before)} of {self.object_path(before)} ends {-size} bytes behind the "
                "native start: its size is wrong or something in front of it does not belong there"
            )
            self._add("overlap", [after], native, detail, -size)
            return
        names = self._rows_between(number, expected, native)
        what = "rows inside: " + ", ".join(names) if names else self._content(expected, size)
        detail = (
            f"{size} bytes between {self.label(before)} of {self.object_path(before)} and "
            f"{self.label(after)}; {what}"
        )
        self._add("hole", [after], expected, detail, size)

    def _rows_between(self, number: int, low: int, high: int) -> list[str]:
        """Names of the rows that start in a hole."""
        rows = self.evidence.functions if number == 0 else self.evidence.variables
        begin = bisect.bisect_left(rows, low, key=lambda row: row.va)
        end = bisect.bisect_left(rows, high, key=lambda row: row.va)
        names = [row.name or f"0x{row.va:08x}" for row in rows[begin : min(end, begin + _NAMED)]]
        return [*names, f"{end - begin - _NAMED} more"] if end - begin > _NAMED else names

    def _content(self, address: int, size: int) -> str:
        """Describe native bytes nobody names."""
        raw = self.evidence.image.read(address, min(size, 64))
        text = raw.split(b"\0")[0]
        if len(text) > 3 and all(char >= 32 or char in b"\t\n\r" for char in text):
            return f"holds {text.decode('latin-1')!r}"
        return "all zero" if not raw.strip(b"\0") else f"holds {raw[:12].hex(' ', 4)}"

    def _absent(self, number: int, items: list[int]) -> None:
        """Report items the link would write although nothing places them natively."""
        e = self.evidence
        t = e.model.tables
        for item in items:
            section = int(e.section[item])
            comdat = section >= 0 and bool(t.sec_flags[section] & COMDAT)
            if self.native_opt_ref and (comdat or number == len(SECTIONS)):
                continue  # /OPT:REF drops it
            if int(e.symbol[item]) < 0 and not e.size[item]:
                continue
            detail = "no matched code and no row gives it a native address"
            self._add("absent", [item], UNKNOWN, detail, int(e.size[item]))


_CLASS_HELP = {
    ".text": "native code",
    ".rdata": "native .rdata: a const variable",
    ".data": "native .data: a variable with an initial value",
    ".bss": "native .bss: static without a value, or set to 0",
    COMMON: "native COMMON: a file-level variable without static and without a value",
}
