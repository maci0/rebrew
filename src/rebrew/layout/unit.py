"""Check the object of one source file against the block its unit has in the native image."""

from __future__ import annotations

lazy import numpy as np

from rebrew.layout.compare import Comparison, Finding, LayoutComparison
from rebrew.layout.evidence import CLASSES, UNKNOWN
from rebrew.layout.objects import COMDAT, EXTERNAL
lazy from rebrew.layout.evidence import Evidence


def check_unit(evidence: Evidence, *, native_opt_ref: bool) -> tuple[Comparison, dict[str, int]]:
    """Compare one object alone; return the findings and what belongs to other objects.

    LINK keeps the first of equal strings and constants, so one that earlier code or data names
    stands in an earlier object. The second value counts them by reason.
    """
    e = evidence
    placed = np.flatnonzero((e.output == 0) & (e.native >= 0))
    if not len(placed):
        raise ValueError("no function of this object has a row in the target")
    low = int(e.native[placed].min())
    high = int((e.native[placed] + e.size[placed]).max())
    earlier = _named_earlier(e, low)
    dropped = np.zeros(len(earlier), bool)
    if native_opt_ref:
        dropped = _below_the_block(e, earlier)
    comparison = LayoutComparison(e, native_opt_ref=native_opt_ref, skip=earlier | dropped)
    for finding in (*_different_code(e), *_foreign_owners(e, low, high)):
        comparison.add(finding)
    return comparison.run(), {
        "named_earlier": int(earlier.sum()),
        "of_dropped_functions": int(dropped.sum()),
    }


def _different_code(e: Evidence) -> list[Finding]:
    """Functions whose bytes differ from the native code."""
    path = e.model.tables.paths[0]
    detail = "its code differs from the native code"
    return [
        Finding("code", ".text", row.va, path, [row.symbol], detail, size=row.size)
        for item, row in sorted(e.row.items(), key=lambda pair: pair[1].va)
        if not e.equal[item]
    ]


def _shared_literals(e: Evidence) -> np.ndarray:
    """Mark the strings and constants that LINK shares between objects."""
    t = e.model.tables
    shared = np.zeros(len(e.native), bool)
    items = np.flatnonzero((e.section >= 0) & (e.output > 0) & (e.symbol >= 0) & (e.native >= 0))
    items = items[(t.sec_flags[e.section[items]] & COMDAT) != 0]
    shared[items[t.sym_class[e.symbol[items]] == EXTERNAL]] = True
    return shared


def _named_earlier(e: Evidence, low: int) -> np.ndarray:
    """Mark literals that code before *low*, or a variable in front of them, already names."""
    shared = np.flatnonzero(_shared_literals(e))
    result = np.zeros(len(e.native), bool)
    if not len(shared):
        return result
    first: dict[int, int] = {}
    for address, position in zip(
        *map(np.ndarray.tolist, e.image.references(e.native[shared])), strict=True
    ):
        first.setdefault(address, position)
    known = np.flatnonzero((e.section >= 0) & (e.output > 0) & (e.native >= 0))
    own = sorted((int(e.native[i]), int(e.native[i] + e.size[i])) for i in known.tolist())
    in_data: set[int] = set()
    for address, position in zip(
        *map(np.ndarray.tolist, e.image.pointers(e.native[shared])), strict=True
    ):
        if position < address and not any(start <= position < end for start, end in own):
            in_data.add(address)
    for item in shared.tolist():
        address = int(e.native[item])
        result[item] = first.get(address, low) < low or address in in_data
    return result


def _below_the_block(e: Evidence, earlier: np.ndarray) -> np.ndarray:
    """Mark literals in front of the unit's block: a function that ``/OPT:REF`` dropped left them."""
    result = np.zeros(len(e.native), bool)
    shared = _shared_literals(e)
    for number in range(1, len(CLASSES)):
        mine = (e.output == number) & (e.native >= 0) & ~earlier
        fixed = np.flatnonzero(mine & ~shared)
        if len(fixed):
            result |= mine & shared & (e.native < e.native[fixed].min())
    return result


def _foreign_owners(e: Evidence, low: int, high: int) -> list[Finding]:
    """Variables that only this unit names although it declares them ``extern``."""
    rows = {row.va: row for row in e.variables}
    outside = {
        address: name
        for name, address in e.outside_symbols().items()
        if address in rows and e.regions.data_start <= address < e.regions.end
    }
    if not outside:
        return []
    places = np.array(sorted(outside), np.int64)
    address, position = e.image.references(places)
    foreign = set(address[(position < low) | (position >= high)].tolist())
    foreign |= set(e.image.pointers(places)[0].tolist())
    names = e.regions.classify(places, e.image)
    return [
        Finding(
            "owner",
            CLASSES[number] if number != UNKNOWN else "",
            place,
            e.model.tables.paths[0],
            [outside[place]],
            "only code of this unit names it: the unit defines it",
            size=rows[place].size,
        )
        for place, number in zip(places.tolist(), names.tolist(), strict=True)
        if place not in foreign
    ]
