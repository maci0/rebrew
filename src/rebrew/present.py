"""Shared terminal layout for progress bars and numeric columns.

One bar width for every percentage of a measured whole. A ratio at or above
100% fills every cell and draws no empty cells. A ratio of 0 draws no filled
cells. A positive share that rounds to zero cells still fills one, so a
small ratio stays visible. Numeric columns stay a fixed width; text columns
are the ones that may grow.
"""

from __future__ import annotations

lazy import math
lazy from collections.abc import Iterable, Mapping
lazy from typing import Any

lazy from rich.table import Table
lazy from rich.text import Text

lazy from rebrew.utils import TerminalTable, untrusted_ident

# Same width as the rebrew status .text bar.
BAR_WIDTH = 40


def filled_cells(part: float, whole: float, width: int = BAR_WIDTH) -> int:
    """Cells of *width* that *part* / *whole* fills, clamped to *width*."""
    if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
        return 0
    if isinstance(part, bool) or isinstance(whole, bool):
        return 0
    # Integer inputs: exact integer division, no float conversion, so a huge
    # int (corrupt size field past float range) cannot raise OverflowError.
    if isinstance(part, int) and isinstance(whole, int):
        if whole <= 0 or part <= 0:
            return 0
        cells = (width * part) // whole
        if cells <= 0:
            return 1
        return min(width, cells)
    try:
        if whole <= 0 or part <= 0 or not math.isfinite(part) or not math.isfinite(whole):
            return 0
        # Divide first: width * part overflows near float max (part ~1e308),
        # turning a near-full bar into inf and then 0 below.
        ratio = width * (part / whole)
    except OverflowError:
        # Mixed huge-int / float overflow: the comparison stays exact.
        try:
            if whole <= 0 or part <= 0:
                return 0
            return width if part >= whole else 1
        except TypeError:
            return 0
    except TypeError:
        return 0
    if not math.isfinite(ratio):
        return width if part >= whole else 0
    # Floor the exact quotient, not ``int(width * (part / whole))``: the
    # float product lands a hair below the true cell count for exact
    # shares (29.0/100.0 at width 100 computes 28.999... and filled 28
    # cells instead of 29). Float inputs read through their shortest
    # repr decimal, like ``utils.floor_pct``'s stored-percent lane, so a
    # share the caller wrote as a decimal floors at that decimal.
    # Decimal division floors identically to the exact rational for a
    # quotient whose cell count fits in *width*: a quotient landing
    # exactly on an integer is representable, and any other quotient
    # stays clear of the integer below it by more than the rounding
    # error at the precision pinned below (the repr decimals carry at
    # most 17 significant digits), so ``int()`` truncating the
    # non-negative quotient floors it without the Fraction detour this
    # per-bar call used to pay. The context is pinned because a caller
    # lowering the thread-global precision must not move the floor.
    from decimal import Decimal, localcontext

    try:
        if part >= whole:
            return width
        with localcontext() as ctx:
            ctx.prec = 28
            quot = (Decimal(repr(part)) * width) / Decimal(repr(whole))
        cells = int(quot)
    except ValueError, ZeroDivisionError, OverflowError:
        cells = int(ratio)
    if cells <= 0:
        return 1
    return min(width, cells)


def _bar_width(width: int) -> int:
    return width if isinstance(width, int) and not isinstance(width, bool) and width > 0 else 0


def bar_plain(part: float, whole: float, width: int = BAR_WIDTH) -> str:
    """Block string for *part* / *whole*. Empty cells are the unfilled share."""
    w = _bar_width(width)
    filled = filled_cells(part, whole, w)
    return "█" * filled + "░" * (w - filled)


def ratio_bar(part: float, whole: float, width: int = BAR_WIDTH, *, verified: bool = False) -> Text:
    """Rich bar, the remainder dim. Green cells are kept for *verified* byte equality."""
    w = _bar_width(width)
    filled = filled_cells(part, whole, w)
    bar = Text()
    bar.append("█" * filled, style="green" if verified else None)
    bar.append("░" * (w - filled), style="dim")
    return bar


def count_column(table: Table, header: str, *, width: int = 8) -> None:
    """Right-aligned numeric column that does not grow on a wide terminal."""
    table.add_column(header, justify="right", width=width, no_wrap=True, overflow="ellipsis")


#: Report keys whose label is more than the key with a capital and spaces.
_FIELD_LABELS = {
    "arch": "Architecture",
    "aslr": "ASLR",
    "cfg": "CFG",
    "crc32": "CRC-32",
    "dep": "DEP",
    "dll_characteristics": "DLL characteristics",
    "gs": "GS",
    "high_entropy": "High-entropy VA",
    "high_entropy_va": "High-entropy VA",
    "imphash": "Import hash",
    "md5": "MD5",
    "nx": "DEP",
    "safe_seh": "SafeSEH",
    "seh": "SEH",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha512": "SHA-512",
    "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512",
    "terminal_server_aware": "Terminal Server aware",
}


def field_label(key: str) -> str:
    """The words a person reads for the report key *key*."""
    words = key.replace("_", " ")
    return _FIELD_LABELS.get(key, words[:1].upper() + words[1:])


def field_list(fields: Iterable[tuple[str, str | Text | None]]) -> TerminalTable:
    """Labels and values in two columns; a field with no value is left out."""
    table = TerminalTable(show_header=False)
    table.add_column("Field", style="dim", no_wrap=True)
    table.add_column("Value", ratio=1)
    for label, value in fields:
        if value:
            table.add_row(label, value)
    return table


def _address(value: int | str) -> int:
    return int(value, 16) if isinstance(value, str) else value


def address_table(rows: Iterable[Mapping[str, Any]]) -> TerminalTable:
    """Where each symbol belongs, where the build has it, and the distance between the two.

    A row has ``symbol``, ``expected`` and ``actual``; an address may be an integer or
    hexadecimal text, and an ``actual`` that is empty is a symbol the build does not have.
    """
    table = TerminalTable()
    for header in ("Symbol", "Reference", "Built"):
        table.add_column(header)
    table.add_column("Shift", justify="right")
    for row in rows:
        expected = _address(row["expected"])
        actual = row.get("actual")
        cells = ("missing", "-")
        if actual:
            built = _address(actual)
            cells = (f"0x{built:08x}", f"{built - expected:+#x}")
        table.add_row(untrusted_ident(row["symbol"]), f"0x{expected:08x}", *cells)
    return table
