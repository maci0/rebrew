"""Shared terminal layout for progress bars and numeric columns.

One bar width for every percentage of a measured whole. A ratio at or above
100% fills every cell and draws no empty cells. A ratio of 0 draws no filled
cells. A positive share that rounds to zero cells still fills one, so a
small ratio stays visible. Numeric columns stay a fixed width; text columns
are the ones that may grow.
"""

from __future__ import annotations

lazy import math

lazy from rich.table import Table
lazy from rich.text import Text

# Same width as the rebrew status .text bar.
BAR_WIDTH = 40


def filled_cells(part: float, whole: float, width: int = BAR_WIDTH) -> int:
    """Cells of *width* that *part* / *whole* fills, clamped to *width*."""
    if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
        return 0
    if isinstance(part, bool) or isinstance(whole, bool):
        return 0
    # Integer inputs: exact integer division, no float conversion. A huge
    # int (corrupt size field past float range) used to raise OverflowError
    # out of math.isfinite / part / whole, crashing the report.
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


def ratio_bar(part: float, whole: float, width: int = BAR_WIDTH) -> Text:
    """Rich bar. Filled cells are green, the remainder dim."""
    w = _bar_width(width)
    filled = filled_cells(part, whole, w)
    bar = Text()
    bar.append("█" * filled, style="green")
    bar.append("░" * (w - filled), style="dim")
    return bar


def count_column(table: Table, header: str, *, width: int = 8) -> None:
    """Right-aligned numeric column that does not grow on a wide terminal."""
    table.add_column(header, justify="right", width=width, no_wrap=True, overflow="ellipsis")
