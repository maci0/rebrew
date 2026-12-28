"""How a status is painted, per surface.

The status *vocabulary* is owned by :mod:`rebrew.workspace.status`.  This
module owns only the presentation of that vocabulary: the Rich colour tag the
terminal tools print, the hex mark the report, dashboard and call graph fill
with, the canonical display order, and the grouping the report stylesheet and
dashboard shell iterate to colour body text.

It is a leaf, importing only the status vocabulary, brand colors and the
chrome tokens, so any surface can read a mark without pulling in the Typer
toolkit or the analysis engine that produced the status.
"""

from __future__ import annotations

lazy from collections.abc import Iterable

from rebrew.theme import CELL, CELL_DARK, DARK, LIGHT, TERMINAL, TOKENS, TOKENS_DARK, scheme
from rebrew.workspace.status import MATCHED_STATUSES

#: Palette role of each status. LIBRARY is origin attribution, not a comparison
#: verdict. SIZE_MISMATCH and the machine errors share the failure color, as the
#: Relumea brand sets it. UNKNOWN (a catalog row without a source) sits one step
#: past STUB on the neutral ladder, so "not started" never reads as an error.
_STATUS_ROLES: dict[str, str] = {
    "LIBRARY": "library",
    "EXACT": "exact",
    "RELOC": "reloc",
    "PROVEN": "proven",
    "NEAR_MATCHING": "near",
    "SIZE_MISMATCH": "fail",
    "STUB": "stub",
    "COMPILE_ERROR": "fail",
    "EXTRACT_ERROR": "fail",
    "MISSING_FILE": "fail",
    "MISSING_SIZE": "fail",
    "INVALID_VA": "fail",
    "INTERNAL_ERROR": "fail",
    "NOT_RUN": "fail",
    "SKIP": "skip",
    "UNKNOWN": "unknown",
}

# Canonical Rich colour tags for status strings, used across CLI tools for
# consistent output formatting. Every verdict is bold: in a monochrome or
# colour-blind terminal the weight is the second channel beside hue, and the
# status token itself is always printed as text (WCAG 1.4.1).
STATUS_COLORS: dict[str, str] = {
    status: f"bold {TERMINAL[role]}" for status, role in _STATUS_ROLES.items()
}

# Web words follow the brand palette. Graphs use the same words as fills with
# white labels; all marks clear AA on the report's warm surfaces. Related
# green/blue families carry explicit status labels, and links stay underlined.
STATUS_HEX: dict[str, str] = {
    **{status: LIGHT[role] for status, role in _STATUS_ROLES.items()},
    "DISPATCH": TOKENS["ink"],
}

# User-visible classification statuses, in canonical display order: the
# byte-matched ones, then PROVEN (semantically equivalent, bytes differ),
# then the unmatched ones.
DISPLAY_STATUSES: tuple[str, ...] = (*MATCHED_STATUSES, "PROVEN", "NEAR_MATCHING", "STUB")

#: One line per status for a reader who has the token in front of them and not
#: the vocabulary behind it.  The report prints these tokens in a summary card
#: and a table cell on every page, where nothing else names them; ``docs/
#: MATCH_TYPES.md`` is the long form, and a static page cannot link a local
#: checkout to it.  Kept to one sentence each, and to the verdict rather than
#: the mechanism: what the token says about the function, not which command
#: wrote it.
STATUS_SUMMARIES: dict[str, str] = {
    "EXACT": "Compiled bytes match the target exactly.",
    "RELOC": "Same instructions, addresses not compared.",
    "PROVEN": "A symbolic proof shows equivalence within its assumptions; the bytes differ.",
    "NEAR_MATCHING": "Same length as the target; the bytes differ.",
    "STUB": "Not implemented yet.",
    "UNKNOWN": "In the catalog, but no source file exists yet.",
    "SKIP": "Parked on purpose; not expected to match.",
    "SIZE_MISMATCH": "The source compiles to a different length than the target.",
    "COMPILE_ERROR": "The source did not compile.",
    "EXTRACT_ERROR": "The object file could not be read back.",
    "MISSING_SIZE": "No target size is recorded, so no comparison is possible.",
    "MISSING_FILE": "The recorded source file is gone.",
    "INVALID_VA": "The address is not a valid one for this binary.",
}

#: Every status a legend can name, in the brand's order: matched, proven, near,
#: stub, the ones that differ, the machine verdicts that say nothing about the
#: bytes, and last what nobody tried.
STATUS_LEGEND_ORDER: tuple[str, ...] = (
    *DISPLAY_STATUSES,
    "SIZE_MISMATCH",
    "COMPILE_ERROR",
    "EXTRACT_ERROR",
    "MISSING_SIZE",
    "MISSING_FILE",
    "INVALID_VA",
    "SKIP",
    "UNKNOWN",
)

#: Shape of a function's cell where its color alone does not tell it from another
#: one: RELOC and PROVEN from EXACT, SIZE_MISMATCH from the errors, SKIP from STUB.
#: ``bars`` is an equals sign: equivalent, with other bytes.
CELL_SHAPES: dict[str, str] = {
    "RELOC": "ring",
    "PROVEN": "bars",
    "SIZE_MISMATCH": "ring",
    "SKIP": "dot",
}


def ordered_statuses(statuses: Iterable[str]) -> list[str]:
    """*statuses* once each in :data:`STATUS_LEGEND_ORDER`, unknown ones last by name."""
    rank = {status: index for index, status in enumerate(STATUS_LEGEND_ORDER)}
    return sorted(set(statuses), key=lambda status: (rank.get(status, len(rank)), status))


def status_legend_rows(statuses: set[str]) -> list[tuple[str, str]]:
    """``(status, one-line meaning)`` for the *statuses* that have one.

    Ordered by :data:`STATUS_LEGEND_ORDER`, so two reports list the same
    statuses the same way.  A status with no summary (a hand-edited metadata
    file, a newer tool) is left out rather than given a placeholder, and a
    token the vocabulary does not know keeps its raw spelling in the table
    where the reader met it.
    """
    return [
        (status, STATUS_SUMMARIES[status])
        for status in STATUS_LEGEND_ORDER
        if status in statuses and status in STATUS_SUMMARIES
    ]


_STATUS_MARK_GROUPS: tuple[tuple[tuple[str, ...], str], ...] = tuple(
    (
        tuple(status for status, name in _STATUS_ROLES.items() if name == role),
        scheme(LIGHT[role], DARK[role]),
    )
    for role in dict.fromkeys(_STATUS_ROLES.values())
)


def status_mark_groups() -> list[tuple[tuple[str, ...], str]]:
    """Return the CSS text marks grouped by colour, in table order.

    Each entry is ``(statuses, color)`` listing every status that shares one
    mark, with *color* a CSS value for both color schemes.  The report
    stylesheet, the dashboard shell and their forced-colors override all
    iterate this, so the failure verdicts cost one rule instead of eight.
    DISPATCH is left out: it is a graph fill, never body text.
    """
    # A fresh list per call keeps a mutating caller from poisoning later pages.
    return list(_STATUS_MARK_GROUPS)


def _cell_color(role: str) -> str:
    if role == "unknown":
        # Not attempted: a cell without a verdict stays pale.
        return scheme(TOKENS["nav"], TOKENS_DARK["pressed"])
    fill = "stub" if role == "skip" else role
    return scheme(CELL[fill], CELL_DARK[fill])


_CELL_GROUPS: tuple[tuple[tuple[str, ...], str], ...] = tuple(
    (tuple(status for status, name in _STATUS_ROLES.items() if name == role), _cell_color(role))
    for role in dict.fromkeys(_STATUS_ROLES.values())
)


def status_cell_css() -> str:
    """CSS rules setting ``--c``, the fill of a status's cell on a map and in its key."""
    return "\n".join(
        ", ".join(f".c-{status}" for status in statuses) + f" {{ --c: {color}; }}"
        for statuses, color in _CELL_GROUPS
    )


def status_text_css(indent: str = "") -> str:
    """CSS rules colouring every status mark, grouped by mark.

    One rule per mark, not per status, so the failure verdicts cost one rule
    instead of eight.  UNKNOWN stays at regular weight;
    every other mark is semibold.  The report and dashboard stylesheets share
    this generator and differ only in their indentation.  Each emits the
    result after its equally specific ``.label`` rule, so one rule colours
    summary cards and table cells alike.
    """
    cached = _STATUS_TEXT_CSS.get(indent)
    if cached is not None:
        return cached
    return _build_status_text_css(indent)


def status_mark_css() -> str:
    """One CSS rule per mark with the color of its words and ``--c``, that of its cells.

    The dashboard's entry stylesheet names each status once; the report has the two
    apart (:func:`status_text_css`, :func:`status_cell_css`), since its pages without a
    map drop the cells.
    """
    return "\n".join(
        ", ".join(f".s-{status}" for status in statuses) + f" {{ color: {word}; --c: {cell}; }}"
        for (statuses, word), (_, cell) in zip(_STATUS_MARK_GROUPS, _CELL_GROUPS, strict=True)
    )


def _build_status_text_css(indent: str) -> str:
    lines: list[str] = []
    for statuses, color in _STATUS_MARK_GROUPS:
        # Short ``s-`` prefix: these selectors ride in every dashboard shell
        # and report page head, so six bytes per status is wire weight.
        selectors = ", ".join(f".s-{name}" for name in statuses)
        weight = "" if statuses == ("UNKNOWN",) else " font-weight: 600;"
        lines.append(f"{indent}{selectors} {{ color: {color};{weight} }}")
    return "\n".join(lines)


#: The two indents the shipped stylesheets use; other indents fall through
#: to the builder so a one-off caller never grows this table.
_STATUS_TEXT_CSS: dict[str, str] = {indent: _build_status_text_css(indent) for indent in ("", "  ")}


__all__ = [
    "DISPLAY_STATUSES",
    "STATUS_COLORS",
    "STATUS_HEX",
    "STATUS_LEGEND_ORDER",
    "STATUS_SUMMARIES",
    "ordered_statuses",
    "status_cell_css",
    "status_legend_rows",
    "status_mark_css",
    "status_mark_groups",
    "status_text_css",
]
