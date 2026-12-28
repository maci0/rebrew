"""Terminal rendering helpers for ``rebrew todo``."""

lazy from collections import Counter
lazy from collections.abc import Callable
lazy from typing import Any

from rebrew.status_style import STATUS_COLORS, ordered_statuses
lazy from rebrew.present import ratio_bar
lazy from rebrew.status.collect import code_account_headline as _default_code_account_headline
lazy from rebrew.utils import (
    TerminalTable,
    agree,
    byte_size,
    counted,
    floor_pct,
    untrusted_ident,
)
lazy from rebrew.utils import console as default_console

from .models import (
    CAT_COMPILE_ERROR,
    CAT_DATA_DRIFT,
    CAT_DOCUMENTED,
    CAT_EXACT_ONLY,
    CAT_EXTRACT_ERROR,
    CAT_FIX_DELTA,
    CAT_IDENTIFY_LIBRARY,
    CAT_IMPROVE_MATCH,
    CAT_MISSING_ANNOTATION,
    CAT_NAKED,
    CAT_POSTLINK,
    CAT_RUN_PROVER,
    CAT_SETUP,
    CAT_START_DATA,
    CAT_START_FUNCTION,
    TodoItem,
)

#: A category is painted only when its functions share a status or a warning.
CATEGORY_COLORS = {
    CAT_SETUP: "bold",
    CAT_COMPILE_ERROR: STATUS_COLORS["COMPILE_ERROR"],
    CAT_EXTRACT_ERROR: STATUS_COLORS["EXTRACT_ERROR"],
    CAT_FIX_DELTA: STATUS_COLORS["NEAR_MATCHING"],
    CAT_IMPROVE_MATCH: STATUS_COLORS["NEAR_MATCHING"],
    CAT_START_FUNCTION: "none",
    CAT_MISSING_ANNOTATION: "none",
    CAT_IDENTIFY_LIBRARY: STATUS_COLORS["LIBRARY"],
    CAT_RUN_PROVER: STATUS_COLORS["PROVEN"],
    CAT_DOCUMENTED: "dim",
    CAT_NAKED: "none",
    CAT_DATA_DRIFT: "yellow",
    CAT_START_DATA: "none",
    CAT_EXACT_ONLY: STATUS_COLORS["RELOC"],
    CAT_POSTLINK: "none",
}

#: Printed by ``--stats`` even at zero; every other status only when it has functions.
_MAIN_STATUSES = ("EXACT", "RELOC", "PROVEN", "NEAR_MATCHING", "STUB")
#: A reason that this many rows share is printed once, under the list.
_SHARED_REASON = 3
_DEFAULT_CODE_ACCOUNT_CAPTION = "Matched functions, identified libraries, and alignment padding."


def render_matched_headline(
    matched: int,
    total: int,
    *,
    accounted_bytes: int = 0,
    text_bytes: int = 0,
    out_console: Any = None,
    code_account_caption: str = _DEFAULT_CODE_ACCOUNT_CAPTION,
    code_account_headline_fn: Callable[[float, int, int], str] | None = None,
) -> None:
    """Print the same progress line ``rebrew status`` prints.

    With a known virtual ``.text``, that is the code account (matched
    functions, identified libraries, and alignment padding) and the
    byte-matched function count under it. Without a measured section the
    function share is the percentage, and it is not called a byte match.
    """
    target_console = default_console if out_console is None else out_console
    if text_bytes > 0:
        headline_fn = code_account_headline_fn or _default_code_account_headline
        pct = floor_pct(accounted_bytes, text_bytes)
        target_console.print(headline_fn(pct, accounted_bytes, text_bytes))
        target_console.print(ratio_bar(accounted_bytes, text_bytes))
        target_console.print(f"[dim]{code_account_caption}[/dim]")
        if total > 0:
            target_console.print(f"{matched:,} of {counted(total, 'function')} matched")
        return
    pct = floor_pct(matched, total)
    target_console.print(f"[bold]{matched:,} of {counted(total, 'function')} ({pct}%)[/bold]")
    if total > 0:
        target_console.print(ratio_bar(matched, total, verified=True))


def render_stats_header(
    status_counts: dict[str, int],
    *,
    covered: int,
    total_funcs: int,
    exact: int,
    reloc: int,
    proven: int,
    matching: int,
    stub: int,
    documented: int,
    out_console: Any = None,
) -> None:
    """Print the coverage counts for ``--stats`` and for an empty list."""
    target_console = default_console if out_console is None else out_console
    named = {
        "EXACT": exact,
        "RELOC": reloc,
        "PROVEN": proven,
        "NEAR_MATCHING": matching,
        "STUB": stub,
    }
    others = {
        name: status_counts[name] for name in ordered_statuses(set(status_counts) - set(named))
    }
    table = TerminalTable(title="Coverage")
    table.add_column("Status", no_wrap=True)
    table.add_column("Functions", justify="right", no_wrap=True)
    for name, count in (*named.items(), *others.items()):
        if count or name in _MAIN_STATUSES:
            color = STATUS_COLORS.get(name, "dim")
            table.add_row(f"[{color}]{name}[/{color}]", f"{count:,}")
    target_console.print()
    target_console.print(table)
    target_console.print(
        f"\n{covered:,} of {counted(total_funcs, 'function')} {agree(covered, 'has', 'have')} source"
        + (
            f", {documented:,} {agree(documented, 'is', 'are')} documented as not a target"
            if documented
            else ""
        )
        + "."
    )


def _row_ranges(rows: list[int]) -> str:
    """Ascending row numbers as a reader writes them: ``Rows 1-8, 10-19``."""
    spans: list[list[int]] = []
    for row in rows:
        if spans and row == spans[-1][1] + 1:
            spans[-1][1] = row
        else:
            spans.append([row, row])
    text = ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)
    return f"{'Row' if len(rows) == 1 else 'Rows'} {text}"


def render_todo_list(
    display_items: list[TodoItem],
    all_items: list[TodoItem],
    offset: int,
    *,
    out_console: Any = None,
) -> None:
    """Print the prioritized actions, their count per category and the first command."""
    target_console = default_console if out_console is None else out_console
    table = TerminalTable(title="Next actions")
    table.add_column("#", style="dim", justify="right", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("VA", no_wrap=True)
    table.add_column("Name")
    table.add_column("Impact", justify="right", no_wrap=True)
    # Match is the figure that must not read as 100% for a near miss.
    measured = any(item.match_percent is not None for item in display_items)
    if measured:
        table.add_column("Match", justify="right", no_wrap=True)
    sized = any(item.byte_delta is not None for item in display_items)
    if sized:
        table.add_column("Delta", justify="right", no_wrap=True)

    # One reason for most of the list is printed once, under it.
    reasons = Counter(item.description for item in display_items)
    shared, uses = reasons.most_common(1)[0] if reasons else ("", 0)
    if uses < _SHARED_REASON:
        shared = ""
    described = uses < len(display_items) or not shared
    if described:
        table.add_column("What to do")

    for i, item in enumerate(display_items, offset + 1):
        color = CATEGORY_COLORS.get(item.category, "none")
        reason = "" if item.description == shared else untrusted_ident(item.description)
        match = (
            f"{floor_pct(item.match_percent, 100):.1f}%" if item.match_percent is not None else "-"
        )
        delta = byte_size(item.byte_delta) if item.byte_delta is not None else "-"
        table.add_row(
            str(i),
            f"[{color}]{item.category}[/{color}]",
            f"0x{item.va:08x}" if item.category != CAT_SETUP else "",
            untrusted_ident(item.name),
            byte_size(item.impact_bytes) if item.impact_bytes else "-",
            *([match] if measured else []),
            *([delta] if sized else []),
            *([reason] if described else []),
        )

    per_category: dict[str, int] = {}
    for item in all_items:
        per_category[item.category] = per_category.get(item.category, 0) + 1
    counts = ", ".join(
        f"{count:,} {category}"
        for category, count in sorted(per_category.items(), key=lambda pair: -pair[1])
    )

    target_console.print()
    target_console.print(table)
    if shared:
        rows = [i for i, item in enumerate(display_items, offset + 1) if item.description == shared]
        target_console.print(f"\n{_row_ranges(rows)}: {untrusted_ident(shared)}")
    skipped = f" after the first {offset:,}" if offset else ""
    target_console.print(
        f"\nShowing {len(display_items):,} of {counted(len(all_items), 'action')}{skipped}: {counts}."
    )
    target_console.print(
        "[dim]Setup comes first, then the most affected bytes. Impact is the size of the "
        "function, not a promised gain. Use --category to see one kind.[/dim]"
    )
    if display_items and display_items[0].command:
        target_console.print(f"[bold]Next:[/bold] {untrusted_ident(display_items[0].command)}")


__all__ = [
    "CATEGORY_COLORS",
    "render_matched_headline",
    "render_stats_header",
    "render_todo_list",
]
