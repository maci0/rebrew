"""render.py – Rich terminal dashboard rendering for rebrew status."""

from __future__ import annotations

lazy from pathlib import Path
lazy from typing import Any

lazy from rich.console import Group
lazy from rich.markup import escape
lazy from rich.text import Span, Text

from rebrew.status_style import DISPLAY_STATUSES, STATUS_COLORS, ordered_statuses
lazy from rebrew.present import filled_cells, ratio_bar
lazy from rebrew.status.collect import (
    CODE_ACCOUNT_CAPTION,
    StatusReport,
    code_account_parts,
    ordered_data_sections,
)
lazy from rebrew.utils import TerminalTable, agree, byte_size, console, counted, floor_pct, when

__all__ = [
    "STATUS_ORDER",
    "TICK_WIDTH",
    "breakdown_table",
    "data_block",
    "file_rows",
    "headline",
    "render_terminal",
    "ticks",
    "title_line",
]

# Same display order as ``status_style.DISPLAY_STATUSES`` (byte-matched, PROVEN, then
# NEAR/STUB).
STATUS_ORDER = list(DISPLAY_STATUSES)
_STATUS_ORDER_SET: frozenset[str] = frozenset(STATUS_ORDER)

# Row ticks. Shorter than the headline bar so the table stays one line.
TICK_WIDTH = 16


def _styled_text(text: str, style: str) -> Text:
    """Span-styled ``Text`` matching Rich markup output without markup parsing."""
    if not text:
        return Text("")
    return Text(text, spans=[Span(0, len(text), style)])


def ticks(part: float, whole: float) -> str:
    """Proportional tick marks for a table row. No empty trail."""
    return "█" * filled_cells(part, whole, TICK_WIDTH)


def breakdown_table(*, byte_counts: bool = False, percent: bool = True) -> TerminalTable:
    """Count table with optional function byte totals.

    ``percent`` adds a ratio column and tick marks. The code-account table
    leaves it off: that percentage already leads the block, and a per-status
    ratio reads as a second match score.
    """
    table = TerminalTable()
    table.add_column(width=16, no_wrap=True)
    table.add_column("Count", justify="right", width=12, no_wrap=True)
    if byte_counts:
        table.add_column(".text bytes", justify="right", width=12, no_wrap=True)
    if percent:
        table.add_column("Count %", justify="right", width=7, no_wrap=True)
        table.add_column("", width=TICK_WIDTH, no_wrap=True)
    return table


def _side_by_side(parts: list[str]) -> str:
    """*parts* on one line, or one per line where they do not fit: a size stays whole."""
    line = "    ".join(parts)
    return line if len(line) <= console.width else "\n".join(parts)


def data_block(report: StatusReport) -> list[Any]:
    """Data verdicts for this target, in the same columns as functions.

    The bar uses all initialized data bytes and the symbols' stored VERIFIED
    verdicts, rather than a comparison of the currently scored built image.
    """
    total = report.data_total
    if total == 0 and report.data_total_bytes == 0:
        return []
    block: list[Any] = []
    if total > 0 and report.data_verified == 0 and report.data_drift == 0:
        block.append(Text("No data bytes are verified yet."))
        block.append(
            Text(
                "A matching function says nothing about data. Run rebrew verify --data on a raw link.",
                style="dim",
            )
        )
    if report.data_total_bytes > 0:
        label = f"{report.data_byte_pct}% of .data and .rdata verified"
        amounts = f"{byte_size(report.data_verified_bytes)} / {byte_size(report.data_total_bytes)}"
        headline_text = Text(_side_by_side([label, amounts]))
        headline_text.stylize("bold", 0, len(label))
        headline_text.stylize("dim", len(label))
        block.append(headline_text)
        block.append(ratio_bar(report.data_verified_bytes, report.data_total_bytes, verified=True))
        if report.data_bytes:
            block.append(
                Text(
                    _side_by_side(
                        [
                            f"{bucket} {byte_size(report.data_bytes[bucket])}"
                            for bucket in ("drift", "unchecked", "untracked")
                        ]
                    ),
                    style="dim",
                )
            )
        block.append(Text("Stored verdicts. BSS and copied imports are left out.", style="dim"))
        if report.data_conflicting_verified_bytes:
            block.append(
                Text.assemble(
                    ("warning:", "yellow"),
                    f" {byte_size(report.data_conflicting_verified_bytes)} are both VERIFIED and "
                    "DRIFT or UNCHECKED in the metadata, and count as unverified.",
                )
            )
    if total == 0:
        return block
    header = Text()
    header.append("Data", style="bold")
    header.append(f"  {report.data_verified:,} of {counted(total, 'symbol')} verified")
    if report.data_exact:
        header.append(f" ({report.data_exact} at the reference VA)", style="green")
    if report.data_drift:
        header.append(f", {report.data_drift} drift", style="red")
    if report.data_displaced:
        header.append(f" ({report.data_displaced} displaced)", style="red")

    # The byte headline is the data percentage. A symbol-count percent beside
    # it names a wider population (it includes BSS) and reads as a disagreement.
    show_symbol_pct = report.data_total_bytes <= 0
    table = breakdown_table(percent=show_symbol_pct)
    table.columns[0].header = "Data"
    rows = (
        ("EXACT", report.data_exact, "green"),
        ("VERIFIED", report.data_verified - report.data_exact, "green"),
        ("DISPLACED", report.data_displaced, "red"),
        ("DRIFT", report.data_drift - report.data_displaced, "red"),
        ("UNCHECKED", report.data_unchecked, "yellow"),
    )
    for label, count, color in rows:
        if count == 0:
            continue
        if show_symbol_pct:
            table.add_row(
                _styled_text(label, color),
                Text(f"{count:,}"),
                Text(f"{floor_pct(count, total)}%"),
                _styled_text(ticks(count, total), color),
            )
        else:
            table.add_row(_styled_text(label, color), Text(f"{count:,}"))
    block.append(header)
    block.append(table)
    if report.data_sections:
        sections = TerminalTable()
        sections.add_column("Section", no_wrap=True)
        for label in ("Verified", "Drift", "Unchecked", "Total"):
            sections.add_column(label, justify="right", no_wrap=True)
        for name in ordered_data_sections(report.data_sections):
            counts = report.data_sections[name]
            verified = counts["verified"]
            drift = counts["drift"]
            unchecked = counts["unchecked"]
            sections.add_row(
                Text(name),
                Text(str(verified)),
                Text(str(drift)),
                Text(str(unchecked)),
                Text(str(verified + drift + unchecked)),
            )
        if sections.row_count:
            block.extend([Text(""), sections])
    return block


def title_line(report: StatusReport) -> str:
    """Target, the binary's file name, and the arch. Not the full path."""
    parts = [f"[bold]{escape(report.target)}[/bold]"]
    binary = str(report.binary or "")
    if binary:
        name = Path(binary).name
        if name and name != report.target:
            parts.append(f"[dim]{escape(name)}[/dim]")
    if report.arch:
        parts.append(f"[dim]{report.arch}[/dim]")
    return "  ".join(parts)


def file_rows(report: StatusReport) -> list[Any]:
    """Linked-file agreement, the first block. Empty when no image was scored.

    This is the raw same-offset compare. It is a different measure from the
    code account below: a high file score can sit next to a lower accounted
    share, and the other way around.
    """
    if report.file_missing_raw_link:
        return [
            Text.assemble(
                ("raw_link in rebrew-project.toml does not exist: ", "yellow"),
                (report.file_missing_raw_link, "yellow"),
            )
        ]
    if report.file_total_bytes <= 0:
        return []
    text = Text()
    text.append(
        f"Linked file: {report.file_similarity_pct}% equal at the same offset", style="bold"
    )
    text.append(
        f"    {byte_size(report.file_matched_bytes)} / {byte_size(report.file_total_bytes)}",
        style="dim",
    )
    if report.file_built:
        text.append(f"    {report.file_built}", style="dim")
    rows: list[Any] = [
        text,
        ratio_bar(report.file_matched_bytes, report.file_total_bytes, verified=True),
    ]
    gap = report.file_total_bytes - report.file_matched_bytes
    rows.append(Text(f"{byte_size(gap)} differ or are missing.", style="dim"))
    if report.file_content_bytes is not None:
        rows.append(
            Text.assemble(
                (f"Content anywhere: {report.file_content_pct}%", "bold"),
                (
                    (
                        f"    {byte_size(report.file_content_bytes)} / {byte_size(report.file_reference_bytes)} "
                        f"in runs of {report.file_content_window} bytes or more"
                    ),
                    "dim",
                ),
            )
        )
        rows.append(ratio_bar(report.file_content_bytes, report.file_reference_bytes))
        rows.append(Text("Reference bytes found at any offset in the image.", style="dim"))
    if report.file_sections:
        table = TerminalTable()
        table.add_column("File region", no_wrap=True)
        for label in ("Same bytes", "Different or missing", "Total bytes"):
            table.add_column(label, justify="right", no_wrap=True)
        max_gap_name = ""
        max_region_gap = -1
        for name, counts in report.file_sections.items():
            same, total = counts["matched_bytes"], counts["total_bytes"]
            diff = total - same
            table.add_row(Text(name), Text(f"{same:,}"), Text(f"{diff:,}"), Text(f"{total:,}"))
            if diff > max_region_gap:
                max_region_gap = diff
                max_gap_name = name
        rows.append(table)
        text_on_disk = report.file_sections.get(".text", {}).get("total_bytes", 0)
        if text_on_disk and report.total_text_bytes and text_on_disk != report.total_text_bytes:
            rows.append(
                Text(
                    f".text on disk is {byte_size(text_on_disk)}, including file alignment.",
                    style="dim",
                )
            )
            rows.append(
                Text(
                    f"Code accounting uses the virtual size, {byte_size(report.total_text_bytes)}.",
                    style="dim",
                )
            )
        else:
            rows.append(Text("Sizes on disk, including alignment.", style="dim"))
        if gap and max_region_gap > 0:
            rows.append(
                Text(
                    f"Largest gap: {byte_size(max_region_gap)} in {max_gap_name}.",
                    style="dim",
                )
            )
        rows.append(Text(""))
    return rows


def headline(report: StatusReport) -> tuple[Text, Text | None]:
    """The code-account percentage, and the bar that pictures it.

    Virtual ``.text`` share when that size is known, otherwise the function
    share. The bar uses the same ratio, so it cannot disagree with the number.
    The linked-file percentage is a separate block and is not repeated here.
    """
    if report.total_text_bytes > 0:
        text = Text()
        accounted = report.accounted_text_bytes
        label, amounts = code_account_parts(
            report.byte_coverage_pct, accounted, report.total_text_bytes
        )
        text.append(label, style="bold")
        text.append(amounts, style="dim")
        return text, ratio_bar(accounted, report.total_text_bytes)
    text = Text(
        f"{report.matched_functions:,} of {counted(report.total_functions, 'function')} "
        f"matched ({report.matched_pct}%)",
        style="bold",
    )
    bar = None
    if report.total_functions > 0:
        bar = ratio_bar(report.matched_functions, report.total_functions, verified=True)
    return text, bar


def render_terminal(report: StatusReport) -> None:
    """Render the status report as a rich terminal dashboard."""
    proven = report.status_counts.get("PROVEN", 0)

    headline_text, bar = headline(report)

    show_bytes = bool(report.status_bytes)
    byte_percentages = show_bytes and report.total_text_bytes > 0
    denominator = report.total_text_bytes if byte_percentages else report.total_functions
    # Byte rows already sit under the code-account percentage. A second ratio
    # on each status made RELOC look like an unfinished score.
    status_table = breakdown_table(byte_counts=show_bytes, percent=not byte_percentages)
    status_table.columns[0].header = "Status"

    def add_status_row(label: str, count: int, color: str, byte_key: str) -> None:
        size = report.status_bytes.get(byte_key, 0)
        label_cell = _styled_text(label, color)
        count_cell = Text(f"{count:,}")
        if byte_percentages:
            status_table.add_row(label_cell, count_cell, Text(f"{size:,}"))
        elif show_bytes:
            status_table.add_row(
                label_cell,
                count_cell,
                Text(f"{size:,}"),
                Text(f"{floor_pct(count, denominator)}%"),
                _styled_text(ticks(count, denominator), color),
            )
        else:
            status_table.add_row(
                label_cell,
                count_cell,
                Text(f"{floor_pct(count, denominator)}%"),
                _styled_text(ticks(count, denominator), color),
            )

    for status in STATUS_ORDER:
        if count := report.status_counts.get(status, 0):
            add_status_row(status, count, STATUS_COLORS.get(status, "none"), status)

    for status in ordered_statuses(set(report.status_counts) - _STATUS_ORDER_SET):
        if count := report.status_counts[status]:
            add_status_row(status, count, STATUS_COLORS.get(status, "red"), status)

    # Functions without a source file: the rows then add up to the total.
    if (no_source := report.total_functions - report.covered_functions) > 0:
        add_status_row("NO_SOURCE", no_source, "dim", "NO_SOURCE")

    if show_bytes:
        for label, count_text, size in (
            (
                "LIBRARY",
                f"{report.library_identified:,}",
                report.status_bytes.get("LIBRARY", 0) if report.library_identified else None,
            ),
            ("UNVERIFIED_TAIL", "", report.status_bytes.get("UNVERIFIED_TAIL")),
            ("EMBEDDED_DATA", "", report.embedded_data_bytes or None),
            ("PADDING", "", report.padding_bytes),
            ("NO_FUNCTION", "", report.unattributed_bytes),
        ):
            if size is not None:
                color = STATUS_COLORS.get(label, "dim")
                if byte_percentages:
                    status_table.add_row(
                        _styled_text(label, color),
                        Text(count_text),
                        Text(f"{size:,}"),
                    )
                else:
                    status_table.add_row(
                        _styled_text(label, color),
                        Text(count_text),
                        Text(f"{size:,}"),
                        Text(f"{floor_pct(size, denominator)}%"),
                        _styled_text(ticks(size, denominator), color),
                    )

    summary_texts: list[Text] = []

    if proven:
        summary_texts.append(
            Text.assemble(
                (f"{proven:,} PROVEN", STATUS_COLORS["PROVEN"]),
                "  ",
                (
                    agree(
                        proven,
                        "behaves the same, but its bytes still differ",
                        "behave the same, but their bytes still differ",
                    ),
                    "dim",
                ),
            )
        )

    # Naked reconstructions: byte-exact via generated asm, NOT decompiled.
    # The honest split (ct-recomp's NAKED vs PURE_C_EXACT): decompiled_pct
    # excludes them so mass-generated skeletons can't inflate progress.
    if report.naked_matched:
        # A function count, same split as decompiled_pct. A bare percentage
        # here sat under the code-account percentage and read as a second one.
        decompiled = max(0, report.matched_functions - report.naked_matched)
        summary_texts.append(
            Text.assemble(
                f"{decompiled:,} of {counted(report.total_functions, 'function')} decompiled  ",
                (
                    (
                        f"{report.naked_matched:,} more ({byte_size(report.naked_bytes)}) match as inline "
                        "assembly and still need C bodies"
                    ),
                    "dim",
                ),
            )
        )

    if report.embedded_data_bytes:
        summary_texts.append(
            Text(
                f"Embedded data  {report.embedded_data_matched_bytes:,} of {byte_size(report.embedded_data_bytes)}"
                " match at their raw-link addresses"
            )
        )

    # Repeat the gap only when the status table is not already a byte ledger.
    if (
        not show_bytes
        and report.total_text_bytes > 0
        and report.padding_bytes is not None
        and report.unattributed_bytes is not None
    ):
        summary_texts.append(
            _styled_text(
                f"UNMATCHED {byte_size(report.unmatched_bytes)}"
                f"    PADDING {byte_size(report.padding_bytes)}"
                f"    NO_FUNCTION {byte_size(report.unattributed_bytes)}",
                "dim",
            )
        )

    summary_texts.append(
        _styled_text(f"{counted(report.source_files, 'source file')} scanned", "dim")
    )

    if report.load_error:
        # Replaces "No functions yet": the zero counts are unmeasured, not
        # measured as zero, and the operator needs the cause to act.
        # Direct Text construction keeps project-file content literal.
        summary_texts.append(
            Text.assemble(
                ("The function list did not load", "red"),
                "  ",
                (report.load_error, "dim"),
            )
        )
    if report.verify_info is not None:
        v = report.verify_info
        game_failed = v.failed - (v.library_total - v.library_passed)
        verify_parts: list[str | tuple[str, str]] = [
            "Last verify  ",
            f"{v.passed - v.library_passed:,} of {v.total - v.library_total:,} matched",
            ", ",
            (f"{game_failed:,} failed", "red" if game_failed else "dim"),
        ]
        if v.library_total:
            verify_parts.append(
                f", {v.library_passed:,} of {v.library_total:,} compiled library functions"
            )
        verify_parts.append("  ")
        verify_parts.append((when(v.timestamp), "dim"))
        if v.stale:
            verify_parts.append("  ")
            verify_parts.append(("older than the sources; run rebrew verify", "yellow"))
        summary_texts.append(Text.assemble(*verify_parts))
        # Effective-status overlay: verify results override metadata statuses.
        if report.verify_overrides:
            summary_texts.append(
                _styled_text(
                    f"{counted(report.verify_overrides, 'function')} shown with the last verify result, "
                    "which differs from the stored metadata.",
                    "dim",
                )
            )
        if report.verify_missing_size:
            summary_texts.append(
                Text.assemble(
                    (
                        f"{counted(report.verify_missing_size, 'function')} MISSING_SIZE",
                        STATUS_COLORS["MISSING_SIZE"],
                    ),
                    ": set SIZE with rebrew cfg set, then run rebrew verify again",
                )
            )
        if report.effective_matches:
            summary_texts.append(
                Text.assemble(
                    (
                        f"{counted(report.effective_matches, 'effective match')}",
                        STATUS_COLORS["NEAR_MATCHING"],
                    ),
                    ": only the registers differ, so rebrew prove may settle them",
                )
            )

    # Pointer to the next action: todo names the prioritized work once
    # functions exist; with none, todo has nothing to list, so name the
    # onboarding command that creates the first bindings instead. A load
    # failure above already named its cause, and a zero count there is
    # unmeasured rather than empty, so neither replaces the intake pointer.
    if report.total_functions > 0:
        summary_texts.append(Text.assemble(("Next:", "bold"), " rebrew todo"))
    elif not report.load_error:
        summary_texts.append(
            Text.assemble(
                ("No functions yet.", "bold"),
                "  ",
                "Run rebrew intake <binary> to find them.",
            )
        )

    # The linked file leads. The code account under it is a different measure.
    rows: list[Any] = file_rows(report)
    # With no functions and no code bytes there is nothing to take a share of.
    if report.total_functions or report.total_text_bytes:
        rows.append(headline_text)
    if bar is not None:
        rows.append(bar)
    if show_bytes:
        rows.append(Text(CODE_ACCOUNT_CAPTION, style="dim"))
    if report.total_functions > 0:
        counts = Text()
        counts.append(f"{counted(report.total_functions, 'function')}", style="bold")
        counts.append(f": {report.matched_functions:,} matched")
        if report.covered_functions != report.matched_functions:
            counts.append(f", {report.covered_functions:,} with source")
        if no_source > 0:
            counts.append(f", {no_source:,} without source")
        rows.append(counts)
    if report.library_identified:
        library_line = (
            f"{counted(report.library_identified, 'library function')}, counted in the share above"
            if report.total_text_bytes > 0
            else f"{counted(report.library_identified, 'library function')}, left out of the total"
        )
        rows.append(Text(library_line, style=STATUS_COLORS["LIBRARY"]))
    if status_table.row_count:
        if byte_percentages and report.status_counts.get("RELOC"):
            status_table.caption = "RELOC: same instructions, addresses not compared."
        rows.extend([Text(""), status_table])
    rendered_data_block = data_block(report)
    if rendered_data_block:
        rows.append(Text(""))
        rows.extend(rendered_data_block)
    console.print(title_line(report))
    console.print()
    if rows:
        rows.append(Text(""))
    console.print(Group(*rows, *summary_texts))
