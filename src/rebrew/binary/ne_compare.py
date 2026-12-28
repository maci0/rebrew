"""Compare physical NE bytes independently of relocation and content inventories."""

from __future__ import annotations

lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption
lazy import rebrew.formats.ne_analysis as ne_analysis
lazy from rebrew.cli import (
    EXIT_MISMATCH,
    console,
    error_exit,
    json_print,
    require_config,
    resolve_binary_arg,
)
lazy from rebrew.config import DEFAULT_CONTENT_WINDOW
lazy from rebrew.formats.ne_analysis import (
    NeImage,
    comparison_content,
    relocation_census,
    score_region,
)
lazy from rebrew.formats.ne_loader import NeParseError
lazy from rebrew.utils import TerminalTable, byte_size, parse_int_literal, same_byte_count

app = typer.Typer(
    help="Compare NE file/segment bytes and report separate content overlap.",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary ne-compare build/HOLIDAY.EXE --json\n\n"
        "  rebrew binary ne-compare rebuilt.EXE --original reference.EXE --window 32\n\n"
        "  rebrew binary ne-compare build/GAME.EXE --range 18:0x5841:64\n\n"
        "Content overlap is not source recovery; exit status follows complete file equality."
    ),
)


def compare_images(
    original: Path,
    rebuilt: Path,
    window: int = 32,
    *,
    ranges: list[tuple[int, int, int]] | None = None,
) -> dict[str, Any]:
    """Inventory both layouts, exact agreement, fixups and overlapping content."""
    a, b = NeImage(original), NeImage(rebuilt)
    windows = ne_analysis.WindowIndex(b.data, window)
    regions = []
    for segment, offset, size in ranges or ():
        if not 1 <= segment <= a.seg_count or offset < 0 or size < 1:
            raise ValueError(
                "range requires an existing one-based segment, nonnegative offset and positive size"
            )
        record = a.segment_records[segment - 1]
        if not record.on_disk or record.is_iterated or offset + size > record.length:
            raise ValueError(
                f"range {segment}:{offset:#x}:{size} exceeds plain stored segment bytes"
            )
        start = record.file_offset + offset
        regions.append(
            {
                "segment": segment,
                "offset": offset,
                **score_region(a.data[start : start + size], windows),
            }
        )
    covered, total, segments = comparison_content(a, b, window, windows=windows)
    budget = {i: (length, count) for i, length, count in segments}
    rows = []
    for i in range(max(a.seg_count, b.seg_count)):
        left = a.segments[i] if i < a.seg_count else None
        right = b.segments[i] if i < b.seg_count else None
        rows.append(
            {
                "segment": i + 1,
                "original": left,
                "rebuilt": right,
                "exact": left is not None
                and right is not None
                and a.seg_bytes(i) == b.seg_bytes(i),
                "content_bytes": budget.get(i, (0, 0))[1],
            }
        )
    inventories = []
    for ne in (a, b):
        atypes, rtypes = relocation_census(ne)
        inventories.append(
            {
                "binary": str(ne.path),
                "module": ne.module,
                "alignment": ne.align,
                "address_types": dict(atypes),
                "relocation_types": dict(rtypes),
            }
        )
    identical = a.data == b.data
    same_offset_bytes = len(a.data) if identical else same_byte_count(a.data, b.data)
    return {
        "original": inventories[0],
        "rebuilt": inventories[1],
        "identical": identical,
        "same_offset_bytes": same_offset_bytes,
        "original_bytes": total,
        "rebuilt_bytes": len(b.data),
        "window": window,
        "content_bytes": covered,
        "segments": rows,
        "trailing_content": {"bytes": budget[-1][0], "content_bytes": budget[-1][1]},
        **({"regions": regions} if ranges else {}),
    }


@app.callback(invoke_without_command=True)
def main(
    rebuilt: Path = typer.Argument(..., help="Rebuilt NE executable"),
    original: Path | None = typer.Option(
        None, "--original", help="Reference (default: configured target)"
    ),
    window: int | None = typer.Option(
        None,
        min=1,
        help="Minimum full content window (default: the target's content_window; 32 with --original)",
    ),
    regions: list[str] | None = typer.Option(
        None, "--range", help="Reference SEG:OFFSET:SIZE (one-based segment; repeatable)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Compare without updating stored verdicts."""
    reference = resolve_binary_arg(original, target=target, json_mode=json_output)
    if window is None:
        window = (
            DEFAULT_CONTENT_WINDOW
            if original is not None
            else require_config(target=target, json_mode=json_output).content_window
        )
    try:
        ranges = []
        for value in regions or ():
            parts = value.split(":")
            if len(parts) != 3:
                raise ValueError(f"invalid range {value!r}, expected SEG:OFFSET:SIZE")
            segment, offset, size = map(parse_int_literal, parts)
            ranges.append((segment, offset, size))
        report = compare_images(reference, rebuilt, window, ranges=ranges)
    except (OSError, ValueError, NeParseError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        console.print(
            "The files are identical." if report["identical"] else "The files are different."
        )
        console.print(
            f"Same offset: {report['same_offset_bytes']:,} of {report['original_bytes']:,} bytes"
        )
        console.print(
            f"Content overlap: {report['content_bytes']:,} of {report['original_bytes']:,} bytes (window {window})"
        )
        table = TerminalTable()
        table.add_column("Segment", justify="right")
        table.add_column("Identical")
        table.add_column("Content overlap", justify="right")
        for row in report["segments"]:
            table.add_row(
                str(row["segment"]),
                "yes" if row["exact"] else "no",
                byte_size(row["content_bytes"]),
            )
        if table.row_count:
            console.print(table)
        for region in report.get("regions", ()):
            console.print(
                f"{region['segment']}:{region['offset']:#x}: "
                f"{region['matched']:,} of {region['windows']:,} windows, "
                f"{byte_size(region['covered'])} covered"
                + (
                    ""
                    if region["verbatim_at"] is None
                    else f", all bytes at {region['verbatim_at']:#x}"
                )
            )
    if not report["identical"]:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
