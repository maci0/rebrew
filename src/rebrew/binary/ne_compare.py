"""Compare physical NE bytes independently of relocation and content inventories."""

import threading
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
    resolve_binary_arg,
)
lazy import rebrew.formats.ne_analysis as ne_analysis
lazy from rebrew.config import DEFAULT_CONTENT_WINDOW
lazy from rebrew.formats.ne_analysis import (
    NeImage,
    comparison_content,
    relocation_census,
    score_region,
)
lazy from rebrew.formats.ne_loader import NeParseError
lazy from rebrew.utils import parse_int_literal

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


_NP_CHECKED = False
_NP_MOD: Any = None
#: Guards the (_NP_CHECKED, _NP_MOD) pair: publishing the flag before the
#: module would leave a peer on the pure-Python path for the process life,
#: so the probe and both assignments are one section (mirrors
#: ``binary.fingerprints``).
_NP_PROBE_LOCK = threading.Lock()
_MATCH_CHUNK = 16 * 1024 * 1024


def _count_matching_bytes(left: bytes, right: bytes) -> int:
    """Count positions where *left* and *right* hold the same byte."""
    global _NP_CHECKED, _NP_MOD
    n = min(len(left), len(right))
    if n == 0:
        return 0
    if left is right:
        return n
    if n < 512:
        return sum(x == y for x, y in zip(left, right, strict=False))
    with _NP_PROBE_LOCK:
        if not _NP_CHECKED:
            try:
                import numpy as np

                _NP_MOD = np
            except ImportError:
                _NP_MOD = None
            _NP_CHECKED = True
    if _NP_MOD is not None:
        np = _NP_MOD
        total = 0
        for offset in range(0, n, _MATCH_CHUNK):
            chunk = min(_MATCH_CHUNK, n - offset)
            a_arr = np.frombuffer(left, dtype=np.uint8, count=chunk, offset=offset)
            b_arr = np.frombuffer(right, dtype=np.uint8, count=chunk, offset=offset)
            total += int(np.count_nonzero(a_arr == b_arr))
        return total
    # No numpy: big-int XOR runs in C words, ~6x the Python per-byte loop
    # at 1 MiB (measured), and chunked so a 256 MiB image never materializes
    # one giant int + bytes copy. Same trick as status.compare_file_bytes.
    total = 0
    for offset in range(0, n, _MATCH_CHUNK):
        chunk = min(_MATCH_CHUNK, n - offset)
        xor = int.from_bytes(left[offset : offset + chunk], "little") ^ int.from_bytes(
            right[offset : offset + chunk], "little"
        )
        total += xor.to_bytes(chunk, "little").count(0)
    return total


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
    same_offset_bytes = _count_matching_bytes(a.data, b.data)
    return {
        "original": inventories[0],
        "rebuilt": inventories[1],
        "identical": a.data == b.data,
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
        console.print(f"File identical: {report['identical']}")
        console.print(
            f"Same offset: {report['same_offset_bytes']:,}/{report['original_bytes']:,} bytes"
        )
        console.print(
            f"Content overlap: {report['content_bytes']:,}/{report['original_bytes']:,} bytes (window {window})"
        )
        for row in report["segments"]:
            console.print(
                f"Segment {row['segment']}: exact={row['exact']}, content={row['content_bytes']:,}B"
            )
        for region in report.get("regions", ()):
            console.print(
                f"{region['segment']}:{region['offset']:#x}: "
                f"{region['matched']}/{region['windows']} windows, {region['covered']} covered bytes, "
                f"verbatim offset {region['verbatim_at']}"
            )
    if not report["identical"]:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
