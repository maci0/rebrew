"""Same-offset byte agreement between the reference and a build.

The reconstruction score is per-section same-position equality: aligned sections
in a PE keep the reference file offsets, so a byte that matches at the same file
offset is a byte whose placement and content are both right. `verify` reports
per-function and per-section verdicts; this reports the one number the layout work
optimizes, with the same breakdown.

The reference's own section windows define what is compared, so a shortened or
padded build never gains credit for bytes beyond the reference's sections.

Usage:

    rebrew binary score --built build/<target>
    rebrew binary score --built build/<target> --reference original.exe --json
"""

from __future__ import annotations

lazy from bisect import bisect_left
lazy from itertools import pairwise
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    BUILT_IMAGE_REQUIRED_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.utils import TerminalTable, byte_size, numpy_module, untrusted_ident

app = typer.Typer(
    help="Report same-offset byte agreement between the reference and a built image.",
    rich_markup_mode="rich",
    no_args_is_help=True,
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary score --built build/Europa1400Gold_TL.exe\n\n"
        "  rebrew binary score --built build/other.exe --json"
    ),
)

_COMPARED = (".text", ".rdata", ".data", ".data1", ".rsrc")

#: Windows at least this wide compare with NumPy; smaller ones use word-XOR
#: counts (same trick as ``status.collect.compare_file_bytes``). Importing
#: NumPy costs more than it saves below ~1 MiB.
_VECTOR_COMPARE_MIN_BYTES = 1 << 20

#: One vectorized or XOR span. Keeps boolean temporaries and big-int XOR
#: copies bounded per pass while a whole-image still amortizes setup.
_COMPARE_CHUNK_BYTES = 1 << 20


def _count_window_xor(
    reference: bytes, built: bytes, start: int, stop: int
) -> tuple[int, int, int]:
    """Same-offset counts over ``[start, stop)`` via chunked word-XOR / OR.

    ``same`` is the zero-count of ``ref XOR built``. Both-zero positions are
    the zero-count of ``ref OR built``, so informative matches are
    ``same - both_zero`` and informative compared bytes are the nonzero
    reference count. Chunking keeps the temporary ints bounded.
    """
    same = 0
    both_zero = 0
    informative_compared = 0
    for base in range(start, stop, _COMPARE_CHUNK_BYTES):
        chunk_end = min(base + _COMPARE_CHUNK_BYTES, stop)
        width = chunk_end - base
        ref_b = reference[base:chunk_end]
        bul_b = built[base:chunk_end]
        # Identical chunk (the common near-exact build): one C memcmp plus
        # one zero count, versus two big-int conversions and two
        # ``to_bytes`` zero scans. Counts are the same triple by definition:
        # every byte matches, informative matches are the nonzero bytes.
        if ref_b == bul_b:
            zeros = ref_b.count(0)
            same += width
            both_zero += zeros
            informative_compared += width - zeros
            continue
        ref_i = int.from_bytes(ref_b, "little")
        bul_i = int.from_bytes(bul_b, "little")
        same += (ref_i ^ bul_i).to_bytes(width, "little").count(0)
        both_zero += (ref_i | bul_i).to_bytes(width, "little").count(0)
        informative_compared += width - ref_b.count(0)
    return same, same - both_zero, informative_compared


def _count_window(reference: bytes, built: bytes, start: int, end: int) -> tuple[int, int, int]:
    """Same-offset (matches, informative matches, informative bytes) over ``[start, end)``.

    The range is clipped to the shorter buffer, so a window past the end of
    either image counts only the bytes both sides actually hold.

    A zero reference byte counts as a match only when the build is also zero;
    informative bytes are the reference's nonzero ones, which carry content.
    """
    stop = min(end, len(reference), len(built))
    start = max(start, 0)
    if stop <= start:
        return 0, 0, 0
    # Prefer NumPy lanes on wide windows; fall back to word-XOR when the
    # shared probe has no numpy so score still matches the scalar path
    # (same contract as ``ne_compare`` / fingerprints).
    np = None if stop - start < _VECTOR_COMPARE_MIN_BYTES else numpy_module()
    if np is None:
        return _count_window_xor(reference, built, start, stop)

    same = 0
    informative_same = 0
    informative_compared = 0
    for base in range(start, stop, _COMPARE_CHUNK_BYTES):
        chunk_end = min(base + _COMPARE_CHUNK_BYTES, stop)
        width = chunk_end - base
        ref = np.frombuffer(reference, dtype=np.uint8, count=width, offset=base)
        if reference[base:chunk_end] == built[base:chunk_end]:
            nz = int(np.count_nonzero(ref))
            same += width
            informative_same += nz
            informative_compared += nz
            continue
        bul = np.frombuffer(built, dtype=np.uint8, count=width, offset=base)
        # An equal pair is a match whether the reference byte is nonzero or
        # both sides are zero, so `same` is just the equal-byte count.
        equal = ref == bul
        informative = ref != 0
        same += int(np.count_nonzero(equal))
        informative_compared += int(np.count_nonzero(informative))
        # Reuse the `informative` buffer for the conjunction instead of
        # allocating a third full-width temporary per chunk.
        informative &= equal
        informative_same += int(np.count_nonzero(informative))
    return same, informative_same, informative_compared


def _ratio(same: int, compared: int) -> float:
    """``same / compared`` floored to 6dp, never up to 1.0 while imperfect.

    ``round(9999999 / 10000000, 6)`` is ``1.0``: a 10 MB image with one
    differing byte read as a perfect score. Flooring the scaled value
    keeps 1.0 for an exact ``same == compared`` only.
    """
    if compared <= 0:
        return 0.0
    if same >= compared:
        return 1.0
    if same <= 0:
        return 0.0
    return (same * 1_000_000 // compared) / 1_000_000


def _pct_text(same: int, compared: int) -> str:
    """Percent text floored to 2dp in integers, like :func:`_ratio`.

    ``f"{ratio:.2%}"`` rounds 999999/1000000 to ``100.00%`` beside text
    naming the one differing byte; floor the hundredths instead.
    """
    if compared <= 0 or same <= 0:
        return "0.00%"
    if same >= compared:
        return "100.00%"
    hundredths = same * 10_000 // compared
    return f"{hundredths // 100}.{hundredths % 100:02d}%"


def score(reference: bytes, built: bytes, reference_sections: dict[str, Any]) -> dict[str, Any]:
    """Same-offset matches overall and per reference section window."""
    # One whole-image pass serves both the per-section windows and the file
    # totals: the old code rescanned the compared sections plus the whole
    # file (up to 2x the image bytes), each pass re-counting the same bytes.
    # ``_count_window`` is additive over disjoint ranges, so section counts
    # are the sub-sums of the file pass split at each section boundary.
    windows: list[tuple[str, int, int]] = []
    for name in _COMPARED:
        section = reference_sections.get(name)
        if section is None:
            continue
        windows.append((name, section.file_offset, section.file_offset + section.raw_size))
    # Split points partition [0, len(reference)) at every clipped window edge
    # (and at len(built), where matched bytes stop and only missing-byte
    # informative counts accrue).
    file_stop = len(reference)
    built_len = len(built)
    edges = {0, file_stop}
    if 0 <= built_len <= file_stop:
        edges.add(built_len)
    for _, start, end in windows:
        edges.add(min(max(start, 0), file_stop))
        edges.add(min(max(end, 0), file_stop))
    ordered = sorted(edges)

    # Per-interval additive counts over [a, b): _count_window clips to the
    # shorter buffer, so intervals at/past len(built) contribute only the
    # missing tail, counted directly (nonzero reference bytes).
    interval_counts: list[tuple[int, int, int]] = []
    for a, b in pairwise(ordered):
        if a >= b:
            interval_counts.append((0, 0, 0))
            continue
        if a < built_len:
            same, info_same, info_comp = _count_window(reference, built, a, b)
            # _count_window clips stop to len(built); the missing tail of
            # this interval (beyond built, below reference) still counts as
            # informative-compared.
            tail_from = max(a, built_len)
            if tail_from < b:
                info_comp += (b - tail_from) - reference.count(0, tail_from, b)
            interval_counts.append((same, info_same, info_comp))
        else:
            interval_counts.append((0, 0, (b - a) - reference.count(0, a, b)))

    # Prefix sums over the ordered edges turn each window sum into two
    # index lookups instead of a scan over every interval: counts are
    # additive over disjoint ranges, and every clipped window edge is
    # itself an element of ``ordered``, so [lo, hi) aligns exactly.
    prefix_same = [0]
    prefix_info_same = [0]
    prefix_info_comp = [0]
    for s, i, c in interval_counts:
        prefix_same.append(prefix_same[-1] + s)
        prefix_info_same.append(prefix_info_same[-1] + i)
        prefix_info_comp.append(prefix_info_comp[-1] + c)

    def _sum_window(start: int, end: int) -> tuple[int, int, int, int]:
        lo = min(max(start, 0), file_stop)
        hi = min(max(end, 0), file_stop)
        if hi <= lo:
            return 0, 0, 0, 0
        # Aligned windows (every score() caller: edges were split at the
        # window bounds) resolve by bisect + prefix difference. A window
        # ending inside an interval keeps the original whole-interval
        # inclusion test, which the prefix form cannot express.
        lo_i = bisect_left(ordered, lo)
        hi_i = bisect_left(ordered, hi)
        if (
            lo_i < len(ordered)
            and ordered[lo_i] == lo
            and hi_i < len(ordered)
            and ordered[hi_i] == hi
        ):
            return (
                prefix_same[hi_i] - prefix_same[lo_i],
                prefix_info_same[hi_i] - prefix_info_same[lo_i],
                prefix_info_comp[hi_i] - prefix_info_comp[lo_i],
                hi - lo,
            )
        same = info_same = info_comp = 0
        for (a, b), (s, i, c) in zip(pairwise(ordered), interval_counts, strict=True):
            if a >= lo and b <= hi:
                same += s
                info_same += i
                info_comp += c
        return same, info_same, info_comp, hi - lo

    sections: dict[str, dict[str, int]] = {}
    total = 0
    compared = 0
    info_total = 0
    info_compared = 0
    for name, start, end in windows:
        same, informative_same, informative_compared, clipped = _sum_window(start, end)
        sections[name] = {
            "same": same,
            "compared": clipped,
            "informative_same": informative_same,
            "informative_compared": informative_compared,
        }
        total += same
        compared += clipped
        info_total += informative_same
        info_compared += informative_compared
    file_same, file_info_same, file_info_compared, file_compared = _sum_window(0, len(reference))
    return {
        "same": total,
        "compared": compared,
        "ratio": _ratio(total, compared),
        "sections": sections,
        "informative": {
            "same": info_total,
            "compared": info_compared,
            "ratio": _ratio(info_total, info_compared),
        },
        "file": {
            "same": file_same,
            "compared": file_compared,
            "ratio": _ratio(file_same, file_compared),
            "informative_same": file_info_same,
            "informative_compared": file_info_compared,
        },
    }


@app.callback(invoke_without_command=True)
def main(
    built: Path = typer.Option(
        ..., "--built", exists=True, dir_okay=False, help=BUILT_IMAGE_REQUIRED_HELP
    ),
    reference: Path | None = typer.Option(
        None, "--reference", help="Reference image (default: the target's binary)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Score *built* against the reference at the same file offsets."""
    cfg = require_config(target=target, json_mode=json_output)
    reference_path = reference or Path(cfg.target_binary)
    if not reference_path.is_absolute():
        reference_path = Path(cfg.root) / reference_path
    for path in (reference_path, built):
        if not path.exists():
            error_exit(f"{path} not found", json_mode=json_output)
    try:
        ref_info = load_binary(reference_path)
        built_info = load_binary(built)
    except (OSError, ValueError) as exc:
        error_exit(f"cannot read image: {exc}", json_mode=json_output)
    result = score(ref_info.data, built_info.data, ref_info.sections)
    if json_output:
        json_print({"reference": str(reference_path), "built": str(built), **result})
        return
    console.print(
        f"{result['same']:,} of {byte_size(result['compared'])} are the same at the same offset "
        f"({_pct_text(result['same'], result['compared'])})"
    )
    table = TerminalTable()
    table.add_column("Section")
    for label in ("Same", "Compared", "Share"):
        table.add_column(label, justify="right")
    for name, row in result["sections"].items():
        table.add_row(
            untrusted_ident(name),
            byte_size(row["same"]),
            byte_size(row["compared"]),
            _pct_text(row["same"], row["compared"]),
        )
    if table.row_count:
        console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
