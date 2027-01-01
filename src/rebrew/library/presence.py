"""Find one COFF object's functions in a reference binary.

An ``/INCLUDE`` list can be import-correct and still force archive members the
reference does not carry; guild-rebrew's d3dx8 list did exactly that for 13 of 15
members, adding ~190 KB of code the target never had. The existing tools answer
adjacent questions only: ``library match`` searches a library for bytes taken
from the binary, and signature scans have nothing to key on for an unreferenced
member. This command searches the binary for each symbol body of an object,
masking that object's relocation slots, and reports where the body sits.

A match is evidence that the reference contains those bytes, not that the linker
selected this member: identical bodies and masked wrappers can overlap.
"""

from __future__ import annotations

lazy import bisect
lazy import math
lazy from fractions import Fraction
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption
lazy from rebrew.cli import (
    console,
    error_exit,
    json_print,
    option_default,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    require_non_negative,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.formats.coff import load_coff
lazy from rebrew.library.gen_flirt_pat import parse_coff_obj
lazy from rebrew.source.c_rename import c_name_from_symbol


def _require_presence_ratio(min_ratio: float) -> Fraction:
    """Exact decimal threshold for presence, or raise on a non-finite / out-of-range value.

    ``--min-ratio nan`` / ``inf`` used to reach ``Fraction(str(...))`` and crash
    the command; a negative ratio made every match with enough fixed bytes
    read present (``matched * den >= negative * total``).
    """
    if isinstance(min_ratio, bool) or not isinstance(min_ratio, (int, float)):
        raise ValueError("min_ratio must be a finite number in [0, 1]")
    try:
        if not math.isfinite(min_ratio):
            raise ValueError("min_ratio must be a finite number in [0, 1]")
    except OverflowError as exc:
        raise ValueError("min_ratio must be a finite number in [0, 1]") from exc
    value = float(min_ratio)
    if not 0.0 <= value <= 1.0:
        raise ValueError("min_ratio must be a finite number in [0, 1]")
    return Fraction(str(value))


def _require_presence_fixed(min_fixed: int) -> int:
    """Non-negative fixed-byte floor, or raise.

    ``--min-fixed -1`` used to disable the absolute floor: every ratio-passing
    body then read present.
    """
    if isinstance(min_fixed, bool) or not isinstance(min_fixed, int) or min_fixed < 0:
        raise ValueError("min_fixed must be a non-negative int")
    return min_fixed


#: Minimum reloc-free anchor used to find a body inside the image.
ANCHOR_BYTES = 24
#: Anchor widths tried when relocations leave no window of ``ANCHOR_BYTES``.
_NARROW_ANCHORS = (16, 12, 8)
#: A body counts as present at this fraction of its non-relocation bytes.
PRESENT_RATIO = 0.85
#: Absolute floor for that fraction, so tiny bodies cannot pass on luck.
PRESENT_MIN_FIXED = 48

#: Cap one big-int XOR chunk so a huge body never materializes one giant int
#: (mirrors ``status.compare_file_bytes``).
_COMPARE_CHUNK = 4 * 1024 * 1024

app = typer.Typer(
    help="Report which functions of a COFF object are in the reference binary.",
    rich_markup_mode="rich",
    no_args_is_help=True,
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew library presence --object member.obj\n\n"
        "  rebrew library presence --object member.obj --json\n\n"
        "  rebrew library presence --object member.obj --offset 20 --limit 10 --json"
    ),
)


def _body_reloc_slots(body: bytes, relocs: set[int]) -> list[int]:
    """Reloc offsets that fall inside *body*; shared by anchor and locate."""
    body_len = len(body)
    return [i for i in relocs if 0 <= i < body_len]


def _anchor(body: bytes, reloc_slots: list[int]) -> tuple[int, bytes] | None:
    """First reloc-free window of *body*, narrower where relocations leave no wide one.

    *reloc_slots* are the in-body reloc offsets (see :func:`_body_reloc_slots`);
    sorted once so each window is a bisect, not ``width`` set probes. None means
    the body cannot be searched for, which is no evidence of absence.
    """
    body_len = len(body)
    widest = min(ANCHOR_BYTES, body_len)
    ordered = sorted(reloc_slots)
    ordered_len = len(ordered)
    for width in (widest, *(w for w in _NARROW_ANCHORS if w < widest)):
        # Mostly-zero windows match padding everywhere.
        max_zeros = min(10, width // 2)
        for start in range(0, body_len - width + 1, 4 if width == widest else 1):
            i = bisect.bisect_left(ordered, start)
            if i < ordered_len and ordered[i] < start + width:
                continue
            window = body[start : start + width]
            if window.count(0) >= max_zeros:
                continue
            return start, window
    return None


def locate_body(
    text: bytes,
    body: bytes,
    relocs: set[int],
    min_fixed: int = PRESENT_MIN_FIXED,
    *,
    reloc_slots: list[int] | None = None,
) -> dict[str, Any] | None:
    """Best masked match of *body* in *text*: located offset and fixed-byte ratio."""
    min_fixed = _require_presence_fixed(min_fixed)
    # Reloc slots inside *body* once: every window hit used to re-filter the
    # full reloc set, which paid O(|relocs|) per candidate on large objects.
    slots = reloc_slots if reloc_slots is not None else _body_reloc_slots(body, relocs)
    body_len = len(body)
    text_len = len(text)
    total = body_len - len(slots)
    if total < min_fixed or body_len < 8:
        return None
    anchor = _anchor(body, slots)
    if anchor is None:
        return None
    start, window = anchor
    best: dict[str, Any] | None = None
    text_mv = memoryview(text)
    # Build a reloc mask once (0xFF at reloc slots, 0x00 at fixed bytes) so
    # ``(ref ^ body) | mask`` turns every reloc slot non-zero in C instead of
    # subtracting reloc matches in a Python loop per anchor hit.
    if body_len <= _COMPARE_CHUNK:
        body_int = int.from_bytes(body, "little")
        if slots:
            mask_buf = bytearray(body_len)
            for i in slots:
                mask_buf[i] = 0xFF
            reloc_mask = int.from_bytes(mask_buf, "little")
        else:
            reloc_mask = 0
        pos = text.find(window)
        while pos >= 0:
            base = pos - start
            if base >= 0 and base + body_len <= text_len:
                # A byte matches where the XOR of the two bodies is zero:
                # big-int XOR plus bytes.count run over whole words in C
                # instead of one Python comparison per byte per anchor hit
                # (same lane as status.compare_file_bytes).
                xor = int.from_bytes(text_mv[base : base + body_len], "little") ^ body_int
                if reloc_mask:
                    xor |= reloc_mask
                same = xor.to_bytes(body_len, "little").count(0)
                if best is None or same > best["fixed_matched"]:
                    best = {
                        "offset": base,
                        "fixed_matched": same,
                        "fixed_total": total,
                        # Floored in integers, not round(): 84996/100000 rounds
                        # to 0.85 and reads present in the report while the
                        # exact-count classify below reads it absent. Flooring
                        # the display ratio keeps both readings on one side of
                        # the threshold (the no-counts lane of classify compares
                        # this stored value, strictly above the threshold).
                        "ratio": (same * 10_000 // total) / 10_000,
                    }
                    if same == total:
                        break
            pos = text.find(window, pos + 1)
        return best

    # Chunked path so a huge body never materializes one giant int.
    mask_buf = bytearray(body_len)
    for i in slots:
        mask_buf[i] = 0xFF
    chunks = [
        (
            off,
            end,
            end - off,
            int.from_bytes(body[off:end], "little"),
            int.from_bytes(mask_buf[off:end], "little") if slots else 0,
        )
        for off in range(0, body_len, _COMPARE_CHUNK)
        for end in (min(off + _COMPARE_CHUNK, body_len),)
    ]
    pos = text.find(window)
    while pos >= 0:
        base = pos - start
        if base >= 0 and base + body_len <= text_len:
            same = 0
            for off, end, chunk_len, body_chunk, mask_chunk in chunks:
                xor = int.from_bytes(text_mv[base + off : base + end], "little") ^ body_chunk
                if mask_chunk:
                    xor |= mask_chunk
                same += xor.to_bytes(chunk_len, "little").count(0)
            if best is None or same > best["fixed_matched"]:
                best = {
                    "offset": base,
                    "fixed_matched": same,
                    "fixed_total": total,
                    "ratio": (same * 10_000 // total) / 10_000,
                }
                if same == total:
                    break
        pos = text.find(window, pos + 1)
    return best


def classify(
    best: dict[str, Any] | None,
    tested: bool,
    min_ratio: float = PRESENT_RATIO,
    min_fixed: int = PRESENT_MIN_FIXED,
) -> str:
    """Present, absent or unknown for one body.

    ``tested`` is false when the body has too few fixed bytes or no anchor to search for;
    a searched body with no candidate at all counts as absent.
    """
    ratio = _require_presence_ratio(min_ratio)
    min_fixed = _require_presence_fixed(min_fixed)
    if not tested:
        return "unknown"
    if best is None:
        return "absent"
    # Decide on the exact counts, not the ratio rounded to 4dp for the
    # report: 84996/100000 rounds to 0.85 and read "present" while below
    # the 0.85 threshold it displays.
    fixed_total = best.get("fixed_total")
    fixed_matched = best["fixed_matched"]
    if isinstance(fixed_total, int) and fixed_total > 0:
        # Exact integer cross-multiplication against the decimal threshold
        # the caller typed (0.85 -> 17/20): a float ``a / b >= 0.85`` can
        # round a just-below share up to the threshold at large counts.
        # Cross-multiply in integers against the threshold's exact decimal
        # value: float division can round a just-below share up to
        # float(0.85) at huge denominators.
        present = (
            fixed_matched >= min_fixed
            and fixed_matched * ratio.denominator >= ratio.numerator * fixed_total
        )
        clearly_absent = fixed_matched * 2 < fixed_total
    else:
        # No exact counts: ``ratio`` is the 4dp-rounded stored value, which
        # can read exactly at the threshold from just below it. Only a
        # strictly-above reading proves present; at-threshold stays unknown.
        threshold = float(ratio)
        present = best["ratio"] > threshold and fixed_matched >= min_fixed
        clearly_absent = best["ratio"] < 0.5
    if present:
        return "present"
    if clearly_absent:
        return "absent"
    return "unknown"


def _text_symbol_offsets(
    loaded: tuple[Any, list[Any], list[str]],
) -> tuple[int, dict[str, int]]:
    """``(code size, {C-name: offset})`` from an already-loaded COFF object.

    Code sections go by their characteristics, as in ``parse_coff_obj``: an
    object converted from Borland OMF names its code section ``_TEXT``.

    Same shape as :func:`rebrew.data.layout.obj_text_symbol_offsets`, derived
    from the LIEF parse ``audit_object`` already paid for so the presence
    path does not reopen and re-parse the same bytes.
    """
    from rebrew.utils import try_parse_int

    coff, symbols, names = loaded
    text_size = 0
    text_indices: set[int] = set()
    for idx, sec in enumerate(coff.sections):
        if not sec.characteristics & 0x20:  # IMAGE_SCN_CNT_CODE
            continue
        # try_parse_int, not int(): a non-integral LIEF size (12.9)
        # truncating to 12 invents an extent nobody wrote.
        raw_size = try_parse_int(getattr(sec, "sizeof_raw_data", None))
        vsize = try_parse_int(getattr(sec, "virtual_size", None))
        if raw_size is None or vsize is None:
            continue
        text_size += max(raw_size, vsize)
        text_indices.add(idx)
    offsets: dict[str, int] = {}
    if not text_indices:
        return 0, offsets
    for sym, sym_name in zip(symbols, names, strict=True):
        if sym.section_idx <= 0 or not sym_name:
            continue
        bare = sym_name.lstrip("_")
        if not bare or bare.startswith((".", "@")):
            continue
        if sym.section_idx - 1 in text_indices:
            value = try_parse_int(getattr(sym, "value", None))
            if value is not None:
                offsets[c_name_from_symbol(sym_name)] = value
    return text_size, offsets


def audit_object(
    text: bytes,
    text_va: int,
    object_path: Path,
    *,
    min_ratio: float = PRESENT_RATIO,
    min_fixed: int = PRESENT_MIN_FIXED,
) -> list[dict[str, Any]]:
    """Per-symbol presence rows for one object, sorted by verdict then VA."""
    _require_presence_ratio(min_ratio)
    min_fixed = _require_presence_fixed(min_fixed)
    rows: list[dict[str, Any]] = []
    try:
        raw = object_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot parse {object_path}: {exc}") from exc
    loaded = load_coff(raw)
    if loaded is None:
        raise ValueError(f"cannot parse {object_path}: failed to parse COFF object")
    try:
        symbols = parse_coff_obj(raw, loaded=loaded)
        text_size, offsets = _text_symbol_offsets(loaded)
    except ValueError as exc:
        raise ValueError(f"cannot parse {object_path}: {exc}") from exc
    for function in symbols:
        symbol, body, relocs = function.name, function.code, function.relocations
        if not body:
            continue
        # Share the in-body reloc list with locate_body so the search does
        # not rebuild it after this gate already paid for the filter.
        slots = _body_reloc_slots(body, relocs)
        fixed_total = len(body) - len(slots)
        tested = fixed_total >= min_fixed and len(body) >= 8 and _anchor(body, slots) is not None
        best = locate_body(text, body, relocs, min_fixed, reloc_slots=slots) if tested else None
        verdict = classify(best, tested, min_ratio, min_fixed)
        rows.append(
            {
                "symbol": symbol,
                "object_offset": offsets.get(symbol) or offsets.get(symbol.lstrip("_")) or 0,
                "object_text_size": text_size,
                "size": len(body),
                "verdict": verdict,
                "va": f"0x{text_va + best['offset']:x}" if best else None,
                "ratio": best["ratio"] if best else None,
                "fixed_matched": best["fixed_matched"] if best else 0,
                "fixed_total": best["fixed_total"] if best else fixed_total,
            }
        )
    order = {"present": 0, "unknown": 1, "absent": 2}
    rows.sort(key=lambda r: (order[r["verdict"]], r["va"] or "0xffffffff"))
    return rows


@app.callback(invoke_without_command=True)
def main(
    object_path: Path = typer.Option(
        ..., "--object", exists=True, dir_okay=False, help="COFF object to look for"
    ),
    binary: Path | None = typer.Option(
        None, "--binary", help="Image to search (default: the target's reference binary)"
    ),
    min_ratio: float = typer.Option(
        PRESENT_RATIO, "--min-ratio", help="Fixed-byte ratio a body needs to count as present"
    ),
    min_fixed: int = typer.Option(
        PRESENT_MIN_FIXED, "--min-fixed", help="Minimum fixed bytes a body must have to be tested"
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum symbols to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many symbols before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Report where each of *object_path*'s function bodies appear in the image."""
    selected = select_output_fields(
        fields,
        (
            "symbol",
            "object_offset",
            "object_text_size",
            "size",
            "verdict",
            "va",
            "ratio",
            "fixed_matched",
            "fixed_total",
        ),
        json_mode=json_output,
    )
    cfg = require_config(target=target, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    min_fixed = require_non_negative(
        option_default(min_fixed, PRESENT_MIN_FIXED), "--min-fixed", json_mode=json_output
    )
    try:
        _require_presence_ratio(min_ratio)
    except ValueError as exc:
        error_exit(f"--min-ratio: {exc}", json_mode=json_output, kind="usage")
    image_path = binary or Path(cfg.target_binary)
    if not image_path.is_absolute():
        image_path = Path(cfg.root) / image_path
    if not image_path.exists():
        error_exit(f"{image_path} not found", json_mode=json_output)
    try:
        binary_info = load_binary(image_path)
    except (OSError, ValueError) as exc:
        error_exit(f"cannot read {image_path}: {exc}", json_mode=json_output)
    section = binary_info.sections.get(".text")
    if section is None:
        error_exit(f"{image_path} has no .text section", json_mode=json_output)
    text = binary_info.data[section.file_offset : section.file_offset + section.raw_size]
    try:
        rows = audit_object(text, section.va, object_path, min_ratio=min_ratio, min_fixed=min_fixed)
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    counts = dict.fromkeys(("present", "absent", "unknown"), 0)
    for row in rows:
        verdict = row["verdict"]
        if verdict in counts:
            counts[verdict] += 1
    total = len(rows)
    paged = rows[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    if json_output:
        json_print(
            {
                "object": str(object_path),
                "counts": counts,
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "symbols": (
                    [{key: row[key] for key in selected} for row in paged] if selected else paged
                ),
            }
        )
        return
    console.print(
        f"{untrusted_ident(object_path.name)}: {counts['present']} present, {counts['absent']} absent, "
        f"{counts['unknown']} unknown"
    )
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    for row in paged:
        detail = untrusted_ident(row["symbol"])
        if row["va"]:
            detail += f"  {row['va']}  {row['fixed_matched']}/{row['fixed_total']}"
        console.print(f"  {row['verdict']:8} {detail}")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
