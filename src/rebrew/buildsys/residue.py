"""residue.py — how far is the build from byte identity, after postlink.

When a layout package is present, apply its postlink fixers in memory
before comparing each section with the reference. With no package, warn
and compare the unpatched image. In ``.text``, assign differences to spans
beginning at unmatched functions and report leftover bytes separately.
Section totals still expose differences outside ``.text``.

Resolve the layout package, binary paths and image base from project config.
"""

from __future__ import annotations

lazy import json
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy import numpy as np
lazy from rich.cells import cell_len

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
)
from rebrew.errors import RebrewError
lazy from rebrew.formats.pe_headers import pe_layout
lazy from rebrew.utils import (
    atomic_write_text,
    floor_pct,
    read_json_text,
    truncate_text,
    try_parse_int,
    untrusted_ident,
)

#: Width of the function-name column in the residue table.
_NAME_COLUMN = 40


class ResidueError(RebrewError, ValueError):
    """Raised when an input image is not a PE that residue can measure."""


def _name_column(name: str) -> str:
    """*name* truncated and padded to :data:`_NAME_COLUMN` terminal columns.

    ``f"{name:40s}"`` counts code points, but a terminal lays out CJK,
    emoji, and combining marks in two or zero columns, so a Japanese symbol
    name pushed every figure to its right out of alignment.  Truncation uses
    the same unit as the padding: cutting by code points would let a long CJK
    name overflow the column instead of fitting it.  Widths do not add up across
    a join (a trailing zero-width joiner takes the first padding space into its
    cluster), so the padding is measured on the padded text.
    """
    out = name
    while cell_len(out) > _NAME_COLUMN:
        # Trim by grapheme, not code point: dropping one code point at a
        # time can end the column mid-cluster: a trailing ZWJ or a lone
        # emoji base whose width cell_len still counts as the full cluster.
        out = truncate_text(out, len(out) - 1)
    while cell_len(out) < _NAME_COLUMN:
        out += " "
    return out


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Measure residue against the baseline\n"
    "  rebrew build residue build/game.exe\n\n"
    "  # Record today's bytes as baseline\n"
    "  rebrew build residue build/game.exe --new-baseline baseline.json\n\n"
    "  # Compare against a file\n"
    "  rebrew build residue build/game.exe --baseline old.json --json\n"
)

app = typer.Typer(
    help="Compare input and postlink image bytes with the reference.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def _sections(raw: bytes) -> dict[str, tuple[int, int, int, int]]:
    """name -> (va, vsize, raw_ptr, raw_size), extents clipped to *raw*.

    Geometry comes from :func:`rebrew.formats.pe_headers.pe_layout`, which bounds every
    read against the buffer; a section whose raw extent runs past the end of
    the image keeps the part that is present, so the caller's byte comparison
    stays in bounds.  A section with no bytes in the file (BSS) is dropped.
    """
    layout = pe_layout(raw)
    if layout is None:
        raise ResidueError(f"not a PE image: no MZ/PE header in {len(raw)} bytes")
    out: dict[str, tuple[int, int, int, int]] = {}
    for section in layout.sections:
        end = min(section.pointer_to_raw_data + section.size_of_raw_data, len(raw))
        if end <= section.pointer_to_raw_data:
            continue
        out[section.name] = (
            section.virtual_address,
            section.virtual_size,
            section.pointer_to_raw_data,
            end - section.pointer_to_raw_data,
        )
    return out


def _section_diffs(
    built: bytes,
    reference: bytes,
    sp: dict[str, tuple[int, int, int, int]],
    sr: dict[str, tuple[int, int, int, int]],
) -> dict[str, dict[str, Any]]:
    """Compare overlapping section contents and report each side’s raw extent."""
    sections: dict[str, dict[str, Any]] = {}
    for name in sorted(set(sr) | set(sp)):
        if name not in sr or name not in sp:
            sections[name] = {"status": "missing-on-one-side"}
            continue
        _, _, pr_r, rs_r = sr[name]
        _, _, pr_p, rs_p = sp[name]
        # Clip to bytes both buffers actually hold: a negative span would
        # wrap ``count`` to the buffer tail, and a span past either end
        # would raise. ``_sections`` clips, but this stays safe standalone.
        span = max(
            0,
            min(rs_r, rs_p, len(reference) - pr_r, len(built) - pr_p),
        )
        ref_arr = np.frombuffer(reference, dtype=np.uint8, count=span, offset=max(pr_r, 0))
        built_arr = np.frombuffer(built, dtype=np.uint8, count=span, offset=max(pr_p, 0))
        diff = int(np.count_nonzero(ref_arr != built_arr))
        sections[name] = {"ref_raw": rs_r, "built_raw": rs_p, "differing": diff, "span": span}

    return sections


def residue_report(
    built: bytes, reference: bytes, bad: list[tuple[int, int, str]], image_base: int
) -> dict[str, Any]:
    """Section diffs plus per-function attribution of remaining .text bytes.

    Both images must carry a ``.text`` section; a missing one means there is
    nothing to attribute, so this raises :class:`ResidueError` rather than
    reporting a zero residue for an image that was never compared.
    """
    sr, sp = _sections(reference), _sections(built)
    for label, table in (("reference", sr), ("built", sp)):
        if ".text" not in table:
            raise ResidueError(f"{label} image has no .text section")
    # The bound is the section's *raw* size, not its virtual size: the indices
    # below read from ``pointer_to_raw_data``, and a virtual tail larger than
    # ``SizeOfRawData`` (a BSS-style .text) would otherwise compare the next
    # section's file bytes and inflate text_differing and text_percent.
    t_rva, t_vs, t_ptr, t_rs = sr[".text"]
    _p_rva, p_vs, p_ptr, p_rs = sp[".text"]
    n = max(
        0,
        min(t_vs, p_vs, t_rs, p_rs, len(reference) - t_ptr, len(built) - p_ptr),
    )
    if n == 0:
        raise ResidueError(".text has no comparable file bytes in one of the images")
    ref_text = np.frombuffer(reference, dtype=np.uint8, count=n, offset=t_ptr)
    built_text = np.frombuffer(built, dtype=np.uint8, count=n, offset=p_ptr)
    diffs = np.flatnonzero(ref_text != built_text)

    # Extend each span to the next unmatched start so bytes after its body,
    # such as a trailing jump table, can contribute to the attribution.
    # Drop negative offsets/sizes: a hostile or corrupt cache row with
    # lo=-1 sorts first and steals every diff below the first real start;
    # lo+(-size) invents an inverted extent that attributes nothing and
    # leaves those bytes "outside". Clamp survivors to the compared span:
    # an extent starting at or past ``n`` owns no diff, and clamping keeps
    # a hostile lo/size past int64 from overflowing the searchsorted
    # lanes below (``np.fromiter(..., dtype=np.int64)`` raises on it)
    # without moving any diff -- every clamped start still sorts after
    # every in-span start, and a clamped end still covers the tail.
    # Sort key is lo only (stable): a full tuple sort would reorder
    # same-start duplicates by name and change which row owns the extent.
    ordered = sorted(
        (
            (min(lo, n), min(size, n), name)
            for lo, size, name in bad
            if type(lo) is int and type(size) is int and lo >= 0 and size >= 0
        ),
        key=lambda row: row[0],
    )
    extents: list[tuple[int, int, str]] = []
    for idx, (lo, size, name) in enumerate(ordered):
        if extents and lo == extents[-1][0]:
            continue  # duplicate rows share a start; the first one owns it
        # ``ordered`` is sorted by lo, so the next distinct start is the
        # extent end (bisect_right on ``starts`` resolves to the same row,
        # skipping all same-lo duplicates).
        nxt = idx + 1
        while nxt < len(ordered) and ordered[nxt][0] == lo:
            nxt += 1
        end = ordered[nxt][0] if nxt < len(ordered) else lo + size
        extents.append((lo, end, name))

    # ``diffs`` is ascending, so each extent's share is two vectorized bisections.
    counts: dict[str, int] = {}
    first: dict[str, int] = {}
    if extents and diffs.size:
        los_arr = np.fromiter((lo for lo, _, _ in extents), dtype=np.int64, count=len(extents))
        ends_arr = np.fromiter((end for _, end, _ in extents), dtype=np.int64, count=len(extents))
        lefts = np.searchsorted(diffs, los_arr, side="left")
        rights = np.searchsorted(diffs, ends_arr, side="left")
        for idx, (_lo, _end, name) in enumerate(extents):
            left = int(lefts[idx])
            right = int(rights[idx])
            if right > left:
                counts[name] = counts.get(name, 0) + (right - left)
                first.setdefault(name, int(diffs[left]))
    outside = int(diffs.size) - sum(counts.values())
    # ``outside > 0``: a negative remainder (hostile overlapping *bad* rows
    # double-counting) must not IndexError on ``diffs[len(diffs)]`` below or
    # invent an outside row that over-accounts the text.
    if outside > 0:
        # Extents tile [first start, last end), so residue outside them is
        # either before the first function or after the last one.
        if extents and int(np.searchsorted(diffs, extents[0][0], side="left")) == 0:
            after = int(np.searchsorted(diffs, extents[-1][1], side="left"))
            # Guard the empty-after case the same way: overlapping attribution
            # can leave outside > 0 with no diff past the last end.
            first_outside = int(diffs[0]) if after >= int(diffs.size) else int(diffs[after])
        else:
            first_outside = int(diffs[0])
        counts["<outside the non-matching functions>"] = outside
        first["<outside the non-matching functions>"] = first_outside
    funcs = [
        {"name": name, "bytes": count, "first_diff_va": hex(first[name] + t_rva + image_base)}
        for name, count in sorted(counts.items(), key=lambda kv: -kv[1])
    ]
    return {
        "text_differing": len(diffs),
        "text_size": n,
        # Floored like every progress figure: round-to-nearest reads a
        # 19999/20000 .text (one byte still differing) as 100.0%.
        "text_percent": floor_pct(len(diffs), n, 2),
        "inside_nonmatching": len(diffs) - outside,
        "outside": outside,
        "nonmatching_count": len(bad),
        "sections": _section_diffs(built, reference, sp, sr),
        "functions": funcs,
    }


def _nonmatching_from_cache(cfg: Any, image_base: int, text_rva: int) -> list[tuple[int, int, str]]:
    """(text-relative offset, size, name) for every non-byte-matched function."""
    from rebrew.verify.cache import cache_identity_matches, load_verify_cache_raw

    raw = load_verify_cache_raw(cfg)
    if not isinstance(raw, dict) or not cache_identity_matches(raw, cfg):
        return []

    entries = raw.get("entries") or raw.get("functions")
    if not isinstance(entries, dict):
        return []

    out = []
    for entry in entries.values():
        if not isinstance(entry, dict):
            continue
        status = entry.get("status")
        delta = try_parse_int(entry.get("delta") or 0) or 0
        passed = entry.get("passed", False)
        if not passed or delta > 0 or status in ("STUB", "SIZE_MISMATCH"):
            va = try_parse_int(entry.get("va", "0"))
            if va is None:
                continue
            # Size: ``try_parse_int(-8) or 0`` keeps -8, and a negative
            # text-relative offset (VA below image_base+text_rva) sorts
            # first in residue_report and steals .text attribution.
            size = try_parse_int(entry.get("size") or 0)
            if size is None or size < 0:
                continue
            offset = va - image_base - text_rva
            if offset < 0:
                continue
            out.append((offset, size, entry.get("name", "?")))
    return out


def _is_int(value: Any) -> bool:
    """True for a JSON integer (``bool`` is an ``int`` subclass but not one)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _load_baseline(path: Path) -> tuple[int | None, dict[str, int], str | None]:
    """Read text residue, per-function counts and measurement stage from a saved report.

    The file is user-supplied, so anything but the report's own shape raises
    :class:`ResidueError` naming *path* and the offending field: unreadable or
    invalid JSON, a top level that is not an object, a non-integer
    ``text_differing``, a ``functions`` that is not an array, or a row without
    a string ``name`` and an integer ``bytes``.
    """

    try:
        old = json.loads(read_json_text(path))
    except (OSError, ValueError) as exc:
        raise ResidueError(f"cannot read baseline {path}: {exc}") from exc
    if not isinstance(old, dict):
        raise ResidueError(f"baseline {path} must be a JSON object, got {type(old).__name__}")
    text_differing = old.get("text_differing")
    if text_differing is not None and not _is_int(text_differing):
        raise ResidueError(f"baseline {path}: text_differing must be an integer")
    rows = old.get("functions", [])
    if not isinstance(rows, list):
        raise ResidueError(f"baseline {path}: functions must be an array")
    functions: dict[str, int] = {}
    for n, row in enumerate(rows):
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("name"), str)
            or not _is_int(row.get("bytes"))
        ):
            raise ResidueError(
                f"baseline {path}: functions[{n}] must be an object with a string "
                "name and integer bytes"
            )
        functions[row["name"]] = row["bytes"]
    stage = old.get("stage")
    if "stage" in old and stage not in ("input", "postlink"):
        raise ResidueError(f"baseline {path}: stage must be input or postlink")
    return text_differing, functions, stage


def layout_map_gate_note(cover: tuple[int, int, int, int]) -> str | None:
    """Return a warning for insufficient or unmeasured layout-map coverage.

    *cover* is ``(operands_ok, operands_total, calls_ok, calls_total)``.
    A zero total means no map entries were available. Return ``None`` for
    a nonempty map whose combined coverage meets the threshold.
    """
    from rebrew.buildsys.postlink import MIN_LAYOUT_MAP_COVERAGE

    op_ok, op_tot, call_ok, call_tot = cover
    map_total = op_tot + call_tot
    if map_total == 0:
        return (
            "WARNING: layout package has no .text layout-map entries; "
            "position alignment was not measured"
        )
    ok = op_ok + call_ok
    # Exact integer gate, matching postlink.check_text_alignment: a float
    # share a hair below the floor must not round up to passing.
    if ok * MIN_LAYOUT_MAP_COVERAGE.denominator >= MIN_LAYOUT_MAP_COVERAGE.numerator * map_total:
        return None
    # Floored to 2dp like other progress figures, not ``:.2f`` nearest.
    coverage_pct = floor_pct(ok, map_total, 2)
    return (
        f"WARNING: layout-map coverage {coverage_pct:.2f}% below gate; "
        "fixers rewrite by fixed offset — output is intermediate, not runnable."
    )


@app.callback(invoke_without_command=True)
def main(
    built: str = typer.Argument(
        None,
        help="Built image to measure (default: build/<target>)",
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        help="Baseline JSON file: also print per-function deltas vs it",
        metavar="<path>",
    ),
    new_baseline: str | None = typer.Option(
        None,
        "--new-baseline",
        help="Write this run's report as JSON to PATH (adopt as baseline)",
        metavar="<path>",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Measure input and postlink byte differences against the reference image."""

    cfg = require_config(target=target, json_mode=json_output)
    built_path = Path(built) if built else Path(cfg.root) / "build" / cfg.target_name
    if not built_path.is_file():
        error_exit(f"Built image not found: {built_path}", json_mode=json_output)
    # Read before anything runs or --new-baseline writes, so a bad file fails
    # first and the same path names the previous report.
    old_text: int | None = None
    old_stage = None
    old_map: dict[str, int] = {}
    if baseline:
        try:
            old_text, old_map, old_stage = _load_baseline(Path(baseline))
        except ResidueError as exc:
            error_exit(str(exc), json_mode=json_output)

    from rebrew.buildsys.layout_meta import load_package
    from rebrew.buildsys.postlink import (
        FIXER_ORDER,
        FIXERS,
        binary_info_from_bytes,
        map_coverage,
    )
    from rebrew.formats.binary_loader import load_binary

    layout_dir = Path(cfg.root) / "layout" / cfg.target_name
    meta = None
    if layout_dir.is_dir():
        try:
            meta = load_package(layout_dir)
        except (OSError, ValueError) as exc:
            # Without the package every fixer is skipped, so the residue would
            # be measured on the unpatched image.
            error_exit(f"cannot load layout package {layout_dir}: {exc}", json_mode=json_output)
    else:
        console.print(
            f"WARNING: no layout package at {untrusted_ident(layout_dir)}; postlink fixers skipped "
            "(run 'rebrew build layout')"
        )
    info_b = load_binary(built_path)
    try:
        # No package: alignment was not measured. ``(0, 0, 0, 0)`` routes to
        # the unmeasured note; a fabricated ``(1, 1, 1, 1)`` would pass the
        # gate silently on zero evidence.
        cover = map_coverage(bytes(info_b.data), meta, info_b) if meta else (0, 0, 0, 0)
    except ValueError as exc:
        console.print(f"WARNING: layout-map coverage unavailable: {untrusted_ident(exc)}")
    else:
        note = layout_map_gate_note(cover)
        if note:
            console.print(note)
    original = bytes(info_b.data)
    patched = bytearray(original)
    fixers = []
    if meta is not None:
        # Same geometry-reuse rule as postlink.run_fixers: re-parse only
        # when the previous fixer changed the buffer; ``before`` is the
        # re-parse input, materialized once.
        geometry_current = False
        for name in FIXER_ORDER:
            before = bytes(patched)
            # A failed re-parse must not silently reuse stale geometry: the
            # residue figure would then measure a patch at pre-rewrite
            # offsets. Name it on this fixer's row (and the console line)
            # so the verdict says it decides nothing about the current layout.
            stale_geometry = False
            if not geometry_current:
                try:
                    info_b = binary_info_from_bytes(before, built_path)
                    geometry_current = True
                except ValueError:
                    stale_geometry = True
            try:
                report = FIXERS[name](patched, meta, info_b)
            except ValueError as exc:
                # A part-fixed image is neither the link nor the postlink output.
                error_exit(f"postlink fixer {name} failed: {exc}", json_mode=json_output)
            if stale_geometry:
                report.messages.append(
                    "patched bytes did not re-parse; fixer ran on stale pre-rewrite "
                    "geometry -- result decides nothing about the current layout"
                )
            report.changed = before != patched
            geometry_current = geometry_current and not report.changed
            result = report.as_dict()
            changed_sections = {}
            if report.changed:
                after = bytes(patched)
                changes = _section_diffs(after, before, _sections(after), _sections(before))
                changed_sections = {
                    section: row
                    for section, row in changes.items()
                    if row.get("status") or row["differing"] or row["ref_raw"] != row["built_raw"]
                }
            result["section_changes"] = changed_sections
            fixers.append(result)
            sections_note = ", ".join(untrusted_ident(sec) for sec in changed_sections)
            console.print(
                f"{name:11s} changed={report.changed} {report.stats}"
                + (f" sections={sections_note}" if sections_note else "")
            )

    reference = Path(cfg.target_binary).read_bytes()
    image_base = getattr(cfg, "image_base", 0)
    try:
        sr = _sections(reference)
        if ".text" not in sr:
            raise ResidueError("reference image has no .text section")
        bad = _nonmatching_from_cache(cfg, image_base, sr[".text"][0])
        stage = "postlink" if meta is not None else "input"
        final = bytes(patched) if meta is not None else original
        summary = residue_report(final, reference, bad, image_base)
        measurements: dict[str, dict[str, Any]] = {
            stage: {"whole_file_equal": final == reference, "sections": summary["sections"]}
        }
        if meta is not None:
            measurements["input"] = {
                "whole_file_equal": original == reference,
                "sections": _section_diffs(original, reference, _sections(original), sr),
            }
        summary.update(stage=stage, measurements=measurements, fixers=fixers)
    except ResidueError as exc:
        error_exit(str(exc), json_mode=json_output)

    if old_stage is not None and old_stage != stage:
        error_exit(
            f"baseline measures {old_stage}, but this run measures {stage}",
            json_mode=json_output,
        )
    if new_baseline:
        atomic_write_text(Path(new_baseline), json.dumps(summary, indent=2), encoding="utf-8")
        console.print(f"baseline written ({untrusted_ident(new_baseline)})")
    if baseline:
        new_map = {f["name"]: f["bytes"] for f in summary["functions"]}
        delta_rows: list[dict[str, Any]] = [
            {
                "name": name,
                "before": old_map.get(name, 0),
                "after": new_map.get(name, 0),
                "delta": new_map.get(name, 0) - old_map.get(name, 0),
            }
            for name in sorted(set(old_map) | set(new_map))
            if old_map.get(name, 0) != new_map.get(name, 0)
        ]
        summary["delta_vs_baseline"] = {
            "baseline_stage": old_stage,
            "text_before": old_text,
            "text_after": summary["text_differing"],
            "text_delta": summary["text_differing"] - (old_text or 0),
            "functions": delta_rows,
        }

    if json_output:
        json_print(summary)
        return
    for label in ("input", "postlink"):
        if label in measurements:
            equal = measurements[label]["whole_file_equal"]
            console.print(f"{label} whole file: {'equal' if equal else 'different'}")
    console.print(
        f".text differing {summary['text_differing']:#x} of {summary['text_size']:#x} "
        f"({summary['text_percent']:.2f}%)"
    )
    for sec, s in summary["sections"].items():
        if s.get("status") == "missing-on-one-side":
            console.print(f"{untrusted_ident(sec):9s} MISSING on one side")
        else:
            input_section = measurements["input"]["sections"].get(sec, {})
            before = input_section.get("differing")
            change = f" (input {before:#x})" if stage == "postlink" and before is not None else ""
            console.print(
                f"{untrusted_ident(sec):9s} raw {s['ref_raw']:#7x}/{s['built_raw']:#7x}  "
                f"differing {s['differing']:#7x}{change}"
            )
    console.print(f"\n{'function':40s} {'bytes':>6s} {'1st diff':>10s}")
    for f in summary["functions"]:
        if f["bytes"] > 8 or f["name"].startswith("<"):
            console.print(
                f"{_name_column(untrusted_ident(f['name']))} {f['bytes']:6d} {f['first_diff_va']:>10s}"
            )
    if "delta_vs_baseline" in summary:
        d: dict[str, Any] = summary["delta_vs_baseline"]
        if old_stage is None:
            console.print("Legacy baseline: measurement stage unknown")
        console.print(f"\n.text {d['text_before']} -> {d['text_after']} ({d['text_delta']:+d})")
        for row in d["functions"]:
            console.print(
                f"  {_name_column(untrusted_ident(row['name']))} {row['before']:6d} -> "
                f"{row['after']:6d} ({row['delta']:+d})"
            )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
