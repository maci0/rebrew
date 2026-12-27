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
lazy from operator import itemgetter
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy import numpy as np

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
    TerminalTable,
    atomic_write_text,
    byte_size,
    counted,
    error_text,
    floor_pct,
    is_json_int,
    read_json_text,
    try_parse_int,
    untrusted_ident,
)


class ResidueError(RebrewError, ValueError):
    """Raised when an input image is not a PE that residue can measure."""


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Compare with the reference\n"
    "  rebrew build residue build/game.exe\n\n"
    "  # Save the counts as a baseline\n"
    "  rebrew build residue build/game.exe --new-baseline baseline.json\n\n"
    "  # Also print what changed since the baseline\n"
    "  rebrew build residue build/game.exe --baseline baseline.json --json\n"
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
        raise ResidueError(f"not a PE image: no MZ/PE header in {len(raw):,} B")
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
    *,
    precomputed_text: tuple[int, int] | None = None,
) -> dict[str, dict[str, Any]]:
    """Compare overlapping section contents and report each side’s raw extent."""
    sections: dict[str, dict[str, Any]] = {}
    ref_len = len(reference)
    built_len = len(built)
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
            min(rs_r, rs_p, ref_len - pr_r, built_len - pr_p),
        )
        if span == 0:
            diff = 0
        elif name == ".text" and precomputed_text is not None and span >= precomputed_text[0]:
            pre_n, pre_diff = precomputed_text
            if span == pre_n:
                diff = pre_diff
            else:
                tail = span - pre_n
                r_off = max(pr_r, 0) + pre_n
                p_off = max(pr_p, 0) + pre_n
                ref_arr = np.frombuffer(reference, dtype=np.uint8, count=tail, offset=r_off)
                built_arr = np.frombuffer(built, dtype=np.uint8, count=tail, offset=p_off)
                diff = pre_diff + int(np.count_nonzero(ref_arr != built_arr))
        else:
            ref_arr = np.frombuffer(reference, dtype=np.uint8, count=span, offset=max(pr_r, 0))
            built_arr = np.frombuffer(built, dtype=np.uint8, count=span, offset=max(pr_p, 0))
            diff = int(np.count_nonzero(ref_arr != built_arr))
        sections[name] = {"ref_raw": rs_r, "built_raw": rs_p, "differing": diff, "span": span}

    return sections


def _residue_report_with_sections(
    built: bytes,
    reference: bytes,
    bad: list[tuple[int, int, str]],
    image_base: int,
    sr: dict[str, tuple[int, int, int, int]],
    sp: dict[str, tuple[int, int, int, int]],
) -> dict[str, Any]:
    """Core of :func:`residue_report` reusing pre-parsed PE section tables."""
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
    # lanes below (``np.array(..., dtype=np.int64)`` raises on it)
    # without moving any diff -- every clamped start still sorts after
    # every in-span start, and a clamped end still covers the tail.
    # Sort key is lo only (stable): a full tuple sort would reorder
    # same-start duplicates by name and change which row owns the extent.
    diff_count = int(diffs.size)
    counts: dict[str, int] = {}
    first: dict[str, int] = {}
    outside = diff_count

    if diff_count:
        filtered = [
            (min(n, lo), min(n, size), name)
            for lo, size, name in bad
            if type(lo) is int and type(size) is int and lo >= 0 and size >= 0
        ]
        filtered.sort(key=itemgetter(0))
        starts: list[int] = []
        names: list[str] = []
        starts_append = starts.append
        names_append = names.append
        last_lo = -1
        last_size = 0
        for lo, size, name in filtered:
            if lo == last_lo:
                continue  # duplicate rows share a start; the first one owns it
            starts_append(lo)
            names_append(name)
            last_lo = lo
            last_size = size

        if starts:
            # Extents tile [starts[0], last_lo + last_size), so one searchsorted
            # yields every extent's [left, right) plus the boundary positions
            # needed for outside attribution.
            starts_append(last_lo + last_size)
            bounds = np.searchsorted(diffs, np.array(starts, dtype=np.int64), side="left")
            deltas = bounds[1:] - bounds[:-1]
            nz = np.flatnonzero(deltas)
            inside = 0
            if nz.size:
                first_diffs = diffs[bounds[nz]].tolist()
                nz_deltas = deltas[nz].tolist()
                for idx, delta, first_diff in zip(nz.tolist(), nz_deltas, first_diffs, strict=True):
                    name = names[idx]
                    counts[name] = counts.get(name, 0) + delta
                    if name not in first:
                        first[name] = first_diff
                    inside += delta
            outside = diff_count - inside
            if outside > 0:
                if int(bounds[0]) == 0:
                    after = int(bounds[-1])
                    first_outside = int(diffs[0]) if after >= diff_count else int(diffs[after])
                else:
                    first_outside = int(diffs[0])
                counts["<outside the non-matching functions>"] = outside
                first["<outside the non-matching functions>"] = first_outside
        else:
            counts["<outside the non-matching functions>"] = outside
            first["<outside the non-matching functions>"] = int(diffs[0])

    base_va = t_rva + image_base
    funcs = [
        {"name": name, "bytes": count, "first_diff_va": hex(first[name] + base_va)}
        for name, count in sorted(counts.items(), key=itemgetter(1), reverse=True)
    ]
    return {
        "text_differing": diff_count,
        "text_size": n,
        # Floored like every progress figure: round-to-nearest reads a
        # 19999/20000 .text (one byte still differing) as 100.0%.
        "text_percent": floor_pct(diff_count, n, 2),
        "inside_nonmatching": diff_count - outside,
        "outside": outside,
        "nonmatching_count": len(bad),
        "sections": _section_diffs(built, reference, sp, sr, precomputed_text=(n, diff_count)),
        "functions": funcs,
    }


def residue_report(
    built: bytes, reference: bytes, bad: list[tuple[int, int, str]], image_base: int
) -> dict[str, Any]:
    """Section diffs plus per-function attribution of remaining .text bytes.

    Both images must carry a ``.text`` section; a missing one means there is
    nothing to attribute, so this raises :class:`ResidueError` rather than
    reporting a zero residue for an image that was never compared.
    """
    return _residue_report_with_sections(
        built, reference, bad, image_base, _sections(reference), _sections(built)
    )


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
    if text_differing is not None and not is_json_int(text_differing):
        raise ResidueError(f"baseline {path}: text_differing must be an integer")
    rows = old.get("functions", [])
    if not isinstance(rows, list):
        raise ResidueError(f"baseline {path}: functions must be an array")
    functions: dict[str, int] = {}
    for n, row in enumerate(rows):
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("name"), str)
            or not is_json_int(row.get("bytes"))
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
            "the layout package has no .text layout-map entries, so the positions were not compared"
        )
    ok = op_ok + call_ok
    # Exact integer gate, matching postlink.check_text_alignment: a float
    # share a hair below the floor must not round up to passing.
    if ok * MIN_LAYOUT_MAP_COVERAGE.denominator >= MIN_LAYOUT_MAP_COVERAGE.numerator * map_total:
        return None
    # Floored to 2dp like other progress figures, not ``:.2f`` nearest.
    coverage_pct = floor_pct(ok, map_total, 2)
    return (
        f"layout-map coverage {coverage_pct:.2f}% is too low; "
        "fixers rewrite by fixed offset, so the output is intermediate and does not run"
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
        report_detail,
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
            f"[yellow]warning:[/yellow] no layout package at {untrusted_ident(layout_dir)}, so no "
            "post-link fix ran. 'rebrew build layout' writes one."
        )
    info_b = load_binary(built_path)
    original = info_b.data if type(info_b.data) is bytes else bytes(info_b.data)
    try:
        # No package: alignment was not measured. ``(0, 0, 0, 0)`` routes to
        # the unmeasured note; a fabricated ``(1, 1, 1, 1)`` would pass the
        # gate silently on zero evidence.
        cover = map_coverage(original, meta, info_b) if meta else (0, 0, 0, 0)
    except ValueError as exc:
        console.print(
            f"[yellow]warning:[/yellow] layout-map coverage not measured: {error_text(untrusted_ident(exc))}"
        )
    else:
        note = layout_map_gate_note(cover) if meta else None
        if note:
            console.print(f"[yellow]warning:[/yellow] {note}")
    patched = bytearray(original)
    before = original
    before_secs: dict[str, tuple[int, int, int, int]] | None = None
    orig_secs: dict[str, tuple[int, int, int, int]] | None = None
    fixers = []
    if meta is not None:
        # Same geometry-reuse rule as postlink.run_fixers: re-parse only
        # when the previous fixer changed the buffer; ``before`` tracks the
        # current bytes snapshot and is only re-materialized on change.
        geometry_current = False
        for name in FIXER_ORDER:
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
                    "geometry, so its result says nothing about the current layout"
                )
            report.changed = before != patched
            geometry_current = geometry_current and not report.changed
            result = report.as_dict()
            changed_sections = {}
            if report.changed:
                after = bytes(patched)
                if before_secs is None:
                    before_secs = _sections(before)
                    if before is original:
                        orig_secs = before_secs
                after_secs = _sections(after)
                changes = _section_diffs(after, before, after_secs, before_secs)
                changed_sections = {
                    section: row
                    for section, row in changes.items()
                    if row.get("status") or row["differing"] or row["ref_raw"] != row["built_raw"]
                }
                before = after
                before_secs = after_secs
            result["section_changes"] = changed_sections
            fixers.append(result)
            sections_note = ", ".join(untrusted_ident(sec) for sec in changed_sections)
            console.print(
                f"{name}: {'changed' if report.changed else 'no change'}{report_detail(report)}"
                + (f" in {sections_note}" if sections_note else "")
            )

    reference = Path(cfg.target_binary).read_bytes()
    image_base = getattr(cfg, "image_base", 0)
    try:
        sr = _sections(reference)
        if ".text" not in sr:
            raise ResidueError("reference image has no .text section")
        bad = _nonmatching_from_cache(cfg, image_base, sr[".text"][0])
        stage = "postlink" if meta is not None else "input"
        final = before if meta is not None else original
        sp = before_secs if (meta is not None and before_secs is not None) else _sections(final)
        summary = _residue_report_with_sections(final, reference, bad, image_base, sr, sp)
        final_equal = final == reference
        measurements: dict[str, dict[str, Any]] = {
            stage: {"whole_file_equal": final_equal, "sections": summary["sections"]}
        }
        if meta is not None:
            if final is original:
                measurements["input"] = {
                    "whole_file_equal": final_equal,
                    "sections": {k: dict(v) for k, v in summary["sections"].items()},
                }
            else:
                measurements["input"] = {
                    "whole_file_equal": original == reference,
                    "sections": _section_diffs(
                        original,
                        reference,
                        orig_secs if orig_secs is not None else _sections(original),
                        sr,
                    ),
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
        console.print(f"Wrote the baseline to {untrusted_ident(new_baseline)}")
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
    _print_residue(summary)


#: A function with this many differing bytes or fewer is counted, not listed.
_SMALL_RESIDUE = 8


def _print_residue(summary: dict[str, Any]) -> None:
    """The measured image against the reference: file, sections, functions, baseline."""
    measurements = summary["measurements"]
    fixed = summary["stage"] == "postlink"
    equal = measurements[summary["stage"]]["whole_file_equal"]
    after = " after the post-link fixes" if fixed else ""
    console.print(f"The two files are {'equal' if equal else 'different'}{after}")
    console.print(
        f".text: {summary['text_differing']:,} of {summary['text_size']:,} B differ "
        f"({summary['text_percent']:.2f}%)"
    )
    table = TerminalTable()
    table.add_column("Section", no_wrap=True)
    for title in ("Original", "Built", *(["Before fixes"] if fixed else []), "Differing"):
        table.add_column(title, justify="right", no_wrap=True)
    for name, row in summary["sections"].items():
        cells = [untrusted_ident(name)]
        if row.get("status") == "missing-on-one-side":
            cells += ["-", "-", *(["-"] if fixed else []), "in one file only"]
        else:
            cells += [byte_size(row["ref_raw"]), byte_size(row["built_raw"])]
            if fixed:
                before = measurements["input"]["sections"].get(name, {}).get("differing")
                cells.append("-" if before is None else byte_size(before))
            cells.append(byte_size(row["differing"]))
        table.add_row(*cells)
    console.print(table)
    listed = [
        f for f in summary["functions"] if f["bytes"] > _SMALL_RESIDUE or f["name"].startswith("<")
    ]
    if listed:
        functions = TerminalTable(title="Functions that differ")
        functions.add_column("First difference", no_wrap=True)
        functions.add_column("Differing", justify="right", no_wrap=True)
        functions.add_column("Function")
        for f in listed:
            functions.add_row(
                f"0x{int(f['first_diff_va'], 16):08x}",
                byte_size(f["bytes"]),
                untrusted_ident(f["name"]),
            )
        console.print(functions)
    if small := len(summary["functions"]) - len(listed):
        console.print(
            f"[dim]{counted(small, 'function')} with {_SMALL_RESIDUE} B or less: --json[/dim]"
        )
    if delta := summary.get("delta_vs_baseline"):
        _print_baseline_change(delta)


def _print_baseline_change(delta: dict[str, Any]) -> None:
    if delta["baseline_stage"] is None:
        console.print("The baseline does not say if it was measured before or after the fixes.")
    table = TerminalTable(title="Change since the baseline")
    table.add_column("Function")
    for title in ("Before", "Now", "Change"):
        table.add_column(title, justify="right", no_wrap=True)
    for row in delta["functions"]:
        table.add_row(
            untrusted_ident(row["name"]),
            byte_size(row["before"]),
            byte_size(row["after"]),
            f"{row['delta']:+,} B",
        )
    table.add_row(
        ".text",
        byte_size(delta["text_before"] or 0),
        byte_size(delta["text_after"]),
        f"{delta['text_delta']:+,} B",
    )
    console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
