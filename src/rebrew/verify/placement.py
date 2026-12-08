"""Compare the built image's .data symbol addresses with the data metadata.

Read the linked image's .data base and the object symbol tables in link order.
Compare addresses for symbols present in both the build and the selected
module's data metadata. Differences can indicate changes in object order or
in a translation unit's layout.

Usage:
    rebrew build check-data-placement [--data-metadata rebrew-data.toml] [--json]
"""

from __future__ import annotations

lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    BUILT_IMAGE_HELP,
    EXIT_MISMATCH,
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    require_config,
    require_non_negative,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.data.layout import built_data_va
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.metadata.storage import metadata_store

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Compare .data symbol VAs against the metadata\n"
    "  rebrew build check-data-placement\n\n"
    "  # Score candidate size shifts after this VA\n"
    "  rebrew build check-data-placement --cut 0x100273e0\n\n"
    "  # Machine-readable result\n"
    "  rebrew build check-data-placement --target win16 --json\n\n"
    "  # JSON rows limited to symbol and delta\n"
    "  rebrew build check-data-placement --json --fields symbol,delta\n"
)


_MEAN_DELTA_MAX = float.fromhex("0x1.fffffffffffffp+1023")


def data_shift_scores(
    reference: bytes, built: bytes, *, step: int, shifts: int
) -> list[dict[str, int]]:
    """Matching bytes after each candidate shift of *built* against *reference*.

    A size edit moves every byte after its cut. Score each shift on the tail
    and let the caller decide whether shift 0 already wins.
    """
    if step < 1:
        raise ValueError("step must be positive")
    width = len(reference)
    scores: list[dict[str, int]] = []
    if width >= 256 and len(built) >= 256:
        import numpy as np

        ref_arr = np.frombuffer(reference, dtype=np.uint8)
        built_arr = np.frombuffer(built, dtype=np.uint8)
        for delta in range(-shifts * step, shifts * step + 1, step):
            if delta < 0:
                ref = ref_arr[-delta:]
                cand = built_arr[: max(0, width + delta)]
            else:
                ref = ref_arr[: max(0, width - delta)]
                cand = built_arr[delta : delta + len(ref)]
            limit = min(len(ref), len(cand))
            matches = int(np.count_nonzero(ref[:limit] == cand[:limit])) if limit > 0 else 0
            scores.append({"shift": delta, "matches": matches})
        return scores
    for delta in range(-shifts * step, shifts * step + 1, step):
        if delta < 0:
            ref_b = reference[-delta:]
            cand_b = built[: width + delta]
        else:
            ref_b = reference[: width - delta]
            cand_b = built[delta : delta + len(ref_b)]
        limit = min(len(ref_b), len(cand_b))
        scores.append({"shift": delta, "matches": sum(ref_b[i] == cand_b[i] for i in range(limit))})
    return scores


app = typer.Typer(
    help="Compare .data symbol VAs of the current build against the data metadata.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    data_metadata: Path | None = typer.Option(
        None,
        "--data-metadata",
        help="Data metadata file (default: configured metadata directory/rebrew-data.toml)",
    ),
    built: Path | None = typer.Option(
        None,
        "--built",
        help=BUILT_IMAGE_HELP,
    ),
    limit: int = typer.Option(15, "--limit", help="Max misplaced symbols to print (0 = none)"),
    offset: int = typer.Option(
        0, "--offset", help="Skip this many misplaced symbols before listing"
    ),
    cut: str | None = typer.Option(
        None, "--cut", help="VA of a .data cut. Score size shifts of the bytes after it"
    ),
    shift_step: int = typer.Option(8, "--shift-step", help="Bytes between candidate size shifts"),
    shifts: int = typer.Option(4, "--shifts", help="Candidate shifts to try on each side of zero"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    fields: str | None = typer.Option(
        None,
        "--fields",
        help="Comma-separated JSON row fields for misplaced_list",
    ),
    target: str | None = TargetOption,
) -> None:
    """Compare .data symbol VAs from an existing build with the metadata."""
    selected_fields = select_output_fields(
        fields, ("symbol", "expected", "actual", "delta"), json_mode=json_output
    )
    limit = require_non_negative(option_default(limit, 15), "--limit", json_mode=json_output)
    offset = require_non_negative(option_default(offset, 0), "--offset", json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    root = Path(cfg.root)
    data_metadata = option_default(data_metadata, None)
    if data_metadata is None:
        metadata = Path(cfg.metadata_dir) / "rebrew-data.toml"
    else:
        metadata = data_metadata if data_metadata.is_absolute() else root / data_metadata
    if not metadata_store(metadata).exists():
        error_exit(f"data metadata not found: {metadata}", json_mode=json_output)
    built = option_default(built, None)
    if built is None:
        # The ACTIVE target's build output — one project serves several
        # binaries and each keeps its own build/<target> file.
        # `build check-text-placement` resolves the same default the same
        # way.
        built = Path("build") / cfg.target_name
    dll = built if built.is_absolute() else root / built
    if not dll.exists():
        error_exit(
            f"{dll} not found — build the project first (or pass --built <path>)",
            json_mode=json_output,
        )
    from rebrew.data.layout import data_symbols, link_objects, obj_data_symbol_offsets

    data_va = built_data_va(dll)
    expected = data_symbols(metadata, module=getattr(cfg, "module", None))

    here: dict[str, int] = {}
    tot = 0
    # Per-object drift tallies:
    # which linked object contributes how many misplaced .data symbols and
    # how far off the whole object sits — one drifted TU shifts everything
    # after it by the same delta.
    per_object: dict[str, dict[str, int]] = {}
    try:
        # The linked image may live in a CMake binary directory other than
        # ``build/`` (the guild project builds into build-goldtl-audit).  Read
        # objects from the tree that produced it, otherwise the inventory comes
        # back empty and the check reports nothing.
        from rebrew.data.layout import link_objects_in

        if (dll.parent / "CMakeFiles").is_dir():
            objects = link_objects_in(dll.parent)
        else:
            objects = link_objects(root)
        for obj in objects:
            dsize, syms = obj_data_symbol_offsets(obj)
            obj_stats = per_object.setdefault(
                str(obj), {"symbols": 0, "misplaced": 0, "delta_sum": 0}
            )
            for sym, off in syms.items():
                va = data_va + tot + off
                here.setdefault(sym, va)
                if sym in expected:
                    obj_stats["symbols"] += 1
                    if va != expected[sym]:
                        obj_stats["misplaced"] += 1
                        obj_stats["delta_sum"] += va - expected[sym]
            tot += dsize
    except (RuntimeError, OSError) as exc:
        error_exit(f"cannot inventory build objects: {exc}", json_mode=json_output)

    good = bad = 0
    bads: list[tuple[str, int, int]] = []
    for sym, addr in here.items():
        if sym in expected:
            if addr == expected[sym]:
                good += 1
            else:
                bad += 1
                bads.append((sym, expected[sym], addr))
    bads.sort(key=lambda t: -abs(t[1] - t[2]))

    shift_report = _shift_report(cfg, dll, cut, shift_step, shifts, json_output)

    # Only objects with at least one misplaced symbol, worst delta first.
    def _mean_delta(delta_sum: int, misplaced: int) -> float:
        # Two decimals: round() with no digits returns an int and banks
        # rounds, so a mean byte delta of 1/2 read as 0 and the sort put
        # the drifted object last. Divide in integers first: a hand-edited
        # metadata VA past float range (0x + 400 hex digits) makes
        # ``delta_sum / misplaced`` OverflowError, aborting the report; the
        # floored hundredth below saturates at float max for such a drift.
        try:
            return round(delta_sum / misplaced, 2)
        except OverflowError:
            return -_MEAN_DELTA_MAX if delta_sum < 0 else _MEAN_DELTA_MAX

    drifted: list[dict[str, Any]] = sorted(
        (
            {
                "object": obj,
                **stats,
                "mean_delta": _mean_delta(stats["delta_sum"], stats["misplaced"]),
            }
            for obj, stats in per_object.items()
            if stats["misplaced"]
        ),
        key=lambda s: -abs(s["mean_delta"]),
    )

    placed = bads[offset:]
    shown = placed[:limit]
    truncated = len(placed) > limit

    if json_output:

        def _row(s: str, e: int, a: int) -> dict[str, Any]:
            full = {"symbol": s, "expected": f"0x{e:x}", "actual": f"0x{a:x}", "delta": a - e}
            if not selected_fields:
                return full
            return {key: full[key] for key in selected_fields}

        json_print(
            {
                "symbols": len(here),
                "matched": good + bad,
                "correct": good,
                "misplaced": bad,
                "misplaced_list": [_row(s, e, a) for s, e, a in shown],
                "offset": offset,
                "limit": limit,
                "truncated": truncated,
                "per_object": drifted,
                "shift": shift_report,
            }
        )
    else:
        console.print(
            f"symbols: {len(here)}  toml-matched: {good + bad}  correct-VA: {good}  misplaced: {bad}"
        )
        for sym, exp, act in shown:
            console.print(
                f"  {untrusted_ident(sym):32} exp {exp:#010x}  our {act:#010x}  d {act - exp:+#x}"
            )
        if shift_report is not None:
            best = shift_report["best_shift"]
            verdict = (
                "size edit can only lose" if best == 0 else f"tail matches best at shift {best:+d}"
            )
            console.print(f"  shift veto at {shift_report['cut']}: {verdict}")
            for row in shift_report["scores"]:
                mark = "  <-- current" if row["shift"] == 0 else ""
                console.print(f"    shift {row['shift']:+d}  {row['matches']} matches{mark}")
        if drifted:
            console.print("  [dim]placement drift by object:[/dim]")
            for stats in drifted[:limit]:
                console.print(
                    f"    {untrusted_ident(Path(stats['object']).name):32} "
                    f"{stats['misplaced']}/{stats['symbols']} misplaced  "
                    f"mean delta {stats['mean_delta']:+.2f}B"
                )
    if bad:
        raise typer.Exit(code=EXIT_MISMATCH)


def _shift_report(
    cfg: Any, dll: Path, cut: str | None, step: int, shifts: int, json_output: bool
) -> dict[str, Any] | None:
    """Score the `.data` tail after *cut*. None when the caller did not ask."""
    if cut is None:
        return None
    from rebrew.cli import parse_va

    step = require_non_negative(option_default(step, 8), "--shift-step", json_mode=json_output)
    shifts = require_non_negative(option_default(shifts, 4), "--shifts", json_mode=json_output)
    if step < 1 or shifts < 1:
        error_exit("--shift-step and --shifts must be positive", json_mode=json_output)
    cut_va = parse_va(cut, json_mode=json_output)
    ref = load_binary(Path(cfg.target_binary))
    built = load_binary(dll)
    ref_data = ref.sections.get(".data")
    built_data = built.sections.get(".data")
    if ref_data is None or built_data is None:
        error_exit("reference or build has no .data section", json_mode=json_output)
    if not ref_data.va <= cut_va < ref_data.va + ref_data.raw_size:
        error_exit(f"--cut {cut} is outside the reference .data section", json_mode=json_output)
    ref_off = ref_data.file_offset + (cut_va - ref_data.va)
    built_off = built_data.file_offset + (cut_va - ref_data.va)
    ref_tail = ref.data[ref_off : ref_data.file_offset + ref_data.raw_size]
    built_tail = built.data[built_off : built_data.file_offset + built_data.raw_size]
    scores = data_shift_scores(ref_tail, built_tail, step=step, shifts=shifts)
    best = max(scores, key=lambda row: (row["matches"], -abs(row["shift"])))
    return {"cut": hex(cut_va), "best_shift": best["shift"], "scores": scores}


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
