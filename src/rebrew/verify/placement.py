"""Compare the built image's .data symbol addresses with the data metadata.

Read symbol addresses from the image's sibling link map. Without a map, add up
the image's objects in link order from its .data base. Compare addresses for
symbols present in both the build and the selected module's data metadata. Differences can indicate changes in object order or
in a translation unit's layout.

``--operands`` checks the matched functions instead: whether each data operand
reaches the target's variable in the link (:mod:`rebrew.verify.operand_report`).

Usage:
    rebrew build check-data-placement [--data-metadata rebrew-data.toml] [--json]
    rebrew build check-data-placement --operands [--built IMAGE] [--json]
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
    require_config,
    require_non_negative,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.data.layout import built_data_va, built_data_vas_from_map
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.metadata.storage import metadata_store
lazy from rebrew.present import address_table
lazy from rebrew.utils import counted, numpy_module
lazy from rebrew.verify.operand_report import operand_report

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Compare .data symbol VAs against the metadata\n"
    "  rebrew build check-data-placement\n\n"
    "  # Score candidate size shifts after this VA\n"
    "  rebrew build check-data-placement --cut 0x100273e0\n\n"
    "  rebrew build check-data-placement --target win16 --json\n\n"
    "  # Find matched code that reads other data in the link than in the target\n"
    "  rebrew build check-data-placement --operands --built build/game.exe\n\n"
    "  # JSON rows limited to symbol and delta\n"
    "  rebrew build check-data-placement --json --fields symbol,delta\n"
)


_MEAN_DELTA_MAX = float.fromhex("0x1.fffffffffffffp+1023")
#: Below this width, a Python/XOR walk beats NumPy setup; above it, prefer the
#: shared probe. Both lanes clamp oversize shifts with ``max(0, …)`` so a
#: ``delta`` past either buffer scores an empty prefix (not a Python negative
#: slice of the other side).
_SHIFT_SCORE_VECTOR = 256


def data_shift_scores(
    reference: bytes, built: bytes, *, step: int, shifts: int
) -> list[dict[str, int]]:
    """Matching bytes after each candidate shift of *built* against *reference*.

    A size edit moves every byte after its cut. Score each shift on the tail
    and let the caller decide whether shift 0 already wins. Raises
    :class:`ValueError` when *step* is not positive.

    Lane forms share the same window arithmetic: oversize positive or negative
    shifts clamp to an empty prefix (``max(0, width ± delta)``). NumPy runs
    only through :func:`rebrew.utils.numpy_module`, so tests can force the
    scalar/XOR path on a machine that has the wide one.
    """
    if step < 1:
        raise ValueError("step must be positive")
    width = len(reference)
    built_width = len(built)
    scores: list[dict[str, int]] = []
    np = (
        numpy_module()
        if width >= _SHIFT_SCORE_VECTOR and built_width >= _SHIFT_SCORE_VECTOR
        else None
    )
    if np is not None:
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
            cand_b = built[: max(0, width + delta)]
        else:
            ref_b = reference[: max(0, width - delta)]
            cand_b = built[delta : delta + len(ref_b)]
        limit = min(len(ref_b), len(cand_b))
        if limit == 0:
            matches = 0
        else:
            # Same word-XOR count as ``status.collect.compare_file_bytes``: one
            # Python loop over bytes is the slow path under 256 B.
            xor = int.from_bytes(ref_b[:limit], "little") ^ int.from_bytes(cand_b[:limit], "little")
            matches = xor.to_bytes(limit, "little").count(0)
        scores.append({"shift": delta, "matches": matches})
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
    operands: bool = typer.Option(
        False,
        "--operands",
        help="Check where matched functions reach data in the link. Excludes --cut and --fields.",
    ),
    limit: int = typer.Option(
        15, "--limit", help="Max misplaced symbols or operand findings to print (0 = none)"
    ),
    offset: int = typer.Option(
        0, "--offset", help="Skip this many misplaced symbols or operand findings before listing"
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
    limit = require_non_negative(limit, "--limit", json_mode=json_output)
    offset = require_non_negative(offset, "--offset", json_mode=json_output)
    if operands and (cut is not None or fields is not None):
        error_exit("--operands cannot be combined with --cut or --fields", json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    root = Path(cfg.root)
    if data_metadata is None:
        metadata = Path(cfg.metadata_dir) / "rebrew-data.toml"
    else:
        metadata = data_metadata if data_metadata.is_absolute() else root / data_metadata
    if not metadata_store(metadata).exists():
        error_exit(f"data metadata not found: {metadata}", json_mode=json_output)
    if built is None:
        # The active target's build output: each binary keeps its own
        # build/<target> file, as `build check-text-placement` resolves.
        built = Path("build") / cfg.target_name
    dll = built if built.is_absolute() else root / built
    if not dll.exists():
        error_exit(
            f"{dll} not found; build the project first (or pass --built <path>)",
            json_mode=json_output,
        )
    if operands:
        _check_operands(cfg, dll, metadata, offset, limit, json_output)
        return
    from rebrew.data.layout import data_symbols, link_objects, obj_data_symbol_offsets

    expected = data_symbols(metadata, module=getattr(cfg, "module", None))

    here: dict[str, int] = {}
    # Per-object drift: misplaced .data symbols per linked object and its
    # offset; one drifted TU shifts everything after it by the same delta.
    per_object: dict[str, dict[str, int]] = {}
    try:
        # The image may live in a CMake binary dir other than ``build/`` (guild
        # uses build-goldtl-audit); read objects from that tree or the
        # inventory is empty and nothing is reported.
        from rebrew.data.layout import link_objects_in

        link_map = dll.with_suffix(".map")
        placed_symbols: list[tuple[str, str, int]] = []
        if link_map.is_file():
            placed_symbols = built_data_vas_from_map(dll, link_map)
        else:
            if (dll.parent / "CMakeFiles").is_dir():
                objects = link_objects_in(dll.parent, dll.name)
            else:
                objects = link_objects(root, dll.name)
            next_va = built_data_va(dll)
            for obj in objects:
                dsize, syms = obj_data_symbol_offsets(obj)
                placed_symbols += [(str(obj), sym, next_va + off) for sym, off in syms.items()]
                next_va += dsize
    except (RuntimeError, OSError, ValueError) as exc:
        error_exit(f"cannot inventory build objects: {exc}", json_mode=json_output)
    for obj_name, sym, va in placed_symbols:
        here.setdefault(sym, va)
        if sym in expected:
            obj_stats = per_object.setdefault(
                obj_name, {"symbols": 0, "misplaced": 0, "delta_sum": 0}
            )
            obj_stats["symbols"] += 1
            if va != expected[sym]:
                obj_stats["misplaced"] += 1
                obj_stats["delta_sum"] += va - expected[sym]
    if expected and not expected.keys() & here.keys():
        error_exit(
            f"nothing to compare: {dll.name} has {len(here)} .data symbols and the data "
            f"metadata of this target {len(expected)}, with no name in common",
            json_mode=json_output,
        )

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
        # Two decimals truncated toward zero in exact integers (magnitude
        # floor, like ``floor_pct`` on the non-negative lane): float quotients
        # cross the hundredth (``round(599999 / 100000, 2)`` is 6.0,
        # ``round(-2675 / 1000, 2)`` is -2.67), drifting mean and sort key from
        # the counts. ``//`` floors signed values, so -5.99999 read -6.0 while
        # +5.99999 read +5.99; truncating the magnitude keeps +/- symmetric.
        # Integer hundredths also keep a hand-edited VA past float range
        # (0x + 400 hex digits) exact until the final conversion, which
        # saturates at float max instead of aborting. A non-positive count
        # (corrupt per-object row) must not divide by zero or reverse the
        # mean's sign via a negative divisor.
        if type(misplaced) is not int or misplaced <= 0:
            return 0.0
        try:
            hundredths = (100 * abs(delta_sum)) // misplaced
            return (-hundredths if delta_sum < 0 else hundredths) / 100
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
            f"{counted(len(here), 'symbol')}, {good + bad} in the metadata: {good} at the reference "
            f"address, {bad} at another"
        )
        if shown:
            console.print(
                address_table(
                    {"symbol": sym, "expected": exp, "actual": act} for sym, exp, act in shown
                )
            )
        if shift_report is not None:
            best = shift_report["best_shift"]
            verdict = (
                "the tail matches best where it is"
                if best == 0
                else f"the tail matches best at shift {best:+d}"
            )
            console.print(f"  bytes after {shift_report['cut']}: {verdict}")
            for row in shift_report["scores"]:
                mark = "  (current)" if row["shift"] == 0 else ""
                console.print(
                    f"    shift {row['shift']:+d}  {counted(row['matches'], 'matching byte')}{mark}"
                )
        if drifted:
            console.print("  [dim]Placement drift by object:[/dim]")
            for stats in drifted[:limit]:
                console.print(
                    f"    {untrusted_ident(Path(stats['object']).name):32} "
                    f"{stats['misplaced']:,} of {stats['symbols']:,} misplaced  "
                    f"mean delta {stats['mean_delta']:+.2f} B"
                )
    if bad:
        raise typer.Exit(code=EXIT_MISMATCH)


def _check_operands(
    cfg: Any, dll: Path, metadata: Path, offset: int, limit: int, json_output: bool
) -> None:
    """Print the operand findings of *dll*. Exit 1 when one is not accepted."""
    try:
        report = operand_report(cfg, dll, metadata)
    except (RuntimeError, OSError, ValueError) as exc:
        error_exit(f"cannot compare operands: {exc}", json_mode=json_output)
    findings = report["findings"]
    total = len(findings)
    shown = findings[offset : offset + limit]
    if json_output:
        json_print(
            {
                **report,
                "findings": shown,
                "total": total,
                "offset": offset,
                "limit": limit,
                "truncated": total > offset + limit,
            }
        )
    else:
        console.print(
            f"{counted(report['functions'], 'function')}, {counted(report['operands'], 'operand')}, "
            f"{counted(report['variables'], 'variable')}: {counted(total, 'finding')}, "
            f"{len(report['accepted'])} accepted"
        )
        for reason, count in report["skipped"].items():
            console.print(f"  [dim]skipped {count}: {reason}[/dim]")
        for finding in shown:
            console.print(
                f"  {finding['kind'].replace('neighbour', 'neighbor'):9} {untrusted_ident(finding['symbol'])} for "
                f"{untrusted_ident(finding['variable'])} at {finding['variable_va']}"
            )
            if finding["kind"] == "code":
                console.print(f"    stored {finding['status']}: {finding['reason']}", markup=False)
            if finding["kind"] == "content":
                console.print(
                    f"    from {finding['difference']}  expected {finding['native_bytes']}  "
                    f"built {finding['built_bytes']}",
                    markup=False,
                )
            for row in finding["operands"]:
                expected = f"expected {row['expected']}  " if "expected" in row else ""
                console.print(
                    f"    {untrusted_ident(row['function'])}+0x{row['offset']:x}  "
                    f"{row['instruction']}  {expected}built {row['actual']}",
                    markup=False,
                )
        for entry in report["unused_accepted"]:
            console.print(
                f"  accepted entry without a finding: {untrusted_ident(entry['symbol'])} for "
                f"{untrusted_ident(entry['variable'])}"
            )
    if total:
        raise typer.Exit(code=EXIT_MISMATCH)


def _shift_report(
    cfg: Any, dll: Path, cut: str | None, step: int, shifts: int, json_output: bool
) -> dict[str, Any] | None:
    """Score the `.data` tail after *cut*. None when the caller did not ask."""
    if cut is None:
        return None
    from rebrew.cli import parse_va

    step = require_non_negative(step, "--shift-step", json_mode=json_output)
    shifts = require_non_negative(shifts, "--shifts", json_mode=json_output)
    if step < 1 or shifts < 1:
        error_exit("--shift-step and --shifts must be positive", json_mode=json_output)
    cut_va = parse_va(cut, json_mode=json_output)
    ref = load_binary(Path(cfg.target_binary))
    built = load_binary(dll)
    ref_data = ref.initialized_data_section()
    built_data = built.initialized_data_section()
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
