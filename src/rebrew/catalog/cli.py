"""catalog/cli.py - CLI entry point for the catalog command.

Orchestrates annotation scanning, registry building, and output generation
(Ghidra label export, size fixing).

``run_catalog()`` holds the orchestration so it is callable in-process; the
Typer callback is a thin wrapper that resolves config, validates CLI-only
option combinations, and prints the result.  Scan/registry/grid data comes
from :func:`rebrew.catalog.pipeline.build_catalog_data`.

The catalog writes no coverage document itself: ``rebrew coverage export --output snapshots/`` calls
:func:`rebrew.catalog.pipeline.build_catalog_data` and renders
``snapshots/coverage-<target>.toml`` from the returned dict.
``--json`` emits a machine-readable summary to stdout, like all other tools.
"""

import logging
lazy import json
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import RootOption, TargetOption
lazy from rebrew.catalog.grid import covered_bytes
lazy from rebrew.catalog.pipeline import build_catalog_data
lazy from rebrew.cli import (
    confirm_abort,
    console,
    error_exit,
    json_print,
    require_config,
    run_standalone,
)
lazy from rebrew.config import ProjectConfig, inventory_path_for
lazy from rebrew.metadata.bindings import SourceBinding
lazy from rebrew.utils import floor_pct, try_parse_int, untrusted_ident

log = logging.getLogger(__name__)

app = typer.Typer(
    help="Validate source bindings and summarize function catalog and coverage data.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew coverage catalog\n\n"
        "  rebrew coverage catalog --json\n\n"
        "  rebrew coverage catalog --target mygame\n\n"
        "[dim]Combines source bindings and dedicated function metadata with discovery inventory and binary evidence. Builds the function registry and .text coverage grid, then prints a summary. It does not write coverage documents; use rebrew coverage export --output snapshots/ for snapshots/coverage-<target>.toml. Explicit export/fix options write their requested artifacts.[/dim]\n\n"
    ),
)


def run_catalog(
    cfg: ProjectConfig,
    *,
    summary: bool = False,
    export_ghidra_labels: bool = False,
    fix_sizes: bool = False,
    json_output: bool = False,
) -> dict[str, Any]:
    """Parse annotations, build the catalog and coverage data, and write the artifacts.

    The same pipeline the ``rebrew coverage catalog`` callback runs: scan
    ``reversed_dir``, build the function registry, print the human summary,
    and write the requested artifacts (``ghidra_data_labels.json``,
    ``--fix-sizes`` metadata updates).  With every flag left false the
    default action set applies (summary), matching a bare
    ``rebrew coverage catalog`` invocation.

    Returns the object the CLI prints under ``--json``.  A corrupt
    ``function_structure.json`` propagates as an error: the CLI turns it
    into ``error_exit``; an in-process caller gets the exception.
    """
    bin_path = cfg.target_binary
    reversed_dir = cfg.reversed_dir
    target = cfg.target_name

    if not any([summary, export_ghidra_labels, fix_sizes, json_output]):
        summary = True

    bundle = build_catalog_data(cfg, with_data=bool(export_ghidra_labels))
    entries = bundle["entries"]
    registry = bundle["registry"]
    text_size = bundle["text_size"]
    binary_missing = bundle["binary_missing"]
    inventory_count = bundle["counts"]["inventory"]
    thunk_count = bundle["counts"]["thunks"]

    by_va: dict[int, list[SourceBinding]] = {}
    if summary or json_output:
        for e in entries:
            by_va.setdefault(e["va"], []).append(e)

    covered = (
        covered_bytes(
            by_va,
            {va: reg["canonical_size"] for va, reg in registry.items()},
            section=(getattr(cfg, "text_va", 0), text_size),
        )
        if by_va
        else 0
    )
    identified_pct = floor_pct(covered, text_size)

    if summary:
        from rebrew.status.collect import collect_status

        # Progress is `rebrew status`'s: one computation, library code excluded.
        progress = collect_status(cfg)
        console.print()
        console.print("\n=== Progress (rebrew status) ===")
        console.print(
            f"Byte-matched: {progress.matched_functions}/{progress.total_functions} functions"
        )
        for st in sorted(progress.status_counts):
            console.print(f"  {untrusted_ident(st)}: {progress.status_counts[st]}")
        console.print(f"Library identified: {progress.library_identified}")
        from rebrew.present import ratio_bar

        if progress.total_text_bytes > 0:
            # Same figure and words as `rebrew status`. Identified counts every
            # annotated function, stubs included; the code account is matched
            # functions, identified libraries, and alignment padding.
            from rebrew.status.collect import CODE_ACCOUNT_CAPTION, code_account_headline

            accounted = progress.accounted_text_bytes
            console.print(
                code_account_headline(
                    progress.byte_coverage_pct, accounted, progress.total_text_bytes
                )
            )
            console.print(CODE_ACCOUNT_CAPTION)
            console.print(ratio_bar(accounted, progress.total_text_bytes))
        console.print(
            f"Identified spans: {identified_pct:.1f}% of .text ({covered}/{text_size} bytes) "
            "claimed by an annotated function, stubs and library code included"
        )
        if text_size:
            console.print(ratio_bar(covered, text_size))

        console.print()
        console.print(f"Inventory functions: {inventory_count}, IAT thunks: {thunk_count}")

    if export_ghidra_labels:
        from rebrew.utils import atomic_write_text

        data = bundle["data"]
        labels_path = reversed_dir / "ghidra_data_labels.json"
        text_sec = data.get("sections", {}).get(".text")
        text_va = text_sec.get("va") if text_sec is not None else None
        if text_va is None or (text_va == 0 and text_size == 0):
            # Empty sections mean the binary is missing or failed to load
            # (grid.py logs it); leave an existing file rather than replace
            # every label with [].
            if labels_path.exists():
                log.warning(
                    "no .text section data for %s; keeping the existing %s", bin_path, labels_path
                )
                text_sec = None
            else:
                text_sec = {"va": 0, "cells": []}
        if text_sec is not None:
            sec_va = text_sec.get("va", 0)
            labels = []
            cells = text_sec.get("cells", [])
            assert isinstance(cells, list)
            for cell in cells:
                if cell["state"] in ("data", "thunk"):
                    cell_va = sec_va + cell["start"]
                    labels.append(
                        {
                            "va": cell_va,
                            "size": cell["end"] - cell["start"],
                            "label": cell.get("label", f"switchdata_{cell_va:08x}"),
                        }
                    )
            atomic_write_text(
                labels_path, json.dumps(labels, indent=2, allow_nan=False) + "\n", encoding="utf-8"
            )
            console.print(
                f"Wrote {untrusted_ident(labels_path)} ({len(labels)} labels)", style="dim"
            )

    if fix_sizes:
        from rebrew.metadata.bindings import grow_function_extent
        from rebrew.utils import rel_display_path

        # Reuse the pipeline scan's entries (filepath/size/module) instead of
        # re-walking and re-parsing the tree.
        stale: list[tuple[Any, int]] = []
        for e in entries:
            reg = registry.get(e["va"])
            if reg is None:
                continue
            canonical = try_parse_int(reg["canonical_size"])
            ann_size = try_parse_int(e["size"])
            if (
                canonical is not None
                and ann_size is not None
                and canonical > 0
                and canonical > ann_size
            ):
                stale.append((e, canonical))

        updated = 0
        skipped = 0
        for ann, canonical in stale:
            va = ann.va
            reason = registry[va].get("size_reason", "")
            cfile = reversed_dir / ann.filepath
            if grow_function_extent(
                cfile,
                canonical,
                target_va=va,
                metadata_dir=cfg.metadata_dir,
                # A source without an ADDRESS anchor cannot resolve the
                # module, and the write target is the TOML either way.
                module=ann.module,
            ):
                diff = canonical - ann.size
                display = rel_display_path(cfile, reversed_dir)
                console.print(
                    f"  {untrusted_ident(display)}: SIZE {ann.size} → {canonical} "
                    f"(+{diff}B, {untrusted_ident(reason)})"
                )
                updated += 1
            else:
                # Say which file: a bare "N skipped" reads as "nothing to
                # do" when a run actually left a stale SIZE behind.
                console.print(
                    f"  {untrusted_ident(rel_display_path(cfile, reversed_dir))}: "
                    f"SIZE not written (no module key, or metadata already at {canonical})"
                )
                skipped += 1
        console.print(f"[green]Updated {updated} SIZE annotations[/] ({skipped} skipped)")

    payload: dict[str, Any] = {
        "target": target,
        "annotations": len(entries),
        "unique_vas": len(by_va) if (summary or json_output) else len({e["va"] for e in entries}),
        "registry": len(registry),
        "identified_bytes": covered,
        "text_size": text_size,
        "identified_pct": identified_pct,
    }
    if binary_missing:
        payload["warning"] = f"target binary missing ({bin_path}) — text_size=0, identified is 0%"
    return payload


@app.callback(invoke_without_command=True)
def main(
    summary: bool = typer.Option(False, "--summary", help="Print summary table (stderr)"),
    export_ghidra: bool = typer.Option(
        False,
        "--export-ghidra",
        help="Print Ghidra function-list export instructions (mutually exclusive with --json)",
    ),
    export_ghidra_labels: bool = typer.Option(
        False,
        "--export-ghidra-labels",
        help="Generate ghidra_data_labels.json from detected tables",
    ),
    fix_sizes: bool = typer.Option(
        False,
        "--fix-sizes",
        help="Update stored SIZE to canonical sizes (requires --force with --json)",
    ),
    force: bool = typer.Option(False, "--force", help="Skip the --fix-sizes confirmation prompt"),
    root: Path | None = RootOption,
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Validate source bindings and summarize function catalog and coverage data."""
    cfg = require_config(target=target, json_mode=json_output, root=root)

    if fix_sizes:
        if json_output and not force:
            error_exit(
                "--fix-sizes modifies metadata; pass --force to use it in --json mode",
                json_mode=True,
                kind="confirmation_required",
                hint="Pass --force to skip the prompt.",
            )
        if not force:
            # Prompt on stderr so a redirected stdout still shows the question.
            confirm_abort(
                "--fix-sizes will modify rebrew-functions.toml metadata files in-place. Continue?"
            )

    if export_ghidra:
        # --export-ghidra prints instructions, no JSON, so with --json stdout
        # would be empty, breaking the JSON contract.  Refuse up front like
        # the --fix-sizes --json guard.
        if json_output:
            error_exit(
                "--export-ghidra prints instructions and produces no data — "
                "it cannot be combined with --json",
                json_mode=True,
                kind="usage",
            )
        console.print(
            "To export Ghidra functions, run this in the MCP console:\n"
            "  get-functions programPath=<Ghidra program path> "
            "filterDefaultNames=false\n"
            "Use the target's ghidra_program_path if configured.\n"
            "Page through the results using nextStartIndex as the next startIndex.\n"
            "Keep only function rows. Map address, sizeInBytes, and name to va, size, and tool_name.\n"
            f"Save the combined rows to {untrusted_ident(str(inventory_path_for(cfg.reversed_dir, cfg)))}:\n"
            '  [{"va": "0x10001000", "size": 302, "tool_name": "FUN_10001000"}]\n'
            "\n"
            "To also export data labels (switch tables, etc.), search for non-function\n"
            f"labels in Ghidra and save to {untrusted_ident(str(cfg.reversed_dir / 'ghidra_data_labels.json'))}:\n"
            '  [{"va": "0x10002E9C", "size": 20, "label": "switchdataD_10002e9c"}]'
        )
        return

    try:
        payload = run_catalog(
            cfg,
            summary=summary,
            export_ghidra_labels=export_ghidra_labels,
            fix_sizes=fix_sizes,
            json_output=json_output,
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)

    if json_output:
        json_print(payload)


def main_entry() -> None:
    """Run the Typer CLI application."""
    run_standalone(main)


if __name__ == "__main__":
    main_entry()
