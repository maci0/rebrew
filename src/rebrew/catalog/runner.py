"""catalog/runner.py — Typer-free orchestration for ``rebrew coverage catalog``.

Shared by ``rebrew.catalog.cli`` (full Typer path) and
``rebrew.app.main._fast_dispatch`` (fast dispatch path) so
``rebrew coverage catalog --json`` runs without importing ``typer`` or
``rebrew.cli``.
"""

from __future__ import annotations

import logging
lazy import json
lazy from typing import Any

lazy from rebrew.catalog.grid import covered_bytes
lazy from rebrew.catalog.pipeline import build_catalog_data
lazy from rebrew.config import ProjectConfig
lazy from rebrew.metadata.bindings import SourceBinding
lazy from rebrew.utils import byte_size, console, counted, floor_pct, try_parse_int, untrusted_ident

log = logging.getLogger(__name__)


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
        console.print(
            f"{progress.matched_functions:,} of {counted(progress.total_functions, 'function')} matched"
        )
        from rebrew.present import count_column, ratio_bar
        from rebrew.status_style import STATUS_COLORS, STATUS_LEGEND_ORDER
        from rebrew.utils import TerminalTable

        table = TerminalTable()
        table.add_column("Status", no_wrap=True)
        count_column(table, "Functions", width=9)
        rank = {status: index for index, status in enumerate(STATUS_LEGEND_ORDER)}
        for st in sorted(progress.status_counts, key=lambda s: (rank.get(s, len(rank)), s)):
            color = STATUS_COLORS.get(st, "none")
            table.add_row(
                f"[{color}]{untrusted_ident(st)}[/{color}]", f"{progress.status_counts[st]:,}"
            )
        if table.row_count:
            console.print()
            console.print(table)
            console.print()
        if progress.library_identified:
            console.print(f"{counted(progress.library_identified, 'library function')} identified")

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
            console.print(ratio_bar(accounted, progress.total_text_bytes))
            console.print(f"[dim]{CODE_ACCOUNT_CAPTION}[/dim]")
        console.print(
            f"[bold]Identified spans  {identified_pct:.1f}% of .text[/bold]"
            f"[dim]    {byte_size(covered)} / {byte_size(text_size)}[/dim]"
        )
        if text_size:
            console.print(ratio_bar(covered, text_size))
        console.print("[dim]Every annotated function, stubs and library code included.[/dim]")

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
                f"Wrote {untrusted_ident(labels_path)} ({counted(len(labels), 'label')})",
                style="dim",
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
                    f"(+{byte_size(diff)}, {untrusted_ident(reason)})"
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
        console.print(
            (
                f"Updated {counted(updated, 'SIZE annotation')}"
                if updated
                else "No SIZE annotation to update"
            )
            + (f", {skipped:,} skipped" if skipped else "")
        )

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
        payload["warning"] = (
            f"target binary missing ({bin_path}); the size of .text is unknown, "
            "so identified bytes count as 0%"
        )
    return payload
