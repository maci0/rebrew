"""CLI entry point for ``rebrew todo``."""

from __future__ import annotations

lazy import json
lazy from pathlib import Path

import typer

from rebrew.cli import (
    AllTargetsOption,
    TargetOption,
    all_targets_run,
    console,
    error_exit,
    json_print,
    option_default,
    require_config,
    require_non_negative,
    select_output_fields,
)
from rebrew.naming import external_vas, inside_annotated_vas, load_data, scope_to_target
from rebrew.status.collect import (
    collect_status,
    effective_status,
    load_cache_raw,
    load_verify_statuses,
)

# ``collect_all`` and ``render_matched_headline`` stay on the package seam:
# the package injects status/library collaborators, and tests patch
# ``rebrew.todo.collect_all`` / ``rebrew.todo.load_data`` through this module.
from rebrew.todo import collect_all, render_matched_headline
from rebrew.todo.models import (
    CAT_DOCUMENTED,
    NON_TARGET_MARKERS,
    TODO_FIELDS,
    coverage_counts,
    coverage_json_payload,
)
from rebrew.todo.render import CATEGORY_COLORS, render_stats_header, render_todo_panel
from rebrew.utils import floor_pct
from rebrew.workspace.status import PARTIAL_COMPARISON_STATUSES

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew todo  # Top 20 actions by affected extent, then estimated effort\n\n"
    "  rebrew todo --limit 50  # Show top 50\n\n"
    "  # Filter to quick-win near-misses (<= 20B diff)\n"
    "  rebrew todo --category fix-delta\n\n"
    "  # Filter to functions needing general work\n"
    "  rebrew todo --category improve-match\n\n"
    "  rebrew todo --json  # Machine-readable JSON output\n\n"
    "  rebrew todo --json --fields category,va,command  # Select item fields\n\n"
    "[bold]Categories (ranked by affected bytes, then estimated effort):[/bold]\n\n"
    "  setup · · · · · · · · · Project setup steps (fresh projects)\n\n"
    "  compile-error · · · · · Failed verify syntax/includes\n\n"
    "  extract-error · · · · · Symbol not found in .obj: binding/symbol/implementation issue\n\n"
    "  fix-delta · · · · · · · Known tiny byte diffs (<= 20B): flag sweeps, padding, GA\n\n"
    "  improve-match · · · · · Functions in-progress without a known small delta\n\n"
    "  start-function · · · ·  The 50 largest uncovered functions, ranked by affected extent\n\n"
    "  missing-annotation · ·  Found in Ghidra but missing C body or SIZE metadata\n\n"
    "  identify-library · · ·  Uncovered library-origin functions\n\n"
    "  run-prover · · · · · ·  Small nearly-matching functions (angr equivalence)\n\n"
    "  documented · · · · · ·  IAT thunks / non-reproducible code. Audit only, hidden from the default list\n\n"
    "  naked-reconstruction ·  Byte-exact assembly reconstructions awaiting a matching C body\n\n"
    "  data-drift · · · · · ·  Data symbol differs from reference bytes. Run `rebrew verify --data`\n\n"
    "  start-data · · · · · ·  Data symbol never verified. Run `rebrew verify --data`\n\n"
    "  exact-only · · · · · ·  RELOC matches: identical only with relocations masked, not straight out of the toolchain\n\n"
    "  postlink-mangled · · ·  Functions whose shipped bytes a postlink fixer rewrote (needs `raw_link` configured)\n\n"
    "[dim]Reads from function_structure.json, source files, and the selected verify cache "
    "(.rebrew/verify_cache.toml, or its per-target file under .rebrew/targets/).[/dim]"
)


_CATEGORY_HELP = (
    "Filter by category (setup, compile-error, extract-error, fix-delta, "
    "improve-match, start-function, missing-annotation, identify-library, "
    "run-prover, documented, naked-reconstruction, data-drift, start-data, "
    "exact-only, postlink-mangled)"
)

app = typer.Typer(
    help="Prioritized actions by overall impact, then estimated effort.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    count: int = typer.Option(20, "--limit", "-n", help="Number of items to show (0 = none)"),
    offset: int = typer.Option(0, "--offset", help="Skip this many items before listing"),
    fields: str | None = typer.Option(
        None,
        "--fields",
        help="Comma-separated JSON item fields (envelope fields are always included)",
    ),
    category: str | None = typer.Option(None, "--category", "-c", help=_CATEGORY_HELP),
    stats: bool = typer.Option(False, "--stats", "-s", help="Show coverage stats header"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    all_targets: bool = AllTargetsOption,
) -> None:
    """Show prioritized actions ranked by affected extent, then estimated effort."""
    category = option_default(category, None)
    fields = option_default(fields, None)
    json_mode = option_default(json_output, False)
    selected = select_output_fields(fields, TODO_FIELDS, json_mode=json_mode)
    selected_fields = list(selected) or None
    count = require_non_negative(option_default(count, 20), "--limit", json_mode=json_mode)
    offset = require_non_negative(option_default(offset, 0), "--offset", json_mode=json_mode)
    if category is not None and category not in CATEGORY_COLORS:
        error_exit(
            f"Unknown category {category!r}; choose one of: {', '.join(CATEGORY_COLORS)}",
            json_mode=json_output,
        )
    all_targets = option_default(all_targets, False)
    if all_targets_run(
        target=target,
        all_targets=all_targets,
        json_mode=json_output,
        run_one=lambda n: main(
            count=count,
            offset=offset,
            fields=fields,
            category=category,
            stats=stats,
            json_output=json_output,
            target=n,
            all_targets=False,
        ),
    ):
        return
    cfg = require_config(target=target, json_mode=json_output)
    from rebrew.formats.binary_loader import cache_pe_layouts
    from rebrew.metadata.functions import load_metadata

    # A warm run reads the PE layout without importing LIEF (as `status`).
    with cache_pe_layouts():
        from rebrew.source.discovery import scan_files

        tree = scan_files(cfg.reversed_dir)
        function_entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
        try:
            loaded = load_data(cfg, tree=tree, metadata=function_entries)
            ghidra_funcs, existing, covered_vas = loaded
            # Before scoping: external .lib rows carry library modules
            # (D3DX8, MSVCRT, …) and leave the denominator as identified
            # external code whatever the module — the flag is
            # `targets.<name>.external_libs` (same rule as `rebrew status`).
            library_vas = external_vas(existing, getattr(cfg, "external_libs", None))
            existing = scope_to_target(existing, cfg)
            # Switch arms and split bodies inside an annotated function (library
            # rows included) are not functions: the rule `rebrew status` uses.
            pseudo_vas = inside_annotated_vas(ghidra_funcs, existing)
            # The linker supplies these functions. Before filtering, one server
            # library header accounted for 11 of the top 20 suggested actions.
            existing = {va: info for va, info in existing.items() if va not in library_vas}
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            error_exit(f"Failed to load project data: {exc}", json_mode=json_output)
        all_items = collect_all(
            cfg,
            ghidra_funcs,
            existing,
            covered_vas,
            exclude_vas=library_vas | pseudo_vas,
            scanned=tree,
            metadata=function_entries,
        )

        # Coverage stats (always computed for JSON, optional for terminal)
        # Overlay verify cache on annotation statuses (same logic + target guard
        # as rebrew.status.collect. A different target's cache must not leak into this
        # project's coverage stats).

        # One validated cache read serves the per-VA overlay here and the
        # collect_status pass below; loading twice re-hashed the whole cache
        # file and re-walked every entry.
        verify_raw = load_cache_raw(cfg)
        # Follow status accounting: use the union of covered functions and
        # inventory entries, excluding library attributions. When the binary is
        # available, use the live status report as the source of these counts
        # without duplicating the full verify-cache walk below.
        text_bytes = 0
        accounted_bytes = 0
        byte_coverage_pct: float | None = None
        binary = Path(getattr(cfg, "target_binary", "") or "")
        progress = None
        if binary.is_file():
            try:
                progress = collect_status(cfg, tree=tree, data=loaded, verify_raw=verify_raw)
            except OSError, ValueError, KeyError:
                progress = None
            else:
                if progress is not None and progress.load_error:
                    progress = None

        verify_statuses: dict[int, str] | None = None
        if progress is not None:
            status_counts = dict(progress.status_counts)
            total_funcs = progress.total_functions
            covered = progress.covered_functions
            if progress.total_text_bytes > 0:
                text_bytes = progress.total_text_bytes
                accounted_bytes = progress.accounted_text_bytes
                byte_coverage_pct = progress.byte_coverage_pct
            documented = 0
            # Only inspect the verify-cache overlay for rows carrying a
            # non-target marker (avoids rebuilding counts/sets already owned by
            # progress).
            for va_int, info in existing.items():
                if any(m in info.get("blocker", "") for m in NON_TARGET_MARKERS):
                    if verify_statuses is None:
                        verify_statuses = load_verify_statuses(cfg, raw=verify_raw)
                    s = effective_status(info.get("status", "STUB"), verify_statuses.get(va_int))
                    documented += s in PARTIAL_COMPARISON_STATUSES
        else:
            verify_statuses = load_verify_statuses(cfg, raw=verify_raw)
            status_counts = {}
            documented = 0
            for va_int, info in existing.items():
                ann_status = info.get("status", "STUB")
                s = effective_status(ann_status, verify_statuses.get(va_int))
                # Documented non-targets stay in their status bucket, as in
                # `rebrew status`. `documented` is how many unmatched rows carry the
                # marker, not a seventh bucket and not the NO_SOURCE remainder.
                if s in PARTIAL_COMPARISON_STATUSES and any(
                    m in info.get("blocker", "") for m in NON_TARGET_MARKERS
                ):
                    documented += 1
                status_counts[s] = status_counts.get(s, 0) + 1
            function_vas = set(existing)
            ghidra_vas = {f.va for f in ghidra_funcs}
            total_funcs = len(function_vas | (ghidra_vas - library_vas - pseudo_vas))
            covered = len(function_vas)
        exact, reloc, proven, matching, stub = coverage_counts(status_counts)
        denominator = total_funcs
        # Function ratio. PROVEN bytes still differ from the target. This is
        # `StatusReport.matched_pct`, not the code account.
        pct = floor_pct(exact + reloc, denominator)
        if byte_coverage_pct is not None:
            pct_label = f"{byte_coverage_pct}% of .text"
        else:
            pct_label = f"{pct}% of functions"

        if category:
            all_items = [i for i in all_items if i.category == category]
        else:
            # Documented non-targets are audit info, not work — hide them from the
            # default actionable list (still visible via `-c documented` and the
            # coverage stats below).
            all_items = [i for i in all_items if i.category != CAT_DOCUMENTED]

        page = all_items[offset:]
        display_items = page[:count]
        truncated = len(page) > count

        if json_output:
            json_print(
                coverage_json_payload(
                    total_funcs=total_funcs,
                    covered=covered,
                    exact=exact,
                    reloc=reloc,
                    proven=proven,
                    matching=matching,
                    stub=stub,
                    documented=documented,
                    pct=pct,
                    byte_coverage_pct=byte_coverage_pct,
                    status_counts=status_counts,
                    total_items=len(all_items),
                    display_items=display_items,
                    truncated=truncated,
                    offset=offset,
                    count=count,
                    selected_fields=selected_fields,
                    summary_items=all_items,
                )
            )
            return

        if denominator > 0 or text_bytes > 0:
            # One bar. With a known .text it is the code account; otherwise the
            # function ratio, labeled as functions. Per-row Match % is neither.
            render_matched_headline(
                exact + reloc, denominator, accounted_bytes=accounted_bytes, text_bytes=text_bytes
            )

        if stats or not display_items:
            render_stats_header(
                status_counts,
                covered=covered,
                total_funcs=total_funcs,
                exact=exact,
                reloc=reloc,
                proven=proven,
                matching=matching,
                stub=stub,
                documented=documented,
                denominator=denominator,
                out_console=console,
            )

        if not display_items:
            console.print("No action items found.")
            return

        render_todo_panel(
            display_items, all_items, status_counts, pct_label, offset, out_console=console
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)
