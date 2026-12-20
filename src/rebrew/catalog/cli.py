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
lazy from pathlib import Path

import typer

from rebrew.cli import RootOption, TargetOption
lazy from rebrew.catalog.grid import covered_bytes as covered_bytes
lazy from rebrew.catalog.pipeline import build_catalog_data as build_catalog_data
lazy from rebrew.catalog.runner import run_catalog as run_catalog
lazy from rebrew.cli import (
    confirm_abort,
    console,
    error_exit,
    json_print,
    require_config,
    run_standalone,
)
lazy from rebrew.config import ProjectConfig as ProjectConfig
lazy from rebrew.config import inventory_path_for
lazy from rebrew.metadata.bindings import SourceBinding as SourceBinding
lazy from rebrew.utils import floor_pct as floor_pct
lazy from rebrew.utils import try_parse_int as try_parse_int
lazy from rebrew.utils import untrusted_ident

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
