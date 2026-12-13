"""CLI entry point for ``rebrew status``."""

from __future__ import annotations

import typer

from rebrew.cli import (
    AllTargetsOption,
    TargetOption,
    all_targets_run,
    json_print,
    option_default,
    require_config,
)
from rebrew.status.collect import collect_status
from rebrew.status.render import render_terminal

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew status  # Quick project overview\n\n"
    "  rebrew status --json  # Machine-readable JSON output\n\n"
    "  rebrew status --target client_exe  # Status for a specific target\n\n"
    "[dim]Reads source bindings, metadata, and function structure (no compilation needed). "
    "Run 'rebrew verify' first for verify stats, or 'rebrew coverage catalog' for function data.[/dim]"
)

app = typer.Typer(
    help="At-a-glance reversing progress overview.", rich_markup_mode="rich", epilog=_EPILOG
)


@app.callback(invoke_without_command=True)
def main(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    all_targets: bool = AllTargetsOption,
) -> None:
    """Show reversing progress overview for the current project."""
    all_targets = option_default(all_targets, False)
    if all_targets_run(
        target=target,
        all_targets=all_targets,
        json_mode=json_output,
        run_one=lambda n: main(json_output=json_output, target=n, all_targets=False),
    ):
        return
    cfg = require_config(target=target, json_mode=json_output)
    sidecar = cfg.root / ".rebrew" / "include-closures.json"
    if sidecar.is_file():
        from rebrew.compiler.cache import include_closure_cache
        from rebrew.formats.binary_loader import cache_pe_layouts

        with cache_pe_layouts(), include_closure_cache(sidecar):
            report = collect_status(cfg)
    elif getattr(cfg, "target_binary", None) and cfg.target_binary.is_file():
        from rebrew.formats.binary_loader import cache_pe_layouts

        with cache_pe_layouts():
            report = collect_status(cfg)
    else:
        report = collect_status(cfg)

    if json_output:
        json_print(report.to_dict())
        return

    render_terminal(report)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)
