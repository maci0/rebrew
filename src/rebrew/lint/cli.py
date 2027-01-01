"""Typer CLI entry point for ``rebrew lint``.

Kept separate from ``rebrew.lint`` so fast-path ``rebrew lint --json``
runs ``run_lint`` without importing ``typer`` or ``rebrew.cli``.
"""

from __future__ import annotations

lazy from pathlib import Path

import typer

from rebrew.cli import AllTargetsOption, TargetOption, option_default

app = typer.Typer(
    help="Check C source bindings, metadata, and project conventions.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew lint\n\n"
        "  rebrew lint src/game/foo.c --quiet\n\n"
        "  rebrew lint --summary\n\n"
        "  rebrew lint --fix --dry-run\n\n"
        "  rebrew lint --json\n\n"
        "--fix removes redundant compiler flags and fills in known SECTION metadata. Every other finding needs an edit by hand.\n\n"
        "[bold]Common findings:[/bold]\n\n"
        "  E001  Missing metadata identity or support purpose\n\n"
        "  E013  Duplicate VA\n\n"
        "  E023  Whole function written as assembly\n\n"
        "  E024  State written in a source comment\n\n"
        "  W005  STUB without a BLOCKER\n\n"
        "  W016  Data without SECTION metadata\n\n"
        "  W028  Address missing from the function list\n\n"
        "  W029  Redundant compiler flags\n\n"
        "  W031  Metadata schema or provenance problem\n\n"
        "  W033  Scaffold drift\n\n"
        "  W034  File identity drift\n\n"
        "  W035  Module drift\n\n"
        "  W039  MISSING_SIZE status on a row with a size"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    fix: bool = typer.Option(
        False,
        "--fix",
        help=("Remove redundant compiler flags and backfill SECTION metadata (W016)"),
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only show errors, suppress warnings"),
    pedantic: bool = typer.Option(
        False,
        "--pedantic",
        help="Warn on functions that have not been renamed yet to a meaningful name",
    ),
    files: list[Path] | None = typer.Argument(
        None, help="Specific files to check (defaults to all *.c in project)"
    ),
    summary: bool = typer.Option(
        False, "--summary", help="Print status and binding-kind breakdown"
    ),
    warnings_as_errors: bool = typer.Option(
        False, "--warnings-as-errors", help="Exit 1 for lint warnings as well as errors"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    all_targets: bool = AllTargetsOption,
) -> None:
    """Check C source bindings, metadata, and project conventions."""
    from rebrew.lint import run_lint

    run_lint(
        fix=fix,
        dry_run=dry_run,
        quiet=quiet,
        pedantic=pedantic,
        files=files,
        summary=summary,
        warnings_as_errors=warnings_as_errors,
        json_output=json_output,
        target=target,
        all_targets=option_default(all_targets, False),
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
