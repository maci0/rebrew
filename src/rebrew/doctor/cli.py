"""Typer CLI surface for ``rebrew doctor``."""

import typer

from rebrew.cli import EXIT_ERROR, TargetOption, json_print
from rebrew.doctor.integrations import render_doctor, run_doctor

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew doctor\n\n"
    "  rebrew doctor --target mygame\n\n"
    "  rebrew doctor --json\n\n"
    "[dim]Checks project configuration, target binary/architecture, toolchain and runner, include/library paths, function inventory, source directories, and metadata files. Doctor also checks source anchors against stored function identities. Use rebrew lint for the full corpus audit.[/dim]\n\n"
    "Exit codes: 0 checks pass; 2 failed prerequisites or configuration; 130 interrupted; 141 output pipe closed.\n\n"
)

app = typer.Typer(
    help="Diagnostic checks for rebrew project health.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Run diagnostic checks on the rebrew project."""
    import sys

    doctor_pkg = sys.modules.get("rebrew.doctor")
    run_fn = doctor_pkg.run_doctor if doctor_pkg is not None else run_doctor
    render_fn = doctor_pkg.render_doctor if doctor_pkg is not None else render_doctor
    report = run_fn(target=target)

    if json_output:
        json_print(report.to_dict())
    else:
        render_fn(report)

    if not report.passed:
        # A failing check is always a missing prerequisite, an unreadable
        # config, or an unusable toolchain; never a byte mismatch, which is
        # what EXIT_MISMATCH is reserved for.  `rebrew todo` in the same
        # directory reports the same missing rebrew-project.toml as
        # EXIT_ERROR, and a script must not have to special-case doctor.
        raise typer.Exit(code=EXIT_ERROR)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
