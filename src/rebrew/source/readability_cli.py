"""`rebrew source check-readability`: findings on changed C lines."""

from __future__ import annotations

lazy import subprocess

import typer

lazy from rebrew.c_syntax.readability import changed_lines, findings
lazy from rebrew.cli import EXIT_MISMATCH, console, error_exit, json_print, require_config
lazy from rebrew.config import load_config

app = typer.Typer(
    help="Check changed C lines for duplicate declarations and evidenced raw addresses.",
    rich_markup_mode="rich",
    epilog="[bold]Examples:[/bold]\n\n  rebrew source check-readability --base HEAD --json",
)


@app.callback(invoke_without_command=True)
def main(
    base: str = typer.Option("HEAD", "--base", help="Git commit to compare with the working tree"),
    image_headers: bool = typer.Option(
        False, "--image-headers", help="Resolve SDK headers from local compiler images"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Review new declarations and raw addresses across affected targets."""
    from rebrew.workspace.config import read_config, targets_table

    project = require_config(json_mode=json_output)
    root = project.root.resolve()
    try:
        lines = changed_lines(root, base)
        configs = [
            load_config(root, target=name) for name in sorted(targets_table(read_config(root)))
        ]
        report = findings(configs or [project], lines, image_headers=image_headers)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        for item in report["items"]:
            detail = (
                item["name"] + " in " + item["header"]
                if item["kind"] == "duplicate-declaration"
                else item["value"] + " can use " + item["expression"]
            )
            console.print(f"{item['file']}:{item['line']}: {detail}", markup=False)
        for item in report["unavailable"]:
            console.print(f"{item['file']}: {item['reason']}", markup=False)
        if not report["complete"]:
            missing = len({(item["file"], item.get("target")) for item in report["unavailable"]})
            console.print(
                f"incomplete review: {missing} of {report['pairs']} file and target pairs "
                "lack evidence",
                markup=False,
            )
    if report["items"]:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
