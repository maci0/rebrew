"""`rebrew source symbolize`: rewrite raw addresses to relocated symbols."""

from __future__ import annotations

lazy from pathlib import Path

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, require_config
lazy from rebrew.c_syntax.symbolize import symbolize_code, symbolize_file
lazy from rebrew.utils import counted

app = typer.Typer(
    help="Rewrite raw (T *) 0xVA casts to the data symbols the reference relocates.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source symbolize src/game/net.c --dry-run  # Preview the rewrites\n\n"
        "  # Leave one body alone\n"
        "  rebrew source symbolize src/game/net.c --skip LoadTables\n\n"
        "  # Declare a missing global\n"
        "  rebrew source symbolize src/game/net.c --declare g_table\n\n"
        "[dim]Needs the raw link and its .map (\\[targets.<name>] raw_link). Re-test the file afterwards: a symbol can change register allocation, and a loop needs both bounds symbolized with their original signedness.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    source: Path = typer.Argument(..., help="C source to rewrite"),
    skip: list[str] = typer.Option(
        [], "--skip", metavar="FUNC", help="Leave this function's body unchanged (repeatable)"
    ),
    declare: list[str] = typer.Option(
        [],
        "--declare",
        metavar="NAME",
        help="Declare NAME on an existing extern line or a blank line before the first function (repeatable)",
    ),
    kind: str = typer.Option("data", "--kind", help="Operand kind: data, code, or imports"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Rewrite raw (T *) 0xVA casts to the data symbols the reference relocates."""
    cfg = require_config(target=target, json_mode=json_output)
    path = source if source.is_absolute() else Path.cwd() / source
    if not path.is_file():
        error_exit(f"{source} is not a file", json_mode=json_output)
    try:
        if kind == "data":
            report = symbolize_file(cfg, path, skip=skip, declare=declare, dry_run=dry_run)
        elif kind in {"code", "imports"} and not declare:
            report = symbolize_code(cfg, path, kind, skip, dry_run=dry_run)
        else:
            raise ValueError(
                "--kind must be data, code, or imports; --declare applies only to data"
            )
    except (OSError, ValueError, NotImplementedError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
        return
    for row in report["rewrites"]:
        note = " (skipped)" if row["skipped"] else ""
        console.print(
            f"{row['value']} → {row['expression']} in {row['function']}, "
            f"{counted(row['count'], 'use')}{note}",
            markup=False,
        )
    for row in report["unresolved"]:
        console.print(
            f"{row['site']} → {row['value']} in {row['function']}: {row.get('reason', 'no eligible symbol')}",
            markup=False,
        )
    for symbol in report["unlinked"]:
        console.print(f"{symbol}: not in this file's object in the link map", markup=False)
    for name in report["declared"]:
        console.print(f"declared {name}", markup=False)
    verb = "would rewrite" if report["dry_run"] else "rewrote"
    console.print(
        f"{verb} {counted(report['changed'], 'operand')} in {report['file']}", markup=False
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
