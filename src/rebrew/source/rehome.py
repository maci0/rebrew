"""rehome.py - Point function and data rows at the source file that now defines them.

Moving a function's definition between multi-function files (restoring the
original translation-unit layout) leaves its row's ``file`` naming the old
file, and ``rebrew test`` then looks for the symbol in the wrong object.
Use this command to retarget rows after moving definitions by hand.
A renamed or moved file (``git mv``) leaves every function and data row that
names it stale; ``--from OLD --to NEW`` retargets them all at once.
"""

lazy from typing import Any

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, require_config
lazy from rebrew.source.rehoming import rehome_functions, retarget_file
lazy from rebrew.utils import counted, untrusted_ident

app = typer.Typer(
    help="Point function and data rows at the source file that now defines them.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source rehome 0x1000ca90=src/game/command.c  # Re-home one function\n\n"
        "  rebrew source rehome 0x1000ca90=a.c 0x1000cb20=a.c --dry-run\n\n"
        "  # Join a shared definition\n"
        "  rebrew source rehome 0x4f13a0=src/game/ahm.c:ahm_CountBusyWorkers -t TL\n\n"
        "  rebrew source rehome --from src/a/x.c --to src/b/y.c  # After git mv\n\n"
        "[dim]The destination must define each moved function (or NAME after a colon, which also renames the row); the definition text is not moved. A LIBRARY row may move to a library_*.h header, which declares no bodies. A support-file reason of the old path stays: delete it from the project root with rebrew orphans drop OLD --support.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    specs: list[str] | None = typer.Argument(
        None,
        metavar="0xVA=PATH[:NAME]",
        help="Function VA and its new file; :NAME binds the row to that definition",
    ),
    from_file: str | None = typer.Option(
        None,
        "--from",
        help="Retarget every row naming this old source path; requires --to; excludes positional specs",
        metavar="<path>",
    ),
    to_file: str | None = typer.Option(
        None,
        "--to",
        help="New source path; requires --from; excludes positional specs",
        metavar="<path>",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Point function and data rows at the source file that now defines them."""
    bulk = from_file is not None or to_file is not None
    if bulk and (from_file is None or to_file is None):
        error_exit("--from and --to go together", json_mode=json_output)
    if bulk == bool(specs):
        error_exit("give 0xVA=PATH specs or --from OLD --to NEW", json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    data: list[dict[str, Any]] = []
    try:
        if from_file is not None and to_file is not None:
            rows, data = retarget_file(cfg, from_file, to_file, dry_run=dry_run)
        else:
            rows = rehome_functions(cfg, specs or [], dry_run=dry_run)
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        # A converged rerun reports the landed rows with ``changed: false``
        # per row; live rows carry no such key and read as changed.
        payload: dict[str, Any] = {
            "rows": rows,
            "dry_run": dry_run,
            "changed": any(r.get("changed", True) for r in rows)
            or any(r.get("changed", True) for r in data),
        }
        if bulk:
            payload["data"] = data
        json_print(payload)
        return
    changed = [
        (kind, r)
        for kind, group in (("", rows), ("data ", data))
        for r in group
        if r.get("changed", True) and (r["old_file"] != r["file"] or "old_name" in r)
    ]
    if not changed:
        console.print("Nothing to update: every row names its new file already")
        return
    count = counted(len(changed), "row")
    console.print(f"Dry run: would update {count}" if dry_run else f"Updated {count}")
    for kind, r in changed:
        console.print(
            f"{kind}0x{int(r['va'], 16):08x} {untrusted_ident(r['name'] or '-')}:"
            f" {untrusted_ident(r['old_file'] or '-')} -> {untrusted_ident(r['file'])}"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
