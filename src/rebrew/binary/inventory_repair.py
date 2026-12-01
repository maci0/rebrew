"""Review and repair selected native function inventory extents."""

import typer

from rebrew.cli import (
    EXPECTED_DIGEST_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    parse_va,
    require_config,
)
lazy from rebrew.catalog.inventory import preview_verified_extents, repair_inventory_extents

app = typer.Typer(
    help="Repair native inventory extents or explicitly admit reviewed missing entries.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary repair-extents 0x401000=16 --reason proof --dry-run\n\n"
        "  rebrew binary repair-extents 0x401010=3 --add-missing --reason proof\n\n"
        "  rebrew binary repair-extents --merge 0x401000=0x401028 --reason proof"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    specifications: list[str] = typer.Argument(
        None, help="Native 0xVA=SIZE repairs (optional with --merge/--retire)"
    ),
    reason: str | None = typer.Option(None, "--reason", help="Reviewed native boundary evidence"),
    from_verdicts: bool = typer.Option(
        False,
        "--from-verdicts",
        help="Preview inventory differences backed by stored byte verdicts",
    ),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help=EXPECTED_DIGEST_HELP
    ),
    add_missing: bool = typer.Option(
        False, "--add-missing", help="Explicitly admit reviewed functions absent from the inventory"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    merge: list[str] = typer.Option(
        [],
        "--merge",
        help="Absorb a following inventory row: --merge 0xHEAD=0xTAIL (repeatable, in order)",
    ),
    retire: list[str] = typer.Option(
        [],
        "--retire",
        help="Retire a reviewed erroneous inventory row (repeatable; requires preview digest)",
    ),
    sync_rows: bool = typer.Option(
        False,
        "--sync-rows",
        help="Also set the matching function row SIZE to the reviewed extent",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Repair native extents and optionally sync them to function rows with --sync-rows."""
    cfg = require_config(target=target, json_mode=json_output)
    from rebrew.utils import parse_int_literal

    if from_verdicts:
        if (
            specifications
            or merge
            or retire
            or sync_rows
            or add_missing
            or expected_digest
            or reason
        ):
            error_exit("--from-verdicts is a read-only inventory preview", json_mode=json_output)
        try:
            preview = preview_verified_extents(cfg)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            error_exit(str(exc), json_mode=json_output)
        if json_output:
            json_print(preview)
        else:
            console.print(preview)
        return
    if reason is None:
        error_exit("--reason is required for explicit extent repairs", json_mode=json_output)
    updates: dict[int, int] = {}
    merge_pairs: list[tuple[int, int]] = []
    try:
        for spec in specifications or []:
            address, separator, value = spec.partition("=")
            if not separator:
                raise ValueError("extent repairs require 0xVA=SIZE")
            va, size = parse_va(address, json_mode=json_output), parse_int_literal(value)
            if va in updates and updates[va] != size:
                raise ValueError(f"conflicting sizes for 0x{va:x}")
            updates[va] = size
        for spec in merge:
            head_text, separator, tail_text = spec.partition("=")
            if not separator:
                raise ValueError("merges require 0xHEAD=0xTAIL")
            merge_pairs.append(
                (
                    parse_va(head_text, json_mode=json_output),
                    parse_va(tail_text, json_mode=json_output),
                )
            )
        report = repair_inventory_extents(
            cfg,
            updates,
            reason=reason,
            dry_run=dry_run,
            expected_digest=expected_digest,
            add_missing=add_missing,
            merges=merge_pairs,
            retire=[parse_va(value, json_mode=json_output) for value in retire],
        )
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if sync_rows and not dry_run:
        from rebrew.metadata.bindings import set_function_extents

        sizes = dict(updates)
        for merged in report.get("merges", []):
            sizes[int(merged["va"], 16)] = int(merged["new_size"])
        module = str(getattr(cfg, "module", "") or "")
        report["rows_synced"] = set_function_extents(cfg.metadata_dir, sizes, module=module)
    if json_output:
        json_print(report)
    else:
        console.print(report)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
