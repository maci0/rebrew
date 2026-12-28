"""Review and repair selected native function inventory extents."""

from __future__ import annotations

lazy from typing import Any

import typer

from rebrew.cli import EXPECTED_DIGEST_HELP, TargetOption
lazy from rebrew.catalog.inventory import preview_verified_extents, repair_inventory_extents
lazy from rebrew.cli import (
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    parse_va,
    print_report,
    print_truncated_if,
    require_config,
    select_output_fields,
)
lazy from rebrew.utils import TerminalTable, agree, byte_size, counted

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
    reason: str = typer.Option(..., "--reason", help="Reviewed native boundary evidence"),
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
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if sync_rows and not dry_run:
        from rebrew.metadata.bindings import set_function_extents

        sizes = dict(updates)
        from rebrew.utils import try_parse_int

        for merged in report.get("merges", []):
            va = try_parse_int(merged.get("va"), base=16)
            new_size = try_parse_int(merged.get("new_size"))
            if va is None or new_size is None or new_size < 0:
                continue
            sizes[va] = new_size
        module = str(getattr(cfg, "module", "") or "")
        report["rows_synced"] = set_function_extents(cfg.metadata_dir, sizes, module=module)
    print_report(report, json_output=json_output)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()


def _extent_finding(item: dict[str, Any]) -> str:
    """The ``state`` of a preview row in words, with what a repair would do to other rows."""
    match item["state"]:
        case "unverified":
            return "no stored match of these bytes"
        case "review-unreadable-tail":
            return "the bytes behind the match cannot be read"
        case "review-trailing-code":
            start, end = (int(item[key], 16) for key in ("trailing_start", "trailing_end"))
            return f"code behind the match, 0x{start:08x} to 0x{end:08x}"
        case "padding":
            return "only padding behind the match"
    parts = ["not in the inventory"] if item["add_missing"] else []
    if shrunk := len(item["updates"]) - 1:
        parts.append(
            f"{counted(shrunk, 'row')} before it {agree(shrunk, 'reaches', 'reach')} into it"
        )
    if retired := len(item["retire"]):
        parts.append(f"{counted(retired, 'row')} inside it")
    return ", ".join(parts) or "shorter than the match"


def preview_extents(
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum rows to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many rows before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Preview native inventory differences backed by stored byte verdicts."""
    cfg = require_config(target=target, json_mode=json_output)
    selected = select_output_fields(
        fields,
        ("va", "size", "old_size", "state", "add_missing", "updates", "retire"),
        json_mode=json_output,
    )
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    try:
        preview = preview_verified_extents(cfg)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        error_exit(str(exc), json_mode=json_output)
    items = preview["items"]
    total = len(items)
    paged = items[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    if json_output:
        json_print(
            {
                **preview,
                "items": (
                    [{key: row[key] for key in selected if key in row} for row in paged]
                    if selected
                    else paged
                ),
                "total": total,
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
            }
        )
        return
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    if paged:
        table = TerminalTable()
        table.add_column("VA", no_wrap=True)
        table.add_column("Inventory", justify="right", no_wrap=True)
        table.add_column("Matched", justify="right", no_wrap=True)
        table.add_column("Finding")
        for item in paged:
            old_size = item.get("old_size")
            table.add_row(
                f"0x{int(item['va'], 16):08x}",
                "-" if old_size is None else byte_size(old_size),
                "-" if item["state"] == "unverified" else byte_size(item["size"]),
                _extent_finding(item),
            )
        console.print(table)
    console.print(counted(total, "extent difference"))
    if any(item["state"] != "unverified" for item in paged):
        console.print("rebrew binary repair-extents 0xVA=SIZE --reason TEXT changes a row.")
