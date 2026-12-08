"""diff.py — Read-only divergence report between rebrew and a BinSync state.

Compares the local project (reversed annotations + catalog/project file) against a
BinSync state directory and reports every place the two disagree, without
touching disk.  Designed for CI (exit 1 on any divergence, pure JSON on stdout)
and for previewing an import (the same ``--module`` / ``--target`` filter).
"""

from __future__ import annotations

import logging
lazy from pathlib import Path

import typer

from rebrew.cli import (
    EXIT_MISMATCH,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
    run_standalone,
)
lazy from rebrew.binsync.importer import is_meaningful, resolve_state_dir, same_function_name
lazy from rebrew.binsync.serial import DeclibUnavailable, require_declib
lazy from rebrew.binsync.state import (
    index_local_and_catalog,
    load_binsync_state,
    load_manifest,
    local_sync_records,
    module_predicate,
    normalize_prototype,
    remote_sync_records,
    sync_health,
    sync_health_messages,
)
lazy from rebrew.utils import TerminalTable, fold_ident, preset_module_key, strip_body

log = logging.getLogger(__name__)

app = typer.Typer(
    help="Show where rebrew and a BinSync state directory diverge (read-only).",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync diff ./binsync_state  # Show divergences\n\n"
        "  rebrew binsync diff ./state --json  # Machine-readable report\n\n"
        "  rebrew binsync diff ./state --module SERVER  # One module only\n\n"
        "[dim]Read-only: never writes. Exits 1 when any divergence exists (CI-friendly). "
        "Compares functions and globals with the selection rules of rebrew binsync "
        "import --dry-run; types and comments are previewed there.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    state_dir: Path = typer.Argument(..., help="BinSync state directory to compare"),
    module: str | None = typer.Option(None, "--module", help="Only this module (e.g. SERVER)"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Show where rebrew and a BinSync state diverge (read-only, no writes)."""
    try:
        require_declib()
    except DeclibUnavailable as exc:
        error_exit(str(exc), json_mode=json_output)
    state_dir = resolve_state_dir(state_dir, json_mode=json_output)

    cfg = require_config(target=target, json_mode=json_output)

    funcs_by_va, globals_by_va = load_binsync_state(state_dir)
    if not funcs_by_va and not globals_by_va:
        # Types and comments are imported but not diffed here: say so, rather
        # than call a state that holds them empty.
        error_exit(
            f"no BinSync functions or globals to diff in {state_dir}; types and comments "
            "are not compared here (preview them with rebrew binsync import --dry-run)",
            json_mode=json_output,
        )

    manifest = load_manifest(state_dir)

    local_by_va, catalog_sizes = index_local_and_catalog(cfg)

    wanted_module = preset_module_key(module) if module else None
    local_records = local_sync_records(cfg, list(local_by_va.values()))
    if wanted_module is not None:
        local_records = {
            k: v
            for k, v in local_records.items()
            if k.split(".", 1)[0] not in {"function", "global"}
            or k.split(".", 1)[1].rsplit(".", 1)[0] == wanted_module
        }
    remote_records = remote_sync_records(cfg, state_dir, funcs_by_va, globals_by_va, local_records)
    if wanted_module is not None:
        remote_records = {k: v for k, v in remote_records.items() if k in local_records}
    health = sync_health(cfg, state_dir, local_records, remote_records, indexed=local_by_va)
    module_selected = module_predicate(wanted_module)

    divergences: list[dict[str, str]] = []
    new_in_binsync: list[dict[str, str]] = []
    skipped = 0

    for va, bs_entry in sorted(funcs_by_va.items()):
        bs_name = bs_entry.get("name", "")
        bs_proto = bs_entry.get("prototype", "")
        local = local_by_va.get(va)

        if local is not None and not module_selected(getattr(local, "module", "")):
            skipped += 1
            continue

        if local is None:
            if va in catalog_sizes and is_meaningful(bs_name):
                new_in_binsync.append(
                    {"va": f"0x{va:08x}", "binsync": bs_name, "status": "new_in_binsync"}
                )
                divergences.append(
                    {
                        "va": f"0x{va:08x}",
                        "field": "new_function",
                        "local": "",
                        "binsync": bs_name,
                        "kind": "new_in_binsync",
                    }
                )
            else:
                skipped += 1
            continue

        # Existing annotation — check name + prototype
        local_name = getattr(local, "symbol", "") or getattr(local, "name", "") or ""
        raw_proto = getattr(local, "prototype", "") or ""
        local_proto = strip_body(raw_proto) if raw_proto else ""
        # prototype divergence (whitespace-normalized — formatting-only
        # differences are not divergence)
        if bs_proto and normalize_prototype(bs_proto) != normalize_prototype(local_proto):
            # Report local prototypes (body stripped) differing from the BinSync
            # header type independently of name conflicts.
            divergences.append(
                {
                    "va": f"0x{va:08x}",
                    "field": "prototype",
                    "local": local_proto,
                    "binsync": bs_proto,
                    "kind": "prototype_mismatch",
                }
            )

        if not bs_name or not is_meaningful(bs_name):
            continue
        # Same C name, including vectorcall ``name@@N`` and fastcall
        # ``@name@N``, then NFC + casefold. One leading ``_`` left
        # ``hook@@12`` looking different from ``_hook``.
        if same_function_name(bs_name, local_name):
            continue
        if not is_meaningful(local_name):
            divergences.append(
                {
                    "va": f"0x{va:08x}",
                    "field": "name",
                    "local": local_name,
                    "binsync": bs_name,
                    "kind": "generic_vs_meaningful",
                }
            )
        else:
            divergences.append(
                {
                    "va": f"0x{va:08x}",
                    "field": "name",
                    "local": local_name,
                    "binsync": bs_name,
                    "kind": "conflict",
                    "filepath": str(getattr(local, "filepath", "")),
                }
            )

    for va, bs_entry in sorted(globals_by_va.items()):
        bs_name = bs_entry.get("name", "")
        if not bs_name or not is_meaningful(bs_name):
            continue
        if va in funcs_by_va:
            continue
        local = local_by_va.get(va)
        if local is not None and not module_selected(getattr(local, "module", "")):
            skipped += 1
            continue
        local_name = getattr(local, "name", "") or getattr(local, "symbol", "") or ""
        if local is None:
            divergences.append(
                {
                    "va": f"0x{va:08x}",
                    "field": "global_name",
                    "local": "",
                    "binsync": bs_name,
                    "kind": "new_global_in_binsync",
                }
            )
        elif fold_ident(local_name.strip()) != fold_ident(bs_name.strip()):
            divergences.append(
                {
                    "va": f"0x{va:08x}",
                    "field": "global_name",
                    "local": local_name,
                    "binsync": bs_name,
                    "kind": "global_name_mismatch",
                }
            )

    seen = {(row.get("va"), row.get("field")) for row in divergences}
    for item in health["items"]:
        if item["action"] == "unbased" and item["remote"] is None:
            continue
        identity = item["identity"]
        kind = identity.split(".", 1)[0]
        address = identity.rsplit(".", 1)[1] if kind in {"function", "global"} else identity
        report_va = f"0x{int(address, 16):08x}" if kind in {"function", "global"} else address
        field = "global_name" if kind == "global" and item["field"] == "name" else item["field"]
        if (report_va, field) not in seen:
            divergences.append(
                {
                    "va": report_va,
                    "field": field,
                    "local": str(item["local"] or ""),
                    "binsync": str(item["remote"] or ""),
                    "kind": item["action"],
                }
            )
            seen.add((report_va, field))

    if json_output:
        result: dict[str, object] = {
            "state_dir": str(state_dir),
            "divergences": len(divergences),
            "skipped": skipped,
            "manifest": manifest,
            "health": health,
        }
        if module is not None:
            result["module"] = wanted_module
        if divergences:
            result["items"] = divergences
        if new_in_binsync:
            result["new_in_binsync"] = new_in_binsync
        json_print(result)
        if divergences or health["blocked"] or health["pending"]["deletion_required"]:
            raise typer.Exit(code=EXIT_MISMATCH)
        return

    for message in sync_health_messages(health):
        console.print(message, markup=False)
    if health["blocked"] or health["pending"]["deletion_required"]:
        console.print("[yellow]Sync requires resolution; see --json health.items.[/yellow]")
        raise typer.Exit(code=EXIT_MISMATCH)
    if not divergences:
        console.print("[green]No divergences — rebrew and BinSync are in sync.[/green]")
        return

    table = TerminalTable(title=f"BinSync divergences ({len(divergences)})", show_lines=False)
    table.add_column("VA", style="cyan", no_wrap=True)
    table.add_column("Field")
    table.add_column("Local", overflow="fold")
    table.add_column("BinSync", style="bold", overflow="fold")
    table.add_column("Kind", style="dim")
    for d in divergences[:200]:
        table.add_row(
            d.get("va", ""),
            d.get("field", ""),
            d.get("local", ""),
            d.get("binsync", ""),
            d.get("kind", ""),
        )
    console.print(table)
    if len(divergences) > 200:
        console.print(f"[dim]… and {len(divergences) - 200} more (see --json)[/dim]")
    raise typer.Exit(code=EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    run_standalone(main)


if __name__ == "__main__":
    main_entry()
