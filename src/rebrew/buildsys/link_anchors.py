"""Generate target-scoped linker anchors from source identities and explicit storage choices."""

lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import EXIT_MISMATCH, TargetOption, error_exit, json_print, require_config
lazy from rebrew.c_syntax.parser import find_variable_roles
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.metadata.bindings import FUNCTION_KINDS, iter_source_bindings
lazy from rebrew.source.c_rename import ParsedSource, all_definitions_by_name
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import atomic_write_text, preset_module_key

app = typer.Typer(
    help="Generate VA-ordered native function anchors and explicitly selected data anchors.",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew build anchors --target server.dll --output layout/game-includes.rsp\n\n"
        "  rebrew build anchors --data-source src/data.c --dry-run\n\n"
        "Data sources are explicit storage choices; declarations and static definitions are excluded."
    ),
)


def anchor_symbols(
    cfg: ProjectConfig, data_sources: list[Path], symbols: list[str], data_prefix: str
) -> dict[str, Any]:
    """Build the selected target's linker response-file data.

    Order non-library function symbols verbatim by VA, then append sorted
    external data definitions from *data_sources* (with *data_prefix*) and
    explicit *symbols*. Keep the first occurrence of each symbol.
    """
    target_module_name = target_module(cfg)
    target_key = preset_module_key(target_module_name or "")
    rows: dict[int, str] = {}
    for _path, annotations in iter_source_bindings(
        list(iter_sources(cfg)),
        target=target_module_name,
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
        inventory_only=True,
    ):
        for ann in annotations:
            if ann.kind not in FUNCTION_KINDS or ann.kind == "LIBRARY":
                continue
            if preset_module_key(ann.module) != target_key:
                continue
            if not ann.symbol:
                raise ValueError(f"function 0x{ann.va:x} has no native symbol")
            if ann.va in rows and rows[ann.va] != ann.symbol:
                raise ValueError(f"conflicting symbols for 0x{ann.va:x}")
            rows[ann.va] = ann.symbol
    data: set[str] = set()
    for path in data_sources:
        path = path if path.is_absolute() else cfg.root / path
        source = path.read_text(encoding="utf-8", errors="surrogateescape")
        parsed = ParsedSource.parse(source)
        defs_by_name = all_definitions_by_name(parsed)
        external_vars = {
            name
            for name, defns in defs_by_name.items()
            if any(d.kind == "variable" and not d.static for d in defns)
        }
        if "dllimport" in source:
            owners, _, _ = find_variable_roles(source)
            external_vars &= owners
        data.update(data_prefix + name for name in external_vars)
    ordered = list(dict.fromkeys([*(rows[va] for va in sorted(rows)), *sorted(data), *symbols]))
    for symbol in ordered:
        if not symbol or any(ch.isspace() or ch in '";\x00' for ch in symbol):
            raise ValueError(f"invalid linker symbol: {symbol!r}")
    return {
        "target": cfg.target_name,
        "functions": len(rows),
        "data": len(data),
        "symbols": ordered,
        "text": "".join(f"/INCLUDE:{symbol}\n" for symbol in ordered),
    }


@app.callback(invoke_without_command=True)
def main(
    output: Path | None = typer.Option(None, "--output", "-o", help="Response file to write"),
    data_sources: list[Path] | None = typer.Option(
        None, "--data-source", help="Anchor external definitions from this source (repeatable)"
    ),
    symbols: list[str] | None = typer.Option(
        None, "--symbol", help="Additional native linker symbol (repeatable)"
    ),
    data_prefix: str = typer.Option(
        "", help="Explicit native decoration prefix for selected data definitions"
    ),
    check: bool = typer.Option(
        False, "--check", help="Fail when the response file differs; requires --output"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Preview or emit a response file without changing managed identities."""
    cfg = require_config(target=target, json_mode=json_output)
    if check and output is None:
        error_exit("--check requires --output", json_mode=json_output)
    try:
        report = anchor_symbols(cfg, data_sources or [], symbols or [], data_prefix)
        destination = output if output is None or output.is_absolute() else cfg.root / output
        # newline="": a CRLF .rsp (Windows editor) must read as drift from the
        # canonical LF text, not collapse to it under universal-newline reads.
        drift = destination is not None and (
            not destination.is_file()
            or destination.read_text(encoding="utf-8", newline="") != report["text"]
        )
        if destination is not None and not check and not dry_run:
            destination.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(destination, report["text"])
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(
            {
                **report,
                "output": str(destination) if destination is not None else None,
                "drift": drift,
            }
        )
    else:
        print(report["text"], end="")
    if check and drift:
        raise typer.Exit(EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
