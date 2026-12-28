"""extract.py - Extract and disassemble functions from the target binary.

Reads the discovery inventory (function_structure.json), auto-detects
already-reversed VAs from the project's src directory, and lets you
list/extract/batch the remaining candidates.

Usage:
    rebrew binary extract list                # List unreversed candidates
    rebrew binary extract show 0x10001860     # Extract + disasm one VA
    rebrew binary extract batch 20            # Extract first 20 smallest
    rebrew binary extract batch 20 --start 10 # Offset into sorted list
"""

from __future__ import annotations

import logging
import re
lazy from operator import itemgetter
lazy from pathlib import Path

import typer

from rebrew.cli import (
    EXIT_ERROR,
    EXIT_MISMATCH,
    TargetOption,
    console,
    error_exit,
    error_text,
    json_print,
    option_default,
    page_truncated,
    page_window,
    parse_va,
    print_truncated_if,
    require_config,
    require_non_negative,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.binary.asm import disasm_bytes, terminal_listing
lazy from rebrew.catalog import cached_function_list, scan_reversed_dir
lazy from rebrew.config import ProjectConfig, inventory_path_for
lazy from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.utils import TerminalTable, atomic_write_bytes, byte_size, counted, try_parse_int

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Auto-detect reversed VAs
# ---------------------------------------------------------------------------


def detect_reversed_vas(src_dir: Path, cfg: ProjectConfig | None = None) -> set[int]:
    """Return function VAs bound to sources, excluding STUB-kind placeholders."""
    if not src_dir.exists():
        return set()
    return {
        entry.va
        for entry in scan_reversed_dir(src_dir, cfg=cfg, similarity=False)
        # GLOBAL/DATA are data symbols. A `STUB` row is a pre-skeleton
        # placeholder (no body, no SIZE), so it stays an extract candidate.
        if entry.is_function and entry.kind != "STUB"
    }


def load_functions(cfg: ProjectConfig) -> list[dict[str, int | str]]:
    """Load the discovery inventory (function_structure.json)."""

    inv = inventory_path_for(cfg.reversed_dir, cfg)
    if not inv.exists():
        raise FileNotFoundError(
            f"No function inventory at {inv}; run 'rebrew intake' or "
            "'rebrew binary functions' first"
        )
    functions: list[dict[str, int | str]] = []
    append = functions.append
    for fn in cached_function_list(cfg):
        # try_parse_int, not bare int(): a hand-edited float size (12.9)
        # must fail loudly instead of truncating to a 12-byte extent, and
        # a bool is not a VA/size. Exact ``type(v) is int`` excludes bools.
        raw_va = fn["va"]
        va = raw_va if type(raw_va) is int else try_parse_int(raw_va)
        raw_size = fn["size"]
        size = raw_size if type(raw_size) is int else try_parse_int(raw_size)
        if va is None or size is None:
            raise ValueError(f"malformed function inventory entry: {fn!r}")
        raw_name = fn["name"]
        append(
            {"va": va, "size": size, "name": raw_name if type(raw_name) is str else str(raw_name)}
        )
    return functions


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_list(
    candidates: list[tuple[int, int, str]],
    *,
    total: int | None = None,
    offset: int = 0,
    limit: int | None = None,
) -> None:
    """List candidate functions.

    *candidates* is the page to render. *total* is the unpaged count (defaults
    to ``len(candidates)``); with a short page, print the truncated notice.
    """
    total_count = len(candidates) if total is None else total
    table = TerminalTable(title=f"Candidates ({total_count}, sorted by size)")
    table.add_column("#", justify="right", style="bold")
    table.add_column("VA")
    table.add_column("Size", justify="right")
    table.add_column("Name")
    for i, (va, size, name) in enumerate(candidates):
        table.add_row(str(offset + i), f"0x{va:08x}", f"{byte_size(size)}", untrusted_ident(name))
    print_truncated_if(
        page_truncated(total_count, offset, len(candidates)),
        len(candidates),
        total_count,
        offset,
        limit,
    )
    console.print(table)


def cmd_extract(
    binary_info: BinaryInfo,
    candidates: list[tuple[int, int, str]],
    target_va: int,
    bin_dir: Path,
    cfg: ProjectConfig | None = None,
    *,
    json_output: bool = False,
) -> None:
    """Extract and disassemble a single function."""
    for va, size, name in candidates:
        if va == target_va:
            code = extract_bytes_at_va(binary_info, va, size) or b""
            if code == b"":
                error_exit(
                    f"Failed to extract bytes at VA 0x{va:08x}",
                    json_mode=json_output,
                    code=EXIT_ERROR,
                )
            try:
                asm_text = disasm_bytes(code, va, cfg=cfg)
            except RuntimeError as e:
                error_exit(str(e), json_mode=json_output, code=EXIT_ERROR)

            bin_dir.mkdir(parents=True, exist_ok=True)
            bin_path = bin_dir / f"func_0x{va:08X}.bin"
            atomic_write_bytes(bin_path, code)

            if json_output:
                json_print(
                    {
                        "status": "OK",
                        "name": name,
                        "va": f"0x{va:08x}",
                        "size": len(code),
                        "hex": code.hex(),
                        "asm": asm_text,
                        "bin_path": str(bin_path),
                    }
                )
                return

            console.print(
                f"[bold]{untrusted_ident(name)}[/bold]  0x{va:08x}  {byte_size(len(code))}"
            )
            console.print(f"Hex: {code.hex()}")
            console.print()
            console.print(_shown(asm_text), markup=False, highlight=False, soft_wrap=True)
            console.print(f"\nWrote {untrusted_ident(bin_path)}")
            return
    error_exit(
        f"VA 0x{target_va:08x} not found in candidate list",
        json_mode=json_output,
        code=EXIT_ERROR,
    )


def _shown(asm_text: str) -> str:
    """Disassembly with its addresses written as in ``binary asm show``."""
    asm_text = re.sub(r"(?m) +$", "", asm_text)
    asm_text = re.sub(r"(?m)^  ([0-9A-F]{8,})  ", lambda m: f"  0x{m[1].lower()}:  ", asm_text)
    if console.is_terminal:
        return terminal_listing(asm_text, console.width).removesuffix("\n")
    return asm_text


def cmd_batch(
    binary_info: BinaryInfo,
    candidates: list[tuple[int, int, str]],
    count: int,
    start: int,
    bin_dir: Path,
    cfg: ProjectConfig | None = None,
    *,
    json_output: bool = False,
    dry_run: bool = False,
) -> None:
    """Extract and disassemble a batch, exiting 1 if any selected function failed."""
    require_non_negative(count, "COUNT", json_mode=json_output)
    require_non_negative(start, "--start", json_mode=json_output)
    if not dry_run:
        bin_dir.mkdir(parents=True, exist_ok=True)
    batch = candidates[start : start + count]
    items: list[dict[str, str | int]] = []
    failed = 0

    def _record_error(va: int, size: int, name: str, err: str, console_msg: str) -> None:
        nonlocal failed
        failed += 1
        if json_output:
            items.append(
                {
                    "status": "ERROR",
                    "name": name,
                    "va": f"0x{va:08x}",
                    "size": size,
                    "error": err,
                }
            )
        else:
            console.print(f"[red bold]error:[/red bold] {error_text(console_msg)}")

    for va, size, name in batch:
        code = extract_bytes_at_va(binary_info, va, size) or b""
        if code == b"":
            _record_error(
                va,
                size,
                name,
                "Failed to extract bytes",
                f"Failed to extract bytes at VA 0x{va:08x}",
            )
            continue

        try:
            asm_text = disasm_bytes(code, va, cfg=cfg)
        except RuntimeError as e:
            # A per-function failure must not abort (and silently skip) the rest.
            _record_error(va, size, name, str(e), untrusted_ident(e))
            continue

        bin_path = bin_dir / f"func_0x{va:08X}.bin"
        if not dry_run:
            atomic_write_bytes(bin_path, code)
        elif json_output:
            items.append(
                {
                    "status": "DRY_RUN",
                    "name": name,
                    "va": f"0x{va:08x}",
                    "size": len(code),
                    "bin_path": str(bin_path),
                }
            )
            continue
        else:
            console.print(
                f"Dry run: would write {untrusted_ident(bin_path.name)} "
                f"({byte_size(len(code))}, {untrusted_ident(name)})"
            )
            continue

        if json_output:
            items.append(
                {
                    "status": "OK",
                    "name": name,
                    "va": f"0x{va:08x}",
                    "size": len(code),
                    "hex": code.hex(),
                    "asm": asm_text,
                    "bin_path": str(bin_path),
                }
            )
            continue

        console.print(f"\n[bold]{untrusted_ident(name)}[/bold]  0x{va:08x}  {byte_size(len(code))}")
        console.print(f"Hex: {code.hex()}")
        console.print()
        console.print(_shown(asm_text), markup=False, highlight=False, soft_wrap=True)

    if json_output:
        json_print(
            {
                "count": len(items),
                "failed": failed,
                "start": start,
                "requested": count,
                "results": items,
            }
        )
    if failed:
        raise typer.Exit(code=EXIT_MISMATCH)


# ---------------------------------------------------------------------------
# Main Setup
# ---------------------------------------------------------------------------


def _setup_candidates(
    target: str | None,
    json_output: bool,
    binary: Path | None,
    min_size: int,
    max_size: int | None,
    *,
    unreversed_only: bool = True,
    sort: bool = True,
) -> tuple[ProjectConfig, list[tuple[int, int, str]], Path]:
    cfg = require_config(target=target, json_mode=json_output)

    exe_path = binary or cfg.target_binary
    src_dir = cfg.reversed_dir

    try:
        funcs = load_functions(cfg)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)

    reversed_vas = detect_reversed_vas(src_dir, cfg=cfg) if unreversed_only else set()
    if unreversed_only and not json_output:
        console.print(f"{counted(len(reversed_vas), 'function')} already have source")

    candidates: list[tuple[int, int, str]] = []
    append = candidates.append
    for fn in funcs:
        raw_va = fn["va"]
        va = raw_va if type(raw_va) is int else try_parse_int(raw_va)
        raw_size = fn["size"]
        size = raw_size if type(raw_size) is int else try_parse_int(raw_size)
        if va is None or size is None:
            error_exit("malformed function inventory entry", json_mode=json_output)
        if va in reversed_vas:
            continue
        if size < min_size or (max_size is not None and size > max_size):
            continue
        raw_name = fn["name"]
        append((va, size, raw_name if type(raw_name) is str else str(raw_name)))

    if sort:
        candidates.sort(key=itemgetter(1))
    return cfg, candidates, exe_path


# ---------------------------------------------------------------------------
# CLI Application
# ---------------------------------------------------------------------------

app = typer.Typer(
    help="Extract and disassemble functions from the target binary.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary extract list\n\n"
        "  rebrew binary extract show 0x10001860\n\n"
        "  rebrew binary extract batch 20\n\n"
        "  rebrew binary extract batch 20 --start 10\n\n"
        "[dim]list/batch select unreversed inventory functions. show selects an explicit VA, including already-reversed functions. show/batch write .bin files into the configured bin_dir and print disassembly. batch exits 1 when any selected function fails, after processing the whole batch.[/dim]"
    ),
)


@app.callback()
def main() -> None:
    """Extract and disassemble functions from the target binary."""


@app.command(
    "list",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary extract list --json\n\n"
        "  rebrew binary extract list --offset 20 --limit 10 --json\n\n"
    ),
)
def list_candidates(
    binary: Path | None = typer.Option(
        None, "--binary", help="Path to DLL/EXE (default: from config)"
    ),
    min_size: int = typer.Option(8, "--min-size", help="Minimum function size", min=0),
    max_size: int = typer.Option(50000, "--max-size", help="Maximum function size", min=0),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum candidates to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many candidates before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """List unreversed candidates."""
    selected = select_output_fields(fields, ("va", "size", "name"), json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    _cfg, candidates, _exe_path = _setup_candidates(target, json_output, binary, min_size, max_size)
    total = len(candidates)
    paged = candidates[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    if json_output:
        items = [{"va": f"0x{va:08x}", "size": sz, "name": nm} for va, sz, nm in paged]
        if selected:
            items = [{key: row[key] for key in selected} for row in items]
        json_print(
            {
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "candidates": items,
            }
        )
        return
    cmd_list(paged, total=total, offset=offset_val, limit=limit_val)


@app.command(
    "show",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary extract show 0x401000 --json\n\n"
        "  rebrew binary extract show 0x401000 --dry-run"
    ),
)
def show_candidate(
    va: str = typer.Argument(..., help="VA (hex) to extract and disassemble"),
    size: int | None = typer.Option(
        None, "--size", min=1, help="Override catalog-recorded size for this extraction"
    ),
    binary: Path | None = typer.Option(
        None, "--binary", help="Path to DLL/EXE (default: from config)"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Extract and disassemble a single VA."""
    dry_run = option_default(dry_run, False)
    target_va = parse_va(va, json_mode=json_output)
    cfg, candidates, exe_path = _setup_candidates(
        target, json_output, binary, 0, None, unreversed_only=False, sort=False
    )
    # --size override: inject a synthetic candidate entry so the VA is found
    # even when the VA is absent from the inventory or its size is wrong.
    if size is not None:
        candidates = [(target_va, size, f"0x{target_va:08X}")] + [
            c for c in candidates if c[0] != target_va
        ]
    if dry_run:
        selected = next((candidate for candidate in candidates if candidate[0] == target_va), None)
        if selected is None:
            error_exit(f"VA 0x{target_va:08x} not found in inventory", json_mode=json_output)
        _, planned_size, name = selected
        bin_path = cfg.bin_dir / f"func_0x{target_va:08X}.bin"
        if json_output:
            json_print(
                {
                    "status": "DRY_RUN",
                    "dry_run": True,
                    "name": name,
                    "va": f"0x{target_va:08x}",
                    "size": planned_size,
                    "bin_path": str(bin_path),
                }
            )
        else:
            console.print(
                f"Dry run: would write {untrusted_ident(bin_path)} "
                f"({byte_size(planned_size)}, {untrusted_ident(name)})"
            )
        return
    binary_info = load_binary(exe_path)
    cmd_extract(binary_info, candidates, target_va, cfg.bin_dir, cfg=cfg, json_output=json_output)


@app.command(
    "batch",
    epilog=("[bold]Examples:[/bold]\n\n  rebrew binary extract batch --dry-run --json\n\n"),
)
def batch_candidates(
    count: int = typer.Argument(20, help="Number of functions to extract"),
    start: int = typer.Option(0, "--start", help="Start offset for batch mode"),
    binary: Path | None = typer.Option(
        None, "--binary", help="Path to DLL/EXE (default: from config)"
    ),
    min_size: int = typer.Option(8, "--min-size", help="Minimum function size", min=0),
    max_size: int = typer.Option(50000, "--max-size", help="Maximum function size", min=0),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Extract and disassemble a batch of functions."""
    cfg, candidates, exe_path = _setup_candidates(target, json_output, binary, min_size, max_size)
    binary_info = load_binary(exe_path)
    cmd_batch(
        binary_info,
        candidates,
        count,
        start,
        cfg.bin_dir,
        cfg=cfg,
        json_output=json_output,
        dry_run=dry_run,
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
