"""switch.py — jump-table switch dispatch decoding.

MSVC compiles ``switch`` statements on 32-bit x86 into a bounds-checked
indirect jump::

    cmp  ecx, 0xb            ; index bounds check
    ja   default
    jmp  dword ptr [edx*4 + 0x1031240]   ; dispatch table

The 32-bit entries at ``0x1031240 + index*4`` are the case-handler
addresses.  ``rebrew binary switches <va>`` locates these dispatches inside a
function and prints the case table — index → handler VA → known function
name — so a jump-table function's structure is visible before writing a
single line of C (the "jump-table switch" category of functions that
manual decompilation has to untangle by hand).

Detection is pattern-based (indirect ``jmp`` through a scaled register
against a table address) and best-effort: functions with no such dispatch
yield an empty result, and unresolvable entries are shown as raw VAs.
"""

from __future__ import annotations

lazy import logging
lazy import struct
lazy from bisect import bisect_right
lazy from collections.abc import Callable
lazy from typing import Any

import typer
lazy import capstone

from rebrew.cli import (
    EXIT_OK,
    TargetOption,
    all_items_option,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    select_output_fields,
)
lazy from rebrew.binary.analysis import capstone_handle
lazy from rebrew.binary.jump_table import (
    BOUND_WINDOW,
    MAX_TABLE_ENTRIES,
    dispatch_operand_insn,
    index_bound,
)
lazy from rebrew.config import arch_byte_order
lazy from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
lazy from rebrew.formats.binary_model import mapped_sections
lazy from rebrew.utils import TerminalTable, byte_size, counted, parse_int_literal, untrusted_ident

#: TerminalTable rows shown in the human table before collapsing the rest.
_MAX_TABLE_ROWS = 24

_ExtentIndex = tuple[list[int], list[int], list[int]]


def _section_extent_index(info: Any) -> _ExtentIndex:
    """Sorted section starts, ends, and prefix-max ends for O(log S) containment checks."""
    ordered = sorted((s.va, s.va + (s.size or s.raw_size)) for s in mapped_sections(info))
    extent_starts = [lo for lo, _hi in ordered]
    extent_ends = [hi for _lo, hi in ordered]
    prefix_max_ends: list[int] = []
    running_max = 0
    for hi in extent_ends:
        running_max = max(running_max, hi)
        prefix_max_ends.append(running_max)
    return extent_starts, extent_ends, prefix_max_ends


def _x86_mode_and_width(cfg: Any) -> tuple[int, int]:
    arch = str(getattr(cfg, "arch", "") or "")
    if arch == "x86_16":
        return capstone.CS_MODE_16, 2
    if arch == "x86_64":
        return capstone.CS_MODE_64, 8
    return capstone.CS_MODE_32, 4


def _find_switches_impl(
    cfg: Any,
    va: int,
    window: int = 512,
    *,
    info: Any | None = None,
    md_lite: Any | None = None,
    md_detail: Any | None = None,
    entry_width: int | None = None,
    extent_index: _ExtentIndex | None = None,
) -> list[dict[str, Any]]:
    try:
        # One BinaryInfo for the function window and every dispatch table:
        # extract_raw_bytes + a second load_binary per table was N+1 work.
        if info is None:
            info = load_binary(cfg.target_binary)
        raw = extract_bytes_at_va(info, va, window, trim_padding=False) or b""
    except Exception:  # missing/unreadable binary → no dispatch
        # WARNING, not DEBUG (dropped by default): otherwise an unreadable
        # binary looks like one with no dispatch. The empty result stands.
        logging.getLogger(__name__).warning(
            "switch dispatch read failed at 0x%x from %s; reporting no dispatch",
            va,
            cfg.target_binary,
            exc_info=True,
        )
        return []
    if not raw or b"\xff" not in raw:
        return []

    if md_lite is None or entry_width is None:
        cs_mode, entry_width = _x86_mode_and_width(cfg)
        md_lite = capstone_handle(capstone.CS_ARCH_X86, cs_mode, detail=False)
    else:
        cs_mode = None
    # Two-phase: ``--all`` scans every function, most of which have no indirect
    # jump. Screen cheaply with disasm_lite before materializing detail CsInsns.
    if not any(
        mnem == "jmp" and "[" in op_str for _, _, mnem, op_str in md_lite.disasm_lite(raw, va)
    ):
        return []
    if md_detail is None:
        if cs_mode is None:
            cs_mode, _ = _x86_mode_and_width(cfg)
        md_detail = capstone_handle(capstone.CS_ARCH_X86, cs_mode, detail=True)
    insns = list(md_detail.disasm(raw, va))
    if not insns:
        return []

    results: list[dict[str, Any]] = []
    for idx, insn in enumerate(insns):
        if insn.mnemonic != "jmp":
            continue
        operand = dispatch_operand_insn(insn, entry_width)
        if operand is None:
            continue
        index_reg, table_va = operand
        bounds = index_bound(insns[max(0, idx - BOUND_WINDOW) : idx], index_reg)
        if extent_index is None:
            extent_index = _section_extent_index(info)
        cases = _read_table(
            cfg, table_va, bounds, entry_width, info=info, extent_index=extent_index
        )
        results.append(
            {
                "jmp_va": insn.address,
                "index_reg": index_reg,
                "table_va": table_va,
                "bounds": bounds,
                "cases": cases,
                "entries": len(cases),
                "entry_width": entry_width,
            }
        )
    return results


def find_switches(cfg: Any, va: int, window: int = 512) -> list[dict[str, Any]]:
    """Locate jump-table dispatches in the function at *va*.

    Returns a list of dispatch dicts::

        {
            "jmp_va": 0x1031217,        # address of the indirect jmp
            "index_reg": "edx",         # scaled index register
            "table_va": 0x1031240,      # dispatch table address
            "bounds": 0xb,              # max index (cmp reg, N), or None
            "cases": [(0, 0x103121d), ...],  # (index, handler_va)
            "entries": 12,              # table entries read
            "entry_width": 4,           # table entry size in bytes
        }

    Best-effort: empty list when the window has no indirect dispatch.

    The disassembler mode and entry width follow the target arch: 16-bit
    targets decode in 16-bit mode with 2-byte entries, 64-bit targets in
    64-bit mode with 8-byte entries, anything else (or an unknown arch) in
    32-bit mode with 4-byte entries.  16-bit dispatches have no scaled
    index (no SIB byte) — the entry count comes from the bounds check only.
    """
    return _find_switches_impl(cfg, va, window)


_DEFAULT_FIND_SWITCHES = find_switches


def _entry_encoding(image: Any, table: Any, targets: list[int]) -> str:
    """Classify entries only when the loaded bytes reproduce all reported targets."""
    width = table.entry_size
    if width not in (1, 2, 4, 8):
        return "unknown"
    loader = image.project.loader
    n_targets = len(targets)
    try:
        raw = loader.memory.load(table.addr, n_targets * width)
    except KeyError:
        return "unknown"
    if len(raw) != n_targets * width:
        return "unknown"
    prefix = "<" if image.project.arch.memory_endness == "Iend_LE" else ">"
    ufmt = {1: "B", 2: "H", 4: "I", 8: "Q"}[width]
    values = list(struct.unpack(f"{prefix}{n_targets}{ufmt}", raw))
    if values == targets:
        return "absolute"
    sfmt = {1: "b", 2: "h", 4: "i", 8: "q"}[width]
    signed_values = struct.unpack(f"{prefix}{n_targets}{sfmt}", raw)
    base_addr = table.addr
    if [base_addr + v for v in signed_values] == targets:
        return "table-relative"
    mapped_base = loader.main_object.mapped_base
    if [mapped_base + value for value in values] == targets:
        return "image-relative"
    return "unknown"


def _angr_switches(image: Any, va: int, window: int) -> list[dict[str, Any]]:
    """Report primary CFGFast switch tables belonging to this function and window."""
    main_object = image.project.loader.main_object
    start = image.mapped(va)
    if not main_object.contains_addr(start):
        return []
    cfg = image.cfg
    function = cfg.kb.functions.get(start)
    if function is None:
        return []
    tables = cfg.jump_tables
    found = []
    for block in sorted(function.block_addrs_set & tables.keys()):
        jump = tables[block]
        jmp_va = image.linked(jump.ins_addr)
        if jump.jumpkind != "Ijk_Boring" or not jump.jumptable or not jump.jumptables:
            continue
        if not va <= jmp_va < va + window:
            continue
        node = cfg.model.get_any_node(block)
        if node is None:
            continue
        # A delay slot can follow the jump. Count only the jump's own bytes.
        end = next(
            (addr for addr in node.instruction_addrs if addr > jump.ins_addr), node.addr + node.size
        )
        if end > start + window:
            continue
        table = jump.jumptables[0]
        # Computed jumps without a backing table provide no table bytes to inspect.
        if table.addr is None or not main_object.contains_addr(table.addr):
            continue
        targets = table.entries[:MAX_TABLE_ENTRIES]
        cases = [
            (i, image.linked(addr))
            for i, addr in enumerate(targets)
            if main_object.contains_addr(addr)
        ]
        if not cases:
            continue
        found.append(
            {
                "jmp_va": jmp_va,
                "index_reg": None,
                "table_va": image.linked(table.addr),
                "bounds": None,
                "cases": cases,
                "entries": len(cases),
                "entry_width": table.entry_size,
                "source": "angr",
                "entry_encoding": _entry_encoding(image, table, targets),
                "entries_guessed": table.entries_guessed,
                "truncated": len(targets) < len(table.entries),
            }
        )
    return found


def _switch_scanner(
    cfg: Any, window: int, use_angr: bool, json_output: bool
) -> Callable[[int, int], list[dict[str, Any]]]:
    """A scan of the function at an address, whose instructions are read up to its size.

    A size of 0 is unknown and leaves *window* as the only limit. The CFG is built on the
    first fallback in this invocation.
    """
    image = None
    arch = getattr(cfg, "arch", "")
    use_native = not use_angr or not arch or arch in {"x86_16", "x86_32", "x86_64"}
    shared_info: Any | None = None
    shared_extents: _ExtentIndex | None = None
    shared_lite: Any | None = None
    shared_detail: Any | None = None
    shared_width: int | None = None
    info_loaded = False

    def scan(va: int, size: int) -> list[dict[str, Any]]:
        nonlocal \
            image, \
            shared_info, \
            shared_extents, \
            shared_lite, \
            shared_detail, \
            shared_width, \
            info_loaded
        # A dispatch behind the function's end belongs to another function. Its table may lie
        # anywhere, so only the instructions are limited.
        reach = min(window, size) if size > 0 else window
        # The native pattern decoder is x86-only. Other architectures go straight to CFGFast.
        if not use_native:
            rows: list[dict[str, Any]] = []
        elif find_switches is _DEFAULT_FIND_SWITCHES:
            if not info_loaded:
                info_loaded = True
                try:
                    shared_info = load_binary(cfg.target_binary)
                    shared_extents = _section_extent_index(shared_info)
                    cs_mode, shared_width = _x86_mode_and_width(cfg)
                    shared_lite = capstone_handle(capstone.CS_ARCH_X86, cs_mode, detail=False)
                    shared_detail = capstone_handle(capstone.CS_ARCH_X86, cs_mode, detail=True)
                except Exception:
                    shared_info = None
            rows = _find_switches_impl(
                cfg,
                va,
                window=reach,
                info=shared_info,
                md_lite=shared_lite,
                md_detail=shared_detail,
                entry_width=shared_width,
                extent_index=shared_extents,
            )
        else:
            rows = find_switches(cfg, va, window=reach)
        if not use_angr or any(row["entries"] for row in rows):
            return rows

        from rebrew.angr_analysis import AngrAnalysisError, AngrImage

        try:
            if image is None:
                image = AngrImage(cfg.target_binary)
            return _angr_switches(image, va, reach) or rows
        except AngrAnalysisError as exc:
            error_exit(str(exc), json_mode=json_output)

    return scan


def _dispatch_operand(index_reg: str | None, table_va: int, entry_width: int) -> str:
    """Render the dispatch operand as decoded, for the human header.

    The width/scale follow the target arch: a 64-bit target reads a qword
    table with a *8 scale, a 16-bit dispatch has no SIB byte (base-only, no
    scale; the index is doubled into the base beforehand), and other targets
    use dword entries with *4.
    """
    if entry_width == 8:
        return f"qword ptr [{index_reg}*8 + 0x{table_va:08x}]"
    if entry_width == 2:
        return f"word ptr [{index_reg} + 0x{table_va:08x}]"
    return f"dword ptr [{index_reg}*4 + 0x{table_va:08x}]"


def _read_table(
    cfg: Any,
    table_va: int,
    bounds: int | None,
    entry_width: int = 4,
    *,
    info: Any | None = None,
    extent_index: _ExtentIndex | None = None,
) -> list[tuple[int, int]]:
    """Read the dispatch table entries as ``(index, target_va)`` pairs.

    With a known bound, scan through the maximum index and skip invalid
    targets without renumbering cases. Otherwise stop at the first target
    outside the image or the entry cap. Return ``[]`` for an unreadable table.
    *info* reuses a BinaryInfo already loaded by :func:`find_switches`.
    """
    count = (bounds + 1) if bounds is not None else MAX_TABLE_ENTRIES
    count = max(1, min(count, MAX_TABLE_ENTRIES))
    if info is None:
        try:
            info = load_binary(cfg.target_binary)
        except Exception:  # unreadable binary → no table
            # WARNING, not DEBUG (dropped by default): otherwise an unreadable
            # binary looks like a table with no entries. The empty result stands.
            logging.getLogger(__name__).warning(
                "switch table load failed for %s at 0x%x; reporting no entries",
                cfg.target_binary,
                table_va,
                exc_info=True,
            )
            return []
    raw = extract_bytes_at_va(info, table_va, count * entry_width, trim_padding=False) or b""
    if len(raw) < entry_width:
        return []

    # x86 tables are little-endian, but read the image's own byte order (via
    # arch_byte_order, the same helper data.scan and catalog.registry use) so a big-endian
    # image is not byte-reversed.  The arch comes from the image; fall back to
    # the cfg arch, then little-endian (x86 default).
    image_arch = str(getattr(info, "arch", "") or "") or str(getattr(cfg, "arch", "") or "")
    image_endian = getattr(info, "endian", "") or ""
    order = arch_byte_order(image_arch, image_endian)
    fmt_char = {2: "H", 4: "I", 8: "Q"}.get(entry_width, "I")
    unpack_entry = struct.Struct(f"{order}{fmt_char}").unpack_from

    # Sorted extents + prefix-max ends, built once per table (or reused from
    # the scanner): a linear ``any(...)`` scan per entry was O(sections) per
    # target. Same walk back over overlaps as ``binary_model.section_at_va``.
    if extent_index is None:
        extent_index = _section_extent_index(info)
    extent_starts, extent_ends, prefix_max_ends = extent_index

    def _in_image(target: int) -> bool:
        at = bisect_right(extent_starts, target) - 1
        while at >= 0:
            if target >= prefix_max_ends[at]:
                return False
            if target < extent_ends[at]:
                return True
            at -= 1
        return False

    entries: list[tuple[int, int]] = []
    raw_len = len(raw)
    for i in range(count):
        off = i * entry_width
        if off + entry_width > raw_len:
            break
        target = unpack_entry(raw, off)[0]
        # A bounded table can contain an unused slot, as in the MSVC byte-tail
        # dispatch whose slot 0 overlaps the preceding jump.
        if not _in_image(target):
            if bounds is not None:
                continue
            break
        entries.append((i, target))
    return entries


def _resolve_name(cfg: Any, va: int, func_lookup: dict[int, tuple[str, str]] | None = None) -> str:
    """Function-list / registry name for *va*, or ``""``.

    Building the lookup scans the whole source tree, so callers resolving
    many addresses pass a shared *func_lookup* instead of paying one tree
    scan per address."""
    try:
        if func_lookup is None:
            from rebrew.binary.asm import build_function_lookup

            func_lookup = build_function_lookup(cfg)
        name, _status = func_lookup.get(va, ("", ""))
        return name
    except Exception:  # best-effort naming
        logging.getLogger(__name__).debug("function name lookup failed for 0x%x", va, exc_info=True)
        return ""


app = typer.Typer(
    help="Decode jump-table switch dispatches in a function (case → handler map).",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary switches 0x10311e0  # Show all switch dispatches\n\n"
        "  rebrew binary switches 0x10311e0 --json\n\n"
        "  rebrew binary switches 0x10311e0 --window 1024  # Wider disassembly window\n\n"
        "  rebrew binary switches --all --offset 20 --limit 10 --json\n"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context = None,  # ty: ignore[invalid-parameter-default] -- typer injects Context
    va: str | None = typer.Argument(None, help="Function VA in hex (omit with --all)"),
    window: int = typer.Option(
        512,
        "--window",
        min=1,
        help="Bytes to read. Without this option also not past the function's end.",
    ),
    all_functions: bool = all_items_option("function-list entry"),
    use_angr: bool = typer.Option(
        False,
        "--angr",
        help="Try CFGFast when the pattern scan finds no dispatch (requires the prove extra)",
    ),
    limit: int | None = typer.Option(
        None,
        "--limit",
        help="Maximum --all hits to list (0 = none; omitted = unlimited)",
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many --all hits before listing"),
    fields: str | None = typer.Option(
        None, "--fields", help="Comma-separated JSON fields (with --all)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Decode jump-table switches in the function at VA (or scan all with --all)."""
    cfg = require_config(target=target, json_mode=json_output)
    from rebrew.cli import parse_va

    selected_all = select_output_fields(
        fields, ("va", "name", "dispatches", "cases"), json_mode=json_output
    )
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)

    if all_functions:
        _scan_all(
            cfg,
            window,
            json_output,
            use_angr=use_angr,
            offset=offset_val,
            limit=limit_val,
            selected_fields=selected_all,
        )
        return

    if va is None:
        error_exit(
            "Specify a function VA (e.g. rebrew binary switches 0x10311e0) or --all to scan every function.",
            json_mode=json_output,
            kind="usage",
        )
    va_int = parse_va(va, json_mode=json_output)
    if not cfg.target_binary.exists():
        error_exit(f"Binary not found at {cfg.target_binary}", json_mode=json_output)

    from rebrew.catalog import cached_function_by_va

    size = cached_function_by_va(cfg).get(va_int, {}).get("size")
    size = size if type(size) is int else 0
    # An explicit window reads past the function's end, for a size that is wrong.
    source = ctx.get_parameter_source("window") if ctx else None
    limit_size = 0 if source is not None and source.name == "COMMANDLINE" else size
    switches = _switch_scanner(cfg, window, use_angr, json_output)(va_int, limit_size)
    if json_output:
        json_print({"va": f"0x{va_int:08x}", "switches": switches})
        return

    if not switches:
        if 0 < limit_size <= window:
            console.print(
                f"No jump-table dispatch found in the {byte_size(size)} of the function "
                f"at 0x{va_int:08x}."
            )
        else:
            rest = f"; the function has {byte_size(size)}" if size > window else ""
            console.print(
                f"No jump-table dispatch found in the first {byte_size(window)} "
                f"at 0x{va_int:08x}{rest}."
            )
            if rest:
                console.print(f"[bold]hint:[/bold] --window {size} reads all of it")
        raise typer.Exit(code=EXIT_OK)

    # One shared lookup for every handler row; a tree scan per row would
    # dominate the command's runtime on large projects.
    from rebrew.binary.asm import build_function_lookup

    try:
        func_lookup: dict[int, tuple[str, str]] | None = build_function_lookup(cfg)
    except Exception:  # best-effort naming
        # WARNING, not DEBUG (dropped by default): a failed lookup must not
        # read as "handlers genuinely unnamed". Dispatch data still prints.
        logging.getLogger(__name__).warning(
            "function lookup build failed; handler names unresolved", exc_info=True
        )
        func_lookup = None

    for sw in switches:
        # The operand's `[...]` would otherwise be parsed as Rich markup and
        # swallowed, so the header showed only "jmp dword ptr".
        from rich.markup import escape

        if sw.get("source") == "angr":
            detail = sw["entry_encoding"]
            if sw["entries_guessed"]:
                detail += ", guessed entries"
            if sw["truncated"]:
                detail += ", truncated"
            console.print(
                f"[bold]Dispatch at 0x{sw['jmp_va']:08x}:[/] CFGFast table at 0x{sw['table_va']:08x} ({detail})"
            )
        else:
            operand = _dispatch_operand(sw["index_reg"], sw["table_va"], sw["entry_width"])
            console.print(f"[bold]Dispatch at 0x{sw['jmp_va']:08x}:[/] jmp {escape(operand)}")
        if sw["bounds"] is not None:
            console.print(
                f"  bounds: index up to 0x{sw['bounds']:x} ({counted(sw['entries'], 'entry')})"
            )
        shown = [
            (index, handler_va, _resolve_name(cfg, handler_va, func_lookup))
            for index, handler_va in sw["cases"][:_MAX_TABLE_ROWS]
        ]
        named = any(name for _index, _va, name in shown)
        table = TerminalTable()
        table.add_column("Case", justify="right")
        table.add_column("Handler VA")
        if named:
            table.add_column("Function")
        for index, handler_va, name in shown:
            row = [f"{index}", f"0x{handler_va:08x}"]
            table.add_row(*row, *([untrusted_ident(name)] if named else []))
        console.print(table)
        if len(sw["cases"]) > len(shown):
            console.print(f"[dim]{len(sw['cases']) - len(shown):,} more cases, see --json.[/dim]")


def _scan_all(
    cfg: Any,
    window: int,
    json_output: bool,
    *,
    use_angr: bool = False,
    offset: int = 0,
    limit: int | None = None,
    selected_fields: tuple[str, ...] = (),
) -> None:
    """Scan every discovery entry and report those containing dispatches.

    Recon pass for the "which of my remaining functions are switch
    dispatches?" question — each function is disassembled up to its size in the
    inventory, at most *window* bytes, and checked for an indirect jump-table jmp.  *offset* / *limit*
    page the ranked hit list; ``count`` stays the unpaged total.
    """
    from rebrew.catalog import cached_function_list

    funcs = cached_function_list(cfg)
    if not funcs:
        error_exit(
            "No function inventory (needed for --all); run 'rebrew intake' or "
            "'rebrew binary functions' first",
            json_mode=json_output,
        )

    found: list[dict[str, Any]] = []
    scan = _switch_scanner(cfg, window, use_angr, json_output)
    for func in funcs:
        va = func.get("va")
        if va is None:
            continue
        if type(va) is int:
            va_int = va
        else:
            try:
                # Accept both 0x-prefixed hex strings and decimal inventory VAs.
                va_int = parse_int_literal(str(va))
            except ValueError:
                continue
        size = func.get("size")
        switches = scan(va_int, size if type(size) is int else 0)
        if switches:
            name = func.get("name") or f"fcn.{va_int:08x}"
            found.append(
                {
                    "va": f"0x{va_int:08x}",
                    "name": name,
                    "dispatches": len(switches),
                    "cases": sum(s["entries"] for s in switches),
                }
            )

    ranked = sorted(found, key=lambda x: -x["dispatches"])
    total = len(ranked)
    paged = ranked[offset:]
    if limit is not None:
        paged = paged[:limit]
    truncated = page_truncated(total, offset, len(paged))

    if json_output:
        json_print(
            {
                "scanned": "all",
                "count": total,
                "offset": offset,
                "limit": limit,
                "truncated": truncated,
                "with_dispatches": (
                    [{key: row[key] for key in selected_fields} for row in paged]
                    if selected_fields
                    else paged
                ),
            }
        )
        return

    if total == 0:
        console.print("No function-list entry has a jump-table dispatch.")
        raise typer.Exit(code=EXIT_OK)
    console.print(f"[bold]{counted(total, 'function')} with jump-table dispatches[/]")
    print_truncated_if(truncated, len(paged), total, offset, limit)
    table = TerminalTable()
    for label in ("VA", "Function"):
        table.add_column(label)
    for label in ("Dispatches", "Cases"):
        table.add_column(label, justify="right")
    for f in paged:
        table.add_row(
            f"{f['va']}", untrusted_ident(f["name"]), f"{f['dispatches']:,}", f"{f['cases']:,}"
        )
    console.print(table)
    if paged:
        console.print(
            f"rebrew binary switches VA{' --angr' if use_angr else ''} shows the cases of a function"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
