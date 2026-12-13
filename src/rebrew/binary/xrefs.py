"""xrefs.py — Cross-reference explorer: who references a given address.

Scans the binary's code sections via :func:`rebrew.binary.analysis.scan_references`
for absolute references pointing at a target VA and reports each one: the
referencing instruction's address, its kind (``call`` / ``jmp`` / ``push`` /
``iat_call`` / ...), and the disassembled instruction text.  When the target
is an import-table slot, the imported API name is resolved and shown
prominently. ``indexed_mem`` rows refer only to an encoded displacement base;
the instruction text preserves the index and scale, not a resolved API callee.

Usage:
    rebrew binary xrefs <va> [binary]
"""

from __future__ import annotations

lazy import logging
lazy from collections import Counter
lazy from collections.abc import Sequence
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_ERROR,
    TargetOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    parse_va,
    print_truncated_if,
    resolve_binary_arg,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.binary.analysis import (
    Xref,
    instruction_text,
    iter_instruction_stream,
    iter_instructions,
    scan_references,
)
lazy from rebrew.formats.binary_loader import (
    X86_MAX_INSN_BYTES,
    load_binary,
    parse_branch_immediate,
)
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.formats.import_table import parse_import_table
lazy from rebrew.utils import TerminalTable

#: Minimum length for a prefix-less all-letter hex token to read as a VA.
#: Shorter all-letter tokens (``dead``, ``beef``, ``face``) read as plain
#: words/names; a full 32-bit width (``deadbeef``) reads as an address.
_MIN_BARE_HEX_LETTERS = 8


def _looks_like_va(arg: str) -> bool:
    """True when *arg* reads as a hex/int address rather than a file path.

    Used to disambiguate ``rebrew binary xrefs <va> [binary]`` positionals — a VA
    is ``0x...`` hex or a prefix-less number with at least one digit
    (``401000``, ``1dead``), never a path or a bare word.  A bare word
    like ``dead`` parses as hex but is far likelier a name/path, so only
    a full-width all-letter token (``deadbeef``) still counts as a VA.
    """
    low = arg.strip().lower()
    if low.startswith(("0x", "-0x")):
        return True
    if not low or any(ch in low for ch in "/\\."):
        return False
    if low.startswith(("+", "-")):
        low = low[1:]
        if not low:
            return False
    if not low or any(ch not in "0123456789abcdef" for ch in low):
        return False
    if any(ch.isdigit() for ch in low):
        return True
    return len(low) >= _MIN_BARE_HEX_LETTERS


def _insn_text_by_va(info: BinaryInfo, wanted: set[int]) -> dict[int, str]:
    """Disassembly text for the instruction starting at each VA in *wanted*.

    Streams the ``.text`` scan and keeps only the requested addresses, stopping
    past the last one: the reference list is a handful of sites, so
    materialising every instruction in the section (and a dict entry for each)
    was pure waste.  VAs not covered (e.g. a missing section, or a byte the
    linear scan skipped) simply have no entry, so callers can render a blank
    cell / null.
    """
    if not wanted:
        return {}
    text = info.sections.get(".text")
    if text is None:
        if info.format == "ne":
            return {
                va: instruction_text(insns[0])
                for va in wanted
                if (insns := iter_instructions(info, va, 5))
            }
        return {}
    if info.arch != "xtensa":
        from rebrew.binary.analysis import capstone_for

        raw_len = min(text.raw_size, text.size)
        raw = info.data[text.file_offset : text.file_offset + raw_len]
        mv = memoryview(raw)
        md = capstone_for(info, detail=False)
        out: dict[int, str] = {}
        for va in wanted:
            off = va - text.va
            if 0 <= off < raw_len:
                for _addr, _size, mnem, op_str in md.disasm_lite(
                    mv[off : min(off + X86_MAX_INSN_BYTES, raw_len)], va, count=1
                ):
                    out[va] = f"{mnem} {op_str}".strip() if op_str else mnem
                    break
        return out
    last = max(wanted)
    out = {}
    for insn in iter_instruction_stream(info, text.va, text.size):
        if insn.va in wanted:
            out[insn.va] = instruction_text(insn)
            if len(out) == len(wanted):
                break
        elif insn.va > last:
            break
    return out


def _payload(
    target_va: int,
    import_name: str | None,
    refs: list[Xref],
    insns: dict[int, str],
    *,
    count: int | None = None,
) -> dict[str, Any]:
    """Build the machine-readable result dict for ``--json`` output.

    *count* is the unpaged reference total; when omitted it is ``len(refs)``.
    """
    return {
        "target": target_va,
        "import_name": import_name,
        "count": len(refs) if count is None else count,
        "refs": [
            {"kind": xref.kind, "from_va": xref.from_va, "instruction": insns.get(xref.from_va)}
            for xref in refs
        ],
    }


def build_calls_from_payload(binary: Path, start: int, size: int) -> dict[str, Any]:
    """Group decoded ``call`` instructions in the requested byte window.

    Count call sites because one import relocation can feed multiple
    register-indirect calls. Use scan_references to identify a register-cached
    import when the observed paths agree on its slot. Group unresolved
    indirect calls by operand text.
    """
    info = load_binary(binary)
    try:
        imports = parse_import_table(binary)  # {iat_va: api_name}
    except Exception:  # the import table is optional for this inventory
        # Log it, or unresolvable register calls read as "no indirect calls".
        logging.getLogger(__name__).debug(
            "import table parse failed for %s; indirect calls unresolved",
            binary,
            exc_info=True,
        )
        imports = {}

    end = start + size
    is_ne = info.format == "ne"
    insns = iter_instructions(info, start, size)

    counts: Counter[str] = Counter()
    sites: dict[str, list[int]] = {}

    def record(name: str, va: int) -> None:
        counts[name] += 1
        sites.setdefault(name, []).append(va)

    indirect_calls: list[tuple[int, str]] = []
    ne_lcalls: list[tuple[int, str]] = []
    for ins in insns:
        if ins.mnemonic == "lcall" and is_ne:
            ne_lcalls.append((ins.va, ins.op_str))
            continue
        if ins.mnemonic != "call":
            continue
        op = ins.op_str.strip()
        if op.startswith("dword ptr [0x"):
            slot = int(op[op.index("[") + 1 : op.index("]")], 16)
            record(imports.get(slot, f"[{slot:#x}]"), ins.va)
        elif (target := parse_branch_immediate(op)) is not None:
            # Canonical hex name: the ``0x…`` form above, also for the
            # decimal targets Capstone prints below 10 (``call 5``).
            record(f"{target:#x}", ins.va)
        else:
            indirect_calls.append((ins.va, op))

    # Only run the expensive whole-section reference scan when the window
    # actually contains an unresolved register-indirect call on x86-32 PE
    # (where _RegisterImportCalls tracks held IAT slots across paths).
    held: dict[int, int] = {}
    if indirect_calls and info.format == "pe" and info.arch == "x86_32":
        for ref in scan_references(info):
            if start <= ref.from_va < end and ref.kind == "iat_call":
                held[ref.from_va] = ref.to_va
    for ins_va, op in indirect_calls:
        if ins_va in held:
            record(imports.get(held[ins_va], f"[{held[ins_va]:#x}]"), ins_va)
        else:
            record(f"reg:{op}", ins_va)

    # NE far calls resolve directly from NE segment fixups without disassembling
    # every code segment in the image.
    if ne_lcalls:
        from rebrew.binary.analysis import is_inside
        from rebrew.formats.ne_analysis import NeImage, internal_far_calls

        far_calls: dict[int, int] = {}
        for (segment, site), (callee, offset) in internal_far_calls(
            NeImage.from_bytes(info.path, info.data)
        ).items():
            from_va = ((segment - 1) << 16) + site
            if not start <= from_va < end:
                continue
            destination = ((callee - 1) << 16) | offset
            if is_inside(info, destination):
                far_calls[from_va] = destination
        for ins_va, op_str in ne_lcalls:
            destination_va = far_calls.get(ins_va)
            record(
                f"{destination_va:#x}" if destination_va is not None else f"unresolved:{op_str}",
                ins_va,
            )

    return {
        "start": start,
        "size": size,
        "total_calls": sum(counts.values()),
        "callees": [
            {"name": n, "count": c, "sites": sites[n]}
            for n, c in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
    }


def build_xrefs_payload(
    binary: Path,
    target_va: int,
    kinds: Sequence[str] | None = None,
    *,
    offset: int = 0,
    limit: int | None = None,
) -> dict[str, Any]:
    """Build the cross-reference payload for *target_va* in *binary*.

    The same object the ``rebrew binary xrefs`` callback prints under ``--json``
    before the CLI adds ``offset`` / ``limit`` / ``truncated``: the target VA,
    the import-table name when the target is an IAT slot, and one
    ``{kind, from_va, instruction}`` record per reference, optionally narrowed
    to *kinds*.  *offset* / *limit* page the reference rows (scan order);
    ``count`` stays the unpaged total, and instruction text is resolved only
    for the page.  An empty reference list is a valid result.  An unreadable
    or unparsable binary propagates the underlying error.
    """
    info = load_binary(binary)
    refs = scan_references(info, target_va=target_va, include_indexed=True)
    if kinds:
        kinds_set = frozenset(kinds)
        refs = [ref for ref in refs if ref.kind in kinds_set]
    total = len(refs)
    paged = refs[offset:]
    if limit is not None:
        paged = paged[:limit]
    return _payload(
        target_va,
        parse_import_table(binary).get(target_va),
        paged,
        _insn_text_by_va(info, {ref.from_va for ref in paged}),
        count=total,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


app = typer.Typer(
    help="Show cross-references to a target address.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary xrefs 0x401000  # Who references 0x00401000\n\n"
        "  rebrew binary xrefs 0x401000 --kind call  # Only direct calls\n\n"
        "  rebrew binary xrefs 0x401000 --offset 20 --limit 10 --json\n\n"
        "  rebrew binary xrefs 0x401000 --json  # Machine-readable output\n"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    va: str = typer.Argument(..., help="Target address in hex (0x prefix optional)"),
    binary: Path | None = typer.Argument(None, help="Binary path (default: project target)"),
    kind: list[str] = typer.Option(None, "--kind", help="Only show this ref kind (repeatable)"),
    calls_from: int = typer.Option(
        0,
        "--calls-from",
        min=0,
        help="List decoded calls in this many bytes starting at VA, including resolved register-cached imports",
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum references to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many references before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Show every reference to va in the binary's code sections."""
    # Typer binds positionals in declaration order, so `va` comes first for
    # `rebrew binary xrefs <va>`.  A binary-first call (`rebrew binary xrefs game.exe
    # 0x1000`) is detected by the leading arg not looking like a VA and
    # swapped.
    if not _looks_like_va(va) and binary is not None and _looks_like_va(str(binary)):
        va, binary = str(binary), Path(va)
    elif not _looks_like_va(va) and binary is not None and not _looks_like_va(str(binary)):
        # Neither positional reads as a VA. ``binary-first`` was intended
        # (the binary path bound to ``va``), so the bad token is ``binary``;
        # naming the path would send the user to fix a valid path.
        parse_va(str(binary), json_mode=json_output)
    target_va = parse_va(va, json_mode=json_output)

    selected = select_output_fields(
        fields, ("kind", "from_va", "instruction"), json_mode=json_output
    )
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)

    binary = resolve_binary_arg(binary, target=target, json_mode=json_output)

    if calls_from:
        payload = build_calls_from_payload(binary, target_va, calls_from)
        if json_output:
            json_print(payload)
        else:
            table = TerminalTable(title=f"calls from {target_va:#x} ({calls_from} bytes)")
            table.add_column("callee")
            table.add_column("count", justify="right")
            for row in payload["callees"]:
                table.add_row(untrusted_ident(row["name"]), str(row["count"]))
            console.print(table)
            console.print(f"total calls: {payload['total_calls']}")
        return

    try:
        payload = build_xrefs_payload(binary, target_va, kind, offset=offset_val, limit=limit_val)
    except (OSError, ValueError) as exc:
        error_exit(f"failed to load binary {binary}: {exc}", json_mode=json_output, code=EXIT_ERROR)

    refs = payload["refs"]
    total = payload["count"]
    truncated = page_truncated(total, offset_val, len(refs))
    if json_output:
        json_print(
            {
                **payload,
                "refs": [{key: row[key] for key in selected} for row in refs] if selected else refs,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
            }
        )
        return

    if total == 0:
        console.print(f"no references to 0x{target_va:08X}")
        return

    print_truncated_if(truncated, len(refs), total, offset_val, limit_val)
    console.print(f"[bold]{total}[/] references to [bold]0x{target_va:08X}[/]:")
    import_name = payload["import_name"]
    if import_name is not None:
        console.print(f"[bold]target is import:[/bold] {untrusted_ident(import_name)}")
    # Kind counts cover the page (the rows below), matching the unpaged listing
    # when --limit is omitted.
    counts = Counter(ref["kind"] for ref in refs)
    if counts["indexed_mem"]:
        console.print(
            "[dim]indexed_mem: displacement bases, not resolved addresses or API callees[/dim]"
        )
    for ref_kind in sorted(counts):
        console.print(f"  [bold]{ref_kind}[/]: {counts[ref_kind]}")
    table = TerminalTable(title=f"xrefs to 0x{target_va:08X}")
    table.add_column("from_va", justify="right")
    table.add_column("kind")
    table.add_column("instruction")
    for ref in refs:  # build_xrefs_payload keeps scan_references' (from_va, to_va) order
        table.add_row(
            f"0x{ref['from_va']:08X}",
            ref["kind"],
            untrusted_ident(ref["instruction"] or ""),
        )
    console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
