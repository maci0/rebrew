"""strings.py — Extract printable strings from a binary, with cross-references.

Scans data-ish sections (``.rdata`` / ``.data`` / ``.rodata`` by default, or
an explicit ``--section`` list) for printable ASCII and UTF-16LE runs and
reports each with its VA, section, kind, and size.  With ``--xref`` the
referencing code addresses are resolved via :mod:`rebrew.binary.analysis` (``push``
/ ``mov`` / ``lea`` immediates, absolute memory operands, IAT calls) — the
"which function uses this string" recon pass.

Architecture notes:

- One ``BinaryInfo`` load (lazy LIEF) serves extraction, filtering, and
  cross-references, so a run parses the binary exactly once.
- String and reference scanning live in :mod:`rebrew.binary.analysis`; this module
  only selects sections, filters, formats, and prints.  Section defaults are
  mirrored here so the "nothing to scan" note can be detected locally.

Usage:
    rebrew binary strings [binary] [--min-len N] [--section NAME] [--filter RE] [--xref] [--json]
"""

from __future__ import annotations

lazy import re
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_ERROR,
    MIN_STRING_LEN_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    print_truncated_if,
    require_non_negative,
    resolve_binary_arg,
    select_output_fields,
    untrusted_ident,
)
lazy from rebrew.binary.analysis import Xref, iter_strings_stream, string_refs
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.utils import TerminalTable, byte_size

# Data-ish sections scanned when --section is not given; mirrors the
# analysis.py default so the "nothing to scan" note can be detected here.
DEFAULT_SECTIONS = (".rdata", ".data", ".rodata")

#: Default minimum string length when ``--min-len`` is not given.
DEFAULT_MIN_LEN = 4


def _data_sections(info: BinaryInfo) -> list[str]:
    """Return the data-ish section names present in *info* (default scan set)."""
    return [name for name in DEFAULT_SECTIONS if name in info.sections]


def _format_xrefs(refs: list[dict[str, Any]]) -> str:
    """Format *refs* as ``count: first 3 addresses and N more`` for the table."""
    if not refs:
        return "0"
    shown = ", ".join(f"0x{x['from_va']:08x}" for x in refs[:3])
    extra = f" and {len(refs) - 3} more" if len(refs) > 3 else ""
    return f"{len(refs)}: {shown}{extra}"


def collect_strings(
    binary: Path,
    *,
    min_len: int = DEFAULT_MIN_LEN,
    section_names: list[str] | None = None,
    filter_regex: str | None = None,
    xref: bool = False,
    json_output: bool = False,
    offset: int = 0,
    limit: int | None = None,
) -> dict[str, Any]:
    """Extract strings from *binary* and return the CLI's ``--json`` payload.

    Loads the binary once, scans *section_names* (or the data-ish default
    set), applies the case-insensitive *filter_regex*, and, with *xref*,
    resolves each string's referencing code addresses.  Returns
    ``{"binary", "count", "strings"}`` — the exact object ``rebrew binary strings
    --json`` prints, with one record per string (``va`` / ``section`` /
    ``kind`` / ``size`` / ``text`` / ``xrefs``).  *offset* / *limit* page the
    rows exactly as the CLI does: ``count`` stays the unpaged total, and only
    the paged rows are materialised and xref-looked-up (the xref disassembly
    itself still scans all code, as a reference may sit anywhere).

    An empty result is valid; when *json_output* is false the matching
    "nothing to scan" note is printed to stderr, mirroring the CLI.  An
    unloadable binary, a failed string analysis, or an invalid
    *filter_regex* propagates the underlying error to the caller.
    """
    # Compile the filter before loading: an invalid regex otherwise costs a
    # full binary load (and, with xrefs, a whole-.text disassembly) to fail.
    matcher = re.compile(filter_regex, re.IGNORECASE) if filter_regex is not None else None
    info = load_binary(binary)
    no_data_sections = section_names is None and not _data_sections(info)

    # Stream sections one at a time: filtered-out and off-page entries are
    # counted, never retained, so a large binary's string inventory does
    # not land in memory just to page it. ``total`` stays the unpaged
    # filtered count the CLI reports.
    total = 0
    strings: list[Any] = []
    append = strings.append
    page_end = offset + limit if limit is not None else None
    matcher_search = matcher.search if matcher is not None else None
    for entry in iter_strings_stream(info, min_len=min_len, section_names=section_names):
        if matcher_search is not None and matcher_search(entry.text) is None:
            continue
        index = total
        total += 1
        if index < offset or (page_end is not None and index >= page_end):
            continue
        append(entry)
    refs: dict[int, list[Xref]] = {}
    if xref and strings:
        refs = string_refs(info, strings)

    if not total and not json_output:
        if no_data_sections:
            # Lead with the stable phrase so narrow consoles cannot wrap it apart
            # (CliRunner uses COLUMNS≈80).
            console.print(
                f"Nothing to scan: {untrusted_ident(binary)} has no .rdata, .data or .rodata section."
            )
        elif absent := [name for name in section_names or () if name not in info.sections]:
            console.print(
                f"Nothing to scan: {untrusted_ident(binary)} has no section "
                f"{untrusted_ident(', '.join(absent))}."
            )
        else:
            console.print(f"No strings found in {untrusted_ident(binary)}.")

    return {
        "binary": str(binary),
        "count": total,
        "strings": [
            {
                "va": s.va,
                "section": s.section,
                "kind": s.kind,
                "size": s.size,
                "text": s.text,
                "xrefs": (
                    [{"kind": x.kind, "from_va": x.from_va} for x in refs.get(s.va, ())]
                    if refs
                    else []
                ),
            }
            for s in strings
        ],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

app = typer.Typer(
    help="Extract strings from a binary, optionally with cross-references.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary strings  # Extract from the project's target binary\n\n"
        "  rebrew binary strings other.dll  # Extract from a specific binary\n\n"
        "  # Longer strings, one section\n"
        "  rebrew binary strings --min-len 8 --section .rdata\n\n"
        "  rebrew binary strings --xref  # Show code that references each string\n\n"
        "  rebrew binary strings --json\n\n"
        "[dim]The table goes to stderr. Use --json in scripts.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    binary: Path | None = typer.Argument(None, help="Binary path (default: project target)"),
    min_len: int = typer.Option(DEFAULT_MIN_LEN, "--min-len", help=MIN_STRING_LEN_HELP),
    section: list[str] = typer.Option(
        None, "--section", help="Section to scan (repeatable; default .rdata/.data/.rodata)"
    ),
    filter_regex: str | None = typer.Option(
        None, "--filter", help="Case-insensitive regex filter on string text"
    ),
    xref: bool = typer.Option(False, "--xref", help="Show referencing code addresses"),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum strings to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many strings before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Scan a binary for printable strings and, with --xref, their code references."""
    min_len = require_non_negative(min_len, "--min-len", json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    selected = select_output_fields(
        fields, ("va", "section", "kind", "size", "text", "xrefs"), json_mode=json_output
    )

    binary = resolve_binary_arg(binary, target=target, json_mode=json_output)
    try:
        payload = collect_strings(
            binary,
            min_len=min_len,
            section_names=section or None,
            filter_regex=filter_regex,
            xref=xref,
            json_output=json_output,
            offset=offset_val,
            limit=limit_val,
        )
    except re.error as exc:
        error_exit(f"invalid --filter regex: {exc}", json_mode=json_output, code=EXIT_ERROR)
    except (OSError, ValueError, KeyError, MemoryError) as exc:
        error_exit(f"cannot load binary: {exc}", json_mode=json_output, code=EXIT_ERROR)
    except RuntimeError as exc:
        # analysis.py surfaces a missing capstone as RuntimeError.
        error_exit(f"string analysis failed: {exc}", json_mode=json_output, code=EXIT_ERROR)

    total = payload["count"]
    paged = payload["strings"]  # collect_strings already applied offset/limit
    truncated = page_truncated(total, offset_val, len(paged))

    if json_output:
        json_print(
            {
                "binary": payload["binary"],
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "strings": (
                    [{key: row[key] for key in selected} for row in paged] if selected else paged
                ),
            }
        )
        return

    if payload["count"] == 0:
        return

    table = TerminalTable(title=f"Strings in {untrusted_ident(binary.name)}")
    table.add_column("VA")
    table.add_column("Section")
    table.add_column("Kind")
    table.add_column("Size", justify="right")
    table.add_column("Text")
    if xref:
        table.add_column("Xrefs")
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    for s in paged:
        row = [
            f"0x{s['va']:08x}",
            untrusted_ident(s["section"]),
            s["kind"],
            byte_size(s["size"]),
            untrusted_ident(s["text"]),
        ]
        if xref:
            row.append(_format_xrefs(s["xrefs"]))
        table.add_row(*row)
    console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
