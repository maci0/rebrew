"""symbol-addrs: export function symbols as a splat-style ``symbol_addrs`` file.

Splat-style tools use ``symbol_addrs`` to exchange symbol names and addresses.
This command exports that information from canonical Rebrew metadata.

Output modes (one per run, all sorted by VA):

- **rich** (default): the splat symbol format
  ``name = 0x00100000; // type:func size:0x2A``.  The comment carries the
  symbol's type (``func`` / ``u32``), its size when known, and, for a symbol
  named from a PE data directory, where it came from.  A forwarded export has
  no address in this image, so it is written as a ``// name -> target`` note
  line rather than a symbol line.
- **bare CSV** (``--csv``): the original two-column ``0xVA,name`` lines.
- **symbols dump** (``--references``): a CSV with a header and a
  ``referenced_by`` column naming the symbols that address each one (the splat
  ``dump_symbols`` idea).  References come from the shared disassembly xref
  scan (:func:`rebrew.binary.analysis.scan_references`).

``--pe-symbols`` extends all three modes with symbols named from the target PE's
data directories (:mod:`rebrew.formats.pe_symbols`): the entry point, exports,
``__imp_<dll>_<name>`` IAT slots, delay-load slots, TLS callbacks, SafeSEH
handlers, ``/guard:cf`` targets, and the security cookie.

When a PE symbol collides with an annotation this command already knows, the
annotation wins: the PE symbol is dropped and the collision is reported in the
``--json`` payload and on stderr.  A collision is either the same VA under a
different name or the same name at a different VA.

Usage:
    rebrew export symbols --output symbol_addrs.csv
    rebrew export symbols --pe-symbols --output symbol_addrs.csv
    rebrew export symbols --references --output symbols.csv
    rebrew export symbols --csv --target mygame --output build/symbol_addrs.csv
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
lazy import bisect
lazy import csv
lazy import io
lazy from collections.abc import Callable
lazy from typing import Any

import typer

from rebrew.cli import (
    EXIT_ERROR,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
)
from rebrew.formats.pe_symbols import KIND_FUNC, PeSymbolTable, pe_symbols
lazy from rebrew.config import target_module
lazy from rebrew.metadata.bindings import iter_source_bindings
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    atomic_write_text,
    parse_int_literal,
    try_parse_int,
    untrusted_text,
)

#: Trailing-comment markers the rich format uses inside ``// ...`` comments.
_TYPE_PREFIX = "type:"
_SIZE_PREFIX = "size:"
_DETAIL_SEPARATOR = " -- "

#: CSV header of the symbols dump (``--references``).
_DUMP_HEADER: tuple[str, ...] = ("va", "name", "type", "size", "referenced_by")

app = typer.Typer(
    help="Export metadata symbols as a splat-style symbol_addrs file.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew export symbols  # Metadata symbols only\n\n"
        "  # IAT slots, exports, TLS callbacks, ...\n"
        "  rebrew export symbols --pe-symbols\n\n"
        "  rebrew export symbols --references  # Symbols dump with referenced_by\n\n"
        "  rebrew export symbols --csv  # The bare 0xVA,name CSV\n\n"
        "[dim]Output is sorted by VA and idempotent: re-running produces the same bytes.  A metadata symbol always wins a collision with a symbol named from the PE, and the collision is reported.[/dim]"
    ),
)

# ---------------------------------------------------------------------------
# Record type and formatting
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SymbolRow:
    """One exported symbol.

    ``va`` is absolute, or ``None`` for a forwarded export (which lives in
    another module).  ``kind`` is the splat type name, ``size`` the byte size
    when one is known, and ``detail`` optional provenance text appended to the
    rich format's trailing comment.  ``display_name`` is the C name when it
    differs from the link symbol ``name`` (``UpdatePlayer`` for
    ``_UpdatePlayer``), else empty.
    """

    va: int | None
    name: str
    kind: str = KIND_FUNC
    size: int | None = None
    detail: str = ""
    forwarder: str | None = None
    origin: str = ""
    display_name: str = ""


def format_symbol(row: SymbolRow) -> str:
    """One rich-format line for *row* (a ``//`` note line for a forwarder)."""
    if row.va is None:
        target = row.forwarder or "?"
        return f"// {row.name} -> {target} (forwarded export)"
    comment = f"{_TYPE_PREFIX}{row.kind}"
    if row.size is not None:
        comment += f" {_SIZE_PREFIX}0x{row.size:X}"
    if row.detail:
        comment += f"{_DETAIL_SEPARATOR}{row.detail}"
    return f"{row.name} = 0x{row.va:08X}; // {comment}"


def parse_symbol_addrs(text: str) -> list[SymbolRow]:
    """Parse the rich format back into rows.

    A ``name = 0xVA;`` line is the symbol form; the trailing ``//`` comment
    carries ``type:`` / ``size:`` / provenance text.  Bare ``0xVA,name`` CSV
    lines (the ``--csv`` output) parse too, as ``func`` rows.  Comment-only and
    blank lines are skipped, which is what drops the forwarded-export notes.
    """
    rows: list[SymbolRow] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if "=" in stripped and ";" in stripped:
            name, _, rest = stripped.partition("=")
            address_text, _, comment = rest.partition(";")
            va = _parse_int_or_none(address_text.strip())
            if va is None or va < 0 or not name.strip():
                continue
            rows.append(_row_from_comment(name.strip(), va, comment.strip()))
            continue
        address_text, _, rest = stripped.partition(",")
        va = _parse_int_or_none(address_text.strip())
        if va is None or va < 0 or not rest.strip():
            continue
        row = _row_from_bare_csv(va, rest)
        if row is not None:
            rows.append(row)
    return rows


def _row_from_bare_csv(va: int, rest: str) -> SymbolRow | None:
    """A bare ``0xVA,name`` line, or a ``format_csv`` dump line.

    The dump writes ``va,name,type,size,referenced_by``; when the fields after
    the name parse as that shape (a known type token and a hex/empty size),
    keep them instead of mangling the name into ``name,type,size,refs``.
    Anything else keeps the whole remainder as the name.

    Fields are read with :mod:`csv`, the reader :func:`format_csv` writes
    with: a name holding a comma or a quote arrives quoted (``"f,oo"``),
    and a plain ``split(",")`` would store the quoted field plus every
    following column as the name.  The remainder has no VA field of its
    own, so it is parsed as one synthetic record after a dummy VA cell.
    """
    # Fast path: an unquoted remainder with no comma is one field verbatim;
    # only a comma/quote shape needs the csv reader (and StringIO wrap).
    if "," not in rest and '"' not in rest:
        return SymbolRow(va=va, name=rest.strip()) if rest.strip() else None
    fields = next(csv.reader(io.StringIO(f"0,{rest}")), [])
    name = fields[1] if len(fields) > 1 else ""
    if not name.strip():
        return None
    if len(fields) >= 4:
        kind = fields[2].strip()
        size_text = fields[3].strip()
        size = _parse_int_or_none(size_text) if size_text else None
        if kind and size_text and size is not None and size >= 0 and " " not in kind:
            return SymbolRow(va=va, name=name.strip(), kind=kind, size=size)
    # Unquoted remainder is the bare writer's raw name, commas included
    # (``0xVA,f,oo``); a quoted first field keeps its decoded form instead.
    if rest.lstrip().startswith('"'):
        return SymbolRow(va=va, name=name.strip())
    return SymbolRow(va=va, name=rest.strip())


def _row_from_comment(name: str, va: int, comment: str) -> SymbolRow:
    """Build a row from a rich line's name, VA, and trailing comment."""
    body = comment[2:].strip() if comment.startswith("//") else comment
    kind = KIND_FUNC
    size: int | None = None
    detail = ""
    if body:
        head, _, tail = body.partition(_DETAIL_SEPARATOR)
        detail = tail.strip()
        for token in head.split():
            if token.startswith(_TYPE_PREFIX):
                kind = token.removeprefix(_TYPE_PREFIX) or KIND_FUNC
            elif token.startswith(_SIZE_PREFIX):
                parsed = _parse_int_or_none(token.removeprefix(_SIZE_PREFIX))
                # A negative extent is not a size; store sizeless rather than
                # a negative int that would size a downstream declaration.
                size = parsed if parsed is not None and parsed >= 0 else None
    return SymbolRow(va=va, name=name, kind=kind, size=size, detail=detail)


def _parse_int_or_none(text: str) -> int | None:
    """Parse a ``0x``-prefixed or decimal integer, or ``None``."""
    try:
        return parse_int_literal(text)
    except ValueError:
        return None


#: First characters a spreadsheet reads as a formula (OWASP CSV-injection):
#: ``=``, ``+``, ``-``, ``@``, tab and CR, optionally after spaces. A symbol
#: or caller name from an untrusted binary must stay inert text in the dump.
_CSV_FORMULA_PREFIXES = "=+-@\t\r"


def csv_safe_cell(value: str) -> str:
    """*value* neutralized against spreadsheet formula execution.

    A leading formula trigger (after any leading spaces, which spreadsheets
    strip) gets a single-quote prefix -- the conventional CSV-injection
    defense: the cell displays the quote plus the original text and never
    evaluates. Applied to every cell, not just names, so a caller list or a
    kind token cannot smuggle the trigger in either. Non-string input (a
    numeric index) passes through unchanged.
    """
    if isinstance(value, str) and value:
        stripped = value.lstrip(" \t\r")
        if stripped[:1] in "=+-@" or value[:1] in "\t\r":
            return "'" + value
    return value


def format_csv(rows: list[SymbolRow], references: dict[int, list[str]]) -> str:
    """The symbols-dump CSV: ``va,name,type,size,referenced_by``.

    Every cell passes :func:`csv_safe_cell`: names here can be PE export
    strings from an untrusted binary, and a ``=...`` name opened in a
    spreadsheet would execute as a formula (DDE / ``HYPERLINK`` exfiltration).
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_DUMP_HEADER)
    for row in rows:
        writer.writerow(
            [
                csv_safe_cell("" if row.va is None else f"0x{row.va:08X}"),
                csv_safe_cell(row.name),
                csv_safe_cell(row.kind),
                csv_safe_cell("" if row.size is None else f"0x{row.size:X}"),
                csv_safe_cell("|".join(references.get(row.va, ())) if row.va is not None else ""),
            ]
        )
    return buffer.getvalue()


def format_bare_csv(rows: list[SymbolRow]) -> str:
    """The bare ``0xVA,name`` CSV: one line per addressed row, formula-safe.

    Written through :mod:`csv` like :func:`format_csv` so a name holding a
    comma or quote cannot forge columns, and every cell passes
    :func:`csv_safe_cell` so a leading ``=``/``+``/``-``/``@`` name stays
    inert text when the file is opened in a spreadsheet.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    for row in rows:
        if row.va is not None:
            writer.writerow([f"0x{row.va:08X}", csv_safe_cell(row.name)])
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Symbol sources
# ---------------------------------------------------------------------------


def function_symbol_rows(cfg: Any) -> tuple[list[SymbolRow], int, int]:
    """The target's annotated functions as rows, unsorted.

    Returns ``(rows, skipped_unnamed, skipped_below_va_floor)``.  A row's name
    is the annotation's link symbol, else its C name; data annotations are
    not functions and are left out.
    """
    from rebrew.metadata.bindings import min_valid_va_for

    va_floor = min_valid_va_for(cfg)
    sources = list(iter_sources(cfg.reversed_dir, cfg))
    rows: list[SymbolRow] = []
    skipped = 0
    skipped_va = 0
    for _path, annos in iter_source_bindings(
        sources,
        target=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    ):
        for a in annos:
            if a.is_data:
                continue
            name = a.symbol or a.name or ""
            if not name:
                skipped += 1
                continue
            va = try_parse_int(a.va)
            if va is None or va < va_floor:
                skipped_va += 1
                continue
            # Size 0 stays sizeless (same as the old ``a.size or None``).
            size = try_parse_int(a.size) if a.size is not None else None
            if size is not None and size <= 0:
                size = None
            display = a.name if a.name and a.name != name else ""
            rows.append(SymbolRow(va=va, name=name, size=size, display_name=display))
    return rows, skipped, skipped_va


def merge_pe_symbols(
    rows: list[SymbolRow], table: PeSymbolTable
) -> tuple[list[SymbolRow], list[str]]:
    """Add *table*'s symbols to *rows*, dropping those that collide.

    An annotation (an entry already in *rows*) wins both collisions: the same
    VA under a different name, and the same name at a different VA.  A PE
    symbol that collides with an earlier PE symbol (two export names for one
    address, say) is dropped too, since one name and one address must each map
    to a single symbol.  Returns the merged rows and one message per dropped
    symbol.
    """
    known_vas = {row.va for row in rows if row.va is not None}
    known_names = {row.name for row in rows}
    pe_vas: set[int] = set()
    pe_names: set[str] = set()
    merged = list(rows)
    collisions: list[str] = []
    for symbol in table.symbols:
        address = f"0x{symbol.va:08X}" if symbol.va is not None else "(forwarded)"
        if symbol.va is not None and symbol.va in known_vas:
            collisions.append(
                f"{symbol.name} ({address}, {symbol.origin}) collides with an "
                "annotation at the same VA"
            )
            continue
        if symbol.name in known_names:
            collisions.append(
                f"{symbol.name} ({address}, {symbol.origin}) collides with an "
                "annotation of the same name"
            )
            continue
        if (symbol.va is not None and symbol.va in pe_vas) or symbol.name in pe_names:
            collisions.append(
                f"{symbol.name} ({address}, {symbol.origin}) collides with another PE symbol"
            )
            continue
        if symbol.va is not None:
            pe_vas.add(symbol.va)
        pe_names.add(symbol.name)
        merged.append(
            SymbolRow(
                va=symbol.va,
                name=symbol.name,
                kind=symbol.kind,
                size=symbol.size,
                detail=symbol.detail,
                forwarder=symbol.forwarder,
                origin=symbol.origin,
            )
        )
    return merged, collisions


def build_references(rows: list[SymbolRow], binary: Path) -> dict[int, list[str]]:
    """Map each symbol VA to the sorted names of the symbols referencing it.

    Uses :func:`rebrew.binary.analysis.scan_references`, the shared disassembly xref
    scan, rather than re-walking the image here.  A reference site that falls
    in no known symbol is named ``fcn_<VA>`` (the dossier's convention), so an
    unresolved caller is visible instead of dropped.
    """
    from rebrew.binary.analysis import scan_references
    from rebrew.formats.binary_loader import load_binary

    targets = {row.va for row in rows if row.va is not None}
    if not targets:
        return {}
    info = load_binary(binary)
    resolve = _site_resolver(rows)
    refs: dict[int, set[str]] = {}
    for xref in scan_references(info):
        if xref.to_va in targets:
            refs.setdefault(xref.to_va, set()).add(resolve(xref.from_va))
    return {va: sorted(names) for va, names in refs.items()}


def _site_resolver(rows: list[SymbolRow]) -> Callable[[int], str]:
    """A callable mapping a reference site's VA to the enclosing symbol name."""
    exact = {row.va: row.name for row in rows if row.va is not None}
    ranges = sorted(
        (row.va, row.va + row.size, row.name) for row in rows if row.va is not None and row.size
    )
    starts = [lo for lo, _hi, _name in ranges]
    # Prefix maximum of range ends: when *va* reaches past every end up to
    # the bisect index, no candidate can contain it, so a scan back over
    # thousands of disjoint symbols per unresolved xref is skipped in O(1).
    # Semantic-identical: the walk below still picks the first containing
    # range in reverse order (a shorter nested symbol cannot hide an outer
    # tail), the prefix only guarantees an early empty answer.
    prefix_max_hi: list[int] = []
    highest = -1
    for _lo, hi, _name in ranges:
        highest = max(highest, hi)
        prefix_max_hi.append(highest)

    def resolve(va: int) -> str:
        name = exact.get(va)
        if name:
            return name
        index = bisect.bisect_right(starts, va) - 1
        if index < 0 or va >= prefix_max_hi[index]:
            return f"fcn_{va:08x}"
        # A shorter symbol nested in a longer one must not hide the outer tail.
        while index >= 0:
            lo, hi, candidate = ranges[index]
            if lo <= va < hi:
                return candidate
            index -= 1
        return f"fcn_{va:08x}"

    return resolve


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


@app.callback(invoke_without_command=True)
def main(
    output: Path = typer.Option(Path("symbol_addrs.csv"), "--output", "-o", help="Output path"),
    csv_output: bool = typer.Option(
        False,
        "--csv",
        help="Write the bare 0xVA,name CSV instead of the rich symbol format; excludes --references",
    ),
    references: bool = typer.Option(
        False,
        "--references",
        help="Write the CSV symbols dump with a referenced_by column; excludes --csv",
    ),
    pe_symbol_output: bool = typer.Option(
        False, "--pe-symbols", help="Include symbols named from the target PE's data directories"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Write the annotated functions (and optionally the PE's own) as symbols."""
    cfg = require_config(target=target, json_mode=json_output)

    if csv_output and references:
        error_exit(
            "--csv and --references select different output formats; pass one.",
            json_mode=json_output,
            code=EXIT_ERROR,
        )

    rows, skipped, skipped_va = function_symbol_rows(cfg)

    notes: list[str] = []
    collisions: list[str] = []
    pe_count = 0
    binary = Path(cfg.target_binary)
    if (pe_symbol_output or references) and not binary.exists():
        error_exit(f"target binary missing: {binary}", json_mode=json_output, code=EXIT_ERROR)
    if pe_symbol_output:
        table = pe_symbols(binary)
        pe_count = len(table.symbols)
        notes = list(table.notes)
        rows, collisions = merge_pe_symbols(rows, table)

    rows.sort(key=_row_sort_key)
    if references:
        body = format_csv(rows, build_references(rows, binary))
        mode = "references"
    elif csv_output:
        body = format_bare_csv(rows)
        mode = "csv"
    else:
        body = "\n".join(format_symbol(row) for row in rows) + "\n"
        mode = "rich"
    atomic_write_text(output, body, encoding="utf-8")

    for collision in collisions:
        console.print(f"[yellow]PE symbol dropped:[/yellow] {untrusted_text(collision)}")
    for note in notes:
        console.print(f"[dim]pe-symbols: {untrusted_text(note)}[/dim]")

    if json_output:
        json_print(
            {
                "output": str(output),
                "symbols": len(rows),
                "skipped_unnamed": skipped,
                "skipped_invalid_va": skipped_va,
                "format": mode,
                "pe_symbols": pe_count,
                "pe_collisions": collisions,
                "pe_notes": notes,
            }
        )
        return
    console.print(
        f"[green]Wrote {len(rows)} symbol(s) to {output}[/green]"
        + (f" ({skipped} unnamed skipped)" if skipped else "")
        + (f" ({skipped_va} below-VA-floor skipped)" if skipped_va else "")
        + (f" ({len(collisions)} PE collision(s) dropped)" if collisions else "")
    )


def _row_sort_key(row: SymbolRow) -> tuple[int, int, str]:
    """Sort by VA, then name; forwarded exports (no VA) come last."""
    if row.va is None:
        return (1, 0, row.name)
    return (0, row.va, row.name)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
