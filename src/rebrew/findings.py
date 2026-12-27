"""Look up address-keyed findings in a project's documents without changing them."""

import re
lazy import io
lazy import os
lazy from itertools import takewhile
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    RootOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    parse_va,
    print_truncated_if,
    require_root,
    select_output_fields,
)
lazy from rebrew.utils import counted

app = typer.Typer(
    help="Find prior documented findings mentioning a native address or address range.",
    context_settings={"allow_interspersed_args": True},
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source findings 0x10009838 --window 64 --json\n\n"
        "  rebrew source findings 0x100093a0 0x10009936 --context 2\n\n"
        "  rebrew source findings 0x10001000 --doc goal.md\n\n"
        "  rebrew source findings 0x10001000 --offset 20 --limit 10 --json\n\n"
        "Document mentions are evidence pointers, not verified native bindings."
    ),
)

_ADDRESS = re.compile(r"\b0[xX]([0-9a-fA-F]{1,16})\b")
_HEADING = re.compile(r"^#{1,6}\s+(.+)$")


def _collect_documented_addresses(
    root: Path,
    addresses: list[int],
    *,
    window: int = 0,
    documents: list[Path] | None = None,
    context: int = 0,
    offset: int = 0,
    limit: int | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Scan documents once; return ``(page, total)`` without retaining every hit."""
    if not addresses or any(va < 0 for va in addresses):
        raise ValueError("give at least one non-negative address")
    if window < 0 or context < 0:
        raise ValueError("window and context must be non-negative")
    if offset < 0 or (limit is not None and limit < 0):
        raise ValueError("offset and limit must be non-negative")
    lo, hi = min(addresses) - window, max(addresses) + window
    # Every in-range spelling of two equally long bounds holds their shared
    # leading digits, so a document without them has no hit.
    lo_hex, hi_hex = f"{max(lo, 0):x}", f"{hi:x}"
    shared = b""
    if len(lo_hex) == len(hi_hex):
        same = takewhile(lambda pair: pair[0] == pair[1], zip(lo_hex, hi_hex, strict=True))
        shared = "".join(low for low, _high in same).encode()
    if documents is not None:
        paths = documents
    else:
        docs_dir = root / "docs"
        if docs_dir.is_dir():
            from rebrew.source.discovery import fold_suffix

            md_paths: list[Path] = []
            for dirpath, _dirnames, filenames in os.walk(docs_dir):
                for fname in filenames:
                    if fname.isascii():
                        if fname.lower().endswith(".md"):
                            md_paths.append(Path(dirpath, fname))
                    else:
                        dot = fname.rfind(".")
                        if dot != -1 and fold_suffix(fname[dot:]) == ".md":
                            md_paths.append(Path(dirpath, fname))
            md_paths.sort()
            paths = md_paths
        else:
            paths = []
    hits: list[dict[str, Any]] = []
    total = 0
    end = None if limit is None else offset + limit
    addr_finditer = _ADDRESS.finditer
    heading_match = _HEADING.match
    for document in dict.fromkeys(paths):
        path = document if document.is_absolute() else root / document
        raw = path.read_bytes()
        if shared not in raw.lower() or (b"0x" not in raw and b"0X" not in raw):
            continue
        with io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="replace") as stream:
            content = stream.read()
        lines = content.splitlines()
        try:
            display = path.relative_to(root).as_posix()
        except ValueError:
            display = str(path)
        heading = "(no heading)"
        n_lines = len(lines)
        for index, line in enumerate(lines):
            if line.startswith("#") and (match := heading_match(line)):
                heading = match.group(1).strip()
            # Every _ADDRESS match carries a literal 0x/0X; skip the regex
            # scan on lines that cannot match.
            if "0x" not in line and "0X" not in line:
                continue
            # Page rows need a unique sorted VA list; hits outside the page
            # only advance ``total``, so skip the set/sort there.
            collecting = total >= offset and (end is None or total < end)
            if collecting:
                first_va: int | None = None
                va_set: set[int] | None = None
                for m in addr_finditer(line):
                    va = int(m[1], 16)
                    if lo <= va <= hi:
                        if first_va is None:
                            first_va = va
                        elif va_set is None:
                            if va != first_va:
                                va_set = {first_va, va}
                        else:
                            va_set.add(va)
                if first_va is None:
                    continue
                va_strs = (
                    [f"0x{first_va:x}"]
                    if va_set is None
                    else [f"0x{va:x}" for va in sorted(va_set)]
                )
                hit: dict[str, Any] = {
                    "doc": display,
                    "line": index + 1,
                    "va": va_strs,
                    "section": heading,
                    "text": line.strip(),
                }
                if context:
                    hit["context"] = [
                        {"line": i + 1, "text": lines[i]}
                        for i in range(max(0, index - context), min(n_lines, index + context + 1))
                    ]
                hits.append(hit)
            elif not any(lo <= int(m[1], 16) <= hi for m in addr_finditer(line)):
                continue
            total += 1
    return hits, total


def find_documented_addresses(
    root: Path,
    addresses: list[int],
    *,
    window: int = 0,
    documents: list[Path] | None = None,
    context: int = 0,
) -> list[dict[str, Any]]:
    """Return line/heading citations for hexadecimal mentions in the requested span.

    Defaults to Markdown under the project's docs directory. Explicit paths
    resolve against the project root. Every mention in the inclusive span is
    returned; the selected target does not establish a document's ownership.
    Raises :class:`ValueError` when *addresses* is empty or holds a negative
    address, or when *window* or *context* is negative.
    """
    hits, _total = _collect_documented_addresses(
        root, addresses, window=window, documents=documents, context=context
    )
    return hits


@app.callback(invoke_without_command=True)
def main(
    addresses: list[str] = typer.Argument(..., help="Native address, or the endpoints of a range"),
    window: int = typer.Option(0, min=0, help="Widen the address span by this many bytes"),
    context: int = typer.Option(0, min=0, help="Include this many surrounding document lines"),
    documents: list[Path] | None = typer.Option(
        None, "--doc", help="Document to search (repeatable; default: docs/**/*.md)"
    ),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum hits to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many hits before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    root: Path | None = RootOption,
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Find prior findings before repeating a native-address experiment."""
    selected = select_output_fields(
        fields, ("doc", "line", "va", "section", "text", "context"), json_mode=json_output
    )
    root = require_root(root, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    vas = [parse_va(value, json_mode=json_output) for value in addresses]
    try:
        hits, total = _collect_documented_addresses(
            root,
            vas,
            window=window,
            documents=documents,
            context=context,
            offset=offset_val,
            limit=limit_val,
        )
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    truncated = page_truncated(total, offset_val, len(hits))
    if json_output:
        json_print(
            {
                "vas": [f"0x{va:x}" for va in vas],
                "window": window,
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "hits": (
                    [{key: row[key] for key in selected if key in row} for row in hits]
                    if selected
                    else hits
                ),
            }
        )
        return
    console.print(f"{counted(total, 'documented mention')}", markup=False)
    print_truncated_if(truncated, len(hits), total, offset_val, limit_val)
    for hit in hits:
        console.print(f"{hit['doc']}:{hit['line']} [{hit['section']}]", markup=False)
        for line in hit.get("context", [{"line": hit["line"], "text": hit["text"]}]):
            console.print(f"  {line['line']}: {line['text']}", markup=False)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
