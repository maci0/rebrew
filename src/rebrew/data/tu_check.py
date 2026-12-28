"""Flag linked objects whose data breaks the MSVC6 one-TU shape.

MSVC 6 emits one translation unit's initialized data as its plain ``.data`` /
``.rdata`` contribution followed by the string-literal COMDATs it references
(``??_C@...``, and ``__real@...`` floating-point constants).  Reading the
built image's link map per object, in VA order:

* plain data after a literal means a TU boundary inside that object: the
  following data belongs to the next TU;
* named string arrays (``s_*``) after the object's last plain datum look like
  its literal pool spelled as globals.

Usage:
    rebrew build check-tu-data [--link-map build/<target>.map] [--json]
"""

from __future__ import annotations

lazy from collections import defaultdict
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption
lazy from rebrew.cli import (
    EXIT_MISMATCH,
    console,
    error_exit,
    json_print,
    option_default,
    require_config,
    untrusted_ident,
)
lazy from rebrew.data.ownership import (
    LinkSymbol,
    cached_parse_link_map,
    is_compiler_literal,
)
lazy from rebrew.utils import TerminalTable, counted

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew build check-tu-data  # Check the active target's build map\n\n"
    "  # Per-object JSON\n"
    "  rebrew build check-tu-data --link-map build/game.map --json\n"
)

#: Initialized-data sections whose per-object order carries the TU shape.
_CHECKED_SECTIONS = (".data", ".rdata")

#: Decorated prefix of a named string array (``char s_Foo[]`` is ``_s_Foo``).
_NAMED_STRING_PREFIX = "_s_"

KIND_DATA = "D"
KIND_LITERAL = "L"
KIND_NAMED_STRING = "S"


def symbol_kind(name: str) -> str:
    """Classify a data symbol as plain data, compiler literal, or named string."""
    if is_compiler_literal(name):
        return KIND_LITERAL
    if name.startswith(_NAMED_STRING_PREFIX):
        return KIND_NAMED_STRING
    return KIND_DATA


def _run_length(kinds: list[str]) -> str:
    """``DDDLL`` -> ``D3L2``."""
    if not kinds:
        return ""
    out: list[str] = []
    out_append = out.append
    prev = kinds[0]
    count = 1
    for kind in kinds[1:]:
        if kind == prev:
            count += 1
        else:
            out_append(f"{prev}{count}")
            prev = kind
            count = 1
    out_append(f"{prev}{count}")
    return "".join(out)


def tu_data_shapes(symbols: list[LinkSymbol]) -> list[dict[str, Any]]:
    """Per project object and section, its data symbols in VA order and shape findings.

    Library members, COMMON storage, functions, and sections outside
    ``.data``/``.rdata`` are left out. Rows are ordered by first VA.
    """
    checked = _CHECKED_SECTIONS
    groups: dict[tuple[str, str], list[LinkSymbol]] = defaultdict(list)
    for sym in symbols:
        if sym.is_function or not sym.object or sym.section not in checked:
            continue
        groups[sym.object, sym.section].append(sym)
    rows: list[tuple[int, dict[str, Any]]] = []
    for (obj, section), members in groups.items():
        members.sort(key=lambda s: s.va)
        kinds = [symbol_kind(s.name) for s in members]
        issues: list[dict[str, Any]] = []
        last_data = -1
        prev_kind = ""
        for index, (member, kind) in enumerate(zip(members, kinds, strict=True)):
            if kind == KIND_DATA:
                last_data = index
                if prev_kind == KIND_LITERAL:
                    issues.append(
                        {
                            "kind": "data_after_literals",
                            "va": f"0x{member.va:08x}",
                            "symbol": member.name,
                        }
                    )
            prev_kind = kind
        trailing = [
            members[i].name
            for i in range(last_data + 1, len(members))
            if kinds[i] == KIND_NAMED_STRING
        ]
        if trailing:
            issues.append({"kind": "named_strings", "count": len(trailing), "symbols": trailing})
        first_va = members[0].va
        rows.append(
            (
                first_va,
                {
                    "object": obj,
                    "section": section,
                    "first_va": f"0x{first_va:08x}",
                    "symbols": len(members),
                    "shape": _run_length(kinds),
                    "issues": issues,
                },
            )
        )
    rows.sort(key=lambda item: item[0])
    return [row for _, row in rows]


def _describe(issue: dict[str, Any]) -> str:
    if issue["kind"] == "data_after_literals":
        return f"TU boundary before {untrusted_ident(issue['symbol'])} at {issue['va']}"
    return f"{counted(issue['count'], 'trailing named string')}"


app = typer.Typer(
    help="Flag linked objects whose .data/.rdata breaks the MSVC6 one-TU shape.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    link_map: Path | None = typer.Option(
        None, "--link-map", help="MSVC link map of the build (default: build/<target>.map)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Order each object's data symbols by VA and flag TU-shape breaks."""
    cfg = require_config(target=target, json_mode=json_output)
    root = Path(cfg.root)
    map_path = option_default(link_map, None)
    if map_path is None:
        map_path = (Path("build") / cfg.target_name).with_suffix(".map")
    if not map_path.is_absolute():
        map_path = root / map_path
    try:
        rows = cached_parse_link_map(map_path)[0]
    except OSError as exc:
        error_exit(f"cannot read link map {map_path}: {exc}", json_mode=json_output)
    try:
        rows = tu_data_shapes(list(rows))
    except ValueError as exc:  # a TLINK32 map: no object origins to group by
        error_exit(str(exc), json_mode=json_output)
    flagged = [row for row in rows if row["issues"]]
    if json_output:
        json_print(
            {
                "link_map": str(map_path),
                "objects": rows,
                "checked": len(rows),
                "flagged": len(flagged),
            }
        )
    else:
        if flagged:
            table = TerminalTable()
            for label in ("VA", "Section", "Object", "Shape", "Issues"):
                table.add_column(label)
            for row in flagged:
                table.add_row(
                    row["first_va"],
                    row["section"],
                    untrusted_ident(Path(row["object"]).name),
                    row["shape"],
                    "; ".join(_describe(issue) for issue in row["issues"]),
                )
            console.print(table)
        console.print(f"\n{counted(len(rows), 'object section')} checked, {len(flagged)} flagged")
    if flagged:
        raise typer.Exit(code=EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
