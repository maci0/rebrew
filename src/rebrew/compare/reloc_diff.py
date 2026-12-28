"""reloc_diff.py: compare PE base relocation sites between the reference and a build.

A site is the absolute VA a base relocation patches.  The reference sites the
build lacks (``missing``) and the build sites the reference lacks (``extra``)
are counted per section and listed with the symbol containing the site, the
VA its pointer operand targets, that target's section, the nearest link-map
symbol at the target, and the ``rebrew-data.toml`` row covering it.

Symbol names come from the MSVC link map of the built image, so they are
exact for ``extra`` sites and for a ``missing`` site only where the build's
layout agrees with the reference.  Data rows carry reference VAs.

``--pairs START:END`` pairs the reference and built operand values at every
site both images relocate whose reference target lies in ``[START, END)``:
a displaced global shows up as one reference target mapped to another built
target.

Usage:
    rebrew binary relocs [--built build/<target>] [--link-map PATH]
                         [--pairs START:END] [--limit 50] [--json] [--target NAME]
"""

from __future__ import annotations

lazy import bisect
lazy import collections
lazy import struct
lazy from itertools import accumulate
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy from rich.markup import escape

from rebrew.cli import (
    BUILT_IMAGE_HELP,
    EXIT_MISMATCH,
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    parse_va,
    require_config,
    require_non_negative,
)
lazy from rebrew.data.scan import SectionClassifier
lazy from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary, section_dict
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.formats.relocations import PE_RELOCATION_WIDTHS
lazy from rebrew.utils import (
    TerminalTable,
    counted,
    format_name,
    try_parse_int,
    va_hex,
)

_DEFAULT_LIMIT = 50

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew binary relocs  # Missing/extra sites vs build/<target>\n\n"
    "  rebrew binary relocs --built build/game.dll --json\n\n"
    "  # Reference vs built targets in a range\n"
    "  rebrew binary relocs --pairs 0x10035498:0x10035878\n"
)

app = typer.Typer(
    help="Compare PE base relocation sites of the reference and a built image.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

# ---------------------------------------------------------------------------
# Name lookups
# ---------------------------------------------------------------------------


class NameIndex:
    """Sorted ``(va, size, name)`` rows answering "which name covers this VA"."""

    __slots__ = ("_max_ends", "_starts", "rows")

    def __init__(self, rows: list[tuple[int, int, str]]) -> None:
        self.rows = sorted(rows)
        self._starts = [va for va, _, _ in self.rows]
        self._max_ends = list(accumulate((va + max(size, 1) for va, size, _ in self.rows), max))

    def nearest(self, va: int) -> str | None:
        """``name`` or ``name+0xN`` for the last row at or below *va*, sizes ignored."""
        i = bisect.bisect_right(self._starts, va) - 1
        if i < 0:
            return None
        start, _, name = self.rows[i]
        return name if va == start else f"{name}+{va - start:#x}"

    def covering(self, va: int) -> str | None:
        """The latest-starting row whose extent covers *va*."""
        i = bisect.bisect_right(self._starts, va) - 1
        max_ends = self._max_ends
        rows = self.rows
        while i >= 0 and max_ends[i] > va:
            start, size, name = rows[i]
            if va < start + (max(1, size)):
                return name if va == start else f"{name}+{va - start:#x}"
            i -= 1
        return None


def data_row_index(cfg: Any) -> NameIndex:
    """The active target's ``rebrew-data.toml`` rows that carry a name."""
    from rebrew.metadata.data import load_data_metadata, module_visible_to_target

    rows = [
        (va, try_parse_int(fields.get("size") or 0) or 0, str(fields["name"]))
        for (module, va), fields in load_data_metadata(cfg.metadata_dir, deepcopy=False).items()
        if fields.get("name") and module_visible_to_target(module, cfg)
    ]
    return NameIndex(rows)


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------


def _make_operand_reader(info: BinaryInfo) -> Any:
    """Fast VA->pointer reader over *info*'s raw sections, falling back to ``extract_bytes_at_va``."""
    data = info.data
    data_len = len(data)
    sections = sorted(
        (sec.va, sec.va + sec.raw_size, sec.file_offset)
        for sec in info.sections.values()
        if sec.raw_size > 0 and sec.file_offset >= 0 and sec.file_offset + sec.raw_size <= data_len
    )
    widths_get = PE_RELOCATION_WIDTHS.get
    unpack4 = struct.Struct("<I").unpack_from
    unpack8 = struct.Struct("<Q").unpack_from
    last_lo = 0
    last_hi = 0
    last_delta = 0

    def _read(site: int, kind: str) -> int | None:
        nonlocal last_lo, last_hi, last_delta
        width = widths_get(kind)
        if width is None:
            return None
        end = site + width
        if last_lo <= site and end <= last_hi:
            off = site + last_delta
            if width == 4:
                return int(unpack4(data, off)[0])
            if width == 8:
                return int(unpack8(data, off)[0])
            return int.from_bytes(data[off : off + width], "little")
        for lo, hi, file_off in sections:
            if lo <= site and end <= hi:
                last_lo = lo
                last_hi = hi
                last_delta = file_off - lo
                off = site + last_delta
                if width == 4:
                    return int(unpack4(data, off)[0])
                if width == 8:
                    return int(unpack8(data, off)[0])
                return int.from_bytes(data[off : off + width], "little")
        raw = extract_bytes_at_va(info, site, width, trim_padding=False)
        if raw is None or len(raw) != width:
            return None
        return int.from_bytes(raw, "little")

    return _read


def operand(info: BinaryInfo, site: int, kind: str) -> int | None:
    """The pointer a HIGHLOW/DIR64 site holds; None for other types or unread bytes."""
    width = PE_RELOCATION_WIDTHS.get(kind)
    if width is None:
        return None
    raw = extract_bytes_at_va(info, site, width, trim_padding=False)
    if raw is None or len(raw) != width:
        return None
    return int.from_bytes(raw, "little")


def describe_sites(
    info: BinaryInfo,
    sites: dict[int, str],
    selected: list[int],
    symbols: NameIndex,
    data_rows: NameIndex,
) -> list[dict[str, Any]]:
    """One row per selected site of *info*: where it is and what its operand targets."""
    # Built once: the section ranges are not rebuilt and re-sorted per probe.
    classify = SectionClassifier(section_dict(info))
    read_operand = _make_operand_reader(info)
    sym_nearest = symbols.nearest
    data_covering = data_rows.covering
    rows: list[dict[str, Any]] = []
    append = rows.append
    for site in selected:
        kind = sites[site]
        target = read_operand(site, kind)
        append(
            {
                "site": va_hex(site),
                "type": kind,
                "section": classify(site) or None,
                "symbol": sym_nearest(site),
                "target": None if target is None else va_hex(target),
                "target_section": (None if target is None else classify(target) or None),
                "target_symbol": None if target is None else sym_nearest(target),
                "target_data": None if target is None else data_covering(target),
            }
        )
    return rows


def by_section(rows: list[dict[str, Any]]) -> dict[str, int]:
    """Site count per containing section, ``?`` for a site in no section."""
    counts = collections.Counter(r["section"] or "?" for r in rows)
    return dict(sorted(counts.items()))


def pair_operands(
    reference: BinaryInfo,
    built: BinaryInfo,
    ref_sites: dict[int, str],
    built_sites: dict[int, str],
    start: int,
    end: int,
    symbols: NameIndex,
    data_rows: NameIndex,
) -> list[dict[str, Any]]:
    """Reference vs built operands at shared sites whose reference target is in [start, end)."""
    pairs: collections.Counter[tuple[int, int | None]] = collections.Counter()
    read_ref = _make_operand_reader(reference)
    read_built = _make_operand_reader(built)
    # Iterate shared sites in order (Counter aggregation is order-independent,
    # and we sort the distinct pairs below).
    for site in ref_sites.keys() & built_sites.keys():
        ref_target = read_ref(site, ref_sites[site])
        if ref_target is None or not start <= ref_target < end:
            continue
        pairs[ref_target, read_built(site, built_sites[site])] += 1
    return [
        {
            "reference": va_hex(ref_target),
            "built": None if built_target is None else va_hex(built_target),
            "delta": None if built_target is None else built_target - ref_target,
            "sites": count,
            "reference_data": data_rows.covering(ref_target),
            "built_symbol": None if built_target is None else symbols.nearest(built_target),
        }
        for (ref_target, built_target), count in sorted(
            pairs.items(), key=lambda kv: (kv[0][0], -1 if kv[0][1] is None else kv[0][1])
        )
    ]


def _parse_range(text: str, *, json_mode: bool) -> tuple[int, int]:
    lo, sep, hi = text.partition(":")
    if not sep:
        error_exit(f"--pairs takes START:END, got {text!r}", json_mode=json_mode)
    start, end = parse_va(lo, json_mode=json_mode), parse_va(hi, json_mode=json_mode)
    if end <= start:
        error_exit(f"--pairs END must be above START, got {text!r}", json_mode=json_mode)
    return start, end


def _load_pe(path: Path, *, json_mode: bool) -> tuple[BinaryInfo, dict[int, str]]:
    from rebrew.formats.relocations import (
        pe_relocation_sites,  # lazy: rebrew.formats.relocations imports lief
    )

    try:
        info = load_binary(path)
    except (OSError, ValueError) as exc:
        error_exit(f"cannot load {path}: {exc}", json_mode=json_mode)
    if info.format != "pe":
        error_exit(
            f"{path} is {format_name(info.format)}, base relocations need a PE image",
            json_mode=json_mode,
        )
    try:
        return info, pe_relocation_sites(info)
    except ValueError as exc:
        error_exit(f"cannot read the base relocations of {path}: {exc}", json_mode=json_mode)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _print_sites(title: str, rows: list[dict[str, Any]], limit: int) -> None:
    if not rows:
        return
    counts = ", ".join(f"{n:,} in {name}" for name, n in by_section(rows).items())
    console.print(f"\n[bold]{title}[/bold]: {escape(counts)}")
    if limit > 0:
        console.print(
            _table(
                [
                    ("Site", "site"),
                    ("Symbol", "symbol"),
                    ("Type", "type"),
                    ("Target", "target"),
                    ("Section", "target_section"),
                    ("Target symbol", "target_symbol"),
                    ("Target data", "target_data"),
                ],
                rows[:limit],
            )
        )
    if len(rows) > limit:
        console.print(f"{len(rows) - limit:,} more; --limit shows more, --json shows all")


def _table(columns: list[tuple[str, str]], rows: list[dict[str, Any]]) -> TerminalTable:
    """*rows* under the headers of *columns*, without a column that is empty in every row."""
    columns = [(header, key) for header, key in columns if any(row[key] for row in rows)]
    table = TerminalTable()
    for header, _key in columns:
        table.add_column(header, justify="right" if header in ("Shift", "Sites") else "left")
    for row in rows:
        table.add_row(*(escape(str(row[key] or "-")) for _header, key in columns))
    return table


@app.callback(invoke_without_command=True)
def main(
    built: Path | None = typer.Option(None, "--built", help=BUILT_IMAGE_HELP),
    link_map: Path | None = typer.Option(
        None,
        "--link-map",
        help="MSVC link map of --built for symbol names (default: the built image's .map beside it)",
    ),
    pairs: str | None = typer.Option(
        None,
        "--pairs",
        help="START:END hex VA range: pair reference and built operands at shared sites "
        "whose reference target is inside it",
    ),
    limit: int = typer.Option(
        _DEFAULT_LIMIT, "--limit", help="Max sites printed per list (0 = none; JSON lists all)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Missing and extra base relocation sites of a build, with their symbols and targets."""
    limit = require_non_negative(
        option_default(limit, _DEFAULT_LIMIT), "--limit", json_mode=json_output
    )
    link_map = option_default(link_map, None)
    pairs = option_default(pairs, None)
    cfg = require_config(target=target, json_mode=json_output)
    root = Path(cfg.root)
    built = option_default(built, None) or Path("build") / cfg.target_name
    built_path = built if built.is_absolute() else root / built
    if not built_path.exists():
        error_exit(
            f"{built_path} not found; build the project first (or pass --built <path>)",
            json_mode=json_output,
        )
    pair_range = None if pairs is None else _parse_range(pairs, json_mode=json_output)

    reference, ref_sites = _load_pe(cfg.target_binary, json_mode=json_output)
    image, built_sites = _load_pe(built_path, json_mode=json_output)
    if reference.image_base != image.image_base:
        error_exit(
            f"image bases differ (reference {reference.image_base:#x}, "
            f"built {image.image_base:#x}): site VAs are not comparable",
            json_mode=json_output,
        )

    map_path = link_map or built_path.with_suffix(".map")
    if map_path.is_file():
        from rebrew.data.ownership import cached_parse_link_map

        try:
            symbols = NameIndex(
                [(s.va, 0, s.name) for s in cached_parse_link_map(map_path, image=built_path)[0]]
            )
        except ValueError as exc:
            error_exit(str(exc), json_mode=json_output)
    elif link_map is not None:
        error_exit(f"link map not found: {link_map}", json_mode=json_output)
    else:
        symbols = NameIndex([])
    data_rows = data_row_index(cfg)

    missing = describe_sites(
        reference, ref_sites, sorted(ref_sites.keys() - built_sites.keys()), symbols, data_rows
    )
    extra = describe_sites(
        image, built_sites, sorted(built_sites.keys() - ref_sites.keys()), symbols, data_rows
    )
    payload: dict[str, Any] = {
        "reference": str(cfg.target_binary),
        "built": str(built_path),
        "link_map": str(map_path) if symbols.rows else None,
        "reference_sites": len(ref_sites),
        "built_sites": len(built_sites),
        "common_sites": len(ref_sites.keys() & built_sites.keys()),
        "missing": len(missing),
        "extra": len(extra),
        "missing_by_section": by_section(missing),
        "extra_by_section": by_section(extra),
        "missing_sites": missing,
        "extra_sites": extra,
    }
    if pair_range is not None:
        payload["pairs"] = pair_operands(
            reference, image, ref_sites, built_sites, *pair_range, symbols, data_rows
        )

    if json_output:
        json_print(payload)
    else:
        console.print(
            f"{counted(len(ref_sites), 'relocation site')} in the reference, {len(built_sites):,} built: "
            f"{payload['common_sites']:,} in both, {len(missing):,} missing, {len(extra):,} extra"
        )
        if payload["link_map"] is None:
            console.print("No link map beside the build, so the symbols have no names")
        _print_sites("missing", missing, limit)
        _print_sites("extra", extra, limit)
        if pair_range is not None:
            pairs_found = payload["pairs"]
            console.print(f"\n{counted(len(pairs_found), 'pair')} of reference and built targets")
            if pairs_found:
                console.print(
                    _table(
                        [
                            ("Reference", "reference"),
                            ("Built", "built"),
                            ("Shift", "shift"),
                            ("Sites", "sites"),
                            ("Reference data", "reference_data"),
                            ("Built symbol", "built_symbol"),
                        ],
                        [
                            p | {"shift": None if p["delta"] is None else f"{p['delta']:+#x}"}
                            for p in pairs_found
                        ],
                    )
                )
    if missing or extra:
        raise typer.Exit(code=EXIT_MISMATCH)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
