"""Render the progress and function-map SVGs from canonical status JSON."""

lazy import json
lazy import sys
lazy import textwrap
lazy from collections import Counter
lazy from html import escape
lazy from operator import itemgetter
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.theme import CELL, CELL_DARK, MARK, TOKENS, TOKENS_DARK
lazy from rebrew.cli import console, error_exit, stdin_is_tty, untrusted_ident
lazy from rebrew.status_style import CELL_SHAPES
lazy from rebrew.utils import atomic_write_text, html_safe_text
lazy from rebrew.workspace.status import MATCHED_STATUSES


def _svg_text(value: str) -> str:
    """Target/date text safe for an SVG text or desc node (WCAG 1.1.1)."""
    safe = value if (value.isascii() and value.isprintable()) else html_safe_text(value)
    return escape(safe)


#: Fill and label of each map state: the brand's flat verdict fills and the status words.
#: ``ASSEMBLY`` is a whole-function thunk that matches, EXACT or RELOC;
#: ``PENDING`` is every status without a comparison, such as SKIP or MISSING_SIZE.
MAP_COLORS = {
    "EXACT": (CELL["exact"], "EXACT"),
    "RELOC": (CELL["reloc"], "RELOC"),
    "ASSEMBLY": (CELL["thunk"], "Assembly"),
    "PROVEN": (CELL["proven"], "PROVEN"),
    "NEAR_MATCHING": (CELL["near"], "NEAR_MATCHING"),
    "STUB": (CELL["stub"], "STUB"),
    "SIZE_MISMATCH": (CELL["fail"], "SIZE_MISMATCH"),
    "COMPILE_ERROR": (CELL["fail"], "COMPILE_ERROR"),
    "LIBRARY": (CELL["library"], "LIBRARY"),
    "PENDING": (CELL["stub"], "Not compared"),
}
#: A hollow cell tells ``PENDING`` from STUB, which has its color.
_MAP_SHAPES = {**CELL_SHAPES, "PENDING": "ring"}

#: Chrome literals from the shared tokens.
_GROUND = TOKENS["sunken"]
_PANEL = TOKENS["surface"]
_TRACK = TOKENS["pressed"]
_TEXT = TOKENS["ink"]
_MUTED = TOKENS["faint"]
_RADIUS = TOKENS["radius"][:-2]
_LINE = TOKENS["line"]
#: Every bar: a share of bytes, records or matched functions. Green is kept for
#: the byte-identical functions of the map.
_BAR = TOKENS["line"]


def _dark_rules() -> str:
    """Repaint the light presentation attributes for a dark reader.

    Keyed on the attribute, so a renderer without media queries keeps the
    light figure. ``ink`` is text only: the mark's outlines have that value too.
    """
    fills = [
        (TOKENS[name], TOKENS_DARK[name])
        for name in ("sunken", "surface", "pressed", "faint", "line")
    ]
    fills += [(color, CELL_DARK[role]) for role, color in CELL.items()]
    rules = [f'[fill="{light}"] {{ fill: {dark}; }}' for light, dark in fills]
    rules.append(f'text[fill="{_TEXT}"] {{ fill: {TOKENS_DARK["ink"]}; }}')
    rules.append(f'[stroke="{_LINE}"] {{ stroke: {TOKENS_DARK["line"]}; }}')
    return " ".join(rules)


#: Color-scheme and forced-colors (WHCM) sheet for every figure. In forced
#: colors the browser remaps every authored fill, so status hues vanish and a
#: chart keyed on color alone goes blank (WCAG 1.4.1/1.4.11). Text, the map's
#: cells and legend swatches (all ``path``) paint CanvasText; hollow cells
#: (``.hollow``) keep their hole via even-odd fill, the one shape cue WHCM
#: leaves. Rects (canvas ground, panels, bar track and fill) lose their fills
#: and take a CanvasText stroke instead, so a bar fill reads as a bordered
#: segment inside its bordered track and the grounds read as the system Canvas
#: rather than one solid slab. The mark keeps its own colors.
_STYLE = (
    f"<style>@media (prefers-color-scheme: dark) {{ {_dark_rules()} }} "
    "@media (forced-colors: active) { "
    "text, path { fill: CanvasText; } "
    "path.hollow { fill-rule: evenodd; } "
    "rect { fill: none; stroke: CanvasText; } "
    ".mark { forced-color-adjust: none; } "
    f".mark rect {{ fill: {TOKENS['band']}; stroke: none; }} "
    ".mark path { fill: revert-layer; } "
    "}</style>"
)


def _px(token: str) -> int:
    """A type token as SVG user units (1rem = 16px), on the HTML surfaces' scale.

    Decimal half-up: ``round(float(x) * 16)`` banker's-rounds ``0.21875rem``
    (3.5px) to 3, not the HTML's 4.
    """
    from decimal import ROUND_HALF_UP, Decimal

    return int((Decimal(TOKENS[token][:-3]) * 16).quantize(Decimal(1), rounding=ROUND_HALF_UP))


_HEADING = _px("size-heading")  # 19 (18.75): figure titles, bar percentages
_VALUE = _px("size-value")  # 15: per-target names beside their counts
_CELL = _px("size-cell")  # 14: bar labels
_CAPTION = _px("size-caption")  # 13: chip text, dates, footnotes
# Mono stack with quotes doubled for the attribute.
_FONT = TOKENS["mono"].replace('"', "&quot;")

#: Widest glyph advance among the mono faces ``_FONT`` names, in em: DejaVu
#: Sans Mono's 1233/2048 (Liberation Mono and Noto Sans Mono measure 0.600).
_ADVANCE_EM = 1233 / 2048
#: Footer note margins; the date aligns to the right one.
_FIGURE_WIDTH = 718
_NOTE_LEFT, _NOTE_RIGHT = 24, _FIGURE_WIDTH - 24
_NOTE_LEADING = 20
#: Line step of a target name that wraps.
_NAME_LEADING = 18


#: Panel text spans x=40 to the bars' right end; a bar label stops
#: ``_PERCENT_GAP`` short of its right-aligned percentage.
_PANEL_LEFT, _PANEL_RIGHT = 40, _FIGURE_WIDTH - 40
_PERCENT_GAP = 12


def _wrap(value: str, size: int, width: float) -> list[str]:
    """*value* wrapped at spaces into lines no wider than *width* at *size*.

    Measured with the widest advance of the named faces, so no face overruns.
    """
    # Clamp to one char: ``int()`` truncates a sub-char width to 0, which ``textwrap.wrap`` refuses.
    return textwrap.wrap(value, max(1, int(width / (size * _ADVANCE_EM))))


def _note_lines(notes: list[str]) -> list[str]:
    """*notes* wrapped to the footer width at caption size."""
    # Hoisted verbatim: the width/size product is a frame constant for every note.
    width = _NOTE_RIGHT - _NOTE_LEFT
    return [line for note in notes for line in _wrap(note, _CAPTION, width)]


def collect_map(report: dict[str, Any]) -> dict[str, list[tuple[int, str]]]:
    """Use Rebrew's target selection, inventory and effective-verdict APIs."""
    from rebrew.config import load_config
    from rebrew.naming import external_vas, inside_annotated_vas, load_data, scope_to_target
    from rebrew.status.collect import effective_status, load_verify_statuses

    result = {}
    for name, target in report["targets"].items():
        cfg = load_config(target=name)
        functions, existing, _ = load_data(cfg)
        libraries = external_vas(existing, cfg.external_libs)
        existing = scope_to_target(existing, cfg)
        pseudo = inside_annotated_vas(functions, existing)
        cache = load_verify_statuses(cfg)
        rows = []
        for va in sorted(set(existing) | ({f.va for f in functions} - pseudo)):
            info = existing.get(va, {})
            state = effective_status(info.get("status", "STUB"), cache.get(va))
            if va in libraries:
                state = "LIBRARY"
            elif state in MATCHED_STATUSES and info.get("source") == "naked":
                state = "ASSEMBLY"
            rows.append((va, state if state in MAP_COLORS else "PENDING"))
        counts = Counter(map(itemgetter(1), rows))
        matched = target["status"].get("EXACT", 0) + target["status"].get("RELOC", 0)
        if (
            len(rows) - counts["LIBRARY"] != target["functions"]["total"]
            or counts["LIBRARY"] != target["library_identified"]
            or counts["ASSEMBLY"] != target["naked_matched"]
            or counts["EXACT"] + counts["RELOC"] != matched - target["naked_matched"]
        ):
            raise ValueError(f"Function map and status report disagree for {name}; refresh status")
        result[name] = rows
    return result


#: One bar: label, unit, count and total.
type _Bar = tuple[str, str, int, int]


def _open(height: int, title: str, description: str) -> list[str]:
    """The figure's root tag, its name and description for assistive tech, and its ground."""
    return [
        (
            '<svg xmlns="http://www.w3.org/2000/svg" xml:lang="en" '
            f'width="{_FIGURE_WIDTH}" height="{height}" viewBox="0 0 {_FIGURE_WIDTH} {height}" role="img" '
            'style="max-width:100%;height:auto" aria-labelledby="title description">' + _STYLE
        ),
        f'<title id="title">{title}</title>',
        # role="img" hides <text> from assistive tech; the counts also live here.
        f'<desc id="description">{_svg_text(description)}</desc>',
        f'<rect width="{_FIGURE_WIDTH}" height="{height}" rx="{_RADIUS}" fill="{_GROUND}"/>',
        f'<g font-family="{_FONT}">',
    ]


def _text(
    x: float, y: float, value: str, size: int = _CAPTION, color: str = _MUTED, anchor: str = ""
) -> str:
    end = f' text-anchor="{anchor}"' if anchor else ""
    return f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}"{end}>{_svg_text(value)}</text>'


def _head(title: str, date: str) -> list[str]:
    """The mark, the figure's title and its snapshot date."""
    return [
        f'<g class="mark" transform="translate({_NOTE_LEFT} 15) scale(1.5)">{MARK}</g>',
        _text(58, 33, title, _HEADING, _TEXT),
        _text(_NOTE_RIGHT, 33, date, anchor="end"),
    ]


def _notes(y: int, notes: list[str]) -> list[str]:
    return [_text(_NOTE_LEFT, y + _NOTE_LEADING * i, line) for i, line in enumerate(notes)]


#: Cell pitches of the map, largest first, and the rows the largest target may
#: take before the next pitch is tried. Each pitch divides the figure's width
#: plus one gap, so a full row ends on the text's right edge.
_GAP = 2
_PITCHES = (21, 16, 14, 12, 8, 7, 6)
_MAP_ROWS = 8
_MAP_WIDTH = _NOTE_RIGHT - _NOTE_LEFT + _GAP


def _cell(x: int, y: int, side: int, state: str) -> str:
    """Path commands of one cell in the shape :data:`_MAP_SHAPES` gives *state*.

    A 4px cell loses the blue-yellow axis that tells EXACT from RELOC.
    """
    shape = _MAP_SHAPES.get(state)
    if shape == "bars":
        bar = (side - max(1, side // 4)) // 2
        line = f"h{side}v{bar}h-{side}z"
        return f"M{x} {y}{line}m0 {side - bar}{line}"
    square = f"M{x} {y}h{side}v{side}h-{side}z"
    if shape != "ring":
        return square
    # The even-odd hole: a ring a quarter of the cell wide.
    ring = max(1, side // 4)
    inner = side - 2 * ring
    return f"{square}m{ring} {ring}v{inner}h{inner}v-{inner}z"


def render_map(rows: dict[str, list[tuple[int, str]]], date: str) -> str:
    """Render the address-ordered function map SVG for *rows*.

    *rows* maps each target name to ``(va, state)`` pairs in address order;
    *date* is the snapshot label printed in the corner. Cell area is a
    function count, not byte coverage. Every target of a figure has cells of
    one size, set by the largest target.
    """
    tally = {name: Counter(state for _, state in items) for name, items in rows.items()}
    counts = {
        name: f"{f'{len(items):,}' if items else 'no'} {_plural(len(items), 'function')}"
        + (", libraries included" if tally[name]["LIBRARY"] else "")
        for name, items in rows.items()
    }
    # A name wraps short of its right-aligned count; each extra line lowers the cells.
    names = {
        name: _wrap(
            name,
            _VALUE,
            _NOTE_RIGHT - len(count) * _CAPTION * _ADVANCE_EM - _PERCENT_GAP - _NOTE_LEFT,
        )
        for name, count in counts.items()
    }
    largest = max(map(len, rows.values()), default=0)
    pitch = next(
        (step for step in _PITCHES if largest <= _MAP_ROWS * (_MAP_WIDTH // step)),
        _PITCHES[-1],
    )
    side = pitch - _GAP
    columns = _MAP_WIDTH // pitch
    # The legend names the states that are drawn, with their count over all targets.
    total: Counter[str] = Counter()
    for tallied in tally.values():
        total.update(tallied)
    # Assembly that matches is EXACT or RELOC too: beside it, the two words count C alone.
    labels = {
        state: f"{label} C" if total["ASSEMBLY"] and state in MATCHED_STATUSES else label
        for state, (_, label) in MAP_COLORS.items()
    }
    apart = [state for state in ("LIBRARY", "PROVEN") if total[state]]
    notes = (
        _note_lines([f"{' and '.join(apart)} functions are not C byte matches."]) if apart else []
    )
    detail = " ".join(
        f"{name}: {counts[name]}"
        + "".join(f", {n:,} {labels[state]}" for state in MAP_COLORS if (n := tally[name][state]))
        + "."
        for name in rows
    )
    parts: list[str] = []
    y = 84 if total else 48
    for name, items in rows.items():
        parts.extend(
            _text(_NOTE_LEFT, y + 16 + _NAME_LEADING * index, line, _VALUE, _TEXT)
            for index, line in enumerate(names[name])
        )
        parts.append(_text(_NOTE_RIGHT, y + 16, counts[name], anchor="end"))
        top = y + 30 + _NAME_LEADING * (len(names[name]) - 1)
        paths: dict[str, list[str]] = {state: [] for state in MAP_COLORS}
        for index, (_, state) in enumerate(sorted(items)):
            row, column = divmod(index, columns)
            paths[state].append(_cell(_NOTE_LEFT + column * pitch, top + row * pitch, side, state))
        for state, commands in paths.items():
            if commands:
                hollow = ' class="hollow"' if _MAP_SHAPES.get(state) == "ring" else ""
                parts.append(
                    f'<path{hollow} fill="{MAP_COLORS[state][0]}" '
                    f'd="{"".join(commands)}" shape-rendering="crispEdges"/>'
                )
        y = top + pitch * (-(-len(items) // columns)) + 22 if items else top - 6
    bottom = y + 16
    if total:
        parts.append('<g id="legend">')
        legend_x = _NOTE_LEFT
        y += 4
        for state, (color, _) in MAP_COLORS.items():
            if not total[state]:
                continue
            line = f"{labels[state]} {total[state]:,}"
            width = 18 + len(line) * _CAPTION * _ADVANCE_EM
            if legend_x > _NOTE_LEFT and legend_x + width > _NOTE_RIGHT:
                legend_x = _NOTE_LEFT
                y += 22
            hollow = ' class="hollow"' if _MAP_SHAPES.get(state) == "ring" else ""
            parts.append(f'<path{hollow} fill="{color}" d="{_cell(legend_x, y, 10, state)}"/>')
            parts.append(_text(legend_x + 18, y + 10, line))
            legend_x += int(width) + 24
        parts.append("</g>")
        bottom = y + 34
    if notes:
        parts += _notes(y + 40, notes)
        bottom = y + 40 + _NOTE_LEADING * (len(notes) - 1) + 24
    return (
        "\n".join(
            [
                *_open(
                    bottom,
                    "Address-ordered function map",
                    "1 cell per cataloged function, ordered by address. "
                    f"{detail} "
                    "RELOC and SIZE_MISMATCH cells are hollow, PROVEN cells are two bars. "
                    "Cell area is a function count, not byte coverage.",
                ),
                *_head("Function map", date),
                *(
                    [_text(_NOTE_LEFT, 60, "1 cell per function, in address order")]
                    if total
                    else []
                ),
                *parts,
                "</g>",
                "</svg>",
            ]
        )
        + "\n"
    )


def _plural(count: int, noun: str) -> str:
    return noun if count == 1 else f"{noun}s"


def _tally(label: str, *parts: tuple[int, str]) -> str:
    """The counts of *parts* that are not zero, or nothing."""
    counted = ", ".join(f"{count:,} {what}" for count, what in parts if count)
    return f"{label}: {counted}" if counted else ""


def _data_bars(name: str, metrics: dict[str, Any]) -> tuple[list[_Bar], list[str]]:
    total = metrics.get("total", 0)
    verified = metrics.get("verified", 0)
    exact = metrics.get("exact", 0)
    drift = metrics.get("drift", 0)
    displaced = metrics.get("displaced", 0)
    unchecked = metrics.get("unchecked", 0)
    byte_total = metrics.get("total_bytes", 0)
    byte_verified = metrics.get("verified_bytes", 0)
    buckets = metrics.get("bytes", {})
    split = [buckets.get(key, 0) for key in ("verified", "drift", "unchecked", "untracked")]
    if (
        not 0 <= exact <= verified <= total
        or not 0 <= displaced <= drift
        or unchecked < 0
        or verified + drift + unchecked != total
        or any(count < 0 for count in split)
        or sum(split) != byte_total
        or split[0] != byte_verified
    ):
        raise ValueError(f"Inconsistent data accounting for {name}")
    return [
        ("Initialized data bytes verified", "byte", byte_verified, byte_total),
        ("Verified records (incl. BSS/views)", "record", verified, total),
        ("EXACT records at reference VA", "record", exact, total),
    ], [
        _tally(
            "Records",
            (displaced, "displaced"),
            (drift - displaced, "other drift"),
            (unchecked, "unchecked"),
        ),
        _tally("Bytes", (split[1], "drift"), (split[2], "unchecked"), (split[3], "untracked")),
    ]


def _summary_bars(name: str, target: dict[str, Any]) -> tuple[list[_Bar], list[str]]:
    total = target["functions"]["total"]
    statuses = target["status"]
    assembly = target["naked_matched"]
    matched = statuses.get("EXACT", 0) + statuses.get("RELOC", 0)
    if not 0 <= assembly <= matched <= total:
        raise ValueError(f"Inconsistent function counts for {name}")
    image = target.get("file") or {}
    file_total = image.get("total_bytes", 0)
    file_matched = image.get("matched_bytes", 0)
    left = total - matched
    facts = [
        _tally(
            "Functions",
            (assembly, "matched as assembly"),
            (left, "still to match"),
        )
    ]
    if file_total:
        facts.append(
            "Raw file equals reference"
            if file_matched == file_total
            else "Raw file differs from reference"
            if image.get("built")
            else "No built image compared"
        )
    return [
        (
            "Matched code with alignment fill",
            "byte",
            target.get("accounted_text_bytes", 0),
            target.get("total_text_bytes", 0),
        ),
        ("C function matches", "function", matched - assembly, total),
        ("Raw file, original offsets", "byte", file_matched, file_total),
    ], facts


#: What a bar with nothing to measure says in place of its counts.
_UNMEASURED = {"Raw file, original offsets": "no image compared"}


def render(report: dict[str, Any], date: str, *, data: bool = False) -> str:
    """Render the summary SVG from a canonical ``status --json`` *report*.

    With ``data=True``, render the data-verification view (initialized bytes,
    verified records, and EXACT placement) instead of reconstruction metrics.
    *date* is the snapshot label printed in the corner. Inconsistent counts
    in *report* raise ``ValueError`` rather than rendering a misleading bar.
    """
    if data:
        title = "Data verification"
        description = (
            "Three bars per target: verified initialized .data and .rdata bytes, verified "
            "cataloged data records including BSS/views, and EXACT records at their reference VA. "
            "Displacement, drift and unchecked or untracked data remain separate. "
            "Stored content verdicts do not establish storage ownership."
        )
        notes = [
            "Bytes: initialized .data and .rdata, without BSS and copied imports.",
            "Placement: map/COFF symbols, bounded aliases and section-relative layout spans.",
            "Content checks do not establish storage ownership.",
        ]
    else:
        title = "Reconstruction metrics"
        description = (
            "Three bars per target: accounted virtual .text bytes "
            "including libraries and padding, C function matches excluding whole-function "
            "assembly and PROVEN verdicts, and existing raw-file bytes equal at original "
            "offsets. These are separate measures, not overall completion."
        )
        notes = [
            "Matched code includes identified libraries.",
            "C function matches exclude whole-function assembly and PROVEN.",
            "From stored verdicts and existing images.",
        ]
    parts: list[str] = []
    # Printed values mirrored into <desc> (see _open).
    alt: list[str] = [description]
    width = _PANEL_RIGHT - _PANEL_LEFT

    def bar(y: int, label: str, unit: str, count: int, total: int) -> int:
        """Draw one labelled bar from *y* down; return where the next element starts.

        When the label and its counts do not fit beside the right-aligned
        percentage, they take a line each.
        """
        if (
            isinstance(count, bool)
            or isinstance(total, bool)
            or not isinstance(count, int)
            or not isinstance(total, int)
            or not 0 <= count <= total
        ):
            raise ValueError(f"Inconsistent metric counts for {label}")
        if total:
            # Floored, so 999,999 of 1,000,000 never reads 100%.
            tenths = 1000 * count // total
            shown = "<0.1%" if count and not tenths else f"{tenths / 10:.1f}%"
            detail = f"{count:,} of {total:,} {_plural(total, unit)}"
            alt.append(f"{label}: {detail} ({shown}).")
        else:
            shown = ""
            detail = _UNMEASURED.get(label, f"no {unit}s")
            alt.append(f"{label}: {detail}.")
        room = width - len(shown) * _HEADING * _ADVANCE_EM - _PERCENT_GAP
        if (len(label) + len(detail) + 2) * _CELL * _ADVANCE_EM <= room:
            parts.append(
                f'<text x="{_PANEL_LEFT}" y="{y + 13}" font-size="{_CELL}" fill="{_TEXT}">'
                f'{_svg_text(label)} <tspan dx="6" fill="{_MUTED}">{_svg_text(detail)}</tspan></text>'
            )
        else:
            lines = [(line, _TEXT) for line in _wrap(label, _CELL, room)]
            lines += [(line, _MUTED) for line in _wrap(detail, _CELL, room)]
            for index, (line, ink) in enumerate(lines):
                parts.append(_text(_PANEL_LEFT, y + 13 + 17 * index, line, _CELL, ink))
            y += 17 * (len(lines) - 1)
        if not total:
            return y + 27
        parts.append(_text(_PANEL_RIGHT, y + 13, shown, _HEADING, _TEXT, "end"))
        parts.append(
            f'<rect x="{_PANEL_LEFT}" y="{y + 22}" width="{width}" height="10" fill="{_TRACK}"/>'
        )
        if count:
            # Floor in integer hundredths: 999999/1000000 must not draw the full track.
            hundredths = 100 * width * count // total
            parts.append(
                f'<rect x="{_PANEL_LEFT}" y="{y + 22}" '
                f'width="{hundredths // 100}.{hundredths % 100:02d}" height="10" fill="{_BAR}"/>'
            )
        return y + 45

    y = 60
    for name, target in report["targets"].items():
        bars, facts = (
            _data_bars(name, target.get("data", {})) if data else _summary_bars(name, target)
        )
        panel, top = len(parts), y
        parts.append("")
        alt.append(f"{name}:")
        y += 27
        for line in _wrap(name, _VALUE, width):
            parts.append(_text(_PANEL_LEFT, y, line, _VALUE, _TEXT))
            y += _NAME_LEADING
        for metric in bars:
            y = bar(y, *metric)
        facts = [fact for fact in facts if fact]
        y += 13 if facts else 4
        for fact in facts:
            alt.append(f"{fact}.")
            for line in _wrap(fact, _CAPTION, width):
                parts.append(_text(_PANEL_LEFT, y, line))
                y += _NAME_LEADING
        # The panel rect goes under its text, once the wrapped lines have set its height.
        parts[panel] = (
            f'<rect x="{_NOTE_LEFT}" y="{top}" width="{_NOTE_RIGHT - _NOTE_LEFT}" height="{y - top}" '
            f'rx="{_RADIUS}" fill="{_PANEL}" stroke="{_LINE}"/>'
        )
        y += 14
    lines = _note_lines(notes)
    height = y + 14 + _NOTE_LEADING * len(lines) + 4
    return (
        "\n".join(
            [
                *_open(height, title, " ".join(alt)),
                *_head(title, date),
                *parts,
                *_notes(y + 14, lines),
                "</g>",
                "</svg>",
            ]
        )
        + "\n"
    )


def main(
    input_file: Path | None = typer.Argument(None, help="Status JSON file, or omit to read stdin"),
    mode: str = typer.Option("summary", "--mode", help="View to render: summary, map, or data"),
    date: str | None = typer.Option(
        None,
        "--date",
        help="Snapshot label; defaults to current UTC time (SOURCE_DATE_EPOCH when set)",
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="SVG file; defaults to stdout"),
) -> None:
    """Render an SVG from canonical status JSON."""
    if input_file is None and stdin_is_tty():
        error_exit(
            "No status JSON input",
            kind="usage",
            hint="Pass a status JSON file or pipe in the output of rebrew status --json.",
        )
    try:
        if mode not in {"summary", "map", "data"}:
            raise ValueError("--mode must be summary, map, or data")
        # Read bytes: stdin locale encoding would mangle UTF-8 names.
        report = json.loads(
            input_file.read_text(encoding="utf-8-sig")
            if input_file
            else sys.stdin.buffer.read().decode("utf-8-sig")
        )
        if not isinstance(report, dict):
            raise ValueError("status JSON must be an object")
        if "targets" not in report and isinstance(report.get("target"), str):
            report = {"targets": {report["target"]: report}}
        if not isinstance(report.get("targets"), dict):
            raise ValueError("status JSON 'targets' must be an object")
        if date is not None:
            stamp = date
        else:
            from rebrew.metadata.document import generated_stamp

            stamp = generated_stamp().removesuffix("+00:00").replace("T", " ") + " UTC"
        svg = (
            render_map(collect_map(report), stamp)
            if mode == "map"
            else render(report, stamp, data=mode == "data")
        )
        if output is None:
            sys.stdout.write(svg)
        else:
            try:
                atomic_write_text(output, svg, encoding="utf-8")
            except OSError as exc:
                error_exit(f"cannot write SVG {output}: {exc.strerror or exc}")
            console.print(f"Wrote {untrusted_ident(str(output))}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # The input document is the caller's, so a malformed one is a usage
        # error, not a failure: name the shape expected instead of leaking
        # the stdlib's ``Expecting value``/bare-key messages.
        if isinstance(exc, KeyError):
            message = f"status JSON is missing required key {exc.args[0]!r}"
        elif input_file is not None and isinstance(exc, OSError):
            message = f"cannot read status JSON: {exc}"
        elif isinstance(exc, ValueError) and str(exc).startswith(("--mode must be", "status JSON")):
            message = str(exc)
        elif isinstance(exc, ValueError):
            source = f"status JSON {input_file}" if input_file else "status JSON on stdin"
            message = f"{source} is not valid JSON: {exc}"
        else:
            message = str(exc)
        error_exit(
            message,
            kind="usage",
            hint="Pipe in the output of 'rebrew status --json' or pass such a file.",
        )
