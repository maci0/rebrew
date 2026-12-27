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

from rebrew.status_style import STATUS_HEX, THUNK_HEX
from rebrew.theme import TOKENS
lazy from rebrew.cli import error_exit, stdin_is_tty
lazy from rebrew.utils import atomic_write_text, html_safe_text
lazy from rebrew.workspace.status import MATCHED_STATUSES


def _svg_text(value: str) -> str:
    """Target/date text safe for an SVG text or desc node (WCAG 1.1.1)."""
    safe = value if (value.isascii() and value.isprintable()) else html_safe_text(value)
    return escape(safe)


#: Shared chrome/status tokens; ``ASSEMBLY`` uses ``THUNK_HEX`` (no status
#: mark), ``PENDING`` the ``SKIP`` grey.
MAP_COLORS = {
    "EXACT": (STATUS_HEX["EXACT"], "Exact C"),
    "RELOC": (STATUS_HEX["RELOC"], "Reloc C"),
    "ASSEMBLY": (THUNK_HEX, "Assembly"),
    "LIBRARY": (STATUS_HEX["LIBRARY"], "Library"),
    "PROVEN": (STATUS_HEX["PROVEN"], "Proven only"),
    "NEAR_MATCHING": (STATUS_HEX["NEAR_MATCHING"], "Near match"),
    "SIZE_MISMATCH": (STATUS_HEX["SIZE_MISMATCH"], "Size differs"),
    "PENDING": (STATUS_HEX["SKIP"], "Pending"),
    "COMPILE_ERROR": (STATUS_HEX["COMPILE_ERROR"], "Compile error"),
}

#: Map states drawn as a hollow square. SIZE_MISMATCH shares the failure red with
#: COMPILE_ERROR and the shape tells them apart; EXACT and RELOC differ mostly on the
#: blue-yellow axis, which a 4px block loses.
_HOLLOW = frozenset({"RELOC", "SIZE_MISMATCH"})

#: Chrome literals from the shared tokens.
_GROUND = TOKENS["sunken"]
_PANEL = TOKENS["surface"]
_TRACK = TOKENS["pressed"]
_TEXT = TOKENS["ink"]
_MUTED = TOKENS["faint"]
_MARK = TOKENS["mark"]
_RADIUS = TOKENS["radius"][:-2]
_LINE = TOKENS["line"]

#: Forced-colors (WHCM) sheet for both exports. The browser remaps every
#: authored fill, so status hues vanish and a chart keyed on color alone
#: goes blank (WCAG 1.4.1/1.4.11). Text, the map's blocks and legend
#: swatches (all ``path``) paint CanvasText; hollow blocks (``.hollow``)
#: keep their hole via even-odd fill, the one shape cue WHCM leaves.
#: Rects -- canvas ground, panels, bar track and fill, the ``0x`` logo
#: box -- lose their fills and take a CanvasText stroke instead, so a
#: bar fill reads as a bordered segment inside its bordered track and
#: the grounds read as the system Canvas rather than one solid slab.
_FORCED_COLORS = (
    "<style>@media (forced-colors: active) { "
    "text, path { fill: CanvasText; } "
    "path.hollow { fill-rule: evenodd; } "
    "rect { fill: none; stroke: CanvasText; } "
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
_NOTE_LEFT, _NOTE_RIGHT = 24, 691
_NOTE_LEADING = 20
#: Line step of a target name that wraps.
_NAME_LEADING = 18


#: Panel text spans x=40 to the bars' right end; a bar label stops
#: ``_PERCENT_GAP`` short of its right-aligned percentage.
_PANEL_LEFT, _PANEL_RIGHT = 40, 675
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


def render_map(rows: dict[str, list[tuple[int, str]]], date: str) -> str:
    """Render the address-ordered function map SVG for *rows*.

    *rows* maps each target name to ``(va, state)`` pairs in address order;
    *date* is the snapshot label printed in the corner. Block area is a
    function count, not byte coverage.
    """
    counts = {name: f"{len(items):,} blocks, including libraries" for name, items in rows.items()}
    # A name wraps short of its right-aligned count; each extra line lowers the blocks.
    names = {
        name: _wrap(
            name,
            _VALUE,
            _NOTE_RIGHT - len(count) * _CAPTION * _ADVANCE_EM - _PERCENT_GAP - _NOTE_LEFT,
        )
        for name, count in counts.items()
    }
    heights = {
        name: 56 + _NAME_LEADING * (len(names[name]) - 1) + 5 * ((len(items) + 132) // 133)
        for name, items in rows.items()
    }
    notes = _note_lines(
        [
            "Library and PROVEN blocks do not count as C byte matches.",
            "Blocks do not measure code size.",
        ]
    )
    height = 150 + sum(heights.values()) + _NOTE_LEADING * (len(notes) - 1)
    # role="img" hides <text> from assistive tech; counts also live in <desc>.
    state_of = itemgetter(1)
    detail = " ".join(
        f"{name}: {len(items):,} blocks including libraries"
        + "".join(
            f", {n:,} {MAP_COLORS[state][1].lower()}"
            for state, n in Counter(map(state_of, items)).most_common()
        )
        + "."
        for name, items in rows.items()
    )
    map_description = (
        "One block per cataloged function, ordered by address. "
        f"{detail} "
        "Exact C, reloc C, assembly, library and unfinished verdicts have separate colors. "
        "Reloc C blocks are hollow. "
        "Block area is a function count, not byte coverage."
    )
    parts = [
        (
            '<svg xmlns="http://www.w3.org/2000/svg" xml:lang="en" width="715" '
            f'height="{height}" viewBox="0 0 715 {height}" role="img" '
            'style="max-width:100%;height:auto" aria-labelledby="title description">'
            + _FORCED_COLORS
        ),
        '<title id="title">Address-ordered function map</title>',
        f'<desc id="description">{_svg_text(map_description)}</desc>',
        f'<rect width="715" height="{height}" rx="{_RADIUS}" fill="{_GROUND}"/>',
        f'<g font-family="{_FONT}">',
        f'<rect x="24" y="16" width="26" height="18" rx="{_RADIUS}" fill="{_TEXT}"/>',
        f'<text x="37" y="32" font-size="{_CAPTION}" font-weight="bold" text-anchor="middle" letter-spacing="-0.6" fill="{_MARK}">0x</text>',
        f'<text x="58" y="32" font-size="{_HEADING}" fill="{_TEXT}">Function map</text>',
        f'<text x="691" y="32" text-anchor="end" font-size="{_CAPTION}" fill="{_MUTED}">{_svg_text(date)}</text>',
        f'<text x="24" y="55" font-size="{_CAPTION}" fill="{_MUTED}">One block per function · left to right, in address order</text>',
    ]
    y = 76
    col_limit = 24 + 133 * 5
    for name, items in rows.items():
        for index, line in enumerate(names[name]):
            parts.append(
                f'<text x="24" y="{y + 16 + _NAME_LEADING * index}" font-size="{_VALUE}" '
                f'fill="{_TEXT}">{_svg_text(line)}</text>'
            )
        parts.append(
            f'<text x="691" y="{y + 16}" text-anchor="end" font-size="{_CAPTION}" '
            f'fill="{_MUTED}">{counts[name]}</text>'
        )
        top = y + 30 + _NAME_LEADING * (len(names[name]) - 1)
        paths: dict[str, list[str]] = {state: [] for state in MAP_COLORS}
        append_by_state = {state: paths[state].append for state in MAP_COLORS}
        # Stepped columns/rows replace a divmod per block: same ``index % 133``
        # and ``index // 133`` values, advanced one block at a time.
        col = 24
        cy = top
        for _, state in sorted(items):
            if state in _HOLLOW:
                append_by_state[state](f"M{col} {cy}h4v4h-4zm1 1v2h2v-2z")
            else:
                append_by_state[state](f"M{col} {cy}h4v4h-4z")
            col += 5
            if col >= col_limit:
                col = 24
                cy += 5
        for state, commands in paths.items():
            if commands:
                hollow = ' class="hollow"' if state in _HOLLOW else ""
                parts.append(
                    f'<path{hollow} fill="{MAP_COLORS[state][0]}" '
                    f'd="{"".join(commands)}" shape-rendering="crispEdges"/>'
                )
        y += heights[name]
    parts.append('<g id="legend">')
    legend_x = 24
    legend_y = y
    for state, (color, label) in MAP_COLORS.items():
        x = legend_x
        cy = legend_y
        legend_x += 133
        if legend_x >= 24 + 5 * 133:
            legend_x = 24
            legend_y += 22
        hole = "m2 2v5h5v-5z" if state in _HOLLOW else ""
        hollow = ' class="hollow"' if state in _HOLLOW else ""
        parts.append(f'<path{hollow} fill="{color}" d="M{x} {cy}h9v9h-9z{hole}"/>')
        parts.append(
            f'<text x="{x + 15}" y="{cy + 9}" font-size="{_CAPTION}" fill="{_MUTED}">{label}</text>'
        )
    parts.append("</g>")
    for index, line in enumerate(notes):
        parts.append(
            f'<text x="{_NOTE_LEFT}" y="{y + 55 + _NOTE_LEADING * index}" '
            f'font-size="{_CAPTION}" fill="{_MUTED}">{_svg_text(line)}</text>'
        )
    parts.extend(["</g>", "</svg>"])
    return "\n".join(parts) + "\n"


def render(report: dict[str, Any], date: str, *, data: bool = False) -> str:
    """Render the summary SVG from a canonical ``status --json`` *report*.

    With ``data=True``, render the data-verification view (initialized bytes,
    verified records, and EXACT placement) instead of reconstruction metrics.
    *date* is the snapshot label printed in the corner. Inconsistent counts
    in *report* raise ``ValueError`` rather than rendering a misleading bar.
    """
    targets = report["targets"]
    notes = _note_lines(
        [
            "Byte bar covers initialized .data + .rdata; excludes BSS and copied imports.",
            "Stored verdicts; records include BSS/views.",
            "Content checks do not establish storage ownership.",
            "Placement: map/COFF symbols, bounded aliases and section-relative layout spans.",
        ]
        if data
        else [
            "Code accounting includes libraries and padding.",
            "C counts exclude whole-function assembly. PROVEN is not a byte match.",
            "Stored verdicts and existing images; not fresh verification.",
        ]
    )
    title = "Data verification" if data else "Reconstruction status"
    description = (
        "Three bars per target: verified initialized .data and .rdata bytes, verified "
        "cataloged data records including BSS/views, and EXACT records at their reference VA. "
        "Displacement, drift and unchecked or untracked data remain separate. "
        "Stored content verdicts do not establish storage ownership."
        if data
        else "Three bars per target: accounted virtual .text bytes "
        "including libraries and padding, C function matches excluding whole-function "
        "assembly and PROVEN verdicts, and existing raw-file bytes equal at original "
        "offsets. These are separate measures, not overall completion."
    )
    # The opening tag, <desc> and ground rect (0, 2, 3) are written once the
    # wrapped lines have set the height and the printed values.
    parts = [
        "",
        f'<title id="title">{title}</title>',
        "",
        "",
        f'<g font-family="{_FONT}">',
    ]

    def text(
        x: int, y: int, value: str, size: int = _CAPTION, color: str = _MUTED, anchor: str = "start"
    ) -> None:
        parts.append(
            f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" '
            f'text-anchor="{anchor}">{_svg_text(value)}</text>'
        )

    # Printed values mirrored into <desc> (see render_map).
    alt: list[str] = []

    def block(y: int, lines: list[str], size: int, color: str = _MUTED, leading: int = 16) -> int:
        """Write *lines* down from baseline *y*; return how far they push what follows."""
        for index, line in enumerate(lines):
            text(_PANEL_LEFT, y + leading * index, line, size, color)
        return leading * max(len(lines) - 1, 0)

    def caption(y: int, value: str, color: str = _MUTED) -> int:
        return block(y, _wrap(value, _CAPTION, _PANEL_RIGHT - _PANEL_LEFT), _CAPTION, color)

    def bar(y: int, label: str, detail: str, count: int, total: int, color: str) -> int:
        """Draw one labelled bar with its label at baseline *y*; return how far it grew.

        When ``label · detail`` does not fit beside the right-aligned
        percentage, label and detail take a line each.
        """
        if (
            isinstance(count, bool)
            or isinstance(total, bool)
            or not isinstance(count, int)
            or not isinstance(total, int)
            or not 0 <= count <= total
        ):
            raise ValueError(f"Inconsistent metric counts for {label}")
        percent = (1000 * count // total) / 10 if total else None
        alt.append(
            f"{label}: {detail} ({percent:.1f}%)."
            if percent is not None
            else f"{label}: {detail} (N/A)."
        )
        shown = f"{percent:.1f}%" if percent is not None else "N/A"
        room = _PANEL_RIGHT - len(shown) * _HEADING * _ADVANCE_EM - _PERCENT_GAP - _PANEL_LEFT
        lines = _wrap(f"{label} · {detail}", _CELL, room)
        if len(lines) > 1:
            lines = _wrap(label, _CELL, room) + _wrap(detail, _CELL, room)
        grown = block(y, lines, _CELL, leading=17)
        text(_PANEL_RIGHT, y, shown, _HEADING, color, "end")
        y += grown
        parts.append(f'<rect x="40" y="{y + 9}" width="635" height="10" fill="{_TRACK}"/>')
        if total and count:
            # Floor in integer hundredths: 999999/1000000 must not draw the
            # full 635 track beside a floored "99.9%" label.
            hundredths = 63500 * count // total
            parts.append(
                f'<rect x="40" y="{y + 9}" width="{hundredths // 100}.{hundredths % 100:02d}" '
                f'height="10" fill="{color}"/>'
            )
        return grown

    text(24, 33, "Data verification" if data else "Reconstruction metrics", _HEADING, _TEXT)
    text(691, 32, date, _CAPTION, anchor="end")
    text(
        24,
        57,
        "Initialized bytes, data records and EXACT placement · separate measures"
        if data
        else "Code bytes, function counts and raw-file agreement · separate measures",
    )

    def close_panel(panel: int, y: int, grown: int) -> int:
        """Size the panel rect at *panel* that starts at *y*; return the next panel's top."""
        parts[panel] = (
            f'<rect x="24" y="{y}" width="667" height="{204 + grown}" '
            f'rx="{_RADIUS}" fill="{_PANEL}" stroke="{_LINE}"/>'
        )
        return y + 216 + grown

    y = 80
    for name, target in targets.items():
        panel = len(parts)
        parts.append("")
        alt.append(f"{name}:")
        grown = block(
            y + 27,
            _wrap(name, _VALUE, _PANEL_RIGHT - _PANEL_LEFT),
            _VALUE,
            _TEXT,
            leading=_NAME_LEADING,
        )
        if data:
            metrics = target.get("data", {})
            total = metrics.get("total", 0)
            verified = metrics.get("verified", 0)
            exact = metrics.get("exact", 0)
            drift = metrics.get("drift", 0)
            displaced = metrics.get("displaced", 0)
            unchecked = metrics.get("unchecked", 0)
            byte_total = metrics.get("total_bytes", 0)
            byte_verified = metrics.get("verified_bytes", 0)
            buckets = metrics.get("bytes", {})
            if (
                not 0 <= exact <= verified <= total
                or not 0 <= displaced <= drift
                or unchecked < 0
                or verified + drift + unchecked != total
                or any(
                    buckets.get(k, 0) < 0 for k in ("verified", "drift", "unchecked", "untracked")
                )
                or sum(buckets.get(k, 0) for k in ("verified", "drift", "unchecked", "untracked"))
                != byte_total
                or buckets.get("verified", 0) != byte_verified
            ):
                raise ValueError(f"Inconsistent data accounting for {name}")
            for offset, label, detail, count, denom, color in (
                (
                    51,
                    "Initialized data bytes verified",
                    f"{byte_verified:,} / {byte_total:,} bytes",
                    byte_verified,
                    byte_total,
                    MAP_COLORS["EXACT"][0],
                ),
                (
                    94,
                    "Verified records (incl. BSS/views)",
                    f"{verified:,} / {total:,} records",
                    verified,
                    total,
                    MAP_COLORS["RELOC"][0],
                ),
                (
                    137,
                    "EXACT records at reference VA",
                    f"{exact:,} / {total:,} records",
                    exact,
                    total,
                    MAP_COLORS["ASSEMBLY"][0],
                ),
            ):
                grown += bar(y + offset + grown, label, detail, count, denom, color)
            alt.append(
                f"{displaced:,} displaced, {drift - displaced:,} other drift, {unchecked:,} unchecked records. "
                f"Bytes: {buckets.get('drift', 0):,} drift, {buckets.get('unchecked', 0):,} unchecked, {buckets.get('untracked', 0):,} untracked."
            )
            grown += caption(
                y + 176 + grown,
                f"{displaced:,} displaced · {drift - displaced:,} other drift · {unchecked:,} unchecked records",
            )
            grown += caption(
                y + 192 + grown,
                f"Bytes: {buckets.get('drift', 0):,} drift · {buckets.get('unchecked', 0):,} unchecked · {buckets.get('untracked', 0):,} untracked",
            )
            y = close_panel(panel, y, grown)
            continue
        total = target["functions"]["total"]
        statuses = target["status"]
        assembly = target["naked_matched"]
        matched = statuses.get("EXACT", 0) + statuses.get("RELOC", 0)
        recovered = matched - assembly
        if not 0 <= assembly <= matched <= total:
            raise ValueError(f"Inconsistent function counts for {name}")
        accounted = target.get("accounted_text_bytes", 0)
        text_total = target.get("total_text_bytes", 0)
        image = target.get("file") or {}
        file_total = image.get("total_bytes", 0)
        file_matched = image.get("matched_bytes", 0)
        file_detail = (
            f"{file_matched:,} / {file_total:,} bytes" if file_total else "no image compared"
        )
        for offset, label, detail, count, denom, color in (
            (
                51,
                "Code accounting",
                f"{accounted:,} / {text_total:,} bytes",
                accounted,
                text_total,
                MAP_COLORS["EXACT"][0],
            ),
            (
                94,
                "C function matches",
                f"{recovered:,} / {total:,} functions",
                recovered,
                total,
                MAP_COLORS["RELOC"][0],
            ),
            (
                137,
                "Raw file, original offsets",
                file_detail,
                file_matched,
                file_total,
                STATUS_HEX["NEAR_MATCHING"],
            ),
        ):
            grown += bar(y + offset + grown, label, detail, count, denom, color)
        alt.append(
            f"{assembly:,} assembly matches, {total - matched:,} "
            f"function{'s' if total - matched != 1 else ''} still to match."
        )
        grown += caption(
            y + 176 + grown,
            f"{assembly:,} assembly matches · {total - matched:,} "
            f"function{'s' if total - matched != 1 else ''} still to match",
        )
        equal = bool(image.get("total_bytes")) and (
            image.get("matched_bytes") == image["total_bytes"]
        )
        label = (
            "Raw file equals reference"
            if equal
            else (
                "Raw file differs from reference"
                if image.get("built")
                else "No built image compared"
            )
        )
        alt.append(f"{label}.")
        grown += caption(
            y + 192 + grown,
            label,
            MAP_COLORS["EXACT"][0] if equal else STATUS_HEX["NEAR_MATCHING"],
        )
        y = close_panel(panel, y, grown)

    for index, line in enumerate(notes):
        text(_NOTE_LEFT, y + 10 + _NOTE_LEADING * index, line, _CAPTION)
    height = y + 20 + _NOTE_LEADING * len(notes)
    parts[0] = (
        '<svg xmlns="http://www.w3.org/2000/svg" xml:lang="en" width="715" '
        f'height="{height}" viewBox="0 0 715 {height}" role="img" '
        'style="max-width:100%;height:auto" aria-labelledby="title description">' + _FORCED_COLORS
    )
    parts[2] = f'<desc id="description">{_svg_text(description + " " + " ".join(alt))}</desc>'
    parts[3] = f'<rect width="715" height="{height}" rx="{_RADIUS}" fill="{_GROUND}"/>'
    parts.extend(["</g>", "</svg>"])
    return "\n".join(parts) + "\n"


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
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # The input document is the caller's, so a malformed one is a usage
        # error, not a failure: name the shape expected instead of leaking
        # the stdlib's ``Expecting value``/bare-key messages.
        if isinstance(exc, KeyError):
            message = f"status JSON is missing required key {exc.args[0]!r}"
        elif input_file is not None and isinstance(exc, OSError):
            message = f"cannot read status JSON {input_file}: {exc.strerror or exc}"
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
