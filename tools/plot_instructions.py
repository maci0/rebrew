"""Render an instruction-count study as one standalone HTML page.

python tools/plot_instructions.py docs/PERFORMANCE_INSTRUCTIONS.json output.html

``--collect`` builds that record from ``instruction_sweep.py`` and
``instruction_scaling.py`` results and ``instruction_profile.py --folded`` stacks.
"""

import sys
from pathlib import Path
from typing import Any
lazy import argparse
lazy import json
lazy import math
lazy from collections import Counter
lazy from html import escape

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
lazy from tools.instruction_profile import SAMPLE_PERIOD, python_frame
lazy from tools.plot_scaling import flame

_SIDES = ("base", "new")
_COLORS = {"base": "#a96821", "new": "#007e8c"}
_DECADES = 12
#: Largest relative error, on the held-out largest size, of a model that may project.
_MODEL_ERROR = 0.10
#: Stacks below this share of every profile are merged into their outer frames.
_STACK_SHARE = 0.005
_HEADER = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rebrew instruction study</title>
<style>
body{font:16px/1.45 system-ui;color:#18334b;background:#f6f8fa;max-width:1400px;margin:3vw auto;padding:0 2vw}
section{background:white;border:1px solid #dde5eb;padding:1rem;margin:2rem 0}
h2,h3{margin:.5em 0;overflow-wrap:anywhere}
.base{color:#88541a}.new{color:#006c79}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:right;white-space:nowrap;padding:.3em .6em;border-bottom:1px solid #e6edf3}
th:first-child{text-align:left;white-space:normal;overflow-wrap:anywhere;min-width:12em}
svg{display:block;width:100%;min-width:850px;font:13px system-ui;fill:#18334b}
line{stroke:#dde5eb}text{pointer-events:none}
</style><body><h1>Rebrew instruction study</h1>"""


def project(points: dict[int, int]) -> tuple[dict[int, int], str]:
    """Next decade of *points* (size to instructions), or why there is none.

    The model is a fixed cost plus a cost per item. Without the largest size it
    must predict that size within 10%; it is then refitted to the two largest.
    """
    if len(points) < 4:
        return {}, "fewer than four measured sizes"
    *_, before, last, top = sorted(points)

    def _line(low: int, high: int, n: int) -> float:
        return points[high] + (points[high] - points[low]) / (high - low) * (n - high)

    error = abs(_line(before, last, top) - points[top]) / points[top]
    if error > _MODEL_ERROR:
        return {}, f"the linear model misses the largest size by {error:.0%}"
    return (
        {top * 10: round(_line(last, top, top * 10))},
        f"linear model, {error:.1%} off on the held-out largest size",
    )


def _chart(measured: dict[str, dict[int, int]], projected: dict[str, dict[int, int]]) -> str:
    values = [
        v for series in (measured, projected) for side in series.values() for v in side.values()
    ]
    if not values:
        return "<p>N/A</p>"
    low, high = math.floor(math.log10(min(values))), math.ceil(math.log10(max(values)))
    high = max(high, low + 1)
    step, bottom = 90, (high - low) * 90 + 20

    def _at(n: int, value: int) -> tuple[float, float]:
        return 110 + math.log10(n) * 76, bottom - (math.log10(value) - low) * step

    svg = [
        (
            f'<div class="scroll"><svg viewBox="0 0 1000 {bottom + 36}">'
            "<title>Instructions by project size</title>"
        )
    ]
    for power in range(low, high + 1):
        y = bottom - (power - low) * step
        svg.append(
            f'<line x1="85" x2="970" y1="{y}" y2="{y}"/>'
            f'<text x="76" y="{y + 4}" text-anchor="end">1e{power}</text>'
        )
    for power in range(_DECADES):
        svg.append(
            f'<text x="{110 + power * 76}" y="{bottom + 24}" text-anchor="middle">1e{power}</text>'
        )
    for side in _SIDES:
        color = _COLORS[side]
        solid = sorted(measured[side].items())
        dashed = solid[-1:] + sorted(projected[side].items())
        for series, style in ((solid, ""), (dashed, ' stroke-dasharray="6 5"')):
            path = " L".join("{:.1f},{:.1f}".format(*_at(*point)) for point in series)
            svg.append(f'<path fill="none" stroke="{color}" stroke-width="2"{style} d="M{path}"/>')
        for label, series in (("measured", solid), ("projected", dashed[1:])):
            for n, value in series:
                x, y = _at(n, value)
                fill = color if label == "measured" else "white"
                svg.append(
                    f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="{fill}" stroke="{color}">'
                    f"<title>{side} · {n:,} · {value:,} instructions · {label}</title></circle>"
                )
    return "".join(svg) + "</svg></div>"


def _scaling_section(command: str, rows: list[dict[str, Any]], unit: str) -> str:
    cells = {(row["n"], row["side"]): row for row in rows}
    measured = {
        side: {
            n: row["instructions"] for (n, s), row in cells.items() if s == side and "exit" in row
        }
        for side in _SIDES
    }
    projected, notes = {}, {}
    for side in _SIDES:
        projected[side], notes[side] = project(measured[side])
    parts = [
        (
            f"<section><h2>{escape(command)}</h2>"
            f"<h3>User instructions by project size ({escape(unit)})</h3>"
        ),
        _chart(measured, projected),
        "<p>"
        + " · ".join(f'<b class="{side}">{side}</b>: {escape(notes[side])}' for side in _SIDES)
        + '</p><div class="scroll"><table><tr><th>Size</th><th>Base</th><th>New</th>'
        "<th>Ratio</th><th>New per item</th><th>Base RSS MiB</th><th>New RSS MiB</th></tr>",
    ]
    for power in range(_DECADES):
        n = 10**power
        row, values = [f"<tr><th>{n:,}</th>"], []
        for side in _SIDES:
            if n in measured[side]:
                values.append(measured[side][n])
                row.append(f"<td>M {values[-1]:,}</td>")
            elif n in projected[side]:
                values.append(projected[side][n])
                row.append(f"<td>P {values[-1]:,}</td>")
            else:
                timeout = cells.get((n, side), {}).get("timeout")
                reason = f" (over {timeout:g} s)" if timeout else ""
                row.append(f"<td>N/A{reason}</td>")
        if len(values) == len(_SIDES):
            row.append(f"<td>{values[0] / values[1]:.2f}×</td><td>{values[1] / n:,.0f}</td>")
        else:
            row.append("<td>N/A</td><td>N/A</td>")
        for side in _SIDES:
            rss = cells.get((n, side), {}).get("peak_rss_kib")
            row.append(f"<td>M {rss // 1024:,}</td>" if rss else "<td>N/A</td>")
        parts.append("".join(row) + "</tr>")
    return "".join(parts) + "</table></div></section>"


def _sweep_section(results: dict[str, dict[str, Any]]) -> str:
    rows = [
        (command, sides["base"], sides["new"])
        for command, sides in results.items()
        if all(sides.get(side, {}).get("instructions") for side in _SIDES)
        # A command that fails on one side only did different work.
        and sides["base"]["exit"] == sides["new"]["exit"]
    ]
    rows.sort(key=lambda row: row[2]["instructions"] - row[1]["instructions"])
    if not rows:
        return "<section><h2>0 commands</h2><p>N/A</p></section>"
    top = max(row[1]["instructions"] for row in rows)
    parts = [
        (
            f"<section><h2>{len(rows)} commands</h2><p>One counted run per side after the warm-up runs. "
            "Bars share one linear scale. Wall time was taken on a shared host and is context only.</p>"
            '<div class="scroll"><table><tr><th>Command</th><th>Base G</th><th>New G</th><th>Ratio</th>'
            "<th></th><th>Base RSS MiB</th><th>New RSS MiB</th><th>Base s</th><th>New s</th></tr>"
        )
    ]
    for command, *sides in rows:
        a, b = (side["instructions"] for side in sides)
        bars = "".join(
            f'<rect y="{i * 8}" width="{value * 200 / top:.1f}" height="7" fill="{_COLORS[side]}"/>'
            for i, (side, value) in enumerate(zip(_SIDES, (a, b), strict=True))
        )
        code = sides[0]["exit"]
        status = f" (exit {code})" if code else ""
        cells = [f"{a / 1e9:.2f}", f"{b / 1e9:.2f}", f"{a / b:.2f}×"]
        cells.append(
            f'<svg viewBox="0 0 200 16" style="min-width:200px;width:200px"><title>Base above new</title>{bars}</svg>'
        )
        cells += [f"{side['peak_rss_kib'] // 1024:,}" for side in sides]
        cells += [f"{side['wall_seconds']:.2f}" for side in sides]
        parts.append(
            f"<tr><th>{escape(command)}{status}</th>"
            + "".join(f"<td>{c}</td>" for c in cells)
            + "</tr>"
        )
    return "".join(parts) + "</table></div></section>"


def render(record: dict[str, Any]) -> str:
    """The study in *record* as one HTML page without scripts or remote content."""
    parts = [
        _HEADER,
        (
            f"<p>{escape(record['host'])} · base <code>{escape(record['base'])}</code> · "
            f"new <code>{escape(record['new'])}</code> · metric <code>{escape(record['metric'])}</code></p>"
            "<p>M marks measured values, P projections one decade past the largest measured size "
            "(dashed lines, hollow dots) and N/A sizes that were neither. "
            "One C source per function puts them past the disk and time budget of a study, and no "
            "measurement validates a model that far out.</p>"
        ),
        _sweep_section(record["sweep"]),
    ]
    commands: dict[str, list[dict[str, Any]]] = {}
    for row in record["scaling"]["results"]:
        commands.setdefault(row["command"], []).append(row)
    parts += [
        _scaling_section(command, rows, record["scaling"]["unit"])
        for command, rows in commands.items()
    ]
    for command, sides in record["profiles"].items():
        row = {
            name: {"stacks_ns": sides[side]}
            for name, side in zip(("before", "after"), _SIDES, strict=True)
        }
        parts.append(
            f"<section><h2>{escape(command)}</h2><p>User instructions by Python call stack, from "
            "samples at a fixed instruction period. Widths show inclusive counts within each run; the last graph uses "
            "the larger count per stack: teal means fewer, coral more.</p>"
        )
        for view in ("before", "after", "change"):
            parts.append(f"<h3>{view.title()}</h3>{flame(row, view, 'instructions')}")
        parts.append("</section>")
    return "\n".join(parts) + "</body></html>\n"


def fold_python(paths: list[Path], period: int) -> list[dict[str, int]]:
    """Instructions by Python stack for each folded profile in *paths*.

    A stack that is rare in every profile counts for its twelve outermost frames,
    the same way in each, so that profiles stay comparable.
    """
    profiles: list[Counter[str]] = []
    for path in paths:
        profile: Counter[str] = Counter()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stack, _, count = line.rpartition(" ")
            names = [name for symbol in stack.split(";") if (name := python_frame(symbol))]
            profile[";".join(names) or "native"] += int(count) * period
        profiles.append(profile)
    common = {
        stack
        for profile in profiles
        for stack, count in profile.items()
        if count >= profile.total() * _STACK_SHARE
    }
    kept: list[dict[str, int]] = []
    for profile in profiles:
        merged: Counter[str] = Counter()
        for stack, count in profile.items():
            merged[stack if stack in common else ";".join(stack.split(";")[:12])] += count
        kept.append(dict(merged.most_common()))
    return kept


def main() -> None:
    """Render a saved record, or collect one from raw results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="record to render, or to write with --collect")
    parser.add_argument("output", type=Path, nargs="?", help="HTML page to write")
    parser.add_argument("--collect", nargs=2, type=Path, metavar=("SWEEP", "SCALING"))
    parser.add_argument("--revisions", nargs=2, metavar=("BASE", "NEW"))
    parser.add_argument(
        "--profile", nargs=3, action="append", default=[], metavar=("COMMAND", "BASE", "NEW")
    )
    parser.add_argument("--period", type=int, default=SAMPLE_PERIOD, help="instructions per sample")
    args = parser.parse_args()
    if args.collect:
        if args.revisions is None:
            parser.error("--collect needs --revisions")
        sweep, scaling = (json.loads(path.read_text(encoding="utf-8")) for path in args.collect)
        dropped = {"stderr_tail", "stdout_sha256"}
        record = {
            "metric": sweep["metric"],
            "host": scaling.pop("host"),
            "base": args.revisions[0],
            "new": args.revisions[1],
            "sweep": {
                command: {
                    side: {k: v for k, v in sample.items() if k not in dropped}
                    for side, sample in sides.items()
                }
                for command, sides in sweep["results"].items()
            },
            "scaling": scaling
            | {
                "results": [
                    {k: v for k, v in row.items() if k not in dropped} for row in scaling["results"]
                ]
            },
            "profiles": {
                command: dict(
                    zip(_SIDES, fold_python([Path(p) for p in paths], args.period), strict=True)
                )
                for command, *paths in args.profile
            },
        }
        args.source.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    if args.output:
        page = render(json.loads(args.source.read_text(encoding="utf-8")))
        args.output.write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
