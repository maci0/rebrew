"""Render scaling measurements and folded CPU profiles as standalone HTML.

python tools/plot_scaling.py docs/PERFORMANCE_SCALING.json output.html
"""

import sys
from pathlib import Path
lazy import argparse
lazy import json
lazy import math
lazy from html import escape
lazy from statistics import median
lazy from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.bench_hotpaths import compare_verdict

_HEADER = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rebrew scaling study</title>
<style>
body{font:16px/1.45 system-ui;color:#18334b;background:#f6f8fa;max-width:1400px;margin:3vw auto;padding:0 2vw}
section{background:white;border:1px solid #dde5eb;padding:1rem;margin:2rem 0}
h2,h3{margin:.5em 0}h2{overflow-wrap:anywhere}
.before{color:#88541a}.after{color:#006c79}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:right;white-space:nowrap;padding:.4em .6em;border-bottom:1px solid #e6edf3}
th:first-child{position:sticky;left:0;background:#f6f8fa;text-align:left}
td span{display:block}.missing{color:#627382;text-align:left}
svg{display:block;width:100%;min-width:850px;font:13px system-ui;fill:#18334b}
g:hover rect,g:hover circle{stroke:#172636;stroke-width:2}
line{stroke:#dde5eb}text{pointer-events:none}
</style><body><h1>Rebrew scaling study</h1>"""
_SIDES = ("before", "after")
_COLORS = ("#a96821", "#007e8c")
_DECADES = 12
_COUNTERS = {
    "first_wall_ns": "First call (ns)",
    "live_bytes": "Live heap (B)",
    "rss_kib": "RSS (KiB)",
    "peak_bytes": "Peak heap (B)",
    "live_blocks": "Live blocks",
    "minor_faults": "Minor faults",
    "major_faults": "Major faults",
    "in_blocks": "Input blocks",
    "out_blocks": "Output blocks",
    "switches": "Switches",
}


def _verdict(row: dict[str, Any]) -> str:
    old, new = (row[s]["cpu_ns"] for s in _SIDES)
    a, b = (row[s]["wall_ns"] for s in _SIDES)
    return compare_verdict(
        median(old),
        old,
        median(new),
        new,
        old_wall_median=median(a),
        new_wall_median=median(b),
        old_wall_samples=a,
        new_wall_samples=b,
    )


def _chart(rows: dict[int, Any], key: str, unit: str) -> str:
    """Connect adjacent measured decades. Whiskers span all timed samples."""

    def samples_for(n: int, side: str) -> list[float]:
        row = rows[n]
        if key == "throughput":
            return [n * 1e9 / v for v in row[side]["wall_ns"]]
        if key == "speedup":
            return [median(row["before"]["cpu_ns"]) / median(row[side]["cpu_ns"])]
        value = row[side][key]
        return value if isinstance(value, list) else [value]

    points = {(n, side): samples_for(n, side) for n in sorted(rows) for side in _SIDES}
    values = [v for series in points.values() for v in series]
    # A cached scalar result may retain zero traced bytes. Give measured
    # zeros their own labeled line below the logarithmic part of the axis.
    positive = [value for value in values if value > 0]
    zero = 0 in values
    low = math.floor(math.log10(min(positive, default=1))) - int(zero)
    high = max(low + 1, math.ceil(math.log10(max(positive, default=1))))
    step = max(32, 108 / (high - low))
    bottom = (high - low) * step + 24

    def y(value: float) -> float:
        return bottom if value == 0 else bottom - (math.log10(value) - low) * step

    svg = [f'<div class="scroll"><svg viewBox="0 0 1000 {bottom + 36}">']
    for power in range(low, high + 1):
        label = "0" if zero and power == low else f"1e{power}"
        pos = y(10**power)
        svg.append(
            f'<line x1="85" x2="970" y1="{pos}" y2="{pos}"/>'
            f'<text x="76" y="{pos + 4}" text-anchor="end">{label}</text>'
        )
    for power in range(_DECADES):
        x = 110 + power * 76
        svg.append(f'<text x="{x}" y="{bottom + 24}" text-anchor="middle">1e{power}</text>')
    for (n, side), samples in points.items():
        i = _SIDES.index(side)
        x = 110 + math.log10(n) * 76 + (i * 12 - 6)
        mid = y(median(samples))
        if n % 10 == 0 and (n // 10, side) in points:
            start = y(median(points[n // 10, side]))
            svg.append(
                f'<path stroke="{_COLORS[i]}" stroke-width="2" d="M{x - 76},{start} L{x},{mid}"/>'
            )
        info = f"{median(samples):,.6g} {unit}"
        if len(samples) > 1:
            info += (
                f" median · {min(samples):,.6g}–{max(samples):,.6g} {unit} · {len(samples)} samples"
            )
        svg.append(
            f'<g fill="{_COLORS[i]}"><title>{side} · n={n:,} · {info}</title>'
            f'<path stroke="{_COLORS[i]}" stroke-width="3" d="M{x},{y(min(samples))} V{y(max(samples))}"/>'
            f'<circle cx="{x}" cy="{mid}" r="5"/></g>'
        )
    return "".join(svg) + "</svg></div>"


def _ratio(a: float, b: float, suffix: str) -> str:
    return f"{a / b:,.4g}{suffix}" if b else "N/A"


def _table(rows: dict[int, Any], unit: str) -> str:
    headings = [
        unit,
        "Verdict",
        "CPU (ms)",
        "Wall (ms)",
        "CPU speedup",
        "Wall speedup",
        f"{unit}/s (wall)",
        *_COUNTERS.values(),
    ]
    parts = ['<div class="scroll"><table><thead><tr>']
    parts.extend(f"<th>{title}</th>" for title in headings)
    parts.append("</tr></thead><tbody>")
    for n in sorted(rows.keys() | {10**i for i in range(_DECADES)}):
        parts.append(f"<tr><th>{n:,}</th>")
        if n not in rows:
            parts.append(f'<td class="missing" colspan="{len(headings) - 1}">N/A</td></tr>')
            continue
        row = rows[n]
        parts.append(f"<td>M · {_verdict(row)}</td>")
        times = [[median(row[s][k]) for s in _SIDES] for k in ("cpu_ns", "wall_ns")]
        pairs = [[f"{v / 1e6:.5g}" for v in pair] for pair in times]
        pairs.append([_ratio(n * 1e9, v, "") for v in times[1]])
        pairs.extend([[f"{row[s][k]:,}" for s in _SIDES] for k in _COUNTERS])
        for index, pair in enumerate(pairs):
            if index == 2:
                parts.extend(f"<td>{_ratio(a, b, '×')}</td>" for a, b in times)
            parts.append("<td>")
            for side, value in zip(_SIDES, pair, strict=True):
                parts.append(f'<span class="{side}">{value}</span>')
            parts.append("</td>")
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table></div>"


def flame(row: dict[str, Any], view: str, unit: str = "ns") -> str:
    """Accumulate inclusive costs in *unit* and widths along each folded stack prefix."""
    before, after = (row[s].get("stacks_ns", {}) for s in _SIDES)
    totals: dict[tuple[str, ...], list[int]] = {}
    for stack in before.keys() | after.keys():
        a, b = before.get(stack, 0), after.get(stack, 0)
        weight = {"before": a, "after": b, "change": max(a, b)}[view]
        if not weight:
            continue
        frames = tuple(stack.split(";"))
        for depth in range(len(frames) + 1):
            total = totals.setdefault(frames[:depth], [0, 0, 0])
            total[0] += a
            total[1] += b
            total[2] += weight
    if not totals:
        return "<p>N/A</p>"
    height = max(map(len, totals)) * 22
    svg = [
        f'<div class="scroll"><svg viewBox="0 0 1000 {height}"><title>Flamegraph: {view}</title>'
    ]
    scale = 1000 / totals[()][2]
    cursor: dict[tuple[str, ...], float] = {(): 0.0}
    for path, (a, b, weight) in sorted(totals.items()):
        if not path:
            continue
        parent = path[:-1]
        x = cursor[path] = cursor[parent]
        width = weight * scale
        cursor[parent] += width
        if width < 0.2:
            continue  # below a pixel
        y = height - len(path) * 22
        if view == "change":
            color = "#ef987d" if b > a else "#65c7ba" if a > b else "#e2e7ea"
            detail = f"{a:,} → {b:,} {unit} ({b - a:+,} {unit})"
        else:
            color = "#f3c583" if view == "before" else "#93d6e2"
            detail = f"{weight:,} {unit} ({width / 10:.2f}%)"
        svg.append(
            f"<g><title>{escape(' → '.join(path))} · {detail}</title>"
            f'<rect x="{x:.2f}" y="{y}" width="{width:.2f}" height="21" fill="{color}" stroke="white" stroke-width=".5"/>'
        )
        if width > 22:
            label = escape(path[-1][: int((width - 6) / 9)])
            svg.append(f'<text x="{x + 3:.2f}" y="{y + 15}" font-family="monospace">{label}</text>')
        svg.append("</g>")
    return "".join(svg) + "</svg></div>"


def _render(data: dict[str, Any]) -> str:
    cases: dict[tuple[str, str], dict[int, Any]] = {}
    for row in data["results"]:
        cases.setdefault((row["case"], row["unit"]), {})[row["n"]] = row
    parts = [
        _HEADER,
        f"<p>{escape(data['host'])} · Baseline <code>{escape(data['baseline'])}</code></p>",
        (
            '<p><b class="before">Before</b> appears first, then <b class="after">after</b>. '
            "Dots show medians and whiskers show the sample range. Hover for counts and values. "
            "Both axes use log scales with a separate line for measured zeros. M marks measured inputs. N/A marks sizes beyond the workload limit or undefined ratios. No projections.</p>"
        ),
    ]
    if "candidate" in data:
        parts.append(f"<p>Candidate series through <code>{escape(data['candidate'])}</code></p>")
    parts.append(" · ".join(f'<a href="#{escape(c)}">{escape(c)}</a>' for c, _ in cases))
    for (case, unit), rows in cases.items():
        parts.append(f'<section id="{escape(case)}"><h2>{escape(case)}</h2>')
        if revision := next(iter(rows.values())).get("revision"):
            parts.append(f"<p>Measured through <code>{escape(revision)}</code></p>")
        if note := data.get("notes", {}).get(case):
            parts.append(f"<p>{escape(note)}</p>")
        for key, metric, label in (
            ("cpu_ns", "CPU time", "ns"),
            ("wall_ns", "Wall time", "ns"),
            ("throughput", "Throughput", f"{escape(unit)}/s"),
            ("speedup", "CPU speedup", "×"),
            ("rss_kib", "Process high water mark", "KiB"),
            ("peak_bytes", "Peak traced heap", "B"),
            ("live_bytes", "Live traced heap", "B"),
            ("live_blocks", "Live allocations", "blocks"),
        ):
            parts.append(f"<h3>{metric} ({label}) by input size ({escape(unit)})</h3>")
            parts.append(_chart(rows, key, label))
        parts.append(_table(rows, escape(unit)))
        n = max(
            (n for n, r in rows.items() if any(r[s].get("stacks_ns") for s in _SIDES)), default=0
        )
        if n:
            parts.append(
                f"<h3>CPU profiles at {n:,} {escape(unit)}</h3>"
                "<p>Python call hooks attribute native work to callers. Widths show inclusive CPU time within each run. Change uses the larger "
                "self time per stack for width. Teal means less CPU, coral more and gray unchanged.</p>"
            )
            for view in (*_SIDES, "change"):
                parts.extend((f"<h4>{view.title()}</h4>", flame(rows[n], view)))
        parts.append("</section>")
    return "\n".join(parts) + "</body></html>\n"


def main() -> None:
    """Convert a benchmark JSON file into a portable report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(
        _render(json.loads(args.source.read_text(encoding="utf-8"))), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
