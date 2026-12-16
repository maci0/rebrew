"""Plot one-shot CLI observations from tab-separated action ledgers as offline HTML."""

from __future__ import annotations

lazy import argparse
lazy import csv
lazy from collections import Counter
lazy from html import escape
lazy from pathlib import Path

_STYLE = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rebrew CLI observations</title>
<style>
body{font:16px/1.45 system-ui;color:#18334b;background:#f6f8fa;margin:3vw}
section{background:white;border:1px solid #dde5eb;padding:1rem;margin-top:2rem;overflow:auto}
table{border-collapse:collapse;font-size:14px;width:100%}
th,td{padding:.5em;border-bottom:1px solid #e6edf3;white-space:nowrap;text-align:right}
th:first-child,td:first-child{text-align:left}
details{max-width:38em;white-space:normal}summary{cursor:pointer;font-weight:bold}
code{overflow-wrap:anywhere}meter{width:8em;margin-right:.7em}
</style><body><h1>Rebrew CLI observations</h1>
<p>One process per invocation on a shared Linux host. Sorted by CPU time, including startup.
Expand a route for its arguments. Exit codes describe the process, not the quality of its result.
Help and prerequisite failures do not measure a completed workload. Each column scales to its
maximum in that table. RSS is the process high water mark.</p>"""


def _section(source: Path) -> str:
    with source.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    rows.sort(key=lambda row: float(row["cpu_ms"]), reverse=True)
    counts = Counter(row["outcome"] for row in rows)
    metrics = ("cpu_ms", "wall_ms", "rss_kib")
    limits = {key: max(float(row[key]) for row in rows) or 1 for key in metrics}
    summary = " · ".join(f"{count} {escape(key)}" for key, count in sorted(counts.items()))
    parts = [
        f"<section><h2>{escape(source.name)}</h2><p>{len(rows)} observations · {summary}</p>",
        (
            "<table><thead><tr><th>Route</th><th>Mode</th><th>Outcome</th><th>Exit</th>"
            "<th>CPU (ms)</th><th>Wall (ms)</th><th>RSS (KiB)</th></tr></thead><tbody>"
        ),
    ]
    for row in rows:
        parts.append(
            f"<tr><td><details><summary>{escape(row['route'])}</summary>"
            f"<code>{escape(row['invocation'])}</code></details></td>"
            f"<td>{escape(row['mode'])}</td><td>{escape(row['outcome'])}</td>"
            f"<td>{int(row['exit'])}</td>"
        )
        for key in metrics:
            value = float(row[key])
            parts.append(
                f'<td><meter value="{value}" max="{limits[key]}"></meter>{value:,.2f}</td>'
            )
        parts.append("</tr>")
    return "".join(parts) + "</tbody></table></section>"


def main() -> None:
    """Write a standalone action report without executing or importing any of the commands."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", nargs="+", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    body = "\n".join(_section(source) for source in args.sources)
    args.output.write_text(f"{_STYLE}\n{body}\n</body></html>\n", encoding="utf-8")


if __name__ == "__main__":
    main()
