"""Embedded HTML/JS/SVG assets and precompressed payloads for the dashboard server."""

from __future__ import annotations

import re
import threading
lazy import base64
lazy import hashlib
lazy import json
lazy from collections.abc import Callable
lazy from pathlib import Path

from rebrew.status_style import (
    CELL_SHAPES,
    STATUS_LEGEND_ORDER,
    STATUS_SUMMARIES,
    status_mark_css,
)
from rebrew.theme import FAVICON_SVG as FAVICON_SVG
from rebrew.theme import SOCIAL_SVG as SOCIAL_SVG
from rebrew.theme import TOKENS, inline, paint, squeeze_css
lazy from rebrew.compression import WireEncoding, precompress

FAVICON_PATH = "/favicon.svg"
SOCIAL_PATH = "/og.svg"
# Zone-less date-times are UTC. Raw string so the escapes stay JS escapes when spliced into the client.
ZONELESS_INSTANT_RE = r"/^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/"

#: The report's one-line status meanings in canonical order; the dashboard
#: renders only tokens present in the selected target's summary.
STATUS_REFERENCE_JS = json.dumps(
    [
        [status, STATUS_SUMMARIES[status]]
        for status in STATUS_LEGEND_ORDER
        if status in STATUS_SUMMARIES
    ],
    ensure_ascii=True,
    separators=(",", ":"),
)

#: Core client source from ``dashboard_app.mjs`` beside this module, so Biome
#: lints the shipped JS (``biome.json`` overrides cover cross-chunk globals).
#: Placeholders are replaced here and in the wire copy.
APP_JS = (
    Path(__file__)
    .with_name("dashboard_app.mjs")
    .read_text(encoding="utf-8")
    .replace("__ZONELESS_INSTANT_RE__", ZONELESS_INSTANT_RE)
    .replace("__CELL_SHAPES__", json.dumps(CELL_SHAPES))
)

#: Reports a client that never reached its top-level statement (aborted
#: transfer, proxy 5xx, syntax error); otherwise the static shell sits on
#: "Loading coverage..." forever with no working control. Inline in the shell
#: under a ``script-src`` hash (``BOOT_GUARD_HASH``). Runs on
#: ``DOMContentLoaded``, which a deferred client always precedes.
BOOT_GUARD_JS = (
    'document.addEventListener("DOMContentLoaded", () => {\n'
    "  if (globalThis.__rebrewBooted) return;\n"
    '  const s = document.getElementById("boot-status");\n'
    '  if (s) s.textContent = "The dashboard client failed to load. Reload to retry.";\n'
    "  // The failed client is what normally reveals the Reload button.\n"
    '  const b = document.getElementById("reload");\n'
    "  if (b) {\n"
    "    b.hidden = false;\n"
    "    b.onclick = () => location.reload();\n"
    "  }\n"
    "});"
)

#: Rule explanations live here because the ``<style>`` block ships on the cold flight.
#: The page follows the report pages (``report.css.j2``): the same title band, map, counts
#: line and table, with the view tabs where a report links its other pages.
#:
#: ``[hidden] { display: none !important }`` overrides flex so hidden filters and tabs stay
#: out of layout and keyboard order.
#: A tab holds a hidden bold copy of its name (``::after``), and a selected count grows
#: by a ``box-shadow``: selecting either one never moves its neighbors.
#: "Clear filters" shows when there is something to clear, last in its row, so no other
#: control moves.
#: The brass focus ring in the band: the link blue is only 2.88:1 there, under the 3:1
#: floor of WCAG 1.4.11.
#: Below 64rem a row is a block, name and status first; an empty cell leaves the layout and
#: stays a cell for a screen reader. From 64rem the page scrolls and the table head stays
#: pinned, so ``scroll-padding`` keeps a focused row clear of it (WCAG 2.4.11).
INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="__THEME_COLOR__">
<title>Rebrew coverage dashboard</title>
<link rel="preload" href="/api/bootstrap" as="fetch" crossorigin fetchpriority="high">
<link rel="preload" href="__APP_JS_URL__" as="script" fetchpriority="high">
<link rel="icon" href="__FAVICON__" type="image/svg+xml" sizes="any" fetchpriority="low">
<style>
  [hidden] { display: none !important; }
  :root { color-scheme: light dark; }
  html { scroll-padding-top: 3.5rem; }
  body { font-family: var(--rb-sans); line-height: var(--rb-leading-body); margin: 0;
    background: var(--rb-sunken); color: var(--rb-ink); --c: var(--rb-pressed); }
  ::selection { background: var(--rb-accent); color: var(--rb-surface); }
  .skip-link { position: absolute; left: -9999px; top: 0; z-index: 100;
    padding: .5rem 1rem; background: var(--rb-surface); color: inherit; }
  .skip-link:focus-visible { left: 1rem; top: 1rem; }
  :focus-visible { outline: 3px solid var(--rb-accent); outline-offset: 2px; }
  main:focus-visible { outline: none; }
  header { background: var(--rb-band); color: var(--rb-on-band); display: flex; flex-wrap: wrap;
    align-items: center; gap: 0 1.5rem; min-height: 2.75rem; padding: .5rem max(1.5rem, calc(50% - 43.5rem)); }
  header :focus-visible { outline-color: var(--rb-accent-soft); }
  h1, h2 { font-family: var(--rb-display); font-size: var(--rb-size-title);
    letter-spacing: var(--rb-track-display); line-height: 1.2; margin: 0; font-variant-ligatures: none; }
  h1 { flex: 1 1 10rem; margin: .35rem 0; overflow-wrap: anywhere; }
  h1 img { width: 2rem; height: 2rem; vertical-align: middle; margin-right: .4em; }
  h1 small { font: var(--rb-size-note) var(--rb-sans); letter-spacing: 0; opacity: .8; white-space: nowrap; }
  button { font: inherit; color: inherit; cursor: pointer; min-height: 2.75rem; }
  header button { background: none; border: 0; padding: 0; color: var(--rb-nav); text-decoration: underline; }
  header button:hover { color: var(--rb-on-band); }
  header #reload { border: 1px solid var(--rb-line); border-radius: var(--rb-radius); padding: 0 .75rem; text-decoration: none; }
  #views { display: flex; flex-wrap: wrap; gap: 0 clamp(.5rem, 26vw - 4.7rem, 1.5rem); padding-bottom: .75rem; }
  #views button { text-align: left; margin-bottom: -.75rem; }
  #views button::after { content: attr(data-view); display: block; height: 0; overflow: hidden;
    visibility: hidden; font-weight: 600; text-transform: capitalize; }
  #views [aria-selected="true"] { color: var(--rb-on-band); font-weight: 600; text-decoration-thickness: 2px; }
  main { max-width: 87rem; margin: 0 auto; padding: 2rem 1.5rem 3.5rem; }
  p { margin: 0; }
  #boot-status, #boot-action { display: inline; margin-right: .25em; }
  #boot-status:not([hidden]) ~ .lead { margin-top: 1.25rem; }
  .lead { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 0 2rem; }
  .lead p, .hint { color: var(--rb-muted); font-size: var(--rb-size-cell); }
  .map { margin-top: .9rem; }
  .map svg { display: block; width: 100%; }
  .map .narrow { display: none; }
  .map path { fill: none; stroke: var(--c); }
  .map .hole { stroke: var(--rb-sunken); }
  .counts { display: flex; flex-wrap: wrap; gap: 0 1.6rem; margin-top: .5rem; color: var(--rb-muted); font-size: var(--rb-size-note); }
  .counts button { background: none; border: 0; padding: 0; border-radius: var(--rb-radius); font-size: var(--rb-size-cell); }
  .counts button::before { content: ""; display: inline-block; width: .7rem; height: .7rem; margin-right: .45rem;
    box-sizing: border-box; background: var(--c); forced-color-adjust: none; }
  .counts .ring::before { background: none; border: .19rem solid var(--c); }
  .counts .bars::before { background: none; border: solid var(--c); border-width: .25rem 0; }
  .counts .dot::before { background: none; box-shadow: inset 0 0 0 .22rem var(--rb-sunken), inset 0 0 0 .7rem var(--c); }
  .counts u { text-underline-offset: .2em; }
  .counts button:hover u, .counts .active u { text-decoration-thickness: 2px; }
  .counts .active { box-shadow: -.3rem 0 var(--rb-pressed), .3rem 0 var(--rb-pressed); background: var(--rb-pressed); }
  .counts b { font-weight: 400; font-variant-numeric: tabular-nums; color: var(--rb-ink); font-size: var(--rb-size-note); margin-left: .2rem; }
  .legend { font-size: var(--rb-size-cell); margin-top: .25rem; }
  .legend > summary { cursor: pointer; text-decoration: underline; width: fit-content; line-height: 2.75rem; }
__STATUS_CSS__
  .st { font-weight: 600; }
  .s-UNKNOWN { font-weight: 400; }
  .filters { display: flex; flex-wrap: wrap; gap: .5rem 1rem; align-items: end; margin-top: 1rem; }
  .filters label { display: block; color: var(--rb-muted); font-size: var(--rb-size-caption); font-weight: 600; margin-bottom: .25rem; }
  .filters :has(> input) { flex: 1 1 14rem; max-width: 20rem; }
  select, input { min-height: 2.75rem; padding: .3rem .5rem; width: 10rem; box-sizing: border-box;
    font: inherit; border: 1px solid var(--rb-line); border-radius: var(--rb-radius);
    background: var(--rb-surface); color: inherit; }
  input { width: 100%; }
  .hint { margin-left: auto; line-height: 2.75rem; }
  .table-scroll { overflow-x: auto; margin-top: 1.25rem; }
  .table-scroll[aria-busy="true"]::after {
    content: "Loading…"; position: fixed; inset: auto 1rem 1rem auto; padding: .5rem 1rem;
    border: 1px solid transparent; border-radius: var(--rb-radius); background: var(--rb-veil);
    font-size: var(--rb-size-note); color: var(--rb-on-band); font-weight: 600;
  }
  .visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
  table { border-collapse: collapse; width: 100%; font-size: var(--rb-size-cell); }
  th, td { padding: .4rem 1.5rem .4rem 0; text-align: left; vertical-align: baseline; overflow-wrap: anywhere; }
  th:last-child, td:last-child { padding-right: 0; }
  th { background: var(--rb-sunken); color: var(--rb-muted); font-size: var(--rb-size-caption); white-space: nowrap;
    font-weight: 600; box-shadow: inset 0 -1px 0 var(--rb-line); }
  tr { height: 2.25rem; }
  td { border-bottom: 1px solid var(--rb-pressed); }
  tbody tr:hover { background: var(--rb-hover); box-shadow: -.75rem 0 0 var(--rb-hover), .75rem 0 0 var(--rb-hover); }
  td.va, td.name, td.mono, code { font-family: var(--rb-mono); font-variant-ligatures: none; }
  td.name { font-weight: 600; }
  td.va, td.num, td.st { white-space: nowrap; }
  th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; }
  th.va, th.num, th.st { width: 1%; }
  [data-modules="1"] .module { display: none; }
  #error { color: var(--rb-note-ink); background: var(--rb-note-bg);
    border: 1px solid var(--rb-note-ink); border-radius: var(--rb-radius);
    display: flex; flex-wrap: wrap; align-items: center; gap: .5rem 1rem;
    padding: .75rem 1rem; margin-top: 1rem; width: fit-content; }
  .empty { color: var(--rb-muted); margin-top: 1.25rem; text-wrap: balance; }
  .empty code { display: inline-block; text-wrap: wrap; }
  .empty code span { white-space: nowrap; }
  .more { margin-top: 1rem; }
  .btn { padding: .3rem .75rem; border: 1px solid var(--rb-line);
    border-radius: var(--rb-radius); background: var(--rb-surface); }
  .btn:hover { border-color: var(--rb-line-hi); background: var(--rb-hover); }
  :disabled { background: var(--rb-pressed); color: var(--rb-faint); cursor: not-allowed; }
  #clear-filters:disabled { display: none; }
  .link-button { background: none; border: none; padding: .3rem 0; margin: -.3rem 0; min-height: 0;
    text-decoration: underline; }
  @media (min-width: 64rem) {
    .table-scroll { overflow: visible; }
    th { position: sticky; top: 0; }
    td.name { white-space: nowrap; }
    td.long { white-space: normal; }
    td.name:not(.long) wbr { display: none; }
  }
  @media screen and (max-width: 63.99rem) {
    table, tbody { display: block; }
    thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
    tr { display: grid; grid-template-columns: minmax(0, 1fr) 6rem 5rem 8.5rem; align-items: baseline;
      height: auto; grid-auto-rows: minmax(1.375rem, auto);
      gap: .1rem 1rem; padding: .5rem 0; border-bottom: 1px solid var(--rb-pressed);
      content-visibility: auto; contain-intrinsic-size: auto 5rem; }
    td { border: 0; padding: 0; color: var(--rb-muted); }
    td:empty { position: absolute; }
    td.name, td.va, td.num { color: inherit; }
    td.st { text-align: right; }
    .size:not(:empty)::after { content: " B"; }
    .file { grid-column: 2 / -1; }
  }
  @media (max-width: 40rem) {
    header { padding-inline: 1rem; }
    h1 { display: grid; grid-template-columns: auto 1fr; align-items: center; }
    h1 img { grid-row: 1 / 3; }
    h1 small { grid-column: 2; }
    main { padding-inline: 1rem; }
    #views { order: 1; flex-basis: 100%; }
    .filters > div { flex: 1 1 40%; }
    .filters :has(> input) { flex-basis: 100%; max-width: none; }
    select { width: 100%; }
    .map .wide { display: none; }
    .map .narrow { display: block; }
    .hint { margin: 0; line-height: inherit; align-self: center; }
    tr { grid-template-columns: minmax(0, 1fr) auto; }
    td.st { grid-area: 1 / 2; }
    .size { grid-area: 2 / 2; }
    .mono, .file, .module { grid-column: 1 / -1; }
  }
  @media (forced-colors: active) {
    .counts .active { outline: 2px solid Highlight; outline-offset: -1px; }
    th { border-bottom: 1px solid; }
  }
  @page { margin: 14mm 14mm 18mm;
    @bottom-right { content: "Page " counter(page) " of " counter(pages);
      font: var(--rb-size-caption) var(--rb-sans); color: var(--rb-muted); } }
  @media print {
    :root { color-scheme: light; font-size: 80%; }
    header { background: none; color: inherit; padding: 0; }
    main { padding: 1rem 0 0; }
    body { background: none; }
    .map .hole { stroke: var(--rb-surface); }
    th { box-shadow: none; background: linear-gradient(var(--rb-line), var(--rb-line)) bottom / 100% 1px no-repeat; }
    th, .map, .counts button::before { print-color-adjust: exact; }
    #views, #reload, .legend, .more, #filter-target, #clear-filters, :has(> #clear-filters:disabled) > div { display: none; }
    .hint { margin: 0; line-height: inherit; }
    select, input { appearance: none; border: 0; padding: 0; min-height: 0; background: none; }
    tr { break-inside: avoid; }
  }
</style>
<noscript><style>#boot-status{display:none}</style></noscript>
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<header>
<h1><img src="__FAVICON__" width="32" height="32" alt="" fetchpriority="low" decoding="async"><span id="name">Rebrew coverage</span> <small id="sub"></small></h1>
<div id="views" hidden role="tablist" aria-label="Coverage views">
<button role="tab" id="tab-functions" data-view="functions"
  aria-controls="view-functions" aria-selected="true" tabindex="0">Functions</button>
<button role="tab" id="tab-sections" data-view="sections"
  aria-controls="view-sections" aria-selected="false" tabindex="-1">Sections</button>
<button role="tab" id="tab-globals" data-view="globals"
  aria-controls="view-globals" aria-selected="false" tabindex="-1">Globals</button>
<button role="tab" id="tab-history" data-view="history"
  aria-controls="view-history" aria-selected="false" tabindex="-1">History</button>
</div>
<button id="reload" hidden>Reload</button>
</header>
<main id="main" tabindex="-1">
<p id="boot-status" role="status">Loading coverage…</p>
<p id="boot-action" hidden></p>
<noscript><p id="no-script">The dashboard needs JavaScript to load coverage data.
  Enable it for this page, then reload.</p></noscript>
<div id="empty-targets" hidden><span id="no-targets" role="status">No readable targets. Check the project inputs or the selected snapshots, then</span> <span><button id="empty-r-targets" class="link-button" aria-label="Reload and look for readable targets">Reload</button>.</span></div>
<div class="lead"><h2 id="heading" hidden>Functions</h2><p id="note"></p></div>
<section id="summary" aria-label="Function coverage" hidden>
<div class="map" id="map" role="img" aria-label="1 cell per function, by status. The counts follow."></div>
<div class="counts" id="cards" role="group" aria-label="Functions by status"></div>
<div class="counts shares" id="shares"></div>
<details id="status-reference" class="legend" hidden><summary>What the states and shares mean</summary><dl id="status-reference-list"></dl></details>
</section>
<div id="controls" class="filters" hidden role="group" aria-label="Coverage filters">
<div id="filter-target">
<label for="target">Target</label>
<select id="target" disabled></select>
</div>
<div id="filter-status">
<label for="status">Status</label>
<select id="status" disabled><option value="">Any</option></select>
</div>
<div id="filter-module" hidden>
<label for="module">Module</label>
<select id="module" disabled><option value="">Any</option></select>
</div>
<div id="filter-q">
<label for="q">Search name, symbol, or address</label>
<input id="q" type="search" autocomplete="off">
</div>
<div id="filter-gq" hidden>
<label for="gq">Search name or address</label>
<input id="gq" type="search" disabled autocomplete="off">
</div>
<div id="filter-hq" hidden>
<label for="hq">Search name, address, or status</label>
<input id="hq" type="search" disabled autocomplete="off">
</div>
<button class="btn" id="clear-filters" disabled>Clear filters</button>
<p class="hint" id="results-hint" hidden></p>
</div>
<p class="visually-hidden" id="results-status" role="status" aria-live="polite"></p>
<div id="error" hidden><p id="dashboard-error" role="alert"></p>
<button class="btn" id="retry">Retry</button>
</div>
<div id="view-functions" role="tabpanel" tabindex="-1" aria-labelledby="tab-functions">
<div id="empty-fn" class="empty" hidden><span id="empty-state" role="status"></span> <span id="empty-fn-action"></span></div>
<div id="results" class="table-scroll" tabindex="0" role="region"
  aria-label="Function results" hidden>
<table id="rows"><caption class="visually-hidden">Functions matching the selected filters</caption><thead><tr>
  <th scope="col">Name</th><th scope="col" class="va">Address</th>
  <th scope="col" class="num">Bytes</th><th scope="col" class="st">Status</th>
  <th scope="col">Symbol</th><th scope="col">File</th><th scope="col" class="module">Module</th>
</tr></thead><tbody></tbody></table>
</div>
<div id="show-more-wrap" class="more" hidden>
<button class="btn" id="show-more">Show more functions</button>
</div>
</div>
<div id="view-sections" role="tabpanel" tabindex="-1" aria-labelledby="tab-sections" hidden></div>
<div id="view-globals" role="tabpanel" tabindex="-1" aria-labelledby="tab-globals" hidden></div>
<div id="view-history" role="tabpanel" tabindex="-1" aria-labelledby="tab-history" hidden></div>
</main>
<script src="__APP_JS_URL__" defer fetchpriority="high"></script>
<script>__BOOT_GUARD_JS__</script>
</body>
</html>
"""


_DQ_LITERAL_RE = re.compile(r'"(?:\\[\s\S]|[^"\\])*"')
_SQ_LITERAL_RE = re.compile(r"'(?:\\[\s\S]|[^'\\])*'")
_REGEX_LITERAL_RE = re.compile(r"/(?:\\[\s\S]|\[(?:\\[\s\S]|[^\]\\])*\]|[^/\\\[])*/")
_SQUEEZE_SCAN_RE = re.compile(r"['\"/ ]")
_COMMENT_SCAN_RE = re.compile(r"['\"/]")
_DECL_SCAN_RE = re.compile(r"['\"/;{}]")
_TRIM_SCAN_RE = re.compile(r"['\"/;{}\n]|true|false")

_SQUEEZE_DROP_AFTER = frozenset("(,=:[!&|?{;+-*%<>^~'\"")
_SQUEEZE_DROP_BEFORE = frozenset("),;}{]=:")
_SQUEEZE_OP_NEXT = frozenset("+-*%=<>!&|?:.,")
_SQUEEZE_OP_PREV = frozenset("+-*/%=<>!&|?:.")
_IDENT_EXTRA = frozenset("_$")
_IDENT_DOT_EXTRA = frozenset("_$.")
_REGEX_NO_OPEN_PREV = frozenset("_$)]")
_IDENT_QUOTE_SLASH_EXTRA = frozenset("_$'\"/")
_BLOCK_OPEN_PREV = frozenset("){;}")
_BLOCK_CLOSE_PREV = frozenset(";{}")


def _last_nonspace(chunk: str, fallback: str) -> str:
    """Return the last non-whitespace character in *chunk*, or *fallback*."""
    last = chunk[-1]
    if not last.isspace():
        return last
    stripped = chunk.rstrip()
    return stripped[-1] if stripped else fallback


def _tail_chars(out: list[str], limit: int = 12) -> str:
    """Return up to the last *limit* characters accumulated in *out*."""
    parts: list[str] = []
    remaining = limit
    for chunk in reversed(out):
        if len(chunk) >= remaining:
            parts.append(chunk[-remaining:])
            break
        parts.append(chunk)
        remaining -= len(chunk)
    parts.reverse()
    return "".join(parts)


def _squeeze_script_spaces(source: str) -> str:
    """Drop spaces a tokenizer never needs, outside strings and regex literals.

    Runs on the comment-stripped, dedented copy. A space goes only when a
    punctuation neighbor on either side separates the tokens already, so
    ``a = b`` shrinks but ``return x``, ``typeof x`` and ``a instanceof b``
    keep theirs. String contents pass through byte for byte. A ``/`` opens
    a regex literal only where an operand cannot precede it (after an
    operator or opener, never after an identifier, number, ``)`` or ``]``,
    which make it division); inside a character class a ``/`` is content.
    Newlines stay: they are what ASI needs where a statement has no ``;``.
    Spaces after a closing quote and before ``{=:`` also go (``"a"+"b"``,
    ``){``, ``)==``, ``x?y:z``): they are never tokens outside strings/regexes.
    """
    scan = _SQUEEZE_SCAN_RE.search
    match = scan(source, 0)
    if match is None:
        return source
    out: list[str] = []
    append = out.append
    prev = ""
    index = 0
    n = len(source)
    while match is not None:
        pos = match.start()
        if pos > index:
            chunk = source[index:pos]
            append(chunk)
            prev = _last_nonspace(chunk, prev)
        char = source[pos]
        if char == " ":
            nxt = source[pos + 1] if pos + 1 < n else ""
            # After a string (``"a"+"b"``) and before ``{=:`` (``){``, ``)==``,
            # ``x?y:z``) the space is never a token; dropping it is what every
            # JS minifier does and saves cold-flight bytes on /app.js.
            if (
                prev in _SQUEEZE_DROP_AFTER
                or nxt in _SQUEEZE_DROP_BEFORE
                or ((prev in _IDENT_EXTRA or prev.isalnum()) and nxt in _SQUEEZE_OP_NEXT)
                or (
                    prev in _SQUEEZE_OP_PREV
                    and nxt
                    and (nxt in _IDENT_QUOTE_SLASH_EXTRA or nxt.isalnum())
                )
            ):
                index = pos + 1
            else:
                append(" ")
                index = pos + 1
        elif char == '"':
            lit = _DQ_LITERAL_RE.match(source, pos)
            if lit is None:
                append(source[pos:])
                return "".join(out)
            index = lit.end()
            append(source[pos:index])
            prev = '"'
        elif char == "'":
            lit = _SQ_LITERAL_RE.match(source, pos)
            if lit is None:
                append(source[pos:])
                return "".join(out)
            index = lit.end()
            append(source[pos:index])
            prev = "'"
        elif not (prev in _REGEX_NO_OPEN_PREV or prev.isalnum()):
            lit = _REGEX_LITERAL_RE.match(source, pos)
            if lit is None:
                append(source[pos:])
                return "".join(out)
            index = lit.end()
            append(source[pos:index])
            prev = "/"
        else:
            append("/")
            prev = "/"
            index = pos + 1
        match = scan(source, index)
    if index < n:
        append(source[index:])
    return "".join(out)


def _merge_adjacent_decls(source: str) -> str:
    """Join ``let a=1;let b=2`` / ``const a=1;const b=2`` into one declaration.

    Adjacent same-kind declarations are one statement with a comma list:
    initializers still run left to right and no binding escapes the join, so
    semantics are unchanged (a later declarator may read an earlier one in the
    same list, exactly as across the two statements). The scan is
    tokenizer-aware like ``_squeeze_script_spaces``: a ``;`` inside a string
    or regex literal never merges, and the previous statement must itself
    start with the same keyword (``x=1;let y`` and mixed kinds stay split).
    A ``for (let i=0;...;...)`` header never matches: its ``;`` is not
    followed by the keyword. Fixed point: a joined list's trailing ``;`` is
    followed by the next statement, whose start the walk-back re-reads.
    """
    if ";let " not in source and ";const " not in source:
        return source
    prev = ""
    index = 0
    n = len(source)
    # Keyword of the statement in flight, read at its first token (the char
    # after ``;``, ``{``, ``}`` or the start). ``{``/``}`` inside a statement
    # (blocks, object literals, destructuring) clear it only at that first
    # token: an opening brace mid-statement is not a statement start.
    stmt_keyword = ""
    at_start = True
    decl_at: list[tuple[int, int]] = []
    scan = _DECL_SCAN_RE.search
    while index < n:
        if at_start:
            ws = index
            while ws < n and source[ws].isspace():
                ws += 1
            if ws < n:
                at_start = False
                if source.startswith("let ", ws):
                    stmt_keyword = "let"
                elif (
                    source.startswith("const ", ws)
                    or source.startswith("const{", ws)
                    or source.startswith("const[", ws)
                ):
                    stmt_keyword = "const"
        match = scan(source, index)
        if match is None:
            break
        pos = match.start()
        if pos > index:
            prev = _last_nonspace(source[index:pos], prev)
        char = source[pos]
        if char == '"':
            lit = _DQ_LITERAL_RE.match(source, pos)
            if lit is None:
                break
            index = lit.end()
            prev = '"'
            continue
        if char == "'":
            lit = _SQ_LITERAL_RE.match(source, pos)
            if lit is None:
                break
            index = lit.end()
            prev = "'"
            continue
        if char == "/":
            if not (prev in _REGEX_NO_OPEN_PREV or prev.isalnum()):
                lit = _REGEX_LITERAL_RE.match(source, pos)
                if lit is None:
                    break
                index = lit.end()
                prev = "/"
                continue
        elif char == ";":
            if stmt_keyword == "let" and source.startswith("let ", pos + 1):
                decl_at.append((pos, 5))
            elif stmt_keyword == "const" and source.startswith("const ", pos + 1):
                decl_at.append((pos, 7))
            at_start = True
            stmt_keyword = ""
        elif char == "}":
            # ``}`` ends a block, an object literal or a destructuring
            # pattern alike; only a block end (``}`` after ``;``, ``{`` or
            # ``}``) starts the next statement. Inside a declaration the
            # pattern/object close leaves the statement in flight.
            if prev in _BLOCK_CLOSE_PREV:
                at_start = True
                stmt_keyword = ""
        elif char == "{" and prev in _BLOCK_OPEN_PREV:
            # A block opener starts a statement; a brace inside one
            # (destructuring ``const{...}``, an object literal) does not.
            at_start = True
            stmt_keyword = ""
        prev = char
        index = pos + 1
    if not decl_at:
        return source
    parts: list[str] = []
    last = 0
    for semi, skip in decl_at:
        parts.append(source[last:semi])
        parts.append(",")
        last = semi + skip
    parts.append(source[last:])
    return "".join(parts)


def _strip_block_comments(source: str) -> str:
    """Drop ``/* ... */`` comments outside strings and regexes.

    Mirrors the tokenizer care of ``_squeeze_script_spaces``: an opener inside
    a quoted string or a regex literal is content, not a comment, so both
    probes below pass through untouched. A comment between two word
    characters leaves one space, as it did for the parser (``return/*x*/1``
    read back as ``return 1``); everywhere else it leaves nothing. An
    unterminated comment keeps the source untouched: the client reports the
    syntax error either way, and guessing an end would hide it.
    """
    if "/*" not in source:
        return source
    out: list[str] = []
    append = out.append
    prev = ""
    index = 0
    n = len(source)
    scan = _COMMENT_SCAN_RE.search
    match = scan(source, 0)
    while match is not None:
        pos = match.start()
        if pos > index:
            chunk = source[index:pos]
            append(chunk)
            prev = _last_nonspace(chunk, prev)
        char = source[pos]
        if char == '"':
            lit = _DQ_LITERAL_RE.match(source, pos)
            if lit is None:
                append(source[pos:])
                return "".join(out)
            index = lit.end()
            append(source[pos:index])
            prev = '"'
        elif char == "'":
            lit = _SQ_LITERAL_RE.match(source, pos)
            if lit is None:
                append(source[pos:])
                return "".join(out)
            index = lit.end()
            append(source[pos:index])
            prev = "'"
        elif pos + 1 < n and source[pos + 1] == "*":
            end = source.find("*/", pos + 2)
            if end < 0:
                return source
            nxt = source[end + 2] if end + 2 < n else ""
            if (prev in _IDENT_EXTRA or prev.isalnum()) and (nxt in _IDENT_EXTRA or nxt.isalnum()):
                append(" ")
            index = end + 2
        elif not (prev in _REGEX_NO_OPEN_PREV or prev.isalnum()):
            lit = _REGEX_LITERAL_RE.match(source, pos)
            if lit is None:
                append(source[pos:])
                return "".join(out)
            index = lit.end()
            append(source[pos:index])
            prev = "/"
        else:
            append("/")
            prev = "/"
            index = pos + 1
        match = scan(source, index)
    if index < n:
        append(source[index:])
    return "".join(out)


def script_for_wire(source: str) -> str:
    """Drop comments and leading whitespace from a script every cold load downloads.

    Comments cost compressed bytes that gate interactivity. Comment-only lines
    go; a trailing ``// ...`` after code is cut (the client has no ``//`` in a
    string literal; a test pins that the wire copy parses under bun). Block
    comments go too (``_strip_block_comments``), strings and regexes aside.
    Kept lines are dedented, safe only without template literals, so a backtick
    raises instead of changing a string's bytes. Spaces next to punctuation go
    (``_squeeze_script_spaces``), as does the newline after a line ending in
    ``;``, ``{`` or ``,`` (ASI never needs it). Other newlines stay. Adjacent
    same-kind ``let``/``const`` statements join into one comma list
    (``_merge_adjacent_decls``).
    """
    kept: list[str] = []
    for line in source.splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("//"):
            continue
        marker = stripped.find("//")
        dedented = stripped[:marker].rstrip() if marker >= 0 else stripped
        # Blank lines are source layout only.
        if dedented:
            kept.append(_squeeze_script_spaces(dedented))
    if any("`" in line for line in kept):
        raise ValueError("script_for_wire: template literal would make dedenting unsafe")
    if not kept:
        wire = ""
    else:
        parts: list[str] = [kept[0]]
        prev = kept[0]
        for line in kept[1:]:
            if not prev.endswith((";", "{", ",")):
                parts.append("\n")
            parts.append(line)
            prev = line
        wire = "".join(parts)
    # Block comments strip on the joined wire, after the per-line pass has
    # dropped ``//`` comments: an apostrophe inside a line comment would
    # otherwise open a phantom string and swallow a later opener.
    wire = _trim_wire_dead_code(_merge_adjacent_decls(_strip_block_comments(wire)))
    if source.endswith("\n"):
        return wire + "\n"
    return wire


def _trim_wire_dead_code(script: str) -> str:
    """Drop inert bytes that survive squeezing: ``;`` before ``}``, the newline
    after a block-closing ``}``, and the literals ``true``/``false``.

    An empty statement before a block close and a line break after a block
    close never change parsing (ASI needs neither), and ``!0``/``!1`` are the
    boolean literals. Strings and regexes pass through untouched, as do
    ``}`` closing an object literal (the newline can carry an ASI boundary
    there) and ``true``/``false`` as a property name (``x.true``), member
    base (``true.x``) or object key (``{true: 1}``). Wire copy only; the
    ``.mjs`` sources stay readable.
    """
    scan = _TRIM_SCAN_RE.search
    match = scan(script, 0)
    if match is None:
        return script
    out: list[str] = []
    append = out.append
    # Brace kinds: True for a block, False for an object literal/pattern.
    stack: list[bool] = []
    prev = ""  # last significant character emitted
    index = 0
    n = len(script)

    while match is not None:
        pos = match.start()
        if pos > index:
            chunk = script[index:pos]
            append(chunk)
            prev = _last_nonspace(chunk, prev)
        tok = match.group(0)
        if tok == '"':
            lit = _DQ_LITERAL_RE.match(script, pos)
            if lit is None:
                append(script[pos:])
                return "".join(out)
            index = lit.end()
            append(script[pos:index])
            prev = '"'
        elif tok == "'":
            lit = _SQ_LITERAL_RE.match(script, pos)
            if lit is None:
                append(script[pos:])
                return "".join(out)
            index = lit.end()
            append(script[pos:index])
            prev = "'"
        elif tok == "/":
            if not (prev in _REGEX_NO_OPEN_PREV or prev.isalnum()):
                lit = _REGEX_LITERAL_RE.match(script, pos)
                if lit is None:
                    append(script[pos:])
                    return "".join(out)
                index = lit.end()
                append(script[pos:index])
                prev = "/"
            else:
                append("/")
                prev = "/"
                index = pos + 1
        elif tok == ";":
            if pos + 1 < n and script[pos + 1] == "}":
                index = pos + 1
            else:
                append(";")
                prev = ";"
                index = pos + 1
        elif tok == "\n":
            if prev == "}" and stack and stack[-1]:
                index = pos + 1
            else:
                append("\n")
                index = pos + 1
        elif tok == "{":
            is_block = (
                prev in _BLOCK_OPEN_PREV
                or not prev
                or _tail_chars(out).rstrip().endswith(("else", "try", "finally", "do"))
            )
            stack.append(is_block)
            append("{")
            prev = "{"
            index = pos + 1
        elif tok == "}":
            if stack:
                stack.pop()
            append("}")
            prev = "}"
            index = pos + 1
        else:
            # ``true`` or ``false``
            end = match.end()
            before = script[pos - 1] if pos > 0 else ""
            after = script[end] if end < n else ""
            can_replace = not (
                (before and (before in _IDENT_DOT_EXTRA or before.isalnum()))
                or (after and (after in _IDENT_EXTRA or after.isalnum()))
            )
            if can_replace:
                k = end
                while k < n and script[k] == " ":
                    k += 1
                if k < n and script[k] in ":.":
                    can_replace = False
            if can_replace:
                # ``return true`` -> ``return!0``: the ``!`` terminates the keyword,
                # so the separating space goes too -- and a second squeeze pass then
                # finds nothing to change (the trim stays a fixed point).
                if out and out[-1].endswith(" "):
                    last = out[-1]
                    if len(last) >= 2:
                        prev2 = last[-2]
                        if prev2 in _IDENT_EXTRA or prev2.isalnum():
                            out[-1] = last[:-1]
                    elif len(out) >= 2 and out[-2]:
                        prev2 = out[-2][-1]
                        if prev2 in _IDENT_EXTRA or prev2.isalnum():
                            out.pop()
                repl = "!0" if tok == "true" else "!1"
                append(repl)
                prev = repl[-1]
            else:
                append(tok)
                prev = tok[-1]
            index = end
        match = scan(script, index)
    if index < n:
        append(script[index:])
    return "".join(out)


#: Lazy-chunk source from ``dashboard_views.mjs``, linted like ``APP_JS``.
#: Placeholders are replaced below.
VIEWS_JS = Path(__file__).with_name("dashboard_views.mjs").read_text(encoding="utf-8")


#: The Sections/Globals/History chunk ``/views.js`` sends: loaders the Functions
#: first paint never calls, kept out of the initial congestion window. Imported
#: on first use; its loaders assign themselves onto ``globalThis`` for the
#: classic core script.
VIEWS_JS = (
    VIEWS_JS.replace("__ZONELESS_INSTANT_RE__", ZONELESS_INSTANT_RE)
    .replace("__STATUS_REFERENCE__", STATUS_REFERENCE_JS)
    .replace("__MUTED_COLOR__", paint("muted"))
    .replace("__PRESSED_COLOR__", paint("pressed"))
)


def _versioned_asset(text: str, path: str) -> tuple[bytes, str, str, str]:
    raw = text.encode("utf-8")
    ver = hashlib.sha256(raw).hexdigest()[:16]
    return raw, ver, f'"{ver}"', f"{path}?v={ver}"


VIEWS_JS_WIRE = script_for_wire(VIEWS_JS)
VIEWS_JS_BYTES, VIEWS_JS_VERSION, VIEWS_JS_ETAG, VIEWS_JS_URL = _versioned_asset(
    VIEWS_JS_WIRE, "/views.js"
)

#: What ``/app.js`` sends. ``APP_JS`` keeps comments for the tests and bun
#: harness; the wire copy is the same program stripped.
APP_JS = APP_JS.replace("__VIEWS_JS_URL__", VIEWS_JS_URL)
APP_JS_WIRE = script_for_wire(APP_JS)
APP_JS_BYTES, APP_JS_VERSION, APP_JS_ETAG, APP_JS_URL = _versioned_asset(APP_JS_WIRE, "/app.js")
_BOOT_GUARD_JS_WIRE = script_for_wire(BOOT_GUARD_JS)
BOOT_GUARD_JS_BYTES = _BOOT_GUARD_JS_WIRE.encode("utf-8")
#: ``script-src`` expression for the inline guard, keeping a strict policy.
BOOT_GUARD_HASH = "sha256-" + base64.b64encode(hashlib.sha256(BOOT_GUARD_JS_BYTES).digest()).decode(
    "ascii"
)
#: Cold-load requests for the document and its clients, in document order;
#: their wire bytes share one initial congestion window.
ENTRY_PATHS = ("/", APP_JS_URL)
#: The tab and heading share a low-priority, content-hashed request.
FAVICON_SVG_BYTES, FAVICON_VERSION, FAVICON_ETAG, FAVICON_URL = _versioned_asset(
    FAVICON_SVG, FAVICON_PATH
)
#: Share card, content-hashed and precompressed like the mark (crawlers fetch
#: once; a token retune is a new URL).
SOCIAL_SVG_BYTES, SOCIAL_VERSION, SOCIAL_ETAG, _ = _versioned_asset(SOCIAL_SVG, SOCIAL_PATH)


# The heading carries the report pages' ink title band and header padding, bled
# to the page edge by a negative margin matching ``body``'s inset. Only the
# content-hashed URL the shell links is cached immutable. One forced-colors
# rule suffices: every mark carries the shared ``st`` class.
INDEX_HTML = INDEX_HTML.replace("__STATUS_CSS__", status_mark_css())
# Token references resolve to their theme values, so the shell is one file.
INDEX_HTML = inline(INDEX_HTML)
INDEX_HTML = (
    INDEX_HTML.replace("__APP_JS_URL__", APP_JS_URL)
    .replace("__VIEWS_JS_URL__", VIEWS_JS_URL)
    .replace("__BOOT_GUARD_JS__", _BOOT_GUARD_JS_WIRE)
    .replace("__FAVICON__", FAVICON_URL)
    # Browser chrome follows the ``ink`` token, like the report head and favicon chip.
    .replace("__THEME_COLOR__", TOKENS["band"])
)
_style_start = INDEX_HTML.index("<style>") + len("<style>")
_style_end = INDEX_HTML.index("</style>")
# The shell is a cold-flight entry asset, so served markup drops inter-tag line
# breaks. Only whitespace between ``>`` and the next ``<`` goes, never text
# (the noscript note, control help), so rendering is
# unchanged. The template keeps its line breaks for the reader.
_BODY_WS_RE = re.compile(r">\s*\n\s*<")
# Squeeze the head before _style_start too. The style is whitespace-significant
# (descendant combinators), so it gets squeeze_css's joined copy instead.
INDEX_HTML = (
    _BODY_WS_RE.sub("><", INDEX_HTML[:_style_start])
    + squeeze_css(
        " ".join(
            line.strip()
            for line in INDEX_HTML[_style_start:_style_end].splitlines()
            if line.strip()
        )
    )
    + _BODY_WS_RE.sub("><", INDEX_HTML[_style_end:])
)
del _style_start, _style_end
INDEX_HTML_BYTES = INDEX_HTML.encode("utf-8")
INDEX_ETAG = '"' + hashlib.sha256(INDEX_HTML_BYTES).hexdigest()[:16] + '"'
CACHE_REVALIDATE = "private, no-cache"
CACHE_IMMUTABLE = "private, max-age=31536000, immutable"


#: Max-effort compression (zstd 19 runs at MB/s) cost ~10 ms import time on
#: every `rebrew` command (CLI composition imports this module), so build on
#: the first serving request; the server is the only caller. Each blob keeps
#: its own memo cell (see ``_blob``); no shared cache key hashes raw bytes
#: per request.
def _blob(raw: bytes, encoding: WireEncoding) -> Callable[[], bytes]:
    """Zero-argument accessor for one lazily built precompressed blob.

    Each blob memoizes in its own cell: the shared ``_precompressed``
    cache keyed its entry by hashing and comparing up to 29 KiB of raw
    bytes on every serving request, to reach a result fixed for this
    blob's life.
    """
    built: bytes | None = None
    # Per-blob lock: the dashboard serves concurrent first requests, and an
    # unlocked check-then-set ran max-effort compression once per racing
    # caller. Per blob, not shared, so distinct blobs still build in parallel.
    build_lock = threading.Lock()

    def blob() -> bytes:
        nonlocal built
        if built is None:
            with build_lock:
                if built is None:
                    built = precompress(raw, encoding) or raw
        return built

    return blob


index_html_zstd = _blob(INDEX_HTML_BYTES, "zstd")
index_html_br = _blob(INDEX_HTML_BYTES, "br")
index_html_gzip = _blob(INDEX_HTML_BYTES, "gzip")
index_html_deflate = _blob(INDEX_HTML_BYTES, "deflate")
app_js_zstd = _blob(APP_JS_BYTES, "zstd")
app_js_br = _blob(APP_JS_BYTES, "br")
app_js_gzip = _blob(APP_JS_BYTES, "gzip")
app_js_deflate = _blob(APP_JS_BYTES, "deflate")
views_js_zstd = _blob(VIEWS_JS_BYTES, "zstd")
views_js_br = _blob(VIEWS_JS_BYTES, "br")
views_js_gzip = _blob(VIEWS_JS_BYTES, "gzip")
views_js_deflate = _blob(VIEWS_JS_BYTES, "deflate")
favicon_zstd = _blob(FAVICON_SVG_BYTES, "zstd")
favicon_br = _blob(FAVICON_SVG_BYTES, "br")
favicon_gzip = _blob(FAVICON_SVG_BYTES, "gzip")
favicon_deflate = _blob(FAVICON_SVG_BYTES, "deflate")
social_zstd = _blob(SOCIAL_SVG_BYTES, "zstd")
social_br = _blob(SOCIAL_SVG_BYTES, "br")
social_gzip = _blob(SOCIAL_SVG_BYTES, "gzip")
social_deflate = _blob(SOCIAL_SVG_BYTES, "deflate")


__all__ = [
    "APP_JS",
    "APP_JS_BYTES",
    "APP_JS_ETAG",
    "APP_JS_URL",
    "APP_JS_VERSION",
    "APP_JS_WIRE",
    "BOOT_GUARD_HASH",
    "BOOT_GUARD_JS",
    "BOOT_GUARD_JS_BYTES",
    "CACHE_IMMUTABLE",
    "CACHE_REVALIDATE",
    "ENTRY_PATHS",
    "FAVICON_ETAG",
    "FAVICON_PATH",
    "FAVICON_SVG",
    "FAVICON_SVG_BYTES",
    "FAVICON_URL",
    "FAVICON_VERSION",
    "INDEX_ETAG",
    "INDEX_HTML",
    "INDEX_HTML_BYTES",
    "SOCIAL_ETAG",
    "SOCIAL_PATH",
    "SOCIAL_SVG",
    "SOCIAL_SVG_BYTES",
    "SOCIAL_VERSION",
    "STATUS_REFERENCE_JS",
    "VIEWS_JS",
    "VIEWS_JS_BYTES",
    "VIEWS_JS_ETAG",
    "VIEWS_JS_URL",
    "VIEWS_JS_VERSION",
    "VIEWS_JS_WIRE",
    "ZONELESS_INSTANT_RE",
    "app_js_br",
    "app_js_deflate",
    "app_js_gzip",
    "app_js_zstd",
    "favicon_br",
    "favicon_deflate",
    "favicon_gzip",
    "favicon_zstd",
    "index_html_br",
    "index_html_deflate",
    "index_html_gzip",
    "index_html_zstd",
    "script_for_wire",
    "social_br",
    "social_deflate",
    "social_gzip",
    "social_zstd",
    "views_js_br",
    "views_js_deflate",
    "views_js_gzip",
    "views_js_zstd",
]
