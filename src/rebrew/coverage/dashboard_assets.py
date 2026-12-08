"""Embedded HTML/JS/SVG assets and precompressed payloads for the dashboard server."""

from __future__ import annotations

import re
from functools import lru_cache
lazy import base64
lazy import hashlib
lazy import json
lazy from pathlib import Path

from rebrew.compression import precompress
from rebrew.status_style import STATUS_LEGEND_ORDER, STATUS_SUMMARIES, status_text_css
from rebrew.theme import FAVICON_SVG as FAVICON_SVG
from rebrew.theme import SOCIAL_SVG as SOCIAL_SVG
from rebrew.theme import TOKENS, inline, squeeze_css

FAVICON_PATH = "/favicon.svg"
SOCIAL_PATH = "/og.svg"
# Zone-less date-times are UTC.  Held as a raw string so the digit-class
# escapes are JS escapes, not Python ones, then spliced into the client.
ZONELESS_INSTANT_RE = r"/^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/"

#: The report's one-line status meanings, in the same canonical order. The
#: dashboard renders only the tokens present in the selected target's summary.
STATUS_REFERENCE_JS = json.dumps(
    [
        [status, STATUS_SUMMARIES[status]]
        for status in STATUS_LEGEND_ORDER
        if status in STATUS_SUMMARIES
    ],
    ensure_ascii=True,
    separators=(",", ":"),
)

#: Dashboard core client source, loaded from ``dashboard_app.mjs`` beside
#: this module so Biome lints the shipped JS (see ``biome.json`` overrides
#: for the cross-chunk globals). Placeholders are replaced below and on the
#: wire copy alike.
APP_JS = (
    Path(__file__)
    .with_name("dashboard_app.mjs")
    .read_text(encoding="utf-8")
    .replace("__ZONELESS_INSTANT_RE__", ZONELESS_INSTANT_RE)
)

#: Reports a client that never reached its top-level statement (transfer
#: aborted, 5xx from a proxy, a syntax error); without it the shell would sit
#: on "Loading coverage..." forever with no control that does anything.  The
#: shell is fully static, so the failed state can only be detected from script.
#: Inline in the shell (under a ``script-src`` hash, see ``BOOT_GUARD_HASH``).
#: It runs on ``DOMContentLoaded``, which a deferred client always precedes, so
#: a client that never reached its first statement is reported the same way an
#: aborted transfer or a parse error is.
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

#: Mark the selected shell card and tab with a ``box-shadow`` ring. A thicker border shifts
#: subsequent cards and tabs, moving a pointer target on a wrapped strip. Font weight also
#: signals selection in forced colors (WCAG 1.4.1). Keep rule explanations here: the ``<style>``
#: block ships on the cold flight.
#:
#: ``[hidden] { display: none !important }`` overrides flex so hidden filters and tabs stay
#: outside layout and keyboard order until revealed. To fit this reset in the cold flight, share
#: ``overflow-wrap: anywhere`` on ``th, td``. It is inert on nowrap ``th``, making a separate
#: ``td`` rule redundant. Keep both ``.views button.active`` rules: merging them lets the
#: per-mark ``font-weight`` override inheritance, reducing the selected card's status mark from
#: 700 to 600.
#:
#: At phone width the status reference stacks to one column: two columns squeeze
#: the meaning beside a long token (SIZE_MISMATCH) into a narrow column.
INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="__THEME_COLOR__">
<title>Rebrew coverage dashboard</title>
<link rel="preload" href="/api/bootstrap" as="fetch" crossorigin fetchpriority="high">
<link rel="preload" href="__APP_JS_URL__" as="script" fetchpriority="high">
<link rel="icon" href="__FAVICON__" type="image/svg+xml" sizes="any" fetchpriority="low">
<style>
  [hidden] { display: none !important; }
  :root { color-scheme: light; }
  html { scroll-padding-top: 5rem; scroll-padding-bottom: 5rem; }
  body { font-family: var(--rb-sans); line-height: var(--rb-leading-body); margin: 1.5rem;
    padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left);
    background: var(--rb-sunken); color: var(--rb-ink); }
  ::selection { background: var(--rb-accent); color: var(--rb-surface); }
  .skip-link { position: absolute; left: -9999px; top: 0; z-index: 100;
    padding: .5rem 1rem; background: var(--rb-surface); color: var(--rb-accent);
    text-decoration: underline; }
  .skip-link:focus-visible { left: 1rem; top: 1rem; }
  .filters { display: flex; flex-wrap: wrap; gap: .5rem 1rem; align-items: end;
    margin-bottom: .5rem; }
  .filters > div { display: flex; flex-direction: column; gap: .25rem; font-size: var(--rb-size-note); }
  select, input { min-height: 2.75rem; padding: .3rem .5rem; min-width: 10rem;
    font: inherit; border: 1px solid var(--rb-line); border-radius: var(--rb-radius);
    background: var(--rb-surface); color: inherit; }
  input::placeholder { color: var(--rb-faint); opacity: 1; }
  :focus-visible { outline: 3px solid var(--rb-accent); outline-offset: 2px; }
  h1 { font-family: var(--rb-display); font-size: var(--rb-size-title); letter-spacing: var(--rb-track-display);
    margin: -1.5rem -1.5rem 1rem; padding: .75rem 1.5rem;
    background: var(--rb-ink); color: var(--rb-surface); }
  h1 .mark { font-size: var(--rb-size-heading); color: var(--rb-mark); }
  h2 { font-family: var(--rb-display); font-size: var(--rb-size-heading); letter-spacing: var(--rb-track-display); margin: 1.5rem 0 .5rem; }
  .cards { display: flex; gap: 1rem; flex-wrap: wrap; margin: 1rem 0;
    min-height: 4.3rem; }
  .card { border: 1px solid var(--rb-line); border-radius: var(--rb-radius);
    padding: .9rem 1.1rem; min-width: 110px; background: var(--rb-surface); }
  button.card { font: inherit; color: inherit; text-align: left; cursor: pointer; min-height: 2.75rem; }
  button.card:hover { border-color: var(--rb-line-hi); background: var(--rb-hover); }
  button.card:active { background: var(--rb-pressed); }
  button.card.active, .views button.active { border-color: var(--rb-accent);
    box-shadow: 0 0 0 2px var(--rb-ring); }
  button.card.active .label, .views button.active { font-weight: 700; }
  .card .value { font-size: var(--rb-size-value); font-weight: 700; display: block; }
  .card-hint { display: block; margin-top: .35rem; color: var(--rb-muted);
    font-size: var(--rb-size-note); line-height: var(--rb-leading-body); }
  .label { color: var(--rb-muted); font-size: var(--rb-size-caption); letter-spacing: var(--rb-track-label); }
  .legend { background: var(--rb-surface); border: 1px solid var(--rb-line);
    border-radius: var(--rb-radius); padding: .6rem 1.1rem; margin: 0 0 1rem; }
  .legend > summary { cursor: pointer; font-weight: 600; min-height: 2.75rem;
    padding: .35rem 0; display: flex; align-items: center; }
__STATUS_CSS__
  .table-scroll { overflow-x: auto; position: relative; min-height: 6rem; }
  .table-scroll[aria-busy="true"]::after {
    content: "Loading…"; position: fixed; inset: auto 1rem 1rem auto; padding: .5rem 1rem;
    border-radius: var(--rb-radius); background: var(--rb-veil);
    font-size: var(--rb-size-note); color: var(--rb-surface); font-weight: 600;
  }
  .visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); clip-path: inset(50%); white-space: nowrap; border: 0; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem;
    font-size: var(--rb-size-cell); background: var(--rb-surface); }
  th, td { border-bottom: 1px solid var(--rb-line); padding: .3rem .5rem; text-align: left;
    overflow-wrap: anywhere; }
  th { background: var(--rb-sunken); white-space: nowrap; font-weight: 600;
    position: sticky; top: 0; z-index: 1; }
  tbody tr:hover { background: var(--rb-hover); }
  td.va, code { font-family: var(--rb-mono); }
  td.va { white-space: nowrap; }
  #dashboard-error { color: var(--rb-note-ink); background: var(--rb-note-bg);
    border: 1px solid var(--rb-note-ink); border-radius: var(--rb-radius);
    padding: .6rem .8rem; margin: .75rem 0; }
  #empty-fn, #empty-targets, #boot-action { color: var(--rb-faint); margin: 1rem 0; }
  #results-hint {
    color: var(--rb-faint); font-size: var(--rb-size-note); margin: .25rem 0 .5rem; }
  #filter-actions, #show-more-wrap, #retry-bar { margin: .35rem 0 .75rem; }
  .btn { min-height: 2.75rem; padding: .3rem .75rem; border: 1px solid var(--rb-line);
    border-radius: var(--rb-radius); background: var(--rb-surface);
    color: inherit; font: inherit; cursor: pointer; }
  .btn:hover:not(:disabled) { border-color: var(--rb-line-hi); background: var(--rb-hover); }
  .btn:active:not(:disabled) { background: var(--rb-pressed); }
  button:disabled { background: var(--rb-pressed); color: var(--rb-faint); cursor: not-allowed; }
  select:disabled, input:disabled { color: var(--rb-faint); background: var(--rb-pressed); }
  .views { display: flex; flex-wrap: wrap; gap: .35rem; margin: .75rem 0 .25rem; }
  .views .btn { padding: .3rem .85rem; }
  .link-button { background: none; border: none; padding: .3rem 0; min-height: 2.75rem;
    color: var(--rb-accent); text-decoration: underline; font: inherit; cursor: pointer; }
  .link-button:hover { color: var(--rb-accent-hi); }
  @media (max-width: 40rem) {
    body { margin: 1rem; }
    h1 { margin: -1rem -1rem 1rem; padding: .75rem 1rem; }
    .table-scroll { max-height: 60vh; overflow-y: auto; }
    h1 { position: sticky; top: 0; z-index: 1; }
    /* The sticky title bar covers the top of whatever scrolls under it,
       including a keyboard-focused row inside .table-scroll. Keep focused
       content clear of it in both scrollers (WCAG 2.4.11 Focus Not Obscured). */
    html { scroll-padding-top: 6rem; }
    .table-scroll { scroll-padding-top: 6rem; }
    select, input { min-width: 0; width: 100%; }
    .filters > div { flex: 1 1 100%; }
    .card { min-width: 0; flex: 1 1 6rem; padding: .4rem .6rem; }
    .views .btn { flex: 1 1 auto; text-align: center; }
  }
  @media (forced-colors: active) {
    button.card.active, .views button.active {
      border: 2px solid Highlight;
      box-shadow: none;
    }
    :focus-visible { outline-color: Highlight; }
    #dashboard-error { border-color: CanvasText; color: CanvasText; background: Canvas; }
    .table-scroll[aria-busy="true"]::after {
      background: Canvas;
      color: CanvasText;
      border: 1px solid CanvasText;
    }
__STATUS_FORCED__
  }
  tbody tr { content-visibility: auto; contain-intrinsic-size: auto 2.2rem; }
</style>
<noscript><style>#boot-status{display:none}</style></noscript>
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<main id="main" tabindex="-1">
<h1><span class="mark" aria-hidden="true">0x</span> Rebrew coverage</h1>
<p id="boot-status" role="status">Loading coverage…</p>
<p id="boot-action" hidden></p>
<noscript><p id="no-script">The dashboard needs JavaScript to load coverage data.
  Enable it for this page, then reload.</p></noscript>
<div id="empty-targets" hidden><span id="no-targets" role="status">No readable targets. Check project inputs or the selected snapshots, then Reload.</span> <span><button type="button" id="empty-r-targets" class="link-button">Reload</button>.</span></div>
<div id="views" class="views" hidden role="tablist" aria-label="Coverage views">
<button type="button" role="tab" id="tab-functions" data-view="functions"
  aria-controls="view-functions" class="btn active" aria-selected="true" tabindex="0">Functions</button>
<button type="button" class="btn" role="tab" id="tab-sections" data-view="sections"
  aria-controls="view-sections" aria-selected="false" tabindex="-1">Sections</button>
<button type="button" class="btn" role="tab" id="tab-globals" data-view="globals"
  aria-controls="view-globals" aria-selected="false" tabindex="-1">Globals</button>
<button type="button" class="btn" role="tab" id="tab-history" data-view="history"
  aria-controls="view-history" aria-selected="false" tabindex="-1">History</button>
</div>
<div id="controls" class="filters" hidden role="group" aria-label="Coverage filters">
<div>
<label for="target">Target</label>
<select id="target" disabled></select>
</div>
<div id="filter-status">
<label for="status">Status</label>
<select id="status" disabled><option value="">any</option></select>
</div>
<div id="filter-module">
<label for="module">Module</label>
<select id="module" disabled><option value="">any</option></select>
</div>
<div id="filter-q">
<label for="q">Search name, symbol, or address</label>
<input id="q" type="search" size="24" placeholder="e.g. WinMain or 0x401000" autocomplete="off">
</div>
<div id="filter-gq" hidden>
<label for="gq">Search name or address</label>
<input id="gq" type="search" size="24" disabled placeholder="e.g. g_flag or 0x401000" autocomplete="off">
</div>
<div id="filter-hq" hidden>
<label for="hq">Search name, address, or status</label>
<input id="hq" type="search" size="24" disabled placeholder="e.g. WinMain or 0x401000" autocomplete="off">
</div>
</div>
<div id="filter-actions" hidden>
<button type="button" class="btn" id="clear-filters">Clear filters</button>
</div>
<section id="summary" aria-labelledby="summary-heading" aria-busy="false" hidden>
<h2 id="summary-heading">Function coverage</h2>
<div class="cards" id="cards" role="group" aria-label="Function coverage metrics"></div>
<details id="status-reference" class="legend" hidden><summary>Status reference</summary><dl id="status-reference-list"></dl></details>
</section>
<p class="visually-hidden" id="results-status" role="status" aria-live="polite"></p>
<p id="dashboard-error" role="alert" hidden></p>
<div id="retry-bar" role="group" aria-label="Reload and retry">
<button type="button" class="btn" id="reload" hidden>Reload</button>
<button type="button" class="btn" id="retry-summary" hidden>Retry summary</button>
<button type="button" class="btn" id="retry-functions" hidden>Retry functions</button>
<button type="button" class="btn" id="retry-view" hidden>Retry</button>
</div>
<div id="view-functions" role="tabpanel" tabindex="-1" aria-labelledby="tab-functions">
<h2 class="visually-hidden">Functions</h2>
<p id="results-hint" hidden></p>
<div id="empty-fn" hidden><span id="empty-state" role="status"></span> <span id="empty-fn-action"></span></div>
<div id="results" class="table-scroll" tabindex="0" role="region"
  aria-label="Function results" aria-busy="false" hidden>
<table id="rows"><caption class="visually-hidden">Functions matching the selected filters</caption><thead><tr>
  <th scope="col">VA</th><th scope="col">Name</th><th scope="col">Symbol</th>
  <th scope="col">Size</th><th scope="col">Status</th>
  <th scope="col">Module</th><th scope="col">Files</th>
</tr></thead><tbody></tbody></table>
</div>
<div id="show-more-wrap" hidden>
<button type="button" class="btn" id="show-more">Show more functions</button>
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
    """
    out: list[str] = []
    prev = ""
    mode = ""
    index = 0
    while index < len(source):
        char = source[index]
        if mode:
            out.append(char)
            if char == "\\" and index + 1 < len(source):
                out.append(source[index + 1])
                index += 2
                continue
            if mode == "regex" and char == "[":
                mode = "class"
            elif mode == "class" and char == "]":
                mode = "regex"
            elif char == mode or (mode == "regex" and char == "/"):
                mode = ""
                prev = char
            index += 1
            continue
        if char in "'\"":
            # A quote right after ``return``/``typeof`` still opens a string;
            # only a quote after an operand is a string too, so every quote
            # outside a regex opens one here.
            mode = char
        elif char == "/" and not (prev.isalnum() or prev in "_$)]"):
            mode = "regex"
        elif char == " ":
            nxt = source[index + 1] if index + 1 < len(source) else ""
            if prev in "(,=:[!&|?{;+-*%<>^~" or nxt in "),;}]":
                index += 1
                continue
            if (prev.isalnum() or prev in "_$") and nxt in "+-*%=<>!&|?:.,":
                # Not ``/``: after a keyword (``return /re/``) it opens a
                # regex, and the space is the separation that says so.
                index += 1
                continue
            if prev in "+-*/%=<>!&|?:." and nxt and (nxt.isalnum() or nxt in "_$'\"/"):
                index += 1
                continue
        out.append(char)
        if not char.isspace():
            prev = char
        index += 1
    return "".join(out)


def script_for_wire(source: str) -> str:
    """Drop comments and leading whitespace from a script every cold load downloads.

    The comments document the client for the people editing it. A browser
    never reads them, and they still cost the compressed body that gates
    interactivity. A line that is only a comment is removed. For a comment
    after code, only the trailing ``// ...`` is cut, and only when it sits
    outside any string: the client contains no ``//`` inside a string
    literal, and a test pins the wire copy still parses under bun. Leading
    whitespace is indentation the browser ignores, so each kept line is
    dedented; that stays safe only while the client has no template
    literal (a backtick would make leading space part of a string), which
    is why a backtick refuses the transform instead of silently changing
    a string's bytes. Spaces next to punctuation go the same way (see
    ``_squeeze_script_spaces``), and so does the newline after a line
    ending in ``;``, ``{`` or ``,``: the statement or block already ended
    there, so ASI never needed it. Newlines elsewhere stay.
    """
    kept: list[str] = []
    for line in source.splitlines():
        if line.lstrip().startswith("//"):
            continue
        marker = line.find("//")
        dedented = (line[:marker].rstrip() if marker >= 0 else line).lstrip()
        # Blank separators between functions are source layout only; the
        # wire copy joins statements with newlines it already carries.
        if dedented:
            kept.append(_squeeze_script_spaces(dedented))
    if chr(96) in "\n".join(kept):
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
    if source.endswith("\n"):
        return wire + "\n"
    return wire


#: Dashboard lazy-chunk source, loaded from ``dashboard_views.mjs`` beside
#: this module so Biome lints the shipped JS (see ``biome.json`` overrides
#: for the cross-chunk globals). Placeholders are replaced below.
VIEWS_JS = Path(__file__).with_name("dashboard_views.mjs").read_text(encoding="utf-8")


#: The Sections/Globals/History chunk ``/views.js`` sends: the loaders the
#: Functions first paint never calls, split out so their bytes stay out of
#: the initial congestion window. Imported on first use; its loaders assign
#: themselves onto ``globalThis`` for the classic core script to call.
VIEWS_JS = (
    VIEWS_JS.replace("__ZONELESS_INSTANT_RE__", ZONELESS_INSTANT_RE)
    .replace("__STATUS_REFERENCE__", STATUS_REFERENCE_JS)
    .replace("__FAINT_COLOR__", TOKENS["faint"])
    # Single-quoted family names: the stack's double quotes would end the
    # double-quoted JS string it rides in.
    .replace(
        "__MONO_STACK__",
        ",".join(
            "'" + name.strip('"') + "'" if name.startswith('"') else name
            for name in (part.strip() for part in TOKENS["mono"].split(","))
        ),
    )
)
VIEWS_JS_WIRE = script_for_wire(VIEWS_JS)
VIEWS_JS_BYTES = VIEWS_JS_WIRE.encode("utf-8")
VIEWS_JS_VERSION = hashlib.sha256(VIEWS_JS_BYTES).hexdigest()[:16]
VIEWS_JS_ETAG = f'"{VIEWS_JS_VERSION}"'
VIEWS_JS_URL = f"/views.js?v={VIEWS_JS_VERSION}"

#: What ``/app.js`` sends. ``APP_JS`` keeps the comments the tests and the
#: bun harness execute against; the wire copy is the same program without
#: the lines a browser cannot use.
APP_JS = APP_JS.replace("__VIEWS_JS_URL__", VIEWS_JS_URL)
APP_JS_WIRE = script_for_wire(APP_JS)
APP_JS_BYTES = APP_JS_WIRE.encode("utf-8")
APP_JS_VERSION = hashlib.sha256(APP_JS_BYTES).hexdigest()[:16]
APP_JS_ETAG = f'"{APP_JS_VERSION}"'
BOOT_GUARD_JS_BYTES = script_for_wire(BOOT_GUARD_JS).encode("utf-8")
#: ``script-src`` source expression for the inline guard, so the shell keeps a
#: strict policy while carrying the guard instead of fetching it.
BOOT_GUARD_HASH = (
    "sha256-" + base64.b64encode(hashlib.sha256(BOOT_GUARD_JS_BYTES).digest()).decode()
)
#: Content-hashed so the shell can cache each client immutable.
APP_JS_URL = f"/app.js?v={APP_JS_VERSION}"
#: Every request a cold load makes for the document and its clients, in
#: document order.  Their wire bytes share one initial congestion window.
ENTRY_PATHS = ("/", APP_JS_URL)
#: The mark, served rather than inlined. A percent-encoded data URI is 443 B
#: of near-incompressible payload in the document that has to fit the initial
#: congestion window, and a tab icon is not first paint: linked, it costs the
#: cold flight nothing.
FAVICON_SVG_BYTES = FAVICON_SVG.encode("utf-8")
FAVICON_VERSION = hashlib.sha256(FAVICON_SVG_BYTES).hexdigest()[:16]
FAVICON_ETAG = f'"{FAVICON_VERSION}"'
#: Carries the same content hash the client does. The browser asks for the
#: icon on every load, and ``private, no-cache`` made that a revalidation
#: round trip per page; hashed, it is immutable and fetched once.
#: The shell marks it ``fetchpriority="low"`` because it is discovered in the
#: head beside the two entry assets and the preloaded bootstrap, all four on
#: the one cold connection: an unprioritized icon queues with the resources
#: that paint and spends its 324 raw bytes and ~600 B of header reserve on
#: the initial window ahead of them. Precompressed like the entry assets
#: (324 B raw -> 188 B br / 226 B zstd / 232 B gzip): the immutable URL is
#: fetched once, so the negotiated-encoding cache variants cost no repeat
#: transfer, and the first fetch rides the same cold connection smaller.
FAVICON_URL = f"{FAVICON_PATH}?v={FAVICON_VERSION}"
#: The share card rides the same content-hashed serving as the mark: a
#: crawler fetches it once, and a token retune is a new URL. Precompressed
#: like the mark: 644 B raw -> 252 B br / 306 B zstd / 307 B gzip.
SOCIAL_SVG_BYTES = SOCIAL_SVG.encode("utf-8")
SOCIAL_VERSION = hashlib.sha256(SOCIAL_SVG_BYTES).hexdigest()[:16]
SOCIAL_ETAG = f'"{SOCIAL_VERSION}"'
SOCIAL_URL = f"{SOCIAL_PATH}?v={SOCIAL_VERSION}"


# The heading carries the same ink title band the report pages open on, bled to
# the page edge by the negative margin that matches ``body``'s own inset, so the
# two HTML surfaces read as one tool.  Its padding matches the report header's.
# The shell links the content-hashed URL, so only that URL is cached immutable.
# One forced-colors rule suffices: every mark carries the shared ``st`` class.
INDEX_HTML = INDEX_HTML.replace("__STATUS_CSS__", status_text_css("  ")).replace(
    "__STATUS_FORCED__", "    .st { color: CanvasText; font-weight: 700; }"
)
# Token references resolve to their theme values, so the shell is one file.
INDEX_HTML = inline(INDEX_HTML)
INDEX_HTML = (
    INDEX_HTML.replace("__APP_JS_URL__", APP_JS_URL)
    .replace("__VIEWS_JS_URL__", VIEWS_JS_URL)
    .replace("__BOOT_GUARD_JS__", script_for_wire(BOOT_GUARD_JS))
    .replace("__FAVICON__", FAVICON_URL)
    # Browser chrome rides the ink token like the report head and the
    # favicon chip: a retune of ``ink`` moves the tab with the title band
    # instead of leaving a stale literal behind.
    .replace("__THEME_COLOR__", TOKENS["ink"])
)
_style_start = INDEX_HTML.index("<style>") + len("<style>")
_style_end = INDEX_HTML.index("</style>")
# Served markup drops the source template's inter-tag line breaks: the shell
# is one of the two cold-flight entry assets, and every source newline is
# paid on the wire. Only whitespace between a ``>`` and the next ``<`` goes,
# never inside text (``0x</span> Rebrew``, the noscript note, control help
# text), so rendered text and layout are unchanged -- whitespace-only text
# between block or flex items collapses away either way. The template above
# keeps its line breaks for the reader; only INDEX_HTML is squeezed.
_BODY_WS_RE = re.compile(r">\s*\n\s*<")
_first_body_ws = _BODY_WS_RE.search(INDEX_HTML, _style_end)
assert _first_body_ws is not None  # the template breaks lines after the style
_body_start = _first_body_ws.start() + 1
# The head segment outside the style pays the same break tax: its inter-tag
# newlines sit before _style_start, outside the body squeeze's span, so
# squeeze them here too. The style segment itself is whitespace-significant
# (descendant combinators), so it keeps squeeze_css's joined copy.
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
del _style_start, _style_end, _body_start, _first_body_ws
INDEX_HTML_BYTES = INDEX_HTML.encode("utf-8")
INDEX_ETAG = '"' + hashlib.sha256(INDEX_HTML_BYTES).hexdigest()[:16] + '"'
CACHE_REVALIDATE = "private, no-cache"
CACHE_IMMUTABLE = "private, max-age=31536000, immutable"


#: The entry assets compress at max effort (zstd 19 runs at MB/s), which cost
#: ~10 ms of import time on every `rebrew` invocation because CLI composition
#: imports this module for every command.  Build them on the first request that
#: serves an asset instead; the server is the only caller.
@lru_cache(maxsize=1)
def index_html_zstd() -> bytes:
    """Zstd-compressed dashboard index, built lazily on first request."""
    return precompress(INDEX_HTML_BYTES, "zstd") or INDEX_HTML_BYTES


@lru_cache(maxsize=1)
def index_html_br() -> bytes:
    """Brotli-compressed dashboard index, built lazily on first request."""
    return precompress(INDEX_HTML_BYTES, "br") or INDEX_HTML_BYTES


@lru_cache(maxsize=1)
def index_html_gzip() -> bytes:
    """Gzip-compressed dashboard index, built lazily on first request."""
    return precompress(INDEX_HTML_BYTES, "gzip") or INDEX_HTML_BYTES


@lru_cache(maxsize=1)
def app_js_zstd() -> bytes:
    """Zstd-compressed dashboard client, built lazily on first request."""
    return precompress(APP_JS_BYTES, "zstd") or APP_JS_BYTES


@lru_cache(maxsize=1)
def app_js_br() -> bytes:
    """Brotli-compressed dashboard client, built lazily on first request."""
    return precompress(APP_JS_BYTES, "br") or APP_JS_BYTES


@lru_cache(maxsize=1)
def app_js_gzip() -> bytes:
    """Gzip-compressed dashboard client, built lazily on first request."""
    return precompress(APP_JS_BYTES, "gzip") or APP_JS_BYTES


@lru_cache(maxsize=1)
def views_js_zstd() -> bytes:
    """Zstd-compressed dashboard views script, built lazily on first request."""
    return precompress(VIEWS_JS_BYTES, "zstd") or VIEWS_JS_BYTES


@lru_cache(maxsize=1)
def views_js_br() -> bytes:
    """Brotli-compressed dashboard views script, built lazily on first request."""
    return precompress(VIEWS_JS_BYTES, "br") or VIEWS_JS_BYTES


@lru_cache(maxsize=1)
def views_js_gzip() -> bytes:
    """Gzip-compressed dashboard views script, built lazily on first request."""
    return precompress(VIEWS_JS_BYTES, "gzip") or VIEWS_JS_BYTES


@lru_cache(maxsize=1)
def favicon_zstd() -> bytes:
    """Zstd-compressed dashboard favicon, built lazily on first request."""
    return precompress(FAVICON_SVG_BYTES, "zstd") or FAVICON_SVG_BYTES


@lru_cache(maxsize=1)
def favicon_br() -> bytes:
    """Brotli-compressed dashboard favicon, built lazily on first request."""
    return precompress(FAVICON_SVG_BYTES, "br") or FAVICON_SVG_BYTES


@lru_cache(maxsize=1)
def favicon_gzip() -> bytes:
    """Gzip-compressed dashboard favicon, built lazily on first request."""
    return precompress(FAVICON_SVG_BYTES, "gzip") or FAVICON_SVG_BYTES


@lru_cache(maxsize=1)
def social_zstd() -> bytes:
    """Zstd-compressed dashboard share card, built lazily on first request."""
    return precompress(SOCIAL_SVG_BYTES, "zstd") or SOCIAL_SVG_BYTES


@lru_cache(maxsize=1)
def social_br() -> bytes:
    """Brotli-compressed dashboard share card, built lazily on first request."""
    return precompress(SOCIAL_SVG_BYTES, "br") or SOCIAL_SVG_BYTES


@lru_cache(maxsize=1)
def social_gzip() -> bytes:
    """Gzip-compressed dashboard share card, built lazily on first request."""
    return precompress(SOCIAL_SVG_BYTES, "gzip") or SOCIAL_SVG_BYTES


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
    "SOCIAL_URL",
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
    "app_js_gzip",
    "app_js_zstd",
    "favicon_br",
    "favicon_gzip",
    "favicon_zstd",
    "index_html_br",
    "index_html_gzip",
    "index_html_zstd",
    "script_for_wire",
    "social_br",
    "social_gzip",
    "social_zstd",
    "views_js_br",
    "views_js_gzip",
    "views_js_zstd",
]
