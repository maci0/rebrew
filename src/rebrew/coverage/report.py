"""report.py - Static HTML documentation site for a decomp project.

Generates a self-contained (no external JS/CSS/CDN) static site into an
output directory with four pages:

- ``index.html``   — a map with one cell per function, one line of counts and
  the function table (name, address, bytes, status, file, and CFLAGS and blocker
  where they say something), sorted by address.  A closed disclosure under the
  counts gives one line per status the page names.  Large tables split across
  ``index-pN.html`` so the first paint stays within a few hundred rows.
- ``strings.html`` — printable strings extracted from the binary's data
  sections (via :mod:`rebrew.binary.analysis`) with per-string reference counts;
  likewise paginated when the list is long. A multi-page function or
  strings pager names the address span of its rows.
- ``imports.html`` — PE import table (DLL, function, IAT slot) and detected
  ``jmp [IAT]`` import stubs.  Both tables paginate (``imports-pN.html``,
  ``import-stubs.html``) once they pass the same row budget as the index.
- ``graph.html``   — the call graph (from :mod:`rebrew.depgraph`) as a table of
  callers and callees, with its Mermaid source in a disclosure.  The plain-text
  adjacency list ships as a sibling ``adjacency.txt``.  A Mermaid source over
  32 KB ships as ``callgraph.mmd`` alone.

Each output declares its data kinds (:data:`SiteDataKind`) for consumers
that enforce publication policies. The summary maps every output, including
sidecars, to its kinds. A missing declaration fails the build.

Every HTML/text page also writes max-effort ``.gz``, ``.br``, ``.zst`` and raw-deflate ``.deflate`` sidecars
(when smaller) so static servers with precompressed-asset support can skip
per-request compression.  Gzip sidecars use ``mtime=0``.  A rebuild deletes
pages and sidecars this run did not write, so a server cannot keep serving
the previous body under the same name.  Every page degrades gracefully: missing binaries,
missing data sections, or call-graph failures produce a note inside the page
instead of aborting the whole report.

Usage:
    rebrew coverage report                       # Write site to <output_dir>/report
    rebrew coverage report --output site         # Write site to ./site
    rebrew coverage report --json                # Machine-readable summary
"""

import re
from collections import Counter
from functools import lru_cache
lazy import hashlib
lazy import json
lazy import logging
lazy import math
lazy import unicodedata
lazy from collections.abc import Callable, Iterable, Mapping, Sequence
lazy from fractions import Fraction
lazy from html import unescape as html_unescape
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy from jinja2 import Environment, PackageLoader, select_autoescape
lazy from markupsafe import Markup

from rebrew.cli import (
    TargetOption,
    console,
    json_print,
    require_config,
)
from rebrew.status_style import (
    CELL_SHAPES,
    STATUS_HEX,
    STATUS_LEGEND_ORDER,
    status_cell_css,
    status_legend_rows,
    status_text_css,
)
lazy from rebrew.binary.analysis import (
    STRING_KIND_NAMES,
    StringEntry,
    Xref,
    iter_strings,
    string_refs,
)
lazy from rebrew.catalog.loaders import (
    cached_function_by_va,
    function_size,
    scan_reversed_dir,
    trusted_function_list,
    trusted_function_sizes,
)
lazy from rebrew.compression import precompress, sidecar_matches
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.coverage.site_data import SITE_DATA_KINDS as SITE_DATA_KINDS
lazy from rebrew.coverage.site_data import SiteDataKind as SiteDataKind
lazy from rebrew.depgraph import NodeInfo, build_graph, render_mermaid
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.formats.import_table import find_import_stubs, parse_imports
lazy from rebrew.formats.ne_loader import enumerate_ne_functions
lazy from rebrew.metadata.bindings import (
    SourceBinding,
    iter_source_bindings,
    library_basename_key,
    library_bindings_for_file,
    library_rows_by_basename,
    min_valid_va_for,
)
lazy from rebrew.source.discovery import iter_library_headers, iter_sources, scan_files
lazy from rebrew.status.collect import StatusReport, collect_status
lazy from rebrew.theme import FAVICON_SVG, SOCIAL_SVG, TOKENS, inline, squeeze_css
lazy from rebrew.utils import (
    atomic_write_bytes,
    atomic_write_text,
    available_cpus,
    context_thread_pool,
    floor_pct,
    html_safe_text,
    parse_int_literal,
    rel_display_path,
    truncate_text,
    try_parse_int,
)

# Aliased: tests patch this seam to cap the write pool; keep it local.
lazy from rebrew.workspace.status import MATCHED_STATUSES, PENDING_BLOCKERS

# ---------------------------------------------------------------------------
# Shared HTML skeleton
# ---------------------------------------------------------------------------

# (href, nav label) for every page of the report site, in nav order.
_PAGES: list[tuple[str, str]] = [
    ("index.html", "Functions"),
    ("strings.html", "Strings"),
    ("imports.html", "Imports"),
    ("graph.html", "Call graph"),
]

# Rows per index/strings/imports page, bounding the entry document's parse
# cost on large projects; extra pages link via a no-JS pager.
_TABLE_PAGE_SIZE = 250


def _available_cpus() -> int:
    """CPUs this process may run on, not the host's (see ``utils.available_cpus``)."""
    return available_cpus()


def _total_pages(total: int) -> int:
    """Ceiling page count for *total* rows at ``_TABLE_PAGE_SIZE`` rows/page.

    Shared by the index, strings and paged-table renderers so they agree on
    the ceil edge; an empty table is one page.
    """
    return max(1, -(-total // _TABLE_PAGE_SIZE))


# Strings-table cells longer than these collapse into a <details> disclosure.
_STRING_CELL_CHARS = 80
_REFS_CELL_COUNT = 5
#: Callers or callees listed in a cell of the call table before the rest folds.
_CALLS_CELL_COUNT = 6
# Mermaid past this stays out of graph.html (a few thousand functions is
# hundreds of KB); the page links the file.
_MERMAID_INLINE_MAX = 32 * 1024
# Files this command owns inside the output directory (plus .gz / .br / .zst / .deflate sidecars).
# Anything else in --output is left alone.
_OWNED_REPORT_FILE = re.compile(
    r"^(?:index|strings|imports|import-stubs)(?:-p[1-9][0-9]*)?\.html$"
    r"|^graph\.html$"
    r"|^favicon\.svg$"
    r"|^og\.svg$"
    r"|^adjacency\.txt$"
    r"|^callgraph\.mmd$"
)

#: Status token -> mark classes the stylesheet colours. An unknown status
#: (stale token, hand-edited TOML) gets bare ``st``, never a class built from
#: the token. DISPATCH is a graph fill, never body text.
_STATUS_CLASSES: dict[str, str] = {
    status: f"st s-{status}" for status in STATUS_HEX if status != "DISPATCH"
}


@lru_cache(maxsize=1)
def _template_env() -> Environment:
    return Environment(
        loader=PackageLoader("rebrew", "templates/report"),
        autoescape=select_autoescape(["html", "html.j2", "xml"]),
        keep_trailing_newline=True,
    )


class _ScrubbedStr(str):
    """Rendered HTML/CSS fragment whose dynamic inputs were already scrubbed."""

    __slots__ = ()


_get_template = lru_cache(maxsize=32)(lambda name: _template_env().get_template(name))


def _render_template(name: str, **context: Any) -> str:
    """Render one Jinja2 template from ``rebrew/templates/report/``.

    Every string context value is scrubbed first: a bidi or control character
    in a binary-derived name, symbol or literal reorders or hides what a screen
    reader announces (WCAG 1.3.1, 4.1.2). ``Markup`` fragments pass untouched
    (already scrubbed; double-escaping breaks them). Lists, tuples and dicts
    are walked, since row tuples and card pairs carry text.
    """
    return _ScrubbedStr(
        _get_template(name).render(
            **{key: _scrub_html_context(value) for key, value in context.items()}
        )
    )


def _scrub_html_context(value: Any) -> Any:
    """``html_safe_text`` over every plain string in *value*."""
    vtype = type(value)
    if vtype is str:
        return value if (value.isascii() and value.isprintable()) else html_safe_text(value)
    if vtype is _ScrubbedStr or isinstance(value, (Markup, _ScrubbedStr)):
        return value
    if isinstance(value, str):
        return value if (value.isascii() and value.isprintable()) else html_safe_text(value)
    if vtype is dict or isinstance(value, dict):
        return {key: _scrub_html_context(item) for key, item in value.items()}
    if vtype is list:
        return [_scrub_html_context(item) for item in value]
    if vtype is tuple:
        return tuple(_scrub_html_context(item) for item in value)
    if isinstance(value, (list, tuple)):
        scrubbed = [_scrub_html_context(item) for item in value]
        return type(value)(scrubbed) if isinstance(value, tuple) else scrubbed
    return value


#: CSS comments in the report template, stripped because the stylesheet is
#: inlined in every page head (721 B raw / 422 B gzip at last measurement).
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)

#: Selector prefixes by the part of a page they style. A variant drops the
#: parts its body does not have (:func:`_stylesheet`).
_SUMMARY_CSS: tuple[str, ...] = (".map", ".c-", ".counts")
_LEGEND_CSS: tuple[str, ...] = (".legend",)
_STATUS_CSS: tuple[str, ...] = (".s-", ".st", "td.st", "th.st", ".rows .st")
_NOTE_CSS: tuple[str, ...] = (".note",)
_NAME_CSS: tuple[str, ...] = ("td.name", "td.long", "th.name")
_FUNCTION_CSS: tuple[str, ...] = ("td.blocker", "th.file", ".functions")
_FOLD_CSS: tuple[str, ...] = ("td details", "td summary", ".more")
_STRINGS_CSS: tuple[str, ...] = (".strings",)
_IMPORTS_CSS: tuple[str, ...] = (".pair",)
_GRAPH_CSS: tuple[str, ...] = (".calls", ".callers", ".aside", ".source", ".graph")
_PAGER_CSS: tuple[str, ...] = (".pager",)
_TABLE_CSS: tuple[str, ...] = (
    ".table-scroll",
    "table",
    "th",
    "td",
    "tr",
    "tbody",
    ".rows",
    ".visually-hidden",
)

#: What each stylesheet variant drops. ``index`` is the first page of the
#: function table and ``continuation`` the ones after it; a note page has a
#: heading and one note, or a note and a stub table (``imports``).
_VARIANT_DROPS: dict[str, tuple[str, ...]] = {
    "index": (*_FOLD_CSS, *_STRINGS_CSS, *_IMPORTS_CSS, *_GRAPH_CSS),
    "continuation": (
        *_SUMMARY_CSS,
        *_NOTE_CSS,
        *_FOLD_CSS,
        *_STRINGS_CSS,
        *_IMPORTS_CSS,
        *_GRAPH_CSS,
    ),
    "strings": (
        *_SUMMARY_CSS,
        *_LEGEND_CSS,
        *_STATUS_CSS,
        *_NAME_CSS,
        *_FUNCTION_CSS,
        *_IMPORTS_CSS,
        *_GRAPH_CSS,
    ),
    "imports": (
        *_SUMMARY_CSS,
        *_LEGEND_CSS,
        *_STATUS_CSS,
        *_NAME_CSS,
        *_FUNCTION_CSS,
        *_FOLD_CSS,
        *_STRINGS_CSS,
        *_GRAPH_CSS,
        ".rows",
        "code",
    ),
    "note": (
        *_SUMMARY_CSS,
        *_LEGEND_CSS,
        *_STATUS_CSS,
        *_NAME_CSS,
        *_FUNCTION_CSS,
        *_FOLD_CSS,
        *_STRINGS_CSS,
        *_IMPORTS_CSS,
        *_GRAPH_CSS,
        *_PAGER_CSS,
        *_TABLE_CSS,
    ),
    "graph": (
        *_SUMMARY_CSS,
        *_LEGEND_CSS,
        *_NOTE_CSS,
        *_STRINGS_CSS,
        *_IMPORTS_CSS,
        *_PAGER_CSS,
        *_FUNCTION_CSS,
    ),
}

#: Selector fragments only ``graph.html`` matches (364 B raw, 42 B gzip /
#: 41 B zstd at last measurement), dropped elsewhere by :func:`_reduce_css`.
#: The print block's ``.table-scroll,.mermaid-scroll`` keeps its table-scroll
#: half: :func:`_reduce_rules` drops only graph-only comma alternatives, and
#: the rule only when none remain.
_GRAPH_ONLY_CSS_MARKERS: tuple[str, ...] = (".mermaid-scroll", "pre.mermaid")


# The report shares theme tokens and status colors with the dashboard.


def _drop_prefix_rules(css: str, prefixes: tuple[str, ...]) -> str:
    """Drop rules whose selector starts with a dropped prefix, comma-aware.

    A prefix ends at a whole name (``.st`` leaves ``.strings`` alone) unless it
    ends in a hyphen itself.

    A comma list keeps its surviving alternatives (``td.mono,code`` keeps
    ``code`` when ``td.`` drops), and a rule with none left drops whole.
    Works on the squeezed stylesheet like :func:`_reduce_rules`.
    """

    dropped = re.compile(
        "|".join(re.escape(p) + ("" if p.endswith("-") else r"(?![\w-])") for p in prefixes)
    )

    def _keep(selector: str) -> str | None:
        kept = [part for part in selector.split(",") if not dropped.match(part)]
        return ",".join(kept) if kept else None

    return _reduce_rules(css, _keep)


def _css_selectors(css: str) -> set[str]:
    """Every comma alternative in the squeezed stylesheet, ``@media`` included.

    Mirrors :func:`_reduce_rules`' walk, collecting each comma alternative
    separately so a variant that keeps one half of a comma list (say
    the ``.table-scroll`` of ``.table-scroll,.mermaid-scroll``) still
    counts as covering that alternative.
    """
    selectors: set[str] = set()
    pos = 0
    while True:
        open_at = css.find("{", pos)
        if open_at < 0:
            return selectors
        header = css[pos:open_at].strip()
        depth = 1
        close_at = open_at + 1
        while close_at < len(css) and depth:
            if css[close_at] == "{":
                depth += 1
            elif css[close_at] == "}":
                depth -= 1
            close_at += 1
        if depth:
            # Unbalanced tail (like _reduce_rules' truncated rule): stop
            # rather than index past the end looking for a close brace.
            return selectors
        if header.startswith(("@media", "@supports")):
            selectors |= _css_selectors(css[open_at + 1 : close_at - 1])
        elif header:
            selectors.update(part.strip() for part in header.split(",") if part.strip())
        pos = close_at


def _require_stylesheet_covers(source: str, variant: str, dropped: tuple[str, ...]) -> None:
    """Fail the build when a stylesheet variant silently loses a rule.

    Each variant may drop only its classified prefixes. Any other lost
    selector (an unclassified new rule, drop-list drift) would ship dead
    styling (focus outlines, skip-link placement, touch-target heights)
    that variant tests would miss, so the build names it and fails.
    """
    keep = _css_selectors(variant)
    lost = []
    for selector in _css_selectors(source):
        if selector in keep:
            continue
        # Comma alternatives are checked separately: ``td.mono,code`` loses
        # ``td.mono`` (prefix ``td.``) and keeps ``code``.
        if selector.startswith(dropped):
            continue
        lost.append(selector)
    if lost:
        raise ValueError(
            "stylesheet variant drops unclassified selectors: " + ", ".join(sorted(lost))
        )


@lru_cache(maxsize=1)
def _squeezed_stylesheet() -> str:
    """The squeezed base stylesheet every variant derives from, built once.

    Each variant used to re-render the template, strip comments, and
    re-squeeze before its own drop pass (~13 ms per variant on a cold
    report); the five variants share this one build.
    """
    css = inline(
        _render_template(
            "report.css.j2",
            favicon_version=_favicon_version(),
            status_cell_css=status_cell_css(),
            status_text_css=status_text_css(),
            status_forced="  .st",
        )
    )
    css = _CSS_COMMENT_RE.sub("", css)
    return squeeze_css(" ".join(line.strip() for line in css.splitlines() if line.strip()))


@lru_cache(maxsize=16)
def _stylesheet(variant: str = "index") -> str:
    """The inlined report stylesheet with comments and line breaks stripped.

    The template keeps its comments for editors; the copy in every page head
    drops them, like ``dashboard_assets.script_for_wire`` for JS. Lines join
    on one space so descendant combinators keep their whitespace. *variant*
    names the page kind in :data:`_VARIANT_DROPS`.
    """
    dropped = _VARIANT_DROPS[variant]
    source = _squeezed_stylesheet()
    if variant != "graph":
        source = _reduce_css(source)
    css = _drop_prefix_rules(source, dropped)
    _require_stylesheet_covers(source, css, dropped)
    return css


def _reduce_css(css: str) -> str:
    """Drop the graph-only mermaid rules from a non-graph page stylesheet.

    See :data:`_GRAPH_ONLY_CSS_MARKERS`; only graph-only comma alternatives
    drop, and a rule with none left drops whole.
    """

    def _keep(selector: str) -> str | None:
        kept = [
            part
            for part in selector.split(",")
            if not any(marker in part for marker in _GRAPH_ONLY_CSS_MARKERS)
        ]
        return ",".join(kept) if kept else None

    return _reduce_rules(css, _keep)


def _reduce_rules(css: str, keep: Callable[[str], str | None]) -> str:
    """Keep the rules of *css* whose selector *keep* accepts, as rewritten.

    ``keep`` maps a selector to the one to serve, or ``None`` to drop the
    rule. Expects the squeezed stylesheet (``selector{body}``, nesting only in
    ``@media`` and ``@supports``); such a block drops when none of its rules survive.
    """
    out: list[str] = []
    i = 0
    while i < len(css):
        brace = css.find("{", i)
        if brace < 0:
            break
        selector = css[i:brace]
        if selector.startswith(("@media", "@supports")):
            # Find the matching close brace, counting nested rules.
            depth = 1
            j = brace + 1
            while j < len(css) and depth:
                if css[j] == "{":
                    depth += 1
                elif css[j] == "}":
                    depth -= 1
                j += 1
            if depth:
                # Unbalanced tail: drop the truncated media block rather
                # than slice off its last byte and invent a close brace.
                break
            inner = css[brace + 1 : j - 1]
            kept_inner = _reduce_rules(inner, keep)
            if kept_inner:
                out.append(f"{selector}{{{kept_inner}}}")
            i = j
        else:
            close = css.find("}", brace)
            if close < 0:
                break
            kept_selector = keep(selector)
            if kept_selector is not None:
                out.append(
                    css[i : close + 1]
                    if kept_selector == selector
                    else f"{kept_selector}{css[brace : close + 1]}"
                )
            i = close + 1
    return "".join(out)


def _paged_href(stem: str, page: int) -> str:
    """Filename for page *page* (1-based) of a paginated report table."""
    return f"{stem}.html" if page <= 1 else f"{stem}-p{page}.html"


def _count_phrase(count: int, singular: str, plural: str) -> str:
    """``"1 function"`` / ``"12 functions"`` for a one-line table intro."""
    return f"{count:,} {singular if count == 1 else plural}"


def _percent(part: int, percent: float) -> str:
    """*percent* as text; the share of a *part* that is there is never written as 0.0%."""
    return "<0.1%" if part and percent < 0.1 else f"{percent}%"


def _share(part: int, whole: int, percent: float) -> str:
    """``"34 of 67 (50.7%)"``."""
    return f"{part:,} of {whole:,} ({_percent(part, percent)})"


#: A place where a long name or path may break: after a separator, or before a word with a
#: capital. A leading ``_``, ``@4`` and a last ``W`` stay with the word beside them.
_BREAK_RE = re.compile(
    r"(?<=.[_/\\:$])(?=[^_/\\:@$])|(?<=@)(?=[^_/\\:@$\d])|(?<=[a-z0-9])(?=[A-Z]\w)"
)
#: Names up to this length stay on one line in every layout.
_WHOLE_NAME_CHARS = 24
#: Names up to this length stay on one line on a wide screen; the name column grows with them.
_ONE_LINE_NAME_CHARS = 44
#: A name past this may break in a list of calls: its column on paper is about this wide.
_WHOLE_CALL_CHARS = 20
#: CFLAGS up to this length stay on one line of their column.
_WHOLE_FLAGS_CHARS = 40
#: ``_WHOLE_NAME_CHARS`` characters in a row without a separator; an HTML entity is one.
_LONG_RUN_RE = re.compile(rf"(?:&#?\w+;|[^&<>]){{{_WHOLE_NAME_CHARS}}}(?=[^<>])")


def _breakable(escaped: str, whole: int = _WHOLE_NAME_CHARS) -> str:
    """*escaped* HTML text with ``<wbr>`` between the words of a name over *whole* characters.

    A run without a word end gets one every ``_WHOLE_NAME_CHARS`` characters,
    so a mangled name cannot push the table past the page.
    """
    if len(escaped) <= whole:
        return escaped
    return "<wbr>".join(_LONG_RUN_RE.sub(r"\g<0><wbr>", word) for word in _BREAK_RE.split(escaped))


def _name_cell(escaped: str) -> str:
    """The name cell of a function row; ``long`` marks a name that may break at any width."""
    kind = "name long" if len(html_unescape(escaped)) > _ONE_LINE_NAME_CHARS else "name"
    return f"<td class='{kind}'>{_breakable(escaped)}</td>"


def _page_va_span(vas: list[int]) -> str:
    """``0xlo`` or ``0xlo to 0xhi`` for the addresses on one report page."""
    if not vas:
        return ""
    lo = min(vas)
    hi = max(vas)
    start = f"0x{lo:08x}"
    if lo == hi:
        return start
    return f"{start} to 0x{hi:08x}"


def _escape_html(value: str, cache: dict[str, str] | None = None) -> str:
    """Scrub bidi/control characters and HTML-escape *value* (matching Jinja2 autoescape)."""
    if cache is not None:
        hit = cache.get(value)
        if hit is not None:
            return hit
    safe = value if (value.isascii() and value.isprintable()) else html_safe_text(value)
    if (
        "&" not in safe
        and "<" not in safe
        and ">" not in safe
        and '"' not in safe
        and "'" not in safe
    ):
        escaped = safe
    else:
        from markupsafe import escape as html_escape

        escaped = str(html_escape(safe))
    if cache is not None:
        cache[value] = escaped
    return escaped


def _pager_nav(
    stem: str,
    page: int,
    total_pages: int,
    total_rows: int,
    noun: str,
    label: str = "Table pages",
    span: str = "",
    *,
    bottom: bool = False,
) -> str:
    """No-JS first/prev/next/last pager for multi-page report tables.

    *span* is this page's address range (``0x10001000 to 0x10003f70``) for
    finding an address. Numbered links reach nearby pages; First and Last
    reach the ends.

    *bottom* marks the copy repeated under the table.
    """
    if total_pages <= 1:
        return ""
    start = (page - 1) * _TABLE_PAGE_SIZE + 1
    end = min(page * _TABLE_PAGE_SIZE, total_rows)
    stem_esc = _escape_html(stem)
    noun_esc = _escape_html(noun)
    label_esc = _escape_html(label)
    span_part = f", <span>{_escape_html(span)}</span>" if span else ""
    parts: list[str] = []

    def _link(target_page: int, aria: str, text: str, cls: str = "") -> str:
        href = f"{stem_esc}.html" if target_page <= 1 else f"{stem_esc}-p{target_page}.html"
        return f"<a{cls} href='{href}' aria-label='{aria}'>{text}</a>"

    if page > 2:
        parts.append(_link(1, f"First page of {noun_esc}", "First"))
    if page > 1:
        parts.append(_link(page - 1, f"Previous page of {noun_esc}", "Previous"))
    # Two pages either side (wider wraps to a second nav row). First/Last
    # already link the ends, so those numbers are not repeated. An ellipsis
    # marks each skipped run, so "Previous 3" on page 5 of 10 does not
    # read as consecutive.
    win_start = max(1, page - 2)
    win_end = min(total_pages, page + 2)
    if win_start > 2:
        parts.append("<span class='gap'><span class='visually-hidden'>more pages, </span>…</span>")
    for number in range(win_start, win_end + 1):
        if (number == 1 and page > 2) or (number == total_pages and page < total_pages - 1):
            continue
        if number == page:
            parts.append(
                f"<span class='here' aria-current='page'>Page {number} of {total_pages}</span>"
            )
        else:
            parts.append(
                _link(
                    number,
                    f"Page {number} of {total_pages} of {noun_esc}",
                    str(number),
                    " class='number'",
                )
            )
    if win_end < total_pages - 1:
        parts.append("<span class='gap'><span class='visually-hidden'>more pages, </span>…</span>")
    if page < total_pages:
        parts.append(_link(page + 1, f"Next page of {noun_esc}", "Next"))
    if page < total_pages - 1:
        parts.append(_link(total_pages, f"Last page of {noun_esc}", "Last"))
    cls = "pager pager-end" if bottom else "pager"
    return _ScrubbedStr(
        f"<div class='{cls}' aria-label='{label_esc}' role='group'>"
        f"<p>{start:,} to {end:,} of {total_rows:,} {noun_esc}{span_part}</p>"
        f"{''.join(parts)}</div>"
    )


def _pager_pair(
    stem: str, page: int, total_pages: int, total_rows: int, noun: str, span: str
) -> tuple[str, str]:
    """Top and bottom pagers for one slice of a multi-page report table."""
    if total_pages <= 1:
        return "", ""
    top = _pager_nav(stem, page, total_pages, total_rows, noun, span=span)
    # Bottom pager differs only in class and aria-label; reuse the built nav body.
    bottom = _ScrubbedStr(
        "<div class='pager pager-end' aria-label='Table pages, bottom'"
        + top.removeprefix("<div class='pager' aria-label='Table pages'")
    )
    return top, bottom


#: A file that carries none of the withheld kinds.
_NO_WITHHELD: tuple[SiteDataKind, ...] = ("none",)


def _write_sidecar(path: Path, blob: bytes | None) -> None:
    """Write *blob* or remove a sidecar that would no longer match *path*."""
    if blob is not None:
        atomic_write_bytes(path, blob, durable=False)
        return
    try:
        path.unlink()
    except FileNotFoundError:
        return


def _write_page(
    path: Path,
    content: str | bytes,
    kinds: tuple[SiteDataKind, ...],
    declared: dict[str, tuple[SiteDataKind, ...]],
) -> bytes:
    """Write *content* to *path*, record *kinds* in *declared*, and return the raw bytes.

    Its ``.gz`` / ``.br`` / ``.zst`` / ``.deflate`` sidecars are written by the report's codec pool.
    """
    if not kinds or ("none" in kinds and len(kinds) > 1):
        raise ValueError(f"{path.name}: kinds must be 'none' alone or withheld kinds")
    if isinstance(content, str):
        atomic_write_text(path, content, encoding="utf-8", durable=False)
        raw = content.encode("utf-8")
    else:
        atomic_write_bytes(path, content, durable=False)
        raw = content
    declared[path.name] = kinds
    return raw


def _owned_report_name(name: str) -> str | None:
    """Return the page name for an owned file or its sidecar, else ``None``."""
    base = name
    # Strip every trailing compression suffix (``.gz.br`` / ``.br.zst``): a
    # page re-encoded under a new codec can carry a double suffix, and a
    # single ``removesuffix`` chain prunes only one order, leaving the
    # stale double-suffixed sidecar owned-but-unpruned forever. Loop until
    # no suffix matches; a non-owned base still fails the fullmatch.
    while base.endswith((".gz", ".br", ".zst", ".deflate")):
        base = base.rsplit(".", 1)[0]
    if _OWNED_REPORT_FILE.fullmatch(base):
        return base
    return None


def _prune_stale_report_files(out: Path, written: set[str]) -> None:
    """Delete owned pages and sidecars this run did not write.

    Leaves every other file in *out* alone (``--output`` may not be empty).
    """
    for child in list(out.iterdir()):
        if not child.is_file():
            continue
        base = _owned_report_name(child.name)
        if base is None or base in written:
            continue
        try:
            child.unlink()
        except FileNotFoundError:
            continue


def _status_class(status: str) -> str:
    """Classes of a status word beside its cell: text color, cell color, cell shape."""
    if status not in _STATUS_CLASSES:
        return "st"
    shape = CELL_SHAPES.get(status, "")
    return f"{_STATUS_CLASSES[status]} c-{status}{' ' + shape if shape else ''}"


def _counts(states: Mapping[str, int], facts: Sequence[tuple[str, str]], *, flags: str = "") -> str:
    """Two lines of counts: each state that occurs with its cell, and *facts*.

    *flags* is the CFLAGS value every function of the index was built with.
    """
    ordered = [status for status in STATUS_LEGEND_ORDER if states.get(status)]
    ordered += sorted(status for status, n in states.items() if n and status not in ordered)
    return _render_template(
        "counts.html.j2",
        states=[(status, _status_class(status), f"{states[status]:,}") for status in ordered],
        facts=facts,
        flags=flags,
    )


#: ``(columns, gap)`` of the function map, largest cell first, the gap in cells.
#: The next one is tried when the map would stand taller than ``_MAP_HEIGHT``.
#: The page is 1392px wide at 1440px, and 358px on a phone.
_MAP_GRIDS: dict[str, tuple[int, tuple[tuple[int, float], ...]]] = {
    "wide": (1392, ((48, 0.1), (64, 0.12), (88, 0.13), (116, 0.17), (174, 0.2), (232, 0.25))),
    "narrow": (
        358,
        ((16, 0.12), (22, 0.13), (32, 0.18), (44, 0.2), (60, 0.25), (90, 0.25), (120, 0.3)),
    ),
}
_MAP_HEIGHT = 140
#: Below this many pixels per cell a shape inside the cell is lost.
_MAP_SHAPE_PITCH = 8


def _map_svg(states: Sequence[str], kind: str) -> str:
    """One drawing of the function map: a dashed line per run of one state.

    A cell is a dash, so a run of any length costs one path command, and the
    drawing scales with the page without a script.
    """
    width, grids = _MAP_GRIDS[kind]
    columns, gap = next(
        (grid for grid in grids if -(-len(states) // grid[0]) * width <= _MAP_HEIGHT * grid[0]),
        grids[-1],
    )
    side = 1 - gap
    runs: dict[str, list[tuple[int, int, int]]] = {}
    for start in range(0, len(states), columns):
        row = states[start : start + columns]
        at = 0
        while at < len(row):
            end = at
            while end < len(row) and row[end] == row[at]:
                end += 1
            runs.setdefault(row[at], []).append((at, start // columns, end - at))
            at = end

    def _path(cls: str, items: list[tuple[int, int, int]], inset: float) -> str:
        dash = side - 2 * inset
        drawn = "".join(
            f"M{x + inset:.3g} {y + side / 2:.4g}h{n - gap - 2 * inset:.4g}" for x, y, n in items
        )
        return (
            f"<path class='{cls}' stroke-width='{dash:.3g}' "
            f"stroke-dasharray='{dash:.3g} {1 - dash:.3g}' d='{drawn}'/>"
        )

    parts: list[str] = []
    shaped = width / columns >= _MAP_SHAPE_PITCH
    for status in sorted(runs):
        cls = f"c-{status}" if status in _STATUS_CLASSES else "c-UNKNOWN"
        shape = CELL_SHAPES.get(status, "") if shaped else ""
        parts.append(_path(cls, runs[status], side * 0.3 if shape == "dot" else 0))
        if shape == "ring":
            parts.append(_path("hole", runs[status], side * 0.25))
        elif shape == "bars":
            drawn = "".join(f"M{x} {y + side / 2:.4g}h{n}" for x, y, n in runs[status])
            parts.append(f"<path class='hole' stroke-width='{side * 0.28:.3g}' d='{drawn}'/>")
    rows = -(-len(states) // columns)
    return (
        f"<svg class='{kind}' viewBox='0 0 {columns - gap:.4g} {rows - gap:.4g}' "
        f"aria-hidden='true' focusable='false'>{''.join(parts)}</svg>"
    )


def _function_map(states: Sequence[str]) -> str:
    """The map of *states* in address order; the counts under it are its key."""
    return _ScrubbedStr(
        "<div class='map' role='img' aria-label='Function map in address order, "
        "1 cell per function. The counts follow.'>"
        f"{_map_svg(states, 'wide')}{_map_svg(states, 'narrow')}</div>"
    )


#: A column head: its label, or the label and the classes of the column.
type _Head = str | tuple[str, str]


def _data_table(caption: str, headers: Sequence[_Head], rows_html: str, kind: str = "") -> str:
    """Build a captioned data table with column scopes and a scroll region.

    *kind* names the table for the rules that stack its rows on a phone.
    """
    cap = _escape_html(caption)
    ths = "".join(
        f"<th scope='col'>{_escape_html(head)}</th>"
        if isinstance(head, str)
        else f"<th scope='col' class='{head[1]}'>{_escape_html(head[0])}</th>"
        for head in headers
    )
    cls = f" class='rows {kind}'" if kind else ""
    return _ScrubbedStr(
        f"<div class='table-scroll' tabindex='0' role='region' aria-label='{cap}'>"
        f"<table{cls}><caption class='visually-hidden'>{cap}</caption>"
        f"<thead><tr>{ths}</tr></thead><tbody>{rows_html}</tbody></table></div>"
    )


def _lead(heading: str, note: str | Markup = "") -> str:
    """The page heading, and one short line at the other end of its row."""
    text = str(note) if isinstance(note, Markup) else _escape_html(note)
    aside = f"<p>{text}</p>" if text else ""
    return _ScrubbedStr(f"<div class='lead'><h2>{_escape_html(heading)}</h2>{aside}</div>")


def _no_functions_note(reversed_dir: Path | None, root: Path | None = None) -> Markup:
    """Why the index and the call graph are empty, naming the directory read.

    The path actually read tells an empty directory from the wrong one; the
    config key name alone does not. It is written from the project *root*: a
    published report does not name the directories above it.
    """
    if reversed_dir is None:
        return Markup(
            "No functions recorded for this target yet. Set <code>reversed_dir</code> in "
            "rebrew-project.toml, register sources with <code>rebrew source register</code>, "
            "run <code>rebrew verify</code>, then regenerate this report with "
            "<code>rebrew coverage report</code>."
        )
    return Markup(
        "No functions recorded under <code>{}</code> yet. Register sources with "
        "<code>rebrew source register</code>, run <code>rebrew verify</code>, then "
        "regenerate this report with <code>rebrew coverage report</code>."
    ).format(
        html_safe_text(
            str(reversed_dir) if root is None else rel_display_path(Path(reversed_dir), root)
        )
    )


#: The shares a page prints, in the words of the dashboard.
_SHARE_MEANINGS = (
    (
        "Matched code",
        "Bytes of .text in matched functions and identified libraries, without alignment fill.",
    ),
)


def _status_legend(statuses: set[str], shares: Sequence[tuple[str, str]] = ()) -> str:
    """A disclosure with one line per status the page shows, then one per share.

    Key and table print bare tokens, and a static page cannot link to the
    generating machine's ``docs/MATCH_TYPES.md``. Closed by default so it
    does not push a long table off screen.
    """
    rows = [
        (status, _STATUS_CLASSES.get(status, "st"), meaning)
        for status, meaning in status_legend_rows(statuses)
    ]
    return _render_template("status_legend.html.j2", rows=rows, shares=shares) if rows else ""


@lru_cache(maxsize=1)
def _favicon_version() -> str:
    """Content hash for the report favicon URL, mirroring the dashboard's.

    A changed mark gets a new URL, so a static server may cache the icon
    long-term (heuristic or ``immutable``) without serving a stale mark;
    the stable ``favicon.svg`` name forced revalidation on every page.
    """
    return hashlib.sha256(FAVICON_SVG.encode("utf-8")).hexdigest()[:16]


def _css_string(value: str) -> str:
    """*value* as a quoted CSS string that is inert inside ``<style>``."""
    return (
        '"'
        + "".join(
            char if char.isascii() and (char.isalnum() or char in " ._-") else f"\\{ord(char):x} "
            for char in html_safe_text(value)
        )
        + '"'
    )


def _print_margins(target: str, landscape: bool) -> str:
    """The foot of each printed page: the target's name and the page number."""
    font = f"{TOKENS['size-caption']} {TOKENS['sans']}"
    ink = TOKENS["muted"]
    return squeeze_css(
        f"@page {{ {'size: landscape; ' if landscape else ''}margin: 14mm 14mm 18mm; "
        f"@bottom-left {{ content: {_css_string(target + ', Rebrew report')}; font: {font}; color: {ink}; }} "
        f'@bottom-right {{ content: "Page " counter(page) " of " counter(pages); font: {font}; color: {ink}; }} }}'
    )


@lru_cache(maxsize=32)
def _page_chrome(
    target: str, active: str, css: str, landscape: bool = False
) -> tuple[str, str, str]:
    """The page skeleton split around ``title`` and ``body``.

    Paginated pages share the same head, nav and footer strings.
    """
    target_esc = _escape_html(target)
    nav = "".join(
        f"<a href='{href}' data-label='{label}' class='active' aria-current='page'>{label}</a>"
        if href == active
        else f"<a href='{href}' data-label='{label}'>{label}</a>"
        for href, label in _PAGES
    )
    prefix = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'; img-src 'self' file:; frame-ancestors 'none'; "
        "form-action 'none'; base-uri 'none';\">"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<meta name='color-scheme' content='light dark'>"
        f"<meta name='theme-color' content='{TOKENS['band']}'>"
        f"<meta name='description' content='Rebrew report of {target_esc}: a byte-match verdict per function.'>"
        f"<link rel='icon' href='favicon.svg?v={_favicon_version()}' type='image/svg+xml' sizes='any' fetchpriority='low'>"
        "<title>"
    )
    mid = (
        f" | {target_esc}</title><style>{css}{_print_margins(target, landscape)}</style></head>"
        f"<body><a class='skip-link' href='#main'>Skip to content</a>"
        f"<header><h1>{target_esc} <span>Rebrew report</span></h1>"
        f"<nav aria-label='Report pages'>{nav}</nav></header>"
        "<main id='main' tabindex='-1'>"
    )
    suffix = f"</main><footer><nav aria-label='Report pages, footer'>{nav}</nav></footer></body></html>\n"
    return prefix, mid, suffix


def _page(
    title: str,
    target: str,
    active: str,
    body: str,
    *,
    variant: str = "index",
    landscape: bool = False,
) -> str:
    """Wrap *body* in the shared page skeleton (inline CSS, no external assets).

    *variant* names the page kind, which picks the stylesheet
    (:data:`_VARIANT_DROPS`). *landscape* turns the paper for a table too wide
    for an upright sheet.
    """
    prefix, mid, suffix = _page_chrome(target, active, _stylesheet(variant), landscape)
    title_esc = _escape_html(title)
    # Drop inter-tag line breaks (whitespace between ``>`` and ``<`` only,
    # never text) from every served page and sidecar; templates stay readable.
    # Fast path: pre-rendered HTML bodies with no newlines need no regex scan.
    if "\n" in body or not (body.startswith("<") and body.endswith(">")):
        body = _INTER_TAG_WS_RE.sub("><", f">\n{body}\n<")[1:-1]
    return f"{prefix}{title_esc}{mid}{body}{suffix}"


_INTER_TAG_WS_RE = re.compile(r">\s*\n\s*<")


def _target_name(cfg: ProjectConfig) -> str:
    """Best-effort human-readable target name for page titles."""
    return getattr(cfg, "target_name", "") or getattr(cfg, "module", "") or "rebrew"


def _display_name(ann: SourceBinding, src: Path) -> str:
    """Best display name for an annotation: C name, symbol, or file stem.

    A missing C name uses the symbol. ``hook@@12`` is ``hook``,
    ``@keeps@4`` is ``keeps``, and ``__foo`` is ``_foo``.
    """
    if ann.name:
        return ann.name
    if ann.symbol:
        from rebrew.source.c_rename import c_name_from_symbol

        return c_name_from_symbol(ann.symbol)
    return src.stem


def _trusted_status_by_va(
    trusted: Any, root: Path, sources_by_va: dict[int, Path]
) -> dict[int, str]:
    """Trusted status per VA, resolving each distinct source spelling once.

    :meth:`~rebrew.workspace.status.TrustedCoverage.verdict` resolves its
    source with a fresh ``Path.resolve()`` on every call (a parent-symlink
    retarget must not serve the pre-retarget spelling); its root is
    memoized per invocation instead. A report asks once per function, so
    many VAs sharing a file would repeat their source resolve. Same
    predicate as ``verdict`` (record found, source under root, names
    equal), cached per distinct source spelling for one report build:
    a retarget mid-build is not noticed here, unlike ``verdict``."""
    resolved_root = root.resolve()
    rel_by_source: dict[str, str | None] = {}

    def rel_source(source: Path) -> str | None:
        key = str(source)
        if key in rel_by_source:
            return rel_by_source[key]
        try:
            resolved = source.resolve()
        except OSError:
            rel_by_source[key] = None
            return None
        if not resolved.is_relative_to(resolved_root):
            rel_by_source[key] = None
            return None
        name = resolved.relative_to(resolved_root).as_posix()
        # NFC: records carry the NFC identity; an NFD on-disk spelling on a
        # decomposing volume must still match (see ``TrustedVerification``).
        if not name.isascii():
            name = unicodedata.normalize("NFC", name)
        rel_by_source[key] = name
        return name

    records = {record.va: record for record in trusted.records}
    out: dict[int, str] = {}
    for va, source in sources_by_va.items():
        record = records.get(va)
        if record is None:
            out[va] = "UNKNOWN"
            continue
        rel = rel_source(Path(source))
        out[va] = record.status if rel is not None and record.source == rel else "UNKNOWN"
    return out


def _trusted_row(
    trusted: Any,
    cfg: ProjectConfig,
    path: Path,
    ann: SourceBinding,
    sizes: dict[int, int],
    status_by_va: Mapping[int, str] | None = None,
    *,
    default: str = "STUB",
) -> tuple[str, int]:
    """``(status, size)`` of one row; *default* is the status of a row without a verdict.

    A function with a source defaults to STUB like ``rebrew status``.
    """
    if trusted is None:
        status = ann.status or default
        return status, function_size(
            ann.size,
            sizes.get(ann.va, 0),
            matched=status in MATCHED_STATUSES,
            library=ann.kind == "LIBRARY",
        )
    if status_by_va is not None:
        return status_by_va.get(ann.va, "UNKNOWN"), sizes[ann.va]
    verdict = trusted.verdict(cfg.root, path, ann.va)
    return (verdict.status if verdict else "UNKNOWN"), sizes[ann.va]


def _blocker_text(blocker: object) -> str:
    """The blocker as the table shows it: intake's "nobody started yet" is what STUB says."""
    text = str(blocker or "")
    return "" if text in PENDING_BLOCKERS else text


def _collect_functions(
    cfg: ProjectConfig,
    *,
    trusted: Any = None,
    scanned: list[Path] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    bound_sources: Any = None,
) -> list[dict[str, Any]]:
    """Return per-function rows (name, va, file, status, size, cflags, blocker) sorted by VA.

    Mirrors :func:`rebrew.status.collect_status` so the table matches the
    cards: same annotation source, data-kind skip and arch-aware VA floor
    (``min_valid_va_for``). Blocker text (from ``rebrew diagnose near
    --fix-blocker`` / ``diff --fix-blocker``) comes from ``rebrew-functions.toml``.
    """
    from rebrew.metadata.functions import load_metadata

    reversed_dir = getattr(cfg, "reversed_dir", None)
    if reversed_dir is None:
        return []
    reversed_path = Path(reversed_dir)
    if not reversed_path.exists():
        return []
    functions: list[dict[str, Any]] = []
    sizes: dict[int, int] = {}
    tree = scanned if scanned is not None else scan_files(reversed_path)
    if trusted is not None:
        inventory = trusted_function_list(cfg)
        trusted.bind(
            cfg,
            scan_reversed_dir(cfg.reversed_dir, cfg=cfg, scanned=tree, slim_metadata=True),
            inventory,
        )
        sizes = trusted_function_sizes(inventory)
    else:
        sizes = {va: row["size"] for va, row in cached_function_by_va(cfg).items()}
    metadata_dir = getattr(cfg, "metadata_dir", None)
    entries: dict[tuple[str, int], dict[str, Any]] = {}
    if function_entries is not None:
        entries = function_entries
    elif isinstance(metadata_dir, Path):
        try:
            entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
        except (OSError, ValueError, KeyError) as exc:
            # STATUS and BLOCKER live only here, so a failed load shows every
            # function UNKNOWN in a report that looks complete; name the store.
            logging.getLogger(__name__).warning(
                "metadata load failed for %s: %s; report shows no statuses or blockers",
                metadata_dir,
                exc,
            )
            entries = {}
    # One traversal feeds both the source scan and the library header scan.
    min_va = min_valid_va_for(cfg)
    bound_iter = (
        bound_sources
        if bound_sources is not None
        else iter_source_bindings(
            iter_sources(reversed_path, cfg, scanned=tree),
            target=target_module(cfg),
            metadata_dir=metadata_dir,
            project_root=getattr(cfg, "root", None),
            inventory_only=True,
            function_entries=entries or None,
            include_evidence=False,
        )
    )
    rev_str = str(reversed_path)
    rev_prefix = (
        (rev_str if rev_str.endswith("/") else rev_str + "/") if rev_str.startswith("/") else ""
    )
    rev_prefix_len = len(rev_prefix)
    # Materialize bindings so the trusted status map is built once (one
    # resolve per unique file) instead of resolving per function row.
    bound_list = list(bound_iter)
    lib_headers = list(iter_library_headers(reversed_path, cfg, scanned=tree))
    lib_annos: list[tuple[Path, str, list[Any]]] = []
    if lib_headers:
        lib_by_name = library_rows_by_basename(entries) if entries else None
        for header in lib_headers:
            lib_annos.append(
                (
                    header,
                    rel_display_path(header, reversed_path),
                    list(
                        library_bindings_for_file(
                            header,
                            metadata_dir=metadata_dir,
                            function_entries=(
                                lib_by_name.get(library_basename_key(header.name), {})
                                if lib_by_name is not None
                                else None
                            ),
                            inventory_only=True,
                            project_root=getattr(cfg, "root", None),
                        )
                    ),
                )
            )
    status_by_va: dict[int, str] | None = None
    if trusted is not None:
        sources_by_va: dict[int, Path] = {}
        for src, annos in bound_list:
            for ann in annos:
                if not ann.is_data and ann.va >= min_va and ann.va in sizes:
                    sources_by_va[ann.va] = Path(src)
        for header, _header_rel, header_annos in lib_annos:
            for ann in header_annos:
                if ann.va >= min_va and ann.va in sizes and ann.va not in sources_by_va:
                    sources_by_va[ann.va] = Path(header)
        status_by_va = _trusted_status_by_va(trusted, Path(cfg.root), sources_by_va)
    for src, annos in bound_list:
        if not annos:
            continue
        src_str = str(src)
        rel_file = (
            src_str[rev_prefix_len:]
            if rev_prefix and src_str.startswith(rev_prefix) and "\\" not in src_str
            else rel_display_path(src, reversed_path)
        )
        for ann in annos:
            if ann.is_data:
                continue
            if ann.va < min_va:
                continue
            if trusted is not None and ann.va not in sizes:
                continue
            md = entries.get((ann.module, ann.va), {})
            status, size = _trusted_row(trusted, cfg, src, ann, sizes, status_by_va)
            functions.append(
                {
                    "name": _display_name(ann, src),
                    "va": ann.va,
                    "status": status,
                    "size": size,
                    "cflags": ann.cflags,
                    "module": ann.module,
                    "file": rel_file,
                    "blocker": _blocker_text(md.get("blocker")),
                }
            )
    # library_*.h entries (rebrew library identify / crt-match --fix-source)
    # count in the cards (collect_status via naming.load_data); iter_sources
    # does not glob them, so add their rows via library_bindings_for_file.
    if lib_annos:
        for header, header_rel, header_annos in lib_annos:
            for ann in header_annos:
                if ann.va < min_va:
                    continue
                if trusted is not None and ann.va not in sizes:
                    continue
                status, size = _trusted_row(
                    trusted, cfg, header, ann, sizes, status_by_va, default="UNKNOWN"
                )
                functions.append(
                    {
                        # A header entry without a verdict names an address; it is not a function
                        # of the count.
                        "name_only": status == "UNKNOWN",
                        "name": ann.symbol or ann.name or f"func_{ann.va:08x}",
                        "va": ann.va,
                        "status": status,
                        "size": size,
                        "cflags": ann.cflags,
                        "module": ann.module,
                        "file": header_rel,
                        # rebrew-functions.toml is authoritative; the binding holds a loaded copy.
                        "blocker": _blocker_text(
                            entries.get((ann.module, ann.va), {}).get("blocker") or ann.blocker
                        ),
                    }
                )
    functions.sort(key=lambda fn: (fn["va"], fn["name"]))
    return functions


def _target_binary(cfg: ProjectConfig) -> Path | None:
    """Return the configured target binary path, or None when unset/missing."""
    binary = getattr(cfg, "target_binary", None)
    if binary is None:
        return None
    path = Path(binary)
    return path if path.is_file() else None


def _ne_summary(cfg: ProjectConfig, *, binary_info: Any | None = None) -> dict[str, Any] | None:
    """16-bit NE summary for the report index (None for non-NE targets).

    *binary_info* is the build's one target parse when the caller has it;
    ``None`` parses here.
    """
    bin_p = _target_binary(cfg)
    if bin_p is None:
        return None
    try:
        from rebrew.data.scan import find_dispatch_tables
        from rebrew.formats.binary_loader import load_binary, section_dict

        info = binary_info if binary_info is not None else load_binary(bin_p)
        if info.format != "ne":
            return None
        funcs = enumerate_ne_functions(info)
        vmt = find_dispatch_tables(info.data, section_dict(info), {}, min_entries=3, info=info)
        ne_segs = info.ne_segments
        return {
            "segments": len(ne_segs),
            "code_segments": sum(1 for s in ne_segs if s.is_code),
            "functions": len(funcs),
            "vmt_tables": len(vmt),
        }
    except Exception as exc:  # best-effort summary
        # WARNING, not DEBUG: None here is also the legitimate non-NE answer,
        # so a failed NE parse is indistinguishable from a non-NE target at
        # the default level without this line.
        logging.getLogger(__name__).warning("NE summary failed for %s: %s", bin_p, exc)
        return None


def _function_rows_html(
    functions: list[dict[str, Any]],
    *,
    esc_cache: dict[str, str] | None = None,
    flags: str | None = "mono",
    blockers: bool = True,
) -> str:
    """Render ``<tr>…</tr>`` rows for a slice of the function index table.

    *flags* is the class of the CFLAGS cells, ``None`` for a table without that
    column, and *blockers* says whether it has the blocker column. A size of 0
    is one nobody recorded, so its cell stays empty.
    """
    from markupsafe import escape as html_escape

    status_classes = _STATUS_CLASSES
    cache = esc_cache if esc_cache is not None else {"": ""}
    cache_get = cache.get

    def _esc(value: str) -> str:
        hit = cache_get(value)
        if hit is not None:
            return hit
        safe = value if (value.isascii() and value.isprintable()) else html_safe_text(value)
        hit = (
            safe
            if (
                "&" not in safe
                and "<" not in safe
                and ">" not in safe
                and '"' not in safe
                and "'" not in safe
            )
            else str(html_escape(safe))
        )
        cache[value] = hit
        return hit

    def _esc_name(value: str) -> str:
        # Function names are almost all unique ASCII identifiers; avoid
        # polluting *cache* with tens of thousands of single-use entries.
        if value.isascii() and value.isidentifier():
            return value
        return _esc(value)

    status_get = status_classes.get
    return _ScrubbedStr(
        "".join(
            f"<tr>{_name_cell(_esc_name(fn['name']))}"
            f"<td class='va'>0x{fn['va']:08x}</td>"
            f"<td class='num size'>{format(fn['size'], ',') if fn['size'] else ''}</td>"
            f"<td class='{status_get(fn['status'], 'st')}'>{_esc(fn['status'])}</td>"
            f"<td class='file'>{_breakable(_esc(fn['file']))}</td>"
            + (f"<td class='{flags}'>{_esc(fn['cflags'])}</td>" if flags else "")
            + (f"<td class='blocker'>{_esc(fn['blocker'] or '')}</td>" if blockers else "")
            + "</tr>"
            for fn in functions
        )
    )


def _render_index(
    target: str,
    report: StatusReport,
    functions: list[dict[str, Any]],
    ne: dict[str, Any] | None = None,
    reversed_dir: Path | None = None,
    root: Path | None = None,
) -> list[tuple[str, str]]:
    """Render index.html (+ ``index-pN.html`` when the table exceeds one page).

    The map and its key show the rows of the table, less the library-header
    names that no count includes; a report without rows has the counts alone.
    """
    total = len(functions)
    cells = [fn["status"] for fn in functions if not fn.get("name_only")]
    states = Counter(cells) or Counter(report.status_counts)
    whole = report.total_functions
    facts: list[tuple[str, str]] = []
    if report.covered_functions != whole:
        facts.append(("With source", f"{report.covered_functions:,} of {whole:,}"))
    if whole:
        facts.append(("Matched", _share(report.matched_functions, whole, report.matched_pct)))
    over_text: dict[str, str] | None = None
    accounted, text = report.accounted_text_bytes, report.total_text_bytes
    if not text:
        facts.append(("Matched code", "not measured"))
    else:
        matched = report.matched_bytes
        share = "100%+" if matched > text else _percent(matched, floor_pct(matched, text))
        facts.append(("Matched code", f"{matched:,} of {text:,} bytes ({share})"))
        rest = (
            ("alignment fill", report.padding_bytes),
            ("embedded data", report.embedded_data_matched_bytes),
        )
        if named := " and ".join(name for name, count in rest if count):
            share = "100%+" if accounted > text else _percent(accounted, report.byte_coverage_pct)
            count = _count_phrase(accounted, "byte", "bytes")
            facts.append((f"With {named}", f"{count} ({share})"))
        if accounted > text:
            # Matched bytes plus alignment fill pass .text when a span lies outside it.
            counted = f"{matched:,} bytes of matched functions and identified libraries"
            if report.padding_bytes:
                counted += f" plus {report.padding_bytes:,} bytes of alignment fill"
            over_text = {"counted": counted, "text": f"{text:,}"}
    if names := total - len(cells):
        facts.append(("Names from library headers", f"{names:,}"))

    # A flag every function was built with is said once; a column nobody filled is left out.
    used_flags = {str(fn["cflags"] or "") for fn in functions}
    flags_column = len(used_flags) > 1
    flags_class = (
        "mono fit" if max(map(len, used_flags), default=0) <= _WHOLE_FLAGS_CHARS else "mono"
    )
    blocker_column = any(fn["blocker"] for fn in functions)
    summary = _counts(states, facts, flags="" if flags_column else "".join(used_flags))
    legend_html = _status_legend(
        {fn["status"] for fn in functions} or set(states), _SHARE_MEANINGS if text else ()
    )
    ne_html = (
        _counts(
            {},
            [
                ("Format", "16-bit NE"),
                ("Code segments", f"{ne['code_segments']:,}"),
                ("Data segments", f"{ne['segments'] - ne['code_segments']:,}"),
                ("Functions in the binary", f"{ne['functions']:,}"),
                ("Virtual method tables", f"{ne['vmt_tables']:,}"),
            ],
        )
        if ne
        else ""
    )
    heading = _count_phrase(whole, "function", "functions") if whole or total else "Functions"
    if not functions:
        body = _render_template(
            "index_body.html.j2",
            lead=_lead(heading),
            map="",
            summary=summary,
            ne=ne_html,
            legend=legend_html,
            over_text=over_text,
            empty_note=_no_functions_note(reversed_dir, root),
            table="",
        )
        return [("index.html", _page("Functions", target, "index.html", body))]

    total_pages = _total_pages(total)
    scale = "function" if len(cells) == whole else "row of the table"
    pages: list[tuple[str, str]] = []
    esc_cache: dict[str, str] = {"": ""}
    headers: list[_Head] = [
        ("Name", "name"),
        ("Address", "va"),
        ("Bytes", "num"),
        ("Status", "st"),
        ("File", "file"),
    ]
    if flags_column:
        headers.append(("CFLAGS", flags_class))
    if blocker_column:
        headers.append("Blocker")
    for page_num in range(1, total_pages + 1):
        start = (page_num - 1) * _TABLE_PAGE_SIZE
        chunk = functions[start : start + _TABLE_PAGE_SIZE]
        table = _data_table(
            "Functions",
            headers,
            _function_rows_html(
                chunk,
                esc_cache=esc_cache,
                flags=flags_class if flags_column else None,
                blockers=blocker_column,
            ),
            kind="functions",
        )
        vas: list[int] = []
        for fn in chunk:
            raw_va = fn["va"]
            if type(raw_va) is int:
                vas.append(raw_va)
            elif (parsed_va := try_parse_int(raw_va)) is not None:
                vas.append(parsed_va)
        span = _page_va_span(vas)
        pager, pager_end = _pager_pair("index", page_num, total_pages, total, "functions", span)
        title = "Functions" if page_num == 1 else f"Functions, page {page_num} of {total_pages}"
        if page_num == 1:
            body = _render_template(
                "index_body.html.j2",
                lead=_lead(heading, f"1 cell per {scale}, in address order"),
                map=_function_map(cells) if cells else "",
                summary=summary,
                ne=ne_html,
                legend=legend_html,
                over_text=over_text,
                empty_note=None,
                table=_ScrubbedStr(f"{pager}{table}{pager_end}"),
            )
        else:
            body = f"{_lead(heading)}{legend_html}{pager}{table}{pager_end}"
        pages.append(
            (
                _paged_href("index", page_num),
                _page(
                    title,
                    target,
                    "index.html",
                    body,
                    variant="index" if page_num == 1 else "continuation",
                    landscape=flags_column and blocker_column,
                ),
            )
        )
    return pages


def _note_page(
    title: str,
    target: str,
    active: str,
    heading: str,
    note: str | Markup,
    extra: str = "",
) -> str:
    """Render a full page whose body is a heading plus a single explanatory note.

    A table in ``extra`` selects the stylesheet of the imports page; a bare
    note the one without tables.
    """
    body = _render_template(
        "note_body.html.j2",
        heading=heading,
        note=note,
        extra=extra,
    )
    return _page(title, target, active, body, variant="imports" if extra else "note")


def _render_strings(cfg: ProjectConfig, *, binary_info: Any | None = None) -> list[tuple[str, str]]:
    """Render strings.html (+ ``strings-pN.html`` when the table exceeds one page)."""
    target = _target_name(cfg)

    def _strings_note(msg: str) -> list[tuple[str, str]]:
        return [("strings.html", _note_page("Strings", target, "strings.html", "Strings", msg))]

    binary = _target_binary(cfg)
    if binary is None:
        return _strings_note(
            "Target binary not found. Check the binary path in "
            "rebrew-project.toml, then regenerate this report."
        )
    try:
        info = binary_info if binary_info is not None else load_binary(binary)
        strings = iter_strings(info, min_len=4)
    except (OSError, ValueError, RuntimeError) as exc:
        logging.getLogger(__name__).warning(
            "failed to parse target binary %s for strings page: %s", binary, exc
        )
        return _strings_note(
            "Failed to parse the target binary. Confirm the file is a "
            "supported PE/ELF/NE binary, then regenerate this report."
        )
    if not strings:
        data_sections = [n for n in (".rdata", ".data", ".rodata") if n in info.sections]
        if not data_sections:
            note = (
                "The target binary has no .rdata, .data or .rodata section. "
                "Check the target binary path in rebrew-project.toml, then "
                "regenerate this report."
            )
        else:
            note = (
                f"No printable strings of at least 4 characters in {', '.join(data_sections)}. "
                "Check that the target binary path in rebrew-project.toml points at the "
                "intended binary, then regenerate this report."
            )
        return [("strings.html", _note_page("Strings", target, "strings.html", "Strings", note))]

    refs: dict[int, list[Xref]] | None
    try:
        refs = string_refs(info, strings)
    except (OSError, ValueError, RuntimeError) as exc:
        logging.getLogger(__name__).warning(
            "string reference scan failed for %s (the page has no reference columns): %s",
            binary,
            exc,
        )
        refs = None

    total = len(strings)
    total_pages = _total_pages(total)
    pages: list[tuple[str, str]] = []
    # What every row would say is said once, at the head of the page.
    sections = list(dict.fromkeys(s.section for s in strings))
    kinds = {s.kind for s in strings}
    named = " and ".join(filter(None, [", ".join(sections[:-1]), sections[-1]]))
    kind_named = f"{_string_kind(kinds.pop())} " if len(kinds) == 1 else ""
    note = f"At least 4 printable {kind_named}characters, from {named}"
    headers: list[_Head] = [("Address", "va")]
    if not kind_named:
        headers.append(("Kind", "fit"))
    headers.append(("Text", "text"))
    if len(sections) > 1:
        headers.append(("Section", "fit"))
    referenced = refs is not None and any(refs.get(s.va) for s in strings)
    if referenced:
        headers += [("References", "num"), "Referenced from"]
    elif refs is not None:
        note += ", no code reference found"
    lead = _lead(_count_phrase(total, "string", "strings"), note)
    if refs is None:
        # Every page of the table says why its reference columns are missing.
        lead += "<p class='note'>The code references to these strings could not be read.</p>"
    esc_cache: dict[str, str] = {"": ""}
    for page_num in range(1, total_pages + 1):
        start = (page_num - 1) * _TABLE_PAGE_SIZE
        chunk = strings[start : start + _TABLE_PAGE_SIZE]
        rows = _string_rows_html(
            ((s, refs.get(s.va, []) if refs is not None and referenced else None) for s in chunk),
            esc_cache=esc_cache,
            kinds=not kind_named,
            sections=len(sections) > 1,
        )
        table = _data_table("Strings", headers, rows, kind="strings")
        span = _page_va_span([s.va for s in chunk])
        pager, pager_end = _pager_pair("strings", page_num, total_pages, total, "strings", span)
        title = "Strings" if page_num == 1 else f"Strings, page {page_num} of {total_pages}"
        pages.append(
            (
                _paged_href("strings", page_num),
                _page(
                    title,
                    target,
                    "strings.html",
                    f"{lead}{pager}{table}{pager_end}",
                    variant="strings",
                ),
            )
        )
    return pages


def _string_kind(kind: str) -> str:
    return STRING_KIND_NAMES.get(kind, kind)


def _folded(items: Sequence[str], keep: int, noun: str, *, whole: bool = False) -> str:
    """Return *items* as a list, with those past *keep* in a disclosure.

    One item is never folded: "and 1 more" takes the room of the item. *noun*
    completes the control's name for a screen reader. *whole* puts each item
    and its comma in a ``<span>``, which the stylesheet keeps on one line.
    """

    def _listed(part: Sequence[str], end: str = "") -> str:
        if not whole:
            return ", ".join(part) + end
        spans = [f"<span>{item},</span>" for item in part[:-1]]
        return " ".join([*spans, f"<span>{part[-1]}{end}</span>"]) if part else ""

    if len(items) <= keep + 1:
        return _listed(items)
    shown = _listed(items[:keep], "<span class='sep'>,</span>")
    return (
        f"<details><summary>{shown} <span class='more'>and {len(items) - keep:,} more"
        f"<span class='visually-hidden'> {noun}</span></span></summary>"
        f"{_listed(items[keep:])}</details>"
    )


def _string_rows_html(
    rows: Iterable[tuple[StringEntry, list[Xref] | None]],
    *,
    esc_cache: dict[str, str] | None = None,
    kinds: bool = True,
    sections: bool = True,
) -> str:
    """Render one page of string rows.

    *kinds* and *sections* say whether the table has those columns; ``None``
    references leave their two cells out.
    """
    from markupsafe import escape as html_escape

    cache = esc_cache if esc_cache is not None else {"": ""}
    cache_get = cache.get

    def _esc_cached(value: str) -> str:
        hit = cache_get(value)
        if hit is not None:
            return hit
        safe = value if (value.isascii() and value.isprintable()) else html_safe_text(value)
        hit = (
            safe
            if (
                "&" not in safe
                and "<" not in safe
                and ">" not in safe
                and '"' not in safe
                and "'" not in safe
            )
            else str(html_escape(safe))
        )
        cache[value] = hit
        return hit

    def _esc_text(value: str) -> str:
        safe = value if (value.isascii() and value.isprintable()) else html_safe_text(value)
        if (
            "&" not in safe
            and "<" not in safe
            and ">" not in safe
            and '"' not in safe
            and "'" not in safe
        ):
            return safe
        return str(html_escape(safe))

    out: list[str] = []
    append = out.append
    for s, xrefs in rows:
        va_hex = f"0x{s.va:08x}"
        sec_esc = _esc_cached(s.section)
        kind_esc = _esc_cached(_string_kind(s.kind))
        raw_text = s.text
        text_full = _esc_text(raw_text)
        if len(raw_text) > _STRING_CELL_CHARS:
            text_short = _esc_text(truncate_text(raw_text, _STRING_CELL_CHARS) + "\u2026")
            text_cell = (
                f"<details><summary><span class='visually-hidden'>Show full string at {va_hex}: "
                f"</span>{text_short}</summary>{text_full}</details>"
            )
        else:
            text_cell = text_full
        if xrefs is None:
            refs_cells = ""
        else:
            shown = _folded(
                [f"0x{x.from_va:08x}" for x in xrefs],
                _REFS_CELL_COUNT,
                f"references to the string at {va_hex}",
            )
            refs_cells = f"<td class='num'>{len(xrefs):,}</td><td class='mono from'>{shown}</td>"
        append(
            f"<tr><td class='va'>{va_hex}</td>"
            + (f"<td class='fit kind'>{kind_esc}</td>" if kinds else "")
            + f"<td class='mono text'>{text_cell}</td>"
            + (f"<td class='fit section'>{sec_esc}</td>" if sections else "")
            + f"{refs_cells}</tr>"
        )
    return _ScrubbedStr("".join(out))


#: An import name past this may break: its column on a phone is about this wide.
_WHOLE_IMPORT_CHARS = 14


def _import_name(name: str, esc_cache: dict[str, str]) -> str:
    plain = name.isascii() and name.isidentifier()
    return _breakable(name if plain else _escape_html(name, esc_cache), _WHOLE_IMPORT_CHARS)


def _import_rows_html(rows: Sequence[Any], *, esc_cache: dict[str, str]) -> str:
    """Rows of the import table: ``(slot address, DLL, function)``."""
    return _ScrubbedStr(
        "".join(
            f"<tr><td class='va'>0x{va:08x}</td>"
            f"<td class='mono fit'>{_escape_html(dll, esc_cache)}</td>"
            f"<td class='mono'>{_import_name(name, esc_cache)}</td></tr>"
            for va, dll, name in rows
        )
    )


def _module_rows_html(rows: Sequence[Any], *, esc_cache: dict[str, str]) -> str:
    """Rows of an import table that names modules only, as a 16-bit NE file does."""
    return _ScrubbedStr(
        "".join(
            f"<tr><td class='mono'>{_escape_html(dll, esc_cache)}</td></tr>"
            for _va, dll, _name in rows
        )
    )


def _stub_rows_html(rows: Sequence[Any], *, esc_cache: dict[str, str]) -> str:
    """Rows of the import-stub table: ``(address, function)``."""
    return _ScrubbedStr(
        "".join(
            f"<tr><td class='va'>0x{va:08x}</td>"
            f"<td class='mono'>{_import_name(name, esc_cache)}</td></tr>"
            for va, name in rows
        )
    )


_IMPORT_HEADS: tuple[_Head, ...] = (("Import slot", "va"), ("DLL", "fit"), "Function")
_STUB_HEADS: tuple[_Head, ...] = (("Address", "va"), "Function")


def _paginate_rows(
    *,
    stem: str,
    noun: str,
    target: str,
    title: str,
    rows: Sequence[tuple[int, str] | tuple[int, str, str]],
    render_rows: Callable[..., str],
    headers: Sequence[_Head],
    heading: str,
    note: str | Markup = "",
    beside: str = "",
    active: str | None = None,
) -> list[tuple[str, str]]:
    """One HTML page per ``_TABLE_PAGE_SIZE`` chunk of import or stub rows.

    *note* is the short line at the end of the heading row, a link to the
    other table when it has its own pages. *beside* is that other table when
    both fit on one page. Each row starts with its address for the pager.
    *active* is the top-nav href marked current; it defaults to the section
    page (``<stem>.html``) so continuation pages of one table read as that
    table, not as a new section. Stub pages pass ``import-stubs.html``: that
    href is not a nav item, so no nav link claims current there.
    """
    total = len(rows)
    if total == 0:
        return []
    total_pages = _total_pages(total)
    pages: list[tuple[str, str]] = []
    esc_cache: dict[str, str] = {"": ""}
    lead = _lead(heading, note)
    nav_active = active if active is not None else f"{stem}.html"
    for page_num in range(1, total_pages + 1):
        start = (page_num - 1) * _TABLE_PAGE_SIZE
        chunk = rows[start : start + _TABLE_PAGE_SIZE]
        table = _data_table(title, headers, render_rows(chunk, esc_cache=esc_cache))
        span = _page_va_span([row[0] for row in chunk if row[0]])
        pager, pager_end = _pager_pair(stem, page_num, total_pages, total, noun, span)
        page_title = title if page_num == 1 else f"{title}, page {page_num} of {total_pages}"
        body = f"{lead}{pager}{table}{pager_end}"
        if beside:
            body = f"<div class='pair'><div>{body}</div><div>{beside}</div></div>"
        pages.append(
            (
                _paged_href(stem, page_num),
                _page(page_title, target, nav_active, body, variant="imports"),
            )
        )
    return pages


def _imports_note(target: str, message: str) -> list[tuple[str, str]]:
    """Single imports.html explaining why the table is missing."""
    return [("imports.html", _note_page("Imports", target, "imports.html", "Imports", message))]


def _render_imports(cfg: ProjectConfig, *, binary_info: Any | None = None) -> list[tuple[str, str]]:
    """Render imports.html and overflow pages for the PE import table and stubs.

    Both tables use the index row budget. Stubs stay on the first page when
    each table fits; a longer stub list moves to ``import-stubs.html``.
    """
    target = _target_name(cfg)
    binary = _target_binary(cfg)
    if binary is None:
        return _imports_note(
            target,
            "Target binary not found. Check the binary path in "
            "rebrew-project.toml, then regenerate this report.",
        )
    try:
        imports: list[dict[str, Any]] = parse_imports(binary)
    except (OSError, ValueError) as exc:
        logging.getLogger(__name__).warning(
            "failed to parse imports from target binary %s: %s", binary, exc
        )
        return _imports_note(
            target,
            "Failed to parse imports from the target binary. Confirm "
            "the file is a supported PE binary, then regenerate this report.",
        )
    stubs: dict[int, str]
    try:
        # Share this page's import records as the stub table and the caller's
        # one binary parse: find_import_stubs would otherwise re-copy every
        # record and re-enter load_binary for the same target. Without a
        # caller parse (direct callers/tests stubbing the one-arg form), keep
        # the plain call.
        if binary_info is not None:
            stubs = find_import_stubs(
                binary,
                table={rec["iat_va"]: rec["name"] for rec in imports},
                info=binary_info,
            )
        else:
            stubs = find_import_stubs(binary)
    except (OSError, ValueError) as exc:
        logging.getLogger(__name__).warning("import stub scan failed for %s: %s", binary, exc)
        stubs = {}
    if not imports and not stubs:
        return _imports_note(
            target,
            "No import table found in the target binary. "
            "Confirm the target binary path in rebrew-project.toml points at "
            "the intended PE binary, then regenerate this report.",
        )

    import_rows = [
        (iat_va, str(rec["dll"]), str(rec["name"]))
        for rec in imports
        if (iat_va := try_parse_int(rec["iat_va"])) is not None
    ]
    import_rows.sort(key=lambda row: row[0])
    stub_rows = sorted(stubs.items())
    stubs_inline = (
        bool(stub_rows)
        and len(import_rows) <= _TABLE_PAGE_SIZE
        and len(stub_rows) <= _TABLE_PAGE_SIZE
    )
    stubs_heading = _count_phrase(len(stub_rows), "import stub", "import stubs")
    # An NE file names the modules it loads and no function or slot.
    modules_only = not any(va or name for va, _dll, name in import_rows)
    noun = "imported module" if modules_only else "imported function"
    imports_heading = _count_phrase(len(import_rows), noun, f"{noun}s")
    stub_table = ""
    stub_pages: list[tuple[str, str]] = []
    if stubs_inline:
        stub_table = _lead(stubs_heading) + _data_table(
            "Import stubs", _STUB_HEADS, _stub_rows_html(stub_rows, esc_cache={"": ""})
        )
    elif stub_rows:
        stub_pages = _paginate_rows(
            stem="import-stubs",
            noun="import stubs",
            target=target,
            title="Import stubs",
            rows=stub_rows,
            render_rows=_stub_rows_html,
            headers=_STUB_HEADS,
            heading=stubs_heading,
            note=Markup("<a href='imports.html'>{}</a>").format(
                imports_heading if import_rows else "Imports"
            ),
            active="import-stubs.html",
        )
    stubs_link = Markup("<a href='import-stubs.html'>{}</a>").format(stubs_heading)

    if not import_rows:
        # ``parse_imports`` and ``find_import_stubs`` use different parsers, so
        # stubs may exist without import rows: the page then has the note and
        # the stub table, or the link to the stub pages. Stubs prove the binary
        # path right, so the note does not send the reader to check it.
        page = _note_page(
            "Imports",
            target,
            "imports.html",
            "Imports",
            "No import table found in the target binary."
            if stub_rows
            else "No import table found in the target binary. Confirm the target "
            "binary path in rebrew-project.toml points at the intended PE binary, "
            "then regenerate this report.",
            extra=f"<div class='pair'><div>{stub_table}</div></div>"
            if stub_table
            else f"<p>{stubs_link}</p>"
            if stub_rows
            else "",
        )
        return [("imports.html", page), *stub_pages]

    pages = _paginate_rows(
        stem="imports",
        noun=f"{noun}s",
        target=target,
        title="Imports",
        rows=import_rows,
        render_rows=_module_rows_html if modules_only else _import_rows_html,
        headers=("Module",) if modules_only else _IMPORT_HEADS,
        heading=imports_heading,
        note=stubs_link if stub_pages else "",
        beside=stub_table,
    )
    return pages + stub_pages


def _graph_rows_html(
    nodes: Mapping[str, NodeInfo],
    edges: Sequence[tuple[str, str]],
    dispatch_edges: Sequence[tuple[str, str]],
) -> tuple[str, int, int]:
    """``(rows, rows shown, functions with an edge)`` of the call table.

    The functions with the most edges come first, so a graph past the page
    budget keeps the ones a reader looks for; ``adjacency.txt`` has them all.
    """
    calls: dict[str, dict[str, bool]] = {}
    callers: dict[str, dict[str, bool]] = {}
    for pairs, dispatched in ((edges, False), (dispatch_edges, True)):
        for source, callee in pairs:
            calls.setdefault(source, {}).setdefault(callee, dispatched)
            callers.setdefault(callee, {}).setdefault(source, dispatched)

    def _name(key: str) -> str:
        info = nodes.get(key)
        return _escape_html((info.get("symbol", "") if info else "") or key)

    def _names(found: Mapping[str, bool], verb: str) -> str:
        items = [
            f"{_breakable(name, _WHOLE_CALL_CHARS)}{' (dispatch)' if dispatched else ''}"
            for name, dispatched in sorted((_name(key), flag) for key, flag in found.items())
        ]
        return _folded(items, _CALLS_CELL_COUNT, verb, whole=True)

    linked = sorted(
        (key for key in nodes if key in calls or key in callers),
        key=lambda key: (
            -len(calls.get(key, {})) - len(callers.get(key, {})),
            nodes[key].get("va") or 0,
            key,
        ),
    )
    out: list[str] = []
    for key in linked[:_TABLE_PAGE_SIZE]:
        info = nodes[key]
        va = info.get("va")
        status = str(info.get("status", "") or "")
        out.append(
            f"<tr>{_name_cell(_name(key))}"
            f"<td class='va'>{'' if va is None else f'0x{va:08x}'}</td>"
            f"<td class='{_STATUS_CLASSES.get(status, 'st')}'>{_escape_html(status)}</td>"
            f"<td class='mono calls'>{_names(calls.get(key, {}), 'called')}</td>"
            f"<td class='mono callers'>{_names(callers.get(key, {}), 'calling')}</td></tr>"
        )
    return _ScrubbedStr("".join(out)), len(out), len(linked)


def _graph_body(
    mermaid: str,
    *,
    spilled: bool,
    nodes: Mapping[str, NodeInfo],
    edges: Sequence[tuple[str, str]],
    dispatch_edges: Sequence[tuple[str, str]],
) -> str:
    """graph.html body: the call table, and the Mermaid source or a link to its file.

    ``<div role='region'>``, not ``<pre>`` (a generic text block to screen
    readers, swallowing the label), keeps the label and the scroll region
    explicit.
    """
    rows, shown, linked = _graph_rows_html(nodes, edges, dispatch_edges)
    heading = _count_phrase(len(edges), "call edge", "call edges") if linked else "No call edges"
    if dispatch_edges:
        heading += f" and {_count_phrase(len(dispatch_edges), 'dispatch edge', 'dispatch edges')}"
    if linked:
        # One function alone calls itself.
        heading += (
            f" {'between' if linked > 1 else 'in'} {_count_phrase(linked, 'function', 'functions')}"
        )
    files = Markup("<a href='adjacency.txt'>adjacency.txt</a>")
    if spilled:
        files += Markup(", <a href='callgraph.mmd'>callgraph.mmd</a> (Mermaid, {} kB)").format(
            f"{len(mermaid.encode('utf-8')) / 1000:,.0f}"
        )
    return _render_template(
        "graph_body.html.j2",
        lead=_lead(heading, files),
        shown=f"{shown:,}",
        linked=f"{linked:,}" if linked > shown else "",
        table=_data_table(
            "Calls between functions",
            [("Function", "name"), ("Address", "va"), ("Status", "st"), "Calls", "Called by"],
            rows,
            kind="graph",
        )
        if rows
        else "",
        mermaid_text="" if spilled else mermaid,
    )


def _render_graph(
    cfg: ProjectConfig,
    *,
    trusted: Any = None,
    scanned: list[Path] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    binary_info: Any | None = None,
) -> tuple[str, str | None, str | None]:
    """Render graph.html, optional adjacency.txt, and optional spilled Mermaid.

    Returns ``(html_page, adjacency_text_or_none, mermaid_or_none)``; the
    third is the full Mermaid source when over ``_MERMAID_INLINE_MAX``. Any
    failure (malformed bindings, unreadable sources, rendering errors)
    degrades to a note in the page.
    """
    target = _target_name(cfg)

    def _graph_note(msg: str) -> tuple[str, str | None, str | None]:
        return (_note_page("Call graph", target, "graph.html", "Call graph", msg), None, None)

    reversed_dir = getattr(cfg, "reversed_dir", None)
    if reversed_dir is None:
        return _graph_note(
            "No reversed source directory configured. "
            "Set reversed_dir in rebrew-project.toml, then regenerate this report."
        )
    try:
        bg_kwargs: dict[str, Any] = {}
        if scanned is not None:
            bg_kwargs["scanned"] = scanned
        if function_entries is not None:
            bg_kwargs["function_entries"] = function_entries
        nodes, edges, dispatch_edges = build_graph(Path(reversed_dir), cfg=cfg, **bg_kwargs)
        if trusted is not None:
            inventory = trusted_function_list(cfg)
            entries = trusted.bind(
                cfg,
                scan_reversed_dir(cfg.reversed_dir, cfg=cfg, scanned=scanned, slim_metadata=True),
                inventory,
            )
            sizes = trusted_function_sizes(inventory)
            # Resolve each distinct path once; nodes repeat files.
            resolved: dict[str, Path] = {}

            def _resolved(rel: str) -> Path:
                hit = resolved.get(rel)
                if hit is None:
                    hit = (cfg.reversed_dir / rel).resolve()
                    resolved[rel] = hit
                return hit

            allowed = {
                (entry.va, _resolved(entry.filepath)) for entry in entries if not entry.is_data
            }
            nodes = {
                key: node
                for key, node in nodes.items()
                if (node["va"], _resolved(node["file"])) in allowed
            }
            sources_by_va = {
                node["va"]: _resolved(node["file"])
                for node in nodes.values()
                if node["va"] is not None
            }
            status_by_va = _trusted_status_by_va(trusted, Path(cfg.root), sources_by_va)
            for node in nodes.values():
                va = node["va"]
                node["status"] = status_by_va.get(va, "UNKNOWN")
                node["size"] = sizes.get(va, 0) if va is not None else 0
        if not nodes:
            return _graph_note(_no_functions_note(Path(reversed_dir), getattr(cfg, "root", None)))
        # Stub-only projects (e.g. an intake'd NE target) have no source
        # edges; use the binary call graph when the target binary exists.
        if not edges:
            bin_path = getattr(cfg, "target_binary", None)
            if bin_path and Path(bin_path).exists():
                try:
                    from rebrew.depgraph import binary_call_edges
                    from rebrew.formats.binary_loader import load_binary

                    info = binary_info if binary_info is not None else load_binary(bin_path)
                    if info.format == "ne":
                        ranges = _ne_ranges(info)
                        edges.extend(binary_call_edges(info, ranges))
                except Exception as exc:  # best-effort augmentation
                    # WARNING, not DEBUG: the graph then renders with no NE
                    # edges, reading exactly like a stub-only project with
                    # no call edges at the default level.
                    logging.getLogger(__name__).warning(
                        "NE edge augmentation failed for %s: %s", bin_path, exc
                    )
        if trusted is not None:
            edges = [(a, b) for a, b in edges if a in nodes and b in nodes]
            dispatch_edges = [(a, b) for a, b in dispatch_edges if a in nodes and b in nodes]
        mermaid = render_mermaid(nodes, edges, dispatch_edges)
        adjacency = _adjacency_list(nodes, edges, dispatch_edges)
    except Exception as exc:  # best-effort graph; the report must not crash
        if trusted is not None:
            raise
        logging.getLogger(__name__).warning(
            "Call graph generation failed for %s", target, exc_info=True
        )
        console.print(
            f"[yellow]report:[/yellow] call graph generation failed ({exc.__class__.__name__}: "
            f"{exc}) - writing a placeholder graph.html"
        )
        return _graph_note(
            Markup(
                "Call graph generation failed. The other pages of this report are complete. "
                "Check the reversed sources and bindings named in the generation "
                "output, then regenerate this report. Meanwhile, the "
                "<a href='index.html'>function index</a> lists every function."
            )
        )

    spilled = len(mermaid.encode("utf-8")) > _MERMAID_INLINE_MAX
    body = _graph_body(
        mermaid,
        spilled=spilled,
        nodes=nodes,
        edges=edges,
        dispatch_edges=dispatch_edges,
    )
    return (
        _page("Call graph", target, "graph.html", body, variant="graph"),
        adjacency,
        mermaid if spilled else None,
    )


def _ne_ranges(info: Any) -> list[tuple[int, int, str]]:
    """``(lo, hi, node-key)`` ranges for an NE target's functions.

    Keys use depgraph's ``va:0x…`` scheme so augmented edges link to
    ``build_graph``'s nodes; bare ``fcn_…`` labels rendered disconnected
    phantom nodes.
    """

    return [(f.va, f.va + f.size, f"va:0x{f.va:08x}") for f in enumerate_ne_functions(info)]


def _callees_by_source(edges: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Map each source node to its sorted callee names."""
    by_source: dict[str, list[str]] = {}
    by_source_get = by_source.get
    for source, callee in edges:
        bucket = by_source_get(source)
        if bucket is None:
            by_source[source] = [callee]
        else:
            bucket.append(callee)
    for names in by_source.values():
        if len(names) > 1:
            names.sort()
    return by_source


def _adjacency_list(
    nodes: dict[str, NodeInfo],
    edges: list[tuple[str, str]],
    dispatch_edges: list[tuple[str, str]],
) -> str:
    """Plain-text adjacency list over *nodes*: ``name [status] va -> callees``."""
    lines = [f"{len(nodes)} nodes, {len(edges)} direct edges, {len(dispatch_edges)} dispatch edges"]
    append = lines.append
    # Label by symbol, not node key (`va:0x…`/`sym:…`), like render_mermaid/render_dot.
    labels = {name: (info.get("symbol", "") or name) for name, info in nodes.items()}
    labels_get = labels.get
    # Build callee sets once, not per node.
    callees_by_src = _callees_by_source(edges)
    dispatch_by_src = _callees_by_source(dispatch_edges)
    callees_get = callees_by_src.get
    dispatch_get = dispatch_by_src.get
    for name in sorted(nodes):
        info = nodes[name]
        status = info.get("status", "")
        va = info.get("va")
        va_str = f"0x{va:08x}" if va is not None else "-"
        label = labels[name]
        raw_callees = callees_get(name)
        raw_dispatch = dispatch_get(name)
        if not raw_callees and not raw_dispatch:
            append(f"{label} [{status}] {va_str}")
        elif raw_dispatch:
            callees_str = ", ".join([labels_get(c, c) for c in raw_callees]) if raw_callees else ""
            disp_str = ", ".join([labels_get(c, c) for c in raw_dispatch])
            append(f"{label} [{status}] {va_str} -> {callees_str} (dispatch: {disp_str})")
        elif raw_callees:
            callees_str = ", ".join([labels_get(c, c) for c in raw_callees])
            append(f"{label} [{status}] {va_str} -> {callees_str}")
    return "\n".join(lines)


def _collect_bound_sources(
    sources: list[Path],
    *,
    target: str | None,
    metadata_dir: Path | None,
    project_root: Path | None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None,
) -> list[tuple[Path, list[Any]]]:
    """Run the checked inventory ``iter_source_bindings`` read in parallel chunks on large trees.

    ``tree-sitter`` parses release the GIL (per-thread parsers), so sharding
    speeds up anchor-contradiction checks on multi-thousand-file projects,
    preserving source order, ``strict_bindings()`` and ``binding_conflicts()``.
    """

    def _bind(chunk: list[Path]) -> list[tuple[Path, list[Any]]]:
        return list(
            iter_source_bindings(
                chunk,
                target=target,
                metadata_dir=metadata_dir,
                project_root=project_root,
                inventory_only=True,
                function_entries=function_entries,
                include_evidence=False,
            )
        )

    workers = min(_available_cpus(), 8)
    if len(sources) < 256 or workers <= 1:
        return _bind(sources)

    from rebrew.metadata.bindings import binding_conflicts, note_skipped_records

    chunks = [sources[i::workers] for i in range(workers)]

    def _run_chunk(chunk: list[Path]) -> tuple[list[tuple[Path, list[Any]]], set[tuple[str, int]]]:
        with binding_conflicts() as chunk_conflicts:
            return _bind(chunk), chunk_conflicts

    by_path: dict[str, list[Any]] = {}
    all_conflicts: set[tuple[str, int]] = set()
    with context_thread_pool(workers) as pool:
        futures = [pool.submit(_run_chunk, chunk) for chunk in chunks]
        for fut in futures:
            rows, chunk_conflicts = fut.result()
            by_path.update((str(src_path), annos) for src_path, annos in rows)
            all_conflicts.update(chunk_conflicts)
    if all_conflicts:
        note_skipped_records(all_conflicts)
    by_path_get = by_path.get
    return [
        (src_path, annos)
        for src_path in sources
        if (annos := by_path_get(str(src_path))) is not None
    ]


def generate_report(cfg: ProjectConfig, out: Path, *, trusted: Any = None) -> dict[str, Any]:
    """Generate the static HTML report site into *out*.

    Returns the machine-readable summary dict::

        {"out": str, "pages": [...], "summary": {totals...}}

    Every page is written; a missing or broken data source degrades to a
    note. Oversized index, strings and import tables spill into companion
    pages; Mermaid over ``_MERMAID_INLINE_MAX`` spills into ``callgraph.mmd``.
    Text assets get ``.gz`` / ``.br`` / ``.zst`` / ``.deflate`` sidecars when smaller. Owned
    files this run did not write are removed.
    """
    out.mkdir(parents=True, exist_ok=True)
    reversed_dir = getattr(cfg, "reversed_dir", None)
    scanned: list[Path] | None = None
    if reversed_dir is not None:
        reversed_path = Path(reversed_dir)
        if reversed_path.exists():
            scanned = scan_files(reversed_path)
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None
    metadata_dir = getattr(cfg, "metadata_dir", None)
    if metadata_dir is not None:
        from rebrew.metadata.functions import load_metadata

        try:
            function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
        except OSError, ValueError, KeyError:
            function_entries = None
    bound_sources: list[tuple[Path, list[Any]]] | None = None
    if scanned is not None and reversed_dir is not None:
        bound_sources = _collect_bound_sources(
            list(iter_sources(Path(reversed_dir), cfg, scanned=scanned)),
            target=target_module(cfg),
            metadata_dir=metadata_dir,
            project_root=getattr(cfg, "root", None),
            function_entries=function_entries or None,
        )
    report = collect_status(
        cfg,
        tree=scanned,
        metadata=function_entries,
        trusted=trusted,
        source_bindings=bound_sources,
    )
    functions = _collect_functions(
        cfg,
        trusted=trusted,
        scanned=scanned,
        function_entries=function_entries,
        bound_sources=bound_sources,
    )
    target = _target_name(cfg)

    # One target parse for the NE summary, strings scan, and NE call edges:
    # each page re-entered load_binary (stat+realpath through its cache).
    report_binary_info: Any = None
    bin_p = _target_binary(cfg)
    if bin_p is not None:
        try:
            report_binary_info = load_binary(bin_p)
        except (OSError, ValueError, KeyError) as exc:
            # Pages below re-parse and mostly note/warn themselves, but the
            # graph/NE consumers only see None; name the parse failure once
            # so a report missing those sections is not read as a clean one.
            logging.getLogger(__name__).warning(
                "target binary %s failed to parse for coverage report (%s); "
                "binary-derived pages will fall back or note the failure",
                bin_p,
                exc,
            )

    graph_html, adjacency, spilled_mermaid = _render_graph(
        cfg,
        trusted=trusted,
        scanned=scanned,
        function_entries=function_entries,
        binary_info=report_binary_info,
    )
    # Content kinds (SiteDataKind) per output: the function index lists names,
    # addresses, files, statuses, flags and blockers; strings pages list
    # referencing addresses; import pages the import table; the graph page,
    # adjacency list and spilled Mermaid are the call graph.
    page_files: list[tuple[str, str, tuple[SiteDataKind, ...]]] = []
    page_files.extend(
        (name, content, _NO_WITHHELD)
        for name, content in _render_index(
            target,
            report,
            functions,
            ne=_ne_summary(cfg, binary_info=report_binary_info),
            reversed_dir=reversed_dir,
            root=getattr(cfg, "root", None),
        )
    )
    page_files.extend(
        (name, content, ("cross_references",))
        for name, content in _render_strings(cfg, binary_info=report_binary_info)
    )
    page_files.extend(
        (name, content, _NO_WITHHELD)
        for name, content in _render_imports(cfg, binary_info=report_binary_info)
    )
    page_files.append(("graph.html", graph_html, ("call_graph",)))
    declared: dict[str, tuple[SiteDataKind, ...]] = {}
    # The mark every page links, written once per site (with sidecars), not inlined.
    written: list[tuple[str, str | bytes, tuple[SiteDataKind, ...]]] = [
        ("favicon.svg", FAVICON_SVG, _NO_WITHHELD),
        ("og.svg", SOCIAL_SVG, _NO_WITHHELD),
        *page_files,
    ]
    if adjacency is not None:
        written.append(("adjacency.txt", adjacency, ("call_graph",)))
    if spilled_mermaid is not None:
        written.append(("callgraph.mmd", spilled_mermaid, ("call_graph",)))

    from rebrew.compression import WireEncoding

    # Write raw assets, then schedule (asset, codec) jobs longest first
    # (brotli > zstd > gzip, weighted by size) so the largest asset's
    # .br and .zst run concurrently. A sidecar that does not shrink its body
    # is removed, so a server preferring ``name.gz`` cannot serve a stale
    # page; precompress pins gzip mtime=0, so unchanged pages keep
    # byte-identical sidecars.
    # `.deflate` joins `codec_specs`/`_owned_report_name` for parity with
    # `precompress` (compression.py) and the dashboard `_ENCODING_PREFERENCE`
    # (dashboard.py: zstd, br, gzip, deflate); weight 0 stops it displacing
    # the other sidecars' scheduling priority.
    codec_specs: tuple[tuple[str, WireEncoding, int], ...] = (
        (".br", "br", 3),
        (".zst", "zstd", 2),
        (".gz", "gzip", 1),
        (".deflate", "deflate", 0),
    )
    jobs: list[tuple[int, Path, str, bytes, str, WireEncoding, tuple[SiteDataKind, ...]]] = []
    for item_name, item_content, item_kinds in written:
        item_path = out / item_name
        try:
            previous = item_path.read_bytes()
        except OSError:
            previous = None
        raw = _write_page(item_path, item_content, item_kinds, declared)
        for suffix, enc, weight in codec_specs:
            if raw == previous and sidecar_matches(Path(str(item_path) + suffix), enc, raw):
                declared[item_name + suffix] = item_kinds
                continue
            jobs.append((len(raw) * weight, item_path, item_name, raw, suffix, enc, item_kinds))

    jobs.sort(key=lambda item: item[0], reverse=True)

    def _compress_one(
        job: tuple[int, Path, str, bytes, str, WireEncoding, tuple[SiteDataKind, ...]],
    ) -> tuple[str, tuple[SiteDataKind, ...]] | None:
        _cost, item_path, item_name, raw, suffix, enc, item_kinds = job
        blob = precompress(raw, enc)
        _write_sidecar(Path(str(item_path) + suffix), blob)
        return (item_name + suffix, item_kinds) if blob is not None else None

    with context_thread_pool(max(1, min(len(jobs), _available_cpus(), 8))) as pool:
        for sidecar in pool.map(_compress_one, jobs):
            if sidecar is not None:
                declared[sidecar[0]] = sidecar[1]
    _prune_stale_report_files(out, {name for name, _content, _kinds in written})
    undeclared = sorted(
        child.name
        for child in out.iterdir()
        if child.is_file()
        and _owned_report_name(child.name) is not None
        and child.name not in declared
    )
    if undeclared:
        raise RuntimeError(f"report files without declared kinds: {', '.join(undeclared)}")

    summary = {
        "total_functions": report.total_functions,
        "covered_functions": report.covered_functions,
        "coverage_pct": report.coverage_pct,
        "matched_pct": report.matched_pct,
        "byte_coverage_pct": report.byte_coverage_pct,
        "status_counts": report.status_counts,
    }
    # Primary nav pages first for --json consumers; extras follow in write order.
    primary_names = ["index.html", "strings.html", "imports.html", "graph.html"]
    extra = [n for n, _content, _kinds in page_files if n not in primary_names]
    return {
        "out": str(out),
        "pages": primary_names + extra,
        "summary": summary,
        "kinds": {name: list(kinds) for name, kinds in sorted(declared.items())},
    }


def generate_decomp_dev_report(
    cfg: ProjectConfig,
    out_path: Path,
    *,
    trusted: Any = None,
    binary_info: Any | None = None,
) -> dict[str, Any]:
    """Write the objdiff-format ``report.json`` of :func:`decomp_dev_report` to *out_path*.

    Returns its summary with ``out``, the path written.
    """
    report_doc, summary = decomp_dev_report(cfg, trusted=trusted, binary_info=binary_info)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out_path, json.dumps(report_doc, indent=2, allow_nan=False), encoding="utf-8")
    return {"out": str(out_path), **summary}


def decomp_dev_report(
    cfg: ProjectConfig, *, trusted: Any = None, binary_info: Any | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The objdiff-format report document for decomp.dev ingestion, and its summary.

    decomp.dev (the decomp-scene progress hub) polls a GitHub Actions artifact
    ``<version>_report`` holding ``report.json`` in objdiff report format
    (``objdiff-core/protos/report.proto``, version 2, JSON). Built from status data:

    - ``EXACT``/``RELOC``: fully matched (``fuzzy_match_percent`` 100) from
      stored status and evidence;
    - ``NEAR_MATCHING``/``PROVEN`` (bytes differ): cached ``match_percent``
      from the verify cache, else 0;
    - everything else (STUB, unannotated registry functions): 0.

    Use ``rebrew verify --text --raw-link`` to check linked placement.

    ``total_functions``/``total_code`` come from the shared progress model
    (``rebrew.status.collect_status``: ghidra-functions ∪ annotated set and
    ``.text`` size), matching ``rebrew status`` over the whole binary.

    Returns the document and the machine-readable summary dict.
    """
    from rebrew.binary.sections import get_text_section_size
    from rebrew.workspace.status import FUZZY_STATUSES

    sizes: dict[int, int] = {}
    # One tree walk and trusted bind serve the units and collect_status.
    tree = scan_files(cfg.reversed_dir)
    inventory: list[dict[str, Any]] | None = None
    sources = list(iter_sources(cfg.reversed_dir, cfg, scanned=tree))
    target_module_name = target_module(cfg)
    if trusted is not None:
        from rebrew.catalog.loaders import (
            scan_reversed_dir,
            scan_source_bindings,
            trusted_function_list,
            trusted_function_sizes,
        )
        from rebrew.metadata.functions import load_metadata

        inventory = trusted_function_list(cfg)
        # Each source is read once for the scan and the units.
        metadata_root = cfg.metadata_dir
        per_source = scan_source_bindings(
            cfg.reversed_dir,
            cfg,
            sources,
            metadata_root,
            load_metadata(metadata_root, deepcopy=False, slim=True),
        )
        trusted.bind(
            cfg,
            scan_reversed_dir(
                cfg.reversed_dir,
                cfg=cfg,
                scanned=tree,
                source_bindings=per_source,
                slim_metadata=True,
            ),
            inventory,
        )
        sizes = trusted_function_sizes(inventory)
        bound = [(path, annos) for path, annos in per_source if annos]
    else:
        bound = iter_source_bindings(
            sources,
            target=target_module_name,
            metadata_dir=cfg.metadata_dir,
            project_root=getattr(cfg, "root", None),
            inventory_only=True,
            include_evidence=False,
        )
    if trusted is not None:
        bound = list(bound)
        sources_by_va: dict[int, Path] = {}
        for path, annos in bound:
            for ann in annos:
                if ann.va in sizes:
                    sources_by_va[ann.va] = Path(path)
        status_by_va = _trusted_status_by_va(trusted, Path(cfg.root), sources_by_va)
    else:
        status_by_va = {}
    annos_by_file: list[tuple[str, list[Any]]] = []
    for path, annos in bound:
        # Relative to reversed_dir: bare basenames made two `pool.c` indistinguishable.
        if trusted is not None:
            from dataclasses import replace

            annos = [
                replace(a, status=status_by_va.get(a.va, "UNKNOWN"), size=sizes[a.va])
                for a in annos
                if a.va in sizes
            ]
        annos_by_file.append((rel_display_path(path, cfg.reversed_dir), annos))

    # Cached match_percent for NEAR_MATCHING (fuzzy measure). Verify-cache keys
    # are JSON strings; parse them to int VAs.
    cached_pct: dict[int, float] = {}
    try:
        from rebrew.verify.cache import cache_path_for, load_verify_cache

        cache = load_verify_cache(cache_path_for(cfg), cfg) if trusted is None else None
        if cache is not None:
            for key, entry in cache.entries.items():
                mp = entry.match_percent
                if mp is None:
                    continue
                try:
                    va_key = parse_int_literal(str(key))
                except TypeError, ValueError:
                    continue
                try:
                    pct = float(mp)
                except OverflowError:
                    # Huge-int percent past float range: every positive int that
                    # overflows float is already >= 100, so clamp to 100.0.
                    # Re-calling ``float(mp)`` for a notional mid-range value
                    # would raise again; negatives are unusable.
                    if isinstance(mp, bool) or not isinstance(mp, int) or mp <= 0:
                        continue
                    cached_pct[va_key] = 100.0
                    continue
                except TypeError, ValueError:
                    continue
                # Skip NaN (corrupt entries; poisons fuzzy totals and sorts);
                # clamp to 100, or a unit reports more matched code than it has.
                if not math.isfinite(pct):
                    continue
                cached_pct[va_key] = max(0.0, min(100.0, pct))
    except (OSError, ValueError, TypeError) as exc:
        logging.getLogger(__name__).warning(
            "verify cache unavailable for fuzzy match percents: %s", exc
        )

    trusted_by_va = {r.va: r for r in trusted.records} if trusted is not None else {}

    def fuzzy_for(status: str, va: int) -> float:
        if status in MATCHED_STATUSES:
            return 100.0
        if trusted is not None and status == "NEAR_MATCHING":
            record = trusted_by_va.get(va)
            # A zero-size record reads as unmeasured. Integer math: ``100.0 *
            # match_count`` overflows on a huge-int count from a corrupt cache.
            if not record or not record.size:
                return 0.0
            try:
                hundredths = (10_000 * record.match_count) // record.size
            except TypeError, ValueError, ZeroDivisionError:
                return 0.0
            return float(min(10_000, max(0, hundredths))) / 100
        if status in FUZZY_STATUSES:
            return cached_pct.get(va, 0.0)
        return 0.0

    matched_statuses = set(MATCHED_STATUSES)
    units: list[dict[str, Any]] = []
    fuzzy_code_frac = Fraction(0)
    # Exact ratio per distinct fuzzy value (0.0/100.0 dominate the rows):
    # ``Fraction(str(fuzzy))`` re-parses and reduces the same decimal
    # string for every function sharing it.
    fuzzy_fracs: dict[float, Fraction] = {0.0: Fraction(0), 100.0: Fraction(1)}

    def _fuzzy_frac(fuzzy: float) -> Fraction:
        hit = fuzzy_fracs.get(fuzzy)
        if hit is None:
            hit = Fraction(str(fuzzy)) / 100
            fuzzy_fracs[fuzzy] = hit
        return hit

    for file_rel, annos in annos_by_file:
        items: list[dict[str, Any]] = []
        unit_code = 0
        unit_matched = 0
        unit_fuzzy_exact = 0
        unit_fuzzy_frac = Fraction(0)
        unit_fns = 0
        unit_matched_fns = 0
        for a in annos:
            if a.is_data:
                continue
            raw_size = a.size
            size = raw_size if type(raw_size) is int else (try_parse_int(raw_size or 0) or 0)
            if size <= 0:
                continue
            raw_va = a.va
            va = raw_va if type(raw_va) is int else try_parse_int(raw_va)
            if va is None:
                continue
            fuzzy = fuzzy_for(a.status, va)
            if fuzzy >= 100.0:
                fuzzy_pct = 100.0
                unit_fuzzy_exact += size
            elif fuzzy <= 0.0:
                fuzzy_pct = 0.0
            else:
                fuzzy_pct = floor_pct(fuzzy, 100, 2)
                # Fraction: float ``size * fuzzy`` overflows on a huge-int size
                # (corrupt metadata), and inf read as 0.0%.
                unit_fuzzy_frac += size * _fuzzy_frac(fuzzy)
            items.append(
                {
                    "name": a.name or a.symbol or f"func_{va:08x}",
                    "size": size,
                    "fuzzy_match_percent": fuzzy_pct,
                    "address": va,
                }
            )
            unit_code += size
            unit_fns += 1
            if a.status in matched_statuses:
                unit_matched += size
                unit_matched_fns += 1
        if not items:
            continue
        if unit_fuzzy_exact:
            unit_fuzzy_frac += unit_fuzzy_exact
        units.append(
            {
                "name": file_rel,
                "measures": {
                    "total_code": unit_code,
                    "matched_code": unit_matched,
                    "fuzzy_match_percent": float((unit_fuzzy_frac * 10_000) // unit_code) / 100
                    if unit_code
                    else 0.0,
                    "total_functions": unit_fns,
                    # By status like matched_code: a cached 99.96 rounds to 100.0.
                    "matched_functions": unit_matched_fns,
                },
                "functions": items,
            }
        )
        fuzzy_code_frac += unit_fuzzy_frac

    # Top-level measures come from the shared progress model
    # (rebrew.status.collect_status), so this, `rebrew status` and the HTML
    # report agree: counts are verify-overlaid (a demoted metadata EXACT shows)
    # over the ghidra-functions ∪ annotated set.
    status = collect_status(
        cfg,
        tree=tree,
        trusted=trusted,
        bound_inventory=inventory,
        source_bindings=bound if trusted is None else None,
    )
    registry_total = status.total_functions or 0
    matched_functions = status.matched_functions
    # matched_code excludes library code, accounted in trusted_library.
    matched_code = status.matched_bytes - status.library_verified_bytes
    text_size = status.total_text_bytes or get_text_section_size(cfg.target_binary) or 0
    trusted_library = (
        {
            "original_code": matched_code + status.unmatched_bytes,
            "library_functions": status.library_identified,
            "library_code": status.library_bytes,
            "library_verified_functions": status.library_verified,
            "library_verified_code": status.library_verified_bytes,
        }
        if trusted is not None
        else {}
    )

    # Declared SIZEs past .text or overlapping annotations can sum past the
    # binary (a >100% bar); cap like the HTML report does.
    if text_size:
        fuzzy_code_frac = min(fuzzy_code_frac, Fraction(text_size))

    # Rebrew places data, not "matches" it: report totals, matched/complete 0.
    data_size = 0
    try:
        if binary_info is not None:
            info = binary_info
        else:
            from rebrew.formats.binary_loader import load_binary

            info = load_binary(cfg.target_binary)
        for name in (".data", ".rdata", ".bss"):
            sec = info.sections.get(name)
            if sec is not None:
                data_size += try_parse_int(getattr(sec, "size", 0) or 0) or 0
    except (ImportError, OSError, KeyError, ValueError, RuntimeError) as exc:
        logging.getLogger(__name__).debug("data section size unavailable: %s", exc)

    measures = {
        "fuzzy_match_percent": float((fuzzy_code_frac * 10_000) // text_size) / 100
        if text_size
        else 0.0,
        "total_code": text_size,
        "matched_code": matched_code,
        "matched_code_percent": floor_pct(matched_code, text_size, 2),
        "total_data": data_size,
        "matched_data": 0,
        "matched_data_percent": 0.0,
        "total_functions": registry_total,
        "matched_functions": matched_functions,
        "matched_functions_percent": floor_pct(matched_functions, registry_total, 2),
        # complete_* is the code account `rebrew status` prints: matched
        # functions, identified libraries, and alignment padding.
        # matched_code is that account without the padding.
        "complete_code": status.accounted_text_bytes,
        "complete_code_percent": status.byte_coverage_pct if text_size else 0.0,
        "complete_data": 0,
        "complete_data_percent": 0.0,
        "total_units": len(units),
        "complete_units": sum(
            1
            for u in units
            if u["measures"]["matched_functions"] == u["measures"]["total_functions"]
        ),
        **trusted_library,
    }

    report_doc = {"version": 2, "measures": measures, "units": units}
    return report_doc, {
        "total_functions": registry_total,
        "matched_functions": matched_functions,
        "total_code": text_size,
        "matched_code": matched_code,
        "fuzzy_match_percent": measures["fuzzy_match_percent"],
        "units": len(units),
        **trusted_library,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew coverage report  # Write site to <output_dir>/report\n\n"
    "  rebrew coverage report --output site  # Write site to ./site\n\n"
    "  rebrew coverage report --decomp-dev report.json  # Write an objdiff-format\n"
    "                                            report.json for decomp.dev\n\n"
    "  rebrew coverage report --json  # Machine-readable summary\n\n"
    "[dim]Generates a self-contained static HTML site (function index, strings, "
    "imports, call graph) with all styling inlined, no external assets.  "
    "Long tables paginate; a call graph over 32 KB of Mermaid moves to "
    "callgraph.mmd.  `--decomp-dev` instead emits the objdiff report v2 JSON "
    "the decomp.dev progress hub ingests from a GitHub Actions artifact.[/dim]"
)

app = typer.Typer(
    help="Generate a static HTML documentation site for a decomp project.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Output directory (default: <output_dir>/report)"
    ),
    decomp_dev: Path | None = typer.Option(
        None,
        "--decomp-dev",
        help="Write an objdiff-format report.json for decomp.dev (path to report.json)",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Generate a static HTML documentation site for a decomp project."""
    cfg = require_config(target=target, json_mode=json_output)

    if decomp_dev is not None:
        result = generate_decomp_dev_report(cfg, decomp_dev)
        if json_output:
            json_print(result)
            return
        console.print(f"[bold green]decomp.dev report written to:[/bold green] {result['out']}")
        console.print(
            f"  [dim]{result['matched_functions']}/{result['total_functions']} functions "
            f"matched ({result['fuzzy_match_percent']:.2f}% fuzzy of "
            f"{result['total_code']} code bytes)[/dim]"
        )
        console.print(
            "[dim]Upload it as a GitHub Actions artifact named `<version>_report` "
            "containing `report.json`, then register the repo at decomp.dev/manage/new.[/dim]"
        )
        return

    if output is None:
        output_dir = getattr(cfg, "output_dir", None) or Path("output")
        output = Path(output_dir) / "report"

    result = generate_report(cfg, output)

    if json_output:
        json_print(result)
        return

    console.print(f"[bold green]Report written to:[/bold green] {output}")
    console.print("  [dim]Open index.html to start.[/dim]")
    for page in result["pages"]:
        console.print(f"  [dim]{page}[/dim]")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
