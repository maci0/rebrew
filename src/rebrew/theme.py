"""Chrome design tokens shared by the HTML surfaces (report pages, dashboard)
and the exported call graph.

Plain tool chrome: a sans body stack with mono for addresses, one
link/focus blue (kept >50 deltaE from every status mark, so a copper
link cannot read as WARN/FAIL), brass/mint only where a role paints on
the espresso ``ink`` band, one 2px radius. Deliberately not a component-library
palette, and small on purpose: these surfaces are read for addresses and
bytes, so nothing here competes with the data. A role named here renders
the same way on every surface that uses it, so the report, dashboard and
call graph read as one tool. Display sizes step at 1.5625 above the 16px
body step (25 / 18.75 / 15px): headings sit a step above card
values, and name cells carry body size, so no level reads as a framework
default. ``ink`` on ``surface`` is the title band both HTML surfaces open
with (the report's ``header``, the dashboard's heading, same padding).

Status marks follow the approved Relumea palette in ``LIGHT`` (terminal
roles: ``TERMINAL``); related green shades retain explicit status labels,
and links stay underlined. ``tests/test_theme.py`` holds every text pair
to 4.5:1 and every border/focus pair to 3:1 against the resting, hover
and pressed backgrounds, and checks the shared palette and neutral
ladder. Marks are ``status_style.STATUS_HEX`` — the call graph's values,
not repeated here; its node stroke, label colour/font and edge colour
read the ``ink``, ``surface``, ``mono`` and ``line`` tokens instead of
their own literals. Mermaid has no stylesheet to inherit from, so the
graph carries these values in an init directive; Graphviz takes them as
graph attributes (``depgraph.render_mermaid`` / ``render_dot``).

Both stylesheets write ``var(--rb-<name>)`` and pass the result through
:func:`inline`, so a surface ships one self-contained file. Resolving here
rather than shipping a ``:root`` block keeps the dashboard shell inside
its congestion-window budget (``tests/test_dashboard.py``), and keeps the
dashboard and report from drifting apart.
"""

import re
from types import MappingProxyType

#: Semantic name -> value for the shared chrome. Published as a mapping
#: proxy: dashboard/report threads read these tables concurrently, so a
#: mutable dict would let one caller's write corrupt another's render.
TOKENS = MappingProxyType(
    {
        # text
        "ink": "#251814",
        "muted": "#3b322b",
        "faint": "#544940",
        "nav": "#cdc6bd",
        "note-ink": "#9a3412",
        # surfaces
        "surface": "#fff",
        "sunken": "#f7f4ef",
        "hover": "#faf8f4",
        "pressed": "#efeae2",
        # Busy veil under white loading text: .65 is the lightest alpha whose
        # composite over the lightest ground beneath it (surface white) still
        # clears 4.5:1 for that text (WCAG 1.4.3); .55 measured 3.7:1.
        "veil": "rgba(37,24,20,.65)",
        "note-bg": "#fff7ed",
        # lines
        "line": "#6f6259",
        "line-hi": "#3b322b",
        # interaction
        "accent": "#005fcc",
        "accent-hi": "#003e85",
        # On-``ink`` focus only: documented brand brass (assets/README.md),
        # not a tint of the link blue, so the dark band speaks espresso.
        "accent-soft": "#ffc15b",
        "ring": "rgba(0,95,204,.25)",
        # mark: documented brand mint (assets/README.md) on ``ink``.
        "mark": "#40e89c",
        # type
        # Body prose in a real sans stack; addresses, symbols and the ``0x``
        # mark in mono.
        "sans": 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
        # Display uses the mono stack so the title band's heading matches its
        # ``0x`` mark. Body stays sans; tables stay mono.
        "display": '"JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, "DejaVu Sans Mono", monospace',
        "mono": '"JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, "DejaVu Sans Mono", monospace',
        # One scale, ratio 1.5625 above the 16px body step, for display
        # (25/18.75) and text (15/14/13).
        "size-title": "1.5625rem",
        "size-value": "0.9375rem",
        "size-heading": "1.171875rem",
        "size-note": "0.9375rem",
        "size-cell": "0.875rem",
        "size-caption": "0.8125rem",
        "size-code": "0.8125rem",
        # Negative track on display sizes, positive on the 13px caption/label
        # step, 1.5 body leading for address-dense tables.
        "track-display": "-0.02em",
        "track-label": "0.04em",
        "leading-body": "1.5",
        # shape
        "radius": "2px",
    }
)

#: Status palette (relumea-brand): LIGHT mirrors web word tokens; TERMINAL balances black/white grounds. Keep verdicts, origin, activity, warnings semantically separate.
LIGHT = MappingProxyType(
    {
        "exact": "#0f7a42",
        "reloc": "#00686e",
        "proven": "#265937",
        "library": "#943a77",
        "thunk": "#5b3fa8",
        "near": "#445b99",
        "warn": "#8a5a00",
        "stub": "#5f6673",
        # Neutral ladder tail: parked, then unset. Steps of one grey family,
        # lighter than ``stub`` in order (tests/test_theme ladder gate).
        "skip": "#616873",
        "unknown": "#636a73",
        "live": "#0b5c8a",
        "fail": "#a32318",
        # SIZE_MISMATCH compiled, so it is not painted as the machine-error red:
        # the function map's legend lists it apart from "Compile error".
        "size": "#5a0220",
    }
)

TERMINAL = MappingProxyType(
    {
        "exact": "#1e864f",
        "reloc": "#02828b",
        "proven": "#547f67",
        "library": "#a65d89",
        "thunk": "#7c68be",
        "near": "#6173ac",
        "stub": "#717581",
        "skip": "#71767f",
        "unknown": "#74767a",
        "live": "#397ba8",
        "fail": "#bf544c",
        "size": "#e6036c",
        "warn": "#9a6d20",
    }
)

RICH_STYLES = MappingProxyType(
    {
        "green": TERMINAL["exact"],
        "cyan": TERMINAL["live"],
        "blue": TERMINAL["near"],
        "magenta": TERMINAL["thunk"],
        "yellow": TERMINAL["warn"],
        "red": TERMINAL["fail"],
        "bold green": f"bold {TERMINAL['exact']}",
        "green bold": f"bold {TERMINAL['exact']}",
        "bold cyan": f"bold {TERMINAL['live']}",
        "bold blue": f"bold {TERMINAL['near']}",
        "bold magenta": f"bold {TERMINAL['thunk']}",
        "bold yellow": f"bold {TERMINAL['warn']}",
        "yellow bold": f"bold {TERMINAL['warn']}",
        "bold red": f"bold {TERMINAL['fail']}",
        "red bold": f"bold {TERMINAL['fail']}",
    }
)

# Keep the vector paths in sync with assets/mark.svg (checked by test_theme).
_ESPRESSO = (
    '<path fill="#251814" stroke="#251814" stroke-width="1.5" stroke-linejoin="round" d="M3 2H10L9 4H14V6H11V8H15V12L14 15H2V4H4Z"/>'
    '<path fill="#40e89c" d="M3 2H10L9 4H4Z"/>'
    '<path fill="#ffc15b" d="M2 1H11V2H2ZM2 4H14V6H5V14H14V15H2Z"/>'
    '<path fill="#df7426" d="M2 6H5V14H2Z"/>'
    '<circle cx="3.5" cy="5" r=".75" fill="#251814"/>'
    '<path fill="#fff1d4" d="M6 8H15V12Q15 14 13 14H8Q6 14 6 12Z"/>'
    '<g fill="none" stroke="#251814" stroke-width="1" stroke-linecap="round"><rect x="7.5" y="9.5" width="2" height="3" rx="1"/><path d="M11.4 10.3L13.6 12.5M13.6 10.3L11.4 12.5"/></g>'
    '<path fill="#ffc15b" d="M9 6H12V7H9Z"/>'
)

#: Both HTML surfaces reuse the same cacheable mark in the tab and title band.
FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" xml:lang="en" width="16" height="16" viewBox="0 0 16 16" role="img" aria-label="Rebrew espresso machine with 0x cup">'
    "<title>Rebrew espresso machine with 0x cup</title>"
    f'<rect width="16" height="16" rx="{TOKENS["radius"][:-2]}" fill="{TOKENS["ink"]}"/>'
    f"{_ESPRESSO}</svg>"
)

#: The share card: the title band at card size, painted by the same tokens.
#: Both surfaces serve the file (the dashboard at ``/og.svg``, the report as
#: ``og.svg`` beside the pages) but neither head carries an ``og:image``
#: meta naming it, so no crawler fetches it unprompted and the cold flight
#: pays no bytes for a preview. ``font-family="monospace"`` keeps the card
#: legible on a crawler with no ``JetBrains Mono`` installed.
SOCIAL_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" xml:lang="en" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Rebrew coverage">'
    "<title>Rebrew coverage</title>"
    "<desc>0x Rebrew: byte-matched function verdicts per target.</desc>"
    f'<rect width="1200" height="630" fill="{TOKENS["ink"]}"/>'
    f'<g transform="translate(96 90) scale(12)">{_ESPRESSO}</g>'
    f'<text x="315" y="227" font-family="monospace" font-size="110" font-weight="bold"'
    f' fill="{TOKENS["mark"]}">0x</text>'
    f'<text x="96" y="420" font-family="monospace" font-size="96" font-weight="bold"'
    f' letter-spacing="-0.02em" fill="{TOKENS["surface"]}">Rebrew coverage</text>'
    f'<text x="96" y="510" font-family="monospace" font-size="40"'
    f' fill="{TOKENS["nav"]}">Byte-matched function verdicts per target.</text>'
    "</svg>"
)

_VAR = re.compile(r"var\(--rb-([a-z-]+)\)")

_CSS_STRING = re.compile(r'("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')')
_CSS_PUNCT = re.compile(r"(?:(?<!\s)\s++)?([;,{}>])\s*+")
_CSS_COLON = re.compile(r":\s*")
_CSS_SPACE = re.compile(r"\s+")
_CSS_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def squeeze_css(css: str) -> str:
    """Drop comments and whitespace a browser cannot use from an inlined stylesheet.

    The templates keep their spacing and comments for the people editing
    them; the served copy rides in every page head, so comments and space
    around ``:;,{}>`` and the last declaration's semicolon are paid per
    page. Quoted strings pass through untouched (a font name carries its
    spaces, and a ``/*`` inside one is content, not a comment), and the
    space before a colon is kept: ``div :hover`` targets a hovered
    descendant, ``div:hover`` the div itself, so only the space after a
    colon may go. Remaining runs collapse to one space, which keeps
    descendant combinators (``header nav``) and value separators
    (``padding: .5rem 1rem``) intact.
    """
    squeezed: list[str] = []
    for index, part in enumerate(_CSS_STRING.split(css)):
        # Odd indexes are the captured strings _CSS_STRING.split kept.
        if index % 2:
            squeezed.append(part)
            continue
        # Collapse leftover runs here, segment by segment: a final whole-string
        # pass would rewrite spaces inside quoted strings ("tab\there" became
        # "tab here"), and the docstring above promises they pass untouched.
        # Comments go first: stripping one after the punctuation pass leaves
        # the spaces that surrounded it collapsed to one, but never re-eaten
        # by that pass ("} /* note */ .b" kept a dead space the second squeeze
        # would drop), so the served copy was not even a fixed point.
        squeezed.append(
            _CSS_SPACE.sub(
                " ",
                _CSS_COLON.sub(":", _CSS_PUNCT.sub(r"\1", _CSS_COMMENT.sub("", part))).replace(
                    ";}", "}"
                ),
            )
        )
    return "".join(squeezed).strip()


def inline(css: str) -> str:
    """Resolve every ``var(--rb-<name>)`` in *css* to its token value."""
    return _VAR.sub(lambda m: TOKENS[m[1]], css)
