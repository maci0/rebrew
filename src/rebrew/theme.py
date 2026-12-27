"""Chrome design tokens shared by the HTML surfaces (report pages, dashboard)
and the exported call graph.

Plain tool chrome: a sans body stack with mono for addresses, one
link/focus blue (kept >50 deltaE from every status mark, so a copper
link cannot read as WARN/FAIL), brass/mint only where a role paints on
the espresso ``band``, one 2px radius. Deliberately not a component-library
palette, and small on purpose: these surfaces are read for addresses and
bytes, so nothing here competes with the data. A role named here renders
the same way on every surface that uses it, so the report, dashboard and
call graph read as one tool. Display sizes step at 1.5625 above the 16px
body step (25 / 18.75 / 15px): headings sit a step above card
values, and name cells carry body size, so no level reads as a framework
default. ``on-band`` on ``band`` is the title band both HTML surfaces open
with (the report's ``header``, the dashboard's heading, same padding); it is
espresso in both color schemes.

Both HTML surfaces follow the reader's color scheme: ``TOKENS_DARK`` holds
the dark value of each role that changes, and :func:`paint` writes the pair
as ``light-dark(light, dark)``. Print keeps the light half. The figures and
graphs that leave Rebrew as files (Mermaid, DOT) stay light.

Status marks follow the Relumea brand palette in ``LIGHT`` and ``DARK``
(terminal roles: ``TERMINAL``); related green shades retain explicit status labels,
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
        # The title band and what is painted on it: the same in both schemes.
        "band": "#251814",
        "on-band": "#fff",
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
        # On-``band`` focus only: documented brand brass (assets/README.md),
        # not a tint of the link blue, so the dark band speaks espresso.
        "accent-soft": "#ffc15b",
        # mark: documented brand mint (assets/README.md) on ``band``.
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
        # Negative track on display sizes, 1.5 body leading for address-dense tables.
        "track-display": "-0.02em",
        "leading-body": "1.5",
        # shape
        "radius": "2px",
    }
)

#: Dark value of each chrome role that changes with the reader's color scheme.
#: A role without an entry (the title band, type, shape) is the same in both.
TOKENS_DARK = MappingProxyType(
    {
        "ink": "#f3ece2",
        "muted": "#cfc4b8",
        "faint": "#b3a79b",
        "note-ink": "#ffb38a",
        "surface": "#1f1613",
        "sunken": "#17100d",
        "hover": "#29201b",
        "pressed": "#332821",
        "note-bg": "#3a2015",
        "line": "#8a7b70",
        "line-hi": "#c9bdb1",
        "accent": "#7db4ff",
    }
)

#: Status palette (Relumea brand): ``LIGHT`` and ``DARK`` are the web word tokens
#: of the two color schemes; ``TERMINAL`` balances black/white grounds. Keep
#: verdicts, origin, activity, warnings semantically separate. SIZE_MISMATCH
#: shares ``fail`` with the machine errors, as the brand sets it.
LIGHT = MappingProxyType(
    {
        "exact": "#0c7040",
        "reloc": "#00686e",
        "proven": "#265937",
        "library": "#7a3b4f",
        "thunk": "#8a4a2b",
        "near": "#445b99",
        "warn": "#8a5a00",
        "stub": "#5f6673",
        # Neutral ladder tail: parked, then unset. Steps of one grey family,
        # lighter than ``stub`` in order (tests/test_theme ladder gate).
        "skip": "#616873",
        "unknown": "#636a73",
        "live": "#0b5c8a",
        "fail": "#a32318",
    }
)

DARK = MappingProxyType(
    {
        "exact": "#4cc98b",
        "reloc": "#33b6c4",
        "proven": "#8ae1af",
        "library": "#d492a8",
        "thunk": "#d99a70",
        "near": "#a8b8ed",
        "warn": "#e3b65c",
        # The ladder steps toward the ground here too, so it runs darker.
        "stub": "#a4a4ac",
        "skip": "#9c9ca5",
        "unknown": "#95959e",
        "live": "#6cb4e4",
        "fail": "#f08a80",
    }
)

TERMINAL = MappingProxyType(
    {
        "exact": "#1e864f",
        "reloc": "#02828b",
        "proven": "#547f67",
        "library": "#af5a75",
        "thunk": "#b15f37",
        "near": "#6173ac",
        "stub": "#717581",
        "skip": "#71767f",
        "unknown": "#74767a",
        "live": "#397ba8",
        "fail": "#bf544c",
        "warn": "#9a6d20",
    }
)

#: Flat fills of the same verdicts for map blocks and bar segments (the brand's
#: ``cell`` tokens, light and dark). Words use ``LIGHT``/``DARK``.
CELL = MappingProxyType(
    {
        "exact": "#187a42",
        "reloc": "#258b93",
        "proven": "#2f5f41",
        "library": "#9e5f75",
        "thunk": "#a8734e",
        "near": "#6f7fa7",
        "stub": "#7b7f87",
        "fail": "#ae6e68",
    }
)
CELL_DARK = MappingProxyType(
    {
        "exact": "#2fa566",
        "reloc": "#3f9299",
        "proven": "#a3d9b6",
        "library": "#b87a90",
        "thunk": "#c99a7a",
        "near": "#7486b1",
        "stub": "#86868f",
        "fail": "#ba746a",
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

#: The espresso mark on its chip, 16x16, for the tab icon, the share card and the
#: figures. Keep the paths in sync with assets/mark.svg (checked by test_theme).
MARK = (
    f'<rect width="16" height="16" rx="{TOKENS["radius"][:-2]}" fill="{TOKENS["band"]}"/>'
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
    f"{MARK}</svg>"
)

#: State, role in ``CELL_DARK`` and cell shape (``status_style.CELL_SHAPES``) on the card.
_CARD_KEY = (
    ("EXACT", "exact", ""),
    ("RELOC", "reloc", "ring"),
    ("PROVEN", "proven", "bars"),
    ("NEAR_MATCHING", "near", ""),
    ("STUB", "stub", ""),
)


def _card_key() -> str:
    """The states with their cells, spread from margin to margin."""
    # A label is 0.6em per letter in the monospace faces a crawler has.
    size, cell, pad = 28, 30, 14
    widths = [cell + pad + round(len(state) * size * 0.6) for state, _, _ in _CARD_KEY]
    gap = (1008 - sum(widths)) / (len(widths) - 1)
    parts: list[str] = []
    x = 96.0
    for (state, role, shape), width in zip(_CARD_KEY, widths, strict=True):
        hole = {
            "ring": 'x="8" y="8" width="14" height="14"',
            "bars": 'y="11" width="30" height="8"',
        }.get(shape)
        parts.append(
            f'<g transform="translate({round(x)} 504)">'
            f'<rect width="{cell}" height="{cell}" fill="{CELL_DARK[role]}"/>'
            + (f'<rect {hole} fill="{TOKENS["band"]}"/>' if hole else "")
            + f'<text x="{cell + pad}" y="25">{state}</text></g>'
        )
        x += width + gap
    return (
        f'<g font-family="monospace" font-size="{size}" fill="{TOKENS["nav"]}">{"".join(parts)}</g>'
    )


#: The share card: the mark, the name and the states with their cells, painted by
#: the shared tokens. Both surfaces serve the file (the dashboard at ``/og.svg``, the
#: report as ``og.svg`` beside the pages) but neither head carries an ``og:image``
#: meta naming it, so no crawler fetches it unprompted and the cold flight
#: pays no bytes for a preview. ``font-family="monospace"`` keeps the card
#: legible on a crawler with no ``JetBrains Mono`` installed.
SOCIAL_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" xml:lang="en" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Rebrew coverage">'
    "<title>Rebrew coverage</title>"
    f"<desc>States: {', '.join(state for state, _, _ in _CARD_KEY)}.</desc>"
    f'<rect width="1200" height="630" fill="{TOKENS["band"]}"/>'
    # The drawing starts 2 units right of and 1 unit below its chip's corner.
    f'<g transform="translate(68 82) scale(14)">{MARK}</g>'
    f'<text x="88" y="430" font-family="monospace" font-size="117" font-weight="bold"'
    f' letter-spacing="-0.02em" fill="{TOKENS["on-band"]}">Rebrew coverage</text>'
    f"{_card_key()}</svg>"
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


def scheme(light: str, dark: str) -> str:
    """CSS color that is *light* or *dark* with the reader's color scheme."""
    return light if light == dark else f"light-dark({light},{dark})"


def paint(name: str) -> str:
    """CSS value of token *name* in both color schemes."""
    return scheme(TOKENS[name], TOKENS_DARK.get(name, TOKENS[name]))


def inline(css: str) -> str:
    """Resolve every ``var(--rb-<name>)`` in *css* to its token value."""
    return _VAR.sub(lambda m: paint(m[1]), css)
