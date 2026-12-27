"""Contrast and separation invariants for :mod:`rebrew.theme`.

The token set is the only place the HTML surfaces choose a colour, so these
gates are what keep a palette change from trading accessibility for identity.
"""

import itertools
import math
import re
from pathlib import Path
from typing import NamedTuple
lazy from collections.abc import Mapping

from rebrew.status_style import STATUS_COLORS, STATUS_HEX
from rebrew.theme import DARK, LIGHT, TERMINAL, TOKENS, TOKENS_DARK, paint

#: WCAG 2.2 contrast floors: 1.4.3 for text, 1.4.11 for a boundary or state
#: indicator that carries meaning without words.
TEXT_FLOOR = 4.5
NONTEXT_FLOOR = 3.0

#: Text colours against every surface they are painted on, including the
#: ``hover``/``pressed`` surfaces under the pointer, not only the two resting
#: backgrounds.
_TEXT_ROLES = {
    "ink": ("surface", "sunken", "hover", "pressed"),
    # Card labels, hint lines and pager links also sit on hover/pressed: a
    # status card repaints under the pointer with its label.
    "muted": ("surface", "sunken", "hover", "pressed"),
    "faint": ("surface", "sunken", "hover", "pressed"),
    "accent": ("surface", "sunken", "hover", "pressed"),
    "on-band": ("band",),
    "nav": ("band",),
    "note-ink": ("note-bg",),
}

#: Borders and the focus ring, which 1.4.11 holds to the non-text floor.
#: ``accent-soft`` is the report's focus outline on the dark header, where the
#: accent has no contrast left.
_NONTEXT_ROLES = {
    "line": ("surface", "sunken", "hover", "pressed"),
    "line-hi": ("surface", "sunken"),
    "accent": ("surface", "sunken"),
    "accent-soft": ("band",),
}

#: The chrome tokens a page paints with, per color scheme.
_SCHEMES = {"light": dict(TOKENS), "dark": {**TOKENS, **TOKENS_DARK}}


class _Pair(NamedTuple):
    role: str
    on: str
    foreground: str
    background: str


def _channel(value: int) -> float:
    c = value / 255
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _luminance(hex_color: str) -> float:
    """WCAG relative luminance of a ``#rgb`` / ``#rrggbb`` literal."""
    digits = hex_color.lstrip("#")
    if len(digits) == 3:
        digits = "".join(d * 2 for d in digits)
    r, g, b = (int(digits[i : i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def _contrast(foreground: str, background: str) -> float:
    hi, lo = sorted((_luminance(foreground), _luminance(background)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _pairs(roles: Mapping[str, tuple[str, ...]]) -> list[_Pair]:
    return [
        _Pair(f"{scheme} {role}", on, tokens[role], tokens[on])
        for scheme, tokens in _SCHEMES.items()
        for role, backgrounds in roles.items()
        for on in backgrounds
    ]


class TestTokenContrast:
    """Every painted pair clears the WCAG floor for the role it carries."""

    def test_text_pairs_clear_the_text_floor(self) -> None:
        for pair in _pairs(_TEXT_ROLES):
            ratio = _contrast(pair.foreground, pair.background)
            assert ratio >= TEXT_FLOOR, (
                f"{pair.role} on {pair.on} ({pair.foreground} / {pair.background})"
                f" is {ratio:.2f}:1, under {TEXT_FLOOR}:1"
            )

    def test_busy_veil_clears_the_text_floor_for_white_loading_text(self) -> None:
        """White loading text sits on the veil composite (WCAG 1.4.3).

        The veil is translucent ink over the table-scroll ground; the
        lightest ground beneath it is ``surface`` white, so the composite
        there is the worst case. At the old .55 alpha that pair measured
        3.7:1.
        """
        match = re.fullmatch(r"rgba\((\d+),(\d+),(\d+),([\d.]+)\)", TOKENS["veil"])
        assert match is not None, TOKENS["veil"]
        veil = tuple(int(match[i]) for i in (1, 2, 3))
        # Exact decimal compositing: binary float made 42*.65+247*.35 read
        # 113.74999999999999 (exact 113.75); a .5 channel then banker's-rounds
        # the wrong way (round(2.5)==2), flattering the contrast ratio.
        from decimal import ROUND_HALF_UP, Decimal

        alpha = Decimal(match[4])
        grounds = [
            tokens[role]
            for tokens in _SCHEMES.values()
            for role in ("surface", "sunken", "hover", "pressed")
        ]
        for ground in grounds:
            digits = ground.lstrip("#")
            if len(digits) == 3:
                digits = "".join(d * 2 for d in digits)
            behind = tuple(int(digits[i : i + 2], 16) for i in (0, 2, 4))
            composite = tuple(
                int(
                    (Decimal(f) * alpha + Decimal(b) * (1 - alpha)).quantize(
                        Decimal(1), rounding=ROUND_HALF_UP
                    )
                )
                for f, b in zip(veil, behind, strict=True)
            )
            lum = (
                0.2126 * _channel(composite[0])
                + 0.7152 * _channel(composite[1])
                + 0.0722 * _channel(composite[2])
            )
            ratio = 1.05 / (lum + 0.05)
            assert ratio >= TEXT_FLOOR, f"white on veil over {ground} is {ratio:.2f}:1"

    def test_border_and_focus_pairs_clear_the_nontext_floor(self) -> None:
        for pair in _pairs(_NONTEXT_ROLES):
            ratio = _contrast(pair.foreground, pair.background)
            assert ratio >= NONTEXT_FLOOR, (
                f"{pair.role} on {pair.on} ({pair.foreground} / {pair.background})"
                f" is {ratio:.2f}:1, under {NONTEXT_FLOOR}:1"
            )


class TestTypeTokens:
    """Body prose and addresses must not share one face by accident."""

    def test_sans_token_names_a_sans_stack(self) -> None:
        sans = TOKENS["sans"]
        assert sans.endswith("sans-serif"), sans
        assert "ui-monospace" not in sans and "monospace" not in sans.replace("sans-serif", ""), (
            sans
        )

    def test_mono_token_names_a_mono_stack(self) -> None:
        mono = TOKENS["mono"]
        assert "ui-monospace" in mono and mono.endswith("monospace"), mono
        assert TOKENS["sans"] != mono

    def test_display_token_rides_the_mono_stack(self) -> None:
        """Title bands and headings speak in the mark's face, not the OS sans.

        The ``0x`` chip already set the band's voice in mono; a sans heading
        under it read as a framework default wearing a badge.  Display is
        its own token so body sans and table mono stay put if it ever moves.
        """
        display = TOKENS["display"]
        assert "ui-monospace" in display and display.endswith("monospace"), display
        assert display != TOKENS["sans"]

    def test_neutral_ladder_lives_in_theme_tokens(self) -> None:
        """SKIP/UNKNOWN marks are palette roles, not literals in a consumer.

        The ladder (stub, skip, unknown) is one grey family owned by
        ``theme``; ``status_style`` reads it through ``LIGHT``/``TERMINAL``
        like every other mark, so a retune lands in one file.
        """
        assert STATUS_HEX["SKIP"] == LIGHT["skip"]
        assert STATUS_HEX["UNKNOWN"] == LIGHT["unknown"]
        dashes = {c.lstrip("#") for c in (LIGHT["stub"], LIGHT["skip"], LIGHT["unknown"])}
        assert len(dashes) == 3, dashes
        from rich.style import Style

        unknown = Style.parse(STATUS_COLORS["UNKNOWN"])
        assert unknown.color is not None
        assert unknown.color.get_truecolor().hex == TERMINAL["unknown"]

    def test_squeeze_css_drops_dead_space_only(self) -> None:
        """The served stylesheets squeeze, without changing what they select.

        Space after a colon, around ``;,{}>`` and before ``}`` is dead weight
        paid in every page head. Space before a colon is not: ``div :hover``
        targets a hovered descendant. Quoted font names keep their spaces,
        and descendant combinators keep the one space they need.
        """
        from rebrew.theme import squeeze_css

        assert squeeze_css("div :hover { color: red; }") == "div :hover{color:red}"
        assert (
            squeeze_css('header nav { font-family: "Segoe UI", sans-serif; }')
            == 'header nav{font-family:"Segoe UI",sans-serif}'
        )
        assert squeeze_css("a > b { padding: .5rem 1rem; }") == "a>b{padding:.5rem 1rem}"
        # Comments never reach the browser; a marker inside a quoted string
        # is content, not a comment, and passes through untouched.
        assert squeeze_css("a { /* note */ color: red; }") == "a{color:red}"
        assert squeeze_css("a{x:1} /* note */ .b{y:2}") == "a{x:1}.b{y:2}"
        assert squeeze_css('a { content: "/* kept */"; }') == 'a{content:"/* kept */"}'


class TestSocialCard:
    def test_is_a_complete_card_painted_from_chrome_tokens(self) -> None:
        """No blank or auto-generated preview: the tokens paint the card."""
        from rebrew.theme import SOCIAL_SVG

        for token in ("band", "on-band", "nav"):
            assert TOKENS[token] in SOCIAL_SVG
        assert 'width="1200" height="630"' in SOCIAL_SVG
        assert ">Rebrew coverage</text>" in SOCIAL_SVG
        # Standalone file opened directly: role+name so AT announces it (1.1.1).
        assert 'role="img" aria-label="Rebrew coverage"' in SOCIAL_SVG

    def test_key_draws_each_state_as_the_maps_do(self) -> None:
        """The card's cells keep the order, color and shape of the maps."""
        from rebrew.status_style import CELL_SHAPES, DISPLAY_STATUSES
        from rebrew.theme import _CARD_KEY, CELL_DARK, SOCIAL_SVG

        assert tuple(state for state, _, _ in _CARD_KEY) == DISPLAY_STATUSES
        cells = re.findall(
            r'<rect width="30" height="30" fill="(#\w+)"/>(<rect [^>]*>)?<text [^>]*>(\w+)<',
            SOCIAL_SVG,
        )
        assert [state for _, _, state in cells] == list(DISPLAY_STATUSES)
        for (state, role, shape), (fill, hole, _) in zip(_CARD_KEY, cells, strict=True):
            assert shape == CELL_SHAPES.get(state, "")
            assert fill == CELL_DARK[role]
            assert bool(hole) == bool(shape), state


class TestFavicon:
    """The mark is a standalone SVG document both surfaces serve as a file."""

    def test_is_a_complete_svg_document_using_the_band_token(self) -> None:
        from rebrew.theme import FAVICON_SVG

        assert FAVICON_SVG.startswith("<svg ") and FAVICON_SVG.endswith("</svg>")
        assert 'role="img" aria-label="Rebrew espresso machine with 0x cup"' in FAVICON_SVG
        assert f'fill="{TOKENS["band"]}"' in FAVICON_SVG
        mark = (Path(__file__).parents[1] / "assets/mark.svg").read_text(encoding="utf-8")
        assert "".join(mark.splitlines()[1:-1]) in FAVICON_SVG
        # The chip takes the shared 2px radius token, not a one-off corner.
        assert f'rx="{TOKENS["radius"][:-2]}"' in FAVICON_SVG


class TestSurfaceTokenDrift:
    """No visual surface re-literals a chrome colour the tokens already own."""

    def test_dashboard_shell_carries_no_hex_literal(self) -> None:
        """Browser chrome and the title band cannot drift on a retune.

        The dashboard ``theme-color`` was the one hex literal in the HTML
        surfaces: retuning the band moved the band and the favicon chip but
        left the tab painted in the old brown. The shell now resolves
        ``__THEME_COLOR__`` from ``TOKENS["band"]`` like the report head, so
        the source carries no colour literal at all — mirroring the report
        templates, which likewise name only tokens.
        """
        from pathlib import Path

        import rebrew.coverage.dashboard_assets as assets

        source = Path(assets.__file__).read_text(encoding="utf-8")
        assert not re.findall(r"#[0-9a-fA-F]{3,8}\b", source), (
            "dashboard_assets hex literal: paint from rebrew.theme TOKENS"
        )
        assert "__THEME_COLOR__" in source
        assert f'<meta name="theme-color" content="{TOKENS["band"]}">' in assets.INDEX_HTML
        assert "__THEME_COLOR__" not in assets.INDEX_HTML

    def test_lazy_views_text_rides_the_muted_token(self) -> None:
        """The labels the lazy chunk styles take their color from the token set."""
        import rebrew.coverage.dashboard_assets as assets

        assert "__MUTED_COLOR__" not in assets.VIEWS_JS_WIRE
        assert paint("muted") in assets.VIEWS_JS_WIRE
        views_source = (
            Path(assets.__file__).with_name("dashboard_views.mjs").read_text(encoding="utf-8")
        )
        assert "__MUTED_COLOR__" in views_source
        assert not re.search(r"#[0-9a-fA-F]{6}\b", views_source)


class TestTokenSeparation:
    """The token set is disjoint from the status vocabulary, and ordered."""

    def test_no_chrome_colour_is_a_status_colour(self) -> None:
        """Chrome must not paint a verdict.

        A border, link or focus ring in a status hue reads as that status on a
        row it has nothing to do with. DISPATCH is excluded because it is
        *defined* as the ink token: a jump table is structure, not a verdict.
        """
        for tokens, palette in ((_SCHEMES["light"], LIGHT), (_SCHEMES["dark"], DARK)):
            collisions = {
                role: value for role, value in tokens.items() if value in palette.values()
            }
            assert not collisions, f"chrome reuses a status colour: {collisions}"

    def test_no_chrome_colour_is_green(self) -> None:
        """Green says that a function matches, so a link or a rule never has it."""
        for tokens in _SCHEMES.values():
            for role, value in tokens.items():
                if not re.fullmatch(r"#(?:[0-9a-f]{3}){1,2}", value):
                    continue
                digits = value[1:] if len(value) == 7 else "".join(c * 2 for c in value[1:])
                red, green, blue = (int(digits[i : i + 2], 16) for i in (0, 2, 4))
                assert green <= max(red, blue), f"{role} {value} is green"

    def test_on_band_roles_take_the_documented_brand_colours(self) -> None:
        """Roles painted only on ``band`` follow ``assets/README.md``.

        ``accent-soft`` (dark-band focus) is brand brass, so the espresso
        band reads as the shipped identity rather than a tint of the link
        blue. Resting accent stays blue: copper dark enough for 4.5:1 sits
        ~23 deltaE from WARN/FAIL (gate: 50).
        """
        assert TOKENS["accent-soft"] == "#ffc15b"  # brass
        assert TOKENS["accent-soft"] != TOKENS["accent"]
        assert _contrast(TOKENS["accent-soft"], TOKENS["band"]) >= TEXT_FLOOR

    def test_hover_states_step_further_from_the_surface(self) -> None:
        """A hover reads as the same role, one step louder."""
        for name, tokens in _SCHEMES.items():
            for role, hover in (("line", "line-hi"),):
                assert _contrast(tokens[hover], tokens["surface"]) > _contrast(
                    tokens[role], tokens["surface"]
                ), f"{hover} is not louder than {role} in {name}"


class TestRootHelpTokens:
    """Fast root help names no stock Rich color."""

    def test_fast_root_help_names_no_stock_color(self) -> None:
        source = Path(__file__).resolve().parents[1].joinpath("src/rebrew/app/main.py").read_text()
        for stock in ("bold cyan", "bold green", "bold magenta", "bold red", "bold yellow"):
            assert stock not in source

    def test_both_console_factories_carry_the_token_theme(self) -> None:
        """Stdout consoles must not render stock Rich names.

        ``make_stdout_console`` builds a fresh console per call, and the
        shared stderr console can print before ``rebrew.cli`` loads. Both
        factories therefore theme at construction with ``RICH_STYLES``
        (espresso ink/brass scale in ``TERMINAL``), never at one call site.
        """
        from rebrew.theme import RICH_STYLES
        from rebrew.utils import console, make_stdout_console

        for factory in (console, make_stdout_console()):
            for name in ("bold green", "bold cyan", "bold magenta", "bold yellow", "bold red"):
                assert str(factory.get_style(name)) == RICH_STYLES[name]

    def test_warning_takes_the_warn_role(self) -> None:
        """The brand's warning color reads on black and on white; a terminal's yellow may not."""
        from rebrew.utils import console

        for name in ("yellow", "bold yellow", "yellow bold"):
            color = console.get_style(name).color
            assert color is not None and color.name == TERMINAL["warn"]

    def test_yellow_never_colors_a_sentence(self) -> None:
        """The warning color marks a label of a few words, and the text keeps the default color."""
        source_root = Path(__file__).resolve().parents[1] / "src" / "rebrew"
        spans = re.compile(r"\[(?:bold )?yellow(?: bold)?\]([^\[]*)\[/")
        long = [
            f"{path.relative_to(source_root)}: {text}"
            for path in sorted(source_root.rglob("*.py"))
            for text in spans.findall(path.read_text(encoding="utf-8"))
            if len(re.sub(r"\{[^}]*\}", "", text).split()) > 5
        ]
        assert not long


class TestTokenCoverage:
    """Every colour a surface can paint is held to a floor by the tables above."""

    def test_every_hex_token_is_covered_by_a_role_table(self) -> None:
        """A new colour cannot ship unpinned.

        The role tables enumerate painted pairs by hand, so a token added
        without one is a colour the gate has never measured — the failure mode
        the tables exist to prevent.  A token is covered when it is painted as
        a foreground (a key) or as a background something is painted on.
        ``ring`` and ``veil`` are alpha composites rather than colours: the
        halo behind an active card, and the veil under a loading message, each
        paired with a border or an ink that carries the state on its own.
        """
        foregrounds = set(_TEXT_ROLES) | set(_NONTEXT_ROLES)
        backgrounds = {
            on for ons in (*_TEXT_ROLES.values(), *_NONTEXT_ROLES.values()) for on in ons
        }
        unpinned = {
            name
            for name, value in TOKENS.items()
            if re.fullmatch(r"#[0-9a-fA-F]{3,8}", value)
            and name not in foregrounds
            and name not in backgrounds
        }
        assert not unpinned, f"colour tokens with no contrast floor: {sorted(unpinned)}"


#: The neutral ladder, darkest first (a stub is written down, an unknown is
#: not). Steps apart, not hue-distinct, so the separation gate skips them.
_STATUS_LADDER = ("STUB", "SKIP", "UNKNOWN")

#: CIE76 distance under which two loud marks read as the same swatch. The
#: brand's EXACT and PROVEN words are the closest pair (15.6): both are
#: verified, and a status is always printed as its word.
STATUS_SEPARATION_FLOOR = 15.0

#: Minimum distance from the accent (reserved for links and focus rings).
#: Before the retune RELOC was a sky blue 35 away: indistinguishable to a reader.
STATUS_ACCENT_FLOOR = 50.0


def _lab(hex_color: str) -> tuple[float, float, float]:
    """CIE L*a*b* of a ``#rgb`` / ``#rrggbb`` literal."""
    digits = hex_color.lstrip("#")
    if len(digits) == 3:
        digits = "".join(d * 2 for d in digits)
    r, g, b = (_channel(int(digits[i : i + 2], 16)) for i in (0, 2, 4))
    x = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047
    y = 0.2126 * r + 0.7152 * g + 0.0722 * b
    z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883

    def f(t: float) -> float:
        return t ** (1 / 3) if t > 216 / 24389 else (841 / 108) * t + 4 / 29

    fx, fy, fz = f(x), f(y), f(z)
    return (116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz))


def _delta_e(left: str, right: str) -> float:
    squares = [(a - b) ** 2 for a, b in zip(_lab(left), _lab(right), strict=True)]
    return math.sqrt(sum(squares))


class TestStatusMarks:
    """The status vocabulary is painted as body text and as a graph fill."""

    def test_terminal_inks_clear_black_and_white_grounds(self) -> None:
        for role, color in TERMINAL.items():
            for ground in ("#000000", "#ffffff"):
                assert _contrast(color, ground) >= TEXT_FLOOR, (role, ground)

    def test_verdict_roles_use_the_shared_brand_palette(self) -> None:
        from rich.style import Style

        roles = {
            "EXACT": "exact",
            "RELOC": "reloc",
            "PROVEN": "proven",
            "LIBRARY": "library",
            "NEAR_MATCHING": "near",
            "STUB": "stub",
            "SIZE_MISMATCH": "fail",
            "COMPILE_ERROR": "fail",
        }
        for status, role in roles.items():
            assert STATUS_HEX[status] == LIGHT[role]
            color = Style.parse(STATUS_COLORS[status]).color
            assert color is not None
            assert color.get_truecolor().hex == TERMINAL[role]
        assert "LIVE" not in STATUS_HEX

    def test_the_palette_is_the_brand_word_palette(self) -> None:
        """The verdict words of the Relumea brand, light and dark.

        A copy, because this repository ships alone: change it with the brand.
        """
        brand = {
            "exact": ("#0c7040", "#4cc98b"),
            "reloc": ("#00686e", "#33b6c4"),
            "proven": ("#265937", "#8ae1af"),
            "library": ("#7a3b4f", "#d492a8"),
            "thunk": ("#8a4a2b", "#d99a70"),
            "near": ("#445b99", "#a8b8ed"),
            "stub": ("#5f6673", "#a4a4ac"),
            "live": ("#0b5c8a", "#6cb4e4"),
            "fail": ("#a32318", "#f08a80"),
            "warn": ("#8a5a00", "#e3b65c"),
        }
        assert {role: (LIGHT[role], DARK[role]) for role in brand} == brand

    def test_marks_clear_the_text_floor_on_every_painted_surface(self) -> None:
        """A mark is body text in the report table and the dashboard cards.

        ``hover`` and ``pressed`` count: a report row and a dashboard status
        card both repaint on them, and a card held down under a held key is
        reachable by keyboard alone.  A mark held only against the two
        resting surfaces lost the floor the moment the row was touched
        (NEAR_MATCHING at 4.36:1 on ``pressed``, UNKNOWN at 4.28:1).
        """
        for scheme, palette in (("light", LIGHT), ("dark", DARK)):
            for name, color in palette.items():
                for role in ("surface", "sunken", "hover", "pressed"):
                    ground = _SCHEMES[scheme][role]
                    ratio = _contrast(color, ground)
                    assert ratio >= TEXT_FLOOR, (
                        f"{scheme} {name} on {role} ({color} / {ground}) is {ratio:.2f}:1"
                    )

    def test_white_on_a_fill_clears_the_text_floor(self) -> None:
        """The call graph writes its label in white on the mark."""
        for name, color in STATUS_HEX.items():
            ratio = _contrast(TOKENS["surface"], color)
            assert ratio >= TEXT_FLOOR, (
                f"{name} as a fill ({color}) carries white text at {ratio:.2f}:1"
            )

    def test_loud_marks_are_not_the_same_swatch(self) -> None:
        """Two verdicts that read alike are one verdict on a colour-blind read.

        Compared per distinct colour, not per status: the six machine verdicts
        share the error red on purpose, and the stylesheets group them.
        """
        loud = ("exact", "reloc", "proven", "library", "near", "fail")
        for palette in (LIGHT, DARK):
            for left, right in itertools.combinations(loud, 2):
                distance = _delta_e(palette[left], palette[right])
                assert distance >= STATUS_SEPARATION_FLOOR, (
                    f"{left} and {right} sit {distance:.1f} deltaE apart"
                )

    def test_no_mark_lands_in_the_accent_hue(self) -> None:
        """A verdict in the link blue reads as something to click."""
        for name, color in STATUS_HEX.items():
            if name == "NEAR_MATCHING":
                assert color == LIGHT["near"]
                continue  # Approved steel blue; links retain an underline.
            distance = _delta_e(color, TOKENS["accent"])
            assert distance >= STATUS_ACCENT_FLOOR, (
                f"{name} ({color}) is {distance:.1f} deltaE from the accent"
            )

    def test_the_neutral_marks_are_an_ordered_ladder(self) -> None:
        """STUB, SKIP and UNKNOWN are steps of one grey, not three greys."""
        for darker, lighter in itertools.pairwise(_STATUS_LADDER):
            assert _luminance(STATUS_HEX[darker]) < _luminance(STATUS_HEX[lighter]), (
                f"{darker} ({STATUS_HEX[darker]}) is not darker than "
                f"{lighter} ({STATUS_HEX[lighter]})"
            )
            assert _luminance(TERMINAL[darker.lower()]) < _luminance(TERMINAL[lighter.lower()])
            # On a dark ground the ladder fades the other way.
            assert _luminance(DARK[darker.lower()]) > _luminance(DARK[lighter.lower()])

    def test_every_palette_names_the_same_roles(self) -> None:
        """A role painted on one surface has its mark on the others."""
        assert LIGHT.keys() == DARK.keys() == TERMINAL.keys()

    def test_a_role_is_painted_for_both_color_schemes(self) -> None:
        from rebrew.status_style import status_text_css
        from rebrew.theme import inline, paint

        assert paint("ink") == f"light-dark({TOKENS['ink']},{TOKENS_DARK['ink']})"
        assert paint("band") == TOKENS["band"]
        assert inline("a{color:var(--rb-ink)}") == f"a{{color:{paint('ink')}}}"
        assert set(TOKENS_DARK) <= set(TOKENS)
        assert f".s-EXACT {{ color: light-dark({LIGHT['exact']},{DARK['exact']});" in (
            status_text_css()
        )

    def test_the_ladder_marks_are_neutral_not_hued(self) -> None:
        """Inactive rows follow the approved neutral gray family."""
        for name in _STATUS_LADDER:
            digits = STATUS_HEX[name].lstrip("#")
            r, g, b = (int(digits[i : i + 2], 16) for i in (0, 2, 4))
            assert max(r, g, b) - min(r, g, b) <= 22, (name, STATUS_HEX[name])


def test_terminal_status_styles_are_bold() -> None:
    """Monochrome/colour-blind second channel: every verdict is bold (1.4.1)."""
    from rich.style import Style

    for status, style in STATUS_COLORS.items():
        assert Style.parse(style).bold, (status, style)


def test_terminal_status_styles_clear_both_grounds() -> None:
    from rich.style import Style

    for status, style in STATUS_COLORS.items():
        color = Style.parse(style).color
        assert color is not None, status
        hex_color = color.get_truecolor().hex
        for ground in (chr(35) + "000000", chr(35) + "ffffff"):
            assert _contrast(hex_color, ground) >= TEXT_FLOOR, (status, hex_color, ground)
