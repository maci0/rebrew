"""Property-based fuzz tests for the verify cache's CFLAGS comparison.

``cflags_equivalent`` compares current project or library flags with flags
from ``.rebrew/verify_cache.toml`` or the target-scoped cache. The comparison
must handle unbalanced quotes without propagating a ``shlex`` error. It is
symmetric, reflexive for tokenizable strings, and sensitive to differences
in the flag tokens.
"""

from __future__ import annotations

import shlex

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from rebrew.utils import toml_safe
from rebrew.verify.hash import cflags_equivalent, defines_fingerprint

#: A CFLAGS string with an arbitrary tail: the tail is what decides whether
#: shlex can tokenize the whole string (quotes, controls, truncation).
_cflags = st.text(alphabet=st.characters(min_codepoint=1, max_codepoint=0x7F), max_size=24).map(
    lambda tail: f"/O2 /Gd{tail}"
)


def _tokenizes(text: str) -> bool:
    try:
        shlex.split(text)
    except ValueError:
        return False
    return True


class TestCflagsEquivalent:
    def test_never_raises_and_is_reflexive(self) -> None:
        @given(stored=_cflags, current=_cflags)
        @settings(max_examples=300)
        def check(stored: str, current: str) -> None:  # type: ignore[misc]
            result = cflags_equivalent(stored, current)
            assert isinstance(result, bool)
            assume(_tokenizes(stored) and _tokenizes(current))
            assert cflags_equivalent(stored, stored)
            assert result == cflags_equivalent(current, stored)

        check()

    def test_empty_side_is_never_equivalent(self) -> None:
        @given(text=_cflags, side=st.sampled_from(["stored", "current"]))
        @settings(max_examples=200)
        def check(text: str, side: str) -> None:  # type: ignore[misc]
            pair = ("", text) if side == "stored" else (text, "")
            assert not cflags_equivalent(*pair)

        check()

    def test_unterminated_quote_is_a_cache_miss(self) -> None:
        @given(broken=st.sampled_from(['"', "'", '/O2 "x', "/O2 'x", '"']))
        @settings(max_examples=50)
        def check(broken: str) -> None:  # type: ignore[misc]
            assume(not _tokenizes(broken))
            assert not cflags_equivalent(broken, "/O2")
            assert not cflags_equivalent("/O2", broken)

        check()

    def test_only_identical_token_lists_are_equivalent(self) -> None:
        # cl's option switches interact (/Ox /Os is not /Os), so no reorder
        # or repeat is assumed harmless: only the same token list matches.
        @given(
            left=st.lists(st.sampled_from(["/O2", "/Gd", "/Ot"]), min_size=1, max_size=3),
            right=st.lists(st.sampled_from(["/O2", "/Gd", "/Ot"]), min_size=1, max_size=3),
        )
        @settings(max_examples=200)
        def check(left: list[str], right: list[str]) -> None:  # type: ignore[misc]
            assert cflags_equivalent(" ".join(left), " ".join(right)) == (left == right)

        check()

    def test_same_group_order_is_material(self) -> None:
        @given(first=st.sampled_from(["/O2", "/Ot"]), second=st.sampled_from(["/O2", "/Ot"]))
        @settings(max_examples=50)
        def check(first: str, second: str) -> None:  # type: ignore[misc]
            assume(first != second)
            assert not cflags_equivalent(f"{first} {second}", f"{second} {first}")

        check()


def test_defines_fingerprint_survives_a_metadata_write() -> None:
    """Stored evidence must equal the recomputed value for several defines."""
    value = defines_fingerprint(["REBREW_GOLDDE", "REBREW_GOLD", "LEVEL=2"])
    assert toml_safe(value) == value
    assert value != defines_fingerprint(["REBREW_GOLDREBREW_GOLDDE", "LEVEL=2"])
