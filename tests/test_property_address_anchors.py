"""Property checks for address-only source binding and explicit parse failures."""

from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.metadata.anchors import add_address_anchor, parse_address_anchors


class TestAddressProperties:
    @given(
        st.integers(min_value=0, max_value=2**64 - 1),
        st.sampled_from(["S", "SERVER", "CLIENT_2", "GAME.EXE"]),
    )
    def test_round_trip(self, va: int, module: str) -> None:  # type: ignore[misc]
        source = add_address_anchor("int f(void) { return 3; }\n", module, va, "f")
        anchors = parse_address_anchors(source)
        assert [(a.module, a.va, a.name) for a in anchors] == [(module, va, "f")]
        assert add_address_anchor(source, module, va, "f") == source

    @settings(max_examples=150)
    @given(st.text(max_size=500))
    @example(source="/* ADDRESS: GAME 0x401000 */\nint f(void){return 1;}\n")
    @example(source="/* ADDRESS: GAME 0x401000 */\n")
    def test_arbitrary_source_returns_bindings_or_explicit_error(  # type: ignore[misc]
        self, source: str
    ) -> None:
        """Arbitrary text yields bindings or ``ValueError`` — never silently ``[]`` for an anchored source.

        A parser that returned ``[]`` for every input satisfies the old
        ``all(...)`` form (vacuously true over an empty list) while
        dropping every real anchor.  The decidable part of the contract is
        pinned here: a source with no ``ADDRESS:`` substring returns
        ``[]``, and any returned anchor names a declaration strictly
        after its comment line.

        Non-vacuity: random text essentially never contains ``ADDRESS:``
        (0/500 draws), so the ``@example`` draws pin both arms — accepted
        with a definition after the comment, and refused when it is missing.
        """
        try:
            anchors = parse_address_anchors(source)
        except ValueError:
            assert "ADDRESS:" in source, "only an anchored source may be refused"
            return
        if "ADDRESS:" not in source:
            assert anchors == []
        else:
            assert anchors, f"anchored source silently dropped its binding: {source!r}"
        assert all(a.kind in {"FUNCTION", "DATA"} and a.definition_line > a.line for a in anchors)

    def test_arbitrary_source_anchors_are_decidable(self) -> None:
        """Anchors for the property above: known shapes, known verdicts."""
        valid = parse_address_anchors("/* ADDRESS: GAME 0x401000 */\nint f(void){return 1;}\n")
        assert [(a.module, a.va, a.name, a.kind) for a in valid] == [
            ("GAME", 0x401000, "f", "FUNCTION")
        ]
        assert parse_address_anchors("int f(void){return 1;}\n") == []
        assert (
            parse_address_anchors(
                'const char *s="ADDRESS: GAME 0x401000";\nint f(void){return 1;}\n'
            )
            == []
        )
        import pytest

        with pytest.raises(ValueError):
            parse_address_anchors("/* ADDRESS: GAME 0x401000 */\n")
        with pytest.raises(ValueError):
            parse_address_anchors("/* ADDRESS: GAME 0xZZZ */\nint f(void){return 1;}\n")
