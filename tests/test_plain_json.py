"""The fast compact JSON path prints exactly what ``json.dumps`` prints."""

import json

from hypothesis import given, settings
from hypothesis import strategies as st
lazy import pytest

from rebrew import cli

_TEXT = st.text(max_size=8) | st.sampled_from(
    ["\x7f", "\x00\x1f", '"\\/', "\u2028", "é", "\ud800", "</script>", "\t\r\n\b\f"]
)
_PLAIN = st.recursive(
    st.none() | st.booleans() | st.integers() | _TEXT,
    lambda inner: st.lists(inner, max_size=5) | st.dictionaries(_TEXT, inner, max_size=5),
    max_leaves=20,
)


@settings(max_examples=300, deadline=None)
@given(st.dictionaries(_TEXT, _PLAIN, max_size=5))
def test_pieces_join_to_the_ordinary_text(data: dict[str, object]) -> None:  # type: ignore[misc]
    if data:
        assert "".join(cli._plain_json_pieces(data)) == cli._json_text(data, indent=False)


class TestPlainJson:
    def test_keys_the_fallback_merges_are_not_repeated(self) -> None:
        data = {chr(0xD800): 1, "\ufffd": 2}
        assert "".join(cli._plain_json_pieces(data)) == cli._json_text(data, indent=False)

    def test_long_lists_are_printed_in_pieces(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(cli, "_JSON_PIECE_ROWS", 2)
        report = {"rows": [{"id": 1}, {"id": "\x7f"}, 3, [], None], "empty": [], "total": 5}
        cli.json_print(report, plain=True)
        assert capsys.readouterr().out == json.dumps(report, separators=(",", ":")) + "\n"

    def test_empty_document(self, capsys: pytest.CaptureFixture[str]) -> None:
        cli.json_print({}, plain=True)
        assert capsys.readouterr().out == "{}\n"
