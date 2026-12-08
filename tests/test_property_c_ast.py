"""Property-based fuzzing for ``rebrew.matcher.ast_engine`` parse/codec.

Mirror of ``tests/fuzz_c_ast.py`` (Hypothesis drives it in CI; the fuzz
file is the coverage-guided libFuzzer entry point).  GA seeds arrive as
decompiler / LLM / mutant C bytes, legacy-encoded through
``surrogateescape``; the codec must round-trip byte-identically and the
parse-tree memo must never serve another body's tree.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.matcher.ast_engine import (
    clear_parse_tree_memo,
    decode_source,
    encode_source,
    parse_c_ast,
)

_MAX = 4096


def _assert_tree(source: bytes, tree: object) -> None:
    root = tree.root_node  # ty: ignore[missing-attribute]
    assert root is not None
    assert root.type in ("translation_unit", "ERROR")
    assert 0 <= root.start_byte <= root.end_byte <= len(source)
    assert root.text == source[root.start_byte : root.end_byte]
    assert source[root.end_byte :] == b"" or not source[root.end_byte :].strip()
    assert isinstance(root.has_error, bool)


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=_MAX))
def test_parse_c_ast_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    clear_parse_tree_memo()
    try:
        tree = parse_c_ast(data)
        _assert_tree(data, tree)
        _assert_tree(data, parse_c_ast(data))
        text = decode_source(data)
        assert encode_source(text) == data
        _assert_tree(data, parse_c_ast(text))
        for i in range(3):
            probe = data + f"/*{i}*/".encode()
            _assert_tree(probe, parse_c_ast(probe))
    finally:
        clear_parse_tree_memo()


@settings(max_examples=150, deadline=None)
@given(st.text(max_size=512))
def test_codec_roundtrip_text(text: str) -> None:  # type: ignore[misc]
    """Well-formed text (incl. lone-surrogate escapees) round-trips."""
    try:
        text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return
    assert decode_source(encode_source(text)) == text
    raw = encode_source(text)
    _assert_tree(raw, parse_c_ast(raw))
    _assert_tree(raw, parse_c_ast(text))
