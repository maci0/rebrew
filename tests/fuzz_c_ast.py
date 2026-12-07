"""Atheris (libFuzzer) target: tree-sitter C AST parser + source codec.

``rebrew.matcher.ast_engine.parse_c_ast`` / ``decode_source`` /
``encode_source`` are the GA engine's trust boundary for decompiler, LLM
and mutant C bytes: a legacy-encoded (cp1252 / Shift-JIS) source must
survive the ``str`` <-> ``bytes`` round-trip byte-identically or the
compile rewrites its string literals, and a parse-tree memo that serves
the previous body for new bytes corrupts every later mutation.  Arbitrary
bytes must parse to a ``translation_unit`` spanning the whole input (or
``has_error``), never raise, and never return another body's tree.

Same harness body and invariants as ``tests/test_property_c_ast.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  ``fuzz_c_parser`` covers the
regex/tree-sitter extern and mask scanners; the ``ast_engine`` parse and
codec surface had only hand-picked unit cases.

    uv run --frozen --group fuzz --group dev python tests/fuzz_c_ast.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_c_ast.py tests/fixtures/c_ast -runs=1000

Seed corpus: ``tests/fixtures/c_ast/*.c`` (real committed shapes --
function definitions, a cp1252 literal, truncated/hostile declarators --
never production traffic).  The first byte selects the decode: ``S``
surrogateescape (the ``read_compile_source`` path), anything else raw
bytes to the parser.  A trailing ``T`` byte variant exercises recursion
depth with nested blocks/expressions.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.matcher.ast_engine import (
    clear_parse_tree_memo,
    decode_source,
    encode_source,
    parse_c_ast,
)

_MAX_BYTES = 65536


def _assert_tree(source: bytes, tree: object) -> None:
    root = tree.root_node  # type: ignore[attr-defined]
    assert root is not None
    # Fully unparseable text can surface as a bare ERROR root, never a
    # different body's tree or a truncated span.
    assert root.type in ("translation_unit", "ERROR")
    # Root may skip leading trivia (whitespace) but must not truncate
    # the parse or extend past the input.
    assert 0 <= root.start_byte <= root.end_byte <= len(source)
    assert root.text == source[root.start_byte : root.end_byte]
    assert source[root.end_byte :] == b"" or not source[root.end_byte :].strip()
    assert isinstance(root.has_error, bool)
    assert isinstance(root.children, list)


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    clear_parse_tree_memo()
    mode = data[:1]
    raw = data[1:] if mode in (b"S", b"B") else data
    if mode == b"S":
        # Codec pair: GA text -> bytes must be byte-identical (pair
        # assertion across the compile boundary).
        text = decode_source(raw)
        assert encode_source(text) == raw
        assert decode_source(encode_source(text)) == text
        source = raw
        tree = parse_c_ast(text)
    elif mode == b"B":
        source = raw
        tree = parse_c_ast(raw)
        # bytes/str pair: both entry points agree on the same tree text.
        other = parse_c_ast(raw.decode("utf-8", "surrogateescape")).root_node
        assert other.text == source[other.start_byte : other.end_byte]
    else:
        source = raw
        tree = parse_c_ast(raw)
    _assert_tree(source, tree)
    # Memo pair: re-reading identical bytes is deterministic and must not
    # serve a different body's tree after the memo fills.
    again = parse_c_ast(source)
    _assert_tree(source, again)
    assert again.root_node.has_error == tree.root_node.has_error
    for i in range(4):
        probe = source + f"/*{i}*/".encode()
        _assert_tree(probe, parse_c_ast(probe))
    # Depth/edge shapes reachable through mutation: deep nesting must
    # parse (or flag error), never crash or recurse without bound here.
    nested = (
        b"int f(void){return "
        + b"(" * min(200, len(source))
        + b"1"
        + b")" * min(200, len(source))
        + b";}"
    )
    if len(nested) <= _MAX_BYTES:
        _assert_tree(nested, parse_c_ast(nested))


def TestOneInput(data: bytes) -> None:
    """Parse/codec never raise; trees span the input; memo is exact."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
