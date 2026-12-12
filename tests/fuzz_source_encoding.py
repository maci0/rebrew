"""Atheris (libFuzzer) target: source-encoding detection.

``rebrew.utils.detect_source_encoding`` names the encoding strict
decoders then use on untrusted legacy source and binary names
(``read_source_text``, ``decode_binary_name``, signature/struct
parsers): a wrong name crashes the decode or corrupts bytes on
write-back.  The BOM-UTF8 + legacy-payload fall-through stripped the
BOM before detecting, so EF BB BF + a Shift-JIS payload was named
``shift_jis`` and strict-decoding the full file raised; this harness
pins the returned name to a strict decode of the exact input.

Same harness body and invariants as
``tests/test_property_source_encoding.py`` (Hypothesis drives it in
CI; this file is the coverage-guided libFuzzer entry point for local /
OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_source_encoding.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_source_encoding.py tests/fixtures/source_encoding -runs=1000

Seed corpus: tests/fixtures/source_encoding/ carries committed legacy
shapes (UTF-8 BOM + CP1252, UTF-16LE, Shift-JIS, CP1252-undefined):
real committed test shapes, never production traffic.
"""

from __future__ import annotations

from fuzz_harness import run_main

from rebrew.formats.binary_loader import decode_binary_name
from rebrew.utils import detect_source_encoding

_ALLOWED = frozenset(
    {"utf-8", "utf-8-sig", "utf-16", "utf-32", "shift_jis", "cp932", "cp1252", "latin-1"}
)


def run_one_input(data: bytes) -> None:
    """The detected encoding must strictly decode the exact input and
    re-encode the text; binary names must be UTF-8-safe and stable.

    Pair assertions across the trust boundary: decode with the
    detected name (after read) must not raise, encoding the text back
    must not raise, and ``decode_binary_name`` applied twice is a
    fixed point.
    """
    encoding = detect_source_encoding(data)
    assert encoding in _ALLOWED, f"unexpected encoding {encoding!r}"
    # Pair: strict decode of the full input under the detected name.
    text = data.decode(encoding)
    assert isinstance(text, str)
    # Pair: re-encoding the decoded text under the same name works.
    text.encode(encoding)
    assert detect_source_encoding(data) == encoding
    # ASCII input is always utf-8 (fast path contract).
    if data.isascii():
        assert encoding == "utf-8"
    # Binary names drawn from the same bytes: UTF-8-encodable (no live
    # lone surrogates outside the DC80-DCFF byte bridge), idempotent.
    name = decode_binary_name(data)
    assert isinstance(name, str)
    name.encode("utf-8")
    assert decode_binary_name(name) == name
    assert decode_binary_name(data) == name


def TestOneInput(data: bytes) -> None:
    """Atheris entry point: same body as the Hypothesis twin."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
