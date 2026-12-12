"""Atheris (libFuzzer) target: top-level C source spans from untrusted text.

``rebrew.source.layout.source_layout`` partitions hand-written or
machine-written (decompiler / LLM) C source into top-level spans --
function definitions, storage declarations, preamble, comments --
with conditional-region (``#if``/``#ifdef``) ownership and leading
comments attached to the construct below them.  Callers in
``source.split`` / ``source.merge`` rebuild files from these spans, so
a span that starts or ends outside the parsed bytes, overlaps its
neighbour, or drops a construct silently rewrites the wrong text on
rename/merge.  Arbitrary bytes (decoded with surrogateescape, exactly
as callers read a source file) must never raise: spans stay sorted,
disjoint and in-bounds, kinds stay in the closed set, attached comment
indices point at earlier comments, ``inside_pp`` names only
function/storage spans, and re-laying-out identical text is
deterministic.  ``mask_for_parse`` must blank MSVC extensions without
shifting a byte offset, or every span it feeds would slice wrongly.

Same harness body and invariants as ``tests/test_fuzz_source_layout.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_source_layout.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_source_layout.py tests/fixtures/source_layout -runs=1000

Seed corpus: ``tests/fixtures/source_layout/*.c`` (real committed
shapes -- functions with attached comments, ``#ifdef`` regions, extern
storage, hostile/truncated declarators -- never production traffic).
Arbitrary bytes are decoded lossily via surrogateescape.
"""

from __future__ import annotations

from fuzz_harness import run_main

from rebrew.source.layout import SourceSpan, decode_span, mask_for_parse, source_layout, span_extent

_MAX_BYTES = 65536
_KINDS = frozenset({"preamble", "comment", "function", "storage", "unclassified"})


def _assert_layout(raw: bytes, spans: list[SourceSpan]) -> None:
    prev_end = 0
    prev_start = -1
    for index, span in enumerate(spans):
        assert isinstance(span, SourceSpan)
        assert span.kind in _KINDS, span.kind
        assert 0 <= span.start <= span.end <= len(raw), (span, len(raw))
        assert span.start >= prev_start, "spans out of order"
        assert span.start >= prev_end, "spans overlap"
        prev_start, prev_end = span.start, span.end
        assert isinstance(span.name, str)
        if span.kind == "function":
            assert span.name and "\x00" not in span.name, span
        # outside_pp is only consulted for function/storage spans
        # (merge/split refuse them); preamble/comment spans never carry
        # it, but an unclassified construct inside a conditional does --
        # callers refuse those by kind regardless.
        if span.inside_pp:
            assert span.kind in {"function", "storage", "unclassified"}, span
        if span.kind in {"preamble", "comment"}:
            assert not span.inside_pp, span
        for attached in span.attached:
            assert 0 <= attached < index, (span, attached)
            assert spans[attached].kind == "comment", (span, spans[attached])
        # Pair across the trust boundary: the bytes at the span slice
        # decode (surrogateescape) back to the span's own text range.
        assert (
            decode_span(raw, span.start, span.end).encode("utf-8", "surrogateescape")
            == raw[span.start : span.end]
        )
        start, end = span_extent(raw, span, spans)
        assert 0 <= start <= span.start and span.end <= end <= len(raw), (span, start, end)


def _shape(
    spans: list[SourceSpan],
) -> tuple[tuple[str, int, int, str, bool, bool, tuple[int, ...]], ...]:
    return tuple(
        (s.kind, s.start, s.end, s.name, s.static, s.inside_pp, tuple(s.attached)) for s in spans
    )


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    text = data.decode("utf-8", "surrogateescape")

    raw, spans = source_layout(text)
    assert raw == text.encode("utf-8", "surrogateescape")
    _assert_layout(raw, spans)
    # Pair: re-laying-out identical text yields identical spans.
    raw_again, spans_again = source_layout(text)
    assert raw_again == raw
    assert _shape(spans_again) == _shape(spans)

    # Mask pair: masking blanks bytes in place, never shifts an offset,
    # never invents text, and is a fixed point on re-mask.
    masked = mask_for_parse(raw)
    assert len(masked) == len(raw)
    assert all(m_byte in (src_byte, 0x20) for m_byte, src_byte in zip(masked, raw, strict=True))
    assert mask_for_parse(masked) == masked


def TestOneInput(data: bytes) -> None:
    """Spans are sorted, disjoint, in-bounds; the mask never shifts."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
