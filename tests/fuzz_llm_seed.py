"""Atheris (libFuzzer) target: LLM provider response / seed extraction.

``matching.llm_seed`` feeds untrusted provider JSON into ``_parse_response``
(chat-completion / streaming-delta envelopes, error envelopes) and the
extracted text into ``extract_seeds`` (fenced C-block extraction over the
full response).  Arbitrary bytes must surface only as the empty seed list /
empty string, never an unhandled exception, and every accepted seed must
keep its invariants.  Provider envelope keys/values are otherwise ignored
(the caller owns token accounting).

Same harness body and invariants as ``tests/test_property_llm_seed.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSS-Fuzz runs).  Pair assertions across the trust
boundary: the same bytes re-decoded yield the same extracted text and the
same seed list.

    uv run --frozen --group fuzz --group dev python tests/fuzz_llm_seed.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_llm_seed.py tests/fixtures/llm_seed -runs=1000

Seed corpus: tests/fixtures/llm_seed/{chat_completion.json,
chat_stream_chunk.json,error_envelope.json,truncated_choice.json,
fenced_markdown.txt} (committed real shapes, never production traffic).
"""

from __future__ import annotations

import json
from typing import Any

from fuzz_harness import run_main

from rebrew.matching.llm_seed import (
    MAX_SEED_CHARS,
    _find_fence_end,
    _parse_response,
    extract_seeds,
)

_MAX_BYTES = 65536


def _assert_seeds(text: str) -> None:
    seeds = extract_seeds(text)
    assert isinstance(seeds, list)
    for seed in seeds:
        assert isinstance(seed, str)
        assert seed and seed == seed.strip(), "seed must be stripped and non-empty"
        assert len(seed) <= MAX_SEED_CHARS
        assert _find_fence_end(seed, 0) is None, "a fence stands only in a literal or a comment"
    # Pair: re-extracting the same text reproduces the same seeds.
    assert extract_seeds(text) == seeds


def run_one_input(data: bytes) -> None:
    """Documented empty results only; accepted seeds keep their shape."""
    if len(data) > _MAX_BYTES:
        data = data[:_MAX_BYTES]
    if not data:
        return

    # Provider-envelope path: fuzz bytes are the response body.  Malformed
    # JSON degrades to plain-text extraction (the raw fallback).
    try:
        parsed: Any = json.loads(data)
    except ValueError, RecursionError:
        parsed = None
    if parsed is not None:
        text = _parse_response(parsed)
        assert isinstance(text, str)
        # Pair: re-parsing the same envelope reproduces the same text.
        assert _parse_response(parsed) == text
    else:
        text = data.decode("utf-8", "replace")
    _assert_seeds(text)

    # Raw-text path: the bytes as model prose, fences and all.
    _assert_seeds(data.decode("utf-8", "replace"))


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
