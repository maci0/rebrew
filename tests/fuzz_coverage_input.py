"""Atheris (libFuzzer) target: retained-coverage input contract codecs.

``canonical_coverage_input`` / ``canonical_verification_records`` are the
trust-boundary codecs for the retained coverage path: both take untrusted
values decoded from an ops request body (``ReportRequest.coverage_input`` /
``verification_records``) and must fail only with ``CoverageInputError`` --
never ``TypeError``/``KeyError``/``UnicodeEncodeError`` or a bare
``json``/``hashlib`` error -- and every accepted value must
re-canonicalise byte-identically (pair assertion across the digest
boundary: ``coverage_input_digest`` of a canonical payload must equal the
payload's own digest, and re-decoding canonical bytes must reproduce them).

Same harness body and invariants as
``tests/test_property_coverage_input.py`` (Hypothesis drives it in CI;
this file is the coverage-guided libFuzzer entry point for local/
OSSFuzz runs).  The first byte selects which codec the body exercises,
so one corpus covers both envelopes and record lists.

    uv run --frozen --group fuzz --group dev python tests/fuzz_coverage_input.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_coverage_input.py tests/fixtures/coverage_input_compat/v6.24.0/with_shared/envelope.json -runs=1000

Seed corpus: tests/fixtures/coverage_input_compat/v6.24.0/{with_shared,
without_shared}/envelope.json (committed real shapes, never production
traffic).
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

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

from rebrew.coverage.input_contract import (
    CoverageInputError,
    canonical_coverage_input,
    canonical_verification_records,
    coverage_input_digest,
    verification_records_digest,
)

_MAX_INPUT = 65536


def _assert_envelope_roundtrip(value: Any) -> None:
    canonical = canonical_coverage_input(value)
    assert isinstance(canonical, bytes)
    assert canonical_coverage_input(json.loads(canonical)) == canonical
    assert coverage_input_digest(json.loads(canonical)) == hashlib.sha256(canonical).hexdigest()


def _assert_records_roundtrip(value: Any) -> None:
    canonical = canonical_verification_records(value)
    assert isinstance(canonical, bytes)
    assert canonical_verification_records(json.loads(canonical)) == canonical
    assert (
        verification_records_digest(json.loads(canonical)) == hashlib.sha256(canonical).hexdigest()
    )


def run_one_input(data: bytes) -> None:
    """Only failure mode is ``CoverageInputError``; accepted values round-trip.

    Pair assertions across the persistence boundary: canonical bytes
    decoded and re-canonicalised must reproduce themselves, and the
    digest of the re-decoded value must equal the digest of the
    canonical bytes -- a value accepted once but rejected (or digested
    differently) on the same bytes is a crash the fuzzer must see.
    """
    if not data or len(data) > _MAX_INPUT:
        return
    # First byte selects the codec; the rest is the JSON body.
    selector = data[0]
    body = data[1:] if len(data) > 1 else data
    try:
        value: Any = json.loads(body)
    except ValueError, RecursionError:
        return
    if selector % 2 == 0:
        try:
            _assert_envelope_roundtrip(value)
        except CoverageInputError:
            return
        # Pair: same bytes re-decoded re-canonicalise identically.
        _assert_envelope_roundtrip(json.loads(body))
    else:
        try:
            _assert_records_roundtrip(value)
        except CoverageInputError:
            return
        _assert_records_roundtrip(json.loads(body))


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
