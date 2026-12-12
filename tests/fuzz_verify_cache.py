"""Atheris (libFuzzer) target: verify-cache TOML reader.

``.rebrew/verify_cache.toml`` is a hand-editable, replicated cache store
read on every ``status``/``todo``/``verify`` run. Its contract: malformed
TOML or non-UTF-8 bytes raise ``ValueError`` (incl. ``TOMLDecodeError`` /
``UnicodeDecodeError``), a wrong-typed entry field raises ``TypeError``
from ``VerifyCacheEntry.from_dict`` -- both become a logged cold start in
``load_verify_cache``, never a traceback -- and every accepted document
satisfies the entry invariants ranking code reads without re-checking
(percent clamped to ``[0.0, 100.0]`` and finite, counts non-bool ints,
``passed``/``effective_match`` real bools).

Same harness body and invariants as ``tests/test_fuzz_verify_cache.py``
(Hypothesis in CI; this file is the coverage-guided libFuzzer entry point
for local runs). Pair assertions across the read boundary: bytes written
to disk read back via ``_read_cache_document`` and ``VerifyCache.from_dict``
agree with the in-memory TOML parse, a re-parse is deterministic, and an
accepted cache survives a ``to_dict`` / ``from_dict`` round trip.

    uv run --frozen --group fuzz --group dev python tests/fuzz_verify_cache.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_verify_cache.py tests/fixtures/verify_cache -runs=1000

Seed corpus: tests/fixtures/verify_cache/{verify-cache,corrupt-entry,
truncated}.toml (real committed shapes, never production traffic).
"""

from __future__ import annotations

import math
import tempfile
import tomllib
from pathlib import Path

from fuzz_harness import run_main

from rebrew.verify.cache import (
    CACHE_VERSION,
    VerifyCache,
    VerifyCacheEntry,
    _decode_nulls,
    _read_cache_document,
)

_MAX_BYTES = 65536
_CACHE_NAME = "verify_cache.toml"


def _assert_entry_invariants(entry: VerifyCacheEntry) -> None:
    """The properties ranking/report code reads without re-checking."""
    assert isinstance(entry.status, str)
    assert isinstance(entry.va, (str, int)) and not isinstance(entry.va, bool)
    assert isinstance(entry.size, int) and not isinstance(entry.size, bool)
    assert isinstance(entry.filepath, str)
    assert isinstance(entry.name, str)
    assert isinstance(entry.symbol, str)
    assert isinstance(entry.module, str)
    assert entry.delta is None or (
        isinstance(entry.delta, int) and not isinstance(entry.delta, bool)
    )
    assert entry.match_percent is None or (
        isinstance(entry.match_percent, float)
        and math.isfinite(entry.match_percent)
        and 0.0 <= entry.match_percent <= 100.0
    )
    for count in (entry.match_count, entry.total, entry.obj_size, entry.reloc_count):
        assert count is None or (isinstance(count, int) and not isinstance(count, bool))
    assert isinstance(entry.passed, bool)
    assert isinstance(entry.message, str)
    assert entry.similarity is None or (
        isinstance(entry.similarity, float) and math.isfinite(entry.similarity)
    )
    assert isinstance(entry.effective_match, bool)
    assert entry.context_hash is None or isinstance(entry.context_hash, str)
    assert entry.relocation_bindings is None or isinstance(entry.relocation_bindings, list)


def run_one_input(data: bytes) -> None:
    """Documented errors only; accepted caches are self-consistent."""
    if not data or len(data) > _MAX_BYTES:
        return
    try:
        # utf-8-sig mirrors read_toml_text: a leading BOM is stripped by
        # design (Windows editors), so pair the disk read against the
        # BOM-stripped text, not plain utf-8.
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return
    try:
        expected = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        # The on-disk reader must fail with the documented ValueError family
        # (rtoml falls back to tomllib), never a third exception type.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / _CACHE_NAME
            path.write_bytes(data)
            try:
                _read_cache_document(path)
            except ValueError:
                return
            except tomllib.TOMLDecodeError:
                return
        raise AssertionError(f"verify-cache reader accepted invalid TOML: {text[:200]!r}") from None
    except RecursionError, OverflowError, ValueError:
        return
    # Pair: disk read agrees with the in-memory parse.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / _CACHE_NAME
        path.write_bytes(data)
        try:
            raw = _read_cache_document(path)
        except ValueError:
            return
        assert raw == _decode_nulls(dict(expected)), text[:200]
        # Pair: re-reading the same bytes is deterministic.
        assert _read_cache_document(path) == raw
    try:
        cache = VerifyCache.from_dict(raw)
    except TypeError, ValueError:
        return
    assert isinstance(cache.version, int) and not isinstance(cache.version, bool)
    if cache.version == CACHE_VERSION:
        assert raw.get("version") == CACHE_VERSION
    assert isinstance(cache.compiler_hash, str)
    assert isinstance(cache.target, str)
    for key, entry in cache.entries.items():
        assert isinstance(key, str)
        assert key in raw.get("entries", {})
        _assert_entry_invariants(entry)
    # Pair: an accepted cache round-trips through to_dict/from_dict.
    assert VerifyCache.from_dict(cache.to_dict()) == cache
    # Determinism: a second construction from the same raw document agrees.
    assert VerifyCache.from_dict(raw) == cache


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
