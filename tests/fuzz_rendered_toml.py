"""Atheris (libFuzzer) target: fast TOML reader parity and lazydoc splitter.

``metadata.rendered_toml.loads`` is the first parser on every metadata
store read: ``rtoml`` (Rust) with ``tomllib`` fallback on parse error, so
its contract is exact value/type/key-order parity with ``tomllib.loads``
and exact ``TOMLDecodeError`` parity on invalid text.  ``metadata.lazydoc``
then segments large stores at top-level table headers and serves records
from per-record parses; a segmentation that disagrees with the whole
document would silently merge or drop records on write.  Both take
untrusted bytes (hand-edited / replicated / dropped-in stores), so
arbitrary bytes must either parse identically in all three views or fail
with the documented error -- never raise a third exception type, hang,
or return a value a second parse disagrees with.

Same harness body and invariants as ``tests/test_rendered_toml.py`` and
``tests/test_metadata_lazydoc.py`` (Hypothesis drives them in CI; this
file is the coverage-guided libFuzzer entry point for local/OSSFuzz
runs).  Pair assertions across the trust/persistence boundary: the same
bytes through ``tomllib``, ``rendered_toml`` and ``lazydoc`` agree, and a
record split out of the document re-parses to exactly the whole-document
value under its key.

    uv run --frozen --group fuzz --group dev python tests/fuzz_rendered_toml.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_rendered_toml.py tests/fixtures/metadata_doc -runs=1000

Seed corpus: tests/fixtures/metadata_doc/{rebrew-functions.toml,
rebrew-data.toml,truncated.toml} plus tests/fixtures/project_config/
{full,garbage}.toml (real committed shapes, never production traffic).
The first byte selects the view: ``L`` also exercises the lazy split /
round-trip path on a padded document, anything else stops at parity.
"""

from __future__ import annotations

import sys
import tomllib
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

from rebrew.metadata import lazydoc, rendered_toml

_MAX_BYTES = 65536
#: Pad a seed past ``LAZY_MIN_CHARS`` so the lazy path engages; the pad is a
#: comment, which every TOML reader ignores, so parity is preserved.
_LAZY_MARKER = b"L"
_LAZY_PAD = b"# fuzz pad\n" * 4000
_LAZY_PAD_LINES = 4000


def _same(got: Any, expected: Any, where: str = "$") -> None:
    """Value, type and key-order equality (floats by bit pattern, NaN-aware)."""
    assert type(got) is type(expected), where
    if isinstance(expected, dict):
        assert list(got) == list(expected), where
        for key in expected:
            _same(got[key], expected[key], f"{where}.{key}")
    elif isinstance(expected, list):
        assert len(got) == len(expected), where
        for index, (item, want) in enumerate(zip(got, expected, strict=True)):
            _same(item, want, f"{where}[{index}]")
    elif isinstance(expected, float):
        assert got.hex() == expected.hex(), where
    else:
        assert got == expected, where


def _assert_split_agrees(text: str, whole: dict[str, Any]) -> None:
    """A lazy split, when it segments, holds exactly the whole-document values."""
    segmented = lazydoc.segment_records(text)
    split = lazydoc.split_records(text)
    if split is None:
        # No exact segmentation: loads must still agree with tomllib.
        _same(lazydoc.loads(text), whole)
        return
    preamble, head, records = split
    assert segmented is not None
    seg_preamble, seg_records = segmented
    assert seg_preamble == preamble
    assert [key for key, _raw in seg_records] == [key for key, _raw, _value in records]
    assert [raw for _key, raw in seg_records] == [raw for _key, raw, _value in records]
    assert preamble + "".join(raw for _key, raw, _value in records) == text
    assert list(head) + [key for key, _raw, _value in records] == list(whole)
    for key, raw, value in records:
        _same(value, whole[key], f"$.{key}")
        # Pair: the record text alone re-parses to the same value.
        _same(rendered_toml.loads(raw), {key: whole[key]}, f"$.{key}")
    _same(head, {key: whole[key] for key in head}, "$preamble")
    # Pair: a round-trip render of the untouched document is byte-identical
    # only on the lazy path; on the full-parse path tomlkit re-renders, so
    # assert value parity of the re-parse instead of byte equality.
    doc = lazydoc.parse_roundtrip(text)
    _same(lazydoc.loads(text), whole)
    if isinstance(doc, lazydoc.LazyDocument):
        assert lazydoc.render(doc) == text
        for key, value in whole.items():
            if key in head:
                continue
            _same(doc.peek(key), value, f"$.{key}")


def run_one_input(data: bytes) -> None:
    """Parity across tomllib / rendered_toml / lazydoc, or the exact error."""
    if len(data) > _MAX_BYTES:
        return
    lazy = data[:1] == _LAZY_MARKER
    if lazy:
        data = data[1:] + _LAZY_PAD
    if not data:
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    try:
        expected = tomllib.loads(text)
    except tomllib.TOMLDecodeError as expected_error:
        try:
            rendered_toml.loads(text)
        except tomllib.TOMLDecodeError as got_error:
            assert str(got_error) == str(expected_error), (text[:200], got_error, expected_error)
            return
        raise AssertionError(f"rendered_toml accepted invalid TOML: {text[:200]!r}") from None
    except RecursionError, ValueError, OverflowError:
        # tomllib itself refuses pathological nesting inputs; rendered_toml
        # must not surface a third type for the same bytes.
        try:
            rendered_toml.loads(text)
        except tomllib.TOMLDecodeError:
            return
        return
    # Accepted by tomllib: rendered_toml must agree exactly.
    _same(rendered_toml.loads(text), expected)
    # Pair: re-parsing the same bytes is deterministic.
    _same(rendered_toml.loads(text), expected)
    # Lazydoc views must agree with the whole-document parse.
    _same(lazydoc.loads(text), expected)
    _assert_split_agrees(text, expected)


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
