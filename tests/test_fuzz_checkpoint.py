"""Hypothesis twin for ``tests/fuzz_checkpoint.py`` (checkpoint parsers).

Drives the shared Atheris harness body over committed seeds and
arbitrary bytes, plus direct pins for the deep-nesting regression: a
200k-deep JSON array in child stderr used to escape
``_child_failure_detail`` as ``RecursionError`` instead of falling back
to the last line, and the same shape in ``_measure`` output / committed
TOML escaped the documented ``ValueError``.
"""

from __future__ import annotations

import contextlib
import json
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.verify.checkpoint import _child_failure_detail, _exceptions

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_checkpoint import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_checkpoint")


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("checkpoint", _run_one_input)


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=4096))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: documented errors only, deterministic results."""
    _run_one_input(data)


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=512), st.binary(max_size=512))
def test_child_detail_and_exceptions(data: bytes, tail: bytes) -> None:  # type: ignore[misc]
    """Child-detail extraction and exceptions parsing never raise wrong types."""
    text = data.decode("utf-8", "replace") + "\n" + tail.decode("utf-8", "replace")
    detail = _child_failure_detail(text)
    assert isinstance(detail, str)
    assert _child_failure_detail(text) == detail
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "exceptions.txt"
        path.write_bytes(data)
        with contextlib.suppress(ValueError):
            _exceptions(path)


def test_deep_json_falls_back_instead_of_recursion_error() -> None:
    """Regression: deeply nested child stderr is a fallback line, not a crash."""
    deep = "[" * 200_000 + "]" * 200_000
    assert _child_failure_detail(deep) == deep


def test_child_envelope_unwrapped() -> None:
    """The documented envelope contract still holds after the guard."""
    line = json.dumps({"error": {"kind": "error", "message": "dummy.bin not found"}})
    assert _child_failure_detail(f"warning\n{line}\n") == "dummy.bin not found"


def test_exceptions_round_trip() -> None:
    """An accepted exceptions file re-reads identically (pair assertion)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "exceptions.txt"
        path.write_text("game 0x00401000 accepted regression\n", encoding="utf-8")
        reviewed = _exceptions(path)
        assert reviewed == {("game", 0x401000): "accepted regression"}
        path.write_text("game 0x401000 accepted regression\n", encoding="utf-8")
        assert _exceptions(path) == reviewed
