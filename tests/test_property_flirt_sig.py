"""Hypothesis property tests for the FLIRT ``.sig``/``.pat`` parser.

Same harness body and invariants as ``tests/fuzz_flirt_sig.py``
(Atheris/libFuzzer drives it locally; this file is the CI twin).
Arbitrary bytes under either suffix only ever parse or refuse with
``SignatureFileError`` -- never a python-flirt pyo3 panic escaping --
and whatever parses compiles-or-refuses-cleanly and matches only with
names from the parsed set, deterministically, on a second identical
read.

Seed shapes (real committed fixtures, never production traffic):
``tests/fixtures/flirt_sig/`` (a ``.pat`` fragment, an uncompressed
``.sig``, a compressed ``.sig``) and
``tests/fixtures/malformed/flirt-panic.sig``.

    uv run --frozen --group dev pytest tests/test_property_flirt_sig.py
"""

from __future__ import annotations

import importlib.util
from functools import cache
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

try:
    from fuzz_flirt_sig import run_one_input as _run_one_input
except ImportError:  # bare pytest without the fuzz group on the path
    _spec = importlib.util.spec_from_file_location(
        "fuzz_flirt_sig", Path(__file__).with_name("fuzz_flirt_sig.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


@cache
def _seed() -> bytes:
    """Seed bytes, read once per process instead of per hypothesis example."""
    path = Path(__file__).parent / "fixtures" / "flirt_sig" / "probe.sig"
    return path.read_bytes() if path.exists() else b""


def _mutated() -> st.SearchStrategy[bytes]:
    return st.binary(max_size=512).map(lambda data: _seed()[: len(data) % 200] + data)


class TestFlirtSig:
    @given(st.binary(max_size=4096))
    @settings(max_examples=60)
    def test_arbitrary_bytes(self, data: bytes) -> None:  # type: ignore[misc]
        _run_one_input(data)

    @given(_mutated())
    @settings(max_examples=60)
    def test_mutated_seed(self, data: bytes) -> None:  # type: ignore[misc]
        _run_one_input(data)

    @given(st.binary(max_size=512))
    @settings(max_examples=30)
    def test_truncated_seed(self, data: bytes) -> None:  # type: ignore[misc]
        seed = _seed()
        _run_one_input(seed[: len(data) % (len(seed) + 1)] if seed else data)
