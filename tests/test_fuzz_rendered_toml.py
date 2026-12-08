"""Property drive-through for the rendered-TOML Atheris harness.

Same harness body as ``tests/fuzz_rendered_toml.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_rendered_toml.py`` and ``tests/test_metadata_lazydoc.py``:
the committed TOML seeds (plus a minimal inline document) behind the
``L`` lazy selector and the bare parity path, with drawn byte patches
and an optional truncation, plus arbitrary small bytes, so the shared
``run_one_input`` assertions (tomllib / rendered_toml / lazydoc parity
or the exact ``TOMLDecodeError``) execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_seed
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_rendered_toml import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_rendered_toml")


_FIXTURES = Path(__file__).parent / "fixtures"
_SEEDS = (
    (_FIXTURES / "metadata_doc" / "rebrew-functions.toml").read_bytes(),
    (_FIXTURES / "metadata_doc" / "rebrew-data.toml").read_bytes(),
    (_FIXTURES / "metadata_doc" / "truncated.toml").read_bytes(),
    (_FIXTURES / "project_config" / "full.toml").read_bytes(),
    (_FIXTURES / "project_config" / "garbage.toml").read_bytes(),
    b'a = 1\n[table]\nb = "x"\n',
)
_MUTATE_SPAN = 1024


@st.composite
def _mutated_documents(draw: st.DrawFn) -> bytes:
    """A seed document behind a drawn selector, with patches/truncation."""
    data = mutated_seed(draw, _SEEDS, span_limit=_MUTATE_SPAN, empty_span_fallback=True)
    if draw(st.booleans()):
        return b"L" + data
    return data


@settings(max_examples=50, deadline=None)
@given(_mutated_documents())
def test_generated_documents(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: exact parity or the exact documented error."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: parity or the exact error, never a third type."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness (both views)."""
    assert _SEEDS, "rendered-TOML seed corpus must not be empty"  # ty: ignore[redundant-condition]
    for seed in _SEEDS:
        assert seed, "rendered-TOML seed must not be empty"
        _run_one_input(seed)
        _run_one_input(b"L" + seed)
