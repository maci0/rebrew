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

from fuzz_harness import load_run_one_input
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
    seed = draw(st.sampled_from(_SEEDS))
    data = bytearray(seed)
    span = min(_MUTATE_SPAN, len(data)) or 1
    patches = draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=span - 1), st.binary(min_size=1, max_size=4)
            ),
            max_size=10,
        )
    )
    for offset, chunk in patches:
        data[offset : offset + len(chunk)] = chunk
    if draw(st.booleans()):
        data = data[: draw(st.integers(min_value=0, max_value=len(data)))]
    if draw(st.booleans()):
        return b"L" + bytes(data)
    return bytes(data)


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
    for seed in _SEEDS:
        assert seed, "rendered-TOML seed corpus must not be empty"
        _run_one_input(seed)
        _run_one_input(b"L" + seed)
