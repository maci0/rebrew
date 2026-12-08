"""Property drive-through for the metadata-SQLite Atheris harness.

Same harness body as ``tests/fuzz_metadata_sqlite.py`` (Hypothesis in
CI, libFuzzer locally).  Generated shapes mirror
``tests/test_property_metadata_doc.py``: the committed database seeds
with drawn byte patches and an optional truncation, plus arbitrary
small bytes, so the shared ``run_one_input`` assertions (documented
``MetadataStorageError`` only, both entry points agree, deterministic
re-read, file untouched) execute over generated databases.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_metadata_sqlite import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_metadata_sqlite")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "metadata_sqlite").glob("*")))
#: Mutations land in the SQLite header, schema page, and document rows --
#: where the reader branches on file content.
_MUTATE_SPAN = 8192


@st.composite
def _mutated_databases(draw: st.DrawFn) -> bytes:
    """A seed database with drawn byte patches and an optional truncation."""
    seed = draw(st.sampled_from(_SEEDS)).read_bytes()
    data = bytearray(seed)
    span = min(_MUTATE_SPAN, len(data))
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
    return bytes(data)


@settings(max_examples=50, deadline=None)
@given(_mutated_databases())
def test_generated_databases(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: documented errors only, accepted reads consistent."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond ``MetadataStorageError``."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("metadata_sqlite", _run_one_input, glob="*")
