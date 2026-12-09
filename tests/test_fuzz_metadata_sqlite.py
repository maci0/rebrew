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

from fuzz_harness import load_run_one_input, mutated_strategy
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


_mutated_databases = mutated_strategy(_SEEDS, _MUTATE_SPAN)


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


def test_a_seed_at_the_current_schema_is_accepted(tmp_path: Path) -> None:
    """A schema bump must regenerate the seeds: a refused seed never reaches the
    accepted-read invariants, and the harness counts a refusal as a pass."""
    import sqlite3
    from contextlib import closing

    from rebrew.metadata.sqlite import DATABASE_FILENAME, metadata_database_documents
    from rebrew.metadata.storage import metadata_store

    metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path).write(
        {"format": 3}, "test"
    )

    def version(path: Path) -> int:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
            return int(connection.execute("PRAGMA user_version").fetchone()[0])

    current = [
        seed
        for seed in _SEEDS
        if seed.stat().st_size >= 512 and version(seed) == version(tmp_path / DATABASE_FILENAME)
    ]
    assert current
    for seed in current:
        assert metadata_database_documents(seed)
