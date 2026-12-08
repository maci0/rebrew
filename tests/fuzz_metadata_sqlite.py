"""Atheris (libFuzzer) target: isolated metadata SQLite database reader.

``rebrew.metadata.sqlite._read_metadata_database`` (behind
``metadata_database_documents`` / ``read_metadata_database_documents``)
opens an untrusted ``rebrew-metadata.sqlite3`` read-only, pins
``SQLITE_LIMIT_LENGTH`` to the file size, validates the exact schema
DDL, runs ``integrity_check``, then converts every document's TOML
content.  A restored backup or shared project tree hands this reader
attacker-controlled bytes: forged headers, torn schema SQL, mistyped
rows, over-deep or non-NFC paths, and invalid TOML bodies must surface
only as ``MetadataStorageError`` -- never ``sqlite3`` errors,
``ValueError`` from ``int()``, ``TypeError`` from a BLOB path, or a
third type.  An accepted read must be self-consistent: both entry
points agree, digests are SHA-256 of the parsed documents' source
bytes, paths stay managed and canonical, and re-reading is
deterministic.

Same harness body and invariants as ``tests/test_fuzz_metadata_sqlite.py``
(Hypothesis drives it in CI; this file is the coverage-guided
libFuzzer entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_metadata_sqlite.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_metadata_sqlite.py tests/fixtures/metadata_sqlite -runs=1000

Seed corpus: ``tests/fixtures/metadata_sqlite/{valid,truncated_header,
mutated_schema}.sqlite3`` (real committed shapes -- a store-written
database and its truncations/mutations -- never production traffic).
"""

from __future__ import annotations

import os
import sys
import tempfile
import unicodedata
from pathlib import Path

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

from rebrew.metadata.sqlite import (
    MetadataStorageError,
    metadata_database_documents,
    read_metadata_database_documents,
)
from rebrew.metadata.storage import managed_metadata_filenames

_MAX_BYTES = 262144


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    fd, name = tempfile.mkstemp(suffix=".sqlite3")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        database = Path(name)
        try:
            digests = metadata_database_documents(database)
        except MetadataStorageError as exc:
            assert str(exc)
            digests = None
        if digests is None:
            # Pair: the parsing entry point rejects the same bytes with
            # the same documented error type, never a third type.
            try:
                read_metadata_database_documents(database)
            except MetadataStorageError:
                return
            raise AssertionError("parsed reader accepted bytes the digest reader rejected")
        documents = read_metadata_database_documents(database)
        assert set(documents) == set(digests)
        managed = managed_metadata_filenames()
        for path, content in documents.items():
            assert isinstance(path, str) and path
            assert unicodedata.normalize("NFC", path) == path
            assert len(path.encode("utf-8")) <= 1024
            assert len(path.split("/")) <= 32
            assert Path(path).name in managed or path == ".rebrew/metadata-replication.toml"
            assert isinstance(content, dict)
            digest = digests[path]
            assert len(digest) == 64
            assert all(ch in "0123456789abcdef" for ch in digest)
        # Pair across the trust boundary: re-reading the same file yields
        # the identical documents and digests.
        assert read_metadata_database_documents(database) == documents
        assert metadata_database_documents(database) == digests
        # The file on disk is untouched by a read-only parse.
        assert database.read_bytes() == data
    finally:
        os.unlink(name)


def TestOneInput(data: bytes) -> None:
    """Accepted reads agree across both entry points; rejected files
    fail only with ``MetadataStorageError``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
