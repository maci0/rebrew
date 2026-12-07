"""Atheris (libFuzzer) target: source-provenance store reader.

``load_source_provenance`` / ``load_source_files`` read the ``[source]``
section of ``rebrew-functions.toml`` (format 3): reviewed
original-assembly evidence and support-file purposes that exempt C
definitions from the naked-asm lint (W020/E023).  The store is a
committed, hand-editable TOML file, so a corrupt or hostile store reaches
:func:`parse_metadata_doc` and :func:`validate_source_document` on nearly
every lint/status path.  Arbitrary bytes must surface only as
``ValueError`` / ``UnicodeDecodeError`` / ``OSError`` (missing store is
``()``) -- accepted records must satisfy the invariants the lint trusts
without re-checking them (canonical relative file identity, identifier
symbol, canonical module, 64-hex digest, non-empty evidence capped at
2000 chars, non-empty purpose).

Same harness body and invariants as ``tests/test_property_source_provenance.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_source_provenance.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_source_provenance.py tests/fixtures/source_provenance -runs=1000

Seed corpus: tests/fixtures/source_provenance/rebrew-functions.toml (one
``document_assembly``/``set_source_file`` output with one definition and
one file purpose; the shape the writers actually emit).
"""

from __future__ import annotations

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

from rebrew.metadata.source_provenance import (
    SOURCE_PROVENANCE_FILENAME,
    clear_source_read_cache,
    load_source_files,
    load_source_provenance,
)
from rebrew.utils import preset_module_key

_MAX_BYTES = 65536
_HEX = frozenset("0123456789abcdef")


def _load_one(data: bytes) -> tuple[tuple[object, ...], tuple[object, ...]] | None:
    """One run of both readers over *data* as the store; ``None`` = refused.

    Only ``ValueError`` / ``UnicodeError`` / ``OSError`` may escape; any
    other exception type fails by propagating.  ``RecursionError`` from
    ``tomllib``'s fallback on deeply nested TOML (``rendered_toml.loads``
    falls back when ``rtoml`` refuses the depth) is accepted as a clean
    refusal only -- see tests/test_property_source_provenance.py pin,
    which records that the reader currently surfaces it unwrapped.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / SOURCE_PROVENANCE_FILENAME).write_bytes(data)
        clear_source_read_cache()
        try:
            records = load_source_provenance(root)
            files = load_source_files(root)
        except ValueError, UnicodeError, OSError, RecursionError:
            return None
        finally:
            clear_source_read_cache()
    return (records, files)


def _assert_records(records: tuple[object, ...], files: tuple[object, ...]) -> None:
    """The invariants the asm lint trusts without re-checking them."""
    for record in records:
        file = record.file  # type: ignore[attr-defined]
        symbol = record.symbol  # type: ignore[attr-defined]
        module = record.module  # type: ignore[attr-defined]
        digest = record.source_hash  # type: ignore[attr-defined]
        evidence = record.evidence  # type: ignore[attr-defined]
        assert isinstance(file, str) and file
        assert unicodedata.normalize("NFC", file) == file
        assert "\\" not in file and ".." not in file.split("/")
        assert not file.startswith("/") and not (len(file) > 1 and file[1] == ":")
        assert file == file.strip()
        assert isinstance(symbol, str) and symbol.isidentifier()
        assert isinstance(module, str) and module and preset_module_key(module) == module
        assert isinstance(digest, str) and len(digest) == 64 and _HEX.issuperset(digest)
        assert isinstance(evidence, str) and evidence.strip() and len(evidence) <= 2000
    for purpose in files:
        file = purpose.file  # type: ignore[attr-defined]
        module = purpose.module  # type: ignore[attr-defined]
        text = purpose.purpose  # type: ignore[attr-defined]
        assert isinstance(file, str) and file
        assert unicodedata.normalize("NFC", file) == file
        assert isinstance(module, str) and module and preset_module_key(module) == module
        assert isinstance(text, str) and text.strip()


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    loaded = _load_one(data)
    if loaded is None:
        return
    records, files = loaded
    _assert_records(records, files)
    # Pair assertions across the read boundary: a second read of the same
    # bytes (cold cache) must return identical records, and the pure
    # validator must agree with the file-path readers on the same bytes.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / SOURCE_PROVENANCE_FILENAME).write_bytes(data)
        clear_source_read_cache()
        try:
            again = (load_source_provenance(root), load_source_files(root))
        except ValueError, UnicodeError, OSError, RecursionError:
            again = None
        finally:
            clear_source_read_cache()
    assert again == loaded
    import tomllib

    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError, RecursionError:
        return
    source = doc.get("source", {"definitions": {}, "files": {}}) if isinstance(doc, dict) else None
    if source is None:
        return
    from rebrew.metadata.source_schema import validate_source_document

    try:
        validated = validate_source_document(source)
    except ValueError:
        return
    assert (tuple(validated[0]), tuple(validated[1])) == loaded


def TestOneInput(data: bytes) -> None:
    """Malformed provenance stores fail cleanly; accepted records keep
    the shape the lint trusts, deterministically."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
