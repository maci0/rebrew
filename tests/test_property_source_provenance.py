"""Hypothesis fuzz for the source-provenance store reader (untrusted TOML).

``load_source_provenance`` / ``load_source_files`` read the ``[source]``
section of ``rebrew-functions.toml``: reviewed original-assembly evidence
(currently the only exemption from the naked-``__asm`` lint) plus
support-file purposes.  The store is committed and hand-editable, so
every field -- file identity, symbol, module, digest, evidence -- is
adversary-controlled on a shared checkout.  These tests pin the contract
the lint trusts without re-checking it: malformed stores refuse with
``ValueError`` (never ``TypeError``/``KeyError``/``tomllib`` leaks,
never a truncated accept), accepted records are canonical, and reading
the same bytes twice (cold cache) agrees.

This sibling drives the same harness body as the Atheris target in
``tests/fuzz_source_provenance.py`` (Hypothesis in CI, libFuzzer locally).
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import tomlkit
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.metadata.source_provenance import (
    SOURCE_PROVENANCE_FILENAME,
    document_assembly,
    load_source_files,
    load_source_provenance,
    set_source_file,
)
from rebrew.metadata.source_schema import (
    AssemblyProvenance,
    SourceFilePurpose,
    validate_source_document,
    validate_source_files,
)

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_source_provenance import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_source_provenance", Path(__file__).with_name("fuzz_source_provenance.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_SEED = (
    b'format = 3\n\n[source.definitions."helpers.c".fill0.CLIENT]\n'
    b'source_hash = "3787bf90c57a6bc15a7f87e45c5e71790574fd1f7608519657992004336d6c22"\n'
    b'evidence = "Original macro"\n\n[source.files]\n'
    b'[source.files."support.c".SERVER]\npurpose = "helper TU"\n'
)

_files = st.one_of(
    st.sampled_from(
        [
            "helpers.c",
            "src/helpers.c",
            "a/b.c",
            "cafe\u0301.c",  # NFD spelling of one file
            "../escape.c",
            "/abs.c",
            "C:/win.c",
            "a\\b.c",
            "a//b.c",
            "./a.c",
            "a/./b.c",
            " ",
            "",
            "a.c ",
        ]
    ),
    st.text(max_size=16).filter(lambda s: "\x00" not in s),
)
_symbols = st.one_of(
    st.sampled_from(["fill0", "_f", "9bad", "has space", "", "cafe\u0301"]),
    st.text(max_size=12),
)
_modules = st.one_of(
    st.sampled_from(["CLIENT", "client", "SERVER", "", " CLIENT", "CLIENT "]),
    st.text(max_size=10),
)
_evidence = st.one_of(
    st.sampled_from(["Original macro", "", "  ", "x" * 2001, "y" * 2000]),
    st.text(max_size=40),
)
_digests = st.one_of(
    st.sampled_from(["0" * 64, "g" * 64, "0" * 63, "0" * 65, "A" * 64]),
    st.text(max_size=70).filter(lambda s: all(c in "0123456789abcdefg" for c in s)),
)
_purposes = st.one_of(
    st.sampled_from(["helper TU", "", "  ", "support"]),
    st.text(max_size=20),
)


@st.composite
def _document(draw: st.DrawFn) -> dict[str, Any]:  # type: ignore[misc]
    """A ``[source]`` section in the shape the writers emit, fields fuzzed."""
    definitions: dict[str, Any] = {}
    for _ in range(draw(st.integers(0, 3))):
        file = draw(_files)
        symbol = draw(_symbols)
        module = draw(_modules)
        entry: dict[str, Any] = {"source_hash": draw(_digests), "evidence": draw(_evidence)}
        if draw(st.booleans()):
            entry[draw(st.sampled_from(["extra", "STATUS"]))] = draw(
                st.one_of(st.integers(), st.text(max_size=8))
            )
        if draw(st.booleans()) and entry:
            entry.pop(draw(st.sampled_from(list(entry))), None)
        definitions.setdefault(file, {}).setdefault(symbol, {})[module] = entry
    files: dict[str, Any] = {}
    for _ in range(draw(st.integers(0, 2))):
        file = draw(_files)
        module = draw(_modules)
        files.setdefault(file, {})[module] = {"purpose": draw(_purposes)}
    return {"definitions": definitions, "files": files}


@settings(max_examples=120, deadline=None)
@given(_document())
def test_document_validation_is_pair_consistent(document: dict[str, Any]) -> None:  # type: ignore[misc]
    """Accepted documents keep the lint's invariants; refusal is ValueError only."""
    try:
        records, files = validate_source_document(document)
    except ValueError:
        return
    for record in records:
        assert isinstance(record, AssemblyProvenance)
        assert record.file == record.file.strip() and record.file
        assert record.symbol.isascii() and record.symbol.isidentifier()
        assert len(record.source_hash) == 64
        assert set(record.source_hash) <= set("0123456789abcdef")
        assert record.evidence.strip() and len(record.evidence) <= 2000
    for purpose in files:
        assert isinstance(purpose, SourceFilePurpose)
        assert purpose.purpose.strip()
    # Pair: the two public entry points agree on the same document.
    assert validate_source_files(document["files"]) == files


@settings(max_examples=120, deadline=None)
@given(st.binary(max_size=512))
def test_arbitrary_store_bytes_drive_shared_harness(data: bytes) -> None:  # type: ignore[misc]
    """Raw/mutated store bytes through the shared Atheris body."""
    _drive(data)
    # Mutated seed text (structure-aware): keep the seed shape, flip bytes.
    if _SEED:  # ty: ignore[redundant-condition]
        mutated = bytearray(_SEED)
        for index, value in enumerate(data[:8]):
            mutated[(value * 7 + index) % len(mutated)] = value
        _drive(bytes(mutated))


def test_store_file_round_trip_or_refusal(tmp_path: Path) -> None:
    """Before-write/after-read: a rendered valid document reads back identically."""

    @given(_document())
    @settings(max_examples=60, deadline=None)
    def check(document: dict[str, Any]) -> None:  # type: ignore[misc]
        try:
            records, files = validate_source_document(document)
        except ValueError:
            _drive(tomlkit.dumps({"format": 3, "source": document}).encode())
            return
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        (root / SOURCE_PROVENANCE_FILENAME).write_text(
            tomlkit.dumps({"format": 3, "source": document}), encoding="utf-8"
        )
        assert load_source_provenance(root) == records
        assert load_source_files(root) == files
        assert load_source_provenance(root) == records

    check()


def test_seed_store_parses(tmp_path: Path) -> None:
    """The committed seed shape parses to its one definition and one purpose."""
    (tmp_path / SOURCE_PROVENANCE_FILENAME).write_bytes(_SEED)
    (records, files) = load_source_provenance(tmp_path), load_source_files(tmp_path)
    assert [(r.file, r.symbol, r.module) for r in records] == [("helpers.c", "fill0", "CLIENT")]
    assert [(f.file, f.module, f.purpose) for f in files] == [("support.c", "SERVER", "helper TU")]
    _drive(_SEED)


def test_written_store_reads_back(tmp_path: Path) -> None:
    """Pair across the persistence boundary: writer output -> reader identity."""
    source = tmp_path / "helpers.c"
    source.write_text("void fill0(void) { __asm { mov eax, 0 } }\n", encoding="utf-8")
    document_assembly(tmp_path, source, "fill0", "CLIENT", "Original macro")
    set_source_file(tmp_path, "support.c", "SERVER", "helper TU")
    records = load_source_provenance(tmp_path)
    assert [(r.file, r.symbol, r.module, r.evidence) for r in records] == [
        ("helpers.c", "fill0", "CLIENT", "Original macro")
    ]
    assert [(f.file, f.purpose) for f in load_source_files(tmp_path)] == [
        ("support.c", "helper TU")
    ]


def test_deeply_nested_store_is_refused(tmp_path: Path) -> None:
    """tomllib recurses on nesting; the reader must refuse, not crash, at depth."""
    depth = 600
    data = ("format = 3\nsource = " + "[" * depth + "]" * depth + "\n").encode()
    (tmp_path / SOURCE_PROVENANCE_FILENAME).write_bytes(data)
    with pytest.raises((ValueError, UnicodeError, RecursionError)):
        load_source_provenance(tmp_path)
    # The shared harness treats that refusal as clean (see fuzz module).
    _drive(data)


def test_missing_store_reads_empty(tmp_path: Path) -> None:
    assert load_source_provenance(tmp_path) == ()
    assert load_source_files(tmp_path) == ()
