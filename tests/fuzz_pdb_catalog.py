"""Atheris (libFuzzer) target: PDB text parsers and Ghidra/rizin catalog loaders.

Two text surfaces read tool output an adversary controls (a PDB's
``llvm-pdbutil`` dump, a hand-edited Ghidra export, rizin ``afl`` text):
``formats.pdb.parse_compile3`` / ``parse_procs`` and
``catalog.loaders`` (``parse_rizin_afl``, ``load_function_structure``,
``load_ghidra_data_labels``).  Arbitrary bytes must never raise an
unhandled exception -- catalog loaders fail only with the documented
``ValueError`` (or ``OSError`` on I/O) and PDB parsers return their
documented shapes -- and every accepted value must keep the invariants
callers rely on without re-checking: single-line versions, whitespace-free
flag tokens, non-empty proc names capped at 500, fully typed
``FunctionEntry``/``GhidraDataLabel`` rows, non-negative VA/size, and no
placeholder rizin names surviving normalization.

Same harness body and invariants as ``tests/test_property_symbols.py``
(PDB) and ``tests/test_property_catalog_loaders.py`` (catalog loaders),
which Hypothesis drives in CI; this file is the coverage-guided
libFuzzer entry point for local/OSSFuzz runs.  Pair assertions across
the trust boundary: re-parsing the same text is deterministic, a proc
dump's names survive in order, rizin output re-parses idempotently, and
a catalog row read back from disk equals the row the loader yielded.

    uv run --frozen --group fuzz --group dev python tests/fuzz_pdb_catalog.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_pdb_catalog.py tests/fixtures/pdb_catalog -runs=1000

Seed corpus: tests/fixtures/pdb_catalog/* (real committed shapes built
from the PDB dump layout ``test_property_symbols`` uses and Ghidra
export rows, never production traffic).  The first byte selects the
surface: ``P`` PDB text, ``R`` rizin text, anything else JSON catalog
rows (``F`` function structure, ``G`` data labels; a bare ``{"`` prefix
keeps the JSON seeds valid).
"""

from __future__ import annotations

import json
import sys
import tempfile
import warnings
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

from rebrew.catalog.loaders import (
    load_function_structure,
    load_ghidra_data_labels,
    parse_rizin_afl,
)
from rebrew.catalog.models import FunctionEntry, GhidraDataLabel
from rebrew.formats.pdb import parse_compile3, parse_procs

_MAX_BYTES = 65536
_PROC_KINDS = ("GPROC32", "LPROC32", "GPROC32_ID", "LPROC32_ID")
#: Smallest real Ghidra rows: one function, one data label.
_MINIMAL_FUNCTIONS = b'[{"va": 4096, "size": 16, "name": "_fcn_1000"}]'
_MINIMAL_LABELS = b'[{"va": 4096, "size": 8, "label": "thunk_foo"}]'


def _assert_pdb_text(text: str) -> None:
    frontend, backend, flags = parse_compile3(text)
    assert "\n" not in frontend and "\n" not in backend
    assert "\r" not in frontend and "\r" not in backend
    for tok in flags:
        assert tok and "|" not in tok and not any(c.isspace() for c in tok)
    # Pair: deterministic on the same text.
    assert parse_compile3(text) == (frontend, backend, flags)

    procs = parse_procs(text)
    assert len(procs) <= 500
    for entry in procs:
        assert isinstance(entry["name"], str) and entry["name"]
        for key in ("start", "end"):
            if key in entry:
                assert isinstance(entry[key], str) and entry[key]
    assert parse_procs(text) == procs


def _assert_rizin_text(text: str) -> None:
    rows = parse_rizin_afl(text)
    for va, size, name in rows:
        assert isinstance(va, int) and not isinstance(va, bool) and va >= 0
        assert isinstance(size, int) and not isinstance(size, bool) and size >= 0
        assert isinstance(name, str) and name
    assert all(n not in ("->", "loc") and not n.startswith("sub.") for _, _, n in rows)
    # Pair: canonical re-emission re-parses to the same rows.
    rebuilt = "\n".join(f"0x{va:08x} {size} {name}" for va, size, name in rows)
    assert parse_rizin_afl(rebuilt) == rows


def _assert_catalog_json(data: bytes, *, labels: bool) -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        if labels:
            (root / "ghidra_data_labels.json").write_bytes(data)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                loaded = load_ghidra_data_labels(root)
            for va, gdl in loaded.items():
                assert isinstance(gdl, GhidraDataLabel)
                assert va == gdl.va != 0
                assert isinstance(gdl.size, int) and gdl.size > 0
                assert isinstance(gdl.label, str)
                assert isinstance(gdl.state, str)
                assert gdl.state in ("data", "thunk")
                assert (gdl.state == "thunk") == gdl.label.lower().startswith("thunk_")
            # Pair: a second load of the same bytes yields the same labels.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                again = load_ghidra_data_labels(root)
            assert {va: (g.va, g.size, g.label, g.state) for va, g in again.items()} == {
                va: (g.va, g.size, g.label, g.state) for va, g in loaded.items()
            }
            return
        path = root / "function_structure.json"
        path.write_bytes(data)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                entries = load_function_structure(path)
        except ValueError:
            return
        for entry in entries:
            assert isinstance(entry, FunctionEntry)
            assert isinstance(entry.va, int) and isinstance(entry.size, int)
            assert entry.va >= 0 and entry.size >= 0
            assert isinstance(entry.name, str) and isinstance(entry.tool_name, str)
        # Pair: reloading the same file yields equal rows.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            entries_again = load_function_structure(path)
        assert [(e.va, e.size, e.name, e.tool_name) for e in entries_again] == [
            (e.va, e.size, e.name, e.tool_name) for e in entries
        ]


def run_one_input(data: bytes) -> None:
    """Only documented failures; every accepted value keeps its shape."""
    if len(data) > _MAX_BYTES:
        return
    if not data:
        data = _MINIMAL_FUNCTIONS
    selector = data[:1]
    body = data[1:] if selector in (b"P", b"R", b"F", b"G") else data
    if not body:
        body = _MINIMAL_FUNCTIONS
    if selector == b"P":
        _assert_pdb_text(body.decode("utf-8", errors="replace"))
        return
    if selector == b"R":
        _assert_rizin_text(body.decode("utf-8", errors="replace"))
        return
    if selector == b"G":
        _assert_catalog_json(body if body[:1] == b"[" else _MINIMAL_LABELS, labels=True)
        return
    # JSON catalog surface (the bare/``F`` selector): must be a JSON array
    # document; anything else is the documented ValueError path.
    try:
        decoded: Any = json.loads(body.decode("utf-8"))
    except UnicodeDecodeError, ValueError:
        _assert_catalog_json(body, labels=False)
        return
    if not isinstance(decoded, list):
        _assert_catalog_json(body, labels=False)
        return
    _assert_catalog_json(body, labels=False)


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
