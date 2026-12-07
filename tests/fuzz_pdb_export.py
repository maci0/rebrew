"""Atheris (libFuzzer) target: PDB CodeView identity reader and C type mapper.

``rebrew.binary.pdb_export`` stamps a synthetic PDB with the identity the
target PE's debug directory names: ``read_debug_identity`` reads RSDS
(GUID/age) and NB10 (signature/age/path) records out of an arbitrary,
possibly forged PE, and ``TypeTable.type_for`` turns C type spellings from
metadata into CodeView type indices.  Both read untrusted input: a hostile
record must read as ``none`` (or a self-consistent identity), never raise
past LIEF, and a hostile type spelling must stay untyped or land inside
the 32-bit CodeView size field, never overflow it.

Same harness body and invariants as ``tests/test_fuzz_pdb_export.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  The pre-existing Hypothesis tests
in ``tests/test_pdb_export.py`` covered only a 200-example
arbitrary-record drive through fixed-shape records; ``TypeTable`` had
example tests only.

    uv run --frozen --group fuzz --group dev python tests/fuzz_pdb_export.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_pdb_export.py tests/fixtures/pdb_export -runs=1000

Seed corpus: ``tests/fixtures/pdb_export/{rsds.exe,nb10.exe,plain.exe}``
(minimal PEs carrying real RSDS/NB10/no debug records, never production
traffic).  The first byte selects the surface (bit 0): even builds a PE
around the rest of the input as its CodeView record (and also parses the
raw input directly); odd decodes the rest lossily as a C type spelling.
"""

from __future__ import annotations

import re
import struct
import sys
import warnings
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

import lief

from rebrew.binary.pdb_export import DebugIdentity, TypeTable, read_debug_identity

_MAX_BYTES = 65536
_MAX_RECORD = 4096
_MAX_TYPE_CHARS = 512
_UINT32 = (1 << 32) - 1
_GUID_RE = re.compile(r"^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$")
_ZERO_GUID = "{00000000-0000-0000-0000-000000000000}"
#: Known sizes the corpus draws from: absent, zero, negative, huge.
_KNOWN_SIZES: tuple[int | None, ...] = (None, 0, 4, -4, 10, 1 << 32, (1 << 64) - 1)
_CODE = b"\xc3" * 0x20


_PE_BUILDER = Path(__file__).resolve().parent


def _pe_with_codeview(record: bytes) -> bytes:
    """A minimal PE32 whose debug directory holds *record* as its CodeView entry."""
    if str(_PE_BUILDER) not in sys.path:
        sys.path.insert(0, str(_PE_BUILDER))
    from bin_util import make_pe

    return make_pe(_CODE, codeview=record if record else None)


def _assert_identity(identity: DebugIdentity) -> None:
    assert identity.kind in {"rsds", "nb10", "none"}
    assert _GUID_RE.match(identity.guid), identity.guid
    assert 0 <= identity.signature <= _UINT32
    assert identity.age >= 0
    name = identity.pdb_name
    assert "\\" not in name and "/" not in name
    assert name not in {".", ".."}
    assert all(ord(ch) >= 0x20 for ch in name)
    if identity.kind != "rsds":
        assert identity.guid == _ZERO_GUID
    if identity.kind == "none":
        assert identity == DebugIdentity(kind="none")


def _parse(image: bytes) -> DebugIdentity | None:
    """``read_debug_identity`` over a LIEF parse; ``None`` when LIEF declines."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        pe = lief.PE.parse(list(image))
    if pe is None:
        return None
    return read_debug_identity(pe, image)


def _assert_pe_surface(body: bytes) -> None:
    record = body[:_MAX_RECORD]
    image = _pe_with_codeview(record)
    identity = _parse(image)
    assert identity is not None, "the builder's own PE must parse"
    _assert_identity(identity)
    if record[:4] == b"NB10" and identity.kind == "nb10":
        # Pair across the trust boundary: signature/age are the record's own
        # header words, read at the record offset the directory names.
        assert len(record) >= 16
        _magic, _off, signature, age = struct.unpack_from("<4sIII", record)
        assert (identity.signature, identity.age) == (signature, age)
    # Pair: re-parsing identical bytes yields the identical identity.
    again = _parse(image)
    assert again == identity
    # Direct surface: the raw bytes as a whole file must also never raise
    # past a successful LIEF parse (LIEF itself declining is the refusal).
    direct = _parse(body)
    if direct is not None:
        _assert_identity(direct)
        assert _parse(body) == direct


def _assert_type_surface(body: bytes, *, pointer_size: int) -> None:
    text = body.decode("utf-8", errors="replace")[:_MAX_TYPE_CHARS]
    known = _KNOWN_SIZES[sum(body) % len(_KNOWN_SIZES)] if body else None
    table = TypeTable(pointer_size=pointer_size)
    index = table.type_for(text, known)
    assert isinstance(index, int) and not isinstance(index, bool)
    assert 0 <= index <= _UINT32
    for record in table.records:
        if record["Kind"] == "LF_ARRAY":
            size = record["Array"]["Size"]
            assert isinstance(size, int) and 0 <= size <= _UINT32
        elif record["Kind"] == "LF_POINTER":
            assert isinstance(record["Pointer"]["ReferentType"], int)
            assert record["Pointer"]["ReferentType"] >= 0
        else:
            raise AssertionError(f"unexpected record kind {record['Kind']!r}")
    if index:
        size = table.size_of(index)
        assert size is None or 0 <= size <= _UINT32
    # Pair: a fresh table answers identically, and re-asking a typed spelling
    # reuses its record instead of appending a duplicate.
    repeat = TypeTable(pointer_size=pointer_size)
    assert repeat.type_for(text, known) == index
    assert repeat.records == table.records
    if index:
        count = len(table.records)
        assert table.type_for(text, known) == index
        assert len(table.records) == count


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    if not data:
        data = b"\x01int"
    selector, body = data[0], data[1:]
    if selector & 1:
        _assert_type_surface(body, pointer_size=8 if selector & 2 else 4)
    else:
        _assert_pe_surface(body)


def TestOneInput(data: bytes) -> None:
    """Accepted identities are self-consistent; hostile records and type
    spellings never raise and never overflow their 32-bit fields."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
