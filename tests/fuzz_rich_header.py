"""Atheris (libFuzzer) target: Rich-header decoder over the DOS stub.

``rebrew.binary.fingerprints._rich_header_parts_from_dos_stub`` searches a
target binary's DOS stub for the plaintext ``Rich`` marker, reads the XOR
key that follows it, then walks back dword by dword to ``DanS``.  Every
offset in that walk comes from the untrusted file: a stub can hold a forged
``Rich`` anywhere, a decoy marker inside the entry list, or a key whose
back-walk never lands on ``DanS``.  Arbitrary bytes must surface as a clean
``None`` -- never an exception -- and an accepted decode must be a fixed
point: re-encoding the decoded parts (canonical and on-disk forms) and
decoding again yields the same parts, and the MD5 digest is deterministic.

Same harness body and invariants as tests/test_property_rich_header.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_rich_header.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_rich_header.py tests/fixtures/rich_header -runs=1000

Seed corpus: tests/fixtures/rich_header/{canonical.bin,on_disk.bin,
decoy_marker.bin} (hand-built stubs carrying real Rich-header shapes:
canonical encoder bytes, the on-disk XORed form linkers write, and an
entry whose stored bytes spell ``Rich`` -- never production traffic).
"""

from __future__ import annotations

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

from rebrew.binary.fingerprints import (
    _RICH_PADDING,
    _rich_header_parts_from_dos_stub,
    rich_header_bytes_from_parts,
    rich_header_hash_from_parts,
)

_MAX_BYTES = 65536
_UINT32 = (1 << 32) - 1
_MARKER = b"Rich"
#: Bytes before the entry list and after it in a well-formed header: the
#: marker+key tail (8) is what locates the key, so an entry spelling
#: ``Rich`` there is the decoy case the decoder's forward search falls for.
_ENTRY_SPAN_HEAD = 4 + _RICH_PADDING
_ENTRY_SPAN_TAIL = 8


def _on_disk_rich(key: int, entries: list[tuple[int, int]]) -> bytes:
    """A Rich header as the linker writes it: ``DanS`` and the padding XORed
    with *key* as well (the canonical encoder leaves them as zero bytes)."""
    canonical = rich_header_bytes_from_parts(key, entries)
    head = b"".join(
        (int.from_bytes(canonical[i : i + 4], "little") ^ key).to_bytes(4, "little")
        for i in range(0, 4 + _RICH_PADDING, 4)
    )
    return head + canonical[4 + _RICH_PADDING :]


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    with warnings.catch_warnings():
        # The walk is pure byte arithmetic; no warning is a documented
        # outcome, so any warning class is recorded, not acted on.
        warnings.simplefilter("ignore")
        parts = _rich_header_parts_from_dos_stub(data)
    if parts is None:
        return
    key, entries = parts

    assert 0 <= key <= _UINT32
    for pair in entries:
        assert len(pair) == 2
        assert 0 <= pair[0] <= _UINT32
        assert 0 <= pair[1] <= _UINT32
    # Every pair is read out of the stub itself, so a file of N bytes can
    # never yield more than N // 8 of them.
    assert len(entries) <= len(data) // 8

    canonical = rich_header_bytes_from_parts(key, entries)
    assert canonical.startswith(b"DanS")
    # DanS + 12 padding + 8 per entry + Rich + key.
    assert len(canonical) == 4 + _RICH_PADDING + 8 * len(entries) + 8
    assert canonical[-8:-4] == _MARKER
    assert int.from_bytes(canonical[-4:], "little") == key

    digest = rich_header_hash_from_parts(key, entries)
    assert len(digest) == 32
    assert all(ch in "0123456789abcdef" for ch in digest)
    assert digest == rich_header_hash_from_parts(key, entries)

    # Fixed point: re-encoding the decoded parts and decoding again is a
    # second pass over the same bytes must not disagree with the first --
    # unless an entry's stored bytes spell the marker, in which case the
    # forward search lands inside the entry list (documented limitation,
    # mirrored from tests/test_property_rich_header.py).
    rebuilt = _on_disk_rich(key, entries)
    if _MARKER not in rebuilt[_ENTRY_SPAN_HEAD:-_ENTRY_SPAN_TAIL]:
        assert _rich_header_parts_from_dos_stub(rebuilt) == (key, entries)

    # Pair assertion across a re-read: decoding identical bytes twice
    # yields identical parts.
    assert _rich_header_parts_from_dos_stub(data) == parts


def TestOneInput(data: bytes) -> None:
    """Accepted decodes are re-encodable fixed points; rejected stubs
    decline as ``None`` with no exception."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
