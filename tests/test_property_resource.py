"""Hypothesis property tests for rebrew.binary.resource._rsrc_bytes.

Same harness body and invariants as tests/fuzz_resource.py (Atheris/
libFuzzer drives it locally; this file is the CI twin).  Arbitrary bytes
either yield a ``.rsrc`` payload or refuse with ``ValueError`` -- never
another exception escaping the loader, and never a payload that is not
the file's own slice at the reported ``file_offset`` or that exceeds the
section's ``virtual_size``.

    uv run --frozen --group dev pytest tests/test_property_resource.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from rebrew.binary.resource import _rsrc_bytes

# Seed bytes read once per process instead of per hypothesis example.
_SEED_PATH = Path(__file__).parent / "fixtures" / "mini_pe.exe"
_SEED = _SEED_PATH.read_bytes() if _SEED_PATH.exists() else b""


def _run(blob: bytes) -> tuple[bytes | None, dict[str, object]] | None:
    """``_rsrc_bytes`` over *blob* on disk; ``None`` when it reports the file unparseable."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "rsrc-probe.bin"
        path.write_bytes(blob)
        try:
            return _rsrc_bytes(path)
        except ValueError:
            return None


def _check(blob: bytes) -> None:
    run = _run(blob)
    if run is None:
        return
    raw, info = run
    if raw is None:
        assert info == {}, "missing section must report no section info"
        return
    file_offset = info["file_offset"]
    assert type(file_offset) is int and 0 <= file_offset <= len(blob), (
        f"file_offset {file_offset!r} outside a {len(blob)}-byte file"
    )
    assert blob[file_offset : file_offset + len(raw)] == raw, (
        "payload is not the file's slice at the reported offset"
    )
    virtual_size = info.get("virtual_size")
    if type(virtual_size) is int:
        assert len(raw) <= virtual_size, (
            f"payload {len(raw)} bytes exceeds virtual_size {virtual_size}"
        )
    repeat = _run(blob)
    assert repeat is not None, (
        "_rsrc_bytes parsed on the first run and rejected the same bytes on the second"
    )
    repeat_raw, repeat_info = repeat
    assert repeat_raw == raw, "second parse handed back different payload bytes"
    assert repeat_info.get("file_offset") == file_offset


class TestRsrcBytes:
    @given(st.binary(max_size=4096))
    def test_arbitrary_bytes(self, data: bytes) -> None:  # type: ignore[misc]
        _check(data)

    @given(st.binary(max_size=4096))
    def test_truncated_seed(self, data: bytes) -> None:  # type: ignore[misc]
        blob = _SEED
        _check(blob[: len(data) % (len(blob) + 1)] if blob else data)
