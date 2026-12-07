"""Atheris (libFuzzer) target: PE ``.rsrc`` section extraction.

``rebrew.binary.resource._rsrc_bytes`` parses whatever executable the user
points ``rebrew binary resource compare``/``extract`` at through the LIEF
-backed binary loader, then checks the ``.rsrc`` section's raw span lies
inside the file.  Arbitrary bytes are only a crash when the loader reports
them (``UnsupportedBinaryFormat``/``ValueError``, both ``ValueError``
subclasses) or the span fits inside the file it came from: a payload that
is not the file's own slice at the reported ``file_offset``, a prior
byte-for-byte segment, or a report whose span overruns the file is a logic
bug the fuzzer must see, not pass over.  A no-section report must carry
no section info (the CLI adds ``present`` itself).

Same harness body and invariants as tests/test_property_resource.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the trust
boundary: the same bytes written to disk and parsed a second time yield
the same payload and acceptance.

    uv run --frozen --group fuzz --group dev python tests/fuzz_resource.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_resource.py tests/fixtures/mini_pe.exe -runs=1000

Seed corpus: tests/fixtures/mini_pe.exe (real committed shape, never
production traffic).
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import atheris  # type: ignore[import-untyped]

from rebrew.binary.resource import _rsrc_bytes

_SENTINEL = Path("rsrc-probe.bin")


def _run(blob: bytes) -> tuple[bytes | None, dict[str, object]] | None:
    """``_rsrc_bytes`` over *blob* on disk; ``None`` when it reports the file unparseable."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / _SENTINEL.name
        path.write_bytes(blob)
        try:
            return _rsrc_bytes(path)
        except ValueError:
            return None


def TestOneInput(data: bytes) -> None:
    """Only failure mode is ``ValueError``; a present payload is a slice of
    the file at ``file_offset``, bounded by ``virtual_size`` when reported,
    and identical -- accepted and payload alike -- on a second parse."""
    run = _run(data)
    if run is None:
        return
    raw, info = run
    if raw is None:
        assert info == {}, "missing section must report no section info"
        return
    file_offset = info["file_offset"]
    assert type(file_offset) is int and 0 <= file_offset <= len(data), (
        f"file_offset {file_offset!r} outside a {len(data)}-byte file"
    )
    assert data[file_offset : file_offset + len(raw)] == raw, (
        "payload is not the file's slice at the reported offset"
    )
    virtual_size = info.get("virtual_size")
    if type(virtual_size) is int:
        assert len(raw) <= virtual_size, (
            f"payload {len(raw)} bytes exceeds virtual_size {virtual_size}"
        )
    repeat = _run(data)
    assert repeat is not None, (
        "_rsrc_bytes parsed on the first run and rejected the same bytes on the second"
    )
    repeat_raw, repeat_info = repeat
    assert repeat_raw == raw, "second parse handed back different payload bytes"
    assert repeat_info.get("file_offset") == file_offset


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
