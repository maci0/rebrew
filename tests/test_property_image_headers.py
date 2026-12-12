"""Property-based fuzzing for compiler-image header extraction.

``ImageHeaders._extract`` unpacks the tar stream a container runtime
returns for an admitted compiler image onto the host.  A compromised or
spoofed image controls those bytes: member paths must never escape the
fresh extraction tree (``..``, absolute, backslash, symlink parents,
case-folding aliases), links and special files must be refused rather
than planted, and what lands on disk must match the extraction manifest
byte for byte.  Arbitrary bytes must fail only with ``ValueError`` (the
documented refusal; a pathologically deep member name may also surface
the host ``OSError``/``RecursionError`` verdict).

This sibling drives the same harness body as the Atheris target in
``tests/fuzz_image_headers.py`` (Hypothesis in CI, libFuzzer locally);
the container runtime and image digest are stubbed there so the tar
stream is the only input under test.

The generator is structure-aware: header-shaped members (files, dirs,
symlinks/hardlinks — absolute and write-through — devices, FIFOs,
traversal/absolute/backslash names, case-folding duplicates), plus
truncations, byte flips, and fully raw bytes.
"""

from __future__ import annotations

import io
import tarfile
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_image_headers import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_image_headers")


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for ty, plain at runtime)."""
    _run_one_input(data)


_MEMBER_NAMES = st.sampled_from(
    [
        "api.h",
        "inner.h",
        "sub/nested.h",
        "sub",
        "link/evil.h",
        "../escape.h",
        "/absolute.h",
        "dir/../../escape.h",
        "a\\b.h",
        "API.H",
        "api.h",
        "",
        ".",
    ]
)
_MEMBER_TYPES = st.sampled_from(
    [
        tarfile.REGTYPE,
        tarfile.DIRTYPE,
        tarfile.SYMTYPE,
        tarfile.LNKTYPE,
        tarfile.FIFOTYPE,
        tarfile.CHRTYPE,
    ]
)
_LINK_TARGETS = st.sampled_from(["/etc/passwd", "/tmp", "../outside", "inner.h", ""])


@st.composite
def _headers_bytes(draw: st.DrawFn) -> bytes:
    """A header-shaped tar with a forged link-first prefix, truncation, or flips."""
    buf = io.BytesIO()
    members: list[tuple[str, bytes, str, bytes]] = []
    if draw(st.booleans()):
        members.append(("link", tarfile.SYMTYPE, draw(_LINK_TARGETS), b""))
    for _ in range(draw(st.integers(0, 4))):
        members.append(
            (
                draw(_MEMBER_NAMES),
                draw(_MEMBER_TYPES),
                draw(_LINK_TARGETS),
                draw(st.binary(max_size=32)),
            )
        )
    try:
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, typ, link, payload in members:
                info = tarfile.TarInfo(name)
                info.type = typ
                info.linkname = link
                info.mode = draw(st.integers(0, 0o7777))
                info.mtime = draw(st.integers(0, 2**31 - 1))
                if typ == tarfile.REGTYPE:
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                else:
                    tf.addfile(info)
    except OSError, tarfile.TarError, ValueError:
        return draw(st.binary(max_size=128))
    blob = bytearray(buf.getvalue())
    style = draw(st.integers(0, 2))
    if style == 1 and blob:
        blob = blob[: draw(st.integers(0, len(blob)))]
    elif style == 2 and blob:
        for _ in range(draw(st.integers(1, 4))):
            blob[draw(st.integers(0, len(blob) - 1))] ^= draw(st.integers(1, 0xFF))
    return bytes(blob)


@settings(max_examples=60, deadline=None)
@given(_headers_bytes())
def test_image_headers_forged(data: bytes) -> None:  # type: ignore[misc]
    """Forged header tars: refusal or a manifest-exact tree, never an escape."""
    _drive(data)


@settings(max_examples=30, deadline=None)
@given(st.binary(max_size=512))
def test_image_headers_raw_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: refused cleanly, never a hang or a planted link."""
    _drive(data)


def test_seed_corpus_archive_passes() -> None:
    """The committed seeds run clean through the harness."""
    run_seed_corpus("image_headers", _drive, glob="*.tar")
