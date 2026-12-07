"""Property-based fuzzing for the experimental unshare image unpacker.

``compiler.unshare._unpack`` extracts the rootfs tar a container runtime
exports for an admitted image into a staged rootfs.  A compromised image
must not write through a link, plant a device/FIFO, escape via
``..``/absolute members, or make a later member land outside the root
through an earlier symlink; absolute symlinks (container paths) are
legitimate and installed only after every regular byte, so file bytes —
not link targets — are what must stay inside.  Arbitrary bytes must fail
only with ``UnshareError``/``tarfile.TarError`` (the callers wrap exactly
those; a forged duplicate member may still surface a host ``OSError``
verdict) and an accepted tree holds no byte outside the destination.

This sibling drives the same harness body as the Atheris target in
``tests/fuzz_unshare_tar.py`` (Hypothesis in CI, libFuzzer locally).

The generator is structure-aware: rootfs-shaped members (files, dirs,
symlinks/hardlinks — absolute, relative and escaping — devices, FIFOs,
traversal/absolute names, odd modes/mtimes), an optional leading symlink
that later members try to write through, plus truncations, byte flips,
and fully raw bytes.
"""

from __future__ import annotations

import importlib.util
import io
import tarfile
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_unshare_tar import run_one_input as _run_one_input
else:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_unshare_tar", Path(__file__).with_name("fuzz_unshare_tar.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_MEMBER_NAMES = st.sampled_from(
    [
        "bin/tool",
        "bin",
        "tool",
        "link/payload",
        "link/new/nested",
        "../escape",
        "/absolute",
        "dir/../../escape",
        "usr/bin/gcc",
        "",
        ".",
        "dev",
        "a/b/c",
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
_LINK_TARGETS = st.sampled_from(["/bin/tool", "/etc", "../outside", "tool", "", "a/b"])


@st.composite
def _rootfs_bytes(draw: st.DrawFn) -> bytes:
    """A rootfs-shaped tar with a forged link-first prefix, truncation, or flips."""
    buf = io.BytesIO()
    members: list[tuple[str, int, str, bytes]] = []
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
@given(_rootfs_bytes())
def test_unshare_rootfs_forged(data: bytes) -> None:
    """Forged rootfs tars: UnshareError/TarError or bytes only inside the root."""
    _drive(data)


@settings(max_examples=30, deadline=None)
@given(st.binary(max_size=512))
def test_unshare_rootfs_raw_bytes(data: bytes) -> None:
    """Arbitrary bytes: refused cleanly (UnshareError/TarError), never a hang."""
    _drive(data)


def test_seed_corpus_archive_passes() -> None:
    """The committed seed unpacks through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "unshare_tar"
    seeds = sorted(corpus.glob("*.tar"))
    assert seeds, "unshare_tar seed corpus must not be empty"
    for seed in seeds:
        _drive(seed.read_bytes())
