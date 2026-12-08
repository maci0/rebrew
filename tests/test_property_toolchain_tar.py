"""Property-based fuzzing for pinned-toolchain download extraction.

``safe_extract_tar`` extracts the sha256-pinned archives ``rebrew toolchain
vendor`` downloads; ``validate_7z_listing`` gates its ``.7z`` sibling before
``7z x`` runs.  A compromised mirror controls these bytes after the pin has
already run (the pin is checked, then the archive is trusted), so: every
member must land inside the destination in both strip modes, links and
special files must never escape or plant through a link, a crafted listing
must refuse ``..``/absolute/drive/symlink members, and arbitrary bytes must
fail only with ``ToolchainError`` or ``tarfile.TarError`` — the vendor
caller maps exactly those to a retryable abort and lets anything else
crash with a traceback and a partial tree.

This sibling drives the same harness body as the Atheris target in
``tests/fuzz_toolchain_tar.py`` (Hypothesis in CI, libFuzzer locally).

The generator is structure-aware: tar members drawn from the layouts
``test_toolchain`` pins (files, dirs, links of every type, traversal and
absolute names, odd modes) compressed plain/gz/bz2/xz, plus truncations,
byte flips, raw bytes, and 7z listing lines (``Path =``/``Attributes =``
pairs with hostile names and link flags).
"""

from __future__ import annotations

import importlib.util
import io
import tarfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.compiler.toolchain import ToolchainError
from rebrew.toolchain_cli.vendor import safe_extract_tar

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_toolchain_tar import run_one_input as _run_one_input
else:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_toolchain_tar", Path(__file__).with_name("fuzz_toolchain_tar.py")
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
        "package/bin/compiler",
        "package/bin/readme.txt",
        "topfile.txt",
        "package/",
        "../evil",
        "a/../../evil",
        "/tmp/evil_probe",
        "package/link",
        "package/bin/link",
        "a/b/../../c",
        "./package/file",
        "package//double",
        "",
        ".",
        "..",
        "package/../escape",
    ]
)
_MEMBER_TYPES = st.sampled_from(
    [tarfile.REGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE]
)
_LINK_TARGETS = st.sampled_from(
    ["compiler", "../outside", "/etc/passwd", "/tmp", "a/b", "", "..", "bin/compiler"]
)


@st.composite
def _tar_bytes(draw: st.DrawFn) -> bytes:
    """A tar (plain/gz/bz2/xz) of forged members, optionally truncated/flipped."""
    count = draw(st.integers(0, 4))
    members: list[tuple[str, int, str, bytes]] = []
    for _ in range(count):
        payload = draw(st.binary(max_size=48)) if draw(st.booleans()) else b"x"
        members.append(
            (
                draw(_MEMBER_NAMES),
                draw(_MEMBER_TYPES),
                draw(_LINK_TARGETS),
                payload,
            )
        )
    mode = draw(st.sampled_from(["w", "w:gz", "w:bz2", "w:xz"]))
    buf = io.BytesIO()
    try:
        with tarfile.open(fileobj=buf, mode=mode) as tf:
            for name, typ, link, payload in members:
                info = tarfile.TarInfo(name)
                info.type = typ
                info.linkname = link
                info.mtime = draw(st.integers(0, 2**31 - 1))
                if typ == tarfile.REGTYPE:
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                else:
                    tf.addfile(info)
    except OSError, tarfile.TarError, ValueError:
        return draw(st.binary(max_size=128))
    blob = bytearray(buf.getvalue())
    style = draw(st.integers(0, 3))
    if style == 1 and blob:
        blob = blob[: draw(st.integers(0, len(blob)))]
    elif style == 2 and blob:
        for _ in range(draw(st.integers(1, 4))):
            blob[draw(st.integers(0, len(blob) - 1))] ^= draw(st.integers(1, 0xFF))
    return b"T" + bytes(blob)


_LISTING_PATHS = st.sampled_from(
    [
        "mingw64/bin/gcc.exe",
        "mingw64/bin",
        "../evil",
        "/abs/path",
        "C:\\evil\\file.exe",
        "a/b/../../c",
        "a/link",
        "",
        ".",
        "a\\b\\..\\c",
        "C:evil",
    ]
)
_LISTING_ATTRS = st.sampled_from(["A", "D", "l", "Dl", "A l", ""])


@st.composite
def _listing_bytes(draw: st.DrawFn) -> bytes:
    """A ``7z l``-shaped listing with forged Path/Attributes pairs."""
    blocks = draw(st.lists(st.tuples(_LISTING_PATHS, _LISTING_ATTRS), max_size=3))
    text = "\n\n".join(f"Path = {path}\nAttributes = {attrs}" for path, attrs in blocks)
    if draw(st.booleans()):
        text += "\n"
    return b"Z" + text.encode("utf-8", "surrogateescape")


@settings(max_examples=60, deadline=None)
@given(_tar_bytes())
def test_toolchain_tar_forged_members(data: bytes) -> None:
    """Forged tars: ToolchainError/TarError or a contained, re-extractable tree."""
    _drive(data)


@settings(max_examples=30, deadline=None)
@given(st.binary(max_size=512))
def test_toolchain_tar_raw_bytes(data: bytes) -> None:
    """Arbitrary bytes: refused cleanly, never a bare EOFError/ValueError."""
    _drive(b"T" + data)


@settings(max_examples=60, deadline=None)
@given(_listing_bytes())
def test_toolchain_7z_listing_forged(data: bytes) -> None:
    """Forged listings: ToolchainError or contained entries, deterministically."""
    _drive(data)


def test_seed_corpus_archives_pass() -> None:
    """Every committed seed extracts or refuses cleanly through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "toolchain_tar"
    tar_seeds = sorted(corpus.glob("*.tar*"))
    assert tar_seeds, "toolchain_tar seed corpus must not be empty"
    for seed in tar_seeds:
        _drive(b"T" + seed.read_bytes())
    listing = corpus / "7z_listing.txt"
    assert listing.is_file()
    _drive(b"Z" + listing.read_bytes())


@pytest.mark.parametrize("seed", ["empty-symlink-cycle-1.tar.bz2", "empty-symlink-cycle-2.tar.bz2"])
@pytest.mark.parametrize("strip", [0, 1])
def test_empty_symlink_target_is_refused(tmp_path: Path, seed: str, strip: int) -> None:
    """Hypothesis's saved inputs: symlink ``package/`` -> ``""`` sent tarfile's
    link fallback back to the same member until RecursionError."""
    archive = Path(__file__).parent / "fixtures" / "toolchain_tar" / seed
    with pytest.raises(ToolchainError, match="refusing"):
        safe_extract_tar(archive, tmp_path / "out", strip_components=strip)
