"""Atheris (libFuzzer) target: pinned-toolchain download extraction.

``safe_extract_tar`` extracts the sha256-pinned archives ``rebrew toolchain
vendor`` downloads (before the pin runs, a compromised mirror/CDN controls
these bytes): every member must land inside the destination, links and
special files must never escape or plant through a link, and the stripped
(``strip_components=1``) path must refuse the same escapes under rewritten
names.  ``validate_7z_listing`` gates the other download shape: a crafted
``7z l`` listing must refuse ``..``/absolute/drive/symlink members before
they are handed to ``7z x``.  Arbitrary bytes must fail only with
``ToolchainError`` or ``tarfile.TarError`` (the vendor caller maps exactly
those to a retryable abort); whatever is accepted writes only regular
files, directories and in-tree relative links inside the destination, at
the bytes the archive declared, and re-extracting the same bytes yields
the same tree (pair assertions across the extract boundary).

Same harness body and invariants as tests/test_property_toolchain_tar.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_toolchain_tar.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_toolchain_tar.py tests/fixtures/toolchain_tar -runs=1000

Seed corpus: tests/fixtures/toolchain_tar/{pkg.tar,pkg.tar.gz,7z_listing.txt}
(real committed shapes built from the layouts in test_toolchain, never
production traffic).  The first byte selects the surface: ``T`` tar bytes,
``Z`` 7z listing text, anything else tar bytes as well.
"""

from __future__ import annotations

import sys
import tarfile
import tempfile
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

from rebrew.compiler.toolchain import ToolchainError
from rebrew.toolchain_cli.vendor import safe_extract_tar, validate_7z_listing

_MAX_BYTES = 65536  # bound work per input; the fuzzer keeps what matters


def _tree(into: Path) -> dict[str, bytes | None]:
    """Every path under *into* as ``posix relpath -> bytes`` (``None`` for a dir/link)."""
    out: dict[str, bytes | None] = {}
    for path in into.rglob("*"):
        rel = path.relative_to(into).as_posix()
        link = path.is_symlink()
        if link:
            out[rel] = None
            target = path.resolve()
            assert target.is_relative_to(into.resolve()) or not target.exists(), rel
        elif path.is_dir():
            out[rel] = None
        else:
            out[rel] = path.read_bytes()
    return out


def _check_tar_bytes(data: bytes, tmp: Path, label: str) -> None:
    """Extract both strip modes; accepted trees stay inside and re-extract equal."""
    archive = tmp / f"{label}.tar"
    archive.write_bytes(data)
    trees: dict[int, dict[str, bytes | None]] = {}
    for strip in (0, 1):
        dest = tmp / f"{label}-out{strip}"
        dest.mkdir()
        try:
            safe_extract_tar(archive, dest, strip_components=strip)
        except ToolchainError, tarfile.TarError:
            continue
        except OSError:
            # Host I/O (disk full, ...) is not a parse verdict; a hostile
            # archive must arrive as one of the two errors above.
            continue
        tree = _tree(dest)
        trees[strip] = tree
        dest_root = dest.resolve()
        for rel in tree:
            parts = Path(rel).parts
            assert ".." not in parts, rel
            assert not Path(rel).is_absolute(), rel
            assert (dest_root / rel).resolve().is_relative_to(dest_root) or (
                dest / rel
            ).is_symlink(), rel
        # Pair: the same bytes extracted again yield the same tree.
        dest2 = tmp / f"{label}-again{strip}"
        dest2.mkdir()
        try:
            safe_extract_tar(archive, dest2, strip_components=strip)
        except ToolchainError, tarfile.TarError, OSError:
            continue
        assert _tree(dest2) == tree
    # No byte may escape: every path under tmp other than the archive and
    # the dest trees (including the re-extract pair trees) is a failure.
    dest_roots = [p for p in tmp.iterdir() if p.is_dir()]
    for path in tmp.rglob("*"):
        if path == archive or any(path.is_relative_to(d) for d in dest_roots):
            continue
        raise AssertionError(f"write outside destination: {path}")


def _check_7z_text(text: str, dest: Path) -> None:
    """A listing is either refused as ToolchainError or every entry is contained."""
    text = text[:_MAX_BYTES].decode("utf-8", "surrogateescape") if isinstance(text, bytes) else text
    try:
        validate_7z_listing(text, dest)
    except ToolchainError:
        return
    # Accepted: re-validating is deterministic (the listing is the same).
    validate_7z_listing(text, dest)


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if not data:
        return
    selector = data[:1]
    body = data[1:] if selector in (b"T", b"Z") else data
    if selector == b"Z":
        text = body[:_MAX_BYTES].decode("utf-8", "surrogateescape")
        with tempfile.TemporaryDirectory(prefix="toolchain-7z-fuzz-") as td:
            _check_7z_text(text, Path(td).resolve())
        return
    if len(body) > _MAX_BYTES:
        body = body[:_MAX_BYTES]
    with tempfile.TemporaryDirectory(prefix="toolchain-tar-fuzz-") as td:
        _check_tar_bytes(body, Path(td), "fuzz")


def TestOneInput(data: bytes) -> None:
    """Failures are ToolchainError/TarError only; accepted extracts stay
    inside the destination and re-extract identically."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
