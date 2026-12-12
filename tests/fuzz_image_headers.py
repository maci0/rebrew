"""Atheris (libFuzzer) target: compiler-image header-tree extraction.

``ImageHeaders._extract`` runs ``tar -cf -`` inside an admitted compiler
image and unpacks the stream the container hands back onto the host: a
compromised or spoofed image controls these bytes, so member paths must
never escape the fresh extraction tree (``..``, absolute, backslash,
symlink parents, case-folding aliases), links and special files must be
refused rather than planted, and what lands on disk must be exactly what
the extraction manifest recorded.  Arbitrary bytes must fail only with
``ValueError`` (the documented refusal; a pathologically deep member
name may also surface the host ``OSError``/``RecursionError`` verdict)
and an accepted tree re-verifies against its manifest and re-extracts
identically.

Same harness body and invariants as tests/test_property_image_headers.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  The container runtime and image
digest are stubbed so the tar stream is the only input under test.

    uv run --frozen --group fuzz --group dev python tests/fuzz_image_headers.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_image_headers.py tests/fixtures/image_headers -runs=1000

Seed corpus: tests/fixtures/image_headers/*.tar (real committed shapes
built from the layouts in test_image_headers, never production traffic).
"""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from fuzz_harness import run_main

from rebrew.compiler.image_headers import ImageHeaders

_MAX_BYTES = 65536  # bound work per input; the fuzzer keeps what matters
_IMAGE = "sha256:" + "a" * 64
_PROFILE = "msvc-6.0-sp5-pp"
_REFUSALS = (ValueError, OSError, RecursionError)


def _tree(root: Path) -> dict[str, bytes]:
    """Regular-file bytes under *root* by posix relpath; symlinks fail the harness."""
    out: dict[str, bytes] = {}
    for path in root.rglob("*"):
        assert not path.is_symlink(), f"symlink planted in header tree: {path}"
        if path.is_file():
            out[path.relative_to(root).as_posix()] = path.read_bytes()
    return out


def _extract(
    archive: bytes, profile: str = _PROFILE
) -> tuple[dict[str, bytes], dict[str, str]] | None:
    """One stubbed-runtime extraction; ``None`` on refusal, else (tree, manifest).

    The ``ImageHeaders`` instance stays alive for the whole call: freeing
    it early deletes its temporary tree before the caller can inspect it.
    """

    def run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if list(args)[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0, stdout=_IMAGE.encode(), stderr=b"")
        return subprocess.CompletedProcess(args, 0, stdout=archive, stderr=b"")

    try:
        with (
            patch("rebrew.compiler.image_headers.run_process_group", run),
            patch("rebrew.compiler.image_headers.cached_image_digest", return_value=_IMAGE),
            ImageHeaders(runtime="docker") as images,
        ):
            root = images.get(profile, runtime="docker")
            images.verify()
            entry = images.trees[("docker", profile)]
            return _tree(root), dict(entry["manifest"])
    except _REFUSALS:
        return None


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if not data:
        return
    raw = data[:_MAX_BYTES]
    with tempfile.TemporaryDirectory(prefix="image-headers-fuzz-") as td:
        base = Path(td)
        guard = base / "sentinel.txt"
        guard.write_bytes(b"ORIGINAL")
        first = _extract(raw)
        if first is not None:
            tree, manifest = first
            for rel, digest in manifest.items():
                assert rel in tree, rel
                assert hashlib.sha256(tree[rel]).hexdigest() == digest, rel
            assert set(tree) == set(manifest)
            # Pair across the extraction boundary: the same stream into a
            # fresh tree yields the same files and manifest.
            assert _extract(raw) == first
        # Containment: the sentinel survives and nothing else appeared in
        # the scratch tree the image stream could have escaped into.
        assert guard.read_bytes() == b"ORIGINAL"
        assert {p.relative_to(base).as_posix() for p in base.rglob("*")} == {"sentinel.txt"}


def TestOneInput(data: bytes) -> None:
    """Failures are refusals; accepted trees verify and re-extract identically."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
