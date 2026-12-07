"""Atheris (libFuzzer) target: untrusted project-archive unpacker.

``unpack_project_archive`` unpacks an uploaded tar/zip into a project
directory; the ops importer maps only ``ProjectArchiveError`` to a refusal,
so every other escape from ``zipfile``/``tarfile``/a decompressor is a crash
on untrusted input.  Same harness body and invariants as
``tests/test_property_project_archive.py`` (Hypothesis drives it in CI; this
file is the coverage-guided libFuzzer entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_project_archive.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_project_archive.py tests/fixtures/project_archive -runs=1000

Seed corpus: ``tests/fixtures/project_archive/{project.tar,project.tar.gz,
project.zip}`` (real committed shapes, never production traffic).
"""

from __future__ import annotations

import stat
import sys
import tempfile
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import atheris  # type: ignore[import-untyped]

from rebrew.ops.core import ENGINE_STATE_DIRS
from rebrew.project_archive import (
    ARCHIVE_MAX_BYTES,
    ARCHIVE_MAX_NAME_BYTES,
    ARCHIVE_MAX_NAME_PART_BYTES,
    PROJECT_CONFIG,
    ProjectArchiveError,
    unpack_project_archive,
)
from rebrew.utils import portable_path_parts


def _tree(into: Path) -> dict[str, bytes | None]:
    """Every path under *into* as ``posix relpath -> bytes`` (``None`` for a directory)."""
    out: dict[str, bytes | None] = {}
    for path in into.rglob("*"):
        rel = path.relative_to(into).as_posix()
        assert not path.is_symlink(), f"symlink written: {rel}"
        out[rel] = None if path.is_dir() else path.read_bytes()
    return out


def _assert_tree_invariants(into: Path, root: Path) -> dict[str, bytes | None]:
    tree = _tree(into)
    assert (root / PROJECT_CONFIG).is_file()
    total = 0
    for rel, data in tree.items():
        parts = portable_path_parts(unicodedata.normalize("NFC", rel))
        assert parts, rel
        assert "/".join(parts) == rel
        assert not ENGINE_STATE_DIRS.intersection(parts), rel
        assert max(len(part.encode()) for part in parts) <= ARCHIVE_MAX_NAME_PART_BYTES
        assert len(rel.encode()) <= ARCHIVE_MAX_NAME_BYTES
        if data is not None:
            total += len(data)
            assert stat.S_IMODE((into / rel).stat().st_mode) == 0o644, rel
    assert total <= ARCHIVE_MAX_BYTES
    return tree


def TestOneInput(data: bytes) -> None:
    """Only failure mode is ``ProjectArchiveError``; an accepted archive
    writes only portable regular files/dirs inside the destination, at mode
    0644, with no engine-state member, and its root holds the project config.

    Pair assertions across the trust boundary: the same bytes unpacked a
    second time yield the same root shape, skipped count and tree."""
    if not data:
        return
    with tempfile.TemporaryDirectory(prefix="project-archive-fuzz-") as tmp:
        base = Path(tmp)
        archive = base / "upload"
        archive.write_bytes(data)
        into = base / "into"
        into.mkdir()
        try:
            root, skipped = unpack_project_archive(archive, into)
        except ProjectArchiveError as exc:
            assert str(exc)
            return
        tree = _assert_tree_invariants(into, root)
        again_into = base / "again"
        again_into.mkdir()
        again_root, again_skipped = unpack_project_archive(archive, again_into)
        assert again_skipped == skipped
        assert again_root.relative_to(again_into) == root.relative_to(into)
        assert _tree(again_into) == tree


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
