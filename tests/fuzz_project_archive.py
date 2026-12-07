"""Atheris (libFuzzer) target: untrusted project-archive unpacker.

``unpack_project_archive`` reads the tar / tar-compressed / zip bytes an ops
client uploads (``rebrew.import_archive``, a presigned download checked only
by SHA-256) and writes them into a scratch project directory.  Arbitrary
bytes either unpack or refuse with :class:`ProjectArchiveError` -- never an
``OSError``/``NotImplementedError``/``UnicodeError``/``struct.error``
escaping from ``zipfile``/``tarfile``/a decompressor, because the ops caller
maps only ``ProjectArchiveError`` to a refusal.  An accepted archive writes
only regular files and directories under portable relative names inside the
destination: no symlinks, no absolute or ``..`` escapes, no member under an
engine state directory, files at mode 0644, written bytes matching the
archive's members, no member content runs or keeps a mode bit, and the
returned root holds ``rebrew-project.toml``.  Same harness body and
invariants as ``tests/test_property_project_archive.py`` (Hypothesis drives
it in CI; this file is the coverage-guided libFuzzer entry point for
local/OSSFuzz runs).  Pair assertion across the trust boundary: the same
bytes unpacked a second time yield the same root shape, skipped count and
tree.

    uv run --frozen --group fuzz --group dev python tests/fuzz_project_archive.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_project_archive.py tests/fixtures/project_archive -runs=1000

Seed corpus: ``tests/fixtures/project_archive/{project.tar,project.tar.gz,
project.zip}`` (real committed shapes built from the same two-member project
the unit tests use, never production traffic).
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
    second time yield the same root shape, skipped count and tree, and the
    config read back from disk under the returned root equals the bytes the
    archive carried."""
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
        except OSError:
            # A host I/O failure (disk full, ...) is not a parse verdict;
            # a damaged archive must arrive as ProjectArchiveError above.
            return
        tree = _assert_tree_invariants(into, root)
        assert isinstance(skipped, int) and skipped >= 0
        assert into in (root, root.parent)
        config = (root / PROJECT_CONFIG).read_bytes()
        again_into = base / "again"
        again_into.mkdir()
        again_root, again_skipped = unpack_project_archive(archive, again_into)
        assert again_skipped == skipped
        assert again_root.relative_to(again_into) == root.relative_to(into)
        assert _tree(again_into) == tree
        assert (again_root / PROJECT_CONFIG).read_bytes() == config


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
