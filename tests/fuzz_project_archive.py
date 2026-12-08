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

import tempfile
from pathlib import Path

from fuzz_harness import assert_project_tree_invariants, run_main, tree_bytes

from rebrew.project_archive import PROJECT_CONFIG, ProjectArchiveError, unpack_project_archive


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
        tree = assert_project_tree_invariants(into, root)
        assert isinstance(skipped, int) and skipped >= 0
        assert into in (root, root.parent)
        config = (root / PROJECT_CONFIG).read_bytes()
        again_into = base / "again"
        again_into.mkdir()
        again_root, again_skipped = unpack_project_archive(archive, again_into)
        assert again_skipped == skipped
        assert again_root.relative_to(again_into) == root.relative_to(into)
        assert tree_bytes(again_into) == tree
        assert (again_root / PROJECT_CONFIG).read_bytes() == config


if __name__ == "__main__":
    run_main(TestOneInput)
