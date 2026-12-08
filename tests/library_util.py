"""Project-tree builder shared by the library-override tests."""

from __future__ import annotations

lazy from pathlib import Path


def library_tree(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A project root with a nested library and a function dir under it."""
    proj = tmp_path / "proj"
    lib = proj / "refs" / "zlib"
    fn = lib / "f"
    for d in (proj, lib, fn):
        d.mkdir(parents=True)
    return proj, lib, fn
