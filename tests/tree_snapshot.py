"""Whole-tree snapshots that ignore regenerable runtime caches.

``.rebrew`` holds derived state (parsed-document sidecars, verify cache,
extern-name and name-map caches) that read and preview commands may fill, so
counting it as writes reports false regressions. These helpers scope
"writes nothing" assertions to the user's project files.
"""

from __future__ import annotations

import hashlib
lazy import os
lazy from pathlib import Path

CACHE_DIRNAME = ".rebrew"


def project_files(root: Path) -> list[Path]:
    """Every file under *root* outside the runtime cache directory, sorted.

    Prunes ``.rebrew`` during the walk instead of filtering it out of a
    fully sorted ``rglob`` with a per-path ``relative_to``. Broken symlinks
    are excluded via ``is_file()``, matching the old filter: ``os.walk``
    lists them under *files*.
    """
    found: list[Path] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != CACHE_DIRNAME]
        base = Path(dirpath)
        found.extend(p for name in files if (p := base / name).is_file())
    found.sort()
    return found


def snapshot(root: Path) -> dict[Path, bytes]:
    """Map project files outside ``.rebrew`` to their bytes."""
    return {path: path.read_bytes() for path in project_files(root)}


def snapshot_with_stat(root: Path) -> dict[Path, tuple[bytes, tuple[int, ...]]]:
    """Map project files outside ``.rebrew`` to bytes and stat for no-touch checks.

    Opens each file once and fstats the open fd, instead of a separate
    ``read_bytes()`` + ``stat()`` pair (two path lookups per file). ``st_atime``
    is excluded: relatime updates it on the first read after modification, so
    a read-only command would trip the no-touch assert on an unchanged file.
    """
    result: dict[Path, tuple[bytes, tuple[int, ...]]] = {}
    for path in project_files(root):
        with path.open("rb") as fh:
            stat = os.fstat(fh.fileno())
            result[path] = (
                fh.read(),
                (
                    stat.st_mode,
                    stat.st_ino,
                    stat.st_dev,
                    stat.st_nlink,
                    stat.st_uid,
                    stat.st_gid,
                    stat.st_size,
                    int(stat.st_mtime),
                    stat.st_ctime_ns,
                ),
            )
    return result


def top_level_snapshot(root: Path) -> dict[Path, bytes]:
    """Map every direct child file of *root* to its bytes, skipping directories."""
    return {path: path.read_bytes() for path in sorted(root.iterdir()) if path.is_file()}


def digest(root: Path) -> dict[str, str]:
    """Map project files outside ``.rebrew`` to SHA-256 digests by relative path."""
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in project_files(root)
    }
