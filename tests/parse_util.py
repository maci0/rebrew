"""One cached walk and read of the package and test trees.

Several whole-tree scans re-walked and re-read the same files per test in one
process, though the tree is immutable within a run. Scans of the package's
syntax share :mod:`package_scan` instead.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PACKAGE_ROOT = _REPO_ROOT / "src" / "rebrew"


@cache
def package_py_files(root: Path = _PACKAGE_ROOT) -> tuple[Path, ...]:
    """Sorted ``*.py`` under *root* (``__pycache__`` excluded), walked once.

    Pre-filtered scans skip ``ast.parse`` for files whose text lacks their
    needle; callers needing that skip read via :func:`package_py_text`.
    """
    return tuple(path for path in sorted(root.rglob("*.py")) if "__pycache__" not in path.parts)


@cache
def package_py_text(path: Path) -> str:
    """Body of one packaged ``*.py`` file; whole-tree scans read each once."""
    return path.read_text(encoding="utf-8")


@cache
def read_test_file(path: Path) -> str:
    """Body of one ``tests/*.py`` file; whole-tree test scans read each once.

    The collection/gate audits (package metadata, pytest workers, fuzz
    harnesses) each re-read all ~535 test files; in one process the tree
    is immutable between them, so one read serves every audit.
    """
    return path.read_text(encoding="utf-8")
