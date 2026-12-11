"""Session-wide build cache shared across xdist workers."""

from __future__ import annotations

from typing import Any
lazy from pathlib import Path

import pytest
from session_cache import build_once, shared_root

_DONE_SUFFIX = "session-cache.json"


def test_build_once_reuses_published_result(tmp_path_factory: pytest.TempPathFactory) -> None:
    builds = 0

    def build(directory: Path) -> dict[str, Any]:
        nonlocal builds
        builds += 1
        (directory / "artifact").write_text("ok", encoding="utf-8")
        return {"builds": builds}

    first_dir, first = build_once(tmp_path_factory, "reuse", build)
    second_dir, second = build_once(tmp_path_factory, "reuse", build)
    assert first_dir == second_dir
    assert first == second == {"builds": 1}
    assert builds == 1
    assert (first_dir / "artifact").read_text(encoding="utf-8") == "ok"


def test_build_once_rebuilds_after_truncated_done_marker(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """A crash mid-write must not poison the next worker with bad JSON."""
    root = shared_root(tmp_path_factory)
    name = "corrupt-done"
    directory = root / name
    directory.mkdir()
    (directory / "stale").write_text("old", encoding="utf-8")
    (root / f"{name}.{_DONE_SUFFIX}").write_text('{"builds": 1', encoding="utf-8")  # truncated
    builds = 0

    def build(path: Path) -> dict[str, Any]:
        nonlocal builds
        builds += 1
        (path / "artifact").write_text("new", encoding="utf-8")
        return {"builds": builds}

    built_dir, value = build_once(tmp_path_factory, name, build)
    assert built_dir == directory
    assert value == {"builds": 1}
    assert builds == 1
    assert not (directory / "stale").exists()
    assert (directory / "artifact").read_text(encoding="utf-8") == "new"
    # Second call must reuse the repaired marker, not rebuild again.
    _, again = build_once(tmp_path_factory, name, build)
    assert again == {"builds": 1}
    assert builds == 1


def test_build_once_removes_directory_when_build_raises(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    name = "raising-build"
    directory = shared_root(tmp_path_factory) / name

    def build(path: Path) -> dict[str, Any]:
        (path / "partial").write_text("x", encoding="utf-8")
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        build_once(tmp_path_factory, name, build)
    assert not directory.exists()
    assert not (shared_root(tmp_path_factory) / f"{name}.{_DONE_SUFFIX}").exists()
