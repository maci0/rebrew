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


def test_build_once_reuses_a_none_result(tmp_path_factory: pytest.TempPathFactory) -> None:
    """A published ``null`` is a result: rebuilding it removes files a reader holds."""
    builds = 0

    def build(directory: Path) -> None:
        nonlocal builds
        builds += 1
        (directory / "artifact").write_text("ok", encoding="utf-8")

    first_dir, _ = build_once(tmp_path_factory, "none-result", build)
    held = first_dir / "artifact"
    second_dir, value = build_once(tmp_path_factory, "none-result", build)
    assert second_dir == first_dir
    assert value is None
    assert builds == 1
    assert held.read_text(encoding="utf-8") == "ok"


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


def test_build_once_serializes_concurrent_first_callers(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """Threads racing an empty cache must build once and all see that result.

    The file lock covers cross-process xdist workers; the thread lock covers
    same-process waiters (Windows ``msvcrt.locking`` fails instead of waiting).
    Without both, concurrent first callers each mkdir/build and the later
    ``os.replace`` of the done marker can leave a peer holding a torn tree.
    """
    import threading

    from thread_util import join_all

    name = "concurrent-first"
    builds = 0
    builds_lock = threading.Lock()
    barrier = threading.Barrier(8)

    def build(directory: Path) -> dict[str, Any]:
        nonlocal builds
        with builds_lock:
            builds += 1
        (directory / "artifact").write_text("once", encoding="utf-8")
        return {"builds": 1}

    results: list[tuple[Path, dict[str, Any]]] = []
    results_lock = threading.Lock()
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            barrier.wait(timeout=30)
            directory, value = build_once(tmp_path_factory, name, build)
            with results_lock:
                results.append((directory, value))
        except BaseException as exc:
            with results_lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    join_all(threads)
    assert errors == []
    assert builds == 1
    assert len(results) == 8
    assert {value["builds"] for _directory, value in results} == {1}
    assert len({directory for directory, _value in results}) == 1
    assert (results[0][0] / "artifact").read_text(encoding="utf-8") == "once"
