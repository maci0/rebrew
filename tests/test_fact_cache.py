"""Persistent per-source fact cache: reuse, invalidation, and command scope."""

from typing import Any
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest

from rebrew import fact_cache
from rebrew.cache_scope import PERSISTENT_CACHES
from rebrew.fact_cache import FactCache


@pytest.fixture
def cache_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    token = PERSISTENT_CACHES.set(True)
    yield tmp_path / "xdg" / "rebrew" / "source-facts"
    PERSISTENT_CACHES.reset(token)


def _run(root: Path, sources: list[bytes], *modules: str) -> tuple[list[Any], list[bytes]]:
    """Facts for *sources* and the sources that were computed."""
    computed: list[bytes] = []

    def _fact(source: bytes) -> dict[str, Any]:
        computed.append(source)
        return {"text": source.decode("latin-1"), "sizes": [len(source), None, True]}

    with FactCache(root, "kind", *modules) as facts:
        found = [facts.get(source, lambda source=source: _fact(source)) for source in sources]
    return found, computed


class TestFactCache:
    def test_only_changed_sources_are_computed_again(
        self, tmp_path: Path, cache_files: Path
    ) -> None:
        first, computed = _run(tmp_path, [b"a", b"b", b"a"])
        assert computed == [b"a", b"b"]
        second, computed = _run(tmp_path, [b"a", b"c\xff"])
        assert computed == [b"c\xff"]
        assert second[0] == first[0]
        # The source a narrower run skipped is still stored.
        assert _run(tmp_path, [b"b", b"c\xff"]) == ([first[1], second[1]], [])
        [path] = cache_files.iterdir()
        assert path.stat().st_mode & 0o777 == 0o600

    def test_a_hit_is_owned_by_the_caller(self, tmp_path: Path, cache_files: Path) -> None:
        first, _ = _run(tmp_path, [b"a"])
        found, _ = _run(tmp_path, [b"a", b"a"])
        found[0]["sizes"].clear()
        assert found[1] == first[0]

    def test_another_project_or_changed_code_misses(
        self, tmp_path: Path, cache_files: Path
    ) -> None:
        module = tmp_path / "module.py"
        module.write_text("one")
        _run(tmp_path, [b"a"], str(module))
        assert _run(tmp_path, [b"a"], str(module))[1] == []
        module.write_text("two")
        assert _run(tmp_path, [b"a"], str(module))[1] == [b"a"]
        assert _run(tmp_path / "other", [b"a"], str(module))[1] == [b"a"]

    @pytest.mark.parametrize("damage", ["flip", "truncate", "empty"])
    def test_a_damaged_file_recomputes(
        self, tmp_path: Path, cache_files: Path, damage: str
    ) -> None:
        expected, _ = _run(tmp_path, [b"a"])
        [path] = cache_files.iterdir()
        blob = bytearray(path.read_bytes())
        if damage == "flip":
            blob[-1] ^= 1
        path.write_bytes(blob if damage == "flip" else blob[:40] if damage == "truncate" else b"")
        assert _run(tmp_path, [b"a"]) == (expected, [b"a"])
        assert _run(tmp_path, [b"a"]) == (expected, [])

    def test_nothing_is_stored_outside_a_command_scope(
        self, tmp_path: Path, cache_files: Path
    ) -> None:
        PERSISTENT_CACHES.set(False)
        assert _run(tmp_path, [b"a", b"a"])[1] == [b"a", b"a"]
        assert not cache_files.exists()

    def test_a_failed_run_stores_nothing(self, tmp_path: Path, cache_files: Path) -> None:
        def _failing_run() -> None:
            with FactCache(tmp_path, "kind") as facts:
                facts.get(b"a", dict)
                raise LookupError

        with pytest.raises(LookupError):
            _failing_run()
        assert not cache_files.exists()

    def test_the_directory_and_the_file_are_bounded(
        self, tmp_path: Path, cache_files: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(fact_cache, "_MAX_FILES", 2)
        for name in ("one", "two", "three"):
            _run(tmp_path / name, [b"a"])
        assert len(list(cache_files.iterdir())) == 2
        monkeypatch.setattr(fact_cache, "_SPARE_FACTS", 1)
        _run(tmp_path, [b"a", b"b", b"c"])
        _run(tmp_path, [b"d"])
        assert len(_run(tmp_path, [b"a", b"b", b"c", b"d"])[1]) == 2
