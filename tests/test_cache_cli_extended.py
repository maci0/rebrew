"""Tests for ``rebrew cache stats`` and ``rebrew cache clear`` with a fake CompileCache."""

import json
from contextlib import closing
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.cache_cli import app


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(root=tmp_path)


def _patch_cache(
    monkeypatch: pytest.MonkeyPatch,
    *,
    stats: dict[str, object] | None = None,
    count: int = 3,
) -> None:
    class _FakeCache:
        def __init__(self, cache_dir: Path) -> None:
            pass

        def stats(self) -> dict[str, object]:
            return (
                stats
                if stats is not None
                else {
                    "entries": 3,
                    "volume_mib": 1.5,
                    "size_limit_mib": 512,
                    "session_hits": 2,
                    "session_misses": 1,
                    "session_hit_rate_pct": 66.7,
                }
            )

        @property
        def count(self) -> int:
            return count

        def clear(self) -> None:
            return None

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        "rebrew.cache_cli.get_compile_cache",
        lambda root, backend="diskcache", size_limit=0: _FakeCache(root),
    )


class TestCacheCli:
    def test_stats_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        (tmp_path / ".rebrew" / "compile_cache").mkdir(parents=True)
        monkeypatch.setattr("rebrew.cache_cli.require_config", lambda **kw: cfg)
        _patch_cache(monkeypatch)
        result = CliRunner().invoke(app, ["stats", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["entries"] == 3
        assert data["session_hits"] == 2

    def test_stats_missing_cache_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        monkeypatch.setattr("rebrew.cache_cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["stats"])
        assert result.exit_code == 0
        assert "No compile cache" in result.output

    def test_stats_text_with_hits(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        (tmp_path / ".rebrew" / "compile_cache").mkdir(parents=True)
        monkeypatch.setattr("rebrew.cache_cli.require_config", lambda **kw: cfg)
        _patch_cache(monkeypatch)
        result = CliRunner().invoke(app, ["stats"])
        assert result.exit_code == 0
        assert "2 hits" in result.output

    def test_stats_text_no_lookups(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        (tmp_path / ".rebrew" / "compile_cache").mkdir(parents=True)
        monkeypatch.setattr("rebrew.cache_cli.require_config", lambda **kw: cfg)
        _patch_cache(
            monkeypatch,
            stats={
                "entries": 0,
                "volume_mib": 0.0,
                "size_limit_mib": 512,
                "session_hits": 0,
                "session_misses": 0,
                "session_hit_rate_pct": 0.0,
            },
        )
        result = CliRunner().invoke(app, ["stats"])
        assert result.exit_code == 0, result.output
        assert "no lookups this session" in result.output

    def test_clear_missing_cache_dir(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        monkeypatch.setattr("rebrew.cache_cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["clear", "--json"])
        assert result.exit_code == 0
        assert cli_payload(result)["cleared"] == 0

    def test_clear_force_json_deletes_entries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.cache import CompileCache

        cfg = _cfg(tmp_path)
        cache_dir = tmp_path / ".rebrew" / "compile_cache"
        monkeypatch.setattr("rebrew.cache_cli.require_config", lambda **kw: cfg)
        with closing(CompileCache(cache_dir)) as seed:
            seed.put("k1", b"\x01")
            seed.put("k2", b"\x02")
            seed.put("k3", b"\x03")
            assert seed.count == 3
        monkeypatch.setattr(
            "rebrew.cache_cli.get_compile_cache",
            lambda root, backend="diskcache", size_limit=0: CompileCache(
                root / ".rebrew" / "compile_cache"
            ),
        )
        result = CliRunner().invoke(app, ["clear", "--force", "--json"])
        assert result.exit_code == 0
        assert cli_payload(result) == {
            "cleared": 3,
            "cache_dir": str(cache_dir),
            "backend": "diskcache",
        }
        with closing(CompileCache(cache_dir)) as after:
            assert after.count == 0
            assert [after.get(key) for key in ("k1", "k2", "k3")] == [None, None, None]

    def test_clear_json_requires_force(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.cache import CompileCache

        cfg = _cfg(tmp_path)
        cache_dir = tmp_path / ".rebrew" / "compile_cache"
        monkeypatch.setattr("rebrew.cache_cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.cache_cli.get_compile_cache",
            lambda root, backend="diskcache", size_limit=0: CompileCache(
                root / ".rebrew" / "compile_cache"
            ),
        )
        with closing(CompileCache(cache_dir)) as seed:
            seed.put("k1", b"\x01")
            assert seed.count == 1

        result = CliRunner().invoke(app, ["clear", "--json"])

        assert result.exit_code == 2
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "confirmation_required"
        assert error["message"] == (
            "--json cannot prompt for confirmation; pass --force to clear the cache"
        )
        with closing(CompileCache(cache_dir)) as after:
            assert after.count == 1
            assert after.get("k1") == b"\x01"
