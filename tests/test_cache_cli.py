"""Tests for rebrew cache CLI (stats / clear)."""

import json
import re
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

import rebrew.cache_cli as cache_cli

runner = CliRunner()


def _patch_cfg(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    project_root = root
    monkeypatch.setattr(
        cache_cli,
        "require_config",
        lambda root=None, json_mode=False: SimpleNamespace(root=project_root),
    )


def _clearable_cache(
    monkeypatch: pytest.MonkeyPatch, root: Path, count: int, cleared: list[str]
) -> None:
    """Point the CLI at a populated cache whose clears are recorded in *cleared*."""
    (root / ".rebrew" / "compile_cache").mkdir(parents=True)
    _patch_cfg(monkeypatch, root)
    monkeypatch.setattr(
        cache_cli,
        "get_compile_cache",
        lambda _root, backend="diskcache", size_limit=0: SimpleNamespace(
            count=count,
            clear=lambda: cleared.append("clear"),
            close=lambda: None,
        ),
    )


class TestMibOrZero:
    def test_non_finite_counts_read_as_zero(self) -> None:
        """inf/nan byte counts must not reach stats JSON (allow_nan=False)."""
        from rebrew.compiler.cache import mib_or_zero

        for bad in (float("inf"), float("-inf"), float("nan")):
            value = mib_or_zero(bad)  # ty: ignore[invalid-argument-type]
            assert value == 0.0
            assert json.dumps({"size_limit_mib": value}, allow_nan=False)
        assert mib_or_zero(1024 * 1024) == 1.0
        assert mib_or_zero(10**400) == 0.0
        # Floored, not rounded: one byte short of 1 MiB reads 0.99, not 1.0.
        assert mib_or_zero(1024 * 1024 - 1) == 0.99
        assert mib_or_zero(1536 * 1024) == 1.5

    def test_float_past_exact_int_range_reads_as_zero(self) -> None:
        """Past 2**53 a float cannot name every integer: float(2**60+1) is 2**60."""
        from rebrew.compiler.cache import mib_or_zero

        assert mib_or_zero(float(2**53)) > 0.0  # ty: ignore[invalid-argument-type] -- float past int64 gate is the case under test
        assert mib_or_zero(float(2**53 + 2)) == 0.0  # ty: ignore[invalid-argument-type] -- float past int64 gate is the case under test
        assert mib_or_zero(float(2**60 + 1)) == 0.0  # ty: ignore[invalid-argument-type] -- float past int64 gate is the case under test


class TestStats:
    def test_selects_json_fields(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch_cfg(monkeypatch, tmp_path)
        result = runner.invoke(cache_cli.app, ["stats", "--json", "--fields", "entries,exists"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {"entries": 0, "exists": False}

    def test_no_cache_dir_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch_cfg(monkeypatch, tmp_path)
        r = runner.invoke(cache_cli.app, ["stats", "--json"])
        assert r.exit_code == 0
        payload = cli_payload(r)
        # Absent and present paths carry the same keys.
        assert payload == {
            "exists": False,
            "backend": "diskcache",
            "cache_dir": str(tmp_path / ".rebrew" / "compile_cache"),
            "entries": 0,
            "volume_bytes": 0,
            "volume_mib": 0,
            "size_limit_mib": round(cache_cli.DEFAULT_CACHE_SIZE_LIMIT_MIB, 2),
            "session_hits": 0,
            "session_misses": 0,
            "session_hit_rate_pct": 0.0,
        }

    def test_absent_and_present_payloads_share_a_key_set(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The parity the absent branch claims, asserted against the real one.

        The absent payload is a hand-written dict, so it drifted from the
        backend's ``stats()`` once (``volume_bytes`` and the ``session_*``
        counters were missing).  Comparing the key sets fails on the next
        drift instead of waiting for a consumer's ``KeyError``.
        """
        (tmp_path / ".rebrew" / "compile_cache").mkdir(parents=True)
        _patch_cfg(monkeypatch, tmp_path)

        def fake_cache(
            _root: Path, backend: str = "diskcache", size_limit: int = 0
        ) -> SimpleNamespace:
            return SimpleNamespace(
                stats=lambda: {
                    "entries": 1,
                    "volume_bytes": 2,
                    "volume_mib": 0.0,
                    "size_limit_mib": 100.0,
                    "session_hits": 0,
                    "session_misses": 0,
                    "session_hit_rate_pct": 0.0,
                },
                close=lambda: None,
            )

        monkeypatch.setattr(cache_cli, "get_compile_cache", fake_cache)
        present = json.loads(
            runner.invoke(cache_cli.app, ["stats", "--json"]).stdout,
        )

        (tmp_path / ".rebrew" / "compile_cache").rmdir()
        absent = json.loads(runner.invoke(cache_cli.app, ["stats", "--json"]).stdout)

        assert set(absent) == set(present)

    def test_no_cache_dir_huge_limit_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A size limit past float range saturates instead of raising."""
        monkeypatch.setattr(
            cache_cli,
            "require_config",
            lambda root=None, json_mode=False: SimpleNamespace(
                root=tmp_path, cache_size_limit=10**400, cache_backend="diskcache"
            ),
        )
        r = runner.invoke(cache_cli.app, ["stats", "--json"])
        assert r.exit_code == 0, r.output
        assert cli_payload(r)["size_limit_mib"] == 0.0

    def test_no_cache_dir_human(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch_cfg(monkeypatch, tmp_path)
        r = runner.invoke(cache_cli.app, ["stats"])
        assert r.exit_code == 0
        assert "No compile cache found (not yet created)." in r.output

    def test_existing_cache_reports(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / ".rebrew" / "compile_cache").mkdir(parents=True)
        _patch_cfg(monkeypatch, tmp_path)
        stats_called: list[bool] = []
        stats_payload: dict[str, object] = {
            "entries": 3,
            "volume_mib": 1.5,
            "size_limit_mib": 100,
            "session_hits": 2,
            "session_misses": 1,
            "session_hit_rate_pct": 66.7,
        }

        def fake_stats() -> dict[str, object]:
            stats_called.append(True)
            return stats_payload

        def fake_cache(
            _root: Path, backend: str = "diskcache", size_limit: int = 0
        ) -> SimpleNamespace:
            return SimpleNamespace(
                stats=fake_stats,
                close=lambda: None,
            )

        monkeypatch.setattr(cache_cli, "get_compile_cache", fake_cache)
        r = runner.invoke(cache_cli.app, ["stats"])
        assert r.exit_code == 0
        assert stats_called == [True]
        # Every faked field must reach the table; the call assertion alone
        # passes an empty body.
        assert "diskcache" in r.output
        assert "Entries:" in r.output
        assert "1.5 MiB" in r.output
        assert "100 MiB" in r.output
        assert "2 hits, 1 miss (" in r.output
        assert "66.7" in r.output

    def test_backend_without_session_counters_still_reports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A shared store cannot attribute per-process lookups; omit, don't fail.

        ``CacheBackend.stats`` makes the ``session_*`` keys optional, so a
        backend that leaves them out prints its size instead of dying on a
        ``KeyError`` the caller cannot catch.
        """
        (tmp_path / ".rebrew" / "compile_cache").mkdir(parents=True)
        _patch_cfg(monkeypatch, tmp_path)

        def fake_cache(
            _root: Path, backend: str = "diskcache", size_limit: int = 0
        ) -> SimpleNamespace:
            return SimpleNamespace(
                stats=lambda: {"entries": 7, "volume_mib": 2.0, "size_limit_mib": 100},
                close=lambda: None,
            )

        monkeypatch.setattr(cache_cli, "get_compile_cache", fake_cache)
        r = runner.invoke(cache_cli.app, ["stats"])
        assert r.exit_code == 0
        assert "7" in r.output
        assert "no lookups" in r.output

    def test_disabled_store_stats_decide_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A dead store's zeros and session misses must not read as a hit-rate.

        ``CompileCache`` that failed to open still yields ``stats()`` with
        empty volume and a miss for every ``get``. Printing those as an
        ordinary session (``N hits, M misses, R% hit rate``) or as proof
        the cache is empty-and-healthy decides a cache verdict from a
        counter that never touched disk. The text path must say the
        figures decide nothing and must not print an attributable session;
        ``--json`` must still warn on stderr so a piped report cannot
        silently treat the zeros as a measured empty cache.
        """
        (tmp_path / ".rebrew" / "compile_cache").mkdir(parents=True)
        _patch_cfg(monkeypatch, tmp_path)

        def fake_cache(
            _root: Path, backend: str = "diskcache", size_limit: int = 0
        ) -> SimpleNamespace:
            return SimpleNamespace(
                is_open=lambda: False,
                stats=lambda: {
                    "entries": 0,
                    "volume_mib": 0.0,
                    "size_limit_mib": 500.0,
                    "session_hits": 0,
                    "session_misses": 4,
                    "session_hit_rate_pct": 0.0,
                },
                close=lambda: None,
            )

        monkeypatch.setattr(cache_cli, "get_compile_cache", fake_cache)
        r = runner.invoke(cache_cli.app, ["stats"])
        assert r.exit_code == 0, r.output
        assert "say nothing about" in r.output
        assert re.search(r"^Store: +disabled$", r.output, re.MULTILINE)
        assert "not attributable" in r.output
        # Session misses against a dead store must not print as a hit rate
        # (the warning may say "disk hits"; the Session line must not).
        session_line = next(line for line in r.output.splitlines() if line.startswith("Session:"))
        assert "hit rate" not in session_line.lower()
        assert "misses" not in session_line.lower()
        assert "0 hits" not in r.output

        json_r = runner.invoke(cache_cli.app, ["stats", "--json"])
        assert json_r.exit_code == 0, json_r.output
        assert "say nothing about" in json_r.stderr
        payload = cli_payload(json_r)
        assert payload["entries"] == 0
        assert payload["session_misses"] == 4
        # stdout alone still carries the raw zeros; the stderr label is
        # what stops a silent fallback from deciding a hit-rate verdict.

    def test_corrupt_on_disk_store_stats_decide_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """End-to-end: a corrupt SQLite dir through ``cache stats`` labels itself.

        Faking ``is_open`` alone can drift from the real open-fail path.
        A non-SQLite ``cache.db`` is how production disables the store;
        the CLI must still say the figures decide nothing.
        """
        from rebrew.compiler.cache import close_all_caches

        cache_dir = tmp_path / ".rebrew" / "compile_cache"
        cache_dir.mkdir(parents=True)
        (cache_dir / "cache.db").write_bytes(b"this is not sqlite\x00\x01\x02")
        _patch_cfg(monkeypatch, tmp_path)
        close_all_caches()
        try:
            r = runner.invoke(cache_cli.app, ["stats"])
        finally:
            close_all_caches()
        assert r.exit_code == 0, r.output
        assert "say nothing about" in r.output
        assert re.search(r"^Store: +disabled$", r.output, re.MULTILINE)
        assert "not attributable" in r.output
        assert "0 hits" not in r.output


class TestClear:
    def test_no_cache_dir_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch_cfg(monkeypatch, tmp_path)
        r = runner.invoke(cache_cli.app, ["clear", "--json"])
        assert r.exit_code == 0
        payload = cli_payload(r)
        # Same cache_dir / backend fields as the clearing path: one shape
        # whether or not anything was cleared.
        assert payload == {
            "cleared": 0,
            "cache_dir": str(tmp_path / ".rebrew" / "compile_cache"),
            "backend": "diskcache",
            "message": "No compile cache found",
        }

    def test_force_clears_without_prompt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cleared: list[str] = []
        _clearable_cache(monkeypatch, tmp_path, 4, cleared)
        r = runner.invoke(cache_cli.app, ["clear", "--force"])
        assert r.exit_code == 0
        assert cleared == ["clear"]

    def test_confirmation_prompt_clears(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cleared: list[str] = []
        _clearable_cache(monkeypatch, tmp_path, 2, cleared)
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        r = runner.invoke(cache_cli.app, ["clear"], input="y\n")
        assert r.exit_code == 0
        assert cleared == ["clear"]
        # The question is a prompt, not data: it belongs on stderr so
        # `cache clear > log` still shows it on the terminal.
        assert "Delete 2 cached entries from " in r.stderr
        assert "cached entries from" not in r.stdout.removeprefix("Deleted 2 cached entries from")

    def test_declined_confirmation_clears_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cleared: list[str] = []
        _clearable_cache(monkeypatch, tmp_path, 2, cleared)
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        r = runner.invoke(cache_cli.app, ["clear"], input="n\n")
        assert r.exit_code != 0
        assert cleared == []
        assert "Delete 2 cached entries from " in r.stderr
        assert "cached entries from" not in r.stdout.removeprefix("Deleted 2 cached entries from")

    def test_global_no_input_requires_force_even_with_a_terminal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.app.main import app

        cleared: list[str] = []
        _clearable_cache(monkeypatch, tmp_path, 2, cleared)
        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        result = runner.invoke(app, ["--no-input", "cache", "clear"], input="y\n")
        assert result.exit_code == 2
        assert "--no-input was set" in result.stderr
        assert "--force" in result.stderr
        assert cleared == []
        forced = runner.invoke(app, ["--no-input", "cache", "clear", "--force"])
        assert forced.exit_code == 0, forced.output
        assert cleared == ["clear"]

    def test_clear_help_does_not_claim_target_selects_a_root(self) -> None:
        r = runner.invoke(cache_cli.app, ["--help"])
        assert r.exit_code == 0
        assert "specific project root" not in r.output
        assert "cache clear --force" in r.output
