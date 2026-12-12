"""Tests for rebrew match solutions, the GA solutions database CLI."""

from __future__ import annotations

import json
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from rich.console import Console
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.matching.solutions_db import _collect_best, _collect_solutions


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(root=tmp_path, target_name="SERVER")


def _write_solutions(tmp_path: Path) -> None:
    """Seed the append-only run log with two wins (the solutions source)."""
    (tmp_path / ".rebrew").mkdir(exist_ok=True)
    (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-01-01T00:00:00+00:00",
                        "target": "SERVER",
                        "va": "0x1000",
                        "symbol": "_malloc",
                        "cflags": "/O2 /Gd",
                        "size": 64,
                        "source_file": "src/malloc.c",
                        "score": 0.0,
                        "matched": True,
                        "generations": 3,
                        "solved_at": "2026-01-01T00:00:00+00:00",
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-01-02T00:00:00+00:00",
                        "target": "SERVER",
                        "va": "0x2000",
                        "symbol": "_free",
                        "cflags": "/O1",
                        "size": 32,
                        "source_file": "src/free.c",
                        "score": 1.5,
                        "matched": True,
                        "generations": 5,
                        "solved_at": "2026-01-02T00:00:00+00:00",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )


class TestCollect:
    def test_collect_solutions(self, tmp_path: Path) -> None:
        _write_solutions(tmp_path)
        rows = _collect_solutions(_cfg(tmp_path))
        assert {r["symbol"] for r in rows} == {"_malloc", "_free"}
        # Sorted by (target, symbol): _free sorts before _malloc.
        assert [r["symbol"] for r in rows] == ["_free", "_malloc"]
        assert {r["symbol"]: r["score"] for r in rows} == {"_malloc": 0.0, "_free": 1.5}

    def test_collect_best_from_ga_runs(self, tmp_path: Path) -> None:
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text(
            '{"ts": "t1", "target": "SERVER", "va": "0x1000", "symbol": "_f", "matched": false, "score": 5.0}\n{"ts": "t2", "target": "SERVER", "va": "0x1000", "symbol": "_f", "matched": true, "score": 0.0}\n{"ts": "t3", "target": "SERVER", "va": "0x2000", "symbol": "_g", "matched": false, "score": 9.0}',
            encoding="utf-8",
        )
        best = _collect_best(_cfg(tmp_path))
        assert len(best) == 2
        by_va = {b["va"]: b for b in best}
        assert by_va["0x1000"]["score"] == 0.0  # best (lowest) score won
        assert by_va["0x1000"]["matched"] is True

    def test_collect_best_covers_the_whole_log(self, tmp_path: Path) -> None:
        # The best run for a function is its OLDEST record here; a window over
        # the newest N records would drop it once the log outgrows that window.
        log_dir = tmp_path / ".rebrew"
        log_dir.mkdir(exist_ok=True)
        lines = [
            '{"ts": "t0", "target": "SERVER", "va": "0x1000", "symbol": "_f",'
            ' "matched": true, "score": 0.5}'
        ]
        lines += [
            f'{{"ts": "t{i}", "target": "SERVER", "va": "0x{0x2000 + i:04x}",'
            f' "symbol": "_g{i}", "matched": false, "score": 9.0}}'
            for i in range(50)
        ]
        (log_dir / "ga_runs.jsonl").write_text("\n".join(lines), encoding="utf-8")
        by_va = {b["va"]: b for b in _collect_best(_cfg(tmp_path))}
        assert by_va["0x1000"]["score"] == 0.5


class TestSolutionsCli:
    @pytest.mark.parametrize("args", [["match", "solutions"], ["match", "solutions", "--best"]])
    def test_display_preserves_timestamp_offsets(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        args: list[str],
    ) -> None:
        """The solutions table shows the instant exactly as it was recorded.

        ``rebrew match history`` deliberately re-zones to the reader's
        host (see ``test_ga.TestGaHistory``); this table is a record to read
        back, so the recorded offset, sub-second digits included, survives.
        """
        module = "rebrew.matching.solutions_db"
        timestamps = [
            "2026-10-25T02:30:00+02:00",
            "2026-10-25T02:30:00+01:00",
            "2026-10-25T01:30:00.123456+00:00",
        ]
        (tmp_path / ".rebrew").mkdir()
        (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text(
            "\n".join(
                json.dumps(
                    {
                        "ts": ts,
                        "solved_at": ts,
                        "target": "SERVER",
                        "va": str(4096 + i),
                        "symbol": f"func_{i}",
                        "cflags": "/O2",
                        "size": 16,
                        "source_file": f"src/func_{i}.c",
                        "matched": True,
                        "score": 0.0,
                    }
                )
                for i, ts in enumerate(timestamps)
            )
            + "\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            f"{module}.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        monkeypatch.setattr(module + ".console", Console(stderr=True, width=200))
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        for ts in timestamps:
            assert ts in result.output

    def test_solutions_table_shows_a_zero_score_as_a_score(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """0.0 is the best GA score, not a missing one."""
        module = "rebrew.matching.solutions_db"
        _write_solutions(tmp_path)
        monkeypatch.setattr(
            f"{module}.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        monkeypatch.setattr(module + ".console", Console(stderr=True, width=200))
        result = CliRunner().invoke(app, ["match", "solutions"])
        assert result.exit_code == 0, result.output
        row = next(line for line in result.output.splitlines() if "_malloc" in line)
        assert "0.00" in row.split()

    def test_list_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _write_solutions(tmp_path)
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        result = CliRunner().invoke(app, ["match", "solutions", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["count"] == 2
        assert payload["offset"] == 0
        assert payload["limit"] is None
        assert payload["truncated"] is False
        assert payload["rows"][0]["symbol"] == "_free"
        assert payload["items"] == payload["rows"]
        assert payload["total"] == payload["count"] == 2

    def test_list_json_paginates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _write_solutions(tmp_path)
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        result = CliRunner().invoke(
            app, ["match", "solutions", "--json", "--offset", "0", "--limit", "1"]
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["count"] == 2
        assert payload["offset"] == 0
        assert payload["limit"] == 1
        assert payload["truncated"] is True
        assert len(payload["rows"]) == 1
        assert payload["rows"][0]["symbol"] == "_free"

    def test_symbol_filter(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _write_solutions(tmp_path)
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        result = CliRunner().invoke(app, ["match", "solutions", "--symbol", "malloc", "--json"])
        payload = cli_payload(result)
        assert payload["count"] == 1
        assert payload["truncated"] is False
        assert payload["rows"][0]["symbol"] == "_malloc"

    def test_symbol_filter_unicode_nfc_nfd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text(
            json.dumps(
                {
                    "ts": "t1",
                    "target": "SERVER",
                    "va": "0x1000",
                    "symbol": "_f\u00e9",
                    "matched": True,
                    "score": 0.0,
                    "cflags": "/O2",
                    "size": 32,
                    "source_file": "src/fe.c",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        # Query with NFD: e + combining acute
        result = CliRunner().invoke(app, ["match", "solutions", "--symbol", "Fé", "--json"])
        payload = cli_payload(result)
        assert payload["count"] == 1
        assert payload["rows"][0]["symbol"] == "_f\u00e9"

    @pytest.mark.parametrize("bad", ['"x"', "[1]", "true", "{}"])
    def test_best_ranks_only_numeric_scores(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: str
    ) -> None:
        """A hand-edited score that is not a number reads as unscored, so the
        numeric run wins and ``--best`` never compares a string to a float."""
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        record = (
            '{{"ts": "{ts}", "target": "SERVER", "va": "0x1000", "symbol": "_f", "score": {s}}}\n'
        )
        (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text(
            record.format(ts="t1", s="1.0") + record.format(ts="t2", s=bad), encoding="utf-8"
        )
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        result = CliRunner().invoke(app, ["match", "solutions", "--best", "--json"])
        assert result.exit_code == 0, result.exception
        (row,) = cli_payload(result)["rows"]
        assert row["ts"] == "t1"
        assert row["score"] == 1.0

    def test_best_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text(
            '{"ts": "t1", "target": "SERVER", "va": "0x1000", "symbol": "_f", "matched": true, "score": 0.0}\n',
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: _cfg(tmp_path),
        )
        result = CliRunner().invoke(app, ["match", "solutions", "--best", "--json"])
        payload = cli_payload(result)
        assert payload["best"] is True
        assert payload["rows"][0]["va"] == "0x1000"
