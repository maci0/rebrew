"""Tests for the rebrew similarity function CLI command (via the umbrella app)."""

from types import SimpleNamespace

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

import rebrew.app.main
import rebrew.compare.similar as similar_mod

runner = CliRunner()


def _patch(
    monkeypatch: pytest.MonkeyPatch, results: list[dict[str, object]] | None = None
) -> None:
    monkeypatch.setattr(
        similar_mod, "require_config", lambda target=None, json_mode=False: SimpleNamespace()
    )
    monkeypatch.setattr(similar_mod, "find_similar", lambda cfg, va, **kw: results or [])


class TestSimilarCli:
    def test_json_results(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(
            monkeypatch,
            [{"va": "0x00002000", "size": 6, "name": "_twin", "score": 100.0}],
        )
        r = runner.invoke(rebrew.app.main.app, ["similarity", "function", "0x1000", "--json"])
        assert r.exit_code == 0
        payload = cli_payload(r)
        assert payload["query_va"] == "0x1000"
        assert payload["results"][0]["name"] == "_twin"

    def test_json_no_results(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, [])
        r = runner.invoke(rebrew.app.main.app, ["similarity", "function", "0x1000", "--json"])
        assert r.exit_code == 0
        payload = cli_payload(r)
        assert payload["results"] == []

    def test_table_results(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(
            monkeypatch,
            [{"va": "0x00002000", "size": 6, "name": "_twin", "score": 100.0}],
        )
        r = runner.invoke(rebrew.app.main.app, ["similarity", "function", "0x1000"])
        assert r.exit_code == 0
        # The table must render the actual result row, not just an empty frame.
        assert "Functions similar to 0x1000" in r.output
        assert "_twin" in r.output
        assert "0x00002000" in r.output

    def test_invalid_va_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(monkeypatch, [])
        r = runner.invoke(rebrew.app.main.app, ["similarity", "function", "not-a-va"])
        assert r.exit_code != 0
        assert "Invalid hex VA" in r.output
        assert "not-a-va" in r.output

    def test_unknown_va_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A VA with no catalog entry must fail loudly, not print empty results."""

        def _raise(cfg: object, va: object, **kw: object) -> None:
            raise ValueError(f"No function found at VA 0x{va:08x}")

        monkeypatch.setattr(
            similar_mod, "require_config", lambda target=None, json_mode=False: SimpleNamespace()
        )
        monkeypatch.setattr(similar_mod, "find_similar", _raise)
        r = runner.invoke(rebrew.app.main.app, ["similarity", "function", "0x99999999", "--json"])
        assert r.exit_code == 2
        payload = cli_payload(r)
        assert "No function found" in payload["error"]
