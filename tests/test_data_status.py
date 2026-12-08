"""Naming coverage for target-visible data identities."""

import json
lazy from pathlib import Path
lazy from typing import Any

import pytest
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.metadata.data import set_data_field


def test_data_status_tracks_current_names_by_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\n'
        '[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "GAME"\n'
        '[targets.server]\nbinary = "server.exe"\nreversed_dir = "src"\nmodule = "SERVER"\n'
    )
    runner = CliRunner()

    def status(*options: str) -> dict[str, Any]:
        result = runner.invoke(app, ["data", "status", "--json", *options])
        assert result.exit_code == 0, result.output
        parsed: dict[str, Any] = json.loads(result.stdout)
        return parsed

    assert status() == {
        "target": "game",
        "total": 0,
        "meaningful": 0,
        "generated": 0,
        "unnamed": 0,
        "meaningful_percent": 0.0,
    }

    names = (
        "g_00401000",
        "g_gap_00401004",
        "PTR_DAT_00401008",
        "dword_40100C",
        "dword_count",
        "g_player_00401010",
    )
    for index, name in enumerate(names):
        set_data_field(tmp_path, 0x401000 + index * 4, "name", name, "GAME")
    set_data_field(tmp_path, 0x401100, "size", 4, "GAME")
    set_data_field(tmp_path, 0x401000, "name", "serverPort", "SERVER")
    set_data_field(tmp_path, 0x500000, "name", "errno", "CRT")

    targets = status("--all-targets")["targets"]
    assert targets["game"] == {
        "target": "game",
        "total": 8,
        "meaningful": 3,
        "generated": 4,
        "unnamed": 1,
        "meaningful_percent": 37.5,
    }
    assert targets["server"] == {
        "target": "server",
        "total": 2,
        "meaningful": 2,
        "generated": 0,
        "unnamed": 0,
        "meaningful_percent": 100.0,
    }

    # Floor, not round-to-nearest: 595/600 would read 100.0% under round().
    for index in range(592):
        set_data_field(tmp_path, 0x402000 + index * 4, "name", f"g_player_{index}", "GAME")
    assert status("--target", "game")["meaningful_percent"] == 99.1

    set_data_field(tmp_path, 0x401000, "name", "playerScore", "GAME")
    result = runner.invoke(app, ["data", "status", "--target", "game"])
    assert result.exit_code == 0, result.output
    assert "596/600 meaningful (99.3%), 3 generated, 1 unnamed" in result.output
