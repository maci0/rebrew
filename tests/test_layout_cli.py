"""Commands of ``rebrew layout``: replies, tables and exit codes."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
lazy from pathlib import Path

import pytest
from layout_util import link
from test_layout_apply import ALONE, NAMES, Project
from test_layout_apply import project as project
from test_layout_compare import BOTH, UNITS, source
from typer.testing import CliRunner

import rebrew.layout.cli as cli
from rebrew.layout.project import Native


@pytest.fixture
def linked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Objects of a link that gives the target, and the list that names them."""
    native = link(BOTH)
    for name, content in BOTH.items():
        (tmp_path / name).write_bytes(content)
    (tmp_path / "good.rsp").write_text("/OPT:NOREF\none.c.obj\ntwo.c.obj\n", encoding="utf-8")
    (tmp_path / "swapped.rsp").write_text("/OPT:NOREF\ntwo.c.obj\none.c.obj\n", encoding="utf-8")
    (tmp_path / "units.tsv").write_text(UNITS, encoding="utf-8")
    cfg = SimpleNamespace(
        root=tmp_path, target_name="T", module="M", all_targets=["T"], raw_link=None
    )
    target = Native(native.image, native.functions, native.variables, opt_ref=False)
    monkeypatch.setattr(cli, "require_config", lambda **_: cfg)
    monkeypatch.setattr(cli, "load_config", lambda **_: cfg)
    monkeypatch.setattr(cli, "load_native", lambda _cfg: target)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def run(*args: str, code: int = 0) -> dict[str, Any]:
    """Run a command with ``--json`` and return its reply."""
    result = CliRunner().invoke(cli.app, [*args, "--json"])
    assert result.exit_code == code, result.output
    return json.loads(result.stdout) if code < 2 else {"error": result.output}


class TestPredict:
    def test_the_native_link_exits_0(self, linked: Path) -> None:
        reply = run("predict", "--objects", "good.rsp")
        assert (reply["objects"], reply["total"], reply["items"]) == (2, 0, [])

    def test_swapped_objects_exit_1(self, linked: Path) -> None:
        reply = run("predict", "--objects", "swapped.rsp", code=1)
        assert reply["by_kind"] == {"object": reply["total"]}
        assert {row["section"] for row in reply["items"]} >= {".text", ".data"}

    def test_a_plain_list_drops_unreferenced_functions(self, linked: Path) -> None:
        (linked / "plain.rsp").write_text("two.c.obj\none.c.obj\n", encoding="utf-8")
        reply = run("predict", "--objects", "plain.rsp", code=1)
        assert ".text" not in {row["section"] for row in reply["items"]}

    def test_a_page_of_one_section(self, linked: Path) -> None:
        args = ("predict", "--objects", "swapped.rsp", "--section", ".text")
        whole = run(*args, code=1)
        none = run(*args, "--limit", "0", code=1)
        assert {row["section"] for row in whole["items"]} == {".text"}
        assert none["items"] == []
        assert (none["total"], none["truncated"]) == (whole["total"], True)

    @pytest.mark.parametrize("option", ["--section", "--kind"])
    def test_an_unknown_filter_exits_2(self, linked: Path, option: str) -> None:
        assert f"{option} must be one of" in run("predict", option, "x", code=2)["error"]

    @pytest.fixture
    def validated(self, linked: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
        """A linked image whose map gives these addresses."""
        native = link(BOTH)
        symbols = {row.symbol: row.va for row in (*native.functions, *native.variables)}
        monkeypatch.setattr(cli.require_config(), "raw_link", "game.exe")
        monkeypatch.setattr(cli, "load_binary", lambda _path: None)
        monkeypatch.setattr(cli, "NativeImage", lambda _info: native.image)
        monkeypatch.setattr(
            "rebrew.data.ownership.cached_parse_link_map",
            lambda *_args, **_options: (
                [SimpleNamespace(name=name, va=va) for name, va in symbols.items()],
            ),
        )
        return symbols

    @pytest.mark.usefixtures("validated")
    def test_the_model_equals_its_own_link(self) -> None:
        reply = run("predict", "--objects", "good.rsp", "--validate")
        assert (reply["fields"], reply["wrong"]) == (16, 0)

    def test_a_section_without_an_address_is_no_validation(self, validated: dict[str, int]) -> None:
        for name in [name for name in validated if "_data" in name and "_get_" not in name]:
            del validated[name]
        reply = run("predict", "--objects", "good.rsp", "--validate", code=2)
        assert "no address for .data" in reply["error"]

    def test_a_target_without_a_link_needs_the_list(self, linked: Path) -> None:
        assert "pass --objects FILE" in run("predict", code=2)["error"]


class TestCheck:
    def test_equal_and_different_objects(self, linked: Path) -> None:
        (linked / "other.obj").write_bytes(source("two", swap=("_two_data0", "_two_data1")))
        assert run("check", "one.c.obj")["items"][0]["equal"]
        reply = run("check", "one.c.obj", "other.obj", code=1)
        assert [row["equal"] for row in reply["items"]] == [True, False]


class TestSolve:
    def test_the_plan_does_not_depend_on_the_object_order(self, linked: Path) -> None:
        plans = []
        for name in ("good.rsp", "swapped.rsp"):
            args = ["solve", "--units", "units.tsv", "--objects", f"T={name}", "--json"]
            result = CliRunner().invoke(cli.app, args)
            assert result.exit_code < 2, result.output
            plans.append(result.stdout)
        assert plans[0] == plans[1]

    def test_an_unknown_unit_exits_2(self, linked: Path) -> None:
        args = ("solve", "--units", "units.tsv", "--objects", "T=good.rsp", "--unit", "x.c")
        assert "no unit x.c" in run(*args, code=2)["error"]

    @pytest.mark.parametrize("value", ["good.rsp", "=good.rsp", "X=good.rsp"])
    def test_a_list_without_its_target_exits_2(self, linked: Path, value: str) -> None:
        run("solve", "--units", "units.tsv", "--objects", value, code=2)


class TestApply:
    @pytest.fixture(autouse=True)
    def _planned(self, project: Project, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = SimpleNamespace(root=project.root, all_targets=["T"], default_jobs=1)
        monkeypatch.setattr(cli, "require_config", lambda **_: cfg)
        monkeypatch.setattr(cli, "load_config", lambda **_: cfg)
        monkeypatch.setattr(cli, "_read_plan_inputs", lambda *_: ({}, {}))
        monkeypatch.setattr(cli, "Plan", lambda _targets: None)
        monkeypatch.setattr(cli, "Applier", lambda *_: project.applier)

    def test_a_preview_writes_nothing(self, project: Project) -> None:
        reply = run("apply", "one.c", "--dry-run")
        [unit] = reply["units"]
        assert (reply["written"], unit["applied"], unit["lost"]) == (False, True, [])
        assert unit["compared"] == unit["equal"] == len(NAMES)
        assert reply["files"] == {"src/a.c": "removed", "src/one.c": "changed"}
        assert (project.root / "src/a.c").is_file()

    @pytest.mark.parametrize("units", ["one.c", "--all-units"])
    def test_a_change_without_loss_is_written(self, project: Project, units: str) -> None:
        reply = run("apply", units)
        assert reply["written"]
        assert not (project.root / "src/a.c").exists()

    def test_a_loss_stops_the_write_unless_allowed(self, project: Project) -> None:
        # Another opcode in the first reader.
        project.built["src/one.c"] = project.built["src/one.c"].replace(b"\xa1", b"\xa3", 1)
        reply = run("apply", "one.c", code=1)
        assert not reply["written"]
        assert [row["name"] for row in reply["units"][0]["lost"]] == [ALONE.removeprefix("_")]
        assert (project.root / "src/a.c").is_file()
        assert run("apply", "one.c", "--allow-lost", code=1)["written"]
        assert not (project.root / "src/a.c").exists()

    def test_a_compile_error_is_never_written(self, project: Project) -> None:
        project.built.clear()
        reply = run("apply", "one.c", "--allow-lost", code=1)
        assert not reply["written"]
        assert "C2065" in reply["units"][0]["failed"][0]["error"]
