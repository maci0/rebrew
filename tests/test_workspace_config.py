"""Tests for rebrew.workspace.config."""

from __future__ import annotations

lazy from pathlib import Path

import pytest

from rebrew.workspace.config import (
    CONFIG_NAME,
    WorkspaceConfigError,
    WorkspaceNotFound,
    default_target,
    find_root,
    project_table,
    read_config,
    target_binary,
    target_reversed_dir,
    targets_table,
    walk_up_to_root,
)

VALID_CONFIG = """
[project]
name = "demo"
default_target = "SERVER"

[targets.SERVER]
binary = "bin/server.exe"
module = "SRV"

[targets.NP]
reversed_dir = "src/np"
"""


def write_config(root: Path, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    path = root / CONFIG_NAME
    path.write_text(text, encoding="utf-8")
    return path


def test_walk_up_to_root_finds_marker(tmp_path: Path) -> None:
    root = tmp_path / "project"
    write_config(root, VALID_CONFIG)
    nested = root / "src" / "deep"
    nested.mkdir(parents=True)
    assert walk_up_to_root(nested) == root.resolve()


def test_walk_up_to_root_includes_start(tmp_path: Path) -> None:
    root = tmp_path / "project"
    write_config(root, VALID_CONFIG)
    assert walk_up_to_root(root) == root.resolve()


def test_walk_up_to_root_without_marker(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    assert walk_up_to_root(tmp_path / "empty") is None


def test_walk_up_validates_outside_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stamp rechecks must not run under ``_WALK_UP_LOCK``.

    The hit path used to call ``_walk_up_stamp`` (a stat per ancestor) while
    holding that lock. Workers sharing the walk memo must still converge with
    validation outside it.
    """
    import rebrew.workspace.config as wc

    root = tmp_path / "project"
    write_config(root, VALID_CONFIG)
    nested = root / "src" / "deep"
    nested.mkdir(parents=True)
    # Warm the memo so the next call takes the validate-hit path.
    assert walk_up_to_root(nested) == root.resolve()
    held_during_stamp: list[bool] = []
    real_stamp = wc._walk_up_stamp

    def _stamp(candidate: Path) -> object:
        held_during_stamp.append(wc._WALK_UP_LOCK.locked())
        return real_stamp(candidate)

    monkeypatch.setattr(wc, "_walk_up_stamp", _stamp)
    assert walk_up_to_root(nested) == root.resolve()
    assert held_during_stamp
    assert not any(held_during_stamp)


def test_find_root_explicit_start(tmp_path: Path) -> None:
    root = tmp_path / "project"
    write_config(root, VALID_CONFIG)
    assert find_root(root) == root.resolve()


def test_find_root_walks_up_from_start(tmp_path: Path) -> None:
    root = tmp_path / "project"
    write_config(root, VALID_CONFIG)
    nested = root / "src"
    nested.mkdir(parents=True)
    assert find_root(nested) == root.resolve()


def test_find_root_without_marker_raises(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(WorkspaceNotFound):
        find_root(tmp_path / "empty")


def test_find_root_from_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "project"
    write_config(root, VALID_CONFIG)
    nested = root / "src"
    nested.mkdir(parents=True)
    monkeypatch.chdir(nested)
    assert find_root() == root.resolve()


def test_read_config_valid(tmp_path: Path) -> None:
    write_config(tmp_path, VALID_CONFIG)
    assert project_table(read_config(tmp_path))["name"] == "demo"


def test_read_config_missing_file(tmp_path: Path) -> None:
    assert read_config(tmp_path) == {}


def test_read_config_invalid_toml(tmp_path: Path) -> None:
    write_config(tmp_path, "[project\nname = ")
    with pytest.raises(WorkspaceConfigError, match="not valid TOML"):
        read_config(tmp_path)


def test_read_config_invalid_utf8(tmp_path: Path) -> None:
    (tmp_path / CONFIG_NAME).write_bytes(b"[project]\nname = \xff\xfe\n")
    with pytest.raises(WorkspaceConfigError, match="cannot read"):
        read_config(tmp_path)


def test_read_config_directory_named_like_config(tmp_path: Path) -> None:
    (tmp_path / CONFIG_NAME).mkdir()
    with pytest.raises(WorkspaceConfigError, match="cannot read"):
        read_config(tmp_path)


def test_project_table_defaults(tmp_path: Path) -> None:
    assert project_table({}) == {}
    assert project_table({"project": "nope"}) == {}


def test_targets_table_drops_non_tables() -> None:
    config = {"targets": {"A": {"binary": "a"}, "B": "nope", 3: {"binary": "c"}}}
    assert targets_table(config) == {"A": {"binary": "a"}}
    assert targets_table({"targets": ["x"]}) == {}


def test_targets_table_rekeys_an_nfd_key_to_nfc() -> None:
    # A decomposing volume hands back an NFD key; the config loader and
    # every reader built on targets_table have to agree on one spelling.
    config = {"targets": {"cafe\u0301": {"binary": "a"}}}
    assert targets_table(config) == {"caf\u00e9": {"binary": "a"}}


def test_default_target_named() -> None:
    config = {"project": {"default_target": "B"}, "targets": {"A": {}, "B": {}}}
    assert default_target(config) == "B"


def test_default_target_unknown_name_falls_back_to_first() -> None:
    config = {"project": {"default_target": "Z"}, "targets": {"A": {}, "B": {}}}
    assert default_target(config) == "A"


def test_default_target_matches_an_nfd_spelling() -> None:
    config = {"project": {"default_target": "cafe\u0301"}, "targets": {"caf\u00e9": {}}}
    assert default_target(config) == "caf\u00e9"
    config = {"project": {"default_target": "caf\u00e9"}, "targets": {"cafe\u0301": {}}}
    assert default_target(config) == "caf\u00e9"


def test_default_target_without_targets() -> None:
    assert default_target({}) is None
    assert default_target({"project": {"default_target": "A"}}) is None


def test_default_target_with_non_string_setting() -> None:
    config = {"project": {"default_target": 7}, "targets": {"A": {}}}
    assert default_target(config) == "A"


def test_target_reversed_dir_explicit(tmp_path: Path) -> None:
    entry = {"reversed_dir": "src/np"}
    assert target_reversed_dir(tmp_path, "NP", entry) == tmp_path / "src" / "np"


def test_target_reversed_dir_default(tmp_path: Path) -> None:
    assert target_reversed_dir(tmp_path, "NP", {}) == tmp_path / "src" / "NP"
    assert target_reversed_dir(tmp_path, "NP", {"reversed_dir": "  "}) == (tmp_path / "src" / "NP")


def test_target_binary_missing(tmp_path: Path) -> None:
    assert target_binary(tmp_path, {}) is None
    assert target_binary(tmp_path, {"binary": ""}) is None
    assert target_binary(tmp_path, {"binary": 7}) is None


def test_target_binary_relative_and_absolute(tmp_path: Path) -> None:
    assert target_binary(tmp_path, {"binary": "bin/server.exe"}) == (
        tmp_path / "bin" / "server.exe"
    )
    absolute = tmp_path / "elsewhere" / "server.exe"
    assert target_binary(tmp_path, {"binary": str(absolute)}) == absolute
