"""The package's public surface is fully re-exported from the top level."""

from __future__ import annotations

import importlib
import sys
lazy from pathlib import Path

import pytest


def test_workspace_without_compression_dependency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Project resolution must not import the wire codec.

    The dashboard compresses responses. Importing the workspace leaf that
    status and verify use must not pull that codec in.
    """
    for name in list(sys.modules):
        if name == "rebrew.workspace" or name.startswith("rebrew.workspace."):
            monkeypatch.delitem(sys.modules, name)
    codec = {
        name for name in sys.modules if name == "compression" or name.startswith("compression.")
    }

    public = importlib.import_module("rebrew.workspace")
    assert public.__all__, "re-export list is empty; this test would check nothing"
    for name in public.__all__:
        assert getattr(public, name, None) is not None, name
    (tmp_path / public.CONFIG_NAME).write_text("[project]\n", encoding="utf-8")
    assert public.find_root(tmp_path) == tmp_path
    assert public.read_config(tmp_path) == {"project": {}}
    assert {
        name for name in sys.modules if name == "compression" or name.startswith("compression.")
    } == codec


def test_submodules_import_without_rebrew_stack(monkeypatch: pytest.MonkeyPatch) -> None:
    # Drop any already-loaded rebrew modules so this asserts a cold import.
    for name in list(sys.modules):
        if name == "rebrew" or name.startswith("rebrew."):
            monkeypatch.delitem(sys.modules, name)

    before = set(sys.modules)
    for module in ("config", "names", "status", "va"):
        mod = importlib.import_module(f"rebrew.workspace.{module}")
        assert mod.__name__ == f"rebrew.workspace.{module}"
    pulled = {
        name for name in set(sys.modules) - before if name == "rebrew" or name.startswith("rebrew.")
    }
    # workspace must stay free of the metadata / utils / registry stack.
    # rebrew.errors is allowed: a leaf module importing nothing, carrying the
    # RebrewError base WorkspaceNotFound inherits.
    assert pulled <= {
        "rebrew",
        "rebrew.errors",
        "rebrew.workspace",
        "rebrew.workspace.config",
        "rebrew.workspace.names",
        "rebrew.workspace.status",
        "rebrew.workspace.va",
    }, pulled
