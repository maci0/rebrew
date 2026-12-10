"""Fixtures several test modules share."""

from __future__ import annotations

import dataclasses
import os

import pytest


def pytest_configure(config: pytest.Config) -> None:
    # The machine's git config (commit signing through a program, hooks, an fsmonitor)
    # must not reach the suite's git runs or their outcome; a test that needs a global
    # config sets GIT_CONFIG_GLOBAL itself.
    os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
    os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
    config.addinivalue_line(
        "markers", "supervised: the compiling ops answer from their supervised children"
    )


@pytest.fixture
def compiling_ops_in_process(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Answer the compiling ops in the test's own process, where a patch of their internals
    applies (a supervised child is forked from the fork server, which no patch reaches).  A
    test marked ``supervised`` keeps their children (RFC 001 stage (c))."""
    if request.node.get_closest_marker("supervised") is not None:
        return
    from rebrew.ops import COMPILING_OPS, OPS

    for name in COMPILING_OPS:
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], ceilings=None))
