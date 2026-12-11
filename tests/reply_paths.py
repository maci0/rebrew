"""Fail a test whose op reply names a path of the engine's host outside a workspace path handle.

Every reply ``rebrew.ops`` answers in the suite is walked beside its op's response
schema in ``tests/fixtures/dispatch/rebrew.schema.json``: a string naming a path
under the run's temporary directory (where every test's workspace, filestore and
project live) fails the test unless the schema declares that member
``format: workspace-path`` (``rebrew.ops.replies.WORKSPACE_PATHS``).  Strings in open
members and child-command output count like any other.  A refusal's ``detail`` is
not a reply and is not walked.  Loaded through ``addopts`` like ``pytest_ansi_env``.
"""

from __future__ import annotations

import importlib.abc
import importlib.util
import json
import sys
import threading
from pathlib import Path
from typing import Any, override
lazy from collections.abc import Iterator, Mapping

import pytest

_SCHEMA_PATH = Path(__file__).parent / "fixtures" / "dispatch" / "rebrew.schema.json"
_SCHEMA: dict[str, Any] | None = None
_HANDLE = {"format": "workspace-path", "type": "string"}
_ROOTS: list[str] = []
_CACHED_BASE: Path | None = None
_FOUND: list[str] = []
_WRAPPED = False
#: Ops serve handlers call ``run_parsed`` from worker threads; the fixture
#: clears and drains ``_FOUND`` / ``_ROOTS`` on the main thread. Without this
#: lock a late handler can extend after ``list(_FOUND)`` and lose findings to
#: the drain, or seed the next test's list after ``clear``.
_STATE_LOCK = threading.Lock()


def _schema() -> dict[str, Any]:
    # Ops serve handlers call this from worker threads; publish under the
    # state lock so a cold load cannot tear the module global mid-read.
    global _SCHEMA
    with _STATE_LOCK:
        if _SCHEMA is None:
            _SCHEMA = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
        return _SCHEMA


def _is_handle(schema: Any) -> bool:
    return isinstance(schema, dict) and (schema == _HANDLE or _HANDLE in schema.get("oneOf", ()))


def _member(schema: Any, name: str) -> Any:
    if not isinstance(schema, dict):
        return None
    if name in schema.get("properties", {}):
        return schema["properties"][name]
    additional = schema.get("additionalProperties")
    return additional if isinstance(additional, dict) else None


def _host_paths(value: Any, schema: Any, where: str, roots: list[str]) -> Iterator[str]:
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _host_paths(item, _member(schema, name), f"{where}.{name}", roots)
    elif isinstance(value, list):
        items = schema.get("items") if isinstance(schema, dict) else None
        for index, item in enumerate(value):
            yield from _host_paths(item, items, f"{where}[{index}]", roots)
    elif isinstance(value, str) and not _is_handle(schema) and any(root in value for root in roots):
        yield where


def _wrap_ops_module(ops: Any) -> None:
    # Install under the state lock so a concurrent first import cannot
    # observe ``_WRAPPED`` before ``run_parsed`` is swapped, or wrap twice
    # and double-count host-path findings into ``_FOUND``.
    global _WRAPPED
    run_parsed = ops.run_parsed

    def _checked(config: Any, name: str, op: Any, request: Any) -> Mapping[str, Any]:
        reply = run_parsed(config, name, op, request)
        response = _schema()["ops"].get(name, {}).get("response")
        # Snapshot roots under the lock so a fixture refresh cannot tear the
        # list mid-walk; record findings under the same lock so teardown's
        # drain cannot drop a concurrent extend.
        with _STATE_LOCK:
            roots = list(_ROOTS)
        hits = [f"{name} {where}" for where in _host_paths(reply, response, "$", roots)]
        if hits:
            with _STATE_LOCK:
                _FOUND.extend(hits)
        return reply

    with _STATE_LOCK:
        if _WRAPPED:
            return
        ops.__dict__["run_parsed"] = _checked
        _WRAPPED = True


def _install_ops_hook() -> None:
    loaded = sys.modules.get("rebrew.ops")
    if loaded is not None:
        _wrap_ops_module(loaded)
        return

    class _OpsReplyGuardFinder(importlib.abc.MetaPathFinder):
        @override
        def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
            if fullname != "rebrew.ops":
                return None
            sys.meta_path.remove(self)
            spec = importlib.util.find_spec(fullname)
            if spec is None or spec.loader is None:
                return spec
            orig_loader = spec.loader

            class _WrappingLoader(importlib.abc.Loader):
                @override
                def create_module(self, spec: Any) -> Any:
                    return orig_loader.create_module(spec)

                @override
                def exec_module(self, module: Any) -> None:
                    orig_loader.exec_module(module)
                    _wrap_ops_module(module)

            spec.loader = _WrappingLoader()
            return spec

    with _STATE_LOCK:
        if not any(type(f).__name__ == "_OpsReplyGuardFinder" for f in sys.meta_path):
            sys.meta_path.insert(0, _OpsReplyGuardFinder())


_install_ops_hook()


@pytest.fixture(autouse=True)
def _no_host_path_in_replies(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    global _CACHED_BASE
    base = tmp_path_factory.getbasetemp()
    with _STATE_LOCK:
        if base != _CACHED_BASE:
            _ROOTS[:] = sorted({str(base), str(base.resolve())})
            _CACHED_BASE = base
        _FOUND.clear()
    yield
    with _STATE_LOCK:
        found, _FOUND[:] = list(_FOUND), []
    if found:
        assert not found, f"replies name a path of the engine's host: {found}"
