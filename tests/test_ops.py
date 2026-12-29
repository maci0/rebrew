"""Tests for rebrew.ops: the relumea backend's rebrew op worker.

Every request and reply is checked against the backend's generated contract
(``tests/fixtures/dispatch/rebrew.schema.json``, provenance in ``NOTE.txt``
beside it).  The project the function and project ops read is the one
``rebrew.analyse`` generates from ``tests/fixtures/mini_pe.exe``.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import copy
import dataclasses
import hashlib
import http.client
import http.server
import io
import json
import logging
import os
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from functools import cache
from pathlib import Path
from types import FunctionType, SimpleNamespace
from typing import TYPE_CHECKING, Any, NoReturn, TypedDict, cast, override
lazy from collections.abc import Callable, Generator, Mapping

import pytest
from bin_util import append_pe_section, le32, make_import_call_pe, make_pe, make_pe_stub
from ops_in_process import install_in_process_rebrew
from parse_util import package_py_files, package_py_text
from recompile_stub import serve_recompile
from session_cache import build_once

from rebrew import telemetry
from rebrew.binary.discover import DISCOVERY_RULE
from rebrew.coverage.report import SITE_DATA_KINDS
from rebrew.ops import COMPILING_OPS, OPS, WorkerConfig, dispatch, target_name

if TYPE_CHECKING:
    from collections.abc import Buffer

    from rebrew.ops.requests import VerifyRequest

pytestmark = pytest.mark.usefixtures("compiling_ops_in_process")

_REAL_SUBPROCESS_CLASSES = frozenset(
    {
        "TestExecTransport",
        "TestSupervisedCompiles",
        "TestHttpCancellation",
        "TestProgress",
        "TestOpDeadlines",
        "TestHttpTransport",
        "TestCallerOpTable",
    }
)

_REAL_SUBPROCESS_TESTS = frozenset(
    {
        "test_a_child_command_rejection_keeps_its_lines_without_host_paths",
        "test_a_child_refusal_maps_by_kind_past_a_trailing_warning",
    }
)


@pytest.fixture(autouse=True)
def _in_process_rebrew(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker("supervised") is not None:
        return
    if request.node.name.split("[", 1)[0] in _REAL_SUBPROCESS_TESTS:
        return
    cls = getattr(request.node, "cls", None)
    if cls is not None and cls.__name__ in _REAL_SUBPROCESS_CLASSES:
        return
    install_in_process_rebrew(monkeypatch)


FIXTURES = Path(__file__).parent / "fixtures"
BINARY = FIXTURES / "mini_pe.exe"
#: ``mini_pe.exe`` bytes, read once; archive-member sweeps compare against it.
BINARY_BYTES = BINARY.read_bytes()
SHA256 = hashlib.sha256(BINARY_BYTES).hexdigest()
KEY = f"binaries/{SHA256}"
ENTRY_VA = 0x401000
ENTRY_SIZE = 11
TOKEN = secrets.token_hex(16)
#: Bound on any child process or HTTP wait, so a wedged worker fails the test.
WAIT_SECONDS = 120
#: Longest a stub recompile holds its first compile waiting for a concurrent one, to prove
#: none comes: a short hold can only let an unclamped build pass, never fail a clamped one.
_HOLD_SECONDS = 0.15
#: The `remote_compile` of a compiling op that called no recompile service.
NO_REMOTE_COMPILES = {"count": 0, "billed_undelivered": 0, "unsettled": 0, "wait_ms": 0}

_EXACT_VERIFY = {
    "source": "src/add.c",
    "symbol": "_add",
    "va": f"0x{ENTRY_VA:08x}",
    "size": ENTRY_SIZE,
    "status": "EXACT",
    "match_count": ENTRY_SIZE,
    "total": ENTRY_SIZE,
    "reloc_count": 0,
    "obj_size": ENTRY_SIZE,
    "context_hash": None,
    "mismatches": [],
    "compile": None,
}

_CONTRACT = json.loads((FIXTURES / "dispatch" / "rebrew.schema.json").read_text())

#: What ``rebrew data list --json`` prints for a target with no data.
_EMPTY_DATA_LIST = {
    "globals": {},
    "data_annotations": [],
    "type_conflicts": [],
    "summary": dict.fromkeys(
        (
            "total",
            "annotated",
            "unannotated",
            "data_entries",
            "conflicts",
            "multiple_definitions",
            "library_owned",
        ),
        0,
    ),
    "sections": {},
    "unread": [],
    "count": 0,
    "offset": 0,
    "limit": None,
    "truncated": False,
}

# ---------------------------------------------------------------------------
# A strict JSON Schema subset: exactly the keywords the contract uses.  An
# unknown keyword fails, so a contract that grows one is noticed here.
# ---------------------------------------------------------------------------

_KEYWORDS = {
    "$schema",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "contentEncoding",
    "oneOf",
    "enum",
    "format",
}
_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def _validate(schema: Any, value: Any, where: str = "$") -> None:
    if schema is True:
        return
    unknown = set(schema) - _KEYWORDS
    assert not unknown, f"{where}: validator does not implement {sorted(unknown)}"
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        assert any(_TYPES[t](value) for t in types), f"{where}: {value!r} is not {types}"
    if "enum" in schema:
        assert value in schema["enum"], f"{where}: {value!r} is not one of {schema['enum']}"
    if "minimum" in schema:
        assert value >= schema["minimum"], f"{where}: {value!r} is below the minimum"
    if "maxLength" in schema:
        assert len(value) <= schema["maxLength"], f"{where}: {value!r} is over the maxLength"
    if "pattern" in schema:
        assert re.search(schema["pattern"], value), f"{where}: {value!r} does not match"
    if "maximum" in schema:
        assert value <= schema["maximum"], f"{where}: {value!r} is above the maximum"
    if "oneOf" in schema:
        matched = 0
        for option in schema["oneOf"]:
            try:
                _validate(option, value, where)
            except AssertionError:
                continue
            matched += 1
        assert matched == 1, f"{where}: {value!r} matches {matched} oneOf options"
    if schema.get("contentEncoding") is not None:
        assert schema["contentEncoding"] == "base64"
        base64.b64decode(value, validate=True)
    if isinstance(value, dict):
        missing = set(schema.get("required", ())) - set(value)
        assert not missing, f"{where}: missing {sorted(missing)}"
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(properties)
            assert not extra, f"{where}: unexpected {sorted(extra)}"
        additional = schema.get("additionalProperties")
        for name, item in value.items():
            if name in properties:
                _validate(properties[name], item, f"{where}.{name}")
            elif isinstance(additional, dict):
                _validate(additional, item, f"{where}.{name}")
    if isinstance(value, list):
        assert len(value) >= schema.get("minItems", 0), where
        assert len(value) <= schema.get("maxItems", len(value)), where
        if "items" in schema:
            for index, item in enumerate(value):
                _validate(schema["items"], item, f"{where}[{index}]")


@dataclasses.dataclass(frozen=True)
class _Definition:
    """One top-level function or class of the engine's dispatch code, as the refusal tests read it."""

    #: ``(file:line, code, status)`` of each refusal call; None where a variable gives it.
    refusals: list[tuple[str, str | None, int | None]]
    #: The functions it calls by name.
    calls: set[str]
    #: Every name it reads.
    names: set[str]


#: Calls whose code and status arguments :func:`_refusal_sites` records, besides ``OpsError``.
_POSITIONAL_REFUSALS = ("_refuse", "error_body", "cancel")
_REFUSAL_CALLS = ("OpsError", *_POSITIONAL_REFUSALS)


@cache
def _refusal_sites(*modules: str) -> dict[str, _Definition]:
    """Each top-level definition of rebrew's *modules* (every module when none is named), by
    name: its ``OpsError``, ``_refuse``, ``error_body`` and ``cancel`` calls, and what it calls.

    Cached: the whole-tree scan re-reads and re-parses ``src/`` per call, and
    the refusal gates ask for the same module sets in separate tests.
    """
    import ast

    from rebrew import ops

    constants = {name: value for name, value in vars(ops).items() if isinstance(value, str)}
    src = Path(ops.__file__).parent.parent
    sites: dict[str, _Definition] = {}
    paths = [src / f"{module}.py" for module in modules] or package_py_files(src)
    for path in paths:
        text = package_py_text(path)
        # A whole-tree scan is read for its refusals only, and a file that names
        # none of the refusal calls has none; parsing all of src dominated it.
        if not modules and not any(call in text for call in _REFUSAL_CALLS):
            continue
        tree = ast.parse(text)
        lines = text.splitlines()
        for top in tree.body:
            if not isinstance(top, ast.FunctionDef | ast.ClassDef):
                continue
            if not modules:
                body = "\n".join(lines[top.lineno - 1 : top.end_lineno])
                if not any(call in body for call in _REFUSAL_CALLS):
                    continue
            definition = sites.setdefault(top.name, _Definition([], set(), set()))
            for node in ast.walk(top):
                if isinstance(node, ast.Name):
                    definition.names.add(node.id)
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Name):
                    definition.calls.add(func.id)
                elif isinstance(func, ast.Attribute) and getattr(func.value, "id", "") in (
                    "ops",
                    "snapshot_mutations",
                ):
                    definition.calls.add(func.attr)
                elif isinstance(func, ast.Call) and getattr(func.func, "id", "") == "ops_binding":
                    # ``ops_binding("name", default)(...)`` calls the function it resolves.
                    definition.calls.update(a.id for a in func.args if isinstance(a, ast.Name))
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                keywords = {k.arg: k.value for k in node.keywords}
                if name == "OpsError":
                    code_node, status_node = keywords.get("code"), keywords.get("status")
                elif name in _POSITIONAL_REFUSALS and len(node.args) >= 3:
                    code_node = node.args[1] if name == "cancel" else node.args[0]
                    status_node = node.args[2]
                else:
                    continue
                if isinstance(code_node, ast.Attribute):
                    code = constants.get(code_node.attr)
                elif isinstance(code_node, ast.Name):
                    code = constants.get(code_node.id)
                elif isinstance(code_node, ast.Constant):
                    code = code_node.value if isinstance(code_node.value, str) else None
                else:
                    code = None
                if code is None and code_node is None and name == "OpsError":
                    code = ops.ENGINE_ERROR
                status = (
                    status_node.value
                    if isinstance(status_node, ast.Constant) and isinstance(status_node.value, int)
                    else None
                )
                if status is None and status_node is None and name == "OpsError":
                    status = 500
                definition.refusals.append((f"{path.name}:{node.lineno}", code, status))
    return sites


def _op_schema(op: str, part: str) -> Any:
    return _CONTRACT["ops"][op][part]


def _call(config: WorkerConfig, op: str, request: dict[str, Any]) -> Any:
    """Validate *request*, dispatch it in process, validate and return the reply."""
    _validate(_op_schema(op, "request"), request)
    status, body = dispatch(config, op, json.dumps(request).encode())
    reply = json.loads(body)
    assert status == 200, reply
    _validate(_op_schema(op, "response"), reply)
    return reply


#: A ``rebrew.rename_identifier`` request that needs no project: a supervised op that runs no command.
RENAME_BODY = b'{"source": "int f(void) { return 0; }\\n", "renames": [{"old": "f", "new": "g"}]}'


def _nested_list(depth: int) -> list[Any]:
    """A list nested *depth* deep, built without recursion."""
    nested: list[Any] = []
    for _ in range(depth):
        nested = [nested]
    return nested


def _refusal(config: WorkerConfig, op: str, body: bytes) -> dict[str, Any]:
    status, reply = dispatch(config, op, body)
    refusal: dict[str, Any] = json.loads(reply)
    _validate(_CONTRACT["error_response"], refusal)
    if op in COMPILING_OPS:
        assert "remote_compile" in refusal
    else:
        assert "remote_compile" not in refusal
    assert refusal["status"] == status != 200
    return refusal


def test_lone_surrogate_request_is_refused_at_the_door() -> None:
    # json.loads yields a lone surrogate no UTF-8 encoder accepts; refuse it
    # with 400, not a UnicodeEncodeError deep in the op (size checks, msgspec
    # replies, TOML writes).
    body = b'{"project_dir": "x\\ud800"}'
    refusal = _refusal(WorkerConfig(), "rebrew.fingerprint", body)
    assert refusal["detail"] == "request JSON carries a lone surrogate"
    assert refusal["status"] == 400

    # A paired surrogate (astral character) passes the surrogate gate; this
    # body then fails field validation, naming the unknown field.
    # ``status != 400 or ...`` would also pass a 400 refusing the astral
    # character under different wording.
    ok = b'{"project_dir": "x\\ud83d\\ude00"}'
    status, _reply = dispatch(WorkerConfig(), "rebrew.fingerprint", ok)
    assert status == 400
    assert json.loads(_reply)["detail"] == "request has unknown fields: project_dir"


def _worker_dirs(root: Path) -> tuple[Path, Path]:
    """A filestore holding the fixture under its content key, and an empty workspace."""
    filestore = root / "files"
    (filestore / "binaries").mkdir(parents=True)
    shutil.copyfile(BINARY, filestore / KEY)
    workspace = root / "workspace"
    workspace.mkdir()
    return filestore, workspace


def _analyse_request() -> dict[str, Any]:
    return {"binary_id": 1, "sha256": SHA256, "name": "mini.exe", "file_key": KEY}


def _binary_file() -> dict[str, Any]:
    return {"binary_id": 1, "sha256": SHA256, "key": KEY, "name": "mini.exe"}


def _check_analysed(reply: dict[str, Any], workspace: Path) -> Path:
    project = workspace / "projects" / SHA256
    assert reply["project"] == str(project)
    assert reply["coverage_dir"] is None
    (target,) = reply["targets"]
    assert (target["name"], target["arch"], target["format"]) == ("mini", "x86_32", "pe")
    assert [(f["va"], f["size"], f["status"]) for f in target["functions"]] == [
        (0x401000, 11, "STUB"),
        (0x401010, 10, "STUB"),
    ]
    assert target["sha256"] == SHA256
    assert reply["intake"]["functions"] == 2
    assert reply["discovery_rule"] == DISCOVERY_RULE
    return project


def _analyse_fresh(root: Path) -> dict[str, Any]:
    """One ``analyse`` into the empty workspace of a worker root at *root*, and its reply."""
    root = root.resolve()
    filestore, workspace = _worker_dirs(root)
    with pytest.MonkeyPatch.context() as mp:
        install_in_process_rebrew(mp)
        reply: dict[str, Any] = _call(
            WorkerConfig(filestore, workspace), "rebrew.analyse", _analyse_request()
        )
    _check_analysed(reply, workspace)
    return reply


@pytest.fixture(scope="module")
def fresh_analysis(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    """A worker root with one ``analyse`` into its empty workspace, and the reply.

    Built once per session and shared by all xdist workers. Tests never change it: one
    that writes works on :func:`_copy_analysed`.
    """
    root, reply = build_once(tmp_path_factory, "ops-fresh-analysis", _analyse_fresh)
    return root.resolve(), reply


def _copy_analysed(
    analysed: tuple[Path, dict[str, Any]], destination: Path
) -> tuple[WorkerConfig, Path]:
    """A worker over a copy of the analysed root at *destination*, and the copy's project.

    The ``.rebrew`` caches are left behind; they name the original paths and
    are rebuilt on demand.
    """
    root, reply = analysed
    shutil.copytree(root, destination, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".rebrew"))
    destination = destination.resolve()
    config = WorkerConfig(destination / "files", destination / "workspace")
    return config, destination / Path(reply["project"]).relative_to(root)


def _analyse_binary(root: Path, pe: bytes, name: str) -> dict[str, Any]:
    """One ``analyse`` of *pe*, stored under its content key, into a new worker root at *root*."""
    root = root.resolve()
    digest = hashlib.sha256(pe).hexdigest()
    filestore, workspace = root / "files", root / "workspace"
    (filestore / "binaries").mkdir(parents=True)
    (filestore / "binaries" / digest).write_bytes(pe)
    workspace.mkdir()
    request = {"binary_id": 1, "sha256": digest, "name": name, "file_key": f"binaries/{digest}"}
    with pytest.MonkeyPatch.context() as mp:
        install_in_process_rebrew(mp)
        reply: dict[str, Any] = _call(WorkerConfig(filestore, workspace), "rebrew.analyse", request)
    return reply


_TAIL_CALL_CODE = (
    bytes.fromhex("909090e9 38000000") + b"\xcc" * 0x38 + bytes.fromhex("558bec5dc20800")
)
_TAIL_CALL_FACTORY: pytest.TempPathFactory | None = None


@pytest.fixture(scope="module", autouse=True)
def _bind_tail_call_factory(tmp_path_factory: pytest.TempPathFactory) -> None:
    global _TAIL_CALL_FACTORY
    _TAIL_CALL_FACTORY = tmp_path_factory


def _analyse_tail_call(root: Path) -> dict[str, Any]:
    from bin_util import make_pe

    pe = make_pe(_TAIL_CALL_CODE)
    reply = _analyse_binary(root, pe, "tail.exe")
    return {"reply": reply, "sha256": hashlib.sha256(pe).hexdigest()}


def _tail_call_project(root: Path) -> tuple[WorkerConfig, dict[str, Any], Path]:
    """A worker over an analysed PE whose first function tail-jumps, its skeleton request, and
    the project's inventory (the callee's name decides the stub's arguments)."""
    from rebrew.config import inventory_path_for, load_config

    if _TAIL_CALL_FACTORY is not None:
        template_root, built = build_once(
            _TAIL_CALL_FACTORY, "ops-tail-call-analysis", _analyse_tail_call
        )
        config, project = _copy_analysed((template_root.resolve(), built["reply"]), root)
        digest = built["sha256"]
    else:
        from bin_util import make_pe

        pe = make_pe(_TAIL_CALL_CODE)
        reply = _analyse_binary(root, pe, "tail.exe")
        config = WorkerConfig(root.resolve() / "files", root.resolve() / "workspace")
        project = root.resolve() / "workspace" / reply["project"]
        digest = hashlib.sha256(pe).hexdigest()
    cfg = load_config(project)
    request = {
        "project_dir": str(project),
        "va": 0x401000,
        "name": "fwd",
        "sha256": digest,
    }
    return config, request, inventory_path_for(cfg.reversed_dir, cfg)


def _in_process(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Answer op *name* in the test's own process, where a patch of its internals applies."""
    monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], ceilings=None))


def _call_references_in_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """Answer ``rebrew.call_references`` in-process for tests not verifying supervision."""
    from rebrew.ops import supervise

    real_run = supervise.run_supervised

    def _run(
        config: WorkerConfig,
        name: str,
        fn: Any,
        ceilings: Any,
        policy: Any,
        request: Any,
        unsupervised: Any,
    ) -> Any:
        if name == "rebrew.call_references":
            return fn(config, request)
        return real_run(config, name, fn, ceilings, policy, request, unsupervised)

    monkeypatch.setattr(supervise, "run_supervised", _run)


def _barrier_address(config: WorkerConfig) -> str:
    """An abstract Unix socket name a test and its call's supervised child both derive."""
    return "\0rebrew-test-" + hashlib.sha256(str(config.workspace).encode()).hexdigest()[:24]


def _parked_unbounded_skeleton(config: WorkerConfig, request: Any) -> Mapping[str, Any]:
    """``rebrew.skeleton`` with its decoration bound removed, run as a supervised child.

    It connects to the test's barrier and waits for ``go`` before it starts, so the
    test can make another call while this one is running.
    """
    from rebrew import skeleton
    from rebrew.ops.handlers_project import skeleton as answer

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as barrier:
        barrier.connect(_barrier_address(config))
        barrier.recv(2)
    vars(skeleton)["MAX_DECORATED_ARG_BYTES"] = 10**40
    return answer(config, request)


def _refused_source(config: WorkerConfig, request: Any) -> Mapping[str, Any]:
    """A supervised child refusing a source the person can correct, by file and line."""
    from rebrew.ops.core import SOURCE_REFUSED, OpsError

    raise OpsError(
        "a source cannot be read", code=SOURCE_REFUSED, status=422, file="src/f.c", line=3
    )


def _fork_server_view(config: WorkerConfig, request: Any) -> Mapping[str, Any]:
    """The supervised child's view of its fork server: its threads and the rebrew modules
    a real skeleton call had to import past the server's preload."""
    import pkgutil

    import rebrew
    from rebrew.ops.handlers_project import skeleton as answer

    on_disk = {module.name for module in pkgutil.walk_packages(rebrew.__path__, "rebrew.")}
    unloaded = sorted(on_disk - set(sys.modules))
    before = set(sys.modules)
    answer(config, request)
    imported = sorted(name for name in set(sys.modules) - before if name.startswith("rebrew"))
    threads = sum(1 for _ in Path(f"/proc/{os.getppid()}/task").iterdir())
    view = {"threads": threads, "unloaded": unloaded, "imported": imported, "pid": os.getpid()}
    return {"source": json.dumps(view)}


def _ends_by_sigxcpu(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A supervised child that gets the CPU ceiling's signal."""
    os.kill(os.getpid(), signal.SIGXCPU)
    raise AssertionError("SIGXCPU ends the process")


def _import_killed_once_staged(config: WorkerConfig, request: Any) -> Mapping[str, Any]:
    """A real ``import_archive`` killed (as by the kernel's SIGKILL) once its download and
    unpacked archive are staged and it has made a temporary file."""
    import tempfile

    import rebrew.workspace
    from rebrew.ops.handlers_analysis import import_archive

    def killed(root: Path | str) -> NoReturn:
        tempfile.mkstemp(prefix=_LEAK_PROBE)
        os.kill(os.getpid(), signal.SIGKILL)
        raise AssertionError("SIGKILL ends the process")

    # The child answers this call only, so the patch reaches no other.
    vars(rebrew.workspace)["read_config"] = killed
    return import_archive(config, request)


_LEAK_PROBE = "leak-probe-"


def _scan_in_pid(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A call scan that answers the id of the process it ran in."""
    return {"references": [], "import_slots": [{"va": os.getpid(), "name": "pid"}]}


def _killed_by_another(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A supervised child killed by a SIGKILL the worker did not send (the kernel's, say)."""
    os.kill(os.getpid(), signal.SIGKILL)
    raise AssertionError("SIGKILL ends the process")


def _oom_score_view(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A supervised child's ``oom_score_adj``."""
    return {"source": Path("/proc/self/oom_score_adj").read_text(encoding="utf-8").strip()}


def _environment_view(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A supervised child's environment, by name."""
    return {"source": json.dumps(sorted(os.environ))}


@contextlib.contextmanager
def _fake_child_interpreter(executable: Path, pid_file: Path) -> Generator[None]:
    """Point ``sys.executable``/``_CHILD_PID_ENV`` at a fake child, restoring on exit.

    The helpers below run inside the worker process; leaving the mutation
    behind would steer every later test in this xdist worker at a deleted
    tmp workspace (and break any real subprocess spawn).
    """
    saved_executable = sys.executable
    saved_env = os.environ.get(_CHILD_PID_ENV)
    sys.executable = str(executable)
    os.environ[_CHILD_PID_ENV] = str(pid_file)
    try:
        yield
    finally:
        sys.executable = saved_executable
        if saved_env is None:
            os.environ.pop(_CHILD_PID_ENV, None)
        else:
            os.environ[_CHILD_PID_ENV] = saved_env


def _runs_a_sleeping_command(config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A supervised child whose command never finishes on its own (see :func:`_sleeping_python`)."""
    from rebrew.ops.core import run_rebrew

    assert config.workspace is not None
    with _fake_child_interpreter(
        config.workspace / "sleeping-python", config.workspace / "command.pid"
    ):
        return run_rebrew(["status", "--json"], config.workspace, WAIT_SECONDS)


@pytest.fixture(scope="module")
def world(
    tmp_path_factory: pytest.TempPathFactory, fresh_analysis: tuple[Path, dict[str, Any]]
) -> tuple[WorkerConfig, Path]:
    """A worker configuration and its copy of the analysed project."""
    return _copy_analysed(fresh_analysis, tmp_path_factory.mktemp("ops"))


@pytest.mark.parametrize("depth", [800, 200_000], ids=["parsed-then-checked", "decoder-limit"])
def test_a_body_nested_too_deep_is_an_invalid_request(tmp_path: Path, depth: int) -> None:
    """The caller's malformed body is a 400, not the engine's 500."""
    config = WorkerConfig(tmp_path / "files", tmp_path / "workspace")
    body = ('{"project_dir": ' + "[" * depth + "]" * depth + "}").encode()
    refusal = _refusal(config, "rebrew.imports", body)
    assert (refusal["error"], refusal["status"]) == ("invalid-request", 400)


class TestTargetName:
    def test_nfd_and_nfc_spellings_share_one_name(self) -> None:
        # A macOS volume hands back NFD; the backend NFC spelling must
        # not mint a second target.
        assert target_name("Café.exe") == target_name("Café.exe")

    def test_ascii_names_are_unchanged(self) -> None:
        assert target_name("2k-calc.exe") == "t_2k_calc"
        assert target_name("mini.exe") == "mini"


@pytest.mark.supervised
class TestContract:
    def test_every_contract_op_is_served(self) -> None:
        assert set(OPS) == set(_CONTRACT["ops"])

    @pytest.mark.parametrize("missing", ["code", "backend"])
    def test_dispatch_refuses_reply_missing_required_member(
        self, monkeypatch: pytest.MonkeyPatch, missing: str
    ) -> None:
        name = "rebrew.decompile"
        reply = {"code": "return 0;", "backend": "kuna"}
        del reply[missing]
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], run=lambda *_: reply))
        request = {
            "project_dir": "project",
            "sha256": SHA256,
            "va": ENTRY_VA,
            "backend": "kuna",
            "named": False,
        }
        status, raw = dispatch(WorkerConfig(), name, json.dumps(request).encode())
        assert (status, json.loads(raw)["error"]) == (500, "engine-error")

    @pytest.mark.parametrize("member", ["name", "state"])
    def test_dispatch_refuses_reply_with_unknown_nested_enum(
        self, monkeypatch: pytest.MonkeyPatch, member: str
    ) -> None:
        name = "rebrew.vocabulary"
        config = WorkerConfig()
        reply = _call(config, name, {})
        reply["decompilers"][0][member] = "unknown-value"
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], run=lambda *_: reply))
        status, raw = dispatch(config, name, b"{}")
        assert (status, json.loads(raw)["error"]) == (500, "engine-error")

    def test_request_fields_match_contract(self) -> None:
        import dataclasses

        for name, op in OPS.items():
            assert dataclasses.is_dataclass(op.request), name
            code = {f.name for f in dataclasses.fields(op.request)}
            contract = set(_CONTRACT["ops"][name]["request"].get("properties", {}))
            assert code == contract, name

    def test_request_enums_are_the_sets_the_ops_enforce(self) -> None:
        """A caller validating against the schema sees exactly what the op refuses others of."""
        from rebrew import ops
        from rebrew.metadata.bindings import DATA_KINDS
        from rebrew.ops.snapshot_mutations import OPERATIONS
        from rebrew.security_scan import SEVERITY_ORDER

        enforced = {
            ("rebrew.retained_source_operation", "operation"): OPERATIONS,
            ("rebrew.retained_source_operation", "context_mode"): {"none", "project"},
            # A rename's kinds and a data-set's: each operation refuses the other's.
            ("rebrew.retained_source_operation", "kind"): {*ops.RENAME_KINDS, *DATA_KINDS},
            ("rebrew.flag_search", "tier"): ops.FLAG_SEARCH_TIERS,
            ("rebrew.disassemble", "format"): ops.DISASM_FORMATS,
            ("rebrew.reference_flirt", "format"): ops.FLIRT_FORMATS,
            ("rebrew.decompile", "backend"): ops.DECOMPILER_BACKENDS,
            ("rebrew.decompile_snapshot", "backend"): ops.DECOMPILER_BACKENDS,
            ("rebrew.structs", "decompiler"): ops.DECOMPILER_BACKENDS,
            ("rebrew.security_scan", "min_severity"): SEVERITY_ORDER,
            ("rebrew.security_scan_snapshot", "min_severity"): SEVERITY_ORDER,
        }
        published = {
            (name, field): set(schema["enum"])
            for name, entry in _CONTRACT["ops"].items()
            for field, schema in entry["request"].get("properties", {}).items()
            if "enum" in schema
        }
        assert published == {key: set(values) for key, values in enforced.items()}

    def test_the_report_manifest_publishes_its_kinds(self) -> None:
        """A consumer withholds a site file by its kinds; the schema names the set."""
        from rebrew.coverage.report import SITE_DATA_KINDS

        entry = _CONTRACT["ops"]["rebrew.report"]["response"]["properties"]["manifest"]["items"]
        assert entry["required"] == ["path", "size", "digest", "kinds"]
        assert entry["properties"]["kinds"]["items"]["enum"] == list(SITE_DATA_KINDS)

    def test_every_refusal_the_code_raises_is_a_declared_code_and_status(self) -> None:
        """``errors`` (``rebrew.ops.PROBLEMS``) holds every code and status an op or the
        HTTP transport answers: each ``OpsError``, ``_refuse``, ``error_body`` and
        ``cancel`` call that names a code constant and a literal status is in it."""
        from rebrew import ops

        undeclared = []
        checked = 0
        for definition in _refusal_sites().values():
            for where, code, status in definition.refusals:
                if code is None or status is None:
                    continue  # a code or status the call takes from a variable
                checked += 1
                if status not in ops.PROBLEMS.get(code, ()):
                    undeclared.append(f"{where} {code} {status}")
        assert checked > 30
        assert undeclared == []
        assert _CONTRACT["errors"] == {
            code: {"status": list(statuses)} for code, statuses in ops.PROBLEMS.items()
        }

    def test_a_nullable_member_is_written_as_one_of_its_type_or_null(self) -> None:
        """The backend renders a nullable as ``oneOf``; it has no ``type`` array."""
        from typing import TypedDict

        from rebrew.ops.replies import json_schema

        class Reply(TypedDict):
            hash: str | None
            record: dict[str, Any] | None

        assert json_schema(Reply)["properties"] == {
            "hash": {"oneOf": [{"type": "string"}, {"type": "null"}]},
            "record": {"oneOf": [{"type": "object"}, {"type": "null"}]},
        }

    def test_an_object_with_no_required_member_has_no_required(self) -> None:
        """The backend omits an empty ``required``."""
        from typing import TypedDict

        from rebrew.ops.replies import json_schema

        class Reply(TypedDict, total=False):
            code: str

        assert json_schema(Reply) == {
            "additionalProperties": False,
            "properties": {"code": {"type": "string"}},
            "type": "object",
        }

    def test_the_schema_holds_no_form_the_backend_cannot_render(self) -> None:
        """The schema must equal the backend's rendering byte for byte, which inlines every
        definition (no ``$ref``, no ``$defs``) and has no ``type`` array and no empty
        ``required`` (``tools.gen_dispatch_schema.UNRENDERABLE``)."""
        from tools.gen_dispatch_schema import SCHEMA, UNRENDERABLE

        text = SCHEMA.read_text(encoding="utf-8")
        assert set(UNRENDERABLE) == {'"$ref"', '"$defs"', '"type": [', '"required": []'}
        assert [form for form in UNRENDERABLE if form in text] == []

    def test_each_measured_peak_belongs_to_a_supervised_op_within_its_ceiling(self) -> None:
        """The schema publishes ceilings for every supervised op, and a measured peak only for
        a supervised op whose address-space ceiling holds it."""
        from rebrew.ops.supervise import PARTLY_SUPERVISED, PEAK_RSS_BYTES

        def ceilings_of(name: str) -> Any:
            return OPS[name].ceilings or PARTLY_SUPERVISED.get(name)

        for name in OPS:
            entry = _CONTRACT["ops"][name]
            ceilings = ceilings_of(name)
            if ceilings is None:
                assert "ceilings" not in entry and "peak_rss_bytes" not in entry, name
                continue
            assert entry["ceilings"] == {
                "cpu_seconds": ceilings.cpu_seconds,
                "address_space_bytes": ceilings.address_space_bytes,
            }
        for name, peak in PEAK_RSS_BYTES.items():
            ceilings = ceilings_of(name)
            assert ceilings is not None, name
            assert peak < ceilings.address_space_bytes, name
            assert _CONTRACT["ops"][name]["peak_rss_bytes"] == peak

    def test_each_supervised_op_declares_the_processes_its_code_starts(self) -> None:
        """``commands`` is ``one`` exactly when the handler reaches ``run_rebrew``, and an op
        starts local compilers exactly when it compiles; the schema publishes both."""
        from rebrew.ops.supervise import PARTLY_SUPERVISED

        sites = _refusal_sites(
            "ops/__init__",
            "ops/compile_refusals",
            "ops/core",
            "ops/staging",
            "ops/handlers_analysis",
            "ops/handlers_project",
            "ops/http",
            "ops/snapshot_mutations",
        )

        def reaches(function: str, target: set[str]) -> bool:
            seen: set[str] = set()
            todo = [function]
            while todo:
                name = todo.pop()
                if name in target:
                    return True
                if name in seen or name not in sites:
                    continue
                seen.add(name)
                todo.extend(sites[name].calls)
            return False

        for name, op in OPS.items():
            if op.ceilings is None and name not in PARTLY_SUPERVISED:
                continue
            assert isinstance(op.run, FunctionType), name
            runs = reaches(op.run.__name__, {"run_rebrew", "run_rebrew_child"})
            assert (op.commands == "one") == runs, name
            assert (op.local_compilers != "none") == (name in COMPILING_OPS), name
            entry = _CONTRACT["ops"][name]
            assert (entry["commands"], entry["local_compilers"]) == (
                op.commands,
                op.local_compilers,
            ), name

    def test_each_op_declares_the_refusals_its_code_reaches(self) -> None:
        """An op's ``errors`` are :data:`rebrew.ops.DISPATCH_PROBLEMS` and its
        ``OP_PROBLEMS``, which are exactly the other codes its handler reaches: every
        refusal call in a function the handler calls, transitively.  A code taken from
        :data:`rebrew.ops.FINAL_RECOMPILE_REFUSALS` counts each code that table holds."""
        from rebrew import ops
        from rebrew.ops.core import RESOURCE_LIMIT, SUPERVISION_UNAVAILABLE

        sites = _refusal_sites(
            "ops/__init__",
            "ops/compile_refusals",
            "ops/core",
            "ops/staging",
            "ops/handlers_analysis",
            "ops/handlers_project",
            "ops/http",
            "ops/snapshot_mutations",
        )
        table = {code for code, _detail in ops.FINAL_RECOMPILE_REFUSALS.values()}

        def reached(name: str) -> set[str]:
            seen: set[str] = set()
            todo = [name]
            codes: set[str] = set()
            while todo:
                function = todo.pop()
                if function in seen or function not in sites:
                    continue
                seen.add(function)
                definition = sites[function]
                codes |= {code for _where, code, _status in definition.refusals if code}
                # The supervisor refuses a call that meets its ceilings.
                if "run_supervised" in definition.calls:
                    codes |= {RESOURCE_LIMIT, SUPERVISION_UNAVAILABLE}
                if "FINAL_RECOMPILE_REFUSALS" in definition.names:
                    codes |= table
                todo.extend(definition.calls)
            return codes

        wrong = {}
        for name, op in ops.OPS.items():
            assert isinstance(op.run, FunctionType), name
            other = reached(op.run.__name__) - ops.DISPATCH_PROBLEMS
            # The supervisor, not the handler, refuses a call that meets its op's ceilings,
            # or one on a host that cannot supervise.
            if op.ceilings is not None:
                other |= {RESOURCE_LIMIT, SUPERVISION_UNAVAILABLE}
            if other != ops.OP_PROBLEMS.get(name, frozenset()):
                wrong[name] = sorted(other)
        assert wrong == {}
        assert set(ops.OP_PROBLEMS) <= set(ops.OPS)
        assert not ops.DISPATCH_PROBLEMS - set(ops.PROBLEMS)
        for name in ops.OPS:
            codes = ops.DISPATCH_PROBLEMS | ops.OP_PROBLEMS.get(name, frozenset())
            assert _CONTRACT["ops"][name]["errors"] == {
                code: {"status": list(ops.PROBLEMS[code])} for code in sorted(codes)
            }

    def test_a_workspace_path_member_is_marked_by_its_format(self) -> None:
        """Each member :data:`rebrew.ops.replies.WORKSPACE_PATHS` names, and no other, is a
        string of ``format`` ``workspace-path``."""
        from rebrew.ops.replies import WORKSPACE_PATHS

        handle = {"format": "workspace-path", "type": "string"}

        def marked(node: Any, where: str) -> list[str]:
            if not isinstance(node, dict):
                return []
            found = [where] if node == handle else []
            for name, child in node.get("properties", {}).items():
                found += marked(child, f"{where}.{name}")
            found += marked(node.get("items"), f"{where}[]")
            for option in node.get("oneOf", ()):
                found += marked(option, where)
            return found

        published = {
            op: sorted(marked(entry["response"], "")) for op, entry in _CONTRACT["ops"].items()
        }
        declared = {
            op: sorted(f".{path}" for path in paths) for op, paths in WORKSPACE_PATHS.items()
        }
        assert {op: found for op, found in published.items() if found} == declared

    def test_the_engine_states_its_release_and_the_schema_it_serves(self) -> None:
        """``rebrew.release`` answers this rebrew's version and the SHA-256 of the
        checked-in dispatch schema, so a caller can refuse an engine serving another."""
        from rebrew import __version__
        from tools.gen_dispatch_schema import SCHEMA

        reply = _call(WorkerConfig(), "rebrew.release", {})
        assert reply == {
            "release": __version__,
            "schema_sha256": hashlib.sha256(SCHEMA.read_bytes()).hexdigest(),
        }

    def test_schema_check_refuses_a_stale_served_digest(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """``gen_dispatch_schema.py --check`` fails when ``DISPATCH_SCHEMA_SHA256``
        no longer names the checked-in schema, and passes when it does."""
        from rebrew.ops import core
        from tools import gen_dispatch_schema

        monkeypatch.setattr("sys.argv", ["gen_dispatch_schema.py", "--check"])
        assert gen_dispatch_schema.main() == 0
        monkeypatch.setattr(core, "DISPATCH_SCHEMA_SHA256", "0" * 64)
        assert gen_dispatch_schema.main() == 1
        assert "DISPATCH_SCHEMA_SHA256" in capsys.readouterr().err

    def test_a_compile_records_execution_is_recompiles_provenance(self) -> None:
        """``execution`` is declared as recompile states it: every field of its
        ``ExecutionProvenance``, with recompile's types and closed sets."""
        from rebrew.ops.replies import ExecutionProvenance, json_schema

        pinned = json.loads((FIXTURES / "recompile" / "execution-provenance.json").read_text())
        schema = json_schema(ExecutionProvenance)
        assert schema["required"] == list(pinned["fields"])
        for name, field in pinned["fields"].items():
            expected: dict[str, Any] = {"type": field["type"]}
            if "enum" in field:
                expected["enum"] = field["enum"]
            if field.get("nullable"):
                expected = {"oneOf": [expected, {"type": "null"}]}
            assert schema["properties"][name] == expected, name
        _validate(schema, pinned["example"])

    def test_the_schema_is_what_the_generator_writes(self) -> None:
        """Each enum is written from the set the code enforces (tools/gen_dispatch_schema.py)."""
        from tools.gen_dispatch_schema import SCHEMA, render

        current = SCHEMA.read_text(encoding="utf-8")
        assert render(current) == current


def _lstrlen_calls(lstrlen: int, _local_alloc: int) -> str:
    """Win2k notepad 0x1002cf5: ``mov esi, [lstrlenW]`` once, then ``call esi`` on one arm of an
    if and again after the arms merge."""
    return (
        f"55 8bec 837d1400 56 8b35{le32(lstrlen)} 57 7409"
        "ff7514 ffd6 8bf8 eb02 33ff ff7510 ffd6 5f 5e 5d c3"
    )


def _lstrlen_call_once(lstrlen: int, _local_alloc: int) -> str:
    """The same code with the second ``call esi`` replaced by two ``nop``."""
    return (
        f"55 8bec 837d1400 56 8b35{le32(lstrlen)} 57 7409"
        "ff7514 ffd6 8bf8 eb02 33ff ff7510 9090 5f 5e 5d c3"
    )


def _analyse_import_calls(root: Path) -> dict[str, Any]:
    """The ``_lstrlen_calls`` PE analysed into a new worker root at *root*: the reply and the
    lstrlenW slot."""
    binary, slot, _ = make_import_call_pe(root, _lstrlen_calls)
    return {"reply": _analyse_binary(root, binary.read_bytes(), "calls.exe"), "slot": slot}


@pytest.fixture(scope="module")
def import_call_analysis(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[Path, dict[str, Any], int]:
    """A worker root with the ``_lstrlen_calls`` PE analysed, the reply and the lstrlenW slot.

    Built once per session and shared by all xdist workers. Tests work on
    :func:`_import_call_project` copies.
    """
    root, built = build_once(tmp_path_factory, "ops-import-call-analysis", _analyse_import_calls)
    return root.resolve(), built["reply"], built["slot"]


def _import_call_project(
    analysis: tuple[Path, dict[str, Any], int], tmp_path: Path
) -> tuple[WorkerConfig, str, int, bytes]:
    """A copy at *tmp_path* of the ``_lstrlen_calls`` analysis: its worker, project dir, lstrlenW
    slot and bytes."""
    root, reply, slot = analysis
    config, project = _copy_analysed((root, reply), tmp_path)
    assert config.filestore is not None
    pe = (config.filestore / "binaries" / reply["targets"][0]["sha256"]).read_bytes()
    return config, str(project), slot, pe


def _slot_calls(reply: dict[str, Any], slot: int) -> list[tuple[str, int]]:
    return [
        (row["kind"], row["from_va"])
        for row in reply["references"]
        if row["to_va"] == slot and row["from_va"] < ENTRY_VA + 0x25
    ]


class TestCallReferences:
    @pytest.fixture(autouse=True)
    def _scan_in_process(
        self, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if request.node.name != "test_a_call_scan_runs_in_a_supervised_child":
            _call_references_in_process(monkeypatch)

    def test_a_project_neither_reads_nor_warms_another_projects_scan(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        import rebrew.ops
        from rebrew.ops import CALL_SCANS_MAX_BYTES, CALL_SCANS_MAX_ENTRIES, CallScans

        config, _filestore, project = analysed_project
        other = project.parent / "same-binary"
        shutil.copytree(project, other, ignore=shutil.ignore_patterns(".rebrew"))
        scans = CallScans(CALL_SCANS_MAX_ENTRIES, CALL_SCANS_MAX_BYTES)
        config = dataclasses.replace(config, call_scans=scans)
        root = rebrew.ops.project_root(config, str(project))
        binary = Path(rebrew.ops.target_config(root, "").target_binary)
        assert (other / binary.relative_to(root)).read_bytes() == binary.read_bytes()
        # The first project's entry, as the cache keys it, holds an answer no scan gives.
        planted = {"references": [], "import_slots": [{"va": 1, "name": "planted"}]}
        key = (str(root), hashlib.sha256(binary.read_bytes()).hexdigest())
        assert scans.answer(key, lambda: (planted, True)) == planted
        assert _call(config, "rebrew.call_references", {"project_dir": str(project)}) == planted
        # The second project, with the same bytes, is scanned: it neither reads the first's
        # entry nor answers fast because another project on the worker holds that binary.
        second = _call(config, "rebrew.call_references", {"project_dir": str(other)})
        assert second != planted
        assert second["references"]
        assert _call(config, "rebrew.call_references", {"project_dir": str(project)}) == planted

    def test_the_scan_cache_holds_its_entry_and_byte_bounds(self) -> None:
        from rebrew.ops import CallScans

        scans = CallScans(max_entries=2, max_bytes=1000)
        scanned: list[str] = []

        def answer(name: str, pad: int = 0) -> Mapping[str, Any]:
            def scan() -> tuple[Mapping[str, Any], bool]:
                scanned.append(name)
                return {"references": [], "import_slots": [{"va": 0, "name": "x" * pad}]}, True

            return scans.answer(("root", name), scan)

        answer("a"), answer("b"), answer("a"), answer("c")
        # "a" was used after "b", so "b" made room for "c".
        answer("a"), answer("b")
        assert scanned == ["a", "b", "c", "b"]
        scanned.clear()
        # Over the byte bound alone: answered, never kept.
        assert answer("large", pad=2000)["import_slots"][0]["name"] == "x" * 2000
        answer("large", pad=2000)
        assert scanned == ["large", "large"]
        scanned.clear()
        # Two entries of about 600 bytes each pass the entry bound but not the byte bound.
        answer("d", pad=550), answer("e", pad=550), answer("d", pad=550)
        assert scanned == ["d", "e", "d"]

    def test_a_call_scan_runs_in_a_supervised_child(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.ops.handlers_analysis as handlers

        config, project = world
        request = {"project_dir": str(project)}
        monkeypatch.setattr(handlers, "scan_calls", _scan_in_pid)
        assert _call(config, "rebrew.call_references", request)["import_slots"][0]["va"] not in (
            0,
            os.getpid(),
        )
        monkeypatch.setattr(handlers, "scan_calls", _killed_by_another)
        status, body = dispatch(config, "rebrew.call_references", json.dumps(request).encode())
        assert (status, json.loads(body)["error"]) == (422, "resource-limit"), body

    def test_concurrent_cold_scans_share_one_scan(self) -> None:
        from rebrew.ops import CallScans

        scans = CallScans(max_entries=8, max_bytes=1 << 20)
        answer: dict[str, list[object]] = {"references": [], "import_slots": []}
        started, release = threading.Event(), threading.Event()
        scanned = 0
        scanned_lock = threading.Lock()

        def scan() -> tuple[Mapping[str, Any], bool]:
            nonlocal scanned
            with scanned_lock:
                scanned += 1
            started.set()
            assert release.wait(timeout=WAIT_SECONDS)
            return answer, True

        with ThreadPoolExecutor(max_workers=4) as pool:
            leader = pool.submit(scans.answer, ("root", "digest"), scan)
            assert started.wait(timeout=WAIT_SECONDS)
            # Asked while the leader's scan is in flight: they wait for it, never scan.
            followers = [pool.submit(scans.answer, ("root", "digest"), scan) for _ in range(3)]
            release.set()
            assert [f.result(timeout=WAIT_SECONDS) for f in (leader, *followers)] == [answer] * 4
        assert scanned == 1

    def test_a_cancelled_follower_stops_waiting_for_the_leader_scan(self) -> None:
        """A follower past its deadline raises instead of waiting out the leader."""
        import time

        from rebrew.ops import CallScans
        from rebrew.ops.core import CANCELLATION_VAR, Cancellation, OpsError

        scans = CallScans(max_entries=8, max_bytes=1 << 20)
        started, release = threading.Event(), threading.Event()

        def scan() -> tuple[Mapping[str, Any], bool]:
            started.set()
            assert release.wait(timeout=WAIT_SECONDS)
            return {"references": []}, True

        with ThreadPoolExecutor(max_workers=2) as pool:
            leader = pool.submit(scans.answer, ("root", "digest"), scan)
            assert started.wait(timeout=WAIT_SECONDS)
            cancellation = Cancellation()
            cancellation.limit(time.monotonic() - 1, "call deadline passed")

            def follower() -> Mapping[str, Any]:
                token = CANCELLATION_VAR.set(cancellation)
                try:
                    return scans.answer(("root", "digest"), scan)
                finally:
                    CANCELLATION_VAR.reset(token)

            follower_future = pool.submit(follower)
            with pytest.raises(OpsError, match="call deadline passed"):
                follower_future.result(timeout=WAIT_SECONDS)
            release.set()
            assert leader.result(timeout=WAIT_SECONDS) == {"references": []}

    def test_binary_call_scan(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        reply = _call(config, "rebrew.call_references", {"project_dir": str(project)})
        assert isinstance(reply["references"], list)
        assert all(
            row["kind"] in {"call", "jmp", "iat_call", "iat_jmp"} for row in reply["references"]
        )
        assert reply["references"] == sorted(
            reply["references"], key=lambda row: (row["from_va"], row["to_va"], row["kind"])
        )
        assert reply["import_slots"] == sorted(reply["import_slots"], key=lambda row: row["va"])

    def test_calls_through_a_register_holding_an_import(
        self, import_call_analysis: tuple[Path, dict[str, Any], int], tmp_path: Path
    ) -> None:
        config, project, slot, _ = _import_call_project(import_call_analysis, tmp_path)
        reply = _call(config, "rebrew.call_references", {"project_dir": project})
        assert _slot_calls(reply, slot) == [
            ("iat_call", ENTRY_VA + 0x14),
            ("iat_call", ENTRY_VA + 0x1F),
        ]
        assert {"va": slot, "name": "lstrlenW"} in reply["import_slots"]

    def test_a_binary_is_scanned_again_only_once_its_bytes_change(
        self, import_call_analysis: tuple[Path, dict[str, Any], int], tmp_path: Path
    ) -> None:
        import rebrew.ops
        from rebrew.ops import CALL_SCANS_MAX_BYTES, CALL_SCANS_MAX_ENTRIES, CallScans

        config, project, slot, pe = _import_call_project(import_call_analysis, tmp_path)
        scans = CallScans(CALL_SCANS_MAX_ENTRIES, CALL_SCANS_MAX_BYTES)
        config = dataclasses.replace(config, call_scans=scans)
        # An entry for these bytes answers in place of a scan.
        planted = {"references": [], "import_slots": [{"va": 1, "name": "planted"}]}
        key = (str(rebrew.ops.project_root(config, project)), hashlib.sha256(pe).hexdigest())
        assert scans.answer(key, lambda: (planted, True)) == planted
        request = {"project_dir": project}
        assert _call(config, "rebrew.call_references", request) == planted
        (target,) = [p for p in Path(project).rglob("*") if p.is_file() and p.read_bytes() == pe]
        (tmp_path / "changed").mkdir()
        changed, changed_slot, _ = make_import_call_pe(tmp_path / "changed", _lstrlen_call_once)
        assert changed_slot == slot
        target.write_bytes(changed.read_bytes())
        reply = _call(config, "rebrew.call_references", request)
        assert _slot_calls(reply, slot) == [("iat_call", ENTRY_VA + 0x14)]


class TestListingOps:
    @pytest.mark.parametrize(
        ("fmt", "first"),
        [
            ("asm", "push ebp\nmov ebp, esp\n"),
            ("nasm", "bits 32\norg 0x00401000\n"),
            ("hex", "  0x00401000:  55"),
        ],
    )
    def test_disassemble(self, world: tuple[WorkerConfig, Path], fmt: str, first: str) -> None:
        config, project = world
        request = {"project_dir": str(project), "va": ENTRY_VA, "size": ENTRY_SIZE, "format": fmt}
        assert _call(config, "rebrew.disassemble", request)["text"].startswith(first)

    def test_instruction_listing_is_the_original_against_itself(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        config, project = world
        request = {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA, "size": 3}
        reply = _call(config, "rebrew.instruction_listing", request)
        assert reply["max_bytes"] == 8192 and reply["truncated"] is False
        assert reply["original"] == reply["rebuilt"]
        assert [(i["offset"], i["mnemonic"], i["operands"]) for i in reply["original"]] == [
            (0, "push", "ebp"),
            (1, "mov", "ebp, esp"),
        ]
        assert reply["original"][1]["spans"] == [
            {"start": 0, "end": 3, "kind": "register", "value": 0},
            {"start": 5, "end": 8, "kind": "register", "value": 1},
        ]
        assert reply["rows"] == [
            {"op": "equal", "left": 0, "right": 0},
            {"op": "equal", "left": 1, "right": 1},
        ]
        for size in (0, 8193):
            refusal = _refusal(
                config, "rebrew.instruction_listing", json.dumps({**request, "size": size}).encode()
            )
            assert refusal["error"] == "invalid-request"

    def test_disassemble_selects_the_target_by_sha256(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        config, project = world
        request = {
            "project_dir": str(project),
            "sha256": SHA256,
            "arch": "x86_32",
            "va": ENTRY_VA,
            "size": 1,
            "format": "asm",
        }
        assert _call(config, "rebrew.disassemble", request)["text"] == "push ebp\n"
        request["sha256"] = "0" * 64
        refusal = _refusal(config, "rebrew.disassemble", json.dumps(request).encode())
        assert refusal["detail"] == "no target of project_dir has a binary with that sha256"

    def test_nasm_refuses_another_arch(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        request = {
            "project_dir": str(project),
            "arch": "x86_64",
            "va": ENTRY_VA,
            "size": ENTRY_SIZE,
            "format": "nasm",
        }
        refusal = _refusal(config, "rebrew.disassemble", json.dumps(request).encode())
        assert refusal["status"] == 400

    @pytest.mark.parametrize("fmt", ["hex", "asm"])
    def test_arch_override_applies_to_every_format(
        self, world: tuple[WorkerConfig, Path], fmt: str
    ) -> None:
        config, project = world
        request = {
            "project_dir": str(project),
            "arch": "x86_16",
            "va": ENTRY_VA,
            "size": 1,
            "format": fmt,
        }
        first = _call(config, "rebrew.disassemble", request)["text"].splitlines()[0]
        assert first.split()[-2:] == ["push", "bp"]

    def test_unknown_arch_is_refused(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        request = {
            "project_dir": str(project),
            "arch": "vax",
            "va": ENTRY_VA,
            "size": 1,
            "format": "hex",
        }
        refusal = _refusal(config, "rebrew.disassemble", json.dumps(request).encode())
        assert (refusal["status"], refusal["detail"]) == (400, "unsupported arch: vax")

    @pytest.mark.parametrize("fmt", ["asm", "hex"])
    def test_disassemble_extent_is_bounded_like_the_other_extent_ops(
        self, world: tuple[WorkerConfig, Path], fmt: str
    ) -> None:
        """The size was unchecked: the listing read to the end of the file."""
        config, project = world
        request = {"project_dir": str(project), "va": ENTRY_VA, "size": 2**40, "format": fmt}
        refusal = _refusal(config, "rebrew.disassemble", json.dumps(request).encode())
        assert (refusal["status"], refusal["detail"]) == (
            400,
            f"size must be at most {1 << 20} bytes, got {2**40}",
        )

    def test_disassemble_bytes(self) -> None:
        code = base64.b64encode(b"\x55\x48\x89\xe5\xc3").decode()
        reply = _call(
            WorkerConfig(), "rebrew.disassemble_bytes", {"code": code, "va": 0, "arch": "x86_64"}
        )
        assert reply["text"] == "push rbp\nmov rbp, rsp\nret\n"


#: MSVC 6's two-level switch at 0x401000 (tests/test_cfg_ged.py TWO_LEVEL,
#: rebased): cases at 0x401014 and 0x40101a, default at 0x401020, a nop, the
#: 3-entry address table at 0x401024 and the 6-byte index table at 0x401030.
SWITCH = bytes.fromhex(
    "83f805 771b 33c9 8a8830104000 ff248d24104000"
    "b801000000c3 b802000000c3 33c0c3 90"
    "14104000 1a104000 20104000 000101020002"
)
SWITCH_ASM = """\
cmp eax, 5
ja 0x401020
xor ecx, ecx
mov cl, byte ptr [eax + 0x401030]
jmp dword ptr [ecx*4 + 0x401024]
mov eax, 1
ret
mov eax, 2
ret
xor eax, eax
ret
nop
jump_table_00401024:
dd 0x401014
dd 0x40101a
dd 0x401020
jump_table_00401030:
db 0x0
db 0x1
db 0x1
db 0x2
db 0x0
db 0x2
"""


def _analyse_switch(root: Path) -> dict[str, Any]:
    """A PE holding SWITCH at 0x401000 analysed into a new worker root at *root*, and the reply."""
    from bin_util import make_pe

    return _analyse_binary(root, make_pe(SWITCH + b"\xc3"), "switch.exe")


@pytest.fixture(scope="module")
def switch_analysis(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    """A worker root with SWITCH's PE analysed, and the reply.

    Built once per session and shared by all xdist workers. Tests work on
    :func:`_switch_project` copies.
    """
    root, reply = build_once(tmp_path_factory, "ops-switch-analysis", _analyse_switch)
    return root.resolve(), reply


@pytest.fixture
def switch_project(
    switch_analysis: tuple[Path, dict[str, Any]], tmp_path: Path
) -> tuple[WorkerConfig, str, str]:
    """A copy of the SWITCH analysis of the test's own: worker, project dir, sha256."""
    config, project = _copy_analysed(switch_analysis, tmp_path)
    return config, str(project), switch_analysis[1]["targets"][0]["sha256"]


class TestJumpTableListings:
    """A jump table inside the function is data in every listing, as it is in the CFG."""

    def test_asm_lists_the_tables_as_labelled_data(
        self, switch_project: tuple[WorkerConfig, str, str]
    ) -> None:
        config, project, _ = switch_project
        request = {"project_dir": project, "va": ENTRY_VA, "size": len(SWITCH), "format": "asm"}
        assert _call(config, "rebrew.disassemble", request)["text"] == SWITCH_ASM

    @pytest.mark.skipif(shutil.which("nasm") is None, reason="nasm not installed")
    def test_nasm_lists_the_tables_as_labelled_data(
        self, switch_project: tuple[WorkerConfig, str, str]
    ) -> None:
        config, project, _ = switch_project
        request = {"project_dir": project, "va": ENTRY_VA, "size": len(SWITCH), "format": "nasm"}
        lines = _call(config, "rebrew.disassemble", request)["text"].splitlines()
        assert lines[lines.index("jump_table_00401024:") + 1 :][:3] == [
            f"    {'dd 0x401014':40s} ; 00401024  14104000",
            f"    {'dd 0x40101a':40s} ; 00401028  1a104000",
            f"    {'dd 0x401020':40s} ; 0040102C  20104000",
        ]
        assert (
            lines[lines.index("jump_table_00401030:") + 1] == f"    {'db 0x0':40s} ; 00401030  00"
        )
        assert not any(line.startswith("    db 0x") and "trailing" in line for line in lines)
        code = base64.b64encode(SWITCH).decode()
        request = {"code": code, "va": ENTRY_VA, "arch": "x86_32"}
        bytes_reply = _call(config, "rebrew.disassemble_bytes", request)
        assert bytes_reply["text"].splitlines()[4:] == lines[4:]

    def test_hex_lists_the_tables_as_data(
        self, switch_project: tuple[WorkerConfig, str, str]
    ) -> None:
        config, project, _ = switch_project
        request = {"project_dir": project, "va": ENTRY_VA, "size": len(SWITCH), "format": "hex"}
        lines = _call(config, "rebrew.disassemble", request)["text"].splitlines()
        assert lines[12:15] == [
            f"  0x00401024:  {'14104000':<20s}  {'dd':<8s} 0x401014  ; jump table",
            f"  0x00401028:  {'1a104000':<20s}  {'dd':<8s} 0x40101a",
            f"  0x0040102c:  {'20104000':<20s}  {'dd':<8s} 0x401020",
        ]
        assert len(lines) == 12 + 3 + 6

    def test_instruction_listing_decodes_the_tables_as_data(
        self, switch_project: tuple[WorkerConfig, str, str]
    ) -> None:
        config, project, digest = switch_project
        request = {"project_dir": project, "sha256": digest, "va": ENTRY_VA, "size": len(SWITCH)}
        reply = _call(config, "rebrew.instruction_listing", request)
        rows = [(i["offset"], i["mnemonic"], i["operands"]) for i in reply["original"]]
        assert rows[12:] == [
            (0x24, "dd", "0x401014"),
            (0x28, "dd", "0x40101a"),
            (0x2C, "dd", "0x401020"),
            *[(0x30 + k, "db", f"0x{slot:x}") for k, slot in enumerate([0, 1, 1, 2, 0, 2])],
        ]

    @pytest.mark.skipif(shutil.which("nasm") is None, reason="nasm not installed")
    def test_nasm_listing_runs_nasm_a_bounded_number_of_times(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Capstone's ``rep movsd dword ptr es:[edi], dword ptr [esi]`` is a line NASM
        rejects: the listing spells every such line as ``db`` after one more assembly,
        never one assembly per instruction (D-engines10-1401)."""
        from rebrew.binary import asm

        _in_process(monkeypatch, "rebrew.disassemble_bytes")
        runs: list[list[str]] = []
        from rebrew.utils import run_process_group as run

        def counted(cmd: Any, **kwargs: Any) -> Any:
            runs.append(list(cmd))
            return run(cmd, **kwargs)

        monkeypatch.setattr(asm, "run_process_group", counted)
        unit = bytes.fromhex("f3a5b801000000")  # rep movsd; mov eax, 1
        for units in (5, 100):
            runs.clear()
            request = {
                "code": base64.b64encode(unit * units).decode(),
                "va": ENTRY_VA,
                "arch": "x86_32",
            }
            text = _call(WorkerConfig(), "rebrew.disassemble_bytes", request)["text"]
            lines = text.splitlines()
            assert sum("input.asm" in cmd for cmd in runs) == 2, units
            assert sum(line.lstrip().startswith("db 0xF3, 0xA5") for line in lines) == units
            assert sum(line.lstrip().startswith("mov eax, 1 ") for line in lines) == units

    def test_dispatches_sharing_a_table_read_it_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Many ``jmp [eax*4 + T]`` through one table: the table is read and its entries
        kept once, not once per dispatch, so memory does not grow with the dispatches
        (D-engines10-1402)."""
        from rebrew.binary import cfg_ged

        _in_process(monkeypatch, "rebrew.disassemble_bytes")
        reads: list[int] = []
        table_bytes = cfg_ged._table_bytes

        def counted(*args: Any) -> bytes:
            reads.append(args[3])
            return table_bytes(*args)

        monkeypatch.setattr(cfg_ged, "_table_bytes", counted)
        texts = []
        for dispatches in (10, 200):
            table_va = ENTRY_VA + 7 * dispatches
            code = b"".join(
                b"\xff\x24\x85" + struct.pack("<I", table_va) for _ in range(dispatches)
            )
            code += struct.pack("<I", ENTRY_VA) * 256
            request = {"code": base64.b64encode(code).decode(), "va": ENTRY_VA, "arch": "x86_32"}
            reads.clear()
            text = _call(WorkerConfig(), "rebrew.disassemble_bytes", request)["text"]
            texts.append((len(reads), text.count("dd 0x401000")))
        assert texts[0] == texts[1]
        assert texts[0][1] == 256


#: ``asm.LISTING_RENDERER`` and the SHA-256 of the listing text
#: :func:`TestListingRenderer.test_the_renderer_names_the_listing_text` hashes.
RECORDED_RENDERER = "1"
RECORDED_DIGEST = "3901883ff9502133f09b5ce6b36ee8c24a2b4d1d8a2f2d78d9a53afd8e5a1fe9"
#: Code past SWITCH's: a frame, an indirect call and an undecodable tail (32-bit),
#: a 64-bit and a 16-bit function, at ENTRY_VA.
LISTING_CODE = (
    ("x86_32", "558bec8b450883e4f0ffd06affc9c30f"),
    ("x86_64", "554889e5488b0548000000ffd05dc3"),
    ("x86_16", "5589e58b46048b5e06cd215dc3"),
)


class TestListingRenderer:
    """The backend keeps a listing while the renderer the op reports is unchanged."""

    @pytest.mark.skipif(shutil.which("nasm") is None, reason="nasm not installed")
    def test_the_renderer_names_the_listing_text(
        self, switch_project: tuple[WorkerConfig, str, str]
    ) -> None:
        """A change to the text of these listings needs a new ``LISTING_RENDERER``,
        recorded here with the new digest."""
        from rebrew.binary import asm

        config, project, _ = switch_project
        digest = hashlib.sha256()
        replies = []
        for arch in ("", "x86_64", "x86_16"):
            for fmt in ("nasm", "asm", "hex"):
                if arch and fmt == "nasm":
                    continue
                request = {"project_dir": project, "va": ENTRY_VA, "size": len(SWITCH)}
                replies.append(
                    _call(config, "rebrew.disassemble", {**request, "format": fmt, "arch": arch})
                )
        for arch, code in LISTING_CODE:
            request = {"code": base64.b64encode(bytes.fromhex(code)).decode(), "va": ENTRY_VA}
            replies.append(_call(config, "rebrew.disassemble_bytes", {**request, "arch": arch}))
        for reply in replies:
            digest.update(reply["text"].encode())
        assert {reply["renderer"] for reply in replies} == {asm.listing_renderer()}
        assert asm.listing_renderer().startswith(asm.LISTING_RENDERER + "+capstone-")
        assert (asm.LISTING_RENDERER, digest.hexdigest()) == (RECORDED_RENDERER, RECORDED_DIGEST)

    def test_a_nasm_none_renderer_is_not_memoized(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Installing nasm mid-process must be picked up, not frozen as ``nasm-none``."""
        from rebrew.binary import asm

        asm._listing_renderer_cached.cache_clear()
        asm._nasm_present.cache_clear()
        monkeypatch.setattr(asm, "_listing_renderer_at", None)
        monkeypatch.setattr(asm, "_nasm_present_at", None)
        monkeypatch.setattr(shutil, "which", lambda _name: None)
        assert asm.listing_renderer().endswith("+nasm-none")
        monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/nasm")
        monkeypatch.setattr(
            asm,
            "run_process_group",
            lambda _cmd, **_kw: __import__("subprocess").CompletedProcess(
                _cmd, 0, stdout=b"NASM version 2.16.03"
            ),
        )
        assert not asm.listing_renderer().endswith("+nasm-none")


class TestFunctionOps:
    @pytest.fixture(autouse=True)
    def _identify_in_process(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _in_process(monkeypatch, "rebrew.identify_library")

    def _address(self, project: Path, **extra: Any) -> dict[str, Any]:
        return {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA, **extra}

    @pytest.mark.parametrize(
        ("op", "field", "value", "required"),
        [
            ("rebrew.describe", "size", ENTRY_SIZE, {}),
            ("rebrew.describe", "kinds", ["call"], {}),
            ("rebrew.control_flow_graph", "kinds", ["call"], {}),
            ("rebrew.instruction_listing", "kinds", ["call"], {"size": ENTRY_SIZE}),
            ("rebrew.xrefs", "size", ENTRY_SIZE, {}),
        ],
    )
    def test_address_requests_refuse_unused_members(
        self,
        world: tuple[WorkerConfig, Path],
        op: str,
        field: str,
        value: object,
        required: dict[str, int],
    ) -> None:
        config, project = world
        body = self._address(project, **required, **{field: value})
        with pytest.raises(AssertionError, match="unexpected"):
            _validate(_op_schema(op, "request"), body)
        refusal = _refusal(config, op, json.dumps(body).encode())
        assert refusal["status"] == 400
        assert refusal["detail"] == f"request has unknown fields: {field}"

    def test_control_flow_graph(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        reply = _call(config, "rebrew.control_flow_graph", self._address(project, size=11))
        assert (reply["block_count"], reply["blocks"][0]["last"]) == (1, "ret")

    def test_xrefs(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        reply = _call(config, "rebrew.xrefs", self._address(project, kinds=["call"]))
        assert (reply["target"], reply["count"]) == (ENTRY_VA, 0)
        reply = _call(config, "rebrew.xrefs", self._address(project, kinds=["iat_call", "and_mem"]))
        assert reply["count"] == 0

    @pytest.mark.parametrize("kinds", [["bogus"], ["call", ""], ["_mem"], ["call"] * 65])
    def test_xrefs_refuses_a_kind_no_reference_can_have(
        self, world: tuple[WorkerConfig, Path], kinds: list[str]
    ) -> None:
        """An unknown kind matched nothing and answered an empty list as a result."""
        config, project = world
        body = json.dumps(self._address(project, kinds=kinds)).encode()
        assert _refusal(config, "rebrew.xrefs", body)["status"] == 400

    def test_describe(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        reply = _call(config, "rebrew.describe", self._address(project))
        assert (reply["name"], reply["size"], reply["status"]) == ("fcn_00401000", 11, "STUB")
        assert reply["unread"] == []

    def test_describe_names_the_sections_a_failed_reference_scan_left_unread(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every Alpha or IA-64 image answered empty callers, the same as an unreferenced function."""
        import rebrew.binary.describe as describe

        def fail(*_args: Any, **_kwargs: Any) -> Any:
            raise NotImplementedError("capstone has no mode for alpha")

        monkeypatch.setattr(describe, "scan_references", fail)
        config, project = world
        reply = _call(config, "rebrew.describe", self._address(project))
        unread = ["callers", "callees", "globals", "imports"]
        assert [reply[name] for name in unread] == [None] * len(unread)
        assert reply["unread"] == [{"section": name, "reason": "scan-failed"} for name in unread]
        assert "alpha" not in json.dumps(reply)

    def test_describe_refuses_an_address_outside_the_image(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        config, project = world
        body = json.dumps({**self._address(project), "va": 0x10}).encode()
        assert _refusal(config, "rebrew.describe", body)["detail"] == (
            "VA 0x10 is outside the binary image"
        )

    def test_decompile_refuses_an_address_outside_the_image(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Same 400 the describe op gives for the same client mistake; the
        # engine error (500) is reserved for a valid address the backend
        # cannot decompile, not for an address outside the image.
        TestDecompilersOffered._engine(monkeypatch, kuna=True)
        config, project = world
        request = {**self._address(project), "va": 0x10, "backend": "auto", "named": False}
        refusal = _refusal(config, "rebrew.decompile", json.dumps(request).encode())
        assert (refusal["error"], refusal["status"], refusal["detail"]) == (
            "invalid-request",
            400,
            "VA 0x10 is outside the binary image",
        )

    @pytest.mark.parametrize("matching", [True, False])
    def test_decompile_uses_the_named_target(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        matching: bool,
    ) -> None:
        from rebrew.config import load_config

        TestDecompilersOffered._engine(monkeypatch, kuna=True)
        config, project = _project_copy(world, f"decompile-named-{matching}")
        current = load_config(project)
        display_name = "2k-other.exe"
        selected = target_name(display_name)
        assert selected == "t_2k_other"
        other = current.target_binary.with_name(display_name)
        other.write_bytes(current.target_binary.read_bytes() + (b"" if matching else b"\0"))
        config_file = project / "rebrew-project.toml"
        config_file.write_text(
            config_file.read_text()
            + f'\n[targets.t_2k_other]\nbinary = "{other.relative_to(project).as_posix()}"\n'
            + 'format = "pe"\narch = "x86_32"\n'
        )
        calls: list[Path] = []

        def fetch(
            _backend: str, binary: Path, _va: int, _root: Path, **_kw: Any
        ) -> tuple[str, str]:
            calls.append(binary)
            return "int found(void) { return 1; }", "kuna"

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", fetch)
        request = {
            **self._address(project),
            "sha256": SHA256,
            "rebrew_target": selected,
            "backend": "kuna",
            "named": False,
        }
        status, body = dispatch(config, "rebrew.decompile", json.dumps(request).encode())
        reply = json.loads(body)
        if matching:
            assert status == 200, reply
            _validate(_op_schema("rebrew.decompile", "response"), reply)
            assert calls == [other]
        else:
            assert (status, reply["error"], reply["detail"]) == (
                400,
                "invalid-request",
                "the named target of project_dir does not have a binary with that sha256",
            )
            assert calls == []

    @pytest.mark.parametrize(
        ("own_path", "sent"), [("/srv/other.exe", "/srv/other.exe"), (None, "/2k-other.exe")]
    )
    def test_ghidra_decompile_asks_for_the_named_targets_program(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        own_path: str | None,
        sent: str,
    ) -> None:
        import rebrew.ghidra as ghidra
        from rebrew.config import load_config

        TestDecompilersOffered._engine(
            monkeypatch, ghidra="http://localhost:8080/mcp/message", answers=True
        )
        config, project = _project_copy(world, f"decompile-ghidra-{own_path is None}")
        current = load_config(project)
        other = current.target_binary.with_name("2k-other.exe")
        other.write_bytes(current.target_binary.read_bytes())
        config_file = project / "rebrew-project.toml"
        text = config_file.read_text()
        default_header = f'[targets."{current.target_name}"]\n'
        assert default_header in text
        config_file.write_text(
            text.replace(default_header, default_header + 'ghidra_program_path = "/default.exe"\n')
            + f'\n[targets.t_2k_other]\nbinary = "{other.relative_to(project).as_posix()}"\n'
            + 'format = "pe"\narch = "x86_32"\n'
            + (f'ghidra_program_path = "{own_path}"\n' if own_path else "")
        )
        arguments: list[dict[str, Any]] = []

        def tool_call(
            _client: Any, _endpoint: str, _tool: str, args: dict[str, Any], **_kw: Any
        ) -> str:
            arguments.append(args)
            return "int found(void) { return 1; }"

        monkeypatch.setattr(ghidra, "init_mcp_session", lambda _client, _endpoint: "session")
        monkeypatch.setattr(ghidra, "end_mcp_session", lambda _client, _endpoint, _session: None)
        monkeypatch.setattr(ghidra, "fetch_mcp_tool_raw", tool_call)
        request = {
            **self._address(project),
            "rebrew_target": "t_2k_other",
            "backend": "ghidra",
            "named": False,
        }
        status, body = dispatch(config, "rebrew.decompile", json.dumps(request).encode())
        assert status == 200, body
        assert [args["programPath"] for args in arguments] == [sent]

    @pytest.mark.parametrize(("va", "symbol"), [(ENTRY_VA, "_first"), (ENTRY_VA + 0x10, "_second")])
    def test_verify_function_tests_the_function_at_the_requested_va(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        va: int,
        symbol: str,
    ) -> None:
        """A published source with two functions: the request's ``va`` picks the one tested,
        and a ``va`` no binding of the file has is refused (D-engines10-1602)."""
        from rebrew.compiler.compile import CompareResult
        from rebrew.config import load_config
        from rebrew.metadata.functions import record_function_identity

        _in_process(monkeypatch, "rebrew.verify_function")
        config, project = _project_copy(world, f"verify-va-{va:x}")
        cfg = load_config(project)
        # The fixture's two functions, each in its own stub, move into one source.
        for offset in (0, 0x10):
            (cfg.reversed_dir / f"fcn_{ENTRY_VA + offset:08x}.c").unlink()
        source = cfg.reversed_dir / "pair.c"
        module = cfg.module
        source.write_text(
            f"/* ADDRESS: {module} 0x{ENTRY_VA:08x} */\nint first(void) {{ return 0; }}\n"
            f"/* ADDRESS: {module} 0x{ENTRY_VA + 0x10:08x} */\nint second(void) {{ return 1; }}\n"
        )
        for offset, name in ((0, "first"), (0x10, "second")):
            record_function_identity(
                cfg.metadata_dir,
                module=cfg.module,
                va=ENTRY_VA + offset,
                file=source.relative_to(cfg.metadata_dir).as_posix(),
                kind="FUNCTION",
                symbol=f"_{name}",
                name=name,
                overwrite_name=True,
            )
        compiled: list[str] = []

        def compare(_cfg: Any, _source: Any, sym: str, target: bytes, *_a: Any, **_k: Any) -> Any:
            compiled.append(sym)
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=target,
                reloc_offsets=[],
                message="EXACT",
            )

        monkeypatch.setattr("rebrew.verify.test.compile_and_compare", compare)
        relative = source.relative_to(project).as_posix()
        request = {"project_dir": str(project), "source": relative, "no_promote": True}
        reply = _call(config, "rebrew.verify_function", {**request, "va": va, "size": 4})
        assert (int(reply["va"], 16), reply["symbol"], compiled) == (va, symbol, [symbol])
        body = json.dumps({**request, "va": ENTRY_VA + 2, "size": 4}).encode()
        refusal = _refusal(config, "rebrew.verify_function", body)
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request"), refusal
        assert "0x00401002" in refusal["detail"]

    def test_named_decompile_scales_pointer_arithmetic_by_the_element_width(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``param_1 + 3`` on an ``undefined4 *`` is byte 12, not byte 3 (D-engines10-1804).
        A named-struct pointer keeps the decompilers' byte-offset reading."""
        from rebrew.config import load_config

        TestDecompilersOffered._engine(monkeypatch, kuna=True)
        config, project = _project_copy(world, "named-scale")
        (load_config(project).reversed_dir / "rec_types.c").write_text(
            "typedef struct rec_s {\n    char a;\n    char b;\n    char c;\n    char at3;\n"
            "    int at4;\n    int at8;\n    int at12;\n} rec;\n",
            encoding="utf-8",
        )
        code = (
            "int sub_401000(undefined4 *param_1, struct other *param_2)\n"
            "{\n"
            "  return *(int *)(param_1 + 3) + param_1[0] + *(int *)(param_2 + 3) + param_2->x;\n"
            "}\n"
        )
        monkeypatch.setattr(
            "rebrew.decompiler.fetch_decompilation", lambda *_args, **_kw: (code, "kuna")
        )
        request = {**self._address(project), "backend": "kuna", "named": True}
        reply = _call(config, "rebrew.decompile", request)
        assert "param_1->at12" in reply["code"]
        assert "at3" not in reply["code"]
        assert "*(int *)(param_2 + 3)" in reply["code"]

    def test_decompile(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config, project = world
        TestDecompilersOffered._engine(monkeypatch, kuna=True)
        code = "int sub_401000(void) { return 42; }"
        monkeypatch.setattr(
            "rebrew.decompiler.fetch_decompilation", lambda *_args, **_kw: (code, "kuna")
        )
        request = {**self._address(project), "backend": "auto", "named": True}
        reply = _call(config, "rebrew.decompile", request)
        _validate(_op_schema("rebrew.decompile", "response"), reply)
        assert reply["code"]

    def test_identify_library(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        reply = _call(config, "rebrew.identify_library", {"project_dir": str(project)})
        assert (reply["identified"], reply["written"]) == (0, 0)

    def test_identify_library_counts_zero_fill(self, world: tuple[WorkerConfig, Path]) -> None:
        from rebrew.config import load_config
        from rebrew.formats.binary_loader import load_binary

        config, project = _project_copy(world, "zero-fill")
        sigs = project / "flirt_sigs"
        sigs.mkdir()
        (sigs / "fragments.pat").write_text(
            "0" * 64 + " 00 0000 0020 :0000 _fragment\n---\n", encoding="utf-8"
        )
        before = _call(config, "rebrew.identify_library", {"project_dir": str(project)})
        # The fixture's .text ends in zero fill; int3 padding in its place is not zero fill.
        binary = load_config(project).target_binary
        text = load_binary(binary).sections[".text"]
        data = bytearray(binary.read_bytes())
        start, end = text.file_offset, text.file_offset + text.raw_size
        data[start:end] = data[start:end].replace(b"\x00", b"\xcc")
        binary.chmod(0o644)
        binary.write_bytes(bytes(data))

        after = _call(config, "rebrew.identify_library", {"project_dir": str(project)})
        assert before["candidates"] == after["candidates"] == []
        assert before["skipped_zero_fill"] > 0
        assert after["skipped_zero_fill"] == 0

    @pytest.mark.parametrize("libraries", [1, 2, 9])
    def test_identify_library_names_every_library_that_declares_the_name(
        self, world: tuple[WorkerConfig, Path], libraries: int
    ) -> None:
        """A name several libraries' signature files declare is no evidence of which one the
        function came from: ``module`` is set only when one library declares it."""
        from rebrew.config import load_config
        from rebrew.formats.binary_loader import load_binary
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        config, project = _project_copy(world, f"flirt-libraries-{libraries}")
        info = load_binary(load_config(project).target_binary)
        text = info.sections[".text"]
        start = text.file_offset
        pattern = bytes_to_pat_line("_shared_helper", info.data[start : start + 32], set())
        sigs = project / "flirt_sigs"
        sigs.mkdir()
        stems = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india"]
        for stem in stems[:libraries]:
            (sigs / f"{stem}.pat").write_text(f"{pattern}\n---\n", encoding="utf-8")

        reply = _call(config, "rebrew.identify_library", {"project_dir": str(project)})
        [match] = [row for row in reply["candidates"] if int(row["va"], 16) == text.va]
        declared = sorted(stem.upper() for stem in stems[:libraries])
        assert match["name"] == "_shared_helper"
        assert match["modules"] == declared[:8]
        assert match["more_modules"] == max(0, libraries - 8)
        assert match["module"] == (declared[0] if libraries == 1 else "")

    def test_identify_library_reports_aliases_sorted(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        from rebrew.config import load_config
        from rebrew.formats.binary_loader import load_binary
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        config, project = _project_copy(world, "flirt-aliases")
        info = load_binary(load_config(project).target_binary)
        text = info.sections[".text"]
        start = text.file_offset
        pattern = bytes_to_pat_line("_zeta", info.data[start : start + 32], set())
        sigs = project / "flirt_sigs"
        sigs.mkdir()
        (sigs / "aliases.pat").write_text(f"{pattern} :0000 _alpha\n---\n", encoding="utf-8")

        reply = _call(config, "rebrew.identify_library", {"project_dir": str(project)})
        [match] = [row for row in reply["candidates"] if int(row["va"], 16) == text.va]
        assert match["name"] == ""
        # Sorted, real names before `?`: python-flirt returns a match's signatures in no
        # fixed order (D-engines8-043).
        assert match["names"] == ["_alpha", "_zeta"]

    def test_identify_library_skips_a_signature_file_that_does_not_compile(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        """A file python-flirt parses but cannot compile (an empty pattern panics in
        ``flirt.compile``) is reported unreadable; the other files still match
        (D-engines10-2003)."""
        from rebrew.config import load_config
        from rebrew.formats.binary_loader import load_binary
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        config, project = _project_copy(world, "flirt-compile-panic")
        info = load_binary(load_config(project).target_binary)
        text = info.sections[".text"]
        pattern = bytes_to_pat_line(
            "_good", info.data[text.file_offset : text.file_offset + 32], set()
        )
        sigs = project / "flirt_sigs"
        sigs.mkdir()
        (sigs / "good.pat").write_text(f"{pattern}\n---\n", encoding="utf-8")
        name = b"probe"
        header = b"IDASGN" + struct.pack("<BBIHHHHH", 10, 0, 0xFFFF, 0xFFFF, 0xFFFF, 0, 1, 0)
        header += bytes(12) + struct.pack("<BH", len(name), 0) + struct.pack("<IHH", 1, 32, 0)
        # A zero body parses as one signature with an empty pattern.
        (sigs / "empty.sig").write_bytes(header + name + bytes(64))

        reply = _call(config, "rebrew.identify_library", {"project_dir": str(project)})
        assert [row["name"] for row in reply["candidates"]] == ["_good"]
        assert reply["unreadable_signatures"] == ["empty.sig"]

    @pytest.mark.parametrize("form", ["dotdot", "absolute", "symlink"])
    def test_identify_library_refuses_an_index_key_outside_its_directory(
        self, world: tuple[WorkerConfig, Path], form: str
    ) -> None:
        """A project's ``flirt_sigs/index.json`` lists files of that directory only.  A key
        that leaves it is the caller's to fix: 400 naming the index and the key, an
        absolute key cut to its file name at the refusal egress, and the answer is the
        same whether the file it names exists, so nothing outside the project is revealed
        (D-engines10-2002)."""
        from rebrew.config import load_config
        from rebrew.formats.binary_loader import load_binary
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        answers = []
        key = ""
        for present in (True, False):
            config, project = _project_copy(world, f"flirt-index-{form}-{present}")
            assert config.workspace is not None
            other = config.workspace / "other-tenant" / form / "flirt_sigs"
            other.mkdir(parents=True, exist_ok=True)
            if present:
                info = load_binary(load_config(project).target_binary)
                text = info.sections[".text"]
                code = info.data[text.file_offset : text.file_offset + 32]
                pattern = bytes_to_pat_line("_other_tenant_func", code, set())
                (other / "private.pat").write_text(f"{pattern}\n---\n", encoding="utf-8")
            else:
                (other / "private.pat").unlink(missing_ok=True)
            sigs = project / "flirt_sigs"
            sigs.mkdir()
            if form == "symlink":
                (sigs / "shared").symlink_to(other)
                key = "shared/private.pat"
            elif form == "absolute":
                key = str(other / "private.pat")
            else:
                key = "../../../other-tenant/dotdot/flirt_sigs/private.pat"
            index = {"schema_version": 3, "files": {key: {"arch": "x86"}}}
            (sigs / "index.json").write_text(json.dumps(index), encoding="utf-8")
            body = json.dumps({"project_dir": str(project)}).encode()
            answers.append(_refusal(config, "rebrew.identify_library", body))
        refusal = answers[0]
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request"), refusal
        # The absolute-key form is cut to its file name by ``error_body`` (the
        # refusal egress cuts every absolute host path); relative keys name
        # themselves as written.
        shown_key = "private.pat" if form == "absolute" else key
        assert (
            refusal["detail"]
            == f"flirt_sigs/index.json: key {shown_key!r} is not a path inside its directory"
        )
        assert answers[0] == answers[1]

    def test_identify_library_fails_when_the_checkout_index_cannot_be_read(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A FLIRT scan that did not run is the engine's 500, never 200 with no FLIRT candidate."""
        config, project = _project_copy(world, "flirt-index-unread")
        checkout = tmp_path / "recondb" / "sigs"
        checkout.mkdir(parents=True)
        index = {"schema_version": 2, "files": {}}
        (checkout / "index.json").write_text(json.dumps(index), encoding="utf-8")
        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path / "recondb"))
        body = json.dumps({"project_dir": str(project)}).encode()
        refusal = _refusal(config, "rebrew.identify_library", body)
        assert (refusal["status"], refusal["error"]) == (500, "engine-error"), refusal
        assert "must use schema_version 3 or 4" in refusal["detail"]

    @pytest.mark.parametrize("include", [False, True])
    def test_identify_library_loads_unstated_architecture_only_on_request(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        include: bool,
    ) -> None:
        from rebrew.config import load_config
        from rebrew.formats.binary_loader import load_binary
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        config, project = _project_copy(world, f"flirt-unstated-{include}")
        info = load_binary(load_config(project).target_binary)
        text = info.sections[".text"]
        pattern = bytes_to_pat_line(
            "_guess", info.data[text.file_offset : text.file_offset + 32], set()
        )
        sigs = project / "flirt_sigs"
        sigs.mkdir()
        (sigs / "unlabelled.pat").write_text(f"{pattern}\n---\n", encoding="utf-8")
        checkout = tmp_path / "recondb" / "sigs"
        checkout.mkdir(parents=True)
        index = {"schema_version": 3, "files": {"unlabelled.pat": {"arch": ""}}}
        (checkout / "index.json").write_text(json.dumps(index), encoding="utf-8")
        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path / "recondb"))

        request = {"project_dir": str(project), "include_unknown_architecture": include}
        reply = _call(config, "rebrew.identify_library", request)
        marked = [row for row in reply["candidates"] if row.get("architecture_not_stated")]
        if include:
            assert [(row["name"], row["signature_file"]) for row in marked] == [
                ("_guess", "unlabelled.pat")
            ]
            assert reply["skipped_unknown_architecture"] == 0
            assert reply["to_write"] == 0
        else:
            assert marked == []
            assert reply["skipped_unknown_architecture"] == 1

    @pytest.mark.parametrize(("limit", "decompiled"), [(0, 2), (1, 1), (5, 2)])
    def test_structs_limit_zero_means_no_cap(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        limit: int,
        decompiled: int,
    ) -> None:
        # The decompiler is an external engine; a fake one records the calls.
        calls: list[int] = []

        def fake_decompiler(
            _backend: str, _binary: Path, va: int, _root: Path, **_kw: Any
        ) -> tuple[str, str]:
            calls.append(va)
            return "int f(int *p) { return p[1]; }", "kuna"

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", fake_decompiler)
        TestDecompilersOffered._engine(monkeypatch, kuna=True)
        config, project = world
        request = {
            "binary_id": 1,
            "project_dir": str(project),
            "decompiler": "kuna",
            "limit": limit,
        }
        reply = _call(config, "rebrew.structs", request)
        assert (reply["decompiled"], len(calls)) == (decompiled, decompiled)

    def test_structs_without_a_decompilation_is_refused(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "rebrew.decompiler.fetch_decompilation", lambda *_args, **_kw: ("", "kuna")
        )
        TestDecompilersOffered._engine(monkeypatch, kuna=True)
        config, project = world
        request = {"binary_id": 1, "project_dir": str(project), "decompiler": "kuna", "limit": 0}
        refusal = _refusal(config, "rebrew.structs", json.dumps(request).encode())
        assert (refusal["error"], refusal["status"], refusal["detail"]) == (
            "no-decompilation",
            422,
            "decompiler 'kuna' produced no code for any selected function",
        )

    def test_operand_locations(self, world: tuple[WorkerConfig, Path]) -> None:
        config, _project = world
        # push ebp (offset 0, one operand), mov ebp, esp (offset 1, two operands);
        # offset 2 is inside the mov.
        function = {"va": ENTRY_VA, "size": ENTRY_SIZE, "locations": [[0, 0], [1, 1], [2, 0]]}
        request = {"sha256": SHA256, "file": KEY, "functions": [function]}
        reply = _call(config, "rebrew.binary_operand_locations", request)
        assert reply == {"locations": [[[0, 0], [1, 1]]]}


class TestScanOps:
    @pytest.mark.parametrize(
        ("op", "field", "expected"),
        [
            ("rebrew.fingerprint", "sha256", SHA256),
            ("rebrew.strings", "count", 0),
            ("rebrew.crypto_scan", "count", 0),
            ("rebrew.pe_info", "format", "pe"),
        ],
    )
    def test_scan(
        self, world: tuple[WorkerConfig, Path], op: str, field: str, expected: object
    ) -> None:
        config, _project = world
        assert _call(config, op, _binary_file())[field] == expected

    def test_fingerprint_answers_an_unmeasured_entropy_as_null(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binary import fingerprints
        from rebrew.config import STRICT_REPLIES_ENV

        real = fingerprints._section_entropies_from_pe

        def nan_entropy(pe: Any) -> list[dict[str, object]]:
            # LIEF's value for each section, as a NaN reading.
            sections = [
                SimpleNamespace(
                    entropy=float("nan"),
                    name=section.name,
                    virtual_address=section.virtual_address,
                    virtual_size=section.virtual_size,
                    sizeof_raw_data=section.sizeof_raw_data,
                )
                for section in pe.sections
            ]
            return real(SimpleNamespace(optional_header=pe.optional_header, sections=sections))

        monkeypatch.setattr(fingerprints, "_section_entropies_from_pe", nan_entropy)
        monkeypatch.setenv(STRICT_REPLIES_ENV, "1")
        config, _project = world
        reply = _call(config, "rebrew.fingerprint", _binary_file())
        assert [section["entropy"] for section in reply["section_entropies"]] == [None]

    def test_imports(self, world: tuple[WorkerConfig, Path]) -> None:
        config, _project = world
        reply = _call(config, "rebrew.imports", _binary_file())
        assert reply["count"] == 1
        assert [(i["dll"], i["name"]) for i in reply["imports"]] == [
            ("KERNEL32.dll", "GetTickCount")
        ]

    def test_analyze(self, world: tuple[WorkerConfig, Path]) -> None:
        config, _project = world
        assert _call(config, "rebrew.analyze", _binary_file())["meta"]["format"] == "pe"

    def test_analyze_reads_every_section_it_answers(self, world: tuple[WorkerConfig, Path]) -> None:
        """Nothing failed, so nothing is unread; library needs a project, so it is not answered."""
        config, _project = world
        reply = _call(config, "rebrew.analyze", _binary_file())
        assert reply["unread"] == []
        assert "library" not in reply

    def test_analyze_names_a_section_whose_scan_raised(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed scan is null and listed, never an empty result read as a fact."""
        import rebrew.binary.analysis as analysis

        def fail(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("decoder error at 0x401000")

        monkeypatch.setattr(analysis, "scan_references", fail)
        config, _project = world
        reply = _call(config, "rebrew.analyze", _binary_file())
        assert reply["references"] is None
        assert {"section": "references", "reason": "scan-failed"} in reply["unread"]
        assert "decoder error" not in json.dumps(reply)
        assert reply["meta"]["format"] == "pe"

    def test_crypto_scan_names_each_constant(self, tmp_path: Path) -> None:
        sha1_h = struct.pack("<5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
        pe = append_pe_section(BINARY.read_bytes(), ".rdata", sha1_h)
        filestore, workspace = _worker_dirs(tmp_path)
        digest = hashlib.sha256(pe).hexdigest()
        (filestore / "binaries" / digest).write_bytes(pe)
        request = {**_binary_file(), "sha256": digest, "key": f"binaries/{digest}"}
        reply = _call(WorkerConfig(filestore, workspace), "rebrew.crypto_scan", request)
        assert [(f["kind"], f["name"], f["section"]) for f in reply["findings"]] == [
            ("constant", "SHA-1 initial hash H", ".rdata")
        ]


class TestProjectOps:
    def test_report_writes_under_the_workspace(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        request = {"binary_id": 1, "project_dir": str(project), "output_dir": "reports/1"}
        reply = _call(config, "rebrew.report", request)
        assert config.workspace is not None
        assert reply["out"] == str(config.workspace / "reports" / "1")
        assert (config.workspace / "reports" / "1" / "index.html").is_file()

    @pytest.mark.parametrize("output_dir", ["/tmp/out", "../out", "reports/../.."])
    def test_report_refuses_an_output_outside_the_workspace(
        self, world: tuple[WorkerConfig, Path], output_dir: str
    ) -> None:
        config, project = world
        body = {"binary_id": 1, "project_dir": str(project), "output_dir": output_dir}
        assert _refusal(config, "rebrew.report", json.dumps(body).encode())["status"] == 400

    def test_security_scan(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        request = {"binary_id": 1, "project_dir": str(project), "min_severity": "low"}
        reply = _call(config, "rebrew.security_scan", request)
        assert (reply["files_scanned"], reply["count"]) == (2, 0)

    def test_a_source_the_person_can_correct_refuses_coverage_with_its_file(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        config, project = _project_copy(world, "note-comment")
        source = min(project.glob("src/**/*.c"))
        source.write_text(
            "/* NOTE: kept for the parser */\n" + source.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        refusal = _refusal(
            config, "rebrew.import-project", json.dumps({"project_dir": str(project)}).encode()
        )
        assert (refusal["status"], refusal["error"]) == (422, "source-refused"), refusal
        relative = source.relative_to(project).as_posix()
        assert f"{relative}:1: NOTE is not a source field" in refusal["detail"]
        assert str(project) not in refusal["detail"]
        assert (refusal["file"], refusal["line"]) == (relative, 1)

    @pytest.mark.parametrize(
        ("sources", "named"),
        [
            ((("src/a.c", 3), ("src/b.c", 4)), False),
            ((("src/a.c", 3), ("src/a.c", 3)), True),
        ],
        ids=["two-sources", "one-source-of-two-targets"],
    )
    def test_only_a_single_refused_source_is_named_by_file_and_line(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        sources: tuple[tuple[str, int], ...],
        named: bool,
    ) -> None:
        from rebrew.coverage.project import ProjectCoverageView

        config, project = world
        targets = ("a", "b")
        view = ProjectCoverageView(
            snapshots={},
            failures={
                target: f"{path}:{line}: NOTE is not a source field"
                for target, (path, line) in zip(targets, sources, strict=True)
            },
            refused={
                target: (str(project / path), line)
                for target, (path, line) in zip(targets, sources, strict=True)
            },
            versions=(),
        )
        monkeypatch.setattr(
            "rebrew.coverage.project.load_project_coverage", lambda *args, **kwargs: view
        )
        refusal = _refusal(
            config, "rebrew.import-project", json.dumps({"project_dir": str(project)}).encode()
        )
        assert (refusal["status"], refusal["error"]) == (422, "source-refused"), refusal
        for path, line in sources:
            assert f"{path}:{line}: NOTE" in refusal["detail"], refusal
        if named:
            assert (refusal["file"], refusal["line"]) == ("src/a.c", 3)
        else:
            assert "file" not in refusal and "line" not in refusal, refusal

    def test_import_project_live(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        reply = _call(config, "rebrew.import-project", {"project_dir": str(project)})
        assert (reply["project"], reply["coverage_dir"]) == (str(project), None)
        assert [f["name"] for f in reply["targets"][0]["functions"]] == [
            "fcn_00401000",
            "fcn_00401010",
        ]

    def test_project_report_resolves_each_function_source_once(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.ops as ops
        from rebrew.coverage.project import load_project_coverage

        _config, project = world
        view = load_project_coverage(project, refresh=True)
        monkeypatch.setattr(
            "rebrew.coverage.project.load_project_coverage", lambda *args, **kwargs: view
        )
        resolved: list[Path] = []
        resolve = Path.resolve

        def counted(path: Path, *args: Any, **kwargs: Any) -> Path:
            if path.suffix == ".c":
                resolved.append(path)
            return resolve(path, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", counted)
        report = ops.project_report(project, None, include_source=True)
        functions = report["targets"][0]["functions"]
        assert len(resolved) == len(functions)
        assert {row["source_path"] for row in functions} == {
            "src/mini/fcn_00401000.c",
            "src/mini/fcn_00401010.c",
        }

    def test_import_project_build_db_reads_live_coverage(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        config, project = world
        request = {"project_dir": str(project), "build_db": True}
        reply = _call(config, "rebrew.import-project", request)
        assert (reply["coverage_dir"], len(reply["targets"][0]["functions"])) == (None, 2)

    def test_import_project_from_snapshots(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path
    ) -> None:
        from rebrew.coverage.db import write_coverage

        config, project = world
        assert config.workspace is not None
        exports = config.workspace / "exports" / tmp_path.name
        exports.mkdir(parents=True)
        write_coverage(project, exports, target=None, json_output=True)
        request: dict[str, object] = {"project_dir": str(project), "snapshots": str(exports)}
        reply = _call(config, "rebrew.import-project", request)
        assert reply["coverage_dir"] == str(exports)
        assert reply["targets"][0]["document"] == str(exports / "coverage-mini.toml")
        assert len(reply["targets"][0]["functions"]) == 2
        request["build_db"] = True
        assert _refusal(config, "rebrew.import-project", json.dumps(request).encode())[
            "detail"
        ] == ("snapshots and build_db exclude each other")

        write_coverage(project, tmp_path, target=None, json_output=True)
        outside = {"project_dir": str(project), "snapshots": str(tmp_path)}
        assert _refusal(config, "rebrew.import-project", json.dumps(outside).encode())[
            "detail"
        ] == ("snapshots must be inside the worker workspace")


class TestProjectPaths:
    """project_dir is absolute and, with a workspace, resolves inside it."""

    def test_relative_project_dir_is_refused(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _in_process(monkeypatch, "rebrew.identify_library")
        config, project = world
        relative = os.path.relpath(project)
        body = json.dumps({"project_dir": relative}).encode()
        assert _refusal(config, "rebrew.identify_library", body)["detail"] == (
            "project_dir must be an absolute path"
        )

    def test_dotdot_inside_the_workspace_is_resolved(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        config, project = world
        dotted = project / ".." / project.name
        reply = _call(config, "rebrew.import-project", {"project_dir": str(dotted)})
        assert reply["project"] == str(project)

    def test_project_outside_the_workspace_is_refused(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path
    ) -> None:
        config, project = world
        outside = tmp_path / "copy"
        shutil.copytree(project, outside, symlinks=True)
        assert config.workspace is not None
        link = config.workspace / f"link-{tmp_path.name}"
        link.symlink_to(outside)
        for path in (outside, link, config.workspace / ".." / tmp_path.name / "copy"):
            body = json.dumps({"project_dir": str(path)}).encode()
            assert _refusal(config, "rebrew.import-project", body)["detail"] == (
                "project_dir must be inside the worker workspace"
            )
        # Without a workspace (a local `ops call` worker) the copy is readable.
        reply = _call(WorkerConfig(), "rebrew.import-project", {"project_dir": str(outside)})
        assert reply["project"] == str(outside.resolve())


# ---------------------------------------------------------------------------
# Binaries named by a presigned HTTPS url
# ---------------------------------------------------------------------------


#: ``/redirect-<kind>`` answers 302 with this Location (none when empty).
_REDIRECTS: dict[str, str] = {
    "none": "",
    "http": "http://redirect.example/mini.exe",
    "public": "https://redirect.example/mini.exe",
    "private": "https://127.0.0.1/mini.exe",
}


class _OriginHandler(http.server.BaseHTTPRequestHandler):
    """Serves the fixture at /mini.exe, without a length at /unsized.exe, a 302 at /redirect-*."""

    def do_GET(self) -> None:
        body = BINARY.read_bytes()
        if (location := _REDIRECTS.get(self.path.removeprefix("/redirect-"))) is not None:
            self.send_response(302)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path not in ("/mini.exe?X-Signature=s3cret", "/unsized.exe"):
            self.send_error(404)
            return
        self.send_response(200)
        if self.path != "/unsized.exe":
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @override
    def log_message(self, format: str, *args: Any) -> None:
        pass


def _self_signed_certificate(directory: Path) -> None:
    """Write a self-signed certificate for 127.0.0.1 and its key to *directory*."""
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
        timeout=WAIT_SECONDS,
    )  # fmt: skip


@pytest.fixture(scope="module")
def _https_origin_server(tmp_path_factory: pytest.TempPathFactory) -> Generator[tuple[str, Path]]:
    """One read-only HTTPS origin server shared across the module."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not installed")
    directory, _ = build_once(tmp_path_factory, "ops-https-certificate", _self_signed_certificate)
    cert, key = directory / "cert.pem", directory / "key.pem"
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert, key)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}", cert
    finally:
        server.shutdown()
        thread.join(timeout=WAIT_SECONDS)
        server.server_close()


@pytest.fixture
def https_origin(_https_origin_server: tuple[str, Path], monkeypatch: pytest.MonkeyPatch) -> str:
    """An HTTPS server with a self-signed certificate the worker trusts."""
    origin, cert = _https_origin_server
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    monkeypatch.setenv("REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD", "1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    return origin


class TestUrlBinaries:
    def _config(self, tmp_path: Path, **extra: Any) -> WorkerConfig:
        filestore, workspace = _worker_dirs(tmp_path)
        return WorkerConfig(filestore.resolve(), workspace.resolve(), **extra)

    def _url_file(self, origin: str, path: str = "/mini.exe?X-Signature=s3cret") -> dict[str, Any]:
        request = {**_binary_file(), "url": origin + path}
        del request["key"]
        return request

    def _scratch_is_empty(self, config: WorkerConfig) -> bool:
        assert config.workspace is not None
        return not any((config.workspace / ".scratch").iterdir())

    def test_scan_ops_read_a_url(self, tmp_path: Path, https_origin: str) -> None:
        config = self._config(tmp_path)
        for path in ("/mini.exe?X-Signature=s3cret", "/unsized.exe"):
            request = self._url_file(https_origin, path)
            assert _call(config, "rebrew.fingerprint", request)["sha256"] == SHA256
        assert self._scratch_is_empty(config)

    def test_operand_locations_read_a_url(self, tmp_path: Path, https_origin: str) -> None:
        config = self._config(tmp_path)
        function = {"va": ENTRY_VA, "size": ENTRY_SIZE, "locations": [[0, 0]]}
        request = {
            "sha256": SHA256,
            "url": https_origin + "/mini.exe?X-Signature=s3cret",
            "functions": [function],
        }
        assert _call(config, "rebrew.binary_operand_locations", request) == {
            "locations": [[[0, 0]]]
        }

    def test_analyse_reads_a_url(
        self, tmp_path: Path, https_origin: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from test_analysis_capture_inventory import _first_intake_copied

        _first_intake_copied(monkeypatch)
        config = self._config(tmp_path)
        request = {**_analyse_request(), "url": https_origin + "/mini.exe?X-Signature=s3cret"}
        del request["file_key"]
        assert config.workspace is not None
        _check_analysed(_call(config, "rebrew.analyse", request), config.workspace)
        assert self._scratch_is_empty(config)

    @pytest.mark.parametrize(
        ("change", "limit", "detail"),
        [
            ({"key": KEY}, None, "exactly one of key and url must be set"),
            ({"url": ""}, None, "exactly one of key and url must be set"),
            ({"url": "http://127.0.0.1/mini.exe"}, None, "url must be an https URL"),
            ({"url": "file:///etc/passwd"}, None, "url must be an https URL"),
            ({"path": "/missing.exe"}, None, "url answered HTTP 404"),
            ({}, 64, "url names more than 64 bytes"),
            ({"path": "/unsized.exe"}, 64, "url names more than 64 bytes"),
            ({"sha256": "0" * 64}, None, "the downloaded file does not match its sha256"),
        ],
    )
    def test_refusals(
        self,
        tmp_path: Path,
        https_origin: str,
        change: dict[str, str],
        limit: int | None,
        detail: str,
    ) -> None:
        config = self._config(tmp_path, **({} if limit is None else {"max_download_bytes": limit}))
        request = self._url_file(https_origin, change.pop("path", "/mini.exe?X-Signature=s3cret"))
        request.update(change)
        refusal = _refusal(config, "rebrew.fingerprint", json.dumps(request).encode())
        assert (refusal["status"], refusal["detail"]) == (400, detail)
        assert "s3cret" not in refusal["detail"]
        scratch = tmp_path / "workspace" / ".scratch"
        assert not scratch.exists() or not any(scratch.iterdir())

    def test_every_redirect_is_one_server_error_without_resolving_it(
        self, tmp_path: Path, https_origin: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The backend presigns the url, so a 3xx is storage misbehaving, whatever its Location."""
        resolved: list[str] = []
        real_getaddrinfo = socket.getaddrinfo

        def recording(host: Any, *args: Any, **kwargs: Any) -> Any:
            resolved.append(str(host))
            return real_getaddrinfo(host, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", recording)
        config = self._config(tmp_path)
        refusals = {
            kind: _refusal(
                config,
                "rebrew.fingerprint",
                json.dumps(self._url_file(https_origin, f"/redirect-{kind}")).encode(),
            )
            for kind in _REDIRECTS
        }
        assert {
            kind: (refusal["status"], refusal["error"], refusal["detail"])
            for kind, refusal in refusals.items()
        } == dict.fromkeys(_REDIRECTS, (500, "engine-error", "url answered HTTP 302"))
        assert "redirect.example" not in resolved
        assert self._scratch_is_empty(config)

    def test_a_url_needs_a_workspace(self, https_origin: str) -> None:
        request = self._url_file(https_origin)
        refusal = _refusal(WorkerConfig(), "rebrew.fingerprint", json.dumps(request).encode())
        assert refusal["detail"] == "the rebrew worker has no workspace configured (--workspace)"

    def test_hung_dns_does_not_pin_the_worker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest import mock

        import rebrew.ops as ops

        monkeypatch.setattr(ops, "DNS_TIMEOUT_SECONDS", 0.2)

        # Block until the test ends, so the resolver is hung on any machine.
        # Bounded so a hung worker thread cannot pin the suite forever.
        release = threading.Event()

        def _hung(*args: Any, **kwargs: Any) -> Any:
            assert release.wait(10), "hung-resolver stub was never released"
            return []

        try:
            with mock.patch.object(socket, "getaddrinfo", _hung):
                started = time.monotonic()
                refusal = _refusal(
                    self._config(tmp_path),
                    "rebrew.fingerprint",
                    json.dumps(self._url_file("https://example.com")).encode(),
                )
                assert refusal["detail"] == "url host cannot be resolved"
                assert time.monotonic() - started < 1.0
                assert (refusal["status"], refusal["error"]) == (500, "engine-error")
        finally:
            release.set()

    def test_hung_dns_cannot_accumulate_resolver_threads(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest import mock

        import rebrew.ops as ops

        release = threading.Event()
        entered = threading.Event()
        calls: list[str] = []

        def _hung(*args: Any, **kwargs: Any) -> Any:
            calls.append(args[0])
            entered.set()
            assert release.wait(10), "hung-resolver stub was never released"
            return []

        monkeypatch.setattr(ops, "DNS_TIMEOUT_SECONDS", 0.05)
        monkeypatch.setattr(ops, "DNS_SLOTS", threading.BoundedSemaphore(1), raising=False)
        config = self._config(tmp_path)
        try:
            with mock.patch.object(socket, "getaddrinfo", _hung):
                first = _refusal(
                    config,
                    "rebrew.fingerprint",
                    json.dumps(self._url_file("https://one.example.com")).encode(),
                )
                assert first["detail"] == "url host cannot be resolved"
                assert entered.wait(1)
                second = _refusal(
                    config,
                    "rebrew.fingerprint",
                    json.dumps(self._url_file("https://two.example.com")).encode(),
                )
                assert second["detail"] == "url host cannot be resolved"
                assert calls == ["one.example.com"]
        finally:
            release.set()

    def test_private_dns_answer_is_refused(self, tmp_path: Path) -> None:
        from unittest import mock

        def _private(*args: Any, **kwargs: Any) -> Any:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

        with mock.patch.object(socket, "getaddrinfo", _private):
            refusal = _refusal(
                self._config(tmp_path),
                "rebrew.fingerprint",
                json.dumps(self._url_file("https://evil.example.com/mini.exe")).encode(),
            )
            assert refusal["detail"] == "url host must be a public address"

    @pytest.mark.parametrize(
        "address",
        [
            "64:ff9b::a00:1",
            "::127.0.0.1",
            "::ffff:10.0.0.1",
            "2002:0a00:1::1",
            "ff02::1",
            "224.0.0.1",
            "::",
        ],
    )
    def test_ipv6_wrapping_a_private_ipv4_is_refused(self, tmp_path: Path, address: str) -> None:
        """NAT64, 6to4, multicast and unspecified forms reach a non-public endpoint."""
        from unittest import mock

        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sockaddr = (address, 443, 0, 0) if ":" in address else (address, 443)
            return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

        with mock.patch.object(socket, "getaddrinfo", _wrapped):
            refusal = _refusal(
                self._config(tmp_path),
                "rebrew.fingerprint",
                json.dumps(self._url_file("https://evil.example.com/mini.exe")).encode(),
            )
            assert refusal["detail"] == "url host must be a public address"

    def test_download_fetches_the_validated_address_not_a_second_lookup(
        self, tmp_path: Path
    ) -> None:
        from unittest import mock

        import httpx

        seen: dict[str, Any] = {}
        mini = BINARY.read_bytes()

        class _PinnedResponse:
            status_code: int = 200
            headers: dict[str, str]

            def __init__(self) -> None:
                self.headers = {"Content-Length": str(len(mini))}

            def iter_bytes(self, size: int) -> Any:
                yield mini

            def __enter__(self) -> Any:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def _fake_client(*args: Any, **kwargs: Any) -> Any:
            class _Client:
                def __init__(self, **kw: Any) -> None:
                    pass

                def __enter__(self) -> Any:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

                def stream(self, method: str, url: str, **kw: Any) -> Any:
                    seen["url"] = url
                    seen["headers"] = kw.get("headers") or {}
                    seen["extensions"] = kw.get("extensions") or {}
                    return _PinnedResponse()

            return _Client()

        def _public(*args: Any, **kwargs: Any) -> Any:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

        with (
            mock.patch.object(socket, "getaddrinfo", _public),
            mock.patch.object(httpx, "Client", _fake_client),
            mock.patch.dict("os.environ", {"REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD": "0"}),
        ):
            result = _call(
                self._config(tmp_path),
                "rebrew.fingerprint",
                self._url_file("https://example.com/mini.exe"),
            )
            assert result["sha256"] == SHA256
            assert seen["url"].startswith("https://93.184.216.34/")
            assert seen["headers"]["Host"] == "example.com"
            assert seen["extensions"]["sni_hostname"] == "example.com"

    def test_transport_failure_redacts_the_presigned_url_query(self, tmp_path: Path) -> None:
        # The transport error names the presigned URL, query included; the
        # refusal crossing to the HTTP caller must not echo it.
        from unittest import mock

        import httpx

        def _public(*args: Any, **kwargs: Any) -> Any:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

        def _down_client(*args: Any, **kwargs: Any) -> Any:
            class _Client:
                def __enter__(self) -> Any:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

                def stream(self, method: str, url: str, **kw: Any) -> Any:
                    raise httpx.ConnectError(f"cannot connect to {url}", request=kw.get("request"))

            return _Client()

        with (
            mock.patch.object(socket, "getaddrinfo", _public),
            mock.patch.object(httpx, "Client", _down_client),
            mock.patch.dict("os.environ", {"REBREW_OPS_ALLOW_PRIVATE_DOWNLOAD": "0"}),
        ):
            refusal = _refusal(
                self._config(tmp_path),
                "rebrew.fingerprint",
                json.dumps(
                    self._url_file("https://example.com", "/home/alice/mini.exe?X-Signature=s3cret")
                ).encode(),
            )
        assert "s3cret" not in refusal["detail"]
        assert "alice" not in refusal["detail"]

    def test_a_failed_lookup_is_retryable(self, tmp_path: Path) -> None:
        from unittest import mock

        def _down(*args: Any, **kwargs: Any) -> Any:
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")

        with mock.patch.object(socket, "getaddrinfo", _down):
            refusal = _refusal(
                self._config(tmp_path),
                "rebrew.fingerprint",
                json.dumps(self._url_file("https://example.com")).encode(),
            )
        assert (refusal["status"], refusal["error"], refusal["detail"]) == (
            500,
            "engine-error",
            "url host cannot be resolved",
        )

    def test_wildcard_allow_list_uses_threaded_resolver_result(self) -> None:
        """The wildcard allow-list widens by the helper thread's addresses.

        ``allowed_hosts_for`` resolves the local hostname on a helper
        thread with a bounded join; a success must add the resolved
        address, and a failure must leave exactly the loopback aliases
        (no widening, no crash).  A live-hostname-only check cannot tell
        those apart on a machine whose hostname resolves.
        """
        from unittest import mock

        from rebrew.ops.http import allowed_hosts_for

        def _up(*_args: Any, **_kwargs: Any) -> Any:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.7", 0))]

        def _down(*_args: Any, **_kwargs: Any) -> Any:
            raise socket.gaierror("down")

        with mock.patch.object(socket, "getaddrinfo", _up):
            assert "192.0.2.7:8000" in allowed_hosts_for("0.0.0.0", 8000)
        with mock.patch.object(socket, "getaddrinfo", _down):
            hosts = allowed_hosts_for("0.0.0.0", 8000)
            assert "192.0.2.7:8000" not in hosts
            assert {"127.0.0.1:8000", "localhost:8000", "[::1]:8000"} <= set(hosts)

    def test_wildcard_allow_list_start_failure_releases_slot_once(self) -> None:
        """A resolver thread that ran before ``start`` raised releases its DNS slot once, not twice."""
        from unittest import mock

        import rebrew.ops.http as ops_http
        from rebrew.ops.http import allowed_hosts_for

        def _up(*_args: Any, **_kwargs: Any) -> Any:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.7", 0))]

        def _run_then_raise(self: threading.Thread) -> None:
            target = getattr(self, "_target", None)
            if target is not None:
                target()
            raise RuntimeError("start failed after run")

        def _raise_without_run(self: threading.Thread) -> None:
            raise RuntimeError("can't start new thread")

        for start_impl in (_run_then_raise, _raise_without_run):
            held = ops_http._DNS_SLOTS
            slots = threading.BoundedSemaphore(1)
            try:
                ops_http._DNS_SLOTS = slots  # type: ignore[attr-defined]
                with (
                    mock.patch.object(socket, "getaddrinfo", _up),
                    mock.patch.object(threading.Thread, "start", start_impl),
                    pytest.raises(RuntimeError, match="start failed|can't start"),
                ):
                    allowed_hosts_for("0.0.0.0", 8000)
                assert slots._value == 1
            finally:
                ops_http._DNS_SLOTS = held  # type: ignore[attr-defined]


class TestRefusals:
    @pytest.mark.parametrize(
        ("op", "body", "code", "status"),
        [
            ("rebrew.nope", b"{}", "unknown-op", 404),
            ("rebrew.fingerprint", b"not json", "invalid-request", 400),
            ("rebrew.fingerprint", b"[]", "invalid-request", 400),
            ("rebrew.import-project", b'{"project_dir": "/x", "extra": 1}', "invalid-request", 400),
            ("rebrew.import-project", b"{}", "invalid-request", 400),
            ("rebrew.import-project", b'{"project_dir": "relative"}', "invalid-request", 400),
            (
                "rebrew.import-project",
                b'{"project_dir": "/x", "build_db": 1}',
                "invalid-request",
                400,
            ),
            (
                "rebrew.disassemble_bytes",
                b'{"code": "@@", "va": 0, "arch": ""}',
                "invalid-request",
                400,
            ),
            # A JSON string may carry an unpaired surrogate as an escape;
            # every downstream .encode("utf-8") would raise and surface as
            # a 500, so the boundary rejects it with a 400.
            (
                "rebrew.import-project",
                b'{"project_dir": "x\\ud800y"}',
                "invalid-request",
                400,
            ),
        ],
    )
    def test_malformed_requests(self, op: str, body: bytes, code: str, status: int) -> None:
        refusal = _refusal(WorkerConfig(), op, body)
        assert (refusal["error"], refusal["status"]) == (code, status)

    @pytest.mark.parametrize(
        ("op", "detail"),
        [
            ("_WndProc@16", "unknown op: _WndProc@16"),
            ("_WndProc@16.", "unknown op: _WndProc@16."),
            ("_f@8-", "unknown op: _f@8-"),
            ("@f@8", "unknown op: @f@8"),
            ("?f@@YAHH@Z", "unknown op: ?f@@YAHH@Z"),
            ("?draw@Sprite@@QAEXH@Z", "unknown op: ?draw@Sprite@@QAEXH@Z"),
            ("alice@example.com", "unknown op: [redacted-email]"),
        ],
    )
    def test_details_keep_decorated_symbols_and_redact_addresses(
        self, op: str, detail: str
    ) -> None:
        assert _refusal(WorkerConfig(), op, b"{}")["detail"] == detail

    @pytest.mark.parametrize("token", ["/Fo", "/link", "/export:foo"])
    def test_cflags_refusal_names_the_msvc_option_as_sent(self, token: str) -> None:
        refusal = _refusal(
            WorkerConfig(), "rebrew.check_cflags", json.dumps({"cflags": f"/O2 {token}"}).encode()
        )
        assert refusal["detail"] == (
            f"invalid-cflags: {token!r} names a file or changes the command"
        )

    def test_a_multi_component_host_path_is_still_cut(self) -> None:
        refusal = _refusal(WorkerConfig(), "/srv/relumea/workspace/x.toml", b"{}")
        assert refusal["detail"] == "unknown op: x.toml"

    def test_linker_diagnostics_keep_the_unresolved_symbol(self) -> None:
        from rebrew.ops.core import error_body, toolchain_rejected

        diagnostics = (
            "game.obj : error LNK2001: unresolved external symbol _WndProc@16\n"
            'game.obj : error LNK2019: unresolved external symbol "int __cdecl f(int)"'
            " (?f@@YAHH@Z)"
        )
        refused = toolchain_rejected(diagnostics)
        reply = json.loads(
            error_body(refused.code, str(refused), refused.status, op="rebrew.build")
        )
        assert "unresolved external symbol _WndProc@16" in reply["detail"]
        assert "(?f@@YAHH@Z)" in reply["detail"]

    @pytest.mark.parametrize("op", ["rebrew.fingerprint", "rebrew.verify_function"])
    def test_oversized_request(self, op: str, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import ops

        monkeypatch.setattr(ops, "MAX_REQUEST_BYTES", 8)
        refusal = _refusal(WorkerConfig(), op, b" " * 9)
        assert refusal["status"] == 413
        if op in COMPILING_OPS:
            assert refusal["remote_compile"] == NO_REMOTE_COMPILES

    def test_compiling_op_refuses_an_unknown_request_member(self) -> None:
        refusal = _refusal(
            WorkerConfig(),
            "rebrew.verify_function",
            b'{"project_dir":".","source":"src/add.c","unknown":true}',
        )
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request")
        assert refusal["remote_compile"] == NO_REMOTE_COMPILES

    def test_unconfigured_filestore(self) -> None:
        refusal = _refusal(
            WorkerConfig(), "rebrew.fingerprint", json.dumps(_binary_file()).encode()
        )
        assert (refusal["error"], refusal["detail"]) == (
            "engine-error",
            "the rebrew worker has no filestore configured (--filestore)",
        )

    @pytest.mark.parametrize(
        ("key", "sha256", "detail", "status"),
        [
            ("../escape", SHA256, "file key must be a clean relative filestore key", 400),
            ("/abs", SHA256, "file key must be a clean relative filestore key", 400),
            (KEY, "ABC", "sha256 must be 64 lowercase hex digits", 400),
            # A well-formed key the filestore cannot serve is the worker's
            # storage (a missing mount, a corrupt object), not the request.
            ("binaries/missing", SHA256, "no stored file for the key", 500),
            (KEY, "0" * 64, "the stored file does not match its sha256", 500),
        ],
    )
    def test_stored_file_references(
        self, tmp_path: Path, key: str, sha256: str, detail: str, status: int
    ) -> None:
        filestore, _workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve())
        body = json.dumps({**_binary_file(), "key": key, "sha256": sha256}).encode()
        refusal = _refusal(config, "rebrew.fingerprint", body)
        assert (refusal["detail"], refusal["status"]) == (detail, status)

    def test_symlink_out_of_the_filestore(self, tmp_path: Path) -> None:
        filestore, _workspace = _worker_dirs(tmp_path)
        (filestore / "binaries" / "link").symlink_to(BINARY.resolve())
        body = json.dumps({**_binary_file(), "key": "binaries/link"}).encode()
        refusal = _refusal(WorkerConfig(filestore.resolve()), "rebrew.fingerprint", body)
        assert (refusal["detail"], refusal["status"]) == (
            "the key does not name a stored file",
            500,
        )


# ---------------------------------------------------------------------------
# Function digests, library functions, compiler identification, splat configs
# ---------------------------------------------------------------------------

#: The fixture's first function: ``push ebp; mov ebp, esp; mov eax, [0]; pop ebp; ret``.
ENTRY_CODE = bytes.fromhex("55 8b ec 8b 05 00 00 00 00 5d c3")

SPLAT_YAML = """\
options:
  basename: fixture.exe
  target_path: "fixture.exe"
  platform: win32
  compiler: MSVC6
  symbol_addrs_path: symbol_addrs.txt
segments:
  - name: text
    type: code
    start: 0x200
    vram: 0x00401000
    subsegments:
      - [0x200, text, main_text]
  - [0x400]
"""


def _store(filestore: Path, data: bytes) -> tuple[str, str]:
    """Store *data* under its content key; return ``(sha256, key)``."""
    digest = hashlib.sha256(data).hexdigest()
    (filestore / "binaries" / digest).write_bytes(data)
    return digest, f"binaries/{digest}"


def _relocated_fixture(directory: Path) -> bytes:
    """The fixture with one HIGHLOW fixup on the entry function's ``[0]`` operand."""
    import lief

    binary = lief.PE.parse(BINARY)
    assert binary is not None
    block = lief.PE.Relocation()
    block.virtual_address = 0x1000
    block.add_entry(lief.PE.RelocationEntry(5, lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW))
    binary.add_relocation(block)
    path = directory / "relocated.exe"
    binary.write(str(path))
    return path.read_bytes()


class TestFunctionDigests:
    def _request(self, sha256: str, key: str, *extents: tuple[int, int]) -> dict[str, Any]:
        functions = [{"va": va, "size": size} for va, size in extents]
        return {"sha256": sha256, "file": key, "functions": functions}

    def test_unrelocated_bytes_hash_whole(self, tmp_path: Path) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        request = self._request(SHA256, KEY, (ENTRY_VA, ENTRY_SIZE))
        reply = _call(config, "rebrew.binary_function_digests", request)
        assert reply == {
            "identities": [
                {
                    "algorithm": "sha256-relocations-v1",
                    "arch": "x86_32",
                    "size": ENTRY_SIZE,
                    "digest": hashlib.sha256(ENTRY_CODE).hexdigest(),
                }
            ]
        }

    def test_elf_digest_ignores_nonallocated_relocations(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_loader import load_binary

        cc = shutil.which("cc")
        if cc is None or sys.platform != "linux" or os.uname().machine != "x86_64":
            pytest.skip("requires an x86-64 ELF compiler")
        source = tmp_path / "entry.c"
        source.write_text("int entry(void) { return 7; }\n")
        image = tmp_path / "entry"
        subprocess.run(
            [
                cc,
                "-g",
                "-nostdlib",
                "-static",
                "-no-pie",
                "-Wl,--emit-relocs,-e,entry",
                str(source),
                "-o",
                str(image),
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        info = load_binary(image)
        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        digest, key = _store(filestore, image.read_bytes())
        reply = _call(
            config,
            "rebrew.binary_function_digests",
            self._request(digest, key, (info.text_va, 4)),
        )
        original = info.data[info.text_raw_offset : info.text_raw_offset + 4]
        assert reply["identities"][0]["digest"] == hashlib.sha256(original).hexdigest()

    def test_fixups_are_masked(self, tmp_path: Path) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        digest, key = _store(filestore, _relocated_fixture(tmp_path))
        reply = _call(
            config,
            "rebrew.binary_function_digests",
            self._request(digest, key, (ENTRY_VA, ENTRY_SIZE)),
        )
        masked = ENTRY_CODE[:5] + b"\0\0\0\0" + ENTRY_CODE[9:]
        assert reply["identities"][0]["digest"] == hashlib.sha256(masked).hexdigest()

    @pytest.mark.parametrize(
        ("extents", "detail"),
        [
            ((), "functions must hold 1 to 128 entries"),
            (((ENTRY_VA, 0),), "function extent is outside its bounds"),
            (((-1, 4),), "function extent is outside its bounds"),
            (((0x10, 4),), "function digest extent is not file backed"),
        ],
    )
    def test_refusals(
        self, tmp_path: Path, extents: tuple[tuple[int, int], ...], detail: str
    ) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        body = json.dumps(self._request(SHA256, KEY, *extents)).encode()
        refusal = _refusal(config, "rebrew.binary_function_digests", body)
        assert (refusal["status"], refusal["detail"]) == (400, detail)


@pytest.fixture(scope="module")
def identified_compiler(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """The ``identify_compiler`` reply for the fixture. Tests only read it."""
    filestore, workspace = _worker_dirs(tmp_path_factory.mktemp("identify"))
    config = WorkerConfig(filestore.resolve(), workspace.resolve())
    reply: dict[str, Any] = _call(config, "rebrew.identify_compiler", _binary_file())
    return reply


class TestStoredFileOps:
    @pytest.mark.parametrize("op", ["pe_info", "analyze", "strings", "crypto_scan"])
    @pytest.mark.parametrize("case", ["ne-truncated", "ne-shared-segments", "pe-bad-magic"])
    def test_a_malformed_binary_is_the_file_s_fault_not_the_engine_s(
        self, tmp_path: Path, op: str, case: str
    ) -> None:
        """A damaged upload answers 422 ``unsupported-binary-format`` on every binary-file op."""
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x40)
        if case == "pe-bad-magic":
            data[0x40:0x44] = b"PE\0\0"
            struct.pack_into("<HH", data, 0x44, 0x14C, 0xFFFF)  # i386, absurd section count
            struct.pack_into("<H", data, 0x54, 0xE0)
        else:
            data[0x40:0x42] = b"NE"
            if case == "ne-truncated":
                data = data[:0x48]
            else:  # two segments over the same sector
                struct.pack_into("<H", data, 0x40 + 0x1C, 2)
                struct.pack_into("<H", data, 0x40 + 0x22, 0x40)
                for offset in (0x26, 0x28, 0x2A, 0x04):
                    struct.pack_into("<H", data, 0x40 + offset, 0x50)
                struct.pack_into("<H", data, 0x40 + 0x32, 4)
                for i in range(2):
                    struct.pack_into("<HHHH", data, 0x80 + 8 * i, 0x10, 0x40, 0, 0x40)
        filestore, workspace = _worker_dirs(tmp_path)
        digest, key = _store(filestore, bytes(data))
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        body = json.dumps({"binary_id": 1, "name": case, "key": key, "sha256": digest}).encode()
        refusal = _refusal(config, f"rebrew.{op}", body)
        assert (refusal["status"], refusal["error"]) == (422, "unsupported-binary-format")

    def test_library_functions(self, tmp_path: Path) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        digest, key = _store(filestore, (FIXTURES / "mini.lib").read_bytes())
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        reply = _call(config, "rebrew.library_functions", {"sha256": digest, "file": key})
        functions = {f["name"]: f for f in reply["functions"]}
        # Rows listed under an earlier boundary rule (1: every COFF symbol a
        # function) describe fragments; a store compares this stamp.
        assert reply["boundaries"] == 2
        assert set(functions) == {"_func1", "_func2"}
        assert (functions["_func1"]["arch"], functions["_func1"]["size"]) == ("x86_32", 16)
        assert "push ebp" in functions["_func1"]["listing"]

    @pytest.mark.skipif(shutil.which("nasm") is None, reason="nasm not installed")
    def test_library_functions_lists_jump_tables_as_data(self, tmp_path: Path) -> None:
        """A switch in a library object lists its tables as data, as the linked
        target's listing does: the object's table and dispatch fields are zero
        or an addend, and its relocations to its own labels place them."""
        from bin_util import make_coff_obj, make_lib_archive

        # SWITCH at offset 0; the address table reference is $L(0x20) + 4.
        labels = [(9, 0x30, 0), (16, 0x20, 4), (0x24, 0x14, 0), (0x28, 0x1A, 0), (0x2C, 0x20, 0)]
        unlinked = bytearray(SWITCH)
        for at, _label, addend in labels:
            unlinked[at : at + 4] = addend.to_bytes(4, "little")
        obj = make_coff_obj(
            bytes(unlinked),
            func_symbol="_f",
            label_relocs=[(at, 0x6, label) for at, label, _ in labels],
        )
        filestore, workspace = _worker_dirs(tmp_path)
        digest, key = _store(filestore, make_lib_archive([("f.obj", obj)]))
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        reply = _call(config, "rebrew.library_functions", {"sha256": digest, "file": key})
        lines = [
            line.split(";")[0].strip() for line in reply["functions"][0]["listing"].splitlines()
        ]
        assert lines[lines.index("jmp dword [ecx*4 + 0x24]") :] == [
            "jmp dword [ecx*4 + 0x24]",
            "mov eax, 1",
            "ret",
            "mov eax, 2",
            "ret",
            "db 0x33, 0xC0",  # nasm encodes xor eax, eax as 31 c0
            "ret",
            "nop",
            "jump_table_00000024:",
            "dd 0x14",
            "dd 0x1a",
            "dd 0x20",
            "jump_table_00000030:",
            *[f"db 0x{slot:x}" for slot in (0, 1, 1, 2, 0, 2)],
            "add byte [eax], al",  # the section padding
        ]

    def test_library_functions_refuses_a_non_archive(self, tmp_path: Path) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        body = json.dumps({"sha256": SHA256, "file": KEY}).encode()
        refusal = _refusal(config, "rebrew.library_functions", body)
        assert refusal["detail"] == "the file is not an ar archive"

    def test_build_with_only_a_withdrawn_profile_suggests_its_era_and_analyses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """VC 2008 SP1 (C1 build 30729) has only the withdrawn ``msvc-9.0-sp1``."""
        from test_analysis_capture_inventory import _first_intake_copied

        _first_intake_copied(monkeypatch)
        key = 0x1234ABCD
        words = [0x536E6144 ^ key, key, key, key]  # "DanS" and three pads, XORed
        for prodid, build, count in ((0x0001, 0, 1), (0x00AA, 30729, 3)):
            words += [((prodid << 16) | build) ^ key, count ^ key]
        rich = struct.pack(f"<{len(words)}I", *words) + b"Rich" + struct.pack("<I", key)
        data = bytearray(BINARY.read_bytes())
        data[0x40 : 0x40 + len(rich)] = rich
        optional_header = struct.unpack_from("<I", data, 0x3C)[0] + 24
        data[optional_header + 2 : optional_header + 4] = bytes((9, 0))  # VC 2008's linker 9.00
        digest = hashlib.sha256(data).hexdigest()
        filestore, workspace = tmp_path / "files", tmp_path / "workspace"
        (filestore / "binaries").mkdir(parents=True)
        workspace.mkdir()
        (filestore / "binaries" / digest).write_bytes(data)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        stored = {"binary_id": 1, "sha256": digest, "name": "mini.exe"}

        identified = _call(
            config, "rebrew.identify_compiler", {**stored, "key": f"binaries/{digest}"}
        )
        assert identified["profile"] == "msvc-9.0"
        analysed = _call(config, "rebrew.analyse", {**stored, "file_key": f"binaries/{digest}"})
        assert analysed["targets"][0]["sha256"] == digest

    def test_identify_compiler(self, identified_compiler: dict[str, Any]) -> None:
        reply = identified_compiler
        assert {"family", "confidence", "evidence", "detected_by", "profile"} <= set(reply)
        assert isinstance(reply["evidence"], list)

    def test_identify_compiler_fills_what_the_pe_tells_and_nulls_the_rest(
        self, identified_compiler: dict[str, Any]
    ) -> None:
        """An x86_32 PE answered arch, opt_level, codegen and packed as empty strings.

        The arch is the PE header's, packed is the packer scan's answer (false:
        none found), and what the detector cannot tell is null (not determined).
        """
        reply = identified_compiler
        assert reply["arch"] == "x86_32"
        assert (reply["packed"], reply["packer"]) == (False, None)
        assert (reply["opt_level"], reply["codegen"]) == (None, None)

    @pytest.mark.parametrize("diec", [True, False])
    def test_identify_compiler_text_is_plain_facts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, diec: bool
    ) -> None:
        """The evidence users read has no em dash, no install hint and no worker path.

        It said "DIE: diec not found (PATH or tools/diec) — install for stronger
        detection" and "2 frame-pointer prologues (push ebp; mov ebp,esp) — /Oy-
        or unoptimized", and named the worker's diec path when DIE ran.
        """
        import rebrew.toolchain_detect as detect

        if not diec:
            monkeypatch.setattr(detect, "find_diec", lambda: None)
        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        reply = _call(config, "rebrew.identify_compiler", _binary_file())
        text = json.dumps(reply, ensure_ascii=False)
        assert "—" not in text
        assert "install" not in text
        assert "/usr/" not in text and "tools/diec" not in text
        if not diec:
            assert "Detect It Easy not available" in reply["evidence"]
        assert (
            "2 frame-pointer prologues (push ebp; mov ebp,esp): /Oy- or unoptimized"
            in (reply["evidence"])
        )

    def test_splat_parse(self) -> None:
        reply = _call(WorkerConfig(), "rebrew.splat_parse", {"config": SPLAT_YAML})
        assert (reply["platform"], reply["compiler"], reply["target_path"]) == (
            "win32",
            "MSVC6",
            "fixture.exe",
        )
        assert reply["symbol_addrs_paths"] == ["symbol_addrs.txt"]
        (segment,) = reply["segments"]
        assert (segment["rom_start"], segment["rom_end"], segment["vram"]) == (
            0x200,
            0x400,
            0x401000,
        )
        assert segment["subsegments"] == [{"rom_start": 0x200, "kind": "text", "name": "main_text"}]

    @pytest.mark.parametrize(
        ("value", "key"),
        [
            ("0x" + "f" * 4000, "segment.start"),
            ("0x8000000000000000", "segment.start"),
            ("-1", "segment.start"),
            ("'0x" + "f" * 4000 + "'", "segment.start"),
            ("0x" + "f" * 4000, "segment.vram"),
            ("0x" + "f" * 4000, "subsegment start"),
        ],
    )
    def test_splat_parse_refuses_an_integer_outside_int64(self, value: str, key: str) -> None:
        """An address or offset past the int64 range is the config's fault: 400 naming the
        key, never a reply that cannot be serialized (D-engines10-1601)."""
        field = {"segment.start": "start: 0x200", "segment.vram": "vram: 0x00401000"}
        config = SPLAT_YAML
        if key == "subsegment start":
            assert "[0x200, text" in config
            config = config.replace("[0x200, text", f"[{value}, text", 1)
        else:
            assert field[key] in config
            config = config.replace(field[key], f"{field[key].split(':')[0]}: {value}", 1)
        body = json.dumps({"config": config}).encode()
        refusal = _refusal(WorkerConfig(), "rebrew.splat_parse", body)
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request")
        assert key in refusal["detail"]

    def test_splat_parse_reply_schema_states_the_int64_bound(self) -> None:
        """The contract states the bound the parser enforces, on every offset and address
        the reply carries (D-engines10-1601)."""
        from rebrew.limits import SPLAT_MAX_INT

        bound = {"minimum": 0, "maximum": SPLAT_MAX_INT, "type": "integer"}
        response = _op_schema("rebrew.splat_parse", "response")["properties"]
        segment = response["segments"]["items"]["properties"]
        subsegment = segment["subsegments"]["items"]["properties"]
        assert response["rom_end"] == {"oneOf": [bound, {"type": "null"}]}
        for name in ("rom_start", "rom_end", "vram", "bss_size"):
            assert segment[name] == {"oneOf": [bound, {"type": "null"}]}, name
        assert subsegment["rom_start"] == bound

    def test_splat_parse_refuses_unreadable_text(self) -> None:
        body = json.dumps({"config": "segments: [unclosed"}).encode()
        refusal = _refusal(WorkerConfig(), "rebrew.splat_parse", body)
        assert refusal["status"] == 400
        assert "/splat" not in refusal["detail"]


# ---------------------------------------------------------------------------
# Reconstruction ops on a project
# ---------------------------------------------------------------------------


def _project_copy(world: tuple[WorkerConfig, Path], name: str) -> tuple[WorkerConfig, Path]:
    """A copy of the analysed project inside the workspace, for ops that write."""
    config, project = world
    assert config.workspace is not None
    copy = config.workspace / "copies" / name
    shutil.copytree(project, copy)
    return config, copy


def _with_project_header(project: Path) -> str:
    """Add a source that includes a project header; return its project-relative path."""
    (project / "src" / "mini" / "local.h").write_text("#define ONE 1\n")
    source = project / "src" / "mini" / "uses_header.c"
    source.write_text('#include "local.h"\nint uses_header(void) { return ONE; }\n')
    return "src/mini/uses_header.c"


def _retained_coverage_request(
    fresh_analysis: tuple[Path, dict[str, Any]], tmp_path: Path
) -> tuple[WorkerConfig, dict[str, Any], dict[str, Any], dict[str, Any]]:
    """A retained ``coverage_report`` request over a copy of a fresh analysis, no records.

    Returns the worker configuration over *tmp_path*, the request, the analyse
    reply (its ``project`` names the copy) and the coverage envelope.
    """
    from rebrew.coverage.input_contract import coverage_input_digest, plan_coverage_readset
    from rebrew.ops import RetainedFile, retained_target_snapshot

    config, project = _copy_analysed(fresh_analysis, tmp_path)
    assert config.filestore is not None
    filestore = config.filestore
    analysed: dict[str, Any] = {**fresh_analysis[1], "project": str(project)}
    capture = analysed["analysis_capture"]
    files: list[dict[str, Any]] = []
    source_paths = {entry["path"] for entry in capture["entries"] if entry.get("role") == "source"}
    for entry in capture["entries"]:
        if entry["kind"] != "file":
            continue
        data = base64.b64decode(entry["data"])
        digest, key = _store(filestore, data)
        files.append({"path": entry["path"], "size": len(data), "digest": digest, "key": key})
    target = capture["target"]
    with retained_target_snapshot(
        config, [RetainedFile(**item) for item in files], target, SHA256, KEY, ""
    ) as staged:
        plan = plan_coverage_readset(staged, target)
    envelope = {
        "version": 1,
        "source_revision": "a" * 64,
        "generation": "b" * 32,
        "binary_sha256": SHA256,
        "target": target,
        "analysis_manifest": "c" * 64,
        "verification_digest": hashlib.sha256(b"[]").hexdigest(),
        "readset": [
            {
                **row,
                "origin": "source"
                if row["path"] in source_paths or row["path"] == "rebrew-project.toml"
                else "analysis",
            }
            for row in plan
        ],
    }
    request = {
        "project_dir": analysed["project"],
        "sha256": SHA256,
        "files": files,
        "rebrew_target": target,
        "binary_key": KEY,
        "coverage_input": envelope,
        "coverage_input_digest": coverage_input_digest(envelope),
        "verification_records": [],
    }
    return config, request, analysed, envelope


def _thunk_calls(slot_a: int, slot_b: int) -> str:
    """Win2k notepad's tail: two functions calling ``jmp dword [iat]`` thunks, the first thunk
    followed by int3 padding, the last by two int3 and then the import directory."""
    return (
        "55 8b ec e8 08000000 5d c3"
        + " cc" * 6  # 0x00 calls thunk a
        + f"ff25{le32(slot_a)}"
        + " cc" * 10  # 0x10 thunk a, int3 padding
        + "55 8b ec e8 6b000000 5d c3"
        + " cc" * 0x69  # 0x20 calls thunk b
        + f"ff25{le32(slot_b)} cc cc"  # 0x93 thunk b, then the import directory
    )


def _analyse_thunk_calls(root: Path) -> dict[str, Any]:
    """The ``_thunk_calls`` PE analysed into a new worker root at *root*, and the reply."""
    binary, _slot_a, _slot_b = make_import_call_pe(root, _thunk_calls)
    return _analyse_binary(root, binary.read_bytes(), "calls.exe")


@pytest.fixture(scope="module")
def thunk_analysis(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    """A worker root with the ``_thunk_calls`` PE analysed, and the reply.

    Built once per session and shared by all xdist workers. Tests never change it: one
    that writes works on :func:`_copy_analysed`.
    """
    root, reply = build_once(tmp_path_factory, "ops-thunk-analysis", _analyse_thunk_calls)
    return root.resolve(), reply


class TestReconstructionOps:
    def test_retained_reports_require_and_use_verified_readset(
        self,
        fresh_analysis: tuple[Path, dict[str, Any]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from rebrew.coverage.input_contract import (
            coverage_input_digest,
            verification_records_digest,
        )

        config, request, analysed, envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        status, body = dispatch(config, "rebrew.coverage_report", json.dumps(request).encode())
        assert status == 200, body
        assert json.loads(body)["report"]["measures"]["matched_functions"] == 0
        missing_records = {
            key: value for key, value in request.items() if key != "verification_records"
        }
        status, _ = dispatch(config, "rebrew.coverage_report", json.dumps(missing_records).encode())
        assert status == 409
        status, _ = dispatch(
            config,
            "rebrew.coverage_report",
            json.dumps({"project_dir": analysed["project"], "coverage_input": {}}).encode(),
        )
        assert status == 400
        site = {**request, "binary_id": 1, "output_dir": "reports/generated/" + "a" * 32}
        status, body = dispatch(config, "rebrew.report", json.dumps(site).encode())
        assert status == 200, body
        manifest = json.loads(body)["manifest"]
        assert manifest and "kinds" not in json.loads(body)
        # Every file states what it carries, read from its generator: the
        # backend withholds by these, not by file names.
        kinds = {entry["path"]: entry["kinds"] for entry in manifest}
        assert all(value and set(value) <= set(SITE_DATA_KINDS) for value in kinds.values())
        for path, value in kinds.items():
            base = (
                path.removesuffix(".gz")
                .removesuffix(".br")
                .removesuffix(".zst")
                .removesuffix(".deflate")
            )
            expected = (
                ["call_graph"]
                if base in {"graph.html", "adjacency.txt", "callgraph.mmd"}
                else ["cross_references"]
                if base.startswith("strings")
                else ["none"]
            )
            assert value == expected, path
        assert {"index.html", "strings.html", "graph.html", "favicon.svg"} <= set(kinds)
        function = analysed["targets"][0]["functions"][0]
        source = next(row for row in envelope["readset"] if row["path"] == function["source_path"])
        record = {
            "verification_id": "modeled",
            "source": source["path"],
            "source_sha256": source["digest"],
            "va": function["va"],
            "size": function["size"],
            "status": "EXACT",
            "match_count": function["size"],
            "total": function["size"],
            "obj_size": function["size"],
            "reloc_count": 0,
            "result_digest": "e" * 64,
        }
        envelope["verification_digest"] = verification_records_digest([record])
        request["coverage_input_digest"] = coverage_input_digest(envelope)
        request["verification_records"] = [record]
        # The report is answered, never written: a durable write of a discarded copy is waste.
        syncs: list[int] = []
        real_fsync = os.fsync

        def counted_fsync(fd: int) -> None:
            syncs.append(fd)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", counted_fsync)
        status, body = dispatch(config, "rebrew.coverage_report", json.dumps(request).encode())
        monkeypatch.setattr(os, "fsync", real_fsync)
        assert status == 200, body
        assert json.loads(body)["report"]["measures"]["matched_functions"] == 1
        assert syncs == []
        record.update(
            status="SIZE_MISMATCH",
            match_count=0,
            obj_size=function["size"] + 1,
            total=function["size"] + 1,
        )
        envelope["verification_digest"] = verification_records_digest([record])
        request["coverage_input_digest"] = coverage_input_digest(envelope)
        status, body = dispatch(config, "rebrew.coverage_report", json.dumps(request).encode())
        assert status == 200, body
        assert json.loads(body)["report"]["measures"]["matched_functions"] == 0
        request["coverage_input_digest"] = "d" * 64
        status, body = dispatch(config, "rebrew.coverage_report", json.dumps(request).encode())
        assert status == 409, body

    def test_retained_build_names_an_invalid_project_config(
        self,
        fresh_analysis: tuple[Path, dict[str, Any]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A staged rebrew-project.toml rebrew refuses is the caller's to fix: say what, not "see the log"."""
        config, project = _copy_analysed(fresh_analysis, tmp_path)
        assert config.filestore is not None
        filestore = config.filestore
        capture = fresh_analysis[1]["analysis_capture"]
        files = []
        for entry in capture["entries"]:
            if entry["kind"] != "file":
                continue
            data = base64.b64decode(entry["data"])
            if entry["path"] == "rebrew-project.toml":
                assert b"\n[compiler]\n" in data, "the generated config has a compiler table"
                data = data.replace(
                    b"\n[compiler]\n", b'\n[compiler]\nexecution_backend = "unshare"\n', 1
                )
            digest, key = _store(filestore, data)
            files.append({"path": entry["path"], "size": len(data), "digest": digest, "key": key})
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:9")
        request = {
            "project_dir": str(project),
            "sha256": SHA256,
            "files": files,
            "rebrew_target": capture["target"],
            "binary_key": KEY,
        }
        refusal = _refusal(config, "rebrew.build", json.dumps(request).encode())
        assert (refusal["error"], refusal["status"]) == ("invalid-project-config", 400)
        assert refusal["detail"] == (
            "invalid project config: rebrew-project.toml: compiler.execution_backend = unshare "
            "conflicts with remote recompile (REBREW_RECOMPILE_URL)"
        )

    def test_analyse_a_pe_without_code_is_an_invalid_request(self, tmp_path: Path) -> None:
        filestore, workspace = tmp_path / "files", tmp_path / "workspace"
        (filestore / "binaries").mkdir(parents=True)
        workspace.mkdir()
        image = make_pe_stub(tmp_path / "resources.dll")
        digest, key = _store(filestore, image.read_bytes())
        request = {"binary_id": 1, "sha256": digest, "name": image.name, "file_key": key}
        refusal = _refusal(
            WorkerConfig(filestore, workspace), "rebrew.analyse", json.dumps(request).encode()
        )
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request"), refusal
        assert refusal["detail"] == "the uploaded PE has no executable sections"
        assert not (workspace / "projects").exists()

    def test_analyse_same_binary_has_isolated_project_workspaces(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config
        from rebrew.metadata.sqlite import DATABASE_FILENAME
        from rebrew.ops import handlers_analysis

        # The capture always starts empty with the same binary. The scoped
        # projects still run their own intakes, including the repeat for tenant-b.
        cached_capture = cache(handlers_analysis.capture_fresh_analysis)

        def capture(*args: Any) -> Any:
            # analyse rewrites report paths for each scoped project.
            return copy.deepcopy(cached_capture(*args))

        monkeypatch.setattr(handlers_analysis, "capture_fresh_analysis", capture)

        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())

        def analyse(project_id: str) -> Path:
            request = {**_analyse_request(), "project_id": project_id}
            status, body = dispatch(config, "rebrew.analyse", json.dumps(request).encode())
            assert status == 200, body
            report = json.loads(body)
            capture = report["analysis_capture"]
            assert capture["version"] == 3
            assert capture["binary_sha256"] == SHA256
            assert capture["target"] == report["targets"][0]["name"]
            assert report["targets"][0]["sha256"] == SHA256
            assert sum(entry["kind"] == "binary" for entry in capture["entries"]) == 1
            assert any(entry["kind"] == "file" for entry in capture["entries"])
            source_paths = {
                entry["path"] for entry in capture["entries"] if entry.get("role") == "source"
            }
            for function in report["targets"][0]["functions"]:
                if "source_path" in function:
                    assert function["source_path"] in source_paths
            project = Path(report["project"])
            assert load_config(project).metadata_backend == "toml"
            assert not (project / DATABASE_FILENAME).exists()
            return project

        first = analyse("tenant-a")
        second = analyse("tenant-b")
        assert first != second
        (first / "isolation-marker").write_text("tenant-a")
        assert not (second / "isolation-marker").exists()
        assert analyse("tenant-b") == second
        assert (first / "isolation-marker").read_text() == "tenant-a"
        default = analyse("default")
        assert (
            default
            == workspace.resolve()
            / "projects"
            / "scopes"
            / hashlib.sha256(b"default").hexdigest()
            / SHA256
        )
        assert default not in (first, second)
        status, _ = dispatch(
            config, "rebrew.analyse", json.dumps({**_analyse_request(), "project_id": ""}).encode()
        )
        assert status == 400
        assert cached_capture.cache_info().misses == 1

    @pytest.mark.parametrize("stored", ["mini", "server.dll"])
    def test_analyse_keeps_the_target_of_a_file_renamed_since(
        self, tmp_path: Path, stored: str
    ) -> None:
        from rebrew.ops import run_intake

        filestore, workspace = _worker_dirs(tmp_path)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        project = workspace / "projects" / SHA256
        project.mkdir(parents=True)
        run_intake(BINARY, project, stored)
        request = {**_analyse_request(), "name": "another name.exe"}
        status, body = dispatch(config, "rebrew.analyse", json.dumps(request).encode())
        assert status == 200, body
        report = json.loads(body)
        assert [target["name"] for target in report["targets"]] == [stored]
        assert report["analysis_capture"]["target"] == stored

    def test_analyse_rejects_scope_symlink_to_another_project(self, tmp_path: Path) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        target = workspace / "other"
        target.mkdir()
        scope = hashlib.sha256(b"project-a").hexdigest()
        parent = workspace / "projects" / "scopes"
        parent.mkdir(parents=True)
        (parent / scope).symlink_to(target, target_is_directory=True)
        request = {**_analyse_request(), "project_id": "project-a"}
        status, _body = dispatch(
            WorkerConfig(filestore.resolve(), workspace.resolve()),
            "rebrew.analyse",
            json.dumps(request).encode(),
        )
        assert status == 400
        assert not list(target.iterdir())

    def test_import_refuses_scoped_analysis_path(self, tmp_path: Path) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        project = workspace / "projects" / "scopes" / "scope-a" / SHA256
        project.mkdir(parents=True)
        (project / "rebrew-project.toml").write_text("")
        status, _ = dispatch(
            WorkerConfig(filestore.resolve(), workspace.resolve()),
            "rebrew.import-project",
            json.dumps({"project_dir": str(project)}).encode(),
        )
        assert status == 400

    @pytest.mark.parametrize("bound", ["MAX_REPORT_FILES", "MAX_REPORT_BYTES"])
    def test_a_retained_report_over_the_bounds_is_the_engines_failure(
        self,
        fresh_analysis: tuple[Path, dict[str, object]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        bound: str,
    ) -> None:
        """The site is rebrew's own output from a verified snapshot: no request of the
        caller's is malformed, so the refusal is a 5xx of its own, not invalid-request."""
        config, request, _analysed, _envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        monkeypatch.setattr(f"rebrew.ops.{bound}", 1)
        site = {**request, "binary_id": 1, "output_dir": "reports/generated/" + "b" * 32}
        status, body = dispatch(config, "rebrew.report", json.dumps(site).encode())
        refusal = json.loads(body)
        assert (status, refusal["error"]) == (500, "report-output-invalid"), refusal
        assert config.workspace is not None
        assert not (config.workspace / site["output_dir"]).exists()

    def test_a_retained_report_that_wrote_nothing_is_the_engines_failure(
        self,
        fresh_analysis: tuple[Path, dict[str, Any]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        config, request, _analysed, _envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        monkeypatch.setattr(
            "rebrew.coverage.report.generate_report",
            lambda _cfg, out, **_k: {"out": str(out), "pages": [], "summary": {}, "kinds": {}},
        )
        site = {**request, "binary_id": 1, "output_dir": "reports/generated/" + "c" * 32}
        status, body = dispatch(config, "rebrew.report", json.dumps(site).encode())
        refusal = json.loads(body)
        assert (status, refusal["error"]) == (500, "report-output-invalid"), refusal

    def test_retained_ops_do_not_read_project_dir(
        self,
        fresh_analysis: tuple[Path, dict[str, Any]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A retained request reads only its snapshot, as recoverage's do.

        Each op first required ``project_dir`` to be a live rebrew project in
        the worker's workspace, so a replica without that directory (or a
        project the isolated runner recorded elsewhere) answered 400.
        """
        config, request, _analysed, _envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        gone = str(tmp_path / "elsewhere" / "project")
        retained = {**request, "project_dir": gone}
        _call(config, "rebrew.coverage_report", retained)
        site = {**retained, "binary_id": 1, "output_dir": "reports/generated/" + "f" * 32}
        assert _call(config, "rebrew.report", site)["manifest"]
        commands: list[list[str]] = []

        workspace = config.workspace
        assert workspace is not None

        def run_rebrew(arguments: list[str], project: Path, *_a: Any, **_k: Any) -> Any:
            assert project.is_relative_to(workspace) and project.name.startswith("retained-target-")
            commands.append(arguments)
            return _EMPTY_DATA_LIST if arguments[0] == "data" else {"dry_run": False}

        monkeypatch.setattr("rebrew.ops.run_rebrew", run_rebrew)
        # Retained target commands compile only through the operator's service.
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.test")
        status, body = dispatch(config, "rebrew.data_list", json.dumps(retained).encode())
        assert status == 200, body
        target_request = {
            key: retained[key]
            for key in ("project_dir", "sha256", "files", "rebrew_target", "binary_key")
        }
        for op, extra in (("rebrew.verify_target", {"no_promote": True}), ("rebrew.build", {})):
            body = json.dumps({**target_request, **extra}).encode()
            status, reply = dispatch(config, op, body)
            assert status == 200, reply
        assert [arguments[:2] for arguments in commands] == [
            ["data", "list"],
            ["verify", "--json"],
            ["build", "round-trip"],
        ]

    def test_analysed_import_thunks_are_stubs_whatever_follows_them(
        self, thunk_analysis: tuple[Path, dict[str, Any]]
    ) -> None:
        """Win2k notepad ends its code with ``jmp dword [iat]`` thunks: the one
        followed by int3 padding was a 20-byte function (``_initterm``) and the
        last one, two int3 before the import directory, a 259-byte function
        (``OpenPrinterW``) running to a ``ret`` byte in that directory."""
        from bin_util import IMPORT_CALL_NAMES

        root, reply = thunk_analysis
        target = reply["targets"][0]
        pe = (root / "files" / "binaries" / target["sha256"]).read_bytes()
        # The import directory's first dword (its name table's RVA) opens with a ``ret`` byte.
        assert pe[0x200 + 0x9B] == 0xC3
        assert [(f["va"], f["size"], f["name"]) for f in target["functions"]] == [
            (0x401000, 10, "fcn_00401000"),
            (0x401020, 10, "fcn_00401020"),
        ]
        assert target["stubs"] == [
            {"va": 0x401010, "name": IMPORT_CALL_NAMES[0]},
            {"va": 0x401093, "name": IMPORT_CALL_NAMES[1]},
        ]

    def test_imported_project_reports_an_old_stub_row_as_its_import(
        self, thunk_analysis: tuple[Path, dict[str, Any]], tmp_path: Path
    ) -> None:
        """A project onboarded by the old rule holds a STUB row at an import stub
        (Win2k notepad's ``OpenPrinterW``, 259 bytes): the report named the row
        after the import and kept it a function, so the backend stored a
        function the decompiler wrote as ``OpenPrinterW() { return OpenPrinterW(); }``."""
        from bin_util import IMPORT_CALL_NAMES

        from rebrew.intake import classify_all

        config, project = _copy_analysed(thunk_analysis, tmp_path)
        classify_all(project, project / "src" / "calls", "CALLS", [(0x401093, 9, "")], "msvc", "")
        target = _call(config, "rebrew.import-project", {"project_dir": str(project)})["targets"][0]
        assert [f["va"] for f in target["functions"]] == [0x401000, 0x401020]
        assert target["stubs"] == [
            {"va": 0x401010, "name": IMPORT_CALL_NAMES[0]},
            {"va": 0x401093, "name": IMPORT_CALL_NAMES[1]},
        ]

    def test_analysed_function_does_not_absorb_code_after_its_padding(self, tmp_path: Path) -> None:
        """Win2k notepad's fcn_010065f0 (19 bytes, ``ret``, nop padding) grew to
        49 once the thunk after it bounded the gap: the coverage grid's small-gap
        absorption took the padding and two functions too short for discovery
        (``xor eax, eax; ret`` and ``ret``)."""

        def assemble(slot_a: int, _slot_b: int) -> str:
            return (
                "55 8b ec b8 01000000 5d c3"  # 0x00 mov eax, 1 in a frame; ret
                + " cc" * 6
                + " 33 c0 c3"  # 0x10 xor eax, eax; ret
                + " cc" * 13
                + " c3"  # 0x20 ret
                + " cc" * 15
                + f" ff25{le32(slot_a)}"  # 0x30 thunk
            )

        binary, _slot_a, _slot_b = make_import_call_pe(tmp_path, assemble)
        filestore, workspace = _worker_dirs(tmp_path)
        digest, key = _store(filestore, binary.read_bytes())
        target = _call(
            WorkerConfig(filestore.resolve(), workspace.resolve()),
            "rebrew.analyse",
            {"binary_id": 1, "sha256": digest, "name": "calls.exe", "file_key": key},
        )["targets"][0]
        assert [(f["va"], f["size"]) for f in target["functions"]] == [(0x401000, 10)]

    def test_candidate_anchor_survives_legacy_byte(self) -> None:
        from rebrew.ops.handlers_project import _candidate_with_anchor

        cand = 'int f(void){ char *s="Caf\udce9"; return 0; }\n'
        out = _candidate_with_anchor(cand, "GAME", 0x1000)
        assert out.encode("utf-8", "surrogateescape") == (
            b'/* ADDRESS: GAME 0x00001000 */\nint f(void){ char *s="Caf\xe9"; return 0; }\n'
        )

    def test_candidate_uses_private_retained_snapshot(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew import ops

        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
        filestore, workspace = _worker_dirs(tmp_path)
        original = b"int add(int a, int b) { return a - b; }\n"
        project = b'[project]\ndefault_target="mini"\n[targets.mini]\nbinary="original/mini"\nformat="pe"\narch="x86_32"\nreversed_dir="src"\n'
        entries: list[dict[str, Any]] = []
        for name, data in (("rebrew-project.toml", project), ("src/add.c", original)):
            digest, key = _store(filestore, data)
            entries.append({"path": name, "digest": digest, "size": len(data), "key": key})
        seen: list[Path] = []

        def run(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            assert (root / "src/add.c").read_text() == "int add(int a, int b) { return a+b; }\n"
            assert "--va=0x401000" in args and "--size=11" in args and "--no-promote" in args
            seen.append(root)
            return dict(_EXACT_VERIFY)

        monkeypatch.setattr(ops, "run_rebrew", run)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        request = {
            "project_dir": "/unused",
            "source": "src/add.c",
            "candidate": "int add(int a, int b) { return a+b; }\n",
            "sha256": SHA256,
            "va": ENTRY_VA,
            "size": ENTRY_SIZE,
            "files": entries,
            "source_sha256": hashlib.sha256(original).hexdigest(),
            "rebrew_target": "mini",
            "binary_key": KEY,
        }
        status, body = dispatch(config, "rebrew.verify_function", json.dumps(request).encode())
        assert status == 200, body
        assert json.loads(body)["status"] == "EXACT" and len(seen) == 1 and not seen[0].exists()
        assert (filestore / entries[1]["key"]).read_bytes() == original
        request["source_sha256"] = "0" * 64
        status, _body = dispatch(config, "rebrew.verify_function", json.dumps(request).encode())
        assert status == 400
        request["source_sha256"] = hashlib.sha256(original).hexdigest()

        # cflags reach `rebrew test` as one --cflags argument; none means the project's.
        argv: list[list[str]] = []

        def record(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            argv.append(list(args))
            return dict(_EXACT_VERIFY)

        monkeypatch.setattr(ops, "run_rebrew", record)
        status, _ = dispatch(config, "rebrew.verify_function", json.dumps(request).encode())
        assert status == 200 and not any(a.startswith("--cflags") for a in argv[-1])
        assert "--instructions" not in argv[-1]
        flagged = {**request, "cflags": "/O1   /Gd"}
        status, _ = dispatch(config, "rebrew.verify_function", json.dumps(flagged).encode())
        assert status == 200 and "--cflags=/O1 /Gd" in argv[-1]
        # instructions asks `rebrew test` for the instruction-level comparison.
        status, _ = dispatch(
            config, "rebrew.verify_function", json.dumps({**request, "instructions": True}).encode()
        )
        assert status == 200 and "--instructions" in argv[-1]
        assert argv[-1].index("--instructions") < argv[-1].index("--")
        # The target's flags become the snapshot's project cflags: no --cflags, and the check that the
        # retained config is unchanged accepts the rewrite it made itself.
        seen_project: list[str] = []

        def project_run(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            seen_project.append((root / "rebrew-project.toml").read_text())
            assert not any(a.startswith("--cflags") for a in args)
            return dict(_EXACT_VERIFY)

        monkeypatch.setattr(ops, "run_rebrew", project_run)
        status, body = dispatch(
            config,
            "rebrew.verify_function",
            json.dumps({**request, "project_cflags": "/O1 /Gd"}).encode(),
        )
        assert status == 200, body
        assert 'cflags = "/O1 /Gd"' in seen_project[0]
        monkeypatch.setattr(ops, "run_rebrew", record)
        for bad in ("/Fo", "/O1 /Fdx.pdb", "-o", "@rsp", "/tmp/x", "/link"):
            status, body = dispatch(
                config, "rebrew.verify_function", json.dumps({**request, "cflags": bad}).encode()
            )
            assert status == 400 and "invalid-cflags" in body.decode(), (bad, body)
        monkeypatch.setattr(ops, "run_rebrew", run)

        def mutate(_args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            (root / "rebrew-project.toml").write_text("changed")
            return {"status": "EXACT"}

        monkeypatch.setattr(ops, "run_rebrew", mutate)
        status, _ = dispatch(config, "rebrew.verify_function", json.dumps(request).encode())
        assert status == 400

    def test_target_flags_become_the_snapshots_project_cflags(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import tomllib

        from rebrew import ops

        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
        filestore, workspace = _worker_dirs(tmp_path)
        live = workspace / "live"
        live.mkdir()
        project = b'[project]\ndefault_target="mini"\n[targets.mini]\nbinary="original/mini"\nformat="pe"\narch="x86_32"\nreversed_dir="src"\n[compiler]\ncflags="/O2 /Gd"\n'
        (live / "rebrew-project.toml").write_bytes(project)
        source = b"int add(int a, int b) { return a-b; }\n"
        entries = []
        for name, data in (
            ("rebrew-project.toml", project),
            ("src/add.c", source),
            ("src/function_structure.json", b'{"functions": []}'),
            ("rebrew-functions.toml", b""),
        ):
            digest, key = _store(filestore, data)
            entries.append({"path": name, "digest": digest, "size": len(data), "key": key})
        configs: list[str] = []

        def run(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            configs.append(
                tomllib.loads((root / "rebrew-project.toml").read_text())["compiler"]["cflags"]
            )
            assert not any(a.startswith("--cflags") for a in args)
            return {"dry_run": False}

        monkeypatch.setattr(ops, "run_rebrew", run)
        monkeypatch.setattr(ops, "remote_header_refusal", lambda *args: None)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        request = {
            "project_dir": str(live),
            "sha256": SHA256,
            "files": entries,
            "rebrew_target": "mini",
            "binary_key": KEY,
            "no_promote": True,
        }
        for op in ("rebrew.build", "rebrew.verify_target"):
            body = {**request, "project_cflags": "/O1   /Gd"}
            if op == "rebrew.build":
                body.pop("no_promote")
            status, reply = dispatch(config, op, json.dumps(body).encode())
            assert status == 200, reply
            status, reply = dispatch(
                config, op, json.dumps({**body, "project_cflags": ""}).encode()
            )
            assert status == 200, reply
        assert configs == ["/O1 /Gd", "/O2 /Gd", "/O1 /Gd", "/O2 /Gd"]
        for bad in ("/Fo", "-o", "/tmp/x"):
            refused = {k: v for k, v in request.items() if k != "no_promote"}
            status, reply = dispatch(
                config, "rebrew.build", json.dumps({**refused, "project_cflags": bad}).encode()
            )
            assert status == 400 and "invalid-cflags" in reply.decode(), (bad, reply)
        live_only = {k: v for k, v in request.items() if k not in {"files", "binary_key"}}
        status, reply = dispatch(
            config,
            "rebrew.verify_target",
            json.dumps({**live_only, "project_cflags": "/O1"}).encode(),
        )
        assert status == 400 and "retained" in reply.decode()

    def test_target_operations_use_retained_snapshot(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew import ops

        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
        filestore, workspace = _worker_dirs(tmp_path)
        live = workspace / "live"
        live.mkdir()
        project = b'[project]\ndefault_target="mini"\n[targets.mini]\nbinary="original/mini"\nformat="pe"\narch="x86_32"\nreversed_dir="src"\n'
        (live / "rebrew-project.toml").write_bytes(project)
        source = b"int add(int a, int b) { return a-b; }\n"
        entries = []
        for name, data in (
            ("rebrew-project.toml", project),
            ("src/add.c", source),
            ("src/function_structure.json", b'{"functions": []}'),
            ("rebrew-functions.toml", b""),
        ):
            digest, key = _store(filestore, data)
            entries.append({"path": name, "digest": digest, "size": len(data), "key": key})
        seen: list[Path] = []

        def run(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            assert root != live and (root / "src/add.c").read_bytes() == source
            assert "--target=mini" in args
            seen.append(root)
            return {"dry_run": False}

        monkeypatch.setattr(ops, "run_rebrew", run)
        monkeypatch.setattr(ops, "remote_header_refusal", lambda *args: None)
        config = WorkerConfig(filestore.resolve(), workspace.resolve())
        request = {
            "project_dir": str(live),
            "sha256": SHA256,
            "files": entries,
            "rebrew_target": "mini",
            "binary_key": KEY,
        }
        for op in ("rebrew.build", "rebrew.verify_target"):
            body = {**request, **({"no_promote": True} if op.endswith("verify_target") else {})}
            status, reply = dispatch(config, op, json.dumps(body).encode())
            assert status == 200, reply
        assert len(seen) == 2 and all(not path.exists() for path in seen)
        argv: list[list[str]] = []

        def record(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            argv.append(list(args))
            return {"dry_run": False}

        monkeypatch.setattr(ops, "run_rebrew", record)
        for extra in ({}, {"instructions": True}):
            payload = json.dumps({**request, "no_promote": True, **extra}).encode()
            status, reply = dispatch(config, "rebrew.verify_target", payload)
            assert status == 200, reply
        assert "--instructions" not in argv[0] and "--instructions" in argv[1]
        monkeypatch.setattr(ops, "run_rebrew", run)
        bad = {**request, "files": [*entries, entries[0]]}
        status, _ = dispatch(config, "rebrew.build", json.dumps(bad).encode())
        assert status == 400
        alias = {**entries[1], "path": "src/../src/add.c"}
        bad = {**request, "files": [*entries, alias]}
        status, _ = dispatch(config, "rebrew.build", json.dumps(bad).encode())
        assert status == 400
        escape = project.replace(b'reversed_dir="src"', b'reversed_dir="/etc"')
        digest, key = _store(filestore, escape)
        bad_config = {
            "path": "rebrew-project.toml",
            "digest": digest,
            "size": len(escape),
            "key": key,
        }
        status, _ = dispatch(
            config,
            "rebrew.build",
            json.dumps({**request, "files": [bad_config, *entries[1:]]}).encode(),
        )
        assert status == 400
        outside_library = workspace / "rebrew-libraries.toml"
        outside_library.write_text('library = "foreign"\n')
        status, _ = dispatch(config, "rebrew.build", json.dumps(request).encode())
        assert status == 400
        outside_library.unlink()
        status, _ = dispatch(config, "rebrew.verify_target", json.dumps(request).encode())
        assert status == 400

        def mutate(args: Any, root: Path, *unused: Any, **kwargs: Any) -> dict[str, Any]:
            (root / "src/add.c").write_text("changed")
            return {"dry_run": False}

        monkeypatch.setattr(ops, "run_rebrew", mutate)
        status, _ = dispatch(config, "rebrew.build", json.dumps(request).encode())
        assert status == 400

        from rebrew.coverage import report

        def render(_cfg: Any, out: Path) -> dict[str, Any]:
            (out / "index.html").write_text("safe report")
            return {"out": str(out), "pages": 1, "summary": {}}

        monkeypatch.setattr(report, "generate_report", render)
        report_request = {**request, "binary_id": 1, "output_dir": "reports/generated/" + "a" * 32}
        status, reply = dispatch(config, "rebrew.report", json.dumps(report_request).encode())
        assert status == 409, reply
        status, _ = dispatch(config, "rebrew.coverage_report", json.dumps(request).encode())
        assert status == 409

    def test_worker_limit_clamps_project_jobs_and_remote_compiles(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tomlkit

        from rebrew.config import load_config

        config, project = _project_copy(world, "jobs_limit")
        config_file = project / "rebrew-project.toml"
        doc = tomlkit.parse(config_file.read_text(encoding="utf-8"))
        doc["project"]["jobs"] = 10_000
        doc.setdefault("compiler", {})["recompile_concurrency"] = 10_000
        config_file.write_text(tomlkit.dumps(doc), encoding="utf-8")
        from rebrew.config import project as project_mod

        monkeypatch.setattr(project_mod, "_available_cpus", lambda: 1024)
        # Config load clamps oversized project limits to 1024; the worker clamps further.
        # Pin affinity so the schema clamp is observable on any host core count.
        analyst = load_config(project)
        assert (analyst.default_jobs, analyst.recompile_concurrency) == (1024, 1024)

        state = threading.Condition()
        counts = {"in_flight": 0, "peak": 0, "compiles": 0}

        class Recompile(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self._reply(404, {"detail": "Not Found"})

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path != "/api/v1/compile":
                    self._reply(404, {"detail": "Not Found"})
                    return
                with state:
                    counts["compiles"] += 1
                    counts["in_flight"] += 1
                    counts["peak"] = max(counts["peak"], counts["in_flight"])
                    state.notify_all()
                    # Hold the first compile until a second one is in flight: unclamped, the
                    # project's 10,000 jobs send both sources at once. Clamped, none comes
                    # and the hold ends at its bound; the count, not the time, is asserted.
                    if counts["compiles"] == 1:
                        state.wait_for(lambda: counts["in_flight"] > 1, timeout=_HOLD_SECONDS)
                    counts["in_flight"] -= 1
                body = {"status": "error", "error_code": "toolchain_failure", "log": "error C2065"}
                self._reply(200, body)

            def _reply(self, status: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            @override
            def log_message(self, *_args: Any, **_kwargs: Any) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recompile)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            monkeypatch.setenv("REBREW_RECOMPILE_URL", f"http://127.0.0.1:{server.server_port}")
            body = json.dumps({"project_dir": str(project), "no_promote": True}).encode()
            status, reply = dispatch(
                dataclasses.replace(config, max_jobs=1), "rebrew.verify_target", body
            )
        finally:
            server.shutdown()
            thread.join(timeout=WAIT_SECONDS)
            server.server_close()
        assert status == 200, reply
        assert (counts["compiles"], counts["peak"]) == (2, 1)

    def test_skeleton(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _in_process(monkeypatch, "rebrew.skeleton")
        config, project = world
        request = {"project_dir": str(project), "va": 0x401010, "name": "second"}
        source = _call(config, "rebrew.skeleton", request)["source"]
        assert "second" in source and "0x00401010" in source.lower()
        request["va"] = 0x10
        assert _refusal(config, "rebrew.skeleton", json.dumps(request).encode())["status"] == 400

    def test_skeleton_reads_only_a_bounded_decoration(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _in_process(monkeypatch, "rebrew.skeleton")
        config, request, inventory = _tail_call_project(tmp_path)
        unread = "int __cdecl fwd(void)"
        signatures = {
            "f@8": "int __stdcall fwd(int a1, int a2)\n",
            # Largest dword-aligned count below the 65,543-byte limit.
            "f@65540": ", int a16385)\n",
            "f@65543": unread,
            "f@65544": unread,
            "f@4000000000": unread,
        }
        entries: list[dict[str, object]] = []
        for name, signature in signatures.items():
            entries = [
                {"va": 0x401000, "size": 8, "name": "fwd"},
                {"va": 0x401040, "size": 7, "name": name},
            ]
            inventory.write_text(json.dumps(entries), encoding="utf-8")
            source = _call(config, "rebrew.skeleton", request)["source"]
            assert signature in source, (name, source[:400])
            if signature == unread:
                assert "int a" not in source and len(source) < 4096, (name, source[:400])
                assert f"tail call to {name}" in source, source
                assert "not a usable stdcall argument-byte count" in source, source
        # The inventory loader drops a name with a line break, so the callee is unresolved.
        entries[1]["name"] = "g\n@8"
        inventory.write_text(json.dumps(entries), encoding="utf-8")
        source = _call(config, "rebrew.skeleton", request)["source"]
        assert unread in source and "ends in a tail call; write the body" in source, source

    def test_a_call_past_its_ceiling_is_refused_while_the_worker_answers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ops.supervise import SKELETON_CEILINGS

        config, request, inventory = _tail_call_project(tmp_path)
        entries = [
            {"va": 0x401000, "size": 8, "name": "fwd"},
            {"va": 0x401040, "size": 7, "name": "f@4000000000"},
        ]
        inventory.write_text(json.dumps(entries), encoding="utf-8")
        op = OPS["rebrew.skeleton"]
        monkeypatch.setitem(
            OPS, "rebrew.skeleton", dataclasses.replace(op, run=_parked_unbounded_skeleton)
        )
        answers: list[tuple[int, bytes]] = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as barrier:
            barrier.bind(_barrier_address(config))
            barrier.listen(1)
            barrier.settimeout(WAIT_SECONDS)
            first = threading.Thread(
                target=lambda: answers.append(
                    dispatch(config, "rebrew.skeleton", json.dumps(request).encode())
                )
            )
            first.start()
            child, _ = barrier.accept()
            with child:
                # The first call's child is running and parked: another call is answered.
                listing = {**request, "size": 8, "format": "asm"}
                listing.pop("name")
                assert (
                    dispatch(config, "rebrew.disassemble", json.dumps(listing).encode())[0] == 200
                )
                child.sendall(b"go")
            first.join(WAIT_SECONDS)
        assert not first.is_alive()
        [(status, body)] = answers
        assert (status, json.loads(body)) == (
            422,
            {
                "error": "resource-limit",
                "status": 422,
                "detail": "rebrew.skeleton exceeded its address-space ceiling of "
                f"{SKELETON_CEILINGS.address_space_bytes:,} bytes",
            },
        )
        monkeypatch.setitem(OPS, "rebrew.skeleton", op)
        source = _call(config, "rebrew.skeleton", request)["source"]
        assert "int __cdecl fwd(void)" in source

    def test_the_fork_server_runs_one_thread_and_preloads_the_skeleton(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ops import supervise

        # As `rebrew ops serve` does at startup: refuses when the server lacks the preload.
        supervise.start()
        config, request, _inventory = _tail_call_project(tmp_path)
        op = OPS["rebrew.skeleton"]
        monkeypatch.setitem(OPS, "rebrew.skeleton", dataclasses.replace(op, run=_fork_server_view))
        first = json.loads(_call(config, "rebrew.skeleton", request)["source"])
        second = json.loads(_call(config, "rebrew.skeleton", request)["source"])
        # Every rebrew module is in the server before the fork, so no supervised op's
        # child imports one per call.
        assert (first["threads"], first["unloaded"], first["imported"]) == (1, [], [])
        assert second["threads"] == 1 and second["pid"] not in (first["pid"], os.getpid())

    def test_a_supervised_refusal_keeps_its_file_and_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A child's ``source-refused`` reaches the caller with ``file`` and ``line``, as
        ``import_archive``'s capture refuses one (D-engines17-912)."""
        from rebrew.ops import supervise

        supervise.start()
        config, request, _inventory = _tail_call_project(tmp_path)
        op = OPS["rebrew.skeleton"]
        monkeypatch.setitem(OPS, "rebrew.skeleton", dataclasses.replace(op, run=_refused_source))
        status, body = dispatch(config, "rebrew.skeleton", json.dumps(request).encode())
        assert (status, json.loads(body)) == (
            422,
            {
                "error": "source-refused",
                "detail": "a source cannot be read",
                "status": 422,
                "file": "src/f.c",
                "line": 3,
            },
        )

    def test_a_fork_server_started_by_another_user_is_refused_loudly(self, tmp_path: Path) -> None:
        """A fresh interpreter opens a default process pool before its first supervised call."""
        from rebrew.ops.supervise import FORK_SERVER_WITHOUT_PRELOAD

        if os.environ.get("REBREW_TEST_SEMPHORE_OK") != "1":
            probe = (
                "import multiprocessing as mp\n"
                "try:\n mp.get_context().Lock()\n"
                "except PermissionError:\n raise SystemExit(1)\n"
            )
            checked = subprocess.run(
                [sys.executable, "-c", probe], capture_output=True, timeout=WAIT_SECONDS
            )
            if checked.returncode != 0:
                pytest.skip("multiprocessing semaphores are unavailable in this environment")
        config, request, _inventory = _tail_call_project(tmp_path)
        script = Path(__file__).parent / "fork_server_preempted.py"
        result = subprocess.run(
            [sys.executable, str(script), str(config.filestore), str(config.workspace)]
            + [json.dumps(request)],
            capture_output=True,
            text=True,
            timeout=WAIT_SECONDS,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        refusal = {"error": "engine-error", "status": 500, "detail": FORK_SERVER_WITHOUT_PRELOAD}
        assert json.loads(result.stdout) == [[500, refusal], [500, refusal]]
        # The supervisor probes and logs the reason once; each refused call is logged as any 500 is.
        assert result.stderr.splitlines().count(FORK_SERVER_WITHOUT_PRELOAD) == 1, result.stderr

    def test_a_host_that_cannot_supervise_refuses_the_supervised_ops(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No op that parses tenant data runs without its ceilings: on a host without
        resource limits or the forkserver start method (Windows) a supervised op answers
        the typed refusal, and an op that needs no supervision still answers."""
        from rebrew.ops import supervise

        lacking = supervise.Supervision(lacking=("no `resource` module for resource limits",))
        monkeypatch.setattr(supervise, "capabilities", lambda: lacking)
        config = WorkerConfig(tmp_path / "files", tmp_path / "workspace")
        refusal = _refusal(config, "rebrew.rename_identifier", RENAME_BODY)
        assert (refusal["status"], refusal["error"], refusal["detail"]) == (
            501,
            "supervision-unavailable",
            "this op runs in a supervised child under its CPU and address-space ceilings, and "
            "this worker cannot supervise it on this host: no `resource` module for resource "
            "limits",
        )
        status, reply = dispatch(config, "rebrew.release", b"{}")
        assert status == 200, reply

    def test_a_transient_probe_failure_is_reprobed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A fork server not ready on the first probe must not refuse for the process lifetime."""
        from rebrew.ops import supervise

        answers = [supervise.Supervision(preloaded=False), supervise.Supervision()]
        calls = {"n": 0}

        def _fake_probe() -> supervise.Supervision:
            calls["n"] += 1
            return answers.pop(0)

        vars(_fake_probe)["cache_clear"] = lambda: None
        monkeypatch.setattr(supervise, "_probe_capabilities", _fake_probe)
        assert not supervise.capabilities().preloaded
        assert supervise.capabilities().preloaded
        assert calls["n"] == 2

    def test_concurrent_capabilities_probe_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Concurrent first calls share one probe generation.

        Regression: the probe and its conditional ``cache_clear`` ran outside
        any lock, so handler threads each probed (``lru_cache`` deduplicates
        only overlapping calls) and a straggler's delayed clear evicted a
        newer good probe, forcing a re-probe of a held fork server.
        """
        import functools
        import threading

        from rebrew.ops import supervise

        transient = supervise.Supervision(
            preloaded=False, lacking=("the probe child sent no preload answer",)
        )
        good = supervise.Supervision(preloaded=True)
        answers = [transient, good]
        calls = {"n": 0}
        calls_lock = threading.Lock()
        entered = threading.Event()

        def _fake_probe() -> supervise.Supervision:
            with calls_lock:
                calls["n"] += 1
                answer = answers.pop(0)
            entered.set()
            return answer

        monkeypatch.setattr(
            supervise, "_probe_capabilities", functools.lru_cache(maxsize=1)(_fake_probe)
        )
        results: list[supervise.Supervision] = []
        errors: list[BaseException] = []
        observed_lock = threading.Lock()

        def _worker() -> None:
            try:
                value = supervise.capabilities()
                with observed_lock:
                    results.append(value)
            except BaseException as exc:  # surfaced by the assertion below
                with observed_lock:
                    errors.append(exc)

        from thread_util import join_all

        threads = [threading.Thread(target=_worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        assert entered.wait(timeout=10)
        join_all(threads)
        assert errors == []
        # One transient probe (cleared), then one good probe held for all:
        # never more than the two generations.
        assert calls["n"] == 2
        assert [r.preloaded for r in results].count(True) >= 1

    def test_received_returns_none_past_deadline_without_blocking(self) -> None:
        """A probe child that never sends (wedged, alive) must time out, not park recv()."""
        import time

        from rebrew.ops import supervise

        class _SilentPipe:
            def poll(self, _timeout: float) -> bool:
                return False

            def recv(self) -> NoReturn:  # pragma: no cover - poll gates this
                raise AssertionError("recv called past deadline")

        deadline = time.monotonic() - 1
        assert supervise._received(_SilentPipe(), deadline) is None  # type: ignore[arg-type]

    @pytest.mark.supervised
    def test_this_host_proves_every_declared_ceiling_and_the_sweep(self) -> None:
        """The probe child at start sets each ceiling an op declares; on Linux each holds,
        the address-space ones refuse a mapping of their size, and the worker can sweep."""
        from rebrew.ops import supervise

        declared = [op.ceilings for op in OPS.values() if op.ceilings is not None]
        declared += supervise.PARTLY_SUPERVISED.values()
        assert set(declared) == set(supervise.DECLARED_CEILINGS)
        assert supervise.capabilities() == supervise.Supervision(
            cpu_seconds=dict.fromkeys({ceilings.cpu_seconds for ceilings in declared}),
            address_space_bytes=dict.fromkeys(
                {ceilings.address_space_bytes for ceilings in declared}
            ),
        )

    def test_a_refused_ceiling_names_the_limit_held_before_it(self) -> None:
        """macOS refused every address-space ceiling with Python's wording of EINVAL, which
        does not say why; the limit held is the evidence.  A soft limit above its hard one
        is an EINVAL here too, and changes nothing."""
        import resource

        from rebrew.ops import supervise

        held = resource.getrlimit(resource.RLIMIT_CPU)
        assert supervise._set_limit(resource.RLIMIT_CPU, (2, 1)) == (
            f"setrlimit refused it (current limit exceeds maximum limit; the limit held was {held})"
        )
        assert resource.getrlimit(resource.RLIMIT_CPU) == held

    def test_an_op_runs_only_where_its_own_ceilings_were_proved(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A host whose probe could not prove one address-space ceiling refuses the ops that
        declare it, naming it, and serves an op whose ceilings it proved."""
        from rebrew.ops import supervise

        proved = supervise.capabilities()
        unenforced = "not enforced: a mapping of its size succeeded under it"
        size = supervise.RENAME_CEILINGS.address_space_bytes
        assert size != supervise.SKELETON_CEILINGS.address_space_bytes
        monkeypatch.setattr(
            supervise,
            "capabilities",
            lambda: dataclasses.replace(
                proved, address_space_bytes={**proved.address_space_bytes, size: unenforced}
            ),
        )
        config, request, _inventory = _tail_call_project(tmp_path)
        refusal = _refusal(config, "rebrew.rename_identifier", RENAME_BODY)
        assert (refusal["status"], refusal["error"]) == (501, "supervision-unavailable")
        assert refusal["detail"].endswith(f"address-space ceiling of {size:,} bytes: {unenforced}")
        assert "int __cdecl fwd(void)" in _call(config, "rebrew.skeleton", request)["source"]

    def test_kill_call_process_tolerates_missing_pidfd(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Off Linux there is no ``os.pidfd_open``; the sweep helper is a no-op.

        ``_sweep_missing`` already refuses command ops there, so a direct
        kill attempt must not crash with AttributeError either. Assert the
        early return is actually taken: the stub must be consulted, and
        nothing downstream (``_holds``, close) may run — a regression that
        swallowed the AttributeError only after touching the pid would
        otherwise pass this test silently.
        """
        from rebrew.ops import supervise

        opened: list[int] = []

        def _no_pidfd(pid: int) -> int:
            opened.append(pid)
            raise AttributeError("module 'os' has no attribute 'pidfd_open'")

        def _forbidden(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("kill attempted after pidfd_open failed")

        monkeypatch.setattr(os, "pidfd_open", _no_pidfd, raising=False)
        monkeypatch.setattr(supervise, "_holds", _forbidden)
        monkeypatch.setattr(os, "close", _forbidden)
        supervise._kill_call_process(424242, b"TMPDIR=/nonexistent")
        assert opened == [424242]

    def test_a_sweep_that_fails_is_logged_and_the_call_answered_by_its_child(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """On macOS the sweep's walk of /proc raised in the worker and the call answered 500:
        the child's own end is the answer, whatever cleanup does."""
        from rebrew.ops import supervise

        def no_proc(_call_dir: Path) -> None:
            raise FileNotFoundError(2, "No such file or directory", "/proc")

        monkeypatch.setattr(supervise, "_stop_call_processes", no_proc)
        config, request, _inventory = _tail_call_project(tmp_path)
        monkeypatch.setitem(
            OPS,
            "rebrew.skeleton",
            dataclasses.replace(OPS["rebrew.skeleton"], run=_killed_by_another),
        )
        refusal = _refusal(config, "rebrew.skeleton", json.dumps(request).encode())
        assert (refusal["status"], refusal["error"]) == (422, "resource-limit"), refusal
        assert "could not stop the processes of a supervised rebrew.skeleton call" in caplog.text

    def test_a_pod_out_of_memory_kills_a_child_before_the_worker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ops.supervise import CHILD_OOM_SCORE_ADJ

        if os.environ.get("REBREW_TEST_OOM_SCORE_WRITABLE") != "1":
            try:
                Path("/proc/self/oom_score_adj").write_text(
                    Path("/proc/self/oom_score_adj").read_text(encoding="utf-8").strip(),
                    encoding="utf-8",
                )
            except OSError:
                pytest.skip("oom_score_adj is not writable in this environment")
        worker = Path("/proc/self/oom_score_adj").read_text(encoding="utf-8").strip()
        config, request, _inventory = _tail_call_project(tmp_path)
        op = OPS["rebrew.skeleton"]
        monkeypatch.setitem(OPS, "rebrew.skeleton", dataclasses.replace(op, run=_oom_score_view))
        child = _call(config, "rebrew.skeleton", request)["source"]
        assert int(child) == CHILD_OOM_SCORE_ADJ == 1000
        assert (
            Path("/proc/self/oom_score_adj").read_text(encoding="utf-8").strip() == worker != child
        )

    def test_a_supervised_child_sees_only_the_allowed_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config.constants import (
            DECOMPME_API_ENV,
            OTLP_ALLOW_HTTP_ENV,
            OTLP_ENDPOINT_ENV,
        )
        from rebrew.ops.supervise import CHILD_ENVIRONMENT

        # The worker hands each call these when it has them (the session sets the decomp.me one).
        per_call = {OTLP_ENDPOINT_ENV, OTLP_ALLOW_HTTP_ENV, DECOMPME_API_ENV}
        monkeypatch.setenv("REBREW_OPS_TOKEN", "t" * 32)
        config, request, _inventory = _tail_call_project(tmp_path)
        op = OPS["rebrew.skeleton"]
        monkeypatch.setitem(OPS, "rebrew.skeleton", dataclasses.replace(op, run=_environment_view))
        names = json.loads(_call(config, "rebrew.skeleton", request)["source"])
        # The worker's own environment holds more (pytest's PYTEST_* at the least).
        assert set(os.environ) - CHILD_ENVIRONMENT
        assert "REBREW_OPS_TOKEN" not in names
        assert [
            name
            for name in names
            if name not in CHILD_ENVIRONMENT | per_call and not name.startswith("LC_")
        ] == []

    @pytest.mark.parametrize(
        ("run", "detail"),
        [
            (_ends_by_sigxcpu, "rebrew.skeleton exceeded its CPU-time ceiling of 30 s"),
            (
                _killed_by_another,
                "rebrew.skeleton was killed by signal 9; its ceilings are 30 s of CPU time and "
                "536,870,912 bytes of address space",
            ),
        ],
    )
    def test_a_child_that_ends_by_a_signal_is_refused_by_how_it_ended(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        run: Callable[[WorkerConfig, object], Mapping[str, object]],
        detail: str,
    ) -> None:
        config, request, _inventory = _tail_call_project(tmp_path)
        monkeypatch.setitem(
            OPS, "rebrew.skeleton", dataclasses.replace(OPS["rebrew.skeleton"], run=run)
        )
        refusal = _refusal(config, "rebrew.skeleton", json.dumps(request).encode())
        assert refusal == {"error": "resource-limit", "status": 422, "detail": detail}

    @pytest.mark.parametrize(
        ("end", "answer"),
        [
            ("deadline", (504, "deadline-exceeded", "rebrew.skeleton outlived its deadline")),
            ("caller", (499, "caller-gone", "the caller went away")),
        ],
    )
    def test_the_worker_ends_a_supervised_call_and_the_command_it_runs(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        end: str,
        answer: tuple[int, str, str],
    ) -> None:
        import contextvars

        from rebrew.ops.core import CANCELLATION_VAR, Cancellation

        config, request, _inventory = _tail_call_project(tmp_path)
        assert config.workspace is not None
        _sleeping_python(config.workspace)
        op = dataclasses.replace(OPS["rebrew.skeleton"], run=_runs_a_sleeping_command)
        monkeypatch.setitem(OPS, "rebrew.skeleton", op)
        cancellation = Cancellation()
        answers: list[tuple[int, bytes]] = []

        def call() -> None:
            CANCELLATION_VAR.set(cancellation)
            answers.append(dispatch(config, "rebrew.skeleton", json.dumps(request).encode()))

        caller = threading.Thread(target=contextvars.copy_context().run, args=(call,))
        caller.start()
        pid = _child_pid(config.workspace / "command.pid")
        try:
            # The worker, not the child, ends the call: it answers the call's own refusal.
            if end == "deadline":
                cancellation.limit(time.monotonic(), "rebrew.skeleton outlived its deadline")
            else:
                cancellation.cancel("the caller went away", "caller-gone", 499)
            caller.join(WAIT_SECONDS)
            assert _stopped(pid, _STOP_SECONDS), "the supervised child left its command running"
        finally:
            _kill_leftover(pid)
        [(status, body)] = answers
        assert (status, json.loads(body)["error"], json.loads(body)["detail"]) == answer

    def test_reference_flirt_inflates_a_bounded_sig(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import zlib

        from rebrew.library.flirt import MAX_SIG_INFLATED_BYTES

        _in_process(monkeypatch, "rebrew.reference_flirt")

        config, project = world
        assert config.filestore is not None
        name = b"probe"

        def sig(body: bytes | Callable[[Any], bytes], features: int) -> bytes:
            # Version 10 header: functions_count 1, pattern_size 32, then the library name.
            header = b"IDASGN" + struct.pack(
                "<BBIHHHHH", 10, 0, 0xFFFF, 0xFFFF, 0xFFFF, features, 1, 0
            )
            header += bytes(12) + struct.pack("<BH", len(name), 0) + struct.pack("<IHH", 1, 32, 0)
            if isinstance(body, bytes):
                return header + name + body
            return header + name + body(zlib.compressobj(1))

        chunk_len = 1 << 20
        raw_comp = zlib.compressobj(level=1, wbits=-15)
        one_mib_block = raw_comp.compress(bytes(chunk_len)) + raw_comp.flush(zlib.Z_FULL_FLUSH)

        def zeros_zlib(size: int) -> bytes:
            q, r = divmod(size, chunk_len)
            tail = zlib.compressobj(level=1, wbits=-15)
            tail_bytes = (tail.compress(bytes(r)) if r else b"") + tail.flush(zlib.Z_FINISH)
            adler = ((size % 65521) << 16) | 1
            return b"\x78\x01" + one_mib_block * q + tail_bytes + struct.pack(">I", adler)

        store = config.filestore

        def scan(data: bytes) -> tuple[int, dict[str, Any]]:
            digest, key = _store(store, data)
            request = {
                "project_dir": str(project),
                "sha256": SHA256,
                "format": "sig",
                "signatures": {"sha256": digest, "file": key},
                "min_size": 0,
            }
            status, body = dispatch(config, "rebrew.reference_flirt", json.dumps(request).encode())
            return status, json.loads(body)

        # One child node holding ENTRY_CODE's first five bytes, then a leaf: no CRC bytes,
        # an 11-byte function, public name _func1 at offset 0, no more names or modules.
        body = b"\x01\x05\x00" + ENTRY_CODE[:5] + b"\x00" + b"\x00\x00\x00" + b"\x0b\x00_func1\x00"
        plain = scan(sig(body, 0))
        assert plain[0] == 200, plain
        assert [(m["va"], m["names"]) for m in plain[1]["matches"]] == [("0x00401000", ["_func1"])]
        assert scan(sig(lambda comp: comp.compress(body) + comp.flush(), 0x10)) == plain
        for size in (MAX_SIG_INFLATED_BYTES + 1, 1000 << 20):
            status, reply = scan(sig(zeros_zlib(size), 0x10))
            assert (status, reply["error"]) == (422, "malformed-signatures"), (size, reply)
            assert reply["detail"].endswith(f"or inflate past {MAX_SIG_INFLATED_BYTES:,} bytes")
        # A zero body parses as one signature with an empty pattern, which flirt.compile panics on.
        status, reply = scan(sig(bytes(64), 0))
        assert (status, reply["error"]) == (422, "malformed-signatures"), reply

    def test_reference_flirt(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        _in_process(monkeypatch, "rebrew.reference_flirt")

        config, project = world
        assert config.filestore is not None
        pat = (bytes_to_pat_line("_func1", ENTRY_CODE, {5, 6, 7, 8}) + "\n---\n").encode()
        digest, key = _store(config.filestore, pat)
        request = {
            "project_dir": str(project),
            "sha256": SHA256,
            "format": "pat",
            "signatures": {"sha256": digest, "file": key},
            "min_size": 0,
        }
        reply = _call(config, "rebrew.reference_flirt", request)
        assert [(m["va"], m["names"]) for m in reply["matches"]] == [("0x00401000", ["_func1"])]
        request["format"] = "idb"
        assert _refusal(config, "rebrew.reference_flirt", json.dumps(request).encode())[
            "status"
        ] == (400)

    def test_a_host_that_cannot_sweep_refuses_only_the_ops_that_run_commands(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without /proc and pidfds a command could outlive its child: ``reference_flirt``
        runs one and is refused, naming the sweep; ``rename_identifier`` runs none and answers."""
        from rebrew.ops import supervise

        cannot = "it runs commands, and this host cannot find and stop a call's processes"
        without_sweep = dataclasses.replace(supervise.capabilities(), sweep=cannot)
        monkeypatch.setattr(supervise, "capabilities", lambda: without_sweep)
        config, project = world
        assert config.filestore is not None
        digest, key = _store(config.filestore, b"---\n")
        request = {
            "project_dir": str(project),
            "sha256": SHA256,
            "format": "pat",
            "signatures": {"sha256": digest, "file": key},
            "min_size": 0,
        }
        refusal = _refusal(config, "rebrew.reference_flirt", json.dumps(request).encode())
        assert (refusal["status"], refusal["error"]) == (501, "supervision-unavailable")
        assert refusal["detail"].endswith(f"this host: {cannot}")
        status, reply = dispatch(config, "rebrew.rename_identifier", RENAME_BODY)
        assert status == 200 and "int g(void)" in json.loads(reply)["source"], reply

    def test_the_analysis_report_follows_its_published_shape(
        self, fresh_analysis: tuple[Path, dict[str, Any]]
    ) -> None:
        """The backend parses ``.relumea/analysis-report.json`` from the capture, so
        its path and shape are rebrew's contract, published beside the ops.
        They lived only in code on both sides."""
        capture = fresh_analysis[1]["analysis_capture"]
        documents = _CONTRACT["documents"]
        assert list(documents) == [capture["report_path"]]
        entry = next(e for e in capture["entries"] if e["path"] == capture["report_path"])
        report = json.loads(base64.b64decode(entry["data"]))
        _validate(documents[capture["report_path"]], report)
        assert [(f["va"], f["size"]) for f in report["functions"]] == [
            (0x401000, 11),
            (0x401010, 10),
        ]
        # A report the schema refuses is caught by the same validator.
        with pytest.raises(AssertionError):
            _validate(documents[capture["report_path"]], {**report, "extra": 1})

    @pytest.mark.parametrize(
        "op",
        [
            "rebrew.coverage_export",
            "rebrew.source_variants",
            "rebrew.decompme_export",
            "rebrew.source_rename",
            "rebrew.source_split",
            "rebrew.source_merge",
        ],
    )
    def test_ops_without_a_caller_are_not_served(self, op: str) -> None:
        """No backend code, client or engine calls these, yet they wrote
        project files, the workspace or a decomp.me scratch against a live project.
        ``rebrew.retained_source_operation`` does the source work on snapshots."""
        assert op not in _CONTRACT["ops"]
        refusal = _refusal(WorkerConfig(), op, b"{}")
        assert (refusal["status"], refusal["error"]) == (404, "unknown-op")

    def test_import_project_reads_portable_coverage_documents(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        from rebrew.coverage.toml import write_coverage_toml

        config, project = world
        assert config.workspace is not None
        out = config.workspace / "exports" / "cov"
        assert write_coverage_toml(project, out, target="mini", json_output=True) == [
            out / "coverage-mini.toml"
        ]
        imported = _call(
            config, "rebrew.import-project", {"project_dir": str(project), "snapshots": str(out)}
        )
        assert len(imported["targets"][0]["functions"]) == 2

    def test_coverage_report(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        reply = _call(config, "rebrew.coverage_report", {"project_dir": str(project)})
        assert reply["report"]["version"] == 2
        assert (reply["summary"]["total_functions"], reply["summary"]["matched_functions"]) == (
            2,
            0,
        )
        assert "out" not in reply["summary"]

    def test_data_list_refuses_coverage_input_like_the_other_coverage_ops(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        """``data_list`` takes the same coverage fields as ``report``.

        A coverage input without the retained snapshot is a 400, and one
        without its verification records is a 409, the same two answers the
        other coverage ops give.  Answering 200 would list a target under an
        input those ops refuse.
        """
        config, project = world
        bare = {"project_dir": str(project), "coverage_input": {}}
        assert _refusal(config, "rebrew.data_list", json.dumps(bare).encode())["status"] == 400
        # A file is present, so this is a retained snapshot rather than the
        # no-snapshot case above; what it lacks is the verification records.
        unverified = {
            "project_dir": str(project),
            "files": [{"path": "src/a.c", "digest": "a" * 64, "size": 1}],
            "coverage_input": {"version": 1},
        }
        refusal = _refusal(config, "rebrew.data_list", json.dumps(unverified).encode())
        assert (refusal["status"], refusal["error"]) == (409, "coverage-input-unverified")

    @pytest.mark.parametrize("op", ["rebrew.report", "rebrew.coverage_report", "rebrew.data_list"])
    def test_a_partial_coverage_input_is_an_invalid_request(
        self, world: tuple[WorkerConfig, Path], op: str
    ) -> None:
        """The schema requires all eight fields; the missing ones were defaulted and
        the request was refused later as 409 coverage-input-unverified."""
        config, project = world
        request = {
            "binary_id": 1,
            "project_dir": str(project),
            "output_dir": "reports/generated/" + "b" * 32,
            "files": [{"path": "src/a.c", "digest": "a" * 64, "size": 1}],
            "rebrew_target": "mini",
            "coverage_input": {"version": 1},
            "coverage_input_digest": "c" * 64,
            "verification_records": [],
        }
        if op != "rebrew.report":
            del request["binary_id"], request["output_dir"]
        refusal = _refusal(config, op, json.dumps(request).encode())
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request")
        assert refusal["detail"] == "request.coverage_input is missing source_revision"

    def test_data_list_carries_a_bound_global_module_and_declaration(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        """A global bound to a data row keeps the module and declaration the CLI prints."""
        from rebrew.config import load_config, target_module
        from rebrew.metadata.data import set_data_fields_batch

        config, project = world
        cfg = load_config(project)
        source = cfg.reversed_dir / "g_counter.c"
        source.write_text("int g_counter = 1;\n")
        set_data_fields_batch(
            project,
            [
                {
                    "module": target_module(cfg),
                    "va": 0x403000,
                    "fields": {
                        "name": "g_counter",
                        "size": 4,
                        "file": source.relative_to(project).as_posix(),
                    },
                }
            ],
        )
        listing = _call(config, "rebrew.data_list", {"project_dir": str(project)})
        bound = listing["globals"]["g_counter"]
        assert bound["module"] == target_module(cfg)
        assert bound["declaration"] == "int g_counter = 1;"

    def test_data_list_and_set(self, world: tuple[WorkerConfig, Path]) -> None:
        config, project = world
        listing = _call(config, "rebrew.data_list", {"project_dir": str(project)})
        assert listing["sections"][".text"]["va"] == "0x00401000"
        assert listing["unread"] == []
        request = {"project_dir": str(project), "va": 0x401050, "note": "seen", "dry_run": True}
        reply = _call(config, "rebrew.data_set", request)
        assert (reply["dry_run"], reply["changed"], reply["set"][0]["note"]) == (True, 1, "seen")
        empty = {"project_dir": str(project), "va": 0x401050}
        assert _refusal(config, "rebrew.data_set", json.dumps(empty).encode())["detail"] == (
            "data_set needs at least one field to set"
        )

    @pytest.mark.parametrize(
        ("field", "value", "message"),
        [
            ("storage_kind", "bogus", "invalid storage_kind 'bogus'"),
            ("name", "not an identifier", "--name wants a C identifier"),
        ],
    )
    def test_data_set_value_the_command_rejects_is_an_invalid_request(
        self, world: tuple[WorkerConfig, Path], field: str, value: str, message: str
    ) -> None:
        """The command's usage refusal answered 500 engine-error, its kind dropped."""
        config, project = world
        request = {"project_dir": str(project), "va": 0x401050, field: value, "dry_run": True}
        refusal = _refusal(config, "rebrew.data_set", json.dumps(request).encode())
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request")
        assert message in refusal["detail"]

    def test_source_rename_collision_is_an_invalid_request(
        self, world: tuple[WorkerConfig, Path]
    ) -> None:
        from rebrew.ops import OpsError, run_rebrew

        _, project = world
        with pytest.raises(OpsError) as refused:
            run_rebrew(
                ["source", "rename", "--json", "--dry-run", "fcn_00401000", "fcn_00401010"],
                project,
                WAIT_SECONDS,
            )
        assert (refused.value.status, refused.value.code) == (400, "invalid-request")
        assert "already used" in str(refused.value)

    @pytest.mark.parametrize("source", ["../escape.c", "/etc/passwd", "src/mini/missing.c"])
    def test_source_paths_stay_in_the_project(
        self, world: tuple[WorkerConfig, Path], source: str
    ) -> None:
        config, project = world
        body = json.dumps({"project_dir": str(project), "source": source}).encode()
        assert _refusal(config, "rebrew.verify_function", body)["status"] == 400

    @pytest.mark.parametrize(
        ("op", "extra"),
        [
            ("rebrew.verify_function", {"source": "src/mini/uses_header.c"}),
            ("rebrew.verify_target", {}),
            ("rebrew.build", {}),
        ],
    )
    def test_remote_compile_refuses_headers_a_service_cannot_take(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        op: str,
        extra: dict[str, str],
    ) -> None:
        """A recompile older than include bundles is refused before anything compiles."""
        config, project = _project_copy(world, op.removeprefix("rebrew."))
        _with_project_header(project)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.test")
        posted = serve_recompile(monkeypatch, features=None)
        body = json.dumps({"project_dir": str(project), **extra}).encode()
        refusal = _refusal(config, op, body)
        assert (refusal["error"], refusal["status"]) == ("remote-compile-headers", 422)
        assert refusal["detail"].startswith(
            "src/mini/uses_header.c includes the project header src/mini/local.h"
        )
        assert (
            "The recompile service at http://recompile.test does not accept include bundles"
            in (refusal["detail"])
        )
        assert "compile with a local backend" in refusal["detail"]
        assert str(project) not in refusal["detail"]
        if op in {"rebrew.verify_target", "rebrew.build"}:
            assert "1 of " in refusal["detail"], "a whole-target refusal says how many sources"
        assert posted == []

    @pytest.mark.parametrize(
        ("op", "extra"),
        [
            ("rebrew.verify_function", {"source": "src/mini/computed.c"}),
            ("rebrew.verify_target", {}),
            ("rebrew.build", {}),
        ],
    )
    def test_remote_compile_refuses_headers_that_cannot_ship(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        op: str,
        extra: dict[str, str],
    ) -> None:
        config, project = _project_copy(world, "unshippable_" + op.removeprefix("rebrew."))
        (project / "src" / "mini" / "computed.c").write_text(
            "#define HEADER <local.h>\n#include HEADER\nint computed(void) { return 1; }\n"
        )
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.test")
        posted = serve_recompile(monkeypatch, features=["include-bundles"])
        body = json.dumps({"project_dir": str(project), **extra}).encode()
        refusal = _refusal(config, op, body)
        assert (refusal["error"], refusal["status"]) == ("remote-compile-headers", 422)
        assert refusal["detail"].startswith("src/mini/computed.c computes an #include")
        assert posted == []

    def test_remote_compile_ships_project_headers(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A source that reads a project header compiles remotely with its bundle."""
        config, project = _project_copy(world, "verify_function_bundle")
        bound = min((project / "src" / "mini").glob("*.c"))
        bound.write_text('#include "local.h"\n' + bound.read_text())
        (project / "src" / "mini" / "local.h").write_text("#define ONE 1\n")
        source = bound.relative_to(project).as_posix()
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.test")
        posted = serve_recompile(monkeypatch, features=["include-bundles"])
        body = json.dumps({"project_dir": str(project), "source": source, "no_promote": True})
        _status, reply = dispatch(config, "rebrew.verify_function", body.encode())
        # The stand-in rejects every compile; the op reaches it, it is not refused.
        assert json.loads(reply).get("error") != "remote-compile-headers", reply
        (sent,) = posted
        assert sent["source_dir"] == "src/mini"
        assert sent["includes"] == [{"path": "src/mini/local.h", "content": "#define ONE 1\n"}]

    def test_a_toolchain_rejection_is_a_verdictless_422(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The compiler said no to the source: the caller's input, with its diagnostics."""
        config, project = _project_copy(world, "verify_function_rejected")
        source = min((project / "src" / "mini").glob("*.c")).relative_to(project).as_posix()
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.test")
        serve_recompile(monkeypatch, features=["include-bundles"])
        body = json.dumps({"project_dir": str(project), "source": source, "no_promote": True})
        refusal = _refusal(config, "rebrew.verify_function", body.encode())
        assert (refusal["status"], refusal["error"]) == (422, "toolchain-rejected"), refusal
        assert "error C2065" in refusal["detail"]
        # The rejection is a verdict recompile bills: the in-process compile counted it.
        assert refusal["remote_compile"]["count"] == 1

    @pytest.mark.parametrize("status", [125, 126, 127, 137])
    def test_a_runtime_that_ran_no_compiler_answers_not_run(
        self,
        world: tuple[WorkerConfig, Path],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        status: int,
    ) -> None:
        """Exit 125 to 127 and 137 come from the runtime or a kill: no verdict, nothing written.

        The runtime's own line can name hosts and paths: it reaches the worker log, not the reply.
        """
        from fake_runtime import DAEMON_LINE, DIAGNOSTIC, install_fake_runtime

        from rebrew.config import load_config
        from rebrew.metadata.functions import load_metadata

        config, project = _project_copy(world, f"verify_function_runtime_{status}")
        source = min((project / "src" / "mini").glob("*.c")).relative_to(project).as_posix()
        metadata_dir = load_config(project).metadata_dir
        before = load_metadata(metadata_dir)
        install_fake_runtime(monkeypatch, tmp_path / "bin", status)
        body = json.dumps({"project_dir": str(project), "source": source}).encode()
        code, raw = dispatch(config, "rebrew.verify_function", body)
        reply = json.loads(raw)
        assert (code, reply["status"], reply["not_run_reason"]) == (
            200,
            "NOT_RUN",
            "toolchain_not_run",
        ), reply
        assert reply["error"]["kind"] == "invocation"
        assert reply["error"]["retryable"] is (status in (125, 137))
        assert "message" not in reply and "message" not in reply["error"]
        assert DAEMON_LINE not in raw.decode() and "C2065" not in raw.decode()
        assert DIAGNOSTIC.split(":")[0] not in raw.decode()
        assert load_metadata(metadata_dir) == before

    def test_a_target_verification_counts_a_runtime_that_ran_nothing_as_not_run(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No row of a compile that did not run reads COMPILE_ERROR or counts as one."""
        from fake_runtime import DAEMON_LINE, install_fake_runtime

        config, project = _project_copy(world, "verify_target_runtime")
        install_fake_runtime(monkeypatch, tmp_path / "bin", 125)
        body = json.dumps({"project_dir": str(project), "no_promote": True}).encode()
        code, raw = dispatch(config, "rebrew.verify_target", body)
        report = json.loads(raw)
        assert code == 200, report
        rows = report["results"]
        assert rows and {(row["status"], row.get("not_run_reason")) for row in rows} == {
            ("NOT_RUN", "toolchain_not_run")
        }, rows
        assert report["summary"]["compile_error"] == 0
        assert report["summary"]["not_run"] == len(rows)
        assert DAEMON_LINE not in raw.decode()

    def test_a_local_compiler_that_rejects_the_source_is_still_a_rejection(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from fake_runtime import install_fake_runtime

        config, project = _project_copy(world, "verify_function_local_rejected")
        source = min((project / "src" / "mini").glob("*.c")).relative_to(project).as_posix()
        install_fake_runtime(monkeypatch, tmp_path / "bin", 1)
        body = json.dumps({"project_dir": str(project), "source": source}).encode()
        refusal = _refusal(config, "rebrew.verify_function", body)
        assert (refusal["status"], refusal["error"]) == (422, "toolchain-rejected"), refusal
        assert "error C2065" in refusal["detail"]

    def test_a_toolchain_rejection_has_one_prefix_and_keeps_its_lines(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """It read "COMPILE ERROR: COMPILE_ERROR: ..." with the diagnostics run into one line."""
        config, project = _project_copy(world, "verify_function_two_errors")
        source = min((project / "src" / "mini").glob("*.c")).relative_to(project).as_posix()
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.test")
        diagnostics = [
            "fcn.c(3) : error C2065: 'nope' : undeclared identifier",
            "fcn.c(4) : error C2143: syntax error : missing ';' before '}'",
        ]
        serve_recompile(monkeypatch, features=["include-bundles"], log="\n".join(diagnostics))
        body = json.dumps({"project_dir": str(project), "source": source, "no_promote": True})
        refusal = _refusal(config, "rebrew.verify_function", body.encode())
        assert (refusal["status"], refusal["error"]) == (422, "toolchain-rejected"), refusal
        assert refusal["detail"].splitlines() == [
            f"COMPILE_ERROR: {diagnostics[0]}",
            diagnostics[1],
        ]

    def test_a_child_command_rejection_keeps_its_lines_without_host_paths(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A retained compile runs ``rebrew test`` as a child; its JSON error crosses intact."""
        config, project = world
        child = tmp_path / "rejecting-python"
        child.write_text(
            "#!/bin/sh\n"
            'printf \'{"error":{"kind":"toolchain_rejected","message":"COMPILE_ERROR: '
            '%s/src/a.c(1) : error C2065\\\\nsrc/a.c(2) : error C2143"}}\\n\' "$PWD" >&2\n'
            "exit 2\n"
        )
        child.chmod(0o755)
        monkeypatch.setattr(sys, "executable", str(child))
        body = json.dumps({"project_dir": str(project)}).encode()
        refusal = _refusal(config, "rebrew.data_list", body)
        assert (refusal["status"], refusal["error"]) == (422, "toolchain-rejected"), refusal
        assert refusal["detail"].splitlines() == [
            "COMPILE_ERROR: src/a.c(1) : error C2065",
            "src/a.c(2) : error C2143",
        ]

    def test_a_service_that_cannot_compile_answers_a_not_run_report(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The compile never ran: a report with no verdict, not a 500 the backend stores as one."""
        config, project = _project_copy(world, "verify_function_unavailable")
        source = min((project / "src" / "mini").glob("*.c")).relative_to(project).as_posix()
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.test")
        monkeypatch.setattr("rebrew.compiler.recompile_client.time.sleep", lambda _s: None)
        serve_recompile(monkeypatch, features=["include-bundles"], error_code="runner_unavailable")
        body = json.dumps({"project_dir": str(project), "source": source, "no_promote": True})
        status, raw = dispatch(config, "rebrew.verify_function", body.encode())
        reply = json.loads(raw)
        assert status == 200, reply
        assert reply["status"] == "NOT_RUN"
        # The reason is a closed set; the compile client's message stays out of the reply.
        assert reply["not_run_reason"] == "service" and "message" not in reply
        assert reply["error"]["error_code"] == "runner_unavailable"
        assert "message" not in reply["error"]

    def test_not_run_reason_covers_every_recompile_kind(self) -> None:
        """A new ``RecompileErrorKind`` must not make a valid NOT_RUN verdict unpublishable."""
        from typing import Literal, get_args, get_origin

        from rebrew.compiler.recompile_client import RecompileErrorKind
        from rebrew.coverage.site_data import SiteDataKind as ReportSiteDataKind
        from rebrew.ops.core import not_run_reason
        from rebrew.ops.replies import NotRunReason, SiteDataKind

        known: set[str] = set()
        for arg in get_args(NotRunReason):
            known.update(get_args(arg) if get_origin(arg) is Literal else (arg,))
        assert set(get_args(RecompileErrorKind)) <= known
        assert SiteDataKind is ReportSiteDataKind
        for kind in get_args(RecompileErrorKind):
            verdict: dict[str, object] = {
                "status": "NOT_RUN",
                "error": {"type": "RecompileError", "kind": kind},
            }
            not_run_reason(verdict)
            assert verdict["not_run_reason"] == kind


# ---------------------------------------------------------------------------
# Transports, end to end through the installed command
# ---------------------------------------------------------------------------


def _rebrew(*args: str) -> list[str]:
    return [sys.executable, "-m", "rebrew.app.main", *args]


def test_run_rebrew_passes_environment_only_to_the_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retained uploads can pin ledger variables without racing the worker env."""
    from rebrew import ops

    captured: dict[str, Any] = {}

    def child(
        arguments: list[str],
        project: Path,
        timeout: int,
        *,
        outcome_exit: bool,
        skipped_file: Path,
        environment: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        captured.update(
            arguments=arguments,
            project=project,
            timeout=timeout,
            outcome_exit=outcome_exit,
            skipped_file=skipped_file,
            environment=environment,
        )
        return {}

    monkeypatch.setattr(ops, "run_rebrew_child", child)
    environment = {"REBREW_TEST_CHILD_ONLY": "yes"}
    assert ops.run_rebrew(["schema"], tmp_path, 5, environment=environment) == {}
    assert captured["environment"] == environment
    assert "REBREW_TEST_CHILD_ONLY" not in os.environ


class TestExecTransport:
    def _exec(self, argv: list[str], op: str, request: dict[str, Any]) -> tuple[int, Any]:
        """Run the worker the way the backend's exec transport does: argv, then the op."""
        _validate(_op_schema(op, "request"), request)
        done = subprocess.run(
            [*argv, op],
            input=json.dumps(request).encode(),
            capture_output=True,
            timeout=WAIT_SECONDS,
            check=False,
        )
        return done.returncode, json.loads(done.stdout)

    def test_disassemble_an_analysed_project(self, world: tuple[WorkerConfig, Path]) -> None:
        """One op over a real worker process. A real ``analyse`` with its intake children is
        ``test_analysis_capture_inventory.test_installed_http_worker_captures_inventory``."""
        config, project = world
        argv = _rebrew(
            "ops",
            "call",
            "--filestore",
            str(config.filestore),
            "--workspace",
            str(config.workspace),
        )
        request = {"project_dir": str(project), "va": ENTRY_VA, "size": 1, "format": "asm"}
        code, reply = self._exec(argv, "rebrew.disassemble", request)
        assert (code, reply["text"]) == (0, "push ebp\n")
        _validate(_op_schema("rebrew.disassemble", "response"), reply)

    @pytest.mark.parametrize("held_start", [False, True], ids=["running", "starting"])
    def test_sigterm_stops_the_child_command_and_removes_the_snapshot(
        self, fresh_analysis: tuple[Path, dict[str, Any]], tmp_path: Path, held_start: bool
    ) -> None:
        """The backend cancels an exec call with SIGTERM to the worker's process group.

        The child command runs in its own session, outside that group, and the
        worker died without stopping it: it kept running and the retained
        snapshot under ``.scratch`` stayed on disk. ``starting`` holds the worker
        inside ``Popen``, after the child started, until the SIGTERM has arrived:
        the exit raised there used to leave the child running.
        """
        config, request, _analysed, _envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        assert config.filestore is not None and config.workspace is not None
        pid_file = tmp_path / "child.pid"
        sent_file = tmp_path / "sigterm.sent"
        launcher = tmp_path / "launch.py"
        # The worker's own interpreter, with the sleeping stand-in as the
        # sys.executable its child commands start.
        launcher.write_text(
            "import os\nimport runpy\nimport subprocess\nimport sys\nimport time\n\n"
            "sys.executable = sys.argv[1]\n"
            'sys.argv = ["rebrew", *sys.argv[2:]]\n'
            f"hold_until = os.environ.get({_HOLD_UNTIL_ENV!r})\n"
            "if hold_until:\n\n"
            "    class HeldPopen(subprocess.Popen):\n"
            "        def __init__(self, args, *rest, **kwargs):\n"
            "            super().__init__(args, *rest, **kwargs)\n"
            "            if args[0] == sys.executable:\n"
            f"                deadline = time.monotonic() + {WAIT_SECONDS}\n"
            "                while not os.path.exists(hold_until) and time.monotonic() < deadline:\n"
            "                    time.sleep(0.005)\n\n"
            "    subprocess.Popen = HeldPopen\n"
            'runpy.run_module("rebrew.app.main", run_name="__main__")\n'
        )
        argv = [
            sys.executable,
            str(launcher),
            str(_sleeping_python(tmp_path)),
            "ops",
            "call",
            "--filestore",
            str(config.filestore),
            "--workspace",
            str(config.workspace),
            "rebrew.data_list",
        ]
        with (tmp_path / "worker.log").open("wb") as log:
            worker = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=log,
                env={
                    **os.environ,
                    _CHILD_PID_ENV: str(pid_file),
                    **({_HOLD_UNTIL_ENV: str(sent_file)} if held_start else {}),
                },
                start_new_session=True,
            )
        assert worker.stdin is not None
        worker.stdin.write(json.dumps(request).encode())
        worker.stdin.close()
        child = _child_pid(pid_file)
        try:
            os.killpg(worker.pid, signal.SIGTERM)
            sent_file.touch()
            assert worker.wait(timeout=WAIT_SECONDS) == 128 + signal.SIGTERM
            assert _stopped(child, _STOP_SECONDS)
            assert not list((config.workspace / ".scratch").glob("retained-target-*"))
        finally:
            _kill_leftover(child)
            if worker.poll() is None:
                worker.kill()
                worker.wait(timeout=WAIT_SECONDS)

    def test_refusal_exits_2_with_the_error_on_stdout(self, tmp_path: Path) -> None:
        request = {"project_dir": str(tmp_path), "va": 0, "size": 1, "format": "asm"}
        code, reply = self._exec(_rebrew("ops", "call"), "rebrew.disassemble", request)
        assert code == 2
        assert reply == {
            "error": "invalid-request",
            "detail": "project_dir is not a rebrew project (no rebrew-project.toml)",
            "status": 400,
        }


_SERVING_RE = re.compile(r"serving rebrew ops on http://127\.0\.0\.1:(\d+)")


def _start_ops_serve(
    argv: list[str],
    *,
    env: dict[str, str],
    extra_args: tuple[str, ...] = (),
    timeout: float = WAIT_SECONDS,
) -> tuple[subprocess.Popen[str], int]:
    """Start ``ops serve --port 0`` and return ``(process, bound_port)``.

    Binding port 0 lets the kernel assign a free port atomically at bind
    time; the child announces it on stderr (``console`` is stderr-backed).
    A probe-close-rebind helper races parallel xdist workers and other
    processes for the same port between close and bind.
    """
    process = subprocess.Popen(
        [*argv, "serve", "--port", "0", *extra_args],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stderr is not None
    deadline = time.monotonic() + timeout
    port: int | None = None
    # Lines consumed while waiting for the port announcement (startup
    # warnings precede the bind). Retained on the process so callers that
    # later drain stderr via ``communicate`` still see them.
    consumed: list[str] = []
    try:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail(f"ops serve exited early with {process.returncode}")
            # Bounded wait: a silent-but-alive child must not park the
            # deadline check inside readline past *timeout*.
            ready, _, _ = select.select(
                [process.stderr], [], [], min(0.5, deadline - time.monotonic())
            )
            if not ready:
                continue
            line = process.stderr.readline()
            if not line:
                time.sleep(0.02)
                continue
            consumed.append(line)
            match = _SERVING_RE.search(line)
            if match:
                port = int(match.group(1))
                break
    finally:
        if port is None:
            process.terminate()
            process.wait(timeout=timeout)
    assert port is not None, "ops serve did not announce a port"
    process.stderr_prefix = "".join(consumed)  # ty: ignore[missing-attribute]
    return process, port


#: Environment variable naming the file the sleeping child writes its pid to.
_CHILD_PID_ENV = "REBREW_TEST_CHILD_PID"

#: Environment variable naming the file the test creates once its SIGTERM is sent.
_HOLD_UNTIL_ENV = "REBREW_TEST_HOLD_UNTIL"


def _sleeping_python(directory: Path) -> Path:
    """A stand-in for the interpreter a child command runs under: it records its pid and sleeps.

    ``run_rebrew`` starts ``sys.executable -P -m rebrew.app.main ...``; with this
    as ``sys.executable`` the child never finishes on its own.
    """
    script = directory / "sleeping-python"
    script.write_text(f'#!/bin/sh\necho $$ > "${_CHILD_PID_ENV}"\nexec sleep {WAIT_SECONDS}\n')
    script.chmod(0o755)
    return script


def _child_pid(path: Path) -> int:
    deadline = time.monotonic() + WAIT_SECONDS
    while True:
        try:
            text = path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            text = ""
        if text:
            return int(text)
        assert time.monotonic() < deadline, "the child command never started"
        time.sleep(0.005)


def _deadline_once_the_child_runs(monkeypatch: pytest.MonkeyPatch, pid_file: Path) -> None:
    """Hold the op's deadline until its child writes *pid_file*, then expire it immediately.

    A 1 s deadline could otherwise pass before the op spawned the child (a loaded
    host stages the snapshot slowly): the call answered 504 with no child to stop,
    and the test waited for a pid that never came. Once the child is running,
    expiring the deadline immediately exercises the same 504 + kill path without
    sleeping a full second per test. A caller's own cancellation is not held.
    """
    import rebrew.ops as ops

    real_check = ops.Cancellation.check

    def check(self: Any) -> None:
        if self._refusal is not None:
            real_check(self)
            return
        try:
            started = bool(pid_file.read_text(encoding="utf-8").strip())
        except FileNotFoundError:
            started = False
        if started:
            if self._deadline is not None:
                self._deadline = (0.0, self._deadline[1])
            real_check(self)

    monkeypatch.setattr(ops.Cancellation, "check", check)


def _stopped(pid: int, within: float) -> bool:
    """Whether process *pid* is gone (killed and reaped) within *within* seconds."""
    deadline = time.monotonic() + within
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)


def _kill_leftover(pid: int) -> None:
    """Stop a child an unfixed worker left running, by its exact pid."""
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)


#: Seconds a cancelled call may take to stop its child command.
_STOP_SECONDS = 20

_VERIFY_BODY = b'{"project_dir":".","source":"src/add.c"}'


def _running(pid: int) -> bool:
    """Whether process *pid* exists and has not exited (a zombie has)."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()[0]
    except FileNotFoundError:
        return False
    return state not in {"Z", "X"}


def _compile_begun_then_killed(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A compiling op's child that ends one recompile call with a verdict, begins another and
    is killed (as by the kernel's SIGKILL) before that one ends."""
    from rebrew.compiler.compile import current_remote_compiles

    remote = current_remote_compiles()
    if remote is not None:
        remote.record(remote.begin(), outcome="verdict", wait_ms=13)
        remote.begin()
    os.kill(os.getpid(), signal.SIGKILL)
    raise AssertionError("SIGKILL ends the process")


def _compiling_python(directory: Path) -> Path:
    """A stand-in interpreter for a child command with a recompile call in flight: it notes the
    ledger it was handed, begins a call there, records its pid and never ends the call."""
    script = directory / "compiling-python"
    script.write_text(
        "#!/bin/sh\n"
        f'echo "$REBREW_REMOTE_COMPILES" > "${_CHILD_PID_ENV}.ledger"\n'
        'if [ -n "$REBREW_REMOTE_COMPILES" ]; then\n'
        "  printf '+ 00112233445566ff\\n' >> \"$REBREW_REMOTE_COMPILES\"\n"
        "fi\n"
        f'echo $$ > "${_CHILD_PID_ENV}"\n'
        f"exec sleep {WAIT_SECONDS}\n"
    )
    script.chmod(0o755)
    return script


def _killed_while_its_command_compiles(config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A compiling op's child killed while the command it started has a recompile call in
    flight (see :func:`_compiling_python`)."""
    from rebrew.ops.core import run_rebrew

    assert config.workspace is not None
    pid_file = config.workspace / "compiling.pid"
    arguments = (["status", "--json"], config.workspace, WAIT_SECONDS)
    # The thread runs in this context, so the command gets the call's ledger as the op's own would.
    # The fake interpreter is set only to spawn the child; the SIGKILL below
    # ends this (supervisor-forked) process, so no restore runs on this path.
    with _fake_child_interpreter(config.workspace / "compiling-python", pid_file):
        threading.Thread(
            target=contextvars.copy_context().run, args=(run_rebrew, *arguments), daemon=True
        ).start()
        _child_pid(pid_file)
        os.kill(os.getpid(), signal.SIGKILL)
    raise AssertionError("SIGKILL ends the process")


def _held_python(directory: Path) -> Path:
    """A stand-in interpreter for a child command that records its pid, waits for a line on
    its FIFO and prints a JSON object."""
    script = directory / "held-python"
    script.write_text(
        "#!/bin/sh\n"
        f'echo $$ > "${_CHILD_PID_ENV}"\n'
        f'read _line < "${_CHILD_PID_ENV}.fifo"\n'
        "echo '{\"held\": true}'\n"
    )
    script.chmod(0o755)
    return script


def _runs_a_held_command(config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A supervised child whose command finishes once the test releases it (see :func:`_held_python`)."""
    from rebrew.ops.core import run_rebrew

    assert config.workspace is not None
    with _fake_child_interpreter(config.workspace / "held-python", config.workspace / "held.pid"):
        return {
            "source": json.dumps(run_rebrew(["status", "--json"], config.workspace, WAIT_SECONDS))
        }


#: The variables that hand recompile's address and credential to a compile, and the
#: in-cluster host that credential may reach over plain HTTP.
_RECOMPILE_CREDENTIALS = (
    "REBREW_RECOMPILE_API_KEY",
    "REBREW_RECOMPILE_URL",
    "REBREW_RECOMPILE_INSECURE_CLUSTER_HOST",
)


def _reports_progress(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A compiling op's child that reports two progress counts, as a command's relay does."""
    from rebrew.ops.core import PROGRESS_VAR

    sink = PROGRESS_VAR.get()
    assert sink is not None, "the child got no progress sink"
    sink(1, 3)
    sink(3, 3)
    return {"spliced": 3}


def _credentials_view(config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A compiling op's child that writes which recompile variables it holds and answers EXACT."""
    assert config.workspace is not None
    held = {name: os.environ.get(name) for name in _RECOMPILE_CREDENTIALS}
    (config.workspace / "credentials.json").write_text(json.dumps(held))
    return _EXACT_VERIFY


#: An in-cluster recompile host; :func:`_compiles_on_the_cluster_host` resolves it to loopback.
_CLUSTER_HOST = "recompile.recompile.svc.cluster.local"


def _compiles_on_the_cluster_host(config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
    """A compiling op's child that compiles once on ``REBREW_RECOMPILE_URL`` with the
    recompile client, :data:`_CLUSTER_HOST` resolving to 127.0.0.1, writes the refusal
    it got (or null) and answers EXACT."""
    from unittest import mock

    from rebrew.compiler.recompile_client import RecompileError, compile_source

    assert config.workspace is not None
    real_getaddrinfo = socket.getaddrinfo

    def loopback(host: Any, *args: Any, **kwargs: Any) -> Any:
        return real_getaddrinfo("127.0.0.1" if host == _CLUSTER_HOST else host, *args, **kwargs)

    url = os.environ["REBREW_RECOMPILE_URL"]
    try:
        with mock.patch.object(socket, "getaddrinfo", loopback):
            compile_source(url, "msvc-5.0", "int f;", [], timeout=10)
        refusal = None
    except RecompileError as exc:
        refusal = str(exc)
    (config.workspace / "compile.json").write_text(json.dumps(refusal))
    return _EXACT_VERIFY


@pytest.mark.supervised
class TestSupervisedCompiles:
    """A compiling op answers from a supervised child, and its billing survives the child's end."""

    def _worker(self, tmp_path: Path) -> WorkerConfig:
        config = WorkerConfig(tmp_path / "files", tmp_path / "workspace")
        assert config.workspace is not None and config.filestore is not None
        config.workspace.mkdir()
        config.filestore.mkdir()
        return config

    def test_every_compiling_op_answers_from_a_supervised_child(self) -> None:
        # Every compiling op must carry the shared compile ceilings: losing
        # one (ceilings=None or a stray value) would run its compiles in
        # process, unbilled and unbounded, while its replies still claim
        # remote totals.  Pin the exact object, not just non-None.
        from rebrew.ops.supervise import COMPILE_CEILINGS

        assert (
            frozenset(
                {
                    "rebrew.apply_candidate",
                    "rebrew.build",
                    "rebrew.flag_search",
                    "rebrew.retained_source_operation",
                    "rebrew.verify_function",
                    "rebrew.verify_target",
                }
            )
            == COMPILING_OPS
        )
        for name in sorted(COMPILING_OPS):
            assert OPS[name].ceilings is COMPILE_CEILINGS, name
            assert OPS[name].commands == "one", name

    def test_a_call_in_flight_when_the_child_is_killed_is_unsettled(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        name = "rebrew.verify_function"
        op = OPS[name]
        monkeypatch.setitem(OPS, name, dataclasses.replace(op, run=_compile_begun_then_killed))
        refusal = _refusal(self._worker(tmp_path), name, _VERIFY_BODY)
        assert (refusal["status"], refusal["error"]) == (422, "resource-limit"), refusal
        # The call that ended keeps its verdict; the one in flight may have been billed.
        assert refusal["remote_compile"] == {
            "count": 1,
            "billed_undelivered": 0,
            "unsettled": 1,
            "wait_ms": 13,
        }

    def test_a_killed_childs_command_is_stopped_and_its_ledger_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import RemoteCompiles

        config = self._worker(tmp_path)
        assert config.workspace is not None
        _compiling_python(config.workspace)
        name = "rebrew.verify_function"
        op = OPS[name]
        monkeypatch.setitem(
            OPS,
            name,
            dataclasses.replace(op, run=_killed_while_its_command_compiles),
        )
        refusal = _refusal(config, name, _VERIFY_BODY)
        pid = _child_pid(config.workspace / "compiling.pid")
        try:
            assert (refusal["status"], refusal["error"]) == (422, "resource-limit"), refusal
            assert not _running(pid), "the killed child's command outlived the reply"
            assert refusal["remote_compile"] == {
                "count": 0,
                "billed_undelivered": 0,
                "unsettled": 1,
                "wait_ms": 0,
            }
            ledger = (config.workspace / "compiling.pid.ledger").read_text().strip()
            assert ledger, "the command was not handed the call's ledger"
            # Read for the reply, the ledger takes no line a late writer would add.
            with pytest.raises(FileNotFoundError):
                RemoteCompiles(Path(ledger)).begin()
        finally:
            _kill_leftover(pid)

    def test_a_killed_call_stops_no_process_of_another_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config, request, _inventory = _tail_call_project(tmp_path)
        assert config.workspace is not None
        _compiling_python(config.workspace)
        _held_python(config.workspace)
        os.mkfifo(config.workspace / "held.pid.fifo")
        skeleton = OPS["rebrew.skeleton"]
        monkeypatch.setitem(
            OPS, "rebrew.skeleton", dataclasses.replace(skeleton, run=_runs_a_held_command)
        )
        name = "rebrew.verify_function"
        op = OPS[name]
        monkeypatch.setitem(
            OPS,
            name,
            dataclasses.replace(op, run=_killed_while_its_command_compiles),
        )
        body = json.dumps(request).encode()
        with ThreadPoolExecutor(max_workers=1) as pool:
            held = pool.submit(dispatch, config, "rebrew.skeleton", body)
            held_pid = _child_pid(config.workspace / "held.pid")
            killed_pid = 0
            try:
                refusal = _refusal(config, name, _VERIFY_BODY)
                killed_pid = _child_pid(config.workspace / "compiling.pid")
                assert (refusal["status"], refusal["error"]) == (422, "resource-limit")
                assert not _running(killed_pid)
                assert _running(held_pid), "the sweep of one call stopped another call's command"
                (config.workspace / "held.pid.fifo").write_text("go\n")
                status, reply = held.result(timeout=WAIT_SECONDS)
                assert status == 200, reply
                assert json.loads(json.loads(reply)["source"]) == {"held": True}
            finally:
                _kill_leftover(held_pid)
                if killed_pid:
                    _kill_leftover(killed_pid)

    def test_a_supervised_childs_progress_reaches_the_worker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ops.core import PROGRESS_VAR

        name = "rebrew.verify_target"
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], run=_reports_progress))
        counts: list[tuple[int, int]] = []
        token = PROGRESS_VAR.set(lambda done, total: counts.append((done, total)))
        try:
            status, reply = dispatch(
                self._worker(tmp_path), name, b'{"project_dir":".","no_promote":true}'
            )
        finally:
            PROGRESS_VAR.reset(token)
        assert status == 200, reply
        assert counts == [(1, 3), (3, 3)]

    def test_only_a_compiling_child_holds_the_recompile_credential(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config, request, _inventory = _tail_call_project(tmp_path)
        assert config.workspace is not None
        monkeypatch.setenv("REBREW_RECOMPILE_API_KEY", "k" * 32)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://recompile.recompile.svc:8001")
        monkeypatch.setenv("REBREW_RECOMPILE_INSECURE_CLUSTER_HOST", "recompile.recompile.svc")
        skeleton = OPS["rebrew.skeleton"]
        monkeypatch.setitem(
            OPS, "rebrew.skeleton", dataclasses.replace(skeleton, run=_environment_view)
        )
        names = json.loads(_call(config, "rebrew.skeleton", request)["source"])
        assert not set(_RECOMPILE_CREDENTIALS) & set(names)
        name = "rebrew.verify_function"
        op = OPS[name]
        monkeypatch.setitem(OPS, name, dataclasses.replace(op, run=_credentials_view))
        status, reply = dispatch(config, name, _VERIFY_BODY)
        assert status == 200, reply
        held = json.loads((config.workspace / "credentials.json").read_text())
        assert held == {
            "REBREW_RECOMPILE_API_KEY": "k" * 32,
            "REBREW_RECOMPILE_URL": "http://recompile.recompile.svc:8001",
            # Without it the child's compile refuses to send the key over plain HTTP.
            "REBREW_RECOMPILE_INSECURE_CLUSTER_HOST": "recompile.recompile.svc",
        }

    def test_a_compiling_child_sends_the_key_over_http_to_the_cluster_host(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        posts: list[tuple[str, str | None]] = []

        class Recompile(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                posts.append((self.path, self.headers.get("Authorization")))
                body = {"status": "error", "error_code": "toolchain_failure", "log": "error C2065"}
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            @override
            def log_message(self, *_args: Any, **_kwargs: Any) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recompile)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        config = self._worker(tmp_path)
        assert config.workspace is not None
        monkeypatch.setenv("REBREW_RECOMPILE_API_KEY", "k" * 47)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", f"http://{_CLUSTER_HOST}:{server.server_port}")
        monkeypatch.setenv("REBREW_RECOMPILE_INSECURE_CLUSTER_HOST", _CLUSTER_HOST)
        monkeypatch.delenv("REBREW_JOB_COMPILE_SOCKET", raising=False)
        name = "rebrew.verify_function"
        monkeypatch.setitem(
            OPS, name, dataclasses.replace(OPS[name], run=_compiles_on_the_cluster_host)
        )
        try:
            status, reply = dispatch(config, name, _VERIFY_BODY)
        finally:
            server.shutdown()
            thread.join(timeout=WAIT_SECONDS)
            server.server_close()
        assert status == 200, reply
        # The compile got its verdict; nothing refused the key before the POST.
        assert json.loads((config.workspace / "compile.json").read_text()) is None
        assert posts == [("/api/v1/compile", "Bearer " + "k" * 47)]

    def test_a_torn_ledger_line_is_never_dropped_nor_counted_twice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import current_remote_compiles

        def torn(_config: WorkerConfig, _request: Any) -> Mapping[str, Any]:
            remote = current_remote_compiles()
            assert remote is not None
            remote.record(remote.begin(), outcome="verdict", wait_ms=5)
            remote.begin()
            with remote.ledger.open("a", encoding="ascii") as ledger:
                # A full disk cut a call's end line short, then the next call's begin line.
                ledger.write("1 7\n+ 0011\n")
            return _EXACT_VERIFY

        name = "rebrew.verify_function"
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], run=torn, ceilings=None))
        status, reply = dispatch(self._worker(tmp_path), name, _VERIFY_BODY)
        assert status == 200, reply
        assert json.loads(reply)["remote_compile"] == {
            "count": 1,
            "billed_undelivered": 0,
            "unsettled": 2,
            "wait_ms": 5,
        }


class TestHttpCancellation:
    """A call stops when its caller gives up, and its slot serves the next call."""

    @contextlib.contextmanager
    def _serving(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> Generator[tuple[int, Path, bytes]]:
        """A one-slot worker whose child commands sleep; yields (port, pid file, request)."""
        from rebrew.ops import OpsServer

        config, project = world
        pid_file = tmp_path / "child.pid"
        monkeypatch.setattr(sys, "executable", str(_sleeping_python(tmp_path)))
        monkeypatch.setenv(_CHILD_PID_ENV, str(pid_file))
        body = json.dumps({"project_dir": str(project)}).encode()
        with OpsServer(("127.0.0.1", 0), config, TOKEN, 1) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                yield server.server_address[1], pid_file, body
            finally:
                if pid_file.is_file():
                    _kill_leftover(int(pid_file.read_text()))
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)

    @staticmethod
    def _request(port: int, body: bytes, extra: str = "") -> bytes:
        return (
            f"POST /rebrew.data_list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n{extra}\r\n"
        ).encode() + body

    def test_a_caller_that_closes_the_connection_stops_the_call(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The backend gives up at its dispatch timeout and closes the connection.

        Nothing watched the socket, so the child command ran on to its own
        bound (up to an hour) holding one of the worker's slots.
        """
        with self._serving(world, tmp_path, monkeypatch) as (port, pid_file, body):
            caller = socket.create_connection(("127.0.0.1", port), timeout=WAIT_SECONDS)
            caller.sendall(self._request(port, body))
            child = _child_pid(pid_file)
            caller.close()
            assert _stopped(child, _STOP_SECONDS)
            status, _reply = TestHttpTransport()._wait_for_a_free_slot(
                port, time.monotonic() + _STOP_SECONDS
            )
            assert status == 400

    def test_a_call_past_its_deadline_answers_504_and_stops(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with self._serving(world, tmp_path, monkeypatch) as (port, pid_file, body):
            caller = socket.create_connection(("127.0.0.1", port), timeout=WAIT_SECONDS)
            try:
                caller.sendall(self._request(port, body, "X-Rebrew-Timeout: 0.2\r\n"))
                child = _child_pid(pid_file)
                reply = b"".join(iter(lambda: caller.recv(4096), b""))
            finally:
                caller.close()
            head, _, payload = reply.partition(b"\r\n\r\n")
            assert head.split(b"\r\n", 1)[0].split(b" ", 2)[1] == b"504"
            assert json.loads(payload)["error"] == "deadline-exceeded"
            assert _stopped(child, _STOP_SECONDS)

    @pytest.mark.parametrize("value", ["0", "-1", "soon", "nan", "inf", "5_0"])
    def test_a_malformed_deadline_is_refused(
        self,
        world: tuple[WorkerConfig, Path],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        value: str,
    ) -> None:
        with self._serving(world, tmp_path, monkeypatch) as (port, pid_file, body):
            status, reply = TestHttpTransport()._post(
                port,
                "/rebrew.data_list",
                body,
                {"Authorization": f"Bearer {TOKEN}", "X-Rebrew-Timeout": value},
            )
            assert (status, reply["error"]) == (400, "invalid-request")
            assert not pid_file.exists()

    @pytest.mark.parametrize("value", ["\u0665", "\uff15"])
    def test_a_unicode_digit_deadline_is_refused(
        self,
        world: tuple[WorkerConfig, Path],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        value: str,
    ) -> None:
        """Non-ASCII digits read as 5 under bare ``float()``; the strict lane refuses.

        Sent as raw UTF-8 header bytes: ``http.client`` encodes header
        values latin-1 and cannot emit U+FF15 at all.
        """
        with self._serving(world, tmp_path, monkeypatch) as (port, pid_file, body):
            caller = socket.create_connection(("127.0.0.1", port), timeout=WAIT_SECONDS)
            try:
                caller.sendall(
                    (
                        f"POST /rebrew.data_list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\nX-Rebrew-Timeout: {value}\r\n\r\n"
                    ).encode()
                    + body
                )
                reply = b"".join(iter(lambda: caller.recv(4096), b""))
            finally:
                caller.close()
            head, _, payload = reply.partition(b"\r\n\r\n")
            assert head.split(b"\r\n", 1)[0].split(b" ", 2)[1] == b"400"
            assert json.loads(payload)["error"] == "invalid-request"
            assert not pid_file.exists()


#: Names the file the counting child waits for before it finishes.
_BARRIER_ENV = "REBREW_TEST_BARRIER"


def _counting_python(directory: Path) -> Path:
    """A stand-in for a child command's interpreter that counts like ``rebrew verify``.

    It writes 1 of 3 to the progress descriptor the worker hands it, waits for
    the test's barrier file, writes 3 of 3 and prints its report.
    """
    script = directory / "counting-python"
    # /dev/fd: dash (CI's /bin/sh) refuses `>&N` for a descriptor above 9.
    script.write_text(
        "#!/bin/sh\n"
        'printf \'{"done": 1, "total": 3}\\n\' > "/dev/fd/$REBREW_PROGRESS_FD"\n'
        f'while [ ! -e "${_BARRIER_ENV}" ]; do sleep 0.05; done\n'
        'printf \'{"done": 3, "total": 3}\\n\' > "/dev/fd/$REBREW_PROGRESS_FD"\n'
        "printf '{\"spliced\": 3}\\n'\n"
    )
    script.chmod(0o755)
    return script


class TestProgress:
    """A long call's child counts reach its caller while it runs, on both transports.

    A verification of all 316 functions of a target ran 18 minutes with no
    count anyone could read; the job showed 0% and looked hung.
    """

    @staticmethod
    def _frames(lines: list[bytes]) -> list[Any]:
        return [json.loads(line) for line in lines]

    def test_accepts_progress_honours_refusals(self) -> None:
        """An explicit q=0 refusal wins over a wildcard accept."""
        from rebrew.ops.core import PROGRESS_MEDIA_TYPE
        from rebrew.ops.http import accepts_progress

        assert accepts_progress(PROGRESS_MEDIA_TYPE)
        assert accepts_progress(f"application/json, {PROGRESS_MEDIA_TYPE};q=0.5")
        assert not accepts_progress(f"{PROGRESS_MEDIA_TYPE};q=0")
        assert not accepts_progress(f"{PROGRESS_MEDIA_TYPE};q=0, " + "*/*" + ";q=1")
        assert accepts_progress("*/*")
        assert not accepts_progress("*/*;q=0")
        assert not accepts_progress(f"{PROGRESS_MEDIA_TYPE};q=invalid")
        # float() reads "0.9_9" as 0.99; an HTTP q-value never does.
        assert not accepts_progress(f"{PROGRESS_MEDIA_TYPE};q=0.9_9")
        assert not accepts_progress("application/json")

    def test_serve_streams_counts_then_the_reply_to_a_caller_that_accepts_them(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ops import PROGRESS_MEDIA_TYPE, OpsServer

        config, project = world
        barrier = tmp_path / "go"
        monkeypatch.setattr(sys, "executable", str(_counting_python(tmp_path)))
        monkeypatch.setenv(_BARRIER_ENV, str(barrier))
        body = json.dumps({"project_dir": str(project), "no_promote": True}).encode()
        with OpsServer(("127.0.0.1", 0), config, TOKEN, 1) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                port = server.server_address[1]
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
                connection.request(
                    "POST",
                    "/rebrew.verify_target",
                    body,
                    {
                        "Authorization": f"Bearer {TOKEN}",
                        "Content-Type": "application/json",
                        "Accept": f"application/json, {PROGRESS_MEDIA_TYPE}",
                    },
                )
                response = connection.getresponse()
                assert response.status == 200
                assert response.getheader("Content-Type") == PROGRESS_MEDIA_TYPE
                first = response.readline()
                barrier.touch()
                rest = response.read().splitlines()
                connection.close()
            finally:
                # The child waits for it: a failed assertion must not leave it running.
                barrier.touch()
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)
        assert self._frames([first, *rest]) == [
            {"progress": {"done": 1, "total": 3}},
            {"progress": {"done": 3, "total": 3}},
            {"status": 200, "reply": {"spliced": 3, "remote_compile": NO_REMOTE_COMPILES}},
        ]

    def test_serve_answers_plain_json_to_a_caller_that_does_not_accept_counts(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ops import OpsServer

        config, project = world
        barrier = tmp_path / "go"
        barrier.touch()
        monkeypatch.setattr(sys, "executable", str(_counting_python(tmp_path)))
        monkeypatch.setenv(_BARRIER_ENV, str(barrier))
        body = json.dumps({"project_dir": str(project), "no_promote": True}).encode()
        with OpsServer(("127.0.0.1", 0), config, TOKEN, 1) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                status, reply = TestHttpTransport()._post(
                    server.server_address[1],
                    "/rebrew.verify_target",
                    body,
                    {"Authorization": f"Bearer {TOKEN}"},
                )
            finally:
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)
        assert (status, reply) == (200, {"spliced": 3, "remote_compile": NO_REMOTE_COMPILES})

    def test_ops_call_writes_counts_to_the_descriptor_the_caller_names(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path
    ) -> None:
        from rebrew.ops import DISPATCH_PROGRESS_FD_ENV

        config, project = world
        assert config.workspace is not None
        barrier = tmp_path / "go"
        launcher = tmp_path / "launch.py"
        # The stand-in interpreter and the barrier reach the op in the worker's own process
        # only; a supervised child's relay of progress has its own test.
        launcher.write_text(
            "import dataclasses\nimport runpy\nimport sys\n\n"
            "from rebrew.ops import OPS\n\n"
            'name = "rebrew.verify_target"\n'
            "OPS[name] = dataclasses.replace(OPS[name], ceilings=None)\n"
            "sys.executable = sys.argv[1]\n"
            'sys.argv = ["rebrew", *sys.argv[2:]]\n'
            'runpy.run_module("rebrew.app.main", run_name="__main__")\n'
        )
        read, write = os.pipe()
        argv = [
            sys.executable,
            str(launcher),
            str(_counting_python(tmp_path)),
            "ops",
            "call",
            "--workspace",
            str(config.workspace),
            "rebrew.verify_target",
        ]
        try:
            worker = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={
                    **os.environ,
                    _BARRIER_ENV: str(barrier),
                    DISPATCH_PROGRESS_FD_ENV: str(write),
                },
                pass_fds=(write,),
            )
        finally:
            os.close(write)
        with os.fdopen(read, "rb") as progress:
            try:
                assert worker.stdin is not None
                worker.stdin.write(
                    json.dumps({"project_dir": str(project), "no_promote": True}).encode()
                )
                worker.stdin.close()
                assert select.select([progress], [], [], WAIT_SECONDS)[0], "no count arrived"
                first = progress.readline()
                barrier.touch()
                rest = progress.read().splitlines()
                assert worker.stdout is not None
                stdout = worker.stdout.read()
                assert worker.wait(timeout=WAIT_SECONDS) == 0
            finally:
                # The child waits for it: a failed assertion must not leave it running.
                barrier.touch()
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=WAIT_SECONDS)
        assert self._frames([first, *rest]) == [
            {"progress": {"done": 1, "total": 3}},
            {"progress": {"done": 3, "total": 3}},
        ]
        assert json.loads(stdout) == {"spliced": 3, "remote_compile": NO_REMOTE_COMPILES}


class TestFailureDetails:
    """A failure nothing else explained answers its step and its message, never a log pointer.

    Users read "rebrew.build failed; the worker log has the cause" through the
    backend, about a log they cannot see.
    """

    def test_a_build_failure_names_its_step_and_cause_without_host_paths(
        self,
        fresh_analysis: tuple[Path, dict[str, Any]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import rebrew.ops as ops

        config, retained, _analysed, _envelope = _retained_coverage_request(
            fresh_analysis, tmp_path
        )
        request = {
            key: retained[key]
            for key in ("project_dir", "sha256", "files", "rebrew_target", "binary_key")
        }

        def missing_source(cfg: Any, _sources: Any) -> None:
            raise FileNotFoundError(2, "No such file or directory", str(cfg.root / "src/a.c"))

        monkeypatch.setattr(ops, "retained_compile_refusal", missing_source)
        refusal = _refusal(config, "rebrew.build", json.dumps(request).encode())
        assert (refusal["status"], refusal["error"]) == (500, "engine-error")
        assert refusal["detail"] == (
            "rebrew.build failed while checking the sources for a remote compile: "
            "No such file or directory: src/a.c"
        )

    def test_vocabulary_names_the_discovery_rule(self) -> None:
        """A client compares a stored analysis's rule with the engine's without analysing."""
        reply = _call(WorkerConfig(), "rebrew.vocabulary", {})
        assert reply["discovery_rule"] == DISCOVERY_RULE

    def test_any_op_failure_answers_its_cause_without_paths_or_urls(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(_config: Any, _req: Any) -> dict[str, Any]:
            raise ValueError(
                "cannot read /home/worker/.cache/rebrew/table.json from "
                "https://bucket.example/obj?X-Amz-Signature=s3cret"
            )

        op = OPS["rebrew.vocabulary"]
        monkeypatch.setitem(OPS, "rebrew.vocabulary", dataclasses.replace(op, run=broken))
        refusal = _refusal(WorkerConfig(), "rebrew.vocabulary", b"{}")
        assert (refusal["status"], refusal["error"]) == (500, "engine-error")
        assert refusal["detail"] == "rebrew.vocabulary failed: cannot read table.json from <url>"

    @pytest.mark.parametrize(
        ("fields", "reply_limit", "strict", "detail"),
        [
            (
                {"similarity": float("nan")},
                None,
                False,
                "rebrew.verify_function produced a reply that is not JSON",
            ),
            ({}, 256, False, "reply exceeds 256 bytes"),
            (
                {"size": "invalid"},
                None,
                False,
                "rebrew.verify_function produced a reply outside its schema",
            ),
            (
                {"extra": True},
                None,
                True,
                "rebrew.verify_function produced a reply that is not JSON",
            ),
            (
                {"mismatches": _nested_list(100_000)},
                None,
                False,
                "rebrew.verify_function produced a reply outside its schema",
            ),
        ],
        ids=("not-json", "oversize", "schema", "strict-projection", "too-deep"),
    )
    def test_reply_failure_reports_remote_compiles(
        self,
        monkeypatch: pytest.MonkeyPatch,
        fields: dict[str, object],
        reply_limit: int | None,
        strict: bool,
        detail: str,
    ) -> None:
        from rebrew import ops
        from rebrew.compiler.compile import current_remote_compiles
        from rebrew.config import STRICT_REPLIES_ENV

        def compiled_reply(_config: WorkerConfig, _request: VerifyRequest) -> dict[str, Any]:
            remote = current_remote_compiles()
            assert remote is not None
            remote.record(remote.begin(), outcome="verdict", wait_ms=13)
            remote.record(remote.begin(), outcome="billed", wait_ms=17)
            remote.begin()
            return {**_EXACT_VERIFY, **fields}

        name = "rebrew.verify_function"
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], run=compiled_reply))
        monkeypatch.setenv(STRICT_REPLIES_ENV, "1" if strict else "0")
        if reply_limit is not None:
            monkeypatch.setattr(ops, "MAX_REPLY_BYTES", reply_limit)
        refusal = _refusal(WorkerConfig(), name, b'{"project_dir":".","source":"src/add.c"}')
        assert (refusal["status"], refusal["error"], refusal["detail"]) == (
            500,
            "engine-error",
            detail,
        )
        assert refusal["remote_compile"] == {
            "count": 1,
            "billed_undelivered": 1,
            "unsettled": 1,
            "wait_ms": 30,
        }

    def test_ledger_removal_failure_reports_remote_compiles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ledger directory left busy after the compiles keeps their totals on the refusal."""
        from rebrew.compiler import temp_dirs
        from rebrew.compiler.compile import current_remote_compiles

        def compiled_reply(_config: WorkerConfig, _request: VerifyRequest) -> dict[str, Any]:
            remote = current_remote_compiles()
            assert remote is not None
            remote.record(remote.begin(), outcome="verdict", wait_ms=13)
            return _EXACT_VERIFY

        def busy(_path: Path) -> None:
            raise OSError(16, "Device or resource busy")

        name = "rebrew.verify_function"
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], run=compiled_reply))
        monkeypatch.setattr(temp_dirs, "remove_temp_dir", busy)
        refusal = _refusal(WorkerConfig(), name, b'{"project_dir":".","source":"src/add.c"}')
        assert (refusal["status"], refusal["error"], refusal["detail"]) == (
            500,
            "engine-error",
            "rebrew.verify_function failed: its remote compile ledger could not be removed",
        )
        assert refusal["remote_compile"] == {
            "count": 1,
            "billed_undelivered": 0,
            "unsettled": 0,
            "wait_ms": 13,
        }

    @pytest.mark.parametrize("op_fails", [False, True], ids=("reply", "refusal"))
    def test_an_unreadable_ledger_reports_an_unsettled_call(
        self, monkeypatch: pytest.MonkeyPatch, op_fails: bool
    ) -> None:
        """Zero totals would tell the backend nothing was billed, though a compile ran."""
        from rebrew.compiler.compile import RemoteCompiles, current_remote_compiles
        from rebrew.ops import OpsError

        def compiled_reply(_config: WorkerConfig, _request: VerifyRequest) -> dict[str, Any]:
            remote = current_remote_compiles()
            assert remote is not None
            remote.record(remote.begin(), outcome="verdict", wait_ms=13)
            if op_fails:
                raise OpsError("the candidate failed to compile")
            return _EXACT_VERIFY

        def unreadable(_self: RemoteCompiles) -> dict[str, int]:
            raise OSError(5, "Input/output error")

        name = "rebrew.verify_function"
        monkeypatch.setitem(OPS, name, dataclasses.replace(OPS[name], run=compiled_reply))
        monkeypatch.setattr(RemoteCompiles, "close", unreadable)
        body = b'{"project_dir":".","source":"src/add.c"}'
        if op_fails:
            answer = _refusal(WorkerConfig(), name, body)
        else:
            answer = _call(WorkerConfig(), name, json.loads(body))
        assert answer["remote_compile"] == {
            "count": 0,
            "billed_undelivered": 0,
            "unsettled": 1,
            "wait_ms": 0,
        }


class TestOpDeadlines:
    """Every op runs under the deadline the dispatch schema publishes for it.

    The backend bounded every call with one 5-minute dispatch timeout while
    rebrew bounded its child commands at 10 minutes to an hour and its own
    work not at all, so neither side knew how long an op may run.
    """

    @pytest.fixture
    def advance_op_clock(self, monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
        """Advance only the in-process dispatcher clock."""
        now = 0.0
        monkeypatch.setattr("rebrew.ops.time", SimpleNamespace(monotonic=lambda: now))

        def advance(seconds: float) -> None:
            nonlocal now
            now += seconds

        return advance

    def test_a_timed_out_child_stops_a_grandchild_that_left_its_group(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A setsid helper holding stdout must not outlive the timed-out command.

        The descendant has to be snapshotted while the direct child is still
        its parent. A group kill alone kills that child first, reparenting the
        helper to init and making the later tree walk miss it.
        """
        if os.name != "posix" or not Path("/proc").is_dir():
            pytest.skip("descendant snapshot uses POSIX /proc")
        import rebrew.ops as ops

        pid_file = tmp_path / "grandchild.pid"
        launcher = tmp_path / "escaping-python"
        helper = (
            "import os, time; os.setsid(); "
            f"open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
        )
        launcher.write_text(
            "#!/usr/bin/env python3\n"
            "import subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, '-c', {helper!r}])\n"
            "time.sleep(60)\n"
        )
        launcher.chmod(0o755)
        monkeypatch.setattr(sys, "executable", str(launcher))

        def time_out_after_the_helper_starts(
            process: subprocess.Popen[str],
            timeout: float,
            cancellation: Any,
            relay: Any,
        ) -> tuple[str, str]:
            deadline = time.monotonic() + 10
            while True:
                try:
                    ready = bool(pid_file.read_text().strip())
                except FileNotFoundError:
                    ready = False
                if ready:
                    break
                assert time.monotonic() < deadline, "the escaped helper never started"
                time.sleep(0.005)
            raise subprocess.TimeoutExpired(process.args, timeout)

        monkeypatch.setattr(ops, "communicate", time_out_after_the_helper_starts)
        grandchild = 0
        try:
            with pytest.raises(ops.OpsError):
                ops.run_rebrew_child(
                    ["data", "list", "--json"],
                    tmp_path,
                    1,
                    outcome_exit=False,
                    skipped_file=tmp_path / "skipped.json",
                )
            grandchild = int(pid_file.read_text())
            deadline = time.monotonic() + _STOP_SECONDS
            while True:
                try:
                    state = (
                        Path(f"/proc/{grandchild}/stat")
                        .read_text(encoding="utf-8")
                        .rsplit(")", 1)[1]
                        .split()[0]
                    )
                except FileNotFoundError, ProcessLookupError:
                    break  # ESRCH: it exited between the open and the read
                if state in ("Z", "X"):
                    break
                if time.monotonic() >= deadline:
                    pytest.fail(f"escaped helper survived in state {state}")
                time.sleep(0.05)
        finally:
            if grandchild:
                _kill_leftover(grandchild)

    def test_every_op_publishes_the_deadline_it_runs_under(self) -> None:
        published = {
            name: (entry["timeout_seconds"], entry["interruptible"])
            for name, entry in _CONTRACT["ops"].items()
        }
        assert published == {
            name: (op.timeout_seconds, op.interruptible) for name, op in OPS.items()
        }

    def test_exactly_the_compiling_ops_take_an_attribution_and_report_remote_compiles(
        self,
    ) -> None:
        """The backend charges these ops by the reply's count; the schema must say which they are."""

        attributed = {
            name
            for name, entry in _CONTRACT["ops"].items()
            if "attribution" in entry["request"].get("properties", {})
        }
        reported = {
            name
            for name, entry in _CONTRACT["ops"].items()
            if "remote_compile" in entry["response"].get("required", [])
        }
        assert attributed == reported == COMPILING_OPS

    @staticmethod
    def _assert_deadline_stops_child(
        config: WorkerConfig,
        op: str,
        body: bytes,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pid_file = tmp_path / "child.pid"
        monkeypatch.setattr(sys, "executable", str(_sleeping_python(tmp_path)))
        monkeypatch.setenv(_CHILD_PID_ENV, str(pid_file))
        monkeypatch.setitem(OPS, op, dataclasses.replace(OPS[op], timeout_seconds=1))
        _deadline_once_the_child_runs(monkeypatch, pid_file)
        replies: list[tuple[int, bytes]] = []
        call = threading.Thread(
            target=lambda: replies.append(dispatch(config, op, body)), daemon=True
        )
        call.start()
        child = _child_pid(pid_file)
        try:
            call.join(_STOP_SECONDS)
            assert replies, "the call ran past its op deadline"
            status, reply = replies[0]
            assert (status, json.loads(reply)["error"]) == (504, "deadline-exceeded")
            assert _stopped(child, _STOP_SECONDS)
        finally:
            _kill_leftover(child)
            call.join(WAIT_SECONDS)

    def test_a_child_command_past_its_op_deadline_answers_504_and_stops(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With no caller deadline (the exec transport has none) the op's own one stops the child."""
        config, project = world
        body = json.dumps({"project_dir": str(project)}).encode()
        self._assert_deadline_stops_child(config, "rebrew.data_list", body, tmp_path, monkeypatch)

    @pytest.mark.parametrize("op", ["rebrew.verify_function", "rebrew.apply_candidate"])
    def test_a_candidate_past_its_op_deadline_answers_504_and_stops_its_child(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, op: str
    ) -> None:
        """Both candidate ops compile in a ``rebrew test`` child, which the op's deadline kills."""
        from test_apply_candidate import _request, _stage

        config, entries = _stage(tmp_path)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
        self._assert_deadline_stops_child(config, op, _request(entries), tmp_path, monkeypatch)

    def test_verify_function_without_a_candidate_runs_in_process_past_its_deadline(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        advance_op_clock: Callable[[float], None],
    ) -> None:
        """``rebrew test`` runs in the worker for a project source: nothing stops it at the deadline.

        With a candidate the op's work is a child command the deadline kills
        (above), so the op is interruptible in that mode only and is published
        ``interruptible`` false.
        """
        config, project = world
        op = OPS["rebrew.verify_function"]
        monkeypatch.setitem(
            OPS, "rebrew.verify_function", dataclasses.replace(op, timeout_seconds=1)
        )
        calls = 0

        def outlives_the_deadline(*args: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            advance_op_clock(2)
            return dict(_EXACT_VERIFY)

        monkeypatch.setattr("rebrew.verify.test.run_test", outlives_the_deadline)
        source = min((project / "src" / "mini").glob("*.c")).relative_to(project).as_posix()
        body = json.dumps({"project_dir": str(project), "source": source, "no_promote": True})
        status, reply = dispatch(config, "rebrew.verify_function", body.encode())
        assert (status, json.loads(reply)) == (
            200,
            {**_EXACT_VERIFY, "source": source, "remote_compile": NO_REMOTE_COMPILES},
        )
        assert calls == 1

    def test_a_child_command_gets_its_deadline_less_the_report_reserve(
        self, world: tuple[WorkerConfig, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The child's remote compiles retry within the op's deadline, so they must know it."""
        import rebrew.ops as ops

        config, project = world
        seen = tmp_path / "deadline"
        child = tmp_path / "reporting-python"
        child.write_text(
            f'#!/bin/sh\necho "$REBREW_CALL_DEADLINE" > "{seen}"\n'
            f"echo '{json.dumps(_EMPTY_DATA_LIST)}'\n"
        )
        child.chmod(0o755)
        monkeypatch.setattr(sys, "executable", str(child))
        body = json.dumps({"project_dir": str(project)}).encode()
        # Pin the child-deadline clock: handlers computes
        # time.time() + budget - CHILD_REPORT_SECONDS. The old wall-clock
        # window (before+bound-5 .. now+bound) flaked when the child spawn
        # raced the 5s slack and hid off-by-reserve regressions.
        fixed_now = 1_700_000_000.0
        monkeypatch.setattr(time, "time", lambda: fixed_now, raising=False)
        status, reply = dispatch(config, "rebrew.data_list", body)
        assert status == 200, reply
        deadline = float(seen.read_text())
        bound = OPS["rebrew.data_list"].timeout_seconds - ops.CHILD_REPORT_SECONDS
        # remaining() shrinks by the real monotonic elapsed (~ms) between
        # dispatch and the child spawn; 1s tolerance absorbs that while
        # still catching a missing/wrong report reserve (off by 30s).
        assert abs(deadline - (fixed_now + bound)) < 1.0

    def test_an_import_past_its_deadline_installs_nothing(
        self,
        analysed_project: tuple[WorkerConfig, Path, Path],
        monkeypatch: pytest.MonkeyPatch,
        advance_op_clock: Callable[[float], None],
    ) -> None:
        """``import_archive`` runs in the worker and checks its deadline between steps."""
        import rebrew.metadata_transfer

        config, filestore, project = analysed_project
        op = OPS["rebrew.import_archive"]
        monkeypatch.setitem(
            OPS, "rebrew.import_archive", dataclasses.replace(op, timeout_seconds=1)
        )
        scope = rebrew.metadata_transfer.scope_metadata_to_module

        def outlives_the_deadline(*args: Any, **kwargs: Any) -> Any:
            advance_op_clock(2)
            return scope(*args, **kwargs)

        monkeypatch.setattr(
            rebrew.metadata_transfer, "scope_metadata_to_module", outlives_the_deadline
        )
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert (status, reply["error"]) == (504, "deadline-exceeded"), reply
        assert config.workspace is not None
        scope_dir = (
            config.workspace / "projects" / "scopes" / hashlib.sha256(b"imported").hexdigest()
        )
        assert not scope_dir.exists()
        assert not list((config.workspace / ".scratch").glob("project-import-*"))


#: What ``rebrew match run --json`` prints for a search that kept no candidate.
_GA_REPORT: dict[str, Any] = {
    "source": "",
    "symbol": "_candidate",
    "mode": "ga",
    "generations": 1,
    "pop_size": 1,
    "best_score": None,
    "exact": False,
    "elapsed_sec": 0.0,
    "stagnant_gens": 0,
    "restarts": 0,
    "seed": 0,
}

#: One compile and byte-compare in a GA run, measured on smygb's real MSVC6
#: toolchain (docs/PERFORMANCE.md, "GA bottleneck: compilation, not scoring").
_MEASURED_COMPILE_SECONDS = 0.585


class TestVariantSearchBounds:
    """A retained variant search is capped to what fits its op's deadline.

    ``generations`` and ``population`` had only a lower bound, so a request
    for 10**6 generations was accepted and ran until the deadline killed it.
    """

    @staticmethod
    def _request(
        fresh_analysis: tuple[Path, dict[str, Any]], tmp_path: Path
    ) -> tuple[WorkerConfig, dict[str, Any]]:
        import rebrew.ops as ops

        config, retained, _analysed, _envelope = _retained_coverage_request(
            fresh_analysis, tmp_path
        )
        source = next(entry["path"] for entry in retained["files"] if entry["path"].endswith(".c"))
        candidate = "int candidate(void) { return 0; }\n"
        return config, {
            "files": retained["files"],
            "rebrew_target": retained["rebrew_target"],
            "sha256": SHA256,
            "binary_key": KEY,
            "operation": "variants",
            "source": source,
            "candidate": candidate,
            "candidate_sha256": hashlib.sha256(candidate.encode()).hexdigest(),
            "va": ENTRY_VA,
            "size": ENTRY_SIZE,
            "generations": ops.VARIANT_MAX_GENERATIONS,
            "population": ops.VARIANT_MAX_POPULATION,
        }

    @staticmethod
    def _searches(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
        """Record the search commands the op runs, answering each with a search that found nothing."""
        import rebrew.ops as ops

        searches: list[list[str]] = []

        def search(arguments: list[str], *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            searches.append(arguments)
            return {**_GA_REPORT, "source": arguments[-1]}

        monkeypatch.setattr(ops, "run_rebrew", search)
        return searches

    @pytest.mark.parametrize(
        ("field", "cap"),
        [("generations", "VARIANT_MAX_GENERATIONS"), ("population", "VARIANT_MAX_POPULATION")],
    )
    def test_a_bound_over_its_cap_is_refused_naming_the_cap(
        self,
        fresh_analysis: tuple[Path, dict[str, object]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        field: str,
        cap: str,
    ) -> None:
        import rebrew.ops as ops

        config, request = self._request(fresh_analysis, tmp_path)
        searches = self._searches(monkeypatch)
        limit = getattr(ops, cap)
        body = json.dumps({**request, field: limit + 1}).encode()
        refusal = _refusal(config, "rebrew.retained_source_operation", body)
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request")
        assert refusal["detail"] == f"{field} must be at most {cap} ({limit}), got {limit + 1}"
        assert searches == []

    def test_a_search_at_both_caps_runs(
        self,
        fresh_analysis: tuple[Path, dict[str, Any]],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import rebrew.ops as ops

        # A variant search compiles the retained snapshot: only through the operator's service.
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:18953")
        config, request = self._request(fresh_analysis, tmp_path)
        searches = self._searches(monkeypatch)
        assert _call(config, "rebrew.retained_source_operation", request) == {
            "result": {**_GA_REPORT, "source": request["source"]},
            "remote_compile": NO_REMOTE_COMPILES,
        }
        [search] = searches
        assert f"--generations={ops.VARIANT_MAX_GENERATIONS}" in search
        assert f"--pop-size={ops.VARIANT_MAX_POPULATION}" in search

    def test_a_search_at_both_caps_fits_the_op_deadline(self) -> None:
        """Every candidate of every generation and the champion compiled, over the GA's default jobs."""
        import rebrew.ops as ops
        from rebrew.config import DEFAULT_PROJECT_JOBS

        candidates = ops.VARIANT_MAX_GENERATIONS * ops.VARIANT_MAX_POPULATION + 1
        seconds = candidates * _MEASURED_COMPILE_SECONDS / DEFAULT_PROJECT_JOBS
        assert seconds <= OPS["rebrew.retained_source_operation"].timeout_seconds


class TestRetainedSnapshotApi:
    """The retained-snapshot staging engines beside rebrew import (docs/PYTHON_API.md).

    recoverage staged retained snapshots with ``FlagSearchFile``,
    ``retained_target_snapshot``, ``confined_snapshot_config``, ``WorkerConfig``
    and ``OpsError`` from ``rebrew.ops`` while no document published them.
    """

    @pytest.mark.parametrize(
        ("address", "expected"),
        [({"va": 0}, {0}), ({}, {0, 1}), ({"va": None}, {0, 1})],
        ids=("zero", "omitted", "null"),
    )
    def test_split_distinguishes_zero_from_no_address(
        self,
        fresh_analysis: tuple[Path, dict[str, object]],
        tmp_path: Path,
        address: dict[str, int | None],
        expected: set[int],
    ) -> None:
        from rebrew.config import inventory_path_for, load_config
        from rebrew.metadata.functions import record_function_identity

        config, project = _copy_analysed(fresh_analysis, tmp_path)
        cfg = load_config(project)
        source = cfg.reversed_dir / "multi.c"
        source.write_text("int first(void) { return 0; }\nint second(void) { return 1; }\n")
        for va, name in enumerate(("first", "second")):
            record_function_identity(
                cfg.metadata_dir,
                module=cfg.module,
                va=va,
                file=source.relative_to(cfg.metadata_dir).as_posix(),
                kind="FUNCTION",
                symbol=f"_{name}",
                name=name,
            )
        assert config.filestore is not None
        files = []
        for path in (
            project / "rebrew-project.toml",
            cfg.metadata_dir / "rebrew-functions.toml",
            inventory_path_for(cfg.reversed_dir, cfg),
            source,
        ):
            data = path.read_bytes()
            digest, key = _store(config.filestore, data)
            files.append(
                {
                    "path": path.relative_to(project).as_posix(),
                    "size": len(data),
                    "digest": digest,
                    "key": key,
                }
            )
        capture = fresh_analysis[1]["analysis_capture"]
        assert isinstance(capture, dict)
        reply = _call(
            config,
            "rebrew.retained_source_operation",
            {
                "files": files,
                "rebrew_target": capture["target"],
                "sha256": SHA256,
                "binary_key": KEY,
                "operation": "split",
                "source": source.relative_to(project).as_posix(),
                "dry_run": True,
                **address,
            },
        )
        assert reply["result"]["count"] == len(expected)
        assert {int(file["va"], 16) for file in reply["result"]["files"]} == expected

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_split_apply_refuses_what_its_preview_refuses(
        self, fresh_analysis: tuple[Path, dict[str, object]], tmp_path: Path, dry_run: bool
    ) -> None:
        """An output name that is an existing project source is refused by the preview, so
        the apply (which confirms with ``--force``) must not overwrite it (D-engines10-1802)."""
        from rebrew.config import inventory_path_for, load_config
        from rebrew.metadata.functions import record_function_identity

        config, project = _copy_analysed(fresh_analysis, tmp_path)
        cfg = load_config(project)
        source = cfg.reversed_dir / "multi.c"
        source.write_text("int first(void) { return 0; }\nint second(void) { return 1; }\n")
        existing = cfg.reversed_dir / "first.c"
        existing.write_text("int keep_me(void) { return 7; }\n")
        for va, name in enumerate(("first", "second")):
            record_function_identity(
                cfg.metadata_dir,
                module=cfg.module,
                va=va,
                file=source.relative_to(cfg.metadata_dir).as_posix(),
                kind="FUNCTION",
                symbol=f"_{name}",
                name=name,
            )
        assert config.filestore is not None
        files = []
        for path in (
            project / "rebrew-project.toml",
            cfg.metadata_dir / "rebrew-functions.toml",
            inventory_path_for(cfg.reversed_dir, cfg),
            source,
            existing,
        ):
            data = path.read_bytes()
            digest, key = _store(config.filestore, data)
            relative = path.relative_to(project).as_posix()
            files.append({"path": relative, "size": len(data), "digest": digest, "key": key})
        capture = fresh_analysis[1]["analysis_capture"]
        assert isinstance(capture, dict)
        request = {
            "files": files,
            "rebrew_target": capture["target"],
            "sha256": SHA256,
            "binary_key": KEY,
            "operation": "split",
            "source": source.relative_to(project).as_posix(),
            "dry_run": dry_run,
        }
        body = json.dumps(request).encode()
        refusal = _refusal(config, "rebrew.retained_source_operation", body)
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request"), refusal
        assert "Output file already exists" in refusal["detail"]

    def test_documented_names_snapshot(self) -> None:
        """Gating: the documented names keep their import path and shape."""
        import inspect

        import rebrew.ops as ops
        from rebrew.errors import OpsError

        assert [f.name for f in dataclasses.fields(ops.RetainedFile)] == [
            "path",
            "digest",
            "size",
            "key",
            "url",
        ]
        assert [f.name for f in dataclasses.fields(ops.WorkerConfig)] == [
            "filestore",
            "workspace",
            "max_download_bytes",
            "max_jobs",
            "scratch",
            "call_scans",
        ]
        assert list(inspect.signature(ops.retained_target_snapshot).parameters) == [
            "config",
            "files",
            "target_name",
            "sha256",
            "binary_key",
            "binary_url",
            "project_cflags",
        ]
        assert list(inspect.signature(ops.OpsServer).parameters) == [
            "address",
            "config",
            "token",
            "concurrency",
            "allowed_hosts",
            "ops",
            "answer",
        ]
        assert list(inspect.signature(ops.OpsServer.request_stop).parameters) == ["self"]
        assert list(inspect.signature(ops.OpsServer.drain).parameters) == ["self", "timeout"]
        from rebrew import telemetry

        assert list(inspect.signature(telemetry.configure).parameters) == [
            "endpoint",
            "service",
            "version",
        ]
        assert ops.OpsError is OpsError

    def test_stages_the_manifest_and_removes_it_after(
        self, fresh_analysis: tuple[Path, dict[str, Any]], tmp_path: Path
    ) -> None:
        from rebrew.config import load_config
        from rebrew.ops import RetainedFile, retained_target_snapshot

        config, request, _analysed, _envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        assert config.workspace is not None
        target = request["rebrew_target"]
        files = [RetainedFile(**entry) for entry in request["files"]]
        with retained_target_snapshot(config, files, target, SHA256, KEY, "") as root:
            assert root.is_relative_to(config.workspace / ".scratch")
            for entry in request["files"]:
                staged = (root / entry["path"]).read_bytes()
                assert hashlib.sha256(staged).hexdigest() == entry["digest"]
            binary = load_config(root, target=target).target_binary
            assert hashlib.sha256(binary.read_bytes()).hexdigest() == SHA256
        assert not root.exists()

    def test_a_stored_file_that_does_not_match_is_an_ops_error(
        self, fresh_analysis: tuple[Path, dict[str, Any]], tmp_path: Path
    ) -> None:
        from rebrew.errors import OpsError
        from rebrew.ops import RetainedFile, retained_target_snapshot

        config, request, _analysed, _envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        assert config.filestore is not None and config.workspace is not None
        (config.filestore / request["files"][0]["key"]).write_bytes(b"changed")
        files = [RetainedFile(**entry) for entry in request["files"]]
        with (
            pytest.raises(OpsError) as refused,
            retained_target_snapshot(config, files, request["rebrew_target"], SHA256, KEY, ""),
        ):
            pytest.fail("a snapshot with a changed file was staged")
        assert (refused.value.code, refused.value.status) == ("engine-error", 500)
        assert str(refused.value) == "the stored file does not match its sha256"
        assert not list((config.workspace / ".scratch").glob("retained-target-*"))

    def test_a_config_whose_paths_leave_the_snapshot_is_refused_while_staging(
        self, fresh_analysis: tuple[Path, dict[str, Any]], tmp_path: Path
    ) -> None:
        """Staging confines the project config itself: a caller need not check it again."""
        import tomlkit

        from rebrew.errors import OpsError
        from rebrew.ops import RetainedFile, retained_target_snapshot

        config, request, _analysed, _envelope = _retained_coverage_request(fresh_analysis, tmp_path)
        assert config.filestore is not None
        entries = []
        entry: dict[str, Any]
        for entry in request["files"]:
            if entry["path"] == "rebrew-project.toml":
                document = tomlkit.parse((config.filestore / entry["key"]).read_text())
                document.setdefault("project", tomlkit.table())["output_dir"] = "../outside"
                data = tomlkit.dumps(document).encode()
                digest, key = _store(config.filestore, data)
                entry = {**entry, "digest": digest, "key": key, "size": len(data)}
            entries.append(RetainedFile(**entry))
        with (
            pytest.raises(OpsError) as refused,
            retained_target_snapshot(config, entries, request["rebrew_target"], SHA256, KEY, ""),
        ):
            pytest.fail("a snapshot whose config leaves it was staged")
        assert (refused.value.code, refused.value.status) == ("invalid-request", 400)
        assert str(refused.value) == "retained project configuration escapes the snapshot"


class TestHttpTransport:
    def test_invalid_telemetry_configuration_precedes_listener_setup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import typer

        import rebrew.ops as ops

        monkeypatch.setenv(ops.TOKEN_ENV, TOKEN)

        def invalid_telemetry(*_args: Any) -> Any:
            raise ValueError("bad collector")

        monkeypatch.setattr(telemetry, "configure_from_env", invalid_telemetry)

        def unexpected_server(*_args: Any, **_kwargs: Any) -> Any:
            pytest.fail("listener setup ran before telemetry configuration")

        monkeypatch.setattr(ops, "OpsServer", unexpected_server)
        with pytest.raises(typer.Exit):
            ops.serve_command(
                port=0,
                host="127.0.0.1",
                filestore=None,
                workspace=tmp_path,
                max_download_bytes=1024,
                max_jobs=1,
                concurrency=1,
                allowed_hosts="",
            )

    @pytest.mark.parametrize("recompile_url", [None, "", "https://recompile.invalid"])
    def test_a_local_compiling_worker_refuses_a_ceiling_wine_cannot_run_in(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recompile_url: str | None
    ) -> None:
        import typer

        import rebrew.ops as ops
        from rebrew.ops import supervise

        monkeypatch.setenv(ops.TOKEN_ENV, TOKEN)
        if recompile_url is None:
            monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        else:
            monkeypatch.setenv("REBREW_RECOMPILE_URL", recompile_url)
        # 3 GiB: the largest limit under which wine did not run (supervise's table).
        low = dataclasses.replace(supervise.COMPILE_CEILINGS, address_space_bytes=3 << 30)
        monkeypatch.setattr(supervise, "COMPILE_CEILINGS", low)

        def started(*_args: Any, **_kwargs: Any) -> Any:
            raise OSError("the server was set up")

        monkeypatch.setattr(ops, "OpsServer", started)
        arguments: dict[str, Any] = {
            "port": 0,
            "host": "127.0.0.1",
            "filestore": None,
            "workspace": tmp_path,
            "max_download_bytes": 1024,
            "max_jobs": 1,
            "concurrency": 1,
            "allowed_hosts": "",
        }
        if recompile_url:
            with pytest.raises(OSError, match="the server was set up"):
                ops.serve_command(**arguments)
        else:
            with pytest.raises(typer.Exit):
                ops.serve_command(**arguments)

    def test_a_failed_listener_bind_stops_the_exporter(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.ops as ops

        monkeypatch.setenv(ops.TOKEN_ENV, TOKEN)
        stopped: list[bool] = []
        monkeypatch.setattr(
            telemetry, "configure_from_env", lambda *_args: lambda: stopped.append(True)
        )

        def failed_bind(*_args: Any, **_kwargs: Any) -> Any:
            raise OSError("bind failed")

        monkeypatch.setattr(ops, "OpsServer", failed_bind)
        with pytest.raises(OSError, match="bind failed"):
            ops.serve_command(
                port=0,
                host="127.0.0.1",
                filestore=None,
                workspace=tmp_path,
                max_download_bytes=1024,
                max_jobs=1,
                concurrency=1,
                allowed_hosts="",
            )
        assert stopped == [True]

    def test_a_failed_log_attach_closes_the_listener_and_stops_the_exporter(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.ops as ops
        from rebrew.ops import OpsServer

        monkeypatch.setenv(ops.TOKEN_ENV, TOKEN)
        stopped: list[bool] = []
        monkeypatch.setattr(
            telemetry, "configure_from_env", lambda *_args: lambda: stopped.append(True)
        )

        def failed_attach() -> Any:
            raise RuntimeError("attach failed")

        monkeypatch.setattr(ops, "attach_server_log_handler", failed_attach)
        built: list[OpsServer] = []
        real_server = OpsServer

        def capturing(*args: Any, **kwargs: Any) -> OpsServer:
            server = real_server(*args, **kwargs)
            built.append(server)
            return server

        monkeypatch.setattr(ops, "OpsServer", capturing)
        with pytest.raises(RuntimeError, match="attach failed"):
            ops.serve_command(
                port=0,
                host="127.0.0.1",
                filestore=None,
                workspace=tmp_path,
                max_download_bytes=1024,
                max_jobs=1,
                concurrency=1,
                allowed_hosts="",
            )
        assert stopped == [True]
        assert len(built) == 1
        assert built[0].socket.fileno() == -1

    def test_post_bind_setup_failure_closes_the_listener(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ops import OpsServer

        closed: list[Any] = []
        real_close = OpsServer.server_close

        def close(server: OpsServer) -> None:
            closed.append(server)
            real_close(server)

        def fail(*_args: Any, **_kwargs: Any) -> frozenset[str]:
            raise RuntimeError("host resolution failed")

        monkeypatch.setattr(OpsServer, "server_close", close)
        monkeypatch.setattr("rebrew.ops.allowed_hosts_for", fail)
        with pytest.raises(RuntimeError, match="host resolution failed"):
            OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1)
        assert len(closed) == 1
        assert closed[0].socket.fileno() == -1

    @staticmethod
    @contextlib.contextmanager
    def _in_process_server() -> Generator[int]:
        """Run an in-process one-slot ``OpsServer`` on an ephemeral port; yields the port."""
        from rebrew.ops import OpsServer

        with OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1) as server:
            port = server.server_address[1]
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                yield port
            finally:
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)
            assert not thread.is_alive()

    def test_ephemeral_port_uses_bound_port_for_host_checks(self) -> None:
        with self._in_process_server() as port:
            for host, expected in (
                (f"127.0.0.1:{port}", 200),
                (f"foreign.invalid:{port}", 403),
                ("127.0.0.1:0", 403),
            ):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    connection.request(
                        "GET",
                        "/health",
                        headers={"Host": host, "Authorization": f"Bearer {TOKEN}"},
                    )
                    response = connection.getresponse()
                    response.read()
                    assert response.status == expected, host
                finally:
                    connection.close()

    def test_security_headers_are_sent_once(self) -> None:
        """``_SECURITY_HEADERS`` already carries ``nosniff``.

        ``_send`` and ``send_error`` each sent it explicitly and again from
        the tuple, so every routed ops response carried the header twice
        while the progress stream (tuple only) carried it once.  One copy
        on each path, or a client reading headers as a dict loses which
        value was authoritative.
        """
        with self._in_process_server() as port:
            for headers in ({"Authorization": f"Bearer {TOKEN}"}, {}):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    connection.request("GET", "/health", headers=headers)
                    response = connection.getresponse()
                    response.read()
                    nosniff = [
                        value
                        for name, value in response.getheaders()
                        if name.lower() == "x-content-type-options"
                    ]
                    assert nosniff == ["nosniff"], response.status
                finally:
                    connection.close()

    def test_idle_connections_are_capped_and_released(self) -> None:
        import socket

        from rebrew.ops import MAX_CONNECTIONS, OpsServer, WorkerConfig

        with OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1) as server:
            assert server._max_connections == MAX_CONNECTIONS
            server._max_connections = 1
            serving = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            port = server.server_address[1]
            idle = None
            try:
                # An accepted socket that sends no request still owns a handler
                # thread and descriptor; it must consume the admission cap.
                idle = socket.create_connection(("127.0.0.1", port), timeout=WAIT_SECONDS)
                deadline = time.monotonic() + WAIT_SECONDS
                while True:
                    with server._connections_lock:
                        active = server._connections
                    if active == 1 or time.monotonic() >= deadline:
                        break
                    time.sleep(0.01)
                assert active == 1

                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
                try:
                    connection.request(
                        "GET",
                        "/health",
                        headers={"Authorization": f"Bearer {TOKEN}"},
                    )
                    response = connection.getresponse()
                    body = response.read()
                    assert response.status == 503
                    assert response.getheader("Retry-After") == "5"
                    assert json.loads(body)["error"] == "worker-busy"
                finally:
                    connection.close()

                idle.close()
                idle = None
                deadline = time.monotonic() + WAIT_SECONDS
                while True:
                    with server._connections_lock:
                        active = server._connections
                    if active == 0 or time.monotonic() >= deadline:
                        break
                    time.sleep(0.01)
                assert active == 0

                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
                try:
                    connection.request(
                        "GET",
                        "/health",
                        headers={"Authorization": f"Bearer {TOKEN}"},
                    )
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 200
                finally:
                    connection.close()
            finally:
                if idle is not None:
                    idle.close()
                server.shutdown()
                serving.join(timeout=WAIT_SECONDS)
            assert not serving.is_alive()

    def test_sigterm_drains_active_request(self, tmp_path: Path) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        process, port = _start_ops_serve(
            _rebrew("ops"),
            env={**os.environ, "REBREW_OPS_TOKEN": TOKEN},
            extra_args=(
                "--filestore",
                str(filestore),
                "--workspace",
                str(workspace),
                "--concurrency",
                "1",
            ),
        )
        connection = None
        try:
            # A stalled call sent once can lose the slot to the first probe and be refused,
            # leaving every later probe a 400: the helper sends it again until it holds the slot.
            connection = self._hold_the_only_slot(port)
            process.terminate()
            # Poll the observable drain signal instead of a fixed sleep: the
            # SIGTERM handler ends ``serve_forever``, which closes the
            # listening socket while the in-flight call still holds the
            # server in ``drain``. A fresh probe therefore gets refused/
            # reset only once shutdown has begun; a fixed 0.2s could pass
            # before the handler runs on a loaded host (false failure) or
            # mask a server that never stops listening (deadline fails).
            drain_deadline = time.monotonic() + WAIT_SECONDS
            while True:
                assert process.poll() is None, "server exited instead of draining"
                probe = socket.socket()
                probe.settimeout(1)
                try:
                    probe.connect(("127.0.0.1", port))
                except OSError:
                    break
                else:
                    probe.close()
                assert time.monotonic() < drain_deadline, (
                    "server never began shutdown after SIGTERM"
                )
                time.sleep(0.05)
            assert process.poll() is None
            connection.sendall(b'{"xx": 12}')
            reply = b"".join(iter(lambda: connection.recv(4096), b""))
            head, _, body = reply.partition(b"\r\n\r\n")
            assert (head.split(b"\r\n", 1)[0], json.loads(body)["error"]) == (
                b"HTTP/1.0 400 Bad Request",
                "invalid-request",
            )
            assert process.wait(timeout=5) == 0
        finally:
            if connection is not None:
                connection.close()
            if process.poll() is None:
                process.kill()
                process.wait(timeout=WAIT_SECONDS)

    @staticmethod
    @contextlib.contextmanager
    def _serve_in_process(root: Path) -> Generator[tuple[int, Path]]:
        """Run a one-slot in-process ``OpsServer`` over a worker root; yields (port, workspace)."""
        from rebrew.ops import OpsServer

        filestore, workspace = _worker_dirs(root)
        with OpsServer(("127.0.0.1", 0), WorkerConfig(filestore, workspace), TOKEN, 1) as srv:
            port = srv.server_address[1]
            srv.allowed_hosts = frozenset({*srv.allowed_hosts, f"relumea-rebrew:{port}"})
            thread = threading.Thread(
                target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                yield port, workspace
            finally:
                srv.shutdown()
                thread.join(timeout=WAIT_SECONDS)
            assert not thread.is_alive()

    @pytest.fixture
    def server(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        """A one-slot in-process ``OpsServer`` of its own, for a test that writes the workspace."""
        install_in_process_rebrew(monkeypatch)
        with self._serve_in_process(tmp_path) as served:
            yield served

    @pytest.fixture(scope="class")
    @classmethod
    def slot_free_server(cls, tmp_path_factory: pytest.TempPathFactory) -> Any:
        """One server shared by tests whose requests never take the slot or write the workspace."""
        with cls._serve_in_process(tmp_path_factory.mktemp("serve")) as served:
            yield served

    def _post(self, port: int, path: str, body: bytes, headers: dict[str, str]) -> tuple[int, Any]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            req_headers = {"Content-Type": "application/json", **headers}
            connection.request("POST", path, body=body, headers=req_headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def _op(self, port: int, op: str, request: dict[str, Any]) -> Any:
        _validate(_op_schema(op, "request"), request)
        status, reply = self._post(
            port,
            f"/{op}",
            json.dumps(request).encode(),
            {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
        )
        assert status == 200, reply
        _validate(_op_schema(op, "response"), reply)
        return reply

    def test_configured_host_is_exact(self, slot_free_server: tuple[int, Path]) -> None:
        port, _ = slot_free_server
        for host, expected in ((f"relumea-rebrew:{port}", 200), (f"attacker:{port}", 403)):
            status, _ = self._post(
                port,
                "/rebrew.disassemble_bytes",
                b'{"code":"ww==","va":4096,"arch":"x86_64"}',
                {"Host": host, "Authorization": f"Bearer {TOKEN}"},
            )
            assert status == expected

    def test_analyse_then_function_ops(self, server: tuple[int, Path]) -> None:
        port, workspace = server
        project = _check_analysed(
            self._op(port, "rebrew.analyse", _analyse_request()), workspace.resolve()
        )
        assert self._op(port, "rebrew.fingerprint", _binary_file())["sha256"] == SHA256
        reply = self._op(
            port, "rebrew.describe", {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA}
        )
        assert reply["name"] == "fcn_00401000"

    @pytest.mark.parametrize(
        "headers", [{}, {"Authorization": "Bearer wrong"}], ids=["missing-token", "wrong-token"]
    )
    def test_auth_refusals(
        self, slot_free_server: tuple[int, Path], headers: dict[str, str]
    ) -> None:
        port, _workspace = slot_free_server
        status, reply = self._post(port, "/rebrew.fingerprint", b"{}", headers)
        assert (status, reply["error"], reply["status"]) == (401, "unauthorized", 401)

    @pytest.mark.parametrize("op", ["rebrew.fingerprint", "rebrew.verify_function"])
    def test_oversized_request_is_refused_before_reading_body(
        self, slot_free_server: tuple[int, Path], op: str
    ) -> None:
        port, _workspace = slot_free_server
        status, reply = self._post(
            port,
            f"/{op}",
            b"",
            {"Authorization": f"Bearer {TOKEN}", "Content-Length": str(64 << 20)},
        )
        assert (status, reply["error"], reply["status"]) == (413, "invalid-request", 413)
        _validate(_CONTRACT["error_response"], reply)
        if op in COMPILING_OPS:
            assert reply["remote_compile"] == NO_REMOTE_COMPILES
        else:
            assert "remote_compile" not in reply

    @pytest.mark.parametrize(
        ("lengths", "expected"),
        [
            (["-1"], 411),
            (["2", "2"], 400),
            (["2", "5"], 411),
            (["x"], 411),
            (["1_0"], 411),
            (["+2"], 411),
            (["2", "١٢"], 411),
        ],
        ids=[
            "negative",
            "identical-duplicate",
            "differing-duplicate",
            "non-numeric",
            "underscore",
            "signed",
            "non-ascii-duplicate",
        ],
    )
    def test_malformed_content_length_is_refused_before_reading_body(
        self, slot_free_server: tuple[int, Path], lengths: list[str], expected: int
    ) -> None:
        """A negative or disagreeing Content-Length is missing-length, not oversized.

        ``int`` on the stdlib's joined duplicate header fell through to the
        413 refusal, telling the caller a well-formed length was too large;
        identical duplicates name the same body, so they stand.
        """
        port, _workspace = slot_free_server
        request = (
            f"POST /rebrew.fingerprint HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
            + "".join(f"Content-Length: {value}\r\n" for value in lengths)
            + "Connection: close\r\n\r\n{}"
        ).encode()
        with socket.create_connection(("127.0.0.1", port), timeout=WAIT_SECONDS) as connection:
            connection.sendall(request)
            reply = b""
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                reply += chunk
        status, _, body = reply.partition(b"\r\n\r\n")
        assert int(status.split()[1]) == expected
        if expected == 411:
            assert json.loads(body)["error"] == "invalid-request"

    def test_get_is_refused(self, slot_free_server: tuple[int, Path]) -> None:
        port, _workspace = slot_free_server
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            connection.request(
                "GET",
                "/rebrew.fingerprint",
                headers={"Authorization": f"Bearer {TOKEN}"},
            )
            response = connection.getresponse()
            assert (response.status, json.loads(response.read())["error"]) == (
                405,
                "method-not-allowed",
            )
            assert response.getheader("Allow") == "POST"
        finally:
            connection.close()

    def test_anonymous_answers_401_for_every_routed_outcome(
        self, slot_free_server: tuple[int, Path]
    ) -> None:
        """Every routed outcome sits behind the one bearer gate.

        ``docs/CLI.md`` promises every request needs bearer, but the
        refusals used to answer first: an anonymous GET on an op was
        405, on an unknown path 404, a POST on ``/health`` 405, while
        the same POST on an op and GET on ``/health`` were 401.  The
        status alone named the method and the path's existence.  Now
        anonymous callers see only 401 (Host 403 still first); the
        authenticated 404/405 outcomes above are unchanged.
        """
        port, _workspace = slot_free_server
        for idx, (method, path) in enumerate(
            (
                ("GET", "/health"),
                ("POST", "/health"),
                ("PUT", "/health"),
                ("GET", "/rebrew.fingerprint"),
                ("POST", "/rebrew.fingerprint"),
                ("GET", "/nope"),
                ("POST", "/nope"),
                ("TRACE", "/rebrew.fingerprint"),
            )
        ):
            # A peer of its own per route (127.0.0.0/8 is all loopback): avoids
            # both poisoning valid-bearer tests on the shared server and tripping
            # the per-peer auth-failure delay across these eight probes.
            connection = http.client.HTTPConnection(
                "127.0.0.1", port, timeout=WAIT_SECONDS, source_address=(f"127.0.0.{10 + idx}", 0)
            )
            try:
                connection.request(method, path, body=b"{}" if method == "POST" else None)
                response = connection.getresponse()
                body = json.loads(response.read())
                assert (response.status, body["error"]) == (401, "unauthorized"), (method, path)
            finally:
                connection.close()

    def test_json_answers_carry_the_charset(self, slot_free_server: tuple[int, Path]) -> None:
        """Every JSON answer names UTF-8, like the dashboard and the 503 path.

        The health payload, op replies and refusals share one media-type
        spelling; a routed answer without the charset would leave a strict
        client to guess the encoding of a body that is always UTF-8 JSON.
        """
        port, _workspace = slot_free_server
        auth = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
        for method, path, headers, body, status in (
            ("GET", "/health", auth, None, 200),
            ("GET", "/rebrew.fingerprint", auth, None, 405),
            ("POST", "/nope", auth, b"{}", 404),
            ("POST", "/rebrew.fingerprint", auth, b"{}", 400),
        ):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                response.read()
                assert response.status == status, path
                assert response.getheader("Content-Type") == "application/json; charset=utf-8", path
            finally:
                connection.close()

    def test_unknown_method_is_refused_like_get(self, slot_free_server: tuple[int, Path]) -> None:
        """A method with no do_* handler (TRACE/FOO) is 405/404, not 501.

        Authenticated, like every routed outcome: anonymous unknown
        methods answer 401 at the bearer gate instead (see
        :meth:`test_anonymous_answers_401_for_every_routed_outcome`).
        """
        port, _workspace = slot_free_server
        for method, path, status, allow in (
            ("TRACE", "/rebrew.fingerprint", 405, "POST"),
            ("FOO", "/rebrew.fingerprint", 405, "POST"),
            ("TRACE", "/nope", 404, None),
        ):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                connection.request(method, path, headers={"Authorization": f"Bearer {TOKEN}"})
                response = connection.getresponse()
                response.read()
                assert (response.status, response.getheader("Allow")) == (status, allow), (
                    method,
                    path,
                )
            finally:
                connection.close()

    def test_post_to_health_and_metrics_is_refused(
        self, slot_free_server: tuple[int, Path]
    ) -> None:
        port, _workspace = slot_free_server
        auth = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
        for path in ("/health", "/metrics"):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                connection.request("POST", path, body=b"{}", headers=auth)
                response = connection.getresponse()
                body = json.loads(response.read())
                assert (response.status, body["error"], response.getheader("Allow")) == (
                    405,
                    "method-not-allowed",
                    "GET, HEAD",
                )
            finally:
                connection.close()

    def test_identity_refused_answers_406_not_acceptable(
        self, slot_free_server: tuple[int, Path]
    ) -> None:
        port, _workspace = slot_free_server
        refused = {"Authorization": f"Bearer {TOKEN}", "Accept-Encoding": "identity;q=0"}
        for method, path, body in (
            ("POST", "/rebrew.fingerprint", b"{}"),
            ("GET", "/health", None),
            ("GET", "/metrics", None),
        ):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                headers = {**refused, "Content-Type": "application/json"} if body else refused
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                payload = json.loads(response.read())
                assert response.status == 406, (method, path)
                assert payload["error"] == "not-acceptable", (method, path)
                assert response.getheader("Vary") == "Accept-Encoding", (method, path)
            finally:
                connection.close()
        for encoding in ("identity", ""):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                headers = {"Authorization": f"Bearer {TOKEN}"}
                if encoding:
                    headers["Accept-Encoding"] = encoding
                connection.request("GET", "/health", headers=headers)
                response = connection.getresponse()
                response.read()
                assert response.status == 200, encoding
            finally:
                connection.close()
        # Routing precedes encoding: a POST to a GET resource answers 405
        # and an unknown op 404 even when identity is refused, matching the
        # non-POST lane (and the dashboard) instead of masking the outcome
        # with 406.
        for method, path, expected_status, expected_code in (
            ("POST", "/health", 405, "method-not-allowed"),
            ("POST", "/metrics", 405, "method-not-allowed"),
            ("POST", "/rebrew.nope", 404, "unknown-op"),
        ):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                connection.request(
                    method,
                    path,
                    body=b"{}",
                    headers={**refused, "Content-Type": "application/json"},
                )
                response = connection.getresponse()
                payload = json.loads(response.read())
                assert response.status == expected_status, (method, path)
                assert payload["error"] == expected_code, (method, path)
            finally:
                connection.close()

    @pytest.mark.parametrize(
        ("headers", "expected"),
        [
            ({"Origin": ""}, 400),
            ({"Origin": "   "}, 400),
            ({"Origin": "https://evil.example"}, 403),
            ({"Referer": ""}, 400),
            ({"Referer": "https://evil.example"}, 403),
        ],
        ids=["blank-origin", "whitespace-origin", "origin", "blank-referer", "referer"],
    )
    def test_blank_origin_headers_are_not_cross_origin(
        self, slot_free_server: tuple[int, Path], headers: dict[str, str], expected: int
    ) -> None:
        """A present-but-blank Origin is not a browser-shaped POST.

        ``_post`` tests nonblank, but ``_answer`` tested presence, so the
        same blank-Origin request was refused 403 only once admitted to a
        worker slot.  Both gates share one test now; a blank Origin reaches
        dispatch (400 for the missing ``binary_id`` here), a nonblank one
        is refused 403 ``cross-origin``.
        """
        port, _workspace = slot_free_server
        status, reply = self._post(
            port,
            "/rebrew.fingerprint",
            b"{}",
            {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json", **headers},
        )
        assert status == expected
        if expected == 403:
            assert reply["error"] == "cross-origin"
        else:
            assert reply["error"] == "invalid-request"

    def test_health_and_metrics(self) -> None:
        with self._in_process_server() as port:
            self._check_health_and_metrics(port)

    def _check_health_and_metrics(self, port: int) -> None:
        auth = {"Authorization": f"Bearer {TOKEN}"}
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            conn.request("GET", "/health", headers=auth)
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == 200
            payload = json.loads(body)
            assert payload["status"] == "up"
            # A server of its own, so the counts are exact.  ``requests``
            # counts answered requests: the snapshot is read before this
            # answer's status line, which records it, so the first health
            # read is 0 and the next /metrics read counts this answer.  On
            # the shared server the count depended on which tests reached it
            # first (under xdist, possibly none).
            assert payload["requests"] == 0
            assert isinstance(payload["latency_ms_avg"], float)
            assert payload["latency_ms_avg"] >= 0.0
            # The JSON probe carries the same total the exposition prints,
            # so avg is checkable as total/requests without scraping both.
            assert isinstance(payload["latency_ms_total"], float)
            assert payload["latency_ms_total"] >= 0.0
            assert isinstance(payload["uptime_seconds"], float)
            assert payload["uptime_seconds"] >= 0.0
        finally:
            conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            conn.request("GET", "/metrics", headers=auth)
            resp = conn.getresponse()
            text = resp.read().decode()
            assert resp.status == 200
            assert resp.getheader("Content-Type") == "text/plain; version=0.0.4; charset=utf-8"
            requests_total = next(
                int(line.rsplit(" ", 1)[1])
                for line in text.splitlines()
                if line.startswith("rebrew_ops_requests_total ")
            )
            assert requests_total == 1, text
            assert "rebrew_ops_errors_total" in text
            assert "rebrew_ops_latency_ms_total" in text
            # One Prometheus histogram family: its TYPE names the family, the buckets are cumulative, and exactly
            # one bucket is +Inf, equal to _count.
            assert "# TYPE rebrew_ops_latency histogram" in text
            buckets = [
                # A bucket line may carry a Prometheus exemplar
                # (`` # {trace_id="...",span_id="..."} <value>``); the
                # sample value is the field before it.
                line.split(" # ")[0].split(" ")
                for line in text.splitlines()
                if line.startswith("rebrew_ops_latency_bucket{")
            ]
            bounds = [
                name.removeprefix('rebrew_ops_latency_bucket{le="').removesuffix('"}')
                for name, _ in buckets
            ]
            counts = [int(value) for _, value in buckets]
            assert bounds.count("+Inf") == 1 and bounds[-1] == "+Inf" and "inf" not in bounds
            assert counts == sorted(counts)
            count_line = next(
                line for line in text.splitlines() if line.startswith("rebrew_ops_latency_count ")
            )
            assert counts[-1] == int(count_line.split(" ")[1])
        finally:
            conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            conn.request("GET", "/health")
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 401
        finally:
            conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            conn.request("GET", "/metrics")
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 401
        finally:
            conn.close()

        # HEAD must carry headers only, never a body (RFC 9110 §9.3.2).
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            conn.request("HEAD", "/health", headers=auth)
            resp = conn.getresponse()
            assert resp.status == 200
            assert resp.getheader("Content-Length") is not None
            assert resp.read() == b""
        finally:
            conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            conn.request("HEAD", "/metrics", headers=auth)
            resp = conn.getresponse()
            assert resp.status == 200
            assert resp.getheader("Content-Length") is not None
            assert resp.read() == b""
        finally:
            conn.close()

    def test_serve_requires_a_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.ops import app as ops_app

        monkeypatch.delenv("REBREW_OPS_TOKEN", raising=False)
        result = CliRunner().invoke(ops_app, ["serve", "--port", "0"])
        assert result.exit_code == 2
        assert "REBREW_OPS_TOKEN is not set" in result.output

    def test_serve_requires_a_workspace(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.ops import app as ops_app

        monkeypatch.delenv("REBREW_OPS_WORKSPACE", raising=False)
        monkeypatch.setenv("REBREW_OPS_TOKEN", TOKEN)
        result = CliRunner().invoke(ops_app, ["serve", "--port", "0"])
        assert result.exit_code == 2
        assert "serve needs --workspace" in result.output

    def test_project_outside_the_workspace_is_refused(
        self, slot_free_server: tuple[int, Path]
    ) -> None:
        port, _workspace = slot_free_server
        status, reply = self._post(
            port,
            "/rebrew.import-project",
            json.dumps({"project_dir": str(FIXTURES)}).encode(),
            {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
        )
        assert (status, reply["detail"]) == (400, "project_dir must be inside the worker workspace")

    def _hold_the_only_slot(self, port: int) -> socket.socket:
        """A connection whose call holds the worker's only slot while it waits for a body that never comes.

        The worker refuses at once a call that finds the slot taken, even by a request in flight for a
        millisecond, so the stalled call can itself be refused (503 on its own socket). It is sent again
        until a probe finds the slot held and the stalled call was not the one refused.

        Each attempt starts from a free slot. A call whose socket was just closed holds the slot
        until the worker reads the close, and a probe answered 503 for that call would pass off
        a stalled call that was itself refused as the holder.
        """
        deadline = time.monotonic() + WAIT_SECONDS
        while time.monotonic() < deadline:
            self._wait_for_a_free_slot(port, deadline)
            stalled = socket.create_connection(("127.0.0.1", port), timeout=WAIT_SECONDS)
            stalled.sendall(
                f"POST /rebrew.fingerprint HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode()
                + f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n".encode()
            )
            while time.monotonic() < deadline:
                refused, _, _ = select.select([stalled], [], [], 0)
                if refused:  # answered before its body: it lost the slot to another request
                    break
                status, reply = self._post(
                    port,
                    "/rebrew.fingerprint",
                    b"{}",
                    {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
                )
                if status == 503:
                    assert reply["error"] == "worker-busy"
                    return stalled
                time.sleep(0.05)
            stalled.close()
        raise AssertionError("no stalled call ever held the slot")

    def _wait_for_a_free_slot(self, port: int, deadline: float) -> tuple[int, Any]:
        """The dispatcher's answer to a probe once no call holds the worker's only slot."""
        headers = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
        while True:
            status, reply = self._post(port, "/rebrew.fingerprint", b"{}", headers)
            if status != 503:
                return status, reply
            assert time.monotonic() < deadline, "the slot was not released"
            time.sleep(0.05)

    def test_a_full_worker_answers_503_and_a_refused_stalled_call_is_sent_again(self) -> None:
        with self._in_process_server() as port:
            self._check_full_worker_503(port)

    def _check_full_worker_503(self, port: int) -> None:
        headers = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
        first = self._hold_the_only_slot(port)
        try:
            # A second stalled call finds the slot taken and is refused at once: wait for
            # that refusal on its own socket instead of for a fixed time.
            second = socket.create_connection(("127.0.0.1", port), timeout=WAIT_SECONDS)
            try:
                second.sendall(
                    f"POST /rebrew.fingerprint HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode()
                    + f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n".encode()
                )
                refused, _, _ = select.select([second], [], [], WAIT_SECONDS)
                assert refused, "the second stalled call was not refused while the slot was held"
                assert b" 503 " in second.recv(4096).split(b"\r\n", 1)[0]
            finally:
                second.close()
        finally:
            first.close()
        # The refused call is sent again once the slot is free: it must genuinely hold the
        # slot, so a probe is the one refused with 503.
        resent = self._hold_the_only_slot(port)
        try:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                connection.request("POST", "/rebrew.verify_function", body=b"{}", headers=headers)
                response = connection.getresponse()
                reply = json.loads(response.read())
            finally:
                connection.close()
            assert (response.status, reply["error"], response.getheader("Retry-After")) == (
                503,
                "worker-busy",
                "5",
            )
            _validate(_CONTRACT["error_response"], reply)
            assert reply["remote_compile"] == NO_REMOTE_COMPILES
        finally:
            resent.close()
        # Once every stalled socket closes, the slot must be free again: a leaked slot
        # would leave this at 503 instead of the dispatcher's 400.
        status, reply = self._wait_for_a_free_slot(port, time.monotonic() + WAIT_SECONDS)
        assert (status, reply["error"]) == (400, "invalid-request")

    def test_unknown_op_response_has_a_request_id(self, slot_free_server: tuple[int, Path]) -> None:
        port, _workspace = slot_free_server
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            connection.request(
                "POST",
                "/rebrew.nope",
                body=b"{}",
                headers={
                    "Authorization": f"Bearer {TOKEN}",
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            reply = json.loads(response.read())
        finally:
            connection.close()
        assert (response.status, reply["error"], reply["status"]) == (404, "unknown-op", 404)
        request_id = response.getheader("X-Request-Id")
        assert request_id is not None and request_id.startswith("r")


def test_ops_request_ids_are_unique_across_threads() -> None:
    """Concurrent handler threads never share a correlation id.

    ``itertools.count.next`` is a read-modify-write: minting bare in two
    handler threads can read the same value twice (the dashboard locks its
    own mint for the same reason).  Drive the public mint concurrently.
    """
    from concurrent.futures import ThreadPoolExecutor

    from rebrew.ops import next_request_id

    with ThreadPoolExecutor(max_workers=8) as pool:
        minted = list(pool.map(lambda _: next_request_id(), range(400)))
    assert len(set(minted)) == len(minted)


def test_dispatch_5xx_is_logged_and_4xx_is_not(caplog: Any) -> None:
    cfg = WorkerConfig()
    with caplog.at_level(logging.ERROR, logger="rebrew.ops"):
        status5, _ = dispatch(
            cfg,
            "rebrew.fingerprint",
            json.dumps({"binary_id": 1, "sha256": "0" * 64, "name": "x", "key": "k"}).encode(),
        )
    assert status5 == 500
    assert [record.levelno for record in caplog.records] == [logging.ERROR]
    assert "refused" in caplog.records[0].getMessage()
    caplog.clear()
    with caplog.at_level(logging.ERROR, logger="rebrew.ops"):
        status4, _ = dispatch(cfg, "rebrew.nope", b"{}")
    assert status4 == 404
    assert caplog.records == []


def test_handler_fault_is_logged_with_its_request_id_and_counted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A fault that escapes a handler thread must not vanish into stderr.

    ``socketserver`` reports it through ``handle_error`` with no handler in
    hand, so the record has to carry the stamped request id, and the fault has
    to reach the counter ``/health`` and ``/metrics`` read.  A peer that simply
    went away is not a fault and must not move that counter.
    """
    from rebrew.ops import OpsServer, stamp_request

    server = OpsServer.__new__(OpsServer)
    server._metrics_lock = threading.Lock()
    server._unhandled_errors = 0

    def raise_fault() -> None:
        stamp_request("r7")
        try:
            raise RuntimeError("handler exploded")
        except RuntimeError:
            server.handle_error(None, ("127.0.0.1", 9))

    with caplog.at_level(logging.INFO, logger="rebrew.ops"):
        raise_fault()
    assert server._unhandled_errors == 1
    assert logging.ERROR in (entry.levelno for entry in caplog.records)
    blob = "\n".join(caplog.text.splitlines())
    assert "r7" in blob
    assert "RuntimeError" in blob
    assert "handler exploded" in blob

    caplog.clear()
    stamp_request("r8")
    try:
        raise ConnectionResetError("peer reset")
    except ConnectionResetError:
        with caplog.at_level(logging.DEBUG, logger="rebrew.ops"):
            server.handle_error(None, ("127.0.0.1", 9))
    assert server._unhandled_errors == 1
    assert [entry.levelno for entry in caplog.records] == [logging.INFO]


def test_handler_timeout_is_counted_and_named(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A socket timeout escaping a handler thread must reach a counter.

    It never reaches ``record_request`` (no response was written), so
    without counting it a fleet of slow readers leaves /health and
    /metrics at zero timeouts while the log warns.  A peer disconnect
    still counts nothing.
    """
    from rebrew.ops import OpsServer, stamp_request

    with OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1) as server:
        stamp_request("r9")
        try:
            raise TimeoutError("slow reader")
        except TimeoutError:
            with caplog.at_level(logging.WARNING, logger="rebrew.ops"):
                server.handle_error(None, ("127.0.0.1", 9))
        assert server._timeouts == 1
        assert server._unhandled_errors == 0
        assert server.metrics_snapshot()[0]["timeouts"] == 1
    assert "r9" in caplog.text


def test_export_stats_are_zero_without_an_exporter() -> None:
    from rebrew import telemetry

    assert telemetry.export_stats() == {"queued": 0, "dropped": 0, "failed": 0}


def test_send_error_parse_error_runs_under_a_span(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A parse error (400/414/431/505) must carry a trace id, not ``trace_id=-``.

    ``send_error`` fires before routing, outside ``_traced``; without its own
    span the rejection line joined no trace and exported none, unlike every
    routed twin (the dashboard was fixed the same way).  A 5xx parse error
    fails its span.
    """
    from rebrew import telemetry
    from rebrew.ops.http import OpsHandler

    def make_handler(code_server: Any) -> Any:
        handler = OpsHandler.__new__(OpsHandler)
        handler.command = "BADREQUEST"
        handler.requestline = "BADREQUEST"
        handler.request_id = "r991"
        handler.path = ""
        handler.server = code_server
        handler._request_started = time.monotonic()
        handler.wfile = io.BytesIO()
        handler.send_header = lambda *a, **k: None  # type: ignore[method-assign]
        handler.end_headers = lambda *a, **k: None  # type: ignore[method-assign]
        handler.send_response_only = lambda *a, **k: None  # type: ignore[method-assign]
        handler.date_time_string = lambda timestamp=None: "now"  # type: ignore[method-assign]
        span_kinds: list[tuple[str, Any]] = []

        def fake_send_response(code: int, message: str | None = None) -> None:
            opened = telemetry.current()
            if opened is not None:
                span_kinds.append((opened.name, opened.kind))
                opened.set("http.response.status_code", int(code))
                if code >= 500:
                    opened.fail(f"status {code}")

        handler.send_response = fake_send_response  # type: ignore[method-assign]
        return handler, span_kinds

    # ``_request_error_body`` reads ``server.ops``; a real-enough stand-in.
    server = SimpleNamespace(ops=frozenset())
    handler, span_kinds = make_handler(server)
    with caplog.at_level(logging.WARNING, logger="rebrew.ops"):
        handler.send_error(400, "Bad request syntax")
    message = caplog.records[0].getMessage()
    assert message.startswith("r991 rejected BADREQUEST /unknown: code 400 trace_id=")
    assert not message.endswith("trace_id=-")
    assert span_kinds == [("BADREQUEST /unknown", telemetry.KIND_SERVER)]

    caplog.clear()
    handler, span_kinds = make_handler(server)
    with caplog.at_level(logging.WARNING, logger="rebrew.ops"):
        handler.send_error(500, "Internal error")
    assert [r.levelname for r in caplog.records] == ["ERROR"]
    assert not caplog.records[0].getMessage().endswith("trace_id=-")
    assert span_kinds == [("BADREQUEST /unknown", telemetry.KIND_SERVER)]


# ---------------------------------------------------------------------------
# Project archive import
# ---------------------------------------------------------------------------


@pytest.fixture
def analysed_project(
    tmp_path: Path, fresh_analysis: tuple[Path, dict[str, Any]]
) -> tuple[WorkerConfig, Path, Path]:
    """A worker, its filestore, and an analysed project directory to archive.

    A copy of the module's one analysis: each test may change its own.
    """
    config, project = _copy_analysed(fresh_analysis, tmp_path)
    assert config.filestore is not None
    return config, config.filestore, project


def _tar_bytes(
    members: list[tuple[str, bytes | None, str]], *, file_mode: int = 0o644, dir_mode: int = 0o755
) -> bytes:
    """A tar.gz of (name, data, kind) members; kind is file, dir, symlink, hardlink or fifo."""
    import io
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=1) as archive:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size, info.mode = len(data or b""), file_mode
                archive.addfile(info, io.BytesIO(data or b""))
                continue
            info.type = {
                "dir": tarfile.DIRTYPE,
                "symlink": tarfile.SYMTYPE,
                "hardlink": tarfile.LNKTYPE,
                "fifo": tarfile.FIFOTYPE,
            }[kind]
            info.mode = dir_mode
            info.linkname = (data or b"").decode()
            archive.addfile(info)
    return buffer.getvalue()


def _project_members(project: Path, prefix: str = "") -> list[tuple[str, bytes | None, str]]:
    """Every regular file of *project* as tar members, skipping rebrew's lock and cache files."""
    members: list[tuple[str, bytes | None, str]] = []
    for path in sorted(project.rglob("*")):
        relative = path.relative_to(project).as_posix()
        if path.is_file() and not path.name.endswith(".lock") and "/.rebrew/" not in f"/{relative}":
            members.append((prefix + relative, path.read_bytes(), "file"))
    return members


def _import(config: WorkerConfig, filestore: Path, archive: bytes) -> tuple[int, dict[str, Any]]:
    digest, key = _store(filestore, archive)
    request = {
        "binary_id": 1,
        "project_id": "imported",
        "sha256": SHA256,
        "archive_sha256": digest,
        "archive_key": key,
    }
    _validate(_op_schema("rebrew.import_archive", "request"), request)
    status, body = dispatch(config, "rebrew.import_archive", json.dumps(request).encode())
    return status, json.loads(body)


@pytest.mark.parametrize(
    ("under_workspace", "shown"),
    [
        (".scratch/project-import-x/project/src/a.c", "project/src/a.c"),
        (".scratch/call-x/project-import-y/project/src/a.c", "project/src/a.c"),
        (".scratch/call-x/tmp/f.o", "f.o"),
        (".scratch/call-x", "."),
        ("projects/p/src/a.c", "projects/p/src/a.c"),
    ],
)
def test_a_stage_path_is_shown_without_its_scratch_directories(
    under_workspace: str, shown: str
) -> None:
    from rebrew.ops.core import without_host_paths

    workspace = Path("/srv/worker/workspace")
    assert without_host_paths(f"failed: {workspace / under_workspace}", [workspace]) == (
        f"failed: {shown}"
    )


def test_without_host_paths_cuts_windows_spellings() -> None:
    """A Windows host's diagnostics spell roots with backslashes (or a drive).

    The POSIX-only pattern left ``C:\\srv\\ws\\...`` whole, leaking the host
    root into the refusal; a drive spelling of a POSIX root cut to ``C:proj``.
    """
    from rebrew.ops.core import without_host_paths

    assert without_host_paths(r"failed: C:\srv\ws\proj\src\a.c", [Path(r"C:\srv\ws")]) == (
        "failed: proj/src/a.c"
    )
    assert without_host_paths(
        r"failed: C:\srv\ws\.scratch\call-1\x\src\a.c", [Path(r"C:\srv\ws")]
    ) == ("failed: src/a.c")
    assert without_host_paths(r"failed: \\srv\share\proj\a.c", [Path(r"\\srv\share")]) == (
        "failed: proj/a.c"
    )
    assert without_host_paths(r"failed: C:\other\a.c", [Path(r"C:\srv\ws")]) == "failed: a.c"


class TestSurrogatePaths:
    def test_valid_path_rejects_surrogateescape_name_without_crashing(self) -> None:
        """A filename with non-UTF-8 bytes (``os.fsdecode`` surrogateescape) is
        invalid, not a ``UnicodeEncodeError`` crash."""
        import os

        from rebrew.ops.named_snapshot import _valid_path

        assert not _valid_path(os.fsdecode(b"src/caf\xe9.c"))
        assert not _valid_path("src/café.c")
        assert _valid_path("src/caf\u00e9.c")

    def test_binary_project_rejects_lone_surrogate_project_id(self) -> None:
        from rebrew.ops.core import OpsError
        from rebrew.ops.handlers_analysis import _binary_project

        class _Cfg:
            def require_workspace(self) -> Path:
                return Path("/nonexistent-workspace")

        with pytest.raises(OpsError, match="lone surrogates"):
            _binary_project(cast("Any", _Cfg()), "\ud800bad", "0" * 64)

    def test_error_body_replaces_surrogateescape_in_detail(self) -> None:
        """A detail naming a non-UTF-8 disk path must not crash the refusal."""
        import json

        from rebrew.ops.core import error_body

        body = error_body("invalid_request", "bad path caf\udce9 file", 400)
        detail = json.loads(body)["detail"]
        assert detail == "bad path caf\ufffd file"

    def test_error_texts_redact_personal_data(self) -> None:
        """Refusal text sent to a remote ops caller keeps no email, query, or home user."""
        import json

        from rebrew.ops.core import bounded, bounded_lines, error_body, without_host_paths

        raw = (
            "failed for john.smith@example.com at /home/alice/proj/src/f.c "
            "see https://x.test/p?token=secret123&q=alice"
        )
        for shown in (
            bounded(raw),
            bounded_lines(raw),
            without_host_paths(raw),
            json.loads(error_body("invalid_request", raw, 400))["detail"],
        ):
            assert "john.smith" not in shown, shown
            assert "secret123" not in shown, shown
            assert "alice" not in shown, shown

    def test_error_body_cuts_worker_paths_to_file_names(self) -> None:
        """A refusal naming the staged database or config by its worker path
        leaves only the file name; relative paths a caller can act on stay."""
        import json

        from rebrew.ops.core import error_body

        staged = "/srv/worker/.scratch/call-7/staged/rebrew-data.sqlite: invalid isolated metadata"
        shown = json.loads(error_body("invalid_request", staged, 400))["detail"]
        assert shown == "rebrew-data.sqlite: invalid isolated metadata", shown
        windows = r"C:\srv\rebrew\projects\abc\rebrew-project.toml: bad"
        shown = json.loads(error_body("invalid_request", windows, 400))["detail"]
        assert shown == "rebrew-project.toml: bad", shown
        relative = "src/foo.c:12: bad token"
        assert json.loads(error_body("invalid_request", relative, 400))["detail"] == relative

    @pytest.mark.parametrize(
        "file",
        [
            "/src/f.c",
            "\\src\\f.c",
            "../f.c",
            "src/../../f.c",
            "src/..",
            "./f.c",
            "src//f.c",
            "C:/src/f.c",
            "c:f.c",
            "",
            "src/f\n.c",
            "src/caf\udce9.c",
            "a" * 1025,
            "src/\u202ef.c",
        ],
        ids=[
            "absolute",
            "backslash",
            "parent",
            "inner-parent",
            "trailing-parent",
            "dot",
            "empty-segment",
            "drive",
            "drive-relative",
            "empty",
            "control",
            "surrogate",
            "too-long",
            "bidi",
        ],
    )
    def test_a_refusal_names_no_file_but_a_bounded_relative_path(self, file: str) -> None:
        """``file`` reaches the body only as a project-relative path the schema accepts, and
        ``line`` only beside it."""
        from rebrew.ops.core import SOURCE_REFUSED, OpsError, error_body

        refused = OpsError("bad", code=SOURCE_REFUSED, status=422, file=file, line=3)
        body = json.loads(
            error_body(refused.code, str(refused), 422, file=refused.file, line=refused.line)
        )
        assert "file" not in body and "line" not in body, body

    def test_a_refusal_names_a_relative_file_and_its_line(self) -> None:
        from rebrew.ops.core import SOURCE_FILE_MAX_CHARS, SOURCE_REFUSED, OpsError, error_body

        for file in ("src/mini/f.c", ".hidden/f.c", "a" * SOURCE_FILE_MAX_CHARS):
            refused = OpsError("bad", code=SOURCE_REFUSED, status=422, file=file, line=3)
            body = json.loads(
                error_body(refused.code, str(refused), 422, file=refused.file, line=refused.line)
            )
            _validate(_CONTRACT["error_response"], body)
            assert (body["file"], body["line"]) == (file, 3)
            assert (refused.to_dict()["file"], refused.to_dict()["line"]) == (file, 3)
        assert OpsError("bad", file="src/f.c", line=0).line is None

    def test_address_va_rejects_non_int_and_negative(self) -> None:
        """``address_va`` is the ops trust boundary for request VAs.

        Handlers only pass ``req.va`` from validated requests in tests, so
        the documented refusal (bool/float/str/None/negative → ``OpsError``)
        was never directly exercised: ``True`` becoming VA 1, ``1.0``
        becoming VA 1, or ``-1`` wrapping downstream would pass.
        """
        from rebrew.ops import address_va
        from rebrew.ops.core import OpsError

        assert address_va(0) == 0
        assert address_va(4096) == 4096
        for bad in (-1, True, False, 1.0, "4096", None):
            with pytest.raises(OpsError, match="va must be a non-negative integer"):
                address_va(bad)  # ty: ignore[invalid-argument-type] -- refusal case

    def test_call_scans_answers_uncacheable_answer_without_crashing(self) -> None:
        """An answer carrying surrogateescape text is served, just not kept."""
        from rebrew.ops.core import CallScans

        scans = CallScans(max_entries=8, max_bytes=1 << 20)
        calls = 0

        def scan() -> tuple[dict[str, str], bool]:
            nonlocal calls
            calls += 1
            return {"path": "caf\udce9"}, True

        assert scans.answer(("/root", "abc"), scan) == {"path": "caf\udce9"}
        assert scans.answer(("/root", "abc"), scan) == {"path": "caf\udce9"}
        assert calls == 2

    def test_call_scans_clear_wakes_followers_without_rescanning(self) -> None:
        """``clear()`` at shutdown wakes followers, which refuse, never rescan.

        A follower with no cancellation context waits on the leader event
        with only a cancellation poll; without the wake it hangs until the
        leader scan finishes, and the ``_scanning`` claim outlives the cache.
        """
        from rebrew.ops.core import CallScans, OpsError

        scans = CallScans(max_entries=8, max_bytes=1 << 20)
        started, release = threading.Event(), threading.Event()
        scanned = 0

        def scan() -> tuple[Mapping[str, Any], bool]:
            nonlocal scanned
            scanned += 1
            started.set()
            assert release.wait(timeout=WAIT_SECONDS)
            return {"references": []}, True

        with ThreadPoolExecutor(max_workers=2) as pool:
            leader = pool.submit(scans.answer, ("root", "digest"), scan)
            assert started.wait(timeout=WAIT_SECONDS)
            follower = pool.submit(scans.answer, ("root", "digest"), scan)
            # Let the follower reach its wait, then stop the worker.
            time.sleep(0.1)
            scans.clear()
            with pytest.raises(OpsError, match="stopping"):
                follower.result(timeout=WAIT_SECONDS)
            release.set()
            assert leader.result(timeout=WAIT_SECONDS) == {"references": []}
        assert scanned == 1
        assert not scans._scanning

    def test_dispatch_refuses_answer_carrying_surrogateescape(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An answer naming a non-UTF-8 disk path fails as a 500 here, not
        as a malformed-JSON decode error at the msgspec client."""
        import json

        import rebrew.ops as ops_mod

        def fake_answer(config: Any, name: str, body: bytes) -> dict[str, Any]:
            del config, name, body
            return {"path": "caf\udce9"}

        monkeypatch.setattr(ops_mod, "_answer", fake_answer)
        status, body = dispatch(WorkerConfig(), "rebrew.fingerprint", b"{}")
        assert status == 500
        assert json.loads(body)["detail"] == (
            "rebrew.fingerprint produced a reply that is not JSON"
        )

    def test_dispatch_refuses_tuple_carried_surrogateescape(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A surrogate inside a tuple value is refused like a list one:
        json encodes tuples as arrays, so the guard must walk them too."""
        import json

        import rebrew.ops as ops_mod

        def fake_answer(config: Any, name: str, body: bytes) -> dict[str, Any]:
            del config, name, body
            return {"paths": ("caf\udce9",)}

        monkeypatch.setattr(ops_mod, "_answer", fake_answer)
        status, body = dispatch(WorkerConfig(), "rebrew.fingerprint", b"{}")
        assert status == 500
        assert json.loads(body)["detail"] == (
            "rebrew.fingerprint produced a reply that is not JSON"
        )

    def test_declared_reply_strips_withheld_member_from_tuple_rows(self) -> None:
        """A withheld member inside tuple rows is stripped like list rows.

        ``json`` encodes tuples as arrays: the withheld/declared lanes must
        walk tuples too, or a tuple-carried ``map`` (a host path) survives
        projection and the decoded schema check then refuses the whole
        reply as outside its schema, while the list form answers clean.
        """
        import json

        from rebrew.ops.core import declared_reply
        from rebrew.ops.replies import reply_schema_error

        owner = {
            "symbol": "g",
            "library": "crt",
            "member": "crt.lib",
            "map_hash": "0" * 64,
            "evidence": "link-map",
            "map": "C:\\host\\secret.map",
        }
        reply: dict[str, Any] = {
            "globals": {
                "g": {
                    "name": "g",
                    "type": "int",
                    "declared_in": [],
                    "defined_in": [],
                    "referenced_in": [],
                    "library_owners": (owner,),
                    "storage_kind": "data",
                    "size": None,
                    "backing": "",
                    "link_symbol": "g",
                    "generated_owners": [],
                    "annotated": False,
                }
            },
            "count": 1,
            "data_annotations": [],
            "limit": None,
            "offset": 0,
            "sections": None,
            "summary": {
                "total": 1,
                "annotated": 0,
                "unannotated": 1,
                "data_entries": 0,
                "conflicts": 0,
                "multiple_definitions": 0,
                "library_owned": 0,
            },
            "truncated": False,
            "type_conflicts": [],
            "unread": [],
        }
        declared = declared_reply("rebrew.data_list", reply)
        assert declared["globals"]["g"]["library_owners"] == [
            {
                "symbol": "g",
                "library": "crt",
                "member": "crt.lib",
                "map_hash": "0" * 64,
                "evidence": "link-map",
            }
        ]
        assert reply_schema_error("rebrew.data_list", json.dumps(declared).encode()) is None


class TestImportArchive:
    @pytest.fixture(autouse=True)
    def _import_in_process(
        self, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if request.node.get_closest_marker("supervised") is None:
            _in_process(monkeypatch, "rebrew.import_archive")
            _call_references_in_process(monkeypatch)

    def test_every_target_of_an_archive_is_confined_not_only_the_selected_one(
        self, analysed_project: tuple[WorkerConfig, Path, Path], tmp_path: Path
    ) -> None:
        """A target listed first and naming the installed binary by absolute path is refused."""
        import tomllib

        from rebrew.ops.handlers_analysis import _binary_project

        config, filestore, project = analysed_project
        toml_path = project / "rebrew-project.toml"
        text = toml_path.read_text(encoding="utf-8")
        ((name, entry),) = tomllib.loads(text)["targets"].items()
        assert config.workspace is not None
        installed = config.workspace / _binary_project(config, "imported", SHA256)
        outside = tmp_path / "outside"
        evil = (
            "[targets.evil]\n"
            f'binary = "{installed / entry["binary"]}"\n'
            f'reversed_dir = "{entry.get("reversed_dir", "src/" + name)}"\n'
            f'raw_link = "{outside / "linked.exe"}"\n'
            f'output_dir = "{outside}"\n'
            f'module = "{entry.get("module", name)}"\n\n'
        )
        at = text.index("[targets.")
        toml_path.write_text(text[:at] + evil + text[at:], encoding="utf-8")
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert "evil" in reply["detail"]

    def test_a_hash_selected_binary_outside_the_project_is_not_selected(
        self, analysed_project: tuple[WorkerConfig, Path, Path], tmp_path: Path
    ) -> None:
        import tomllib

        from rebrew.ops.staging import target_config

        _config, _filestore, project = analysed_project
        toml_path = project / "rebrew-project.toml"
        text = toml_path.read_text(encoding="utf-8")
        ((name, entry),) = tomllib.loads(text)["targets"].items()
        outside = tmp_path / "outside.exe"
        outside.write_bytes((project / entry["binary"]).read_bytes())
        at = text.index("[targets.")
        toml_path.write_text(
            text[:at] + f'[targets.evil]\nbinary = "{outside}"\n\n' + text[at:], encoding="utf-8"
        )
        assert target_config(project, SHA256).target_name == name

    def test_import_uses_the_selected_binary_as_the_default(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        import tomlkit

        from rebrew.config import load_config

        config, filestore, project = analysed_project
        target = load_config(project).target_name
        expected = _call(config, "rebrew.call_references", {"project_dir": str(project)})
        assert expected["references"]

        config_file = project / "rebrew-project.toml"
        doc = tomlkit.parse(config_file.read_text(encoding="utf-8"))
        doc["targets"]["setup"] = {"binary": "setup.exe", "format": "pe", "arch": "x86_32"}
        doc["project"]["default_target"] = "setup"
        config_file.write_text(tomlkit.dumps(doc), encoding="utf-8")
        (project / "setup.exe").write_bytes(make_pe(b"\xc3"))
        setup_sources = project / "src" / "setup"
        setup_sources.mkdir()
        (setup_sources / "setup.c").write_text("void setup(void) {}\n", encoding="utf-8")

        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert status == 200, reply
        installed = Path(reply["project"])
        installed_config = load_config(installed)
        assert installed_config.target_name == target
        assert load_config(installed, target="setup").target_binary == installed / "setup.exe"
        captured_config = next(
            entry["data"]
            for entry in reply["analysis_capture"]["entries"]
            if entry["path"] == "rebrew-project.toml"
        )
        assert base64.b64decode(captured_config) == (installed / "rebrew-project.toml").read_bytes()
        assert _call(config, "rebrew.call_references", {"project_dir": str(installed)}) == expected

    def test_refuses_inventory_names_that_are_not_names(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        from rebrew.config import inventory_path_for, load_config

        config, filestore, project = analysed_project
        cfg = load_config(project)
        inventory = inventory_path_for(cfg.reversed_dir, cfg)
        entries = json.loads(inventory.read_text(encoding="utf-8"))
        entries[0]["name"] = "f" * 4097
        entries[1]["name"] = "f\u2028"
        entries.append({"va": entries[1]["va"], "size": 1, "name": "g\x01", "tool_name": "h\n"})
        inventory.write_text(json.dumps(entries), encoding="utf-8")
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert reply["detail"] == (
            "the archive's function inventory has names that are not function names: "
            "1 name longer than 4096 characters, 3 names with a control character or line break"
        )
        # Twelve printable characters are a name; the skeleton reads no count from its @N.
        entries = [{**entry, "name": "f@4000000000"} for entry in entries[:2]]
        inventory.write_text(json.dumps(entries), encoding="utf-8")
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert status == 200, reply

    def test_import_preserves_source_with_nested_declspecs(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        config, filestore, project = analysed_project
        path = next(project.rglob("*.c"))
        source = (
            path.read_bytes()
            + b"\n__declspec(align((16))) __declspec(noinline) int extra(void);\n/*"
            + b" " * 100_000
            + b"*/\n"
        )
        path.write_bytes(source)
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert status == 200, reply
        installed = Path(reply["project"])
        assert (installed / path.relative_to(project)).read_bytes() == source

    def test_import_accepts_a_source_with_a_long_expression(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        """A 2,000-term sum is a tree 2,000 levels deep; a per-level recursion raised RecursionError."""
        config, filestore, project = analysed_project
        path = next(project.rglob("*.c"))
        terms = 2000
        source = (
            path.read_bytes()
            + b"".join(b"extern int z%d;\n" % k for k in range(terms))
            + b"int sum_all(void) { return "
            + b" + ".join(b"z%d" % k for k in range(terms))
            + b"; }\n"
        )
        path.write_bytes(source)
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert status == 200, reply
        installed = Path(reply["project"])
        assert (installed / path.relative_to(project)).read_bytes() == source

    @pytest.mark.parametrize(
        "declaration",
        [
            "int " + "(" * 2000 + "deep" + ")" * 2000 + "(void){ return 0; }\n",
            "int " + "*" * 2000 + "p;\nint deep(void){ return 0; }\n",
            "int arr" + "[1]" * 2000 + ";\nint deep(void){ return 0; }\n",
        ],
        ids=["paren-declarator", "pointer-declarator", "nested-array"],
    )
    def test_import_accepts_a_source_with_a_deep_declarator(
        self, analysed_project: tuple[WorkerConfig, Path, Path], declaration: str
    ) -> None:
        """A declarator 2,000 levels deep; the function-name walk recursed once per level."""
        config, filestore, project = analysed_project
        path = next(project.rglob("*.c"))
        source = path.read_bytes() + declaration.encode()
        path.write_bytes(source)
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert status == 200, reply
        installed = Path(reply["project"])
        assert (installed / path.relative_to(project)).read_bytes() == source

    def test_failed_replacement_preserves_the_installed_project(
        self, analysed_project: tuple[WorkerConfig, Path, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _in_process(monkeypatch, "rebrew.import_archive")
        import ctypes
        import errno

        config, filestore, project = analysed_project
        archive = _tar_bytes(_project_members(project))
        status, reply = _import(config, filestore, archive)
        assert status == 200, reply
        installed = Path(reply["project"])
        original = (installed / "rebrew-project.toml").read_bytes()
        rename = Path.rename

        def fail_new_install(source: Path, target: Path) -> Path:
            if target == installed and not target.exists():
                raise OSError(errno.EIO, "replacement write failed")
            return rename(source, target)

        def fail_exchange(*_args: Any) -> int:
            ctypes.set_errno(errno.EIO)
            return -1

        monkeypatch.setattr(Path, "rename", fail_new_install)
        monkeypatch.setattr(ctypes.CDLL, "renameat2", staticmethod(fail_exchange), raising=False)
        status, reply = _import(config, filestore, archive)
        assert status == 500, reply
        assert (installed / "rebrew-project.toml").read_bytes() == original

    def test_imports_the_matching_target_with_its_statuses_and_capture(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        from rebrew.config import load_config, target_module
        from rebrew.metadata.functions import update_field, update_source_status

        config, filestore, project = analysed_project
        module = target_module(load_config(project))
        assert update_source_status(project, "EXACT", module, ENTRY_VA, force=True)
        update_field(project, 0x500000, "NOTE", "a record of another module", "OTHERMOD")
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project, "export/")))
        assert status == 200, reply
        _validate(_op_schema("rebrew.import_archive", "response"), reply)
        installed = Path(reply["project"])
        scope = hashlib.sha256(b"imported").hexdigest()
        assert config.workspace is not None
        assert installed == config.workspace / "projects" / "scopes" / scope / SHA256
        [target] = reply["targets"]
        assert target["sha256"] == SHA256
        assert {row["va"]: row["status"] for row in target["functions"]}[ENTRY_VA] == "EXACT"
        capture = reply["analysis_capture"]
        assert (capture["binary_sha256"], capture["target"]) == (SHA256, target["name"])
        assert sum(entry["kind"] == "binary" for entry in capture["entries"]) == 1
        assert reply["intake"]["module"] == module
        assert reply["intake"]["dropped_records"] == 1
        assert "OTHERMOD." not in (installed / "rebrew-functions.toml").read_text()

    def test_an_archive_brings_no_engine_state(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        config, filestore, project = analysed_project
        forged: list[tuple[str, bytes | None, str]] = [
            ("export/.rebrew/verify_cache.toml", b'[0x401000]\nstatus = "EXACT"\n', "file"),
            ("export/.rebrew/decompme-uploads.json", b'{"forged": "slug"}\n', "file"),
        ]
        archive = _tar_bytes(_project_members(project, "export/") + forged)
        status, reply = _import(config, filestore, archive)
        assert status == 200, reply
        assert reply["intake"]["skipped_engine_state"] == 2
        installed = Path(reply["project"])
        assert (installed / "rebrew-project.toml").is_file()
        assert not (installed / ".rebrew" / "verify_cache.toml").exists()
        assert not (installed / ".rebrew" / "decompme-uploads.json").exists()
        assert _call(config, "rebrew.call_references", {"project_dir": str(installed)})[
            "references"
        ]

    @pytest.mark.supervised
    def test_a_killed_import_leaves_no_stage_or_temporary_file(
        self, analysed_project: tuple[WorkerConfig, Path, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tempfile

        from rebrew.ops import SCRATCH_DIR, supervise

        config, filestore, project = analysed_project
        assert config.workspace is not None
        archive = _tar_bytes(_project_members(project))
        supervise.start()
        # The worker makes .scratch for its first supervised call; the call itself adds nothing.
        (config.workspace / SCRATCH_DIR).mkdir(exist_ok=True)
        before = sorted(config.workspace.rglob("*"))
        op = OPS["rebrew.import_archive"]
        monkeypatch.setitem(
            OPS, "rebrew.import_archive", dataclasses.replace(op, run=_import_killed_once_staged)
        )
        status, reply = _import(config, filestore, archive)
        assert (status, reply["error"]) == (422, "resource-limit"), reply
        assert sorted(config.workspace.rglob("*")) == before
        assert list(Path(tempfile.gettempdir()).glob(f"{_LEAK_PROBE}*")) == []

    def test_refuses_an_archive_whose_binary_is_not_the_project_binary(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        config, filestore, project = analysed_project
        members = [
            (name, b"MZ not the stored binary" if data == BINARY_BYTES else data, kind)
            for name, data, kind in _project_members(project)
        ]
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert SHA256 in reply["detail"]

    @pytest.mark.parametrize(
        ("member", "why"),
        [
            (("../escape.txt", b"x", "file"), "../escape.txt"),
            (("/etc/evil", b"x", "file"), "evil"),
            (("link", b"/etc/passwd", "symlink"), "link"),
            (("hard", b"rebrew-project.toml", "hardlink"), "hard"),
            (("pipe", None, "fifo"), "pipe"),
        ],
    )
    def test_refuses_unsafe_entries_before_writing_them(
        self,
        tmp_path: Path,
        analysed_project: tuple[WorkerConfig, Path, Path],
        member: tuple[str, bytes | None, str],
        why: str,
    ) -> None:
        config, filestore, project = analysed_project
        status, reply = _import(config, filestore, _tar_bytes([*_project_members(project), member]))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert why in reply["detail"]
        assert not (tmp_path / "escape.txt").exists()
        assert config.workspace is not None
        assert not (
            config.workspace / "projects" / "scopes" / hashlib.sha256(b"imported").hexdigest()
        ).exists()

    @pytest.mark.parametrize("code", ["ENOSPC", "EACCES", "EIO"])
    def test_a_failed_write_on_the_worker_is_a_server_error(
        self,
        analysed_project: tuple[WorkerConfig, Path, Path],
        monkeypatch: pytest.MonkeyPatch,
        code: str,
    ) -> None:
        """A full disk or a fault writing a good archive's member is not the upload's damage."""
        import errno

        _in_process(monkeypatch, "rebrew.import_archive")
        config, filestore, project = analysed_project
        real_open = Path.open

        def failing_open(path: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            if mode == "xb":
                raise OSError(getattr(errno, code), os.strerror(getattr(errno, code)))
            return real_open(path, mode, *args, **kwargs)

        monkeypatch.setattr(Path, "open", failing_open)
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert (status, reply["error"]) == (500, "engine-error"), reply

    def test_refuses_more_entries_than_the_bound(
        self, analysed_project: tuple[WorkerConfig, Path, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _in_process(monkeypatch, "rebrew.import_archive")
        import rebrew.project_archive

        config, filestore, project = analysed_project
        members = _project_members(project)
        monkeypatch.setattr(rebrew.project_archive, "ARCHIVE_MAX_ENTRIES", len(members) - 1)
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert "entries" in reply["detail"]

    @pytest.mark.parametrize(
        ("setting", "named"),
        [
            ('execution_backend = "unshare"', "execution_backend"),
            ('command = "sh -c true"', "command"),
            ('recompile_url = "http://127.0.0.1:9"', "recompile_url"),
        ],
    )
    def test_refuses_settings_that_run_or_reach_something(
        self, analysed_project: tuple[WorkerConfig, Path, Path], setting: str, named: str
    ) -> None:
        config, filestore, project = analysed_project
        members = []
        for name, data, kind in _project_members(project):
            if name == "rebrew-project.toml":
                assert data is not None
                table = f'[targets."{target_name("mini.exe")}".compiler]'
                data += f"\n{table}\n{setting}\n".encode()
            members.append((name, data, kind))
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert named in reply["detail"]

    @pytest.mark.parametrize(
        "nested_toml,named",
        [
            ('[compiler]\ncommand = "sh -c true"\n', "command"),
            ('[targets.x]\nraw_link = "linked.exe"\n', "raw_link"),
        ],
    )
    def test_refuses_nested_project_settings_that_run_or_reach_something(
        self, analysed_project: tuple[WorkerConfig, Path, Path], nested_toml: str, named: str
    ) -> None:
        """A nested project config installs with the tree, so it carries the root refusal."""
        config, filestore, project = analysed_project
        members = _project_members(project) + [
            ("export/sub/rebrew-project.toml", nested_toml.encode(), "file")
        ]
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert named in reply["detail"]

    def test_an_unreadable_config_is_invalid_project_config(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        """An archive config rebrew cannot read answers the code every supplied config refusal shares."""
        config, filestore, project = analysed_project
        members = [
            (name, b"[targets\n" if name == "rebrew-project.toml" else data, kind)
            for name, data, kind in _project_members(project)
        ]
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (400, "invalid-project-config"), reply
        assert reply["detail"].startswith("invalid project config: rebrew-project.toml")
        assert str(config.workspace) not in reply["detail"]

    def test_a_content_window_past_the_largest_ne_segment_is_refused(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        """No NE segment can hold a longer window; the refusal names the target and the bound."""
        config, filestore, project = analysed_project
        name = target_name("mini.exe")
        members = []
        for member, data, kind in _project_members(project):
            if member == "rebrew-project.toml":
                assert data is not None
                header = f'[targets."{name}"]\n'.encode()
                assert header in data, data
                data = data.replace(header, header + b"content_window = 65537\n", 1)
            members.append((member, data, kind))
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (400, "invalid-project-config"), reply
        assert f"[targets.{name}].content_window = 65537" in reply["detail"], reply
        assert "1..65536" in reply["detail"], reply

    @pytest.mark.parametrize("op", ["rebrew.coverage_report", "rebrew.security_scan"])
    def test_a_project_dir_config_rebrew_refuses_answers_as_import_does(
        self, analysed_project: tuple[WorkerConfig, Path, Path], op: str
    ) -> None:
        """A project_dir config rebrew cannot load is the request's fault, not the engine's."""
        config, filestore, project = analysed_project
        name = target_name("mini.exe")
        toml = project / "rebrew-project.toml"
        header = f'[targets."{name}"]\n'
        text = toml.read_text(encoding="utf-8")
        assert header in text, text
        toml.write_text(text.replace(header, header + "content_window = 65537\n", 1), "utf-8")
        _status, imported = _import(config, filestore, _tar_bytes(_project_members(project)))
        request = {
            "rebrew.coverage_report": {"project_dir": str(project), "sha256": SHA256},
            "rebrew.security_scan": {
                "binary_id": 1,
                "project_dir": str(project),
                "min_severity": "low",
            },
        }[op]
        _validate(_op_schema(op, "request"), request)
        status, body = dispatch(config, op, json.dumps(request).encode())
        reply = json.loads(body)
        assert (status, reply["error"]) == (400, "invalid-project-config"), reply
        assert reply["detail"] == imported["detail"]
        assert str(config.workspace) not in reply["detail"]

    @pytest.mark.parametrize("scope", ["project", "targets", "nested"])
    def test_refuses_custom_address_comment_patterns(
        self, analysed_project: tuple[WorkerConfig, Path, Path], scope: str
    ) -> None:
        config, filestore, project = analysed_project
        target = target_name("mini.exe")
        table = f'targets."{target}"' if scope == "targets" else "project"
        settings = (
            f"\n[{table}.address_comments]\n"
            "regex = 'TAG (?P<module>[A-Z]+) (?P<va>0x[0-9]+)'\n"
            'template = "/* TAG $module $va */"\n'
        ).encode()
        members = _project_members(project)
        if scope == "nested":
            members.append(("src/rebrew-project.toml", settings, "file"))
        else:
            members = [
                (name, (data or b"") + settings if name == "rebrew-project.toml" else data, kind)
                for name, data, kind in members
            ]
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert "address_comments.regex" in reply["detail"]

    def test_existing_project_refuses_custom_address_comment_patterns(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        config, _filestore, project = analysed_project
        path = project / "rebrew-project.toml"
        path.write_text(
            path.read_text()
            + "\n[project.address_comments]\n"
            + "regex = 'TAG (?P<module>[A-Z]+) (?P<va>0x[0-9]+)'\n"
            + 'template = "/* TAG $module $va */"\n'
        )
        refusal = _refusal(
            config, "rebrew.call_references", json.dumps({"project_dir": str(project)}).encode()
        )
        assert (refusal["status"], refusal["error"]) == (400, "invalid-request")
        assert "address_comments.regex" in refusal["detail"]

    def test_archive_modes_never_reach_the_installed_project(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        """Read-only, setuid and sticky modes in the archive are not kept: directories stay writable."""
        config, filestore, project = analysed_project
        members = _project_members(project)
        directories = sorted({str(Path(name).parent) for name, _data, _kind in members} - {"."})
        archive = _tar_bytes(
            [(name, None, "dir") for name in directories] + members,
            file_mode=0o4444,
            dir_mode=0o1555,
        )
        status, reply = _import(config, filestore, archive)
        assert status == 200, reply
        installed = Path(reply["project"])
        for path in (installed, *installed.rglob("*")):
            mode = stat.S_IMODE(path.lstat().st_mode)
            assert not mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX), path
            # Directories must stay writable (unpack creates them, later
            # ops write into them); files are pinned to 0o644 by
            # ``_unpack``'s chmod, checked exactly below for sources.
            # ``or path.is_file()`` let a read-only directory pass.
            if path.is_dir():
                assert mode & stat.S_IWUSR, path
        sources = [path for path in installed.rglob("*.c") if path.is_file()]
        assert sources and all(stat.S_IMODE(path.stat().st_mode) == 0o644 for path in sources)

    def test_a_replaced_project_the_worker_cannot_delete_does_not_fail_the_import(
        self,
        analysed_project: tuple[WorkerConfig, Path, Path],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A file of the binary's earlier project the worker may not unlink (production: a foreign
        SELinux category on PRINCIPLES.md) is left behind and logged; the import itself succeeds."""
        _in_process(monkeypatch, "rebrew.import_archive")
        config, filestore, project = analysed_project
        assert config.workspace is not None
        scope = hashlib.sha256(b"imported").hexdigest()
        shutil.copytree(project, config.workspace / "projects" / "scopes" / scope / SHA256)
        unlink = os.unlink

        def denied(path: Any, *args: Any, **kwargs: Any) -> None:
            if Path(path).name == "PRINCIPLES.md":
                raise PermissionError(13, "Permission denied", str(path))
            unlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "unlink", denied)
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        monkeypatch.undo()
        assert status == 200, reply
        assert Path(reply["project"]).joinpath("rebrew-project.toml").is_file()
        [left] = (config.workspace / ".scratch").glob("replaced-*")
        assert [path.name for path in left.rglob("PRINCIPLES.md")] == ["PRINCIPLES.md"]
        assert any(str(left) in record.getMessage() for record in caplog.records)

    def test_an_import_parses_the_function_store_once_with_its_formatting(
        self, analysed_project: tuple[WorkerConfig, Path, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A format-preserving parse is the import's dearest step on a whole-game store: the
        private copy is migrated with one, not a preview and a migration."""
        _in_process(monkeypatch, "rebrew.import_archive")
        import rebrew.metadata.files as files

        config, filestore, project = analysed_project
        reads: list[str] = []
        from rebrew.utils import load_toml_for_write_strict as load

        load_single = files._load_roundtrip

        def counted(path: Path, description: str) -> Any:
            reads.append(Path(path).name)
            return load(path, description)

        def counted_single(path: Path, description: str, validate: Any) -> Any:
            reads.append(Path(path).name)
            return load_single(path, description, validate)

        # Fragmented stores load each member strictly; a single-file store goes
        # through the lazy round-trip loader.
        monkeypatch.setattr(files, "load_toml_for_write_strict", counted)
        monkeypatch.setattr(files, "_load_roundtrip", counted_single)
        status, reply = _import(config, filestore, _tar_bytes(_project_members(project)))
        assert status == 200, reply
        assert reads.count("rebrew-functions.toml") == 1

    def test_a_source_outside_the_reversed_directory_is_captured_as_a_source(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        """A library row may bind a reference source outside the reversed directory (guild's
        references/zlib/*.c): every source the report names is a captured source, or the backend
        refuses the import."""
        config, filestore, project = analysed_project
        moved = "references/lib/fcn_00401000.c"
        members = []
        for name, data, kind in _project_members(project):
            if name == "src/mini/fcn_00401000.c":
                name = moved
            elif name == "rebrew-functions.toml":
                row = b'file = "src/mini/fcn_00401000.c"\nsymbol = "_fcn_00401000"\nname = "fcn_00401000"\nkind = "STUB"'
                assert data is not None and row in data
                library = row.replace(b"src/mini", moved.rsplit("/", 1)[0].encode()).replace(
                    b'"STUB"', b'"LIBRARY"'
                )
                data = data.replace(row, library)
            members.append((name, data, kind))
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert status == 200, reply
        [target] = reply["targets"]
        named = {row["source_path"] for row in target["functions"] if row.get("source_path")}
        assert moved in named
        captured = {
            entry["path"]
            for entry in reply["analysis_capture"]["entries"]
            if entry["kind"] == "file" and entry.get("role") == "source"
        }
        assert named <= captured, sorted(named - captured)
        paths = [entry["path"] for entry in reply["analysis_capture"]["entries"]]
        assert paths == sorted(paths, key=lambda path: path.encode("utf-8"))

    def test_a_zip_archive_imports_like_a_tar(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        import io
        import zipfile

        config, filestore, project = analysed_project
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data, _kind in _project_members(project):
                archive.writestr(name, data or b"")
        status, reply = _import(config, filestore, buffer.getvalue())
        assert status == 200, reply
        assert reply["targets"][0]["sha256"] == SHA256

    @pytest.mark.parametrize(
        ("field", "value", "why"),
        [
            ("flags", 0x1, "is encrypted, which rebrew cannot read"),
            ("method", 9, "uses a compression method rebrew cannot read"),
        ],
    )
    def test_refuses_a_zip_member_it_cannot_read(
        self,
        analysed_project: tuple[WorkerConfig, Path, Path],
        field: str,
        value: int,
        why: str,
    ) -> None:
        """An encrypted member, or one compressed with a method zipfile lacks (Deflate64,
        which Windows Explorer writes), is the upload's fault: the import refusal, not 500
        with the raw error text (D-engines10-1001)."""
        import io
        import zipfile

        config, filestore, project = analysed_project
        name = "src/unreadable_member.c"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for member, content, _kind in _project_members(project):
                archive.writestr(member, content or b"")
            archive.writestr(name, b"int x;\n")
        data = bytearray(buffer.getvalue())
        local = data.index(name.encode()) - 30
        central = data.index(name.encode(), local + 30 + len(name)) - 46
        # The flag bits and the method sit at +6 and +8 of a local header, +8 and +10 of a
        # central record.
        offset = {"flags": (6, 8), "method": (8, 10)}[field]
        struct.pack_into("<H", data, local + offset[0], value)
        struct.pack_into("<H", data, central + offset[1], value)
        status, reply = _import(config, filestore, bytes(data))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert reply["detail"] == f"archive member {name!r} {why}"

    @pytest.mark.parametrize(
        ("method", "error"),
        [
            (zipfile.ZIP_LZMA, "LZMAError"),
            (zipfile.ZIP_BZIP2, "OSError"),
            (zipfile.ZIP_ZSTANDARD, "ZstdError"),
        ],
    )
    def test_refuses_a_zip_member_whose_compressed_data_is_damaged(
        self, analysed_project: tuple[WorkerConfig, Path, Path], method: int, error: str
    ) -> None:
        """A damaged LZMA, bzip2 or zstd member is the upload's fault, answered as the same
        damage inside a compressed tar is: 422 naming the codec error, not 500 with its text
        (D-engines12-301, which D-engines10-1001's fix did not reach)."""
        import io

        config, filestore, project = analysed_project
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", method) as archive:
            for member, content, _kind in _project_members(project):
                archive.writestr(member, content or b"")
        data = bytearray(buffer.getvalue())
        name_len, extra_len = struct.unpack_from("<HH", data, 26)  # the first local header
        start = 30 + name_len + extra_len + 8
        for at in range(start, min(start + 64, len(data))):
            data[at] ^= 0x5A
        status, reply = _import(config, filestore, bytes(data))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert reply["detail"] == f"the archive is damaged ({error})"

    def test_refuses_a_file_where_an_earlier_member_has_a_directory(
        self, analysed_project: tuple[WorkerConfig, Path, Path]
    ) -> None:
        config, filestore, project = analysed_project
        members = [
            *_project_members(project),
            ("src/a.c/x", b"int x;\n", "file"),
            ("src/a.c", b"int a;\n", "file"),
        ]
        status, reply = _import(config, filestore, _tar_bytes(members))
        assert (status, reply["error"]) == (422, "project-import-refused"), reply
        assert reply["detail"] == "archive member 'src/a.c' is also a directory"


class TestCallerOpTable:
    """An engine serves its own ops through ``OpsServer(..., ops=..., answer=...)``."""

    @staticmethod
    def _call(port: int, method: str, path: str, body: bytes = b"") -> tuple[int, str, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        headers = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
        connection.request(method, path, body=body or None, headers=headers)
        response = connection.getresponse()
        answer = (response.status, response.getheader("Allow") or "", response.read())
        connection.close()
        return answer

    @staticmethod
    @contextlib.contextmanager
    def _serving(
        concurrency: int = 1,
        *,
        ops: set[str],
        answer: Callable[[WorkerConfig, str, bytes], tuple[int, bytes]] | None = None,
    ) -> Generator[int]:
        from rebrew.ops import OpsServer

        with OpsServer(
            ("127.0.0.1", 0), WorkerConfig(), TOKEN, concurrency, ops=ops, answer=answer
        ) as server:
            serving = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            try:
                yield server.server_address[1]
            finally:
                server.shutdown()
                serving.join(WAIT_SECONDS)

    @staticmethod
    def _post_idempotent(
        port: int,
        key: str,
        *,
        op: str = "engine.echo",
        body: bytes = b"{}",
        extra: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        headers = {
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/json",
            "Idempotency-Key": key,
            **(extra or {}),
        }
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            connection.request("POST", f"/{op}", body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_the_server_routes_meters_and_refuses_by_the_callers_table(self) -> None:
        from rebrew.ops import OpsServer, WorkerConfig

        called: list[str] = []

        def answer(config: WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
            called.append(name)
            return 200, json.dumps({"op": name, "body": json.loads(body)}).encode()

        with OpsServer(
            ("127.0.0.1", 0), WorkerConfig(), TOKEN, 1, ops={"engine.echo"}, answer=answer
        ) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            port = server.server_address[1]
            try:
                posted = self._call(port, "POST", "/engine.echo", b'{"x": 1}')
                got = self._call(port, "GET", "/engine.echo")
                rebrew_op = self._call(port, "GET", "/rebrew.verify_function")
                metrics = self._call(port, "GET", "/metrics")[2].decode()
            finally:
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)
        assert posted[0] == 200 and json.loads(posted[2]) == {"op": "engine.echo", "body": {"x": 1}}
        assert called == ["engine.echo"]
        assert got[:2] == (405, "POST")
        assert rebrew_op[0] == 404
        assert 'rebrew_ops_per_op_requests_total{op="/engine.echo"}' in metrics
        assert 'op="/rebrew.verify_function"' not in metrics

    def test_health_and_metrics_meter_under_their_own_op(self) -> None:
        """The probes carry ``/health``/``/metrics`` per-op series, not ``/unknown``.

        ``record_request`` folded every non-op path into ``/unknown``, so a
        scrape whose own route degraded was invisible in the per-op block
        the operator pivots from — the span route already named them apart.
        """
        from rebrew.ops import OpsServer, WorkerConfig

        with OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1, ops={"engine.echo"}) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            port = server.server_address[1]
            try:
                assert self._call(port, "GET", "/health")[0] == 200
                metrics = self._call(port, "GET", "/metrics")[2].decode()
            finally:
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)
        assert 'rebrew_ops_per_op_requests_total{op="/health"}' in metrics
        _, _, per_op = server.metrics_snapshot()
        assert "/unknown" not in per_op

    def test_a_stop_drains_the_call_in_flight_through_the_documented_names(self) -> None:
        """``request_stop`` ends ``serve_forever`` and refuses new calls; ``drain`` waits
        for the call in flight (docs/PYTHON_API.md), so an engine needs no server state."""
        from rebrew.ops import OpsServer, WorkerConfig

        entered = threading.Event()
        release = threading.Event()

        def answer(config: WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
            entered.set()
            assert release.wait(WAIT_SECONDS)
            return 200, b'{"done": true}'

        with OpsServer(
            ("127.0.0.1", 0), WorkerConfig(), TOKEN, 2, ops={"engine.slow"}, answer=answer
        ) as server:
            serving = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            port = server.server_address[1]
            replies: list[tuple[int, str, bytes]] = []
            caller = threading.Thread(
                target=lambda: replies.append(self._call(port, "POST", "/engine.slow", b"{}"))
            )
            caller.start()
            assert entered.wait(WAIT_SECONDS)
            server.request_stop()
            server.request_stop()  # a second signal changes nothing
            serving.join(WAIT_SECONDS)
            assert not serving.is_alive()
            assert server.drain(0) == 1
            release.set()
            assert server.drain(WAIT_SECONDS) == 0
            caller.join(WAIT_SECONDS)
        assert replies == [(200, "", b'{"done": true}')]

    def test_a_caller_that_has_its_answer_finds_the_slot_free(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One slot: the call after an answered call is admitted, however late the first
        handler thread finishes after writing the answer (a 503 failed CI on main)."""
        from rebrew.ops import OpsServer, WorkerConfig
        from rebrew.ops.http import OpsHandler

        written = threading.Event()
        resume = threading.Event()
        real_answer = OpsHandler._answer

        def answer_then_linger(handler: OpsHandler, server: Any) -> None:
            real_answer(handler, server)
            if not written.is_set():
                written.set()
                assert resume.wait(WAIT_SECONDS)

        monkeypatch.setattr(OpsHandler, "_answer", answer_then_linger)
        with OpsServer(
            ("127.0.0.1", 0),
            WorkerConfig(),
            TOKEN,
            1,
            ops={"engine.echo"},
            answer=lambda _config, _name, _body: (200, b"{}"),
        ) as server:
            serving = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            port = server.server_address[1]
            try:
                first = self._call(port, "POST", "/engine.echo", b"{}")
                assert written.wait(WAIT_SECONDS)
                second = self._call(port, "POST", "/engine.echo", b"{}")
            finally:
                resume.set()
                server.shutdown()
                serving.join(WAIT_SECONDS)
            assert server.drain(WAIT_SECONDS) == 0
        assert (first[0], second[0]) == (200, 200), second

    def test_a_replayed_idempotency_key_replays_the_reply_without_rerunning(
        self,
    ) -> None:
        """A retry after a lost response replays the stored reply.

        The backend's clients retry a POST whose reply was lost after the op
        committed its writes (and, for a compiling op, billed remote
        compiles). Without a dedup key each retry re-runs the op. With one,
        the second execution returns the first reply and the op runs once.
        """
        calls = 0

        def answer(_config: WorkerConfig, _name: str, _body: bytes) -> tuple[int, bytes]:
            nonlocal calls
            calls += 1
            return 200, json.dumps({"calls": calls}).encode()

        with self._serving(2, ops={"engine.echo"}, answer=answer) as port:
            assert self._post_idempotent(port, "call-1") == (200, b'{"calls": 1}')
            assert self._post_idempotent(port, "call-1") == (200, b'{"calls": 1}')
            assert self._post_idempotent(port, "call-2") == (200, b'{"calls": 2}')
            # Same key, different body: a caller bug, not a replay.
            status, reply = self._post_idempotent(port, "call-1", body=b'{"changed": true}')
            assert status == 409
            assert json.loads(reply)["error"] == "idempotency-key-reused"
        assert calls == 2

    def test_an_idempotency_key_binds_the_op_name(self) -> None:
        """The same key and body sent to another op is a reused key, not a replay."""
        with self._serving(
            2,
            ops={"engine.echo", "engine.other"},
            answer=lambda _config, name, _body: (200, json.dumps({"op": name}).encode()),
        ) as port:
            status, raw = self._post_idempotent(port, "call-1", op="engine.echo")
            assert (status, json.loads(raw)) == (200, {"op": "engine.echo"})
            status, raw = self._post_idempotent(port, "call-1", op="engine.other")
            assert (status, json.loads(raw)["error"]) == (409, "idempotency-key-reused")

    def test_a_retry_after_the_caller_left_runs_the_op(self) -> None:
        """A key whose first call ended 499 caller-gone is not replayed: the retry runs.

        The retry the key exists for follows a dropped connection, and a
        dropped connection is what cancels the first call with 499.
        """
        from rebrew.ops import OpsServer, WorkerConfig
        from rebrew.ops.core import CANCELLATION_VAR, OpsError, error_body

        calls = 0
        calls_lock = threading.Lock()
        started = threading.Event()

        def answer(config: WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
            nonlocal calls
            with calls_lock:
                calls += 1
                first = calls == 1
            if not first:
                return 200, b'{"ran": true}'
            started.set()
            cancellation = CANCELLATION_VAR.get()
            assert cancellation is not None
            try:
                while True:
                    cancellation.check()
                    threading.Event().wait(0.01)
            except OpsError as exc:
                return exc.status, error_body(exc.code, str(exc), exc.status, op=name)

        with OpsServer(
            ("127.0.0.1", 0), WorkerConfig(), TOKEN, 2, ops={"engine.echo"}, answer=answer
        ) as server:
            serving = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            port = server.server_address[1]
            headers = {
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
                "Idempotency-Key": "call-1",
            }
            try:
                first = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
                first.request("POST", "/engine.echo", body=b"{}", headers=headers)
                assert started.wait(WAIT_SECONDS)
                first.close()
                retry = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
                try:
                    retry.request("POST", "/engine.echo", body=b"{}", headers=headers)
                    response = retry.getresponse()
                    assert (response.status, response.read()) == (200, b'{"ran": true}')
                finally:
                    retry.close()
            finally:
                server.shutdown()
                serving.join(WAIT_SECONDS)
        assert calls == 2

    @pytest.mark.parametrize("retry_while_running", [False, True])
    def test_a_retry_after_a_deadline_runs_the_op_once_the_first_stopped(
        self, retry_while_running: bool
    ) -> None:
        """A key whose first call ended 504 deadline-exceeded is not replayed.

        A retry sent after the 504 runs the op. A retry sent while the first
        call still runs gets the in-progress refusal, never a second run beside
        it; the next retry, after the 504, runs.
        """
        from rebrew.ops import OpsServer, WorkerConfig
        from rebrew.ops.core import DEADLINE_EXCEEDED, error_body

        calls = 0
        active = 0
        most_active = 0
        lock = threading.Lock()
        started = threading.Event()
        release = threading.Event()

        def answer(config: WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
            nonlocal calls, active, most_active
            with lock:
                calls += 1
                first = calls == 1
                active += 1
                most_active = max(most_active, active)
            try:
                if not first:
                    return 200, b'{"ran": true}'
                started.set()
                assert release.wait(WAIT_SECONDS)
                detail = "engine.echo outlived its 1 s deadline"
                return 504, error_body(DEADLINE_EXCEEDED, detail, 504, op=name)
            finally:
                with lock:
                    active -= 1

        with OpsServer(
            ("127.0.0.1", 0), WorkerConfig(), TOKEN, 2, ops={"engine.echo"}, answer=answer
        ) as server:
            serving = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            port = server.server_address[1]
            headers = {
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
                "Idempotency-Key": "call-1",
            }

            def post(extra: dict[str, str]) -> tuple[int, bytes]:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
                try:
                    connection.request("POST", "/engine.echo", body=b"{}", headers=headers | extra)
                    response = connection.getresponse()
                    return response.status, response.read()
                finally:
                    connection.close()

            try:
                outcome: list[tuple[int, bytes]] = []
                first = threading.Thread(target=lambda: outcome.append(post({})))
                first.start()
                assert started.wait(WAIT_SECONDS)
                if retry_while_running:
                    status, raw = post({"X-Rebrew-Timeout": "0.2"})
                    assert (status, json.loads(raw)["error"]) == (
                        409,
                        "idempotency-key-in-progress",
                    )
                release.set()
                first.join(WAIT_SECONDS)
                assert [status for status, _ in outcome] == [504]
                assert post({}) == (200, b'{"ran": true}')
            finally:
                release.set()
                server.shutdown()
                serving.join(WAIT_SECONDS)
        assert (calls, most_active) == (2, 1)

    def test_idempotency_ledger_stays_bounded_over_many_keys(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Past the completed cap, the oldest reply is dropped and the heap bounded.

        The ledger is the long-lived worker's dedup state: completed
        replies past ``IDEMPOTENCY_MAX_ENTRIES`` lose replay (a retry runs
        again), and the completion heap that orders expiry must not keep
        a row per evicted entry.  An in-flight duplicate still answers
        from the live entry.
        """
        import rebrew.ops.http as http_mod

        monkeypatch.setattr(http_mod, "IDEMPOTENCY_MAX_ENTRIES", 8)
        with http_mod.OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1) as server:
            for index in range(40):
                key = f"call-{index}"
                assert server._idempotency_claim(key, b"{}") is None
                server._idempotency_complete(server._idempotency[key], 200, b"{}", {})
            assert len(server._idempotency) == 8
            assert server._idempotency_completed == 8
            assert len(server._idempotency_heap) <= 16
            # The newest key still replays; the oldest was evicted, so a retry
            # of it owns a fresh run instead of answering from a dead entry.
            assert server._idempotency_claim("call-39", b"{}") is not None
            assert server._idempotency_claim("call-0", b"{}") is None

    def test_inflight_idempotency_claims_stay_bounded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Distinct in-flight keys past the cap are refused, not retained.

        Completed entries are capped, but a claim holds its slot until
        its reply publishes or the call abandons it: many slow calls
        must not grow the ledger without bound.  A refused claim leaves
        no entry behind (empty key), a duplicate of a live key still
        answers from that entry, and completing or abandoning a claim
        frees its slot for a fresh key.
        """
        import rebrew.ops.http as http_mod

        monkeypatch.setattr(http_mod, "IDEMPOTENCY_MAX_INFLIGHT", 4)
        with http_mod.OpsServer(("127.0.0.1", 0), WorkerConfig(), TOKEN, 1) as server:
            for index in range(4):
                assert server._idempotency_claim(f"run-{index}", b"{}") is None
            assert len(server._idempotency) == 4
            assert server._idempotency_inflight == 4
            refused = server._idempotency_claim("run-overflow", b"{}")
            assert refused is not None
            assert refused.key == ""
            assert len(server._idempotency) == 4
            # A duplicate of a live key still answers from that entry.
            assert server._idempotency_claim("run-0", b"{}") is not None
            # Completing one frees a slot; abandoning another frees one too.
            server._idempotency_complete(server._idempotency["run-0"], 200, b"{}", {})
            assert server._idempotency_inflight == 3
            assert server._idempotency_claim("run-overflow", b"{}") is None
            server._idempotency_abandon("run-1", server._idempotency["run-1"])
            assert server._idempotency_inflight == 3
            assert server._idempotency_claim("run-next", b"{}") is None
            # run-0 completed (retained for replay), run-1 abandoned,
            # run-2/run-3 still in flight, run-overflow claimed after
            # the completion freed a slot, run-next after the abandon.
            assert len(server._idempotency) == 5

    def test_concurrent_duplicate_key_waits_and_replays_without_rerunning(self) -> None:
        """Two same-key requests at once run the op once; the duplicate replays."""
        from thread_util import join_all

        calls = 0
        calls_lock = threading.Lock()
        entered = threading.Event()
        release = threading.Event()

        def answer(_config: WorkerConfig, _name: str, _body: bytes) -> tuple[int, bytes]:
            nonlocal calls
            with calls_lock:
                calls += 1
            entered.set()
            assert release.wait(WAIT_SECONDS)
            return 200, b'{"done": true}'

        with self._serving(2, ops={"engine.echo"}, answer=answer) as port:
            replies: list[tuple[int, bytes]] = []
            replies_lock = threading.Lock()

            def _post() -> None:
                reply = self._post_idempotent(port, "call-1")
                with replies_lock:
                    replies.append(reply)

            first = threading.Thread(target=_post)
            first.start()
            try:
                assert entered.wait(WAIT_SECONDS)
                second = threading.Thread(target=_post)
                second.start()
                # Let the duplicate reach the gate and wait on the entry.
                second.join(0.05)
                assert second.is_alive()
            finally:
                release.set()
                join_all([first, second], timeout=WAIT_SECONDS)
        assert sorted(replies) == [(200, b'{"done": true}'), (200, b'{"done": true}')]
        assert calls == 1

    def _assert_concurrent_duplicate_409(self, extra_headers: dict[str, str] | None = None) -> None:
        from thread_util import join_all

        calls = 0
        calls_lock = threading.Lock()
        entered = threading.Event()
        release = threading.Event()

        def answer(_config: WorkerConfig, _name: str, _body: bytes) -> tuple[int, bytes]:
            nonlocal calls
            with calls_lock:
                calls += 1
            entered.set()
            assert release.wait(WAIT_SECONDS)
            return 200, b'{"done": true}'

        with self._serving(2, ops={"engine.echo"}, answer=answer) as port:
            replies: list[tuple[int, bytes]] = []
            replies_lock = threading.Lock()

            def _first_post() -> None:
                reply = self._post_idempotent(port, "call-1")
                with replies_lock:
                    replies.append(reply)

            first = threading.Thread(target=_first_post)
            first.start()
            try:
                assert entered.wait(WAIT_SECONDS)
                status, reply = self._post_idempotent(port, "call-1", extra=extra_headers)
                assert status == 409
                assert json.loads(reply)["error"] == "idempotency-key-in-progress"
            finally:
                release.set()
                join_all([first], timeout=WAIT_SECONDS)
        assert replies == [(200, b'{"done": true}')]
        assert calls == 1

    def test_concurrent_duplicate_over_its_budget_gets_in_progress_refusal(self) -> None:
        """A duplicate whose timeout budget expires first draws 409, not a run."""
        self._assert_concurrent_duplicate_409({"X-Rebrew-Timeout": "0.05"})

    def test_concurrent_duplicate_without_a_budget_is_bounded_by_socket_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No timeout header: the follower still draws 409, not an endless wait."""
        from rebrew.ops import http as ops_http

        monkeypatch.setattr(ops_http, "SOCKET_TIMEOUT_SECONDS", 0.05)
        self._assert_concurrent_duplicate_409()

    def test_idempotency_gate_claim_churn_is_bounded_by_its_deadline(self) -> None:
        """Claim/abandon churn past the re-read must not spin the gate forever.

        A racing abandon plus a fresh claim under another fingerprint
        between ``_idempotency_claim`` and the gate's re-read makes the
        re-read fall through to ``continue`` with no ``done.wait`` — the
        deadline was only spent on the wait path, so repeated churn spun
        the gate past its budget holding a concurrency slot. The gate
        must refuse 409 once the deadline passes on any iteration.
        """
        import rebrew.ops.http as http_mod

        handler = http_mod.OpsHandler.__new__(http_mod.OpsHandler)
        headers = http.client.parse_headers(
            io.BytesIO(b"Idempotency-Key: call-1\r\nX-Rebrew-Timeout: 0.05\r\n\r\n")
        )
        handler.headers = headers
        refused: list[tuple[str, int]] = []

        def _fake_refuse(code: str, detail: str, status: int, headers: Any = None) -> None:
            refused.append((code, status))

        handler._refuse = _fake_refuse  # type: ignore[method-assign]

        class _ChurningServer:
            def __init__(self) -> None:
                self._idempotency_lock = threading.Lock()
                self._idempotency: dict[str, http_mod._IdempotencyEntry] = {}

            def _idempotency_claim(
                self, key: str, fingerprint: bytes
            ) -> http_mod._IdempotencyEntry | None:
                with self._idempotency_lock:
                    self._idempotency[key] = http_mod._IdempotencyEntry(b"other-fingerprint", key)
                return None

        churning = cast("http_mod.OpsServer", _ChurningServer())
        assert handler._idempotency_gate(churning, "engine.echo", b"{}") is False
        assert refused == [("idempotency-key-in-progress", 409)]

    def test_a_claim_abandoned_when_the_watcher_cannot_start(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failure between claim and reply must not squat the key forever.

        Starting the caller-watcher thread sits between the idempotency
        claim and the answer try (thread exhaustion raises there), so that
        escape used to leave the entry in flight with no timestamp: every
        retry then drew 409 in-progress forever and the logical call could
        never run.  The handler's finally abandons a claim no reply was
        produced for, so the retry runs the op once.
        """
        from rebrew.ops import OpsServer, WorkerConfig

        calls = 0

        def answer(config: WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
            nonlocal calls
            calls += 1
            return 200, b'{"done": true}'

        real_thread = threading.Thread
        watcher_failures = 1

        class FlakyThread(threading.Thread):
            @override
            def start(self) -> None:
                nonlocal watcher_failures
                target_name = getattr(getattr(self, "_target", None), "__name__", "")
                if watcher_failures and target_name == "_watch_caller":
                    watcher_failures -= 1
                    raise RuntimeError("can't start new thread")
                super().start()

        def post(port: int) -> tuple[int, bytes | None]:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                connection.request(
                    "POST",
                    "/engine.echo",
                    body=b"{}",
                    headers={
                        "Authorization": f"Bearer {TOKEN}",
                        "Content-Type": "application/json",
                        "Idempotency-Key": "call-1",
                    },
                )
                response = connection.getresponse()
                return response.status, response.read()
            except OSError, http.client.HTTPException:
                return 0, None
            finally:
                connection.close()

        monkeypatch.setattr(threading, "Thread", FlakyThread)
        with OpsServer(
            ("127.0.0.1", 0), WorkerConfig(), TOKEN, 2, ops={"engine.echo"}, answer=answer
        ) as server:
            serving = real_thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            serving.start()
            port = server.server_address[1]
            try:
                # The watcher fails to start: the handler dies before the
                # answer, so the first attempt gets no reply.  The retry
                # under the same key must run the op, not 409 forever.
                first_status, _ = post(port)
                assert first_status != 200
                status, reply = post(port)
                assert status == 200, reply
                assert post(port) == (200, b'{"done": true}')
            finally:
                server.shutdown()
                serving.join(WAIT_SECONDS)
        assert calls == 1


class _Engine(TypedDict, total=False):
    """Keyword arguments of :meth:`TestDecompilersOffered._engine`."""

    rizin: bool
    plugins: tuple[str, ...]
    kuna: bool
    ghidra: str
    answers: bool


class TestDecompilersOffered:
    """The engine offers only the decompilers that can run here, says so in
    ``rebrew.vocabulary``, and refuses another before any work."""

    @staticmethod
    def _engine(
        monkeypatch: pytest.MonkeyPatch,
        *,
        rizin: bool = False,
        plugins: tuple[str, ...] = (),
        kuna: bool = False,
        ghidra: str | None = None,
        answers: bool = False,
    ) -> None:
        """An engine whose tools are the ones named, and nothing else."""
        import shutil

        from rebrew import decompiler

        monkeypatch.setattr(decompiler, "_states", {})
        monkeypatch.setattr(decompiler, "_find_re_tool", lambda: "rizin" if rizin else None)
        monkeypatch.setattr(decompiler, "_plugin_loaded", lambda _tool, command: command in plugins)
        real_which = shutil.which
        monkeypatch.setattr(
            shutil,
            "which",
            lambda name, *a, **k: (
                ("/usr/bin/kuna" if kuna else None) if name == "kuna" else real_which(name, *a, **k)
            ),
        )
        if ghidra is None:
            monkeypatch.delenv("REBREW_GHIDRA_MCP_ENDPOINT", raising=False)
        else:
            monkeypatch.setenv("REBREW_GHIDRA_MCP_ENDPOINT", ghidra)
        monkeypatch.setattr(decompiler, "_ghidra_answers", lambda _endpoint: answers)
        # angr/m2c availability comes from installed extras, not PATH stubs;
        # pin both absent so the vocabulary rows are deterministic here.
        monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: False)
        import importlib.util

        real_find_spec = importlib.util.find_spec
        monkeypatch.setattr(
            importlib.util,
            "find_spec",
            lambda name, *a, **k: None if name == "m2c" else real_find_spec(name, *a, **k),
        )

    @staticmethod
    def _no_work(monkeypatch: pytest.MonkeyPatch) -> None:
        def worked(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("a decompiler ran")

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", worked)
        monkeypatch.setattr(
            "rebrew.c_syntax.struct_recover.fetch_decompilation", worked, raising=False
        )

    @pytest.mark.parametrize("backend", ["kuna", "auto"])
    @pytest.mark.parametrize(
        ("failure", "status", "code", "detail"),
        [
            ("timeout", 500, "engine-error", "kuna timed out"),
            ("launch", 500, "engine-error", "kuna could not start"),
            ("empty", 422, "no-decompilation", ""),
        ],
    )
    def test_kuna_process_outcomes(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        backend: str,
        failure: str,
        status: int,
        code: str,
        detail: str,
    ) -> None:
        self._engine(monkeypatch, kuna=True)

        def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if failure == "timeout":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            if failure == "launch":
                raise PermissionError(13, "Permission denied", argv[0])
            return subprocess.CompletedProcess(argv, 0, "", "")

        monkeypatch.setattr("rebrew.decompiler.run_process_group", run)
        config, project = world
        request = {
            "project_dir": str(project),
            "sha256": SHA256,
            "va": ENTRY_VA,
            "backend": backend,
            "named": False,
        }
        ctx = (
            pytest.warns(UserWarning, match="kuna printed no code")
            if failure == "empty"
            else contextlib.nullcontext()
        )
        with ctx:
            refusal = _refusal(config, "rebrew.decompile", json.dumps(request).encode())
        assert (refusal["status"], refusal["error"]) == (status, code)
        assert detail in refusal["detail"]
        assert "/usr/bin/kuna" not in refusal["detail"]

    def test_the_production_request_is_refused_before_any_work(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No Ghidra endpoint is configured: nothing opens an MCP session, and the
        refusal is the caller's choice (400), not a transport error (500)."""
        import httpx

        def no_ghidra(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("an MCP session was opened")

        monkeypatch.delenv("REBREW_GHIDRA_MCP_ENDPOINT", raising=False)
        monkeypatch.setattr("rebrew.decompiler._states", {})
        monkeypatch.setattr(httpx.Client, "post", no_ghidra)
        config, project = world
        request = {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA}
        body = json.dumps({**request, "backend": "ghidra", "named": False}).encode()
        refusal = _refusal(config, "rebrew.decompile", body)
        assert (refusal["error"], refusal["status"], refusal["detail"]) == (
            "decompiler-not-offered",
            400,
            "decompiler 'ghidra' is not offered here: no Ghidra endpoint is configured",
        )

    @pytest.mark.parametrize(
        ("backend", "engine", "detail"),
        [
            ("kuna", {}, "decompiler 'kuna' is not offered here: kuna is not installed"),
            (
                "r2ghidra",
                {},
                "decompiler 'r2ghidra' is not offered here: neither rizin nor radare2 is installed",
            ),
            (
                "r2dec",
                {"rizin": True, "plugins": ("pdg",)},
                "decompiler 'r2dec' is not offered here: rizin loads no plugin for it",
            ),
            ("auto", {"rizin": True}, "no decompiler 'auto' probes is offered here"),
        ],
    )
    @pytest.mark.parametrize("op", ["rebrew.decompile", "rebrew.structs"])
    def test_a_decompiler_not_installed_is_refused_before_any_work(
        self,
        world: tuple[WorkerConfig, Path],
        monkeypatch: pytest.MonkeyPatch,
        op: str,
        backend: str,
        engine: _Engine,
        detail: str,
    ) -> None:
        self._engine(monkeypatch, **engine)
        self._no_work(monkeypatch)
        config, project = world
        if op == "rebrew.decompile":
            request = {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA}
            body = {**request, "backend": backend, "named": False}
        else:
            body = {"binary_id": 1, "project_dir": str(project), "decompiler": backend, "limit": 0}
        refusal = _refusal(config, op, json.dumps(body).encode())
        assert (refusal["error"], refusal["status"], refusal["detail"]) == (
            "decompiler-not-offered",
            400,
            detail,
        )

    def test_an_offered_decompiler_that_yields_nothing_is_the_callers_refusal(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``auto`` offered (kuna is installed) and every backend it tries gives no code:
        a declared 422 ``no-decompilation`` naming the address, not an engine fault."""
        self._engine(monkeypatch, kuna=True)

        def nothing(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
            return "", "auto"

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", nothing)
        config, project = world
        request = {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA}
        body = {**request, "backend": "auto", "named": False}
        refusal = _refusal(config, "rebrew.decompile", json.dumps(body).encode())
        assert (refusal["error"], refusal["status"], refusal["detail"]) == (
            "no-decompilation",
            422,
            f"decompiler 'auto' produced no code for 0x{ENTRY_VA:x}",
        )

    def test_a_configured_ghidra_that_does_not_answer_is_an_outage(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._engine(monkeypatch, ghidra="http://ghidra.internal:8080/mcp/message")
        self._no_work(monkeypatch)
        config, project = world
        request = {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA}
        status, raw = dispatch(
            config,
            "rebrew.decompile",
            json.dumps({**request, "backend": "ghidra", "named": False}).encode(),
        )
        refusal = json.loads(raw)
        assert (status, refusal["error"], refusal["detail"]) == (
            503,
            "decompiler-unreachable",
            "decompiler 'ghidra' is unavailable: the configured Ghidra endpoint did not answer",
        )

    def test_a_ghidra_that_stops_answering_mid_call_is_an_outage_without_its_text(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.ghidra import McpError

        self._engine(monkeypatch, ghidra="http://ghidra.internal:8080/mcp/message", answers=True)

        def refused(*_args: Any, **_kwargs: Any) -> Any:
            raise McpError(
                "cannot open an MCP session: [Errno 111] Connection refused", kind="network"
            )

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", refused)
        config, project = world
        request = {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA}
        status, raw = dispatch(
            config,
            "rebrew.decompile",
            json.dumps({**request, "backend": "ghidra", "named": False}).encode(),
        )
        refusal = json.loads(raw)
        assert (status, refusal["error"]) == (503, "decompiler-unreachable")
        assert "Errno" not in refusal["detail"] and "ghidra.internal" not in refusal["detail"]

    def test_an_available_decompiler_runs_and_auto_picks_among_the_available(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Production: rizin without plugins and kuna; only kuna runs."""
        self._engine(monkeypatch, rizin=True, kuna=True)
        asked: list[str] = []

        def decompiled(backend: str, *_args: Any, **_kwargs: Any) -> tuple[str, str]:
            asked.append(backend)
            return "int f(void) { return 0; }", "kuna"

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", decompiled)
        config, project = world
        request = {"project_dir": str(project), "sha256": SHA256, "va": ENTRY_VA}
        for backend in ("kuna", "auto"):
            reply = _call(
                config, "rebrew.decompile", {**request, "backend": backend, "named": False}
            )
            assert reply == {"code": "int f(void) { return 0; }", "backend": "kuna"}
        assert asked == ["kuna", "auto"]
        for backend, missing in (("r2ghidra", "no plugin"), ("ghidra", "no Ghidra endpoint")):
            refusal = _refusal(
                config,
                "rebrew.decompile",
                json.dumps({**request, "backend": backend, "named": False}).encode(),
            )
            assert refusal["error"] == "decompiler-not-offered" and missing in refusal["detail"]
        assert asked == ["kuna", "auto"]

    @pytest.mark.parametrize(
        ("engine", "expected"),
        [
            (
                {},
                [
                    {"name": "angr", "state": "not-installed", "reason": "no-angr"},
                    {"name": "ghidra", "state": "not-installed", "reason": "no-endpoint"},
                    {"name": "kuna", "state": "not-installed", "reason": "no-kuna"},
                    {"name": "m2c", "state": "not-installed", "reason": "no-m2c"},
                    {"name": "r2dec", "state": "not-installed", "reason": "no-rizin"},
                    {"name": "r2ghidra", "state": "not-installed", "reason": "no-rizin"},
                ],
            ),
            (
                {
                    "rizin": True,
                    "plugins": ("pdg",),
                    "kuna": True,
                    "ghidra": "http://ghidra.internal:8080/mcp/message",
                },
                [
                    {"name": "angr", "state": "not-installed", "reason": "no-angr"},
                    {"name": "ghidra", "state": "unreachable", "reason": "endpoint-unreachable"},
                    {"name": "kuna", "state": "available"},
                    {"name": "m2c", "state": "not-installed", "reason": "no-m2c"},
                    {"name": "r2dec", "state": "not-installed", "reason": "no-plugin"},
                    {"name": "r2ghidra", "state": "available"},
                ],
            ),
            (
                # The production image: a static rizin without plugins, kuna, no Ghidra.
                {"rizin": True, "kuna": True},
                [
                    {"name": "angr", "state": "not-installed", "reason": "no-angr"},
                    {"name": "ghidra", "state": "not-installed", "reason": "no-endpoint"},
                    {"name": "kuna", "state": "available"},
                    {"name": "m2c", "state": "not-installed", "reason": "no-m2c"},
                    {"name": "r2dec", "state": "not-installed", "reason": "no-plugin"},
                    {"name": "r2ghidra", "state": "not-installed", "reason": "no-plugin"},
                ],
            ),
            (
                {"ghidra": "http://ghidra.internal:8080/mcp/message", "answers": True},
                [
                    {"name": "angr", "state": "not-installed", "reason": "no-angr"},
                    {"name": "ghidra", "state": "available"},
                    {"name": "kuna", "state": "not-installed", "reason": "no-kuna"},
                    {"name": "m2c", "state": "not-installed", "reason": "no-m2c"},
                    {"name": "r2dec", "state": "not-installed", "reason": "no-rizin"},
                    {"name": "r2ghidra", "state": "not-installed", "reason": "no-rizin"},
                ],
            ),
        ],
        ids=["bare", "rizin-with-ghidra-plugin", "production", "ghidra"],
    )
    def test_vocabulary_lists_each_decompiler_and_whether_it_runs_here(
        self, monkeypatch: pytest.MonkeyPatch, engine: _Engine, expected: list[dict[str, str]]
    ) -> None:
        self._engine(monkeypatch, **engine)
        assert _call(WorkerConfig(), "rebrew.vocabulary", {})["decompilers"] == expected

    def test_the_vocabulary_sets_are_the_ones_the_code_names(self) -> None:
        from typing import get_args

        from rebrew import ops
        from rebrew.decompiler import DecompilerReason, DecompilerState

        entry = _CONTRACT["ops"]["rebrew.vocabulary"]["response"]["properties"]["decompilers"]
        fields = entry["items"]["properties"]
        assert set(fields["name"]["enum"]) == ops.DECOMPILER_BACKENDS - {"auto"}
        assert fields["state"]["enum"] == list(get_args(DecompilerState))
        assert fields["reason"]["enum"] == list(get_args(DecompilerReason))


#: Inputs that crashed a parser during fuzzing: a ``.sig`` whose library
#: name is not UTF-8, on which python-flirt panics; a PE and an MZ cut short.
MALFORMED = FIXTURES / "malformed"


class TestMalformedInput:
    """A caller's malformed file is answered, never an engine fault or no answer."""

    def test_a_project_signature_python_flirt_panics_on_is_skipped_and_named(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _in_process(monkeypatch, "rebrew.identify_library")
        config, project = world
        sigs = project / "flirt_sigs"
        sigs.mkdir(exist_ok=True)
        bad = sigs / "bad.sig"
        shutil.copyfile(MALFORMED / "flirt-panic.sig", bad)
        try:
            reply = _call(config, "rebrew.identify_library", {"project_dir": str(project)})
        finally:
            bad.unlink()
        assert reply["unreadable_signatures"] == ["bad.sig"]

    def test_an_uploaded_signature_python_flirt_panics_on_is_the_callers_422(
        self, world: tuple[WorkerConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _in_process(monkeypatch, "rebrew.reference_flirt")
        config, project = world
        assert config.filestore is not None
        digest, key = _store(config.filestore, (MALFORMED / "flirt-panic.sig").read_bytes())
        request = {
            "project_dir": str(project),
            "sha256": SHA256,
            "format": "sig",
            "signatures": {"sha256": digest, "file": key},
            "min_size": 0,
        }
        refusal = _refusal(config, "rebrew.reference_flirt", json.dumps(request).encode())
        assert (refusal["error"], refusal["status"], refusal["detail"]) == (
            "malformed-signatures",
            422,
            "the signatures are not a sig file python-flirt reads, or inflate past 67,108,864 bytes",
        )

    @pytest.mark.parametrize("name", ["truncated-pe.exe", "truncated-mz.exe", "notes.txt"])
    def test_an_import_table_rebrew_cannot_read_is_the_callers_422(
        self, tmp_path: Path, name: str
    ) -> None:
        """No part of an imports reply over an unread table would be true: refuse it."""
        filestore, workspace = _worker_dirs(tmp_path)
        path = MALFORMED / name
        data = path.read_bytes() if path.exists() else b"not an executable\n"
        digest, key = _store(filestore, data)
        request = {"binary_id": 1, "sha256": digest, "name": name, "key": key}
        refusal = _refusal(
            WorkerConfig(filestore.resolve(), workspace.resolve()),
            "rebrew.imports",
            json.dumps(request).encode(),
        )
        assert (refusal["error"], refusal["status"]) == ("import-table-unreadable", 422)
        assert str(filestore) not in refusal["detail"]

    def test_a_pe_with_an_unsupported_optional_header_magic_has_no_import_table(
        self, tmp_path: Path
    ) -> None:
        """LIEF parses it with no imports; the loader refuses its magic, and so does imports."""
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x40)
        data[0x40:0x44] = b"PE\0\0"
        struct.pack_into("<HH", data, 0x44, 0x14C, 0xFFFF)  # i386, absurd section count
        struct.pack_into("<H", data, 0x54, 0xE0)  # optional header present, magic left 0
        filestore, workspace = _worker_dirs(tmp_path)
        digest, key = _store(filestore, bytes(data))
        request = {"binary_id": 1, "sha256": digest, "name": "pe-bad-magic", "key": key}
        refusal = _refusal(
            WorkerConfig(filestore.resolve(), workspace.resolve()),
            "rebrew.imports",
            json.dumps(request).encode(),
        )
        assert (refusal["error"], refusal["status"]) == ("import-table-unreadable", 422)

    @pytest.mark.parametrize("name", ["truncated-pe.exe", "truncated-mz.exe"])
    def test_a_truncated_binary_is_the_callers_422(self, tmp_path: Path, name: str) -> None:
        filestore, workspace = _worker_dirs(tmp_path)
        data = (MALFORMED / name).read_bytes()
        digest, key = _store(filestore, data)
        request = {"binary_id": 1, "sha256": digest, "name": name, "file_key": key}
        refusal = _refusal(
            WorkerConfig(filestore.resolve(), workspace.resolve()),
            "rebrew.analyse",
            json.dumps(request).encode(),
        )
        assert (refusal["error"], refusal["status"]) == ("unsupported-binary-format", 422)
        assert refusal["detail"].endswith("it is truncated or malformed")
        assert str(filestore) not in refusal["detail"]

    def test_no_exception_ends_an_http_call_without_a_reply(self) -> None:
        """A native panic is a BaseException; the server answers 500 and keeps serving."""
        from rebrew.ops import OpsServer

        class Panic(BaseException):
            pass

        calls: list[str] = []

        def answer(_config: WorkerConfig, name: str, _body: bytes) -> tuple[int, bytes]:
            calls.append(name)
            if len(calls) == 1:
                raise Panic("invalid string: FromUtf8Error")
            return 200, b"{}"

        with OpsServer(
            ("127.0.0.1", 0), WorkerConfig(), TOKEN, 1, ops={"x.y"}, answer=answer
        ) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                port = server.server_address[1]
                first = TestCallerOpTable._call(port, "POST", "/x.y", b"{}")
                second = TestCallerOpTable._call(port, "POST", "/x.y", b"{}")
            finally:
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)
        assert first[0] == 500
        assert json.loads(first[2]) == {
            "error": "engine-error",
            "detail": "the engine failed while answering this call",
            "status": 500,
        }
        assert second[0] == 200

    def test_engine_error_on_a_compiling_op_carries_zero_remote_compile(self) -> None:
        """The transport's own 500 keeps the compiling-op envelope zeros.

        Every other refusal of a compiling op carries ``remote_compile``
        (the schema promises it), including the 401/405/415 ones the
        transport answers itself.  The engine-failure 500 built in
        ``_answer`` was the one exception, so a client billing-reconciling
        on that member alone saw it vanish exactly when the engine died.
        """
        from rebrew.ops import OpsServer

        def answer(_config: WorkerConfig, _name: str, _body: bytes) -> tuple[int, bytes]:
            raise RuntimeError("boom")

        with OpsServer(
            ("127.0.0.1", 0),
            WorkerConfig(),
            TOKEN,
            1,
            ops={"rebrew.build"},
            answer=answer,
        ) as server:
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                port = server.server_address[1]
                status, _headers, body = TestCallerOpTable._call(
                    port, "POST", "/rebrew.build", b"{}"
                )
            finally:
                server.shutdown()
                thread.join(timeout=WAIT_SECONDS)
        assert status == 500
        assert json.loads(body) == {
            "error": "engine-error",
            "detail": "the engine failed while answering this call",
            "status": 500,
            "remote_compile": {"count": 0, "billed_undelivered": 0, "unsettled": 0, "wait_ms": 0},
        }


def test_record_request_drops_nonfinite_and_negative_latency(tmp_path: Path) -> None:
    """NaN/inf/negative elapsed_ms must not poison latency aggregates.

    A NaN latency made ``latency_ms_avg`` NaN (invalid JSON and invalid
    Prometheus text) forever after; a negative landed in the first
    histogram bucket. The request still counts.
    """
    import math

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1, ops={"ping"})
    try:
        server.record_request(200, float("nan"))
        server.record_request(200, float("inf"))
        server.record_request(200, -5.0)
        # Corrupt huge-int/bool elapsed: ``isfinite(10**400)`` raised
        # OverflowError out of the answer path, and ``True`` landed a
        # phantom measured sample in the first bucket.
        server.record_request(200, 10**400)  # type: ignore[arg-type]
        server.record_request(200, True)  # type: ignore[arg-type]
        server.record_request(200, 10.0, "/ping")
        metrics, buckets, per_op = server.metrics_snapshot()
        assert per_op["/ping"]["latency_ms_max"] == 10.0
        assert per_op["/ping"]["latency_ms"] == 10.0
        assert metrics["request_count"] == 6
        assert math.isfinite(metrics["latency_ms_avg"])
        # Avg/buckets are over measured samples only (like the dashboard):
        # 10ms / 1 measured, not diluted to 2.5 by three 0.0 stand-ins.
        assert metrics["latency_ms_avg"] == 10.0
        assert metrics["latency_ms_max"] == 10.0
        assert buckets[0] == 1
        assert sum(buckets) == 1
    finally:
        server.server_close()


def test_slowest_request_exemplar_rides_the_latency_histogram(tmp_path: Path) -> None:
    """The slowest measured request's trace/span ids are the exemplar.

    A latency alert must pivot to a trace, not a timestamp guess: the
    exemplar names the slowest measured request, and a later faster
    request never replaces it.
    """
    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1, ops={"ping"})
    try:
        server.record_request(200, 5.0, "/ping", exemplar=("a" * 32, "b" * 16))
        server.record_request(200, 50.0, "/ping", exemplar=("c" * 32, "d" * 16))
        server.record_request(200, 1.0, "/ping", exemplar=("e" * 32, "f" * 16))
        metrics, _buckets, _per_op = server.metrics_snapshot()
        assert metrics["latency_exemplar"] == ("c" * 32, "d" * 16)
    finally:
        server.server_close()


def test_refusing_connection_carries_a_trace_id(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An over-cap refusal mints no handler thread, so nothing else opens
    its span: without one its warning reads ``trace_id=-`` and the
    saturation line an operator pages on joins no trace. The refusal
    runs under a ``/unknown`` server span carrying its request id, and
    the warning stamps that span's trace id.
    """
    import logging
    import socket

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1)
    try:
        server._max_connections = 0

        class _FakeSocket(socket.socket):
            @override
            def sendall(self, data: Buffer, flags: int = 0, /) -> None:
                pass

        with caplog.at_level(logging.WARNING, logger="rebrew.ops.core"):
            server._refuse_connection(_FakeSocket(), 1)
        messages = [record.getMessage() for record in caplog.records]
        assert messages
        assert "refusing connection trace_id=" in messages[0]
        assert not messages[0].endswith("trace_id=-")
        assert "trace_id=-:" not in messages[0]
    finally:
        server.server_close()


def test_latency_ns_from_ms_drops_nonfinite_and_negative() -> None:
    """``round(nan * 1e6)`` raises and a negative sample poisons the ns total."""
    from rebrew.telemetry import latency_ns_from_ms

    assert latency_ns_from_ms(float("nan")) == 0
    assert latency_ns_from_ms(float("inf")) == 0
    assert latency_ns_from_ms(float("-inf")) == 0
    assert latency_ns_from_ms(-5.0) == 0
    assert latency_ns_from_ms(0.0) == 0
    assert latency_ns_from_ms(True) == 0
    assert latency_ns_from_ms(1.005) == 1_005_000


def test_record_request_huge_finite_latency_saturates_ns_finite(tmp_path: Path) -> None:
    """``round(1e308ms * 1e6)`` overflows to inf and raises; a corrupt ns
    total past float range raises on snapshot. Both saturate finite."""
    import math
    import sys

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1, ops={"ping"})
    try:
        server.record_request(200, 1e308, "/ping")
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert math.isfinite(metrics["latency_ms_total"])
        assert metrics["latency_ms_max"] == 1e308
        assert math.isfinite(per_op["/ping"]["latency_ms"])
        server._latency_ns_total = 10**400
        server._per_op["/ping"]["latency_ns"] = 10**400
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert metrics["latency_ms_total"] == sys.float_info.max
        assert per_op["/ping"]["latency_ms"] == sys.float_info.max
        # A negative sum is corrupt the same way: a negative total/mean
        # must not reach the scrape.
        server._latency_ns_total = -5_000_000
        server._per_op["/ping"]["latency_ns"] = -5_000_000
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert metrics["latency_ms_total"] == 0.0
        assert metrics["latency_ms_avg"] == 0.0
        assert per_op["/ping"]["latency_ms"] == 0.0
        # A bool ns total is corrupt too, not 1ns of latency.
        server._latency_ns_total = True
        server._per_op["/ping"]["latency_ns"] = True
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert metrics["latency_ms_total"] == 0.0
        assert per_op["/ping"]["latency_ms"] == 0.0
        # A corrupt huge-int max must read as unmeasured, not raise
        # OverflowError out of _finite_latency_ms on /health or /metrics.
        server._latency_ms_max = 10**400
        server._per_op["/ping"]["latency_ms_max"] = 10**400
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert metrics["latency_ms_max"] == 0.0
        assert per_op["/ping"]["latency_ms_max"] == 0.0
    finally:
        server.server_close()


def test_record_request_latency_sum_is_exact_over_many_samples(tmp_path: Path) -> None:
    """Integer-ns accumulation: 100k tiny latencies sum exactly, no drift."""
    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1, ops={"ping"})
    try:
        for _ in range(100_000):
            server.record_request(200, 0.1, "/ping")
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert metrics["latency_ms_total"] == 10_000.0
        assert per_op["/ping"]["latency_ms"] == 10_000.0
    finally:
        server.server_close()


def test_record_request_latency_ns_rounds_to_nearest(tmp_path: Path) -> None:
    """int(ms * 1e6) shaves 1ns off samples whose float product lands
    just below the integer (1.005ms -> 1004999ns); rounding keeps them."""
    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1, ops={"ping"})
    try:
        server.record_request(200, 1.005, "/ping")
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert metrics["latency_ms_total"] == 1.005
        assert per_op["/ping"]["latency_ms"] == 1.005
    finally:
        server.server_close()


def test_metrics_snapshot_uptime_is_finite_nonnegative(tmp_path: Path) -> None:
    """A backwards or non-finite clock step reads uptime as unmeasured 0.0.

    ``/health`` rounds the snapshot uptime and ``/metrics`` formats it:
    both served bare ``inf``/``nan`` (or a negative gauge) when the
    monotonic difference was unguarded, unlike every elapsed read beside it.
    """
    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1)
    try:
        assert server.metrics_snapshot()[0]["uptime_seconds"] >= 0.0
        server._started_at = float("inf")
        assert server.metrics_snapshot()[0]["uptime_seconds"] == 0.0
        server._started_at = float("nan")
        assert server.metrics_snapshot()[0]["uptime_seconds"] == 0.0
    finally:
        server.server_close()


def test_record_request_counts_slow_requests_per_op(tmp_path: Path) -> None:
    """Slow calls move a counter, not only ``latency_ms_max``.

    One outlier pins the max for the run; the counter separates a route
    degraded on every call from that outlier, mirroring the dashboard.
    """
    from rebrew.ops.core import SLOW_REQUEST_MS, WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1, ops={"ping"})
    try:
        server.record_request(200, SLOW_REQUEST_MS, "/ping")
        server.record_request(200, SLOW_REQUEST_MS - 1.0, "/ping")
        server.record_request(500, SLOW_REQUEST_MS + 1.0, "/ping")
        metrics, _buckets, per_op = server.metrics_snapshot()
        assert metrics["slow_requests"] == 2
        assert per_op["/ping"]["slow_requests"] == 2.0
        # A non-finite latency reads as unmeasured (0.0), never slow.
        server.record_request(200, float("nan"), "/ping")
        assert server.metrics_snapshot()[0]["slow_requests"] == 2
    finally:
        server.server_close()


def test_record_request_bounds_per_op_to_the_op_set(tmp_path: Path) -> None:
    """Direct callers cannot mint unbounded per-op series.

    The HTTP path folds unknown paths to ``/unknown`` already; a direct
    ``record_request`` with a raw, per-request label (embedded engine,
    test stand-in) minted one ``_per_op`` entry — and one Prometheus
    series per scrape — per distinct label, forever. Served ops and the
    probes keep their own series; everything else folds to ``/unknown``.
    """
    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "token", 1, ops={"engine.echo"})
    try:
        for index in range(1_000):
            server.record_request(200, 1.0, f"/raw-{index}")
        server.record_request(200, 1.0, "/engine.echo")
        server.record_request(200, 1.0, "/health")
        _metrics, _buckets, per_op = server.metrics_snapshot()
        assert set(per_op) == {"/unknown", "/engine.echo", "/health"}
        assert per_op["/unknown"]["count"] == 1_000
    finally:
        server.server_close()


def test_finite_count_rejects_truncating_and_nonfinite() -> None:
    """Prometheus counter: 2.9 must not truncate to 2, inf must not crash the scrape."""
    from rebrew.ops.http import _finite_count

    assert _finite_count(2) == 2
    assert _finite_count(2.0) == 2
    assert _finite_count(2.9) == 0
    assert _finite_count(float("inf")) == 0
    assert _finite_count(float("nan")) == 0
    assert _finite_count(True) == 0
    assert _finite_count("3") == 0
    # Past 2**53 a float cannot name every integer: float(2**60+1) is 2**60.
    assert _finite_count(float(2**53)) == 2**53
    assert _finite_count(float(2**60 + 1)) == 0


def test_slow_ops_request_warns_with_its_request_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A slow ops call warns, so grep WARNING finds it without INFO access lines."""
    from rebrew.ops.http import OpsHandler

    handler = OpsHandler.__new__(OpsHandler)
    handler.request_id = "r99"
    handler._request_started = time.perf_counter() - 1.0
    handler.path = "/ping"
    # ``_route`` reads ``self.server.ops``; no server means /unknown.
    vars(handler)["server"] = None
    with caplog.at_level(logging.WARNING, logger="rebrew.ops.http"):
        handler.log_request(200, 10)
    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(m.startswith("r99 slow request") and "trace_id=" in m for m in messages)


def test_span_carries_correlation_ids_on_every_span() -> None:
    """Child spans join logs by id, not only server spans that set them."""
    from rebrew import telemetry

    with telemetry.span("test.child", kind=telemetry.KIND_CLIENT) as opened:
        assert opened.attributes["trace_id"] == opened.trace_id
        assert opened.attributes["span_id"] == opened.span_id
        assert opened.attributes["traceparent"] == opened.traceparent
        assert telemetry.current_span_context()["trace_id"] == opened.trace_id
    assert telemetry.current_span_context() == {}


def test_ops_auth_throttle_refuses_burst(tmp_path: Path) -> None:
    """After the burst, a peer gets 429 without a compare."""
    import http.client
    import threading

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import _AUTH_FAIL_BURST, OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(
        ("127.0.0.1", 0),
        config,
        "token",
        1,
        ops={"ping"},
        answer=lambda cfg, name, body: (200, b'{"ok":true}'),
    )
    serve = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    serve.start()
    try:

        def _post(token: str) -> int:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            conn.request(
                "POST",
                "/ping",
                body=b"{}",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return resp.status

        for _ in range(_AUTH_FAIL_BURST):
            assert _post("wrong") == 401
        assert _post("wrong") == 429
        # Correct token is also refused while throttled (no compare oracle).
        assert _post("token") == 429
        snapshot, _buckets, _per_op = server.metrics_snapshot()
        assert snapshot["auth_failures"] == _AUTH_FAIL_BURST
        assert snapshot["auth_throttled"] == 2
    finally:
        server.shutdown()
        serve.join(timeout=WAIT_SECONDS)
        server.server_close()


def test_ops_auth_success_does_not_reset_failure_budget(tmp_path: Path) -> None:
    """A success from the same peer must not refund its failure budget.

    Peer is the source IP, shared by every client behind loopback/a proxy:
    clearing on success let an unauthenticated guest guess indefinitely
    whenever the legitimate client succeeded in between.
    """
    import http.client
    import threading

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import _AUTH_FAIL_BURST, OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(
        ("127.0.0.1", 0),
        config,
        "token",
        1,
        ops={"ping"},
        answer=lambda cfg, name, body: (200, b'{"ok":true}'),
    )
    serve = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    serve.start()
    try:

        def _post(token: str) -> int:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            conn.request(
                "POST",
                "/ping",
                body=b"{}",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return resp.status

        for _ in range(_AUTH_FAIL_BURST - 1):
            assert _post("wrong") == 401
        assert _post("token") == 200
        # Fifth failure: refused as a failure, next attempt throttled.
        assert _post("wrong") == 401
        assert _post("wrong") == 429
    finally:
        server.shutdown()
        serve.join(timeout=WAIT_SECONDS)
        server.server_close()


def test_access_line_reports_response_size(tmp_path: Path, caplog: Any) -> None:
    """``_send`` must stamp the body length the access line reports.

    Only ``send_error`` set ``_response_size``, so every served reply logged
    ``-`` for its size while the Content-Length header carried the length.
    """
    import http.client
    import threading

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(
        ("127.0.0.1", 0),
        config,
        "token",
        1,
        ops={"ping"},
        answer=lambda cfg, name, body: (200, b'{"ok":true}'),
    )
    serve = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    serve.start()
    try:
        with caplog.at_level(logging.INFO, logger="rebrew.ops"):
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            conn.request(
                "POST",
                "/ping",
                body=b"{}",
                headers={"Authorization": "Bearer token", "Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            assert resp.status == 200
            resp.read()
            conn.close()
        assert any(" ping 200 11 " in r.getMessage() for r in caplog.records), [
            r.getMessage() for r in caplog.records
        ]
    finally:
        server.shutdown()
        serve.join(timeout=WAIT_SECONDS)
        server.server_close()


def test_access_line_buckets_unknown_path(tmp_path: Path, caplog: Any) -> None:
    """A retained access line must not keep the raw unknown request path.

    The span and metrics already bucket unknown paths to ``/unknown``; the
    access line is the retained log, so a caller-supplied path segment
    (a name, an address) must not survive into it verbatim.
    """
    import http.client
    import threading

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(
        ("127.0.0.1", 0),
        config,
        "token",
        1,
        ops={"ping"},
        answer=lambda cfg, name, body: (200, b'{"ok":true}'),
    )
    serve = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    serve.start()
    try:
        with caplog.at_level(logging.INFO, logger="rebrew.ops"):
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            conn.request(
                "POST",
                "/nope/john.smith@example.com?token=secret123",
                body=b"{}",
                headers={"Authorization": "Bearer token", "Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            resp.read()
            conn.close()
        messages = [r.getMessage() for r in caplog.records]
        assert any(" unknown " in m for m in messages), messages
        blob = "\n".join(messages)
        assert "john.smith" not in blob
        assert "secret123" not in blob
    finally:
        server.shutdown()
        serve.join(timeout=WAIT_SECONDS)
        server.server_close()


def test_parse_refusal_for_a_compiling_op_carries_remote_compile_totals(
    tmp_path: Path,
) -> None:
    """A 505 naming a compiling op keeps the schema's refusal member.

    ``send_error`` runs before routing stores the path for an unsupported
    HTTP version, so the error body read an empty path and omitted
    ``remote_compile``: the one compiling-op refusal without the zero
    totals the schema promises on every refusal, leaving a client that
    branches on the member's presence to treat a parse refusal as a
    different fault than the 401/405/415 twins.
    """
    import socket
    import threading

    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, "t" * 32, 1)
    serve = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    serve.start()
    try:
        port = server.server_address[1]
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            sock.sendall(
                b"POST /rebrew.verify_function HTTP/2.0\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Authorization: Bearer " + b"t" * 32 + b"\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 2\r\n\r\n{}"
            )
            sock.settimeout(10)
            data = b""
            while b"\r\n\r\n" not in data or len(data.split(b"\r\n\r\n", 1)[1]) < 100:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        head, body = data.split(b"\r\n\r\n", 1)
        assert b" 505 " in head.splitlines()[0]
        payload = json.loads(body)
        assert payload["error"] == "invalid-request"
        assert payload["status"] == 505
        assert payload["remote_compile"] == {
            "count": 0,
            "billed_undelivered": 0,
            "unsettled": 0,
            "wait_ms": 0,
        }
    finally:
        server.shutdown()
        serve.join(timeout=WAIT_SECONDS)
        server.server_close()


@pytest.mark.parametrize(
    ("kind", "error", "code", "status"),
    [
        ("usage", "OpsError", "invalid-request", 400),
        ("conflicting_externs", "OpsError", "invalid-request", 400),
        ("compiler_not_offered", "OpsError", "compiler-not-offered", 400),
        ("toolchain_rejected", "OpsError", "toolchain-rejected", 422),
        ("no_functions", "NoFunctionsFound", None, None),
        ("binding_conflict", "BindingConflictError", None, None),
        ("decompme_context_changed", "DecompmeContextChanged", None, None),
    ],
)
def test_a_child_refusal_maps_by_kind_past_a_trailing_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    error: str,
    code: str | None,
    status: int | None,
) -> None:
    """A spawned child's JSON error line maps by kind when a warning follows it on stderr."""
    from rebrew.metadata.bindings import BindingConflictError
    from rebrew.ops.core import DecompmeContextChanged, NoFunctionsFound, OpsError, run_rebrew_child

    line = json.dumps({"error": {"kind": kind, "message": "m"}})
    child = tmp_path / "refusing-python"
    child.write_text(f"#!/bin/sh\necho '{line}' >&2\necho 'WARNING: x' >&2\nexit 2\n")
    child.chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(child))
    with pytest.raises(
        (OpsError, BindingConflictError, DecompmeContextChanged, NoFunctionsFound)
    ) as refused:
        run_rebrew_child(
            ["test", "a.c"],
            tmp_path,
            WAIT_SECONDS,
            outcome_exit=False,
            skipped_file=tmp_path / "skipped.jsonl",
        )
    assert type(refused.value).__name__ == error
    if code is not None:
        assert isinstance(refused.value, OpsError)
        assert (refused.value.code, refused.value.status) == (code, status)


def test_an_intake_that_finds_no_function_refuses_the_analysis_422(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Intake's ``no_functions`` refusal is the caller's binary: 422 ``source-refused``."""
    from rebrew.ops.core import OpsError
    from rebrew.ops.handlers_analysis import run_intake

    binary = tmp_path / "padding.exe"
    binary.write_bytes(b"MZ")
    monkeypatch.setattr("rebrew.intake._enumerate_functions", lambda b: [])
    monkeypatch.setattr(
        "rebrew.intake._suggest_profile", lambda b: ("msvc-6.0", "msvc", "MSVC 6.0", [])
    )
    project = tmp_path / "project"
    project.mkdir()
    with pytest.raises(OpsError) as refused:
        run_intake(binary, project, "t_padding")
    assert (refused.value.code, refused.value.status) == ("source-refused", 422)
    assert "no functions" in str(refused.value)


def test_a_child_without_an_error_line_or_report_is_named_so(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from rebrew.ops.core import OpsError, _child_report, stamp_request

    stamp_request("r99")
    try:
        with caplog.at_level(logging.WARNING, logger="rebrew.ops.core"):
            with pytest.raises(OpsError, match="failed: no error report"):
                _child_report("test", tmp_path, 2, "", "ValueError: boom\n", outcome_exit=False)
            with pytest.raises(OpsError, match="printed no JSON report"):
                _child_report("test", tmp_path, 0, "not json", "", outcome_exit=False)
            msgs = [r.getMessage() for r in caplog.records if "rebrew test" in r.getMessage()]
    finally:
        stamp_request("-")
    assert msgs and all(m.startswith("r99 ") and "trace_id=" in m for m in msgs)
    with pytest.raises(OpsError, match="not an object"):
        _child_report("test", tmp_path, 0, "[]", "", outcome_exit=False)


def test_ops_health_degrades_on_trace_loss(tmp_path: Path) -> None:
    """Current trace loss degrades /health (503), like the dashboard.

    Lifetime dropped/failed counters ride along either way; only loss
    since the collector last accepted a batch flips status, so a past
    outage does not keep a recovered server degraded.
    """
    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, TOKEN, 1)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        auth = {"Authorization": f"Bearer {TOKEN}"}

        def _health() -> tuple[int, dict[str, Any]]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
            try:
                conn.request("GET", "/health", headers=auth)
                resp = conn.getresponse()
                payload: dict[str, Any] = json.loads(resp.read())
                return resp.status, payload
            finally:
                conn.close()

        code, payload = _health()
        assert code == 200
        assert payload["status"] == "up"
        original = telemetry.export_losing
        try:
            telemetry.export_losing = lambda: True  # ty: ignore[invalid-assignment]
            code, payload = _health()
            assert code == 503
            assert payload["status"] == "degraded"
            assert "trace_spans_dropped" in payload
        finally:
            telemetry.export_losing = original
        code, payload = _health()
        assert code == 200
        assert payload["status"] == "up"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=WAIT_SECONDS)


def test_ops_latency_count_matches_inf_bucket_after_unmeasured(
    tmp_path: Path,
) -> None:
    """Histogram _count equals +Inf bucket even with unmeasured samples.

    An unmeasured stand-in bumps request_count without entering buckets;
    rendering request_count as _count would put it above +Inf and break
    histogram_quantile. The dashboard already renders measured-only.
    """
    from rebrew.ops.core import WorkerConfig
    from rebrew.ops.http import OpsServer

    config = WorkerConfig(filestore=tmp_path / "fs", workspace=tmp_path / "ws")
    server = OpsServer(("127.0.0.1", 0), config, TOKEN, 1)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        server.record_request(200, 5.0, "/health")
        server.record_request(200, float("nan"), "/health")
        port = server.server_address[1]
        auth = {"Authorization": f"Bearer {TOKEN}"}
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
        try:
            conn.request("GET", "/metrics", headers=auth)
            resp = conn.getresponse()
            text = resp.read().decode()
            assert resp.status == 200
        finally:
            conn.close()
        count_line = next(
            line for line in text.splitlines() if line.startswith("rebrew_ops_latency_count ")
        )
        inf_line = next(
            line
            for line in text.splitlines()
            if line.startswith('rebrew_ops_latency_bucket{le="+Inf"}')
        )
        inf_value = int(inf_line.split(" # ")[0].rsplit(" ", 1)[1])
        assert int(count_line.rsplit(" ", 1)[1]) == inf_value == 1
        requests_line = next(
            line for line in text.splitlines() if line.startswith("rebrew_ops_requests_total ")
        )
        assert int(requests_line.rsplit(" ", 1)[1]) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=WAIT_SECONDS)
