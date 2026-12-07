"""What a rebrew worker does on each platform CI runs: every module imports, and
``rebrew ops serve`` starts, answers its release op, and answers a supervised op
(or, where the host cannot supervise, refuses it with the stated reason)."""

from __future__ import annotations

import http.client
import importlib
import json
import os
import pkgutil
import queue
import re
import subprocess
import sys
import threading
lazy from pathlib import Path

lazy import pytest

import rebrew
from rebrew.ops import OPS
from rebrew.ops.core import DISPATCH_SCHEMA_SHA256

#: Seconds a test waits for the server to say where it listens, and for one answer.
WAIT_SECONDS = 120

TOKEN = "t" * 32


def test_every_rebrew_module_imports() -> None:
    """A module may need an optional extra this install lacks; it may not need a stdlib
    module the platform lacks (``resource`` on Windows) or another rebrew module."""
    failures: list[str] = []
    for module in pkgutil.walk_packages(rebrew.__path__, "rebrew."):
        try:
            importlib.import_module(module.name)
        except ModuleNotFoundError as exc:
            missing = (exc.name or "").partition(".")[0]
            if missing == "rebrew" or missing in sys.stdlib_module_names:
                failures.append(f"{module.name}: {exc}")
        except Exception as exc:  # any other import failure is the module's fault
            failures.append(f"{module.name}: {type(exc).__name__}: {exc}")
    assert failures == []


def test_shared_file_lock_refuses_on_windows(tmp_path: Path) -> None:
    """``file_handle_lock(shared=True)`` must not silently take ``LK_LOCK``.

    ``msvcrt.locking`` has no shared mode, so the Windows branch previously
    ignored *shared* and took an exclusive lock. The platforms job runs
    this probe on Linux/macOS/Windows, pinning that drift where POSIX
    hosts take ``LOCK_SH`` and Windows hosts refuse loudly instead.
    """
    from rebrew.utils import file_handle_lock

    handle = (tmp_path / "probe.lock").open("a+", encoding="utf-8")
    try:
        if os.name == "posix":
            with file_handle_lock(handle, shared=True):
                pass
        else:
            with (
                pytest.raises(OSError, match="shared locks are not supported"),
                file_handle_lock(handle, shared=True),
            ):
                pass
    finally:
        handle.close()


def _exchange_trees(tmp_path: Path, name: str) -> tuple[Path, Path, Path]:
    """A staged tree and an installed project tree under *tmp_path*/*name*."""
    base = tmp_path / name
    staged, project = base / "staged", base / "project"
    staged.mkdir(parents=True)
    project.mkdir()
    (staged / "new.txt").write_text("new", encoding="utf-8")
    (project / "old.txt").write_text("old", encoding="utf-8")
    return base, staged, project


def test_project_exchange_without_renameat2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No ``renameat2`` symbol (Windows, macOS): the two-rename fallback publishes the
    staged tree and keeps the displaced project beside it for the caller to remove."""
    import ctypes
    import errno
    from pathlib import Path as _Path

    from rebrew.ops.handlers_analysis import _exchange_project_directories

    class _NoRenameat2:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

        def __getattr__(self, _name: str) -> object:
            raise AttributeError(_name)

    monkeypatch.setattr(ctypes, "CDLL", _NoRenameat2, raising=False)
    base, staged, project = _exchange_trees(tmp_path, "missing")
    _exchange_project_directories(staged, project)
    assert (project / "new.txt").read_text(encoding="utf-8") == "new"
    assert (base / "project.replaced-old" / "old.txt").read_text(encoding="utf-8") == "old"

    def _enosys(*_args: object) -> int:
        ctypes.set_errno(errno.ENOSYS)
        return -1

    class _EnosysCdll:
        renameat2 = staticmethod(_enosys)

        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

    monkeypatch.setattr(ctypes, "CDLL", _EnosysCdll, raising=False)
    _enosys_base, staged, project = _exchange_trees(tmp_path, "enosys")
    _exchange_project_directories(staged, project)
    assert (project / "new.txt").read_text(encoding="utf-8") == "new"

    # A failure installing the staged tree puts the installed project back.
    _restore_base, staged, project = _exchange_trees(tmp_path, "restore")
    rename = _Path.rename

    def _fail_staged(self: _Path, target: _Path) -> _Path:
        if self == staged:
            raise OSError(errno.EIO, "install failed")
        return rename(self, target)

    monkeypatch.setattr(_Path, "rename", _fail_staged)
    with pytest.raises(OSError) as caught:
        _exchange_project_directories(staged, project)
    assert caught.value.errno == errno.EIO
    assert (project / "old.txt").read_text(encoding="utf-8") == "old"
    assert (staged / "new.txt").read_text(encoding="utf-8") == "new"


def _drain(lines: queue.Queue[str], seen: list[str]) -> str:
    """Everything the server printed, the lines still arriving included."""
    while True:
        try:
            seen.append(lines.get(timeout=DRAIN_SECONDS))
        except queue.Empty:
            return "".join(seen)


#: Seconds without a new line of the server's output before it is taken as all said.
DRAIN_SECONDS = 5


def _post(port: int, op: str, body: dict[str, object]) -> tuple[int, dict[str, object]]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=WAIT_SECONDS)
    try:
        connection.request(
            "POST",
            f"/{op}",
            json.dumps(body),
            {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def test_ops_serve_answers_its_release_op_and_a_supervised_op(tmp_path: Path) -> None:
    from rebrew.ops import supervise

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    environment = {
        **os.environ,
        "REBREW_OPS_TOKEN": TOKEN,
        "NO_COLOR": "1",
        "COLUMNS": "200",
        "PYTHONUNBUFFERED": "1",
    }
    command = [sys.executable, "-m", "rebrew.app.main", "ops", "serve", "--port", "0"]
    server = subprocess.Popen(
        [*command, "--workspace", str(workspace)],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    lines: queue.Queue[str] = queue.Queue()
    assert server.stdout is not None
    stdout = server.stdout

    def read() -> None:
        for line in stdout:
            lines.put(line)

    threading.Thread(target=read, daemon=True).start()
    try:
        seen: list[str] = []
        port = 0
        while not port:
            try:
                line = lines.get(timeout=WAIT_SECONDS)
            except queue.Empty:
                raise AssertionError(f"serve said nothing of a port: {seen}") from None
            seen.append(line)
            found = re.search(r"serving rebrew ops on http://127\.0\.0\.1:(\d+)", line)
            if found:
                port = int(found[1])
            elif server.poll() is not None:
                raise AssertionError(f"serve exited {server.returncode}: {''.join(seen)}")
        status, release = _post(port, "rebrew.release", {})
        assert status == 200, release
        assert (release["release"], release["schema_sha256"]) == (
            rebrew.__version__,
            DISPATCH_SCHEMA_SHA256,
        )
        status, reply = _post(
            port,
            "rebrew.rename_identifier",
            {"source": "int f(void) { return 0; }\n", "renames": [{"old": "f", "new": "g"}]},
        )
        # The worker probed this host at start the way this does: the same answer.
        supervision = supervise.capabilities()
        print(f"this host's supervision: {supervision}")
        op = OPS["rebrew.rename_identifier"]
        assert op.ceilings is not None
        refusal = supervision.refusal(op.ceilings, op.commands)
        if status != (200 if refusal is None else 501):
            # The worker's own log names the cause: a child's traceback, the refused step.
            raise AssertionError(f"{status} {reply}\nserve said:\n{_drain(lines, seen)}")
        if refusal is None:
            assert "int g(void)" in str(reply["source"])
        else:
            assert (reply["error"], reply["detail"]) == ("supervision-unavailable", refusal)
    finally:
        server.terminate()
        server.wait(timeout=WAIT_SECONDS)
