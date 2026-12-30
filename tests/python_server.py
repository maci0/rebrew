"""Run a Python child from a preloaded process instead of a cold interpreter.

A child that imports lief, pytest or the CLI spends about a second of CPU before its first line of test work.
:func:`run_python` sends the command to a server that imported those modules once and forks per command.  The
child is a real process with its own descriptors, environment, working directory and exit status, and it has
run no Rebrew code: every memo is as empty as after a cold start.

There is one server per pytest session and ``PYTHONHASHSEED``, shared by the session's workers.  It exits with
the session.

Start a real interpreter where the start itself is under test: which modules a command imports, interpreter
flags, or an installed copy of the package.
"""

from __future__ import annotations

import atexit
import contextlib
import fcntl
import importlib
import json
import os
import runpy
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, NoReturn
lazy from collections.abc import Callable, Mapping, Sequence

#: What the CLI's own processes load between them. ``import`` leaves a module's lazy imports out,
#: so the list names those too.
CLI = (
    "rebrew.app.main",
    "rebrew.catalog.loaders",
    "rebrew.cli",
    "rebrew.compiler.cache",
    "rebrew.compiler.overrides",
    "rebrew.compiler.toolchain",
    "rebrew.config.env",
    "rebrew.config.project",
    "rebrew.c_syntax.parser",
    "rebrew.c_syntax.type_metadata",
    "rebrew.data.cli",
    "rebrew.data.layout",
    "rebrew.formats.binary_loader",
    "rebrew.function_providers",
    "rebrew.help_layout",
    "rebrew.lint.cli",
    "rebrew.lint.metadata_rules",
    "rebrew.lint.source_rules",
    "rebrew.metadata.anchors",
    "rebrew.metadata.bindings",
    "rebrew.metadata.data",
    "rebrew.metadata.functions",
    "rebrew.metadata.rendered_toml",
    "rebrew.metadata.sqlite",
    "rebrew.naming",
    "rebrew.schema_cmd",
    "rebrew.source.discovery",
    "rebrew.status.cli",
    "rebrew.status.collect",
    "rebrew.status.render",
    "rebrew.todo.cli",
    "rebrew.todo.collectors",
    "rebrew.verify.cache",
    "rebrew.workspace.status",
    "pydantic.type_adapter",
    "rich.console",
    "rich.markdown",
    "rich.table",
    "typer._adapters",
    "typer.main",
    "typer.rich_utils",
)

#: What a pytest run under the suite's configuration loads, without the plugins pytest rewrites.
PYTEST = (
    "pytest",
    "_pytest.assertion.rewrite",
    "_pytest.junitxml",
    "_pytest.pytester",
    "_pytest.terminal",
    "multiprocessing.connection",
    "typer.main",
    "typer.testing",
)

#: False starts a cold interpreter per child, so that its CPU time is its caller's.
PRELOADED = sys.platform == "linux"

_TESTS = Path(__file__).resolve().parent
_LISTENER_FD = 3
_MAX_REQUEST = 1 << 22


def run_python(
    args: Sequence[str],
    *,
    preload: Sequence[str] = (),
    stdin: str = "",
    env: Mapping[str, str] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    stdout: int | None = None,
    stderr: int | None = None,
    timeout: float = 120,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    """``python *args`` with its output captured as text, like :func:`subprocess.run`.

    *args* start with ``-c SCRIPT``, ``-m MODULE`` or a script's path.  The child also finds this checkout's
    ``src`` and ``tests`` on ``sys.path``.  *stdout* and *stderr* are descriptors to use instead of capturing
    that stream.  *preload* modules stay imported for the session's later commands.
    """
    environ = dict(os.environ if env is None else env)
    argv = [sys.executable, *args]
    paths = [str(_TESTS.parent / "src"), str(_TESTS)]
    if inherited := environ.get("PYTHONPATH"):
        paths.insert(0, inherited)
    environ["PYTHONPATH"] = os.pathsep.join(paths)
    with (
        tempfile.TemporaryFile() as source,
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
    ):
        source.write(stdin.encode())
        source.seek(0)
        directory = Path.cwd() if cwd is None else Path(cwd)
        files = [
            source.fileno(),
            out.fileno() if stdout is None else stdout,
            err.fileno() if stderr is None else stderr,
        ]
        if PRELOADED:
            request = {
                "args": list(args),
                "env": environ,
                "cwd": str(directory),
                "preload": list(preload),
            }
            code = _request(environ.get("PYTHONHASHSEED", "random"), request, files, timeout, argv)
        else:
            code = subprocess.run(
                argv,
                stdin=source,
                stdout=files[1],
                stderr=files[2],
                env=environ,
                cwd=directory,
                timeout=timeout,
                check=False,
            ).returncode
        texts = []
        for stream in (out, err):
            stream.seek(0)
            texts.append(stream.read().decode("utf-8", "replace"))
    done = subprocess.CompletedProcess(argv, code, *texts)
    if check:
        done.check_returncode()
    return done


def umbrella() -> list[str]:
    """:data:`CLI` and every built-in command's module, for a child that mounts the whole command tree."""
    from rebrew.app.builtins import BUILTIN_COMPONENTS, DOMAIN_COMPONENTS

    components = [BUILTIN_COMPONENTS, *DOMAIN_COMPONENTS.values()]
    return [*CLI, *(component.module for group in components for component in group)]


def _request(
    seed: str, request: dict[str, Any], files: list[int], timeout: float, argv: list[str]
) -> int:
    with _connect(seed) as connection:
        connection.settimeout(timeout)
        body = json.dumps(request).encode()
        socket.send_fds(connection, [len(body).to_bytes(4, "big")], files)
        connection.sendall(body)
        try:
            reply = connection.recv(16)
        except TimeoutError:  # closing the connection makes the server kill the child
            raise subprocess.TimeoutExpired(argv, timeout) from None
    if not reply:
        raise RuntimeError(f"the preloaded Python server died running {argv}")
    return int(reply)


def _connect(seed: str) -> socket.socket:
    # The controller names the session: a pytest worker is its child.
    owner = os.getppid() if os.environ.get("PYTEST_XDIST_WORKER") else os.getpid()
    # Not the session's base temp: a socket's path has at most 107 bytes.
    directory = Path(tempfile.gettempdir()) / f"rebrew-python-{os.getuid()}-{owner}"
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.lstat().st_uid != os.getuid():
        raise PermissionError(f"{directory} belongs to another user")
    path = directory / seed
    with (directory / f"{seed}.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        connection = socket.socket(socket.AF_UNIX)
        try:
            connection.connect(str(path))
        except FileNotFoundError, ConnectionRefusedError:
            path.unlink(missing_ok=True)
            _start(seed, path, owner)
            connection.connect(str(path))
    return connection


def _start(seed: str, path: Path, owner: int) -> None:
    environ = {**os.environ, "PYTHONHASHSEED": seed}
    environ["PYTHONPATH"] = os.pathsep.join([str(_TESTS.parent / "src"), str(_TESTS)])
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(64)
        pid = os.posix_spawn(
            sys.executable,
            [sys.executable, __file__, str(owner)],
            environ,
            file_actions=[
                (os.POSIX_SPAWN_DUP2, listener.fileno(), _LISTENER_FD),
                (os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0),
                (os.POSIX_SPAWN_OPEN, 1, os.devnull, os.O_WRONLY, 0),
            ],
        )
    if owner == os.getpid():
        atexit.register(_stop, pid, path)


def _stop(pid: int, path: Path) -> None:
    os.kill(pid, signal.SIGTERM)
    os.waitpid(pid, 0)
    _clean(path)


def _clean(path: Path) -> None:
    """Remove a stopped server's socket and lock, and the session's directory with the last of them."""
    path.unlink(missing_ok=True)
    path.with_name(f"{path.name}.lock").unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        path.parent.rmdir()


def _receive(connection: socket.socket) -> tuple[dict[str, Any], list[int]]:
    header, files, _flags, _address = socket.recv_fds(connection, 4, 3)
    size = int.from_bytes(header, "big")
    if len(header) != 4 or len(files) != 3 or size > _MAX_REQUEST:
        raise ConnectionError("malformed request")
    body = bytearray()
    while len(body) < size:
        part = connection.recv(size - len(body))
        if not part:
            raise ConnectionError("truncated request")
        body += part
    return json.loads(body), files


def _serve(owner: int) -> dict[str, Any]:
    """Fork a child per request until *owner* exits; return the request in each child."""
    signals, wakeup = socket.socketpair()
    signals.setblocking(False)
    wakeup.setblocking(False)
    signal.signal(signal.SIGCHLD, lambda _number, _frame: None)
    signal.set_wakeup_fd(wakeup.fileno())
    children: dict[int, socket.socket] = {}
    listener = socket.socket(fileno=_LISTENER_FD)
    with selectors.DefaultSelector() as ready:
        ready.register(os.pidfd_open(owner), selectors.EVENT_READ, "owner")
        ready.register(listener, selectors.EVENT_READ, "listener")
        ready.register(signals, selectors.EVENT_READ, "signals")
        while True:
            for key, _events in ready.select():
                if key.data == "owner":
                    for pid in children:
                        os.kill(pid, signal.SIGKILL)
                    _clean(Path(listener.getsockname()))
                    os._exit(0)
                elif key.data == "signals":
                    signals.recv(4096)
                    for pid in list(children):
                        done, status = os.waitpid(pid, os.WNOHANG)
                        if done:
                            connection = children.pop(pid)
                            ready.unregister(connection)
                            connection.sendall(b"%d" % os.waitstatus_to_exitcode(status))
                            connection.close()
                elif key.data == "listener":
                    connection, _address = listener.accept()
                    request, files = _receive(connection)
                    for module in request["preload"]:
                        importlib.import_module(module)
                    pid = os.fork()
                    if pid == 0:
                        for descriptor, target in zip(files, range(3), strict=True):
                            os.dup2(descriptor, target)
                            os.close(descriptor)
                        signal.set_wakeup_fd(-1)
                        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                        for held in (*children.values(), connection, signals, wakeup, listener):
                            held.close()
                        return request
                    for descriptor in files:
                        os.close(descriptor)
                    children[pid] = connection
                    ready.register(connection, selectors.EVENT_READ, pid)
                elif key.data in children:  # the client gave up on this child
                    ready.unregister(key.fileobj)
                    os.kill(key.data, signal.SIGKILL)
                    os.waitpid(key.data, 0)
                    children.pop(key.data).close()


def _run(request: dict[str, Any]) -> None:
    os.environ.clear()
    os.environ.update(request["env"])
    os.chdir(request["cwd"])
    first, *rest = request["args"]
    paths = [str(Path(p).resolve()) for p in os.environ["PYTHONPATH"].split(os.pathsep) if p]
    sys.path[:] = [*paths, *(p for p in sys.path if p not in paths)]
    if first == "-m":
        sys.path.insert(0, str(Path.cwd()))
        sys.argv = rest
        # A preloaded copy is not the ``__main__`` this run makes; runpy warns about the pair.
        if not hasattr(sys.modules.get(rest[0]), "__path__"):
            sys.modules.pop(rest[0], None)
        runpy.run_module(rest[0], run_name="__main__", alter_sys=True)
    elif first == "-c":
        sys.path.insert(0, "")
        sys.argv = ["-c", *rest[1:]]
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".py") as script:
            script.write(rest[0])
            script.flush()
            runpy.run_path(script.name, run_name="__main__")
    else:
        sys.path.insert(0, str(Path(first).resolve().parent))
        sys.argv = [first, *rest]
        runpy.run_path(first, run_name="__main__")


def _status(run: Callable[[], None]) -> int:
    """The exit status an interpreter would give *run* as its main program."""
    try:
        run()
    except SystemExit as stop:
        if stop.code is None or isinstance(stop.code, int):
            return stop.code or 0
        print(stop.code, file=sys.stderr)
        return 1
    except BaseException as error:
        sys.excepthook(type(error), error, error.__traceback__)
        return 1
    return 0


def _main() -> NoReturn:
    del sys.path[0]  # this file's directory comes from PYTHONPATH, after ``src``
    request = _serve(int(sys.argv[1]))
    status = _status(lambda: _run(request))
    # An interpreter's exit steps up to its teardown, which copies every shared page: 0.15 to 0.5 s of CPU.
    getattr(threading, "_shutdown")()  # ruff: ignore[getattr-with-constant] typeshed omits it
    atexit._run_exitfuncs()
    for stream in (sys.stdout, sys.stderr):
        try:
            if not stream.closed:
                stream.flush()
        except OSError:
            status = 120
    os._exit(status)


if __name__ == "__main__":
    _main()
