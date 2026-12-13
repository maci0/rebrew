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
lazy from typing import Any

lazy import pytest

import rebrew
from rebrew.ops import OPS
from rebrew.ops.core import DISPATCH_SCHEMA_SHA256

#: Seconds a test waits for the server to say where it listens, and for one answer.
WAIT_SECONDS = 120

#: 32+ bytes and 8+ distinct characters: serve refuses a repeated
#: low-variety token at startup (see ``ops.serve``), so the probe's token
#: must clear the same bar a real operator token does.
TOKEN = "-".join(f"platformprobe{i}" for i in range(4))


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


def test_native_toolchain_runs_with_its_platform_environment(tmp_path: Path) -> None:
    from rebrew.compiler.toolchain import ToolchainSpec, run_toolchain

    binary = Path(sys.executable)
    spec = ToolchainSpec(
        name="platform-test", image=None, binary=binary.name, host_path=binary.parent
    )
    result = run_toolchain(
        spec,
        ["-c", "import os; print(os.environ.get('SYSTEMROOT', 'unset'))"],
        workdir=tmp_path,
        timeout=WAIT_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == (os.environ["SYSTEMROOT"] if os.name == "nt" else "unset")


def test_native_compiler_env_keeps_windows_host_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    """A Windows image-less compiler needs its host variables to run at all.

    ``SystemRoot`` loads side-by-side assemblies and ``USERPROFILE`` /
    ``LOCALAPPDATA`` anchor ``Path.home()`` (a Windows host has no ``HOME``);
    the POSIX-only allow-list dropped all of them.  Windows lookup is
    case-insensitive, so either spelling of ``SystemRoot`` must pass, while
    a compiler-affecting variable (``INCLUDE``) stays dropped on any host.
    """
    from rebrew.compiler.toolchain import native_compiler_env

    source = {
        "PATH": r"C:\bin",
        "HOME": r"C:\Users\a",
        "USERPROFILE": r"C:\Users\a",
        "LOCALAPPDATA": r"C:\Users\a\AppData\Local",
        "SystemRoot": r"C:\Windows",
        "ComSpec": r"C:\Windows\system32\cmd.exe",
        "PATHEXT": ".EXE;.BAT",
        "INCLUDE": r"C:\inc",
        "SECRET": "x",
    }
    monkeypatch.setattr("rebrew.compiler.toolchain.os.name", "nt")
    env = native_compiler_env(source)
    for name in ("USERPROFILE", "LOCALAPPDATA", "SystemRoot", "ComSpec", "PATHEXT"):
        assert env.get(name) == source[name], name
    assert "INCLUDE" not in env
    assert "SECRET" not in env
    # The upper-case spelling of the same variable passes too.
    upper = native_compiler_env({"SYSTEMROOT": r"C:\Windows"})
    assert upper.get("SYSTEMROOT") == r"C:\Windows"
    # POSIX hosts keep the old behavior exactly.
    monkeypatch.setattr("rebrew.compiler.toolchain.os.name", "posix")
    assert "USERPROFILE" not in native_compiler_env(source)
    assert "SystemRoot" not in native_compiler_env(source)


def test_child_environment_keeps_windows_home_variables() -> None:
    """A supervised child on Windows keeps the variables ``Path.home()`` reads.

    The scrub keeps ``HOME``/``TMP``/``TEMP`` but dropped ``USERPROFILE`` /
    ``LOCALAPPDATA`` / ``SystemRoot``, so any op resolving its home or cache
    through ``Path.home()`` on a Windows worker read the child-process
    default instead of the worker's account.
    """
    from rebrew.ops.supervise import CHILD_ENVIRONMENT

    for name in ("USERPROFILE", "LOCALAPPDATA", "APPDATA", "SystemRoot", "SYSTEMROOT"):
        assert name in CHILD_ENVIRONMENT, name
    assert "REBREW_OPS_TOKEN" not in CHILD_ENVIRONMENT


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
            import fcntl

            # Entering the body without raising is not enough: a no-op
            # lock or a silent LOCK_EX upgrade both used to pass here.
            # A real LOCK_SH lets a second shared lock in and blocks EX.
            with file_handle_lock(handle, shared=True):
                peer = (tmp_path / "probe.lock").open("a+", encoding="utf-8")
                try:
                    fcntl.flock(peer.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                    with pytest.raises(BlockingIOError):
                        fcntl.flock(peer.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    fcntl.flock(peer.fileno(), fcntl.LOCK_UN)
                    peer.close()
        else:
            with (
                pytest.raises(OSError, match="shared locks are not supported"),
                file_handle_lock(handle, shared=True),
            ):
                pass
    finally:
        handle.close()


def test_try_file_handle_lock_without_fcntl_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``try_file_handle_lock`` reports contention, never raises, without fcntl.

    The unshare export detach calls it on hosts where a missing ``fcntl``
    (Windows) previously raised ``ImportError`` out of the tag swap. The
    platforms job runs this probe on every OS: on POSIX it takes and
    releases a real lock; with ``fcntl`` hidden it yields ``False``.
    """
    import rebrew.utils as utils
    from rebrew.utils import try_file_handle_lock

    handle = (tmp_path / "probe.lock").open("a+", encoding="utf-8")
    try:
        if os.name == "posix":
            with try_file_handle_lock(handle) as locked:
                assert locked is True
            with try_file_handle_lock(handle) as locked_again:
                assert locked_again is True
        monkeypatch.setattr(utils, "fcntl", None)
        with try_file_handle_lock(handle) as locked:
            assert locked is False
    finally:
        handle.close()


def test_without_answer_without_sigxcpu(monkeypatch: pytest.MonkeyPatch) -> None:
    import signal

    from rebrew.ops.supervise import Ceilings, _without_answer

    monkeypatch.delattr(signal, "SIGXCPU", raising=False)
    err = _without_answer("op", Ceilings(cpu_seconds=5, address_space_bytes=1024), -9)
    assert "killed by signal 9" in str(err)


def test_diec_env_uses_platform_library_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.toolchain_detect.diec import diec_env

    diec = tmp_path / "diec"
    diec.touch()
    (tmp_path / "lib").mkdir()
    monkeypatch.setenv("LD_LIBRARY_PATH", "/ld-old")
    monkeypatch.setenv("DYLD_LIBRARY_PATH", "/dyld-old")
    monkeypatch.setattr(sys, "platform", "linux")
    linux_env = diec_env(diec)
    assert linux_env["LD_LIBRARY_PATH"].startswith(str(tmp_path / "lib"))
    assert linux_env["LD_LIBRARY_PATH"].endswith("/ld-old")
    monkeypatch.setattr(sys, "platform", "darwin")
    darwin_env = diec_env(diec)
    assert darwin_env["DYLD_LIBRARY_PATH"].startswith(str(tmp_path / "lib"))
    assert darwin_env["DYLD_LIBRARY_PATH"].endswith("/dyld-old")
    assert darwin_env["LD_LIBRARY_PATH"] == "/ld-old"
    monkeypatch.setattr(sys, "platform", "win32")
    windows_env = diec_env(diec)
    assert windows_env["LD_LIBRARY_PATH"] == "/ld-old"
    assert windows_env["DYLD_LIBRARY_PATH"] == "/dyld-old"


def test_coordinated_publish_without_fchmod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows has no ``os.fchmod``: publish must still land mode and bytes.

    Simulated by deleting ``fchmod`` (the platforms job runs the real
    Windows branch too), pinning that the fallback chmods by path and
    that rollback's hard link needs no ``follow_symlinks=False``.
    """
    from rebrew.metadata.coordinated import CoordinatedStage

    monkeypatch.delattr(os, "fchmod", raising=False)
    target = tmp_path / "out.c"
    stage = CoordinatedStage([target])
    stage.publish(target, b"int x;", mode=0o644)
    assert target.read_bytes() == b"int x;"
    assert stage.is_unchanged_publication(target)
    stage.remove_publication(target)
    assert not target.exists()


def test_coordinated_publish_readonly_mode_on_windows_unlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 0444 publish must survive Windows DeleteFile refusing read-only inodes.

    The temp name and the published name share one inode, so chmodding the
    temp read-only before linking made its unlink raise PermissionError
    after publication on Windows (POSIX unlinks by directory permission).
    Simulated by deleting ``fchmod`` and refusing unlink of files without
    the owner-write bit; the platforms job runs the real branch too.
    """
    from rebrew.metadata.coordinated import CoordinatedStage

    real_unlink = os.unlink

    def _windows_unlink(path: object, *args: object, **kwargs: object) -> None:
        candidate = Path(str(path))
        if (
            not candidate.is_symlink()
            and candidate.is_file()
            and not candidate.stat().st_mode & 0o200
        ):
            raise PermissionError(13, "read-only file")
        real_unlink(path, *args, **kwargs)  # ty: ignore[invalid-argument-type]

    monkeypatch.delattr(os, "fchmod", raising=False)
    monkeypatch.setattr(os, "unlink", _windows_unlink)
    target = tmp_path / "rebrew-functions.toml"
    stage = CoordinatedStage([target])
    stage.publish(target, b"format = 3\n", mode=0o444)
    assert target.read_bytes() == b"format = 3\n"
    assert target.stat().st_mode & 0o777 == 0o444
    assert stage.is_unchanged_publication(target)
    assert not list(tmp_path.glob(".rebrew-publish-*"))
    stage.remove_publication(target)
    assert not target.exists()
    assert not list(tmp_path.glob(".rebrew-rollback-*"))


def test_fsync_path_skips_directory_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows cannot open a directory for sync: no warning per atomic write."""
    import logging
    from typing import override

    from rebrew.utils import fsync_path

    warnings: list[logging.LogRecord] = []

    class _Handler(logging.Handler):
        @override
        def emit(self, record: logging.LogRecord) -> None:
            warnings.append(record)

    monkeypatch.setattr("rebrew.utils.os.name", "nt")
    logger = logging.getLogger("rebrew.utils")
    handler = _Handler(level=logging.WARNING)
    logger.addHandler(handler)
    try:
        fsync_path(tmp_path)
    finally:
        logger.removeHandler(handler)
    assert warnings == []


def test_remove_temp_dir_clears_readonly_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scratch tree holding a read-only file must still be removable.

    Windows refuses DeleteFile on a read-only inode where POSIX deletes by
    directory permission, so a bare ``rmtree`` strands caches holding 0444
    blobs there. Simulated with a Windows-shaped ``rmtree`` that refuses
    read-only files unless the onexc handler makes the entry writable and
    retries, as the stdlib documents.
    """
    import shutil

    from rebrew.compiler.temp_dirs import remove_temp_dir

    real_rmtree = shutil.rmtree
    tree = tmp_path / "sandbox"
    tree.mkdir()
    blob = tree / "blob.bin"
    blob.write_bytes(b"x")
    blob.chmod(0o444)

    def _windows_rmtree(path: Path, *args: object, onexc: object = None, **kwargs: object) -> None:
        for entry in sorted(path.rglob("*"), reverse=True):
            if entry.is_file() and not entry.stat().st_mode & 0o200:
                assert callable(onexc), "rmtree called without a read-only retry handler"
                onexc(os.unlink, entry, PermissionError(13, "read-only"))
        real_rmtree(path)

    monkeypatch.setattr(shutil, "rmtree", _windows_rmtree)
    remove_temp_dir(tree, retries=1)
    assert not tree.exists()


def test_call_processes_without_proc_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """macOS/Windows have no ``/proc``: the sweep must read as nothing to stop.

    Non-command supervised ops reach ``_stop_call_processes`` after a
    child that held no command; an unguarded ``os.scandir("/proc")``
    crashed the worker (500) instead of answering.
    """
    from rebrew.ops.supervise import _call_processes, _stop_call_processes

    def _no_proc(path: object) -> None:
        raise FileNotFoundError(2, "No such file or directory", str(path))

    monkeypatch.setattr(os, "scandir", _no_proc)
    assert _call_processes(b"TMPDIR=/call") == []
    _stop_call_processes(Path("."))


def test_remove_call_dir_clears_readonly_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A call dir holding a staged 0444 document must still be removable.

    Windows refuses to unlink a read-only file, so the call-dir removal
    needs the same read-only retry handler ``remove_temp_dir`` uses.
    """
    import shutil

    from rebrew.ops.supervise import _remove_call_dir

    real_rmtree = shutil.rmtree
    call_dir = tmp_path / "call"
    call_dir.mkdir()
    blob = call_dir / "rebrew-functions.toml"
    blob.write_bytes(b"x")
    blob.chmod(0o444)

    def _windows_rmtree(path: Path, *args: object, onexc: object = None, **kwargs: object) -> None:
        for entry in sorted(path.rglob("*"), reverse=True):
            if entry.is_file() and not entry.stat().st_mode & 0o200:
                assert callable(onexc), "rmtree called without a read-only retry handler"
                onexc(os.unlink, entry, PermissionError(13, "read-only"))
        real_rmtree(path)

    monkeypatch.setattr(shutil, "rmtree", _windows_rmtree)
    _remove_call_dir(call_dir)
    assert not call_dir.exists()


@pytest.mark.parametrize("replace_fails", [False, True])
def test_sqlite_restore_with_windows_file_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_fails: bool
) -> None:
    """Exercise Windows flush and replace rules on every CI platform."""
    from rebrew.metadata.sqlite import (
        DATABASE_FILENAME,
        METADATA_BACKUP_FILENAME,
        backup_metadata_database,
        restore_metadata_database,
    )
    from rebrew.metadata.storage import metadata_store

    location = tmp_path / DATABASE_FILENAME
    real_open = os.open
    real_replace = os.replace

    def _windows_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        candidate = Path(os.fsdecode(path))
        if candidate == tmp_path and flags == os.O_RDONLY:
            raise PermissionError("cannot open directory")
        if candidate.name == METADATA_BACKUP_FILENAME or (
            candidate.name.startswith(f"{DATABASE_FILENAME}.") and candidate.suffix == ".tmp"
        ):
            assert flags & os.O_RDWR
        return real_open(path, flags, *args, **kwargs)

    def _windows_replace(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst) == location:
            if not location.stat().st_mode & 0o200:
                raise PermissionError("read-only destination")
            if replace_fails:
                raise PermissionError("destination still blocked")
        real_replace(src, dst, **kwargs)

    (tmp_path / "rebrew-project.toml").write_text("format=3\n", encoding="utf-8")
    store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
    store.write({"format": 2}, "test")
    with monkeypatch.context() as patches:
        patches.setattr(os, "open", _windows_open)
        backup = backup_metadata_database(tmp_path, tmp_path.parent / (tmp_path.name + "-off-tree"))
        store.write({"format": 3}, "changed")
        original = location.read_bytes()
        patches.setattr(os, "replace", _windows_replace)
        if replace_fails:
            with pytest.raises(PermissionError, match="destination still blocked"):
                restore_metadata_database(backup, tmp_path)
            assert location.read_bytes() == original
        else:
            assert restore_metadata_database(backup, tmp_path) == location
            assert store.read("test") == {"format": 2}
    assert not location.stat().st_mode & 0o200
    assert not list(tmp_path.glob(f"{DATABASE_FILENAME}.*.tmp"))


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
            # A server that exits before printing its port must fail fast:
            # poll before blocking so its final lines are drained and named
            # instead of waiting out WAIT_SECONDS for a line that never comes.
            if server.poll() is not None:
                raise AssertionError(f"serve exited {server.returncode}: {_drain(lines, seen)}")
            try:
                line = lines.get(timeout=WAIT_SECONDS)
            except queue.Empty:
                raise AssertionError(f"serve said nothing of a port: {seen}") from None
            seen.append(line)
            found = re.search(r"serving rebrew ops on http://127\.0\.0\.1:(\d+)", line)
            if found:
                port = int(found[1])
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


def test_shell_quote_matches_host_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    """A pasted hint must quote for cmd/PowerShell on Windows, not POSIX sh.

    ``shlex.quote`` single-quotes a spaced Windows path; cmd treats single
    quotes as literal characters, so the hint splits at the space.
    """
    from rebrew.utils import shell_quote

    monkeypatch.setattr("rebrew.utils.os.name", "nt")
    assert shell_quote(r"C:\Users\Alice Smith\game.exe") == r'"C:\Users\Alice Smith\game.exe"'
    assert shell_quote(r"C:\Users\Alice\game.exe") == r"C:\Users\Alice\game.exe"
    # MS C runtime quoting: an embedded quote is escaped (a bare wrap parses
    # as two words) and a trailing backslash doubles so it cannot escape
    # the closing quote; an empty value must not vanish.
    assert shell_quote('a"b') == r"a\"b"
    assert shell_quote("C:\\dir with space\\") == r'"C:\dir with space\\"'
    assert shell_quote("") == '""'
    # cmd splits a bare pasted argument on & | < > ^ even with no spaces
    # (``list2cmdline`` is argv quoting, not cmd quoting), so a hint naming
    # ``a&b`` would run ``b`` as a second command; force-quote those.
    assert shell_quote("a&b") == '"a&b"'
    assert shell_quote("a|b") == '"a|b"'
    assert shell_quote("a^b") == '"a^b"'
    assert shell_quote("x|y\\") == r'"x|y\\"'
    monkeypatch.setattr("rebrew.utils.os.name", "posix")
    assert shell_quote("a b") == "'a b'"
    assert shell_quote("plain") == "plain"


def test_shell_join_matches_host_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    """A multi-word pasted hint (init wizard reruns, coverage history) must
    quote per argv word for the host shell, not POSIX ``shlex.join``.

    On Windows ``shlex.join`` single-quotes a spaced value; cmd splits the
    pasted line at the space.  ``shell_join`` double-quotes instead.
    """
    from rebrew.utils import shell_join

    monkeypatch.setattr("rebrew.utils.os.name", "nt")
    assert shell_join(["rebrew", "init", "--target", "my game"]) == (
        'rebrew init --target "my game"'
    )
    assert shell_join(["rebrew", "intake", "original/my game.exe"]) == (
        'rebrew intake "original/my game.exe"'
    )
    assert shell_join(["rebrew", "init", "--binary", 'a"b']) == r"rebrew init --binary a\"b"
    monkeypatch.setattr("rebrew.utils.os.name", "posix")
    assert shell_join(["rebrew", "init", "--target", "my game"]) == (
        "rebrew init --target 'my game'"
    )


def test_kill_process_group_windows_kills_the_tree(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Windows, ``Popen.kill`` reaches only the direct child.

    ``kill_process_group`` must ask ``taskkill /T`` to walk the tree first
    (grandchildren of a timed-out driver otherwise outlive it, the failure
    the POSIX group kill prevents), and only then fall back to ``kill()``.
    """
    import rebrew.utils as utils

    calls: list[list[str]] = []
    killed: list[bool] = []

    class FakeProc:
        pid = 4242

        def kill(self) -> None:
            killed.append(True)

    def fake_run(argv: list[str], **kwargs: Any) -> None:
        calls.append(argv)
        assert kwargs["stdin"] is utils.subprocess.DEVNULL
        assert kwargs["timeout"] == 10

    monkeypatch.setattr(utils.os, "name", "nt")
    monkeypatch.setattr(utils.subprocess, "run", fake_run)
    utils.kill_process_group(FakeProc())  # ty: ignore[invalid-argument-type]
    assert calls == [["taskkill", "/PID", "4242", "/T", "/F"]]
    assert killed == [True]


def test_run_process_group_windows_uses_new_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Windows child must lead its own process group.

    Without ``CREATE_NEW_PROCESS_GROUP`` the ``taskkill /T`` teardown has
    no group to mirror and a caller's other creation flags would be lost
    if the flag replaced them instead of merging.
    """
    import rebrew.utils as utils

    seen: dict[str, Any] = {}

    class FakePopen:
        def __init__(self, argv: list[str], **kwargs: Any) -> None:
            seen.update(kwargs)
            seen["argv"] = argv
            self.args = argv
            self.returncode = 0
            self.pid = 4242

        def communicate(
            self, stdin_data: Any = None, timeout: float | None = None
        ) -> tuple[Any, Any]:
            return (None, None)

    monkeypatch.setattr(utils.os, "name", "nt")
    monkeypatch.setattr(utils.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(utils.subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    utils.run_process_group(["tool"], timeout=5, creationflags=0x8)
    assert seen["creationflags"] == 0x208


def test_source_selection_read_preserves_crlf(tmp_path: Path) -> None:
    """The selection scan reads source without collapsing CRLF to LF.

    A default universal-newline read drops the CR bytes, so a later
    write-back of that source silently changes its line endings.
    """
    from rebrew.source.selection import _read

    source = tmp_path / "game.c"
    source.write_bytes(b"int a;\r\nint b;\r\n")
    assert _read(source) == "int a;\r\nint b;\r\n"


def test_windows_link_check_accepts_file_without_posix_exec_bit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Windows, os.access X_OK is always False for a plain file.

    reviewed_link_check must gate on existence alone there, or every
    --link-check script is refused on the claimed Windows host.
    """
    from rebrew.source.rewrite_gate import reviewed_link_check

    script = tmp_path / "check.cmd"
    script.write_text("@exit /b 0\r\n")
    monkeypatch.setattr("rebrew.source.rewrite_gate.os.name", "nt")
    monkeypatch.setattr("rebrew.source.rewrite_gate.os.access", lambda *args: False)
    resolved, digest = reviewed_link_check(tmp_path, script, True) or (None, None)
    assert resolved == script.resolve()
    assert digest


def test_windows_ghidra_cli_fallback_accepts_extensionless_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """tools/ghidra-cli must resolve on Windows despite no execute bit.

    The vendored fallback is the only resolution when the binary is not on
    PATH; X_OK there is always False, so the fallback never fired.
    """
    from types import SimpleNamespace

    from rebrew.ghidra.cli_backend import resolve_ghidra_cli

    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "ghidra-cli").write_text("stub")
    monkeypatch.setattr("rebrew.ghidra.cli_backend.shutil.which", lambda name: None)
    monkeypatch.setattr("rebrew.ghidra.cli_backend.os.name", "nt")
    monkeypatch.setattr("rebrew.ghidra.cli_backend.os.access", lambda *args: False)
    assert resolve_ghidra_cli(SimpleNamespace(root=tmp_path)) == str(tools / "ghidra-cli")


def test_publish_without_hardlinks_falls_back_to_exclusive_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A hardlink-less filesystem (FAT/exFAT) must not crash first-create publishes.

    os.link answers PermissionError there; the stub backup and the
    library placeholder must still land exactly once and never clobber a
    name a peer published first.
    """
    from rebrew.library.identify import prepare_library_header
    from rebrew.matching.batch import _publish_stub_backup

    def _no_link(*_args: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(os, "link", _no_link)
    source = tmp_path / "stub.c"
    source.write_text("int x;")
    backup = tmp_path / "stub.c.bak"
    _publish_stub_backup(source, backup)
    assert backup.read_text(encoding="utf-8") == "int x;"
    source.write_text("changed")
    _publish_stub_backup(source, backup)
    assert backup.read_text(encoding="utf-8") == "int x;"

    header = tmp_path / "library_foo.h"
    prepare_library_header(header)
    header.write_text("authored", encoding="utf-8")
    prepare_library_header(header)
    assert header.read_text(encoding="utf-8") == "authored"


def test_coordinated_publish_without_hardlinks_lands_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Coordinated publish must land once on a hardlink-less filesystem."""
    from rebrew.metadata.coordinated import CoordinatedStage

    def _no_link(*_args: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(os, "link", _no_link)
    target = tmp_path / "source.c"
    stage = CoordinatedStage([target])
    stage.publish(target, b"published")
    assert target.read_bytes() == b"published"
    # A second publish of the same output stays exclusive.
    with pytest.raises(ValueError):
        stage.publish(target, b"again")


def test_project_exchange_without_main_program_renameat2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A main program with no renameat2 still publishes via the rename fallback."""
    from rebrew.ops.handlers_analysis import _exchange_project_directories

    def _no_main_program(*_args: object, **_kwargs: object) -> None:
        raise OSError("no main program handle")

    import ctypes

    monkeypatch.setattr(ctypes, "CDLL", _no_main_program)
    staged = tmp_path / "staged"
    project = tmp_path / "project"
    staged.mkdir()
    project.mkdir()
    (staged / "new.txt").write_text("new", encoding="utf-8")
    (project / "old.txt").write_text("old", encoding="utf-8")
    _exchange_project_directories(staged, project)
    assert (project / "new.txt").read_text(encoding="utf-8") == "new"
    assert (tmp_path / "project.replaced-old" / "old.txt").read_text(encoding="utf-8") == "old"


def test_library_overrides_path_matches_either_separator() -> None:
    """The pgsql fingerprint scan must see ``rebrew-libraries.toml`` on Windows.

    ``paths_set`` holds ``os.fspath`` spellings (backslashes on Windows), so
    the old ``endswith("/rebrew-libraries.toml")`` test missed every absolute
    Windows path and dropped the overrides file from the remote fingerprint.
    Both separator spellings must match; a longer name must not.
    """
    from rebrew.coverage.project import _is_library_overrides_path

    assert _is_library_overrides_path(r"C:\proj\rebrew-libraries.toml")
    assert _is_library_overrides_path("/proj/rebrew-libraries.toml")
    assert _is_library_overrides_path(r"proj\rebrew-libraries.toml")
    assert _is_library_overrides_path("rebrew-libraries.toml")
    assert not _is_library_overrides_path("/proj/not-rebrew-libraries.toml")
    assert not _is_library_overrides_path("/proj/rebrew-libraries.toml.bak")
    assert not _is_library_overrides_path("")


def test_restore_sidecar_unlink_clears_readonly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read-only stale journal must not strand a Windows restore.

    ``Path.unlink`` on a 0444 sidecar succeeds on POSIX (directory
    permission) but Windows DeleteFile refuses it; restore now goes through
    ``unlink_readonly``, which clears the owner-write bit and retries.
    Simulated by refusing unlink of files without the owner-write bit.
    """
    from rebrew.utils import unlink_readonly

    real_unlink = os.unlink

    def _windows_unlink(path: object, *args: object, **kwargs: object) -> None:
        candidate = Path(str(path))
        if (
            not candidate.is_symlink()
            and candidate.is_file()
            and not candidate.stat().st_mode & 0o200
        ):
            raise PermissionError(13, "read-only file")
        real_unlink(path, *args, **kwargs)  # ty: ignore[invalid-argument-type]

    sidecar = tmp_path / "rebrew.db-journal"
    sidecar.write_bytes(b"journal")
    sidecar.chmod(0o444)
    monkeypatch.setattr(os, "unlink", _windows_unlink)
    # Direct unlink refuses, as on Windows.
    with pytest.raises(PermissionError):
        sidecar.unlink()
    # The helper restore uses clears the bit first.  Its retry calls
    # Path.unlink again, still patched, but now writable so it passes.
    unlink_readonly(sidecar, missing_ok=True)
    assert not sidecar.exists()


def test_metadata_names_fold_under_case_insensitive_parser(tmp_path: Path) -> None:
    """``SRC``/``REBREW-FUNCTIONS.TOML`` name the same tree/store on Windows, a distinct one on POSIX.

    The fold is the path parser's own ``normcase``: a Windows-flavoured path
    folds, a POSIX path keeps ``SRC`` and ``src`` distinct.  ``resolve_metadata_dir``
    climbs from ``src`` only under that rule, so a POSIX ``SRC`` tree is never
    adopted as the source dir, and ``metadata_format`` selects the functions
    schema only for the spelling its filesystem treats as that file.
    """
    from pathlib import PurePosixPath, PureWindowsPath

    from rebrew.metadata.document import (
        _is_functions_store,
        _is_src_dir,
        resolve_metadata_dir,
    )

    win_src = PureWindowsPath(r"C:\proj\SRC")
    assert _is_src_dir(win_src)
    assert not _is_src_dir(PurePosixPath("/proj/SRC"))
    assert _is_src_dir(PurePosixPath("/proj/src"))
    win_store = PureWindowsPath(r"C:\proj\REBREW-FUNCTIONS.TOML")
    assert _is_functions_store(win_store)
    assert not _is_functions_store(PurePosixPath("/proj/REBREW-FUNCTIONS.TOML"))

    # POSIX spelling still climbs from the real ``src``.
    (tmp_path / "src").mkdir()
    (tmp_path / "rebrew-functions.toml").write_text("format = 3\n", encoding="utf-8")
    assert resolve_metadata_dir(tmp_path / "src") == tmp_path


def test_kvm_probe_requires_character_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A regular file at ``/dev/kvm`` is not KVM: no ``--device`` reaches docker.

    The stated probe is a readable character device; ``exists()`` alone passed
    any file (and, on Windows, a stray ``\\dev\\kvm`` entry), which made docker
    fail the dosemu2 compile instead of omitting the device.
    """
    import stat as _stat

    from rebrew.compiler import toolchain as toolchain_module

    kvm_file = tmp_path / "kvm"
    kvm_file.write_bytes(b"not a device")
    regular_stat = kvm_file.stat()
    monkeypatch.setattr(toolchain_module.Path, "stat", lambda self: regular_stat)
    monkeypatch.setattr(toolchain_module.os, "access", lambda path, mode: True)
    args = toolchain_module.docker_hardening_args(kvm=True)
    assert "--device" not in args
    # A character device passes when readable.
    monkeypatch.setattr(
        toolchain_module.Path,
        "stat",
        lambda self: type("S", (), {"st_mode": _stat.S_IFCHR | 0o600})(),
    )
    args = toolchain_module.docker_hardening_args(kvm=True)
    assert "--device" in args and args[args.index("--device") + 1] == "/dev/kvm"
