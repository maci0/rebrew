"""Tests for rebrew.compiler.dosbox — sandbox lifecycle guarantees.

The auto-created DOSBox sandboxes (msvc-1.52/borland-3.1/delphi-1.0 compile staging)
each hold a compiler tree + staged source; they must be removed at process
exit instead of accumulating one directory per compile under
~/.cache/rebrew/tmp.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from rebrew.compiler.dosbox import make_sandbox_dir

_SRC = Path(__file__).resolve().parents[1] / "src"


class TestSandboxLifecycle:
    def test_sandbox_registered_for_exit_removal(self, monkeypatch) -> None:
        """make_sandbox_dir tracks the dir and registers one atexit sweep."""
        import rebrew.compiler.dosbox as dosbox

        registered: list[tuple] = []
        monkeypatch.setattr(
            "rebrew.compiler.dosbox.atexit.register", lambda fn, *a: registered.append((fn, a))
        )
        # Fresh process state for the once-guard (module may already be armed).
        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", False)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        sandbox = make_sandbox_dir("rebrew-test-sandbox-")
        second = make_sandbox_dir("rebrew-test-sandbox2-")
        assert sandbox.is_dir() and second.is_dir()
        assert len(registered) == 1, "one atexit hook for every sandbox"
        assert [sandbox, second] == dosbox._SANDBOXES
        fn, args = registered[0]
        fn(*args)
        assert not sandbox.exists(), "sandbox must be removed by the exit hook"
        assert not second.exists()
        assert dosbox._SANDBOXES == []
        assert dosbox._SANDBOX_BY_PREFIX == {}

    def test_same_prefix_reuses_sandbox(self, monkeypatch) -> None:
        """Repeated default compiles must not accumulate one dir per call."""
        import rebrew.compiler.dosbox as dosbox

        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", True)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        first = make_sandbox_dir("rebrew-test-reuse-")
        second = make_sandbox_dir("rebrew-test-reuse-")
        assert first == second
        assert [first] == dosbox._SANDBOXES
        from rebrew.compiler.dosbox import release_sandbox

        release_sandbox(first)
        assert not first.exists()
        assert dosbox._SANDBOXES == []
        assert dosbox._SANDBOX_BY_PREFIX == {}

    def test_busy_release_keeps_the_sandbox_tracked(self, monkeypatch, tmp_path: Path) -> None:
        """A failed delete must not forget the directory atexit still has to remove."""
        import rebrew.compiler.dosbox as dosbox
        from rebrew.compiler.dosbox import release_sandbox

        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", True)
        sandbox = tmp_path / "busy"
        sandbox.mkdir()
        monkeypatch.setattr(dosbox, "_SANDBOXES", [sandbox])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {"k": sandbox})
        monkeypatch.setattr(dosbox.shutil, "rmtree", lambda path, ignore_errors=True: None)

        release_sandbox(sandbox)
        assert sandbox.is_dir()
        assert [sandbox] == dosbox._SANDBOXES
        assert {"k": sandbox} == dosbox._SANDBOX_BY_PREFIX

    def test_concurrent_same_prefix_isolates_per_thread(self, monkeypatch) -> None:
        """Parallel 16-bit compiles must not share one staged tree.

        Reusing a single sandbox across threads raced on ``.OBJ``/``.EXE``
        names and mixed compile outputs.  Each worker gets its own dir;
        same-thread sequential reuse is covered separately.
        """
        import threading
        import time

        import rebrew.compiler.dosbox as dosbox

        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", True)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        results: list[Path] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(16)
        hold = threading.Event()
        lock = threading.Lock()

        def _worker() -> None:
            try:
                barrier.wait(timeout=30)
                path = make_sandbox_dir("rebrew-test-concurrent-")
                with lock:
                    results.append(path)
                # Stay alive until the main thread finishes asserting; otherwise
                # a fast worker's death would let a slow peer reap its sandbox.
                hold.wait(timeout=30)
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(16)]
        for t in threads:
            t.start()
        # Wait until every worker has published a path (still alive via hold).
        deadline = time.monotonic() + 60
        while len(results) < 16 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert errors == []
        assert len(results) == 16
        assert len(set(results)) == 16
        assert set(results) == set(dosbox._SANDBOXES)
        hold.set()
        from thread_util import join_all

        join_all(threads, timeout=60)
        from rebrew.compiler.dosbox import release_sandbox

        for path in results:
            release_sandbox(path)
        assert dosbox._SANDBOXES == []
        assert dosbox._SANDBOX_BY_PREFIX == {}

    def test_dead_thread_sandboxes_are_reaped(self, monkeypatch) -> None:
        """Retired pool workers must not leave sandboxes until process exit.

        ``verify --watch`` builds a fresh ThreadPoolExecutor each pass; without
        reaping, each retired thread id kept a full compiler staging dir.
        """
        import threading

        import rebrew.compiler.dosbox as dosbox

        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", True)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        orphan: list[Path] = []

        def _worker() -> None:
            orphan.append(make_sandbox_dir("rebrew-test-reap-"))

        t = threading.Thread(target=_worker)
        t.start()
        t.join(timeout=30)
        assert not t.is_alive(), "worker thread did not finish within 30s"
        assert orphan and orphan[0].is_dir()
        assert orphan == dosbox._SANDBOXES
        mine = make_sandbox_dir("rebrew-test-reap-")
        assert not orphan[0].exists()
        assert [mine] == dosbox._SANDBOXES
        assert mine.is_dir()
        from rebrew.compiler.dosbox import release_sandbox

        release_sandbox(mine)
        assert dosbox._SANDBOXES == []
        assert dosbox._SANDBOX_BY_PREFIX == {}

    def test_dead_thread_token_without_a_sandbox_is_swept(self, monkeypatch) -> None:
        """A worker that minted a token but published no sandbox is reaped too.

        ``writable_temp_dir`` raising leaves the token and its ``Thread``
        object in the owner map with no sandbox to key the reaper off, so
        without the owner sweep they accumulate one per retired worker.
        """
        import threading

        import rebrew.compiler.dosbox as dosbox

        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", True)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        monkeypatch.setattr(dosbox, "_SANDBOX_OWNER", {})
        tokens: list[int] = []

        def _mint_only() -> None:
            # The token is registered before writable_temp_dir is asked for a
            # dir, so a worker that dies between the two leaves this entry.
            tokens.append(dosbox._sandbox_token())

        worker = threading.Thread(target=_mint_only)
        worker.start()
        worker.join(timeout=30)
        assert not worker.is_alive(), "worker thread did not finish within 30s"
        assert tokens and tokens[0] in dosbox._SANDBOX_OWNER

        live = make_sandbox_dir("rebrew-test-token-sweep-")
        assert tokens[0] not in dosbox._SANDBOX_OWNER
        from rebrew.compiler.dosbox import release_sandbox

        release_sandbox(live)
        assert dosbox._SANDBOXES == []

    def test_a_new_thread_never_inherits_a_dead_one_sandbox(self, monkeypatch) -> None:
        """The per-thread key is a minted token, not ``threading.get_ident()``.

        CPython hands a dead thread's ident to the next thread that starts, so
        an ident-keyed sandbox let a fresh worker inherit a retired worker's
        staged ``.OBJ``/``.EXE`` tree — the cross-run output mixing the
        per-thread key exists to prevent.
        """
        import threading

        import rebrew.compiler.dosbox as dosbox

        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", True)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        seen: list[tuple[int, Path]] = []

        def _worker() -> None:
            seen.append((dosbox._sandbox_token(), make_sandbox_dir("rebrew-test-token-")))

        for _ in range(2):
            t = threading.Thread(target=_worker)
            t.start()
            t.join(timeout=30)
            assert not t.is_alive(), "worker thread did not finish within 30s"
        assert len(seen) == 2, seen
        assert seen[0][0] != seen[1][0], "a token was reused across threads"
        assert seen[0][1] != seen[1][1], "a new thread reused a dead thread's sandbox"
        from rebrew.compiler.dosbox import release_sandbox

        for _token, path in seen:
            release_sandbox(path)
        assert dosbox._SANDBOXES == []

    def test_sandbox_gone_after_process_exit(self) -> None:
        """End-to-end: a child process creating a default sandbox leaves no
        directory behind once it exits."""
        code = (
            "from rebrew.compiler.dosbox import make_sandbox_dir\n"
            "print(make_sandbox_dir('rebrew-test-exit-'))\n"
        )
        env = {**os.environ, "PYTHONPATH": str(_SRC)}
        r = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            env=env,
            check=True,
        )
        sandbox = Path(r.stdout.strip())
        assert not sandbox.exists()

    def test_cleanup_rearms_atexit_hook(self, monkeypatch) -> None:
        """A direct _cleanup_sandboxes call must not strand later sandboxes.

        The once-guard stayed set after a manual cleanup, so the next
        sandbox registered no exit hook and survived process exit.
        """
        import rebrew.compiler.dosbox as dosbox

        registered: list = []
        monkeypatch.setattr(
            "rebrew.compiler.dosbox.atexit.register", lambda fn, *a: registered.append(fn)
        )
        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", False)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        first = make_sandbox_dir("rebrew-test-rearm-")
        dosbox._cleanup_sandboxes()
        assert not first.exists()
        second = make_sandbox_dir("rebrew-test-rearm2-")
        assert len(registered) == 2
        dosbox._cleanup_sandboxes()
        assert not second.exists()

    def test_failed_atexit_registration_removes_sandbox(
        self, monkeypatch
    ) -> None:
        """Registration failure must delete the dir, not strand it untracked.

        Publishing happened before ``atexit.register``; a raise there
        (interpreter shutting down) left the sandbox in both registries
        with no reaper, leaking the directory for the process lifetime.
        """
        import pytest

        import rebrew.compiler.dosbox as dosbox

        def _broken_register(*_a: object, **_k: object) -> None:
            raise RuntimeError("shutting down")

        monkeypatch.setattr("rebrew.compiler.dosbox.atexit.register", _broken_register)
        monkeypatch.setattr(dosbox, "_SANDBOX_ATEXIT_REGISTERED", False)
        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        monkeypatch.setattr(dosbox, "_SANDBOX_OWNER", {})
        with pytest.raises(RuntimeError, match="shutting down"):
            make_sandbox_dir("rebrew-test-noregister-")
        assert dosbox._SANDBOXES == []
        assert dosbox._SANDBOX_BY_PREFIX == {}
        assert dosbox._SANDBOX_ATEXIT_REGISTERED is False

    def test_untrack_sandbox_drops_registries_without_deleting(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        """Out-of-band deletes untrack, so swept paths do not linger to exit."""
        import rebrew.compiler.dosbox as dosbox
        from rebrew.compiler.dosbox import untrack_sandbox

        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        target = tmp_path / "delphi16-swept"
        target.mkdir()
        dosbox._SANDBOXES.append(target)
        dosbox._SANDBOX_BY_PREFIX[("delphi16-", 7)] = target
        untrack_sandbox(target)
        assert target.exists()
        assert dosbox._SANDBOXES == []
        assert dosbox._SANDBOX_BY_PREFIX == {}
        assert target.resolve() not in dosbox.tracked_sandbox_paths()

    def test_remove_sandbox_tree_warns_when_busy(
        self, monkeypatch, tmp_path: Path, caplog
    ) -> None:
        """A failed rmtree warns instead of silently stranding the sandbox."""
        import logging
        import shutil

        from rebrew.compiler.dosbox import remove_sandbox_tree

        target = tmp_path / "delphi16-busy"
        target.mkdir()
        (target / "f").write_text("x", encoding="utf-8")

        def busy_rmtree(path: Path, *args: object, **kwargs: object) -> None:
            raise PermissionError("device busy")

        monkeypatch.setattr(shutil, "rmtree", busy_rmtree)
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.dosbox"):
            remove_sandbox_tree(target)
        assert "could not remove DOSBox sandbox" in caplog.text
        assert "device busy" in caplog.text
        assert target.exists()
