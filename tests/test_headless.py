"""Tests for rebrew.compiler.headless: persistent Xvfb management for headless wine."""

import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

import pytest

from rebrew.compiler.headless import (
    _display_alive,
    _pick_free_display,
    _server_display,
    ensure_xvfb,
)
from rebrew.config import ConfigError


@pytest.fixture(autouse=True)
def _isolate_owned_xvfb() -> Any:
    """Give every test its own Xvfb ownership set, and leave the process as
    it was found.

    The module keeps the servers this process spawned so a dead one is
    reaped and a live one is shut down at exit; a test that spawns a fake
    must not leave it in that set for the next test to inherit. Adopting a
    server also writes two process-wide env vars and a cookie file, so those
    are drained too: monkeypatch never saw them, and a leaked
    REBREW_XVFB_DISPLAY would make a later test's check_env_display read
    another test's display.
    """
    from rebrew.compiler import headless

    saved = headless._owned_xvfb
    saved_flag = headless._xvfb_atexit_registered
    env_keys = ("XAUTHORITY", headless.XVFB_DISPLAY_ENV)
    saved_env = {key: os.environ.get(key) for key in env_keys}
    headless._owned_xvfb = []
    headless._xvfb_atexit_registered = False
    try:
        yield
    finally:
        headless._release_owned_xvfb()
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        headless._owned_xvfb = saved
        headless._xvfb_atexit_registered = saved_flag


class TestDisplayAlive:
    def test_socket_present(self, monkeypatch) -> None:
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", Path("/nonexistent"))
        assert not _display_alive(":99")
        assert not _display_alive("99")

    def test_default_socket_dir_is_tempdir_based(self) -> None:
        """Unpatched, the probe follows the live TMPDIR on every platform.

        The default must be ``gettempdir()/.X11-unix`` (``/tmp/.X11-unix``
        on POSIX, a ``%TEMP%``-based path on Windows), never a frozen
        POSIX literal: a sentinel compare against ``/tmp/...`` would
        never match on Windows and pin the probe to the wrong dir.
        """
        from rebrew.compiler import headless

        assert headless._XVFB_SOCKET_DIR == headless._XVFB_DEFAULT_SOCKET_DIR
        assert headless._xvfb_socket_dir() == Path(tempfile.gettempdir()) / ".X11-unix"

    def test_display_without_colon(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler import headless

        (tmp_path / "X77").touch()
        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        assert _display_alive(":77")
        assert _display_alive("77")

    def test_screen_suffix_probes_the_server_socket(self, tmp_path: Path, monkeypatch) -> None:
        """:99.0 names the :99 server, so the socket probe is X99, not X99.0."""
        from rebrew.compiler import headless

        (tmp_path / "X99").touch()
        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        assert _display_alive(":99.0")


class TestServerDisplay:
    def test_drops_the_screen_suffix(self) -> None:
        assert _server_display(":99.0") == ":99"
        assert _server_display(":99") == ":99"

    def test_env_display_with_screen_is_adopted(self, monkeypatch) -> None:
        """A :N.S pin names the same server the /proc scan keys as :N."""
        from rebrew.compiler import headless

        adopted: list[str] = []

        monkeypatch.setenv(headless.XVFB_DISPLAY_ENV, ":99.0")
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":99": 4242})
        monkeypatch.setattr(headless, "_display_alive", lambda d: True)
        monkeypatch.setattr(headless, "_adopt", lambda d, pid: adopted.append(d) or True)
        monkeypatch.setattr(headless.shutil, "which", lambda name: None)

        assert ensure_xvfb() == ":99.0"
        assert adopted == [":99.0"]


class TestProcDisplayParse:
    def test_display_is_the_first_argv_token(self) -> None:
        from rebrew.compiler import headless

        m = headless._XVFB_PROC_RE.search("/usr/bin/Xvfb :99 -screen 0 1280x1024x24")
        assert m is not None
        assert m.group(1) == ":99"

    def test_later_colon_digits_do_not_win(self) -> None:
        """A trailing arg carrying :N must not re-key the display."""
        from rebrew.compiler import headless

        m = headless._XVFB_PROC_RE.search("/usr/bin/Xvfb :99 -auth /tmp/cookie-42")
        assert m is not None
        assert m.group(1) == ":99"

    def test_no_display_argument(self) -> None:
        from rebrew.compiler import headless

        assert headless._XVFB_PROC_RE.search("/usr/bin/Xvfb") is None


class TestPickFreeDisplay:
    def test_lowest_free(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler import headless

        (tmp_path / "X90").touch()
        (tmp_path / "X91").touch()
        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        assert _pick_free_display() == ":92"

    def test_ignores_existing_x0(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        assert _pick_free_display() == ":90"

    def test_returns_none_when_the_range_is_full(self, tmp_path: Path, monkeypatch) -> None:
        """An exhausted range is not a licence to guess a colliding display."""
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        monkeypatch.setattr(headless, "_XVFB_DISPLAY_RANGE", range(90, 92))
        (tmp_path / "X90").touch()
        (tmp_path / "X91").touch()
        assert _pick_free_display() is None


class TestEnsureXvfb:
    def test_reuses_env_display_when_alive(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler import headless

        # A stale REBREW_XVFB_DISPLAY (socket present, no live Xvfb process)
        # must NOT be reused; only a process-backed display qualifies.
        monkeypatch.setattr(headless, "_display_alive", lambda d: d == ":99")
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":99": 1234})
        monkeypatch.setattr(headless, "_server_cookie", lambda pid: tmp_path / "cookie")
        monkeypatch.setenv("REBREW_XVFB_DISPLAY", ":99")
        assert ensure_xvfb() == ":99"
        assert os.environ["XAUTHORITY"] == str(tmp_path / "cookie")

    def test_ignores_unauthenticated_live_xvfb(self, tmp_path: Path, monkeypatch) -> None:
        """A live Xvfb with no readable cookie file is never adopted.

        Its socket is world-reachable, so reusing it hands the compile to a
        server another local user can read and inject into; rebrew starts
        its own server instead.
        """
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.setenv("DISPLAY", "")
        monkeypatch.delenv("XAUTHORITY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":99": 1})
        monkeypatch.setattr(headless, "_server_cookie", lambda pid: None)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )
        monkeypatch.setattr(headless, "_wait_for_socket", lambda d, timeout=3.0, proc=None: True)

        class _FakeProc:
            def terminate(self) -> None:
                pass

            def poll(self) -> None:
                return None

            def wait(self, timeout: float | None = None) -> int:
                return 0

        monkeypatch.setattr(headless.subprocess, "Popen", lambda *a, **k: _FakeProc())
        result = ensure_xvfb()
        assert result is not None and result != ":99"
        assert Path(os.environ["XAUTHORITY"]).is_file()

    def test_env_display_that_is_not_local_raises(self, monkeypatch) -> None:
        """A display rebrew can never adopt is refused, not silently swapped."""

        monkeypatch.setenv("REBREW_XVFB_DISPLAY", "buildhost:0")
        monkeypatch.setenv("DISPLAY", "")
        with pytest.raises(ConfigError, match="is not a local X display"):
            ensure_xvfb()

    def test_env_display_stale_process_ignored(self, monkeypatch) -> None:
        """Socket exists but no Xvfb process owns it → not reused."""
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_display_alive", lambda d: True)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setenv("REBREW_XVFB_DISPLAY", ":99")
        monkeypatch.setenv("DISPLAY", "")
        # No live displays, so ensure_xvfb would spawn; with no Xvfb binary
        # available it must return None rather than the stale ":99".
        monkeypatch.setattr(headless.shutil, "which", lambda name: None)
        assert ensure_xvfb() is None

    def test_env_display_without_a_cookie_is_not_reused(self, monkeypatch) -> None:
        """A pinned display whose live Xvfb has no readable cookie is
        not adopted.

        The other no-cookie test clears REBREW_XVFB_DISPLAY first, so it
        reaches the orphan scan instead of the pinned-display branch. Liveness
        alone is not enough: dropping the ``_adopt`` call would hand every
        compile to a world-reachable server.
        """
        from rebrew.compiler import headless

        monkeypatch.setenv("REBREW_XVFB_DISPLAY", ":99")
        monkeypatch.setenv("DISPLAY", "")
        monkeypatch.delenv("XAUTHORITY", raising=False)
        monkeypatch.setattr(headless, "_display_alive", lambda d: True)
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":99": 1234})
        monkeypatch.setattr(headless, "_server_cookie", lambda pid: None)
        # No Xvfb binary, so the fallback is a clean None rather than a spawn.
        monkeypatch.setattr(headless.shutil, "which", lambda name: None)
        assert ensure_xvfb() is None

    def test_reuses_current_display_when_xvfb(self, tmp_path: Path, monkeypatch) -> None:
        """DISPLAY owned by an Xvfb (already headless) is reused as-is."""
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":77": 1234})
        monkeypatch.setattr(headless, "_server_cookie", lambda pid: tmp_path / "cookie")
        monkeypatch.setenv("DISPLAY", ":77")
        assert ensure_xvfb() == ":77"

    def test_reuses_orphan_xvfb(self, tmp_path: Path, monkeypatch) -> None:
        """A live Xvfb left by a prior run is reused (lowest display)."""
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":99": 1, ":77": 2})
        monkeypatch.setattr(headless, "_server_cookie", lambda pid: tmp_path / "cookie")
        monkeypatch.delenv("DISPLAY", raising=False)
        assert ensure_xvfb() == ":77"
        assert os.environ.get("REBREW_XVFB_DISPLAY") == ":77"

    def test_spawns_own_xvfb(self, monkeypatch) -> None:
        """No live Xvfb → spawn one on a free display and record it."""
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )
        monkeypatch.setattr(headless, "_wait_for_socket", lambda d, timeout=3.0, proc=None: True)
        spawned: list[list[str]] = []
        killed: list[int] = []

        class _FakeProc:
            def __init__(self, *a: Any, **k: Any) -> None:
                spawned.append(list(a[0]))

            def terminate(self) -> None:
                killed.append(1)

            def wait(self, timeout: float = 2) -> int:
                return 0

        monkeypatch.setattr(headless.subprocess, "Popen", _FakeProc)
        result = ensure_xvfb()
        assert result is not None and result.startswith(":")
        assert spawned and spawned[0][0] == "Xvfb"
        assert spawned[0][2:6] == [
            "-screen",
            "0",
            "1280x1024x24",
            "-nolisten",
        ]  # screen geometry as separate argv tokens: a joined
        # "-screen 0 1280x1024x24" string makes Xvfb fail to start, silently
        # degrading every wine compile to the 3 s xvfb-run wrapper.
        # Display unpinned: in the full suite the process may already own
        # :90, so the spawn lands on the next free one.
        assert spawned[0][1] == result
        assert spawned[0][6:] == ["tcp", "-auth", os.environ["XAUTHORITY"]]
        assert Path(os.environ["XAUTHORITY"]).is_file()
        assert os.environ.get("REBREW_XVFB_DISPLAY") == result

    def test_no_xvfb_binary_returns_none(self, monkeypatch) -> None:
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setattr(headless.shutil, "which", lambda name: None)
        assert ensure_xvfb() is None

    def test_spawn_failure_returns_none(self, monkeypatch) -> None:
        """Xvfb binary present but Popen raises (e.g. EPERM) → None."""
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )

        def _boom(*a, **k):
            raise OSError("denied")

        monkeypatch.setattr(headless.subprocess, "Popen", _boom)
        assert ensure_xvfb() is None

    def test_a_server_that_never_starts_is_logged(
        self, monkeypatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The caller falls back to bare wine, so the loss is otherwise silent."""
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )
        monkeypatch.setattr(headless, "_wait_for_socket", lambda d, timeout=3.0, proc=None: False)

        class _DeadProc:
            def poll(self) -> int | None:
                return 1

            def terminate(self) -> None:
                pass

            def wait(self, timeout: float = 2) -> int:
                return 1

        monkeypatch.setattr(headless.subprocess, "Popen", lambda *a, **k: _DeadProc())
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.headless"):
            assert ensure_xvfb() is None
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1
        assert "never came up" in warnings[0]
        assert "exited 1" in warnings[0]

    def test_socket_timeout_terminates_proc(self, monkeypatch) -> None:
        """Xvfb spawned but never up: terminated AND reaped (no zombie), returns None."""
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )
        monkeypatch.setattr(headless, "_wait_for_socket", lambda d, timeout=3.0, proc=None: False)
        terminated: list[bool] = []
        reaped: list[float | None] = []

        class _FakeProc:
            def poll(self) -> int | None:
                return None

            def terminate(self) -> None:
                terminated.append(True)

            def wait(self, timeout: float = 2) -> int:
                reaped.append(timeout)
                return 0

        monkeypatch.setattr(headless.subprocess, "Popen", lambda *a, **k: _FakeProc())
        assert ensure_xvfb() is None
        assert terminated
        assert reaped == [2]
        # The failed generation must leave the owned set, not linger in it
        # until the next ensure call reaps it as a dead server.
        assert headless._owned_xvfb == []

    def test_shutdown_escalates_to_kill_on_terminate_timeout(self, tmp_path: Path) -> None:
        """An Xvfb ignoring SIGTERM is SIGKILLed and reaped, not left holding its
        display socket or as an unreaped zombie."""
        import subprocess as sp

        from rebrew.compiler.headless import _shutdown_xvfb

        calls: list[str] = []

        class _StubbornProc:
            def terminate(self) -> None:
                calls.append("terminate")

            def kill(self) -> None:
                calls.append("kill")

            def wait(self, timeout: float | None = None) -> int:
                if calls[-1] == "terminate":
                    raise sp.TimeoutExpired("Xvfb", timeout or 2)
                calls.append(f"wait:{timeout}")
                return 0

        _shutdown_xvfb(_StubbornProc())  # must not raise
        assert calls == ["terminate", "kill", "wait:2"]

    def test_dead_generation_is_reaped_and_its_cookie_dropped(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A server that died under us is released at the next call.

        The display it held is respawned on, so a flapping Xvfb in a
        long-lived batch used to leave one unreaped child and one cookie
        file (the server's only credential) per death.
        """
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )
        monkeypatch.setattr(headless, "_wait_for_socket", lambda d, timeout=3.0, proc=None: True)
        monkeypatch.setattr(headless, "_new_cookie", lambda display: tmp_path / "cookie-0")
        (tmp_path / "cookie-0").write_text("secret\n")

        class _DeadProc:
            def poll(self) -> int:
                return 1

            def wait(self, timeout: float | None = None) -> int:
                return 1

            def terminate(self) -> None:
                raise AssertionError("a dead server must not be signalled")

        monkeypatch.setattr(headless.subprocess, "Popen", lambda *a, **k: _DeadProc())
        assert ensure_xvfb() is not None
        assert len(headless._owned_xvfb) == 1

        monkeypatch.setattr(headless, "_new_cookie", lambda display: tmp_path / "cookie-1")
        (tmp_path / "cookie-1").write_text("secret\n")
        assert headless._ensure_xvfb_locked() is not None  # dead server swept on entry

        # Only the replacement is owned; the dead one was reaped and its
        # cookie, the server's only credential, went with it.
        assert [cookie for _, cookie in headless._owned_xvfb] == [tmp_path / "cookie-1"]
        assert not (tmp_path / "cookie-0").exists()

    def test_atexit_hook_is_registered_once_across_respawns(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """One exit hook drains every generation, not one per spawn.

        ``atexit`` has no bound, so a per-spawn registration grew the exit
        list for as long as the process lived.
        """
        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.setattr(headless, "_running_xvfb_displays", dict)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )
        monkeypatch.setattr(headless, "_wait_for_socket", lambda d, timeout=3.0, proc=None: True)
        registered: list[Any] = []
        monkeypatch.setattr(headless.atexit, "register", lambda fn, *a: registered.append(fn))
        monkeypatch.setattr(headless, "_new_cookie", lambda display: tmp_path / "cookie")

        class _LiveProc:
            def poll(self) -> None:
                return None

            def terminate(self) -> None:
                pass

            def wait(self, timeout: float = 2) -> int:
                return 0

        monkeypatch.setattr(headless.subprocess, "Popen", lambda *a, **k: _LiveProc())
        for generation in range(3):
            cookie = tmp_path / f"cookie{generation}"
            monkeypatch.setattr(headless, "_new_cookie", lambda display, cookie=cookie: cookie)
            assert ensure_xvfb() is not None
        assert registered == [headless._release_owned_xvfb]
        assert len(headless._owned_xvfb) == 3

        headless._release_owned_xvfb()
        assert headless._owned_xvfb == []

    def test_interrupt_during_socket_wait_releases_child_and_cookie(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Ctrl+C in the startup window must reap Xvfb now, not at exit."""
        from rebrew.compiler import headless

        class _Proc:
            terminated = False

            def poll(self) -> None:
                return None

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout: float = 2) -> int:
                return 0

            def kill(self) -> None:
                pass

        proc = _Proc()
        cookie = tmp_path / "cookie-1"
        cookie.write_bytes(b"cookie")
        monkeypatch.setattr(headless, "_pick_free_display", lambda: ":97")
        monkeypatch.setattr(headless, "_new_cookie", lambda _display: cookie)
        monkeypatch.setattr(headless.subprocess, "Popen", lambda *a, **k: proc)
        monkeypatch.delenv(headless.XVFB_DISPLAY_ENV, raising=False)

        def _interrupted(*_a: Any, **_k: Any) -> bool:
            raise KeyboardInterrupt

        monkeypatch.setattr(headless, "_wait_for_socket", _interrupted)
        with pytest.raises(KeyboardInterrupt):
            ensure_xvfb()
        assert proc.terminated is True
        assert headless._owned_xvfb == []
        assert not cookie.exists()

    def test_failed_atexit_registration_releases_child_and_cookie(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Registration failure must reap Xvfb now, not leak it past exit.

        The pair is appended before ``atexit.register``; a raise there
        (interpreter shutting down) previously left the child running and
        its cookie on disk with no reaper ever learning about them.
        """
        from rebrew.compiler import headless

        class _Proc:
            terminated = False

            def poll(self) -> None:
                return None

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout: float = 2) -> int:
                return 0

            def kill(self) -> None:
                pass

        proc = _Proc()
        cookie = tmp_path / "cookie-1"
        cookie.write_bytes(b"cookie")
        monkeypatch.setattr(headless, "_pick_free_display", lambda: ":97")
        monkeypatch.setattr(headless, "_new_cookie", lambda _display: cookie)
        monkeypatch.setattr(headless.subprocess, "Popen", lambda *a, **k: proc)

        def _broken_register(*_a: Any, **_k: Any) -> None:
            raise RuntimeError("shutting down")

        monkeypatch.setattr(headless.atexit, "register", _broken_register)
        monkeypatch.delenv(headless.XVFB_DISPLAY_ENV, raising=False)
        with pytest.raises(RuntimeError, match="shutting down"):
            ensure_xvfb()
        assert proc.terminated is True
        assert headless._owned_xvfb == []
        assert not cookie.exists()

    def test_release_is_atomic_against_concurrent_owner(self, tmp_path: Path) -> None:
        """``_release_owned_xvfb`` must not race ``ensure_xvfb``'s append.

        The atexit hook previously popped ``_owned_xvfb`` without
        ``_XVFB_INIT_LOCK`` while ``ensure_xvfb`` appended under it: two
        hooks (or a hook racing a late compile) could both pop the same
        entry, and a spawn arriving mid-release could be silently dropped
        without its Xvfb ever being shut down.  The wake window is closed
        by snapshotting the list under the lock and shutting down after
        releasing it.
        """
        from rebrew.compiler import headless

        shut_down: list[Any] = []

        class _Proc:
            def __init__(self) -> None:
                self.terminated = False

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout: float = 2) -> int:
                return 0

            def kill(self) -> None:
                pass

            def poll(self) -> None:
                return None

        first, second = _Proc(), _Proc()
        headless._owned_xvfb.extend([(first, tmp_path / "a"), (second, tmp_path / "b")])
        in_shutdown = threading.Event()
        proceed = threading.Event()
        original = headless._shutdown_xvfb

        def _slow_shutdown(proc: Any) -> None:
            shut_down.append(proc)
            in_shutdown.set()
            proceed.wait(timeout=5)
            original(proc)

        headless._shutdown_xvfb = _slow_shutdown  # type: ignore[assignment]
        try:
            releaser = threading.Thread(target=headless._release_owned_xvfb, daemon=True)
            releaser.start()
            assert in_shutdown.wait(timeout=5)
            # A spawn landing while the first shutdown is in flight must
            # survive: it landed after the snapshot, under the lock.
            late = _Proc()
            with headless._XVFB_INIT_LOCK:
                headless._owned_xvfb.append((late, tmp_path / "late"))
            proceed.set()
            releaser.join(timeout=5)
            assert not releaser.is_alive()
            assert first.terminated and second.terminated
            assert not late.terminated
            assert [cookie for _, cookie in headless._owned_xvfb] == [tmp_path / "late"]
        finally:
            headless._shutdown_xvfb = original  # type: ignore[assignment]
            proceed.set()

    def test_reap_does_not_drop_concurrent_spawn(self, tmp_path: Path, monkeypatch) -> None:
        """A spawn landing while a reap polls must survive the splice.

        ``_ensure_xvfb_locked`` reaps dead servers, then adopts or spawns.
        The reap snapshots ``_owned_xvfb``, polls each process, and splices
        the dead out; a spawn appending under ``_XVFB_INIT_LOCK`` between
        the snapshot and the splice was lost from the registry -- live,
        yet never shut down at exit, with its cookie unlinked under it.
        The sweep takes the lock itself, so the spawn waits for it.
        """
        from rebrew.compiler import headless

        dropped: list[Path] = []
        monkeypatch.setattr(headless, "_drop_cookie", dropped.append)

        class _Proc:
            def __init__(self, rc: int | None) -> None:
                self._rc = rc
                self.in_poll = threading.Event()
                self.poll_release = threading.Event()
                self.armed = True
                self.terminated = False

            def poll(self) -> int | None:
                if self.armed:
                    self.armed = False
                    self.in_poll.set()
                    self.poll_release.wait(timeout=5)
                return 0 if self.terminated else self._rc

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout: float = 2) -> int:
                return 0

            def kill(self) -> None:
                self.terminated = True

        gone, late = _Proc(0), _Proc(None)
        gone_cookie, late_cookie = tmp_path / "gone", tmp_path / "late"
        headless._owned_xvfb.append((gone, gone_cookie))

        def spawn() -> None:
            with headless._XVFB_INIT_LOCK:
                headless._owned_xvfb.append((late, late_cookie))

        sweeper = threading.Thread(target=headless._reap_dead_xvfb, daemon=True)
        sweeper.start()
        spawner = threading.Thread(target=spawn, daemon=True)
        try:
            assert gone.in_poll.wait(timeout=5)
            spawner.start()
            # The spawn must wait for the sweep's section, not slip in
            # between the snapshot and the splice.
            spawner.join(timeout=0.2)
            assert spawner.is_alive()
            assert [cookie for _, cookie in headless._owned_xvfb] == [gone_cookie]
        finally:
            gone.poll_release.set()
        sweeper.join(timeout=5)
        spawner.join(timeout=5)
        assert not sweeper.is_alive() and not spawner.is_alive()
        assert dropped == [gone_cookie]
        assert [cookie for _, cookie in headless._owned_xvfb] == [late_cookie]

    def test_concurrent_callers_spawn_one_server(self, tmp_path: Path, monkeypatch) -> None:
        """Parallel compile workers calling ensure_xvfb must not double-spawn.

        Without the init lock, two threads can both pass the env/orphan
        checks before either records its display, pick the same free
        display, and spawn two Xvfb processes (one dies with "server
        already active").
        """
        from thread_util import join_all

        from rebrew.compiler import headless

        monkeypatch.delenv("REBREW_XVFB_DISPLAY", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        # Stateful /proc scan: after a spawn, later workers see the live process
        # (env-display reuse requires process liveness, not just a socket).
        spawned_displays: list[str] = []

        def _fake_running() -> dict[str, int]:
            return dict.fromkeys(spawned_displays, 1)

        monkeypatch.setattr(headless, "_running_xvfb_displays", _fake_running)
        monkeypatch.setattr(headless, "_display_alive", lambda d: True)
        # The spawned server is adopted by the losing workers through the
        # cookie this process exported, exactly as a real orphan would be.
        monkeypatch.setattr(headless, "_server_cookie", lambda pid: None)
        monkeypatch.setattr(
            headless.shutil, "which", lambda name: "/usr/bin/Xvfb" if name == "Xvfb" else None
        )
        monkeypatch.setattr(headless, "_wait_for_socket", lambda d, timeout=3.0, proc=None: True)
        spawned: list[str] = []

        class _FakeProc:
            def terminate(self) -> None:
                pass

            def poll(self) -> None:
                return None

            def wait(self, timeout: float = 2) -> int:
                return 0

        def _fake_popen(argv: list[str], *a: Any, **k: Any) -> _FakeProc:
            # Deterministic, no sleep: the barrier releases all four workers to
            # contend for the init lock; the first spawns and records its
            # display (env + /proc-scan state), the rest reuse it. Any lock
            # order gives one spawn and one agreed display.
            assert headless._XVFB_INIT_LOCK.locked(), "spawn must hold the init lock"
            spawned.append(argv[1])
            spawned_displays.append(argv[1])
            return _FakeProc()

        monkeypatch.setattr(headless.subprocess, "Popen", _fake_popen)
        results: list[str | None] = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(4, timeout=30)

        def _worker() -> None:
            barrier.wait()
            display = ensure_xvfb()
            with results_lock:
                results.append(display)

        threads = [threading.Thread(target=_worker, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()
        join_all(threads)
        assert len(results) == 4 and all(r is not None for r in results)
        assert len(set(results)) == 1  # all callers agree on one display
        assert len(spawned) == 1  # exactly one Xvfb was started


class TestWaitForSocket:
    def _clock(self, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, float], list[float]]:
        """Drive ``_wait_for_socket`` from a clock that advances only in sleep.

        A spin that never sleeps trips the call cap instead of hanging the
        suite. Wall-clock bounds (``< 1.0`` / ``>= 0.25``) pass on a loaded
        host whether or not the timeout was actually consumed.
        """
        from types import SimpleNamespace

        from rebrew.compiler import headless

        clock = {"t": 0.0}
        sleeps: list[float] = []
        calls = {"n": 0}

        def _monotonic() -> float:
            calls["n"] += 1
            if calls["n"] > 10_000:
                raise AssertionError("wait loop ignored its deadline")
            return clock["t"]

        def _sleep(seconds: float) -> None:
            sleeps.append(seconds)
            clock["t"] += seconds

        monkeypatch.setattr(headless, "time", SimpleNamespace(monotonic=_monotonic, sleep=_sleep))
        return clock, sleeps

    def test_bails_early_when_proc_dies(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A server exiting during startup fails fast; otherwise bad args burn the
        whole timeout (the screen-argv bug cost 3 s per compile)."""
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)  # socket never appears
        clock, sleeps = self._clock(monkeypatch)

        class DeadProc:
            def poll(self) -> int:
                return 1

        assert headless._wait_for_socket(":90", timeout=5.0, proc=DeadProc()) is False
        assert sleeps == []
        assert clock["t"] == 0.0

    def test_waits_full_timeout_when_proc_alive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        clock, sleeps = self._clock(monkeypatch)

        class AliveProc:
            def poll(self) -> None:
                return None

        assert headless._wait_for_socket(":90", timeout=0.3, proc=AliveProc()) is False
        assert sleeps
        assert clock["t"] >= 0.3

    def test_injected_clock_and_sleep_drive_the_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The loop takes its time from the injected seam, not from time.sleep.

        A caller replaying a startup sequence passes both, so the wait costs
        no real time and lands on the same result on any host.
        """
        from rebrew.compiler import headless

        clock = {"t": 0.0}
        sleeps: list[float] = []

        def _monotonic() -> float:
            return clock["t"]

        def _sleep(seconds: float) -> None:
            sleeps.append(seconds)
            clock["t"] += seconds

        monkeypatch.setattr(headless.time, "sleep", lambda _s: pytest.fail("real sleep used"))
        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)  # socket never appears

        class AliveProc:
            def poll(self) -> None:
                return None

        assert (
            headless._wait_for_socket(
                ":90", timeout=0.3, proc=AliveProc(), clock=_monotonic, sleep=_sleep
            )
            is False
        )
        assert sleeps
        assert clock["t"] >= 0.3

    def test_injected_clock_sees_the_socket_appear(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import headless

        sock_dir = tmp_path
        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", sock_dir)
        (sock_dir / "X90").touch()
        sleeps: list[float] = []
        assert (
            headless._wait_for_socket(":90", timeout=3.0, clock=lambda: 0.0, sleep=sleeps.append)
            is True
        )
        assert sleeps == []

    def test_peer_socket_is_not_accepted_as_our_server(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A lost display race leaves the winner's socket at our display.

        The child is still alive for a moment, so socket existence alone
        would accept a server that never received our cookie.
        """
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        (tmp_path / "X90").touch()
        clock, sleeps = self._clock(monkeypatch)
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":90": 9999})

        class AliveProc:
            pid = 1234

            def poll(self) -> None:
                return None

        assert headless._wait_for_socket(":90", timeout=0.3, proc=AliveProc()) is False
        assert sleeps
        assert clock["t"] >= 0.3

    def test_own_socket_is_accepted(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_XVFB_SOCKET_DIR", tmp_path)
        (tmp_path / "X90").touch()
        clock, _sleeps = self._clock(monkeypatch)
        monkeypatch.setattr(headless, "_running_xvfb_displays", lambda: {":90": 1234})

        class AliveProc:
            pid = 1234

            def poll(self) -> None:
                return None

        assert headless._wait_for_socket(":90", timeout=0.3, proc=AliveProc()) is True
        assert clock["t"] == 0.0


class TestXvfbCookieFor:
    """The cookie/display pair is published under ``_XVFB_INIT_LOCK``."""

    def test_cookie_only_for_the_recorded_display(self, monkeypatch) -> None:
        from rebrew.compiler import headless

        monkeypatch.setenv(headless.XVFB_DISPLAY_ENV, ":99")
        monkeypatch.setenv("XAUTHORITY", "/run/cookie-99")
        assert headless.xvfb_cookie_for(":99") == "/run/cookie-99"
        assert headless.xvfb_cookie_for(":77") == ""

    def test_reader_cannot_see_a_half_published_pair(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A compile worker must not pair a new cookie with the old display.

        The publisher writes ``XAUTHORITY`` and then the display as two separate
        ``os.environ`` stores.  A reader that does not take the lock can land
        between them and hand wine the previous server's cookie for the display
        it was just given.  The writer here parks in exactly that window; the
        reader must block until both stores are done.
        """
        from rebrew.compiler import headless

        monkeypatch.setenv(headless.XVFB_DISPLAY_ENV, ":77")
        monkeypatch.setenv("XAUTHORITY", "/run/cookie-77")
        in_window = threading.Event()
        proceed = threading.Event()
        observed: list[str] = []

        def publish() -> None:
            with headless._XVFB_INIT_LOCK:
                os.environ["XAUTHORITY"] = "/run/cookie-99"
                in_window.set()  # cookie written, display still says :77
                proceed.wait(timeout=5.0)
                os.environ[headless.XVFB_DISPLAY_ENV] = ":99"

        writer = threading.Thread(target=publish, daemon=True)
        writer.start()
        try:
            assert in_window.wait(timeout=5.0)
            started = threading.Event()

            def read() -> None:
                started.set()
                observed.append(headless.xvfb_cookie_for(":99"))

            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            # The reader is parked on the lock, so nothing is observed yet.
            # started proves it was scheduled; the join proves it cannot finish
            # while the writer holds the lock (``join(timeout)`` alone passes
            # vacuously if the thread never ran).
            assert started.wait(timeout=5.0)
            reader.join(timeout=0.5)
            assert reader.is_alive()
            assert observed == []
            proceed.set()
            reader.join(timeout=5.0)
        finally:
            proceed.set()
            writer.join(timeout=5.0)
        assert not writer.is_alive()
        assert observed == ["/run/cookie-99"]

    def test_session_reads_selection_and_cookie_under_one_lock(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pair a child gets is selected and read in one section.

        ``ensure_xvfb`` plus a later ``xvfb_cookie_for`` are two acquisitions;
        a peer can republish a display between them.  The session accessor
        must hold the lock across both reads, so the cookie belongs to the
        display returned.
        """
        from rebrew.compiler import headless

        monkeypatch.setenv(headless.XVFB_DISPLAY_ENV, ":77")
        monkeypatch.setenv("XAUTHORITY", "/run/cookie-77")
        held: list[bool] = []

        def select() -> str:
            held.append(headless._XVFB_INIT_LOCK.locked())
            return ":77"

        monkeypatch.setattr(headless, "_ensure_xvfb_locked", select)
        assert headless.ensure_xvfb_session() == (":77", "/run/cookie-77")
        assert held == [True]

    def test_session_cookie_is_empty_when_no_display_was_recorded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A selected display that is not the recorded one carries no cookie."""
        from rebrew.compiler import headless

        monkeypatch.setenv(headless.XVFB_DISPLAY_ENV, ":77")
        monkeypatch.setenv("XAUTHORITY", "/run/cookie-77")
        monkeypatch.setattr(headless, "_ensure_xvfb_locked", lambda: ":99")
        assert headless.ensure_xvfb_session() == (":99", "")

    def test_session_none_when_no_display_is_available(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import headless

        monkeypatch.setattr(headless, "_ensure_xvfb_locked", lambda: None)
        assert headless.ensure_xvfb_session() is None
