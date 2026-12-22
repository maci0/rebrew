"""Garbage collection at CLI startup and interpreter shutdown."""

from __future__ import annotations

import gc
import sys
lazy from pathlib import Path

import pytest


def test_startup_freeze_is_one_shot(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second call must not freeze the command's own allocations too.

    Full collections never rescan frozen objects; the typer/rich/registry
    graph lives for the whole process. The gate is the counter, not a duration.
    """
    from rebrew.app import main as cli_main

    monkeypatch.setattr(cli_main, "_STARTUP_GC_FROZEN", False)
    before = gc.get_freeze_count()
    try:
        cli_main._freeze_startup_objects()
        after_first = gc.get_freeze_count()
        assert after_first > before
        command_data = [[] for _ in range(1000)]
        cli_main._freeze_startup_objects()
        # Frozen objects can still be freed, by another thread too: no exact count.
        assert gc.get_freeze_count() < after_first + len(command_data)
    finally:
        gc.unfreeze()


def test_startup_freeze_does_not_run_a_preliminary_collection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Freeze once without requesting a preliminary collection."""
    from rebrew.app import main as cli_main

    calls: list[str] = []
    monkeypatch.setattr(cli_main, "_STARTUP_GC_FROZEN", False)
    monkeypatch.setattr(gc, "collect", lambda: calls.append("collect"))
    monkeypatch.setattr(gc, "freeze", lambda: calls.append("freeze"))
    cli_main._freeze_startup_objects()
    cli_main._freeze_startup_objects()
    assert calls == ["freeze"]


def test_cli_run_collects_young_objects_less_often(monkeypatch: pytest.MonkeyPatch) -> None:
    """The command runs under the raised young threshold; older ones are kept."""
    from rebrew.app import main as cli_main

    seen: list[tuple[int, ...]] = []
    original = gc.get_threshold()
    monkeypatch.setattr(cli_main, "_STARTUP_GC_FROZEN", True)
    monkeypatch.setattr(
        cli_main,
        "run_cli",
        lambda _app, *, skip_metadata=False: seen.append(gc.get_threshold()),
    )
    try:
        cli_main.main()
    finally:
        gc.set_threshold(*original)
    assert seen == [(cli_main._GC_YOUNG_THRESHOLD, *original[1:])]


@pytest.mark.parametrize("locked", [False, True])
def test_verify_cache_is_released_before_final_gc(tmp_path: Path, locked: bool) -> None:
    import subprocess
    from textwrap import dedent

    cache_dir = tmp_path / ".rebrew"
    cache_dir.mkdir()
    (cache_dir / "verify_cache.toml").write_text("version = 2\n", encoding="utf-8")
    script = tmp_path / "check_shutdown.py"
    script.write_text(
        dedent("""\
            import gc
            import sys
            from pathlib import Path
            from types import SimpleNamespace

            from rebrew.verify import cache as verify_cache

            cfg = SimpleNamespace(root=Path(__file__).parent)
            assert verify_cache.load_verify_cache_raw(cfg) == {"version": 2}
            assert verify_cache._VERIFY_CACHE_MEMO
            if sys.argv[1] == "True":
                verify_cache._VERIFY_CACHE_MEMO_LOCK.acquire()

            def observe_final_gc(phase, info):
                if phase == "start" and sys.is_finalizing():
                    print(len(verify_cache._VERIFY_CACHE_MEMO))
                    gc.callbacks.remove(observe_final_gc)

            gc.callbacks.append(observe_final_gc)
            """),
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, str(script), str(locked)], capture_output=True, timeout=30, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == (b"1\n" if locked else b"0\n"), result.stderr


def test_exit_collections_skip_the_command_data() -> None:
    """The last collections of a finished command find nothing to traverse."""
    import subprocess

    script = (
        "import gc, sys\n"
        "from rebrew.app import main\n"
        "main._freeze_startup_objects()\n"
        "data = [[] for _ in range(50_000)]\n"
        "def observe(phase, info):\n"
        "    if phase == 'start' and sys.is_finalizing():\n"
        "        print(len(gc.get_objects()) < 25_000)\n"
        "        gc.callbacks.remove(observe)\n"
        "gc.callbacks.append(observe)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, timeout=30, check=False
    )
    assert (result.returncode, result.stdout.split()) == (0, [b"True"]), result.stderr


def test_exit_reports_no_leaks_from_a_loaded_binary_parser() -> None:
    import subprocess

    script = (
        "from rebrew.app import main\n"
        "main._freeze_startup_objects()\n"
        "from rebrew.formats.binary_loader import lief\n"
        "print(lief.PE.Binary.__name__)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, timeout=30, check=False
    )
    assert (result.returncode, result.stdout.split(), result.stderr) == (0, [b"Binary"], b"")


def test_the_command_scope_does_not_import_inspect() -> None:
    import subprocess

    script = (
        "import sys\n"
        "from rebrew.app.main import main\n"
        "sys.argv = ['rebrew', '--version']\n"
        "try:\n    main()\nexcept SystemExit:\n    pass\n"
        "print('inspect' in sys.modules, file=sys.stderr)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, timeout=30, check=False
    )
    assert result.stderr.split() == [b"False"]


@pytest.mark.parametrize(
    ("line", "kept"),
    [
        ("status --json", True),
        ("build round-trip --dry-run", True),
        ("--json build round-trip", True),
        ("build cmake-flags --output round-trip", False),
        ("ops call round-trip", False),
        ("build link", False),
    ],
)
def test_commands_that_keep_caches(line: str, kept: bool) -> None:
    from rebrew.app import main as cli_main

    assert cli_main._keeps_caches(line.split()) is kept
