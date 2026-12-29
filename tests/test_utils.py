"""Tests for rebrew.utils."""

import contextlib
import errno
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew import utils
from rebrew.compiler import temp_dirs
from rebrew.utils import (
    RETRY_LOG_MESSAGE_CHARS,
    atomic_write_bytes,
    atomic_write_text,
    binary_fingerprint,
    clear_source_text_memo,
    clip_span,
    clip_spans_batch,
    container_runtime,
    detect_source_encoding,
    encode_source_text,
    filename_component,
    floor_pct,
    floor_places,
    git_text,
    html_safe_text,
    is_safe_c_ident,
    library_header_name,
    load_tomllib,
    merged_span_bytes,
    path_is_relative_to,
    portable_path_parts,
    preset_module_key,
    publish_new_file,
    read_capped_body,
    read_compile_source,
    read_json_text,
    read_source_text,
    read_toml_text,
    redact_log_personal_data,
    retry_log_detail,
    run_process_group,
    strip_bidi_format,
    va_hex,
    warnings_filters_locked,
    within_char_limit,
)


def _raise_no_home() -> Path:
    """Stand in for a host where ``Path.home()`` has nothing to resolve from."""
    raise RuntimeError("Could not determine home directory.")


def test_container_runtime_defaults_to_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REBREW_CONTAINER_RUNTIME", raising=False)
    assert container_runtime() == "docker"


def test_read_source_text_follows_retargeted_symlink(tmp_path: Path) -> None:
    """A re-pointed symlink must be read again, not served from the old target.

    The resolved-path memo fronts every source read, so a spelling-only key
    kept returning the first target's text for the rest of the process after
    ``source move`` or a checkout replaced the link.
    """
    first = tmp_path / "first.c"
    second = tmp_path / "second.c"
    first.write_text("int first(void) { return 1; }\n", encoding="utf-8")
    second.write_text("int second(void) { return 2; }\n", encoding="utf-8")
    link = tmp_path / "linked.c"
    try:
        link.symlink_to(first)
    except OSError:
        pytest.skip("symlinks unavailable on this host")
    assert "first" in read_source_text(link)[0]

    link.unlink()
    link.symlink_to(second)
    assert "second" in read_source_text(link)[0]


def test_va_hex_negative_is_well_formed() -> None:
    """A negative VA renders as ``-0x...``, not the malformed ``0x-...``."""
    assert va_hex(-1) == "-0x00000001"
    assert va_hex(-16) == "-0x00000010"
    assert va_hex(0) == "0x00000000"
    assert va_hex(0x10) == "0x00000010"
    assert va_hex(True) == "True"
    assert va_hex(None) == "None"


def test_load_tomllib_strips_utf8_bom(tmp_path: Path) -> None:
    """BOM-prefixed TOML must parse (Notepad / some IDEs write EF BB BF)."""
    path = tmp_path / "x.toml"
    path.write_bytes(b'\xef\xbb\xbfname = "ok"\n')
    assert read_toml_text(path) == 'name = "ok"\n'
    assert load_tomllib(path) == {"name": "ok"}


def test_read_toml_text_preserves_crlf(tmp_path: Path) -> None:
    """A CRLF store must round-trip, not collapse to LF on the next edit.

    Round-trip writers re-emit parsed text; a universal-newline read turned
    every CRLF line ending into LF, so one edit silently restyled the file.
    """
    from rebrew.utils import load_toml_for_write

    path = tmp_path / "x.toml"
    path.write_bytes(b'name = "ok"\r\n')
    text = read_toml_text(path)
    assert text == 'name = "ok"\r\n'
    assert load_toml_for_write(path, "test store").as_string() == text


def test_load_tomllib_caches_unchanged_and_isolates_mutation(tmp_path: Path) -> None:
    """Repeat reads skip the parse; a caller mutating its copy cannot poison the memo."""
    path = tmp_path / "x.toml"
    path.write_text('name = "ok"\n')
    first = load_tomllib(path)
    first["name"] = "poison"
    assert load_tomllib(path) == {"name": "ok"}
    # An atomic-rename rewrite (new inode) is picked up by the fingerprint.
    replacement = tmp_path / "y.toml"
    replacement.write_text('name = "v2"\n')
    replacement.replace(path)
    assert load_tomllib(path) == {"name": "v2"}


def test_load_tomllib_clones_outside_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hit-path clone must not run under ``_TOML_CACHE_LOCK``.

    The cache used to call ``clone_plain`` (and a racy-window re-read) while
    holding that lock. Workers sharing the memo must still isolate copies
    with cloning outside it.
    """
    import rebrew.utils as utils

    path = tmp_path / "x.toml"
    path.write_text('name = "ok"\n')
    assert load_tomllib(path) == {"name": "ok"}
    held_during_clone: list[bool] = []
    real_clone = utils.clone_plain

    def _clone(value: object) -> object:
        held_during_clone.append(utils._TOML_CACHE_LOCK.locked())
        return real_clone(value)

    monkeypatch.setattr(utils, "clone_plain", _clone)
    assert load_tomllib(path) == {"name": "ok"}
    assert held_during_clone
    assert not any(held_during_clone)


def test_load_tomllib_reparses_inside_racy_window(tmp_path: Path) -> None:
    """A same-size rewrite inside one timestamp tick shares the fingerprint
    and must not be served the stale parse (racily-clean rule)."""
    path = tmp_path / "x.toml"
    path.write_text('name = "ok"\n')
    assert load_tomllib(path) == {"name": "ok"}
    path.write_text('name = "v9"\n')
    assert load_tomllib(path) == {"name": "v9"}


def test_is_racy_stat_forward_wall_step_keeps_fresh_files_racy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A forward wall-clock step must not age a same-tick file past the window.

    ``is_racy_stat`` compares wall ``now - mtime``; a +1h NTP/manual step
    inflates that difference and would certify a just-written file as
    stable, serving stale memo bytes.  The monotonic anchor detects the
    divergence and keeps post-step files racy.  Old files stay non-racy.
    """
    from rebrew import utils

    base_wall = time.time_ns()
    base_mono = time.monotonic_ns()
    monkeypatch.setattr(utils, "_RACY_ANCHOR", (base_wall, base_mono))
    # Prime with a genuinely old file: not racy, anchor unchanged.
    assert not utils.is_racy_stat(base_wall - 3600 * 10**9)
    jumped = base_wall + 3600 * 10**9
    monkeypatch.setattr(time, "time_ns", lambda: jumped)
    assert utils.is_racy_stat(base_wall)
    # The re-anchor makes subsequent old-file checks stable again.
    assert not utils.is_racy_stat(base_wall - 3600 * 10**9)


def test_is_racy_stat_broken_wall_clock_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A raising wall clock must fail closed (racy), not raise through the logger.

    ``logging`` stamps records with ``time.time_ns()``, so the handler cannot
    log this failure; the racy verdict itself is the signal.
    """
    from rebrew import utils

    def _boom() -> int:
        raise OSError("clock broke")

    monkeypatch.setattr(
        utils, "time", SimpleNamespace(time_ns=_boom, monotonic_ns=time.monotonic_ns)
    )
    assert utils.is_racy_stat(0)


def test_is_racy_stat_broken_monotonic_clock_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A raising monotonic clock fails closed and names the cause at WARNING."""
    from rebrew import utils

    def _boom() -> int:
        raise OSError("mono broke")

    monkeypatch.setattr(utils, "time", SimpleNamespace(time_ns=time.time_ns, monotonic_ns=_boom))
    with caplog.at_level("WARNING", logger="rebrew.utils"):
        assert utils.is_racy_stat(0)
    assert "monotonic clock unreadable" in caplog.text
    assert "mono broke" in caplog.text


def test_is_racy_stat_concurrent_step_never_certifies_fresh_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Workers racing a wall-clock step must never certify a post-step file.

    The anchor was two globals updated without a lock in
    :func:`rebrew.utils.is_racy_stat` (``verify -j N`` calls it from every
    worker): a peer could read a torn (new wall, old monotonic) pair or
    re-anchor over a newer anchor with clocks read earlier.  The pair is
    now one tuple published under one lock, and the verdict is computed
    from the pair as it stands under that lock.
    """
    import threading

    from thread_util import join_all

    from rebrew import utils

    real_wall, real_mono = time.time_ns, time.monotonic_ns
    base_wall = real_wall() - 3600 * 10**9
    base_mono = real_mono() - 3600 * 10**9
    monkeypatch.setattr(utils, "_RACY_ANCHOR", (base_wall, base_mono))
    step = 3600 * 10**9
    stepped = threading.Event()
    monkeypatch.setattr(
        time, "time_ns", lambda: real_wall() + step if stepped.is_set() else real_wall()
    )
    fresh_mtime = real_wall() + step
    false_after_step: list[int] = []
    false_lock = threading.Lock()

    def _worker() -> None:
        for _ in range(500):
            if stepped.is_set() and not utils.is_racy_stat(fresh_mtime):
                with false_lock:
                    false_after_step.append(1)

    workers = [threading.Thread(target=_worker) for _ in range(8)]
    for thread in workers:
        thread.start()
    stepped.set()
    join_all(workers)
    assert false_after_step == []
    anchor = utils._RACY_ANCHOR
    assert anchor is not None
    assert abs((real_wall() - anchor[0]) - (real_mono() - anchor[1])) < 10**9


class TestPublishNewFile:
    """Fallback copy must release the raw fd when ``os.fdopen`` fails."""

    def test_fdopen_failure_closes_fd_and_drops_partial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "src.txt"
        source.write_bytes(b"hello")
        destination = tmp_path / "dst.txt"
        seen_fds: list[int] = []
        real_close = os.close

        def tracking_close(fd: int) -> None:
            seen_fds.append(fd)
            real_close(fd)

        def failing_link(_src: object, _dst: object) -> None:
            raise OSError("no hardlinks")

        def failing_fdopen(fd: int, mode: str = "rb", *args: object, **kwargs: object) -> object:
            raise OSError("fdopen boom")

        monkeypatch.setattr(os, "link", failing_link)
        monkeypatch.setattr(os, "fdopen", failing_fdopen)
        monkeypatch.setattr(os, "close", tracking_close)
        with pytest.raises(OSError, match="fdopen boom"):
            publish_new_file(source, destination)
        assert not destination.exists()
        assert seen_fds, "fdopen failure must close the raw fd"


def test_warnings_filters_locked_serializes_overlapping_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A peer block must not enter (and restore its snapshot) mid-block.

    Without the shared lock, thread B entering after thread A, then A
    setting ``ignore`` on B's filter list and B exiting (restoring its
    pre-A snapshot), leaks A's warning to ``showwarning``.  With the
    lock B blocks until A exits, so A's ``ignore`` holds throughout.
    """
    import warnings

    shown: list[str] = []
    monkeypatch.setattr(
        warnings,
        "showwarning",
        lambda message, category, filename, lineno, file=None, line=None: shown.append(
            str(message)
        ),
    )
    a_inside = threading.Event()
    b_attempting = threading.Event()
    order: list[str] = []

    def _a() -> None:
        with warnings_filters_locked(), warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            order.append("a-enter")
            a_inside.set()
            assert b_attempting.wait(timeout=5)
            warnings.warn("a-should-be-ignored", UserWarning, stacklevel=1)
            order.append("a-exit")

    def _b() -> None:
        assert a_inside.wait(timeout=5)
        b_attempting.set()
        with warnings_filters_locked(), warnings.catch_warnings():
            order.append("b-enter")
            warnings.simplefilter("always", UserWarning)
            warnings.warn("b-always", UserWarning, stacklevel=1)

    from thread_util import join_all

    threads = [threading.Thread(target=_a), threading.Thread(target=_b)]
    for thread in threads:
        thread.start()
    join_all(threads, timeout=10)
    assert order == ["a-enter", "a-exit", "b-enter"]
    assert shown == ["b-always"]


def test_container_runtime_empty_treated_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "   ")
    assert container_runtime() == "docker"


def test_container_runtime_honors_podman(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podman")
    assert container_runtime() == "podman"


def test_container_runtime_invalid_chars_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "docker; rm -rf /")
    with pytest.raises(ValueError, match="contains invalid characters"):
        container_runtime()


def test_container_runtime_unknown_name_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "dockre")
    with pytest.raises(ValueError, match="is not a known container runtime"):
        container_runtime()


def test_container_runtime_accepts_binary_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "/opt/bin/ctr-runc")
    assert container_runtime() == "/opt/bin/ctr-runc"


def test_container_runtime_accepts_windows_binary_paths() -> None:
    """Windows-spelled absolutes validate on POSIX too (config export/CI).

    ``os.path.isabs`` only knows the host separator, so ``C:\\...`` was
    refused from Linux and ``/opt/...`` from Windows.  The runtime is a
    local binary, so only its own OS matters, and a relative spelling
    must stay refused on every platform.
    """
    assert container_runtime(r"C:\tools\ctr-runc") == r"C:\tools\ctr-runc"
    assert container_runtime("C:/tools/ctr-runc") == "C:/tools/ctr-runc"
    assert container_runtime(r"\\server\share\ctr-runc") == r"\\server\share\ctr-runc"
    for relative in (r".\ctr-runc", r"..\ctr-runc", "./ctr-runc"):
        with pytest.raises(ValueError, match="must be an absolute path"):
            container_runtime(relative)


def test_atomic_write_text_success(tmp_path: Path) -> None:
    f = tmp_path / "test.txt"
    atomic_write_text(f, "hello world")
    assert f.read_text() == "hello world"
    assert list(tmp_path.iterdir()) == [f]


def test_atomic_write_text_preserves_lf(tmp_path: Path) -> None:
    """Writes must not translate ``\\n`` to ``os.linesep`` (Windows default)."""
    f = tmp_path / "lf.txt"
    atomic_write_text(f, "a\nb\n")
    assert f.read_bytes() == b"a\nb\n"
    assert list(tmp_path.iterdir()) == [f]


def test_atomic_write_text_ignores_planted_symlink(tmp_path: Path) -> None:
    """A symlink planted at the target is replaced, not written through."""
    outside = tmp_path / "outside.txt"
    outside.write_text("untouched")
    link = tmp_path / "link.txt"
    link.symlink_to(outside)
    atomic_write_text(link, "payload")
    assert outside.read_text() == "untouched"
    assert not link.is_symlink()
    assert link.read_text() == "payload"


def test_atomic_write_bytes_ignores_planted_symlink(tmp_path: Path) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"untouched")
    link = tmp_path / "link.bin"
    link.symlink_to(outside)
    atomic_write_bytes(link, b"payload")
    assert outside.read_bytes() == b"untouched"
    assert link.read_bytes() == b"payload"


@pytest.mark.parametrize("binary", [False, True])
def test_atomic_write_replaces_identical_symlink(tmp_path: Path, binary: bool) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"same")
    outside.chmod(0o600)
    link = tmp_path / "link.txt"
    link.symlink_to(outside)
    if binary:
        atomic_write_bytes(link, b"same", mode=0o644)
    else:
        atomic_write_text(link, "same", mode=0o644)
    assert outside.stat().st_mode & 0o777 == 0o600
    assert not link.is_symlink()
    assert link.read_bytes() == outside.read_bytes() == b"same"
    assert link.stat().st_mode & 0o777 == 0o644


def test_atomic_write_bytes_survives_a_refused_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A FUSE, virtiofs, overlayfs or NFS mount can answer fsync with
    # EINVAL/ENOTSUP.  Durability is best effort (fsync_path), so the write
    # must still land instead of the whole call failing.
    real_fsync = os.fsync

    def refuse(fd: int) -> None:
        raise OSError(errno.EINVAL, "Invalid argument")

    monkeypatch.setattr(os, "fsync", refuse)
    target = tmp_path / "postlinked.exe"
    atomic_write_bytes(target, b"MZ payload")
    monkeypatch.setattr(os, "fsync", real_fsync)
    assert target.read_bytes() == b"MZ payload"


def test_atomic_write_bytes_non_durable_skips_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A derived cache trades crash durability for a cheap replace."""
    calls: list[int] = []
    real_fsync = os.fsync

    def record(fd: int) -> None:
        calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", record)
    atomic_write_bytes(tmp_path / "cache.json", b'{"rows": []}', durable=False)
    assert calls == []
    assert (tmp_path / "cache.json").read_bytes() == b'{"rows": []}'


def test_filename_component_is_one_safe_component() -> None:
    assert filename_component("sub/dir/evil") == "sub_dir_evil"
    assert filename_component("/etc/passwd") == "_etc_passwd"
    assert filename_component("..").startswith("sym_")
    assert "/" not in filename_component("../../x")
    assert filename_component("sym") == "sym"
    assert filename_component("").startswith("sym_")
    assert len(filename_component("a" * 500)) <= 200


def test_filename_component_folds_nfc_and_nfd_to_one_name() -> None:
    # The same DLL named from a PE import table (cp1252, NFC) and from a .pat
    # file on a decomposing volume (NFD) must not land in two headers.
    assert filename_component("CAFÉ") == filename_component("CAFE\u0301")


def test_filename_component_escapes_dos_device_stems() -> None:
    # Win32 opens the device for NUL, nul.json or COM1.best.c, discarding writes.
    # Cased reserved spellings also carry the case-collision digest.
    assert filename_component("NUL").startswith("_NUL-")
    assert filename_component("con.json") == "_con.json"
    assert filename_component("Com1.best.c").startswith("_Com1.best.c-")
    assert filename_component("lpt9") == "_lpt9"
    # Not device stems, but mixed-case: each carries the case-collision
    # digest, never the device underscore.
    assert filename_component("CONSOLE").startswith("CONSOLE-")
    assert filename_component("COM10").startswith("COM10-")
    assert filename_component("console") == "console"
    assert filename_component("com10") == "com10"


def test_filename_component_keeps_distinct_names_distinct() -> None:
    assert filename_component("Café") != filename_component("Cafe")


def test_filename_component_case_variants_do_not_collide() -> None:
    # C symbols are case-sensitive (Foo and FOO are two functions), but a
    # case-insensitive volume folds Foo.best.c and FOO.best.c to one file,
    # so a per-symbol batch overwrote one champion with the other there.
    # Mixed-case names carry a digest; the folded spelling stays bare.
    assert filename_component("Foo") != filename_component("FOO")
    assert filename_component("Foo").casefold() != filename_component("FOO").casefold()
    assert filename_component("foo") == "foo"
    assert filename_component("my_func") == "my_func"
    assert filename_component("Frame1").casefold() != filename_component("frame1").casefold()
    # Reserved stems keep the underscore escape; a cased reserved spelling
    # still carries the digest so it cannot fold onto its lowercase twin.
    assert filename_component("NUL").startswith("_NUL-")
    assert filename_component("NUL").casefold() != filename_component("nul").casefold()
    assert filename_component("nul") == "_nul"
    assert filename_component("con.json").casefold() != filename_component("CON.json").casefold()
    assert filename_component("CON").casefold() != filename_component("con").casefold()
    assert filename_component("Com1").casefold() != filename_component("com1").casefold()
    assert filename_component("AUX") != filename_component("aux")
    # The length cap holds for reserved stems too, underscore included.
    assert len(filename_component("con." + "x" * 300)) <= 200
    assert len(filename_component("CON." + "x" * 300)) <= 200


def test_library_header_name_is_one_name_per_module() -> None:
    # splat-config and identify-library both append to this file; a hand-built
    # f"library_{module.lower()}.h" split a non-ASCII module across two headers.
    assert library_header_name("MSVCRT") == "library_msvcrt.h"
    assert library_header_name("CAFÉ") == library_header_name("CAFE\u0301")
    assert "/" not in library_header_name("../../etc")


def test_atomic_write_text_overwrite(tmp_path: Path) -> None:
    f = tmp_path / "test.txt"
    f.write_text("old")
    atomic_write_text(f, "new")
    assert f.read_text() == "new"


def test_atomic_write_text_identical_is_noop(tmp_path: Path) -> None:
    """A second write of the same bytes must not bump mtime (verify cache /
    git dirty).  Re-runs of catalog/gen-stubs/exports hit this path."""
    f = tmp_path / "same.txt"
    atomic_write_text(f, "stable\n")
    before = f.stat().st_mtime_ns
    atomic_write_text(f, "stable\n")
    assert f.read_text(encoding="utf-8") == "stable\n"
    assert f.stat().st_mtime_ns == before


def test_atomic_write_bytes_identical_is_noop(tmp_path: Path) -> None:
    """A second write of the same bytes must not bump mtime.

    ``postlink``, round-trip reassembly, and report sidecars all republish
    through :func:`atomic_write_bytes`.  A converged re-run has to leave the
    file alone; a different payload still replaces it.
    """
    from rebrew.utils import atomic_write_bytes

    f = tmp_path / "same.bin"
    atomic_write_bytes(f, b"stable")
    os.utime(f, ns=(1_000_000_000, 1_000_000_000))
    atomic_write_bytes(f, b"stable")
    assert f.read_bytes() == b"stable"
    assert f.stat().st_mtime_ns == 1_000_000_000
    # Same length, different bytes: the size guard must still compare content.
    atomic_write_bytes(f, b"staple")
    assert f.read_bytes() == b"staple"
    assert f.stat().st_mtime_ns != 1_000_000_000
    atomic_write_bytes(f, b"changed")
    assert f.read_bytes() == b"changed"
    assert f.stat().st_mtime_ns != 1_000_000_000


def test_atomic_write_text_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "test.txt"

    # Mock os.replace to fail to simulate crash during write
    def mock_replace(*args, **kwargs):
        raise OSError("Simulated crash")

    monkeypatch.setattr(os, "replace", mock_replace)

    with pytest.raises(OSError, match="Simulated crash"):
        atomic_write_text(f, "bad")

    # File shouldn't be touched/created
    assert not f.exists()
    # Temp file should be cleaned up by the exception handler
    assert list(tmp_path.iterdir()) == []


def test_atomic_write_bytes_replaces_readonly_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 0444 target is replaced when os.replace refuses it (Windows).

    POSIX replaces by directory permission; Windows DeleteFile honors the
    read-only attribute. Simulate that refusal: the writer must clear the
    owner write bit on the target and retry, landing at the final mode.
    """
    from rebrew.utils import atomic_write_bytes

    target = tmp_path / "meta.toml"
    target.write_bytes(b"old")
    target.chmod(0o444)
    real_replace = os.replace

    def _windows_replace(src: str | Path, dst: str | Path) -> None:
        path = Path(dst)
        if path.exists() and not path.is_symlink() and not path.stat().st_mode & 0o200:
            raise PermissionError(13, "Permission denied", str(dst))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _windows_replace)
    atomic_write_bytes(target, b"new-content", mode=0o444)
    assert target.read_bytes() == b"new-content"
    assert target.stat().st_mode & 0o777 == 0o444


def test_unlink_readonly_clears_write_bit_on_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """unlink_readonly retries after clearing write bit when unlink refused."""
    from rebrew.utils import unlink_readonly

    target = tmp_path / "meta.toml"
    target.write_bytes(b"x")
    target.chmod(0o444)
    real_unlink = Path.unlink

    def _windows_unlink(self: Path, missing_ok: bool = False) -> None:
        if self.exists() and not self.is_symlink() and not self.stat().st_mode & 0o200:
            raise PermissionError(13, "Permission denied", str(self))
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _windows_unlink)
    unlink_readonly(target)
    assert not target.exists()


class TestAtomicWriteLocked:
    def test_leaves_file_readonly(self, tmp_path: Path) -> None:
        from rebrew.utils import atomic_write_locked

        f = tmp_path / "meta.toml"
        atomic_write_locked(f, 'status = "EXACT"\n')
        assert f.read_text() == 'status = "EXACT"\n'
        assert (f.stat().st_mode & 0o777) == 0o444

    def test_failed_relock_is_reported(self, tmp_path: Path, monkeypatch, caplog) -> None:
        """Report a re-lock failure that leaves the store writable by its owner.

        os.replace installs the temp's 0644 inode, so the trailing chmod is
        the only thing restoring 0444.  A silent failure would leave every
        tool-owned metadata file editable by hand for the rest of the run.
        """
        import logging
        import os

        from rebrew import utils

        f = tmp_path / "meta.toml"
        real_chmod = os.chmod

        def _chmod(path, mode, *a, **kw):
            if Path(path) == f and mode == 0o444:
                raise OSError(30, "Read-only file system")
            return real_chmod(path, mode, *a, **kw)

        monkeypatch.setattr(utils.os, "chmod", _chmod)
        with caplog.at_level(logging.WARNING, logger="rebrew.utils"):
            utils.atomic_write_locked(f, 'status = "EXACT"\n')
        assert f.read_text() == 'status = "EXACT"\n'
        assert any("could not re-lock" in r.message for r in caplog.records)

    def test_rewrite_works_via_chmod_before(self, tmp_path: Path) -> None:
        """Repeated tool writes chmod writable before touching, so the lock
        never blocks the sanctioned path."""
        from rebrew.utils import atomic_write_locked

        f = tmp_path / "meta.toml"
        for i in range(3):
            atomic_write_locked(f, f"n = {i}\n")
            assert f.read_text() == f"n = {i}\n"
            assert (f.stat().st_mode & 0o777) == 0o444

    def test_direct_edit_fails_permission_denied(self, tmp_path: Path) -> None:
        """A hand edit of a locked file fails with Permission denied — the
        guard that stops agents from touching metadata directly."""
        import os

        if os.name != "posix":
            pytest.skip("permission semantics are POSIX-specific")
        from rebrew.utils import atomic_write_locked

        f = tmp_path / "meta.toml"
        atomic_write_locked(f, 'status = "EXACT"\n')
        with pytest.raises(PermissionError):
            f.write_text('status = "STUB"\n')

    def test_failed_rewrite_re_locks_readonly(self, tmp_path: Path, monkeypatch) -> None:
        """A write failure after chmod-writable must re-lock the existing file.

        Without the re-lock, a disk-full or interrupt left tool-owned metadata
        writable by their owner and broke the hand-edit guard.
        """
        import os

        if os.name != "posix":
            pytest.skip("permission semantics are POSIX-specific")
        from rebrew import utils as utils_mod
        from rebrew.utils import atomic_write_locked

        f = tmp_path / "meta.toml"
        atomic_write_locked(f, 'status = "EXACT"\n')
        assert (f.stat().st_mode & 0o777) == 0o444

        def _boom(filepath: Path, text: str, encoding: str = "utf-8") -> None:
            raise OSError("simulated write failure")

        monkeypatch.setattr(utils_mod, "atomic_write_text", _boom)
        with pytest.raises(OSError, match="simulated write failure"):
            atomic_write_locked(f, 'status = "STUB"\n')
        assert f.read_text() == 'status = "EXACT"\n'
        assert (f.stat().st_mode & 0o777) == 0o444


# ---------------------------------------------------------------------------
# filter_wine_stderr (canonical implementation in rebrew.compiler.compile)
# ---------------------------------------------------------------------------


class TestFilterWineStderr:
    def test_strips_wine_noise(self) -> None:
        from rebrew.compiler.compile import filter_wine_stderr

        noisy = "0042:err:ntdll:something broken\nreal error: missing ;\n"
        result = filter_wine_stderr(noisy)
        assert "err:ntdll" not in result
        assert "real error: missing ;" in result

    def test_strips_fixme_winediag(self) -> None:
        from rebrew.compiler.compile import filter_wine_stderr

        result = filter_wine_stderr("0042:fixme:winediag:test\nactual output")
        assert "fixme" not in result
        assert "actual output" in result

    def test_empty_string(self) -> None:
        from rebrew.compiler.compile import filter_wine_stderr

        assert filter_wine_stderr("") == ""

    def test_strips_libegl_dri3_noise(self) -> None:
        """Headless Xvfb compiles emit libEGL/DRI3 display noise with no
        [hex]: prefix — it must be stripped so a real compile error is not
        drowned (seen on wine-runtime MSVC 4.0/5.0 under Xvfb)."""
        from rebrew.compiler.compile import filter_wine_stderr

        noisy = (
            "libEGL warning: DRI3 error: Could not get DRI3 device\n"
            "libEGL warning: Ensure your X server supports DRI3 to get accelerated rendering\n"
            "f.c(3) : error C2143: syntax error\n"
        )
        result = filter_wine_stderr(noisy)
        assert "libEGL" not in result
        assert "DRI3" not in result
        assert "error C2143" in result


class TestReplaceLoneSurrogates:
    def test_surrogateescape_bytes_become_replacement_char(self) -> None:
        from rebrew.utils import replace_lone_surrogates

        assert replace_lone_surrogates("src/caf\udce9.c") == "src/caf\ufffd.c"
        assert replace_lone_surrogates("plain") == "plain"
        assert replace_lone_surrogates("caf\u00e9") == "caf\u00e9"
        # The point: a strict UTF-8 encoder accepts the result.
        replace_lone_surrogates("x\ud800y").encode("utf-8")


class TestFoldIdent:
    def test_nfd_matches_nfc_and_sharp_s_matches_ss(self) -> None:
        from rebrew.utils import fold_ident

        assert fold_ident("CAF\u00c9") == fold_ident("CAFE\u0301")
        assert fold_ident("stra\u00dfe") == fold_ident("STRASSE") == "strasse"
        assert fold_ident("SERVER") == fold_ident("server")

    def test_library_header_name_is_ascii_case_insensitive(self) -> None:
        from rebrew.utils import is_library_header_name

        assert is_library_header_name("library_foo.h")
        assert is_library_header_name("LIBRARY_FOO.H")
        assert is_library_header_name("Library_Foo.H")
        assert not is_library_header_name("library_foo.c")
        assert not is_library_header_name("foo.h")
        assert not is_library_header_name("xlibrary_foo.h")


class TestFoldHost:
    def test_trailing_dot_before_port_matches_without_dot(self) -> None:
        from rebrew.utils import fold_host

        assert fold_host("Example.COM.:8080") == fold_host("example.com:8080")
        assert fold_host("example.com.") == fold_host("example.com")
        assert fold_host("[::1]:8080") == "[::1]:8080"
        assert fold_host("stra\u00dfe.de") == fold_host("STRASSE.de")

    def test_punycode_label_matches_unicode_label(self) -> None:
        """The A-label and U-label spellings fold together, sharp s included.

        The stdlib ``idna`` codec maps sharp s to ``ss`` for the U-label
        but passes an all-ASCII ``xn--`` label through verbatim, so
        ``xn--fa-hia.de`` (punycode for ``faß.de``) must decode and
        re-encode to ``fass.de`` rather than stay distinct.
        """
        from rebrew.utils import fold_host

        assert fold_host("fa\u00df.de") == fold_host("xn--fa-hia.de") == "fass.de"
        assert fold_host("stra\u00dfe.de") == fold_host("xn--strae-oqa.de")
        assert fold_host("m\u00fcnchen.de") == fold_host("XN--MNCHEN-3YA.DE")

    def test_unicode_digit_port_is_not_an_ascii_port(self) -> None:
        """Arabic-Indic digits pass ``isdigit()`` but are not a port: IDNA must
        not mangle ``example.com:١٢٣`` into a punycode label."""
        from rebrew.utils import fold_host

        assert fold_host("example.com:\u0661\u0662\u0663") != "example.xn--com:-efggh"
        assert fold_host("example.com:123") == "example.com:123"

    def test_loopback_bind_host_spellings_match_config_gate(self) -> None:
        """Bind-side twin of ``config.env.is_loopback_host``: same strict shape.

        ``LOCALHOST``/``localhost.`` are loopback (folded), ``*.localhost``
        and a bidi confusable that ``fold_host`` would strip to ``localhost``
        are not.
        """
        from rebrew.utils import is_loopback_bind_host

        for good in (
            "localhost",
            "LOCALHOST",
            "LocalHost",
            "localhost.",
            "127.0.0.1",
            "::1",
            "[::1]",
        ):
            assert is_loopback_bind_host(good), good
        for bad in (
            "localhost.evil.com",
            "foo.localhost",
            "a.b.localhost",
            "l\u200eo\u200ecalhost",
            "local\u202eh\u200cost",
            "localhost\u200b",
            "8.8.8.8",
            "",
        ):
            assert not is_loopback_bind_host(bad), bad


class TestDeclaredLengthOverLimit:
    def test_ascii_digits_compared_without_overflow(self) -> None:
        from rebrew.utils import declared_length_over_limit

        assert declared_length_over_limit("3", 10) is False
        assert declared_length_over_limit("11", 10) is True
        assert declared_length_over_limit("9" * 5000, 10) is True
        assert declared_length_over_limit("00011", 10) is True
        assert declared_length_over_limit("0" * 5000, 10) is False

    def test_non_ascii_or_nonnumeric_is_not_over(self) -> None:
        from rebrew.utils import declared_length_over_limit

        assert declared_length_over_limit("\u00b2", 10) is False
        assert declared_length_over_limit("\u0661\u0662\u0663", 10) is False
        assert declared_length_over_limit("n/a", 10) is False
        assert declared_length_over_limit("", 10) is False


class TestDecodeHttpBody:
    def test_declared_charset_is_honoured(self) -> None:
        from rebrew.utils import decode_http_body

        body = "café £".encode("cp1252")
        headers = {"content-type": "text/plain; charset=windows-1252"}
        assert decode_http_body(body, headers) == "café £"

    def test_undeclared_defaults_to_utf8(self) -> None:
        from rebrew.utils import decode_http_body

        assert decode_http_body("café".encode(), {"content-type": "application/json"}) == "café"
        assert decode_http_body(b"hi", {}) == "hi"
        assert decode_http_body(b"hi", None) == "hi"

    def test_unknown_charset_falls_back_to_utf8(self) -> None:
        from rebrew.utils import decode_http_body

        headers = {"content-type": "text/plain; charset=bogus-xyz"}
        assert decode_http_body(b"caf\xc3\xa9", headers) == "café"

    def test_bom_outranks_declared_charset(self) -> None:
        from rebrew.utils import decode_http_body

        headers = {"content-type": "application/json; charset=windows-1252"}
        assert decode_http_body(b'\xef\xbb\xbf{"a": 1}', headers) == '{"a": 1}'
        body = '{"a": 1}'.encode("utf-16")
        assert decode_http_body(body, headers) == '{"a": 1}'

    def test_surrogate_charset_falls_back_to_utf8(self) -> None:
        from rebrew.utils import decode_http_body

        headers = {"content-type": "text/plain; charset=caf\udce9"}
        assert decode_http_body(b"caf\xc3\xa9", headers) == "café"


class TestAsciiSlug:
    def test_accents_keep_their_base_letter(self) -> None:
        from rebrew.utils import ascii_slug

        assert ascii_slug("Café") == "cafe"
        assert ascii_slug("Über") == "uber"
        assert ascii_slug("CAFÉ") == ascii_slug("CAFE\u0301") == "cafe"

    def test_sharp_s_expands(self) -> None:
        from rebrew.utils import ascii_slug

        assert ascii_slug("straße") == ascii_slug("STRASSE") == "strasse"

    def test_no_latin_left_is_empty_not_a_prefix(self) -> None:
        from rebrew.utils import ascii_slug

        assert ascii_slug("日本語") == ""
        assert ascii_slug("🎮") == ""


class TestArgvOperand:
    def test_dash_leading_relative_path_is_neutralised(self) -> None:
        from rebrew.utils import argv_operand

        assert argv_operand("-oEvil") == "./-oEvil"
        assert argv_operand(Path("--help")) == "./--help"

    def test_ordinary_paths_pass_through(self) -> None:
        from rebrew.utils import argv_operand

        assert argv_operand("game.exe") == "game.exe"
        assert argv_operand("/tmp/-oEvil") == "/tmp/-oEvil"
        assert argv_operand("../-oEvil") == "../-oEvil"


class TestSafeShlexSplit:
    def test_normal(self) -> None:
        from rebrew.utils import safe_shlex_split

        assert safe_shlex_split('/O2 "/I with space" /Gd') == ["/O2", "/I with space", "/Gd"]

    def test_unbalanced_quotes_fallback(self) -> None:
        from rebrew.utils import safe_shlex_split

        assert safe_shlex_split('/O2 "unbalanced /Gd') == ["/O2", '"unbalanced', "/Gd"]

    def test_escaped_space_and_backslash_still_collapse(self) -> None:
        from rebrew.utils import safe_shlex_split

        assert safe_shlex_split(r"-I/opt/My\ Tools/inc") == ["-I/opt/My Tools/inc"]
        assert safe_shlex_split(r"a\\b") == [r"a\b"]
        assert safe_shlex_split(r'"C:\\a"') == [r"C:\a"]

    @pytest.mark.parametrize(
        "command",
        [
            r"-DSTR=\"hello\"",
            r"-DVER=\"1.0\" -O2",
            r"-DNAME=\'x\'",
            r"-DPATH=\$ORIGIN",
            r"-DCMD=\`id\`",
            r'"-DMSG=\"hi there\""',
            r"-I/opt/My\ Tools -O1",
        ],
    )
    def test_posix_escapes_unescape_like_shlex(self, command: str) -> None:
        """Shell-escaped quotes, ``$`` and backticks split as 6.116.0's ``shlex.split`` did."""
        import shlex

        from rebrew.utils import safe_shlex_split

        assert safe_shlex_split(command) == shlex.split(command)

    def test_escaped_hash_is_not_a_comment(self) -> None:
        from rebrew.utils import safe_shlex_split

        # shlex.split(comments=True) parity: an escaped hash is a
        # literal in the token, not a comment start; an escaped
        # backslash before a hash still opens the comment.
        assert safe_shlex_split(r"a\#b", comments=True) == ["a#b"]
        assert safe_shlex_split(r"a\#b") == ["a#b"]
        assert safe_shlex_split(r"a\\#b", comments=True) == ["a\\"]

    def test_relative_windows_path_keeps_separators(self) -> None:
        from rebrew.utils import safe_shlex_split

        assert safe_shlex_split(r"/I inc\sub /Foobj\a.obj -DSTR=\"x\"") == [
            "/I",
            r"inc\sub",
            r"/Foobj\a.obj",
            '-DSTR="x"',
        ]

    @pytest.mark.parametrize(
        "argv",
        [
            ['/DSTR="hello"'],
            ['/DMSG="hi there"', "/O2"],
            [r"/DQ=a\"b"],
            [r'/DR=a\\"b'],
            [r"/IC:\Program Files\sdk" + "\\"],
        ],
    )
    def test_msvc_split_inverts_list2cmdline(self, argv: list[str]) -> None:
        """``subprocess.list2cmdline`` quotes by the MS C runtime rules cl.exe parses with."""
        import subprocess

        from rebrew.utils import safe_shlex_split

        command = r"/I..\inc " + subprocess.list2cmdline(argv)
        assert safe_shlex_split(command) == [r"/I..\inc", *argv]

    @pytest.mark.parametrize(
        ("command", "expected"),
        [
            (r"/I C:\sdk\include /O2", ["/I", r"C:\sdk\include", "/O2"]),
            (r"/IC:\VC98\include", [r"/IC:\VC98\include"]),
            (r"-I..\include /O2", [r"-I..\include", "/O2"]),
            (r"C:\tools\cl.exe /c ..\src\a.c", [r"C:\tools\cl.exe", "/c", r"..\src\a.c"]),
            (r"wine tools\msvc\CL.EXE", ["wine", r"tools\msvc\CL.EXE"]),
            (r'/I"C:\Program Files\sdk" /O2', [r"/IC:\Program Files\sdk", "/O2"]),
            (r'wine "tools/MS VC/CL.EXE"', ["wine", "tools/MS VC/CL.EXE"]),
        ],
    )
    def test_windows_backslash_paths_survive(self, command: str, expected: list[str]) -> None:
        """POSIX shlex treats ``\\`` as an escape and eats every separator in a
        Windows-spelled compiler path or include; those tokens stay literal."""
        from rebrew.utils import safe_shlex_split

        assert safe_shlex_split(command) == expected

    @pytest.mark.parametrize(
        "argv",
        [
            ["apos'x", r"C:\sdk\include"],
            [r"C:\Bob's Tools\sdk\cl.exe"],
        ],
    )
    def test_shlex_join_windows_mix_round_trips(self, argv: list[str]) -> None:
        """``shlex.join`` output (the compiler-command spelling) survives the
        Windows lane, including its ``'"'"'`` idiom for an embedded apostrophe."""
        import shlex

        from rebrew.utils import safe_shlex_split

        assert safe_shlex_split(shlex.join(argv)) == argv


class TestWatchFiles:
    def test_failed_run_reported_then_continues(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failing retest is reported (swallowed) and the loop keeps watching."""
        import time

        from rebrew.utils import watch_files

        f = tmp_path / "f.c"
        f.write_text("v1", encoding="utf-8")
        calls = {"n": 0}
        sleeps = {"n": 0}

        def _retest() -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("compile failed")

        def _sleep(s: float) -> None:
            sleeps["n"] += 1
            if sleeps["n"] == 1:
                f.write_text("v2", encoding="utf-8")  # first change → failing run
            elif sleeps["n"] == 2:
                f.write_text("v3", encoding="utf-8")  # second change → ok run
            else:
                raise KeyboardInterrupt

        monkeypatch.setattr(time, "sleep", _sleep)
        # watch_files catches KeyboardInterrupt itself ("Watch stopped.").
        watch_files([f], _retest, interval=0.01)
        # Exactly one run per edit: the failing run was swallowed (a third
        # sleep raises KeyboardInterrupt), so a loop that re-ran on a
        # spurious fingerprint change or skipped the second edit fails here.
        assert calls["n"] == 2


class TestStripCommentBlocks:
    def test_string_literal_slash_star_survives(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = 'const char *s = "a/*b";\nint code(void);\n'
        assert strip_comment_blocks(src) == 'const char *s = "a/*b";\nint code(void);'

    def test_nel_inside_literal_stays_on_one_line(self) -> None:
        # U+0085 is legal inside a C string literal.  str.splitlines breaks
        # there, and the "\n" join would rewrite it as a newline in the
        # generated preamble.
        from rebrew.utils import strip_comment_blocks

        src = 'const char *s = "a\u0085b";\nint code(void);\n'
        assert strip_comment_blocks(src) == 'const char *s = "a\u0085b";\nint code(void);'

    def test_crlf_source_lf_joins_terminator_free_lines(self) -> None:
        from rebrew.utils import strip_comment_blocks

        assert strip_comment_blocks("int x;\r\nint y;\r\n") == "int x;\nint y;"

    def test_other_quote_kind_inside_literal_does_not_close_it(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = "if (c == '\"') x = 1; /* a */\nconst char *s = \"it's\"; /* b */\n"
        assert strip_comment_blocks(src) == ("if (c == '\"') x = 1; \nconst char *s = \"it's\"; ")

    def test_same_line_comment_keeps_trailing_code(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = "int x = 1 /* init */ + 2;\n"
        stripped = strip_comment_blocks(src)
        assert "+ 2;" in stripped
        assert "init" not in stripped

    def test_multi_line_block_removed_code_kept(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = "/* a\n * b\n */\nint x;\n"
        assert strip_comment_blocks(src) == "int x;"

    def test_pointer_deref_not_mistaken_for_comment(self) -> None:
        from rebrew.utils import strip_comment_blocks

        assert strip_comment_blocks("*ptr = x;") == "*ptr = x;"

    def test_orphaned_continuation_lines_dropped(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = "*    Size: 26B\n*    Symbol: _a\nint code(void);\n"
        assert strip_comment_blocks(src) == "int code(void);"

    def test_code_after_multiline_block_close_kept(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = "/* a\n * b\n */ int x;\n"
        stripped = strip_comment_blocks(src)
        assert "int x;" in stripped
        assert "b" not in stripped.split("int x;")[0]

    def test_multiple_same_line_comments(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = "a = b /* c */ + d /* e */;\n"
        stripped = strip_comment_blocks(src)
        assert "a = b" in stripped and "+ d" in stripped and ";" in stripped
        assert "/*" not in stripped and "*/" not in stripped

    def test_line_comment_slash_star_does_not_open_block(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = "int x; // /* note\nint y;\n"
        stripped = strip_comment_blocks(src)
        assert "int x;" in stripped and "int y;" in stripped
        assert "note" not in stripped

    def test_string_slash_slash_preserved(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = 'const char *s = "a//b";\nint c;\n'
        assert strip_comment_blocks(src) == 'const char *s = "a//b";\nint c;'

    def test_multiline_string_close_marker_line_survives(self) -> None:
        """A ``*/`` on its own line inside a multi-line string is string content,
        not a comment close; the early ``stripped == "*/"`` check must not drop it."""
        from rebrew.utils import strip_comment_blocks

        src = 'const char *s = "foo\n*/\nbar";\nint x;\n'
        assert strip_comment_blocks(src) == 'const char *s = "foo\n*/\nbar";\nint x;'

    def test_multiline_string_star_line_survives(self) -> None:
        from rebrew.utils import strip_comment_blocks

        src = 'const char *s = "foo\n* note\nbar";\nint x;\n'
        assert strip_comment_blocks(src) == 'const char *s = "foo\n* note\nbar";\nint x;'

    def test_digit_separator_apostrophe_is_not_a_char_literal(self) -> None:
        """A C++ digit separator (1'000) must not open a char literal and
        hide the ``/* */`` after it."""
        from rebrew.utils import strip_comment_blocks

        assert strip_comment_blocks("int x = 1'000; /* c */ int y;") == "int x = 1'000;  int y;"


class TestStripBody:
    def test_char_literal_brace_is_not_the_body(self) -> None:
        from rebrew.utils import strip_body

        assert strip_body("int f(char c = '{') { return 1; }") == "int f(char c = '{')"

    def test_comment_brace_is_not_the_body(self) -> None:
        from rebrew.utils import strip_body

        assert strip_body("int f(void) /* { */ { return 1; }") == "int f(void) /* { */"

    def test_line_comment_runs_to_end_of_line_only(self) -> None:
        from rebrew.utils import strip_body

        # A "//" comment ends at the newline; the "{" on the next line is the
        # body delimiter.  Dropping it would hand BinSync a prototype that
        # still carries the whole body.
        assert strip_body("int f(void) // note { \n { return 1; }") == "int f(void) // note {"

    def test_line_comment_without_brace_still_finds_the_body(self) -> None:
        from rebrew.utils import strip_body

        assert (
            strip_body("int f(void)\n// trailing comment without brace\n{ return 1; }")
            == "int f(void)\n// trailing comment without brace"
        )

    def test_digit_separator_apostrophe_is_not_a_char_literal(self) -> None:
        from rebrew.utils import strip_body

        # A C++ digit separator (1'000) is not a quote: with an odd count the
        # scanner used to open a char literal at the apostrophe and swallow
        # the body brace, handing BinSync the whole definition.
        assert strip_body("int f(int x = 1'000) { return x; }") == "int f(int x = 1'000)"
        assert strip_body("unsigned x = 1'000; int f(void){}") == "unsigned x = 1'000; int f(void)"


class TestAtomicWriteParents:
    def test_creates_missing_parent_dirs(self, tmp_path: Path) -> None:
        from rebrew.utils import atomic_write_text

        target = tmp_path / "deep" / "nested" / "file.txt"
        atomic_write_text(target, "hello")
        assert target.read_text(encoding="utf-8") == "hello"


class TestAtomicWriteMode:
    """*mode* is the mode the installed inode carries, not a chmod applied after.

    A file holding a credential (the decomp.me claim-token ledger) is written
    0600, so the secret is never readable by another local user for the window
    between the write and a following chmod, nor for good if the process dies
    in that window.
    """

    def test_default_mode_is_applied(self, tmp_path: Path) -> None:
        from rebrew.utils import _DEFAULT_FILE_MODE, atomic_write_text

        target = tmp_path / "plain.txt"
        atomic_write_text(target, "hello")
        assert target.stat().st_mode & 0o777 == _DEFAULT_FILE_MODE

    def test_restrictive_mode_applies_on_first_write(self, tmp_path: Path) -> None:
        from rebrew.utils import atomic_write_text

        target = tmp_path / "secret.json"
        atomic_write_text(target, '{"claim_token": "tok"}', mode=0o600)
        assert target.stat().st_mode & 0o077 == 0

    def test_restrictive_mode_replaces_a_wider_existing_file(self, tmp_path: Path) -> None:
        """The temp inode carries *mode*, so rewriting tightens what is there."""
        from rebrew.utils import atomic_write_text

        target = tmp_path / "secret.json"
        atomic_write_text(target, "old", mode=0o600)
        target.chmod(0o644)
        atomic_write_text(target, "new", mode=0o600)
        assert target.stat().st_mode & 0o077 == 0
        assert target.read_text(encoding="utf-8") == "new"

    def test_restrictive_mode_applies_to_an_unchanged_file(self, tmp_path: Path) -> None:
        """The byte-identical short-circuit skips the replace, so it chmods."""
        from rebrew.utils import atomic_write_text

        target = tmp_path / "secret.json"
        atomic_write_text(target, "same", mode=0o600)
        target.chmod(0o644)
        atomic_write_text(target, "same", mode=0o600)
        assert target.stat().st_mode & 0o077 == 0

    def test_star_prefixed_close_line_ends_block(self) -> None:
        """A ` * comment */` closing line must close the block (the orphaned
        `* `-line drop must not swallow it while in_block)."""
        from rebrew.utils import strip_comment_blocks

        src = "/*\n * comment */\nint x;\n"
        assert strip_comment_blocks(src) == "int x;"


# ---------------------------------------------------------------------------
# Source encoding detection and preservation
# ---------------------------------------------------------------------------


class TestSourceEncoding:
    """Legacy-encoded C sources must round-trip without U+FFFD corruption."""

    def test_detect_utf8(self) -> None:
        assert detect_source_encoding("int x; // héllo\n".encode()) == "utf-8"

    def test_detect_cp1252(self) -> None:
        # 'é' in cp1252 is a single byte 0xE9, invalid as UTF-8.
        data = "// Café menu\n".encode("cp1252")
        assert detect_source_encoding(data) == "cp1252"

    def test_detect_shift_jis(self) -> None:
        data = "// 日本語コメント\n".encode("shift_jis")
        assert detect_source_encoding(data) == "shift_jis"

    def test_detect_shift_jis_kana_only(self) -> None:
        data = "// テスト\n".encode("shift_jis")
        assert detect_source_encoding(data) == "shift_jis"

    def test_detect_shift_jis_halfwidth_kana(self) -> None:
        data = "// ｱｲ\n".encode("shift_jis")
        assert detect_source_encoding(data) == "shift_jis"

    def test_cp1252_accent_is_not_read_as_katakana(self) -> None:
        """A CP1252 Latin source must not be detected as Shift-JIS.

        A CP1252 byte sequence can also decode as Shift-JIS and round-trip
        without changing the bytes, even though it displays different text.
        The kana check distinguishes the encodings.
        """
        data = "// naïve café “quoted”\n".encode("cp1252")
        assert detect_source_encoding(data) == "cp1252"
        assert data.decode("cp1252") == "// naïve café “quoted”\n"

    def test_detect_utf8_bom_is_sig(self) -> None:
        assert detect_source_encoding(b"\xef\xbb\xbfint x;\n") == "utf-8-sig"

    def test_detect_utf16_bom(self) -> None:
        for text in ("int f(void) { return 1; }\n", "int f;\n"):
            raw = text.encode("utf-16")
            assert detect_source_encoding(raw) == "utf-16"
            assert raw.decode(detect_source_encoding(raw)) == text
        raw_be = b"\xfe\xff" + "int f;\n".encode("utf-16-be")
        assert raw_be.decode(detect_source_encoding(raw_be)) == "int f;\n"

    def test_detect_utf32_bom(self) -> None:
        raw = "int f;\n".encode("utf-32")
        assert detect_source_encoding(raw) == "utf-32"
        assert raw.decode(detect_source_encoding(raw)) == "int f;\n"

    def test_detect_cp932_nec_specials(self) -> None:
        raw = "// ①② test\n".encode("cp932")
        assert detect_source_encoding(raw) == "cp932"
        assert raw.decode(detect_source_encoding(raw)) == "// ①② test\n"

    def test_detect_bom_with_legacy_bytes_decodes_strictly(self) -> None:
        """BOM + CP1252 payload must not make strict decoders crash.

        Concrete input: BOM then ``caf\\xe9``. Returning ``utf-8-sig``
        unconditionally made ``raw.decode(enc)`` raise in organization and
        binary-name decoding.
        """
        raw = b"\xef\xbb\xbf// caf\xe9\n"
        encoding = detect_source_encoding(raw)
        assert raw.decode(encoding).endswith("café\n")

    def test_read_source_text_bom_with_legacy_bytes(self, tmp_path: Path) -> None:
        from rebrew.utils import read_source_text

        f = tmp_path / "mixed.c"
        f.write_bytes(b"\xef\xbb\xbf// caf\xe9\nint f(void) { return 1; }\n")
        text, _encoding = read_source_text(f)
        assert "café" in text

    def test_read_json_text_strips_bom(self, tmp_path: Path) -> None:
        f = tmp_path / "cache.json"
        f.write_bytes(b'\xef\xbb\xbf{"cached": "caf\xc3\xa9"}\n')
        assert read_json_text(f) == '{"cached": "café"}\n'

    def test_read_json_text_preserves_crlf(self, tmp_path: Path) -> None:
        """CRLF must survive, as in read_toml_text (compare-vs-canonical)."""
        f = tmp_path / "cache.json"
        f.write_bytes(b'{"cached": 1}\r\n')
        assert read_json_text(f) == '{"cached": 1}\r\n'

    def test_bom_leading_marker_parses_and_survives_write_back(self, tmp_path: Path) -> None:
        """A Notepad-saved BOM must not hide the first ``// FUNCTION:`` line."""
        from rebrew.utils import atomic_write_text, read_source_text

        f = tmp_path / "bom.c"
        f.write_bytes(b"\xef\xbb\xbf// FUNCTION: TEST 0x1000\nint f(void) { return 1; }\n")
        text, encoding = read_source_text(f)
        assert not text.startswith("\ufeff")
        assert encoding == "utf-8-sig"
        atomic_write_text(f, text.replace("return 1", "return 2"), encoding=encoding)
        assert (
            f.read_bytes() == b"\xef\xbb\xbf// FUNCTION: TEST 0x1000\nint f(void) { return 2; }\n"
        )

    def test_read_compile_source_preserves_cp1252_bytes(self, tmp_path: Path) -> None:
        """Compile-path read must keep 0xE9 as a surrogate, not Unicode é.

        Concrete input: ``char *s = "Caf\\xe9";`` on disk as cp1252.  Decoding
        via read_source_text then writing UTF-8 would turn the literal into
        UTF-8 ``Caf\\xc3\\xa9`` and break byte-identical MSVC matching.
        """
        f = tmp_path / "legacy.c"
        original = b'char *s = "Caf\xe9";\n'
        f.write_bytes(original)
        text = read_compile_source(f)
        assert "\udce9" in text  # lone surrogate for byte 0xE9
        assert "Café" not in text
        out = tmp_path / "staged.c"
        atomic_write_text(out, text, encoding="utf-8", errors="surrogateescape")
        assert out.read_bytes() == original

    def test_read_compile_source_preserves_crlf(self, tmp_path: Path) -> None:
        """CRLF must survive the compile read on every platform.

        Text mode without ``newline=""`` translates CRLF to LF (universal
        newlines), so on Windows a CRLF source silently became LF and a
        write-back changed its line endings.
        """
        f = tmp_path / "crlf.c"
        original = b"int f(void) { return 1; }\r\nint g;\r\n"
        f.write_bytes(original)
        assert read_compile_source(f) == original.decode("utf-8")

    def test_atomic_write_text_surrogateescape_roundtrip(self, tmp_path: Path) -> None:
        """GA best.c writes must accept surrogateescaped compile seeds."""
        f = tmp_path / "best.c"
        text = b"void f(void){int x=\x93;}\n".decode("utf-8", "surrogateescape")
        atomic_write_text(f, text, encoding="utf-8", errors="surrogateescape")
        assert f.read_bytes() == b"void f(void){int x=\x93;}\n"

    def test_read_write_roundtrip_cp1252(self, tmp_path: Path) -> None:
        f = tmp_path / "legacy.c"
        original = b"// FUNCTION: GAME 0x1000\n// Caf\xe9 comment\nint f(void) { return 1; }\n"
        f.write_bytes(original)

        text, encoding = read_source_text(f)
        assert encoding == "cp1252"
        assert "Café" in text
        atomic_write_text(f, text.replace("Café", "Cafe+1"), encoding=encoding)
        # Non-ASCII byte survives byte-for-byte; only the intended edit changed.
        assert f.read_bytes() == original.replace(b"Caf\xe9", b"Cafe+1")

    def test_read_write_roundtrip_shift_jis(self, tmp_path: Path) -> None:
        f = tmp_path / "jpn.c"
        original = (
            b"// FUNCTION: GAME 0x2000\n// \x93\xfa\x96{\x8c\xea\nint f(void) { return 1; }\n"
        )
        f.write_bytes(original)

        text, encoding = read_source_text(f)
        assert encoding == "shift_jis"
        atomic_write_text(f, text + "// tail\n", encoding=encoding)
        assert f.read_bytes().startswith(original)

    def test_read_write_roundtrip_cp1252_undefined_byte(self, tmp_path: Path) -> None:
        """0x81 is undefined in CP1252: read must not raise, write-back must
        reproduce the file byte-for-byte.

        Regression: the cp1252 fallback decoded 0x81 to U+FFFD, and the
        write-back (``encoding="cp1252"``) then raised UnicodeEncodeError,
        so ``rebrew source rename`` crashed on such a source.
        """
        f = tmp_path / "legacy.c"
        # 0x81 followed by a space: not a valid Shift-JIS pair, and not CP1252.
        original = b"// FUNCTION: GAME 0x1000\n// \x81 caf\xe9\n"
        f.write_bytes(original)
        text, encoding = read_source_text(f)
        assert encoding == "latin-1"
        assert "\ufffd" not in text
        atomic_write_text(f, text, encoding=encoding)
        assert f.read_bytes() == original

    def test_read_random_bytes_does_not_crash(self, tmp_path: Path) -> None:
        """Binary garbage in a source file must not crash the tolerant reader."""
        import random

        rng = random.Random(12)
        f = tmp_path / "garbage.c"
        for _ in range(50):
            raw = bytes(rng.randrange(256) for _ in range(400))
            f.write_bytes(raw)
            text, encoding = read_source_text(f)
            assert encoding in {"utf-8", "shift_jis", "cp1252", "latin-1"}
            assert text == raw.decode(encoding, errors="replace")


class TestSourceTextMemo:
    """A cached source must never be served after the file changed, whether
    the change went through :func:`atomic_write_text` or a rebuild that
    pushed the evicted entry out of the LRU."""

    def test_write_invalidates_memo(self, tmp_path: Path) -> None:
        f = tmp_path / "a.c"
        f.write_text("// one\n", encoding="utf-8")
        assert read_source_text(f)[0] == "// one\n"
        atomic_write_text(f, "// two\n", encoding="utf-8")
        assert read_source_text(f)[0] == "// two\n"

    def test_repeated_reads_are_stable(self, tmp_path: Path) -> None:
        f = tmp_path / "b.c"
        f.write_text("// body\n", encoding="utf-8")
        for _ in range(3):
            assert read_source_text(f)[0] == "// body\n"
        clear_source_text_memo()
        assert read_source_text(f)[0] == "// body\n"

    def test_byte_budget_evicts_the_oldest_body(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One oversized source must not pin the heap alongside every other read."""
        import rebrew.utils as utils

        monkeypatch.setattr(utils, "_SOURCE_TEXT_MEMO_MAX_BYTES", 64)
        utils.clear_source_text_memo()
        old = tmp_path / "old.c"
        new = tmp_path / "new.c"
        old.write_text("a" * 40, encoding="utf-8")
        new.write_text("b" * 40, encoding="utf-8")
        # Age both past the racily-clean window: a fresh stat-keyed memo is
        # never trusted or published, so the budget path needs aged files.
        for aged in (old, new):
            os.utime(aged, ns=(1_000_000_000, 1_000_000_000))
        read_source_text(old)
        old_stat = old.stat()
        assert (
            utils.cached_source_bytes(
                old, old_stat.st_mtime_ns, old_stat.st_size, old_stat.st_ino, old_stat.st_ctime_ns
            )
            is not None
        )
        read_source_text(new)
        new_stat = new.stat()
        assert (
            utils.cached_source_bytes(
                new, new_stat.st_mtime_ns, new_stat.st_size, new_stat.st_ino, new_stat.st_ctime_ns
            )
            is not None
        )
        assert (
            utils.cached_source_bytes(
                old, old_stat.st_mtime_ns, old_stat.st_size, old_stat.st_ino, old_stat.st_ctime_ns
            )
            is None
        )

    def test_second_pass_does_not_reread(self, tmp_path: Path) -> None:
        """A tree larger than the old 512 cap must stay cached for the rescan."""
        import rebrew.utils as utils

        n = 600
        paths = []
        for i in range(n):
            path = tmp_path / f"f{i}.c"
            path.write_text(f"int f{i}(void) {{ return {i}; }}\n", encoding="utf-8")
            # Age past the racily-clean window: fresh files are re-read.
            os.utime(path, ns=(1_000_000_000, 1_000_000_000))
            paths.append(path)
        utils.clear_source_text_memo()
        reads = 0
        real = Path.read_bytes

        def counting(self: Path, *args: object, **kwargs: object) -> bytes:
            nonlocal reads
            reads += 1
            return real(self, *args, **kwargs)

        Path.read_bytes = counting  # type: ignore[method-assign]
        try:
            for path in paths:
                read_source_text(path)
            first = reads
            for path in paths:
                read_source_text(path)
        finally:
            Path.read_bytes = real  # type: ignore[method-assign]
            utils.clear_source_text_memo()
        assert first == n
        assert reads == n

    def test_source_hash_reuses_cached_bytes(self, tmp_path: Path) -> None:
        """A hash after read_source_text must not open the file again."""
        from rebrew.verify.hash import clear_source_memo, source_hash

        path = tmp_path / "hashed.c"
        path.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        # Age past the racily-clean window: fresh files are re-read.
        os.utime(path, ns=(1_000_000_000, 1_000_000_000))
        clear_source_text_memo()
        clear_source_memo()
        read_source_text(path)
        reads = 0
        real = Path.read_bytes

        def counting(self: Path, *args: object, **kwargs: object) -> bytes:
            nonlocal reads
            reads += 1
            return real(self, *args, **kwargs)

        Path.read_bytes = counting  # type: ignore[method-assign]
        try:
            digest = source_hash(path)
        finally:
            Path.read_bytes = real  # type: ignore[method-assign]
            clear_source_text_memo()
            clear_source_memo()
        assert reads == 0
        assert len(digest) == 64

    def test_out_of_band_edit_is_not_served_stale(self, tmp_path: Path) -> None:
        f = tmp_path / "c.c"
        f.write_text("// old\n", encoding="utf-8")
        assert read_source_text(f)[0] == "// old\n"
        # A rebuild bumps inode/size, so the stat fingerprint misses the cache.
        f.unlink()
        f.write_text("// new and longer\n", encoding="utf-8")
        assert read_source_text(f)[0] == "// new and longer\n"


class TestWritableTempDir:
    """Sandbox dirs must live on a real-disk, container-visible location —
    and never directly in the home directory (cache sandboxes go under
    $XDG_CACHE_HOME/rebrew/tmp or ~/.cache/rebrew/tmp so stragglers stay
    out of ~)."""

    def test_creates_prefixed_dir(self) -> None:
        from rebrew.compiler.temp_dirs import writable_temp_dir

        d = writable_temp_dir("rebrew_test_")
        try:
            assert d.is_dir()
            assert d.name.startswith("rebrew_test_")
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)

    def test_created_under_allowed_parents(self) -> None:
        import tempfile

        from rebrew.compiler.temp_dirs import writable_temp_dir

        xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
        cache_root = Path(xdg) if xdg else Path.home() / ".cache"
        allowed = {
            cache_root / "rebrew" / "tmp",
            Path(__file__).resolve().parents[1] / ".cache",
            Path(tempfile.gettempdir()),
        }
        d = writable_temp_dir("rebrew_test_")
        try:
            assert d.parent in allowed, f"temp dir escaped to {d.parent}"
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)

    def test_honors_xdg_cache_home(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler.temp_dirs import writable_temp_dir

        xdg = tmp_path / "xdg-cache"
        monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
        d = writable_temp_dir("rebrew_test_")
        try:
            assert d.parent == xdg / "rebrew" / "tmp"
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)

    def test_ignores_relative_xdg_cache_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A relative XDG_CACHE_HOME is invalid per the XDG spec: use ~/.cache."""
        from rebrew.compiler.temp_dirs import writable_temp_dir

        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("XDG_CACHE_HOME", "rel-cache")
        d = writable_temp_dir("rebrew_test_")
        try:
            assert d.is_absolute()
            assert not (tmp_path / "rel-cache").exists()
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)

    def test_no_home_raises_oserror(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A passwd-less container running as a bare uid must not raise RuntimeError.

        ``Path.home()`` raises ``RuntimeError`` when neither ``HOME`` nor a passwd
        entry names a home.  ``writable_temp_dir`` documents OSError as its only
        failure, so an unconverted RuntimeError escapes its candidate loop and
        fails every compile with a traceback instead of the fix.
        """
        from rebrew.compiler.temp_dirs import writable_temp_dir, xdg_cache_home

        monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
        monkeypatch.delenv("HOME", raising=False)
        monkeypatch.setattr(Path, "home", _raise_no_home)
        with pytest.raises(OSError):
            xdg_cache_home()
        with pytest.raises(OSError):
            writable_temp_dir("rebrew_test_")

    def test_not_directly_in_home(self) -> None:
        from rebrew.compiler.temp_dirs import writable_temp_dir

        d = writable_temp_dir("rebrew_test_")
        try:
            assert d.parent != Path.home()
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)

    def test_wheel_install_skips_install_tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without a source checkout, fall through to the system temp dir,
        never into the interpreter's lib/ (the wheel install prefix)."""
        import tempfile

        blocked = tmp_path / "file"
        blocked.write_text("")
        monkeypatch.setenv("XDG_CACHE_HOME", str(blocked))
        monkeypatch.setattr(temp_dirs, "SOURCE_CHECKOUT", None)
        d = temp_dirs.writable_temp_dir("rebrew_test_")
        try:
            assert d.parent == Path(tempfile.gettempdir())
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)

    def test_wheel_install_has_no_vendored_tools(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.utils as utils

        monkeypatch.setattr(utils, "SOURCE_CHECKOUT", None)
        assert utils.find_install_tool("tools/diec") is None

    def test_skips_tmpfs_candidate_when_real_disk_required(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """DOSBox cannot drive a tmpfs mount, so a tmpfs XDG_CACHE_HOME is
        skipped rather than preferred: the probe, not the candidate order,
        enforces the constraint."""
        import tempfile

        ram = tmp_path / "ram-cache"
        real = tmp_path / "disk-cache"
        monkeypatch.setenv("XDG_CACHE_HOME", str(ram))
        monkeypatch.setattr(temp_dirs, "SOURCE_CHECKOUT", None)
        monkeypatch.setattr(temp_dirs, "on_ram_filesystem", lambda p: p.is_relative_to(ram))
        monkeypatch.setattr(tempfile, "gettempdir", lambda: str(real))
        d = temp_dirs.writable_temp_dir("rebrew_test_", require_real_disk=True)
        try:
            assert d.parent == real
            assert not list(ram.glob("rebrew_test_*"))
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)

    def test_all_tmpfs_candidates_fail_loud(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No real-disk candidate is an error naming the constraint, not a
        tmpfs dir handed back to fail later inside DOSBox."""

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "ram"))
        monkeypatch.setattr(temp_dirs, "SOURCE_CHECKOUT", None)
        monkeypatch.setattr(temp_dirs, "on_ram_filesystem", lambda p: True)
        with pytest.raises(OSError, match="real disk"):
            temp_dirs.writable_temp_dir("rebrew_test_", require_real_disk=True)

    def test_tmpfs_tolerated_without_the_requirement(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The plain workdir callers (docker mounts, host compilers) are fine
        on tmpfs, so the default must not reject it."""

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
        monkeypatch.setattr(temp_dirs, "on_ram_filesystem", lambda p: True)
        d = temp_dirs.writable_temp_dir("rebrew_test_")
        try:
            assert d.is_dir()
        finally:
            import shutil

            shutil.rmtree(d, ignore_errors=True)


class TestOnRamFilesystem:
    """The tmpfs probe reads /proc/self/mountinfo and picks the longest
    matching mount point."""

    def test_matches_a_mountinfo_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        table = tmp_path / "mountinfo"
        table.write_text(
            "36 25 0:32 / / rw,relatime - ext4 /dev/sda1 rw\n"
            "99 25 0:99 / /run/user/1000 rw,nosuid - tmpfs tmpfs rw,size=163840k\n"
        )
        monkeypatch.setattr(temp_dirs, "_MOUNTINFO", table)
        assert temp_dirs.on_ram_filesystem(Path("/run/user/1000/sandbox")) is True
        assert temp_dirs.on_ram_filesystem(Path("/var/tmp/sandbox")) is False

    def test_nested_mount_wins_over_parent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A tmpfs bind mount under a real-disk parent must be reported as
        tmpfs: the longest mount point is the one that applies."""

        table = tmp_path / "mountinfo"
        table.write_text(
            "36 25 0:32 / / rw,relatime - ext4 /dev/sda1 rw\n"
            "99 25 0:99 / /home/u/.cache/ram rw,nosuid - tmpfs tmpfs rw,size=163840k\n"
        )
        monkeypatch.setattr(temp_dirs, "_MOUNTINFO", table)
        assert temp_dirs.on_ram_filesystem(Path("/home/u/.cache/ram/rebrew")) is True
        assert temp_dirs.on_ram_filesystem(Path("/home/u/.cache/disk/rebrew")) is False

    def test_octal_escaped_mount_point(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The kernel escapes space/tab/newline/backslash in a mount point."""

        table = tmp_path / "mountinfo"
        table.write_text("99 25 0:99 / /mnt/my\\040ram rw,nosuid - tmpfs tmpfs rw\n")
        monkeypatch.setattr(temp_dirs, "_MOUNTINFO", table)
        assert temp_dirs.on_ram_filesystem(Path("/mnt/my ram/x")) is True

    def test_missing_mountinfo_assumes_real_disk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A namespace without /proc cannot be probed; refusing every dir
        there would break the common case."""

        monkeypatch.setattr(temp_dirs, "_MOUNTINFO", tmp_path / "absent")
        assert temp_dirs.on_ram_filesystem(tmp_path) is False


class TestRemoveTempDir:
    def test_removes_dir(self, tmp_path: Path) -> None:
        from rebrew.compiler.temp_dirs import remove_temp_dir

        d = tmp_path / "sandbox"
        d.mkdir()
        (d / "t.c").write_text("int x;\n")
        remove_temp_dir(d)
        assert not d.exists()

    def test_repeated_cleanup(self, tmp_path: Path) -> None:
        from rebrew.compiler.temp_dirs import remove_temp_dir

        d = tmp_path / "sandbox"
        d.mkdir()
        (d / "t.c").write_text("int x;\n")
        remove_temp_dir(d, delay=0)
        remove_temp_dir(d, delay=0)
        assert not d.exists()

    def test_retry_after_directory_removed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import errno
        import shutil

        from rebrew.compiler.temp_dirs import remove_temp_dir

        d = tmp_path / "sandbox"
        d.mkdir()
        (d / "t.c").write_text("int x;\n")
        rmtree = shutil.rmtree
        calls = 0

        def remove_then_fail(path: Path, **kwargs: object) -> None:
            nonlocal calls
            calls += 1
            rmtree(path)
            raise OSError(errno.EBUSY, "Device or resource busy")

        monkeypatch.setattr(shutil, "rmtree", remove_then_fail)
        remove_temp_dir(d, retries=2, delay=0)
        assert calls == 2
        assert not d.exists()

    def test_raises_when_never_removable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shutil

        from rebrew.compiler.temp_dirs import remove_temp_dir

        d = tmp_path / "sandbox"
        d.mkdir()

        def always_busy(*args: object, **kwargs: object) -> None:
            raise OSError("Device or resource busy")

        monkeypatch.setattr(shutil, "rmtree", always_busy)
        with pytest.raises(OSError, match="busy"):
            remove_temp_dir(d, retries=1)

    def test_retry_gap_goes_through_the_injected_sleep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The unmount race is replayed from virtual time, not from a real wait."""
        import errno
        import shutil

        from rebrew.compiler.temp_dirs import remove_temp_dir

        d = tmp_path / "sandbox"
        d.mkdir()
        rmtree = shutil.rmtree
        calls = 0

        def busy_once_then_free(path: Path, **kwargs: object) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError(errno.EBUSY, "Device or resource busy")
            rmtree(path)

        monkeypatch.setattr(shutil, "rmtree", busy_once_then_free)
        naps: list[float] = []
        remove_temp_dir(d, retries=3, delay=0.2, sleep=naps.append)
        assert calls == 2
        assert naps == [0.2]


class TestParseIntLiteral:
    def test_hex_prefix(self) -> None:
        from rebrew.utils import parse_int_literal

        assert parse_int_literal("0x10") == 16
        assert parse_int_literal("0X1F") == 31
        assert parse_int_literal("-0x10") == -16
        assert parse_int_literal("+0x10") == 16

    def test_decimal_by_default(self) -> None:
        from rebrew.utils import parse_int_literal

        assert parse_int_literal("10") == 10

    def test_explicit_base(self) -> None:
        from rebrew.utils import parse_int_literal

        assert parse_int_literal("10", base=16) == 16
        assert parse_int_literal("0x10", base=8) == 16

    def test_strips_whitespace(self) -> None:
        from rebrew.utils import parse_int_literal

        assert parse_int_literal("  12 ") == 12

    def test_invalid_raises(self) -> None:
        from rebrew.utils import parse_int_literal

        with pytest.raises(ValueError, match="not a base-10 integer"):
            parse_int_literal("nope")
        with pytest.raises(ValueError, match="not a base-10 integer"):
            parse_int_literal("")
        with pytest.raises(ValueError, match="not a base-10 integer"):
            parse_int_literal("1_0")
        with pytest.raises(ValueError, match="not a base-8 integer"):
            parse_int_literal("1_0", base=8)
        # Past the interpreter digit limit: same parser-owned message,
        # never the raw conversion-limit leak.
        with pytest.raises(ValueError, match="not a base-10 integer"):
            parse_int_literal("9" * 5000)


class TestTryParseInt:
    """The size/VA fallback every metadata reader leans on: a bool, a
    truncated float (``12.9``) or ``inf`` must read as absent (``None``),
    never as ``1``/``12``/``OverflowError`` — see the callers that do
    ``try_parse_int(...) or 0``."""

    def test_passes_through_ints_and_integral_floats(self) -> None:
        from rebrew.utils import try_parse_int

        assert try_parse_int(7) == 7
        assert try_parse_int(0) == 0
        assert try_parse_int(-3) == -3
        assert try_parse_int(2.0) == 2
        assert try_parse_int(-4.0) == -4

    def test_rejects_bool_nonintegral_and_nonfinite(self) -> None:
        from rebrew.utils import try_parse_int

        assert try_parse_int(True) is None
        assert try_parse_int(False) is None
        assert try_parse_int(2.9) is None
        assert try_parse_int(12.9) is None
        assert try_parse_int(float("inf")) is None
        assert try_parse_int(float("-inf")) is None
        assert try_parse_int(float("nan")) is None
        assert try_parse_int(None) is None

    def test_rejects_float_past_exact_int_range(self) -> None:
        from rebrew.utils import try_parse_int

        # Past 2**53 a float cannot name every integer: int(float(2**60 + 1))
        # is 2**60, so the conversion invents a VA/size nobody wrote.
        assert try_parse_int(float(2**53)) == 2**53
        assert try_parse_int(float(2**53 + 2)) is None
        assert try_parse_int(12345678901234567890.0) is None
        assert try_parse_int(1e308) is None
        assert try_parse_int(-(2.0**54)) is None

    def test_strings_go_through_parse_int_literal(self) -> None:
        from rebrew.utils import try_parse_int

        assert try_parse_int("12") == 12
        assert try_parse_int(" 12 ") == 12
        assert try_parse_int("-5") == -5
        assert try_parse_int("0x10") == 16
        assert try_parse_int("12", base=16) == 18
        assert try_parse_int("1_0") is None
        assert try_parse_int("") is None
        assert try_parse_int("nope") is None
        assert try_parse_int("\u0661\u0662") is None

    def test_clamped_nonneg_int_clamps_negative_and_unusable(self) -> None:
        from rebrew.utils import clamped_nonneg_int

        assert clamped_nonneg_int(7) == 7
        assert clamped_nonneg_int(0) == 0
        assert clamped_nonneg_int(-5) == 0
        assert clamped_nonneg_int("-5") == 0
        assert clamped_nonneg_int("16") == 16
        assert clamped_nonneg_int("0x10") == 16
        assert clamped_nonneg_int(None) == 0
        assert clamped_nonneg_int(True) == 0
        assert clamped_nonneg_int(12.9) == 0
        assert clamped_nonneg_int(float("inf")) == 0


class TestParseDecimalInt:
    """Decimal-only env-knob parsing: ``0x10`` is a typo there, not 16."""

    def test_decimal_signs_and_whitespace(self) -> None:
        from rebrew.utils import parse_decimal_int

        assert parse_decimal_int("12") == 12
        assert parse_decimal_int("-5") == -5
        assert parse_decimal_int("+5") == 5
        assert parse_decimal_int(" 12 ") == 12

    def test_hex_underscore_and_garbage_raise(self) -> None:
        from rebrew.utils import parse_decimal_int

        for bad in ("0x10", "0X10", "-0x10", "1_0", "", "nope", "\u0661\u0662"):
            with pytest.raises(ValueError, match="not a base-10 integer"):
                parse_decimal_int(bad)


class TestParseFiniteFloat:
    """Finite-float twin of TestParseDecimalInt: no float() lax spellings."""

    def test_plain_spellings_parse(self) -> None:
        from rebrew.utils import parse_finite_float

        assert parse_finite_float("1.5") == 1.5
        assert parse_finite_float(" 1.5 ") == 1.5
        assert parse_finite_float("-2") == -2.0
        assert parse_finite_float("+0.5") == 0.5
        assert parse_finite_float(".5") == 0.5
        assert parse_finite_float("1e3") == 1000.0

    def test_lax_and_non_finite_spellings_raise(self) -> None:
        from rebrew.utils import parse_finite_float

        for bad in (
            "1_0.5",
            "1_0",
            "\u0661\u0662.\u0665",
            "\uff11\uff12",
            "nan",
            "inf",
            "-inf",
            "1e999",
            "0x10",
            "",
            "nope",
        ):
            with pytest.raises(ValueError, match="not a finite float"):
                parse_finite_float(bad)

    def test_header_q_refuses_lax_spellings(self) -> None:
        from rebrew.utils import parse_header_q

        assert parse_header_q(["q=0.5"]) == 0.5
        assert parse_header_q(["q=\u0661"]) == 0.0
        assert parse_header_q(["q=0.9_9"]) == 0.0


class TestAsciiFoldPreserveCase:
    def test_case_preserved_and_accents_dropped(self) -> None:
        from rebrew.utils import ascii_fold_preserve_case

        assert ascii_fold_preserve_case("Café") == "Cafe"
        assert ascii_fold_preserve_case("Sleep") == "Sleep"
        assert ascii_fold_preserve_case("CAFÉ") == "CAFE"
        assert ascii_fold_preserve_case("café") == "cafe"

    def test_nfc_and_nfd_unify(self) -> None:
        import unicodedata

        from rebrew.utils import ascii_fold_preserve_case

        assert ascii_fold_preserve_case(unicodedata.normalize("NFD", "Café")) == "Cafe"
        assert ascii_fold_preserve_case(unicodedata.normalize("NFC", "Café")) == "Cafe"


class TestParseCIntegerLiteral:
    def test_c_radix_and_suffix(self) -> None:
        from rebrew.utils import parse_c_integer_literal

        assert parse_c_integer_literal("0x10") == 16
        assert parse_c_integer_literal("0x10u") == 16
        assert parse_c_integer_literal("0x10UL") == 16
        assert parse_c_integer_literal("010") == 8
        assert parse_c_integer_literal("010u") == 8
        assert parse_c_integer_literal("10") == 10
        assert parse_c_integer_literal("08") == 8
        assert parse_c_integer_literal("-0x10") == -16

    def test_rejects_non_integers(self) -> None:
        from rebrew.utils import parse_c_integer_literal

        with pytest.raises(ValueError, match="not a base-10 integer"):
            parse_c_integer_literal("N")
        with pytest.raises(ValueError, match="not a base-10 integer"):
            parse_c_integer_literal("\u0661\u0662")
        with pytest.raises(ValueError, match="not a C integer constant"):
            parse_c_integer_literal("'a'")
        with pytest.raises(ValueError, match="not a C integer constant"):
            parse_c_integer_literal("")
        with pytest.raises(ValueError, match="not a C integer constant"):
            parse_c_integer_literal("0x")
        with pytest.raises(ValueError, match="not a base-10 integer"):
            parse_c_integer_literal("1.5")


class TestTomlWriteRecovery:
    @pytest.mark.parametrize("store", ["functions", "data"])
    @pytest.mark.parametrize("failure", ["read", "backup"])
    def test_failed_recovery_does_not_overwrite_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, store: str, failure: str
    ) -> None:
        from rebrew.metadata.data import set_data_field
        from rebrew.metadata.functions import update_field

        path = tmp_path / f"rebrew-{store}.toml"
        original = b"{broken" if failure == "backup" else b'["SERVER.0x2000"]\nsize = 80\n'
        path.write_bytes(original)
        error = PermissionError(f"{failure} denied for {path}")
        if failure == "read":
            read_text = Path.read_text

            def _read(self: Path, *args: Any, **kwargs: Any) -> str:
                if self == path:
                    raise error
                return read_text(self, *args, **kwargs)

            monkeypatch.setattr(Path, "read_text", _read)
        else:
            replace = os.replace

            def _replace(src: Path, dst: Path) -> None:
                if src == path:
                    raise error
                replace(src, dst)

            monkeypatch.setattr(os, "replace", _replace)

        writer = update_field if store == "functions" else set_data_field
        expected = ValueError if failure == "backup" else OSError
        message = (
            "refusing to overwrite unparseable" if failure == "backup" else f"{failure} denied"
        )
        with pytest.raises(expected, match=message):
            writer(tmp_path, 0x1000, "size", 42, "SERVER")

        assert path.read_bytes() == original
        assert not list(tmp_path.glob("*.corrupt"))

    @pytest.mark.parametrize("internal", [False, True])
    def test_unexpected_parser_failure_does_not_move_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, internal: bool
    ) -> None:
        import tomlkit
        from tomlkit.exceptions import InternalParserError

        from rebrew.utils import load_toml_for_write

        path = tmp_path / "metadata.toml"
        original = "size = 80\n"
        path.write_text(original, encoding="utf-8")
        error = (
            InternalParserError(1, 1, "parser failed")
            if internal
            else RuntimeError("parser failed")
        )

        def _parse(text: str) -> None:
            raise error

        monkeypatch.setattr(tomlkit, "parse", _parse)
        with pytest.raises(type(error), match="parser failed"):
            load_toml_for_write(path, "metadata")
        assert path.read_text(encoding="utf-8") == original
        assert not list(tmp_path.glob("*.corrupt"))

    @pytest.mark.parametrize("original", [b"size = ", b"\xff"])
    def test_corrupt_content_is_preserved_before_recovery(
        self, tmp_path: Path, original: bytes
    ) -> None:
        from rebrew.utils import load_toml_for_write

        path = tmp_path / "metadata.toml"
        path.write_bytes(original)
        assert load_toml_for_write(path, "metadata") == {}
        assert path.with_suffix(".toml.corrupt").read_bytes() == original
        assert not path.exists()

    def test_missing_store_starts_empty(self, tmp_path: Path) -> None:
        from rebrew.utils import load_toml_for_write

        path = tmp_path / "missing.toml"
        assert load_toml_for_write(path, "metadata") == {}
        assert not path.exists()


class TestPreserveCorrupt:
    def test_first_salvage_uses_plain_suffix(self, tmp_path: Path) -> None:
        from rebrew.utils import preserve_corrupt

        path = tmp_path / "meta.toml"
        path.write_text("broken", encoding="utf-8")
        backup = preserve_corrupt(path)
        assert backup == tmp_path / "meta.toml.corrupt"
        assert backup is not None and backup.read_text(encoding="utf-8") == "broken"
        assert not path.exists()

    def test_second_salvage_does_not_clobber(self, tmp_path: Path) -> None:
        from rebrew.utils import preserve_corrupt

        first = tmp_path / "meta.toml"
        first.write_text("first", encoding="utf-8")
        assert preserve_corrupt(first) == tmp_path / "meta.toml.corrupt"

        second = tmp_path / "meta.toml"
        second.write_text("second", encoding="utf-8")
        backup = preserve_corrupt(second)
        assert backup is not None
        assert backup != tmp_path / "meta.toml.corrupt"
        assert backup.name.startswith("meta.toml.")
        assert backup.name.endswith(".corrupt")
        assert (tmp_path / "meta.toml.corrupt").read_text(encoding="utf-8") == "first"
        assert backup.read_text(encoding="utf-8") == "second"

    def test_same_second_collision_keeps_both(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A wall-clock step-back that reuses a prior suffix must not overwrite."""
        from rebrew.utils import preserve_corrupt

        plain = tmp_path / "meta.toml.corrupt"
        plain.write_text("kept", encoding="utf-8")
        # Force every candidate onto one pre-existing ns name, then free the bump.
        taken = tmp_path / "meta.toml.100.corrupt"
        taken.write_text("earlier", encoding="utf-8")
        calls = {"n": 0}

        def fake_time_ns() -> int:
            calls["n"] += 1
            return 100

        monkeypatch.setattr("rebrew.utils.time.time_ns", fake_time_ns)
        path = tmp_path / "meta.toml"
        path.write_text("newest", encoding="utf-8")
        backup = preserve_corrupt(path)
        assert backup == tmp_path / "meta.toml.101.corrupt"
        assert taken.read_text(encoding="utf-8") == "earlier"
        assert backup is not None and backup.read_text(encoding="utf-8") == "newest"

    def test_corrupt_suffix_is_the_wall_clock_under_a_build_epoch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A salvage name records when the file was set aside, never the build epoch."""
        from rebrew.utils import preserve_corrupt

        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
        monkeypatch.setattr("rebrew.utils.time.time_ns", lambda: 100)
        plain = tmp_path / "meta.toml.corrupt"
        plain.write_text("kept", encoding="utf-8")
        path = tmp_path / "meta.toml"
        path.write_text("newest", encoding="utf-8")
        backup = preserve_corrupt(path)
        assert backup == tmp_path / "meta.toml.100.corrupt"

    def test_exhausted_corrupt_slots_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every free-slot candidate occupied must raise, not hang forever."""
        from rebrew.utils import preserve_corrupt

        plain = tmp_path / "meta.toml.corrupt"
        plain.write_text("kept", encoding="utf-8")
        monkeypatch.setattr("rebrew.utils.time.time_ns", lambda: 1)
        # Path.exists is True for every candidate (plain + ns bumps).
        monkeypatch.setattr(Path, "exists", lambda self: True)
        path = tmp_path / "meta.toml"
        path.write_text("newest", encoding="utf-8")
        with pytest.raises(OSError, match="no free .corrupt slot"):
            preserve_corrupt(path)

    def test_corrupt_preservation_fsyncs_file_and_parent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The salvage rename must be durable, not merely visible.

        The ``.corrupt`` copy is the only surviving bytes of a store about
        to be rebuilt; without fsyncing the file and its parent directory a
        power loss after the rename can take both the live store and its
        salvage. Pin both syncs, in order, around the rename.
        """
        import os as _os

        from rebrew.utils import preserve_corrupt

        path = tmp_path / "meta.toml"
        path.write_text("broken", encoding="utf-8")
        events: list[str] = []
        real_fsync = _os.fsync

        def recording_fsync(fd: int) -> None:
            events.append("fsync")
            real_fsync(fd)

        monkeypatch.setattr(_os, "fsync", recording_fsync)
        real_replace = Path.replace

        def recording_replace(self: Path, target: Path) -> Path:
            events.append("replace")
            return real_replace(self, target)

        monkeypatch.setattr(Path, "replace", recording_replace)
        backup = preserve_corrupt(path)
        assert backup.read_text(encoding="utf-8") == "broken"
        assert events[:3] == ["fsync", "replace", "fsync"]


def _assert_grandchild_killed(pidfile: Path) -> None:
    """Poll until the pid in *pidfile* is gone or a zombie; kill it on failure.

    A missing or empty *pidfile* means the group kill landed before the
    grandchild recorded itself, so it is already dead.
    """
    text = pidfile.read_text(encoding="utf-8") if pidfile.exists() else ""
    if not text.strip():
        return
    pid = int(text)
    stat = Path(f"/proc/{pid}/stat")

    def _alive() -> bool:
        try:
            return stat.read_text(encoding="utf-8").rsplit(") ", 1)[1][0] != "Z"
        except FileNotFoundError, ProcessLookupError:
            return False

    deadline = time.monotonic() + 5
    try:
        while _alive():
            assert time.monotonic() < deadline, "grandchild outlived the timeout kill"
            time.sleep(0.02)
    finally:
        with contextlib.suppress(ProcessLookupError, OSError):
            sigkill = getattr(signal, "SIGKILL", getattr(signal, "SIGTERM", 9))
            os.kill(pid, sigkill)


class TestRunProcessGroup:
    def test_refuses_shell_and_executable_kwargs(self) -> None:
        """The argv helper must not let kwargs reintroduce a shell/binary swap."""
        # Pass the forbidden kwarg through a dict so the literal never
        # appears: the guard, not a linter exemption, is the control.
        shell_kw: dict[str, Any] = {"shell": True}
        with pytest.raises(ValueError, match="shell"):
            run_process_group(["echo"], capture_output=True, timeout=10, **shell_kw)
        with pytest.raises(ValueError, match="executable"):
            run_process_group(["echo"], capture_output=True, timeout=10, executable="/bin/sh")

    @pytest.mark.skipif(os.name != "posix", reason="SIGTERM and sessions are POSIX")
    def test_a_sigterm_while_the_child_starts_still_stops_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``ops call``'s SIGTERM exit, raised after ``Popen`` started the child but before
        the stop handler held it, used to leave the child running."""
        from rebrew.ops import _exit_on_signal

        started: list[subprocess.Popen[Any]] = []
        real_popen = subprocess.Popen

        def popen_then_sigterm(cmd: list[str], **kwargs: Any) -> subprocess.Popen[Any]:
            proc = real_popen(cmd, **kwargs)
            started.append(proc)
            signal.raise_signal(signal.SIGTERM)
            return proc

        monkeypatch.setattr(subprocess, "Popen", popen_then_sigterm)
        previous = signal.signal(signal.SIGTERM, _exit_on_signal)
        try:
            with pytest.raises(SystemExit) as stopped:
                run_process_group(["sleep", "30"], timeout=30)
        finally:
            signal.signal(signal.SIGTERM, previous)
            leftover = started[0] if started else None
            child_ran_on = leftover is not None and leftover.poll() is None
            if child_ran_on:
                leftover.kill()
                leftover.wait(timeout=10)
        assert stopped.value.code == 128 + signal.SIGTERM
        assert not child_ran_on

    def test_returns_output_and_returncode(self) -> None:
        r = run_process_group(
            ["sh", "-c", "echo out; echo err >&2; exit 3"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert (r.returncode, r.stdout, r.stderr) == (3, "out\n", "err\n")

    def test_new_session_only_on_posix(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """``start_new_session`` is POSIX-only; Windows CPython ignores it.

        ``run_process_group`` must not pass it there (a caller-supplied one
        still wins), and must pass it on POSIX so the group kill works.
        """
        seen: dict[str, Any] = {}

        class _Proc:
            def __init__(self) -> None:
                self.args: list[str] = []
                self.returncode = 0
                self.stdout: Any = None
                self.stderr: Any = None
                self.stdin: Any = None

            def communicate(
                self, _input: Any = None, timeout: float | None = None
            ) -> tuple[None, None]:
                return (None, None)

        def fake_popen(cmd: list[str], **kwargs: Any) -> _Proc:
            seen.update(kwargs)
            return _Proc()

        monkeypatch.setattr(subprocess, "Popen", fake_popen)
        monkeypatch.setattr(os, "name", "nt")
        run_process_group(["true"], capture_output=True, timeout=10)
        assert "start_new_session" not in seen
        seen.clear()
        run_process_group(["true"], capture_output=True, timeout=10, start_new_session=False)
        assert seen["start_new_session"] is False  # caller-supplied wins even on nt
        monkeypatch.setattr(os, "name", "posix")
        seen.clear()
        run_process_group(["true"], capture_output=True, timeout=10)
        assert seen["start_new_session"] is True

    def test_input_reaches_stdin(self) -> None:
        r = run_process_group(
            ["sh", "-c", "cat"],
            input=b"hello\n",
            capture_output=True,
            timeout=10,
        )
        assert r.returncode == 0
        assert r.stdout == b"hello\n"

    def test_timeout_kills_grandchildren(self, tmp_path: Path) -> None:
        """A driver's background child must die with it on timeout, not
        keep running as an orphan (plain subprocess.run kills only the
        direct child)."""
        pidfile = tmp_path / "grandchild.pid"
        script = f"sh -c 'echo $$ > \"{pidfile}\"; exec sleep 30' & wait"
        with pytest.raises(subprocess.TimeoutExpired):
            run_process_group(["sh", "-c", script], capture_output=True, timeout=1)
        _assert_grandchild_killed(pidfile)

    def test_timeout_kills_detached_pipe_holder(self, tmp_path: Path) -> None:
        """A setsid grandchild holding stdout must die without pinning the caller.

        Group-kill misses a child that already left the session. Waiting on
        the pipe it inherited then blocks until that child exits.
        """
        pidfile = tmp_path / "detached.pid"
        script = (
            "import os, time\n"
            "from pathlib import Path\n"
            "pidfile = Path(os.environ['REBREW_TEST_PIDFILE'])\n"
            "r, w = os.pipe()\n"
            "if os.fork() == 0:\n"
            "    os.close(r)\n"
            "    os.setsid()\n"
            "    pidfile.write_text(str(os.getpid()))\n"
            "    os.write(w, b'x')\n"
            "    os.close(w)\n"
            "    time.sleep(120)\n"
            "    raise SystemExit(0)\n"
            "os.close(w)\n"
            "os.read(r, 1)\n"
            "os.close(r)\n"
            "time.sleep(120)\n"
        )
        env = os.environ.copy()
        env["REBREW_TEST_PIDFILE"] = str(pidfile)
        caught: list[BaseException] = []

        def _run() -> None:
            try:
                run_process_group(
                    [sys.executable, "-c", script],
                    capture_output=True,
                    timeout=1,
                    env=env,
                )
            except BaseException as exc:
                caught.append(exc)

        worker = threading.Thread(target=_run)
        worker.start()
        worker.join(15)
        stuck = worker.is_alive()
        try:
            if stuck:
                text = pidfile.read_text() if pidfile.exists() else ""
                if text.strip():
                    with contextlib.suppress(ProcessLookupError, OSError, ValueError):
                        os.kill(int(text), signal.SIGKILL)
                worker.join(5)
            else:
                _assert_grandchild_killed(pidfile)
        finally:
            text = pidfile.read_text() if pidfile.exists() else ""
            if text.strip():
                with contextlib.suppress(ProcessLookupError, OSError, ValueError):
                    os.kill(int(text), signal.SIGKILL)
        assert not stuck
        assert len(caught) == 1
        assert isinstance(caught[0], subprocess.TimeoutExpired)


class TestSha256File:
    def test_streamed_digest(self, tmp_path: Path) -> None:
        import hashlib

        from rebrew.utils import sha256_file

        sample = tmp_path / "data.bin"
        payload = b"hello world" * 100_000
        sample.write_bytes(payload)
        assert sha256_file(sample) == hashlib.sha256(payload).hexdigest()

    def test_second_hash_of_unchanged_file_does_not_reread(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        from rebrew.utils import sha256_file

        sample = tmp_path / "data.bin"
        payload = b"hello world" * 100_000
        sample.write_bytes(payload)
        # Age past the racily-clean window so the memo may publish. utime
        # ages mtime but leaves ctime fresh (and ctime cannot be aged), so
        # force the non-racy verdict the aged mtime alone used to imply.
        import rebrew.utils as utils_mod

        monkeypatch.setattr(utils_mod, "is_racy_stat", lambda _ns: False)
        old_ns = time.time_ns() - 10 * 10**9
        st = sample.stat()
        os.utime(sample, ns=(st.st_atime_ns, old_ns))
        assert sha256_file(sample) == hashlib.sha256(payload).hexdigest()
        real_open = Path.open
        opens: list[Path] = []

        def counted(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self == sample:
                opens.append(self)
            return real_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", counted)
        assert sha256_file(sample) == hashlib.sha256(payload).hexdigest()
        assert opens == []

    def test_replace_rereads_but_racy_same_size_rewrite_is_rehashed(self, tmp_path: Path) -> None:
        import hashlib

        from rebrew.utils import sha256_file

        sample = tmp_path / "data.bin"
        payload = b"hello world" * 100_000
        sample.write_bytes(payload)
        old_ns = time.time_ns() - 10 * 10**9
        st = sample.stat()
        os.utime(sample, ns=(st.st_atime_ns, old_ns))
        assert sha256_file(sample) == hashlib.sha256(payload).hexdigest()
        # Atomic replace (new inode) must miss the memo.
        replacement = tmp_path / "replacement.bin"
        new_payload = b"HELLO WORLD" * 100_000
        replacement.write_bytes(new_payload)
        st = replacement.stat()
        os.utime(replacement, ns=(st.st_atime_ns, old_ns))
        replacement.replace(sample)
        assert sha256_file(sample) == hashlib.sha256(new_payload).hexdigest()
        # In-place same-size rewrite at a fresh mtime: racy, so re-hashed.
        with sample.open("r+b") as stream:
            stream.write(payload)
        assert sha256_file(sample) == hashlib.sha256(payload).hexdigest()

    def test_missing_file_raises_and_is_not_memoized(self, tmp_path: Path) -> None:
        import hashlib

        from rebrew.utils import sha256_file, sha256_file_or_none

        missing = tmp_path / "missing.bin"
        with pytest.raises(OSError):
            sha256_file(missing)
        assert sha256_file_or_none(missing) is None
        missing.write_bytes(b"now present")
        assert sha256_file(missing) == hashlib.sha256(b"now present").hexdigest()


class TestFilesEqual:
    def test_same_path_still_raises_when_missing(self, tmp_path: Path) -> None:
        # The same-path shortcut must not invent equality for a file that
        # does not exist: the docstring promises OSError like the reads.
        from rebrew.utils import files_equal

        missing = tmp_path / "missing.bin"
        with pytest.raises(OSError):
            files_equal(missing, missing)

    def test_same_existing_path_is_equal(self, tmp_path: Path) -> None:
        from rebrew.utils import files_equal

        sample = tmp_path / "data.bin"
        sample.write_bytes(b"payload")
        assert files_equal(sample, sample)


class TestMd5File:
    def test_md5_file_usedforsecurity_false(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        from rebrew.utils import md5_file

        sample = tmp_path / "data.bin"
        sample.write_bytes(b"hello world")
        created_flags: list[bool] = []
        real_md5 = hashlib.md5

        def _fake_md5(*args: object, **kwargs: object) -> object:
            created_flags.append(bool(kwargs.get("usedforsecurity", True)))
            return real_md5(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(hashlib, "md5", _fake_md5)
        res = md5_file(sample)
        assert res == real_md5(b"hello world").hexdigest()
        assert created_flags == [False]


class TestFloorPct:
    def test_never_rounds_a_miss_up_to_100(self) -> None:
        assert floor_pct(2809, 2810) == 99.9
        assert floor_pct(99996, 100000, 2) == 99.99

    def test_exact_decimal_survives_float_error(self) -> None:
        assert floor_pct(573, 1000) == 57.3  # 57.3 * 10 is 572.999... in binary

    def test_large_denominator_never_rounds_up_to_next_tenth(self) -> None:
        # 3000/3000001 = 0.09999996...%: the float product 100*ratio*10
        # rounds to 1.0, so flooring in floats read 0.1. Exact integer
        # counts floor to 0.0.
        assert floor_pct(3000, 3000001) == 0.0
        assert floor_pct(1334002, 2000003) == 66.6

    def test_float_share_floors_its_decimal(self) -> None:
        # A share k/n computed in float sits up to an ulp below its decimal;
        # flooring the binary value read 7/10 as 69.9%. The float share
        # floors like its counts, and one truly below a tenth still floors.
        for count, total in [(7, 10), (29, 100), (249, 250), (9, 1000), (11, 1000), (57, 100)]:
            assert floor_pct(count / total, 1.0) == floor_pct(count, total)
        assert floor_pct(0.7, 1.0) == 70.0
        assert floor_pct(3000 / 3000001, 1.0) == 0.0

    def test_stored_percent_floors_its_decimal(self) -> None:
        # whole=100: part is already a percent stored through JSON, so
        # 99.6 floors to 99.6, not 99.5 (its exact binary value is below).
        assert floor_pct(99.6, 100) == 99.6
        assert floor_pct(57.3, 100.0) == 57.3
        assert floor_pct(99.95, 100) == 99.9

    def test_zero_whole(self) -> None:
        assert floor_pct(5, 0) == 0.0

    def test_non_finite_and_negative_inputs(self) -> None:
        nan = float("nan")
        inf = float("inf")
        for args in [(nan, 100), (inf, 100), (100, nan), (inf, inf), (-5, 100), (5, -100)]:
            assert floor_pct(*args) == 0.0

    def test_large_magnitudes_do_not_overflow_before_division(self) -> None:
        # 100 * part overflows near float max; dividing first keeps the
        # 58.8% / 90.9% / 100% figures instead of raising OverflowError.
        assert floor_pct(1e308, 1.7e308) == 58.8
        assert floor_pct(1e308, 1.1e308) == 90.9
        assert floor_pct(1.7e308, 1.7e308) == 100.0

    def test_huge_ints_do_not_raise_overflow_error(self) -> None:
        # math.isfinite(10**400) raises OverflowError. Dividing the two
        # large integers first keeps their ratio representable as a float.
        assert floor_pct(10**400, 10**400) == 100.0
        assert floor_pct(10**400, 2 * 10**400) == 50.0

    def test_huge_ratio_saturates_instead_of_crashing(self) -> None:
        # 10**500 / 10**100 overflows int/int to float (OverflowError at
        # the division, not in isfinite): the share is far above 100%, so
        # saturate like the float-overflow path instead of crashing.
        assert floor_pct(10**500, 10**100) == 1000000.0

    def test_bool_counts_are_not_percents(self) -> None:
        # JSON true/false in a hand-edited cache must not read as 1/100 or
        # invert the ratio (50/True == 5000%).
        assert floor_pct(True, 100) == 0.0
        assert floor_pct(50, True) == 0.0
        assert floor_pct(True, True) == 0.0

    def test_floor_places_huge_places_clamps(self) -> None:
        # Unclamped 10**places hung for seconds/OOM; clamps like floor_pct.
        from rebrew.utils import floor_places

        assert floor_places(1.005, 10**7) == 1.005
        assert floor_places(-1.005, 10**7) == -1.005
        assert floor_places(10**400, 4) == 0.0


class TestFloorPlaces:
    def test_huge_int_reads_unmeasured_instead_of_raising(self) -> None:
        # units / scale raises OverflowError past float range; a corrupt
        # confidence/score row must read 0.0, not crash the report.
        assert floor_places(10**400, 2) == 0.0
        assert floor_places(-(10**400), 2) == 0.0

    def test_absurd_places_clamp_instead_of_hanging(self) -> None:
        # 10**places is built before scaling; clamp like floor_pct.
        assert floor_places(1.23456789, 1000000) == floor_places(1.23456789, 6)

    def test_display_flooring_never_rounds_up_to_the_gate(self) -> None:
        # Score tables format at 1dp/2dp but gate on the finer raw value:
        # ``:.1f``/``:.2f`` round to nearest, so 94.999999 reads 95.0 and
        # 0.099 reads 0.10 — at/over the gate the raw value missed.
        # Flooring at display precision first keeps the reading on the
        # raw value's side of the threshold.
        assert f"{floor_places(94.999999, 1):.1f}" == "94.9"
        assert f"{floor_places(99.99, 1):.1f}" == "99.9"
        assert f"{floor_places(0.099, 2):.2f}" == "0.09"
        assert f"{floor_places(0.0951, 2):.2f}" == "0.09"


class TestReadCappedBody:
    def test_closes_response_on_declared_over_limit(self) -> None:
        closed: list[bool] = []

        class _Resp:
            def __init__(self) -> None:
                self.headers = {"content-length": "999999"}

            def iter_bytes(self):  # type: ignore[no-untyped-def]
                yield b"x" * 100

            def close(self) -> None:
                closed.append(True)

        assert read_capped_body(_Resp(), 200) is None  # type: ignore[arg-type]
        assert closed == [True]

    def test_closes_response_on_midstream_over_limit(self) -> None:
        closed: list[bool] = []

        class _Resp:
            def __init__(self) -> None:
                self.headers: dict[str, str] = {}

            def iter_bytes(self):  # type: ignore[no-untyped-def]
                yield b"x" * 100
                yield b"x" * 150

            def close(self) -> None:
                closed.append(True)

        assert read_capped_body(_Resp(), 200) is None  # type: ignore[arg-type]
        assert closed == [True]

    def test_tolerates_response_without_close(self) -> None:
        class _Resp:
            def __init__(self) -> None:
                self.headers: dict[str, str] = {}

            def iter_bytes(self):  # type: ignore[no-untyped-def]
                yield b"ok"

        assert read_capped_body(_Resp(), 200) == b"ok"  # type: ignore[arg-type]

    def test_close_failure_never_masks_the_body(self) -> None:
        class _Resp:
            def __init__(self) -> None:
                self.headers: dict[str, str] = {}

            def iter_bytes(self):  # type: ignore[no-untyped-def]
                yield b"ok"

            def close(self) -> None:
                raise RuntimeError("close wedged")

        assert read_capped_body(_Resp(), 200) == b"ok"  # type: ignore[arg-type]


class TestClipSpan:
    def test_last_start_is_never_clipped(self) -> None:
        # Nothing follows the last known start, so its size is taken as given.
        assert clip_span([0x1000, 0x2000], 0x2000, 0x40) == 0x40

    def test_run_past_the_next_start_is_cut_at_it(self) -> None:
        # A discoverer that missed a start: 0x1000 must not run through 0x1100.
        assert clip_span([0x1000, 0x1100], 0x1000, 0x200) == 0x100

    def test_size_ending_inside_the_gap_is_untouched(self) -> None:
        assert clip_span([0x1000, 0x1100], 0x1000, 0x20) == 0x20

    def test_a_function_never_clips_against_its_own_start(self) -> None:
        # The va itself is in the list; clipping must look strictly forward.
        assert clip_span([0x1000, 0x1000, 0x1100], 0x1000, 0x200) == 0x100

    def test_no_starts_leaves_the_size_alone(self) -> None:
        assert clip_span([], 0x1000, 0x200) == 0x200

    def test_clipped_sizes_never_double_count_the_neighbour(self) -> None:
        """The invariant clip_span exists for: a size that overruns the next
        start would make the summed coverage exceed the real extent."""
        starts = [0x1000, 0x1010, 0x1040]
        raw = [(0x1000, 0x40), (0x1010, 0x80)]  # the second overruns 0x1040
        clipped = [(va, clip_span(starts, va, size)) for va, size in raw]
        assert clipped == [(0x1000, 0x10), (0x1010, 0x30)]
        assert sum(size for _, size in clipped) == starts[-1] - starts[0]

    def test_batch_lanes_match_scalar_clip_on_every_lane(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """At/above the numpy threshold lanes equal scalar ``clip_span``.

        ``clip_spans_batch`` switches at ``MERGED_SPAN_NP_THRESHOLD`` rows
        to searchsorted lanes, and ``_clip_to_next_start`` trusts them for
        every caller size once there are >=4096 functions. Wrong lanes
        double-count or over-report coverage, so every row -- below, at
        and above the threshold, duplicate starts, no starts, and values
        past int64 (the lanes fall back to scalar there) -- must match
        the scalar form exactly.
        """
        monkeypatch.setattr("rebrew.utils.MERGED_SPAN_NP_THRESHOLD", 4096)
        import random

        import rebrew.utils as utils

        rng = random.Random(3)
        threshold = utils.MERGED_SPAN_NP_THRESHOLD
        for n in (0, 1, threshold - 1, threshold, threshold + 1, threshold + 904):
            for _ in range(6):
                starts = sorted(rng.randint(-100, 100_000) for _ in range(rng.randint(0, 50)))
                vas = [rng.randint(-100, 100_000) for _ in range(n)]
                sizes = [rng.randint(0, 5_000) for _ in range(n)]
                want = [clip_span(starts, va, size) for va, size in zip(vas, sizes, strict=True)]
                got = clip_spans_batch(starts, vas, sizes)
                assert got == want, n
                # Planted fault: dropping the first lane must fail the compare.
                if n > 1:
                    assert got != want[1:]
        # Empty starts at threshold size: every size passes through.
        vas = [10] * (threshold + 1)
        assert clip_spans_batch([], vas, [7] * len(vas)) == [7] * len(vas)
        # Values past int64: the vector cast overflows and the scalar
        # lane must answer, lane for lane, at both sides of the threshold.
        huge_starts = [0, 10]
        for n in (3, threshold + 1):
            vas = [2**63] * n
            want = [clip_span(huge_starts, va, 100) for va in vas]
            assert clip_spans_batch(huge_starts, vas, [100] * n) == want, n

    def test_concurrent_first_probe_publishes_numpy_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Concurrent first ``clip_spans_batch`` calls share one locked probe.

        Publishing the checked flag before the module let a peer observe
        checked-with-no-module and stay on the scalar lane for the process
        life.  Reset the shared pair under its lock, race the probe, and
        require numpy published if it imports at all.
        """
        import threading

        from thread_util import join_all

        import rebrew.utils as utils

        starts = list(range(0, 9000, 2))
        vas = list(range(0, 9000, 2))
        sizes = [10] * len(vas)
        want = [clip_span(starts, va, size) for va, size in zip(vas, sizes, strict=True)]
        monkeypatch.setattr(utils, "MERGED_SPAN_NP_THRESHOLD", 4096)
        utils.restore_numpy_module_state((False, None))
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _work() -> None:
            try:
                assert clip_spans_batch(starts, vas, sizes) == want
            except BaseException as exc:  # collected, asserted empty below
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_work) for _ in range(16)]
        for thread in threads:
            thread.start()
        join_all(threads)
        assert errors == []
        checked, mod = utils.numpy_module_state()
        assert checked is True
        try:
            import numpy as np
        except ImportError:
            assert mod is None
        else:
            assert mod is np


class TestMergedSpanBytes:
    def test_overlapping_spans_count_once(self) -> None:
        # Two names for one address, plus a neighbour that overlaps the first.
        assert merged_span_bytes([(0x1000, 0x1010), (0x1008, 0x1020)]) == 0x20

    def test_empty_and_inverted_spans_are_dropped(self) -> None:
        assert merged_span_bytes([]) == 0
        assert merged_span_bytes([(0x10, 0x10), (0x20, 0x18)]) == 0

    def test_section_clips_and_never_exceeds_it(self) -> None:
        spans = [(0x1000, 0x1100)]
        assert merged_span_bytes(spans, (0x1000, 0x10)) == 0x10
        assert merged_span_bytes(spans, (0x2000, 0x10)) == 0

    def test_numpy_lanes_match_scalar_on_random_spans(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """At/above the numpy threshold the lanes equal the scalar merge.

        ``merged_span_bytes`` switches to numpy accumulates at the threshold;
        the scalar reference below is the plain sort-and-merge. Random
        overlapping, inverted and negative-start spans at both sides of
        the threshold, with and without a section clip, must agree
        exactly — a lane drift here miscounts accounted bytes.
        """
        monkeypatch.setattr("rebrew.utils.MERGED_SPAN_NP_THRESHOLD", 4096)
        import random

        def _scalar(ranges, section=None):
            if section is not None:
                va, size = section
                limit = va + size
                spans = [
                    (s, e) for s, e in ((max(a, va), min(b, limit)) for a, b in ranges) if e > s
                ]
            else:
                spans = [r for r in ranges if r[1] > r[0]]
            if not spans:
                return 0
            spans.sort()
            cur_start, cur_end = spans[0]
            total = 0
            for start, end in spans[1:]:
                if start <= cur_end:
                    cur_end = max(cur_end, end)
                else:
                    total += cur_end - cur_start
                    cur_start, cur_end = start, end
            return total + (cur_end - cur_start)

        rng = random.Random(1)
        for n in (4096, 4097, 5000, 10000):
            for _ in range(2):
                ranges = []
                for _i in range(n):
                    start = rng.randint(-100, 100000)
                    ranges.append((start, start + rng.randint(-10, 5000)))
                for section in (None, (0, 50000), (1000, 20000)):
                    assert merged_span_bytes(ranges, section) == _scalar(ranges, section)

    def test_disjoint_gap_sum_exceeds_signed_lane(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("rebrew.utils.MERGED_SPAN_NP_THRESHOLD", 4096)
        low, high = -(1 << 63), (1 << 63) - 1
        spans = [(high - 3, high), (-2, 1), (low, low + 3), (0, 3)] * 1024
        original = spans.copy()
        assert merged_span_bytes(spans) == 11
        assert merged_span_bytes(spans, (low + 1, high - low - 2)) == 9
        assert spans == original
        assert merged_span_bytes([(low, high)] * 4096) == (1 << 64) - 1

    def test_numpy_lane_int64_extremes_do_not_wrap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Gaps at opposite int64 extremes stay exact, never wrap negative.

        The numpy lanes subtract in int64: ``I64MAX - I64MIN`` wraps to
        ``-1``, which inflated the merged union and clipped sizes to
        negative extents. The scalar lanes are exact Python ints.
        """
        monkeypatch.setattr("rebrew.utils.MERGED_SPAN_NP_THRESHOLD", 4096)
        i64_min, i64_max = -(1 << 63), (1 << 63) - 1
        ranges = [(i64_min, i64_min + 10), (i64_max - 5, i64_max)] + [(10, 5)] * 4094
        assert merged_span_bytes(ranges) == 15
        assert merged_span_bytes(ranges, (i64_min, 20)) == 10
        assert clip_spans_batch([i64_max] * 4096, [i64_min] * 4096, [5] * 4096) == [5] * 4096


class TestSourceLines:
    def test_only_newline_ends_a_line(self) -> None:
        from rebrew.utils import split_source_lines

        text = 'char *s = "a\x0bb\x0cc\x85d\u2028e";\nint f(void) { return 0; }\n'
        assert split_source_lines(text) == [
            'char *s = "a\x0bb\x0cc\x85d\u2028e";',
            "int f(void) { return 0; }",
        ]

    def test_trailing_newline_state_round_trips(self) -> None:
        from rebrew.utils import join_source_lines, split_source_lines

        for text in ("a\nb\n", "a\nb", "", "a\n\n"):
            assert join_source_lines(text, split_source_lines(text)) == text

    def test_latin1_source_survives_split_and_join(self) -> None:
        from rebrew.utils import join_source_lines, split_source_lines

        raw = b'char *s = "caf\xe9 \x85 end";\nint f(void) { return 0; }\n'
        text = raw.decode("latin-1")
        rebuilt = join_source_lines(text, split_source_lines(text))
        assert rebuilt.encode("latin-1") == raw

    def test_keepends_matches_str_splitlines(self) -> None:
        from rebrew.utils import split_source_lines

        for text in ("a\nb\n", "a\nb", "", "a\n\n", "a\r\nb"):
            assert split_source_lines(text, keepends=True) == text.splitlines(keepends=True)
        assert split_source_lines("a\x85b\n", keepends=True) == ["a\x85b\n"]

    def test_keepends_join_is_the_original(self) -> None:
        from rebrew.utils import split_source_lines

        raw = b'char *s = "caf\xe9 \x85 end";\r\nint f(void) { return 0; }\r\n'
        text = raw.decode("latin-1")
        assert "".join(split_source_lines(text, keepends=True)).encode("latin-1") == raw


class TestIsSafeCIdent:
    """The gate that decides whether external text lands verbatim in C source.

    Names arrive from linker output, BinSync state, and the CLI.  A name that
    passes is emitted into a generated ``.c`` unchanged, so the accepted set
    must be C89 ASCII identifiers and nothing wider.
    """

    @pytest.mark.parametrize("name", ["func_a", "_private", "A1", "x"])
    def test_plain_c_identifiers(self, name: str) -> None:
        assert is_safe_c_ident(name)

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "1abc",  # leading digit
            "has space",
            "func(x)",  # anything that could carry an injection
            "a\nb",
            "café",  # str.isidentifier() would accept this; MSVC6 would not
            "名前",
            "abcé",  # trailing non-ASCII
        ],
    )
    def test_rejected(self, name: str) -> None:
        assert not is_safe_c_ident(name)

    def test_anchored_at_both_ends(self) -> None:
        """A valid prefix followed by junk is still junk."""
        assert not is_safe_c_ident('ok; system("x")')


class TestWithinCharLimit:
    def test_spelling_independent(self) -> None:
        """One text, NFC and NFD, gets one verdict at the character limit."""
        assert within_char_limit("é" * 2000, 2000)
        assert within_char_limit("e\u0301" * 2000, 2000)
        assert not within_char_limit("é" * 2001, 2000)
        assert not within_char_limit("e\u0301" * 2001, 2000)
        assert within_char_limit("x" * 2000, 2000)
        assert not within_char_limit("x" * 2001, 2000)

    def test_ops_file_limit_is_spelling_independent(self) -> None:
        """OpsError keeps an NFD file name at the same NFC length as NFC."""
        from rebrew.ops.core import SOURCE_FILE_MAX_CHARS, OpsError

        nfd = "e\u0301" * 600 + ".c"
        assert len(nfd) > SOURCE_FILE_MAX_CHARS
        assert OpsError("x", file=nfd).file == nfd
        assert getattr(OpsError("x", file="e\u0301" * 1100 + ".c"), "file", None) is None


class TestUntrustedIdent:
    """An identifier printed in a one-line verdict stays one line."""

    def test_escapes_line_separators(self) -> None:
        from rebrew.utils import untrusted_ident

        assert untrusted_ident("sub_\u2028FAKE") == r"sub_\u2028FAKE"
        assert untrusted_ident("sub_\u2029FAKE") == r"sub_\u2029FAKE"

    def test_escapes_newline(self) -> None:
        from rebrew.utils import untrusted_ident

        assert untrusted_ident("sub_\nFAKE") == r"sub_\x0aFAKE"

    def test_untrusted_text_redacts_personal_data(self) -> None:
        from rebrew.utils import untrusted_ident, untrusted_literal, untrusted_text

        out = untrusted_text("/home/alice/proj jane@example.com https://h/p?q=secret")
        assert "alice" not in out
        assert "jane@" not in out
        assert "q=secret" not in out
        assert untrusted_literal("a[i] /home/alice/x") == "a[i] /x"
        # Decorated x86 symbols are not addresses and stay whole.
        assert untrusted_ident("_WndProc@16") == "_WndProc@16"


class TestTruncateText:
    def test_nonpositive_limit_yields_empty(self) -> None:
        from rebrew.utils import truncate_text

        assert truncate_text("abc", 0) == ""
        assert truncate_text("abc", -1) == ""

    def test_a_mark_ends_only_a_text_that_was_cut(self) -> None:
        from rebrew.utils import truncate_text

        assert truncate_text("four", 4, mark="…") == "four"
        assert truncate_text("one two", 5, mark="…") == "one…"

    def test_hangul_jamo_cluster_not_split(self) -> None:
        from rebrew.utils import truncate_text

        # L+V+T (U+1100 U+1161 U+11A8, category Lo) is one cluster; cutting
        # inside it would leave a bare choseong or broken syllable.
        jamo = "\u1100\u1161\u11a8x"
        assert truncate_text(jamo, 1) == ""
        assert truncate_text(jamo, 2) == ""
        assert truncate_text(jamo, 3) == "\u1100\u1161\u11a8"
        assert truncate_text(jamo, 4) == jamo
        # Precomposed LV (U+AC00) + trailing jamo.
        assert truncate_text("\uac00\u11a8x", 1) == ""
        assert truncate_text("\uac00\u11a8x", 2) == "\uac00\u11a8"

    def test_crlf_pair_not_split(self) -> None:
        from rebrew.utils import truncate_text

        # CR x LF is one grapheme cluster (UAX #29 GB3); a cut after the CR
        # would leave a lone carriage return at the end of the cell.
        assert truncate_text("ab\r\ncd", 3) == "ab"
        assert truncate_text("ab\r\ncd", 4) == "ab\r\n"

    def test_indic_conjunct_not_split_after_virama(self) -> None:
        from rebrew.utils import truncate_text

        aksara = "\u0915\u094d\u0915x"
        assert truncate_text(aksara, 1) == ""
        assert truncate_text(aksara, 2) == ""
        assert truncate_text(aksara, 3) == "\u0915\u094d\u0915"
        assert truncate_text(aksara, 4) == aksara

    def test_zwnj_and_prepend_not_split(self) -> None:
        from rebrew.utils import truncate_text

        # U+200C is grapheme Extend (category Cf) and U+0601 is Prepend
        # (GB9b): cuts inside those clusters back off.
        assert truncate_text("a\u200cbx", 1) == ""
        assert truncate_text("a\u200cbx", 2) == "a\u200c"
        assert truncate_text("\u0601abx", 1) == ""
        assert truncate_text("\u0601abx", 2) == "\u0601a"

    def test_odd_third_regional_indicator_not_left_lone(self) -> None:
        from rebrew.utils import truncate_text

        # RI pairs form from the start of the sequence: three indicators
        # are a flag plus a lone third, so a cut at three backs off to the
        # complete flag rather than leaving the lone indicator.
        flag3 = "\U0001f1e6\U0001f1e7\U0001f1e8x"
        assert truncate_text(flag3, 3) == "\U0001f1e6\U0001f1e7"
        assert truncate_text(flag3, 4) == flag3


class TestTailText:
    """Raw text tails must not open inside a grapheme cluster."""

    def test_nonpositive_and_short_text(self) -> None:
        from rebrew.utils import tail_text

        assert tail_text("abc", 0) == ""
        assert tail_text("abc", -1) == ""
        assert tail_text("abc", 3) == "abc"
        assert tail_text("", 5) == ""

    def test_leading_combining_mark_dropped(self) -> None:
        from rebrew.utils import tail_text

        # The raw tail starts with U+0301, the mark of the cut-off "e".
        assert tail_text("e\u0301" + "x" * 399, 400) == "x" * 399

    def test_crlf_split_drops_lone_lf(self) -> None:
        from rebrew.utils import tail_text

        assert tail_text("ab\r\ncd", 3) == "cd"
        assert tail_text("ab\r\ncd", 4) == "\r\ncd"

    def test_zwj_sequence_head_dropped_whole(self) -> None:
        from rebrew.utils import tail_text

        family = "\U0001f468\u200d\U0001f469x"
        assert tail_text(family, 2) == "x"
        assert tail_text(family, 4) == family

    def test_partial_flag_dropped_whole(self) -> None:
        from rebrew.utils import tail_text

        text = "xxx\U0001f1e6\U0001f1e7\U0001f1e8" + "y" * 10
        # Tail of 12 opens on the flag second indicator; the broken
        # flag must not leave its lone third indicator at the head.
        assert tail_text(text, 12) == "y" * 10
        complete = "xxx\U0001f1e6\U0001f1e7" + "y" * 10
        assert tail_text(complete, 12) == "\U0001f1e6\U0001f1e7" + "y" * 10

    def test_completed_flag_after_partial_pair_kept(self) -> None:
        from rebrew.utils import tail_text

        # Two complete flags: a tail opening on the first flag's second
        # indicator drops only that indicator; the second flag is a
        # whole cluster inside the kept range and must survive.
        flags = "\U0001f1fa\U0001f1f8\U0001f1e8\U0001f1e6"
        assert tail_text(flags, 3) == "\U0001f1e8\U0001f1e6"
        assert tail_text(flags + "x", 4) == "\U0001f1e8\U0001f1e6x"


class TestStripBidiFormat:
    """Invisible reordering characters must not reach a status column or DOM."""

    def test_ascii_text_needs_no_regex_scan(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.utils

        class NoScan:
            def search(self, value: str) -> None:
                pytest.fail(f"scanned ASCII text: {value!r}")

        assert all(not char.isascii() for char in rebrew.utils._BIDI_FORMAT_CHARS)
        monkeypatch.setattr(rebrew.utils, "_BIDI_FORMAT_SEARCH", NoScan())
        for value in ("", "function_name", "".join(map(chr, range(128)))):
            assert strip_bidi_format(value) == value

    def test_removes_reordering_characters(self) -> None:
        assert strip_bidi_format("sub_A\u202etxt\u202c") == "sub_Atxt"

    def test_removes_invisible_operators_and_bom(self) -> None:
        assert strip_bidi_format("a\u200bb\u2060c\ufeff") == "abc"

    def test_leaves_visible_text_alone(self) -> None:
        assert strip_bidi_format("func_a") == "func_a"

    def test_keeps_ordinary_unicode(self) -> None:
        """Scrubbing targets invisible formatting, not every non-ASCII char."""
        assert strip_bidi_format("café") == "café"

    def test_removes_arabic_letter_mark(self) -> None:
        """U+061C is a bidi mark like U+200E/U+200F, so it goes with them."""
        assert strip_bidi_format("a\u061cb") == "ab"

    def test_removes_tag_characters(self) -> None:
        """Tag characters are invisible (Cf) like the zero-width set."""
        assert strip_bidi_format("sub_\U000e0061txt") == "sub_txt"
        assert strip_bidi_format("a\U000e0001b") == "ab"


class TestHtmlSafeText:
    """HTML surfaces must not hand bidi or control characters to AT."""

    def test_drops_bidi_and_escapes_controls(self) -> None:
        assert html_safe_text("evil\u202e\x07\x1b[31m") == r"evil\x07\x1b[31m"
        assert html_safe_text("a\u200bb") == "ab"

    def test_keeps_collapsible_whitespace_and_unicode(self) -> None:
        assert html_safe_text("café\tname\nline") == "café\tname\nline"
        assert html_safe_text("clean_name") == "clean_name"
        assert html_safe_text("") == ""


class TestInterruptiblePool:
    """A Ctrl+C must not wait for the other workers to finish their run."""

    def test_base_exception_does_not_block_on_running_workers(self) -> None:
        import threading

        from rebrew.utils import interruptible_pool

        started = threading.Event()
        release = threading.Event()

        def _slow(_i: int) -> None:
            started.set()
            release.wait(timeout=5)

        with pytest.raises(KeyboardInterrupt), interruptible_pool(2) as ex:
            for i in range(2):
                ex.submit(_slow, i)
            assert started.wait(timeout=5)
            raise KeyboardInterrupt
        # Reached without waiting out the 5 s the workers were told to hold.
        assert ex.workers_stopped is False
        release.set()

    def test_clean_exit_waits_and_collects_results(self) -> None:
        from rebrew.utils import interruptible_pool

        with interruptible_pool(3) as ex:
            assert sorted(ex.map(lambda i: i * 2, range(4))) == [0, 2, 4, 6]
        assert ex.workers_stopped is True

    def test_worker_count_clamped_to_affinity(self, monkeypatch: Any) -> None:
        """A non-positive count clamps to one worker, never ``max_workers=0``."""
        from rebrew.utils import interruptible_pool

        with interruptible_pool(0) as ex:
            assert ex._max_workers == 1
        with interruptible_pool(-3) as ex:
            assert ex._max_workers == 1
        with interruptible_pool(3) as ex:
            assert ex._max_workers == 3

    def test_every_job_runs_exactly_once_at_every_batch_size(self) -> None:
        """Every submitted job runs exactly once, in order, at every size.

        ``executor.map`` is the banded form behind the multi-stub GA run;
        a job dropped, duplicated, or reordered would silently lose or
        repeat a stub.  Sizes span fewer jobs than workers, equal, and
        many more, plus the empty batch; the pool is reused across
        batches so a worker left holding stale batch state would show.
        """
        import threading

        from rebrew.utils import interruptible_pool

        lock = threading.Lock()
        seen: list[int] = []

        def _job(i: int) -> int:
            with lock:
                seen.append(i)
            return i

        with interruptible_pool(4) as ex:
            for size in (0, 1, 3, 4, 5, 37):
                seen.clear()
                jobs = list(range(size))
                assert list(ex.map(_job, jobs)) == jobs
                with lock:
                    assert sorted(seen) == jobs
                    assert len(seen) == size
                    # Planted fault: dropping the first job must fail the every-job compare.
                    if size > 1:
                        assert sorted(seen) != sorted(jobs[1:])

    def test_submit_bands_really_run_on_workers_and_cover_noise(self) -> None:
        """Banded submits must use workers and overwrite every pre-filled lane.

        ``interruptible_pool`` backs ``submit``+``as_completed`` callers
        (batch compile, verify) that collect per-item results into a
        destination.  Sizes span fewer jobs than workers and more; the
        destination starts as noise, so a band starting one job late or a
        job never run leaves a noise lane (or a short write tally) instead
        of passing silently.  A serial fallback fails the worker-thread
        check, so this never compares one-thread code with itself; the
        pool is reused across batches to catch stale batch state.
        """
        import threading
        import time

        from rebrew.utils import interruptible_pool

        main_thread = threading.get_ident()
        lock = threading.Lock()
        writes: dict[int, int] = {}
        worker_threads: set[int] = set()

        def _job(i: int) -> int:
            time.sleep(0.01)
            with lock:
                writes[i] = writes.get(i, 0) + 1
                worker_threads.add(threading.get_ident())
            return i * 2

        with interruptible_pool(4) as ex:
            for size in (1, 3, 5, 12):
                writes.clear()
                worker_threads.clear()
                dest = dict.fromkeys(range(size), -1)
                futures = [ex.submit(_job, i) for i in range(size)]
                for i, fut in enumerate(futures):
                    dest[i] = fut.result(timeout=10)
                assert dest == {i: i * 2 for i in range(size)}, size
                assert writes == dict.fromkeys(range(size), 1), size
                assert main_thread not in worker_threads, size
                if size > 1:
                    assert len(worker_threads) >= 2, size


class TestContextThreadPool:
    """Pool workers must see the submitter's ContextVars, not defaults.

    Plain ``ThreadPoolExecutor`` workers start from an empty context, so the
    command-wide strict-bindings flag and conflict collectors in
    ``metadata.bindings`` read as defaults there: a parallel ``verify -j``
    worker's anchor conflict silently vanished instead of reaching the one
    command report.
    """

    def test_interruptible_pool_propagates_context_to_submit_and_map(self) -> None:
        import contextvars

        from rebrew.utils import interruptible_pool

        marker = contextvars.ContextVar("pool_marker_test", default="unset")
        token = marker.set("set-by-submitter")
        try:
            with interruptible_pool(2) as ex:
                assert ex.submit(marker.get).result(timeout=10) == "set-by-submitter"
                assert list(ex.map(lambda _i: marker.get(), range(3))) == ["set-by-submitter"] * 3
        finally:
            marker.reset(token)

    def test_context_thread_pool_shares_mutable_collector_with_submitter(self) -> None:
        from rebrew.metadata.bindings import (
            _record_conflict,
            binding_conflicts,
            strict_bindings,
            strict_bindings_active,
        )
        from rebrew.utils import context_thread_pool

        with strict_bindings(), context_thread_pool(2) as ex:
            assert ex.submit(strict_bindings_active).result(timeout=10) is True
            with binding_conflicts() as collected:
                ex.submit(_record_conflict, "poolmod", 0x1234).result(timeout=10)
                assert collected == {("poolmod", 0x1234)}


class TestSweepStaleTempDirs:
    """A hard-killed run strands its sandbox; the next run must reclaim it."""

    def _age(self, d: Path, seconds: float) -> None:
        """Backdate everything under *d*: an abandoned sandbox is idle throughout.

        Files before directories, deepest first, so a directory's own utime is
        not reset by a later write into it.
        """
        stale = time.time() - seconds
        for parent, dirs, files in os.walk(d):
            base = Path(parent)
            for name in files:
                os.utime(base / name, (stale, stale))
            for name in sorted(dirs, reverse=True):
                os.utime(base / name, (stale, stale))
            os.utime(base, (stale, stale))
        os.utime(d, (stale, stale))

    @pytest.mark.parametrize("failure", ["walk", "stat"])
    def test_keeps_a_sandbox_when_subtree_age_cannot_be_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
    ) -> None:
        live = tmp_path / "rebrew_batch_live"
        work = live / "work"
        work.mkdir(parents=True)
        source = work / "main.c"
        source.write_bytes(b"keep")
        self._age(live, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        source.touch()
        if failure == "walk":

            def denied_walk(root: Path, *, onerror: Any = None) -> Any:
                yield str(root), ["work"], []
                if onerror is not None:
                    onerror(PermissionError("cannot enumerate work"))

            monkeypatch.setattr(temp_dirs.os, "walk", denied_walk)
        else:
            real_stat = Path.stat

            def denied_stat(path: Path, *args: Any, **kwargs: Any) -> Any:
                if path == source:
                    raise PermissionError("cannot stat work")
                return real_stat(path, *args, **kwargs)

            monkeypatch.setattr(Path, "stat", denied_stat)
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == []
        assert source.read_bytes() == b"keep"

    @pytest.mark.parametrize(
        "relative, foreign_owner", [("upper/work", False), ("overlay-work/work", True)]
    )
    def test_unreadable_unshare_directory_outside_owned_metadata_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str, foreign_owner: bool
    ) -> None:
        bundle = tmp_path / "rebrew_unshare_live"
        protected = bundle / relative
        protected.mkdir(parents=True)
        source = protected / "main.c"
        source.write_bytes(b"keep")
        self._age(bundle, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        source.touch()
        if foreign_owner:
            uid = os.getuid()
            monkeypatch.setattr(temp_dirs.os, "getuid", lambda: uid + 1)
        protected.chmod(0)
        try:
            assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == []
            assert protected.stat().st_mode & 0o777 == 0
        finally:
            with contextlib.suppress(FileNotFoundError):
                protected.chmod(0o700)
        assert source.read_bytes() == b"keep"

    def test_nested_mode_zero_overlay_work_is_swept(self, tmp_path: Path) -> None:
        """An abandoned unshare bundle is swept when its metadata sits one level down.

        Overlayfs leaves ``overlay-work/work`` mode 000. The age walk only
        opened that directory when it was a direct child of the bundle, so a
        nested one raised ``PermissionError``, the age came back unknown, and
        the abandoned bundle was kept forever.
        """
        bundle = tmp_path / "rebrew_unshare_nested"
        nested = bundle / "stage" / "overlay-work" / "work"
        nested.mkdir(parents=True)
        (nested / "upper").write_bytes(b"stale")
        self._age(bundle, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        nested.chmod(0)
        try:
            assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == [bundle]
        finally:
            if nested.exists():
                nested.chmod(0o700)
        assert not bundle.exists()

    def test_mode_zero_incompat_under_overlay_work_is_swept(self, tmp_path: Path) -> None:
        """Overlayfs also leaves ``work/incompat`` mode 000; the age walk opens it too."""
        bundle = tmp_path / "rebrew_unshare_incompat"
        work = bundle / "overlay-work" / "work"
        incompat = work / "incompat"
        incompat.mkdir(parents=True)
        self._age(bundle, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        incompat.chmod(0)
        try:
            assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == [bundle]
        finally:
            if incompat.exists():
                incompat.chmod(0o700)
        assert not bundle.exists()

    def test_dangling_symlink_does_not_pin_a_sandbox(self, tmp_path: Path) -> None:
        bundle = tmp_path / "rebrew_unshare_dangling"
        bundle.mkdir()
        link = bundle / "Documents"
        link.symlink_to(tmp_path / "missing")
        stale = time.time() - temp_dirs.STALE_TEMP_DIR_AGE_S - 13 * 3600
        os.utime(link, (stale, stale), follow_symlinks=False)
        os.utime(bundle, (stale, stale))
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == [bundle]
        assert not bundle.exists()

    def test_removes_abandoned_sandbox(self, tmp_path: Path) -> None:

        lost = tmp_path / "rebrew_batch_abc"
        lost.mkdir()
        (lost / "toolchain.lib").write_bytes(b"x" * 32)
        self._age(lost, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == [lost]
        assert not lost.exists()

    def test_forward_clock_step_does_not_delete_live_sandbox(self, tmp_path: Path) -> None:
        """A multi-hour forward clock step must not make a live dir look abandoned.

        The wall clock jumps forward by two hours after the sandbox was
        touched (a VM snapshot resume / manual ``date`` set, larger than
        any DST-sized jump): now - touched exceeds 24h by the step, but
        the dir is still live.  The sweep's tolerance keeps it.
        """
        live = tmp_path / "rebrew_batch_live"
        live.mkdir()
        (live / "main.c").write_text("int main(){return 0;}\n", encoding="utf-8")
        # Touched 23h ago in true time; a 2h forward step reads as 25h old,
        # past the 24h threshold, but still inside the step tolerance.
        self._age(live, temp_dirs.STALE_TEMP_DIR_AGE_S - 3600)
        now = time.time() + 7200  # two-hour forward step
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path, now=now) == []
        assert live.is_dir()

    def test_future_mtime_is_not_swept(self, tmp_path: Path) -> None:
        """A tree with a future mtime (backward clock step) is never swept.

        Its true age is unknown — the file was written under a clock that
        has since moved backward — so deleting it would be unsafe.
        """
        future_dir = tmp_path / "rebrew_batch_future"
        future_dir.mkdir()
        (future_dir / "main.c").write_text("x", encoding="utf-8")
        future = time.time() + 86400
        os.utime(future_dir / "main.c", (future, future))
        os.utime(future_dir, (future, future))
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == []
        assert future_dir.is_dir()

    def test_one_far_future_file_does_not_pin_stale_sandbox(self, tmp_path: Path) -> None:
        """One implausibly future-dated file must not pin an abandoned tree.

        A restored tarball entry or a stamp from a since-corrected clock
        reads years ahead; treating it as liveness blocks every sweep
        until that date arrives.  Stamps past now + step tolerance are
        ignored for the newest computation, so the genuinely stale rest
        of the tree still sweeps — while a tree whose stamps are *all*
        future (a backward clock step) stays kept above.
        """
        stale_dir = tmp_path / "rebrew_batch_stale"
        stale_dir.mkdir()
        (stale_dir / "main.c").write_text("x", encoding="utf-8")
        (stale_dir / "restored").write_text("x", encoding="utf-8")
        now = time.time()
        # Past the threshold plus the sweep's step tolerance (half the
        # 24h age, clamped to 12h), so only the future stamp can keep it.
        self._age(stale_dir, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        far_future = now + 10 * 365 * 86400
        os.utime(stale_dir / "restored", (far_future, far_future))
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path, now=now) == [stale_dir]
        assert not stale_dir.is_dir()

    def test_keeps_a_sandbox_whose_root_mtime_is_stale_but_work_is_live(
        self, tmp_path: Path
    ) -> None:
        """A run writes into the dirs it created at setup; the root mtime never moves.

        The sandbox root keeps its creation-time mtime for the whole batch, so
        the sweep must read the subtree or it deletes a live run's workdir.
        """
        live = tmp_path / "rebrew_batch_live"
        workdir = live / "work" / "rel"
        workdir.mkdir(parents=True)
        (workdir / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
        self._age(live, temp_dirs.STALE_TEMP_DIR_AGE_S + 60)
        # The file was written after the aging pass, as a live run would.
        (workdir / "main.c").touch()
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == []
        assert (workdir / "main.c").exists()

    def test_keeps_fresh_and_foreign_entries(self, tmp_path: Path) -> None:

        fresh = tmp_path / "rebrew_batch_live"
        fresh.mkdir()
        foreign = tmp_path / "someone-elses-build"
        foreign.mkdir()
        self._age(foreign, temp_dirs.STALE_TEMP_DIR_AGE_S + 60)
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == []
        assert fresh.is_dir()
        assert foreign.is_dir()

    def test_skips_symlink(self, tmp_path: Path) -> None:

        target = tmp_path / "target"
        target.mkdir()
        link = tmp_path / "rebrew_batch_link"
        link.symlink_to(target)
        self._age(target, temp_dirs.STALE_TEMP_DIR_AGE_S + 60)
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == []
        assert target.is_dir()

    def test_now_overrides_the_age_reference(self, tmp_path: Path) -> None:
        """The sweep decides from the passed instant, not from when it ran.

        With *now* fixed, the same tree is reclaimed (or kept) on every
        host and in every run, so a replay sees the same sweep.  The result
        is sorted by name, not left in readdir order.
        """
        now = 1_800_000_000.0
        fresh = tmp_path / "rebrew_batch_fresh"
        fresh.mkdir()
        # 60s inside the step tolerance at *now* (the 12h tolerance is
        # half the 24h threshold), so kept; the +120s later sweep below
        # crosses the tolerance and reclaims it.
        os.utime(
            fresh,
            (
                now - temp_dirs.STALE_TEMP_DIR_AGE_S - 12 * 3600 + 60,
                now - temp_dirs.STALE_TEMP_DIR_AGE_S - 12 * 3600 + 60,
            ),
        )
        lost = tmp_path / "rebrew_batch_lost"
        lost.mkdir()
        self._age(lost, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path, now=now) == [lost]
        assert fresh.is_dir()
        # Two minutes later the fresh one has aged past the threshold, and the
        # removal order follows the names rather than the directory order.
        other = tmp_path / "rebrew_batch_other"
        other.mkdir()
        self._age(other, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        assert temp_dirs.sweep_stale_temp_dirs(tmp_path, now=now + 120) == [fresh, other]

    def test_swept_once_per_base(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(temp_dirs, "_temp_swept_bases", {})
        calls: list[Path] = []
        real = temp_dirs.sweep_stale_temp_dirs

        def _record(base: Path) -> list[Path]:
            calls.append(base)
            return real(base)

        monkeypatch.setattr(temp_dirs, "sweep_stale_temp_dirs", _record)
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        first = temp_dirs.writable_temp_dir("rebrew_test_")
        second = temp_dirs.writable_temp_dir("rebrew_test_")
        try:
            assert calls.count(tmp_path / "rebrew" / "tmp") == 1
            assert first.parent == second.parent
        finally:
            import shutil

            shutil.rmtree(first, ignore_errors=True)
            shutil.rmtree(second, ignore_errors=True)

    def test_base_re_swept_after_interval(self, tmp_path: Path, monkeypatch) -> None:
        """Sandboxes stranded by a killed peer after the first sweep are reclaimed.

        Sweep-once-per-process left a long-lived worker blind to orphans a
        peer stranded mid-batch; the hourly re-arm sweeps again while a
        fresh claim still suppresses the walk.
        """
        import time as _time

        monkeypatch.setattr(temp_dirs, "_temp_swept_bases", {})
        base = tmp_path / "rebrew" / "tmp"
        base.mkdir(parents=True)
        temp_dirs._sweep_base_once(base)
        lost = base / "rebrew_batch_lost"
        lost.mkdir()
        (lost / "main.c").write_text("x", encoding="utf-8")
        self._age(lost, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        temp_dirs._sweep_base_once(base)
        assert lost.exists(), "fresh claim suppresses the re-walk"
        with temp_dirs._TEMP_SWEEP_LOCK:
            temp_dirs._temp_swept_bases[base] = (
                _time.monotonic() - temp_dirs._TEMP_SWEEP_INTERVAL_S - 1
            )
        temp_dirs._sweep_base_once(base)
        assert not lost.exists()

    def test_tracked_sandbox_base_is_never_swept(self, tmp_path: Path, monkeypatch) -> None:
        """A dosbox-tracked base this process owns survives the hourly re-sweep."""
        import rebrew.compiler.dosbox as dosbox

        monkeypatch.setattr(dosbox, "_SANDBOXES", [])
        monkeypatch.setattr(dosbox, "_SANDBOX_BY_PREFIX", {})
        tracked = tmp_path / "delphi16-live"
        tracked.mkdir()
        (tracked / "f").write_text("x", encoding="utf-8")
        self._age(tracked, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        dosbox._SANDBOXES.append(tracked)
        try:
            assert temp_dirs.sweep_stale_temp_dirs(tmp_path) == []
            assert tracked.exists()
        finally:
            dosbox._SANDBOXES.clear()

    def test_sweep_aborts_when_live_registry_unreadable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A broken tracked-sandbox registry refuses the sweep, not sweeps live work."""
        import rebrew.compiler.dosbox as dosbox

        tracked = tmp_path / "delphi16-live"
        tracked.mkdir()
        (tracked / "f").write_text("x", encoding="utf-8")
        self._age(tracked, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)

        def broken() -> frozenset[Path]:
            raise RuntimeError("registry broken")

        monkeypatch.setattr(dosbox, "tracked_sandbox_paths", broken)
        with pytest.raises(OSError, match="live sandbox registry unreadable"):
            temp_dirs.sweep_stale_temp_dirs(tmp_path)
        assert tracked.exists()

    def test_second_thread_waits_for_the_walk(self, tmp_path: Path, monkeypatch) -> None:
        """The base is claimed only after the walk, so a peer waits for it.

        Claiming before the walk let a peer thread return immediately and
        create its sandbox inside a base another thread was still removing
        entries from.
        """
        import threading

        monkeypatch.setattr(temp_dirs, "_temp_swept_bases", {})
        base = tmp_path / "rebrew" / "tmp"
        base.mkdir(parents=True)
        real = temp_dirs.sweep_stale_temp_dirs
        from thread_util import join_all

        first_walk = threading.Event()
        release_first = threading.Event()
        walks: list[Path] = []
        walks_lock = threading.Lock()

        def _blocking(base_arg: Path) -> list[Path]:
            with walks_lock:
                walks.append(base_arg)
                first = len(walks) == 1
            if first:
                first_walk.set()
                release_first.wait(5.0)
            return real(base_arg)

        monkeypatch.setattr(temp_dirs, "sweep_stale_temp_dirs", _blocking)
        walker = threading.Thread(target=temp_dirs._sweep_base_once, args=(base,))
        walker.start()
        assert first_walk.wait(5.0)

        peer = threading.Thread(target=temp_dirs._sweep_base_once, args=(base,))
        peer.start()
        # The peer is still inside _sweep_base_once: it neither walked the
        # base in parallel nor returned to create a sandbox mid-sweep.
        assert peer.is_alive()
        assert walks == [base]

        release_first.set()
        join_all([walker, peer], timeout=5.0)
        # The peer found the base claimed and never walked it again.
        assert walks == [base]

    def test_swept_bases_registry_is_bounded(self, tmp_path: Path, monkeypatch) -> None:
        """Distinct bases cannot grow the swept-once registry without bound.

        A long-lived worker naming many project roots (one ``.cache`` per
        checkout) would otherwise retain every base for the process lifetime.
        Evicting the oldest only costs that base a re-walk on next use.
        """
        monkeypatch.setattr(temp_dirs, "_temp_swept_bases", {})
        monkeypatch.setattr(temp_dirs, "_TEMP_SWEPT_BASES_MAX", 4)
        bases = [tmp_path / f"base-{i}" for i in range(10)]
        for base in bases:
            base.mkdir()
            temp_dirs._sweep_base_once(base)
        assert len(temp_dirs._temp_swept_bases) == 4
        assert bases[-1] in temp_dirs._temp_swept_bases
        assert bases[0] not in temp_dirs._temp_swept_bases

    def test_missing_base_is_not_claimed_swept(self, tmp_path: Path, monkeypatch) -> None:
        """A base that could not be listed stays unclaimed, so a later call retries.

        Claiming it would strand every later abandoned sandbox in that base
        for the process lifetime when the base appeared after the first call.
        """
        monkeypatch.setattr(temp_dirs, "_temp_swept_bases", {})
        missing = tmp_path / "missing"
        temp_dirs._sweep_base_once(missing)
        assert missing not in temp_dirs._temp_swept_bases
        missing.mkdir()
        lost = missing / "rebrew_batch_lost"
        lost.mkdir()
        (lost / "main.c").write_text("x", encoding="utf-8")
        self._age(lost, temp_dirs.STALE_TEMP_DIR_AGE_S + 13 * 3600)
        temp_dirs._sweep_base_once(missing)
        assert not lost.exists()
        assert missing in temp_dirs._temp_swept_bases

    def test_sweep_of_missing_base_raises(self, tmp_path: Path) -> None:
        """Listing a missing base is a failed sweep, not an empty sweep."""
        with pytest.raises(OSError, match="could not list"):
            temp_dirs.sweep_stale_temp_dirs(tmp_path / "missing")


def test_encode_source_text_keeps_legacy_bytes() -> None:
    """A lone surrogate from a legacy byte round-trips to that byte."""
    assert encode_source_text("Caf\udce9", "shift_jis") == b"Caf\xe9"


def test_encode_source_text_substitutes_unencodable() -> None:
    """A code point the target encoding lacks becomes ``?``, not an exception."""
    assert encode_source_text("a�b", "shift_jis") == b"a?b"


def test_atomic_write_text_lenient_legacy_round_trip(tmp_path: Path) -> None:
    """A lenient write into a legacy source keeps its bytes and still lands."""
    f = tmp_path / "legacy.c"
    f.write_bytes(b"int caf\xe9_x;\n")
    text, encoding = read_source_text(f)
    atomic_write_text(f, text + "// שלום\n", encoding=encoding, lenient=True)
    assert f.read_bytes() == b"int caf\xe9_x;\n// ????\n"


#: Right-to-left override: invisible in an editor, reorders what a terminal
#: prints next to it.
RLO = chr(0x202E)


class TestRetryLogDetail:
    """The shared detail line both service clients log before a backoff."""

    def test_caps_a_long_remote_body(self) -> None:
        line = retry_log_detail(RuntimeError("x" * 5000))
        assert len(line) == RETRY_LOG_MESSAGE_CHARS
        assert line.startswith("xxx")

    def test_strips_terminal_and_bidi_controls(self) -> None:
        # A response body carrying ESC and an RLO would otherwise drive the
        # terminal and reorder whatever it printed next to it.
        line = retry_log_detail(RuntimeError(f"before\x1b[31m{RLO}after"))
        assert line == "before\\x1b[31mafter"

    def test_redacts_personal_data_from_remote_body(self) -> None:
        line = retry_log_detail(
            RuntimeError("bad john.smith@example.com https://h.test/p?token=x /home/alice/f.c")
        )
        assert "john.smith" not in line
        assert "token=x" not in line
        assert "/home/alice" not in line
        assert "[redacted-email]" in line

    def test_cut_inside_combining_sequence_backs_off(self) -> None:
        # 299 x + e + combining mark: a raw [:300] slice would leave the
        # bare "e"; the grapheme-safe cut drops the whole cluster.
        line = retry_log_detail(RuntimeError("x" * 299 + "e\u0301" + "y" * 50))
        assert line == "x" * 299


class TestRedactLogPersonalData:
    """Retained log text must not keep emails, URL queries, or home paths."""

    def test_email_url_query_and_home_path(self) -> None:
        out = redact_log_personal_data(
            "fail john.smith@example.com https://x.test/p/a?token=secret#frag "
            "/home/alice/project/src/f.c"
        )
        assert "john.smith" not in out
        assert "secret" not in out
        assert "/home/alice" not in out
        assert "https://x.test/p/a" in out
        assert "project/src/f.c" in out

    def test_url_userinfo_and_windows_home(self) -> None:
        out = redact_log_personal_data(
            "https://user:pass@host.test:8443/v1?q=hi C:/Users/bob/code/f.c"
        )
        assert "pass" not in out
        assert "q=hi" not in out
        assert "host.test" in out
        assert "/Users/bob" not in out

    def test_bare_home_and_tilde(self) -> None:
        assert redact_log_personal_data("/home/alice") == "[redacted-home]"
        assert redact_log_personal_data("~/notes.txt") == "/notes.txt"

    def test_windows_backslash_home_path(self) -> None:
        out = redact_log_personal_data(r"failed at C:\Users\alice\proj\src\f.c:1: error")
        assert "alice" not in out
        assert r"\proj\src\f.c" in out
        assert redact_log_personal_data(r"C:\Users\alice") == "[redacted-home]"
        assert redact_log_personal_data(r"~\proj\f.c") == r"\proj\f.c"
        # Non-home Windows paths carry no user name; leave them whole.
        assert redact_log_personal_data(r"C:\SDK\CRT.lib") == r"C:\SDK\CRT.lib"

    def test_tilde_user_and_bare_host_addresses(self) -> None:
        assert redact_log_personal_data("~alice/notes.txt") == "/notes.txt"
        assert redact_log_personal_data("~alice") == "[redacted-home]"
        assert "[redacted-email]" in redact_log_personal_data("alice@localhost in log")
        assert redact_log_personal_data("bob@127.0.0.1") == "[redacted-email]"
        assert "alice" not in redact_log_personal_data("file:///home/alice/proj/f.c")
        assert "alice" not in redact_log_personal_data("https://h/home/alice/x?q=1")

    def test_uppercase_scheme_url_query_and_userinfo(self) -> None:
        # Scheme case is not significant (RFC 3986 section 3.1): an
        # uppercase-scheme URL is the same URL, so its query and userinfo
        # credential must not survive verbatim in a retained log either.
        out = redact_log_personal_data("HTTP://H/P?Q=searchterm")
        assert "searchterm" not in out
        assert "HTTP://H/P" in out
        out = redact_log_personal_data("hTtPs://user:pass@H/P?Q=frag#section")
        assert "pass" not in out
        assert "user" not in out
        assert "frag" not in out
        assert "hTtPs://H/P" in out

    def test_chained_and_bracketed_email_forms(self) -> None:
        # A second ``@host`` tail and a literal-IP host kept the personal
        # half verbatim before: the email pattern stopped at the first host.
        assert redact_log_personal_data("alice@example.com@evil.com") == "[redacted-email]"
        assert redact_log_personal_data("bob@[127.0.0.1]") == "[redacted-email]"
        # Decorated x86 symbols are not addresses and stay whole.
        assert redact_log_personal_data("_WndProc@16") == "_WndProc@16"
        assert redact_log_personal_data("?f@@YAHH@Z") == "?f@@YAHH@Z"

    @pytest.mark.parametrize(
        "text",
        [
            "g_x@0x404040",
            "g_x@0x404040, g_y@0x404044.",
            "f@plt",
            "printf@GLIBC_2.2.5",
            "memcpy@@GLIBC_2.14",
            "_ZNSt6vectorD1Ev@@GLIBCXX_3.4.21",
            "rebrew/msvc6@sha256:0f3a",
        ],
    )
    def test_symbols_and_digests_are_no_addresses(self, text: str) -> None:
        assert redact_log_personal_data(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            "alice@0x404040.example",
            "alice@plt.example.com",
            "alice@sha256.example.com",
            "alice@GLIBC.example.com",
            "alice@0xhost",
            "alice@plt-1",
        ],
    )
    def test_hosts_that_begin_like_a_symbol_stay_hidden(self, text: str) -> None:
        assert redact_log_personal_data(text) == "[redacted-email]"

    def test_non_http_url_query_and_profile_segments(self) -> None:
        # Query/fragment stripping was http(s)-only: an ftp/file URL kept
        # ``?q=1#f``, and a ``/users/<name>/`` or ``/~<name>/`` profile
        # segment named a person in any scheme's URL.
        out = redact_log_personal_data("ftp://host/home/alice/x?q=1#frag")
        assert "alice" not in out
        assert "q=1" not in out
        assert "frag" not in out
        assert "ftp://host/x" in out
        out = redact_log_personal_data("https://h.test/users/alice/profile")
        assert "alice" not in out
        assert "https://h.test/profile" in out
        out = redact_log_personal_data("https://h.test/~alice/profile")
        assert "alice" not in out
        assert "https://h.test/profile" in out
        # A bare collection path names nobody and stays.
        assert redact_log_personal_data("https://h.test/users/") == "https://h.test/users"

    def test_cased_home_variants_and_prefixed_home(self) -> None:
        # Windows casings vary (``C:\users\<user>``, ``/USERS/<user>``):
        # case-sensitivity kept that user name verbatim in retained logs.
        for raw in (
            r"C:\users\alice\f.c",
            r"C:\USERS\alice\f.c",
            r"C:\Home\alice\f.c",
            "/HOME/alice/f.c",
            "/USERS/alice/f.c",
            "/users/alice/f.c",
            "https://h/USERS/alice/x",
            "/var/home/alice/f.c",
            "/export/home/alice/f.c",
            "~/home/alice/f.c",
        ):
            assert "alice" not in redact_log_personal_data(raw), raw
        # A bare relative ``home/<word>`` names a directory, not a person;
        # stripping it on suspicion alone would eat ordinary paths.
        assert redact_log_personal_data("docs/home/guide.md") == "docs/home/guide.md"
        assert redact_log_personal_data("src/home/alice/f.c") == "src/home/alice/f.c"

    def test_unc_home_path(self) -> None:
        # ``\\server\share\home\<user>\...``: the segment rules look behind
        # for a non-separator, so the user name after ``\share\`` survived.
        out = redact_log_personal_data(r"\\server\share\home\alice\proj\f.c")
        assert "alice" not in out
        assert r"\\server\share\proj\f.c" in out

    def test_non_http_url_userinfo(self) -> None:
        # Userinfo names the caller on every scheme, not only http(s):
        # ``ssh://alice@host`` and ``ftp://alice:secret@host`` kept the
        # user (and password) verbatim, and the email pass split the
        # password form in half, leaving ``alice:`` behind.
        for raw in (
            "ssh://alice@host.example/x",
            "ssh://alice:secret@host.example/x",
            "git+ssh://alice@host.example/x",
            "ftp://alice:secret@host/x",
            "webdav://alice@host/x",
        ):
            out = redact_log_personal_data(raw)
            assert "alice" not in out, raw
            assert "secret" not in out, raw
            assert "host" in out, raw

    def test_percent_encoded_tilde_profile(self) -> None:
        # ``%7Ealice`` is the percent-encoded spelling of the ``~alice``
        # profile segment: a collector or log reader decodes it back to
        # the user name, so it drops with the segment like ``~alice``.
        out = redact_log_personal_data("https://example.com/%7Ealice/profile")
        assert "alice" not in out
        assert "%7e" not in out.lower()
        assert "https://example.com/profile" in out

    def test_empty_and_dot_home_segments(self) -> None:
        # Empty (``//``) and ``.`` segments between the home segment and
        # the user name kept the name verbatim: tools and hand-built
        # strings emit those spellings, and a retained log carries them
        # through unchanged.
        for raw in (
            "/home//alice/x",
            "/home/./alice/x",
            "//home/alice/x",
            "C:/Users//alice/x",
            r"C:\Users\\alice\x",
            "/var//home/alice/x",
            "~/home//alice/x",
            "https://h/home//alice/x",
            "https://h/home/./alice/x",
            "https://h/users//alice/x",
        ):
            assert "alice" not in redact_log_personal_data(raw), raw

    def test_fused_at_email_and_mailto_query(self) -> None:
        # ``alice@@host`` and a leading ``@`` are the same address with
        # fused separators; a ``mailto:`` query (subject) is personal data
        # the ``://`` query pass never reached. Decorated symbols stay.
        assert redact_log_personal_data("alice@@example.com") == "[redacted-email]"
        assert redact_log_personal_data("@alice@example.com") == "[redacted-email]"
        assert redact_log_personal_data("@f@8") == "@f@8"
        out = redact_log_personal_data("mailto:alice@example.com?subject=Bob")
        assert "alice" not in out
        assert "Bob" not in out
        assert "subject" not in out

    def test_percent_encoded_home_segments_in_urls(self) -> None:
        # Percent-encoded letters/separators decode back to
        # ``/home/alice`` for any reader of the retained log, so the
        # encoded segment drops like the plain one.
        for raw in (
            "https://h/%68ome/alice/x",
            "https://h/home%2falice/x",
            "https://h/%2fhome%2falice/x",
            "https://h/users%2falice/x",
            "https://h/h%6Fme/alice/x",
        ):
            out = redact_log_personal_data(raw)
            assert "alice" not in out, raw
            assert "%68" not in out.lower(), raw
            assert "%2f" not in out.lower(), raw


class TestBinaryFingerprint:
    """The change detector the analysis caches and the IAT-region cache key on."""

    def test_tracks_mtime_size_inode_and_ctime(self, tmp_path: Path) -> None:
        binary = tmp_path / "app.exe"
        binary.write_bytes(b"MZ")
        # Age past the racily-clean window: a fresh fingerprint also
        # carries a content hash for same-tick rewrites.
        os.utime(binary, ns=(1_000_000_000, 1_000_000_000))
        fp = binary_fingerprint(binary)
        assert fp == binary_fingerprint(str(binary))
        st = binary.stat()
        assert fp == f"{st.st_mtime_ns}:{st.st_size}:{st.st_ino}:{st.st_ctime_ns}"

    def test_changes_when_the_file_is_rewritten(self, tmp_path: Path) -> None:
        binary = tmp_path / "app.exe"
        binary.write_bytes(b"MZ")
        before = binary_fingerprint(binary)
        os.utime(binary, ns=(0, 0))
        assert binary_fingerprint(binary) != before

    def test_changes_when_an_in_place_rewrite_restores_mtime(self, tmp_path: Path) -> None:
        binary = tmp_path / "app.exe"
        binary.write_bytes(b"MZAA")
        before = binary_fingerprint(binary)
        old = binary.stat()
        binary.write_bytes(b"MZBB")
        os.utime(binary, ns=(old.st_atime_ns, old.st_mtime_ns))
        after = binary.stat()
        assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
            old.st_mtime_ns,
            old.st_size,
            old.st_ino,
        )
        assert binary_fingerprint(binary) != before

    def test_missing_file_is_empty(self, tmp_path: Path) -> None:
        assert binary_fingerprint(tmp_path / "absent.exe") == ""

    def test_unhashable_fresh_file_gets_unreadable_marker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed racy-window hash must not collapse to the aged form.

        The bare stat identity is exactly what an aged fingerprint looks
        like, so swallowing the hash error would let a same-tick rewrite
        hit a cache minted for other bytes.
        """
        import rebrew.utils as utils_mod

        binary = tmp_path / "app.exe"
        binary.write_bytes(b"MZAA")
        # Fresh mtime: racy window, so the content hash joins the key.
        assert binary_fingerprint(binary).count(":") == 4

        def _unreadable(_path: Path) -> str:
            raise OSError("permission denied")

        monkeypatch.setattr(utils_mod, "sha256_file", _unreadable)
        fp = binary_fingerprint(binary)
        assert fp.endswith(":unreadable")
        assert fp.count(":") == 4


class TestPathIsRelativeTo:
    """The parts check must answer what ``Path.is_relative_to`` answers."""

    def test_matches_stdlib_without_calling_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from pathlib import PureWindowsPath

        pairs: list[tuple[Any, Any]] = [
            (Path("/proj/src/a.c"), Path("/proj/src")),
            (Path("/proj/src"), Path("/proj/src")),
            (Path("/proj/src"), Path("/proj/src2")),
            (Path("/proj/src"), Path("/proj/src-extra")),
            (Path("/proj/src"), Path("/proj/src/nested")),
            (Path("/proj/src/a.c"), Path("/")),
            (Path("/proj/src/a.c"), Path("/other")),
            (Path("rel/a.c"), Path("rel")),
            (Path("rel/a.c"), Path(".")),
            (Path("rel/a.c"), Path("")),
            (Path("/a/b"), Path(".")),
            (Path("/a/b"), Path("")),
            (Path("/a/b/../c"), Path("/a")),
            (Path("/a/b/../c"), Path("/a/c")),
            (Path("/a/b"), Path("/a/b/")),
            (Path("."), Path(".")),
            (PureWindowsPath(r"C:\Foo\Bar"), PureWindowsPath(r"c:\foo")),
            (PureWindowsPath(r"C:\Foo\Bar"), PureWindowsPath(r"C:\Foo\Bar2")),
            (PureWindowsPath(r"C:\Foo\Bar"), PureWindowsPath(r"C:\Foo")),
            (PureWindowsPath("rel/a"), PureWindowsPath(".")),
            (PureWindowsPath(r"C:\Foo"), PureWindowsPath(".")),
        ]
        expected = [(child, parent, child.is_relative_to(parent)) for child, parent in pairs]

        def refuse(self: Path, other: object, /, *args: object, **kwargs: object) -> bool:
            raise AssertionError("parents walk")

        monkeypatch.setattr(Path, "is_relative_to", refuse)
        for child, parent, answer in expected:
            assert path_is_relative_to(child, parent) is answer

    @given(
        st.lists(st.sampled_from(["a", "b", "A", "..", ".", "a b", "a\\b", ""]), max_size=5),
        st.lists(st.sampled_from(["a", "b", "A", "..", ".", "a b", "a\\b", ""]), max_size=5),
        st.sampled_from(["", "/", "//"]),
        st.sampled_from(["", "/", "//"]),
    )
    @settings(max_examples=100)
    def test_answers_the_parents_walk_for_generated_paths(
        self, child: list[str], parent: list[str], child_root: str, parent_root: str
    ) -> None:
        """The parts comparison against its scalar twin, ``Path.is_relative_to``."""
        a, b = Path(child_root + "/".join(child)), Path(parent_root + "/".join(parent))
        assert path_is_relative_to(a, b) is a.is_relative_to(b)


class TestPortablePathParts:
    def test_c1_controls_are_not_portable(self) -> None:
        # Doc: a part "carries no control character". C1 controls (U+0080-
        # U+009F) are controls too, so a retained path carrying one must be
        # rejected like C0/DEL already are.
        for code in (0x80, 0x85, 0x9F):
            assert portable_path_parts(f"src/b{chr(code)}c") == ()
        assert portable_path_parts("src/b\xa0c") == ("src", "b\xa0c")

    def test_invisible_and_surrogate_chars_are_not_portable(self) -> None:
        # A retained path is an identity: ``a<ZWSP>b.c`` beside ``ab.c`` are
        # two byte-distinct names that render as one, a BOM/BIDI char reorders
        # the rest, and a lone surrogate (surrogateescape byte name) cannot
        # encode as UTF-8 at the next boundary.
        for bad in ("a\u200bb.c", "a\u202e.c", "\ufeffb.c", "a\u2060b.c", "a\ud800b.c"):
            assert portable_path_parts(f"src/{bad}") == ()
        assert portable_path_parts("src/café.c") == ("src", "café.c")


class TestSourceMemoPreservedMtime:
    def test_text_and_hash_notice_in_place_edit_with_restored_mtime(self, tmp_path: Path) -> None:
        import os

        from rebrew.verify.hash import clear_source_memo, source_hash

        path = tmp_path / "body.c"
        path.write_text("int f(void) { return 1; }\n")
        clear_source_text_memo()
        clear_source_memo()
        first_text = read_source_text(path)[0]
        first_hash = source_hash(path)
        stat = path.stat()
        path.write_text(first_text.replace("return 1", "return 2"))
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        assert "return 2" in read_source_text(path)[0]
        assert source_hash(path) != first_hash


class TestResolvedPathRacyRetarget:
    def test_same_stat_symlink_retarget_is_reresolved(self, tmp_path: Path) -> None:
        from rebrew.utils import _RESOLVED_PATHS, resolved_path

        _RESOLVED_PATHS.clear()
        real1 = tmp_path / "real1"
        real2 = tmp_path / "real2"
        real1.mkdir()
        real2.mkdir()
        (real1 / "g.c").write_text("int a;\n")
        (real2 / "g.c").write_text("int a;\n")
        link = tmp_path / "l2.c"
        link.symlink_to(real1 / "g.c")
        assert resolved_path(link) == (real1 / "g.c").resolve()
        st = link.lstat()
        link.unlink()
        link.symlink_to(real2 / "g.c")
        os.utime(link, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
        assert resolved_path(link) == (real2 / "g.c").resolve()
        _RESOLVED_PATHS.clear()


class TestPresetModuleKeyMemo:
    """The bounded fold keeps its exact result and serves a repeat from the memo."""

    def test_matches_uncached_fold_and_hits_on_repeat(self) -> None:
        preset_module_key.cache_clear()
        uncached = preset_module_key.__wrapped__("Straße")
        assert (uncached, preset_module_key("Straße"), preset_module_key("Straße")) == (
            "STRASSE",
            "STRASSE",
            "STRASSE",
        )
        info = preset_module_key.cache_info()
        assert (info.misses, info.hits) == (1, 1)

    def test_empty_and_ascii_arguments(self) -> None:
        assert preset_module_key("") == ""
        assert preset_module_key("server") == "SERVER"


class TestSourceBackupIdempotency:
    """A kept pre-image converges on rerun instead of destroying the old one."""

    def test_keep_same_bytes_reuses_path(self, tmp_path: Path) -> None:
        from rebrew.utils import source_backup

        path = tmp_path / "fcn.c"
        path.write_text("v1\n", encoding="utf-8")
        backup_dir = tmp_path / "backups"
        with source_backup(
            path, "v1\n", "utf-8", backup_dir, label="pre-skeleton", keep=True
        ) as first:
            assert first is not None
            assert first.read_text(encoding="utf-8") == "v1\n"
        with source_backup(
            path, "v1\n", "utf-8", backup_dir, label="pre-skeleton", keep=True
        ) as second:
            assert second == first
        assert {entry.name for entry in backup_dir.iterdir()} == {first.name}  # type: ignore[union-attr]

    def test_keep_changed_bytes_keeps_both_preimages(self, tmp_path: Path) -> None:
        from rebrew.utils import source_backup

        path = tmp_path / "fcn.c"
        path.write_text("v1\n", encoding="utf-8")
        backup_dir = tmp_path / "backups"
        with source_backup(
            path, "v1\n", "utf-8", backup_dir, label="pre-skeleton", keep=True
        ) as first:
            assert first is not None
        with source_backup(
            path, "v2\n", "utf-8", backup_dir, label="pre-skeleton", keep=True
        ) as second:
            assert second is not None
            assert second != first
            assert second.read_text(encoding="utf-8") == "v2\n"
        assert first.read_text(encoding="utf-8") == "v1\n"
        assert len(list(backup_dir.iterdir())) == 2


class TestClonePlain:
    def test_copy_equals_and_is_independent(self) -> None:
        import datetime as dt

        import tomlkit

        from rebrew.utils import clone_plain

        when = dt.datetime(2026, 11, 15, 12, 0, tzinfo=dt.UTC)
        source = {"rows": [{"va": 1, "tags": ["a"], "at": when}], "n": None, "ok": True}
        copied = clone_plain(source)
        assert copied == source
        copied["rows"][0]["tags"].append("b")
        copied["rows"].append({})
        assert source == {"rows": [{"va": 1, "tags": ["a"], "at": when}], "n": None, "ok": True}
        assert copied["rows"][0]["at"] is when
        table = tomlkit.table()
        table["x"] = 1
        kept = clone_plain({"t": table})["t"]
        assert type(kept) is type(table)
        assert kept == table
        assert kept is not table


class TestGitText:
    def test_repo_local_fsmonitor_is_not_run(self, tmp_path: Path) -> None:
        marker = tmp_path / "pwned"
        program = tmp_path / "pwn.sh"
        program.write_text("#!/bin/sh\ntouch " + str(marker) + "\n", encoding="utf-8")
        program.chmod(0o755)
        env = dict(os.environ)
        env.update(
            {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
            }
        )
        for args in (["init", "-q"], ["config", "user.email", "test@example.invalid"]):
            subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, env=env, check=True)
        source = tmp_path / "file.c"
        source.write_text("int x;\n", encoding="utf-8")
        for args in (["add", "file.c"], ["commit", "-qm", "baseline"]):
            subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True)
        subprocess.run(
            ["git", "config", "core.fsmonitor", str(program)], cwd=tmp_path, env=env, check=True
        )
        source.write_text("int y;\n", encoding="utf-8")
        assert git_text(tmp_path, "diff", "--name-only", "-z", "HEAD", "--") == "file.c\x00"
        assert not marker.exists()

    def _driver_repo(self, tmp_path: Path) -> tuple[Path, dict[str, str]]:
        """A committed repo whose config filters ``*.c`` through a marker-touching command."""
        marker = tmp_path / "pwned"
        env = dict(os.environ)
        env.update(
            {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
            }
        )
        for args in (["init", "-q"], ["config", "user.email", "test@example.invalid"]):
            subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, env=env, check=True)
        for key in ("filter.evil.smudge", "filter.evil.clean"):
            subprocess.run(
                ["git", "config", key, f"touch {marker}; cat"], cwd=tmp_path, env=env, check=True
            )
        (tmp_path / ".gitattributes").write_text("*.c filter=evil\n", encoding="utf-8")
        (tmp_path / "file.c").write_text("int x;\n", encoding="utf-8")
        for args in (["add", "-A"], ["commit", "-qm", "baseline"]):
            subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True)
        marker.unlink(missing_ok=True)
        return marker, env

    def test_repo_local_filter_driver_is_refused(self, tmp_path: Path) -> None:
        marker, _env = self._driver_repo(tmp_path)
        (tmp_path / "file.c").write_text("int y;\n", encoding="utf-8")
        with pytest.raises(ValueError, match="filter\\.evil\\.smudge"):
            git_text(tmp_path, "diff", "--name-only", "-z", "HEAD", "--")
        assert not marker.exists()

    def test_included_filter_driver_is_refused(self, tmp_path: Path) -> None:
        marker, env = self._driver_repo(tmp_path)
        # The driver moves into an included file inside the tree: still refused.
        included = tmp_path / "drivers.cfg"
        included.write_text(f'[filter "evil"]\n\tsmudge = touch {marker}; cat\n', encoding="utf-8")
        subprocess.run(
            ["git", "config", "--replace-all", "filter.evil.smudge", "cat"],
            cwd=tmp_path,
            env=env,
            check=True,
        )
        subprocess.run(
            ["git", "config", "include.path", str(included)], cwd=tmp_path, env=env, check=True
        )
        (tmp_path / "file.c").write_text("int y;\n", encoding="utf-8")
        with pytest.raises(ValueError, match="filter\\.evil\\."):
            git_text(tmp_path, "diff", "--name-only", "-z", "HEAD", "--")
        assert not marker.exists()

    def test_benign_local_config_still_runs(self, tmp_path: Path) -> None:
        _marker, _env = self._driver_repo(tmp_path)
        for key in ("filter.evil.smudge", "filter.evil.clean"):
            subprocess.run(["git", "config", "--unset-all", key], cwd=tmp_path, check=True)
        assert git_text(tmp_path, "rev-parse", "--verify", "HEAD") != ""


def test_shared_console_drives_a_rich_progress_bar() -> None:
    """rich's Live enters its console (`with self.console:`); the lazy proxy had no __enter__."""
    from rich.progress import Progress

    from rebrew.utils import _LazyConsole

    progress = Progress(console=_LazyConsole(), transient=True)
    progress.start()
    try:
        task_id = progress.add_task("work", total=1)
        progress.update(task_id, advance=1)
        # Live entered the console: a proxy without __enter__ raises before any
        # task advances, so a completed tick proves the shared stderr console ran.
        assert progress.tasks[task_id].completed == 1
    finally:
        progress.stop()


def test_lazy_console_concurrent_materialize_publishes_one_real() -> None:
    """Workers racing first output share one console and drain queued themes once."""
    from concurrent.futures import ThreadPoolExecutor

    from rich.theme import Theme

    from rebrew.utils import _LazyConsole

    console = _LazyConsole()
    console.push_theme(Theme({"info": "cyan"}))

    def _touch() -> object:
        console.print("", end="")
        return console._real

    with ThreadPoolExecutor(max_workers=8) as pool:
        reals = list(pool.map(lambda _: _touch(), range(32)))
    assert len({id(item) for item in reals}) == 1
    assert reals[0] is not None
    assert console._pending_themes == []


def test_lazy_console_honours_columns_under_dumb_term(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TERM=dumb must not pin width 80 when COLUMNS asks for a wider console.

    Rich returns 80x25 for a dumb terminal unless both width and height are set
    at construction; CliRunner asserts on contiguous phrases then fail when
    error lines wrap mid-word (``duplicate symbol``).
    """
    from rebrew.utils import _LazyConsole

    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setenv("COLUMNS", "200")
    console = _LazyConsole()
    console.print("", end="")
    assert console._real is not None
    assert console._real.width == 200


class TestProcessEnvSnapshot:
    """One-generation environ copies never straddle a locked publish."""

    def test_scrub_never_tears_snapshot(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A clear+repopulate scrub under ``process_env_locked`` is one generation.

        Regression: the ops child's environment scrub ran clear/update steps
        unlocked while a lingering worker could snapshot mid-rewrite
        (``KeyError``, torn copies) in the reused forkserver child.
        """
        from rebrew.utils import process_env_locked, process_env_snapshot

        monkeypatch.setitem(os.environ, "REBREW_ENV_RACE_A", "keep")
        # The scrub thread clears the whole mapping, so monkeypatch's
        # teardown restore (prior value of the one setitem key) would lose
        # every other key pytest pinned at import (SOURCE_DATE_EPOCH etc.):
        # save the full mapping and restore it here, under the env lock,
        # before teardown runs. Threads are joined below first.
        prior_env = dict(os.environ)
        kept = {"REBREW_ENV_RACE_A": "keep", "PATH": os.environ.get("PATH", "")}
        stop = threading.Event()
        errors: list[str] = []
        reads = 0

        def scrub() -> None:
            while not stop.is_set():
                with process_env_locked():
                    os.environ.clear()
                    os.environ.update(kept)

        def read() -> None:
            nonlocal reads
            while not stop.is_set():
                try:
                    env = process_env_snapshot()
                except Exception as exc:
                    errors.append(f"{type(exc).__name__}: {exc}")
                    return
                reads += 1
                if env.get("REBREW_ENV_RACE_A") != "keep":
                    errors.append(f"torn scrub snapshot: {sorted(env)[:5]}")
                    return

        threads = [threading.Thread(target=scrub, daemon=True)] + [
            threading.Thread(target=read, daemon=True) for _ in range(2)
        ]
        from thread_util import join_all

        try:
            for thread in threads:
                thread.start()
            deadline = time.monotonic() + 5.0
            while reads == 0 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert reads > 0, "readers never ran; torn scrub would go unobserved"
        finally:
            stop.set()
            join_all(threads, timeout=5)
            with process_env_locked():
                os.environ.clear()
                os.environ.update(prior_env)
        assert not errors, errors

    def test_snapshot_never_tears_paired_publish(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.utils import process_env_snapshot, publish_process_env

        # Pre-create the keys so the publish toggles values only; deleting
        # keys here would race the readers' copies by construction.
        # ``setitem`` restores the prior environment on teardown — the
        # published keys otherwise leak into every later test in the worker.
        monkeypatch.setitem(os.environ, "REBREW_ENV_RACE_A", "0")
        monkeypatch.setitem(os.environ, "REBREW_ENV_RACE_B", "0")
        stop = threading.Event()
        errors: list[str] = []
        reads = 0

        def publish() -> None:
            generation = 0
            while not stop.is_set():
                generation += 1
                publish_process_env(
                    {
                        "REBREW_ENV_RACE_A": str(generation),
                        "REBREW_ENV_RACE_B": str(generation),
                    }
                )

        def read() -> None:
            nonlocal reads
            while not stop.is_set():
                try:
                    env = process_env_snapshot()
                except Exception as exc:
                    errors.append(f"{type(exc).__name__}: {exc}")
                    return
                reads += 1
                if env.get("REBREW_ENV_RACE_A") != env.get("REBREW_ENV_RACE_B"):
                    errors.append(
                        f"torn pair: {env.get('REBREW_ENV_RACE_A')} != "
                        f"{env.get('REBREW_ENV_RACE_B')}"
                    )
                    return

        threads = [threading.Thread(target=publish, daemon=True) for _ in range(2)] + [
            threading.Thread(target=read, daemon=True) for _ in range(2)
        ]
        from thread_util import join_all

        try:
            for thread in threads:
                thread.start()
            # Bounded wait for readers to actually exercise the lock, not a
            # fixed sleep: on a loaded worker 0.3s may pass with zero reads,
            # letting a torn publish slip through unobserved.
            deadline = time.monotonic() + 5.0
            while reads == 0 and time.monotonic() < deadline:
                time.sleep(0.005)
            assert reads > 0, "readers never ran; torn publish would go unobserved"
        finally:
            stop.set()
            join_all(threads, timeout=5)
        assert not errors, errors


class TestReportWording:
    """One spelling for counts, sizes and times in every report."""

    @pytest.mark.parametrize(
        ("count", "noun", "text"),
        [
            (0, "file", "0 files"),
            (1, "file", "1 file"),
            (1391, "function", "1,391 functions"),
            (2, "match", "2 matches"),
            (2, "address", "2 addresses"),
            (2, "entry", "2 entries"),
            (2, "key", "2 keys"),
        ],
    )
    def test_counted(self, count: int, noun: str, text: str) -> None:
        assert utils.counted(count, noun) == text

    def test_agree(self) -> None:
        assert [utils.agree(n, "has", "have") for n in (0, 1, 2)] == ["have", "has", "have"]

    def test_byte_size(self) -> None:
        assert utils.byte_size(1391) == "1,391 B"
        assert utils.byte_size("?") == "? B"

    def test_format_name(self) -> None:
        assert [utils.format_name(fmt) for fmt in ("elf", "ne", "macho")] == ["ELF", "NE", "Mach-O"]

    @pytest.mark.parametrize(
        ("stamp", "text"),
        [
            ("2026-12-27T14:03:59+00:00", "2026-12-27 14:03 UTC"),
            ("2026-12-27T15:03:59+01:00", "2026-12-27 14:03 UTC"),
            ("2026-12-27T14:03:59.123Z", "2026-12-27 14:03 UTC"),
            ("2026-12-27 14:03", "2026-12-27 14:03"),
            ("never", "never"),
        ],
    )
    def test_when(self, stamp: str, text: str) -> None:
        assert utils.when(stamp) == text


@pytest.mark.parametrize("text", ["~~ : relocation differs", "    ^~~~~~", "    ~~~~^~~~"])
def test_redaction_keeps_tildes_that_name_no_home(text: str) -> None:
    """The diff legend and a compiler's underline are not home paths."""
    assert utils.redact_log_personal_data(text) == text
    assert "alice" not in utils.redact_log_personal_data("~alice/src/f.c")
