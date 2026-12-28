"""Tests for per-library toolchain/flags overrides (rebrew-libraries.toml)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar
lazy from typing import IO

import pytest
from cli_json import cli_payload
from library_util import library_tree

from rebrew.compiler.overrides import resolve_compile_overrides
from rebrew.library.cli import app
from rebrew.metadata.functions import (
    LIBRARY_METADATA_FILE,
    apply_library_presets,
    find_library_override,
    parse_library_metadata,
)


class TestLibraryMetadata:
    def test_absent_file_returns_empty(self, tmp_path: Path) -> None:
        assert parse_library_metadata(tmp_path / LIBRARY_METADATA_FILE) == {}

    def test_returned_document_is_isolated_from_the_memo(self, tmp_path: Path) -> None:
        """Mutating a returned nested table must not poison later reads."""
        path = tmp_path / LIBRARY_METADATA_FILE
        path.write_text('toolchain = "msvc-6.0"\n[extra]\nnote = "x"\n', encoding="utf-8")
        first = parse_library_metadata(path)
        first["extra"]["note"] = "poisoned"
        first["toolchain"] = "gcc-14.2.0"
        second = parse_library_metadata(path)
        assert second == {"toolchain": "msvc-6.0", "extra": {"note": "x"}}

    def test_malformed_toml_raises(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import LibraryOverrideError

        bad = tmp_path / LIBRARY_METADATA_FILE
        bad.write_text("toolchain = [unclosed\n", encoding="utf-8")
        with pytest.raises(LibraryOverrideError, match=r"bad rebrew-libraries\.toml at"):
            parse_library_metadata(bad)

    def test_unstatable_file_raises_not_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A present-but-unstatable file is not an absent one.  Returning {}
        would tell the caller the library file was consulted and had no
        overrides, so every function below it silently compiled with the
        project default flags and the resulting SIZE_MISMATCH looked like a
        source regression."""
        from rebrew.metadata.functions import LibraryOverrideError

        bad = tmp_path / LIBRARY_METADATA_FILE
        bad.write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")

        real_stat = Path.stat

        def _boom(_self: Path, **kwargs: Any) -> Any:
            if _self == bad:
                raise PermissionError(13, "Permission denied")
            return real_stat(_self, **kwargs)

        monkeypatch.setattr(Path, "stat", _boom)
        with pytest.raises(LibraryOverrideError, match=r"cannot stat rebrew-libraries\.toml"):
            parse_library_metadata(bad)

    def test_non_string_field_raises(self, tmp_path: Path) -> None:
        """A table where a string belongs would be str()'d into the argv."""
        from rebrew.metadata.functions import LibraryOverrideError

        bad = tmp_path / LIBRARY_METADATA_FILE
        bad.write_text('toolchain = { name = "msvc-6.0" }\n', encoding="utf-8")
        with pytest.raises(LibraryOverrideError, match="toolchain must be a string, got dict"):
            parse_library_metadata(bad)

    def test_unknown_key_warns_and_still_applies(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        proj, lib, fn = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text(
            'toolchain = "msvc-6.0"\ntoolchn = "msvc-6.0-sp6"\n', encoding="utf-8"
        )
        with caplog.at_level("WARNING", logger="rebrew.metadata.functions"):
            ovr = find_library_override(fn, proj)
        assert ovr is not None and ovr.toolchain == "msvc-6.0"
        assert "unrecognized keys: toolchn" in caplog.text

    def test_unknown_toolchain_and_preset_warn(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        proj, lib, fn = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text(
            'toolchain = "msvc-6.0-sp99"\nlibrary = "msvcrt-sttaic"\n', encoding="utf-8"
        )
        with caplog.at_level("WARNING", logger="rebrew.metadata.functions"):
            ovr = find_library_override(fn, proj)
        # Declared fields still apply: a warning is not a silent drop.
        assert ovr is not None and ovr.toolchain == "msvc-6.0-sp99"
        assert "unknown toolchain 'msvc-6.0-sp99'" in caplog.text
        assert "unknown library preset 'msvcrt-sttaic'" in caplog.text

    def test_known_fields_do_not_warn(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        proj, lib, fn = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text(
            'library = "msvcrt-static"\ntoolchain = "msvc-6.0"\ncflags = "/O2 /Gd"\n',
            encoding="utf-8",
        )
        with caplog.at_level("WARNING", logger="rebrew.metadata.functions"):
            ovr = find_library_override(fn, proj)
        assert ovr is not None and ovr.presets == ("msvcrt-static",)
        assert "rebrew-libraries.toml" not in caplog.text

    def test_walk_up_finds_nearest(self, tmp_path: Path) -> None:
        proj, lib, fn = library_tree(tmp_path)
        (proj / LIBRARY_METADATA_FILE).write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")
        (lib / LIBRARY_METADATA_FILE).write_text('toolchain = "msvc-6.0-sp6"\n', encoding="utf-8")
        ovr = find_library_override(fn, proj)
        assert ovr is not None and ovr.path == lib / LIBRARY_METADATA_FILE
        assert ovr.toolchain == "msvc-6.0-sp6"  # nearest wins

    def test_no_override_returns_none(self, tmp_path: Path) -> None:
        proj, _, fn = library_tree(tmp_path)
        assert find_library_override(fn, proj) is None

    def test_presets_fill_missing_fields(self) -> None:
        merged, presets = apply_library_presets({"library": "msvcrt-static"})
        assert presets == ("msvcrt-static",)
        assert merged["toolchain"] == "msvc-6.0"
        assert merged["cflags"] == "/O2 /Gd /MT"

    def test_explicit_fields_win_over_presets(self) -> None:
        merged, _ = apply_library_presets(
            {"library": "msvcrt-static", "toolchain": "msvc-6.0-sp6", "cflags": "/O1"}
        )
        assert merged["toolchain"] == "msvc-6.0-sp6"
        assert merged["cflags"] == "/O1"

    def test_unknown_preset_no_merge(self) -> None:
        merged, presets = apply_library_presets({"library": "nope"})
        assert presets == ()
        assert "toolchain" not in merged


class TestResolveCompileOverrides:
    def _cfg(self, tmp_path: Path, **over: object) -> SimpleNamespace:
        base: dict[str, object] = {
            "root": tmp_path,
            "cflags_presets": {},
            "cflags": "",
            "cflags_explicit": False,
        }
        base.update(over)
        return SimpleNamespace(**base)

    def test_per_function_beats_library(self, tmp_path: Path) -> None:
        proj, lib, fn = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text(
            'toolchain = "msvc-6.0"\ncflags = "/O2 /Gd"\n', encoding="utf-8"
        )
        tc, cf = resolve_compile_overrides(
            self._cfg(tmp_path, root=proj),
            fn,
            "msvc-5.0",
            "/O1",
        )
        assert tc == "msvc-5.0"  # per-function wins
        assert cf == "/O1"

    def test_library_beats_default(self, tmp_path: Path) -> None:
        proj, lib, fn = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text(
            'toolchain = "msvc-6.0-sp6"\ncflags = "/O2 /Gd /MT"\n', encoding="utf-8"
        )
        tc, cf = resolve_compile_overrides(self._cfg(tmp_path, root=proj), fn, None, None)
        assert tc == "msvc-6.0-sp6"
        assert cf == "/O2 /Gd /MT"

    def test_default_fallback(self, tmp_path: Path) -> None:
        proj, _, fn = library_tree(tmp_path)
        tc, cf = resolve_compile_overrides(self._cfg(tmp_path, root=proj), fn, None, None)
        assert tc is None  # project default profile
        assert cf == "/O2 /Gd"  # resolve_cflags default

    def test_preset_drives_library(self, tmp_path: Path) -> None:
        proj, lib, fn = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text('library = "msvcrt-static"\n', encoding="utf-8")
        tc, cf = resolve_compile_overrides(self._cfg(tmp_path, root=proj), fn, None, None)
        assert tc == "msvc-6.0"
        assert cf == "/O2 /Gd /MT"


class TestLibraryCli:
    _runner: ClassVar[Any] = None

    def _invoke(self, *args: str) -> object:
        if TestLibraryCli._runner is None:
            from typer.testing import CliRunner

            TestLibraryCli._runner = CliRunner()
        return TestLibraryCli._runner.invoke(app, list(args))

    def test_list_finds_all_overrides(self, tmp_path: Path) -> None:
        proj, lib, _ = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")
        res = self._invoke("list", str(proj), "--json")
        assert res.exit_code == 0, res.output

        payload = cli_payload(res)
        assert len(payload["items"]) == 1
        assert payload["total"] == 1
        assert payload["items"][0]["toolchain"] == "msvc-6.0"

    def test_list_is_a_table(self, tmp_path: Path) -> None:
        proj, lib, _ = library_tree(tmp_path)
        (lib / LIBRARY_METADATA_FILE).write_text(
            'library = "zlib"\ntoolchain = "msvc-6.0"\n', encoding="utf-8"
        )
        res = self._invoke("list", str(proj))
        assert res.exit_code == 0, res.output
        head, row, *_rest = [line.split("  ") for line in res.output.splitlines() if line.strip()]
        assert [cell.strip() for cell in head if cell] == [
            "Directory",
            "Library",
            "Toolchain",
            "Flags",
        ]
        cells = [cell.strip() for cell in row if cell.strip()]
        assert cells[1:] == ["zlib", "msvc-6.0", "project default"]
        assert "inherit" not in res.output

    def test_show_names_the_project_default(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        self._invoke("set", str(lib), "--toolchain", "msvc-6.0")
        shown = self._invoke("show", str(lib))
        assert "  toolchain: msvc-6.0\n  flags:     project default\n" in shown.output

    def test_set_show_rm_roundtrip(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        res = self._invoke("set", str(lib), "--toolchain", "msvc-6.0", "--cflags", "/O2 /Gd")
        assert res.exit_code == 0, res.output
        assert (lib / LIBRARY_METADATA_FILE).exists()
        shown = self._invoke("show", str(lib), "--json")
        assert shown.exit_code == 0
        payload = cli_payload(shown)
        assert payload["found"] is True
        assert payload["toolchain"] == "msvc-6.0"
        assert payload["cflags"] == "/O2 /Gd"
        removed = self._invoke("remove", str(lib))
        assert removed.exit_code == 0
        assert not (lib / LIBRARY_METADATA_FILE).exists()

    def test_show_stops_at_project_root(self, tmp_path: Path) -> None:
        proj, lib, _ = library_tree(tmp_path)
        (proj / "rebrew-project.toml").write_text("", encoding="utf-8")
        (tmp_path / LIBRARY_METADATA_FILE).write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")
        shown = self._invoke("show", str(lib), "--json")
        assert shown.exit_code == 0, shown.output
        assert cli_payload(shown)["found"] is False

    def test_set_library_with_preset_rejected(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        res = self._invoke("set", str(lib), "--library", "zlib", "--preset", "msvcrt-static")
        assert res.exit_code != 0
        assert "mutually exclusive" in res.output
        assert not (lib / LIBRARY_METADATA_FILE).exists()

    def test_set_preset_merges_explicit(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        res = self._invoke(
            "set", str(lib), "--preset", "msvcrt-static", "--toolchain", "msvc-6.0-sp6"
        )
        assert res.exit_code == 0, res.output
        text = (lib / LIBRARY_METADATA_FILE).read_text(encoding="utf-8")
        assert "msvcrt-static" in text
        assert "msvc-6.0-sp6" in text
        # the preset's cflags still fill in
        ovr = find_library_override(lib, tmp_path)
        assert ovr is not None and ovr.cflags == "/O2 /Gd /MT"

    def test_set_unknown_library_name_warns(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        res = self._invoke("set", str(lib), "--library", "msvcrt-sttaic")
        assert res.exit_code == 0, res.output
        assert "not a known library preset" in res.output
        assert "msvcrt-sttaic" in (lib / LIBRARY_METADATA_FILE).read_text(encoding="utf-8")

    def test_set_dry_run_writes_nothing(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        res = self._invoke("set", str(lib), "--toolchain", "msvc-6.0", "--dry-run")
        assert res.exit_code == 0, res.output
        assert "would write" in res.output
        assert not (lib / LIBRARY_METADATA_FILE).exists()

    def test_rm_dry_run_keeps_file(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        (lib / LIBRARY_METADATA_FILE).write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")
        res = self._invoke("remove", str(lib), "--dry-run")
        assert res.exit_code == 0, res.output
        assert "would remove" in res.output
        assert (lib / LIBRARY_METADATA_FILE).exists()

    def test_unknown_toolchain_fails(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        res = self._invoke("set", str(lib), "--toolchain", "bogus-nope")
        assert res.exit_code == 2
        assert "unknown toolchain" in res.output
        assert not (lib / LIBRARY_METADATA_FILE).exists()

    def test_known_toolchain_accepts_all_profiles(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every registry profile is settable (docker-backed and native)."""
        from rebrew.compiler.toolchain import TOOLCHAINS

        # Each profile still goes through the real CLI, atomic replace, and readback.
        monkeypatch.setattr("os.fsync", lambda _fd: None)
        for name in sorted(TOOLCHAINS):
            lib = tmp_path / name
            lib.mkdir()
            res = self._invoke("set", str(lib), "--toolchain", name)
            assert res.exit_code == 0, f"{name}: {res.output}"
            ovr = find_library_override(lib, tmp_path)
            assert ovr is not None and ovr.toolchain == name, name

    def test_unknown_preset_fails(self, tmp_path: Path) -> None:
        lib = tmp_path / "lib"
        lib.mkdir()
        res = self._invoke("set", str(lib), "--preset", "nope", "--json")
        assert res.exit_code == 2, res.output
        assert cli_payload(res)["error"].startswith("unknown preset 'nope'")

    def test_set_preserves_comments_and_key_order(self, tmp_path: Path) -> None:
        """An in-place edit keeps what a hand-written file carries."""
        lib = tmp_path / "lib"
        lib.mkdir()
        meta = lib / LIBRARY_METADATA_FILE
        meta.write_text(
            "# MSVC CRT, built with the static multithreaded runtime\n"
            'library = "msvcrt-static"\n'
            'toolchain = "msvc-6.0"\n',
            encoding="utf-8",
        )
        res = self._invoke("set", str(lib), "--cflags", "/O1")
        assert res.exit_code == 0, res.output
        text = meta.read_text(encoding="utf-8")
        assert "# MSVC CRT" in text
        assert text.index("library") < text.index("cflags")

    def test_set_refuses_malformed_store(self, tmp_path: Path) -> None:
        """A bad file is never silently replaced by a fresh document."""
        lib = tmp_path / "lib"
        lib.mkdir()
        meta = lib / LIBRARY_METADATA_FILE
        bad = "toolchain = \n"
        meta.write_text(bad, encoding="utf-8")
        res = self._invoke("set", str(lib), "--toolchain", "msvc-6.0")
        assert res.exit_code != 0
        assert meta.read_text(encoding="utf-8") == bad

    def test_set_writes_under_the_metadata_write_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The read-modify-write is serialized against a competing writer."""
        import fcntl
        import threading

        from rebrew.utils import file_lock

        lib = tmp_path / "lib"
        lib.mkdir()
        meta = lib / LIBRARY_METADATA_FILE
        lockfile = meta.with_suffix(meta.suffix + ".lock").resolve()
        meta.write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")
        blocked = threading.Event()
        real_flock = fcntl.flock
        results = []

        def observe_contention(handle: IO[str], operation: int) -> None:
            if operation == fcntl.LOCK_EX and Path(handle.name) == lockfile:
                with pytest.raises(BlockingIOError):
                    real_flock(handle, operation | fcntl.LOCK_NB)
                blocked.set()
            real_flock(handle, operation)

        from thread_util import join_all

        results_lock = threading.Lock()

        def _write() -> None:
            result = self._invoke("set", str(lib), "--cflags", "/O1")
            with results_lock:
                results.append(result)

        writer = threading.Thread(target=_write, daemon=True)
        try:
            with file_lock(lockfile):
                monkeypatch.setattr(fcntl, "flock", observe_contention)
                writer.start()
                assert blocked.wait(10), "set did not contend for the library lock"
                assert meta.read_text(encoding="utf-8") == 'toolchain = "msvc-6.0"\n'
                meta.write_text('toolchain = "msvc-6.0-sp6"\n', encoding="utf-8")
        finally:
            if writer.ident is not None:
                join_all([writer], timeout=10)
        (result,) = results
        assert result.exit_code == 0, result.output
        assert parse_library_metadata(meta) == {"toolchain": "msvc-6.0-sp6", "cflags": "/O1"}


class TestLibraryCacheConcurrency:
    def test_negative_miss_sees_newly_created_file(self, tmp_path: Path) -> None:
        """A miss must not freeze 'no override' after a library file appears.

        Caching ``None`` hid hand-created (or uncleared) ``rebrew-libraries.toml``
        for the process lifetime and served project defaults instead.
        """
        from rebrew.metadata.functions import (
            LIBRARY_METADATA_FILE,
            clear_library_override_cache,
            find_library_override,
        )

        lib = tmp_path / "lib"
        lib.mkdir()
        clear_library_override_cache()
        assert find_library_override(lib, tmp_path) is None
        (lib / LIBRARY_METADATA_FILE).write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")
        ovr = find_library_override(lib, tmp_path)
        assert ovr is not None and ovr.toolchain == "msvc-6.0"

    def test_nearer_library_file_created_later_wins(self, tmp_path: Path) -> None:
        """Nearest-wins must hold after an outer hit was already resolved."""
        from rebrew.metadata.functions import (
            LIBRARY_METADATA_FILE,
            clear_library_override_cache,
            find_library_override,
        )

        inner = tmp_path / "lib" / "crt"
        inner.mkdir(parents=True)
        (tmp_path / "lib" / LIBRARY_METADATA_FILE).write_text(
            'toolchain = "msvc-6.0"\n', encoding="utf-8"
        )
        clear_library_override_cache()
        ovr = find_library_override(inner, tmp_path)
        assert ovr is not None and ovr.toolchain == "msvc-6.0"
        (inner / LIBRARY_METADATA_FILE).write_text('toolchain = "msvc-4.2"\n', encoding="utf-8")
        ovr = find_library_override(inner, tmp_path)
        assert ovr is not None and ovr.toolchain == "msvc-4.2"

    def test_concurrent_deleted_library_file_lookup_does_not_raise(self, tmp_path: Path) -> None:
        """Workers that all observe a deleted library file must not raise."""
        import threading

        from thread_util import join_all

        from rebrew.metadata.functions import (
            LIBRARY_METADATA_FILE,
            clear_library_override_cache,
            find_library_override,
        )

        lib = tmp_path / "lib"
        lib.mkdir()
        meta = lib / LIBRARY_METADATA_FILE
        meta.write_text('toolchain = "msvc-6.0"\n', encoding="utf-8")
        clear_library_override_cache()
        assert find_library_override(lib, tmp_path) is not None
        meta.unlink()

        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _worker() -> None:
            try:
                for _ in range(50):
                    find_library_override(lib, tmp_path)
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, daemon=True) for _ in range(16)]
        for t in threads:
            t.start()
        join_all(threads)
        assert errors == []


class TestLibraryFingerprintWalk:
    """The override fingerprint is recomputed once per directory, not per function."""

    def test_repeated_calls_walk_once_until_the_tree_changes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os

        import rebrew.metadata.functions as metadata
        from rebrew.compiler.overrides import resolve_compile_overrides_cached
        from rebrew.metadata.functions import (
            clear_library_override_cache,
            library_override_fingerprint,
        )

        proj, lib, fn = library_tree(tmp_path)
        # Age the whole watched chain past the racy-stat window: fresh dirs
        # are deliberately re-walked (a same-tick creation could hide), so
        # the memo-hit assertions below need steady-state timestamps.
        import time

        aged = time.time_ns() - 10_000_000_000
        for d in (proj, proj / "refs", lib, fn):
            os.utime(d, ns=(aged, aged))
        clear_library_override_cache()
        calls = {"n": 0}
        real = metadata.nearest_library_metadata_path

        def _counting(start: Path | str, root: Path | str | None = None) -> Path | None:
            calls["n"] += 1
            return real(start, root)

        monkeypatch.setattr(metadata, "nearest_library_metadata_path", _counting)
        assert library_override_fingerprint(fn, proj) is None
        assert calls["n"] == 1
        for _ in range(32):
            assert library_override_fingerprint(fn, proj) is None
        assert calls["n"] == 1
        cfg = SimpleNamespace(
            root=proj,
            cflags_presets={},
            cflags="",
            cflags_explicit=False,
            compiler_profile="",
            posix_style=False,
            target_name="server",
        )
        toolchain, _cflags = resolve_compile_overrides_cached(cfg, fn, "", "", "")
        assert toolchain is None
        held = calls["n"]
        toolchain, _cflags = resolve_compile_overrides_cached(cfg, fn, "", "", "")
        assert toolchain is None
        assert calls["n"] == held

        library = lib / LIBRARY_METADATA_FILE
        library.write_text('toolchain = "msvc-6.0-sp6"\n', encoding="utf-8")
        found = library_override_fingerprint(fn, proj)
        assert calls["n"] == held + 1
        assert found is not None and found[0] == str(library.resolve())

        later = found[1][0][1] + 1_000_000_000
        os.utime(library, ns=(later, later))
        edited = library_override_fingerprint(fn, proj)
        assert calls["n"] == held + 2
        assert edited is not None and edited[1][0][1] == later

        closer = fn / LIBRARY_METADATA_FILE
        closer.write_text('toolchain = "msvc-4.2"\n', encoding="utf-8")
        nearest = library_override_fingerprint(fn, proj)
        assert calls["n"] == held + 3
        assert nearest is not None and nearest[0] == str(closer.resolve())
        toolchain, _cflags = resolve_compile_overrides_cached(cfg, fn, "", "", "")
        assert toolchain == "msvc-4.2"
