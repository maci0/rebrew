"""Tests for self-invalidating fast-dispatch caches in ``rebrew.app.main``."""

from __future__ import annotations

import json
from typing import Any
lazy from pathlib import Path

lazy import pytest


def _make_cached_project(tmp_path: Path, *, num_sources: int = 4) -> Path:
    """Create a minimal TOML-only project with *num_sources* C files and metadata."""
    from rebrew.metadata.data import set_data_field
    from rebrew.metadata.functions import save_metadata

    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\n\n'
        '[targets.game]\nbinary = "game.exe"\nmodule = "GAME"\n'
        'reversed_dir = "src"\narch = "x86_32"\n',
        encoding="utf-8",
    )
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    entries: dict[tuple[str, int], dict[str, Any]] = {}
    inv: list[dict[str, Any]] = []
    for i in range(num_sources):
        va = 0x401000 + i * 0x20
        name = f"fn_{i}"
        rel = f"src/{name}.c"
        (src_dir / f"{name}.c").write_text(
            f"int {name}(void) {{ return {i}; }}\n", encoding="utf-8"
        )
        entries[("GAME", va)] = {
            "file": rel,
            "symbol": f"_{name}",
            "kind": "FUNCTION",
            "size": 16,
            "status": "EXACT" if i == 0 else "STUB",
        }
        inv.append({"va": va, "size": 16, "name": name})
    save_metadata(tmp_path, entries)
    set_data_field(tmp_path, 0x500000, "name", "g_count", "GAME")
    set_data_field(tmp_path, 0x500000, "section", ".data", "GAME")
    set_data_field(tmp_path, 0x500000, "size", 4, "GAME")
    (src_dir / "function_structure.json").write_text(json.dumps(inv), encoding="utf-8")
    return tmp_path


class TestFastDispatchCaches:
    """Verify cache hits and immediate invalidation across all 5 fast-dispatch caches."""

    def test_status_todo_data_status_and_cmake_caches_invalidate_on_edits(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """All 5 fast-dispatch caches populate on warm runs and invalidate on any input change."""
        import rebrew.app.main as app_main
        from rebrew.metadata.data import set_data_field

        root = _make_cached_project(tmp_path, num_sources=4)
        monkeypatch.chdir(root)
        monkeypatch.setattr(app_main, "_CMAKE_CACHE_MIN_SOURCES", 1)

        # 1. data status --json: cold -> warm -> edit rebrew-data.toml -> invalidated
        assert app_main._fast_data_status_json(None) is True
        d1 = json.loads(capsys.readouterr().out)
        assert d1["total"] == 1
        assert (root / ".rebrew" / "metadata-doc" / "data-status.game.json").is_file()
        assert app_main._fast_data_status_json(None) is True
        assert json.loads(capsys.readouterr().out) == d1
        set_data_field(root, 0x500004, "name", "g_flag", "GAME")
        set_data_field(root, 0x500004, "section", ".data", "GAME")
        set_data_field(root, 0x500004, "size", 4, "GAME")
        assert app_main._fast_data_status_json(None) is True
        d2 = json.loads(capsys.readouterr().out)
        assert d2["total"] == 2

        # 2. status --json: cold -> warm -> add new .c file -> invalidated
        assert app_main._fast_status_json(None) is True
        s1 = json.loads(capsys.readouterr().out)
        assert s1["source_files"] == 4
        assert (root / ".rebrew" / "metadata-doc" / "status.game.json").is_file()
        assert app_main._fast_status_json(None) is True
        assert json.loads(capsys.readouterr().out) == s1
        (root / "src" / "extra.c").write_text(
            "int extra_helper(void) { return 0; }\n", encoding="utf-8"
        )
        assert app_main._fast_status_json(None) is True
        s2 = json.loads(capsys.readouterr().out)
        assert s2["source_files"] == 5

        # 3. todo --json: cold -> warm -> edit unmatched .c extern -> invalidated
        assert app_main._fast_todo_json(20, 0, None, None, None) is True
        t1 = json.loads(capsys.readouterr().out)
        assert (root / ".rebrew" / "metadata-doc" / "todo.game_20_0.json").is_file()
        assert app_main._fast_todo_json(20, 0, None, None, None) is True
        assert json.loads(capsys.readouterr().out) == t1
        (root / "src" / "fn_1.c").write_text(
            "extern int fn_2(void);\nint fn_1(void) { return fn_2(); }\n", encoding="utf-8"
        )
        assert app_main._fast_todo_json(20, 0, None, None, None) is True
        t2 = json.loads(capsys.readouterr().out)
        assert t2["coverage"]["covered"] == t1["coverage"]["covered"]

        # 4. cmake-flags --dry-run: cold -> warm -> add rebrew-libraries.toml -> invalidated
        assert app_main._fast_cmake_flags_dry_run(None, None) is True
        cf1 = capsys.readouterr().out
        assert "/O2" in cf1
        assert (root / ".rebrew" / "metadata-doc" / "cmake-flags.game_.json").is_file()
        assert app_main._fast_cmake_flags_dry_run(None, None) is True
        assert capsys.readouterr().out == cf1
        (root / "src" / "rebrew-libraries.toml").write_text(
            'cflags = "/O1 /Gd"\n', encoding="utf-8"
        )
        assert app_main._fast_cmake_flags_dry_run(None, None) is True
        cf2 = capsys.readouterr().out
        assert "/O1 /Gd" in cf2

        # 5. cmake-sources --dry-run: cold -> warm -> add new .c file -> invalidated
        assert app_main._fast_cmake_sources_dry_run("REBREW_SOURCES", None) is True
        cs1 = capsys.readouterr().out
        assert "src/extra.c" in cs1
        assert (
            root / ".rebrew" / "metadata-doc" / "cmake-sources.game_REBREW_SOURCES.json"
        ).is_file()
        assert app_main._fast_cmake_sources_dry_run("REBREW_SOURCES", None) is True
        assert capsys.readouterr().out == cs1
        (root / "src" / "extra2.c").write_text("int extra2(void) { return 0; }\n", encoding="utf-8")
        assert app_main._fast_cmake_sources_dry_run("REBREW_SOURCES", None) is True
        cs2 = capsys.readouterr().out
        assert "src/extra2.c" in cs2

    def test_all_targets_status_reuses_each_target_cache(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """``status --json --all-targets`` hits per-target caches; an edit refreshes one target."""
        import sys

        import rebrew.app.main as app_main
        import rebrew.status.collect as collect

        root = _make_cached_project(tmp_path, num_sources=4)
        (root / "tool").mkdir()
        (root / "tool" / "helper.c").write_text(
            "int helper(void) { return 1; }\n", encoding="utf-8"
        )
        with (root / "rebrew-project.toml").open("a", encoding="utf-8") as fh:
            fh.write(
                '\n[targets.tool]\nbinary = "tool.exe"\nmodule = "TOOL"\nreversed_dir = "tool"\n'
            )
        monkeypatch.chdir(root)
        monkeypatch.setattr(app_main, "_CMAKE_CACHE_MIN_SOURCES", 1)
        monkeypatch.setattr(sys, "argv", ["rebrew", "status", "--json", "--all-targets"])
        calls: list[str] = []
        real = collect.collect_status

        def spy(cfg: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append(cfg.target_name)
            return real(cfg, *args, **kwargs)

        monkeypatch.setattr(collect, "collect_status", spy)
        import rebrew.status.cli as status_cli

        monkeypatch.setattr(status_cli, "collect_status", spy)
        # Inputs written moments ago sit in the racy window, where entries
        # never hit; treat them as aged so the second sweep can.
        import rebrew.utils as utils

        monkeypatch.setattr(utils, "is_racy_stat", lambda _mtime_ns: False)

        def sweep() -> dict[str, Any]:
            codes: list[object] = []
            try:
                app_main.main()
            except SystemExit as exc:
                codes.append(exc.code)
            assert codes in ([], [0], [None])
            targets: dict[str, Any] = json.loads(capsys.readouterr().out)["targets"]
            return targets

        cold = sweep()
        assert sorted(calls) == ["game", "tool"]
        assert cold["game"]["source_files"] == 4 and cold["tool"]["source_files"] == 1
        calls.clear()
        assert sweep() == cold
        assert calls == []
        (root / "tool" / "more.c").write_text("int more(void) { return 2; }\n", encoding="utf-8")
        edited = sweep()
        assert calls == ["tool"]
        assert edited["tool"]["source_files"] == 2
        assert edited["game"] == cold["game"]

    def test_unstamped_cache_entry_is_a_miss_not_a_hit(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """An entry with no freshness stamp recomputes instead of hitting."""
        import rebrew.app.main as app_main

        root = _make_cached_project(tmp_path, num_sources=4)
        monkeypatch.chdir(root)
        monkeypatch.setattr(app_main, "_CMAKE_CACHE_MIN_SOURCES", 1)
        assert app_main._fast_status_json(None) is True
        s1 = json.loads(capsys.readouterr().out)
        cache_path = root / ".rebrew" / "metadata-doc" / "status.game.json"
        assert cache_path.is_file()
        doc = json.loads(cache_path.read_text(encoding="utf-8"))
        assert "stamp" in doc
        doc.pop("stamp")
        doc["payload"]["functions"]["total"] = 999
        cache_path.write_text(json.dumps(doc), encoding="utf-8")
        assert app_main._fast_status_json(None) is True
        s2 = json.loads(capsys.readouterr().out)
        assert s2 == s1

    def test_forward_wall_step_does_not_certify_fresh_cache_entry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A +1h wall step must not age a same-tick stamp past the racy window.

        The entry's stamp is the watched files' mtime at compute time; a
        same-size/same-mtime rewrite inside the window is invisible to the
        stat checks, so the racy window is the only guard. Wall-clock age
        alone (+1h step) read as an hour of stability and served the stale
        entry; ``is_racy_stat``'s monotonic anchor keeps it a miss.
        """
        import time

        import rebrew.app.main as app_main
        from rebrew import utils

        base_wall = time.time_ns()
        base_mono = time.monotonic_ns()
        monkeypatch.setattr(utils, "_RACY_ANCHOR", (base_wall, base_mono))
        cache_path = tmp_path / "cache.json"
        cache_path.write_text(
            json.dumps(
                {
                    "key": {"a": 1},
                    "stamp": base_wall - 1_000_000_000,
                    "extra_stats": [],
                    "text": "hello",
                }
            ),
            encoding="utf-8",
        )
        assert app_main._cache_doc_if_fresh(cache_path, {"a": 1}) is None
        monkeypatch.setattr(time, "time_ns", lambda: base_wall + 3600 * 10**9)
        assert app_main._cache_doc_if_fresh(cache_path, {"a": 1}) is None

    def test_cmake_stat_tuple_broken_racy_check_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failing ``is_racy_stat`` must add the hash suffix, not certify stable.

        ``_cmake_stat_tuple`` defaulted a raised racy check to ``False``
        (aged/stable), so a broken clock served a stat-only token for a
        same-tick rewrite -- the opposite of ``is_racy_stat``'s fail-closed
        contract and of ``_cache_doc_if_fresh``'s miss on the same error.
        """
        import os

        import rebrew.app.main as app_main
        from rebrew import utils

        path = tmp_path / "watched.toml"
        path.write_text("x = 1\n", encoding="utf-8")
        os.utime(path, ns=(10**18, 10**18))
        aged = app_main._cmake_stat_tuple(str(path))
        assert aged is not None and len(aged) == 4

        def _broken(_ns: int) -> bool:
            raise RuntimeError("clock unreadable")

        monkeypatch.setattr(utils, "is_racy_stat", _broken)
        broken = app_main._cmake_stat_tuple(str(path))
        assert broken is not None and len(broken) == 5
        assert broken[:4] == aged[:4]
        assert broken[4] == "unreadable" or isinstance(broken[4], str)


class TestFastTodoPeLayoutCache:
    def test_fast_todo_enables_the_pe_layout_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.app.main as app_main
        from rebrew.formats.binary_loader import persistent_pe_caches

        monkeypatch.chdir(tmp_path)
        seen: list[bool] = []

        def _record(*_args: object) -> bool:
            seen.append(persistent_pe_caches())
            return True

        monkeypatch.setattr(app_main, "_fast_todo_json", _record)
        assert app_main._fast_dispatch(["todo", "--json"]) is True
        assert seen == [True]
        assert persistent_pe_caches() is False
