"""Tests for rebrew todo prioritized action dashboard."""

import json
import os
import shlex
import sys
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any, override

import pytest
from cache_util import cache_text
from cli_json import cli_payload
from source_util import write_store_fixture

from rebrew import angr_analysis as _angr_analysis_for_patch
from rebrew import status as status_cmd
from rebrew.catalog import FunctionEntry
from rebrew.library import identify
from rebrew.library import match as library_match
from rebrew.todo import (
    CAT_COMPILE_ERROR,
    CAT_DOCUMENTED,
    CAT_EXACT_ONLY,
    CAT_EXTRACT_ERROR,
    CAT_FIX_DELTA,
    CAT_IDENTIFY_LIBRARY,
    CAT_IMPROVE_MATCH,
    CAT_MISSING_ANNOTATION,
    CAT_NAKED,
    CAT_POSTLINK,
    CAT_RUN_PROVER,
    CAT_SETUP,
    CAT_START_FUNCTION,
    TodoItem,
    calculate_roi,
    collect_all,
)
from rebrew.todo.collectors import (
    collect_active_functions,
    collect_data_drift,
    collect_library_candidates,
    collect_new_functions,
    collect_postlink_rewritten,
    collect_prover_candidates,
    collect_setup_steps,
)

# The lanes take the command-layer callables ``rebrew todo`` injects
# (``todo.collect_all``); these read them at call time so monkeypatches apply.


def _status_fns() -> dict[str, Any]:
    return {
        "effective_status_fn": status_cmd.effective_status,
        "prover_available_fn": _angr_analysis_for_patch.angr_available,
    }


def _library_fns() -> dict[str, Any]:
    return {
        "infer_module_fn": identify.infer_module,
        "stock_lib_fns": (
            library_match.stock_lib_cache,
            library_match.stock_lib_valid,
            library_match.index_library,
            library_match.match_bytes,
        ),
    }


def _collect_active_functions(*args: Any, **kwargs: Any) -> list[TodoItem]:
    return collect_active_functions(*args, **kwargs, **_status_fns())


def _collect_prover_candidates(*args: Any) -> list[TodoItem]:
    return collect_prover_candidates(*args, **_status_fns())


def _collect_new_functions(*args: Any) -> list[TodoItem]:
    return collect_new_functions(*args, **_library_fns())


def _collect_library_candidates(*args: Any) -> list[TodoItem]:
    return collect_library_candidates(*args, infer_module_fn=identify.infer_module)


def _collect_data_drift(*args: Any) -> list[TodoItem]:
    from rebrew.status.collect import postlink_copied_ranges, span_is_copied

    return collect_data_drift(
        *args,
        copied_ranges_fn=postlink_copied_ranges,
        span_is_copied_fn=span_is_copied,
    )


def _collect_postlink_rewritten(*args: Any) -> list[TodoItem]:
    return collect_postlink_rewritten(*args, find_built_image_fn=status_cmd.find_built_image)


def _make_cfg(tmp_path: Path, **overrides: object) -> SimpleNamespace:
    defaults: dict[str, Any] = {
        "root": tmp_path,
        "target_name": "test",
        "target_binary": tmp_path / "test.exe",
        "binary_format": "pe",
        "arch": "x86_32",
        "compiler_command": "gcc",
        "reversed_dir": tmp_path / "src",
        "metadata_dir": tmp_path,
        "bin_dir": tmp_path / "bin",
        "source_ext": ".c",
        "module": "TEST",
        "iat_thunks": [],
        "ignored_symbols": [],
        "library_modules": set(),
        "compiler_profile": "msvc-6.0",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _todo_detail_reads_within_budget(reads: int) -> bool:
    """True when details were read for the one listed row and no skipped row."""
    return 0 < reads <= 3


# ---------------------------------------------------------------------------
# Scoring tests
# ---------------------------------------------------------------------------


def test_data_symbol_does_not_replace_the_function_at_its_address(tmp_path: Path) -> None:
    """exact-only scores 0 and start-data scores 10. Same address, both stay."""
    write_store_fixture(
        tmp_path / "rebrew-data.toml",
        'format = 2\n["TEST.0x00001000"]\nname = "g_same"\nsize = 16\nsection = ".rdata"\n',
        encoding="utf-8",
    )
    cfg = _make_cfg(tmp_path)
    existing = {
        0x1000: {"status": "RELOC", "symbol": "fn", "size": "16", "filename": "fn.c"},
    }
    items = collect_all(cfg, [], existing, {0x1000: "fn.c"})  # type: ignore[arg-type]
    cats = {item.category for item in items if item.va == 0x1000}
    assert cats == {"exact-only", "start-data"}


class TestScoring:
    def test_base_match_pct(self) -> None:
        # Match % 80, size 200 -> base 33.0. Size < 300 (+5). Total 38.0
        score = calculate_roi(200, 80.0, None)
        assert score == 38.0

    def test_small_delta_massive_boost(self) -> None:
        # Match % 80, size 200 -> base 33.0. 3b delta (+25.0). Size < 300 (+5). Total 63.0
        score_3b = calculate_roi(200, 80.0, 3)
        assert score_3b == 63.0

    def test_medium_delta_boost(self) -> None:
        # Match % 80, size 200 -> base 33.0. 15b delta (+15.0). Size < 300 (+5). Total 53.0
        score_15b = calculate_roi(200, 80.0, 15)
        assert score_15b == 53.0

    def test_size_modifiers(self) -> None:
        tiny = calculate_roi(20, 50.0, None)  # +15 = 60
        small = calculate_roi(100, 50.0, None)  # +10 = 55
        medium = calculate_roi(200, 50.0, None)  # +5 = 50
        large = calculate_roi(500, 50.0, None)  # +0 = 45
        huge = calculate_roi(1200, 50.0, None)  # -15 = 30
        assert tiny > small > medium > large > huge

    def test_stubborn_diff_penalty(self) -> None:
        # 99% no delta: base 65-39.6=25.4, size<300 +5, stubborn -15 -> 15.4.
        # Exact: a bare <80 bound passes even with penalty/boost deleted.
        assert calculate_roi(200, 99.0, None) == pytest.approx(15.4)
        # Measured 10b delta at 96%: base 26.6, +15 delta, +5 size -> 46.6.
        assert calculate_roi(200, 96.0, 10) == pytest.approx(46.6)
        # Pair pin: same 96% unmeasured drops by exactly the 15+15 swing.
        assert calculate_roi(200, 96.0, None) == pytest.approx(16.6)

    def test_missing_match_defaults_to_zero(self) -> None:
        # size 150, match None -> base 65.0. Size < 300 (+5). Total 70.0
        score = calculate_roi(150, None, None)
        assert score == 70.0

    def test_out_of_range_match_pct_clamps_to_the_boundaries(self) -> None:
        """A corrupt row above 100 would push the base score below zero,
        ranking it easier than a fresh 0% function."""
        assert calculate_roi(200, 150.0, None) == calculate_roi(200, 100.0, None)
        assert calculate_roi(200, -20.0, None) == calculate_roi(200, 0.0, None)

    def test_negative_delta_reads_as_unmeasured(self) -> None:
        # A corrupt row can carry total - match_count < 0 (truncated compare);
        # -9999 is not a 0-byte quick win.
        assert calculate_roi(200, 80.0, -9999) == calculate_roi(200, 80.0, None)

    def test_negative_size_skips_tiny_boost(self) -> None:
        # Hand-edited size=-1 used to hit ``size < 50`` (+15), ranking above a
        # real 200-byte function (base 45 + 5 = 50). Negative/bool sizes get
        # no size modifier; size 0 keeps the historical tiny boost.
        assert calculate_roi(-1, 50.0, None) == pytest.approx(45.0)
        assert calculate_roi(-1, 50.0, None) < calculate_roi(200, 50.0, None)
        assert calculate_roi(True, 50.0, None) == pytest.approx(45.0)  # type: ignore[arg-type]
        assert calculate_roi(0, 50.0, None) == calculate_roi(20, 50.0, None)


# ---------------------------------------------------------------------------
# Collector tests
# ---------------------------------------------------------------------------


class TestCallerCounts:
    """`caller_counts` (the +ROI caller boost and "unblocks N caller(s)" note)
    counts only UNRESOLVED callers."""

    def test_matched_caller_does_not_count(self, tmp_path: Path) -> None:
        from rebrew.todo import caller_counts

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True, exist_ok=True)
        (cfg.reversed_dir / "a.c").write_text(
            "extern int helper(void);\nint matched(void) { return helper(); }\n", encoding="utf-8"
        )
        (cfg.reversed_dir / "b.c").write_text(
            "extern int helper(void);\nint other(void) { return helper(); }\n", encoding="utf-8"
        )
        assert caller_counts(cfg) == {"helper": 2}
        # a.c's function is byte-matched; it no longer needs helper.
        assert caller_counts(cfg, {"a.c"}) == {"helper": 1}

    def test_extern_names_are_reused_across_processes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A new process reuses stored extern names and still applies the match filter.

        Gate: the parser count. A source without ``extern`` is not parsed;
        editing one file reparses only it.
        """
        import rebrew.c_syntax.parser as c_parser
        import rebrew.todo as todo

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True, exist_ok=True)
        (cfg.reversed_dir / "a.c").write_text(
            "extern int helper(void);\nint matched(void) { return helper(); }\n",
            encoding="utf-8",
        )
        (cfg.reversed_dir / "b.c").write_text(
            "extern int helper(void);\nint other(void) { return helper(); }\n",
            encoding="utf-8",
        )
        (cfg.reversed_dir / "c.c").write_text("int local(void) { return 1; }\n", encoding="utf-8")
        # Age past the racily-clean window: the stat-keyed cache never serves
        # fresh files (a same-stat rewrite would hide).
        for _name in ("a.c", "b.c", "c.c"):
            _p = cfg.reversed_dir / _name
            _st = _p.stat()
            os.utime(_p, ns=(_st.st_atime_ns, _st.st_mtime_ns - 10 * 10**9))
        calls = {"n": 0}
        real = c_parser.find_extern_function_names

        def counting(source: str) -> list[str]:
            calls["n"] += 1
            return real(source)

        monkeypatch.setattr(c_parser, "find_extern_function_names", counting)
        todo.EXTERN_CACHE.clear()
        assert todo.caller_counts(cfg) == {"helper": 2}
        assert calls["n"] == 2

        todo.EXTERN_CACHE.clear()
        assert todo.caller_counts(cfg) == {"helper": 2}
        assert calls["n"] == 2
        assert todo.caller_counts(cfg, {"a.c"}) == {"helper": 1}
        assert calls["n"] == 2

        (cfg.reversed_dir / "b.c").write_text(
            "extern int helper(void);\nextern int other(void);\n",
            encoding="utf-8",
        )
        todo.EXTERN_CACHE.clear()
        assert todo.caller_counts(cfg) == {"helper": 2, "other": 1}
        assert calls["n"] == 3

    def test_fresh_source_is_never_served_or_stored(self, tmp_path: Path) -> None:
        """A racily fresh source bypasses the stat-keyed extern cache.

        A same-size rewrite in the racily-clean window can share the stamp;
        serving or storing under it resurrects stale names until the file ages
        out of :func:`rebrew.utils.is_racy_stat`.
        """
        import rebrew.todo as todo

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True, exist_ok=True)
        source = cfg.reversed_dir / "a.c"
        source.write_text("extern int helper(void);\n", encoding="utf-8")
        todo.EXTERN_CACHE.clear()
        assert todo.caller_counts(cfg) == {"helper": 1}
        cache = todo.EXTERN_CACHE[str(cfg.metadata_dir)]
        assert cache["files"] == {}
        source.write_text("extern int second(void);\n", encoding="utf-8")
        assert todo.caller_counts(cfg) == {"second": 1}

    def test_warm_scan_does_not_resolve_absolute_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A warm scan keys and displays absolute walked paths without a resolve walk.

        ``cfg.reversed_dir`` is absolute in a loaded project: the key is the
        spelling, the display path a prefix slice. Resolving every source made
        the caller-count loop walk the filesystem per file.
        """
        import rebrew.todo as todo
        from rebrew.source.discovery import scan_files

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True, exist_ok=True)
        (cfg.reversed_dir / "a.c").write_text(
            "extern int helper(void);\nint a(void) { return helper(); }\n",
            encoding="utf-8",
        )
        (cfg.reversed_dir / "b.c").write_text("int b(void) { return 1; }\n", encoding="utf-8")
        scanned = scan_files(cfg.reversed_dir)
        todo.EXTERN_CACHE.clear()
        assert todo.caller_counts(cfg, scanned=scanned) == {"helper": 1}

        todo.EXTERN_CACHE.clear()
        calls = {"n": 0}
        real = Path.resolve

        def counting(self: Path, *args: Any, **kwargs: Any) -> Path:
            calls["n"] += 1
            return real(self, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", counting)
        assert todo.caller_counts(cfg, {"a.c"}, scanned=scanned) == {}
        assert calls["n"] == 0

    def test_extern_cache_is_bounded(self, tmp_path: Path) -> None:
        """A process that visits many project roots must not retain every one."""
        import rebrew.todo as todo

        todo.EXTERN_CACHE.clear()
        directories = [tmp_path / f"project-{index}" for index in range(todo.EXTERN_CACHE_MAX + 2)]
        for directory in directories:
            directory.mkdir()
            todo.begin_extern_cache(directory)
        assert len(todo.EXTERN_CACHE) == todo.EXTERN_CACHE_MAX
        assert str(directories[0]) not in todo.EXTERN_CACHE
        assert str(directories[-1]) in todo.EXTERN_CACHE

    def test_extern_cache_flush_serializes_a_concurrent_remember(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A flush must not mark a remember clean before it reaches the file."""
        import threading

        from thread_util import join_all

        import rebrew.todo as todo
        import rebrew.utils as utils

        first = tmp_path / "a.c"
        first.write_text("extern int f(void);\n")
        second = tmp_path / "b.c"
        second.write_text("extern int g(void);\n")
        for _p in (first, second):
            _st = _p.stat()
            os.utime(_p, ns=(_st.st_atime_ns, _st.st_mtime_ns - 10 * 10**9))
        todo.EXTERN_CACHE.clear()
        cache = todo.begin_extern_cache(tmp_path)
        first_stamp = todo.extern_source_stamp(first)
        second_stamp = todo.extern_source_stamp(second)
        assert first_stamp is not None and second_stamp is not None
        todo.extern_cache_remember(cache, first, first_stamp, ["f"])

        writing = threading.Event()
        release = threading.Event()
        real_write = utils.atomic_write_text

        def _blocking_write(path, text, **kwargs):
            writing.set()
            assert release.wait(10.0), "test never released the extern write"
            return real_write(path, text, **kwargs)

        monkeypatch.setattr(utils, "atomic_write_text", _blocking_write)
        flush = threading.Thread(target=todo.flush_extern_cache, args=(cache,))
        flush.start()
        assert writing.wait(10.0), "flush never reached the write"

        remembered = threading.Event()
        attempting = threading.Event()

        def _remember() -> None:
            attempting.set()
            todo.extern_cache_remember(cache, second, second_stamp, ["g"])
            remembered.set()

        remember = threading.Thread(target=_remember)
        remember.start()
        # Gate on the contender actually running: without the handshake a
        # starved thread makes ``not remembered.wait`` pass having proved
        # nothing about the lock.
        assert attempting.wait(10.0), "remember thread never started"
        assert not remembered.wait(0.2), "remember ran inside the flush window"
        release.set()
        join_all([flush, remember])
        assert remembered.is_set()
        assert cache["dirty"] is True

    def test_extern_cache_publishes_one_record_per_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two lookups that miss together must share one record.

        Each caller built its own record from the same cache file and the later
        publish replaced the earlier, so two scans flushed separate partial maps.
        """
        import threading

        import rebrew.todo as todo

        cache_path = tmp_path / ".rebrew" / "extern-names.json"
        cache_path.parent.mkdir(parents=True)
        cache_path.write_text(
            json.dumps({"version": todo.EXTERN_CACHE_VERSION, "files": {}}), encoding="utf-8"
        )
        todo.EXTERN_CACHE.clear()
        published = {
            "dir": tmp_path,
            "files": {},
            "dirty": False,
            "lock": threading.Lock(),
        }
        real_loads = todo.json.loads

        def _loads(text: str) -> object:
            # The peer publishes between this caller's lookup and publish.
            with todo.EXTERN_CACHE_LOCK:
                todo.EXTERN_CACHE.setdefault(todo.extern_path_key(tmp_path), published)
            return real_loads(text)

        monkeypatch.setattr(todo.json, "loads", _loads)
        assert todo.begin_extern_cache(tmp_path) is published

    def test_unversioned_extern_cache_is_ignored(self, tmp_path: Path) -> None:
        """A sidecar written by older parser semantics must not answer lookups."""
        import json

        import rebrew.todo as todo

        directory = tmp_path / "project"
        cache_path = directory / ".rebrew" / "extern-names.json"
        cache_path.parent.mkdir(parents=True)
        source = tmp_path / "a.c"
        source.write_text("extern int f(void);\n")
        entry = {"stamp": [1, 2, 3, 4], "names": ["f"]}
        cache_path.write_text(json.dumps({str(source): entry}), encoding="utf-8")
        todo.EXTERN_CACHE.clear()
        assert todo.begin_extern_cache(directory)["files"] == {}
        cache_path.write_text(
            json.dumps({"version": todo.EXTERN_CACHE_VERSION, "files": {str(source): entry}}),
            encoding="utf-8",
        )
        todo.EXTERN_CACHE.clear()
        assert todo.begin_extern_cache(directory)["files"] == {str(source): entry}


class TestCollectors:
    @pytest.mark.parametrize(
        ("status", "category", "score"),
        [("COMPILE_ERROR", CAT_COMPILE_ERROR, 200.0), ("EXTRACT_ERROR", CAT_EXTRACT_ERROR, 150.0)],
    )
    def test_durable_errors_without_cache(self, status: str, category: str, score: float) -> None:
        existing = {0x1000: {"status": status, "symbol": "_broken", "filename": "broken.c"}}
        items = _collect_active_functions(existing, {0x1000: 38}, {}, {})
        assert len(items) == 1
        assert (items[0].category, items[0].roi_score, items[0].status) == (category, score, status)
        assert items[0].command == "rebrew test 0x00001000"

    @pytest.mark.parametrize("status", ["COMPILE_ERROR", "EXTRACT_ERROR"])
    def test_cached_exact_supersedes_durable_error(self, status: str) -> None:
        from rebrew.verify.cache import VerifyCacheEntry

        entry = VerifyCacheEntry(
            source_hash="",
            filepath="a.c",
            mtime_ns=0,
            status="EXACT",
            va=0x1000,
            size=38,
            name="a",
            message="",
            passed=True,
        )
        assert not _collect_active_functions(
            {0x1000: {"status": status, "symbol": "_a"}}, {}, {}, {"0x00001000": entry}
        )

    @pytest.mark.parametrize("status", ["COMPILE_ERROR", "EXTRACT_ERROR"])
    def test_proven_precedence_applies_to_cached_errors(self, status: str) -> None:
        from rebrew.verify.cache import VerifyCacheEntry

        entry = VerifyCacheEntry(
            source_hash="",
            filepath="a.c",
            mtime_ns=0,
            status=status,
            va=0x1000,
            size=38,
            name="a",
            message="",
            passed=False,
        )
        items = _collect_active_functions(
            {0x1000: {"status": "PROVEN", "symbol": "_a"}}, {}, {}, {"0x00001000": entry}
        )
        assert len(items) == 1
        assert (items[0].category, items[0].status) == (CAT_IMPROVE_MATCH, "PROVEN")

    def test_active_functions_compile_error(self, tmp_path: Path) -> None:
        _cfg = _make_cfg(tmp_path)
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="a.c",
                mtime_ns=0,
                status="COMPILE_ERROR",
                va=0x1000,
                size=100,
                name="a",
                message="",
                passed=False,
            )
        }
        items = _collect_active_functions({0x1000: {"status": "STUB"}}, {}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_COMPILE_ERROR
        assert items[0].roi_score == 200.0

    def test_active_functions_extract_error_not_fix_delta(self, tmp_path: Path) -> None:
        """EXTRACT_ERROR (symbol not in .obj) has delta=0 but is NOT a '0B
        diff' fix-delta quick-win: a flag sweep cannot fix a missing symbol.
        Regression: guild-rebrew's EXTRACT_ERROR stubs showed as fix-delta, ROI 85."""
        _cfg = _make_cfg(tmp_path)
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="a.c",
                mtime_ns=0,
                status="EXTRACT_ERROR",
                va=0x1000,
                size=100,
                name="a",
                message="",
                passed=False,
            )
        }
        items = _collect_active_functions({0x1000: {"status": "STUB"}}, {}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_EXTRACT_ERROR
        assert items[0].byte_delta is None  # no bytes extracted → no measured delta
        assert items[0].command == "rebrew test 0x00001000"
        assert "Symbol not found" in items[0].description

    def test_active_functions_missing_annotation(self) -> None:
        existing = {0x1000: {"status": "STUB", "symbol": "", "filename": "a.c"}}
        items = _collect_active_functions(existing, {0x1000: 50}, {}, {})
        assert len(items) == 1
        assert items[0].category == CAT_MISSING_ANNOTATION
        assert items[0].name == "FUN_00001000"

    def test_fun_named_near_matching_not_missing_annotation(self) -> None:
        """A measured NEAR_MATCHING with the default FUN_ label is matched work:
        verify-driven lanes, not the skeleton lane."""
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="a.c",
                mtime_ns=0,
                status="NEAR_MATCHING",
                va=0x1000,
                size=100,
                name="FUN_00001000",
                message="",
                passed=False,
                match_percent=99.0,
                delta=3,
            )
        }
        existing = {0x1000: {"status": "STUB", "symbol": "FUN_00001000", "filename": "a.c"}}
        items = _collect_active_functions(existing, {0x1000: 100}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_FIX_DELTA
        assert "skeleton" not in items[0].description

    def test_ga_ceiling_without_angr_is_improve_match(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A GA-ceiling blocker without angr is improve-match with a near-diag
        command, not the prover lane."""
        from rebrew.metadata.functions import GA_CEILING_PREFIX

        monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: False)
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "func_a",
                "filename": "a.c",
                "blocker": GA_CEILING_PREFIX + " register-only delta",
            }
        }
        items = _collect_active_functions(existing, {0x1000: 100}, {}, {})
        assert len(items) == 1
        assert items[0].category == CAT_IMPROVE_MATCH
        assert "diagnose near" in items[0].command

    def test_ga_ceiling_with_angr_routes_to_prover(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata.functions import GA_CEILING_PREFIX

        monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: True)
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "func_a",
                "filename": "a.c",
                "blocker": GA_CEILING_PREFIX + " register-only delta",
            }
        }
        items = _collect_active_functions(existing, {0x1000: 100}, {}, {})
        assert len(items) == 1
        assert items[0].category == CAT_RUN_PROVER
        assert "prove" in items[0].command

    def test_active_functions_naked_matched_stays_actionable(self) -> None:
        """A matched function with ``source`` ``"naked"`` is byte-exact via a
        generated skeleton, not decompiled (ct-recomp's NAKED vs PURE_C_EXACT):
        it stays listed as naked-reconstruction work, not finished."""
        existing = {
            0x1000: {"status": "EXACT", "source": "naked", "symbol": "func_a", "filename": "a.c"},
            0x2000: {"status": "EXACT", "source": "", "symbol": "func_b", "filename": "b.c"},
        }
        items = _collect_active_functions(existing, {0x1000: 50, 0x2000: 60}, {}, {})
        assert len(items) == 1  # the real EXACT is skipped
        item = items[0]
        assert item.category == CAT_NAKED
        assert item.va == 0x1000
        assert item.status == "EXACT"
        assert "implement the real C" in item.description

    def test_active_functions_missing_size_not_fix_delta(self) -> None:
        """MISSING_SIZE has a vacuous 0-byte delta (nothing extracted), NOT a
        '0B diff' fix-delta quick-win. Regression: smygb's intake-documented
        stubs showed as 0B-diff while rebrew test refused them with 'Invalid SIZE: 0'."""
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="fcn_0040e44d.c",
                mtime_ns=0,
                status="MISSING_SIZE",
                va=0x1000,
                size=0,
                name="fcn_0040e44d",
                message="MISSING_SIZE: No SIZE annotation",
                passed=False,
            )
        }
        existing = {
            0x1000: {
                "status": "STUB",
                "symbol": "fcn_0040e44d",
                "blocker": "Application code — pending per-function decompilation",
            }
        }
        items = _collect_active_functions(existing, {0x1000: 235}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_MISSING_ANNOTATION
        assert items[0].byte_delta is None  # vacuous delta must not leak
        assert "verify --fix-sizes" in items[0].command
        assert "SIZE" in items[0].description

    def test_active_functions_fix_delta(self) -> None:
        existing = {0x1000: {"status": "NEAR_MATCHING", "symbol": "func_a", "blocker_delta": "3"}}
        items = _collect_active_functions(existing, {0x1000: 50}, {}, {})
        assert len(items) == 1
        assert items[0].category == CAT_FIX_DELTA
        assert items[0].byte_delta == 3

    @pytest.mark.parametrize(
        ("status", "cached"),
        [
            ("STUB", True),
            ("SIZE_MISMATCH", True),
            ("NEAR_MATCHING", True),
            ("NEAR_MATCHING", False),
        ],
    )
    def test_zero_delta_requires_retest(
        self, status: str, cached: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.cache import VerifyCacheEntry

        existing = {0x1000: {"status": status, "symbol": "func_a", "blocker_delta": "0"}}
        entries = {"0x00001000": VerifyCacheEntry(status=status, delta=0)} if cached else {}
        items = _collect_active_functions(existing, {0x1000: 33}, {}, entries)
        item = items[0]
        assert item.category == CAT_IMPROVE_MATCH
        assert item.byte_delta is None
        assert item.match_percent is None
        assert item.command == "rebrew test 0x00001000"
        assert "rerun rebrew test" in item.description
        assert "0B diff" not in item.description
        assert "byte_delta" not in item.to_dict()
        if cached:
            monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: True)
            assert _collect_prover_candidates(existing, {0x1000: 33}, entries) == []

    @pytest.mark.parametrize(
        "status",
        [
            "COMPILE_ERROR",
            "EXTRACT_ERROR",
            "MISSING_FILE",
            "INVALID_VA",
            "MISSING_SIZE",
            "INTERNAL_ERROR",
        ],
    )
    def test_failed_comparison_has_no_metrics(self, status: str) -> None:
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {"0x00001000": VerifyCacheEntry(status=status, delta=0, match_percent=0.0)}
        existing = {0x1000: {"status": "PROVEN", "symbol": "func_a", "blocker_delta": "3"}}
        item = _collect_active_functions(existing, {0x1000: 33}, {}, entries)[0]
        assert item.category != CAT_FIX_DELTA
        assert item.byte_delta is None
        assert item.match_percent is None

    def test_active_functions_structural_blocker_demoted(self) -> None:
        """A near-diag STRUCTURAL verdict means control-flow layout, not a
        flag/padding quick-win: NOT fix-delta (regression: smygb's 0x00404a90
        stayed a '20B diff — try flag sweep' item after the sweep ran and
        near-diag said STRUCTURAL)."""
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="f.c",
                mtime_ns=0,
                status="NEAR_MATCHING",
                va=0x1000,
                size=22,
                name="func_a",
                message="",
                passed=False,
                delta=20,
            )
        }
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "func_a",
                "blocker": ("STRUCTURAL (95% of delta) — control flow / block layout differs"),
            }
        }
        items = _collect_active_functions(existing, {0x1000: 22}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_IMPROVE_MATCH
        assert "STRUCTURAL" in items[0].description
        assert items[0].command == "rebrew diff 0x00001000"

    def test_active_functions_register_blocker_stays_fix_delta(self) -> None:
        """A register-class blocker stays a flag-sweep quick-win; only STRUCTURAL demotes."""
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="f.c",
                mtime_ns=0,
                status="NEAR_MATCHING",
                va=0x1000,
                size=22,
                name="func_a",
                message="",
                passed=False,
                delta=12,
            )
        }
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "func_a",
                "blocker": "REGISTER (100% of delta) — register allocation differs",
            }
        }
        items = _collect_active_functions(existing, {0x1000: 22}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_FIX_DELTA
        assert "Blocked: REGISTER" in items[0].description

    @pytest.mark.parametrize("status", ["STUB", "SIZE_MISMATCH", "NEAR_MATCHING"])
    def test_active_functions_iat_thunk_is_documented_not_fix_delta(self, status: str) -> None:
        """Regression: smygb's 6-byte IAT thunk at 0x40dce0, documented by its
        blocker as not a decomp target, was listed as a '5B diff — try flag
        sweep, GA' fix-delta quick-win. Such functions are audit-only
        documented, never fix-delta."""
        existing = {
            0x40DCE0: {
                "status": status,
                "symbol": "fcn_0040dce0",
                "blocker": "IAT import thunk / jump stub — not a decomp target",
                "size": "6",
            }
        }
        items = _collect_active_functions(existing, {0x40DCE0: 6}, {}, {})
        assert len(items) == 1
        assert items[0].category == CAT_DOCUMENTED
        assert items[0].roi_score < 0  # never outranks actionable work
        assert "not a decomp target" in items[0].description
        assert items[0].command == ""  # no suggested action

    def test_non_target_is_not_offered_to_the_prover(self) -> None:
        row = {"status": "NEAR_MATCHING", "symbol": "thunk", "size": "6"}
        marked = {**row, "blocker": "IAT import thunk - not a decomp target"}
        items = collect_prover_candidates(
            {0x1000: marked, 0x2000: row}, {}, {}, prover_available_fn=lambda: True
        )
        assert [item.va for item in items] == [0x2000]

    def test_active_functions_delphi_blocker_is_actionable(self) -> None:
        """Delphi spans compare through whole-program builds: a stale
        not-reproducible blocker from an older intake is actionable work,
        not a documented non-target."""
        existing = {
            0x2000: {
                "status": "STUB",
                "symbol": "fcn_00002000",
                "blocker": (
                    "Borland Delphi application code — Delphi ABI not reproducible "
                    "with rebrew compilers; documented"
                ),
                "size": "120",
            }
        }
        items = _collect_active_functions(existing, {0x2000: 120}, {}, {})
        assert len(items) == 1
        assert items[0].category != CAT_DOCUMENTED

    def test_active_functions_generic_blocker_still_actionable(self) -> None:
        """'Application code — pending per-function decompilation' is a pending
        target, not a documented non-target: it stays actionable."""
        existing = {
            0x3000: {
                "status": "STUB",
                "symbol": "fcn_00003000",
                "blocker": "Application code — pending per-function decompilation",
            }
        }
        items = _collect_active_functions(existing, {0x3000: 100}, {}, {})
        assert len(items) == 1
        assert items[0].category != CAT_DOCUMENTED

    def test_active_functions_improve_match(self) -> None:
        existing = {
            0x1000: {"status": "NEAR_MATCHING", "symbol": "func_a", "blocker": "register swap"}
        }
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="a.c",
                mtime_ns=0,
                status="NEAR_MATCHING",
                va=0x1000,
                size=100,
                name="func_a",
                message="",
                passed=False,
                match_percent=85.0,
            )
        }
        items = _collect_active_functions(existing, {0x1000: 100}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_IMPROVE_MATCH
        assert items[0].match_percent == 85.0
        assert "register swap" in items[0].description

    @pytest.mark.parametrize("marks", [(":", ";"), (" —", " —")])
    def test_active_functions_parses_mutations_from_blocker(self, marks: tuple[str, str]) -> None:
        """A near-diag-written blocker carries '; try: mut_a, ...' ('— try:' in older
        projects); todo must expose it as structured data and a terminal hint."""
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "func_a",
                "blocker": (
                    f"NEAR_MATCHING{marks[0]} REGISTER (57% of delta){marks[1]} try: "
                    "mut_swap_register_keywords, mut_add_register_keyword, mut_toggle_volatile"
                ),
            }
        }
        from rebrew.verify.cache import VerifyCacheEntry

        entries = {
            "0x00001000": VerifyCacheEntry(
                source_hash="",
                filepath="a.c",
                mtime_ns=0,
                status="NEAR_MATCHING",
                va=0x1000,
                size=100,
                name="func_a",
                message="",
                passed=False,
                match_percent=85.0,
            )
        }
        items = _collect_active_functions(existing, {0x1000: 100}, {}, entries)
        assert len(items) == 1
        assert items[0].category == CAT_IMPROVE_MATCH
        assert items[0].mutations == [
            "mut_swap_register_keywords",
            "mut_add_register_keyword",
            "mut_toggle_volatile",
        ]
        assert "try: mut_swap_register_keywords" in items[0].description
        d = items[0].to_dict()
        assert d["mutations"] == items[0].mutations

    def test_active_functions_blocker_without_mutations(self) -> None:
        """A plain blocker (no '— try:' marker) yields an empty mutation list."""
        existing = {
            0x1000: {"status": "NEAR_MATCHING", "symbol": "func_a", "blocker": "register swap"}
        }
        items = _collect_active_functions(existing, {}, {}, {})
        assert len(items) == 1
        assert items[0].mutations == []
        assert "mutations" not in items[0].to_dict()

    def test_active_functions_skips_finished(self) -> None:
        existing = {
            0x1000: {"status": "EXACT", "symbol": "a"},
            0x2000: {"status": "RELOC", "symbol": "b"},
        }
        items = _collect_active_functions(existing, {}, {}, {})
        # EXACT is done (bytes emitted as-is). RELOC matches only after
        # relocation masking, so it stays listed as work toward an identical build.
        assert [i.category for i in items] == [CAT_EXACT_ONLY]
        assert items[0].command == "rebrew test 0x00002000 --linked"

    def test_rank_reads_details_only_for_listed_functions(self) -> None:
        detail_reads = 0

        class CountedRow(dict[str, str]):
            @override
            def get(self, key: str, default: Any = None, /) -> Any:
                nonlocal detail_reads
                if key in ("size", "symbol", "filename"):
                    detail_reads += 1
                return super().get(key, default)

        existing: dict[int, dict[str, str]] = {
            va: CountedRow(status=status, size="16", symbol=f"f_{va:x}")
            for va, status in enumerate(("SKIP", "EXACT") * 100 + ("RELOC",), 0x1000)
        }
        items = _collect_active_functions(existing, {}, {}, {})
        assert [item.category for item in items] == [CAT_EXACT_ONLY]
        assert _todo_detail_reads_within_budget(detail_reads)

    def test_planted_per_row_detail_reads_and_empty_scan_fail_the_budget(self) -> None:
        # Planted slowdown: reading size/symbol/filename for every one of
        # the 201 rows, and zero reads (the listed row never ranked), must
        # both fail the same comparison the live gate uses.
        assert _todo_detail_reads_within_budget(3)
        assert not _todo_detail_reads_within_budget(3 * 201)
        assert not _todo_detail_reads_within_budget(0)

    @pytest.mark.parametrize("has_angr", [True, False])
    def test_proven_is_improve_match_work(
        self, monkeypatch: pytest.MonkeyPatch, has_angr: bool
    ) -> None:
        """PROVEN bytes still differ: it stays actionable as improve-match with
        its blocker, never re-routed to `rebrew prove` or a flag sweep."""
        from rebrew.metadata.functions import GA_CEILING_PREFIX

        monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: has_angr)
        blocker = GA_CEILING_PREFIX + " register-only delta"
        existing = {
            0x3000: {
                "status": "PROVEN",
                "symbol": "c",
                "filename": "c.c",
                "blocker": blocker,
                "blocker_delta": "3",
            }
        }
        items = _collect_active_functions(existing, {0x3000: 80}, {}, {})
        assert len(items) == 1
        assert items[0].category == CAT_IMPROVE_MATCH
        assert items[0].status == "PROVEN"
        assert items[0].blocker == blocker
        assert items[0].byte_delta == 3
        assert items[0].command == "rebrew diff 0x00003000"

    def test_active_functions_skips_parked(self) -> None:
        """status=SKIP is user parking: never actionable until force-unparked."""
        existing = {
            0x1000: {"status": "SKIP", "symbol": "parked"},
            0x1500: {"status": "skip", "symbol": "also_parked"},
            0x2000: {"status": "NEAR_MATCHING", "symbol": "active"},
        }
        items = _collect_active_functions(existing, {0x2000: 40}, {}, {})
        assert len(items) == 1
        assert items[0].va == 0x2000
        assert items[0].status == "NEAR_MATCHING"

    def test_postlink_rewritten_span_is_listed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Bytes the raw link never emitted are not toolchain-identical, even
        when the shipped image matches: the lane reports the span."""
        build = tmp_path / "build"
        build.mkdir()
        (build / "test.dll").write_bytes(b"\x90" * 16)
        (tmp_path / "raw.dll").write_bytes(b"\x01" * 16)
        section = SimpleNamespace(va=0x1000, file_offset=0, size=16, raw_size=16)
        info = SimpleNamespace(sections={".text": section}, text_va=0x1000, text_raw_offset=0)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda p: info)
        cfg = _make_cfg(tmp_path, target_name="test.dll", raw_link=tmp_path / "raw.dll")
        existing = {0x1000: {"symbol": "f", "status": "RELOC", "size": 16}}
        items = _collect_postlink_rewritten(cfg, existing, {})
        assert [i.category for i in items] == [CAT_POSTLINK]
        assert items[0].command == "rebrew test 0x00001000 --linked"

    def test_postlink_lane_silent_when_text_layouts_differ(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two independent links order functions differently.

        Absolute VAs across images with differing .text spans sample unrelated
        functions and report phantom rewrites; the lane stays silent.
        """
        build = tmp_path / "build"
        build.mkdir()
        (build / "test.dll").write_bytes(b"\x90" * 16)
        raw = tmp_path / "raw.dll"
        raw.write_bytes(b"\x01" * 16)

        def loader(path: Path) -> SimpleNamespace:
            if Path(path) == raw:
                section = SimpleNamespace(va=0x1000, file_offset=0, size=16, raw_size=16)
            else:
                section = SimpleNamespace(va=0x1000, file_offset=0, size=32, raw_size=16)
            return SimpleNamespace(sections={".text": section}, text_va=0x1000, text_raw_offset=0)

        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", loader)
        cfg = _make_cfg(tmp_path, target_name="test.dll", raw_link=raw)
        existing = {0x1000: {"symbol": "f", "status": "RELOC", "size": 16}}
        assert _collect_postlink_rewritten(cfg, existing, {}) == []

    def test_postlink_lane_silent_without_raw_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No pre-postlink image: claim nothing rather than invent a rewrite."""
        build = tmp_path / "build"
        build.mkdir()
        (build / "test.dll").write_bytes(b"\x90" * 16)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p: SimpleNamespace(sections={}, text_va=0, text_raw_offset=0),
        )
        cfg = _make_cfg(tmp_path, raw_link=None)
        assert _collect_postlink_rewritten(cfg, {0x1000: {"status": "RELOC"}}, {}) == []

    def test_library_candidates(self) -> None:
        """`FunctionEntry` has no `module`, so the lane infers it from the name
        (`hasattr(func, "module")` was always False and the category never
        emitted; the old test pinned a fake attribute)."""
        crt_func = FunctionEntry(va=0x1000, size=100, name="_malloc")
        other_func = FunctionEntry(va=0x2000, size=200, name="game_func")
        existing: dict[int, dict[str, str]] = {}
        cfg = SimpleNamespace(library_modules={"MSVCRT"})
        items = _collect_library_candidates([crt_func, other_func], existing, cfg)  # type: ignore[arg-type]
        lib_items = [i for i in items if i.category == CAT_IDENTIFY_LIBRARY]
        assert any(i.va == 0x1000 for i in lib_items)
        assert not any(i.va == 0x2000 for i in lib_items)

    def test_library_candidates_skip_non_targets(self) -> None:
        """The lane skips its start-function sibling's non-targets (IAT thunk,
        ignored symbol, sub-10B row) even when the name infers a CRT module
        (it checked only `va in existing`)."""
        existing: dict[int, dict[str, str]] = {}
        thunk = FunctionEntry(va=0x1000, size=100, name="_malloc")
        ig = FunctionEntry(va=0x2000, size=100, name="_memcpy")
        tiny = FunctionEntry(va=0x3000, size=4, name="_free")
        lib_modules = {"MSVCRT"}

        cfg_thunk = SimpleNamespace(library_modules=lib_modules, iat_thunks=[0x1000])
        assert _collect_library_candidates([thunk], existing, cfg_thunk) == []  # type: ignore[arg-type]

        cfg_ignored = SimpleNamespace(library_modules=lib_modules, ignored_symbols=["_memcpy"])
        assert (
            _collect_library_candidates([ig], existing, cfg_ignored) == []  # type: ignore[arg-type]
        )

        cfg = SimpleNamespace(library_modules=lib_modules)
        assert _collect_library_candidates([tiny], existing, cfg) == []  # type: ignore[arg-type]
        # Control: the same name at a normal size still emits.
        normal = FunctionEntry(va=0x4000, size=100, name="_free")
        assert any(
            i.category == CAT_IDENTIFY_LIBRARY
            for i in _collect_library_candidates([normal], existing, cfg)
        )

    def test_library_candidates_read_bytes_as_the_target_arch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A non-x86 library function whose bytes decode as x86 ``rep movsb`` is still a
        candidate: the lane classifies with the target's architecture (D-engines10-1004)."""
        import capstone

        monkeypatch.setattr(
            "rebrew.todo.collectors.load_target_binary", lambda cfg: SimpleNamespace()
        )
        monkeypatch.setattr(
            "rebrew.naming.extract_bytes_at_va", lambda *a, **k: b"\xf3\xa4" + b"\x00" * 14
        )
        cfg = SimpleNamespace(
            library_modules={"MSVCRT"},
            capstone_arch=capstone.CS_ARCH_MIPS,
            capstone_mode=capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN,
        )
        func = FunctionEntry(va=0x1000, size=16, name="_malloc")
        items = _collect_library_candidates([func], {}, cfg)
        assert [(i.category, i.va) for i in items] == [(CAT_IDENTIFY_LIBRARY, 0x1000)]

    @pytest.mark.parametrize("ambiguous", [False, True])
    def test_unattributed_library_code_is_an_identify_action(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ambiguous: bool
    ) -> None:
        """Linked library code no header attributes yet (status counts it
        unstarted) becomes an identify-library action, not a silent skip."""
        cached = tmp_path / "libcmt.lib"
        cached.write_bytes(b"!<arch>\n")
        monkeypatch.setattr(
            "rebrew.library.match.stock_lib_cache", lambda root, name, profile: cached
        )
        monkeypatch.setattr("rebrew.library.match.index_library", lambda path: {})
        candidates = [("_strncnt", "strncnt.obj")]
        if ambiguous:
            candidates.append(("_another", "another.obj"))
        monkeypatch.setattr("rebrew.library.match.match_bytes", lambda index, data: candidates)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary", lambda path: SimpleNamespace()
        )
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.extract_bytes_at_va",
            lambda info, va, size, trim_padding: b"\x90" * size,
        )
        cfg = _make_cfg(tmp_path)
        cfg.target_binary.write_bytes(b"MZ")
        items = _collect_new_functions(
            [FunctionEntry(va=0x1002350A, size=43, name="fcn")], {}, {}, cfg
        )
        expected_name = "fcn" if ambiguous else "_strncnt"
        assert [(i.category, i.name) for i in items] == [(CAT_IDENTIFY_LIBRARY, expected_name)]
        assert "_strncnt" in items[0].description
        assert "library match" in items[0].command

    def test_new_functions_basic(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        ghidra_funcs = [
            FunctionEntry(va=0x1000, size=50, name="func_small"),
            FunctionEntry(va=0x2000, size=150, name="func_med"),
        ]
        items = _collect_new_functions(ghidra_funcs, {}, {}, cfg)
        assert len(items) == 2
        assert all(i.category == CAT_START_FUNCTION for i in items)

    def test_new_functions_skips_existing(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        ghidra_funcs = [FunctionEntry(va=0x1000, size=100, name="func")]
        existing = {
            0x1000: {"status": "EXACT", "symbol": "func", "filename": "f.c", "origin": "GAME"}
        }
        items = _collect_new_functions(ghidra_funcs, existing, {0x1000: "f.c"}, cfg)
        assert len(items) == 0

    def test_new_functions_skips_vas_inside_an_annotated_function(self, tmp_path: Path) -> None:
        """A VA inside a covered function is never new work.

        Regression: the skip test was `va in existing`, an exact start match,
        so a VA falling *inside* an annotated span passed through and was
        recommended as a function to reverse.  Heuristic discovery produces
        these constantly -- it emits switch arms as pseudo-functions
        (`case.0x...`) and splits bodies it cannot walk.  On guild-rebrew 18 of
        20 start-function actions were such artifacts: 17 switch arms plus one
        sitting 420 bytes inside an EXACT function, where "reverse this" would
        have duplicated already-matched code.
        """
        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {
                "status": "EXACT",
                "symbol": "host",
                "filename": "f.c",
                "origin": "GAME",
                "size": "256",
            }
        }
        ghidra_funcs = [
            FunctionEntry(va=0x1050, size=32, name="case.0x1000.1"),  # inside
            FunctionEntry(va=0x10FF, size=20, name="case.0x1000.2"),  # inside, last byte
            FunctionEntry(va=0x1100, size=40, name="after"),  # exactly at the end: real
        ]
        items = _collect_new_functions(ghidra_funcs, existing, {0x1000: "f.c"}, cfg)
        assert [i.va for i in items] == [0x1100], [(hex(i.va), i.name) for i in items]

    def test_prover_candidates_empty_without_angr(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "angr", None)
        existing = {
            0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": "50"},
            0x2000: {"status": "STUB", "symbol": "b", "size": "50"},
            0x3000: {"status": "NEAR_MATCHING", "symbol": "c", "size": "600"},
        }
        assert _collect_prover_candidates(existing, {0x1000: 50, 0x2000: 50, 0x3000: 600}, {}) == []


# ---------------------------------------------------------------------------
# ROI ordering tests
# ---------------------------------------------------------------------------


class TestRoiOrdering:
    def test_zero_address_work_counts_as_a_function(self) -> None:
        from rebrew.todo import CAT_COMPILE_ERROR, TodoItem, rank_by_impact

        item = TodoItem(
            category=CAT_COMPILE_ERROR,
            roi_score=1,
            va=0,
            name="entry",
            size=12,
            filename="entry.c",
            description="compile",
            command="rebrew verify",
        )
        assert rank_by_impact([item]) == [item]
        assert item.affected_functions == 1
        assert item.impact_bytes == 12

    @staticmethod
    def _item(category: str, size: int, va: int, *, filename: str = "") -> TodoItem:
        return TodoItem(
            category, 89.0 if size < 50 else 10.0, va, "f", size, filename, "work", "test"
        )

    def test_affected_extent_outranks_a_small_quick_win(self) -> None:
        from rebrew.todo import CAT_DATA_DRIFT, rank_by_impact

        tiny = self._item(CAT_FIX_DELTA, 20, 0x1000)
        body = self._item(CAT_IMPROVE_MATCH, 12000, 0x2000)
        data = self._item(CAT_DATA_DRIFT, 40000, 0x10000)
        assert rank_by_impact([tiny, body, data]) == [data, body, tiny]
        assert data.to_dict()["impact_bytes"] == 40000
        assert data.affected_functions == 0

    def test_collected_work_uses_impact_before_the_effort_score(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "tiny",
                "size": "20",
                "blocker_delta": "1",
            },
            0x2000: {"status": "STUB", "symbol": "large", "size": "12000"},
        }
        items = collect_all(cfg, [], existing, {})  # type: ignore[arg-type]
        work = [item for item in items if item.category != CAT_SETUP]
        assert [item.va for item in work] == [0x2000, 0x1000]
        assert work[0].impact_bytes == 12000

    def test_shared_compile_failure_counts_unique_unfinished_bytes(self) -> None:
        from rebrew.todo import rank_by_impact

        a = self._item(CAT_COMPILE_ERROR, 100, 0x1000, filename="shared.c")
        b = self._item(CAT_COMPILE_ERROR, 100, 0x1032, filename="shared.c")
        c = self._item(CAT_IMPROVE_MATCH, 200, 0x2000, filename="shared.c")
        other = self._item(CAT_IMPROVE_MATCH, 300, 0x3000, filename="other.c")
        data = self._item("data-drift", 90000, 0x4000, filename="shared.c")
        neighbor = self._item(CAT_START_FUNCTION, 50000, 0x5000, filename="shared.c")
        result = rank_by_impact([b, other, c, a, data, neighbor])
        assert result == [data, neighbor, a, other, c]
        assert a.impact_bytes == 350
        assert a.affected_functions == 3
        assert "3 unfinished functions in shared.c" in a.description
        assert a.size == 100

    def test_setup_and_audits_keep_their_meaning(self) -> None:
        from rebrew.todo import rank_by_impact

        setup = self._item(CAT_SETUP, 0, 0)
        audit = self._item(CAT_EXACT_ONLY, 1000000, 0x1000)
        work = self._item(CAT_IMPROVE_MATCH, 1, 0x2000)
        documented = self._item(CAT_DOCUMENTED, 1000000, 0x3000)
        unknown = self._item(CAT_COMPILE_ERROR, -1, 0x4000)
        assert rank_by_impact([documented, audit, work, unknown, setup]) == [
            setup,
            work,
            unknown,
            audit,
            documented,
        ]
        assert unknown.impact_bytes == 0

    def test_bool_size_does_not_count_as_one_byte_impact(self) -> None:
        from rebrew.todo import rank_by_impact

        # ``max(0, True)`` is True (bool is an int subclass with value 1),
        # so a corrupt bool size used to rank as a 1-byte function ahead of
        # a size-0 stub and serialize impact_bytes as JSON true.
        flagged = self._item(CAT_IMPROVE_MATCH, True, 0x1000)  # type: ignore[arg-type]
        stub = self._item(CAT_IMPROVE_MATCH, 0, 0x2000)
        body = self._item(CAT_IMPROVE_MATCH, 200, 0x3000)
        assert rank_by_impact([flagged, stub, body]) == [body, flagged, stub]
        assert flagged.impact_bytes == 0
        assert flagged.to_dict()["impact_bytes"] == 0
        assert stub.impact_bytes == 0

    def test_equal_scope_uses_effort_then_address(self) -> None:
        from rebrew.todo import rank_by_impact

        a = self._item(CAT_IMPROVE_MATCH, 100, 0x1000)
        b = self._item(CAT_FIX_DELTA, 100, 0x2000)
        b.roi_score = 20
        assert rank_by_impact([a, b]) == [b, a]

    def test_small_delta_ranks_higher(self) -> None:
        small = TodoItem(
            category=CAT_FIX_DELTA,
            roi_score=calculate_roi(100, 50.0, 1),
            va=0x1000,
            name="a",
            size=100,
            filename="",
            description="",
            command="",
            byte_delta=1,
        )
        large = TodoItem(
            category=CAT_FIX_DELTA,
            roi_score=calculate_roi(100, 50.0, 10),
            va=0x2000,
            name="b",
            size=100,
            filename="",
            description="",
            command="",
            byte_delta=10,
        )
        items = sorted([large, small], key=lambda x: -x.roi_score)
        assert items[0].va == 0x1000


# ---------------------------------------------------------------------------
# TodoItem serialization
# ---------------------------------------------------------------------------


class TestJsonOutput:
    def test_to_dict_minimal(self) -> None:
        item = TodoItem(
            category=CAT_FIX_DELTA,
            roi_score=92.5,
            va=0x1000,
            name="func",
            size=100,
            filename="a.c",
            description="2B diff",
            command="rebrew match -d a.c",
        )
        d = item.to_dict()
        assert d["category"] == CAT_FIX_DELTA
        assert d["roi_score"] == 92.5
        assert d["va"] == "0x00001000"
        assert "byte_delta" not in d
        assert "difficulty" not in d
        assert "status" not in d

    def test_to_dict_floors_roi_score_to_one_decimal(self) -> None:
        # ``round(1.05, 1)`` is 1.1; JSON must keep the below-cut tenth.
        item = TodoItem(
            category=CAT_FIX_DELTA,
            roi_score=1.05,
            va=0x1000,
            name="func",
            size=100,
            filename="a.c",
            description="",
            command="",
        )
        assert item.to_dict()["roi_score"] == 1.0

    def test_to_dict_with_optional_fields(self) -> None:
        item = TodoItem(
            category=CAT_FIX_DELTA,
            roi_score=90.0,
            va=0x1000,
            name="func",
            size=100,
            filename="a.c",
            description="",
            command="",
            byte_delta=2,
            difficulty=3,
            status="NEAR_MATCHING",
        )
        d = item.to_dict()
        assert d["byte_delta"] == 2
        assert d["difficulty"] == 3
        assert d["status"] == "NEAR_MATCHING"

    def test_to_dict_nonfinite_reads_unmeasured(self) -> None:
        # A hand-edited cache (match_percent=nan) passes from_dict's type
        # check; json_print rejects NaN/Infinity, so it serializes as 0.0.
        item = TodoItem(
            category=CAT_FIX_DELTA,
            roi_score=float("inf"),
            va=0x1000,
            name="func",
            size=100,
            filename="a.c",
            description="",
            command="",
            match_percent=float("nan"),
        )
        d = item.to_dict()
        assert d["roi_score"] == 0.0
        assert d["match_percent"] == 0.0


# ---------------------------------------------------------------------------
# empty project / setup steps
# ---------------------------------------------------------------------------


class TestSetupSteps:
    def test_no_ghidra_json_no_funclist(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        (tmp_path / "src").mkdir()
        items = collect_setup_steps(cfg, [], {})
        assert len(items) == 1
        assert "doctor" in items[0].command
        assert items[0].roi_score == 98.0

    def test_no_ghidra_json_with_funclist(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 16, "name": "func"}]), encoding="utf-8"
        )
        items = collect_setup_steps(cfg, [FunctionEntry(va=0x1000, size=16, name="func")], {})
        assert len(items) == 2
        assert any("todo" in i.command for i in items)
        assert any("skeleton" in i.command for i in items)

    def test_ghidra_json_no_sources(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "function_structure.json").write_text("[]", encoding="utf-8")
        ghidra_funcs = [FunctionEntry(va=0x1000, size=100, name="f")]
        items = collect_setup_steps(cfg, ghidra_funcs, {})
        assert len(items) == 2
        assert any("todo" in i.command for i in items)
        assert any("skeleton" in i.command for i in items)
        assert [i.roi_score for i in items] == [98.0, 97.0]

    def test_sources_never_verified(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "function_structure.json").write_text("[]", encoding="utf-8")
        ghidra_funcs = [FunctionEntry(va=0x1000, size=100, name="f")]
        items = collect_setup_steps(cfg, ghidra_funcs, {0x1000: {"status": "STUB"}})
        assert [(i.command, i.roi_score) for i in items] == [("rebrew verify", 89.0)]


class TestCollectAllIntegration:
    @pytest.mark.parametrize("backend", ["unshare", "docker", "podman"])
    @pytest.mark.parametrize("raw_state", ["absent", "missing", "existing"])
    def test_reloc_actions_respect_backend_and_available_raw_image(
        self, tmp_path: Path, backend: str, raw_state: str
    ) -> None:
        (tmp_path / "src").mkdir()
        raw = tmp_path / "raw link.exe"
        if raw_state == "existing":
            raw.write_bytes(b"raw linker output")
        cfg = _make_cfg(
            tmp_path,
            execution_backend=backend,
            target_name="chosen target",
            raw_link=None if raw_state == "absent" else raw,
        )
        existing = {0x1000: {"status": "RELOC", "symbol": "f", "size": "16"}}
        items = collect_all(cfg, [], existing, {})  # type: ignore[arg-type]
        item = next(row for row in items if row.category == CAT_EXACT_ONLY)
        assert item.va == 0x1000 and item.status == "RELOC"
        if backend == "unshare" and raw_state == "existing":
            assert shlex.split(item.command) == [
                "rebrew",
                "verify",
                "--text",
                "--raw-link",
                "--built",
                str(raw),
                "--target",
                "chosen target",
            ]
        elif backend == "unshare":
            assert item.command == ""
            assert "unshare" in item.description and "raw linker image" in item.description
        else:
            assert item.command == "rebrew test 0x00001000 --linked"

    @pytest.mark.parametrize("backend", ["unshare", "docker", "podman"])
    def test_postlink_action_respects_backend(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
    ) -> None:
        (tmp_path / "src").mkdir()
        build = tmp_path / "build"
        build.mkdir()
        (build / "client.dll").write_bytes(b"\x90" * 16)
        raw = tmp_path / "raw link.dll"
        raw.write_bytes(b"\x01" * 16)
        section = SimpleNamespace(va=0x1000, file_offset=0, size=16, raw_size=16)
        info = SimpleNamespace(sections={".text": section}, text_va=0x1000, text_raw_offset=0)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda p: info)
        cfg = _make_cfg(tmp_path, execution_backend=backend, target_name="client.dll", raw_link=raw)
        existing = {0x1000: {"status": "EXACT", "symbol": "f", "size": "16"}}
        items = collect_all(cfg, [], existing, {})  # type: ignore[arg-type]
        item = next(row for row in items if row.category == CAT_POSTLINK)
        assert "postlink rewrote" in item.description
        if backend == "unshare":
            assert shlex.split(item.command) == [
                "rebrew",
                "verify",
                "--text",
                "--raw-link",
                "--built",
                str(raw),
                "--target",
                "client.dll",
            ]
        else:
            assert item.command == "rebrew test 0x00001000 --linked"

    def test_fresh_project_shows_setup_and_start_functions(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x1000, "size": 100, "ghidra_name": "game_init"}]), encoding="utf-8"
        )
        ghidra_funcs = [FunctionEntry(va=0x1000, size=100, name="game_init")]
        items = collect_all(cfg, ghidra_funcs, {}, {})
        setup_items = [i for i in items if i.category == CAT_SETUP]
        start_items = [i for i in items if i.category == CAT_START_FUNCTION]
        assert [(i.command, i.description) for i in setup_items] == [
            ("rebrew todo --json", "Run todo to survey 1 function"),
            ("rebrew skeleton --batch 5", "Generate first skeleton files to start reversing"),
        ]
        assert len(start_items) == 1
        assert start_items[0].name == "game_init"
        assert start_items[0].va == 0x1000
        assert items[0].category == CAT_SETUP


class TestTodoItemToDict:
    def test_full_dict(self) -> None:
        from rebrew.todo import TodoItem

        item = TodoItem(
            category="start-function",
            roi_score=42.0,
            va=0x1000,
            name="f",
            size=64,
            filename="f.c",
            description="d",
            command="rebrew test f.c",
            byte_delta=2,
            status="STUB",
            match_percent=50.0,
        )
        d = item.to_dict()
        assert d["category"] == "start-function"
        assert d["va"] == "0x00001000"
        assert d["status"] == "STUB"
        assert d["match_percent"] == 50.0
        assert d["roi_score"] == 42.0

    def test_minimal_dict(self) -> None:
        from rebrew.todo import TodoItem

        item = TodoItem(
            category="c",
            roi_score=1.0,
            va=0,
            name="",
            size=0,
            filename="",
            description="",
            command="",
        )
        d = item.to_dict()
        assert d["category"] == "c"
        assert "status" not in d
        assert "match_percent" not in d


class TestLoadVerifyEntries:
    def _cfg(self, tmp_path: Path) -> object:
        from types import SimpleNamespace

        return SimpleNamespace(root=tmp_path)

    def test_missing_file(self, tmp_path: Path) -> None:
        from rebrew.todo import load_verify_entries

        assert load_verify_entries(self._cfg(tmp_path)) == {}

    def test_corrupt_file(self, tmp_path: Path) -> None:

        from rebrew.todo import load_verify_entries

        d = tmp_path / ".rebrew"
        d.mkdir()
        (d / "verify_cache.toml").write_text("{broken", encoding="utf-8")
        assert load_verify_entries(self._cfg(tmp_path)) == {}

    def test_wrong_version(self, tmp_path: Path) -> None:

        from rebrew.todo import load_verify_entries

        d = tmp_path / ".rebrew"
        d.mkdir()
        (d / "verify_cache.toml").write_text(
            cache_text({"version": 99, "entries": {}}), encoding="utf-8"
        )
        assert load_verify_entries(self._cfg(tmp_path)) == {}

    def test_other_target_rejected(self, tmp_path: Path) -> None:
        """Another target's verify results never drive todo (regression: the
        shared .rebrew/verify_cache.toml gave CLIENT phantom fix-delta items
        from a SERVER run)."""

        from rebrew.todo import load_verify_entries
        from rebrew.verify.cache import VerifyCacheEntry

        d = tmp_path / ".rebrew"
        d.mkdir()
        cache = {
            "version": 2,
            "compiler_hash": "",
            "headers_hash": "",
            "target": "SERVER",
            "entries": {
                "0x00001000": asdict(
                    VerifyCacheEntry(
                        source_hash="",
                        filepath="a.c",
                        mtime_ns=0,
                        status="EXACT",
                        va=0x1000,
                        size=10,
                        name="a",
                        message="",
                        passed=True,
                    )
                ),
            },
        }
        (d / "verify_cache.toml").write_text(cache_text(cache), encoding="utf-8")

        # CLIENT config must see nothing; SERVER config must see the entry.
        cfg_server = SimpleNamespace(root=tmp_path, target_name="SERVER")
        cfg_client = SimpleNamespace(root=tmp_path, target_name="CLIENT")
        assert load_verify_entries(cfg_client) == {}
        assert len(load_verify_entries(cfg_server)) == 1

    def test_targetless_cache_rejected_for_a_named_target(self, tmp_path: Path) -> None:
        """A target-less legacy cache must not drive todo when the config names
        a target: `status` rejects it (the old guard accepted any empty
        `target`, so the tools disagreed)."""

        from rebrew.todo import load_verify_entries
        from rebrew.verify.cache import VerifyCacheEntry

        d = tmp_path / ".rebrew"
        d.mkdir()
        cache = {
            "version": 2,
            "compiler_hash": "",
            "headers_hash": "",
            "entries": {
                "0x00001000": asdict(
                    VerifyCacheEntry(
                        source_hash="",
                        filepath="a.c",
                        mtime_ns=0,
                        status="EXACT",
                        va=0x1000,
                        size=10,
                        name="a",
                        message="",
                        passed=True,
                    )
                ),
            },
        }
        (d / "verify_cache.toml").write_text(cache_text(cache), encoding="utf-8")

        assert load_verify_entries(SimpleNamespace(root=tmp_path, target_name="TEST")) == {}
        # A minimal config with no target still accepts a target-less cache.
        assert len(load_verify_entries(SimpleNamespace(root=tmp_path))) == 1


class TestCalculateRoiEdges:
    """Uncovered calculate_roi bands: size 500-1000 and >1000 penalties."""

    def test_size_500_to_1000_penalty(self) -> None:
        from rebrew.todo import calculate_roi

        # 600 sits in the >500 band (-5); 400 gets no size modifier.
        assert calculate_roi(600, 0.0, None) < calculate_roi(400, 0.0, None)

    def test_size_over_1000_penalty(self) -> None:
        from rebrew.todo import calculate_roi

        # 1100 gets -15; 600 gets -5.
        assert calculate_roi(1100, 0.0, None) < calculate_roi(600, 0.0, None)


class TestNumericEdges:
    """Numeric-edge guards: huge-int / NaN scores must not crash or misrank."""

    def test_huge_int_roi_serializes_and_ranks(self) -> None:
        from rebrew.todo import TodoItem, rank_by_impact

        huge = TodoItem(
            category="improve-match",
            roi_score=10**400,  # type: ignore[arg-type]
            va=0x1000,
            name="f",
            size=10,
            filename="f.c",
            description="d",
            command="c",
        )
        assert huge.to_dict()["roi_score"] == 0.0
        nan_item = TodoItem(
            category="improve-match",
            roi_score=float("nan"),
            va=0x2000,
            name="g",
            size=10,
            filename="g.c",
            description="d",
            command="c",
        )
        good = TodoItem(
            category="improve-match",
            roi_score=50.0,
            va=0x3000,
            name="h",
            size=10,
            filename="h.c",
            description="d",
            command="c",
        )
        ranked = rank_by_impact([nan_item, good])
        assert ranked[0] is good
        # A huge-int row displays 0.0 (unmeasured); it must not outrank a
        # real 50.0 row either (comparable_roi saturating to 1e308 did).
        ranked = rank_by_impact([huge, good])
        assert ranked[0] is good

    def test_same_va_dedup_prefers_finite_roi_over_nan(self) -> None:
        from rebrew.todo import TodoItem
        from rebrew.todo.collectors import item_domain
        from rebrew.todo.models import comparable_roi

        # Same domain+VA: NaN first, then a real score. Bare ``>`` keeps NaN
        # forever (50.0 > nan is false); comparable_roi must let 50.0 win.
        nan_item = TodoItem(
            category="improve-match",
            roi_score=float("nan"),
            va=0x1000,
            name="f",
            size=10,
            filename="f.c",
            description="d",
            command="c",
        )
        good = TodoItem(
            category="improve-match",
            roi_score=50.0,
            va=0x1000,
            name="f",
            size=10,
            filename="f.c",
            description="d",
            command="c",
        )
        assert item_domain(nan_item) == item_domain(good)
        assert comparable_roi(good.roi_score) > comparable_roi(nan_item.roi_score)
        best: dict[tuple[str, int], TodoItem] = {}
        for item in (nan_item, good):
            key = (item_domain(item), item.va)
            prev = best.get(key)
            if prev is None or comparable_roi(item.roi_score) > comparable_roi(prev.roi_score):
                best[key] = item
        assert best[("code", 0x1000)] is good

    def test_caller_boost_huge_count_saturates(self) -> None:
        from rebrew.todo.models import caller_boost

        assert caller_boost("x", {"x": 10**400}) == 15.0
        assert caller_boost("x", {"x": 1}) == 5.0


class TestSetupStepsExtended:
    def test_ghidra_json_without_funcs_returns_empty(self, tmp_path: Path) -> None:
        from rebrew.config import FUNCTION_STRUCTURE_JSON
        from rebrew.todo.collectors import collect_setup_steps

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True, exist_ok=True)
        (cfg.reversed_dir / FUNCTION_STRUCTURE_JSON).write_text("[]", encoding="utf-8")
        assert collect_setup_steps(cfg, [], {}) == []

    def test_sources_never_verified(self, tmp_path: Path) -> None:
        from types import SimpleNamespace as SN

        from rebrew.config import FUNCTION_STRUCTURE_JSON
        from rebrew.todo import CAT_SETUP
        from rebrew.todo.collectors import collect_setup_steps

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True, exist_ok=True)
        (cfg.reversed_dir / FUNCTION_STRUCTURE_JSON).write_text("[]", encoding="utf-8")
        items = collect_setup_steps(cfg, [SN(va=1)], {0x1: {"status": "STUB"}})
        assert any(i.category == CAT_SETUP and i.command == "rebrew verify" for i in items)


class TestActiveFunctionsEdges:
    def test_unparseable_verify_va_skipped(self) -> None:
        from types import SimpleNamespace as SN

        # A non-numeric VA key raises ValueError on int() and is skipped.
        verify_entries = {"bogus": SN(status="COMPILE_ERROR", match_percent=None, delta=None)}
        items = _collect_active_functions({}, {}, {}, verify_entries)  # type: ignore[arg-type]
        assert items == []

    def test_blocker_delta_non_numeric_falls_back_to_blocker(self) -> None:

        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "f",
                "size": "50",
                "blocker_delta": "abc",  # non-numeric → parse blocker text
                "blocker": "(12B diff) tail call",
            }
        }
        items = _collect_active_functions(existing, {}, {}, {})
        assert len(items) == 1
        assert items[0].byte_delta == 12

    def test_fix_delta_uses_flag_sweep_cmd(self) -> None:

        # delta 12 (>4, <=20) → `match flags` command.
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "f",
                "size": "50",
                "blocker_delta": "12",
            }
        }
        items = _collect_active_functions(existing, {}, {}, {})
        assert len(items) == 1
        assert "match flags" in items[0].command

    def test_empty_or_non_numeric_size_does_not_crash(self) -> None:

        existing = {
            0x1000: {"status": "NEAR_MATCHING", "symbol": "f", "size": ""},
            0x2000: {"status": "NEAR_MATCHING", "symbol": "g", "size": "invalid"},
        }
        items = _collect_active_functions(existing, {}, {}, {})
        assert len(items) == 2
        assert items[0].size == 0
        assert items[1].size == 0


class TestProverCandidatesWithAngr:
    def test_prover_candidates_full_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys
        from types import SimpleNamespace as SN

        from rebrew.todo import CAT_RUN_PROVER

        monkeypatch.setitem(sys.modules, "angr", SN())
        existing = {
            0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": "50"},
            0x2000: {"status": "STUB", "symbol": "b", "size": "50"},
            0x3000: {"status": "NEAR_MATCHING", "symbol": "c", "size": "600"},
            0x4000: {"status": "EXACT", "symbol": "d", "size": "50"},
        }
        verify_entries = {"0x00001000": SN(status="NEAR_MATCHING", match_percent=97.0, delta=8)}
        size_by_va = {0x1000: 50, 0x2000: 50, 0x3000: 600, 0x4000: 50}
        items = _collect_prover_candidates(existing, size_by_va, verify_entries)
        assert len(items) == 1
        assert items[0].va == 0x1000
        assert items[0].category == CAT_RUN_PROVER
        assert items[0].match_percent == 97.0
        assert items[0].byte_delta == 8

    def test_prover_gate_exact_at_diff_cap_with_counts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Float 2/3*100 estimates 8.000000000000002 diff bytes on 24B,
        # skipping it at the 8-byte cap; cached counts gate in integers.
        import sys
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())
        existing = {0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": "24"}}
        verify_entries = {
            "0x00001000": SN(
                status="NEAR_MATCHING", match_percent=2 / 3 * 100, delta=1, match_count=2, total=3
            )
        }
        items = _collect_prover_candidates(existing, {0x1000: 24}, verify_entries)
        assert len(items) == 1
        assert items[0].va == 0x1000

    def test_prover_gate_exact_at_diff_cap_without_counts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Percent-only legacy row: the float estimate 8.000000000000002 diff
        # bytes on 24B skipped an at-cap share.
        import sys
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())
        existing = {0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": "24"}}
        verify_entries = {
            "0x00001000": SN(status="NEAR_MATCHING", match_percent=2 / 3 * 100, delta=1)
        }
        items = _collect_prover_candidates(existing, {0x1000: 24}, verify_entries)
        assert len(items) == 1
        assert items[0].va == 0x1000

    def test_prover_gate_floored_percent_at_diff_cap_without_counts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Stored percents are floored to 6dp (floored_match_percent), so a
        # true 16/24 share stores as 66.666666 and estimates 8.00000016 diff
        # bytes — past the 8-byte cap by the floored step alone. The exact
        # diff is at the cap and must not be skipped.
        import sys
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())
        existing = {0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": "24"}}
        verify_entries = {
            "0x00001000": SN(status="NEAR_MATCHING", match_percent=66.666666, delta=1)
        }
        items = _collect_prover_candidates(existing, {0x1000: 24}, verify_entries)
        assert len(items) == 1
        assert items[0].va == 0x1000
        # One byte over the cap (15/24 = 62.5%, exact in binary) still skips.
        verify_entries = {"0x00001000": SN(status="NEAR_MATCHING", match_percent=62.5, delta=1)}
        assert _collect_prover_candidates(existing, {0x1000: 24}, verify_entries) == []

    def test_prover_candidates_empty_or_invalid_size(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import sys
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())
        existing = {
            0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": ""},
            0x2000: {"status": "NEAR_MATCHING", "symbol": "b", "size": "invalid"},
        }
        verify_entries = {
            "0x00001000": SN(status="NEAR_MATCHING", match_percent=97.0, delta=8),
            "0x00002000": SN(status="NEAR_MATCHING", match_percent=97.0, delta=8),
        }
        items = _collect_prover_candidates(existing, {}, verify_entries)
        assert items == []

    def test_prover_candidates_float_size_is_not_truncated(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # int(40.9) invents a 40-byte size and int(inf) raised OverflowError;
        # a non-integral size reads as absent.
        import sys
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())
        for bad_size in (40.9, float("inf")):
            existing = {
                0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": bad_size},
            }
            verify_entries = {
                "0x00001000": SN(status="NEAR_MATCHING", match_percent=97.0, delta=8),
            }
            assert _collect_prover_candidates(existing, {}, verify_entries) == []


class TestLoadVerifyEntriesValid:
    def test_valid_cache_returns_entries(self, tmp_path: Path) -> None:

        from rebrew.todo import load_verify_entries

        d = tmp_path / ".rebrew"
        d.mkdir()
        (d / "verify_cache.toml").write_text(
            cache_text(
                {
                    "version": 2,
                    "entries": {
                        "0x1000": {
                            "source_hash": "abc",
                            "filepath": "f.c",
                            "mtime_ns": 1,
                            "status": "COMPILE_ERROR",
                            "va": "0x1000",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(root=tmp_path)
        entries = load_verify_entries(cfg)  # type: ignore[arg-type]
        # Keys are canonicalized to `f"0x{va:08x}"`: a short-spelled key reached
        # the (normalizing) coverage union but missed category/delta selection
        # and the prove queue.
        assert set(entries) == {"0x00001000"}


class TestCollectNewFunctionsExtended:
    def _cfg_with_binary(self, tmp_path: Path) -> SimpleNamespace:
        cfg = _make_cfg(tmp_path)
        (tmp_path / "bin.exe").write_bytes(b"\x90" * 64)
        cfg.target_binary = tmp_path / "bin.exe"
        return cfg

    def test_binary_loaded_for_unmatchable_detection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace as SN

        cfg = self._cfg_with_binary(tmp_path)
        # Fake BinaryInfo with no sections → extract_bytes_at_va returns None.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p: SN(sections={}, data=b"", image_base=0x1000, text_raw_offset=0),
        )
        ghidra_funcs = [FunctionEntry(va=0x1000, size=50, name="func_small")]
        items = _collect_new_functions(ghidra_funcs, {}, {}, cfg)
        # Pin VA/name/size: an invented row for another function passes len==1.
        assert [(i.va, i.name, i.size) for i in items] == [(0x1000, "func_small", 50)]

    def test_unmatchable_reason_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        cfg = self._cfg_with_binary(tmp_path)
        monkeypatch.setattr(
            "rebrew.todo.collectors.detect_unmatchable", lambda *a, **k: "IAT thunk (config)"
        )
        ghidra_funcs = [FunctionEntry(va=0x1000, size=50, name="func_small")]
        assert _collect_new_functions(ghidra_funcs, {}, {}, cfg) == []

    def test_tiny_function_skipped(self, tmp_path: Path) -> None:

        cfg = self._cfg_with_binary(tmp_path)
        monkeypatch_tiny = pytest.MonkeyPatch()
        monkeypatch_tiny.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p: SimpleNamespace(sections={}, data=b"", image_base=0x1000, text_raw_offset=0),
        )
        try:
            ghidra_funcs = [FunctionEntry(va=0x1000, size=5, name="tiny")]
            assert _collect_new_functions(ghidra_funcs, {}, {}, cfg) == []
        finally:
            monkeypatch_tiny.undo()

    def test_neighbor_file_append_command(self, tmp_path: Path) -> None:

        cfg = self._cfg_with_binary(tmp_path)
        ghidra_funcs = [FunctionEntry(va=0x1000, size=50, name="func_small")]
        covered = {0x1050: "neighbor.c"}  # within 0x1000 max_gap
        items = _collect_new_functions(ghidra_funcs, {}, covered, cfg)
        assert len(items) == 1
        assert "neighbor.c" in items[0].command
        assert "--append" in items[0].command

    def test_fifty_item_cap(self, tmp_path: Path) -> None:
        cfg = self._cfg_with_binary(tmp_path)
        ghidra_funcs = [
            FunctionEntry(va=0x1000 + i * 0x20, size=50, name=f"f{i}") for i in range(60)
        ]
        items = _collect_new_functions(ghidra_funcs, {}, {}, cfg)
        # Exact cap: 0..49 items or no cap must fail.
        assert len(items) == 50
        # Sizes tie, so address order breaks it: the first 50 by VA survive.
        assert {item.va for item in items} == {0x1000 + i * 0x20 for i in range(50)}

    def test_fifty_item_cap_counts_only_emitted_items(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Skipped large functions leave room for the next largest.

        The cap took the 50 largest before the unmatchable check, so ten
        unmatchable giants shrank the lane to 40 items.
        """
        cfg = self._cfg_with_binary(tmp_path)
        ghidra_funcs = [
            FunctionEntry(va=0x1000 + i * 0x200, size=200 - i, name=f"f{i}") for i in range(60)
        ]
        giants = {func.va for func in ghidra_funcs[:10]}
        monkeypatch.setattr(
            "rebrew.todo.collectors.detect_unmatchable",
            lambda va, *a, **k: "SEH frame" if va in giants else None,
        )
        items = _collect_new_functions(ghidra_funcs, {}, {}, cfg)
        assert [item.size for item in items] == list(range(190, 140, -1))

    def test_library_existing_skipped(self, tmp_path: Path) -> None:

        func = SimpleNamespace(va=0x1000, size=50, name="x", module="MSVCRT")
        existing = {0x1000: {"status": "STUB"}}
        cfg = SimpleNamespace(library_modules={"MSVCRT"})
        items = _collect_library_candidates([func], existing, cfg)  # type: ignore[arg-type]
        assert items == []


class TestTodoCli:
    """CLI-level tests for todo.main() via CliRunner."""

    def _invoke(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        ghidra_funcs: list | None = None,
        existing: dict | None = None,
        covered_vas: dict | None = None,
        args: list[str] | None = None,
        load_raises: Exception | None = None,
    ) -> object:
        from typer.testing import CliRunner

        from rebrew.todo.cli import app

        cfg = _make_cfg(tmp_path)
        monkeypatch.setattr("rebrew.todo.cli.require_config", lambda **kw: cfg)
        if load_raises is not None:

            def _boom(*_a: object, **_k: object) -> object:
                raise load_raises

            monkeypatch.setattr("rebrew.todo.cli.load_data", _boom)
        else:
            monkeypatch.setattr(
                "rebrew.todo.cli.load_data",
                lambda cfg, **_kw: (ghidra_funcs or [], existing or {}, covered_vas or {}),
            )
        return CliRunner().invoke(app, args or [])

    def test_json_output(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=100, name="my_func")],
            existing={0x1000: {"status": "NEAR_MATCHING", "symbol": "my_func", "size": "100"}},
            covered_vas={0x1000: "my_func.c"},
            args=["--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["coverage"]["ghidra_funcs"] == 1
        assert data["coverage"]["matching"] == 1
        # Exact: one setup item (no exported inventory) plus the one
        # improve-match item for my_func. ``>= 1`` also passed a collector
        # that duplicated items or emitted a spurious lane.
        assert data["total_items"] == 2
        assert data["total"] == data["total_items"]
        assert data["count"] == 2
        assert [i["va"] for i in data["items"]] == ["0x00000000", "0x00001000"]
        assert [i["category"] for i in data["items"]] == ["setup", "improve-match"]
        assert data["offset"] == 0
        assert data["truncated"] is False

    def test_json_limit_reports_truncation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A page shorter than the list says so, and --offset walks the rest."""

        funcs = [FunctionEntry(va=0x1000 + 0x100 * i, size=16, name=f"fn{i}") for i in range(3)]
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=funcs,
            existing={},
            covered_vas={},
            args=["--json", "--limit", "1"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["total_items"] > 1
        assert data["count"] == 1
        assert data["offset"] == 0
        assert data["limit"] == 1
        assert data["truncated"] is True
        first = data["items"][0]["va"]

        rest = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=funcs,
            existing={},
            covered_vas={},
            args=["--json", "--limit", str(data["total_items"] - 1), "--offset", "1"],
        )
        assert rest.exit_code == 0
        page = cli_payload(rest)
        assert page["offset"] == 1
        assert page["limit"] == data["total_items"] - 1
        assert page["count"] == page["total_items"] - 1
        assert page["truncated"] is False
        assert first not in {item["va"] for item in page["items"]}

    def test_json_fields_project_items_but_keep_envelope(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=100, name="my_func")],
            existing={0x1000: {"status": "NEAR_MATCHING", "symbol": "my_func", "size": "100"}},
            covered_vas={0x1000: "my_func.c"},
            args=["--json", "--limit", "1", "--fields", "va, byte_delta,command"],
        )
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert {
            "coverage",
            "total_items",
            "count",
            "offset",
            "limit",
            "truncated",
            "summary",
        } <= set(data)
        assert data["count"] == 1
        assert data["items"]
        assert all(set(item) <= {"va", "byte_delta", "command"} for item in data["items"])
        assert all("va" in item and "command" in item for item in data["items"])

    def test_unknown_fields_fail_before_project_load(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.todo.cli import app

        monkeypatch.setattr(
            "rebrew.todo.cli.require_config",
            lambda **_kwargs: pytest.fail("field validation must precede project loading"),
        )
        result = CliRunner().invoke(app, ["--json", "--fields", "va,not_a_field"])
        assert result.exit_code == 2, result.output
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error["kind"] == "usage"
        assert "--fields" in error["message"]
        assert "not_a_field" in error["message"]
        assert result.stdout == ""

    def test_all_targets_forwards_the_field_selector(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def sweep(*, run_one: Any, all_targets: bool, **_kwargs: object) -> bool:
            if not all_targets:
                return False
            run_one("alpha")
            return True

        monkeypatch.setattr("rebrew.todo.cli.all_targets_run", sweep)
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=100, name="my_func")],
            existing={0x1000: {"status": "NEAR_MATCHING", "symbol": "my_func", "size": "100"}},
            covered_vas={0x1000: "my_func.c"},
            args=["--json", "--all-targets", "--fields", "va,command"],
        )
        assert result.exit_code == 0, result.output
        assert set(cli_payload(result)["items"][0]) == {"va", "command"}

    def test_library_rows_do_not_crowd_out_new_functions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Attributed library functions are not candidates and skip the
        start-function cap, so an unstarted function past 50 of them is still
        offered; the denominator matches `rebrew status`."""

        lib = {
            0x1000 + 0x40 * i: {"filename": "library_x.h", "size": "64", "kind": "LIBRARY"}
            for i in range(60)
        }
        funcs = [FunctionEntry(va=va, size=64, name=f"lib{va:x}") for va in lib]
        funcs.append(FunctionEntry(va=0x9000, size=80, name="real_fn"))
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=funcs,
            existing=lib,
            covered_vas={},
            args=["--json", "-n", "100"],
        )
        data = cli_payload(result)
        assert [i["va"] for i in data["items"] if i["category"] == "start-function"] == [
            "0x00009000"
        ]
        assert data["coverage"]["ghidra_funcs"] == 1

    def test_start_function_cap_keeps_the_largest_functions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The lane is ranked by affected extent; its cap must not cut by address."""
        funcs = [FunctionEntry(va=0x1000 + 0x40 * i, size=32, name=f"small{i}") for i in range(60)]
        funcs.append(FunctionEntry(va=0x90000, size=4000, name="big_fn"))
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=funcs,
            existing={},
            covered_vas={},
            args=["--json", "-n", "100"],
        )
        data = cli_payload(result)
        starts = [i for i in data["items"] if i["category"] == "start-function"]
        assert starts[0]["va"] == "0x00090000"

    def test_near_miss_never_shows_100_percent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """99.6% with an 8-byte delta is not a match; the table must not round it to 100%."""
        from rebrew.verify.cache import VerifyCacheEntry

        entry = VerifyCacheEntry(
            source_hash="",
            filepath="a.c",
            mtime_ns=0,
            status="NEAR_MATCHING",
            va=0x1000,
            size=2057,
            name="func_a",
            message="",
            passed=False,
            match_percent=99.6,
            delta=8,
        )
        monkeypatch.setattr(
            "rebrew.todo.collectors.load_verify_entries", lambda cfg: {"0x00001000": entry}
        )
        from rebrew.cli import console

        monkeypatch.setattr(console, "_width", 250)
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=2057, name="func_a")],
            existing={0x1000: {"status": "NEAR_MATCHING", "symbol": "func_a", "size": "2057"}},
            covered_vas={0x1000: "a.c"},
        )
        assert result.exit_code == 0
        assert "99.6%" in result.output
        assert "100%" not in result.output

    def test_item_size_is_the_annotated_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Sz is the SIZE verify compares (2115), not the inventory extent with
        alignment padding (2128)."""

        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=2128, name="f")],
            existing={0x1000: {"status": "NEAR_MATCHING", "symbol": "f", "size": "2115"}},
            covered_vas={0x1000: "f.c"},
            args=["--json"],
        )
        items = [i for i in cli_payload(result)["items"] if i["va"] == "0x00001000"]
        assert [i["size"] for i in items] == [2115]

    def test_library_rows_leave_counts_and_denominator(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Library attributions count for nothing (same rule as `rebrew status`).

        An identified library function leaves both status counts and the
        denominator, else coverage reads low (28% here vs `rebrew status` 42%).
        """

        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[
                FunctionEntry(va=0x1000, size=100, name="game_fn"),
                FunctionEntry(va=0x2000, size=50, name="lib_fn"),
            ],
            existing={
                0x1000: {
                    "status": "EXACT",
                    "symbol": "game_fn",
                    "size": "100",
                    "kind": "FUNCTION",
                },
                0x2000: {
                    "status": "EXACT",
                    "symbol": "lib_fn",
                    "size": "50",
                    "kind": "LIBRARY",
                },
            },
            covered_vas={0x1000: "game_fn.c", 0x2000: "library_x.h"},
            args=["--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        cov = data["coverage"]
        # 2 ghidra functions minus the identified library one = 1 total.
        assert cov["ghidra_funcs"] == 1
        assert cov["covered"] == 1
        assert cov["exact"] == 1
        assert cov["pct_matched"] == 100.0

    def test_pct_matched_excludes_proven(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[
                FunctionEntry(va=0x1000, size=100, name="a"),
                FunctionEntry(va=0x2000, size=100, name="b"),
            ],
            existing={
                0x1000: {"status": "EXACT", "symbol": "a", "size": "100"},
                0x2000: {"status": "PROVEN", "symbol": "b", "size": "100"},
            },
            covered_vas={0x1000: "a.c", 0x2000: "b.c"},
            args=["--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["coverage"]["proven"] == 1
        assert data["coverage"]["pct_matched"] == 50.0
        vas = {i["va"] for i in data["items"]}
        assert "0x00002000" in vas
        assert "0x00001000" not in vas

    def test_pct_matched_uses_the_status_denominator(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`pct_matched` uses `rebrew status`'s denominator (`ghidra ∪
        covered`): `covered` alone gave 100% where status gave 50%, since the
        uncovered ghidra function is unmatched."""

        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[
                FunctionEntry(va=0x1000, size=100, name="my_func"),
                FunctionEntry(va=0x2000, size=100, name="not_yet"),
            ],
            existing={0x1000: {"status": "EXACT", "symbol": "my_func", "size": "100"}},
            covered_vas={0x1000: "my_func.c"},
            args=["--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["coverage"]["ghidra_funcs"] == 2
        assert data["coverage"]["covered"] == 1
        assert data["coverage"]["pct_matched"] == 50.0

    def test_stats_text(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=100, name="my_func")],
            existing={0x1000: {"status": "EXACT", "symbol": "my_func", "size": "100"}},
            covered_vas={0x1000: "my_func.c"},
            args=["--stats"],
        )
        assert result.exit_code == 0
        assert "Coverage" in result.output
        assert "1 of 1 function (100.0%)" in result.output
        row = next(line for line in result.output.splitlines() if line.startswith("EXACT"))
        assert row.split() == ["EXACT", "1"]

    def test_pct_matched_never_exceeds_100(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The denominator includes function rows missing from discovery.

        Discovery alone would count two matches against one function; the
        union holds three.
        """

        # Covered population (3) is larger than ghidra_funcs (1).
        existing = {
            0x1000: {"status": "EXACT", "symbol": "a", "size": "100"},
            0x2000: {"status": "RELOC", "symbol": "b", "size": "100"},
            0x3000: {"status": "STUB", "symbol": "c", "size": "100"},
        }
        covered_vas = {0x1000: "a.c", 0x2000: "b.c", 0x3000: "c.c"}
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=100, name="a")],
            existing=existing,
            covered_vas=covered_vas,
            args=["--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        cov = data["coverage"]
        assert cov["covered"] == 3
        assert cov["exact"] == 1
        assert cov["reloc"] == 1
        assert cov["pct_matched"] == 66.6  # 2/3 matched (rounded down), not 2/1 = 200%
        assert cov["pct_matched"] <= 100.0

    def test_documented_rows_are_not_counted_twice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``documented`` counts unmatched rows with the non-target marker. The
        rows stay in their status bucket, so the map still sums to covered.
        """

        import rebrew.todo.cli as todo_cli

        monkeypatch.setattr(
            todo_cli,
            "load_verify_statuses",
            lambda _cfg, raw=None: {0x2000: "NEAR_MATCHING"},
        )
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[
                FunctionEntry(va=0x1000, size=100, name="thunk"),
                FunctionEntry(va=0x2000, size=100, name="mixed"),
                FunctionEntry(va=0x3000, size=100, name="plain_stub"),
            ],
            existing={
                0x1000: {
                    "status": "STUB",
                    "symbol": "thunk",
                    "size": "100",
                    "blocker": "IAT import thunk - not a decomp target",
                },
                # A blocker without the marker is not DOCUMENTED.
                0x2000: {
                    "status": "STUB",
                    "symbol": "mixed",
                    "size": "100",
                    "blocker": "not reproducible",
                },
                0x3000: {"status": "STUB", "symbol": "plain_stub", "size": "100"},
            },
            covered_vas={0x1000: "thunk.c", 0x2000: "mixed.c", 0x3000: "plain_stub.c"},
            args=["--json"],
        )
        assert result.exit_code == 0
        cov = cli_payload(result)["coverage"]
        assert cov["documented"] == 1
        assert cov["matching"] == 1
        assert cov["stub"] == 2
        assert cov["byte_coverage_pct"] is None
        assert cov["statuses"]["STUB"] == cov["stub"]
        assert cov["statuses"]["NEAR_MATCHING"] == cov["matching"]
        assert sum(cov["statuses"].values()) == cov["covered"]
        assert cov["documented"] not in cov["statuses"]

    def test_every_status_is_in_the_coverage_map(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """SIZE_MISMATCH is a covered function. The map names it, and the
        letter counts are not a second population beside it."""
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[
                FunctionEntry(va=0x1000, size=40, name="sized"),
                FunctionEntry(va=0x2000, size=40, name="exact"),
            ],
            existing={
                0x1000: {"status": "SIZE_MISMATCH", "symbol": "sized", "size": "40"},
                0x2000: {"status": "EXACT", "symbol": "exact", "size": "40"},
            },
            covered_vas={0x1000: "sized.c", 0x2000: "exact.c"},
            args=["--json"],
        )
        assert result.exit_code == 0
        cov = cli_payload(result)["coverage"]
        assert cov["statuses"]["SIZE_MISMATCH"] == 1
        assert cov["statuses"]["EXACT"] == 1
        assert sum(cov["statuses"].values()) == cov["covered"] == 2
        assert cov["pct_matched"] == 50.0

    def test_category_filter(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        existing = {
            0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": "50", "blocker_delta": "12"},
            0x2000: {"status": "STUB", "symbol": "b", "size": "50"},
        }
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[
                FunctionEntry(va=0x1000, size=50, name="a"),
                FunctionEntry(va=0x2000, size=50, name="b"),
            ],
            existing=existing,
            covered_vas={},
            args=["--json", "-c", "fix-delta"],
        )
        data = cli_payload(result)
        assert data["total_items"] == 1
        assert data["items"][0]["category"] == "fix-delta"

    def test_unknown_category_fails(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """`-c blocked` (removed, ADR-025) or any unknown category fails loudly,
        not as an empty list."""
        result = self._invoke(tmp_path, monkeypatch, args=["-c", "blocked"])
        assert result.exit_code != 0
        assert "Unknown category 'blocked'" in result.output
        assert "fix-delta" in result.output

    def test_start_data_filter(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["TEST.0x00002000"]\nname = "g_counter"\nsize = 4\nstatus = "UNCHECKED"\n["TEST.0x00002010"]\nname = "g_done"\nsize = 4\nstatus = "VERIFIED"\n',
            encoding="utf-8",
        )
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[],
            existing={},
            covered_vas={},
            args=["--json", "-c", "start-data"],
        )
        data = cli_payload(result)
        assert data["total_items"] == 1
        assert data["items"][0]["va"] == "0x00002000"
        assert data["items"][0]["category"] == "start-data"

    def test_no_items_message(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        # A fully-set-up project with only finished functions → zero action items.
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / FUNCTION_STRUCTURE_JSON).write_text("[]", encoding="utf-8")
        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        (cache_dir / "verify_cache.toml").write_text(
            cache_text({"version": 2, "entries": {}}), encoding="utf-8"
        )
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=100, name="done")],
            existing={0x1000: {"status": "EXACT", "symbol": "done", "size": "100"}},
            covered_vas={0x1000: "done.c"},
            args=[],
        )
        assert result.exit_code == 0
        assert "No actions left" in result.output

    def test_load_failure_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result = self._invoke(tmp_path, monkeypatch, load_raises=OSError("no project data"))
        assert result.exit_code != 0
        assert "Failed to load project data" in result.output

    def test_verify_statuses_overlay(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        cache_dir = tmp_path / ".rebrew"
        cache_dir.mkdir()
        (cache_dir / "verify_cache.toml").write_text(
            cache_text(
                {
                    "version": 2,
                    "target": "test",  # must match cfg.target_name (target guard)
                    "entries": {
                        "0x1000": {
                            "source_hash": "h",
                            "filepath": "f.c",
                            "mtime_ns": 1,
                            "status": "COMPILE_ERROR",
                            "va": "0x1000",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        result = self._invoke(
            tmp_path,
            monkeypatch,
            ghidra_funcs=[FunctionEntry(va=0x1000, size=100, name="f")],
            existing={0x1000: {"status": "STUB", "symbol": "f", "size": "100"}},
            covered_vas={},
            args=["--json"],
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        # Verify-cache COMPILE_ERROR wins over annotation STUB in status counts.
        assert data["coverage"]["stub"] == 0


class TestProverCandidateFiltering:
    """run-prover skips functions whose bytes are far apart (the prover would
    only exhaust its timeout)."""

    def _existing(self, size: str) -> dict[int, dict[str, str]]:
        return {0x1000: {"status": "NEAR_MATCHING", "symbol": "a", "size": size}}

    def test_low_match_excluded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        existing = self._existing("50")
        verify = {"0x00001000": SN(status="NEAR_MATCHING", match_percent=65.0, delta=17)}
        items = _collect_prover_candidates(existing, {0x1000: 50}, verify)
        assert items == []

    def test_out_of_range_match_percent_clamps_to_zero(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A cached percent above 100 makes the estimated difference negative;
        unclamped, the size gate never fires and a bad mismatch is queued."""
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        existing = self._existing("600")
        verify = {"0x00001000": SN(status="NEAR_MATCHING", match_percent=150.0, delta=17)}
        assert _collect_prover_candidates(existing, {0x1000: 600}, verify) == []
        # The same row clamped to 100% is an exact match, still not provable.
        verify["0x00001000"] = SN(status="NEAR_MATCHING", match_percent=100.0, delta=17)
        assert _collect_prover_candidates(existing, {0x1000: 600}, verify) == []

    def test_non_finite_match_percent_not_queued_as_perfect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A corrupt NaN percent must not read as a perfect match.

        ``max(0.0, min(100.0, nan))`` is 100.0 on Python 3.13+, so without a
        finite check the estimated diff is 0 and an unknown row is queued as exact.
        The verify-cache writer maps non-finite to 0.0; this gate must too.
        """
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        existing = self._existing("50")
        for bad in (float("nan"), float("inf"), float("-inf")):
            verify = {"0x00001000": SN(status="NEAR_MATCHING", match_percent=bad, delta=17)}
            items = _collect_prover_candidates(existing, {0x1000: 50}, verify)
            assert items == [], bad

    def test_metadata_size_preferred_over_ghidra(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        # Ghidra says 50, but metadata SIZE (600) is the real extent → skipped.
        existing = self._existing("600")
        items = _collect_prover_candidates(existing, {0x1000: 50}, {})
        assert items == []

    def test_metadata_size_smaller_than_ghidra_kept(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        # Ghidra says 600, metadata says 50 → the real extent is small → kept.
        existing = self._existing("50")
        verify = {"0x00001000": SN(status="NEAR_MATCHING", match_percent=96.0, delta=2)}
        items = _collect_prover_candidates(existing, {0x1000: 600}, verify)
        assert len(items) == 1
        assert items[0].va == 0x1000

    def test_proven_not_reoffered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        existing = {0x1000: {"status": "PROVEN", "symbol": "a", "size": "50"}}
        verify = {"0x00001000": SN(status="NEAR_MATCHING", match_percent=96.0, delta=2)}
        items = _collect_prover_candidates(existing, {0x1000: 50}, verify)
        assert items == []

    def test_unmeasured_candidate_kept(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        # No verify cache → match_pct unknown → still eligible.
        existing = self._existing("50")
        items = _collect_prover_candidates(existing, {0x1000: 50}, {})
        assert [(i.va, i.name, i.size) for i in items] == [(0x1000, "a", 50)]

    def test_bonus_uses_exact_counts_below_threshold(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Float percent rounds a just-below-3/5 ratio to 60.0; the prover bonus
        follows exact counts, as classification does."""
        from types import SimpleNamespace as SN

        monkeypatch.setitem(sys.modules, "angr", SN())  # fake: treat as available
        total = 100_000_000_000_000_000
        below = total * 3 // 5 - 3
        pct = below / total * 100
        assert pct == 60.0
        existing = self._existing("10")
        verify = {
            "0x00001000": SN(
                status="NEAR_MATCHING",
                match_percent=pct,
                match_count=below,
                total=total,
                delta=1,
            )
        }
        items = _collect_prover_candidates(existing, {0x1000: 10}, verify)
        assert len(items) == 1
        assert items[0].roi_score == calculate_roi(10, 60.0, None) - 10.0
        verify["0x00001000"] = SN(
            status="NEAR_MATCHING",
            match_percent=pct,
            match_count=total * 3 // 5,
            total=total,
            delta=1,
        )
        items = _collect_prover_candidates(existing, {0x1000: 10}, verify)
        assert items[0].roi_score == calculate_roi(10, 60.0, None) + 10.0


class TestGaCeilingRouting:
    """GA ceilings use the prover when available, otherwise near-diag, never flag sweeps."""

    @pytest.mark.parametrize(
        ("has_angr", "category", "command"),
        [
            (True, CAT_RUN_PROVER, "rebrew prove"),
            (False, CAT_IMPROVE_MATCH, "rebrew diagnose near"),
        ],
    )
    def test_ceiling_not_fix_delta(
        self, monkeypatch: pytest.MonkeyPatch, has_angr: bool, category: str, command: str
    ) -> None:
        monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: has_angr)
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "func_a",
                "blocker_delta": "3",
                "blocker": "GA_CEILING: register-only byte delta (effective match)",
                "size": "200",
            }
        }
        items = _collect_active_functions(existing, {0x1000: 200}, {}, {})
        assert len(items) == 1
        assert items[0].category == category
        assert command in items[0].command
        assert "flag-sweep" not in items[0].command

    @pytest.mark.parametrize(("arch", "available"), [("x86_32", True), ("x86_64", False)])
    def test_the_prover_is_offered_for_its_abi_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arch: str, available: bool
    ) -> None:
        """``rebrew prove`` ends with an error on every other processor."""
        import rebrew.todo as todo

        asked: list[bool] = []
        monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: True)
        monkeypatch.setattr(
            todo,
            "_collect_all_impl",
            lambda *_a, prover_available_fn, **_k: asked.append(prover_available_fn()) or [],
        )
        cfg = _make_cfg(tmp_path)
        cfg.arch = arch
        todo.collect_all(cfg, [], {}, {})
        assert asked == [available]

    def test_plain_near_match_still_fix_delta(self) -> None:
        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "func_a",
                "blocker_delta": "3",
                "size": "200",
            }
        }
        items = _collect_active_functions(existing, {0x1000: 200}, {}, {})
        assert len(items) == 1
        assert items[0].category == CAT_FIX_DELTA


class TestDataDrift:
    def test_typed_copied_symbol_is_sized_and_excluded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import set_data_fields_batch

        cfg = _make_cfg(tmp_path)
        set_data_fields_batch(
            tmp_path,
            [
                {
                    "module": "TEST",
                    "va": 0x1000,
                    "fields": {
                        "name": "g_copy",
                        "type": "int",
                        "status": "DRIFT",
                    },
                }
            ],
        )
        monkeypatch.setattr(
            "rebrew.status.collect.postlink_copied_ranges", lambda _cfg: [(0x1000, 0x1004)]
        )
        assert _collect_data_drift(cfg) == []
        monkeypatch.setattr("rebrew.status.collect.postlink_copied_ranges", lambda _cfg: [])
        assert _collect_data_drift(cfg)[0].size == 4

    def test_drift_symbol_surfaces(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field
        from rebrew.todo import CAT_DATA_DRIFT

        cfg = _make_cfg(tmp_path)
        set_data_field(tmp_path, 0x1000, "name", "g_a", "TEST")
        set_data_field(tmp_path, 0x1000, "status", "DRIFT", "TEST")
        set_data_field(tmp_path, 0x2000, "name", "g_b", "TEST")
        set_data_field(tmp_path, 0x2000, "status", "VERIFIED", "TEST")
        items = _collect_data_drift(cfg)
        assert len(items) == 1
        assert items[0].category == CAT_DATA_DRIFT
        assert items[0].name == "g_a"
        assert items[0].va == 0x1000

    def test_displaced_symbol_surfaces(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _make_cfg(tmp_path)
        set_data_field(tmp_path, 0x1000, "name", "g_moved", "TEST")
        set_data_field(tmp_path, 0x1000, "status", "DISPLACED", "TEST")
        set_data_field(tmp_path, 0x2000, "name", "g_here", "TEST")
        set_data_field(tmp_path, 0x2000, "status", "EXACT", "TEST")
        items = _collect_data_drift(cfg)
        assert [(i.name, i.status) for i in items] == [("g_moved", "DISPLACED")]
        assert "away from its reference address" in items[0].description

    def test_other_target_drift_is_omitted(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _make_cfg(tmp_path, target_modules={"TEST", "GOLD"})
        set_data_field(tmp_path, 0x1000, "name", "g_ours", "TEST")
        set_data_field(tmp_path, 0x1000, "status", "DRIFT", "TEST")
        set_data_field(tmp_path, 0x401000, "name", "g_client", "GOLD")
        set_data_field(tmp_path, 0x401000, "status", "DRIFT", "GOLD")
        items = _collect_data_drift(cfg)
        assert [i.name for i in items] == ["g_ours"]

    def test_no_drift_no_items(self, tmp_path: Path) -> None:

        cfg = _make_cfg(tmp_path)
        assert _collect_data_drift(cfg) == []

    def test_import_slots_are_not_start_data(self, tmp_path: Path) -> None:
        """A __imp__ slot is never undone work: the linker supplies it."""
        from rebrew.metadata.data import set_data_field
        from rebrew.todo.collectors import collect_start_data

        cfg = _make_cfg(tmp_path)
        for va, name, section in (
            (0x10024000, "__imp__GetLocalTime@4", ".idata"),
            (0x10024004, "__imp__CreateFileA@28", ".idata"),
            (0x10027000, "g_real_global", ".data"),
        ):
            set_data_field(tmp_path, va, "name", name, "TEST")
            set_data_field(tmp_path, va, "section", section, "TEST")
            set_data_field(tmp_path, va, "status", "UNCHECKED", "TEST")
        items = collect_start_data(cfg)
        assert [i.name for i in items] == ["g_real_global"]
        assert [i.va for i in items] == [0x10027000]

    def test_import_slot_skipped_by_section_alone(self, tmp_path: Path) -> None:
        """The section label alone is enough; the name may be a placeholder."""
        from rebrew.metadata.data import set_data_field
        from rebrew.todo.collectors import collect_start_data

        cfg = _make_cfg(tmp_path)
        set_data_field(tmp_path, 0x10024008, "section", ".idata", "TEST")
        set_data_field(tmp_path, 0x10024008, "status", "UNCHECKED", "TEST")
        assert collect_start_data(cfg) == []

    def test_verified_symbol_not_start_data(self, tmp_path: Path) -> None:
        """The lane is UNCHECKED-only; a VERIFIED global must not reappear."""
        from rebrew.metadata.data import set_data_field
        from rebrew.todo.collectors import collect_start_data

        cfg = _make_cfg(tmp_path)
        set_data_field(tmp_path, 0x10027000, "name", "g_done", "TEST")
        set_data_field(tmp_path, 0x10027000, "section", ".data", "TEST")
        set_data_field(tmp_path, 0x10027000, "status", "VERIFIED", "TEST")
        assert collect_start_data(cfg) == []

    def test_unknown_status_is_unchecked_work(self, tmp_path: Path) -> None:
        """A hand-edited spelling is unchecked, the same bucket status uses."""
        from rebrew.todo.collectors import collect_start_data

        cfg = _make_cfg(tmp_path)
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["TEST.0x00002000"]\nname = "g_typo"\nsize = 4\nstatus = "TYPO"\n'
            '["TEST.0x00002010"]\nname = "g_spaced"\nsize = 4\nstatus = " exact "\n',
            encoding="utf-8",
        )
        items = collect_start_data(cfg)
        assert [item.name for item in items] == ["g_typo"]

    def test_bss_label_skipped(self, tmp_path: Path) -> None:
        """A .bss symbol is not start-data work; the lane leaves it out."""
        from rebrew.metadata.data import set_data_field
        from rebrew.todo.collectors import collect_start_data

        cfg = _make_cfg(tmp_path)
        set_data_field(tmp_path, 0x10035000, "name", "g_bss", "TEST")
        set_data_field(tmp_path, 0x10035000, "section", ".bss", "TEST")
        set_data_field(tmp_path, 0x10035000, "status", "UNCHECKED", "TEST")
        set_data_field(tmp_path, 0x10035000, "size", "4", "TEST")
        assert collect_start_data(cfg) == []

    def test_symbol_past_raw_size_is_skipped(self, tmp_path: Path) -> None:
        """Declared .data in the zero-fill tail: also skipped."""
        from rebrew.todo.collectors import zero_fill_tail_checker

        cfg = _make_cfg(tmp_path)
        cfg.target_binary = tmp_path / "ref.dll"
        sections = {
            ".data": SimpleNamespace(va=0x10027000, size=0x174059C, raw_size=0xE000),
        }
        cfg_blob = SimpleNamespace(sections=sections)
        monkey = pytest.MonkeyPatch()
        monkey.setattr(
            "rebrew.formats.binary_loader.load_binary", lambda _p: cfg_blob, raising=True
        )
        try:
            check = zero_fill_tail_checker(cfg)
            # inside the raw region: verifiable, keep it
            assert check({"section": ".data", "size": 4, "va": 0x10028000}) is False
            # past raw_size: zero-fill tail, unverifiable, skip it
            assert check({"section": ".data", "size": 4, "va": 0x10300000}) is True
            # unknown section: conservative, keep it
            assert check({"section": ".weird", "size": 4, "va": 0x10028000}) is False
        finally:
            monkey.undo()

    def test_zero_fill_checker_survives_missing_binary(self, tmp_path: Path) -> None:
        """A failed load must not crash, and must not hide real work."""
        from rebrew.todo.collectors import zero_fill_tail_checker

        cfg = _make_cfg(tmp_path)
        cfg.target_binary = tmp_path / "absent.dll"

        def boom(_p: object) -> object:
            raise OSError("no such file")

        monkey = pytest.MonkeyPatch()
        monkey.setattr("rebrew.formats.binary_loader.load_binary", boom, raising=True)
        try:
            check = zero_fill_tail_checker(cfg)
            assert check({"section": ".data", "size": 4, "va": 0x10028000}) is False
        finally:
            monkey.undo()

    def test_data_labelled_tail_symbol_is_filtered_end_to_end(self, tmp_path: Path) -> None:
        """The lane must drop a .data symbol that lives in the zero-fill tail."""
        from rebrew.metadata.data import set_data_field
        from rebrew.todo.collectors import collect_start_data

        cfg = _make_cfg(tmp_path)
        cfg.target_binary = tmp_path / "ref.dll"
        for va, name in ((0x10028000, "g_raw"), (0x10300000, "g_tail")):
            set_data_field(tmp_path, va, "name", name, "TEST")
            set_data_field(tmp_path, va, "section", ".data", "TEST")
            set_data_field(tmp_path, va, "status", "UNCHECKED", "TEST")
            set_data_field(tmp_path, va, "size", "4", "TEST")

        blob = SimpleNamespace(
            sections={".data": SimpleNamespace(va=0x10027000, size=0x174059C, raw_size=0xE000)}
        )
        monkey = pytest.MonkeyPatch()
        monkey.setattr("rebrew.formats.binary_loader.load_binary", lambda _p: blob, raising=True)
        try:
            items = collect_start_data(cfg)
        finally:
            monkey.undo()
        assert [i.name for i in items] == ["g_raw"]


class TestCallerBoost:
    def test_unblocks_suffix_and_boost(self, tmp_path: Path) -> None:
        from rebrew.todo import caller_boost, caller_suffix

        counts = {"helper": 2}
        assert caller_boost("helper", counts) == 10.0
        assert caller_boost("other", counts) == 0.0
        assert caller_boost("helper", None) == 0.0
        assert caller_boost("helper", {"helper": 10}) == 15.0
        assert "declared by 2 unfinished source files" in caller_suffix("do work", "helper", counts)
        assert caller_suffix("do work", "other", counts) == "do work"

    def test_underscore_symbol_matches(self, tmp_path: Path) -> None:
        from rebrew.todo import caller_boost

        assert caller_boost("helper", {"_helper": 1}) == 5.0

    def test_boost_for_count_refuses_invalid_types(self) -> None:
        """The valid→invalid boundary of ``caller_boost_for_count``.

        ``caller_boost`` only ever passes a clean int sum, so the bool /
        non-integral-float / negative coercion documented on
        ``caller_boost_for_count`` itself was never exercised: ``True``
        granting +5.0 (bool is an int subclass), ``2.5`` inventing a
        fractional bonus, and ``-2.0`` subtracting from ROI all passed
        while only ``caller_boost`` was tested.
        """
        from rebrew.todo.models import caller_boost_for_count

        assert caller_boost_for_count(True) == 0.0
        assert caller_boost_for_count(False) == 0.0
        assert caller_boost_for_count(2.5) == 0.0
        assert caller_boost_for_count(-2.0) == 0.0
        assert caller_boost_for_count("nope") == 0.0  # type: ignore[arg-type]
        assert caller_boost_for_count(None) == 0.0  # type: ignore[arg-type]
        assert caller_boost_for_count(float("inf")) == 0.0
        assert caller_boost_for_count(float(2**60)) == 0.0
        # Integral floats and digit strings coerce through try_parse_int.
        assert caller_boost_for_count(2.0) == 10.0
        assert caller_boost_for_count("3") == 15.0  # type: ignore[arg-type]
        assert caller_boost_for_count(0) == 0.0
        assert caller_boost_for_count(1) == 5.0
        assert caller_boost_for_count(2) == 10.0
        assert caller_boost_for_count(3) == 15.0


class TestPlaceholderLaneVerifyState:
    """A placeholder (FUN_/empty) name does not change routing of a measured
    verify state; the dedicated lanes below handle it."""

    def test_structural_placeholder_is_not_a_fix_delta_quick_win(self) -> None:
        """The placeholder lane set CAT_FIX_DELTA + `match flags` even for a
        STRUCTURAL blocker, which that branch exists to prevent."""
        from types import SimpleNamespace

        existing = {
            0x1000: {
                "status": "NEAR_MATCHING",
                "symbol": "",
                "blocker": "STRUCTURAL (95% of delta) — control flow differs",
            }
        }
        verify = {
            "0x00001000": SimpleNamespace(status="NEAR_MATCHING", match_percent=95.0, delta=20)
        }
        items = _collect_active_functions(existing, {}, {}, verify)
        assert len(items) == 1
        assert items[0].category == CAT_IMPROVE_MATCH
        assert "STRUCTURAL" in items[0].description
        assert "flag-sweep" not in items[0].command

    def test_placeholder_missing_size_uses_fix_sizes(self) -> None:
        """The placeholder lane shadowed the MISSING_SIZE self-heal lane, so a
        placeholder entry was sent to `skeleton` instead of `--fix-sizes`."""
        from types import SimpleNamespace

        existing = {0x1000: {"status": "STUB", "symbol": ""}}
        verify = {
            "0x00001000": SimpleNamespace(status="MISSING_SIZE", match_percent=None, delta=None)
        }
        items = _collect_active_functions(existing, {}, {}, verify)
        assert len(items) == 1
        assert items[0].command == "rebrew verify --fix-sizes"

    def test_crt_name_gets_reference_source_difficulty(self, tmp_path: Path) -> None:
        """`estimate_difficulty`'s library levels need a module; the caller
        omitted it, so a CRT function was described as a plain tiny function
        instead of pointing at the reference sources."""
        cfg = _make_cfg(tmp_path)
        cfg.library_modules = {"MSVCRT"}
        ghidra_funcs = [FunctionEntry(va=0x1000, size=50, name="_malloc")]
        items = _collect_new_functions(ghidra_funcs, {}, {}, cfg)
        assert len(items) == 1
        assert "reference source" in items[0].description


class TestLibraryAndCrossTargetScoping:
    """Library rows and other targets' rows are never THIS target's work.

    Two measured leaks on guild-rebrew: `library_msvc.h`'s
    annotation-only `// LIBRARY: SERVER 0x…` rows filled 11 of the server's top
    20 todo slots with unrunnable "improve this match" items, and the
    start-data lane listed 20 GOLDTL data symbols (0x6624a0, 0x773d80, …) in
    the server's todo because one metadata file serves the whole unified tree.
    """

    def _funcs(self) -> list:
        from rebrew.catalog import FunctionEntry

        return [
            FunctionEntry(va=0x1000, size=100, name="game_init"),
            FunctionEntry(va=0x1A140, size=40, name="_ftell"),
        ]

    def test_library_va_excluded_from_every_lane(self, tmp_path: Path) -> None:
        existing = {
            0x1A140: {
                "kind": "LIBRARY",
                "module": "SERVER",
                "status": "STUB",
                "filename": "library_msvc.h",
                "size": "40",
            }
        }
        items = collect_all(_make_cfg(tmp_path), self._funcs(), existing, {}, exclude_vas={0x1A140})
        vas = [i.va for i in items]
        assert 0x1000 in vas
        assert 0x1A140 not in vas
        # Unexcluded, the library row is offered (the lane filter knows only
        # module-level externals).
        leaked = collect_all(_make_cfg(tmp_path), self._funcs(), existing, {})
        assert 0x1A140 in [i.va for i in leaked]

    def test_start_data_scoped_to_the_active_module(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field
        from rebrew.todo.collectors import collect_start_data

        cfg = _make_cfg(tmp_path)  # marker TEST
        set_data_field(tmp_path, 0x627000, "name", "g_other_target", "OTHER")
        set_data_field(tmp_path, 0x627000, "section", ".data", "OTHER")
        set_data_field(tmp_path, 0x627000, "status", "UNCHECKED", "OTHER")
        set_data_field(tmp_path, 0x10027000, "name", "g_mine", "TEST")
        set_data_field(tmp_path, 0x10027000, "section", ".data", "TEST")
        set_data_field(tmp_path, 0x10027000, "status", "UNCHECKED", "TEST")
        items = collect_start_data(cfg)
        assert [i.name for i in items] == ["g_mine"]


class TestMissingManagedBindings:
    @pytest.mark.parametrize("source_present", [False, True])
    @pytest.mark.parametrize("status", ["EXACT", "NEAR_MATCHING"])
    def test_missing_binding_is_repair_not_new_work(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source_present: bool, status: str
    ) -> None:
        from rebrew.metadata.functions import record_function_identity, update_statuses_batch
        from rebrew.verify.cache import VerifyCacheEntry

        cfg = _make_cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        if source_present:
            (cfg.reversed_dir / "owner.c").write_text("int neighbor(void) { return 1; }\n")
        record_function_identity(
            tmp_path,
            module="TEST",
            va=0x1000,
            file="src/owner.c",
            kind="FUNCTION",
            name="KnownQuery",
            symbol="_KnownQuery",
            size=56,
        )
        update_statuses_batch(
            tmp_path,
            [
                {
                    "module": "TEST",
                    "va": 0x1000,
                    "new_status": status,
                    "fields": {"blocker": "Existing codegen wall"},
                }
            ],
        )
        store = (tmp_path / "rebrew-functions.toml").read_bytes()
        # A cached match cannot establish a definition that is absent now.
        cached = VerifyCacheEntry(
            source_hash="old",
            filepath="owner.c",
            mtime_ns=0,
            status="EXACT",
            va=0x1000,
            size=56,
            name="KnownQuery",
            message="old match",
            passed=True,
        )
        monkeypatch.setattr(
            "rebrew.todo.collectors.load_verify_entries", lambda cfg: {"0x00001000": cached}
        )
        items = collect_all(cfg, [FunctionEntry(va=0x1000, size=64, name="fcn.00001000")], {}, {})
        item = next(i for i in items if i.va == 0x1000)
        assert item.category == CAT_EXTRACT_ERROR
        assert (item.name, item.filename, item.size, item.blocker) == (
            "_KnownQuery",
            "owner.c",
            56,
            "Existing codegen wall",
        )
        assert "missing" in item.description.lower()
        assert item.command == "rebrew test 0x00001000"
        assert not any(i.category == CAT_START_FUNCTION and i.va == 0x1000 for i in items)
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == store

    def test_target_library_skip_and_unbound_rows_are_ignored(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import (
            record_function_identity,
            set_fields_batch,
            update_statuses_batch,
        )
        from rebrew.todo.collectors import collect_missing_bindings

        cfg = _make_cfg(tmp_path)
        for module, va, kind in [
            ("OTHER", 0x1000, "FUNCTION"),
            ("TEST", 0x2000, "LIBRARY"),
            ("TEST", 0x3000, "FUNCTION"),
        ]:
            record_function_identity(
                tmp_path,
                module=module,
                va=va,
                file="src/missing.c",
                kind=kind,
                name="Missing",
                symbol="_Missing",
                size=32,
            )
        update_statuses_batch(tmp_path, [{"module": "TEST", "va": 0x3000, "new_status": "SKIP"}])
        set_fields_batch(
            tmp_path,
            [
                {"module": "TEST", "va": 0x4000, "fields": {"size": 32}},
            ],
        )
        assert collect_missing_bindings(cfg, {}) == []

    def test_live_binding_and_definition_outside_tree_are_not_missing(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_identity
        from rebrew.todo.collectors import collect_missing_bindings

        cfg = _make_cfg(tmp_path)
        (tmp_path / "outside.c").write_text("int Outside(void) { return 1; }\n")
        for va, file, name in [(0x1000, "src/live.c", "Live"), (0x2000, "outside.c", "Outside")]:
            record_function_identity(
                tmp_path,
                module="TEST",
                va=va,
                file=file,
                kind="FUNCTION",
                name=name,
                symbol="_" + name,
                size=32,
            )
        assert collect_missing_bindings(cfg, {0x1000: {"symbol": "_Live"}}) == []

    def test_one_collect_parses_a_shared_source_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Many managed rows in one file parse that file's signatures once.

        The set is call-local: a second collect reparses, so a later edit is
        visible; kept rows stay the missing definition and missing file.
        """
        import rebrew.c_syntax.parser as c_parser
        from rebrew.metadata.functions import record_function_identity
        from rebrew.todo.collectors import collect_missing_bindings

        cfg = _make_cfg(tmp_path)
        (tmp_path / "shared.c").write_text(
            "int Alpha(void) { return 1; }\n"
            "int Beta(int x) { return x; }\n"
            "int Gamma(void) { return 2; }\n"
            "int Delta(void) { return 3; }\n"
        )
        for va, file, name in [
            (0x1000, "shared.c", "Alpha"),
            (0x2000, "shared.c", "Beta"),
            (0x3000, "shared.c", "Missing"),
            (0x4000, "shared.c", "Gamma"),
            (0x5000, "shared.c", "Other"),
            (0x6000, "absent.c", "Gone"),
        ]:
            record_function_identity(
                tmp_path,
                module="TEST",
                va=va,
                file=file,
                kind="FUNCTION",
                name=name,
                symbol="_" + name,
                size=32,
            )
        calls = 0
        real = c_parser.function_signatures

        def counting(source: str) -> dict[str, str]:
            nonlocal calls
            calls += 1
            return real(source)

        monkeypatch.setattr(c_parser, "function_signatures", counting)
        items = collect_missing_bindings(cfg, {})
        assert calls == 1
        expected = [
            (0x3000, "_Missing", "Managed source definition missing: shared.c", "../shared.c"),
            (0x5000, "_Other", "Managed source definition missing: shared.c", "../shared.c"),
            (0x6000, "_Gone", "Managed source file missing: absent.c", "../absent.c"),
        ]
        assert [(item.va, item.name, item.description, item.filename) for item in items] == expected
        assert [item.category for item in items] == [CAT_EXTRACT_ERROR] * 3
        assert [item.command for item in items] == [
            "rebrew test 0x00003000",
            "rebrew test 0x00005000",
            "rebrew test 0x00006000",
        ]
        again = collect_missing_bindings(cfg, {})
        assert calls == 2
        assert [(item.va, item.name, item.description) for item in again] == [
            (va, name, description) for va, name, description, _filename in expected
        ]


def test_todo_table_prints_names_and_descriptions_literally() -> None:
    """Rich markup in a binary-derived name or a blocker must not restyle or link."""
    from rich.console import Console

    from rebrew.todo import CAT_COMPILE_ERROR, TodoItem
    from rebrew.todo.render import render_todo_list

    item = TodoItem(
        category=CAT_COMPILE_ERROR,
        roi_score=1,
        va=0x1000,
        name="[bold red]evil[/bold red]",
        size=12,
        filename="a.c",
        description="[link=https://example.invalid]click[/link]",
        command="rebrew verify",
    )
    console = Console(record=True, width=240, force_terminal=True)
    render_todo_list([item], [item], 0, out_console=console)
    text = console.export_text()
    assert "[bold red]evil[/bold red]" in text
    assert "[link=https://example.invalid]click[/link]" in text
    assert "\\x1b]8;" not in console.export_text(styles=True)


@pytest.mark.parametrize("other", [None, "Another reason"])
def test_todo_table_has_no_empty_column(other: str | None) -> None:
    """A reason that every row shares stands under the list only."""
    from io import StringIO

    from rich.console import Console

    from rebrew.todo import CAT_COMPILE_ERROR, TodoItem
    from rebrew.todo.render import render_todo_list

    reasons = ["Shared reason", "Shared reason", "Shared reason", *([other] if other else [])]
    items = [
        TodoItem(
            category=CAT_COMPILE_ERROR,
            roi_score=1,
            va=0x1000 + index,
            name=f"_f{index}",
            size=12,
            filename="a.c",
            description=reason,
            command="rebrew verify",
        )
        for index, reason in enumerate(reasons)
    ]
    buffer = StringIO()
    render_todo_list(items, items, 0, out_console=Console(file=buffer, width=160))
    text = buffer.getvalue()
    assert ("What to do" in text) == (other is not None)
    assert "Match" not in text and "Delta" not in text
    assert text.count("Shared reason") == 1
    assert "Rows 1-3: Shared reason" in text


@pytest.mark.parametrize(
    ("percent", "delta", "columns"),
    [(97.25, None, ("Match",)), (None, 4, ("Delta",)), (97.25, 4, ("Match", "Delta"))],
)
def test_todo_table_prints_the_measured_columns(
    percent: float | None, delta: int | None, columns: tuple[str, ...]
) -> None:
    """One measured row is enough for a column; the other rows have a dash in it."""
    from io import StringIO

    from rich.console import Console

    from rebrew.todo import CAT_IMPROVE_MATCH, CAT_START_FUNCTION, TodoItem
    from rebrew.todo.render import render_todo_list

    def item(va: int, category: str, **measured: float | None) -> TodoItem:
        return TodoItem(
            category=category,
            roi_score=1,
            va=va,
            name=f"_f{va:x}",
            size=12,
            filename="a.c",
            description=f"Reason {va:x}",
            command="rebrew verify",
            **measured,
        )

    items = [
        item(0x1000, CAT_IMPROVE_MATCH, match_percent=percent, byte_delta=delta),
        item(0x2000, CAT_START_FUNCTION),
    ]
    buffer = StringIO()
    render_todo_list(items, items, 0, out_console=Console(file=buffer, width=160))
    lines = buffer.getvalue().splitlines()
    header = next(line for line in lines if "Category" in line)
    assert tuple(name for name in ("Match", "Delta") if name in header) == columns
    measured = next(line for line in lines if "_f1000" in line)
    assert ("97.2%" in measured) == (percent is not None)
    assert ("4 B" in measured) == (delta is not None)
    assert next(line for line in lines if "_f2000" in line).split().count("-") == len(columns) + 1
