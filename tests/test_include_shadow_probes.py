"""Tests for capturing and validating earlier include search misses."""

import os
from pathlib import Path
lazy from collections.abc import Sequence

import pytest
from clock_util import wait_for_tick
from python_server import run_python

from rebrew.compiler import cache


class TestIncludeShadowProbes:
    @pytest.mark.parametrize("escaping", [False, True])
    def test_shadow_capture_walks_through_winner_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, escaping: bool
    ) -> None:
        tmp_path = tmp_path.resolve()
        early, late = tmp_path / "early" / "src", tmp_path / "late" / "src"
        early.mkdir(parents=True)
        late.mkdir(parents=True)
        header = (late.parent if escaping else late) / "api.h"
        header.write_text("int value;\n")
        name = "../api.h" if escaping else "api.h"
        walked: list[Path] = []
        walk = cache._walk_include_path_checked

        def counted(
            directory: Path, parts: Sequence[str], *, lexical: list[tuple[str, str]] | None
        ) -> Path | None:
            walked.append(directory)
            return walk(directory, parts, lexical=lexical)

        monkeypatch.setattr(cache, "_walk_include_path_checked", counted)
        shadows: list[tuple[str, str, tuple[str, ...]]] = []
        paths, fallback, _, consistent = cache.scan_include_closure(
            f"#include <{name}>\n", None, (str(early), str(late)), shadow=shadows
        )
        assert paths == (str(header),) and not fallback and consistent
        assert walked == [early, late]
        assert shadows[0] == ("escape" if escaping else "find", name, (str(early),))

    @pytest.mark.skipif(os.name != "posix", reason="Uses symlinks")
    def test_earlier_alias_to_same_header_changes_cached_quote_base(self, tmp_path: Path) -> None:
        tmp_path = tmp_path.resolve()
        early = tmp_path / "early" / "deep" / "nested"
        late = tmp_path / "late" / "deep" / "nested"
        early.mkdir(parents=True)
        late.mkdir(parents=True)
        header = late / "api.h"
        header.write_text('#include "child.h"\n')
        dirs = [str(tmp_path / "early"), str(tmp_path / "late")]
        source = "#include <deep/nested/api.h>\n"
        old_time = 1_000_000_000
        os.utime(early, ns=(old_time, old_time))
        root_stats = [Path(d).stat().st_mtime_ns for d in dirs]
        before = cache.header_dependency_hash(source, None, dirs)

        # The restored mtime leaves ctime as the only sign of the new alias.
        wait_for_tick(early)
        (early / "api.h").symlink_to(header)
        child = early / "child.h"
        child.write_text("int new_child;\n")
        os.utime(early, ns=(old_time, old_time))

        assert early.stat().st_mtime_ns == old_time
        assert [Path(d).stat().st_mtime_ns for d in dirs] == root_stats
        after = cache.header_dependency_hash(source, None, dirs)
        assert after != before
        paths, fallback, _, consistent = cache.scan_include_closure(source, None, tuple(dirs))
        assert paths == tuple(sorted((str(child), str(header))))
        assert not fallback and consistent
        child.write_text("int updated_child;\n")
        assert cache.header_dependency_hash(source, None, dirs) != after


class TestPersistentIncludeClosures:
    def test_surrogateescape_path_skips_memo_persist(self, tmp_path: Path) -> None:
        """A non-UTF-8 closure path must not fail the command on memo write."""
        path = tmp_path / "closures.json"
        with cache.include_closure_cache(path):
            disk = cache._INCLUDE_CLOSURE_DISK.get()
            assert disk is not None
            entries, used = disk
            entry = (("Caf\udce9.h",), False, (), (), ())
            entries["k"] = entry
            used["k"] = entry
        assert not path.exists()

    def test_a_memo_that_cannot_be_locked_costs_only_the_memo(self, tmp_path: Path) -> None:
        (tmp_path / "file").write_text("")
        path = tmp_path / "file" / "closures.json"  # its directory cannot exist
        with cache.include_closure_cache(path):
            disk = cache._INCLUDE_CLOSURE_DISK.get()
            assert disk is not None
            disk[1]["k"] = (("a.h",), False, (), (), ())

    def test_repeated_scopes_decode_the_sidecar_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        import msgspec

        monkeypatch.setattr(cache, "_include_closure_disk_version", lambda: b"test-version")
        cache.clear_include_closure_memo()
        path = tmp_path / "closures.json"
        body = msgspec.json.encode({"k": [["a.h"], False, [], [], []]})
        path.write_bytes(
            b"test-version\n" + hashlib.sha256(body).hexdigest().encode() + b"\n" + body
        )
        decodes: list[bytes] = []
        real_decode = msgspec.json.decode

        def _counting(raw: bytes) -> object:
            decodes.append(raw)
            return real_decode(raw)

        monkeypatch.setattr(msgspec.json, "decode", _counting)
        for _ in range(3):
            with cache.include_closure_cache(path):
                disk = cache._INCLUDE_CLOSURE_DISK.get()
                assert disk is not None
                entries, _used = disk
                assert entries == {"k": [["a.h"], False, [], [], []]}
                entries["k"] = (("a.h",), False, (), (), ())
        assert len(decodes) == 1
        cache.clear_include_closure_memo()

    def test_include_specs_persist_across_scopes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(cache, "_include_closure_disk_version", lambda: b"test-version")
        cache.clear_include_closure_memo()
        path = tmp_path / "closures.json"
        text = '/* c */\n#include "a.h"\n#include <b.h>\nint f(void);\n'
        with cache.include_closure_cache(path):
            first = cache._persisted_include_specs(text)
        assert first == (("quote", "a.h"), ("angle", "b.h"))

        def refuse(_text: str) -> object:
            raise AssertionError("rescanned")

        cache._include_specs_memo.clear()
        with monkeypatch.context() as patched:
            patched.setattr(cache, "_scan_include_specs", refuse)
            with cache.include_closure_cache(path):
                assert cache._persisted_include_specs(text) == first
        with cache.include_closure_cache(path):
            assert cache._persisted_include_specs(text + '#include "c.h"\n')[-1] == ("quote", "c.h")
        cache.clear_include_closure_memo()

    def test_unreadable_memo_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A corrupt memo is named once per run, not silently cold forever."""
        import hashlib
        import logging

        monkeypatch.setattr(cache, "_include_closure_disk_version", lambda: b"test-version")
        path = tmp_path / "closures.json"
        body = b"not json"
        path.write_bytes(
            b"test-version\n" + hashlib.sha256(body).hexdigest().encode() + b"\n" + body
        )
        with (
            caplog.at_level(logging.WARNING, logger="rebrew.compiler.cache"),
            cache.include_closure_cache(path),
        ):
            pass
        assert "ignoring unreadable include-closure cache" in caplog.text

    @pytest.mark.parametrize("change", ["version", "resolver", "truncated", "corrupt", "config"])
    def test_cache_misses_for_foreign_inputs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
    ) -> None:
        from unittest.mock import patch

        early, late = tmp_path / "early", tmp_path / "late"
        early.mkdir()
        late.mkdir()
        (early / "api.h").write_text("int early;\n")
        (late / "api.h").write_text("int late;\n")
        path = tmp_path / "closures.json"
        source = "#include <api.h>\n"
        dirs = [str(early), str(late)]
        with cache.include_closure_cache(path):
            before = cache.header_dependency_hash(source, None, dirs)
        raw = path.read_bytes()

        if change == "version":
            path.write_bytes(b"old-version\n" + raw.split(b"\n", 1)[1])
        elif change == "resolver":
            # A development install keeps its release number when the resolver changes.
            edited = tmp_path / "cache.py"
            edited.write_bytes(Path(cache.__file__).read_bytes() + b"\n# edited\n")
            monkeypatch.setattr(cache, "__file__", str(edited))
        elif change == "truncated":
            path.write_bytes(raw[:-1])
        elif change == "corrupt":
            # Still valid JSON, with a missing winner proof.
            path.write_bytes(raw.replace(b'"winner"', b'"missing"', 1))
        else:
            dirs.reverse()

        monkeypatch.setattr(cache, "_INCLUDE_CLOSURE_MEMO", {})
        monkeypatch.setattr(cache, "_include_closure_memo_chars", 0)
        with (
            patch.object(
                cache, "_scan_include_closure_impl", wraps=cache._scan_include_closure_impl
            ) as scan,
            cache.include_closure_cache(path),
        ):
            after = cache.header_dependency_hash(source, None, dirs)
        # A flat tree searches the same dirs under MSVC rules: one scan, no rescan.
        assert scan.call_count == 1
        assert (after != before) == (change == "config")

    @pytest.mark.skipif(os.name != "posix", reason="Uses symlinks")
    @pytest.mark.parametrize(
        "change",
        [
            "shadow",
            "rename",
            "retarget",
            "dir-retarget",
            "contents",
            "missing",
            "escape",
            "collision",
        ],
    )
    def test_revalidates_in_fresh_process(self, tmp_path: Path, change: str) -> None:
        early = tmp_path / "early" / "deep" / "nested"
        late = tmp_path / "late" / "deep" / "nested"
        early.mkdir(parents=True)
        late.mkdir(parents=True)
        api = late / "api.h"
        api.write_text('#include "old.h"\n#include "unavailable.h"\n')
        (late / "old.h").write_text("int old_value;\n")
        (late / "new.h").write_text("int new_value;\n")
        alternate = tmp_path / "alternate.h"
        alternate.write_text("int alternate;\n")
        alias = late / "alias.h"
        alias.symlink_to(api.name)
        source = "#include <deep/nested/alias.h>\n#include <deep/nested/optional.h>\n"
        if change == "dir-retarget":
            early.rmdir()
            empty = tmp_path / "empty"
            empty.mkdir()
            early.symlink_to(empty, target_is_directory=True)
        if change == "escape":
            source = "#include <../optional.h>\n"
        script = tmp_path / "fingerprint.py"
        script.write_text(
            """import sys
from pathlib import Path
from unittest.mock import patch

from rebrew.compiler import cache

root = Path(sys.argv[1])
source = sys.argv[2]
dirs = [str(root / "early"), str(root / "late")]
with patch.object(
    cache, "_scan_include_closure_impl", wraps=cache._scan_include_closure_impl
) as scan:
    with cache.include_closure_cache(root / "closures.json"):
        print(cache.header_dependency_hash(source, None, dirs))
    print(sum(not call.kwargs.get("msvc_include_parents") for call in scan.call_args_list))
"""
        )

        def run() -> tuple[str, int]:
            digest, scans = run_python(
                [str(script), str(tmp_path), source],
                preload=["unittest.mock", "rebrew.compiler.cache"],
                check=True,
            ).stdout.splitlines()
            return digest, int(scans)

        # Age the tree past the racy-stat window: a fresh search directory
        # keys the closure by a per-call marker, which never persists.
        for p in (tmp_path, *tmp_path.rglob("*")):
            st = p.lstat()
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns - 10 * 10**9), follow_symlinks=False)
        # The script counts plain scans, one per resolve; the MSVC rescan runs
        # only when that search differs, which depends on the change below.
        before, scans = run()
        assert scans == 1
        assert run() == (before, 0)
        directory = {
            "shadow": early,
            "rename": late.parent,
            "dir-retarget": early.parent,
            "missing": early,
            "escape": tmp_path,
            "collision": early,
        }.get(change, late)
        original = directory.stat()
        if change == "shadow":
            (early / "alias.h").symlink_to(api)
            (early / "old.h").write_text("int shadow;\n")
        elif change == "rename":
            late.rename(late.with_name("NESTED"))
            if late.exists():
                pytest.skip("case-sensitive paths required")
        elif change == "retarget":
            alias.unlink()
            alias.symlink_to(alternate)
        elif change == "dir-retarget":
            backing = tmp_path / "backing"
            backing.mkdir()
            (backing / "alias.h").symlink_to(api)
            (backing / "old.h").write_text("int new_parent;\n")
            early.unlink()
            early.symlink_to(backing, target_is_directory=True)
        elif change == "contents":
            header_stat = api.stat()
            api.write_text('#include "new.h"\n#include "unavailable.h"\n')
            os.utime(api, ns=(header_stat.st_atime_ns, header_stat.st_mtime_ns))
        elif change == "missing":
            (early / "optional.h").write_text("int found;\n")
        elif change == "collision":
            (early / "alias.h").symlink_to(alternate)
            (late / "unavailable.h").touch()
            if (late / "UNAVAILABLE.H").exists():
                pytest.skip("case-sensitive paths required")
            (late / "UNAVAILABLE.H").touch()
        else:
            (tmp_path / "optional.h").write_text("int escaped;\n")
        os.utime(directory, ns=(original.st_atime_ns, original.st_mtime_ns))

        from unittest.mock import patch

        with patch.object(
            cache, "_scan_include_closure_impl", wraps=cache._scan_include_closure_impl
        ) as scan:
            after = cache.header_dependency_hash(
                source, None, [str(tmp_path / "early"), str(tmp_path / "late")]
            )
        assert sum(not call.kwargs.get("msvc_include_parents") for call in scan.call_args_list) == 1
        assert after != before
        assert run() == (after, 1)
        assert run() == (after, 0)

    def test_concurrent_persist_keeps_disjoint_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Threads persisting disjoint fresh keys must not drop each other."""
        import hashlib
        import threading

        monkeypatch.setattr(cache, "_include_closure_disk_version", lambda: b"test-version")
        path = tmp_path / "closures.json"
        barrier = threading.Barrier(5, timeout=30)

        def worker(index: int) -> None:
            barrier.wait(timeout=10)
            with cache.include_closure_cache(path):
                disk = cache._INCLUDE_CLOSURE_DISK.get()
                assert disk is not None
                _entries, used = disk
                used[f"key{index}"] = ((f"/header{index}.h",), False, (), (), ())

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=10)
        for thread in threads:
            thread.join(timeout=10)
        assert all(not thread.is_alive() for thread in threads)
        stamp, checksum, body = path.read_bytes().split(b"\n", 2)
        assert stamp == b"test-version"
        assert checksum == hashlib.sha256(body).hexdigest().encode()
        import msgspec

        assert sorted(msgspec.json.decode(body)) == ["key0", "key1", "key2", "key3"]

    def test_shared_disk_scope_survives_concurrent_scans(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One ``include_closure_cache`` shared by worker threads must not race.

        ``ThreadPoolExecutor`` copies the ContextVar as the same ``(entries,
        used)`` dicts; concurrent ``header_dependency_hash`` check-then-stores
        into them. Without the disk lock, free-threaded builds can lose keys
        or raise on resize.
        """
        import threading

        from thread_util import join_all

        monkeypatch.setattr(cache, "_include_closure_disk_version", lambda: b"test-version")
        early = tmp_path / "early"
        late = tmp_path / "late"
        early.mkdir()
        late.mkdir()
        for i in range(8):
            (early / f"h{i}.h").write_text(f"int v{i};\n", encoding="utf-8")
        path = tmp_path / "closures.json"
        dirs = [str(early), str(late)]
        errors: list[BaseException] = []
        digests: dict[int, set[str]] = {i: set() for i in range(8)}
        digests_lock = threading.Lock()

        def worker(index: int) -> None:
            try:
                source = f"#include <h{index}.h>\n"
                for _ in range(16):
                    digest = cache.header_dependency_hash(source, None, dirs)
                    with digests_lock:
                        digests[index].add(digest)
            except BaseException as exc:
                with digests_lock:
                    errors.append(exc)

        with cache.include_closure_cache(path):
            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for thread in threads:
                thread.start()
            join_all(threads)
        assert errors == []
        # Each worker's source must hash stably across concurrent fills.
        assert all(len(seen) == 1 for seen in digests.values())

    def test_process_memo_survives_concurrent_cold_fills(self, tmp_path: Path) -> None:
        """Parallel cold scans must agree after the memo publish path.

        The store path used to call ``_include_closure_valid`` under
        ``_INCLUDE_CLOSURE_LOCK`` (tree stats + ``_DIR_INDEX_LOCK``). Workers
        must still converge on one digest per source with validation outside
        that lock.
        """
        import threading

        from thread_util import join_all

        cache.clear_include_closure_memo()
        early = tmp_path / "early"
        late = tmp_path / "late"
        early.mkdir()
        late.mkdir()
        for i in range(8):
            (early / f"h{i}.h").write_text(f"int v{i};\n", encoding="utf-8")
        dirs = [str(early), str(late)]
        errors: list[BaseException] = []
        digests: dict[int, set[str]] = {i: set() for i in range(8)}
        digests_lock = threading.Lock()

        def worker(index: int) -> None:
            try:
                source = f"#include <h{index}.h>\n"
                for _ in range(24):
                    digest = cache.header_dependency_hash(source, None, dirs)
                    with digests_lock:
                        digests[index].add(digest)
            except BaseException as exc:
                with digests_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        join_all(threads)
        assert errors == []
        assert all(len(seen) == 1 for seen in digests.values())

    def test_shared_walk_caches_survive_copy_context_workers(self, tmp_path: Path) -> None:
        """Workers inheriting one walk-cache ContextVar must not race its maps.

        ``contextvars.copy_context().run`` (coverage report's binding shards)
        shares the same ``_CALL_DIR_CACHE`` / ``_CALL_REALPATH_CACHE`` dicts.
        Concurrent check-then-store into them was unlocked until
        ``_CALL_WALK_CACHE_LOCK``.
        """
        import contextvars
        import threading

        from thread_util import join_all

        cache.clear_include_closure_memo()
        early = tmp_path / "early"
        late = tmp_path / "late"
        early.mkdir()
        late.mkdir()
        for i in range(8):
            (early / f"h{i}.h").write_text(f"int v{i};\n", encoding="utf-8")
        dirs = [str(early), str(late)]
        errors: list[BaseException] = []
        digests: dict[int, set[str]] = {i: set() for i in range(8)}
        digests_lock = threading.Lock()
        dir_token = cache._CALL_DIR_CACHE.set({})
        rp_token = cache._CALL_REALPATH_CACHE.set({})
        try:

            def worker(index: int) -> None:
                try:
                    source = f"#include <h{index}.h>\n"
                    for _ in range(16):
                        digest = cache.header_dependency_hash(source, None, dirs)
                        with digests_lock:
                            digests[index].add(digest)
                except BaseException as exc:
                    with digests_lock:
                        errors.append(exc)

            # One fresh copy_context per worker (same shape as coverage
            # report's ThreadPoolExecutor submit): a single Context cannot
            # be entered from two threads at once, but each copy still
            # holds the same dict objects the parent bound above.
            threads = [
                threading.Thread(target=contextvars.copy_context().run, args=(worker, i))
                for i in range(8)
            ]
            for thread in threads:
                thread.start()
            join_all(threads)
        finally:
            cache._CALL_REALPATH_CACHE.reset(rp_token)
            cache._CALL_DIR_CACHE.reset(dir_token)
        assert errors == []
        assert all(len(seen) == 1 for seen in digests.values())
