"""Tests for rebrew.compiler.cache: CompileCache, key builder, module-level registry."""

import hashlib
import math
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from rebrew.compiler import cache as cache_module
from rebrew.compiler.cache import (
    CACHE_SCHEMA_VERSION,
    DEFAULT_CACHE_BACKEND,
    DEFAULT_CACHE_SIZE_LIMIT_MIB,
    CompileCache,
    close_all_caches,
    compile_cache_key,
    dir_fingerprint_hash,
    get_compile_cache,
    get_project_cache,
    header_dependency_hash,
    include_fingerprint,
    mib_or_zero,
)
from rebrew.config import ProjectConfig
from rebrew.utils import BYTES_PER_MIB


def _compile_cfg(tmp_path: Path) -> Any:
    """Minimal ProjectConfig stand-in shared by the compile_to_obj cache tests."""
    return SimpleNamespace(
        compiler_includes=tmp_path,
        base_cflags="/nologo /c",
        compile_timeout=3,
        msvc_env=dict,
        compiler_command="CL.EXE",
        compiler_libs=tmp_path,
        compiler_runner="",
        root=tmp_path,
        compiler_profile="msvc-6.0",
        posix_style=False,
    )


class TestIncludeScanWork:
    def test_public_comment_mask_preserves_literals_and_splices_lines(self) -> None:
        source = '/* Use #999 */\nconst char *s = "#line";\n#inc\\\nlude "a.h"\n'
        masked = cache_module.mask_preprocessor_comments(source)
        assert "#999" not in masked
        assert 'const char *s = "#line";' in masked
        assert '#include "a.h"' in masked

    def test_mask_keeps_angle_header_literals_across_line_boundaries(self) -> None:
        source = (
            "int before;\n"
            "// note\n"
            "\n"
            "#include <dir/*literal*/api.h>\r\n"
            "/* comment\n"
            " */ #include <dir//other.h>\n"
            "int value = x < y; // note"
        )
        assert cache_module.mask_preprocessor_comments(source) == (
            "int before;\n"
            "       \n"
            "\n"
            "#include <dir/*literal*/api.h>\r\n"
            "          \n"
            "    #include <dir//other.h>\n"
            "int value = x < y;        "
        )
        assert list(cache_module.include_specs(source)) == [
            ("angle", "dir/*literal*/api.h"),
            ("angle", "dir//other.h"),
        ]

    def test_repeated_header_text_is_lexed_once_but_edits_are_seen(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        original = cache_module.mask_preprocessor_comments
        visited = []

        def strip(text: str) -> str:
            visited.append(text)
            return original(text)

        monkeypatch.setattr(cache_module, "mask_preprocessor_comments", strip)
        # Use unique content so this checks work even in a warm test process.
        text = f'/* {tmp_path} */\n#include "first.h"\n'
        for _ in range(3):
            assert list(cache_module.include_specs(text)) == [("quote", "first.h")]
        changed = text.replace("first.h", "second.h")
        assert list(cache_module.include_specs(changed)) == [("quote", "second.h")]
        assert visited == [text, changed]

    def test_large_header_is_not_retained(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        original = cache_module.mask_preprocessor_comments
        visited = []

        def strip(text: str) -> str:
            visited.append(len(text))
            return original(text)

        monkeypatch.setattr(cache_module, "mask_preprocessor_comments", strip)
        text = f"/* {tmp_path} */\n" + " " * (256 * 1024) + '#include "large.h"\n'
        for _ in range(2):
            assert list(cache_module.include_specs(text)) == [("quote", "large.h")]
        assert visited == [len(text), len(text)]

    def test_cache_tracks_msvc_and_non_msvc_nested_lookup(self, tmp_path: Path) -> None:
        source = tmp_path / "src"
        nested = source / "sub"
        sdk = tmp_path / "sdk"
        nested.mkdir(parents=True)
        sdk.mkdir()
        (nested / "top.h").write_text("#include <mid.h>\n")
        (sdk / "mid.h").write_text('#include "target.h"\n')
        first = source / "target.h"
        second = nested / "target.h"
        first.write_text("int posix;\n")
        second.write_text("int msvc;\n")
        content = '#include "sub/top.h"\n'
        before = header_dependency_hash(content, str(source), [str(sdk)])
        first.write_text("int posix_changed;\n")
        after_first = header_dependency_hash(content, str(source), [str(sdk)])
        second.write_text("int msvc_changed;\n")
        after_second = header_dependency_hash(content, str(source), [str(sdk)])
        assert len({before, after_first, after_second}) == 3

    def test_comment_scanning_is_skipped_without_directive_markers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        original = cache_module.mask_preprocessor_comments
        visited = []

        def strip(text: str) -> str:
            visited.append(text)
            return original(text)

        monkeypatch.setattr(cache_module, "mask_preprocessor_comments", strip)
        assert list(cache_module.include_specs("int f; /* comment */\n")) == []
        assert not visited
        text = 'int f;\n/* prefix */ #include "a.h"\nint g;\n#include NAME\n'
        assert list(cache_module.include_specs(text)) == [("quote", "a.h"), ("nonliteral", "")]
        assert visited == [text]

    def test_body_after_the_last_include_is_not_masked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        original = cache_module.mask_preprocessor_comments
        visited: list[str] = []

        def strip(text: str) -> str:
            visited.append(text)
            return original(text)

        monkeypatch.setattr(cache_module, "mask_preprocessor_comments", strip)
        head = '/* #include "hidden.h" */\n#include "a.h"\n'
        text = head + "int f(void) { /* unterminated\n" + "x;\n" * 50
        assert list(cache_module._scan_include_specs(text)) == [("quote", "a.h")]
        assert visited == [head]

    @pytest.mark.parametrize(
        "text",
        [
            '#incl\\\nude "a.h"\nint x;\n',
            '#incl\\\r\nude "a.h"\nint x;\n',
            '??=include "a.h"\nint x;\n',
        ],
    )
    def test_spliced_or_trigraph_directive_is_still_found(self, text: str) -> None:
        assert list(cache_module._scan_include_specs(text)) == [("quote", "a.h")]


class TestCompileCache:
    def test_put_get(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("k1", b"\x55\x8b\xec")
        assert cache.get("k1") == b"\x55\x8b\xec"
        cache.close()

    def test_get_missing(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        assert cache.get("nonexistent") is None
        cache.close()

    def test_overwrite(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("k", b"\x01")
        cache.put("k", b"\x02")
        assert cache.get("k") == b"\x02"
        cache.close()

    def test_clear(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("a", b"\x01")
        cache.put("b", b"\x02")
        assert cache.count == 2
        cache.clear()
        assert cache.count == 0
        assert cache.get("a") is None
        cache.close()

    def test_stats(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("k", b"\x55" * 100)
        info = cache.stats()
        assert info["entries"] == 1
        assert info["volume_bytes"] > 0
        # Binary, not decimal: a 1 MiB footprint reports 1.0, not 0.95.
        # Floored in integers, never rounded up to the next centi-MiB.
        assert info["volume_mib"] == (info["volume_bytes"] * 100 // (1024 * 1024)) / 100
        assert "size_limit_mib" in info
        cache.close()

    def test_stats_reads_volume_once(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cache = CompileCache(tmp_path / "cc")
        calls = []

        def volume(_self: CompileCache) -> int:
            calls.append(1)
            return 1024 * 1024

        monkeypatch.setattr(CompileCache, "volume", property(volume))
        info = cache.stats()
        assert (info["volume_bytes"], info["volume_mib"]) == (1024 * 1024, 1.0)
        assert len(calls) == 1
        cache.close()

    def test_type_safety_returns_none_for_non_bytes(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache._cache.set("bad", "not bytes")
        assert cache.get("bad") is None
        cache.close()

    def test_close_resets_cache_and_degrades(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.close()
        assert cache._cache is None
        assert cache.get("k") is None
        cache.put("k", b"val")
        assert cache.count == 0

    def test_get_compile_cache_reopens_after_close(self, tmp_path: Path) -> None:
        c1 = get_compile_cache(tmp_path)
        c1.put("k", b"v")
        assert get_compile_cache(tmp_path) is c1  # live instance is shared
        c1.close()
        c2 = get_compile_cache(tmp_path)
        assert c2 is not c1
        # Reopened store must see the bytes written before close and accept
        # new ones; a dead handle that only looks non-None would lose both.
        assert c2.get("k") == b"v"
        c2.put("k2", b"w")
        assert c2.get("k2") == b"w"
        c2.close()
        close_all_caches()

    def test_close_waits_for_inflight_lookup(self, tmp_path: Path) -> None:
        """close() must not tear the SQLite handle down under a live get().

        One CompileCache is shared by every GA and sweep worker for the length
        of a run, and the LRU eviction in get_compile_cache closes the oldest
        backend once _CACHES_MAX project roots are open. With one root per
        target (``match batch --all-targets``) that eviction lands inside another
        target's lookup. Without the store lock the worker reads a closed
        connection, and a failed lookup degrades to a miss by design, so the
        hit is silently lost.
        """
        import threading

        cache = CompileCache(tmp_path / "cc")
        cache.put("k", b"\x55\x8b\xec")
        store = cache._cache
        assert store is not None

        in_get = threading.Event()
        release = threading.Event()
        real_get = store.get

        def _blocking_get(key: str, default: object = None) -> object:
            in_get.set()
            assert release.wait(10.0), "test thread never released the lookup"
            return real_get(key, default=default)

        store.get = _blocking_get  # type: ignore[method-assign]
        got: list[bytes | None] = []
        reader = threading.Thread(target=lambda: got.append(cache.get("k")), daemon=True)
        reader.start()
        assert in_get.wait(10.0), "get() never entered the store"

        closed = threading.Event()
        attempting_close = threading.Event()

        def _close() -> None:
            attempting_close.set()
            cache.close()
            closed.set()

        closer = threading.Thread(target=_close, daemon=True)
        closer.start()
        assert attempting_close.wait(10.0), "close() thread never started"
        # close() must block until the in-flight lookup is done. Gating on
        # the closer actually running keeps a starved thread from passing
        # this negative wait having proved nothing about the lock.
        assert not closed.wait(0.2), "close() tore down the store under a live get()"

        release.set()
        reader.join(10.0)
        closer.join(10.0)
        assert not reader.is_alive()
        assert not closer.is_alive()
        # The lookup still saw its entry, and the close still took effect.
        assert got == [b"\x55\x8b\xec"]
        assert closed.is_set()
        assert cache._cache is None


class TestCompileCacheKey:
    def test_source_digest_memo_evicts_by_retained_bytes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The digest memo is bounded by source bytes, not entry count.

        One entry pins a whole source body, so a full-tree run would keep
        every source it ever keyed resident.
        """
        import rebrew.compiler.cache as cc

        monkeypatch.setattr(cc, "_SOURCE_DIGEST_MAX_BYTES", 4096)
        cc.clear_source_digest_memo()
        for i in range(6):
            assert len(cc.source_digest(f"int f{i}(void){{return {i};}}" + "/* x */" * 200)) == 64
        assert cc._SOURCE_DIGEST_BYTES <= 4096
        # The newest source is still memoized (one repeat read is free).
        assert len(cc._source_digest_memo) < 6
        cc.clear_source_digest_memo()
        assert cc._source_digest_memo == {}

    @pytest.mark.parametrize(
        "field", ["source_filename", "source_ext", "cflags", "include_dirs", "toolchain_id"]
    )
    def test_surrogateescaped_inputs_remain_distinct(self, field: str) -> None:
        inputs: dict[str, Any] = {
            "source_content": "int f(void){return 1;}",
            "source_filename": "f.c",
            "cflags": [],
            "include_dirs": [],
            "toolchain_id": "cc",
        }
        keys = []
        for name in ["legacy_\udce9", "legacy_\udcea", "legacy_é", "legacy_�"]:
            inputs[field] = [name] if field in {"cflags", "include_dirs"} else name
            key = compile_cache_key(**inputs)
            assert compile_cache_key(**inputs) == key
            keys.append(key)
        assert len(set(keys)) == len(keys)

    def test_deterministic(self) -> None:
        k1 = compile_cache_key("int f(){return 1;}", "f.c", ["/O2"], ["/inc"], "wine CL")
        k2 = compile_cache_key("int f(){return 1;}", "f.c", ["/O2"], ["/inc"], "wine CL")
        assert k1 == k2

    @pytest.mark.parametrize(
        "changed",
        [
            {
                "source_content": "int f(){return 2;}",
                "source_filename": "f.c",
                "cflags": ["/O2"],
                "include_dirs": ["/inc"],
                "toolchain_id": "wine CL",
            },
            {
                "source_content": "int f(){return 1;}",
                "source_filename": "f.c",
                "cflags": ["/O1"],
                "include_dirs": ["/inc"],
                "toolchain_id": "wine CL",
            },
            {
                "source_content": "int f(){return 1;}",
                "source_filename": "b.c",
                "cflags": ["/O2"],
                "include_dirs": ["/inc"],
                "toolchain_id": "wine CL",
            },
            {
                "source_content": "int f(){return 1;}",
                "source_filename": "f.c",
                "cflags": ["/O2"],
                "include_dirs": ["/inc"],
                "toolchain_id": "wibo CL",
            },
            {
                "source_content": "int f(){return 1;}",
                "source_filename": "f.c",
                "cflags": ["/O2"],
                "include_dirs": ["/inc2"],
                "toolchain_id": "wine CL",
            },
        ],
    )
    def test_different_input_different_key(self, changed) -> None:
        base = {
            "source_content": "int f(){return 1;}",
            "source_filename": "f.c",
            "cflags": ["/O2"],
            "include_dirs": ["/inc"],
            "toolchain_id": "wine CL",
        }
        assert compile_cache_key(**base) != compile_cache_key(**changed)

    def test_legacy_encoded_source_does_not_crash(self) -> None:
        """A cp1252/shift_jis source (decoded with surrogateescape, as
        read_compile_source does) must hash losslessly; the strict utf-8
        encode previously raised UnicodeEncodeError, which compile_and_compare
        mislabeled as COMPILE_ERROR, making legacy-encoded sources
        permanently untestable."""
        src = b"void f(void){int x=\x93;}\n".decode("utf-8", "surrogateescape")
        k1 = compile_cache_key(src, "f.c", ["/O2"], ["/inc"], "wine CL")
        k2 = compile_cache_key(src, "f.c", ["/O2"], ["/inc"], "wine CL")
        assert k1 == k2  # deterministic
        # Round-trip: the same bytes decoded the same way produce the same key
        again = b"void f(void){int x=\x93;}\n".decode("utf-8", "surrogateescape")
        assert compile_cache_key(again, "f.c", ["/O2"], ["/inc"], "wine CL") == k1

    def test_different_source_ext_different_key(self) -> None:
        k1 = compile_cache_key("int f(){return 1;}", "f.c", ["/O2"], ["/inc"], "wine CL", ".c")
        k2 = compile_cache_key("int f(){return 1;}", "f.c", ["/O2"], ["/inc"], "wine CL", ".cpp")
        assert k1 != k2

    def test_different_arg_style_different_key(self) -> None:
        """The invocation dialect rewrites emitted flags without changing
        cflags/toolchain_id; two specs over one image must not share."""
        k_msvc = compile_cache_key(
            "int f(){return 1;}", "f.c", ["/O2"], ["/inc"], "img@sha256:abc", arg_style="msvc"
        )
        k_posix = compile_cache_key(
            "int f(){return 1;}", "f.c", ["/O2"], ["/inc"], "img@sha256:abc", arg_style="posix"
        )
        assert k_msvc != k_posix

    def test_last_wins_flags_keep_order(self) -> None:
        """/O1 /O2 and /O2 /O1 compile differently (the last wins), so order
        within an option group must still separate the keys."""
        k1 = compile_cache_key("src", "f.c", ["/O1", "/O2"], ["/inc"], "wine CL")
        k2 = compile_cache_key("src", "f.c", ["/O2", "/O1"], ["/inc"], "wine CL")
        assert k1 != k2

    @pytest.mark.parametrize(
        ("left", "right"),
        [
            # cl's /O* switches are not mutually exclusive: /Ox /Os keeps /Ox's
            # /Og /Oi /Oy, which /Os alone does not set.
            (["/Ox", "/Os"], ["/Os"]),
            (["/Og", "/Ot"], ["/Ot"]),
            (["/Oy-", "/O2"], ["/O2", "/Oy-"]),
            (["/O1", "/O2", "/O1"], ["/O1"]),
            (["/O2", "/Gd"], ["/Gd", "/O2"]),
            (["/O2", "/O2"], ["/O2"]),
            (["/O2"], [" /O2 "]),
            (["/O2"], ['"/O2"']),
        ],
    )
    def test_flags_are_hashed_as_given(self, left: list[str], right: list[str]) -> None:
        """Reordering, repeating or respelling a flag never shares a key."""
        k1 = compile_cache_key("src", "f.c", left, ["/inc"], "wine CL")
        k2 = compile_cache_key("src", "f.c", right, ["/inc"], "wine CL")
        assert k1 != k2

    def test_repeated_unknown_flag_not_deduped(self) -> None:
        """Unknown tokens are not idempotent: -O2 -O0 -O2 builds at -O2, and
        /D A /D B defines B where /D A B does not."""
        k1 = compile_cache_key("src", "f.c", ["-O2", "-O0", "-O2"], ["/inc"], "gcc")
        k2 = compile_cache_key("src", "f.c", ["-O2", "-O0"], ["/inc"], "gcc")
        assert k1 != k2
        k3 = compile_cache_key("src", "f.c", ["/D", "A", "/D", "B"], ["/inc"], "wine CL")
        k4 = compile_cache_key("src", "f.c", ["/D", "A", "B"], ["/inc"], "wine CL")
        assert k3 != k4

    def test_unknown_flag_order_preserved(self) -> None:
        """A flag outside the synced definitions is an anchor: reordering it
        against a known flag could change compilation, so it must not."""
        k1 = compile_cache_key("src", "f.c", ["/O2", "/custom"], ["/inc"], "wine CL")
        k2 = compile_cache_key("src", "f.c", ["/custom", "/O2"], ["/inc"], "wine CL")
        assert k1 != k2

    def test_include_dir_flag_order_preserved(self) -> None:
        """/I flags set the include search order; never canonicalized."""
        k1 = compile_cache_key("src", "f.c", ["/Iinc1", "/Iinc2"], ["/inc"], "wine CL")
        k2 = compile_cache_key("src", "f.c", ["/Iinc2", "/Iinc1"], ["/inc"], "wine CL")
        assert k1 != k2

    def test_returns_hex_string(self) -> None:
        key = compile_cache_key("src", "f.c", ["/O2"], ["/inc"], "wine CL")
        # Lowercase hex64 (cache filenames / epoch split assume it) and
        # stable: identical inputs must hit the same entry. A constant
        # 64-hex stub passes len+int() while breaking every cache hit.
        assert len(key) == 64
        assert key == key.lower()
        int(key, 16)
        assert compile_cache_key("src", "f.c", ["/O2"], ["/inc"], "wine CL") == key

    def test_schema_version_in_key(self, monkeypatch) -> None:
        k1 = compile_cache_key("src", "f.c", ["/O2"], ["/inc"], "wine CL")
        assert isinstance(k1, str)
        # A schema version change must change the cache key.
        import rebrew.compiler.cache as cc_mod

        monkeypatch.setattr(cc_mod, "CACHE_SCHEMA_VERSION", CACHE_SCHEMA_VERSION + 1)
        k2 = compile_cache_key("src", "f.c", ["/O2"], ["/inc"], "wine CL")
        assert k1 != k2

    def test_schema_22_entries_are_not_read(self, monkeypatch, tmp_path: Path) -> None:
        """Objects from batch compiles that staged header copies (schema 22) miss.

        Those compiles stored differently generated code under the key of the
        unstaged compile, so a 6.161.0 lookup still returned it.
        """
        import rebrew.compiler.cache as cc_mod

        args = ("src", "f.c", ["/O2"], ["/inc"], "wine CL")
        monkeypatch.setattr(cc_mod, "CACHE_SCHEMA_VERSION", 22)
        stale_key = compile_cache_key(*args)
        monkeypatch.undo()
        cache = cc_mod.get_compile_cache(tmp_path)
        try:
            cache.put(stale_key, b"staged-header object")
            assert cache.get(stale_key) == b"staged-header object"
            assert cache.get(compile_cache_key(*args)) is None
        finally:
            cache.close()


class TestIncludeFingerprint:
    @pytest.mark.parametrize("name", ["café.h", "cafe\u0301.h", "legacy_\udce9.h"])
    def test_non_ascii_filename_is_stable(self, tmp_path: Path, name: str) -> None:
        if os.name != "posix" and "\udce9" in name:
            pytest.skip("Byte filenames require a POSIX filesystem")
        header = tmp_path / name
        header.write_bytes(b"#define N 1\n")
        first = include_fingerprint(str(tmp_path))
        include_fingerprint.cache_clear()
        assert len(first) == 64
        assert include_fingerprint(str(tmp_path)) == first
        header.rename(tmp_path / "other.h")
        include_fingerprint.cache_clear()
        assert include_fingerprint(str(tmp_path)) != first

    def test_header_edit_visible_without_cache_clear(self, tmp_path: Path) -> None:
        """Content edits must change the digest mid-process without cache_clear.

        The path list is memoized, but each call re-stats listed headers: a
        size/mtime change on an existing header must invalidate compile keys
        that fall back to whole-directory fingerprints.
        """
        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "library_foo.h"
        header.write_text("#define N 1\n")
        include_fingerprint.cache_clear()
        first = include_fingerprint(str(inc))
        header.write_text("#define N 22222\n")
        assert include_fingerprint(str(inc)) != first

    def test_unchanged_header_reuses_digest_without_rehash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A steady-state repeat call reuses memoized digests, not re-reads.

        The fingerprint memo stands in for the GA/verify fallback frenzy: many
        ``compile_cache_key`` calls per process, each re-hashing every header
        under an include dir. A header whose stat identity and non-racy stamp
        are unchanged must not be re-opened on the next call; an edit must.
        """
        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "library_foo.h"
        header.write_text("#define N 1\n")
        # Backdate out of the racily-clean window so the steady state is
        # stat-stable: a fresh stamp always re-reads (same-stat rewrite).
        old = header.stat().st_mtime_ns - 10_000_000_000
        os.utime(header, ns=(old, old))
        dir_old = inc.stat().st_mtime_ns - 10_000_000_000
        os.utime(inc, ns=(dir_old, dir_old))
        include_fingerprint.cache_clear()
        first = include_fingerprint(str(inc))
        # ``utime`` bumps ctime to now, and the reuse rule (like
        # ``_header_stats``) refuses a racy stamp pair: a just-touched
        # header always re-reads. The steady-state no-reopen assertion
        # therefore keys on the observed stamps, while the memo must hold
        # a validated digest either way for an aged tree to reuse.
        memo = cache_module._INCLUDE_FP_PATHS.get(str(inc))
        assert memo is not None and len(memo[1]) == 1 and memo[1][0][5]
        steady = not (
            cache_module.is_racy_stat(header.stat().st_mtime_ns)
            or cache_module.is_racy_stat(header.stat().st_ctime_ns)
        )
        opened: list[str] = []
        real_open = Path.open

        def counting_open(self: Path, *args: Any, **kwargs: Any) -> Any:
            opened.append(str(self))
            return real_open(self, *args, **kwargs)

        try:
            monkeypatch.setattr(Path, "open", counting_open)
            assert include_fingerprint(str(inc)) == first
        finally:
            monkeypatch.undo()
        if steady:
            assert str(header) not in opened
        header.write_text("#define N 222222222\n")
        assert include_fingerprint(str(inc)) != first

    def test_new_header_visible_without_cache_clear(self, tmp_path: Path) -> None:
        """Creating a header mid-run must change the digest (dir mtime bump)."""
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("x\n")
        include_fingerprint.cache_clear()
        first = include_fingerprint(str(inc))
        (inc / "b.h").write_text("y\n")
        assert include_fingerprint(str(inc)) != first

    def test_new_header_in_subdir_tracked_without_cache_clear(self, tmp_path: Path) -> None:
        """A header created under a subdirectory leaves the root mtime alone.

        It must still join the memoized path list, so later edits to it change
        the digest instead of serving objects compiled against the old header.
        """
        inc = tmp_path / "inc"
        (inc / "sys").mkdir(parents=True)
        (inc / "a.h").write_text("x\n")
        include_fingerprint.cache_clear()
        include_fingerprint(str(inc))
        new = inc / "sys" / "types.h"
        new.write_text("y\n")
        second = include_fingerprint(str(inc))
        new.write_text("yyyy\n")
        assert include_fingerprint(str(inc)) != second

    def test_missing_dir_is_empty(self, tmp_path: Path) -> None:
        assert include_fingerprint(str(tmp_path / "nope")) == ""

    def test_unstatable_header_is_not_a_missing_header(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A header that cannot be stat'd must not hash like one that is absent.

        The path list is memoized while directory mtimes hold.  Skipping the
        failed stat made that digest identical to the tree from before the
        header existed, so the compile cache could reuse that object.
        """
        inc = tmp_path / "inc"
        only = tmp_path / "only"
        inc.mkdir()
        only.mkdir()
        (inc / "a.h").write_text("a\n")
        (inc / "b.h").write_text("b\n")
        (only / "a.h").write_text("a\n")
        include_fingerprint.cache_clear()
        both = include_fingerprint(str(inc))
        missing = include_fingerprint(str(only))
        assert both != missing
        real_stat = os.stat

        def _stat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if Path(path).name == "b.h":
                raise OSError(13, "Permission denied")
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, "stat", _stat)
        unreadable = include_fingerprint(str(inc))
        assert unreadable != both
        assert unreadable != missing

    def test_unreadable_dir_is_not_empty_fingerprint(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """An OSError mid-walk must not collapse to ``""`` (missing-dir).

        That collision dropped header deps from the cache key and could serve
        a stale object after the tree became readable again.
        """
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("x\n")
        include_fingerprint.cache_clear()

        def _boom(*_a: object, **_kw: object) -> list[Path]:
            raise OSError(13, "Permission denied")

        monkeypatch.setattr(Path, "rglob", _boom)
        fp = include_fingerprint(str(inc))
        assert fp != ""
        assert len(fp) == 64  # sha256 hex

    def test_unstattable_dir_is_not_empty_fingerprint(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A dir that exists but cannot be stat'd must not read as missing."""
        inc = tmp_path / "inc"
        inc.mkdir()
        include_fingerprint.cache_clear()

        def _boom(*_a: object, **_kw: object) -> Any:
            raise OSError(13, "Permission denied")

        monkeypatch.setattr(Path, "is_dir", lambda _self: True)
        monkeypatch.setattr(Path, "stat", _boom)
        fp = include_fingerprint(str(inc))
        assert fp != ""
        assert len(fp) == 64  # sha256 hex

    def test_header_edit_changes_key(self, tmp_path: Path) -> None:
        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "library_foo.h"
        header.write_text("#define N 1\n")
        src = "#include <library_foo.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        header.write_text("#define N 22222\n")  # different size => different stat
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    def test_non_header_files_ignored(self, tmp_path: Path) -> None:
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("x")
        include_fingerprint.cache_clear()
        k1 = compile_cache_key("src", "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "unrelated.c").write_text("int main(void){return 0;}")
        include_fingerprint.cache_clear()
        k2 = compile_cache_key("src", "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 == k2

    def test_unstable_walk_is_not_memoized(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A walk that races a directory change must not be published.

        Publishing it would pin a path list under mtimes that no longer
        describe it, and the next lookup would trust the stale list.
        """
        import rebrew.compiler.cache as cc

        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("x\n")
        include_fingerprint.cache_clear()
        monkeypatch.setattr(cc, "_dir_mtimes_match", lambda _mtimes: False)
        assert include_fingerprint(str(inc))
        assert cc._INCLUDE_FP_PATHS == {}

    def test_concurrent_fingerprint_agrees(self, tmp_path: Path) -> None:
        """Parallel fills share the path memo and must not raise or diverge."""
        import threading

        from thread_util import join_all

        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("x\n")
        (inc / "sys").mkdir()
        (inc / "sys" / "types.h").write_text("y\n")
        include_fingerprint.cache_clear()
        errors: list[BaseException] = []
        digests: list[str] = []
        lock = threading.Lock()

        def _worker() -> None:
            try:
                local = [include_fingerprint(str(inc)) for _ in range(16)]
                with lock:
                    digests.extend(local)
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        join_all(threads)
        assert errors == []
        assert digests
        assert all(digest == digests[0] for digest in digests)

    def test_fingerprint_publish_validates_outside_lock(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Directory-identity checks must not run under ``_INCLUDE_FP_LOCK``.

        The publish path used to call ``_dir_mtimes_match`` while holding that
        lock (a stat per walked directory). Workers sharing the path memo must
        still converge with validation outside it.
        """
        import rebrew.compiler.cache as cc

        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("x\n")
        include_fingerprint.cache_clear()
        held_during_match: list[bool] = []
        real_match = cc._dir_mtimes_match

        def _match(mtimes: object) -> bool:
            held_during_match.append(cc._INCLUDE_FP_LOCK.locked())
            return real_match(mtimes)

        monkeypatch.setattr(cc, "_dir_mtimes_match", _match)
        assert include_fingerprint(str(inc))
        assert held_during_match
        assert not any(held_during_match)


class TestIncludePathResolution:
    def test_nested_header_include_can_use_a_trigraph_splice(self, tmp_path: Path) -> None:
        parent = tmp_path / "parent.h"
        parent.write_text('??=incl??/\nude "leaf.h"\n', encoding="utf-8")
        leaf = tmp_path / "leaf.h"
        leaf.write_text("#define VALUE 1\n", encoding="utf-8")

        paths, fallback, _, consistent = cache_module.scan_include_closure(
            "#include <parent.h>\n", None, (str(tmp_path),)
        )

        assert paths == (str(leaf), str(parent))
        assert consistent and not fallback

    def test_only_resolves_roots_needed_for_nested_searches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        parent = tmp_path / "parent.h"
        parent.write_text('#include "leaf.h"\n')
        leaf = tmp_path / "leaf.h"
        leaf.write_text("#define VALUE 1\n")
        resolved_parents = []
        real_resolve = Path.resolve

        def resolve(path: Path, strict: bool = False) -> Path:
            resolved_parents.append(path)
            return real_resolve(path, strict=strict)

        def unused_root(_path: Path) -> Path:
            pytest.fail("ordinary includes do not need the current include-next root")

        monkeypatch.setattr(Path, "resolve", resolve)
        monkeypatch.setattr(cache_module, "resolved_path", unused_root)
        paths, fallback, _, consistent = cache_module.scan_include_closure(
            "#include <parent.h>\n", None, (str(tmp_path),)
        )

        assert paths == (str(leaf), str(parent))
        assert consistent and not fallback
        assert resolved_parents == [tmp_path]

    def test_lexical_paths_expose_fresh_file_type_info(self, tmp_path: Path) -> None:
        header = tmp_path / "api.h"
        header.write_text("int api;\n")
        source = "#include <api.h>\n"
        roots = (str(tmp_path),)
        first: list[tuple[Path, Path]] = []
        cache_module.scan_include_closure(source, None, roots, lexical=first)
        assert not first[0][0].info.is_symlink()

        target = header.rename(tmp_path / "target.h")
        header.symlink_to(target)
        second: list[tuple[Path, Path]] = []
        cache_module.scan_include_closure(source, None, roots, lexical=second)
        assert second[0] == (header, target)
        assert second[0][0].info.is_symlink()

    def test_relative_search_roots_follow_working_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        first, second = tmp_path / "first", tmp_path / "second"
        for directory in (first, second):
            (directory / "Include").mkdir(parents=True)
        header = second / "Include" / "Api.h"
        header.write_text("int api;\n")
        source = "#include <./api.h>\n"
        roots = ("./Include",)
        misses: list[tuple[str, tuple[str, ...]]] = []

        monkeypatch.chdir(first)
        paths, _, _, _ = cache_module.scan_include_closure(source, None, roots, unresolved=misses)
        assert not paths and cache_module.unresolved_still_missing(misses)

        monkeypatch.chdir(second)
        assert not cache_module.unresolved_still_missing(misses)
        paths, fallback, _, consistent = cache_module.scan_include_closure(source, None, roots)
        assert paths == (str(header),) and not fallback and consistent

    @pytest.mark.parametrize("name", ["dir/api.h", "dir/deep/api.h"])
    def test_first_directory_casefold_path_precedes_later_exact(
        self, tmp_path: Path, name: str
    ) -> None:
        from rebrew.compiler.cache import _find_in_dirs

        first, later = tmp_path / "source", tmp_path / "include"
        header = first / name.upper()
        header.parent.mkdir(parents=True)
        header.write_text("#define VALUE 1\n")
        shadow = later / name
        shadow.parent.mkdir(parents=True)
        shadow.write_text("#define VALUE 2\n")
        assert _find_in_dirs(Path(name), [first, later]) == header

    def test_casefold_path_tracks_first_header_edits(self, tmp_path: Path) -> None:
        source_dir, include_dir = tmp_path / "source", tmp_path / "include"
        header = source_dir / "DIR" / "api.h"
        header.parent.mkdir(parents=True)
        header.write_text("#define VALUE 1\n")
        shadow = include_dir / "dir" / "api.h"
        shadow.parent.mkdir(parents=True)
        shadow.write_text("#define VALUE 2\n")
        source = '#include "dir/api.h"\n'
        first = header_dependency_hash(source, str(source_dir), [str(include_dir)])
        header.write_text("#define VALUE 100\n")
        second = header_dependency_hash(source, str(source_dir), [str(include_dir)])
        assert first != second
        shadow.write_text("#define VALUE 20000\n")
        assert header_dependency_hash(source, str(source_dir), [str(include_dir)]) == second

    def test_casefold_collision_is_rejected_even_for_exact_spelling(self, tmp_path: Path) -> None:
        from rebrew.compiler.cache import _find_in_dirs

        for directory in ("DIR", "dir"):
            (tmp_path / directory).mkdir()
            (tmp_path / directory / "api.h").write_text(directory)
        for name in ("dir/api.h", "dir/API.H"):
            with pytest.raises(ValueError, match="ambiguous case-insensitive"):
                _find_in_dirs(Path(name), [tmp_path])

    def test_deep_casefold_and_unicode_normalization(self, tmp_path: Path) -> None:
        from rebrew.compiler.cache import _find_in_dirs

        header = tmp_path / "CAFE\u0301" / "Deep" / "API.H"
        header.parent.mkdir(parents=True)
        header.write_text("#define VALUE 1\n")
        assert _find_in_dirs(Path("caf\u00e9/deep/api.h"), [tmp_path]) == header

    def test_unchanged_directory_is_listed_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Repeated lookups in a directory that has not changed reuse one listing."""
        from rebrew.compiler.cache import _find_in_dirs

        header = tmp_path / "DIR" / "API.H"
        header.parent.mkdir()
        header.write_text("#define VALUE 1\n")
        old = 1_000_000_000
        for directory in (header.parent, tmp_path):
            os.utime(directory, ns=(old, old))
        listed: list[Path] = []
        scandir = os.scandir

        def counting(path: Any) -> Any:
            listed.append(Path(path))
            return scandir(path)

        monkeypatch.setattr(os, "scandir", counting)
        for _ in range(3):
            assert _find_in_dirs(Path("dir/api.h"), [tmp_path]) == header
        assert sorted(listed) == [tmp_path, header.parent]

    def test_header_added_after_a_cached_lookup_is_found(self, tmp_path: Path) -> None:
        """Adding a file changes the directory's mtime, which retires its index."""
        from rebrew.compiler.cache import _find_in_dirs

        (tmp_path / "first.h").write_text("#define FIRST 1\n")
        old = 1_000_000_000
        os.utime(tmp_path, ns=(old, old))
        assert _find_in_dirs(Path("first.h"), [tmp_path]) == tmp_path / "first.h"
        assert _find_in_dirs(Path("second.h"), [tmp_path]) is None
        (tmp_path / "SECOND.H").write_text("#define SECOND 1\n")
        assert _find_in_dirs(Path("second.h"), [tmp_path]) == tmp_path / "SECOND.H"

    @pytest.mark.parametrize("name", ["missing/api.h", "file/api.h", "dir/missing/api.h"])
    def test_missing_path_is_not_a_header(self, tmp_path: Path, name: str) -> None:
        from rebrew.compiler.cache import _find_in_dirs

        (tmp_path / "file").write_text("not a directory")
        (tmp_path / "DIR").mkdir()
        assert _find_in_dirs(Path(name), [tmp_path / "absent", tmp_path]) is None

    def test_unreadable_directory_refuses_later_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.cache import _find_in_dirs

        first, later = tmp_path / "first", tmp_path / "later"
        (first / "DIR").mkdir(parents=True)
        header = later / "DIR" / "API.H"
        header.parent.mkdir(parents=True)
        header.write_text("#define VALUE 1\n")
        scandir = os.scandir

        def _unreadable(path: Any) -> Any:
            if Path(path) == first / "DIR":
                raise PermissionError("unreadable include directory")
            return scandir(path)

        monkeypatch.setattr(os, "scandir", _unreadable)
        with pytest.raises(ValueError, match="cannot inspect an include search path") as exc:
            _find_in_dirs(Path("dir/api.h"), [first, later])
        assert isinstance(exc.value.__cause__, PermissionError)

    def test_unreadable_earlier_root_does_not_select_later_header(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        early, late = tmp_path / "early", tmp_path / "late"
        early.mkdir()
        late.mkdir()
        (early / "api.h").write_text("#define VALUE 1\n")
        (late / "api.h").write_text("#define VALUE 2\n")
        scandir = os.scandir
        is_file = Path.is_file

        def unreadable(path: Any) -> Any:
            if not isinstance(path, int) and Path(path) == early:
                raise PermissionError("unreadable earlier root")
            return scandir(path)

        def cannot_stat(path: Path) -> bool:
            return False if path == early / "api.h" else is_file(path)

        monkeypatch.setattr(os, "scandir", unreadable)
        monkeypatch.setattr(Path, "is_file", cannot_stat)
        with pytest.raises(ValueError, match="cannot inspect an include search path") as exc:
            cache_module.scan_include_closure("#include <api.h>\n", None, (str(early), str(late)))
        assert isinstance(exc.value.__cause__, PermissionError)
        with pytest.raises(ValueError, match="cannot inspect an include search path"):
            cache_module.shadow_unchanged([("find", "api.h", (str(early),))])

    def test_stat_error_is_not_treated_as_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        early, late = tmp_path / "early", tmp_path / "late"
        early.mkdir()
        late.mkdir()
        (late / "api.h").write_text("int later;\n")
        original = os.stat

        def denied(path: Any, *args: Any, **kwargs: Any) -> Any:
            if os.fspath(path) == str(early):
                raise PermissionError("stat denied")
            return original(path, *args, **kwargs)

        # The include walk stats with os.stat on plain strings.
        monkeypatch.setattr(os, "stat", denied)
        with pytest.raises(ValueError, match="cannot inspect an include search path") as exc:
            cache_module.scan_include_closure("#include <api.h>\n", None, (str(early), str(late)))
        assert isinstance(exc.value.__cause__, PermissionError)
        with pytest.raises(ValueError, match="cannot inspect an include search path"):
            cache_module.unresolved_still_missing([("api.h", (str(early),))])

    @pytest.mark.parametrize("name", ["api.h", "nest/api.h"])
    def test_winning_directory_collision_is_rejected_even_with_equal_bytes(
        self, tmp_path: Path, name: str
    ) -> None:
        from rebrew.compiler.cache import scan_include_closure

        header = tmp_path / name
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text("int value;\n")
        content = f"#include <{name}>\n"
        assert scan_include_closure(content, None, (str(tmp_path),))[0] == (str(header),)
        header.with_name(header.name.upper()).write_text("int value;\n")
        with pytest.raises(ValueError, match="ambiguous case-insensitive"):
            scan_include_closure(content, None, (str(tmp_path),))

    def test_nested_directory_case_collision_is_rejected(self, tmp_path: Path) -> None:
        (tmp_path / "nest").mkdir()
        (tmp_path / "NEST").mkdir()
        (tmp_path / "nest" / "api.h").write_text("int value;\n")
        with pytest.raises(ValueError, match="ambiguous case-insensitive"):
            cache_module.scan_include_closure("#include <nest/api.h>\n", None, (str(tmp_path),))

    def test_cached_winner_rechecks_new_case_collision(self, tmp_path: Path) -> None:
        directory = tmp_path / "nested"
        directory.mkdir()
        header = directory / "Api.h"
        header.write_text("int value;\n")
        source = "#include <nested/api.h>\n"
        header_dependency_hash(source, None, [str(tmp_path)])
        (directory / "API.h").write_text("int value;\n")
        with pytest.raises(ValueError, match="ambiguous case-insensitive"):
            header_dependency_hash(source, None, [str(tmp_path)])

    def test_cached_winner_rechecks_new_nested_directory_collision(self, tmp_path: Path) -> None:
        parent = tmp_path / "prefix"
        directory = parent / "nested"
        directory.mkdir(parents=True)
        (directory / "api.h").write_text("int value;\n")
        source = "#include <prefix/nested/api.h>\n"
        header_dependency_hash(source, None, [str(tmp_path)])
        collision = parent / "NESTED"
        collision.mkdir()
        (collision / "api.h").write_text("int value;\n")
        with pytest.raises(ValueError, match="ambiguous case-insensitive"):
            header_dependency_hash(source, None, [str(tmp_path)])

    def test_msvc_backslash_include_tracks_winner_and_earlier_probes(self, tmp_path: Path) -> None:
        early, late = tmp_path / "early", tmp_path / "late"
        early.mkdir()
        (late / "sub").mkdir(parents=True)
        header = late / "sub" / "header.h"
        header.write_text("int value;\n")
        shadows = []
        paths, fallback, _, consistent = cache_module.scan_include_closure(
            "#include <sub\\header.h>\n",
            None,
            (str(early), str(late)),
            shadow=shadows,
            msvc_include_parents=True,
        )
        assert paths == (str(header),) and not fallback and consistent
        assert all(name == "sub/header.h" for _, name, _ in shadows)
        assert cache_module.shadow_unchanged(shadows)
        (early / "sub").mkdir()
        (early / "sub" / "header.h").write_text("int value;\n")
        assert not cache_module.shadow_unchanged(shadows)

    def test_repeated_probes_are_looked_up_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A miss recorded by several includers is rechecked once; the answer is unchanged."""
        lookups: list[str] = []
        real = cache_module._find_in_dirs

        def counted(name: Path, dirs: list[Path], **kwargs: Any) -> Path | None:
            lookups.append(str(name))
            return real(name, dirs, **kwargs)

        monkeypatch.setattr(cache_module, "_find_in_dirs", counted)
        miss = ("gone.h", (str(tmp_path),))
        assert cache_module.unresolved_still_missing([miss, miss, miss])
        assert cache_module.shadow_unchanged([("find", "gone.h", (str(tmp_path),))] * 3)
        assert lookups == ["gone.h", "gone.h"]
        (tmp_path / "gone.h").write_text("int value;\n")
        assert not cache_module.unresolved_still_missing([miss, miss])

    def test_msvc_backslash_missing_probe_rechecks_normalized_path(self, tmp_path: Path) -> None:
        misses = []
        paths, _, _, _ = cache_module.scan_include_closure(
            "#include <sub\\header.h>\n",
            None,
            (str(tmp_path),),
            unresolved=misses,
            msvc_include_parents=True,
        )
        assert not paths and misses[0][0] == "sub/header.h"
        assert cache_module.unresolved_still_missing(misses)
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "header.h").write_text("int value;\n")
        assert not cache_module.unresolved_still_missing(misses)

    @pytest.mark.parametrize(
        "name",
        [
            r"C:\header.h",
            "C:header.h",
            r"\\server\share\header.h",
            r"\root.h",
            r"sub\..\header.h",
            "//server/share/header.h",
        ],
    )
    def test_msvc_unsafe_include_spellings_are_rejected(self, tmp_path: Path, name: str) -> None:
        with pytest.raises(ValueError, match="MSVC include"):
            cache_module.scan_include_closure(
                f"#include <{name}>\n", None, (str(tmp_path),), msvc_include_parents=True
            )

    def test_posix_rooted_include_allowed_for_posix_flags_style(self, tmp_path: Path) -> None:
        hdr = tmp_path / "conf.h"
        hdr.write_text("#define ENABLED 1\n")
        source = f'#include "{hdr}"\nint f(void) {{ return ENABLED; }}\n'

        h1 = header_dependency_hash(source, str(tmp_path), [str(tmp_path)], flags_style="posix")
        assert h1
        k1 = cache_module.compile_cache_key(
            source_content=source,
            source_filename="unit.c",
            cflags=[f"-I{tmp_path}", "-include", str(hdr)],
            include_dirs=[str(tmp_path)],
            toolchain_id="native:gcc@abc",
            source_dir=str(tmp_path),
            flags_style="posix",
        )
        assert len(k1) == 64

        # Editing the rooted header invalidates the POSIX dependency hash.
        hdr.write_text("#define ENABLED 2\n")
        h2 = header_dependency_hash(source, str(tmp_path), [str(tmp_path)], flags_style="posix")
        assert h2 != h1

        # MSVC flags_style still rejects the same rooted include (and is not poisoned by POSIX memo).
        with pytest.raises(ValueError, match="MSVC include"):
            header_dependency_hash(source, str(tmp_path), [str(tmp_path)], flags_style="msvc")

    def test_cache_tracks_msvc_backslash_header(self, tmp_path: Path) -> None:
        (tmp_path / "sub").mkdir()
        header = tmp_path / "sub" / "header.h"
        header.write_text("int value;\n")
        source = "#include <sub\\header.h>\n"
        before = header_dependency_hash(source, None, [str(tmp_path)])
        header.write_text("int changed;\n")
        assert header_dependency_hash(source, None, [str(tmp_path)]) != before

    @pytest.mark.parametrize("name", ["../outside.h", "dir/../../outside.h", "/outside.h"])
    def test_traversal_still_rejected(self, tmp_path: Path, name: str) -> None:
        from rebrew.compiler.cache import _find_in_dirs

        assert _find_in_dirs(Path(name), [tmp_path]) is None


class TestHeaderDependencyHash:
    """Per-source #include-closure fingerprints (paper-driven precision).

    The key tracks each translation unit's *reached* headers instead of a
    whole-directory fingerprint: editing a header invalidates exactly the
    entries that include it, and an edit to an unreached header is a hit.
    """

    def test_digest_ignores_header_stat_metadata(self, tmp_path: Path) -> None:
        """Identical header bytes give the identical digest after touch, copy or relink.

        The digest is stored as ``headers_hash`` in committed type and
        verification metadata, so mtime, inode and change time (which differ on
        every clone and move on a hard-link change) must not feed it.
        """
        from rebrew.compiler.cache import header_dependency_hash

        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "a.h"
        header.write_text("typedef int A;\n")
        src = "#include <a.h>\nint f(void){return 1;}\n"
        first = header_dependency_hash(src, None, [str(inc)])

        stat = header.stat()
        os.utime(header, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
        link = tmp_path / "hardlink.h"
        os.link(header, link)
        link.unlink()
        assert header_dependency_hash(src, None, [str(inc)]) == first

        copy = inc / "a.h.new"
        copy.write_bytes(header.read_bytes())
        os.replace(copy, header)
        assert header.stat().st_ino != stat.st_ino
        assert header_dependency_hash(src, None, [str(inc)]) == first

        header.write_text("typedef long A;\n")
        assert header_dependency_hash(src, None, [str(inc)]) != first

    def test_include_next_tracks_later_header(self, tmp_path: Path) -> None:
        from rebrew.compiler.cache import header_dependency_hash, scan_include_closure

        first, second, third = tmp_path / "first", tmp_path / "second", tmp_path / "third"
        first.mkdir()
        second.mkdir()
        third.mkdir()
        for directory in (first, second, third):
            (directory / "sub").mkdir()
        (first / "sub/x.h").write_text("#include_next <sub/x.h>\n")
        header = second / "sub/x.h"
        header.write_text("one\n")
        source = "#include <sub/x.h>\n"
        dirs = [str(first), str(second), str(third)]
        unresolved: list[tuple[str, tuple[str, ...]]] = []
        paths, fallback, _, consistent = scan_include_closure(
            source, None, tuple(dirs), unresolved=unresolved
        )
        assert set(paths) == {str(first / "sub/x.h"), str(header)}
        assert not fallback and consistent and not unresolved
        before = header_dependency_hash(source, None, dirs)
        header.write_text("changed\n")
        changed = header_dependency_hash(source, None, dirs)
        assert changed != before
        (third / "sub/x.h").write_text("new\n")
        assert header_dependency_hash(source, None, dirs) != changed

    def test_missing_header_does_not_stat_unrelated_directory_entries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CRT headers absent on the host must not stat the whole source tree."""
        from rebrew.compiler.cache import header_dependency_hash

        unrelated = tmp_path / "unrelated.c"
        unrelated.write_text("int f(void) { return 0; }\n")
        real_stat = Path.stat

        def stat(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            assert path != unrelated, "unrelated files are not include candidates"
            return real_stat(path, follow_symlinks=follow_symlinks)

        monkeypatch.setattr(Path, "stat", stat)
        source = "#include <missing_crt.h>\n"
        missing = header_dependency_hash(source, None, [str(tmp_path)])
        header = tmp_path / "MISSING_CRT.H"
        header.write_text("typedef int CRT;\n")
        found = header_dependency_hash(source, None, [str(tmp_path)])
        assert found != missing
        header.write_text("typedef char CRT[32];\n")
        assert header_dependency_hash(source, None, [str(tmp_path)]) != found

    @pytest.mark.skipif(os.name != "posix", reason="Byte filenames require a POSIX filesystem")
    @pytest.mark.parametrize("directive", ['#include "legacy_\udce9.h"', "#include LIB_H"])
    def test_byte_filename_dependency_changes_key(self, tmp_path: Path, directive: str) -> None:
        header = tmp_path / "legacy_\udce9.h"
        header.write_bytes(b"#define N 1\n")
        source = directive + "\nint f(void){return N;}\n"
        first = compile_cache_key(source, "f.c", [], [str(tmp_path)], "cc")
        assert compile_cache_key(source, "f.c", [], [str(tmp_path)], "cc") == first
        header.write_bytes(b"#define N 22222\n")
        include_fingerprint.cache_clear()
        assert compile_cache_key(source, "f.c", [], [str(tmp_path)], "cc") != first

    def test_parent_relative_include_changes_key(self, tmp_path: Path) -> None:
        """`#include "../shared/types.h"` reaches outside the /I dirs.  The
        compiler resolves it, so an edit to it must invalidate the entry."""
        (tmp_path / "shared").mkdir()
        (tmp_path / "shared" / "types.h").write_text("#define N 1\n", encoding="utf-8")
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = '#include "../shared/types.h"\nint f(void){return N;}\n'
        first = header_dependency_hash(source, str(src_dir), [str(src_dir)])
        (tmp_path / "shared" / "types.h").write_text("#define N 22222\n", encoding="utf-8")
        assert header_dependency_hash(source, str(src_dir), [str(src_dir)]) != first

    def test_unresolvable_parent_include_falls_back(self, tmp_path: Path) -> None:
        """A traversal include that resolves nowhere cannot be pinned, so the
        key falls back to the conservative directory fingerprint."""
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = '#include "../nowhere/types.h"\nint f(void){return 1;}\n'
        include_dirs = [str(src_dir)]
        assert header_dependency_hash(source, str(src_dir), include_dirs) == (
            dir_fingerprint_hash(str(src_dir), include_dirs)
        )

    def test_no_includes_is_fixed_digest(self) -> None:
        """A unit with no header deps gets a stable, non-empty digest ("" is
        reserved by the verify cache for legacy entries)."""
        d = header_dependency_hash("int f(void){return 1;}", None, ["/inc"])
        assert len(d) == 64
        int(d, 16)  # hex
        assert header_dependency_hash("int g(void){return 2;}", None, ["/inc"]) == d

    def test_unreadable_reached_header_changes_key(self, tmp_path: Path) -> None:
        """A reached header that cannot be read must still move the key.

        Dropping it made the closure identical to one without that header, so
        the cached .obj was served against a different include set.
        """
        from rebrew.compiler.cache import _header_key_entries

        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "a.h"
        header.write_text("typedef int A;\n")
        good = _header_key_entries((str(header),), None, [str(inc)])
        assert good == [(0, "a.h", hashlib.sha256(b"typedef int A;\n").hexdigest())]

        # sha256_file streams via open(); make the file itself unreadable.
        header.chmod(0)
        try:
            unreadable = _header_key_entries((str(header),), None, [str(inc)])
        finally:
            header.chmod(0o644)
        if unreadable == good:
            pytest.skip("running as root: mode 0 still readable")
        assert unreadable == [(0, "a.h", "unreadable")]
        assert unreadable != good

    def test_header_key_uses_first_matching_anchor(self, tmp_path: Path) -> None:
        from rebrew.compiler.cache import _header_key_entries

        root = tmp_path.resolve()
        source = root / "src"
        include = root / "src-other"
        source.mkdir()
        include.mkdir()
        header = include / "a.h"
        outside = root / "b.h"
        header.write_bytes(b"a")
        outside.write_bytes(b"b")

        assert _header_key_entries(
            (str(header), str(outside)), str(source), [str(include), str(include)]
        ) == [
            (0, "b.h", hashlib.sha256(b"b").hexdigest()),
            (1, "a.h", hashlib.sha256(b"a").hexdigest()),
        ]

    def test_unreached_header_edit_keeps_key(self, tmp_path: Path) -> None:
        """THE precision win: only reached headers shape the key."""
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("typedef int A;\n")
        (inc / "b.h").write_text("typedef int B;\n")
        src = "#include <a.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "b.h").write_text("typedef long B;\n")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 == k2

    def test_shared_header_digest_is_built_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two sources that reach one header build the digest once, until it changes."""
        import rebrew.compiler.cache as compile_cache

        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "a.h"
        header.write_text("typedef int A;\n", encoding="utf-8")
        calls = {"n": 0}
        real = compile_cache._header_key_entries

        def _counting(
            paths: tuple[str, ...],
            source_dir: str | None,
            include_dirs: list[str],
            **kwargs: object,
        ) -> list[tuple[int, str, str]]:
            calls["n"] += 1
            return real(paths, source_dir, include_dirs, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(compile_cache, "_header_key_entries", _counting)
        dirs = [str(inc)]
        src_a = "#include <a.h>\nint fa(void){return 1;}\n"
        src_b = "#include <a.h>\nint fb(void){return 2;}\n"
        first = header_dependency_hash(src_a, None, dirs)
        assert calls["n"] == 1
        assert header_dependency_hash(src_b, None, dirs) == first
        assert calls["n"] == 1

        # A touch moves the memo identity, so the digest is rebuilt, but the
        # bytes are unchanged and so is the digest (it is stored in committed
        # metadata, where stat fields are machine-local).
        stat = header.stat()
        os.utime(header, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
        assert header_dependency_hash(src_a, None, dirs) == first
        assert calls["n"] == 2

        real_b = tmp_path / "b"
        real_b.mkdir()
        (real_b / "a.h").write_text("typedef int B;\n", encoding="utf-8")
        link = tmp_path / "link"
        link.symlink_to(inc, target_is_directory=True)
        linked = header_dependency_hash(src_a, None, [str(link)])
        held = calls["n"]
        assert header_dependency_hash(src_b, None, [str(link)]) == linked
        assert calls["n"] == held
        link.unlink()
        link.symlink_to(real_b, target_is_directory=True)
        assert header_dependency_hash(src_a, None, [str(link)]) != linked
        assert calls["n"] == held + 1

    def test_repeated_search_dir_is_stat_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The source directory is also an include dir. One stat fills both slots."""
        from rebrew.compiler.cache import _search_dir_mtimes

        directory = str(tmp_path)
        other = tmp_path / "inc"
        other.mkdir()
        # Age both past the racily-clean window: a fresh directory mtime
        # is replaced by a per-call marker, never the raw value.
        for aged in (tmp_path, other):
            os.utime(aged, ns=(1_000_000_000, 1_000_000_000))
        missing = str(tmp_path / "nope")
        calls: list[str] = []
        real = os.stat

        def counting(
            path: str | os.PathLike[str], *args: object, **kwargs: object
        ) -> os.stat_result:
            calls.append(os.fspath(path))
            return real(path, *args, **kwargs)  # type: ignore[arg-type]

        def refuse(self: Path, *_args: object, **_kwargs: object) -> os.stat_result:
            raise AssertionError("Path.stat")

        monkeypatch.setattr(os, "stat", counting)
        monkeypatch.setattr(Path, "stat", refuse)
        mtime = real(directory).st_mtime_ns
        assert _search_dir_mtimes(directory, (directory,)) == (mtime, mtime)
        assert calls == [directory]

        calls.clear()
        other_mtime = real(other).st_mtime_ns
        assert _search_dir_mtimes(directory, (str(other),)) == (mtime, other_mtime)
        assert calls == [directory, str(other)]

        calls.clear()
        assert _search_dir_mtimes(missing, (missing,)) == (0, 0)
        assert calls == [missing]

    def test_reached_header_edit_changes_key(self, tmp_path: Path) -> None:
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("typedef int A;\n")
        src = "#include <a.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "a.h").write_text("typedef long A;\n")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    def test_same_size_rename_over_header_changes_key(self, tmp_path: Path) -> None:
        """A header replaced by an equal-length rename-over must invalidate.

        An editor's atomic save, a ``cp -p``, and a coarse-timestamp
        filesystem all swap a header without moving mtime_ns or its size;
        the inode is the only part of the fingerprint that moves.
        """
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("typedef int A;\n")
        src = "#include <a.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        # A true rename-over (what atomic_write_text and an editor's save
        # do): same byte length, restored mtime, new inode.
        st = (inc / "a.h").stat()
        tmp = inc / "a.h.tmp"
        tmp.write_text("typedef long A\n")
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, inc / "a.h")
        assert (inc / "a.h").stat().st_size == st.st_size
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    def test_nested_header_dependency(self, tmp_path: Path) -> None:
        """An edit to a header included transitively must invalidate."""
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("#include <b.h>\n#define A 1\n")
        (inc / "b.h").write_text("#define B 1\n")
        src = "#include <a.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "b.h").write_text("#define B 2\n")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    def test_in_place_header_edit_adding_include_tracks_new_dep(self, tmp_path: Path) -> None:
        """An in-place edit that adds an ``#include`` extends the closure.

        Rewriting ``a.h`` in place leaves the directory mtime unchanged, so
        the resolution memo must still notice the new ``b.h`` dependency;
        otherwise a later ``b.h`` edit keeps the old key (stale ``.obj`` hit).
        """
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("#define A 1\n")
        (inc / "b.h").write_text("#define B 1\n")
        dir_mtime = inc.stat().st_mtime_ns
        src = "#include <a.h>\nint f(void){return 1;}\n"
        compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        with (inc / "a.h").open("w") as f:
            f.write("#include <b.h>\n#define A 1\n")
        os.utime(inc, ns=(dir_mtime, dir_mtime))
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "b.h").write_text("#define B 2 /* longer */\n")
        os.utime(inc, ns=(dir_mtime, dir_mtime))
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    def test_quote_include_from_source_dir(self, tmp_path: Path) -> None:
        """A quote include next to the source is tracked via source_dir."""
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "local.h").write_text("#define L 1\n")
        src = '#include "local.h"\nint f(void){return 1;}\n'
        k1 = compile_cache_key(src, "f.c", ["/O2"], [], "wine CL", source_dir=str(src_dir))

        (src_dir / "local.h").write_text("#define L 2\n")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [], "wine CL", source_dir=str(src_dir))
        assert k1 != k2

    def test_created_header_changes_key_for_reacher(self, tmp_path: Path) -> None:
        """A header created later in a searched dir changes the resolved set.

        Directory mtimes participate in the resolution memo key, so membership
        changes are visible mid-process without an explicit ``cache_clear``.
        """
        inc = tmp_path / "inc"
        inc.mkdir()
        src = "#include <new.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "new.h").write_text("#define N 1\n")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    def test_replaced_subdirectory_changes_fingerprint(self, tmp_path: Path) -> None:
        """A same-mtime directory replacement re-walks instead of reusing paths.

        An atomic ``cp -a`` swap can preserve the subdirectory's mtime while
        changing the headers it contains.  The path memo must key on directory
        identity (change time and inode too), or a header added by the
        replacement stays out of the fingerprint.
        """
        inc = tmp_path / "inc"
        (inc / "sub").mkdir(parents=True)
        (inc / "sub" / "a.h").write_text("#define A 1\n")
        first = include_fingerprint(str(inc))
        root_st = inc.stat()
        sub_st = (inc / "sub").stat()

        (inc / "sub").rename(tmp_path / "old-sub")
        replacement = tmp_path / "replacement"
        replacement.mkdir()
        (replacement / "b.h").write_text("#define B 1\n")
        os.utime(replacement, ns=(sub_st.st_atime_ns, sub_st.st_mtime_ns))
        replacement.rename(inc / "sub")
        os.utime(inc, ns=(root_st.st_atime_ns, root_st.st_mtime_ns))

        assert include_fingerprint(str(inc)) != first

    def test_earlier_shadow_header_changes_key(self, tmp_path: Path) -> None:
        """A header created earlier in the search order shadows the memoized one.

        Creating ``early/sub/a.h`` bumps only ``early/sub``'s mtime, which the
        closure memo's key and reached-header stats do not record.  Without a
        shadow probe the later ``late/sub/a.h`` stayed pinned and editing the
        new, actually-compiled header served the old object.
        """
        early, late = tmp_path / "early", tmp_path / "late"
        (early / "sub").mkdir(parents=True)
        (late / "sub").mkdir(parents=True)
        (late / "sub" / "a.h").write_text("#define A 1\n")
        src = '#include "sub/a.h"\nint f(void){return 1;}\n'
        include_dirs = [str(early), str(late)]
        first = compile_cache_key(src, "f.c", ["/O2"], include_dirs, "cc")

        (early / "sub" / "a.h").write_text("#define A 2\n")
        shadowed = compile_cache_key(src, "f.c", ["/O2"], include_dirs, "cc")
        assert shadowed != first

        (early / "sub" / "a.h").write_text("#define A 333\n")
        assert compile_cache_key(src, "f.c", ["/O2"], include_dirs, "cc") != shadowed

    def test_earlier_shadow_header_for_parent_relative_include(self, tmp_path: Path) -> None:
        """The same shadowing rule holds for a ``..`` include resolved per dir."""
        source_dir = tmp_path / "a" / "b" / "src"
        include_dir = tmp_path / "a" / "lib"
        source_dir.mkdir(parents=True)
        include_dir.mkdir(parents=True)
        (tmp_path / "shared").mkdir()
        (tmp_path / "shared" / "types.h").write_text("#define N 1\n")
        src = '#include "../../shared/types.h"\nint f(void){return N;}\n'
        dirs = [str(include_dir)]
        first = compile_cache_key(src, "f.c", [], dirs, "cc", source_dir=str(source_dir))

        (tmp_path / "a" / "shared").mkdir()
        (tmp_path / "a" / "shared" / "types.h").write_text("#define N 2\n")
        assert compile_cache_key(src, "f.c", [], dirs, "cc", source_dir=str(source_dir)) != first

    def test_unreadable_reached_header_falls_back(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A reached header that cannot be read must not drop its includes.

        Hashing only that header's stat (the closure stops at the failed
        read) stays stable when an included header changes, and the cache
        then serves an object compiled against the old text.
        """
        import rebrew.compiler.cache as cc

        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text('#include "b.h"\n', encoding="utf-8")
        (inc / "b.h").write_text("typedef int B;\n", encoding="utf-8")
        src = '#include "a.h"\nint f(void){return 1;}\n'
        real_read = Path.read_bytes

        def _read(self: Path) -> bytes:
            if self.name == "a.h":
                raise OSError(13, "Permission denied")
            return real_read(self)

        monkeypatch.setattr(Path, "read_bytes", _read)
        cc._INCLUDE_CLOSURE_MEMO.clear()
        include_fingerprint.cache_clear()
        first = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "cc")
        (inc / "b.h").write_text("typedef long B;\n", encoding="utf-8")
        include_fingerprint.cache_clear()
        second = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "cc")
        assert first != second

    def test_missing_include_no_crash(self) -> None:
        """An include that resolves nowhere (CRT headers live inside the
        immutable toolchain image) is left untracked: no crash, stable key."""
        src = "#include <nonexistent.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], ["/nope"], "wine CL")
        k2 = compile_cache_key(src, "f.c", ["/O2"], ["/nope"], "wine CL")
        assert k1 == k2

    def test_case_and_nfd_header_resolution(self, tmp_path: Path) -> None:
        """NFD on disk vs NFC in #include matches under case-insensitive resolution."""
        inc = tmp_path / "inc"
        inc.mkdir()
        # On disk: NFD spelling ("e" + combining acute)
        nfd_name = "caf\u0065\u0301.h"
        (inc / nfd_name).write_text("#define VAL 1\n", encoding="utf-8")

        # In source: NFC spelling ("é")
        src = '#include "caf\u00e9.h"\nint f(void){return VAL;}\n'
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / nfd_name).write_text("#define VAL 2\n", encoding="utf-8")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    def test_nonliteral_include_falls_back_to_dir_fingerprint(self, tmp_path: Path) -> None:
        """#include MACRO cannot be resolved statically; fall back to the
        conservative whole-directory fingerprint (any header edit invalidates)."""
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("typedef int A;\n")
        src = "#include LIB_H\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "a.h").write_text("typedef long A;\n")
        include_fingerprint.cache_clear()
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    @pytest.mark.parametrize("depth", [0, 1, 3])
    def test_nonliteral_include_stops_header_reads(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, depth: int
    ) -> None:
        for i in range(depth):
            next_include = f'#include "level{i + 1}.h"' if i + 1 < depth else "#include LIB_H"
            (tmp_path / f"level{i}.h").write_text(
                next_include + '\n#include "unused.h"\n', encoding="utf-8"
            )
        (tmp_path / "unused.h").write_text("typedef int Unused;\n", encoding="utf-8")
        first_include = '#include "level0.h"' if depth else "#include LIB_H"
        source = first_include + '\n#include "unused.h"\n'
        include_dirs = [str(tmp_path)]
        reads: list[str] = []
        read_bytes = Path.read_bytes

        def counted_read(path: Path) -> bytes:
            reads.append(path.name)
            return read_bytes(path)

        monkeypatch.setattr(Path, "read_bytes", counted_read)
        _, fallback, _, _ = cache_module.scan_include_closure(
            source, str(tmp_path), tuple(include_dirs)
        )
        assert fallback
        assert reads == [f"level{i}.h" for i in range(depth)]

    @pytest.mark.parametrize(
        "source,flags",
        [('#include "x.h"\n', []), ("#include HEADER\n", []), ("int x;\n", ["-include", "x.h"])],
    )
    def test_rewrite_with_restored_timestamp_changes_key(
        self, tmp_path: Path, source: str, flags: list[str]
    ) -> None:
        header = tmp_path / "x.h"
        header.write_text("#define X 1\n")

        def key() -> str:
            return compile_cache_key(
                source, "f.c", flags, [str(tmp_path)], "compiler", source_dir=str(tmp_path)
            )

        before = key()
        stat = header.stat()
        header.write_text("#define X 2\n")
        os.utime(header, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        assert (header.stat().st_ino, header.stat().st_size, header.stat().st_mtime_ns) == (
            stat.st_ino,
            stat.st_size,
            stat.st_mtime_ns,
        )
        assert key() != before

    def test_rewrite_refreshes_transitive_header_closure(self, tmp_path: Path) -> None:
        header = tmp_path / "x.h"
        header.write_text('#include "b.h"\n')
        (tmp_path / "b.h").write_text("b\n")
        changed = tmp_path / "c.h"
        changed.write_text("c\n")
        source = '#include "x.h"\n'
        old = header_dependency_hash(source, str(tmp_path), [])
        stat = header.stat()
        header.write_text('#include "c.h"\n')
        os.utime(header, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        switched = header_dependency_hash(source, str(tmp_path), [])
        assert switched != old
        changed.write_text("changed\n")
        assert header_dependency_hash(source, str(tmp_path), []) != switched

    def test_include_in_block_comment_not_tracked(self, tmp_path: Path) -> None:
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("typedef int A;\n")
        src = "/* #include <a.h> */\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "a.h").write_text("typedef long A;\n")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 == k2

    def test_comment_prefixed_include_tracked(self, tmp_path: Path) -> None:
        """/* c */ #include <a.h> must still be resolved (an under-approximation
        would risk a stale hit)."""
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "a.h").write_text("typedef int A;\n")
        src = "/* c */ #include <a.h>\nint f(void){return 1;}\n"
        k1 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")

        (inc / "a.h").write_text("typedef long A;\n")
        k2 = compile_cache_key(src, "f.c", ["/O2"], [str(inc)], "wine CL")
        assert k1 != k2

    @pytest.mark.parametrize("prefix", ["/FI", "-FI", "-include", "--include=", "-imacros", "-fi="])
    def test_force_include_tracks_extensionless_files(self, tmp_path: Path, prefix: str) -> None:
        """The extension is irrelevant to a compiler's forced include."""
        inc = tmp_path / "inc"
        inc.mkdir()
        (inc / "settings").write_text("typedef int A;\n")
        src = "int f(void){return 1;}\n"
        flags = ["/O2", f"{prefix}{inc}/settings"]
        k1 = compile_cache_key(src, "f.c", flags, [str(inc)], "wine CL")

        assert k1 == compile_cache_key(src, "f.c", flags, [str(inc)], "wine CL")
        (inc / "settings").write_text("typedef long A;\n")
        include_fingerprint.cache_clear()
        k2 = compile_cache_key(src, "f.c", flags, [str(inc)], "wine CL")
        assert k1 != k2

    def test_absolute_force_include_survives_unrelated_ancestor_edit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "settings"
        header.write_text("typedef int A;\n")
        original_watch = cache_module._dir_watch_changed

        def update_ancestor(
            watch: dict[str, tuple[int, int, int, int, int]], *, length: bool
        ) -> bool:
            if str(tmp_path) in watch:
                (tmp_path / "unrelated").touch()
            return original_watch(watch, length=length)

        monkeypatch.setattr(cache_module, "_dir_watch_changed", update_ancestor)
        src = "int f(void){return 1;}\n"
        flags = [f"/FI{header}"]
        first = compile_cache_key(src, "f.c", flags, [str(inc)], "wine CL")
        assert compile_cache_key(src, "f.c", flags, [str(inc)], "wine CL") == first
        assert (tmp_path / "unrelated").is_file()
        header.write_text("typedef long A;\n")
        assert compile_cache_key(src, "f.c", flags, [str(inc)], "wine CL") != first

    def test_forced_header_with_image_only_include_is_stable(self, tmp_path: Path) -> None:
        """<windows.h> lives in the toolchain image, which the key pins by id."""
        (tmp_path / "stdafx.h").write_text("#include <windows.h>\nint g;\n")
        src = "int f(void){return 1;}\n"
        flags = ["/O2", "/FIstdafx.h"]

        def key() -> str:
            return compile_cache_key(src, "f.c", flags, [], "wine CL", source_dir=str(tmp_path))

        k1 = key()
        assert k1 == key()
        (tmp_path / "stdafx.h").write_text("#include <windows.h>\nlong g;\n")
        assert key() != k1

    def test_include_pch_is_not_a_forced_header(self, tmp_path: Path) -> None:
        """clang's -include-pch names a PCH file, not a header called "-pch"."""
        src = "int f(void){return 1;}\n"
        flags = ["-O2", "-include-pch", "pre.pch"]
        k1 = compile_cache_key(src, "f.c", flags, [str(tmp_path)], "clang")
        assert k1 == compile_cache_key(src, "f.c", flags, [str(tmp_path)], "clang")

    @pytest.mark.parametrize(
        ("src", "flags"),
        [
            ('#include "local.h"\n#include LIB_H\nint f(void){return 1;}\n', ["/O2"]),
            # local.h is reached only through the forced header's fallback.
            ("int f(void){return 1;}\n", ["/O2", "/FIforced.h"]),
        ],
    )
    def test_fallback_fingerprints_source_dir(
        self, tmp_path: Path, src: str, flags: list[str]
    ) -> None:
        """Quote includes search the source dir first, so the conservative
        fallback must fingerprint it too, not only the ``/I`` dirs."""
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "local.h").write_text("#define L 1\n")
        (src_dir / "forced.h").write_text("#include LIB_H\n")
        k1 = compile_cache_key(src, "f.c", flags, [], "wine CL", source_dir=str(src_dir))
        assert k1 == compile_cache_key(src, "f.c", flags, [], "wine CL", source_dir=str(src_dir))

        (src_dir / "local.h").write_text("#define L 22\n")
        include_fingerprint.cache_clear()
        k2 = compile_cache_key(src, "f.c", flags, [], "wine CL", source_dir=str(src_dir))
        assert k1 != k2

    @pytest.mark.parametrize("change", ["create", "remove", "edit"])
    def test_header_change_between_scans_is_not_memoized(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
    ) -> None:
        header = tmp_path / "nested" / "api.h"
        header.parent.mkdir()
        if change != "create":
            header.write_text("int before;\n")
        child = tmp_path / "child.h"
        child.write_text("int child;\n")
        # The backslash spelling makes the MSVC search differ, so both scans run.
        source = "#include <nested/api.h>\n#include <msvc\\absent.h>\n"
        roots = (str(tmp_path),)
        real_scan = cache_module._scan_include_closure_impl

        def scan(*args: Any, **kwargs: Any) -> Any:
            if kwargs.get("msvc_include_parents"):
                if change == "create":
                    header.write_text("int new;\n")
                elif change == "remove":
                    header.unlink()
                else:
                    header.write_text("#include <child.h>\n")
            return real_scan(*args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(cache_module, "_scan_include_closure_impl", scan)
            _, fallback = cache_module._resolve_include_paths(source, None, roots)
        assert fallback
        assert not any(key[2] == roots for key in cache_module._INCLUDE_CLOSURE_MEMO)

        expected = {"create": (str(header),), "remove": (), "edit": (str(child), str(header))}
        assert cache_module._resolve_include_paths(source, None, roots) == (expected[change], False)

    @pytest.mark.skipif(
        os.name != "posix", reason="Uses a case-sensitive include tree and symlinks"
    )
    def test_renamed_symlink_parent_changes_nested_search_between_scans(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "include"
        old = root / "nested"
        old.mkdir(parents=True)
        target = tmp_path / "api.h"
        target.write_text('#include "child.h"\n')
        (old / "api.h").symlink_to(target)
        new = root / "NESTED"
        child = new / "child.h"
        # The backslash spelling makes the MSVC search differ, so both scans run.
        source = "#include <nested/api.h>\n#include <msvc\\absent.h>\n"
        roots = (str(root),)
        real_scan = cache_module._scan_include_closure_impl

        def scan(*args: Any, **kwargs: Any) -> Any:
            if kwargs.get("msvc_include_parents"):
                old.rename(new)
                if old.exists():
                    pytest.skip("case-sensitive paths required")
                child.write_text("int child;\n")
            return real_scan(*args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(cache_module, "_scan_include_closure_impl", scan)
            paths, fallback = cache_module._resolve_include_paths(source, None, roots)

        assert fallback
        assert set(paths) == {str(target), str(child)}
        assert not any(key[2] == roots for key in cache_module._INCLUDE_CLOSURE_MEMO)
        assert cache_module._resolve_include_paths(source, None, roots) == (paths, False)

    @pytest.mark.skipif(os.name != "posix", reason="Uses symlinks")
    @pytest.mark.parametrize("change", ["rename", "rename-restored-mtime", "retarget"])
    def test_changed_symlink_parent_invalidates_cached_closure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
    ) -> None:
        root = tmp_path / "include"
        old = root / "deep" / "nested"
        old.parent.mkdir(parents=True)
        backing = tmp_path / "backing"
        backing.mkdir()
        target = tmp_path / "api.h"
        target.write_text('#include "child.h"\n')
        (backing / "api.h").symlink_to(target)
        old.symlink_to(tmp_path if change == "retarget" else backing, target_is_directory=True)
        if change == "rename-restored-mtime":
            os.utime(old.parent, ns=(1_000_000_000, 1_000_000_000))
        parent_stat = old.parent.stat()
        source = "#include <deep/nested/api.h>\n"
        roots = (str(root),)
        assert cache_module._resolve_include_paths(source, None, roots) == ((str(target),), False)

        if change == "retarget":
            old.unlink()
            old.symlink_to(backing, target_is_directory=True)
            child = target.with_name("child.h")
        else:
            new = old.rename(old.with_name("NESTED"))
            if old.exists():
                pytest.skip("case-sensitive paths required")
            child = backing / "child.h"
            if change == "rename-restored-mtime":
                os.utime(new.parent, ns=(parent_stat.st_atime_ns, parent_stat.st_mtime_ns))
        child.write_text("int child;\n")
        reused = cache_module._resolve_include_paths(source, None, roots)
        with monkeypatch.context() as patch:
            patch.setattr(cache_module, "_INCLUDE_CLOSURE_MEMO", {})
            patch.setattr(cache_module, "_include_closure_memo_chars", 0)
            patch.setattr(cache_module, "_DIR_INDEX", {})
            patch.setattr(cache_module, "_dir_index_names", 0)
            fresh = cache_module._resolve_include_paths(source, None, roots)

        assert fresh == ((str(target), str(child)), False)
        assert reused == fresh

    def test_new_escaping_header_invalidates_cached_fallback(self, tmp_path: Path) -> None:
        root = tmp_path / "include"
        root.mkdir()
        source = '#include "../child.h"\n'
        roots = (str(root),)
        assert cache_module._resolve_include_paths(source, None, roots) == ((), True)

        child = tmp_path / "child.h"
        child.write_text("int child;\n")
        assert cache_module._resolve_include_paths(source, None, roots) == ((str(child),), False)

    def test_raced_scan_is_not_memoized(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A scan whose header changed mid-read must not be published.

        Storing the post-edit stat next to the pre-edit closure makes the
        next lookup treat that closure as fresh.
        """
        header = tmp_path / "a.h"
        header.write_text("int a;\n")
        child = tmp_path / "b.h"
        child.write_text("int b;\n")
        source = "#include <a.h>\n"
        roots = (str(tmp_path),)
        real_read = Path.read_bytes
        raced = False

        def read(path: Path) -> bytes:
            nonlocal raced
            raw = real_read(path)
            if path == header and not raced:
                raced = True
                header.write_text("#include <b.h>\n")
            return raw

        with monkeypatch.context() as patch:
            patch.setattr(Path, "read_bytes", read)
            paths, fallback = cache_module._resolve_include_paths(source, None, roots)
        assert raced and fallback
        assert paths == (str(header), str(child))
        assert not any(key[2] == roots for key in cache_module._INCLUDE_CLOSURE_MEMO)
        assert cache_module._resolve_include_paths(source, None, roots) == (paths, False)

    def test_publish_keeps_valid_peer_closure(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A slower scan must not replace a closure whose stats still match."""
        import rebrew.compiler.cache as cc

        inc = tmp_path / "inc"
        inc.mkdir()
        header = inc / "a.h"
        header.write_text("int a;\n")
        src = '#include "a.h"\nint f(void){return a;}\n'
        cc._INCLUDE_CLOSURE_MEMO.clear()
        first_paths, _fallback = cc._resolve_include_paths(src, str(inc), ())
        assert first_paths

        def _stale(*_args: object, **_kwargs: object) -> tuple[object, ...]:
            return (), False, (), True

        monkeypatch.setattr(cc, "_scan_include_closure_impl", _stale)
        # Force the fast path to miss so publish runs, while the peer entry
        # is still valid when re-checked under the lock.
        real_stats = cc._header_stats
        calls = {"n": 0}

        def _miss_once(paths: tuple[str, ...]) -> tuple[tuple[int, int], ...]:
            calls["n"] += 1
            if calls["n"] == 1 and paths == first_paths:
                return tuple((-1, -1) for _ in paths)
            return real_stats(paths)

        monkeypatch.setattr(cc, "_header_stats", _miss_once)
        paths, _fallback = cc._resolve_include_paths(src, str(inc), ())
        assert paths == first_paths
        cached = next(iter(cc._INCLUDE_CLOSURE_MEMO.values()))
        assert cached[0] == first_paths

    def test_resolves_through_the_scanner_whatever_scan_include_closure_is(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One resolve path: a patched ``scan_include_closure`` selects no other scan."""
        header = tmp_path / "api.h"
        header.write_text("int value;\n")

        def _unused_scan(*_args: object, **_kwargs: object) -> tuple[object, ...]:
            raise AssertionError("_resolve_include_paths scanned through scan_include_closure")

        monkeypatch.setattr(cache_module, "scan_include_closure", _unused_scan)
        resolved = cache_module._resolve_include_paths("#include <api.h>\n", None, (str(tmp_path),))
        assert resolved == ((str(header),), False)


class TestGetCompileCache:
    def test_factory_and_eviction_close_run_outside_pool_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.cache as cc

        def _factory(path: Path, cap: int) -> CompileCache:
            assert cc._caches_lock.acquire(blocking=False)
            cc._caches_lock.release()
            cache = CompileCache(path, cap)
            original_close = cache.close

            def _close() -> None:
                assert cc._caches_lock.acquire(blocking=False)
                cc._caches_lock.release()
                original_close()

            monkeypatch.setattr(cache, "close", _close)
            return cache

        close_all_caches()
        monkeypatch.setattr(cc, "_CACHE_BACKENDS", {"plugin": _factory})
        monkeypatch.setattr(cc, "_CACHES_MAX", 1)
        try:
            first = get_compile_cache(tmp_path / "first", "plugin")
            second = get_compile_cache(tmp_path / "second", "plugin")
            assert not first.is_open() and second.is_open()
            assert len(cc._caches) == 1
        finally:
            close_all_caches()

    def test_failed_eviction_close_stays_tracked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A close that fails during eviction stays reachable for shutdown."""
        import rebrew.compiler.cache as cc

        made: list[CompileCache] = []

        def _factory(path: Path, cap: int) -> CompileCache:
            cache = CompileCache(path, cap)
            made.append(cache)
            if len(made) == 1:
                real_close = cache.close
                calls = 0

                def _close() -> None:
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        raise OSError("busy")
                    real_close()

                monkeypatch.setattr(cache, "close", _close)
            return cache

        close_all_caches()
        monkeypatch.setattr(cc, "_CACHE_BACKENDS", {"plugin": _factory})
        monkeypatch.setattr(cc, "_CACHES_MAX", 1)
        try:
            first = get_compile_cache(tmp_path / "first", "plugin")
            second = get_compile_cache(tmp_path / "second", "plugin")
            assert first.is_open() and second.is_open()
            assert first in cc._unclosed_caches
        finally:
            close_all_caches()
        assert not first.is_open() and not second.is_open()
        assert cc._unclosed_caches == []

    @pytest.mark.parametrize("shared", [False, True])
    def test_racing_factories_publish_once_and_close_the_loser(
        self, shared: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading
        from concurrent.futures import ThreadPoolExecutor

        import rebrew.compiler.cache as cc

        ready = threading.Barrier(2)
        candidates: list[CompileCache] = []
        candidates_lock = threading.Lock()

        def _factory(path: Path, cap: int) -> CompileCache:
            with candidates_lock:
                cache = candidates[0] if shared and candidates else CompileCache(path, cap)
                candidates.append(cache)
            ready.wait(timeout=5)
            return cache

        close_all_caches()
        monkeypatch.setattr(cc, "_CACHE_BACKENDS", {"plugin": _factory})
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(get_compile_cache, tmp_path, "plugin") for _ in range(2)]
                results = [future.result(timeout=10) for future in futures]
            assert results[0] is results[1]
            assert len(candidates) == 2 and len(cc._caches) == 1
            unique_candidates = {id(cache): cache for cache in candidates}
            assert sum(cache.is_open() for cache in unique_candidates.values()) == 1
        finally:
            close_all_caches()
        assert all(not cache.is_open() for cache in candidates)

    def test_replaced_factory_gets_a_new_instance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.cache as cc

        monkeypatch.setattr(cc, "_CACHE_BACKENDS", dict(cc._CACHE_BACKENDS))

        def _first(path: Path, cap: int) -> CompileCache:
            return CompileCache(path, cap)

        def _second(path: Path, cap: int) -> CompileCache:
            return CompileCache(path, cap)

        monkeypatch.setattr(cc, "_discover_cache_backends", lambda: {"plugin": _first})
        close_all_caches()
        try:
            cc.refresh_cache_backends()
            old = get_compile_cache(tmp_path, "plugin")
            monkeypatch.setattr(cc, "_discover_cache_backends", lambda: {"plugin": _second})
            cc.refresh_cache_backends()
            new = get_compile_cache(tmp_path, "plugin")
            assert new is not old
            assert get_compile_cache(tmp_path, "plugin") is new
            # Outstanding users keep their committed instance until cleanup.
            assert old.is_open()
            monkeypatch.setattr(cc, "_discover_cache_backends", dict)
            cc.refresh_cache_backends()
            with pytest.raises(ValueError, match="unknown cache backend"):
                get_compile_cache(tmp_path, "plugin")
        finally:
            close_all_caches()
        assert not old.is_open() and not new.is_open()

    def test_close_failure_does_not_strand_other_instances(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.cache as cc

        close_all_caches()
        first = get_compile_cache(tmp_path / "first")
        second = get_compile_cache(tmp_path / "second")
        assert isinstance(second, CompileCache)
        original_close = second.close

        def _close_then_fail() -> None:
            original_close()
            raise RuntimeError("close failed")

        monkeypatch.setattr(second, "close", _close_then_fail)
        with pytest.raises(RuntimeError, match="close failed"):
            close_all_caches()
        assert not first.is_open() and not second.is_open()
        assert cc._caches == {}
        close_all_caches()

    def test_returns_same_instance(self, tmp_path: Path) -> None:
        close_all_caches()
        c1 = get_compile_cache(tmp_path)
        c2 = get_compile_cache(tmp_path)
        assert c1 is c2
        close_all_caches()

    def test_size_limit_is_part_of_the_instance_identity(self, tmp_path: Path) -> None:
        """Two caps in one process must not share one store.

        The cap is fixed when the store opens, so handing a second caller the
        first caller's handle would silently apply the wrong eviction
        threshold.
        """
        close_all_caches()
        c1 = get_compile_cache(tmp_path, size_limit=1 * 1024 * 1024)
        c2 = get_compile_cache(tmp_path, size_limit=2 * 1024 * 1024)
        assert c1 is not c2
        assert c1 is get_compile_cache(tmp_path, size_limit=1 * 1024 * 1024)
        close_all_caches()

    def test_project_cache_uses_configured_backend_and_cap(self, tmp_path: Path) -> None:
        close_all_caches()
        cfg = SimpleNamespace(
            root=tmp_path,
            cache_backend=DEFAULT_CACHE_BACKEND,
            cache_size_limit=3 * 1024 * 1024,
        )
        cache = get_project_cache(cfg)
        assert cache is get_compile_cache(tmp_path, DEFAULT_CACHE_BACKEND, 3 * 1024 * 1024)
        close_all_caches()

    def test_different_roots_different_instances(self, tmp_path: Path) -> None:
        close_all_caches()
        r1 = tmp_path / "proj1"
        r2 = tmp_path / "proj2"
        r1.mkdir()
        r2.mkdir()
        c1 = get_compile_cache(r1)
        c2 = get_compile_cache(r2)
        assert c1 is not c2
        assert c1 is get_compile_cache(r1)
        assert c2 is get_compile_cache(r2)
        # Distinct instances must not share a namespace: a key written via
        # one root is a miss via the other, and vice versa.
        c1.put("k", b"one")
        assert c2.get("k") is None
        c2.put("k", b"two")
        assert c1.get("k") == b"one"
        assert c2.get("k") == b"two"
        close_all_caches()

    def test_cache_dir_location(self, tmp_path: Path) -> None:
        close_all_caches()
        cache = get_compile_cache(tmp_path)
        cache.put("test", b"\x00")
        assert (tmp_path / ".rebrew" / "compile_cache").exists()
        # The dir holds the live store, so a round trip must survive it.
        assert cache.get("test") == b"\x00"
        close_all_caches()

    def test_evicts_oldest_when_over_cap(self, tmp_path: Path, monkeypatch) -> None:
        """Touching many project roots must close the oldest backend, not retain
        every SQLite handle until process exit."""
        import rebrew.compiler.cache as cc

        close_all_caches()
        monkeypatch.setattr(cc, "_CACHES_MAX", 2)
        roots = []
        for i in range(3):
            r = tmp_path / f"proj{i}"
            r.mkdir()
            roots.append(r)
            get_compile_cache(r)
        assert len(cc._caches) == 2
        # Oldest (proj0) evicted; proj1 and proj2 remain.
        assert any(str(roots[0] / ".rebrew" / "compile_cache") in k[1] for k in cc._caches) is False
        assert any(str(roots[1] / ".rebrew" / "compile_cache") in k[1] for k in cc._caches) is True
        assert any(str(roots[2] / ".rebrew" / "compile_cache") in k[1] for k in cc._caches) is True
        close_all_caches()


class TestCompileToObjCacheIntegration:
    def test_unshare_cache_receipt(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.verify.hash import current_compiler_image

        cfg = _compile_cfg(tmp_path)
        cfg.execution_backend = "unshare"
        image = "sha256:" + "ab" * 32
        monkeypatch.setattr("rebrew.compiler.compile.unshare_image_id", lambda _: image)
        monkeypatch.setattr("rebrew.compiler.toolchain.unshare_image_id", lambda _: image)
        source = tmp_path / "f.c"
        source.write_text("int f(void){return 1;}")

        def compile_once(*args: Any, **kwargs: Any) -> Any:
            (kwargs["workdir"] / "f.obj").write_bytes(b"obj")
            return SimpleNamespace(returncode=0, stdout="", stderr="", image_id=image)

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", compile_once)
        cache = CompileCache(tmp_path / "cache")
        try:
            for name in ("cold", "warm"):
                workdir = tmp_path / name
                workdir.mkdir()
                receipts: list[str] = []
                obj, err = compile_to_obj(
                    cfg, source, ["/O2"], workdir, cache=cache, image_receipts=receipts
                )
                assert obj, err
                assert receipts == [current_compiler_image(cfg, cfg.compiler_profile)] == [image]
                monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", pytest.fail)
            image = "sha256:" + "cd" * 32
            assert current_compiler_image(cfg, cfg.compiler_profile) != receipts[0]
        finally:
            cache.close()

    def test_cache_hit_skips_subprocess(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj

        subprocess_called = {"count": 0}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            subprocess_called["count"] += 1
            (workdir / "f.obj").write_bytes(b"\x00COFF_OBJ")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr(
            "rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32
        )

        cfg: Any = _compile_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")

        cache = CompileCache(tmp_path / "test_cache")

        workdir1 = tmp_path / "w1"
        workdir1.mkdir()
        obj1, err1 = compile_to_obj(
            cast("ProjectConfig", cfg),
            source,
            ["/O2"],
            workdir1,
            cache=cache,
        )
        assert err1 == ""
        assert obj1 is not None
        assert subprocess_called["count"] == 1

        workdir2 = tmp_path / "w2"
        workdir2.mkdir()
        obj2, err2 = compile_to_obj(
            cast("ProjectConfig", cfg),
            source,
            ["/O2"],
            workdir2,
            cache=cache,
        )
        assert err2 == ""
        assert obj2 is not None
        assert subprocess_called["count"] == 1  # no second subprocess call
        assert Path(obj2).read_bytes() == b"\x00COFF_OBJ"

        # The workdir source copy is only needed for the compiler subprocess.
        assert (workdir1 / "f.c").exists()  # miss path copied the source
        assert not (workdir2 / "f.c").exists()  # hit path must not copy

        cache.close()

    def test_use_cache_false_bypasses(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj

        call_count = {"n": 0}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            call_count["n"] += 1
            (workdir / "f.obj").write_bytes(b"\x00OBJ")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr(
            "rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32
        )

        cfg: Any = _compile_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")

        for i in range(2):
            wd = tmp_path / f"w{i}"
            wd.mkdir()
            obj, err = compile_to_obj(
                cast("ProjectConfig", cfg),
                source,
                ["/O2"],
                wd,
                use_cache=False,
            )
            # Observable result, not just the mock count: a bypass that
            # recompiled but returned a wrong path/bytes would pass count==2.
            assert err == ""
            assert obj is not None and Path(obj).read_bytes() == b"\x00OBJ"
        assert call_count["n"] == 2

    def test_different_flags_cache_miss(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj

        call_count = {"n": 0}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            call_count["n"] += 1
            (workdir / "f.obj").write_bytes(b"\x00OBJ")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr(
            "rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32
        )

        cfg: Any = _compile_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")

        cache = CompileCache(tmp_path / "test_cache")

        for i, flags in enumerate([["/O2"], ["/O1"]]):
            wd = tmp_path / f"w{i}"
            wd.mkdir()
            obj, err = compile_to_obj(
                cast("ProjectConfig", cfg),
                source,
                flags,
                wd,
                cache=cache,
            )
            assert err == ""
            assert obj is not None and Path(obj).read_bytes() == b"\x00OBJ"
        assert call_count["n"] == 2  # different flags = two compiles

        cache.close()

    def test_unreadable_source_returns_error_tuple(self, tmp_path: Path) -> None:
        """An unreadable source is a compile failure, not an exception.

        compile_to_obj documents `(obj_path, error_msg)` with obj_path None on
        failure, and every other failure on the path returns that tuple. The
        source read sat outside any try, so a missing or unreadable file
        raised OSError out of the ~14 direct callers instead."""
        from rebrew.compiler.compile import compile_to_obj

        cfg: Any = _compile_cfg(tmp_path)
        workdir = tmp_path / "w"
        workdir.mkdir()
        obj, err = compile_to_obj(
            cast("ProjectConfig", cfg),
            tmp_path / "does_not_exist.c",
            ["/O2"],
            workdir,
            cache=CompileCache(tmp_path / "test_cache"),
        )
        assert obj is None
        assert "Failed to read source" in err

    def test_failed_compile_not_cached(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj

        call_count = {"n": 0}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            call_count["n"] += 1
            return SimpleNamespace(returncode=1, stdout="error", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr(
            "rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32
        )

        cfg: Any = _compile_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")

        cache = CompileCache(tmp_path / "test_cache")

        for i in range(2):
            wd = tmp_path / f"w{i}"
            wd.mkdir()
            obj, err = compile_to_obj(
                cast("ProjectConfig", cfg),
                source,
                ["/O2"],
                wd,
                cache=cache,
            )
            assert obj is None
        assert call_count["n"] == 2  # failures not cached, so both hit subprocess

        cache.close()


class TestHitMissCounters:
    def test_miss_increments_misses(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.get("nonexistent")
        assert cache.hits == 0
        assert cache.misses == 1
        cache.close()

    def test_hit_increments_hits(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("k", b"\x55\x8b\xec")
        result = cache.get("k")
        assert result == b"\x55\x8b\xec"
        assert cache.hits == 1
        assert cache.misses == 0
        cache.close()

    def test_mixed_hits_and_misses(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("a", b"\x01")
        cache.put("b", b"\x02")
        cache.get("a")  # hit
        cache.get("b")  # hit
        cache.get("c")  # miss
        cache.get("d")  # miss
        cache.get("e")  # miss
        assert cache.hits == 2
        assert cache.misses == 3
        cache.close()

    def test_stats_includes_session_data(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("k", b"\x00" * 50)
        cache.get("k")  # hit
        cache.get("missing")  # miss
        info = cache.stats()
        assert info["session_hits"] == 1
        assert info["session_misses"] == 1
        assert info["session_hit_rate_pct"] == 50.0
        cache.close()

    def test_stats_hit_rate_zero_when_no_lookups(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        info = cache.stats()
        assert info["session_hits"] == 0
        assert info["session_misses"] == 0
        assert info["session_hit_rate_pct"] == 0.0
        cache.close()

    def test_stats_hit_rate_100_percent(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        cache.put("x", b"\xff")
        cache.get("x")
        info = cache.stats()
        assert info["session_hit_rate_pct"] == 100.0
        cache.close()

    def test_stats_concurrent_atomic_counters(self, tmp_path: Path) -> None:
        """Concurrent lookups and stats() reads must never observe torn counters."""
        import threading

        from thread_util import join_all

        cache = CompileCache(tmp_path / "cc")
        cache.put("hit", b"\x01")
        stop = threading.Event()

        def _worker() -> None:
            while not stop.is_set():
                cache.get("hit")
                cache.get("miss")

        threads = [threading.Thread(target=_worker, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()
        try:
            for _ in range(50):
                info = cache.stats()
                hits = info["session_hits"]
                misses = info["session_misses"]
                total = hits + misses
                expected_rate = (1000 * hits // total) / 10 if total > 0 else 0.0
                assert info["session_hit_rate_pct"] == expected_rate
                assert info["session_hit_rate_pct"] <= 100.0
        finally:
            stop.set()
            join_all(threads)
            cache.close()


class TestCacheDegradation:
    """A corrupt or contended store must degrade to miss/skip, never raise.

    The cache is an accelerator for the GA hot loop and verify batch: an
    unhandled diskcache/sqlite error there kills hours-long runs with an
    obscure traceback.
    """

    @pytest.fixture(autouse=True)
    def _reset_degraded_flag(self, monkeypatch) -> None:
        """Each test sees its own warn-once budget (the flag is module-global)."""
        import rebrew.compiler.cache as cc_mod

        monkeypatch.setattr(cc_mod, "_degraded_logged", {})

    def test_corrupt_store_disables_cache(self, tmp_path: Path) -> None:
        cache_dir = tmp_path / "cc"
        cache_dir.mkdir()
        # A non-SQLite file where diskcache expects its DB header.
        (cache_dir / "cache.db").write_bytes(b"this is not sqlite\x00\x01\x02")
        # Custom cap: a disabled store must still report the configured
        # budget, not 0 MiB (which reads as "no budget" rather than
        # "store dead"; entries/volume/session still decide nothing).
        cap = 42 * BYTES_PER_MIB
        cache = CompileCache(cache_dir, size_limit=cap)  # must not raise
        assert cache._cache is None
        assert not cache.is_open()
        assert cache.get("k") is None  # miss, not raise
        assert cache.misses == 1
        cache.put("k", b"\x01")  # skip, not raise
        assert cache.count == 0
        assert cache.volume == 0
        cache.clear()  # no-op, not raise
        stats = cache.stats()
        assert stats["entries"] == 0
        assert stats["volume_mib"] == 0.0
        assert stats["size_limit_mib"] == mib_or_zero(cap)
        assert stats["size_limit_mib"] != 0.0
        # Session misses against a dead store are not disk-cache work:
        # callers that surface them (``rebrew cache stats``) must say so.
        assert stats["session_misses"] == 1
        assert stats["session_hits"] == 0
        cache.close()  # no-op, not raise

    def test_closed_store_stats_keep_configured_size_limit(self, tmp_path: Path) -> None:
        """After ``close()``, ``stats`` must not report a 0 MiB budget.

        A store that opened then closed nulls the live handle; reading
        ``size_limit`` only from that handle reported 0 MiB and read as
        "no budget" while entries/volume were also zero — the same
        misleading empty-and-healthy shape as a never-opened corrupt
        store. Keep the constructor cap.
        """
        cap = 17 * BYTES_PER_MIB
        cache = CompileCache(tmp_path / "cc", size_limit=cap)
        assert cache.is_open()
        assert cache.stats()["size_limit_mib"] == mib_or_zero(cap)
        cache.close()
        assert not cache.is_open()
        stats = cache.stats()
        assert stats["entries"] == 0
        assert stats["size_limit_mib"] == mib_or_zero(cap)
        assert stats["size_limit_mib"] == float(17)
        # Default-cap path: same preservation when the caller omitted size_limit.
        defaulted = CompileCache(tmp_path / "cc-default")
        defaulted.close()
        assert defaulted.stats()["size_limit_mib"] == float(DEFAULT_CACHE_SIZE_LIMIT_MIB)

    def test_corrupt_entry_degrades_to_miss(self, tmp_path: Path) -> None:
        """An entry whose stored value fails validation is a plain miss."""
        cache = CompileCache(tmp_path / "cc")
        cache._cache.set("bad", math.pi)  # non-bytes payload → type-guarded miss
        assert cache.get("bad") is None
        cache.close()

    def test_get_failure_counts_as_miss(self, tmp_path: Path, monkeypatch) -> None:
        cache = CompileCache(tmp_path / "cc")
        calls = {"n": 0}

        def _boom(*a: object, **kw: object) -> bytes:
            calls["n"] += 1
            raise sqlite3.DatabaseError("database disk image is malformed")

        monkeypatch.setattr(cache._cache, "get", _boom)
        assert cache.get("k") is None
        assert calls["n"] == 1
        assert cache.misses == 1 and cache.hits == 0
        cache.close()

    def test_put_failure_is_swallowed_with_warning(
        self, tmp_path: Path, monkeypatch, caplog
    ) -> None:
        import logging

        cache = CompileCache(tmp_path / "cc")

        def _full(key: object, value: object) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(cache._cache, "set", _full)
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.cache"):
            cache.put("k", b"\x01")  # must not raise
        assert any("Compile cache store failed" in r.message for r in caplog.records)
        cache.close()

    def test_repeat_failure_of_one_op_warns_once(self, tmp_path: Path, monkeypatch, caplog) -> None:
        """Repeat suppression is per operation, so a GA batch does not flood."""
        import logging

        cache = CompileCache(tmp_path / "cc")

        def _boom(*a: object, **kw: object) -> bytes:
            raise sqlite3.DatabaseError("database disk image is malformed")

        monkeypatch.setattr(cache._cache, "get", _boom)
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.cache"):
            cache.get("a")
            cache.get("b")
        assert sum("Compile cache lookup failed" in r.message for r in caplog.records) == 1
        cache.close()

    def test_a_new_failure_op_is_reported_after_the_first(
        self, tmp_path: Path, monkeypatch, caplog
    ) -> None:
        """A failure mode the process has not reported yet still gets a line."""
        import logging

        cache = CompileCache(tmp_path / "cc")

        def _boom_get(*a: object, **kw: object) -> bytes:
            raise sqlite3.DatabaseError("database disk image is malformed")

        def _boom_set(*a: object, **kw: object) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(cache._cache, "get", _boom_get)
        monkeypatch.setattr(cache._cache, "set", _boom_set)
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.cache"):
            cache.get("k")
            cache.put("k", b"\x01")
        assert any("Compile cache lookup failed" in r.message for r in caplog.records)
        assert any("Compile cache store failed" in r.message for r in caplog.records)
        cache.close()


class TestNoPickleDisk:
    """GHSA-w8v5-vhqr-4h9v: planted pickle entries must not execute on read."""

    def test_poisoned_pickle_entry_is_a_miss(self, tmp_path: Path) -> None:
        import diskcache

        cache_dir = tmp_path / "cc"

        # Plant a MODE_PICKLE row the way an attacker with write access to
        # the cache dir would: through upstream's default Disk directly,
        # bypassing CompileCache/NoPickleDisk store(). Naming the class
        # explicitly keeps the plant (and the vulnerable path it exercises)
        # visible to an audit for bare default-Disk stores instead of
        # hiding it behind Cache's default argument.
        class _Boom:
            def __reduce__(self) -> tuple[object, ...]:
                return (exec, ("raise RuntimeError('pwned')",))

        with diskcache.Cache(str(cache_dir), disk=diskcache.Disk) as raw:
            raw.set("evil", _Boom())

        cache = CompileCache(cache_dir)
        # Must not raise RuntimeError('pwned'); NoPickleDisk refuses MODE_PICKLE.
        assert cache.get("evil") is None
        assert cache.misses == 1
        # Honest bytes entries still work in the same store.
        cache.put("ok", b"\x90\x90")
        assert cache.get("ok") == b"\x90\x90"
        cache.close()

    def test_rejects_object_values_on_write(self, tmp_path: Path) -> None:
        cache = CompileCache(tmp_path / "cc")
        assert cache.is_open()
        # The public write path must refuse the object (NoPickleDisk raises,
        # put() degrades it to a warning) and store nothing: a later read is
        # a miss, not the planted dict. Poking the private store directly
        # would skip put()'s degradation and break on any internal rename.
        cache.put("x", {"not": "bytes"})  # type: ignore[arg-type]
        assert cache.get("x") is None
        assert cache.count == 0
        assert cache.misses == 1
        # The refusal must not poison the cache for honest bytes.
        cache.put("ok", b"\x90\x90")
        assert cache.get("ok") == b"\x90\x90"
        cache.close()

    def test_put_refuses_nonprimitive_keys(self, tmp_path: Path) -> None:
        # Disk.put would pickle-dump a dict key into a raw=False row whose
        # read-back needs pickle.load; NoPickleDisk.put must refuse it, so
        # the store never holds a pickled key (defense in depth beside get()).
        from rebrew.compiler.cache import NoPickleDisk

        disk = NoPickleDisk(str(tmp_path))
        with pytest.raises(TypeError, match="non-primitive keys"):
            disk.put({"not": "primitive"})
        with pytest.raises(TypeError, match="non-primitive keys"):
            disk.put(True)  # bool: type() is not int, upstream would pickle it
        assert disk.put("k") == ("k", True)
        assert disk.put(7) == (7, True)
        assert disk.put(b"k")[1] is True


class TestAtexitClose:
    def test_hook_armed_once_and_closes_caches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The atexit close arms with the first opened cache (not at import),
        at most once, and disposing empties the registry idempotently."""
        import rebrew.compiler.cache as cc

        registered: list[tuple] = []
        monkeypatch.setattr(cc.atexit, "register", lambda fn, *a: registered.append((fn, a)))
        monkeypatch.setattr(cc, "_CACHES_ATEXIT_REGISTERED", False)
        monkeypatch.setattr(cc, "_caches", {})
        get_compile_cache(tmp_path / "a")
        get_compile_cache(tmp_path / "b")
        assert len(registered) == 1, "one atexit hook for every cache"
        fn, args = registered[0]
        assert fn is cc.close_all_caches
        fn(*args)
        assert cc._caches == {}
        fn(*args)  # inverse is idempotent


class TestSourceDateEpochCacheIdentity:
    def test_epoch_separates_objects_and_verdicts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.hash import compiler_config_hash

        cfg = ProjectConfig(root=tmp_path)
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        keys = []
        for epoch in (None, "1071482016", "1771046057"):
            if epoch is not None:
                monkeypatch.setenv("SOURCE_DATE_EPOCH", epoch)
            keys.append(
                (
                    compile_cache_key("char date[] = __DATE__;", "date.c", [], [], "clock-test"),
                    compiler_config_hash(cfg),
                )
            )
        assert len({key[0] for key in keys}) == 3
        assert len({key[1] for key in keys}) == 3

    def test_time_varying_source_without_epoch_never_keys_stably(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # __DATE__ expands from the build clock/zone: with no pinned epoch
        # the bytes differ by day and host, so no stable key may serve them.
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        first = compile_cache_key("char date[] = __DATE__;", "date.c", [], [], "clock-test")
        second = compile_cache_key("char date[] = __DATE__;", "date.c", [], [], "clock-test")
        assert first != second
        plain_first = compile_cache_key("int x;", "x.c", [], [], "clock-test")
        plain_second = compile_cache_key("int x;", "x.c", [], [], "clock-test")
        assert plain_first == plain_second

    def test_time_varying_header_without_epoch_never_keys_stably(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A macro defined in a reached header expands per-compile exactly
        # like one in the source, so the salt must cover the closure too.
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        (tmp_path / "stamp.h").write_text("#define STAMP __DATE__\n", encoding="utf-8")
        source = '#include "stamp.h"\nconst char *s = STAMP;\n'
        first = compile_cache_key(
            source, "x.c", [], [str(tmp_path)], "clock-test", source_dir=str(tmp_path)
        )
        second = compile_cache_key(
            source, "x.c", [], [str(tmp_path)], "clock-test", source_dir=str(tmp_path)
        )
        assert first != second

    def test_time_varying_forced_header_without_epoch_never_keys_stably(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        (tmp_path / "forced.h").write_text("#define FSTAMP __TIME__\n", encoding="utf-8")
        cflags = [f"-include={tmp_path / 'forced.h'}"]
        first = compile_cache_key(
            "int x;", "x.c", cflags, [str(tmp_path)], "clock-test", source_dir=str(tmp_path)
        )
        second = compile_cache_key(
            "int x;", "x.c", cflags, [str(tmp_path)], "clock-test", source_dir=str(tmp_path)
        )
        assert first != second

    def test_time_varying_header_with_epoch_keys_stably(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # With a pinned epoch the expansion is pinned too (TZ forced to UTC
        # in the container), so the header unit keys stably like any other.
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1071482016")
        (tmp_path / "stamp.h").write_text("#define STAMP __DATE__\n", encoding="utf-8")
        source = '#include "stamp.h"\nconst char *s = STAMP;\n'
        first = compile_cache_key(
            source, "x.c", [], [str(tmp_path)], "clock-test", source_dir=str(tmp_path)
        )
        second = compile_cache_key(
            source, "x.c", [], [str(tmp_path)], "clock-test", source_dir=str(tmp_path)
        )
        assert first == second
