"""Tests for compiler/compile.py pure helpers: CL command resolution and include flags."""

import os
import subprocess
from types import SimpleNamespace
lazy from pathlib import Path

import pytest

from rebrew.compiler.compile import resolve_cl_command, resolve_include_flags
from rebrew.utils import container_runtime


def _cfg(root: Path, **overrides: object) -> SimpleNamespace:
    defaults: dict = {
        "root": root,
        "compiler_command": "wine tools/CL.EXE",
        "compiler_runner": "",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class TestResolveClCommand:
    def test_wine_detected_and_stripped(self, tmp_path: Path) -> None:
        cmd = resolve_cl_command(_cfg(tmp_path))
        # The runner is stripped from the CL path and re-prepended.
        assert cmd == ["wine", str(tmp_path / "tools" / "CL.EXE")]

    def test_explicit_runner_stripped(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path, compiler_command="wibo /vc/CL.EXE", compiler_runner="wibo")
        cmd = resolve_cl_command(cfg)
        assert cmd == ["wibo", "/vc/CL.EXE"]

    def test_absolute_cl_path(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path, compiler_command="wine /abs/CL.EXE")
        cmd = resolve_cl_command(cfg)
        assert cmd == ["wine", "/abs/CL.EXE"]

    def test_no_runner_flags_preserved(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path, compiler_command="wine tools/CL.EXE /nologo /c")
        cmd = resolve_cl_command(cfg)
        assert cmd == ["wine", str(tmp_path / "tools" / "CL.EXE"), "/nologo", "/c"]


class TestVendoredToolchainTree:
    def test_requires_directory_boundary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import toolchain_paths
        from rebrew.compiler.compile import _is_vendored_toolchain_tree

        checkout = tmp_path / "toolchains"
        monkeypatch.setattr(toolchain_paths, "toolchains_repo", lambda: checkout)
        assert _is_vendored_toolchain_tree(checkout)
        assert _is_vendored_toolchain_tree(checkout / "include")
        assert not _is_vendored_toolchain_tree(tmp_path / "toolchains-other" / "include")


class TestResolveIncludeFlags:
    def test_relative_from_src(self, tmp_path: Path) -> None:
        src_parent = tmp_path / "src"
        inc = src_parent / "inc"
        inc.mkdir(parents=True)
        out = resolve_include_flags(["/Iinc"], src_parent, tmp_path)
        assert out == [f"/I{inc.resolve()}"]

    def test_relative_from_root(self, tmp_path: Path) -> None:
        src_parent = tmp_path / "src"
        src_parent.mkdir()
        inc = tmp_path / "inc"
        inc.mkdir()
        out = resolve_include_flags(["/Iinc"], src_parent, tmp_path)
        assert out == [f"/I{inc.resolve()}"]

    def test_missing_dir_keeps_flag(self, tmp_path: Path) -> None:
        out = resolve_include_flags(["/Imissing"], tmp_path, tmp_path)
        assert out == ["/Imissing"]

    def test_absolute_and_non_include_passthrough(self, tmp_path: Path) -> None:
        out = resolve_include_flags(["/I/abs/inc", "/O2", "/c"], tmp_path, tmp_path)
        assert out == ["/I/abs/inc", "/O2", "/c"]

    def test_dash_i_form(self, tmp_path: Path) -> None:
        src_parent = tmp_path / "src"
        inc = src_parent / "inc"
        inc.mkdir(parents=True)
        out = resolve_include_flags(["-Iinc"], src_parent, tmp_path)
        assert out == [f"-I{inc.resolve()}"]

    def test_two_token_space_separated(self, tmp_path: Path) -> None:
        """Split "/I ../Units" (two shlex tokens) merges into
        one resolved include flag instead of corrupting the bare /I.
        The next token may carry a trailing comma separator (/I,<dir>)."""
        src_parent = tmp_path / "src"
        inc = tmp_path / "Units"
        inc.mkdir(parents=True)
        out = resolve_include_flags(["/I", "../Units"], src_parent, tmp_path)
        assert out == [f"/I{inc.resolve()}"]

    def test_two_token_dash_i(self, tmp_path: Path) -> None:
        src_parent = tmp_path / "src"
        inc = src_parent / "inc"
        inc.mkdir(parents=True)
        out = resolve_include_flags(["-I", "inc"], src_parent, tmp_path)
        assert out == [f"-I{inc.resolve()}"]

    def test_trailing_bare_i_left_alone(self, tmp_path: Path) -> None:
        """A lone trailing /I with no following token stays untouched."""
        out = resolve_include_flags(["/O2", "/I"], tmp_path, tmp_path)
        assert out == ["/O2", "/I"]

    def test_bare_i_takes_the_next_token(self, tmp_path: Path) -> None:
        """A bare `/I` always consumes the following token.

        The old `len(nxt) <= 4` heuristic read `/opt`, `/usr`, `/tmp` as flags
        and dropped them from header tracking, so a header reached only through
        `/I /opt` was never fingerprinted.  `/I` without a value is malformed
        anyway, so the next token is its value.
        """
        out = resolve_include_flags(["/I", "/O2"], tmp_path, tmp_path)
        assert out == ["/I/O2"]

    def test_isystem_two_token_and_attached_relative_paths(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import extract_include_dirs

        src_parent = tmp_path / "src"
        src_parent.mkdir()
        sys_src = src_parent / "sys_inc"
        sys_src.mkdir()
        sys_root = tmp_path / "root_sys"
        sys_root.mkdir()

        out = resolve_include_flags(
            ["-isystem", "sys_inc", "-isystemroot_sys", "-isystem", "missing_dir"],
            src_parent,
            tmp_path,
        )
        assert out == [
            "-isystem",
            str(sys_src.resolve()),
            f"-isystem{sys_root.resolve()}",
            "-isystem",
            "missing_dir",
        ]
        assert extract_include_dirs(out) == [
            str(sys_src.resolve()),
            str(sys_root.resolve()),
            "missing_dir",
        ]
        assert extract_include_dirs(
            [*out, "-Iuser", f"-I{sys_root.resolve()}"], tail=["configured"]
        ) == ["user", "configured", str(sys_src.resolve()), str(sys_root.resolve()), "missing_dir"]

    def test_include_forced_header_relative_paths(self, tmp_path: Path) -> None:
        src_parent = tmp_path / "src"
        src_parent.mkdir()
        local_hdr = src_parent / "local.h"
        local_hdr.write_text("#define LOCAL 1\n")
        root_hdr = tmp_path / "generated" / "conf.h"
        root_hdr.parent.mkdir(parents=True)
        root_hdr.write_text("#define CONF 1\n")

        out = resolve_include_flags(
            [
                "-include",
                "local.h",
                "-include",
                "generated/conf.h",
                "--include=generated/conf.h",
                "-include",
                "search_on_path.h",
                "-include-pch",
                "precompiled.pch",
            ],
            src_parent,
            tmp_path,
        )
        assert out == [
            "-include",
            str(local_hdr.resolve()),
            "-include",
            str(root_hdr.resolve()),
            f"--include={root_hdr.resolve()}",
            "-include",
            "search_on_path.h",
            "-include-pch",
            "precompiled.pch",
        ]

    def test_docker_include_rewrite_handles_isystem_and_include(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import _docker_include_rewrite

        work = tmp_path / "work"
        work.mkdir()
        in_work_dir = work / "sys"
        in_work_dir.mkdir()
        proj_inc = tmp_path / "ext_sys"
        proj_inc.mkdir()
        proj_hdr = tmp_path / "gen" / "conf.h"
        proj_hdr.parent.mkdir()
        proj_hdr.write_text("")

        flags, mounts = _docker_include_rewrite(
            [
                "-isystem",
                str(in_work_dir),
                "-isystem",
                str(proj_inc),
                "-include",
                str(proj_hdr),
            ],
            work,
            allowed_roots=[tmp_path, work],
        )
        assert flags == [
            "-isystem",
            "sys",
            "-isystem",
            str(proj_inc),
            "-include",
            str(proj_hdr),
        ]
        assert (str(proj_inc.resolve()), str(proj_inc.resolve())) in mounts
        assert (str(proj_hdr.parent.resolve()), str(proj_hdr.parent.resolve())) in mounts


class TestResolveCompilerEnv:
    def test_resolves_paths(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import resolve_compiler_env

        tools = tmp_path / "tools"
        tools.mkdir()
        cl = tools / "CL.EXE"
        cl.touch()
        cfg = SimpleNamespace(
            root=tmp_path,
            compiler_command="wine tools/CL.EXE",
            compiler_runner="",
            compiler_includes="inc",
            metadata_dir=tmp_path,
        )
        (tmp_path / "inc").mkdir()
        monkeypatch.setattr("rebrew.compiler.compile.msvc_env_from_config", lambda cfg: {"X": "1"})
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        cl_cmd, inc_dir, env, cc = resolve_compiler_env(cfg)
        assert str(cl) in cl_cmd  # existing relative path root-prefixed
        assert "wine" in cl_cmd
        assert inc_dir == str(tmp_path / "inc")  # existing include dir resolved
        assert env == {"X": "1"}
        assert cc is None

    def test_missing_paths_fallback(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import resolve_compiler_env

        cfg = SimpleNamespace(
            root=tmp_path,
            compiler_command="",
            compiler_runner="",
            compiler_includes="missing_inc",
            metadata_dir=tmp_path,
        )
        monkeypatch.setattr("rebrew.compiler.compile.resolve_cl_command", lambda cfg: ["cl"])
        monkeypatch.setattr("rebrew.compiler.compile.msvc_env_from_config", lambda cfg: {})
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        cl_cmd, inc_dir, env, cc = resolve_compiler_env(cfg)
        assert cl_cmd == "cl"  # empty command falls back to resolve_cl_command
        assert inc_dir == "missing_inc"  # non-existent include stays as-is
        assert cc is None


class TestNativeToolchainId:
    """The native compile-cache toolchain id tracks the resolved binary.

    Image specs key on the docker content digest; a host compiler has no
    image, so its resolved path's (mtime, size) must stand in for identity:
    a compiler upgrade must never serve objects cached from the old binary.
    """

    def _spec(self, binary: str) -> SimpleNamespace:
        # `host_path=None` mirrors a spec with no vendored tree, so the resolver
        # falls through to PATH exactly as it does for a PATH-resolved compiler.
        return SimpleNamespace(binary=binary, host_path=None, host_bin="bin", name=binary)

    def test_vendored_binary_wins_over_path(self, tmp_path: Path, monkeypatch) -> None:
        """The id must track the binary the runner EXECUTES: for an image-less
        spec, `toolchain._resolve_binary` prefers the vendored tree over PATH,
        so hashing only `shutil.which` left watcom-2.0-win16's `wcc` (not on PATH)
        with a digest-free id, so replacing the vendored tree kept serving the
        old compiler's objects."""
        from rebrew.compiler.compile import _native_binary_cache, _native_toolchain_id

        vendored = tmp_path / "watcom-2.0-win32" / "source" / "binl"
        vendored.mkdir(parents=True)
        wcc = vendored / "WCC.EXE"
        wcc.write_bytes(b"vendored compiler")
        on_path = tmp_path / "wcc"
        on_path.write_bytes(b"different compiler on PATH")
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: str(on_path))
        _native_binary_cache.clear()
        spec = SimpleNamespace(
            binary="wcc",
            host_path=tmp_path / "watcom-2.0-win32",
            host_bin="binl",
            name="watcom-2.0-win16",
        )
        tid = _native_toolchain_id(spec)
        assert tid.startswith("native:wcc@")
        # Content digest of the VENDORED binary, not the PATH one.
        from rebrew.compiler.compile import _native_binary_digest

        assert tid == f"native:wcc@{_native_binary_digest(wcc.resolve())}"

    def test_real_binary_gets_stat_suffix(self) -> None:
        from rebrew.compiler.compile import _native_binary_cache, _native_toolchain_id

        _native_binary_cache.clear()
        tid = _native_toolchain_id(self._spec("sh"))
        assert tid.startswith("native:sh@")
        assert len(tid.split("@", 1)[1]) == 64

    def test_missing_binary_has_no_identity(self, monkeypatch) -> None:
        from rebrew.compiler.compile import _native_binary_cache, _native_toolchain_id

        _native_binary_cache.clear()
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: None)
        assert _native_toolchain_id(self._spec("no-such-compiler")) is None
        assert "no-such-compiler" not in _native_binary_cache

    def test_short_digest_is_not_an_identity(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import _native_binary_cache, _native_toolchain_id

        binary = tmp_path / "cc"
        binary.write_bytes(b"compiler")
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: str(binary))
        monkeypatch.setattr("rebrew.compiler.compile._native_binary_digest", lambda path: "ab" * 8)
        _native_binary_cache.clear()
        assert _native_toolchain_id(self._spec("cc")) is None
        assert "cc" not in _native_binary_cache

    def test_digests_sharing_a_16_hex_prefix_do_not_collide(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from rebrew.compiler.compile import _native_binary_cache, _native_toolchain_id

        prefix = "ab" * 8
        bodies = {
            "one": prefix + "a" * 48,
            "two": prefix + "b" * 48,
        }
        for name, body in bodies.items():
            path = tmp_path / name
            path.write_bytes(body.encode())

        def _digest(path: Path) -> str:
            return bodies[path.name]

        monkeypatch.setattr("rebrew.compiler.compile._native_binary_digest", _digest)
        _native_binary_cache.clear()
        ids = []
        for name in ("one", "two"):
            monkeypatch.setattr(
                "rebrew.compiler.compile.shutil.which",
                lambda _name, name=name: str(tmp_path / name),
            )
            ids.append(_native_toolchain_id(self._spec(name)))
        assert ids[0] is not None and ids[1] is not None
        assert ids[0] != ids[1]
        assert ids[0].split("@", 1)[1][:16] == ids[1].split("@", 1)[1][:16]
        assert len(ids[0].split("@", 1)[1]) == 64

    def test_match_binary_nfd_nfc(self, tmp_path: Path) -> None:
        from rebrew.compiler.toolchain import _match_binary

        # NFD on disk vs NFC searched
        nfd_name = "cl_\u0065\u0301.exe"
        bin_path = tmp_path / nfd_name
        bin_path.write_bytes(b"MZ...")
        # Search with NFC
        hit = _match_binary(tmp_path, "cl_\u00e9")
        assert hit == bin_path

    def test_binary_upgrade_changes_id(self, tmp_path: Path, monkeypatch) -> None:
        """Two different binaries under the same name must not share an id.

        The memo is keyed on (path, mtime, size, inode): an in-process upgrade
        that changes those must invalidate without an explicit cache clear.
        """
        import os

        from rebrew.compiler.compile import _native_binary_cache, _native_toolchain_id

        gcc = tmp_path / "gcc"
        gcc.write_bytes(b"#!/bin/sh\nexit 0\n")
        gcc.chmod(0o755)
        os.utime(gcc, (1767225600, 1767225600))  # fixed old mtime
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: str(gcc))
        _native_binary_cache.clear()
        id_old = _native_toolchain_id(self._spec("mingw-16.2.0"))
        # "Upgrade": same path, new content + a later mtime; no clear.
        gcc.write_bytes(b"#!/bin/sh\nexit 0\n# newer compiler\n")
        os.utime(gcc, (1767226000, 1767226000))
        id_new = _native_toolchain_id(self._spec("mingw-16.2.0"))
        assert id_old != id_new
        assert _native_binary_cache[str(gcc.resolve())][5] == id_new

    def test_same_stat_different_bytes_changes_id(self, tmp_path: Path, monkeypatch) -> None:
        """A swapped compiler that preserves (mtime, size) still invalidates
        the cache: the key hashes content, not stat."""
        import os

        from rebrew.compiler.compile import _native_binary_cache, _native_toolchain_id

        gcc = tmp_path / "gcc"
        gcc.write_bytes(b"AAAA")
        gcc.chmod(0o755)
        mtime = 1767225600
        os.utime(gcc, (mtime, mtime))
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: str(gcc))
        _native_binary_cache.clear()
        id_old = _native_toolchain_id(self._spec("mingw-16.2.0"))
        # Same size, same mtime, different bytes.
        gcc.write_bytes(b"BBBB")
        os.utime(gcc, (mtime, mtime))
        _native_binary_cache.clear()
        id_new = _native_toolchain_id(self._spec("mingw-16.2.0"))
        assert id_old != id_new

    def test_same_size_rename_over_same_mtime_changes_id(self, tmp_path: Path, monkeypatch) -> None:
        """A same-size rename-over in one mtime tick must not keep the old digest.

        In-place ``write_bytes`` keeps the inode, so the content rehash in
        ``test_same_stat_different_bytes_changes_id`` clears the memo first.
        Replacing the binary (``os.replace``) changes only the inode when
        mtime and size are preserved; the memo must rehash without a clear.
        """
        import os

        from rebrew.compiler.compile import _native_toolchain_id

        gcc = tmp_path / "gcc"
        gcc.write_bytes(b"AAAA")
        gcc.chmod(0o755)
        mtime = 1767225600
        os.utime(gcc, (mtime, mtime))
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: str(gcc))
        id_old = _native_toolchain_id(self._spec("mingw-16.2.0"))
        swapped = tmp_path / "gcc.new"
        swapped.write_bytes(b"BBBB")
        swapped.chmod(0o755)
        os.utime(swapped, ns=(mtime * 1_000_000_000, mtime * 1_000_000_000))
        os.replace(swapped, gcc)
        st = gcc.stat()
        assert st.st_size == 4
        assert st.st_mtime_ns == mtime * 1_000_000_000
        id_new = _native_toolchain_id(self._spec("mingw-16.2.0"))
        assert id_old != id_new

    def test_in_place_rewrite_with_restored_mtime_changes_id(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """An in-place compiler rewrite that restores mtime must rehash.

        Size and inode stay put and the old mtime is restored, so only the
        change time distinguishes the new bytes from the memoized ones.
        """
        import os

        from rebrew.compiler.compile import _native_toolchain_id

        gcc = tmp_path / "gcc"
        gcc.write_bytes(b"AAAA")
        gcc.chmod(0o755)
        mtime = 1767225600
        os.utime(gcc, (mtime, mtime))
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: str(gcc))
        id_old = _native_toolchain_id(self._spec("mingw-16.2.0"))
        old = gcc.stat()
        gcc.write_bytes(b"BBBB")
        os.utime(gcc, ns=(old.st_atime_ns, old.st_mtime_ns))
        after = gcc.stat()
        assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
            old.st_mtime_ns,
            old.st_size,
            old.st_ino,
        )
        id_new = _native_toolchain_id(self._spec("mingw-16.2.0"))
        assert id_old != id_new

    def test_same_basename_different_paths_keep_distinct_ids(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Two compilers both named ``cc`` must not share one memo slot.

        A name-only key stored the first path's digest and handed it back
        for the second path, so the compile cache filed the second
        compiler's objects under the first compiler's id.
        """
        from rebrew.compiler.compile import _native_binary_cache, native_binary_id

        first = tmp_path / "a" / "cc"
        second = tmp_path / "b" / "cc"
        first.parent.mkdir()
        second.parent.mkdir()
        first.write_bytes(b"compiler-a")
        second.write_bytes(b"compiler-b")
        # Age past the racily-clean window: a fresh binary's id is never
        # memoized, so the slot assertions need aged files.
        for aged in (first, second):
            os.utime(aged, ns=(1_000_000_000, 1_000_000_000))
        _native_binary_cache.clear()
        id_first = native_binary_id("cc", first)
        id_second = native_binary_id("cc", second)
        assert id_first is not None and id_second is not None
        assert id_first != id_second
        assert native_binary_id("cc", first) == id_first
        assert str(first.resolve()) in _native_binary_cache
        assert str(second.resolve()) in _native_binary_cache

    def test_native_binary_cache_is_thread_safe(self, tmp_path: Path, monkeypatch) -> None:
        """Concurrent cache-key builds must not race the eviction mutation."""
        import threading

        from thread_util import join_all

        from rebrew.compiler.compile import (
            _NATIVE_BINARY_CACHE_MAX,
            _native_binary_cache,
            _native_toolchain_id,
        )

        bins = tmp_path / "bins"
        bins.mkdir()
        paths: list[Path] = []
        for i in range(_NATIVE_BINARY_CACHE_MAX + 16):
            p = bins / f"cc{i}"
            p.write_bytes(b"compiler-" + bytes([i % 256]))
            paths.append(p)

        def _which(name: str) -> str | None:
            # name is the binary field (cc0, cc1, ...); map to the fixture path.
            candidate = bins / name
            return str(candidate) if candidate.is_file() else None

        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", _which)
        _native_binary_cache.clear()
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _worker(i: int) -> None:
            try:
                tid = _native_toolchain_id(self._spec(f"cc{i % len(paths)}"))
                assert tid.startswith("native:cc")
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,), daemon=True) for i in range(64)]
        for t in threads:
            t.start()
        join_all(threads)
        assert errors == []
        assert len(_native_binary_cache) <= _NATIVE_BINARY_CACHE_MAX


class TestInvalidateToolchainDigest:
    def test_pops_one_or_clears_all(self) -> None:
        from rebrew.compiler.toolchain import (
            _toolchain_digest_cache,
            invalidate_toolchain_digest,
        )

        _toolchain_digest_cache.clear()
        _toolchain_digest_cache[(container_runtime(), "rebrew/msvc:6.0-win32")] = "aaaaaaaaaaaa"
        _toolchain_digest_cache[(container_runtime(), "rebrew/gcc:14.2.0-linux-x64")] = (
            "bbbbbbbbbbbb"
        )
        invalidate_toolchain_digest("rebrew/msvc:6.0-win32")
        assert (container_runtime(), "rebrew/msvc:6.0-win32") not in _toolchain_digest_cache
        assert (
            _toolchain_digest_cache[(container_runtime(), "rebrew/gcc:14.2.0-linux-x64")]
            == "bbbbbbbbbbbb"
        )
        invalidate_toolchain_digest()
        assert _toolchain_digest_cache == {}

    def test_invalidate_drops_presence_and_runtime_memos(self) -> None:
        """A tag swap must not leave a positive presence/runtime answer behind."""
        import rebrew.compiler.toolchain as toolchain_mod

        toolchain_mod._image_presence.clear()
        toolchain_mod._runtime_availability.clear()
        toolchain_mod._runtime_on_path_cache.clear()
        toolchain_mod._image_presence[(container_runtime(), "rebrew/msvc:6.0-win32")] = 0.0
        toolchain_mod._image_presence[(container_runtime(), "rebrew/gcc:14.2.0-linux-x64")] = 0.0
        toolchain_mod._runtime_availability[container_runtime()] = 0.0
        toolchain_mod.invalidate_toolchain_digest("rebrew/msvc:6.0-win32")
        assert (container_runtime(), "rebrew/msvc:6.0-win32") not in toolchain_mod._image_presence
        assert (container_runtime(), "rebrew/gcc:14.2.0-linux-x64") in toolchain_mod._image_presence
        toolchain_mod.invalidate_toolchain_digest()
        assert toolchain_mod._image_presence == {}
        assert toolchain_mod._runtime_availability == {}
        assert toolchain_mod._runtime_on_path_cache == {}

    def test_cached_image_digest_skips_empty_failures(self, monkeypatch) -> None:
        """A failed inspect must not be memoized as an identity."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        toolchain_mod._toolchain_digest_cache.clear()
        calls = {"n": 0}

        def _fail(*_a, **_k):
            calls["n"] += 1
            return SimpleNamespace(returncode=1, stdout="", stderr="missing")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _fail)
        assert cached_image_digest("rebrew/msvc:6.0-win32") == ""
        assert (
            container_runtime(),
            "rebrew/msvc:6.0-win32",
        ) not in toolchain_mod._toolchain_digest_cache
        assert cached_image_digest("rebrew/msvc:6.0-win32") == ""
        assert calls["n"] == 2  # retried, not memoized

    def test_cached_image_digest_inspect_timeout_warns(
        self, monkeypatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A timed-out inspect is the fail-closed "": it must log, not read as malformed."""
        import logging

        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        toolchain_mod._toolchain_digest_cache.clear()

        def _timeout(*_a, **_k):
            raise subprocess.TimeoutExpired(cmd="docker", timeout=15)

        monkeypatch.setattr(toolchain_mod, "run_process_group", _timeout)
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.toolchain"):
            assert cached_image_digest("rebrew/msvc:6.0-win32") == ""
        assert "no image id admitted" in caplog.text
        assert "rebrew/msvc:6.0-win32" in caplog.text

    def test_cached_image_digest_stores_success(self, monkeypatch) -> None:
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        toolchain_mod._toolchain_digest_cache.clear()
        calls = {"n": 0}

        image_id = "sha256:" + "ab" * 32

        def _ok(*_a, **_k):
            calls["n"] += 1
            return SimpleNamespace(returncode=0, stdout=image_id + "\n", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _ok)
        assert cached_image_digest("rebrew/msvc:6.0-win32") == image_id
        assert cached_image_digest("rebrew/msvc:6.0-win32") == image_id
        assert calls["n"] == 1

    def test_refresh_observes_an_external_retag(self, monkeypatch) -> None:
        """A new compile must not reuse the previous process-lifetime image id."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        toolchain_mod._toolchain_digest_cache.clear()
        tag = "rebrew/msvc:6.0-win32"
        first = "sha256:" + "ab" * 32
        second = "sha256:" + "cd" * 32
        replies = iter([first, second])
        calls = {"n": 0}

        def _inspect(*_a, **_k):
            calls["n"] += 1
            return SimpleNamespace(returncode=0, stdout=next(replies) + "\n", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _inspect)
        assert cached_image_digest(tag) == first
        assert cached_image_digest(tag) == first
        assert calls["n"] == 1
        assert cached_image_digest(tag, refresh=True) == second
        assert cached_image_digest(tag) == second
        assert calls["n"] == 2

    def test_concurrent_refresh_shares_one_inspect(self, monkeypatch) -> None:
        """Parallel compile admissions must not stampede the runtime daemon."""
        import threading

        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        toolchain_mod._toolchain_digest_cache.clear()
        toolchain_mod._toolchain_digest_inflight.clear()
        real_event = threading.Event
        release = real_event()
        started = real_event()
        all_waiting = real_event()
        wait_lock = threading.Lock()
        waits = 0
        calls = 0
        workers = 8
        image_id = "sha256:" + "ab" * 32

        class CountingEvent(real_event):
            def wait(self, *args: object, **kwargs: object) -> bool:
                nonlocal waits
                with wait_lock:
                    waits += 1
                    if waits == workers - 1:
                        all_waiting.set()
                return super().wait(*args, **kwargs)

        def _inspect(*_a: object, **_k: object) -> SimpleNamespace:
            nonlocal calls
            calls += 1
            started.set()
            assert release.wait(10.0), "test never released the image inspect"
            return SimpleNamespace(returncode=0, stdout=image_id + "\n", stderr="")

        monkeypatch.setattr(toolchain_mod.threading, "Event", CountingEvent)
        monkeypatch.setattr(toolchain_mod, "run_process_group", _inspect)
        threads = [
            threading.Thread(
                target=lambda: cached_image_digest("rebrew/msvc:6.0-win32", refresh=True)
            )
            for _ in range(workers)
        ]
        for thread in threads:
            thread.start()
        try:
            assert started.wait(10.0), "no image inspect started"
            assert all_waiting.wait(10.0), "refresh waiters never reached the event"
        finally:
            release.set()
        for thread in threads:
            thread.join(10.0)
        assert all(not thread.is_alive() for thread in threads)
        assert calls == 1
        assert not toolchain_mod._toolchain_digest_inflight

    def test_invalidate_during_inspect_does_not_store_old_digest(self, monkeypatch) -> None:
        """A swap landing mid-inspect must not let the pre-swap id be used.

        Serving the pre-swap id would file a post-swap compile under the old
        image, which is the stale-key case ``invalidate_toolchain_digest``
        exists to prevent.  The result is empty and nothing is cached.
        """
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest, invalidate_toolchain_digest

        toolchain_mod._toolchain_digest_cache.clear()

        def _swap_mid_inspect(*_a, **_k):
            invalidate_toolchain_digest("rebrew/msvc:6.0-win32")
            return SimpleNamespace(returncode=0, stdout="sha256:0ld0ld0ld0ld99\n", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _swap_mid_inspect)
        assert cached_image_digest("rebrew/msvc:6.0-win32") == ""
        assert (
            container_runtime(),
            "rebrew/msvc:6.0-win32",
        ) not in toolchain_mod._toolchain_digest_cache

    def test_invalidate_during_inspect_prefers_post_swap_refill(self, monkeypatch) -> None:
        """A worker that already re-inspected wins over returning empty."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest, invalidate_toolchain_digest

        toolchain_mod._toolchain_digest_cache.clear()
        refilled = "sha256:" + "cd" * 32

        def _swap_then_refill(*_a, **_k):
            invalidate_toolchain_digest("rebrew/msvc:6.0-win32")
            # Another worker post-swap refilled the memo.
            toolchain_mod._toolchain_digest_cache[
                (container_runtime(), "rebrew/msvc:6.0-win32")
            ] = refilled
            return SimpleNamespace(returncode=0, stdout="sha256:" + "ab" * 32 + "\n", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _swap_then_refill)
        assert cached_image_digest("rebrew/msvc:6.0-win32") == refilled

    def test_short_refill_after_invalidate_is_rejected(self, monkeypatch) -> None:
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest, invalidate_toolchain_digest

        toolchain_mod._toolchain_digest_cache.clear()

        def _swap_then_refill(*_a, **_k):
            invalidate_toolchain_digest("rebrew/msvc:6.0-win32")
            toolchain_mod._toolchain_digest_cache[
                (container_runtime(), "rebrew/msvc:6.0-win32")
            ] = "newnewnewnew"
            return SimpleNamespace(returncode=0, stdout="sha256:" + "ab" * 32 + "\n", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _swap_then_refill)
        assert cached_image_digest("rebrew/msvc:6.0-win32") == ""
        assert (
            container_runtime(),
            "rebrew/msvc:6.0-win32",
        ) not in toolchain_mod._toolchain_digest_cache

    @pytest.mark.parametrize(
        "stdout",
        [
            "",
            "abcdef0123456789deadbeef",
            "sha256:abcdef012345",
            "sha256:" + "AB" * 32,
            "sha256:" + "ab" * 32 + "ff",
            "sha256:" + "ab" * 32 + "\nsha256:" + "cd" * 32,
            "not-an-id",
        ],
    )
    def test_malformed_inspect_is_not_an_identity(self, monkeypatch, stdout: str) -> None:
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        toolchain_mod._toolchain_digest_cache.clear()
        calls = {"n": 0}

        def _ok(*_a, **_k):
            calls["n"] += 1
            return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _ok)
        tag = "rebrew/msvc:6.0-win32"
        assert cached_image_digest(tag) == ""
        assert (container_runtime(), tag) not in toolchain_mod._toolchain_digest_cache
        assert cached_image_digest(tag) == ""
        assert calls["n"] == 2

    def test_nonzero_inspect_and_timeout_are_not_memoized(self, monkeypatch) -> None:
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        toolchain_mod._toolchain_digest_cache.clear()
        calls = {"n": 0}

        def _bad(*_a, **_k):
            calls["n"] += 1
            if calls["n"] == 1:
                return SimpleNamespace(
                    returncode=1, stdout="sha256:" + "ab" * 32 + "\n", stderr="missing"
                )
            raise subprocess.TimeoutExpired(cmd=["docker"], timeout=15)

        monkeypatch.setattr(toolchain_mod, "run_process_group", _bad)
        tag = "rebrew/msvc:6.0-win32"
        assert cached_image_digest(tag) == ""
        assert cached_image_digest(tag) == ""
        assert calls["n"] == 2
        assert (container_runtime(), tag) not in toolchain_mod._toolchain_digest_cache

    def test_short_memo_is_dropped_and_reinspected(self, monkeypatch) -> None:
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest

        tag = "rebrew/msvc:6.0-win32"
        image_id = "sha256:" + "ef" * 32
        toolchain_mod._toolchain_digest_cache.clear()
        toolchain_mod._toolchain_digest_cache[(container_runtime(), tag)] = "abcdef012345"
        calls = {"n": 0}

        def _ok(*_a, **_k):
            calls["n"] += 1
            return SimpleNamespace(returncode=0, stdout=image_id + "\n", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _ok)
        assert cached_image_digest(tag) == image_id
        assert calls["n"] == 1
        assert toolchain_mod._toolchain_digest_cache[(container_runtime(), tag)] == image_id

    def test_full_ids_sharing_a_12_hex_prefix_do_not_collide(self, monkeypatch) -> None:
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.cache import compile_cache_key
        from rebrew.compiler.compile import _toolchain_cache_id
        from rebrew.compiler.toolchain import cached_image_digest

        prefix = "abcdef012345"
        id_a = "sha256:" + prefix + "a" * 52
        id_b = "sha256:" + prefix + "b" * 52
        assert id_a[7:19] == id_b[7:19]
        assert id_a != id_b
        stdout = {"rebrew/one:tag": id_a + "\n", "rebrew/two:tag": id_b + "\n"}
        toolchain_mod._toolchain_digest_cache.clear()

        def _ok(cmd, **_k):
            return SimpleNamespace(returncode=0, stdout=stdout[cmd[-1]], stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _ok)
        assert cached_image_digest("rebrew/one:tag") == id_a
        assert cached_image_digest("rebrew/two:tag") == id_b
        spec = SimpleNamespace(image="rebrew/one:tag")
        tid_a = _toolchain_cache_id(spec, id_a)
        tid_b = _toolchain_cache_id(spec, id_b)
        assert tid_a is not None and tid_b is not None
        assert tid_a != tid_b
        assert _toolchain_cache_id(spec, "sha256:abcdef012345") is None
        assert _toolchain_cache_id(spec, None) is None

        def _key(toolchain_id: str) -> str:
            return compile_cache_key("int f(void){return 1;}", "f.c", ["/O2"], [], toolchain_id)

        assert _key(tid_a) != _key(tid_b)

    def test_image_present_does_not_cache_misses(self, monkeypatch) -> None:
        """A miss must re-inspect so an external pull is visible mid-process."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import image_present

        toolchain_mod._image_presence.clear()
        monkeypatch.setattr(toolchain_mod, "docker_available", lambda runtime=None: True)
        results = [1, 0]  # miss then hit
        calls = {"n": 0}

        def _inspect(*_a, **_k):
            calls["n"] += 1
            code = results.pop(0)
            return SimpleNamespace(returncode=code, stdout="", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _inspect)
        assert image_present("rebrew/msvc:6.0-win32") is False
        assert (container_runtime(), "rebrew/msvc:6.0-win32") not in toolchain_mod._image_presence
        assert image_present("rebrew/msvc:6.0-win32") is True
        assert (
            toolchain_mod._image_presence[(container_runtime(), "rebrew/msvc:6.0-win32")]
            is not None
        )
        assert calls["n"] == 2

    def test_image_present_inspect_timeout_is_retryable(self, monkeypatch) -> None:
        """A hung daemon is a retryable docker error, not a permanent invocation failure."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import ToolchainError, image_present

        toolchain_mod._image_presence.clear()
        monkeypatch.setattr(toolchain_mod, "docker_available", lambda runtime=None: True)

        def _timeout(*_a: object, **_k: object) -> object:
            raise subprocess.TimeoutExpired(cmd=["docker"], timeout=30)

        monkeypatch.setattr(toolchain_mod, "run_process_group", _timeout)
        with pytest.raises(ToolchainError, match="docker image inspect") as ei:
            image_present("rebrew/msvc:6.0-win32")
        assert ei.value.kind == "docker"
        assert ei.value.retryable is True
        assert isinstance(ei.value.__cause__, subprocess.TimeoutExpired)

    def test_retag_timeout_is_toolchain_error(self, monkeypatch) -> None:
        """Rollback suppresses ToolchainError; a raw timeout would hide the swap error."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import ToolchainError, _retag_image

        def _timeout(*_a: object, **_k: object) -> object:
            raise subprocess.TimeoutExpired(cmd=["docker"], timeout=60)

        monkeypatch.setattr(toolchain_mod, "run_process_group", _timeout)
        with pytest.raises(ToolchainError, match="docker tag") as ei:
            _retag_image("sha256:abc", "rebrew/msvc:6.0-win32")
        assert ei.value.kind == "docker"
        assert ei.value.retryable is True

    def test_digest_and_presence_memos_are_thread_safe(self, monkeypatch) -> None:
        """Concurrent fill/evict must not raise or corrupt the memo dicts.

        ``rebrew verify -j N`` and GA workers hit these memos on every cache-key
        build; an unlocked check-then-evict used to race under load.
        """
        import threading

        from thread_util import join_all

        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import cached_image_digest, image_present

        toolchain_mod._toolchain_digest_cache.clear()
        toolchain_mod._image_presence.clear()
        monkeypatch.setattr(toolchain_mod, "docker_available", lambda runtime=None: True)

        image_id = "sha256:" + "ab" * 32

        def _ok(*_a, **_k):
            return SimpleNamespace(returncode=0, stdout=image_id + "\n", stderr="")

        monkeypatch.setattr(toolchain_mod, "run_process_group", _ok)
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _worker(i: int) -> None:
            try:
                tag = f"rebrew/msvc:6.0-win32-{i % 80}"
                assert cached_image_digest(tag) == image_id
                assert image_present(tag) is True
            except BaseException as exc:  # collect; fail outside threads
                with errors_lock:
                    errors.append(exc)

        # 80 distinct tags against caps of 64, so both caches evict.
        threads = [threading.Thread(target=_worker, args=(i,), daemon=True) for i in range(80)]
        for t in threads:
            t.start()
        join_all(threads)
        assert errors == []
        # Bounded eviction must leave at most the configured caps.
        assert (
            len(toolchain_mod._toolchain_digest_cache) <= toolchain_mod._TOOLCHAIN_DIGEST_CACHE_MAX
        )
        assert len(toolchain_mod._image_presence) <= toolchain_mod._IMAGE_PRESENCE_MAX


class TestCompilerCmdRoundTrip:
    def test_spaced_compiler_path_round_trips(self, tmp_path: Path, monkeypatch) -> None:
        """`cl_cmd` is re-split with shlex by the GA / flag sweep; `" ".join`
        lost the quoting `resolve_cl_command` keeps, so a compiler path with a
        space became two argv elements and the compile failed with
        "Compiler not found"."""
        from rebrew.compiler.compile import resolve_compiler_env
        from rebrew.utils import safe_shlex_split

        cfg = SimpleNamespace(
            root=tmp_path,
            compiler_command="",
            compiler_runner="",
            compiler_includes="inc",
            metadata_dir=tmp_path,
        )
        (tmp_path / "inc").mkdir()
        monkeypatch.setattr(
            "rebrew.compiler.compile.resolve_cl_command", lambda cfg: ["/opt/My Tools/gcc", "-c"]
        )
        monkeypatch.setattr("rebrew.compiler.compile.msvc_env_from_config", lambda cfg: {})
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        cl_cmd, _inc, _env, _cc = resolve_compiler_env(cfg)
        assert safe_shlex_split(cl_cmd) == ["/opt/My Tools/gcc", "-c"]


class TestDockerIncludeRewriteMounts:
    """Absolute /I outside the project must not become a docker bind mount."""

    def test_mounts_under_allowed_root(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import _docker_include_rewrite

        work = tmp_path / "work"
        work.mkdir()
        inc = tmp_path / "inc"
        inc.mkdir()
        flags, mounts = _docker_include_rewrite([f"/I{inc}"], work, allowed_roots=[tmp_path, work])
        assert flags == [f"/I{inc.resolve()}"]
        assert mounts == [(str(inc.resolve()), str(inc.resolve()))]

    def test_refuses_mount_outside_allowed_roots(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import _docker_include_rewrite

        work = tmp_path / "work"
        work.mkdir()
        outside = tmp_path.parent / f"rebrew-outside-{tmp_path.name}"
        outside.mkdir(exist_ok=True)
        try:
            flags, mounts = _docker_include_rewrite(
                [f"/I{outside}"], work, allowed_roots=[tmp_path, work]
            )
            assert mounts == []
            assert flags == [f"/I{outside.resolve()}"]
        finally:
            outside.rmdir()
