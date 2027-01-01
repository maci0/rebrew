"""Tests for rebrew.compiler.compile: resolve_cl_command and compile_and_compare helpers."""

import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
lazy from collections.abc import Callable

import pytest

from rebrew.compiler.compile import (
    compile_and_compare,
    compile_to_obj,
    filter_wine_stderr,
    maybe_headless_wine,
    resolve_cl_command,
)
from rebrew.compiler.headless import XVFB_DISPLAY_ENV
from rebrew.config import ConfigError, ProjectConfig

# ---------------------------------------------------------------------------
# resolve_cl_command
# ---------------------------------------------------------------------------


def _batch_cfg(
    tmp_path: Path,
    rev: Path,
    *,
    profile: str = "mingw-16.2.0",
    default_jobs: int = 1,
) -> SimpleNamespace:
    return SimpleNamespace(
        reversed_dir=rev,
        root=tmp_path,
        compiler_profile=profile,
        compiler_includes="",
        base_cflags="",
        compile_timeout=60,
        default_jobs=default_jobs,
    )


def _patch_posix_batch_toolchain(
    monkeypatch: pytest.MonkeyPatch,
    *,
    profile: str = "mingw-16.2.0",
    image: str = "rebrew/mingw:16.2.0-win32",
    keep_cflags: bool = False,
) -> None:
    monkeypatch.setattr("rebrew.compiler.compile.recompile_url", lambda _cfg: None)
    monkeypatch.setattr(
        "rebrew.compiler.compile.toolchain_registry",
        SimpleNamespace(
            TOOLCHAINS={
                profile: SimpleNamespace(
                    name=profile,
                    image=image,
                    effective_arg_style="posix",
                    flags_style="posix",
                )
            }
        ),
    )
    if keep_cflags:
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda _cfg, _dir, _tc, cflags, _mod: (profile, cflags),
        )
    else:
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda *_a, **_k: (profile, ""),
        )


class TestResolveClCommand:
    """Tests for resolve_cl_command()."""

    def test_wine_relative_path(self, tmp_path: Path) -> None:
        """wine + relative CL.EXE path is resolved against cfg.root (the
        project-local file wins over the rebrew install's vendored tree)."""
        fake = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "Bin" / "CL.EXE"
        fake.parent.mkdir(parents=True)
        fake.write_bytes(b"MZ")
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="wine toolchain/msvc/6.0-win32/VC98/Bin/CL.EXE",
        )
        result = resolve_cl_command(cfg)
        assert result[0] == "wine"
        assert result[1] == str(fake)

    def test_missing_relative_path_falls_back_to_install(self, tmp_path: Path, monkeypatch) -> None:
        """A project-relative CL path absent under the project root resolves
        against the source checkout's ``toolchain/`` tree."""
        from rebrew import utils as rebrew_utils

        fake = tmp_path / "toolchain" / "msvc" / "6.0-win32" / "VC98" / "Bin" / "CL.EXE"
        fake.parent.mkdir(parents=True)
        fake.write_bytes(b"MZ")
        monkeypatch.setattr(rebrew_utils, "SOURCE_CHECKOUT", tmp_path)
        cfg = ProjectConfig(
            root=tmp_path / "project",
            compiler_command="wine toolchain/msvc/6.0-win32/VC98/Bin/CL.EXE",
        )
        result = resolve_cl_command(cfg)
        assert result[0] == "wine"
        assert result[1] == str(fake)

    def test_wine_absolute_path(self, tmp_path: Path) -> None:
        """wine + absolute CL.EXE path is preserved as-is."""
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="wine /opt/msvc/CL.EXE",
        )
        result = resolve_cl_command(cfg)
        assert result == ["wine", "/opt/msvc/CL.EXE"]

    def test_bare_relative_path(self, tmp_path: Path) -> None:
        """Bare relative path is resolved against cfg.root."""
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="tools/CL.EXE",
        )
        result = resolve_cl_command(cfg)
        assert result == [str(tmp_path / "tools/CL.EXE")]

    def test_bare_absolute_path(self, tmp_path: Path) -> None:
        """Bare absolute path is preserved."""
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="/usr/bin/cl",
        )
        result = resolve_cl_command(cfg)
        assert result == ["/usr/bin/cl"]

    def test_empty_command_returns_empty(self, tmp_path: Path) -> None:
        """Docker-only configs have an empty compiler_command (the image is
        the compiler): nothing to resolve, no phantom CL.EXE path."""
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="",
        )
        assert resolve_cl_command(cfg) == []

    def test_quoted_wine_path(self, tmp_path: Path) -> None:
        """Quoted path with spaces is handled by shlex.split."""
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command='wine "tools/MS VC/CL.EXE"',
        )
        result = resolve_cl_command(cfg)
        assert result[0] == "wine"
        assert "MS VC" in result[1]

    def test_keeps_extra_tokens_after_compiler(self, tmp_path: Path) -> None:
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="wine tools/CL.EXE --wrapper-arg",
        )
        result = resolve_cl_command(cfg)
        assert result == ["wine", str(tmp_path / "tools/CL.EXE"), "--wrapper-arg"]

    def test_windows_spelled_runner_and_compiler(self, tmp_path: Path) -> None:
        """A config written with backslashes resolves the same on POSIX:
        the runner is still stripped as a runner and the CL path is rooted."""
        fake = tmp_path / "tools" / "msvc" / "CL.EXE"
        fake.parent.mkdir(parents=True)
        fake.write_bytes(b"MZ")
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command=r"wine tools\msvc\CL.EXE",
        )
        result = resolve_cl_command(cfg)
        assert result == ["wine", str(fake)]


# ---------------------------------------------------------------------------
# compile_and_compare: unit-level logic tests (no real compiler)
# ---------------------------------------------------------------------------


class TestSafeShlex:
    """Tests for internal cflags shlex-splitting helper."""

    def test_simple_flags_split(self) -> None:
        """Space-separated cflags are split into individual tokens."""
        from rebrew.utils import safe_shlex_split as _safe_shlex_split

        assert _safe_shlex_split("/O2 /Gd /MT") == ["/O2", "/Gd", "/MT"]

    def test_two_flags_split(self) -> None:
        """Two-flag string is split correctly."""
        from rebrew.utils import safe_shlex_split as _safe_shlex_split

        assert _safe_shlex_split("/O2 /Gd") == ["/O2", "/Gd"]

    def test_quoted_forced_include_path(self) -> None:
        """Quoted /FI paths with spaces are handled without crashing."""
        from rebrew.utils import safe_shlex_split as _safe_shlex_split

        result = _safe_shlex_split('/FI"forced.h" /nologo')
        assert result == ["/FIforced.h", "/nologo"]


def _compile_cfg(tmp_path: Path, **overrides: Any) -> Any:
    cfg: dict[str, Any] = {
        "root": tmp_path,
        "compiler_includes": tmp_path,
        "base_cflags": "/nologo",
        "compile_timeout": 3,
        "compiler_command": "CL.EXE",
        "compiler_runner": "",
        "compiler_libs": tmp_path,
        "compiler_profile": "msvc-6.0",
        "posix_style": False,
        "msvc_env": dict,
    }
    cfg.update(overrides)
    return SimpleNamespace(**cfg)


class _FakeCache:
    """In-memory compile cache recording keys/values for assertions."""

    def __init__(self) -> None:
        self.stored: dict[str, bytes] = {}
        self.gets: list[str] = []
        self.seen: list[str] = []
        self.stale: bytes | None = None

    def get(self, key: str) -> bytes | None:
        self.gets.append(key)
        self.seen.append(key)
        return self.stale

    def put(self, key: str, data: bytes) -> None:
        self.stored[key] = data


class TestCompileToObj:
    def test_returns_copy_error_when_source_copy_fails(self, tmp_path: Path, monkeypatch) -> None:
        # A directory squatting on the workdir source name fails the write.
        (tmp_path / "f.c").mkdir()
        cfg = _compile_cfg(tmp_path)
        # Keep source outside the workdir to exercise copying. In-workdir
        # sources are served in place.
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")

        obj_path, err = compile_to_obj(cast("ProjectConfig", cfg), source, ["/O2"], tmp_path)
        assert obj_path is None
        assert "Failed to copy source into workdir" in err

    def test_base_cflags_uses_shlex_split(self, tmp_path: Path, monkeypatch) -> None:
        """base_cflags like '/FI"my forced.h" /nologo' are shlex-split so the
        quoted include reaches the docker invocation as one flag."""
        captured: dict[str, list[str]] = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            (workdir / "f.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        cfg = _compile_cfg(tmp_path, base_cflags='/FI"my forced.h" /nologo')
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        obj_path, err = compile_to_obj(cast("ProjectConfig", cfg), source, ["/O2"], workdir)
        assert err == ""
        assert obj_path is not None
        assert any("/FImy forced.h" in a for a in captured["args"])

    @pytest.mark.parametrize(
        ("spelled", "expected"),
        [
            (r"/DSTR=\"hello\"", '/DSTR="hello"'),
            (r'"/DMSG=\"hi there\""', '/DMSG="hi there"'),
            (r'/DP=\\"x y"', r"/DP=\x y"),
            (r"/DQ=a\\\"b", r"/DQ=a\"b"),
        ],
    )
    def test_msvc_base_cflags_unescape_quotes_like_cl(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spelled: str, expected: str
    ) -> None:
        """cl.exe parses argv by the MS C runtime rules: 2n backslashes before ``"`` give n
        and the quote delimits; 2n+1 give n and a literal ``"``."""
        captured: dict[str, list[str]] = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            (workdir / "f.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        # The ..\ include selects the MSVC (Windows path) split.
        cfg = _compile_cfg(tmp_path, base_cflags=rf"/nologo /I..\inc {spelled}")
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        obj_path, err = compile_to_obj(cast("ProjectConfig", cfg), source, ["/O2"], workdir)
        assert err == ""
        assert expected in captured["args"]

    def test_cache_key_includes_extra_include_dirs(self, tmp_path: Path, monkeypatch) -> None:
        """extra_include_dirs are compile inputs (they add /I flags and bind
        mounts); two compiles differing only in them must not share a cache
        entry."""
        fake_cache = _FakeCache()

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            (workdir / "f.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr(
            "rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32
        )
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: fake_cache)

        cfg = _compile_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        compile_to_obj(cast("ProjectConfig", cfg), source, ["/O2"], workdir, cache=fake_cache)
        compile_to_obj(
            cast("ProjectConfig", cfg),
            source,
            ["/O2"],
            workdir,
            cache=fake_cache,
            extra_include_dirs=["/proj/other/inc"],
        )
        assert len(fake_cache.seen) == 2
        assert fake_cache.seen[0] != fake_cache.seen[1], (
            "cache key must differ with extra_include_dirs"
        )

    def test_compiles_keyed_text_when_source_rewritten(self, tmp_path: Path, monkeypatch) -> None:
        """A source rewritten after the key is computed (GA splice, editor
        save) must not be compiled and stored under the pre-rewrite key."""
        import rebrew.compiler.compile as C

        old = "int f(void){return 1;}\n"
        compiled: list[str] = []
        fake_cache = _FakeCache()
        real_key = C._cache_key_for

        def _key_then_rewrite(*args: Any, **kwargs: Any) -> str | None:
            key = real_key(*args, **kwargs)
            source.write_text("int f(void){return 2;}\n", encoding="utf-8")
            return key

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            compiled.append((workdir / "f.c").read_text(encoding="utf-8"))
            (workdir / "f.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(C, "cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32)
        monkeypatch.setattr(C, "_cache_key_for", _key_then_rewrite)
        monkeypatch.setattr(C, "run_toolchain", _fake_run)
        cfg = _compile_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text(old, encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        compile_to_obj(cast("ProjectConfig", cfg), source, ["/O2"], workdir, cache=fake_cache)
        assert compiled == [old]
        assert len(fake_cache.stored) == 1

    def test_in_place_source_edit_during_compile_is_not_cached(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """An in-place compile must not return or store bytes from a rewritten source."""
        import rebrew.compiler.compile as C

        fake_cache = _FakeCache()

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            del spec, args, timeout, mounts, image_id
            source.write_text("int f(void){return 2;}\n", encoding="utf-8")
            (workdir / "f.obj").write_bytes(b"new-source")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(C, "cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32)
        monkeypatch.setattr(C, "run_toolchain", _fake_run)
        cfg = _compile_cfg(tmp_path)
        source = tmp_path / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")

        obj_path, err = compile_to_obj(
            cast("ProjectConfig", cfg), source, ["/O2"], tmp_path, cache=fake_cache
        )
        assert obj_path is None
        assert "Source changed during compilation" in err
        assert fake_cache.stored == {}

    @pytest.mark.parametrize("batch", [False, True])
    def test_header_edit_during_compile_is_not_cached(
        self, tmp_path: Path, monkeypatch, batch: bool
    ) -> None:
        """A header saved while the compiler runs must not be stored under the old key.

        The key is computed before the compile; the compiler reads headers
        live.  Publishing the object under the pre-edit fingerprint would
        serve it on the next lookup of that fingerprint. A batch keeps the
        header stats of its lookups (once the racy window has passed), and the
        check after the compile must not read those.
        """
        import contextlib
        import os

        from rebrew.compiler import cache as compiler_cache

        fake_cache = _FakeCache()
        monkeypatch.setattr(compiler_cache, "is_racy_stat", lambda *_args: False)

        header_box: dict[str, Path] = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            header = header_box["path"]
            st = header.stat()
            header.write_text("#define V 2\n", encoding="utf-8")
            os.utime(header, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
            (workdir / "f.obj").write_bytes(b"\x00obj")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr(
            "rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: "sha256:" + "ab" * 32
        )
        cfg = _compile_cfg(tmp_path)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        header = src_dir / "h.h"
        header.write_text("#define V 1\n", encoding="utf-8")
        header_box["path"] = header
        source = src_dir / "f.c"
        source.write_text('#include "h.h"\nint f(void){return V;}\n', encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        with compiler_cache.include_cache_scope() if batch else contextlib.nullcontext():
            obj_path, err = compile_to_obj(
                cast("ProjectConfig", cfg), source, ["/O2"], workdir, cache=fake_cache
            )
        assert err == ""
        assert obj_path is not None
        assert fake_cache.stored == {}

    def test_remote_backend_does_not_use_the_compile_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The recompile response has no image id, so it is not a cache identity.

        A local Docker inspect must not stand in for the remote runner, a
        stale local entry must not be served, and a second compile posts again.
        """
        import rebrew.compiler.recompile_client as rc

        posted: list[str] = []
        fake_cache = _FakeCache()
        fake_cache.stale = b"stale-local"
        digest_calls: list[str] = []

        def _fake_compile_source(url: str, **kwargs: Any) -> Any:
            posted.append(url)
            return rc.RecompileResult(ok=True, obj_bytes=b"\xaa\xbb")

        def _digest(image: str) -> str:
            digest_calls.append(image)
            return "sha256:" + "ab" * 32

        monkeypatch.setattr(rc, "compile_source", _fake_compile_source)
        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", _digest)
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)

        cfg = _compile_cfg(tmp_path, recompile_url="http://svc")
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")

        for name in ("work", "work2"):
            workdir = tmp_path / name
            workdir.mkdir()
            obj_path, err = compile_to_obj(
                cast("ProjectConfig", cfg), source, ["/O2"], workdir, cache=fake_cache
            )
            assert err == ""
            assert obj_path is not None
            assert Path(obj_path).read_bytes() == b"\xaa\xbb"

        assert posted == ["http://svc", "http://svc"]
        assert fake_cache.gets == []
        assert fake_cache.stored == {}
        assert digest_calls == []

    def test_remote_failure_is_not_cached(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A service error has no object; it must never become a cache entry
        that later serves as a durable compile failure."""
        import rebrew.compiler.recompile_client as rc

        fake_cache = _FakeCache()

        def _fake_compile_source(url: str, **kwargs: Any) -> Any:
            return rc.RecompileResult(ok=False, log="error C2065")

        monkeypatch.setattr(rc, "compile_source", _fake_compile_source)
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)

        cfg = _compile_cfg(tmp_path, recompile_url="http://svc")
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        obj_path, err = compile_to_obj(
            cast("ProjectConfig", cfg), source, ["/O2"], workdir, cache=fake_cache
        )

        assert obj_path is None
        assert "C2065" in err
        assert fake_cache.stored == {}


class TestCompileToObjPosix:
    """mingw-16.2.0 / mingw (POSIX-style) compiler routing."""

    @pytest.mark.parametrize("profile", ["gcc-14.2.0", "mingw-16.2.0"])
    def test_remote_posix_requests_an_object(
        self, tmp_path: Path, monkeypatch, profile: str
    ) -> None:
        import rebrew.compiler.recompile_client as rc

        seen = []

        def fake(_url: str, **kwargs: Any) -> Any:
            seen.append(kwargs["flags"])
            return rc.RecompileResult(ok=True, obj_bytes=b"object")

        monkeypatch.setattr(rc, "compile_source", fake)
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path,
            compiler_libs=tmp_path,
            base_cflags="",
            compile_timeout=3,
            compiler_command="gcc",
            compiler_runner="",
            compiler_profile=profile,
            posix_style=True,
            msvc_env=dict,
            recompile_url="http://svc",
        )
        source = tmp_path / "source.c"
        source.write_text("int f(void) { return 1; }")
        workdir = tmp_path / "work"
        workdir.mkdir()
        result, error = compile_to_obj(
            cast("ProjectConfig", cfg), source, ["-O2"], workdir, use_cache=False
        )
        assert result is not None and error == ""
        assert seen[0].count("-c") == 1

    def test_mingw_uses_posix_flags(self, tmp_path: Path, monkeypatch) -> None:
        """mingw-16.2.0 is image-backed, and the argv compile_to_obj hands the
        toolchain is still POSIX-style: -I/-c/-o, no MSVC /Fo."""
        captured: dict[str, list[str]] = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            (workdir / "f.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path / "nonexistent-inc",  # must be omitted for gcc
            base_cflags="-O2",
            compile_timeout=3,
            compiler_command="i686-w64-mingw32-gcc",
            compiler_runner="",
            compiler_libs=tmp_path,
            compiler_profile="mingw-16.2.0",
            posix_style=True,
            msvc_env=dict,
        )
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        obj_path, err = compile_to_obj(
            cast("ProjectConfig", cfg), source, ["-O2", "-fno-builtin"], workdir
        )
        assert err == ""
        assert obj_path is not None
        cmd = captured["args"]
        # GCC-style: -I/-c/-o, no MSVC /Fo, no /I with empty include path
        assert "-c" in cmd
        assert "-o" in cmd
        assert any(a.startswith("-I") for a in cmd)
        assert not any(a.startswith("/Fo") for a in cmd)
        assert not any(a == "-I" for a in cmd)  # no dangling empty include
        # cflags passed through unchanged
        assert "-fno-builtin" in cmd

    def test_msvc_profile_routes_through_docker(self, tmp_path: Path, monkeypatch) -> None:
        """msvc-6.0 is docker-backed: compile_to_obj routes through run_toolchain
        with MSVC-style flags (/Fo), not a host wine subprocess."""
        captured: dict[str, list[str]] = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            (workdir / "f.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path,
            base_cflags="/nologo /c /MT",
            compile_timeout=3,
            compiler_command="wine CL.EXE",
            compiler_runner="wine",
            compiler_libs=tmp_path,
            compiler_profile="msvc-6.0",
            posix_style=False,
            msvc_env=dict,
        )
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()

        obj_path, err = compile_to_obj(cast("ProjectConfig", cfg), source, ["/O2"], workdir)
        assert err == ""
        assert obj_path is not None
        assert any(a.startswith("/Fo") for a in captured["args"])
        assert "-o" not in captured["args"]


class TestSourceInWorkdir:
    @pytest.mark.parametrize("profile", ["msvc-6.0", "gcc-14.2.0"])
    def test_parent_include_resolves_when_source_is_in_workdir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
    ) -> None:
        project = tmp_path / "project"
        workdir = project / "source"
        workdir.mkdir(parents=True)
        includes = project / "sdk" / "includes"
        includes.mkdir(parents=True)
        header = project / "header.h"
        header.write_text("#define VALUE 7\n")
        source = workdir / "f.c"
        source.write_text('#include "../header.h"\nint f(void){return VALUE;}\n')

        def fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            # The copied source sees /work; only an original-path include can
            # find its parent header through an authorized same-path mount.
            dirs = [Path(a[2:]) for a in args if a.startswith(("/I", "-I"))]
            found = any(
                d.is_absolute()
                and (d / "../header.h").resolve() == header
                and any(header.is_relative_to(Path(target)) for _host, target in mounts or [])
                for d in dirs
            )
            if not found:
                return SimpleNamespace(returncode=1, stdout="", stderr="missing parent header")
            (workdir / "f.obj").write_bytes(b"object")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", fake_run)
        cfg: Any = SimpleNamespace(
            root=project,
            compiler_includes=includes,
            base_cflags="/nologo /c /MT" if profile.startswith("msvc") else "-c",
            compile_timeout=3,
            compiler_command="compiler",
            compiler_runner="docker",
            compiler_libs=includes,
            compiler_profile=profile,
            posix_style=not profile.startswith("msvc"),
            msvc_env=dict,
        )
        obj, error = compile_to_obj(
            cast("ProjectConfig", cfg), source, [], workdir, use_cache=False
        )
        assert obj is not None, error
        assert source.read_text() == '#include "../header.h"\nint f(void){return VALUE;}\n'


class TestFilterWineStderr:
    def test_filter_strips_wine_err(self) -> None:
        text = "wine: created the configuration directory\n1234:err:module:foo boom\n"
        assert filter_wine_stderr(text) == ""

    def test_filter_strips_fontconfig(self) -> None:
        text = "Fontconfig warning: line 5\n"
        assert filter_wine_stderr(text) == ""

    def test_filter_keeps_compiler_errors(self) -> None:
        text = "foo.c(7) : error C2143: syntax error : missing ';' before '}'\n"
        assert "C2143" in filter_wine_stderr(text)

    def test_filter_empty_input(self) -> None:
        assert filter_wine_stderr("") == ""

    def test_filter_no_noise(self) -> None:
        text = "CL : Command line warning D9002 : ignoring unknown option '/bad'"
        assert filter_wine_stderr(text) == text


class TestCompileErrorExcerpt:
    """A wine prefix notice must not eat the compiler diagnostic."""

    def test_compare_keeps_gcc_error_after_wine_notice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stderr = (
            'wine: configuration in L"/opt/wineprefix" has been updated.\n'
            "i686-w64-mingw32-gcc.exe: warning: /nologo: linker input file "
            "unused because linking not done\n"
            "i686-w64-mingw32-gcc.exe: error: /nologo: linker input file "
            "not found: No such file or directory\n"
            "i686-w64-mingw32-gcc.exe: warning: /c: linker input file "
            "unused because linking not done\n"
            "i686-w64-mingw32-gcc.exe: error: /c: linker input file "
            "not found: No such file or directory\n"
            "i686-w64-mingw32-gcc.exe: warning: /MT: linker input file "
            "unused because linking not done\n"
            "i686-w64-mingw32-gcc.exe: error: /MT: linker input file "
            "not found: No such file or directory\n"
        )

        def _fail(
            spec: object,
            args: list[str],
            *,
            workdir: Path,
            timeout: int,
            mounts: object = None,
            image_id: object = None,
        ):
            del spec, args, timeout, mounts, image_id
            return SimpleNamespace(returncode=1, stdout="", stderr=stderr)

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fail)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path,
            base_cflags="/nologo /c /MT",
            compile_timeout=3,
            compiler_command="i686-w64-mingw32-gcc",
            compiler_runner="",
            compiler_libs=tmp_path,
            compiler_profile="mingw-16.2.0",
            posix_style=True,
            msvc_env=dict,
        )
        result = compile_and_compare(
            cast("ProjectConfig", cfg),
            source,
            "_f",
            b"\x90" * 8,
            ["-O2"],
            use_cache=False,
        )
        assert result.status == "COMPILE_ERROR"
        body = result.message.split("COMPILE_ERROR: ", 1)[-1]
        assert "error: /MT: linker input file not found" in body
        assert not body.startswith("file or directory")
        assert "has been updated" not in result.message

    def test_compare_keeps_msvc_error_c_before_warnings(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        error_line = "f.c(10) : error C2065: 'x' : undeclared identifier"
        warning_line = "f.c(12) : warning C4101: 'unused' : unreferenced local variable"
        stderr = error_line + "\n" + "\n".join([warning_line] * 8) + "\n"
        assert len(stderr) > 200

        def _fail(
            spec: object,
            args: list[str],
            *,
            workdir: Path,
            timeout: int,
            mounts: object = None,
            image_id: object = None,
        ):
            del spec, args, timeout, mounts, image_id
            return SimpleNamespace(returncode=1, stdout="", stderr=stderr)

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fail)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path,
            base_cflags="/nologo /c /MT",
            compile_timeout=3,
            compiler_command="CL.EXE",
            compiler_runner="",
            compiler_libs=tmp_path,
            compiler_profile="msvc-6.0",
            posix_style=False,
            msvc_env=dict,
        )
        result = compile_and_compare(
            cast("ProjectConfig", cfg),
            source,
            "_f",
            b"\x90" * 8,
            ["/O2"],
            use_cache=False,
        )
        assert result.status == "COMPILE_ERROR"
        assert error_line in result.message


class TestPosixDropsMsvcBaseCflags:
    """A mingw compile must not hand ``/nologo /c /MT`` to gcc."""

    @pytest.mark.parametrize("pipeline", [False, True])
    def test_posix_compile_drops_msvc_base_cflags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pipeline: bool
    ) -> None:
        if pipeline:
            from dataclasses import replace

            from rebrew.compiler import toolchain as registry

            specs = dict(registry.TOOLCHAINS)
            specs["mingw-16.2.0"] = replace(specs["mingw-16.2.0"], arg_style="pipeline")
            monkeypatch.setattr(registry, "TOOLCHAINS", specs)
        captured: dict[str, list[str]] = {}

        def _run(
            spec: object,
            args: list[str],
            *,
            workdir: Path,
            timeout: int,
            mounts: object = None,
            image_id: object = None,
        ):
            del spec, timeout, mounts, image_id
            captured["args"] = list(args)
            if any(a in {"/nologo", "/c", "/MT"} for a in args):
                return SimpleNamespace(
                    returncode=1,
                    stdout="",
                    stderr=(
                        "i686-w64-mingw32-gcc.exe: error: /MT: linker input file "
                        "not found: No such file or directory\n"
                    ),
                )
            obj_name = args[args.index("-o") + 1]
            (workdir / obj_name).write_bytes(b"not-coff")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path,
            base_cflags="/nologo /c /MT",
            compile_timeout=3,
            compiler_command="i686-w64-mingw32-gcc",
            compiler_runner="",
            compiler_libs=tmp_path,
            compiler_profile="mingw-16.2.0",
            posix_style=True,
            msvc_env=dict,
        )
        result = compile_and_compare(
            cast("ProjectConfig", cfg),
            source,
            "_f",
            b"\x90" * 8,
            ["-O2"],
            use_cache=False,
        )
        assert result.status != "COMPILE_ERROR"
        assert "linker input file not found" not in result.message
        args = captured["args"]
        assert "/nologo" not in args
        assert "/c" not in args
        assert "/MT" not in args
        assert "-c" in args
        assert "-O2" in args

    def test_msvc_compile_keeps_base_cflags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, list[str]] = {}

        def _run(
            spec: object,
            args: list[str],
            *,
            workdir: Path,
            timeout: int,
            mounts: object = None,
            image_id: object = None,
        ):
            del spec, timeout, mounts, image_id
            captured["args"] = list(args)
            obj = next(a[3:] for a in args if a.startswith("/Fo"))
            (workdir / obj).write_bytes(b"not-coff")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path,
            base_cflags="/nologo /c /MT",
            compile_timeout=3,
            compiler_command="CL.EXE",
            compiler_runner="",
            compiler_libs=tmp_path,
            compiler_profile="msvc-6.0",
            posix_style=False,
            msvc_env=dict,
        )
        compile_and_compare(
            cast("ProjectConfig", cfg),
            source,
            "_f",
            b"\x90" * 8,
            ["/O2"],
            use_cache=False,
        )
        args = captured["args"]
        assert "/nologo" in args
        assert "/c" in args
        assert "/MT" in args
        assert "/O2" in args


class TestCompileToObjToolchainProfiles:
    """watcom / msvc-1.52 profiles route through rebrew.compiler.toolchain's runner."""

    def _cfg(self, tmp_path: Path, profile: str) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            compiler_profile=profile,
            compiler_command="wcc386",
            base_cflags="",
            compiler_includes=tmp_path / "h",
            compiler_runner="",
            compile_timeout=30,
        )

    def test_watcom_uses_toolchain_runner(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        captured: dict = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            obj = workdir / "t.obj"
            obj.write_bytes(b"OMF")
            return RunResult(0, "", "", backend="docker")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.compile_cache_key", lambda **k: "k")
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        src = tmp_path / "t.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(
            self._cfg(tmp_path, "watcom-2.0-win32"), src, [], workdir, use_cache=False
        )
        assert obj is not None and err == ""
        # wcc386 flag shape: -fo= output, -I includes, -zq quiet
        assert "-fo=t.obj" in captured["args"]
        assert "-zq" in captured["args"]

    def test_watcom_2_0_win16_uses_toolchain_runner(self, tmp_path: Path, monkeypatch) -> None:
        """watcom-2.0-win16 (wcc 16-bit) routes through rebrew.compiler.toolchain's runner with
        the same posix flag shape as wcc386 but without -c (wcc16 rejects
        it: E1073)."""
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        captured: dict = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            obj = workdir / "t.obj"
            obj.write_bytes(b"OMF")
            return RunResult(0, "", "", backend="host")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.compile_cache_key", lambda **k: "k")
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        src = tmp_path / "t.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(
            self._cfg(tmp_path, "watcom-2.0-win16"), src, [], workdir, use_cache=False
        )
        assert obj is not None and err == ""
        # wcc flag shape: -fo= output, -I includes, -zq quiet; no -c
        assert "-fo=t.obj" in captured["args"]
        assert "-zq" in captured["args"]
        assert "-c" not in captured["args"]

    def test_watcom_runner_failure_surfaces(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            return RunResult(1, "", "Error! E1139", backend="host")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        src = tmp_path / "t.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(
            self._cfg(tmp_path, "watcom-2.0-win32"), src, [], workdir, use_cache=False
        )
        assert obj is None
        assert "E1139" in err


class TestCompileToObjMsvc152Image:
    """msvc-1.52 prefers the docker image (cl16 wrapper) when pulled."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            compiler_profile="msvc-1.52",
            compiler_command="CL.EXE",
            base_cflags="",
            compiler_includes=tmp_path,
            compiler_runner="",
            compile_timeout=30,
        )

    def test_image_preferred_when_pulled(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        captured: dict = {}
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            # DOSBox FAT-uppercases the object
            (workdir / "T.OBJ").write_bytes(b"OMF")
            return RunResult(0, "", "", backend="docker")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        src = tmp_path / "t.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(self._cfg(tmp_path), src, [], workdir, use_cache=False)
        assert obj is not None and obj.endswith("T.OBJ")
        assert err == ""
        # image path passes source first, then CL flags (wrapper adds /nologo /c)
        assert captured["args"] == ["t.c"]

    def test_image_path_forwards_cflags(self, tmp_path: Path, monkeypatch) -> None:
        """The GA flag sweep relies on per-function cflags reaching CL; the
        cl16 wrapper must receive them after the source."""
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        captured: dict = {}
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            (workdir / "T.OBJ").write_bytes(b"OMF")
            return RunResult(0, "", "", backend="docker")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        src = tmp_path / "t.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(
            self._cfg(tmp_path), src, ["/O1", "/Gs"], workdir, use_cache=False
        )
        assert obj is not None and err == ""
        # source first (wrapper convention), then the cflags verbatim
        assert captured["args"] == ["t.c", "/O1", "/Gs"]

    def test_no_image_raises_clear_error(self, tmp_path: Path, monkeypatch) -> None:
        """Docker-only: a missing image is a hard error; no host
        DOSBox fallback anymore."""
        from rebrew.compiler.compile import compile_to_obj

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        monkeypatch.setattr("rebrew.compiler.toolchain.cached_image_digest", lambda *_a, **_k: "")
        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: "")
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        src = tmp_path / "t.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(self._cfg(tmp_path), src, [], workdir, use_cache=False)
        assert obj is None
        assert "not built" in err


class TestMaybeHeadlessWine:
    """Tests for maybe_headless_wine(): wine runs headless via a persistent Xvfb."""

    def test_wine_gets_display_env(self, monkeypatch) -> None:
        """wine → command unchanged, env gains DISPLAY pointing at an Xvfb."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        cmd, env = maybe_headless_wine(["wine", "/opt/CL.EXE"], {"WINEDEBUG": "-all"})
        assert cmd == ["wine", "/opt/CL.EXE"]
        assert env == {"WINEDEBUG": "-all", "DISPLAY": ":99"}

    def test_absolute_wine_path_gets_display(self, monkeypatch) -> None:
        """A path to wine (e.g. /usr/bin/wine) is matched by basename."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        cmd, env = maybe_headless_wine(["/usr/bin/wine", "/opt/CL.EXE"], None)
        assert cmd == ["/usr/bin/wine", "/opt/CL.EXE"]
        assert env["DISPLAY"] == ":99"

    def test_xauthority_travels_with_the_selected_display(self, monkeypatch) -> None:
        """The cookie selected with the display reaches wine.

        An unauthenticated X server lets any local client read the windows
        wine draws, so the child's XAUTHORITY must be the one that
        authenticates to *this* display, never an unrelated value already in
        the environment.
        """
        monkeypatch.setattr(
            "rebrew.compiler.compile.ensure_xvfb_session",
            lambda: (":99", "/run/selected-cookie"),
        )
        monkeypatch.setenv(XVFB_DISPLAY_ENV, ":77")
        monkeypatch.setenv("XAUTHORITY", "/run/cookie-77")
        _, env = maybe_headless_wine(["wine", "CL.EXE"], {"WINEDEBUG": "-all"})
        assert env is not None
        assert env["DISPLAY"] == ":99"
        assert env["XAUTHORITY"] == "/run/selected-cookie"

    def test_ambient_cookie_for_another_display_is_dropped(self, monkeypatch) -> None:
        """A peer's published cookie must not ride along with this display.

        The session is selected with no recorded cookie and the env copy is
        taken afterwards, so the ambient XAUTHORITY can belong to whatever
        display a peer published meanwhile.  Forwarding it would hand wine a
        credential that cannot authenticate to DISPLAY.
        """
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        monkeypatch.setenv(XVFB_DISPLAY_ENV, ":77")
        monkeypatch.setenv("XAUTHORITY", "/run/cookie-77")
        _, env = maybe_headless_wine(["wine", "CL.EXE"], None)
        assert env is not None
        assert env["DISPLAY"] == ":99"
        assert "XAUTHORITY" not in env

    def test_selected_cookie_replaces_a_stale_env_copy(self, monkeypatch) -> None:
        """A cookie copied before a peer republished the display must not win.

        ``msvc_env_from_config`` copies ``os.environ`` into the compile env
        before this call.  If another worker restarts Xvfb in between, that
        copy holds the previous server's cookie; sending it with the new
        DISPLAY makes wine fail to authenticate.
        """
        monkeypatch.setattr(
            "rebrew.compiler.compile.ensure_xvfb_session",
            lambda: (":99", "/run/selected-cookie"),
        )
        _, env = maybe_headless_wine(["wine", "CL.EXE"], {"XAUTHORITY": "/run/stale-cookie"})
        assert env is not None
        assert env["DISPLAY"] == ":99"
        assert env["XAUTHORITY"] == "/run/selected-cookie"

    def test_caller_cookie_is_kept_when_the_session_has_none(self, monkeypatch) -> None:
        """With no recorded cookie the caller's value is the only evidence."""
        monkeypatch.setattr(
            "rebrew.compiler.compile.ensure_xvfb_session",
            lambda: (":99", ""),
        )
        _, env = maybe_headless_wine(["wine", "CL.EXE"], {"XAUTHORITY": "/run/caller-cookie"})
        assert env is not None
        assert env["XAUTHORITY"] == "/run/caller-cookie"

    def test_wibo_not_touched(self, monkeypatch) -> None:
        """wibo is already headless; left untouched."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        cmd, env = maybe_headless_wine(["wibo", "/opt/CL.EXE"], None)
        assert cmd == ["wibo", "/opt/CL.EXE"]
        assert env is None

    def test_gcc_not_touched(self, monkeypatch) -> None:
        """Non-wine commands are never touched."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        cmd, env = maybe_headless_wine(["gcc", "-c", "t.c"], None)
        assert cmd == ["gcc", "-c", "t.c"]
        assert env is None

    def test_no_xvfb_falls_back_to_xvfb_run(self, monkeypatch) -> None:
        """No Xvfb binary but xvfb-run present → slow wrapper fallback."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: None)
        monkeypatch.setattr(
            "rebrew.compiler.compile.shutil.which",
            lambda name: "/usr/bin/xvfb-run" if name == "xvfb-run" else None,
        )
        cmd, env = maybe_headless_wine(["wine", "/opt/CL.EXE"], {"WINEDEBUG": "-all"})
        assert cmd[0] == "xvfb-run"
        assert cmd[4:] == ["wine", "/opt/CL.EXE"]
        assert env == {"WINEDEBUG": "-all"}

    def test_no_xvfb_no_wrapper_bare_wine(self, monkeypatch) -> None:
        """Neither Xvfb nor xvfb-run → bare wine as-is."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: None)
        monkeypatch.setattr("rebrew.compiler.compile.shutil.which", lambda name: None)
        cmd, env = maybe_headless_wine(["wine", "/opt/CL.EXE"], None)
        assert cmd == ["wine", "/opt/CL.EXE"]
        assert env is None

    def test_headless_opt_out_env(self, monkeypatch) -> None:
        """REBREW_WINE_HEADLESS=0 forces bare wine even with Xvfb available."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        cmd, _env = maybe_headless_wine(["wine", "/opt/CL.EXE"], {"REBREW_WINE_HEADLESS": "0"})
        assert cmd == ["wine", "/opt/CL.EXE"]

    def test_headless_opt_out_inherited_env(self, monkeypatch) -> None:
        """env=None inherits os.environ, so the opt-out is read from there."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        monkeypatch.setenv("REBREW_WINE_HEADLESS", "0")
        cmd, env = maybe_headless_wine(["wine", "/opt/CL.EXE"], None)
        assert cmd == ["wine", "/opt/CL.EXE"]
        assert env is None

    @pytest.mark.parametrize("value", ["false", " OFF ", "no"])
    def test_headless_opt_out_word_spellings(self, monkeypatch, value: str) -> None:
        """Common false spellings disable headless too, not only ``0``."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        cmd, env = maybe_headless_wine(["wine", "/opt/CL.EXE"], {"REBREW_WINE_HEADLESS": value})
        assert cmd == ["wine", "/opt/CL.EXE"]
        assert env == {"REBREW_WINE_HEADLESS": value}

    def test_headless_explicit_on(self, monkeypatch) -> None:
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        _cmd, env = maybe_headless_wine(["wine", "/opt/CL.EXE"], {"REBREW_WINE_HEADLESS": "1"})
        assert env is not None and env["DISPLAY"] == ":99"

    def test_headless_malformed_value_raises(self, monkeypatch) -> None:
        """A typo must not silently leave headless on."""
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        with pytest.raises(ConfigError, match="REBREW_WINE_HEADLESS"):
            maybe_headless_wine(["wine", "/opt/CL.EXE"], {"REBREW_WINE_HEADLESS": "nope"})

    def test_empty_command_untouched(self, monkeypatch) -> None:
        monkeypatch.setattr("rebrew.compiler.compile.ensure_xvfb_session", lambda: (":99", ""))
        cmd, env = maybe_headless_wine([], {"WINEDEBUG": "-all"})
        assert cmd == []
        assert env == {"WINEDEBUG": "-all"}


# ---------------------------------------------------------------------------
# Relative runner path resolution (--install-wibo config shape)
# ---------------------------------------------------------------------------


class TestRelativeRunnerResolution:
    """A relative runner like ``tools/wibo`` must anchor to the project root,
    not the (temp) compile workdir."""

    def test_resolve_cl_command_anchors_relative_runner(self, tmp_path: Path) -> None:
        """runner='tools/wibo' + command without prefix → root-anchored runner."""
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="toolchain/msvc/5.0-win32/bin/cl.exe",
            compiler_runner="tools/wibo",
        )
        result = resolve_cl_command(cfg)
        assert result[0] == str(tmp_path / "tools/wibo")
        assert result[1].endswith("toolchain/msvc/5.0-win32/bin/cl.exe")

    def test_resolve_cl_command_bare_runner_untouched(self, tmp_path: Path) -> None:
        """Bare runner names (wine/wibo on PATH) pass through unchanged."""
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="toolchain/msvc/5.0-win32/bin/cl.exe",
            compiler_runner="wine",
        )
        result = resolve_cl_command(cfg)
        assert result[0] == "wine"

    def test_msvc_env_runner_resolved_and_winedebug(self, tmp_path: Path) -> None:
        """msvc_env_from_config resolves the relative runner for the GA path
        and sets WINEDEBUG by basename (tools/wibo is still wibo)."""
        from rebrew.compiler.msvc_env import msvc_env_from_config

        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="toolchain/msvc/5.0-win32/bin/cl.exe",
            compiler_runner="tools/wibo",
            compiler_includes="toolchain/msvc/5.0-win32/include",
            compiler_libs="toolchain/msvc/5.0-win32/lib",
        )
        env = msvc_env_from_config(cfg)
        assert env["REBREW_COMPILER_RUNNER"] == str(tmp_path / "tools/wibo")
        assert env["WINEDEBUG"] == "-all"

    def test_ambient_runner_is_dropped(self, tmp_path: Path, monkeypatch: Any) -> None:
        """An exported REBREW_COMPILER_RUNNER never reaches the compile argv.

        The matcher prepends whatever the env names to every compile command,
        so a shell export / direnv / CI variable would silently run a
        different program than the project configures. The documented pin is
        `[compiler] runner`, so the ambient value is popped here.
        """
        from rebrew.compiler.msvc_env import msvc_env_from_config

        monkeypatch.setenv("REBREW_COMPILER_RUNNER", "wibo")
        cfg = ProjectConfig(
            root=tmp_path,
            compiler_command="toolchain/msvc/5.0-win32/bin/cl.exe",
            compiler_runner="wine",
            compiler_includes="toolchain/msvc/5.0-win32/include",
            compiler_libs="toolchain/msvc/5.0-win32/lib",
        )
        env = msvc_env_from_config(cfg)
        assert env["REBREW_COMPILER_RUNNER"] == "wine"


class TestCompileToObjBorlandc55:
    """borland-5.5 routes through the toolchain runner with bcc32 flags
    (`-c` compile-only; the object follows the source stem, as `-o obj` would
    misparse obj as an input file in Borland's flag dialect)."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            root=tmp_path,
            compiler_profile="borland-5.5",
            compiler_command="bcc32.exe",
            base_cflags="",
            compiler_includes=tmp_path / "h",
            compiler_runner="",
            compile_timeout=30,
        )

    def test_native_borland_searches_original_headers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import compile as compiler
        from rebrew.compiler import toolchain

        root = tmp_path.resolve()
        src = root / "src" / "t.c"
        src.parent.mkdir()
        src.write_text('#include "own.h"\n', encoding="utf-8")
        workdir = root / "work"
        workdir.mkdir()
        spec = toolchain.ToolchainSpec(
            name="borland-local", image=None, flags_style="posix", arg_style="borland"
        )
        monkeypatch.setattr(toolchain, "TOOLCHAINS", {spec.name: spec})
        cfg: Any = self._cfg(root)
        cfg.compiler_profile = spec.name
        extra = str(root / "other source")

        def run(spec: Any, args: list[str], *, workdir: Path, **options: Any) -> Any:
            assert args == [
                f"-I{src.parent}",
                f"-I{extra}",
                "-O2",
                f"-I{root / 'h'}",
                "-c",
                "-ot.obj",
                "t.c",
            ]
            (workdir / "t.obj").write_bytes(b"OMF")
            return toolchain.RunResult(0, "", "", backend="native")

        monkeypatch.setattr(compiler, "run_toolchain", run)
        obj, error = compiler.compile_to_obj(
            cfg, src, ["-O2"], workdir, use_cache=False, extra_include_dirs=[extra]
        )
        assert (obj, error) == (str(workdir / "t.obj"), "")

    def test_borlandc55_uses_toolchain_runner(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        captured: dict = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            obj = workdir / "t.obj"
            obj.write_bytes(b"OMF")
            return RunResult(0, "", "", backend="host")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.compile_cache_key", lambda **k: "k")
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        src = tmp_path / "t.c"
        src.write_text("int add(int a, int b) { return a + b; }\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(self._cfg(tmp_path), src, [], workdir, use_cache=False)
        assert obj is not None and err == ""
        assert "-c" in captured["args"]
        assert "t.c" in captured["args"]
        assert "-o" not in captured["args"]
        assert "-ot.obj" in captured["args"]

    def test_borland_names_the_object_for_a_mixed_case_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """wibo lowercases new files, so bcc32 left to the stem wrote winmain.obj for WinMain.c."""
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        def _lowercasing_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            named = [a[2:] for a in args if a.startswith("-o") and len(a) > 2]
            src_name = args[-1]
            out = named[0] if named else Path(src_name).with_suffix(".obj").name.lower()
            (workdir / out).write_bytes(b"OMF")
            return RunResult(0, "", "", backend="host")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _lowercasing_run)
        monkeypatch.setattr("rebrew.compiler.compile.compile_cache_key", lambda **k: "k")
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        src = tmp_path / "WinMain.c"
        src.write_text("int x;\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(self._cfg(tmp_path), src, [], workdir, use_cache=False)
        assert (obj, err) == (str(workdir / "WinMain.obj"), "")

    def test_success_without_the_object_names_what_was_written(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Exit 0 with the object under another name was reported as the compiler banner."""
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        def _misnamed_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            (workdir / "winmain.obj").write_bytes(b"OMF")
            return RunResult(0, "Borland C++ 5.0 for Win32\nwinmain.c:\n", "", backend="host")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _misnamed_run)
        monkeypatch.setattr("rebrew.compiler.compile.compile_cache_key", lambda **k: "k")
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        src = tmp_path / "WinMain.c"
        src.write_text("int x;\n", encoding="utf-8")
        workdir = tmp_path / "work"
        workdir.mkdir()
        obj, err = compile_to_obj(self._cfg(tmp_path), src, [], workdir, use_cache=False)
        assert obj is None
        assert err == "compiler exited 0 but wrote no WinMain.obj (found: winmain.obj)"


class TestPerFunctionOverrideArgShape:
    def test_16bit_override_gets_wrapper_args(self, tmp_path: Path, monkeypatch) -> None:
        """A per-function TOOLCHAIN override to a 16-bit toolchain must use
        the 16-bit DOSBox wrapper arg shape (source first), not the config
        profile's 32-bit /Fo shape (spec.name drives the branch)."""
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        captured: dict = {}

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            captured["args"] = args
            (workdir / "F.OBJ").write_bytes(b"OMF")
            return RunResult(0, "", "", backend="docker")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)

        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_profile="msvc-6.0",  # 32-bit config profile
            compiler_command="",
            compiler_runner="",
            compiler_includes="toolchain/msvc/6.0-win32/VC98/Include",
            base_cflags="",
            compile_timeout=30,
            posix_style=False,
            cflags_presets={},
            cflags="",
            cflags_explicit=False,
        )
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        work = tmp_path / "work"
        work.mkdir()
        obj, err = compile_to_obj(cfg, source, [], work, use_cache=False, toolchain="msvc-1.52")
        assert obj is not None and err == ""
        assert captured["args"][0] == "f.c"  # source first (wrapper convention)
        assert not any(a.startswith("/Fo") for a in captured["args"])


class TestCompileEdgeCases:
    def test_obj_name_with_separator_rejected(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj

        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_profile="msvc-6.0",
            compiler_command="",
            compiler_runner="",
            compiler_includes="",
            base_cflags="",
            compile_timeout=10,
            posix_style=False,
            cflags_presets={},
            cflags="",
            cflags_explicit=False,
        )
        src = tmp_path / "f.c"
        src.write_text("int f(void){return 1;}", encoding="utf-8")
        work = tmp_path / "w"
        work.mkdir()
        obj, err = compile_to_obj(cfg, src, [], work, use_cache=False, obj_name="../evil.obj")
        assert obj is None
        assert "plain filename" in err

    def test_success_without_object_reports_error(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import RunResult

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            return RunResult(0, "", "", backend="docker")  # no object written

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_profile="msvc-6.0",
            compiler_command="",
            compiler_runner="",
            compiler_includes="",
            base_cflags="",
            compile_timeout=10,
            posix_style=False,
            cflags_presets={},
            cflags="",
            cflags_explicit=False,
        )
        src = tmp_path / "f.c"
        src.write_text("int f(void){return 1;}", encoding="utf-8")
        work = tmp_path / "w"
        work.mkdir()
        obj, err = compile_to_obj(cfg, src, [], work, use_cache=False)
        assert obj is None
        assert "produced no object" in err

    @pytest.mark.parametrize(
        ("returncode", "stderr", "status"),
        [
            # Wine under too small an address space (MSVC 6.0 under `prlimit --as` of 3 GiB or
            # less) exits 5 without a word.
            (5, "", "NOT_RUN"),
            (0, "\n", "NOT_RUN"),
            # The image wrapper's own failures (recompile-toolchains base/wrapper-common.sh).
            (
                1,
                "rebrew: compiler produced F.OBJ but copying it to /work/f.obj failed"
                " (is /work mounted writable?)\n",
                "NOT_RUN",
            ),
            (1, "rebrew: cannot stage source /work/f.c\n", "NOT_RUN"),
            (1, "rebrew: no readable source file in: f.c\n", "NOT_RUN"),
            # The compiler's verdict, directly or through the wrapper, stays one.
            (2, "f.c(1) : error C2065: 'x' : undeclared identifier\n", "COMPILE_ERROR"),
            (1, "rebrew: compiler pipeline produced no ELF object\n", "COMPILE_ERROR"),
        ],
    )
    def test_a_compile_that_did_not_run_is_no_verdict(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        returncode: int,
        stderr: str,
        status: str,
    ) -> None:
        """A compiler that ran prints at least the source's name, and diagnostics when it
        rejects it; no object with no output, or with the wrapper's own failure, is NOT_RUN."""
        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.result import classify_compare_result
        from rebrew.compiler.toolchain import RunResult, ToolchainError

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            return RunResult(returncode, "", stderr, backend="unshare")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        monkeypatch.setattr("rebrew.compiler.compile.get_project_cache", lambda *a, **k: None)
        cfg: Any = SimpleNamespace(
            root=tmp_path,
            compiler_profile="msvc-6.0",
            compiler_command="",
            compiler_runner="",
            compiler_includes="",
            base_cflags="",
            compile_timeout=10,
            posix_style=False,
            cflags_presets={},
            cflags="",
            cflags_explicit=False,
        )
        src = tmp_path / "f.c"
        src.write_text("int f(void){return 1;}", encoding="utf-8")
        work = tmp_path / "w"
        work.mkdir()
        errors: list[Any] = []
        obj, err = compile_to_obj(cfg, src, [], work, use_cache=False, backend_errors=errors)
        assert obj is None
        if status == "NOT_RUN":
            # Without the recorded ToolchainError, classify_compare_result
            # below reads the NOT_RUN rows as COMPILE_ERROR, so a missing
            # backend_errors append silently flipped the asserted status.
            assert errors, "compile_to_obj recorded no backend error for a NOT_RUN row"
            error = errors[0]
            assert isinstance(error, ToolchainError) and error.retryable, error
        else:
            error = errors[0] if errors else None
        result = classify_compare_result(
            False, f"COMPILE_ERROR: {err}", None, None, None, error=error
        )
        assert result.status == status


# ---------------------------------------------------------------------------
# Linked single-function compare (padded shell + LINK.EXE oracle)
# ---------------------------------------------------------------------------


class TestLinkedCompare:
    def test_short_linked_slice_is_a_size_mismatch_not_a_stub(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A linked .text that ends inside the function is a link problem.

        The compiled body is not known to be short, so the STUB verdict
        ("the skeleton default was never implemented") must not replace it.
        """
        from bin_util import make_pe

        import rebrew.compiler.compile as compile_mod
        from rebrew.compiler import linked

        pad = 0x3F8
        target_body = bytes(range(1, 33))
        target = tmp_path / "game.exe"
        target.write_bytes(make_pe(b"\x90" * pad + target_body))
        source = tmp_path / "f.c"
        source.write_text("int f(void) { return 1; }\n")
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
        monkeypatch.setattr(linked, "linked_spec", lambda cfg, toolchain: (object(), ""))

        def compile_to_obj(cfg: Any, shell: Path, flags: Any, workdir: Path, **kw: Any) -> Any:
            obj = workdir / "f.obj"
            obj.write_bytes(b"")
            return obj, ""

        def link(cfg: Any, spec: Any, obj: str, dll: str, **kw: Any) -> tuple[bool, str]:
            # Section raw data ends 8 bytes into the function.
            Path(dll).write_bytes(make_pe(b"\x90" * pad + target_body[:4]))
            return True, ""

        monkeypatch.setattr(compile_mod, "compile_to_obj", compile_to_obj)
        monkeypatch.setattr(linked, "_link_obj_docker", link)
        result = linked.compile_and_compare_linked(
            cast("ProjectConfig", SimpleNamespace(target_binary=target)),
            source,
            target_body,
            "/O2",
            va=0x401000 + pad,
        )
        assert result.status == "SIZE_MISMATCH"
        assert "linked .text too short at pad 0x3f8" in result.message


class TestLinkedShell:
    """Pure helpers of compile_and_compare_linked."""

    SRC = "int f(void){\n    return 1;\n}\n"

    def test_shell_source_with_pad(self) -> None:
        from rebrew.compiler.compile import linked_shell_source

        shell = linked_shell_source(self.SRC, 0x8320)
        assert '#pragma data_seg(".text$A")' in shell
        assert "__rebrew_linked_pad[33568]" in shell  # 0x8320 as a decimal array size
        assert "#pragma data_seg()" in shell
        assert '#pragma code_seg(".text$B")' in shell
        assert "int f(void)" in shell
        # The pad block precedes the function block.
        assert shell.index(".text$A") < shell.index(".text$B")

    def test_shell_source_no_pad(self) -> None:
        from rebrew.compiler.compile import linked_shell_source

        shell = linked_shell_source(self.SRC, 0)
        assert "data_seg" not in shell  # MSVC rejects zero-length arrays
        assert '#pragma code_seg(".text$B")' in shell
        assert "int f(void)" in shell

    def test_linked_pad_size(self) -> None:
        from rebrew.compiler.compile import linked_pad_size

        assert linked_pad_size(0x9320, 0x1000) == 0x8320
        assert linked_pad_size(0x1000, 0x1000) == 0
        assert linked_pad_size(0x900, 0x1000) == -1  # function precedes section

    def test_extract_linked_slice(self) -> None:
        from rebrew.compiler.compile import extract_linked_slice

        dll = b"\x00" * 0x1000 + b"ABCDEF"  # .text raw offset 0x1000
        assert extract_linked_slice(dll, 0x1000, 0, 3) == b"ABC"
        assert extract_linked_slice(dll, 0x1000, 1, 3) == b"BCD"
        # Window beyond the DLL end → truncated slice (SIZE_MISMATCH path).
        assert extract_linked_slice(dll, 0x1000, 0, 99) == b"ABCDEF"
        assert extract_linked_slice(dll, 0x1000, 99, 3) == b""
        # Negative pad (function precedes section) must not wrap to earlier
        # bytes via Python negative indexing.
        assert extract_linked_slice(dll, 0x1000, -1, 3) == b""
        assert extract_linked_slice(dll, 0, -1, 3) == b""

    def test_section_for_va(self) -> None:
        from rebrew.compiler.compile import _section_for_va
        from rebrew.formats.binary_model import BinaryInfo, SectionInfo

        info = BinaryInfo(
            path=Path("/nonexistent.dll"),
            format="pe",
            image_base=0x10000000,
            sections={
                "text": SectionInfo(
                    name="text",
                    va=0x10001000,
                    size=0x23000,
                    file_offset=0x1000,
                    raw_size=0x23000,
                ),
                "data": SectionInfo(
                    name="data", va=0x10050000, size=0x1000, file_offset=0x24000, raw_size=0x1000
                ),
            },
        )
        assert _section_for_va(info, 0x10009320) is info.sections["text"]
        assert _section_for_va(info, 0x10050FFF) is info.sections["data"]
        assert _section_for_va(info, 0x10090000) is None


class TestLinkedLinkCmd:
    """build_linked_link_cmd docker argv construction (no docker required)."""

    def _spec(self) -> Any:
        from rebrew.compiler.toolchain import ToolchainSpec

        return ToolchainSpec(
            name="msvc-6.0",
            image="rebrew/msvc:6.0-win32",
            binary="cl",
            runtime="wine",
            flags_style="msvc",
            obj_ext=".obj",
            tool_root="/opt/msvc6.0/VC98/Bin",
            description="MSVC 6.0 (32-bit PE, C89) — docker image (wine inside)",
        )

    def test_cmd_shape_and_flags(self, monkeypatch) -> None:
        from rebrew.compiler.compile import build_linked_link_cmd

        monkeypatch.setattr("rebrew.compiler.linked.cached_image_digest", lambda *_a, **_k: "")

        cmd, _script = build_linked_link_cmd(
            self._spec(), base=0x10000000, obj_name="f.obj", out_name="out.dll", workdir="/tmp/w"
        )
        from rebrew.compiler.toolchain import docker_hardening_args

        hardening = docker_hardening_args()
        assert cmd[:3] == ["docker", "run", "--rm"]
        assert cmd[3 : 3 + len(hardening)] == hardening
        # Named so a timed-out run can be killed instead of leaking under dockerd.
        name_at = 3 + len(hardening)
        assert cmd[name_at] == "--name"
        assert cmd[name_at + 1].startswith("rebrew-link-")
        # The MSVC include/lib trees and LINK.EXE travel as env vars, never
        # spliced into the script body.
        assert cmd[name_at + 2] == "--env"
        assert cmd[name_at + 4] == "--env"
        assert cmd[name_at + 6] == "--env"
        assert cmd[name_at + 8 : name_at + 14] == [
            "-v",
            "/tmp/w:/work",
            "-w",
            "/work",
            "--entrypoint",
            "sh",
        ]
        assert cmd[name_at + 14 : name_at + 16] == ["--", "rebrew/msvc:6.0-win32"]
        # LINK flags: DLL / NOENTRY at the target base, /OPT:NOREF + /OPT:NOICF.
        args = cmd[name_at + 19 :]
        assert "/DLL" in args and "/NOENTRY" in args
        assert "/BASE:0x10000000" in args
        assert "/ALIGN:4096" in args and "/FILEALIGN:4096" in args
        assert "/OPT:NOREF" in args and "/OPT:NOICF" in args
        assert "/NODEFAULTLIB" in args
        assert "/OUT:out.dll" in args and "f.obj" in args
        assert args.index("/OUT:out.dll") < args.index("f.obj")

    @pytest.mark.parametrize(("ambient", "configured"), [("docker", "sbx"), ("sbx", "docker")])
    def test_link_uses_the_configured_backend(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ambient: str, configured: str
    ) -> None:
        from rebrew.compiler import linked
        from rebrew.compiler.toolchain import RunResult

        cmd: list[str] = []
        image_id = "sha256:" + "a" * 64
        output = tmp_path / "out.dll"
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", ambient)
        monkeypatch.setattr(linked, "containerd_image_id", lambda spec, backend: image_id)

        def run(argv: list[str], *args: Any) -> RunResult:
            cmd.extend(argv)
            output.touch()
            return RunResult(0, "", "", backend=configured)

        monkeypatch.setattr(linked, "run_compiler_container", run)
        cfg: Any = SimpleNamespace(execution_backend=configured)
        assert linked._link_obj_docker(
            cfg,
            self._spec(),
            "f.obj",
            str(output),
            base=0x10000000,
            workdir=tmp_path,
        ) == (True, "")
        assert {"--network=none", "--pull=never"} <= set(cmd)
        if configured == "sbx":
            assert cmd[0] == "nerdctl"
            assert {"--runtime=io.containerd.nerdbox.v1", "--snapshotter=erofs", image_id} <= set(
                cmd
            )
        else:
            assert cmd[0] == "docker"
            assert "--snapshotter=erofs" not in cmd

    def test_env_passed_as_docker_env_and_runs_link(self) -> None:
        from rebrew.compiler.compile import build_linked_link_cmd

        cmd, script = build_linked_link_cmd(
            self._spec(), base=0x10000000, obj_name="f.obj", out_name="out.dll", workdir="/tmp/w"
        )
        assert "wrapper-common.sh" in script
        assert 'rebrew_run "$REBREW_LINK_EXE" "$@"' in script
        # Values travel as `-e`, so a path with a space cannot split and a
        # `$(...)` cannot inject a command.
        assert "INCLUDE=Z:\\opt\\msvc6.0\\VC98\\Include" in cmd
        assert "LIB=Z:\\opt\\msvc6.0\\VC98\\Lib" in cmd
        assert "REBREW_LINK_EXE=/opt/msvc6.0/VC98/Bin/LINK.EXE" in cmd
        assert "msvc6.0" not in script

    def test_no_image_raises(self) -> None:
        from rebrew.compiler.compile import build_linked_link_cmd
        from rebrew.compiler.toolchain import ToolchainError, ToolchainSpec

        native = ToolchainSpec(name="mingw-16.2.0", image=None, binary="i686-w64-mingw32-gcc")
        try:
            build_linked_link_cmd(
                native, base=0x10000000, obj_name="f.o", out_name="o.dll", workdir="/tmp/w"
            )
        except ToolchainError as exc:
            assert "docker image" in str(exc)
        else:
            raise AssertionError("expected ToolchainError for image-less spec")


class TestLinkedSpec:
    def test_msvc_profile_resolves(self) -> None:
        from rebrew.compiler.compile import _linked_spec

        cfg: Any = SimpleNamespace(compiler_profile="msvc-6.0")
        spec, err = _linked_spec(cfg, None)
        assert spec is not None and spec.name == "msvc-6.0"
        assert err == ""

    def test_native_profile_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler import compile as compile_mod
        from rebrew.compiler.compile import _linked_spec
        from rebrew.compiler.toolchain_spec import ToolchainSpec

        # An image-less plugin spec has no image to run LINK.EXE in.  The
        # registry is published as a read-only proxy and is republished whole
        # by ``refresh_toolchain_registry``, so the reader's own binding is
        # what a test swaps, not the published map.
        monkeypatch.setattr(
            compile_mod,
            "toolchain_registry",
            SimpleNamespace(
                TOOLCHAINS={
                    **compile_mod.toolchain_registry.TOOLCHAINS,
                    "hostcc": ToolchainSpec(name="hostcc", image=None, binary="hostcc"),
                }
            ),
        )
        spec, err = _linked_spec(SimpleNamespace(compiler_profile="hostcc"), None)
        assert spec is None
        assert "host-native" in err

    def test_mingw_profile_rejected(self) -> None:
        """mingw-16.2.0 is image-backed but has no LINK.EXE; the linked compare
        drives MSVC's linkers only."""
        from rebrew.compiler.compile import _linked_spec

        spec, err = _linked_spec(SimpleNamespace(compiler_profile="mingw-16.2.0"), None)
        assert spec is None
        assert "MSVC toolchains only" in err

    def test_non_msvc_image_rejected(self) -> None:
        from rebrew.compiler.compile import _linked_spec

        cfg: Any = SimpleNamespace(compiler_profile="borland-5.5")
        spec, err = _linked_spec(cfg, None)
        assert spec is None
        assert "MSVC" in err


class TestRecompileHttpTimeout:
    def test_hostile_bases_fall_back_like_docker_path(self) -> None:
        """Negative/bool/non-finite/string bases must not shorten or unbound it.

        ``_recompile_http_timeout`` used to validate only after ``+ 120``:
        ``override=-5`` yielded 115s and ``10**30`` yielded an effectively
        unbounded client, while the docker path (:func:`finite_compile_timeout`)
        rejects both. The ``empty=0`` probe sentinel still means transport only.
        """
        from rebrew.compiler.compile import _recompile_http_timeout

        cfg = SimpleNamespace(compile_timeout=60)
        assert _recompile_http_timeout(cfg, override=2.9) == 122.9
        assert _recompile_http_timeout(cfg, override=0.5) == 120.5
        assert _recompile_http_timeout(cfg, override=-5) == 180.0
        assert _recompile_http_timeout(cfg, override=True) == 180.0
        assert _recompile_http_timeout(cfg, override=float("inf")) == 180.0
        assert _recompile_http_timeout(cfg, override=float("nan")) == 180.0
        assert _recompile_http_timeout(cfg, override=cast("Any", "30")) == 180.0
        assert _recompile_http_timeout(cfg, override=10**30) == 86_520.0
        assert _recompile_http_timeout(SimpleNamespace(compile_timeout=0), empty=0) == 120.0
        assert _recompile_http_timeout(SimpleNamespace(compile_timeout=30), empty=0) == 150.0
        assert _recompile_http_timeout(SimpleNamespace(compile_timeout=0)) == 180.0


class TestCompileBatchObjs:
    def _spec(self):
        from types import SimpleNamespace

        return SimpleNamespace(
            name="mingw-16.2.0",
            image="rebrew/mingw:16.2.0-win32",
            effective_arg_style="posix",
        )

    def test_single_invocation_many_objects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """N sources → one run_toolchain call, N objects collected."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        calls: list[list[str]] = []

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            calls.append(args)
            for i in (1, 2, 3):
                (workdir / f"f{i}.o").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        for i in (1, 2, 3):
            (tmp_path / f"f{i}.c").write_text("int f(void){return 1;}\n", encoding="utf-8")
        out, err = compile_batch_objs(
            self._spec(), ["f1.c", "f2.c", "f3.c"], ["-O2"], tmp_path, [], 60
        )
        assert err == ""
        assert sorted(out) == ["f1.c", "f2.c", "f3.c"]
        assert len(calls) == 1
        assert calls[0][:2] == ["-O2", "-c"]

    def test_group_failure_returns_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Nonzero exit → empty map + error (caller falls back per file)."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            return SimpleNamespace(returncode=1, stdout="", stderr="boom")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        out, err = compile_batch_objs(self._spec(), ["f1.c"], ["-O2"], tmp_path, [], 60)
        assert out == {}
        assert "boom" in err

    def test_declared_obj_ext_wins_over_arg_style_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A posix-style spec that emits .obj (mingw) collects .obj files.

        Ext comes from declared obj_ext, not arg-style default, else a
        mingw batch drops every object it made.
        """
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        spec = SimpleNamespace(
            name="mingw-16.2.0",
            image="rebrew/mingw:16.2.0-win32",
            effective_arg_style="posix",
            obj_ext=".obj",
        )

        def _fake_run_ext(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            (workdir / "f.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run_ext)
        (tmp_path / "f.c").write_text("int f(void){return 1;}\n", encoding="utf-8")
        out, err = compile_batch_objs(spec, ["f.c"], ["-O2"], tmp_path, [], 60)
        assert err == ""
        assert out == {"f.c": str(tmp_path / "f.obj")}

    def test_duplicate_stems_left_out(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """a/foo.c and b/FOO.c share one default object name in the workdir
        root, so neither joins the batch; the unique stem still does."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        calls: list[list[str]] = []

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            calls.append(args)
            for name in ("foo.o", "bar.o"):
                (workdir / name).write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        out, err = compile_batch_objs(
            self._spec(), ["a/foo.c", "b/FOO.c", "bar.c"], ["-O2"], tmp_path, [], 60
        )
        assert err == ""
        assert out == {"bar.c": str(tmp_path / "bar.o")}
        assert calls == [["-O2", "-c", "bar.c"]]

    @pytest.mark.parametrize("style", ["dos", "pipeline"])
    def test_exotic_style_refused(self, tmp_path: Path, style: str) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        spec = SimpleNamespace(name="x", image="img", effective_arg_style=style)
        out, err = compile_batch_objs(spec, ["f.c"], [], tmp_path, [], 60)
        assert out == {}
        assert "posix/msvc" in err

    def _msvc_spec(self):
        from types import SimpleNamespace

        return SimpleNamespace(
            name="msvc-6.0-sp5-pp",
            image="rebrew/msvc:6.0-sp5-pp-win32",
            effective_arg_style="msvc",
        )

    def test_msvc_small_cohort_stays_on_argv(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A short MSVC command stays an ordinary argument vector."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        calls: list[list[str]] = []

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            calls.append(list(args))
            for name in ("a.obj", "b.obj"):
                (workdir / name).write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        out, err = compile_batch_objs(self._msvc_spec(), ["a.c", "b.c"], ["/O2"], tmp_path, [], 60)
        assert err == ""
        assert set(out) == {"a.c", "b.c"}
        assert calls == [["/O2", "/c", "a.c", "b.c"]]
        assert list(tmp_path.glob("*.rsp")) == []

    def test_msvc_large_cohort_uses_response_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Thousands of MSVC filenames go in a response file, not the command line.

        The command Wine receives stays short and still names one real source,
        because the image wrapper rejects a command with no readable file.
        The file holds exactly the sources that left the command line, in
        order, including the ``./`` prefix on a name CL would otherwise read
        as a response file or an option, and MSVC quoting for a space.
        """
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        names = [f"tu_{i:04d}_{'x' * 80}.c" for i in range(400)]
        names.extend(["has space.c", "@lead.c"])
        calls: list[list[str]] = []

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            calls.append(list(args))
            for src in names:
                (workdir / f"{Path(src).stem}.obj").write_bytes(b"\x00")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        out, err = compile_batch_objs(self._msvc_spec(), names, ["/O2"], tmp_path, [], 60)
        assert err == ""
        assert set(out) == set(names)
        assert len(calls) == 1
        command = calls[0]
        assert len(subprocess.list2cmdline(command)) < 4096
        expected = ["/O2", "/c"] + [
            f"./{src}" if src.startswith(("@", "-")) else src for src in names
        ]
        assert command[:3] == ["/O2", "/c", expected[2]]
        assert len(command) == 4 and command[3].startswith("@")
        rsp = tmp_path / command[3][1:]
        displaced = expected[3:]
        assert rsp.read_text(encoding="utf-8") == "".join(
            subprocess.list2cmdline([arg]) + "\n" for arg in displaced
        )
        assert command[:3] + displaced == expected
        text = rsp.read_text(encoding="utf-8")
        assert '"has space.c"' in text
        assert "./@lead.c" in text

    def test_msvc_long_flags_keep_their_position_before_sources(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        flags = [f"/DVALUE{i:04d}=123456789" for i in range(2000)]
        calls: list[list[str]] = []

        def fake_run(spec, args, **kwargs):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", fake_run)
        compile_batch_objs(self._msvc_spec(), ["a.c", "b.c"], flags, tmp_path, [], 60)
        command = calls[0]
        assert len(command) == 3
        assert command[0].startswith("@") and command[1] == "a.c"
        assert command[2].startswith("@")
        assert (tmp_path / command[0][1:]).read_text() == "".join(
            subprocess.list2cmdline([arg]) + "\n" for arg in [*flags, "/c"]
        )
        assert (tmp_path / command[2][1:]).read_text() == "b.c\n"

    def test_msvc_response_write_failure_is_reported_before_invocation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import compile_batch_objs

        def fail_write(*args, **kwargs):
            raise PermissionError("read-only workdir")

        def unexpected(*args, **kwargs):
            pytest.fail("compiler invoked without its response file")

        monkeypatch.setattr(Path, "write_text", fail_write)
        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", unexpected)
        objs, error = compile_batch_objs(
            self._msvc_spec(), [f"tu{i:04d}.c" for i in range(4000)], [], tmp_path, [], 60
        )
        assert objs == {}
        assert "cannot write batch response file" in error

    def test_posix_large_cohort_stays_on_argv(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """POSIX batching keeps every source on the argument vector."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import compile_batch_objs

        names = [f"tu{i:04d}.c" for i in range(5000)]
        calls: list[list[str]] = []

        def _fake_run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            calls.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _fake_run)
        _out, err = compile_batch_objs(self._spec(), names, ["-O2"], tmp_path, [], 60)
        assert err == ""
        assert calls == [["-O2", "-c", *names]]
        assert list(tmp_path.glob("*.rsp")) == []


class TestBatchCacheParity:
    def test_identical_keys_both_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """_cache_key_for is the single computation: same inputs pin the
        same key regardless of which path wrote the entry."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import _cache_key_for

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        image_id = "sha256:" + "ab" * 32
        spec = SimpleNamespace(name="msvc-6.0", image="rebrew/msvc:6.0-win32", flags_style="msvc")
        cfg = SimpleNamespace(
            root=tmp_path, compiler_includes=tmp_path, compiler_command="CL.EXE", compiler_runner=""
        )

        def _key(source: str) -> str | None:
            return _cache_key_for(
                cfg,
                spec,
                source,
                "f.c",
                ["/O2"],
                tmp_path,
                None,
                ".c",
                image_id=image_id,
            )

        k1 = _key("int f(void){return 1;}\n")
        k2 = _key("int f(void){return 1;}\n")
        assert k1 is not None
        assert k1 == k2
        k3 = _key("int f(void){return 2;}\n")
        assert k3 != k1
        assert _key("int f(void){return 1;}\n") != _cache_key_for(
            cfg,
            spec,
            "int f(void){return 1;}\n",
            "f.c",
            ["/O2"],
            tmp_path,
            None,
            ".c",
            image_id="sha256:" + "cd" * 32,
        )
        assert (
            _cache_key_for(
                cfg,
                None,
                "int f(void){return 1;}\n",
                "f.c",
                ["/O2"],
                tmp_path,
                None,
                ".c",
            )
            is None
        )


_ID_A = "sha256:" + "aa" * 32
_ID_B = "sha256:" + "bb" * 32


class _RejectingCache:
    """A batch cache that fails the test if a changed tree publishes an object."""

    def get(self, key: str) -> bytes | None:
        del key
        return None

    def put(self, key: str, data: bytes) -> None:
        del key, data
        pytest.fail("a changed source tree must not publish an object")


class TestPinnedImageExecution:
    def test_start_failure_with_extraction_marker_is_still_not_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import compile as compiler
        from rebrew.compiler.toolchain import ToolchainError

        error = ToolchainError("cannot start /build/EXTRACT_ERROR/CL.EXE", kind="invocation")

        def unavailable(*args, **kwargs):
            raise error

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(compiler, "cached_image_digest", lambda *args, **kwargs: "")
        monkeypatch.setattr(compiler, "run_toolchain", unavailable)
        result = compiler.compile_and_compare(
            self._cfg(tmp_path), self._source(tmp_path), "_f", b"\xc3", [], use_cache=False
        )
        assert result.status == "NOT_RUN"
        assert result.error is error

    def _cfg(self, tmp_path: Path) -> Any:
        return SimpleNamespace(
            root=tmp_path,
            compiler_includes=tmp_path,
            base_cflags="/nologo",
            compile_timeout=3,
            compiler_command="CL.EXE",
            compiler_runner="",
            compiler_libs=tmp_path,
            compiler_profile="msvc-6.0",
            posix_style=False,
            msvc_env=dict,
        )

    def _source(self, tmp_path: Path) -> Path:
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        source = src_dir / "f.c"
        source.write_text("int f(void){return 1;}\n", encoding="utf-8")
        return source

    def _batch_staging_case(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        edit_header: Callable[[Path], None],
    ) -> tuple[Path, Any, list[Any]]:
        """Two sources that share h.h, with *edit_header* run while a source stages.

        The header is snapshotted before the sources stage and stays in
        place. The compile and cache writes fail the test, so only a
        discarded batch can return.
        """
        rev = tmp_path / "reversed"
        rev.mkdir()
        for name in ("a.c", "b.c"):
            (rev / name).write_text('#include "h.h"\n')
        header = rev / "h.h"
        header.write_text("old\n")
        read_bytes = Path.read_bytes

        def read_then_edit(path: Path) -> bytes:
            data = read_bytes(path)
            if path.name == "a.c" and path.parent.resolve() == rev.resolve():
                edit_header(header)
            return data

        monkeypatch.setattr(Path, "read_bytes", read_then_edit)
        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: _ID_A)
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_batch_objs",
            lambda *a, **k: pytest.fail("a changed source tree must not be compiled"),
        )
        _patch_posix_batch_toolchain(monkeypatch, profile="test", image="test")
        entries = [
            SimpleNamespace(filepath=name, toolchain="", cflags="", module="")
            for name in ("a.c", "b.c")
        ]
        cfg = _batch_cfg(tmp_path, rev, profile="test")
        return header, cfg, entries

    def test_tag_swap_publishes_the_id_that_ran(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A tag moved after admission must not retarget the run or the publish."""
        current = {"id": _ID_A}
        digest_calls = {"n": 0}
        refreshed: list[bool] = []
        ran: dict[str, str | None] = {}
        stored: dict[str, bytes] = {}

        def _digest(_image: str, **_kwargs: object) -> str:
            digest_calls["n"] += 1
            refreshed.append(_kwargs.get("refresh") is True)
            return current["id"]

        def _run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            del spec, args, timeout, mounts
            ran["image_id"] = image_id
            current["id"] = _ID_B
            (workdir / "f.obj").write_bytes(b"from-" + image_id.encode())
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        class _Cache:
            def get(self, key: str) -> bytes | None:
                return stored.get(key)

            def put(self, key: str, data: bytes) -> None:
                stored[key] = data

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", _digest)
        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _run)
        source = self._source(tmp_path)
        work = tmp_path / "w1"
        work.mkdir()
        obj, err = compile_to_obj(
            cast("ProjectConfig", self._cfg(tmp_path)), source, ["/O2"], work, cache=_Cache()
        )
        assert err == "" and obj is not None
        assert ran["image_id"] == _ID_A
        assert digest_calls["n"] == 1
        assert refreshed == [True]
        assert list(stored.values()) == [b"from-" + _ID_A.encode()]
        key_a = next(iter(stored))

        def _run_b(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            del spec, args, timeout, mounts
            ran["image_id"] = image_id
            (workdir / "f.obj").write_bytes(b"from-" + image_id.encode())
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _run_b)
        work2 = tmp_path / "w2"
        work2.mkdir()
        obj2, err = compile_to_obj(
            cast("ProjectConfig", self._cfg(tmp_path)), source, ["/O2"], work2, cache=_Cache()
        )
        assert err == "" and obj2 is not None
        assert ran["image_id"] == _ID_B
        assert Path(obj2).read_bytes() == b"from-" + _ID_B.encode()
        assert stored[key_a] == b"from-" + _ID_A.encode()
        assert len(stored) == 2

    def test_missing_inspect_compiles_uncached(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No image id: run the tag, and do not read or write the cache."""
        gets: list[str] = []
        puts: list[str] = []
        ran: dict[str, str | None] = {}

        def _digest(_image: str, **_kwargs: object) -> str:
            return ""

        def _run(spec, args, *, workdir, timeout, mounts=None, image_id=None):
            del spec, args, timeout, mounts
            ran["image_id"] = image_id
            (workdir / "f.obj").write_bytes(b"fresh")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        class _Cache:
            def get(self, key: str) -> bytes:
                gets.append(key)
                return b"stale"

            def put(self, key: str, data: bytes) -> None:
                puts.append(key)

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", _digest)
        monkeypatch.setattr("rebrew.compiler.compile.run_toolchain", _run)
        source = self._source(tmp_path)
        work = tmp_path / "w"
        work.mkdir()
        obj, err = compile_to_obj(
            cast("ProjectConfig", self._cfg(tmp_path)), source, ["/O2"], work, cache=_Cache()
        )
        assert err == "" and obj is not None
        assert Path(obj).read_bytes() == b"fresh"
        assert ran["image_id"] is None
        assert gets == []
        assert puts == []

    def test_batch_keeps_the_admitted_id_across_key_and_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Probe, container, and publish share the first admitted id."""
        from rebrew.compiler.compile import _cache_key_for, precompile_batch

        rev = tmp_path / "reversed"
        rev.mkdir()
        for name in ("a.c", "b.c"):
            (rev / name).write_text(f"int {name[0]}(void){{return 1;}}\n", encoding="utf-8")
        state = {"n": 0, "run": None, "ids": []}
        stored: dict[str, bytes] = {}

        def _digest(_image: str, **_kwargs: object) -> str:
            state["n"] += 1
            return _ID_A if state["n"] == 1 else _ID_B

        real_key = _cache_key_for

        def _key(*args: Any, **kwargs: Any) -> str | None:
            state["ids"].append(kwargs.get("image_id"))
            return real_key(*args, **kwargs)

        def _batch(spec, src_names, flags, workdir, mounts, timeout, image_id=None):
            del spec, flags, mounts, timeout
            state["run"] = image_id
            out = {}
            for src in src_names:
                obj = workdir / (Path(src).stem + ".o")
                obj.write_bytes(b"batch")
                out[src] = str(obj)
            return out, ""

        class _Cache:
            def get(self, key: str) -> None:
                return None

            def put(self, key: str, data: bytes) -> None:
                stored[key] = data

        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", _digest)
        monkeypatch.setattr("rebrew.compiler.compile._cache_key_for", _key)
        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _batch)
        _patch_posix_batch_toolchain(monkeypatch)
        entries = [
            SimpleNamespace(filepath="a.c", toolchain="", cflags="", module=""),
            SimpleNamespace(filepath="b.c", toolchain="", cflags="", module=""),
        ]
        cfg = _batch_cfg(tmp_path, rev)
        out = precompile_batch(cfg, entries, cache=_Cache())
        assert len(out) == 2
        assert state["n"] == 1
        assert state["run"] == _ID_A
        assert state["ids"]
        assert set(state["ids"]) == {_ID_A}
        assert stored
        assert all(value == b"batch" for value in stored.values())

    def test_threaded_groups_each_run_exactly_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every flag group runs once with default_jobs=2; odd group counts too.

        ``precompile_batch`` fans groups out over ``interruptible_pool`` and
        merges results by ``id(entry)`` in submission order; a group dropped,
        duplicated, or published under a sibling group's id would silently
        lose or misattribute objects.  Five groups on two workers (more
        groups than workers) plus a repeat pass prove the threaded path ran
        and no id leaked between passes.
        """
        import threading

        from rebrew.compiler.compile import precompile_batch

        rev = tmp_path / "reversed"
        rev.mkdir()
        # Five flag groups of two distinct files each (a group batches only
        # with at least two staged sources).
        names = [f"g{i}.c" for i in range(10)]
        for name in names:
            (rev / name).write_text(f"int {name[0]}(void){{return 1;}}\n", encoding="utf-8")
        ran: list[tuple[str, ...]] = []
        ran_lock = threading.Lock()
        worker_threads: set[int] = set()

        def _batch(spec, src_names, flags, workdir, mounts, timeout, image_id=None):
            del spec, flags, mounts, timeout, image_id
            with ran_lock:
                ran.append(tuple(src_names))
                worker_threads.add(threading.get_ident())
            out = {}
            for src in src_names:
                obj = workdir / (Path(src).stem + ".o")
                obj.write_bytes(b"batch-" + Path(src).stem.encode())
                out[src] = str(obj)
            return out, ""

        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: _ID_A)
        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _batch)
        _patch_posix_batch_toolchain(monkeypatch, keep_cflags=True)
        for _pass in range(2):
            ran.clear()
            worker_threads.clear()
            entries = [
                SimpleNamespace(filepath=name, toolchain="", cflags=f"/DGRP{i // 2}", module="")
                for i, name in enumerate(names)
            ]
            cfg = _batch_cfg(tmp_path, rev, default_jobs=2)
            out = precompile_batch(cfg, entries, cache=None)
            assert len(out) == len(entries), out
            assert sorted(ran) == sorted((names[2 * i], names[2 * i + 1]) for i in range(5))
            assert len(worker_threads) >= 2, worker_threads
            for entry in entries:
                assert Path(out[id(entry)]).is_file()

    def test_threaded_merge_order_is_submission_not_completion(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The merged dict's insertion order is group submission order.

        ``_compile_group`` sleeps inversely to its group index, so groups
        finish in reverse order; merging in completion order
        (``as_completed``) would replay differently on every run.  The
        merge walks the future map in submission order, so the result
        order is a pure function of the entry list.
        """
        import time

        from rebrew.compiler.compile import precompile_batch

        rev = tmp_path / "reversed"
        rev.mkdir()
        names = [f"g{i}.c" for i in range(6)]
        for name in names:
            (rev / name).write_text(f"int {name[0]}(void){{return 1;}}\n", encoding="utf-8")

        def _batch(spec, src_names, flags, workdir, mounts, timeout, image_id=None):
            del spec, flags, mounts, timeout, image_id
            # First group (g0/g1) finishes last.
            delay = 0.05 if src_names[0] == "g0.c" else 0.0
            time.sleep(delay)
            out = {}
            for src in src_names:
                obj = workdir / (Path(src).stem + ".o")
                obj.write_bytes(b"batch-" + Path(src).stem.encode())
                out[src] = str(obj)
            return out, ""

        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: _ID_A)
        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _batch)
        _patch_posix_batch_toolchain(monkeypatch, keep_cflags=True)
        entries = [
            SimpleNamespace(filepath=name, toolchain="", cflags=f"/DGRP{i // 2}", module="")
            for i, name in enumerate(names)
        ]
        cfg = _batch_cfg(tmp_path, rev, default_jobs=3)
        out = precompile_batch(cfg, entries, cache=None)
        assert len(out) == len(entries), out
        # Submission order: group 0's entries first, even though it
        # finished last; within a group, staging order.
        assert list(out) == [id(e) for e in entries]

    def test_batch_discards_tree_changed_during_staging(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import precompile_batch

        def edit(header: Path) -> None:
            # Runs once for the cache key and once while staging. Each run
            # changes the size: two equal writes can share one clock tick.
            header.write_text(header.read_text(encoding="utf-8") + "new\n", encoding="utf-8")

        header, cfg, entries = self._batch_staging_case(tmp_path, monkeypatch, edit)
        assert precompile_batch(cfg, entries, cache=_RejectingCache()) == {}
        assert header.read_text() == "old\nnew\nnew\n"

    def test_batch_discards_ctime_only_change_during_staging(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A same-size rewrite that restores mtime is still a changed tree."""
        import os

        from rebrew.compiler.compile import precompile_batch

        def edit(header: Path) -> None:
            before = header.stat()
            header.write_text("new\n", encoding="utf-8")
            os.utime(header, ns=(before.st_atime_ns, before.st_mtime_ns))
            after = header.stat()
            assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
                before.st_mtime_ns,
                before.st_size,
                before.st_ino,
            )
            assert after.st_ctime_ns != before.st_ctime_ns

        header, cfg, entries = self._batch_staging_case(tmp_path, monkeypatch, edit)
        assert precompile_batch(cfg, entries, cache=_RejectingCache()) == {}
        assert header.read_text() == "new\n"

    def test_missing_pinned_image_is_not_pulled_or_cached(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A vanished admitted id fails once. No tag retry and no cache write."""
        import rebrew.compiler.toolchain as toolchain_mod
        from rebrew.compiler.toolchain import TOOLCHAINS

        calls: list[list[str]] = []
        puts: list[str] = []
        presence: list[str] = []
        tag = TOOLCHAINS["msvc-6.0"].image
        assert tag is not None

        def _digest(_image: str, **_kwargs: object) -> str:
            return _ID_A

        def _run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            del kwargs
            calls.append(list(cmd))
            return SimpleNamespace(
                returncode=125,
                stdout="",
                stderr=f"Unable to find image '{_ID_A}' locally",
            )

        def _present(image_tag: str) -> bool:
            presence.append(image_tag)
            return False

        class _Cache:
            def get(self, key: str) -> bytes | None:
                del key
                return None

            def put(self, key: str, data: bytes) -> None:
                del data
                puts.append(key)

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", _digest)
        monkeypatch.setattr(toolchain_mod, "docker_available", lambda: True)
        monkeypatch.setattr(toolchain_mod, "image_present", _present)
        monkeypatch.setattr(toolchain_mod, "run_process_group", _run)
        source = self._source(tmp_path)
        work = tmp_path / "w"
        work.mkdir()
        obj, err = compile_to_obj(
            cast("ProjectConfig", self._cfg(tmp_path)), source, ["/O2"], work, cache=_Cache()
        )
        assert obj is None
        assert "Unable to find image" in err
        assert puts == []
        assert presence == []
        assert len(calls) == 1
        argv = calls[0]
        assert argv[1] == "run"
        assert "--pull=never" in argv
        assert "--network=none" in argv
        assert _ID_A in argv
        assert tag not in argv


class TestBatchGroupKey:
    def test_different_include_dirs_do_not_batch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import precompile_batch

        rev = tmp_path / "reversed"
        rev.mkdir()
        for name in ("a.c", "b.c"):
            (rev / name).write_text("#include <x.h>\n")
        entries = [
            SimpleNamespace(filepath=name, toolchain="", cflags=flags, module="")
            for name, flags in (("a.c", "-Ione"), ("b.c", "-Itwo"))
        ]
        spec = SimpleNamespace(
            name="test", image="test", effective_arg_style="posix", flags_style="posix"
        )
        monkeypatch.setattr("rebrew.compiler.compile.recompile_url", lambda _: None)
        monkeypatch.setattr("rebrew.compiler.compile.cached_image_digest", lambda *_a, **_k: _ID_A)
        monkeypatch.setattr(
            "rebrew.compiler.compile.toolchain_registry", SimpleNamespace(TOOLCHAINS={"test": spec})
        )
        monkeypatch.setattr(
            "rebrew.compiler.overrides.resolve_compile_overrides",
            lambda cfg, path, tc, flags, mod: ("test", flags),
        )
        monkeypatch.setattr(
            "rebrew.compiler.compile.compile_batch_objs",
            lambda *a, **k: pytest.fail("different include paths must not share a compile"),
        )
        cfg = _batch_cfg(tmp_path, rev, profile="test")
        assert precompile_batch(cfg, entries) == {}

    def test_preserves_include_dirs_and_order(self) -> None:
        from rebrew.compiler.compile import _batch_group_key

        assert _batch_group_key("", "/O2 /Gd /Ifoo") != _batch_group_key("", "/Gd /O2 /Ibar")
        assert _batch_group_key("", "/Ifoo /Ibar") != _batch_group_key("", "/Ibar /Ifoo")
        assert _batch_group_key("", "/O1 /Gd") != _batch_group_key("", "/O2 /Gd")
        assert _batch_group_key("a", "/O2") != _batch_group_key("b", "/O2")

    def test_posix_include_prefix_preserved(self) -> None:
        from rebrew.compiler.compile import _batch_group_key

        assert _batch_group_key("", "-O2 -Ifoo") != _batch_group_key("", "-O2 -Ibar")

    def test_two_token_include_matches_attached_form(self) -> None:
        from rebrew.compiler.compile import _batch_group_key

        assert _batch_group_key("", "/O2 /I ../Units") != _batch_group_key("", "/O2 /I ../Other")
        assert _batch_group_key("", "/O2 /I ../Units") == _batch_group_key("", "/O2 /I../Units")
        assert _batch_group_key("", "/O2 /I ../Units") != _batch_group_key("", "/O2 /O1")


class TestPrecompileBatchParallel:
    @pytest.mark.parametrize(
        ("group_sizes", "jobs", "expected_sizes"),
        [
            ([128] * 40, 80, [64] * 80),
            ([64] * 79, 80, [32, 32] + [64] * 78),
            ([640], 80, [8] * 80),
        ],
    )
    def test_chunk_sizing_uses_total_pool_demand(
        self, tmp_path: Path, group_sizes: list[int], jobs: int, expected_sizes: list[int]
    ) -> None:
        from rebrew.compiler.compile import _plan_batch_chunks

        groups = {}
        for group_index, size in enumerate(group_sizes):
            key = ("fixture", f"-DGROUP={group_index}", tmp_path)
            groups[key] = [SimpleNamespace(filepath=f"unit{index:04}.c") for index in range(size)]
            # Multiple bindings from one TU must stay together.
            groups[key].insert(1, SimpleNamespace(filepath="unit0000.c"))

        chunks = _plan_batch_chunks(groups, max_workers=jobs)

        assert (
            sorted(len({entry.filepath for entry in chunk}) for *_, chunk in chunks)
            == expected_sizes
        )
        observed = {key: [] for key in groups}
        for compiler, flags, folder, chunk in chunks:
            if chunk[0].filepath == "unit0000.c":
                assert chunk[1].filepath == "unit0000.c"
            observed[compiler, flags, folder].extend(chunk)
        assert observed == groups

    @pytest.mark.parametrize(
        ("jobs", "workers", "sizes"),
        [(None, 2, [16, 16]), (1, 1, [32]), (4, 4, [8, 8, 8, 8]), (80, 4, [8, 8, 8, 8])],
    )
    def test_explicit_jobs_controls_chunks_and_pool(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        jobs: int | None,
        workers: int,
        sizes: list[int],
    ) -> None:
        from rebrew.compiler import compile as compiler

        rev = tmp_path / "src"
        rev.mkdir()
        entries = []
        for index in range(32):
            name = f"unit{index:02}.c"
            (rev / name).write_text(f"int value_{index};\n")
            entries.append(SimpleNamespace(filepath=name, toolchain="", cflags="-O2", module=""))

        actual_sizes: list[int] = []
        actual_workers: list[int] = []
        original_pool = compiler.interruptible_pool

        def pool(count: int) -> Any:
            actual_workers.append(count)
            return original_pool(count)

        def batch(
            _spec: Any,
            sources: list[str],
            _flags: list[str],
            workdir: Path,
            _mounts: list[tuple[str, str]],
            _timeout: int,
            image_id: str | None = None,
        ) -> tuple[dict[str, str], str]:
            del image_id
            actual_sizes.append(len(sources))
            objects = {}
            for source in sources:
                obj = workdir / (Path(source).stem + ".o")
                obj.write_bytes(b"fixture object")
                objects[source] = str(obj)
            return objects, ""

        monkeypatch.setattr(compiler, "interruptible_pool", pool)
        monkeypatch.setattr(compiler, "compile_batch_objs", batch)
        _patch_posix_batch_toolchain(monkeypatch, keep_cflags=True)
        cfg = _batch_cfg(tmp_path, rev, default_jobs=2)
        lasting: list[Path] = []
        try:
            keywords = {} if jobs is None else {"jobs": jobs}
            out = compiler.precompile_batch(cfg, entries, lasting=lasting, **keywords)
            assert set(out) == {id(entry) for entry in entries}
            assert sorted(actual_sizes) == sizes
            assert actual_workers == [workers]
            assert cfg.default_jobs == 2
        finally:
            compiler.cleanup_batch_obj_dirs(only=lasting)

    def test_banded_groups_match_serial_and_run_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Banded batch groups must equal the serial run, group for group.

        ``precompile_batch`` fans flag groups over ``interruptible_pool``
        and merges in completion order; a group dropped, run twice, or
        merged under a sibling's flags would hand verify the wrong
        object (or none) for its entries.  The banded run must really
        use worker threads (else it compares the serial path with
        itself), every entry of every batchable group must come back
        exactly once with its own group's bytes, and the result keys
        must match the ``default_jobs=1`` run.
        """
        import threading

        from rebrew.compiler.compile import cleanup_batch_obj_dirs, precompile_batch

        rev = tmp_path / "src"
        rev.mkdir()
        names = ["a1.c", "a2.c", "b1.c", "b2.c", "solo.c"]
        for name in names:
            (rev / name).write_text(f"int {Path(name).stem}(void){{return 1;}}\n", encoding="utf-8")

        def _fake_batch(spec, src_names, flags, workdir, mounts, timeout, image_id=None):
            out = {}
            for src in src_names:
                obj = workdir / (Path(src).stem + ".o")
                # Bytes carry the flags this group was compiled with, so a
                # sibling's flags on this group's object fail below.
                obj.write_bytes(b" ".join(f.encode() for f in flags) or b"noflags")
                out[src] = str(obj)
            return out, ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _fake_batch)
        _patch_posix_batch_toolchain(monkeypatch, keep_cflags=True)

        def _entry(name: str, cflags: str):
            return SimpleNamespace(filepath=name, toolchain="", cflags=cflags, module="")

        entries = [
            _entry("a1.c", "-O1"),
            _entry("a2.c", "-O1"),
            _entry("b1.c", "-O2"),
            _entry("b2.c", "-O2"),
            _entry("solo.c", "-Os"),
        ]
        main_thread = threading.get_ident()
        serial_keys: set[int] | None = None
        for jobs in (2, 1):
            worker_threads: set[int] = set()
            seen_groups: list[tuple[str, ...]] = []
            lock = threading.Lock()
            real_batch = _fake_batch

            def _spy(
                spec,
                src_names,
                flags,
                workdir,
                mounts,
                timeout,
                image_id=None,
                *,
                _threads=worker_threads,
                _seen=seen_groups,
                _lock=lock,
                _real=real_batch,
            ):
                with _lock:
                    _threads.add(threading.get_ident())
                    _seen.append(tuple(src_names))
                return _real(spec, src_names, flags, workdir, mounts, timeout, image_id)

            monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _spy)
            cfg = _batch_cfg(tmp_path, rev, default_jobs=jobs)
            reported: list[Path] = []
            out = precompile_batch(cfg, entries, lasting=reported)
            try:
                assert sorted(seen_groups) == [("a1.c", "a2.c"), ("b1.c", "b2.c")]
                # Planted fault: dropping the first group must fail the every-job compare.
                assert sorted(seen_groups) != [("b1.c", "b2.c")]
                if jobs > 1:
                    assert worker_threads - {main_thread}, "banded run used no worker threads"
                assert set(out) == {
                    id(entries[0]),
                    id(entries[1]),
                    id(entries[2]),
                    id(entries[3]),
                }
                for e in entries[:2]:
                    assert b"O1" in Path(out[id(e)]).read_bytes()
                    assert b"O2" not in Path(out[id(e)]).read_bytes()
                for e in entries[2:4]:
                    assert b"O2" in Path(out[id(e)]).read_bytes()
                    assert b"O1" not in Path(out[id(e)]).read_bytes()
                if jobs > 1:
                    serial_keys = set(out)
                else:
                    assert set(out) == serial_keys
            finally:
                cleanup_batch_obj_dirs(only=reported)
        assert serial_keys is not None

    def test_threaded_shared_file_fanout_matches_serial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two entries on one file across two groups: each keeps its group's object.

        A shared ``.c`` stages once but must fan out to every entry naming
        it; dropping the second entry of a staged file (or keying the fan-out
        by file instead of entry) would hand one entry no object -- or the
        sibling group's bytes -- under the threaded merge.  Serial and banded
        runs must return the same ids with the same flags-derived bytes, and
        the banded run must really use worker threads.
        """
        import threading

        from rebrew.compiler.compile import cleanup_batch_obj_dirs, precompile_batch

        rev = tmp_path / "src"
        rev.mkdir()
        for name in ("shared.c", "a.c", "b.c"):
            (rev / name).write_text(f"int {Path(name).stem}(void){{return 1;}}\n", encoding="utf-8")

        def _fake_batch(spec, src_names, flags, workdir, mounts, timeout, image_id=None):
            out = {}
            for src in src_names:
                obj = workdir / (Path(src).stem + ".o")
                obj.write_bytes(b" ".join(f.encode() for f in flags) or b"noflags")
                out[src] = str(obj)
            return out, ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _fake_batch)
        _patch_posix_batch_toolchain(monkeypatch, keep_cflags=True)

        def _entry(name: str, cflags: str, symbol: str) -> Any:
            return SimpleNamespace(
                filepath=name, toolchain="", cflags=cflags, module="", symbol=symbol
            )

        entries = [
            _entry("shared.c", "-O1", "first"),
            _entry("shared.c", "-O1", "second"),
            _entry("a.c", "-O1", "a"),
            _entry("shared.c", "-O2", "other_group"),
            _entry("b.c", "-O2", "b"),
        ]
        main_thread = threading.get_ident()
        seen_by_jobs: dict[int, list[tuple[str, ...]]] = {}
        bytes_by_jobs: dict[int, dict[int, bytes]] = {}
        for jobs in (2, 1):
            worker_threads: set[int] = set()
            seen_groups: list[tuple[str, ...]] = []
            lock = threading.Lock()
            real_batch = _fake_batch

            def _spy(
                spec,
                src_names,
                flags,
                workdir,
                mounts,
                timeout,
                image_id=None,
                *,
                _threads=worker_threads,
                _seen=seen_groups,
                _lock=lock,
                _real=real_batch,
            ):
                with _lock:
                    _threads.add(threading.get_ident())
                    _seen.append(tuple(src_names))
                return _real(spec, src_names, flags, workdir, mounts, timeout, image_id)

            monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _spy)
            cfg = _batch_cfg(tmp_path, rev, default_jobs=jobs)
            reported: list[Path] = []
            out = precompile_batch(cfg, entries, lasting=reported)
            try:
                assert sorted(seen_groups) == [("a.c", "shared.c"), ("b.c", "shared.c")]
                # Planted fault: staging shared.c once per group must not
                # collapse its two -O1 entries into one result.
                assert {id(entries[0]), id(entries[1])} <= set(out)
                if jobs > 1:
                    assert worker_threads - {main_thread}, "banded run used no worker threads"
                got = {e.symbol: Path(out[id(e)]).read_bytes() for e in entries}
                assert b"O1" in got["first"] and b"O2" not in got["first"]
                assert b"O1" in got["second"] and b"O2" not in got["second"]
                assert b"O1" in got["a"] and b"O2" not in got["a"]
                assert b"O2" in got["other_group"] and b"O1" not in got["other_group"]
                assert b"O2" in got["b"] and b"O1" not in got["b"]
                seen_by_jobs[jobs] = list(seen_groups)
                bytes_by_jobs[jobs] = got
            finally:
                cleanup_batch_obj_dirs(only=reported)
        # Serial (jobs=1) staging order is deterministic; the banded run
        # may complete groups in either order, but both must stage the
        # same groups. Byte equality (below) is order-independent.
        assert seen_by_jobs[1] == [("a.c", "shared.c"), ("b.c", "shared.c")]
        assert sorted(seen_by_jobs[2]) == sorted(seen_by_jobs[1])
        assert bytes_by_jobs[2] == bytes_by_jobs[1]


class TestPrecompileBatchCleanup:
    def test_partial_batch_returns_only_objects_emitted_by_this_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler import compile as compiler
        from rebrew.compiler.toolchain import RunResult

        rev = tmp_path / "src"
        rev.mkdir()
        (rev / "failed.c").write_text("#error failed\n", encoding="utf-8")
        (rev / "ok.c").write_text("int ok(void) { return 0; }\n", encoding="utf-8")
        stale = rev / "failed.obj"
        stale.write_bytes(b"previous compile")
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=rev,
            compiler_profile="msvc-6.0",
            compiler_includes="",
            compile_timeout=3,
            base_cflags="/nologo /c",
        )
        failed = SimpleNamespace(filepath="failed.c", module="GAME", cflags="", toolchain="")
        ok = SimpleNamespace(filepath="ok.c", module="GAME", cflags="", toolchain="")

        def build(spec, args, *, workdir, **kwargs):
            assert not (workdir / stale.name).exists()
            (workdir / "ok.obj").write_bytes(b"new object")
            return RunResult(2, "", "failed.c: fatal error C1189", "docker")

        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)
        monkeypatch.setattr(compiler, "cached_image_digest", lambda *args, **kw: "")
        monkeypatch.setattr(compiler, "run_toolchain", build)
        lasting: list[Path] = []
        try:
            results = compiler.precompile_batch(cfg, [failed, ok], lasting=lasting)
            assert set(results) == {id(ok)}
            assert Path(results[id(ok)]).read_bytes() == b"new object"
            assert stale.read_bytes() == b"previous compile"
        finally:
            compiler.cleanup_batch_obj_dirs(only=lasting)

    def test_group_workdir_removed_after_compile(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Staged source trees must not accumulate across batch groups."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import cleanup_batch_obj_dirs, precompile_batch
        from rebrew.compiler.temp_dirs import writable_temp_dir as _real_wtd

        rev = tmp_path / "reversed"
        rev.mkdir()
        for name in ("a.c", "b.c"):
            (rev / name).write_text(f"int {name[0]}(void){{return 1;}}\n", encoding="utf-8")
        nested = rev / "nested"
        nested.mkdir()
        (nested / "c.c").write_text("int c(void){return 1;}\n", encoding="utf-8")

        workdirs: list[Path] = []
        lasting_dirs: list[Path] = []

        def _tracking_wtd(prefix: str) -> Path:
            d = _real_wtd(prefix)
            if prefix.startswith("rebrew_batch_objs"):
                lasting_dirs.append(d)
            elif prefix.startswith("rebrew_batch_"):
                workdirs.append(d)
            return d

        monkeypatch.setattr("rebrew.compiler.temp_dirs.writable_temp_dir", _tracking_wtd)

        def _fake_batch(spec, src_names, flags, workdir, mounts, timeout, image_id=None):
            assert src_names == ["a.c", "b.c"]
            out = {}
            for src in src_names:
                obj = workdir / (Path(src).stem + ".o")
                obj.write_bytes(b"\x90")
                out[src] = str(obj)
            return out, ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _fake_batch)
        _patch_posix_batch_toolchain(monkeypatch)

        entries = [
            SimpleNamespace(filepath="a.c", toolchain="", cflags="", module=""),
            SimpleNamespace(filepath="b.c", toolchain="", cflags="", module=""),
            SimpleNamespace(filepath="nested/c.c", toolchain="", cflags="", module=""),
        ]
        cfg = _batch_cfg(tmp_path, rev)
        reported: list[Path] = []
        out = precompile_batch(cfg, entries, lasting=reported)
        assert len(out) == 2
        assert id(entries[2]) not in out
        assert workdirs, "expected at least one staged group workdir"
        for wd in workdirs:
            assert not wd.exists(), f"staged workdir leaked: {wd}"
        for path in out.values():
            assert Path(path).is_file()
        assert reported == lasting_dirs, "the caller must learn which dirs it owns"
        cleanup_batch_obj_dirs(only=reported)
        for ld in lasting_dirs:
            assert not ld.exists(), f"lasting obj dir leaked: {ld}"

    def test_scoped_cleanup_leaves_another_runs_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A pass may only sweep the dirs its own precompile created.

        An interrupted pass leaves workers reading its published .obj files;
        the next pass's cleanup must not delete those dirs.  The atexit sweep
        remains their owner.
        """
        import rebrew.compiler.compile as compile_mod

        own = tmp_path / "own_objs"
        other = tmp_path / "other_objs"
        own.mkdir()
        other.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [own, other])

        compile_mod.cleanup_batch_obj_dirs(only=[own])
        assert not own.exists()
        assert other.is_dir(), "another run's in-flight batch dir was deleted"
        assert [other] == compile_mod._BATCH_OBJ_DIRS

        compile_mod.cleanup_batch_obj_dirs()
        assert not other.exists()
        assert compile_mod._BATCH_OBJ_DIRS == []

    def test_cleanup_retains_busy_dirs_for_retry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed remove must leave the path tracked for the next cleanup."""
        import rebrew.compiler.compile as compile_mod

        busy = tmp_path / "busy_objs"
        busy.mkdir()
        gone = tmp_path / "gone_objs"
        gone.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [busy, gone])

        def _remove(path: Path, retries: int = 5, delay: float = 0.2) -> None:
            if path == busy:
                raise OSError("Device or resource busy")
            path.rmdir()

        monkeypatch.setattr("rebrew.compiler.temp_dirs.remove_temp_dir", _remove)
        compile_mod.cleanup_batch_obj_dirs()
        assert [busy] == compile_mod._BATCH_OBJ_DIRS
        assert busy.is_dir()
        assert not gone.exists()

    def test_discard_requeues_a_per_compile_sandbox_that_stays_busy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A per-compile sandbox whose removal keeps failing stays tracked."""
        import rebrew.compiler.compile as compile_mod

        busy = tmp_path / "rebrew_cmp_busy"
        busy.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [])
        monkeypatch.setattr(compile_mod, "_BATCH_ATEXIT_REGISTERED", False)
        registered: list[tuple] = []
        monkeypatch.setattr(
            compile_mod.atexit, "register", lambda fn, *a: registered.append((fn, a))
        )

        def _remove(path: Path, retries: int = 5, delay: float = 0.2) -> None:
            raise OSError("Device or resource busy")

        monkeypatch.setattr("rebrew.compiler.temp_dirs.remove_temp_dir", _remove)
        compile_mod.discard_temp_dir(busy)
        assert [busy] == compile_mod._BATCH_OBJ_DIRS
        assert registered and registered[0][0] is compile_mod._cleanup_at_exit

    def test_discard_logs_the_deferred_removal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A busy sandbox deferred to the retry queue is named, not silent."""
        import logging

        import rebrew.compiler.compile as compile_mod

        busy = tmp_path / "rebrew_cmp_busy_log"
        busy.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [])
        monkeypatch.setattr(
            "rebrew.compiler.temp_dirs.remove_temp_dir",
            lambda path, retries=5, delay=0.2: (_ for _ in ()).throw(
                OSError("Device or resource busy")
            ),
        )
        with caplog.at_level(logging.DEBUG, logger="rebrew.compiler.compile"):
            compile_mod.discard_temp_dir(busy)
        assert str(busy) in caplog.text
        assert "still busy" in caplog.text

    def test_discard_leaves_no_handle_when_the_remove_succeeds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The common path removes the dir and tracks nothing."""
        import rebrew.compiler.compile as compile_mod

        sandbox = tmp_path / "rebrew_cmp_ok"
        sandbox.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [])
        compile_mod.discard_temp_dir(sandbox)
        assert not sandbox.exists()
        assert compile_mod._BATCH_OBJ_DIRS == []

    def test_pending_queue_is_bounded_and_oldest_goes_first(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Only ``verify`` drains the queue per pass, so a match/GA run that
        keeps hitting a busy mount must not hold one entry per compile."""
        import rebrew.compiler.compile as compile_mod

        dirs = []
        for i in range(compile_mod._BATCH_OBJ_DIRS_MAX + 5):
            d = tmp_path / f"objs{i}"
            d.mkdir()
            dirs.append(d)
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", list(dirs))
        monkeypatch.setattr(
            "rebrew.compiler.temp_dirs.remove_temp_dir",
            lambda path, retries=5, delay=0.2: (_ for _ in ()).throw(
                OSError("Device or resource busy")
            ),
        )
        compile_mod.cleanup_batch_obj_dirs()
        assert dirs[-compile_mod._BATCH_OBJ_DIRS_MAX :] == compile_mod._BATCH_OBJ_DIRS

    def test_discard_drains_the_queue_once_it_overflows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The overflow drain is the retry a never-drained run would not get."""
        import rebrew.compiler.compile as compile_mod

        stale = tmp_path / "stale_objs"
        stale.mkdir()
        fresh = tmp_path / "fresh_sandbox"
        fresh.mkdir()
        queued = [
            stale,
            *(tmp_path / f"objs{i}" for i in range(compile_mod._BATCH_OBJ_DIRS_MAX - 1)),
        ]
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", queued)
        monkeypatch.setattr(compile_mod, "_BATCH_ATEXIT_REGISTERED", True)

        calls: list[Path] = []

        def _remove(path: Path, retries: int = 5, delay: float = 0.2) -> None:
            calls.append(path)
            if path == stale:
                path.rmdir()
                return
            raise OSError("Device or resource busy")

        monkeypatch.setattr("rebrew.compiler.temp_dirs.remove_temp_dir", _remove)
        compile_mod.discard_temp_dir(fresh)
        assert stale in calls, "overflow must retry the older queued dirs"
        assert fresh in calls, "the new entry is retried by the drain too"
        assert stale not in compile_mod._BATCH_OBJ_DIRS
        assert not stale.exists()

    def test_atexit_hook_armed_once_and_sweeps_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The atexit backstop arms with the first batch run (not at import),
        at most once, and the hook's sweep removes the tracked dirs
        idempotently."""
        import rebrew.compiler.compile as compile_mod

        registered: list[tuple] = []
        monkeypatch.setattr(
            compile_mod.atexit, "register", lambda fn, *a: registered.append((fn, a))
        )
        monkeypatch.setattr(compile_mod, "_BATCH_ATEXIT_REGISTERED", False)
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [])
        monkeypatch.setattr(compile_mod, "_BATCH_LASTING_DIRS", [])
        compile_mod._register_batch_obj_atexit()
        compile_mod._register_batch_obj_atexit()
        assert len(registered) == 1, "one atexit hook for every batch run"
        fn, args = registered[0]
        assert fn is compile_mod._cleanup_at_exit

        d1 = tmp_path / "objs1"
        d1.mkdir()
        d2 = tmp_path / "objs2"
        d2.mkdir()
        lasting = tmp_path / "lasting_objs"
        lasting.mkdir()
        compile_mod._BATCH_OBJ_DIRS.extend([d1, d2])
        compile_mod._BATCH_LASTING_DIRS.append(lasting)
        fn(*args)
        assert compile_mod._BATCH_OBJ_DIRS == []
        assert compile_mod._BATCH_LASTING_DIRS == []
        assert not d1.exists()
        assert not d2.exists()
        assert not lasting.exists()
        fn(*args)  # inverse is idempotent

    def test_full_sweep_never_deletes_an_inflight_lasting_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A worker's overflow drain must not claim a live run's lasting root.

        ``precompile_batch`` workers publish ``.obj`` files under the lasting
        root and the owning run extracts them after the pool joins.  A
        concurrent ``discard_temp_dir`` overflow called the full sweep,
        which claimed every tracked dir including that root, deleting the
        published objects before extraction.
        """
        import rebrew.compiler.compile as compile_mod

        lasting = tmp_path / "lasting_objs"
        lasting.mkdir()
        published = lasting / "a.obj"
        published.write_bytes(b"OBJ")
        busy = tmp_path / "busy_objs"
        busy.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [busy])
        monkeypatch.setattr(compile_mod, "_BATCH_LASTING_DIRS", [lasting])

        compile_mod.cleanup_batch_obj_dirs()
        assert published.is_file(), "full sweep deleted an in-flight lasting root"
        assert [lasting] == compile_mod._BATCH_LASTING_DIRS
        assert not busy.exists()

        compile_mod.cleanup_batch_obj_dirs(only=[lasting])
        assert not lasting.exists()
        assert compile_mod._BATCH_LASTING_DIRS == []

    def test_failed_remove_not_reappended_after_peer_deleted_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A sweep whose remove fails busy must not resurrect the dir when a
        peer sweep deleted it meanwhile.

        The first sweep stalls inside its remove; a concurrent sweep claims
        the re-tracked entry and deletes it; the first sweep then reports
        busy and re-appends its remaining dirs.  Without the existence
        check the deleted dir re-enters the retry queue (and burns a
        ``_BATCH_OBJ_DIRS_MAX`` slot) until a later pass drops it.
        """
        import threading

        import rebrew.compiler.compile as compile_mod
        import rebrew.compiler.temp_dirs as temp_dirs

        busy = tmp_path / "busy_objs"
        busy.mkdir()
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [busy])
        monkeypatch.setattr(compile_mod, "_BATCH_LASTING_DIRS", [])

        entered = threading.Event()
        release = threading.Event()
        real_remove = temp_dirs.remove_temp_dir
        stalled = False

        def _stalled_remove(path: Path) -> None:
            nonlocal stalled
            if path == busy and not stalled:
                stalled = True
                entered.set()
                assert release.wait(10)
                real_remove(path)
                raise OSError("busy")
            real_remove(path)

        monkeypatch.setattr(temp_dirs, "remove_temp_dir", _stalled_remove)
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _sweep() -> None:
            try:
                compile_mod.cleanup_batch_obj_dirs()
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        from thread_util import join_all

        first = threading.Thread(target=_sweep)
        first.start()
        assert entered.wait(10)
        # Peer sweep: the stalled sweep cleared the queue, so re-track the
        # dir as a busy retry would, then sweep it to completion.
        compile_mod._BATCH_OBJ_DIRS.append(busy)
        compile_mod.cleanup_batch_obj_dirs()
        assert not busy.exists()
        release.set()
        join_all([first], timeout=10)
        assert errors == []
        assert busy not in compile_mod._BATCH_OBJ_DIRS

    def test_lasting_dirs_bounded_at_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """precompile_batch releases oldest lasting roots past the shared cap.

        A long-lived caller that never passes ``lasting=`` (no scoped
        cleanup) must not grow ``_BATCH_LASTING_DIRS`` -- and the on-disk
        roots it tracks -- for the process lifetime.  The new root is
        always retained; overflow roots are dropped from tracking, not
        deleted, so a peer run still extracting is never disturbed.
        """
        from types import SimpleNamespace

        from rebrew.compiler.compile import precompile_batch

        rev = tmp_path / "reversed"
        rev.mkdir()
        for name in ("a.c", "b.c"):
            stem = Path(name).stem
            (rev / name).write_text(f"int {stem}(void){{return 1;}}\n", encoding="utf-8")
        old_roots = [tmp_path / f"old_{i}" for i in range(3)]
        for root in old_roots:
            root.mkdir()
        monkeypatch.setattr("rebrew.compiler.compile._BATCH_OBJ_DIRS_MAX", 3)
        import rebrew.compiler.compile as compile_mod

        monkeypatch.setattr(compile_mod, "_BATCH_LASTING_DIRS", list(old_roots))
        monkeypatch.setattr(compile_mod, "_BATCH_OBJ_DIRS", [])
        monkeypatch.setattr(compile_mod, "_BATCH_ATEXIT_REGISTERED", True)

        def _fake_batch(spec, src_names, flags, workdir, mounts, timeout, image_id=None):
            out = {}
            for src in src_names:
                obj = workdir / (Path(src).stem + ".o")
                obj.write_bytes(b"\x90")
                out[src] = str(obj)
            return out, ""

        monkeypatch.setattr("rebrew.compiler.compile.compile_batch_objs", _fake_batch)
        _patch_posix_batch_toolchain(monkeypatch)
        monkeypatch.delenv("REBREW_RECOMPILE_URL", raising=False)

        entries = [
            SimpleNamespace(filepath="a.c", toolchain="", cflags="", module=""),
            SimpleNamespace(filepath="b.c", toolchain="", cflags="", module=""),
        ]
        cfg = _batch_cfg(tmp_path, rev)
        reported: list[Path] = []
        out = precompile_batch(cfg, entries, lasting=reported)
        assert out, "batch compile produced no objects"
        assert len(reported) == 1
        new_root = reported[0]
        assert new_root.exists()
        # Cap held: oldest root released from tracking, new root retained.
        assert len(compile_mod._BATCH_LASTING_DIRS) == 3
        assert compile_mod._BATCH_LASTING_DIRS[-1] == new_root
        assert old_roots[0] not in compile_mod._BATCH_LASTING_DIRS
        assert old_roots[0].exists(), "overflow must release tracking, not delete"
        compile_mod.cleanup_batch_obj_dirs(only=reported)
        assert not new_root.exists()


class TestEffectiveCompileFlags:
    def test_includes_base_cflags_and_defines(self, tmp_path: Path) -> None:
        """Cache keys must see base_cflags + defines, not only per-function flags."""
        from types import SimpleNamespace

        from rebrew.compiler.compile import effective_compile_flags

        cfg = SimpleNamespace(
            root=tmp_path,
            base_cflags="/O2 /Iinc",
            defines=["V2"],
        )
        spec = SimpleNamespace(flags_style="msvc")
        flags = effective_compile_flags(cfg, spec, "/Gd", tmp_path / "src")
        assert "/O2" in flags
        assert "/Gd" in flags
        assert "/DV2" in flags
        assert "/Iinc" in flags  # unresolved when the dir does not exist yet

    def test_posix_define_prefix(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.compile import effective_compile_flags

        cfg = SimpleNamespace(root=tmp_path, base_cflags="", defines=["DEBUG"])
        spec = SimpleNamespace(flags_style="posix")
        flags = effective_compile_flags(cfg, spec, "-O2", tmp_path)
        assert "-DDEBUG" in flags

    def test_repeated_option_flags_keep_last_occurrence(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.compile import effective_compile_flags

        cfg = SimpleNamespace(root=tmp_path, base_cflags="/O1 /O2", defines=[])
        spec = SimpleNamespace(flags_style="msvc")
        flags = effective_compile_flags(cfg, spec, "/O1", tmp_path)
        assert flags == ["/O1", "/O2", "/O1"]


class TestSharedIncludeFlags:
    """Shared sources see the shared root for sibling headers."""

    def test_shared_source_gets_shared_root_include(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.compile import effective_compile_flags

        shared = tmp_path / "src" / "shared"
        (shared / "Units").mkdir(parents=True)
        cfg = SimpleNamespace(root=tmp_path, base_cflags="", defines=[], shared_dir=shared)
        spec = SimpleNamespace(flags_style="msvc")
        flags = effective_compile_flags(cfg, spec, "/Gd", shared / "Units")
        assert f"/I{shared.resolve()}" in flags

    @pytest.mark.parametrize("style,prefix", [("msvc", "/I"), ("posix", "-I")])
    def test_staged_shared_source_keeps_shared_root(self, tmp_path: Path, style, prefix) -> None:
        from rebrew.compiler.compile import effective_compile_flags

        shared = tmp_path / "src" / "shared"
        original = shared / "Units"
        original.mkdir(parents=True)
        cfg = SimpleNamespace(root=tmp_path, base_cflags="", defines=[], shared_dir=shared)
        spec = SimpleNamespace(flags_style=style)
        flags = effective_compile_flags(
            cfg, spec, "", tmp_path / ".rebrew" / "climb", extra_include_dirs=[str(original)]
        )
        assert flags == [f"{prefix}{shared.resolve()}"]

    def test_per_target_source_gets_no_shared_include(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.compile import effective_compile_flags

        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        cfg = SimpleNamespace(root=tmp_path, base_cflags="", defines=[], shared_dir=shared)
        spec = SimpleNamespace(flags_style="msvc")
        flags = effective_compile_flags(cfg, spec, "/Gd", tmp_path / "src" / "V1")
        assert not any(f.startswith("/I") and "shared" in f for f in flags)

    def test_no_shared_dir_configured(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.compile import effective_compile_flags

        cfg = SimpleNamespace(root=tmp_path, base_cflags="", defines=[])
        spec = SimpleNamespace(flags_style="msvc")
        flags = effective_compile_flags(cfg, spec, "/Gd", tmp_path / "src")
        assert flags == ["/Gd"]


def test_compare_forwards_staged_source_include_dirs(tmp_path, monkeypatch):
    """Compare uses the same explicit include dirs as the object compiler."""
    import rebrew.compiler.compile as compile_mod

    includes = [str(tmp_path / "original")]
    calls = []

    def compile_obj(*args, **kwargs):
        calls.append(kwargs.get("extra_include_dirs"))
        return None, "expected compiler failure"

    monkeypatch.setattr(compile_mod, "compile_to_obj", compile_obj)
    result = compile_and_compare(
        cast("ProjectConfig", SimpleNamespace()),
        tmp_path / "copy.c",
        "_demo",
        b"target",
        "/O2",
        extra_include_dirs=includes,
    )
    assert result.status == "COMPILE_ERROR"
    assert calls == [includes]
