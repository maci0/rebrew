"""Tests for rebrew.buildsys.cmake_tc, the docker CMake toolchain bridge.

Covers the argv translation (ported from the project's wine wrapper), the
project-root discovery, the toolchain-file generator, and the docker
command construction (mocked runner; no docker runs).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer

from rebrew.buildsys import cmake_tc
from rebrew.buildsys.cmake_tc import (
    ToolMode,
    _borland_args,
    _docker_run,
    _docker_user_args,
    _ensure_wineprefix,
    _is_host_path,
    _rewrite_args,
    _to_w,
    generate_toolchain_file,
)
from rebrew.compiler.toolchain import TOOLCHAINS
from rebrew.utils import file_lock, try_file_handle_lock
from rebrew.workspace import walk_up_to_root


def test_to_w() -> None:
    assert _to_w("/home/tester/x.c") == r"Z:\home\tester\x.c"
    assert _to_w("x.c") == "x.c"
    assert _to_w("") == ""


class TestRewriteArgsCl:
    def test_absolute_include_and_source(self) -> None:
        out = _rewrite_args(
            "cl",
            ["/nologo", "/I/home/tester/inc", "/Fo/tmp/out.obj", "/home/tester/src.c"],
        )
        assert "/I" + r"Z:\home\tester\inc" in out
        assert "/Fo" + r"Z:\tmp\out.obj" in out
        assert r"Z:\home\tester\src.c" in out

    def test_relative_fo_becomes_absolute(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        out = _rewrite_args("cl", ["/Fodir/out.obj"])
        assert out[0] == "/Fo" + _to_w(str(tmp_path / "dir/out.obj"))

    @pytest.mark.parametrize("suffix", [".OBJ", ".Obj", ".oBj"])
    def test_relative_fo_uppercase_extension_becomes_absolute(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
    ) -> None:
        """MSVC/CMake may spell the object extension in any case.

        A case-sensitive ``.obj`` test left ``/Fo…out.OBJ`` relative, so
        wine wrote it under its own cwd instead of the build dir.
        """
        monkeypatch.chdir(tmp_path)
        out = _rewrite_args("cl", [f"/Fodir/out{suffix}"])
        assert out[0] == "/Fo" + _to_w(str(tmp_path / f"dir/out{suffix}"))

    def test_flags_pass_through(self) -> None:
        out = _rewrite_args("cl", ["/O2", "/Gd", "/DREBREW_ALLOW_NAKED", "/c"])
        assert out == ["/O2", "/Gd", "/DREBREW_ALLOW_NAKED", "/c"]

    def test_absolute_path_outside_legacy_prefixes(self) -> None:
        """Any absolute host path converts, not just /home, /tmp, /gamatcher."""
        out = _rewrite_args("cl", ["/nologo", "/c", "/srv/decomp/src.c"])
        assert out == ["/nologo", "/c", r"Z:\srv\decomp\src.c"]

    @pytest.mark.parametrize(
        ("argument", "expected"),
        [("/*.C", r"Z:\*.C"), ("/*.CPP", r"Z:\*.CPP")],
    )
    def test_root_glob_uppercase_source_converts(self, argument: str, expected: str) -> None:
        assert _rewrite_args("cl", [argument]) == [expected]


class TestIsHostPath:
    def test_multi_segment_paths_always_convert(self) -> None:
        assert _is_host_path("/srv/build/x.obj")
        assert _is_host_path("/mnt/data/inc/header.h")

    def test_single_segment_flag_is_not_a_path(self) -> None:
        assert not _is_host_path("/O2")
        assert not _is_host_path("/c")
        assert not _is_host_path("/INCREMENTAL:NO")

    def test_root_level_needs_existence(self, tmp_path: Path) -> None:
        assert not _is_host_path("/definitely-not-a-real-file")
        existing = tmp_path / "marker"
        existing.write_text("", encoding="utf-8")
        assert _is_host_path(str(existing))

    def test_relative_and_empty_pass_through(self) -> None:
        assert not _is_host_path("x.c")
        assert not _is_host_path("")
        assert not _is_host_path("/")


class TestRewriteArgsLink:
    def test_output_and_libpaths(self) -> None:
        out = _rewrite_args(
            "link",
            ["/OUT:/home/tester/server.dll", "/LIBPATH:/opt/lib", "/home/tester/a.obj"],
        )
        assert "/OUT:" + r"Z:\home\tester\server.dll" in out
        assert "/LIBPATH:" + r"Z:\opt\lib" in out
        assert r"Z:\home\tester\a.obj" in out

    def test_absolute_path_outside_legacy_prefixes(self) -> None:
        """Inputs outside /home,/tmp,/gamatcher still convert (any project root)."""
        out = _rewrite_args("link", ["/MACHINE:X86", "/srv/decomp/b.obj"])
        assert out == ["/MACHINE:X86", r"Z:\srv\decomp\b.obj"]

    def test_case_insensitive_flags(self) -> None:
        out = _rewrite_args("link", ["/out:/home/x.dll", "/pdb:/home/x.pdb"])
        assert "/OUT:" + r"Z:\home\x.dll" in out
        assert "/PDB:" + r"Z:\home\x.pdb" in out

    @pytest.mark.parametrize("argument", ["/*.OBJ", "/*.Obj", "/*.LIB"])
    def test_root_glob_uppercase_object_converts(self, argument: str) -> None:
        assert _rewrite_args("link", [argument]) == ["Z:" + argument.replace("/", "\\")]

    @pytest.mark.parametrize(
        ("argument", "expected"),
        [
            ("/STUB:stub.exe", "/STUB:stub.exe"),
            ("/stub:build/stub.exe", "/STUB:build/stub.exe"),
            ("/Stub:/home/build dir/stub.exe", r"/STUB:Z:\home\build dir\stub.exe"),
        ],
    )
    def test_stub_path_keeps_linker_option(self, argument: str, expected: str) -> None:
        assert _rewrite_args("link", [argument]) == [expected]


class TestRewriteArgsLib:
    @pytest.mark.parametrize("flag", ["/OUT:", "/DEF:", "/LIST:", "/LIBPATH:"])
    def test_path_options(self, flag: str) -> None:
        assert _rewrite_args("lib", [flag + "build/input.def"]) == [flag + "build/input.def"]
        assert _rewrite_args("lib", [flag.lower() + "/tmp/input.def"]) == [
            flag + r"Z:\tmp\input.def"
        ]

    def test_extract_member_name_is_not_a_host_path(self) -> None:
        """``/EXTRACT:..\\build\\intel\\mt_obj\\strrchr.obj`` names an archive member.

        The old rule treated the leading ``/`` as a host path and rewrote it to
        ``Z:\\EXTRACT:...``, so LIB reported the member as an input file and
        extraction from LIBCMT failed.
        """
        member = "/EXTRACT:..\\build\\intel\\mt_obj\\strrchr.obj"
        assert _rewrite_args("lib", [member]) == [member]
        remove = "/REMOVE:..\\build\\intel\\mt_obj\\strrchr.obj"
        assert _rewrite_args("lib", [remove]) == [remove]

    def test_out_and_members(self) -> None:
        out = _rewrite_args("lib", ["/OUT:/home/x.lib", "/home/tester/a.obj"])
        assert "/OUT:" + r"Z:\home\x.lib" in out
        assert r"Z:\home\tester\a.obj" in out


class TestUnknownToolMode:
    """An unknown mode must not fall through to the ``lib``/``link`` arms."""

    @pytest.mark.parametrize("mode", ["bogus", "clx", "", "CL", "LIB"])
    def test_rewrite_args_refuses_unknown_mode(self, mode: str) -> None:
        with pytest.raises(Exception, match="unknown tool mode"):
            _rewrite_args(mode, ["/OUT:/tmp/x.lib"])

    @pytest.mark.parametrize("mode", ["lib", "bogus", ""])
    def test_borland_args_refuses_non_link_mode(self, mode: str, tmp_path: Path) -> None:
        spec = TOOLCHAINS["borland-5.0"]
        with pytest.raises(Exception, match="Borland CMake bridge has no"):
            _borland_args(spec, mode, ["/OUT:/tmp/x.lib"], tmp_path, tmp_path)


def test_find_project_root(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    (proj / "build").mkdir(parents=True)
    (proj / "rebrew-project.toml").write_text("", encoding="utf-8")
    assert walk_up_to_root(proj / "build") == proj
    assert walk_up_to_root(proj) == proj
    assert walk_up_to_root(tmp_path / "elsewhere") is None


def test_find_project_root_rejects_directory_marker(tmp_path: Path) -> None:
    """A directory named like the marker file must not satisfy the search;
    the marker has to be a regular file."""
    (tmp_path / "rebrew-project.toml").mkdir()
    assert walk_up_to_root(tmp_path) is None


def test_tool_modes_dispatch() -> None:
    assert {mode.value for mode in ToolMode} == {"cl", "link", "lib", "rc"}
    # Every mode the CLI accepts must have an exe for the generic bridge;
    # Borland bridges only cl/link (TLIB archives are not bridged), so
    # `lib` there must be refused cleanly, never a bare KeyError.
    # `rc` resolves RC.EXE beside VC98 in _tool_command, not through _TOOL_EXES.
    assert set(cmake_tc._TOOL_EXES) == set(ToolMode) - {ToolMode.RC}
    borland = SimpleNamespace(name="borland-5.0", family="borland", tool_root="/opt/bc5/Bin")
    from rebrew.errors import ConfigError

    # ConfigError, not any Exception: a bare KeyError/AssertionError here is a
    # crash the CLI cannot render as a usage error.
    with pytest.raises(ConfigError, match="has no lib tool"):
        cmake_tc._tool_command(borland, ToolMode.LIB, wine=False, fixed_clock=False)  # ty: ignore[invalid-argument-type]


class TestDockerUserArgs:
    def test_posix_hosts_pass_uid_gid(self) -> None:
        """Capability probe: --user only where the host exposes unix ids."""
        args = _docker_user_args()
        if hasattr(os, "getuid") and hasattr(os, "getgid"):
            assert args == ["--user", f"{os.getuid()}:{os.getgid()}"]
        else:
            assert args == []


class TestFileLock:
    def test_released_after_exit(self, tmp_path: Path) -> None:
        fcntl = pytest.importorskip("fcntl")

        lock_path = tmp_path / ".lock"
        with file_lock(lock_path):
            assert lock_path.exists()
            # Held inside the context: a competing non-blocking flock on a
            # fresh fd must fail, pinning that file_lock actually locks
            # (existence alone passes for a no-op context manager).
            with open(lock_path, encoding="utf-8") as probe, pytest.raises(OSError):
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # After the context exits the handle must be gone: a non-blocking
        # flock on a fresh fd must succeed (no leaked exclusive holder).
        with open(lock_path, encoding="utf-8") as probe:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(probe, fcntl.LOCK_UN)
        with file_lock(lock_path):
            assert lock_path.exists()

    def test_excludes_concurrent_holder(self, tmp_path: Path) -> None:
        fcntl = pytest.importorskip("fcntl")

        lock_path = tmp_path / ".lock"
        with (
            file_lock(lock_path),
            open(lock_path, encoding="utf-8") as other,
            pytest.raises(OSError),
        ):
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.parametrize("backend", ["docker", "edera", "sbx"])
def test_docker_run_builds_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, backend: str
) -> None:
    """_docker_run initializes the prefix once and runs the tool on a copy of it."""
    proj = tmp_path / "proj"
    (proj / "build").mkdir(parents=True)
    (proj / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(proj / "build")

    prefix = tmp_path / "prefix"
    monkeypatch.setenv("REBREW_WINEPREFIX", str(prefix))

    calls: list[list[str]] = []
    returncodes = [0, 3]

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(cmd)
        return SimpleNamespace(returncode=returncodes[len(calls) - 1], stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)

    spec = TOOLCHAINS["msvc-6.0"]
    image_id = "sha256:" + "c" * 64
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    monkeypatch.setattr(
        "rebrew.buildsys.cmake_tc.containerd_image_id", lambda spec, backend: image_id
    )
    rc = _docker_run(spec, "cl", ["/c", "x.c"], runtime=backend)
    assert rc == 3

    # First invocation initializes the shared wineprefix exactly once.
    init_cmd, run_cmd = calls
    image = spec.image if backend == "docker" else image_id
    for cmd in calls:
        assert "--network=none" in cmd and "--pull=never" in cmd
        assert cmd[cmd.index("--entrypoint") + 2 : cmd.index("--entrypoint") + 4] == ["--", image]
    if backend != "docker":
        assert init_cmd[0] == run_cmd[0] == "nerdctl"
    # The container waits for wineserver, which writes the registry on exit.
    assert init_cmd[init_cmd.index("--entrypoint") + 1] == "/bin/sh"
    assert init_cmd[init_cmd.index("-c") + 1] == (
        '/usr/bin/wine "$@" && exec /usr/bin/wineserver -w'
    )
    assert init_cmd[-2:] == ["wineboot", "-u"]
    if hasattr(os, "getuid"):
        user = f"{os.getuid()}:{os.getgid()}"
        assert init_cmd[init_cmd.index("--user") + 1] == user
        assert run_cmd[run_cmd.index("--user") + 1] == user

    # Second invocation runs CL.EXE from the image's tool tree with the
    # INCLUDE/LIB env pointing at that same tree.
    assert run_cmd[run_cmd.index("--entrypoint") + 1] == "/usr/bin/wine"
    tool = run_cmd[run_cmd.index("--entrypoint") + 4]
    assert tool == "/opt/msvc6.0/VC98/Bin/CL.EXE"
    env_args = [run_cmd[i + 1] for i in range(len(run_cmd) - 1) if run_cmd[i] == "-e"]
    env_pairs = dict(arg.split("=", 1) for arg in env_args)
    assert env_pairs["WINEPREFIX"] == str(prefix)
    assert env_pairs["XDG_CACHE_HOME"] == str(prefix / "xdg-cache")
    assert env_pairs["INCLUDE"] == r"Z:\opt\msvc6.0\VC98\Include"
    assert env_pairs["LIB"] == r"Z:\opt\msvc6.0\VC98\Lib"
    # Only the copy is mounted, at the path of the prefix it was made from.
    (mounted,) = [a for a in run_cmd if a.endswith(f":{prefix}")]
    assert mounted.startswith(f"{prefix}/.jobs/0.run-")
    assert (prefix / ".jobs" / "0" / ".update-timestamp").exists()


def _chdir_project(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    (proj / "build").mkdir(parents=True)
    (proj / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(proj / "build")
    prefix = tmp_path / "prefix"
    monkeypatch.setenv("REBREW_WINEPREFIX", str(prefix))
    return prefix


@pytest.mark.parametrize("mode", ["cl", "link", "lib"])
def test_source_date_epoch_freezes_tool_after_real_wineboot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str
) -> None:
    """Each driver uses the native clock helper; prefix initialization stays real."""
    _chdir_project(monkeypatch, tmp_path)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1071482016")
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    spec = TOOLCHAINS["msvc-6.0"]
    assert _docker_run(spec, mode, ["/nologo"]) == 0
    init, tool = calls
    assert not any(a.startswith("SOURCE_DATE_EPOCH=") for a in init)
    entry = tool.index("--entrypoint")
    assert tool[entry + 1 : entry + 5] == [
        "/usr/local/bin/rebrew-clock",
        "--",
        spec.image,
        "/usr/bin/wine",
    ]
    assert tool[entry + 5 :] == [f"{spec.tool_root}/{mode.upper()}.EXE", "/nologo"]
    assert "SOURCE_DATE_EPOCH=1071482016" in tool[:entry]


@pytest.mark.parametrize("runner", ["wibo", "zine"])
@pytest.mark.parametrize("mode", ["cl", "link", "lib"])
def test_alternate_loader_uses_image_without_wine_init(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str, runner: str
) -> None:
    from rebrew.buildsys import cmake_tc
    from rebrew.compiler import toolchain

    (tmp_path / "rebrew-project.toml").touch()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("REBREW_RUNNER", runner)
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    spec = TOOLCHAINS["msvc-6.0"]
    commands: list[list[str]] = []

    def run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        commands.append(cmd)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(cmake_tc, "run_process_group", run)
    monkeypatch.setattr(cmake_tc, "_wineprefix", lambda _: pytest.fail("Wine prefix requested"))
    assert _docker_run(spec, mode, []) == 0
    (cmd,) = commands
    assert cmd[cmd.index("--entrypoint") + 1] == "/bin/sh"
    assert f"REBREW_RUNNER={runner}" in cmd
    assert cmd[-1].endswith(f"/{mode.upper()}.EXE")

    def run_unshare(spec, argv, **kwargs):
        assert spec.image_entrypoint == "/bin/sh"
        assert argv[-1].endswith(f"/{mode.upper()}.EXE")
        assert kwargs["session"] is None
        assert toolchain.image_compile_env(spec)["REBREW_RUNNER"] == runner
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(toolchain, "run_toolchain", run_unshare)
    assert cmake_tc._unshare_run(spec, mode, [], image_id="sha256:" + "a" * 64) == 0


def test_msvc6_resource_compiler_keeps_relative_paths(tmp_path: Path) -> None:
    from rebrew.buildsys import cmake_tc

    spec = TOOLCHAINS["msvc-6.0-sp5-pp"]
    entrypoint, command = cmake_tc._tool_command(spec, ToolMode.RC, wine=True, fixed_clock=True)
    assert entrypoint == "/usr/local/bin/rebrew-clock"
    assert command == [
        "/usr/bin/wine",
        r"Z:\opt\msvc6.0-sp5-pp\Common\MSDev98\Bin\RC.EXE",
    ]
    args = ["/fo", "goldtl_app.res", "goldtl_app.rc"]
    assert cmake_tc._container_args(spec, "rc", args, None, tmp_path) == args


def test_fixed_clock_rejects_wibo_and_allows_zine(monkeypatch: pytest.MonkeyPatch) -> None:
    from rebrew.buildsys import cmake_tc
    from rebrew.compiler import toolchain
    from rebrew.errors import ConfigError

    monkeypatch.setenv("REBREW_RUNNER", "wibo")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1071482016")
    spec = TOOLCHAINS["msvc-6.0"]
    with pytest.raises(ConfigError, match="SOURCE_DATE_EPOCH clock requires the wine runner"):
        toolchain.image_compile_env(spec)
    with pytest.raises(ConfigError, match="SOURCE_DATE_EPOCH clock requires the wine runner"):
        cmake_tc._tool_command(spec, ToolMode.CL, wine=False, fixed_clock=True)
    monkeypatch.setenv("REBREW_RUNNER", "zine")
    _env = toolchain.image_compile_env(spec)
    assert _env["SOURCE_DATE_EPOCH"] == "1071482016"
    assert _env["LC_ALL"] == "C"
    entrypoint, _ = cmake_tc._tool_command(spec, ToolMode.CL, wine=False, fixed_clock=True)
    assert entrypoint == "/bin/sh"


def test_docker_run_timeout_kills_container(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A timed-out wine compile now goes through the group-killing runner:
    killing the docker CLI alone leaves the container running under dockerd,
    leaking one hung wine process per timeout."""
    import subprocess as sp

    _chdir_project(monkeypatch, tmp_path)
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        if "wineboot" not in cmd:
            raise sp.TimeoutExpired(cmd, 3600)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    killed: list[str] = []
    monkeypatch.setattr(
        "rebrew.buildsys.cmake_tc.kill_container", lambda name, **kwargs: killed.append(name)
    )
    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)

    spec = TOOLCHAINS["msvc-6.0"]
    with pytest.raises(sp.TimeoutExpired):
        _docker_run(spec, "cl", ["/c", "x.c"])

    init_cmd, run_cmd = calls
    assert init_cmd[-2:] == ["wineboot", "-u"]
    assert killed == [run_cmd[run_cmd.index("--name") + 1]]


def test_wineprefix_init_sigterm_kills_container(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """SIGTERM (SystemExit via exit_for_signal) kills the wineboot container."""
    _chdir_project(monkeypatch, tmp_path)
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        raise SystemExit(143)

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    killed: list[str] = []
    monkeypatch.setattr(
        "rebrew.buildsys.cmake_tc.kill_container", lambda name, **kwargs: killed.append(name)
    )

    with pytest.raises(SystemExit):
        _ensure_wineprefix(Path(os.environ["REBREW_WINEPREFIX"]), TOOLCHAINS["msvc-6.0"])

    assert killed == [calls[0][calls[0].index("--name") + 1]]


def test_wineprefix_init_timeout_kills_container(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A hung wineboot is group-killed before the error exit (one call only)."""
    import subprocess as sp

    import typer

    _chdir_project(monkeypatch, tmp_path)
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        if "wineboot" in cmd:
            raise sp.TimeoutExpired(cmd, 300)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    killed: list[str] = []
    monkeypatch.setattr(
        "rebrew.buildsys.cmake_tc.kill_container", lambda name, **kwargs: killed.append(name)
    )

    with pytest.raises(typer.Exit):
        _ensure_wineprefix(Path(os.environ["REBREW_WINEPREFIX"]), TOOLCHAINS["msvc-6.0"])

    assert len(calls) == 1
    assert killed == [calls[0][calls[0].index("--name") + 1]]


class _Frontend:
    """A synthetic OCI frontend: wineboot fills the prefix, tools write to it.

    With *parties*, each tool run waits inside the frontend until that many
    runs are there; the wait is bounded, so serialized runs break the barrier.
    """

    def __init__(self, prefix: Path, parties: int = 1) -> None:
        self.prefix = prefix
        self.barrier = threading.Barrier(parties)
        self.inits = 0
        self.runs: list[Path] = []
        self.killed: list[str] = []
        self.returncode = 0
        self.error: BaseException | None = None

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(cmake_tc, "run_process_group", self.run)
        monkeypatch.setattr(cmake_tc, "kill_container", lambda name, **_: self.killed.append(name))

    def run(self, cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        if "wineboot" in cmd:
            self.inits += 1
            (self.prefix / "drive_c").mkdir()
            (self.prefix / "dosdevices").mkdir()
            (self.prefix / "dosdevices" / "c:").symlink_to("../drive_c")
            (self.prefix / "dangling").symlink_to("/nonexistent/home")
            (self.prefix / "system.reg").write_text("template", encoding="utf-8")
            (self.prefix / ".update-timestamp").write_text("1676758571\n", encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        (mount,) = [a for a in cmd if a.endswith(f":{self.prefix}")]
        lease = Path(mount.removesuffix(f":{self.prefix}"))
        self.runs.append(lease)
        name = cmd[-1]
        (lease / "drive_c" / name).touch()
        self.barrier.wait(timeout=30)
        assert (lease / "system.reg").read_text(encoding="utf-8") == "template"
        assert (lease / ".update-timestamp").read_text(encoding="utf-8") == "1676758571\n"
        assert (lease / "dosdevices" / "c:").readlink() == Path("../drive_c")
        assert (lease / "dangling").is_symlink()
        assert not (lease / ".jobs").exists()
        self.seen = {p.name for p in (lease / "drive_c").iterdir()}
        assert name in self.seen
        if self.error is not None:
            raise self.error
        return SimpleNamespace(returncode=self.returncode, stdout=name, stderr="")


_CL = TOOLCHAINS["msvc-6.0"]


@pytest.mark.skipif(os.name == "nt", reason="Windows runs tools one at a time")
class TestPrefixPool:
    def test_same_toolchain_compiles_overlap_in_the_frontend(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Two compiles are inside the OCI frontend at once, on separate prefixes."""
        prefix = _chdir_project(monkeypatch, tmp_path)
        frontend = _Frontend(prefix, parties=2)
        frontend.install(monkeypatch)
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(_docker_run, _CL, "cl", ["/nologo", "/c", f"{n}.c"]) for n in "ab"]
            assert [job.result(timeout=60) for job in jobs] == [0, 0]
        assert frontend.inits == 1
        assert len(set(frontend.runs)) == 2
        # Neither run wrote to the template or to the other's prefix.
        assert list((prefix / "drive_c").iterdir()) == []
        slots = [prefix / ".jobs" / n for n in "01"]
        written = [{p.name for p in (slot / "drive_c").iterdir()} for slot in slots]
        assert sorted(written, key=sorted) == [{"a.c"}, {"b.c"}]

        # A later compile reuses a finished prefix.
        frontend.barrier = threading.Barrier(1)
        assert _docker_run(_CL, "cl", ["/c", "c.c"]) == 0
        assert len(frontend.seen) == 2
        assert frontend.inits == 1
        assert sorted(p.name for p in (prefix / ".jobs").iterdir()) == [
            "0",
            "0.lock",
            "1",
            "1.lock",
        ]

    def test_compile_overlaps_another_process(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A slot locked by another process is skipped, not waited for."""
        prefix = _chdir_project(monkeypatch, tmp_path)
        frontend = _Frontend(prefix)
        frontend.install(monkeypatch)
        (prefix / ".jobs").mkdir(parents=True)
        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import fcntl, sys\n"
                "handle = open(sys.argv[1], 'a')\n"
                "fcntl.flock(handle, fcntl.LOCK_EX)\n"
                "print('held', flush=True)\n"
                "sys.stdin.read()\n",
                str(prefix / ".jobs" / "0.lock"),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            assert holder.stdout is not None
            assert holder.stdout.readline() == "held\n"
            assert _docker_run(_CL, "cl", ["/c", "a.c"]) == 0
        finally:
            holder.communicate(timeout=30)
        assert frontend.runs[0].name.startswith("1.run-")

    @pytest.mark.parametrize(
        ("mode", "args"),
        [("link", ["a.obj"]), ("lib", ["a.obj"]), ("cl", ["/c", "/Zi", "a.c"])],
    )
    def test_other_runs_exclude_each_other_but_not_compiles(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str, args: list[str]
    ) -> None:
        prefix = _chdir_project(monkeypatch, tmp_path)
        frontend = _Frontend(prefix)
        frontend.install(monkeypatch)
        held: list[bool] = []
        inner = frontend.run

        def run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
            if "wineboot" not in cmd:
                with (
                    (prefix / ".run.lock").open("a", encoding="utf-8") as handle,
                    try_file_handle_lock(handle) as free,
                ):
                    held.append(not free)
            return inner(cmd, **kwargs)

        monkeypatch.setattr(cmake_tc, "run_process_group", run)
        assert _docker_run(_CL, mode, args) == 0
        assert held == [True]
        with file_lock(prefix / ".run.lock"):
            assert _docker_run(_CL, "cl", ["/c", "b.c"]) == 0

    @pytest.mark.parametrize(
        "error", [subprocess.TimeoutExpired("docker", 3600), KeyboardInterrupt(), SystemExit(143)]
    )
    def test_cancelled_run_drops_its_prefix(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: BaseException
    ) -> None:
        prefix = _chdir_project(monkeypatch, tmp_path)
        frontend = _Frontend(prefix)
        frontend.install(monkeypatch)
        assert _docker_run(_CL, "cl", ["/c", "a.c"]) == 0
        frontend.error = error
        with pytest.raises(type(error)):
            _docker_run(_CL, "cl", ["/c", "b.c"])
        assert len(frontend.killed) == 1
        assert [p.name for p in (prefix / ".jobs").iterdir()] == ["0.lock"]
        frontend.error = None
        assert _docker_run(_CL, "cl", ["/c", "c.c"]) == 0
        assert frontend.seen == {"c.c"}
        assert frontend.inits == 1

    @pytest.mark.parametrize(("returncode", "kept"), [(2, True), (125, False), (137, False)])
    def test_only_a_finished_tool_returns_its_prefix(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, returncode: int, kept: bool
    ) -> None:
        prefix = _chdir_project(monkeypatch, tmp_path)
        frontend = _Frontend(prefix)
        frontend.returncode = returncode
        frontend.install(monkeypatch)
        assert _docker_run(_CL, "cl", ["/c", "a.c"]) == returncode
        assert (prefix / ".jobs" / "0").exists() is kept

    def test_prefix_of_a_killed_driver_is_not_reused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        prefix = _chdir_project(monkeypatch, tmp_path)
        frontend = _Frontend(prefix)
        frontend.install(monkeypatch)
        orphan = prefix / ".jobs" / "0.run-000000000000"
        (orphan / "drive_c").mkdir(parents=True)
        (orphan / "drive_c" / "partial").touch()
        assert _docker_run(_CL, "cl", ["/c", "a.c"]) == 0
        assert frontend.seen == {"a.c"}
        assert not orphan.exists()

    def test_failed_copy_reports_and_leaves_no_prefix(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        prefix = _chdir_project(monkeypatch, tmp_path)
        frontend = _Frontend(prefix)
        frontend.install(monkeypatch)

        def copytree(_src: Path, dest: Path, **_kwargs: object) -> None:
            dest.mkdir()
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(cmake_tc.shutil, "copytree", copytree)
        with pytest.raises(typer.Exit):
            _docker_run(_CL, "cl", ["/c", "a.c"])
        assert "cannot copy the Wine prefix" in capsys.readouterr().err
        assert frontend.runs == []
        assert [p.name for p in (prefix / ".jobs").iterdir()] == ["0.lock"]


def test_failed_wineboot_leaves_no_stamp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Wine stamps a prefix before filling it; a failed run must not look initialized."""
    prefix = _chdir_project(monkeypatch, tmp_path)

    def fake_run(_cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        (prefix / ".update-timestamp").touch()
        return SimpleNamespace(returncode=1, stdout=b"", stderr=b"boom")

    monkeypatch.setattr(cmake_tc, "run_process_group", fake_run)
    with pytest.raises(typer.Exit):
        _ensure_wineprefix(prefix, _CL)
    assert not (prefix / ".update-timestamp").exists()


@pytest.mark.parametrize(
    ("name", "mode", "args", "expected"),
    [
        ("msvc-6.0", "cl", ["/c", "/Z7", "/Fdx.dir/", "a.c"], True),
        ("msvc-6.0", "cl", ["-c", "a.c"], True),
        ("msvc-6.0", "cl", ["a.c"], False),
        ("msvc-6.0", "cl", ["/c", "-ZI", "a.c"], False),
        ("msvc-6.0", "cl", ["/c", "/Gm", "a.c"], False),
        ("msvc-6.0", "cl", ["/c", "/Gi", "a.c"], False),
        ("msvc-6.0", "cl", ["/c", "@a.rsp"], False),
        ("msvc-6.0", "link", ["/c"], False),
        ("borland-5.0", "cl", ["-c", "a.c"], True),
        ("borland-5.0", "cl", ["-c", "-H=x.csm", "a.c"], False),
    ],
)
def test_independent_compile(name: str, mode: str, args: list[str], expected: bool) -> None:
    assert cmake_tc._independent_compile(TOOLCHAINS[name], mode, args) is expected


@pytest.mark.parametrize("failure", ["response", "lock", "spawn"])
def test_docker_run_does_not_kill_before_launch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: str
) -> None:
    """Preparation/spawn failures cannot leave a container running."""
    prefix = _chdir_project(monkeypatch, tmp_path)
    prefix.mkdir()
    (prefix / ".update-timestamp").touch()
    killed: list[str] = []
    launched: list[list[str]] = []

    def fail(*args: object, **kwargs: object) -> None:
        raise PermissionError("denied")

    def fail_spawn(cmd: list[str], **kwargs: object) -> None:
        launched.append(cmd)
        fail()

    monkeypatch.setattr("rebrew.utils.kill_process_group", killed.append)
    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fail_spawn)
    if failure == "response":
        monkeypatch.setattr("rebrew.buildsys.cmake_tc._rewrite_response_files", fail)
    elif failure == "lock":
        monkeypatch.setattr("rebrew.buildsys.cmake_tc.file_lock", fail)
    # Only an @file argument restages a response file.
    args = ["/c", "x.c", *(["@x.rsp"] if failure == "response" else [])]
    with pytest.raises(PermissionError, match="denied"):
        _docker_run(TOOLCHAINS["msvc-6.0"], "cl", args)
    assert killed == []
    assert len(launched) == (1 if failure == "spawn" else 0)


def test_generate_toolchain_file(tmp_path: Path) -> None:
    spec = TOOLCHAINS["msvc-6.0"]
    out = generate_toolchain_file(spec, tmp_path)
    assert out.name == "toolchain-msvc-6.0-docker.cmake"
    text = out.read_text(encoding="utf-8")
    assert spec.image is not None and spec.image in text
    assert "configured execution backend" in text
    assert "docker runs against" not in text
    assert "-DCMAKE_TOOLCHAIN_FILE=" in text
    assert '_rebrew_cmake_profile "msvc-6.0"' in text
    assert 'include("${CMAKE_CURRENT_LIST_DIR}/toolchain-rebrew-msvc.cmake")' in text
    common = (tmp_path / "toolchain-rebrew-msvc.cmake").read_text(encoding="utf-8")
    assert 'CMAKE_C_COMPILER_ID "MSVC"' in common
    assert 'CMAKE_C_OUTPUT_EXTENSION ".obj"' in common
    # Shipped mode only: omitting CMAKE_BUILD_TYPE must not silently
    # configure CMake's unoptimized default for a byte-compare build.
    assert 'set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type")' in common
    assert "CMAKE_BUILD_TYPE STREQUAL" in common
    # Reproducible objects: /Brepro in every config, not just Debug /Z7,
    # gated on MSVC 19.26+ so the default msvc-6.0 profile (which has no
    # /Brepro and would fail D8003) never receives it.
    rules = (tmp_path / "rules-rebrew-msvc.cmake").read_text(encoding="utf-8")
    assert 'CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL "19.26"' in rules
    assert "MINSIZEREL" in rules and "RELWITHDEBINFO" in rules
    # Append /Brepro to CMake's stamped mode (/O2 Release, /Od Debug);
    # assigning it alone would silently unoptimize a Release build.
    assert (
        'set(CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT "${CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT} /Brepro")'
        in rules
    )
    assert (
        'set(CMAKE_${_rebrew_lang}_FLAGS_INIT "${CMAKE_${_rebrew_lang}_FLAGS_INIT} /Brepro")'
        in rules
    )
    assert 'set(CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT "/Brepro")' not in rules
    assert 'set(CMAKE_C_FLAGS_INIT "/Brepro")' not in rules
    # Pre-19.26 (every shipped profile): /Zi -> /Z7 and incremental
    # linking off in the configs CMake defaults them on, so a Debug
    # build from another directory keeps the same bytes.
    assert 'string(REPLACE " /Zi" " /Z7"' in rules
    # The prepended space anchors a leading /Zi too (CMake stamps
    # "/Zi ..." with no leading space); without it that form survives
    # and embeds absolute PDB paths.
    assert '" ${CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT}"' in rules
    assert '" /INCREMENTAL:NO"' in rules
    assert "else()" in rules
    # Borland rules carry the same Debug/RelWithDebInfo /Z7 pin, so an
    # explicit RelWithDebInfo Borland configure stays path-free too.
    generate_toolchain_file(TOOLCHAINS["borland-5.0"], tmp_path)
    borland_text = (tmp_path / "rules-rebrew-borland.cmake").read_text(encoding="utf-8")
    assert 'set(CMAKE_C_FLAGS_RELWITHDEBINFO_INIT "/Z7")' in borland_text
    assert 'set(CMAKE_C_FLAGS_DEBUG_INIT "/Z7")' in borland_text


def test_generated_toolchain_defaults_to_release(tmp_path: Path) -> None:
    """Toolchain include sets Release when unset, keeps an explicit type."""
    cmake = shutil.which("cmake")
    if cmake is None:
        pytest.skip("CMake unavailable")
    if shutil.which("rebrew") is None and not os.environ.get("REBREW_EXECUTABLE"):
        pytest.skip("rebrew not on PATH (toolchain include resolves it)")
    toolchain = generate_toolchain_file(TOOLCHAINS["msvc-6.0"], tmp_path)
    result = tmp_path / "build-type.txt"
    script = tmp_path / "check-build-type.cmake"
    script.write_text(
        f'include("{toolchain}")\nfile(WRITE "{result}" "${{CMAKE_BUILD_TYPE}}")\n',
        encoding="utf-8",
    )
    subprocess.run([cmake, "-P", str(script)], check=True, capture_output=True)
    assert result.read_text(encoding="utf-8") == "Release"
    # Script mode has no cache; set the variable before include, as a
    # project configure with -DCMAKE_BUILD_TYPE=Debug does.
    script.write_text(
        "set(CMAKE_BUILD_TYPE Debug)\n"
        f'include("{toolchain}")\nfile(WRITE "{result}" "${{CMAKE_BUILD_TYPE}}")\n',
        encoding="utf-8",
    )
    subprocess.run([cmake, "-P", str(script)], check=True, capture_output=True)
    assert result.read_text(encoding="utf-8") == "Debug"
    # The checked-in cmake/ copy must carry the same shipped-mode default.
    checked_in = Path(__file__).resolve().parent.parent / "cmake" / "toolchain-rebrew-msvc.cmake"
    assert 'set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type")' in checked_in.read_text(
        encoding="utf-8"
    )


def test_checked_in_cmake_toolchain_matches_generator(tmp_path: Path) -> None:
    """The committed cmake/ files are the generator's output, byte for byte.

    `cmake/` ships in the repo (and in BUILD_INPUTS, so a hand edit refreshes
    dist/); a generator edit that does not regenerate them would leave the
    documented `cmake -B build --toolchain cmake/...` path running the old
    rules while every test above passes against the new text.
    """
    checked_in = Path(__file__).resolve().parent.parent / "cmake"
    generate_toolchain_file(TOOLCHAINS["msvc-6.0"], tmp_path)
    for name in (
        "toolchain-msvc-6.0-docker.cmake",
        "toolchain-rebrew-msvc.cmake",
        "rules-rebrew-msvc.cmake",
    ):
        assert (checked_in / name).read_bytes() == (tmp_path / name).read_bytes(), name


def test_generated_toolchain_binds_one_installation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """CMake retains absolute sibling drivers when PATH changes later."""
    cmake = shutil.which("cmake")
    if cmake is None:
        pytest.skip("CMake unavailable")
    drivers = tmp_path / "drivers"
    drivers.mkdir()
    modes = ["cl", "link", "lib"]
    driver = drivers / "rebrew"
    driver.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    driver.chmod(0o755)
    monkeypatch.setenv("PATH", str(drivers))
    toolchain = generate_toolchain_file(TOOLCHAINS["msvc-6.0"], tmp_path)
    paths = tmp_path / "paths.txt"
    script = tmp_path / "check.cmake"
    script.write_text(
        f'include("{toolchain}")\n'
        'set(ENV{PATH} "")\n'
        f'file(WRITE "{paths}" '
        '"${CMAKE_C_COMPILER}\n${CMAKE_LINKER}\n${CMAKE_AR}\n")\n',
        encoding="utf-8",
    )
    subprocess.run([cmake, "-P", str(script)], check=True, capture_output=True)
    assert paths.read_text(encoding="utf-8").splitlines() == [
        str(drivers / "rebrew") for _ in modes
    ]
    script.write_text(
        "set(CMAKE_FIND_USE_CMAKE_SYSTEM_PATH FALSE)\n"
        "set(CMAKE_FIND_USE_SYSTEM_ENVIRONMENT_PATH FALSE)\n"
        f'include("{toolchain}")\n',
        encoding="utf-8",
    )
    missing = subprocess.run([cmake, "-P", str(script)], capture_output=True, text=True)
    assert missing.returncode != 0
    assert "REBREW_EXECUTABLE is not set and no rebrew was found on PATH" in missing.stderr


@pytest.mark.parametrize("use_override", [False, True])
def test_generated_toolchain_replaces_a_dead_cached_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_override: bool
) -> None:
    cmake = shutil.which("cmake")
    if cmake is None:
        pytest.skip("CMake unavailable")
    driver = tmp_path / "rebrew"
    driver.write_text("#!/bin/sh\nexit 0\n")
    driver.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.delenv("REBREW_EXECUTABLE", raising=False)
    if use_override:
        monkeypatch.setenv("REBREW_EXECUTABLE", str(driver))
        monkeypatch.setenv("PATH", "")
    toolchain = generate_toolchain_file(TOOLCHAINS["msvc-6.0"], tmp_path)
    output = tmp_path / "chosen.txt"
    script = tmp_path / "review.cmake"
    script.write_text(
        'set(_REBREW_EXECUTABLE "/vanished/environment/rebrew" CACHE FILEPATH "")\n'
        f'include("{toolchain}")\n'
        f'file(WRITE "{output}" "${{CMAKE_C_COMPILER}}")\n'
    )
    result = subprocess.run([cmake, "-P", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert output.read_text() == str(driver)
    monkeypatch.setenv("REBREW_EXECUTABLE", str(tmp_path / "missing"))
    result = subprocess.run([cmake, "-P", str(script)], capture_output=True, text=True)
    assert result.returncode != 0
    assert "REBREW_EXECUTABLE must name an existing absolute executable path" in result.stderr


@pytest.mark.parametrize("generator,tool", [("Unix Makefiles", "make"), ("Ninja", "ninja")])
@pytest.mark.parametrize("profile", ["msvc-6.0", "msvc-6.0-sp5-pp"])
def test_generated_toolchain_builds_with_only_umbrella_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, generator: str, tool: str, profile: str
) -> None:
    """Shared rules route compile, archive, and link through the selected profile."""
    cmake = shutil.which("cmake")
    if os.name != "posix" or cmake is None or shutil.which(tool) is None:
        pytest.skip("POSIX CMake and build tool required for the fake driver")
    drivers = tmp_path / "driver with spaces"
    drivers.mkdir()
    driver = drivers / "rebrew"
    driver.write_text(
        f"#!{sys.executable} -IS\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "assert sys.argv[1:3] == ['build', 'driver'] and sys.argv[4] == '--', sys.argv\n"
        f"assert sys.argv[5] == '/REBREW_TOOLCHAIN:{profile}', sys.argv\n"
        "with open(os.environ['REBREW_FAKE_DRIVER_LOG'], 'a') as log:\n"
        "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "for arg in sys.argv[5:]:\n"
        "    if arg.startswith('/Fo') or arg.lower().startswith('/out:'):\n"
        "        out = Path(arg[3:] if arg.startswith('/Fo') else arg[5:])\n"
        "        out.parent.mkdir(parents=True, exist_ok=True)\n"
        "        out.write_bytes(b'fake compiler output')\n",
        encoding="utf-8",
    )
    driver.chmod(0o755)
    monkeypatch.setenv("PATH", str(drivers) + os.pathsep + os.environ.get("PATH", ""))
    log = tmp_path / "commands.jsonl"
    monkeypatch.setenv("REBREW_FAKE_DRIVER_LOG", str(log))
    (tmp_path / "unit.c").write_text("int main(void) { return 0; }\n")
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.15)\n"
        "project(bridge C)\n"
        "add_library(arch STATIC unit.c)\n"
        "add_library(shared SHARED unit.c)\n"
        "add_executable(exe unit.c)\n"
    )
    toolchain_dir = tmp_path / "cmake"
    toolchains = {
        name: generate_toolchain_file(TOOLCHAINS[name], toolchain_dir)
        for name in ("msvc-6.0", "msvc-6.0-sp5-pp")
    }
    assert len(list(toolchain_dir.glob("*.cmake"))) == 4
    build = tmp_path / "build"
    configured = subprocess.run(
        [
            cmake,
            "-G",
            generator,
            "-S",
            str(tmp_path),
            "-B",
            str(build),
            "--toolchain",
            str(toolchains[profile]),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert configured.returncode == 0, configured.stdout + configured.stderr
    built = subprocess.run(
        [cmake, "--build", str(build)], capture_output=True, text=True, check=False
    )
    assert built.returncode == 0, built.stdout + built.stderr
    commands = [json.loads(line) for line in log.read_text().splitlines()]
    assert {args[2] for args in commands} == {"cl", "link", "lib"}
    assert sum(args[2] == "link" for args in commands) == 2
    for artifact in ("arch.lib", "shared.dll", "exe.exe"):
        assert (build / artifact).is_file(), artifact


def test_per_toolchain_version_stamping(tmp_path: Path) -> None:
    """Each MSVC profile stamps its own compiler version (linker era +
    Rich-header build), not msvc-6.0's 12.00.8168."""
    assert 'CMAKE_C_COMPILER_VERSION "12.00.8168"' in generate_toolchain_file(
        TOOLCHAINS["msvc-6.0"], tmp_path
    ).read_text(encoding="utf-8")
    assert 'CMAKE_C_COMPILER_VERSION "12.00.8447"' in generate_toolchain_file(
        TOOLCHAINS["msvc-6.0-sp3"], tmp_path
    ).read_text(encoding="utf-8")
    assert 'CMAKE_C_COMPILER_VERSION "13.10.3077"' in generate_toolchain_file(
        TOOLCHAINS["msvc-7.1"], tmp_path
    ).read_text(encoding="utf-8")


def test_resolve_spec_rejects_dosbox_image() -> None:
    """Non-wine image toolchains (dosbox entrypoint wrappers) degrade with
    an actionable error instead of a missing-tool_root dead end."""
    import typer

    from rebrew.buildsys.cmake_tc import _resolve_spec
    from rebrew.compiler.toolchain import TOOLCHAINS

    with pytest.raises(typer.Exit):
        _resolve_spec("borland-3.1")

    # mingw-16.2.0 is wine-driven (PE32 driver) but one gcc with no separate
    # link/lib tools: refused, like any wine image without a tool_root.
    with pytest.raises(typer.Exit):
        _resolve_spec("mingw-16.2.0")

    # Every wine image spec that declares a tool_root resolves. Collect first
    # so an empty registry (or a runtime rename) cannot pass vacuously.
    wine_specs = {
        name: spec
        for name, spec in TOOLCHAINS.items()
        if spec.image is not None and spec.runtime == "wine" and spec.tool_root
    }
    assert "msvc-6.0" in wine_specs, "expected the default profile among wine specs"
    assert "borland-3.1" not in wine_specs, "dosbox profile must not classify as wine"
    for name, spec in wine_specs.items():
        assert _resolve_spec(name) is spec, name


@pytest.mark.parametrize("mode", ["cl", "link", "lib"])
def test_driver_dispatch_and_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str
) -> None:
    """Umbrella driver preserves compiler flags and propagates the tool exit."""
    proj = tmp_path / "proj"
    (proj / "build").mkdir(parents=True)
    (proj / "rebrew-project.toml").write_text(
        '[compiler]\nprofile = "msvc-6.0"\n', encoding="utf-8"
    )

    calls: list[tuple[str, list[str]]] = []

    def fake_docker_run(spec, mode: str, args: list[str]) -> int:
        calls.append((mode, args))
        return 7

    monkeypatch.setattr("rebrew.buildsys.cmake_tc._docker_run", fake_docker_run)
    monkeypatch.setattr("rebrew.buildsys.cmake_tc.Path.cwd", lambda: proj / "build")
    from typer.testing import CliRunner

    from rebrew.app.main import app

    args = ["/c", "x.c", "--help", "--version", "-v", "/Ipath with spaces"]
    result = CliRunner().invoke(app, ["build", "driver", mode, "--", *args])
    assert result.exit_code == 7, result.output
    assert calls == [(mode, args)]


def test_driver_missing_runtime_is_a_clean_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A missing container runtime names the binary, never the raw errno."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "rebrew-project.toml").write_text(
        '[compiler]\nprofile = "msvc-6.0"\n', encoding="utf-8"
    )
    monkeypatch.chdir(proj)

    def fake_docker_run(spec, mode: str, args: list[str]) -> int:
        raise FileNotFoundError(2, "No such file or directory", "docker")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc._docker_run", fake_docker_run)
    monkeypatch.setattr("shutil.which", lambda name, path=None: None)
    from typer.testing import CliRunner

    from rebrew.app.main import app

    result = CliRunner().invoke(app, ["build", "driver", "cl", "--", "/c", "x.c"])
    assert result.exit_code == 2, result.output
    assert "docker is not available" in result.stderr
    assert "[Errno 2]" not in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("mode", ["cl", "link", "lib"])
@pytest.mark.parametrize("override", [False, True])
def test_generated_profile_pin_precedes_environment_and_allows_file_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str, override: bool
) -> None:
    """The generated default wins over the environment; a later file pin wins over it."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "rebrew-project.toml").write_text('[compiler]\nprofile = "msvc-6.0"\n')
    monkeypatch.chdir(proj)
    monkeypatch.setenv("REBREW_TOOLCHAIN", "msvc-7.1")
    calls: list[tuple[str, list[str]]] = []

    def fake_docker_run(spec, selected_mode: str, args: list[str]) -> int:
        calls.append((spec.name, args))
        assert selected_mode == mode
        return 0

    monkeypatch.setattr("rebrew.buildsys.cmake_tc._docker_run", fake_docker_run)
    from typer.testing import CliRunner

    from rebrew.app.main import app

    arguments = ["/REBREW_TOOLCHAIN:msvc-6.0-sp5", "/O2"]
    if override:
        arguments.append("-REBREW_TOOLCHAIN:msvc-6.0-sp5-pp")
    arguments.extend(["/c", "unit.c"])
    result = CliRunner().invoke(app, ["build", "driver", mode, "--", *arguments])
    assert result.exit_code == 0, result.output
    expected = "msvc-6.0-sp5-pp" if override else "msvc-6.0-sp5"
    assert calls == [(expected, ["/O2", "/c", "unit.c"])]


def test_docker_run_rejects_relative_wineprefix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A relative REBREW_WINEPREFIX exits before any docker call."""
    import typer

    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("REBREW_WINEPREFIX", "prefix")
    calls: list[list[str]] = []
    monkeypatch.setattr(
        "rebrew.buildsys.cmake_tc.run_process_group", lambda cmd, **_: calls.append(cmd)
    )

    with pytest.raises(typer.Exit):
        _docker_run(TOOLCHAINS["msvc-6.0"], "cl", ["/c", "x.c"])
    assert calls == []
    assert not (tmp_path / "prefix").exists()
    assert "must be an absolute path" in capsys.readouterr().err


def test_response_paths_are_rewritten_without_changing_original(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from rebrew.buildsys.cmake_tc import _rewrite_response_files

    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    response = tmp_path / "input.rsp"
    original = (
        '"/home/build dir/a.obj" /home/build/b.lib /STUB:/home/build/stub.exe /MACHINE:I386\n'
    )
    response.write_text(original)
    output = tmp_path / "copies"
    output.mkdir()
    args = _rewrite_response_files("link", ["@" + str(response)], output)
    assert args[0].startswith("@Z:")
    rewritten = next(output.glob("*.rsp")).read_text()
    assert '"Z:\\home\\build dir\\a.obj"' in rewritten
    assert "Z:\\home\\build\\b.lib" in rewritten
    assert "/STUB:Z:\\home\\build\\stub.exe" in rewritten
    assert "/MACHINE:I386" in rewritten
    assert response.read_text() == original


def test_absolute_link_order_file() -> None:
    assert _rewrite_args("link", ["/ORDER:@/home/build/order.txt"]) == [
        r"/ORDER:@Z:\home\build\order.txt"
    ]


def test_response_file_bytes_survive_the_rewrite(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A non-UTF-8 path byte is copied through, not decoded with the locale."""
    from rebrew.buildsys.cmake_tc import _rewrite_response_files

    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    response = tmp_path / "input.rsp"
    response.write_bytes(b'"/home/caf\xe9 dir/a.obj" /MACHINE:I386\n')
    output = tmp_path / "copies"
    output.mkdir()
    _rewrite_response_files("link", ["@" + str(response)], output)
    rewritten = next(output.glob("*.rsp")).read_bytes()
    assert b'"Z:\\home\\caf\xe9 dir\\a.obj"' in rewritten


def test_response_file_outside_the_project_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An @path outside the project is not read or copied into the tree."""
    from rebrew.buildsys.cmake_tc import _rewrite_response_files

    project = tmp_path / "project"
    project.mkdir()
    (project / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(project)
    secret = tmp_path / "secret.txt"
    secret.write_text("credential", encoding="utf-8")
    output = project / "copies"
    output.mkdir()
    with pytest.raises(ValueError, match="escapes the project"):
        _rewrite_response_files("link", ["@" + str(secret)], output)
    assert list(output.iterdir()) == []
    assert secret.read_text(encoding="utf-8") == "credential"


def test_response_file_symlink_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A symlink response file is refused even when its target is in the project."""
    from rebrew.buildsys.cmake_tc import _rewrite_response_files

    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "real.rsp"
    target.write_text("/MACHINE:I386\n", encoding="utf-8")
    link = tmp_path / "link.rsp"
    link.symlink_to(target)
    output = tmp_path / "copies"
    output.mkdir()
    with pytest.raises(ValueError, match="not a regular file"):
        _rewrite_response_files("link", ["@" + str(link)], output)
    assert list(output.iterdir()) == []


def test_response_file_over_the_size_cap_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A response file past the cap is refused before it is copied."""
    from rebrew.buildsys.cmake_tc import _MAX_RESPONSE_BYTES, _rewrite_response_files

    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    response = tmp_path / "huge.rsp"
    response.write_bytes(b"A" * (_MAX_RESPONSE_BYTES + 1))
    output = tmp_path / "copies"
    output.mkdir()
    with pytest.raises(ValueError, match="exceeds"):
        _rewrite_response_files("link", ["@" + str(response)], output)
    assert list(output.iterdir()) == []


@pytest.mark.parametrize("mode", ["cl", "link", "lib"])
def test_driver_uses_configured_unshare(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str
) -> None:
    from typer.testing import CliRunner

    from rebrew.app.main import app
    from rebrew.buildsys import cmake_tc

    (tmp_path / "rebrew-project.toml").write_text(
        '[compiler]\nprofile="msvc-6.0-sp5"\nexecution_backend="unshare"\n'
    )
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(
        cmake_tc,
        "_unshare_run",
        lambda spec, mode, args: calls.append((spec.name, mode, args)) or 9,
        raising=False,
    )
    monkeypatch.setattr(cmake_tc, "_docker_run", lambda *_: pytest.fail("Docker must not run"))
    result = CliRunner().invoke(
        app, ["build", "driver", mode, "--", "/REBREW_TOOLCHAIN:msvc-6.0-sp5-pp", "/ML"]
    )
    assert result.exit_code == 9, result.output
    assert calls == [("msvc-6.0-sp5-pp", mode, ["/ML"])]


@pytest.mark.parametrize("mode", ["cl", "link", "lib"])
@pytest.mark.parametrize("epoch", [None, "0", "1234567890"])
def test_unshare_bridge_keeps_paths_and_tool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str, epoch: str | None
) -> None:
    from rebrew.buildsys import cmake_tc
    from rebrew.compiler import toolchain

    (tmp_path / "rebrew-project.toml").write_text('[compiler]\nprofile="msvc-6.0-sp5-pp"\n')
    build = tmp_path / "build space"
    build.mkdir()
    monkeypatch.chdir(build)
    if epoch is None:
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    else:
        monkeypatch.setenv("SOURCE_DATE_EPOCH", epoch)
    (build / "inputs.rsp").write_text(f'"{tmp_path}/source file.c"')
    monkeypatch.setattr(toolchain, "cached_image_digest", lambda *_a, **_k: "sha256:" + "a" * 64)
    calls = []

    def run(spec, args, **kwargs):
        calls.append((spec, args, kwargs))
        rewritten = Path(args[-1][3:].replace("\\", "/"))
        assert cmake_tc._to_w(str(tmp_path / "source file.c")) in rewritten.read_text(
            encoding="utf-8"
        )
        return SimpleNamespace(returncode=3, stdout="ok\r\n", stderr="")

    monkeypatch.setattr(toolchain, "run_toolchain", run)
    assert cmake_tc._unshare_run(TOOLCHAINS["msvc-6.0-sp5-pp"], mode, ["@inputs.rsp"]) == 3
    spec, args, kwargs = calls[0]
    assert spec.image_entrypoint == (
        "/usr/local/bin/rebrew-clock" if epoch is not None else "/usr/bin/wine"
    )
    assert args[: 1 if epoch is not None else 0] == (["/usr/bin/wine"] if epoch is not None else [])
    assert (
        str(Path(spec.tool_root) / {"cl": "CL.EXE", "link": "LINK.EXE", "lib": "LIB.EXE"}[mode])
        in args
    )
    # The warm session's wineserver runs under the same clock as the tool.
    clock = ["/usr/local/bin/rebrew-clock"] if epoch is not None else []
    assert kwargs == {
        "workdir": tmp_path,
        "project_cwd": build,
        "image_id": "sha256:" + "a" * 64,
        "execution_backend": "unshare",
        "timeout": 3600,
        "session": [*clock, "/usr/bin/wineserver", "-p"],
    }


@pytest.mark.parametrize("backend", ["docker", "podman", "edera", "sbx"])
def test_driver_explicit_container_backend(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, backend: str
) -> None:
    from typer.testing import CliRunner

    from rebrew.app.main import app
    from rebrew.buildsys import cmake_tc

    (tmp_path / "rebrew-project.toml").write_text(
        f'[compiler]\nprofile="msvc-6.0-sp5"\nexecution_backend="{backend}"\n'
    )
    monkeypatch.chdir(tmp_path)
    calls = []
    monkeypatch.setattr(
        cmake_tc, "_docker_run", lambda spec, mode, args, **kwargs: calls.append(kwargs) or 0
    )
    result = CliRunner().invoke(app, ["build", "driver", "cl", "--", "/c", "x.c"])
    assert result.exit_code == 0, result.output
    assert calls == [{"runtime": backend}]


def test_driver_unshare_failure_has_no_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from typer.testing import CliRunner

    from rebrew.app.main import app
    from rebrew.buildsys import cmake_tc
    from rebrew.compiler.toolchain import ToolchainError

    (tmp_path / "rebrew-project.toml").write_text(
        '[compiler]\nprofile="msvc-6.0-sp5"\nexecution_backend="unshare"\n'
    )
    monkeypatch.chdir(tmp_path)

    def fail(*_):
        raise ToolchainError("user namespaces blocked", kind="invocation", name="msvc-6.0-sp5")

    monkeypatch.setattr(cmake_tc, "_unshare_run", fail)
    monkeypatch.setattr(cmake_tc, "_docker_run", lambda *_: pytest.fail("must not fall back"))
    result = CliRunner().invoke(app, ["build", "driver", "cl", "--", "/c", "x.c"])
    assert result.exit_code != 0
    assert "user namespaces blocked" in result.output
    assert result.exception is not None and isinstance(result.exception, SystemExit)


def test_driver_reuses_object_and_exact_diagnostics(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An unchanged argv/source compile must survive flags.make invalidation."""
    from typer.testing import CliRunner

    from rebrew.app.main import app
    from rebrew.buildsys import cmake_tc
    from rebrew.compiler import toolchain

    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target="game"\n'
        '[targets.game]\nbinary="original.exe"\nreversed_dir="src"\nmodule="GAME"\n'
        '[compiler]\nprofile="msvc-6.0-sp5-pp"\nexecution_backend="unshare"\n'
    )
    (tmp_path / "src").mkdir()
    source = tmp_path / "src" / "source.c"
    source.write_text("int f(void) { return 1; }\n")
    output = tmp_path / "output.obj"
    (tmp_path / "original.exe").write_bytes(b"fixture")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1071482016")
    monkeypatch.setattr(toolchain, "cached_image_digest", lambda *_a, **_k: "sha256:" + "a" * 64)
    monkeypatch.setattr(toolchain, "image_environment", lambda *_: {})
    calls = []

    def run(spec, mode, args, **kwargs):
        calls.append((spec, mode, args, kwargs))
        output.write_bytes(b"object fixture")
        print("source.c\nwarning C4101: fixture")
        print("stderr fixture", file=sys.stderr)
        return 0

    monkeypatch.setattr(cmake_tc, "_unshare_run", run)
    args = [
        "build",
        "driver",
        "cl",
        "--",
        "/c",
        "/O2",
        "/ML",
        "/Fdunused/",
        "/Fooutput.obj",
        str(source),
    ]
    first = CliRunner().invoke(app, args)
    assert first.exit_code == 0, first.output
    output.unlink()
    (tmp_path / "flags.make").write_text("unrelated source flags changed\n")
    second = CliRunner().invoke(app, args)
    assert second.exit_code == 0, second.output
    assert output.read_bytes() == b"object fixture"
    assert second.stdout == first.stdout
    assert second.stderr == first.stderr
    assert len(calls) == 1
    assert calls[0][3] == {"image_id": "sha256:" + "a" * 64}


def test_unshare_bridge_uses_the_cache_admitted_image_without_readmission(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from rebrew.buildsys import cmake_tc
    from rebrew.compiler import toolchain

    (tmp_path / "rebrew-project.toml").write_text('[compiler]\nprofile="msvc-6.0-sp5-pp"\n')
    monkeypatch.chdir(tmp_path)
    image = "sha256:" + "a" * 64
    monkeypatch.setattr(
        toolchain,
        "cached_image_digest",
        lambda *_a, **_k: pytest.fail("must retain admitted identity"),
    )
    calls = []

    def run(spec, args, **kwargs):
        calls.append(kwargs)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(toolchain, "run_toolchain", run)
    assert (
        cmake_tc._unshare_run(TOOLCHAINS["msvc-6.0-sp5-pp"], "cl", ["/c", "f.c"], image_id=image)
        == 0
    )
    assert calls[0]["image_id"] == image


def test_load_profile_prefers_default_target_override(tmp_path: Path) -> None:
    """A target profile override must win over the project-level profile.

    CMake has no Rebrew target identity, so `build driver` resolves the
    project default target's compiler.  With the project-level profile only, a
    target on a different code generator (msvc-6.0-sp5-pp) compiled as plain
    SP5 and produced the non-PP x87 compare idiom for every manual probe.
    """
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\nname = "p"\ndefault_target = "TL"\n\n[targets."TL"]\nbinary = "original/TL.exe"\nreversed_dir = "src"\nmodule = "TL"\ncompiler = { profile = "msvc-6.0-sp5-pp" }\n\n[targets."Other"]\nbinary = "original/Other.exe"\nreversed_dir = "src"\nmodule = "OTHER"\n\n[compiler]\nprofile = "msvc-6.0-sp5"'
    )
    assert cmake_tc._load_profile(cmake_tc._project_document(tmp_path)) == "msvc-6.0-sp5-pp"


def test_load_profile_falls_back_to_project_when_target_has_no_override(tmp_path: Path) -> None:
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\nname = "p"\ndefault_target = "TL"\n\n[targets."TL"]\nbinary = "original/TL.exe"\nreversed_dir = "src"\nmodule = "TL"\n\n[compiler]\nprofile = "msvc-6.0-sp5"'
    )
    assert cmake_tc._load_profile(cmake_tc._project_document(tmp_path)) == "msvc-6.0-sp5"


@pytest.mark.parametrize("name", ["psyq-4.0", "psyq-4.1", "psyq-4.3", "psyq-4.4"])
def test_a_psyq_image_that_runs_wibo_is_not_bridged_as_wine(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """These images run their tools under wibo (``REBREW_RUNNER=wibo``), so the bridge,
    which drives tools through ``wine``, refuses them for their runtime."""
    from rebrew.cli import CommandExit

    with pytest.raises(CommandExit):
        cmake_tc._resolve_spec(name, json_mode=True)
    message = json.loads(capsys.readouterr().err)["error"]["message"]
    assert message.startswith(f"toolchain {name!r} runs through a wibo image")


def _borland_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    proj = tmp_path / "proj"
    (proj / "build").mkdir(parents=True)
    (proj / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(proj / "build")
    monkeypatch.setenv("REBREW_WINEPREFIX", str(tmp_path / "prefix"))
    (tmp_path / "prefix").mkdir()
    (tmp_path / "prefix" / ".update-timestamp").write_text("", encoding="utf-8")
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    return proj


def test_borland_compile_runs_bcc32_with_wine_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    proj = _borland_project(tmp_path, monkeypatch)
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    source = proj / "src" / "a.c"
    args = [f"-I{proj}/include", "-DX=1", "-c", "-oCMakeFiles/t.dir/src/a.c.obj", str(source)]
    assert _docker_run(TOOLCHAINS["borland-5.0"], "cl", args) == 0
    (cmd,) = calls
    tail = cmd[cmd.index("--entrypoint") + 4 :]
    assert tail == [
        "/opt/bcc50/BIN/BCC32.EXE",
        r"-IZ:\opt\bcc50\INCLUDE",
        # BCC32 resolves quoted includes from the cwd; rebrew test adds the source dir.
        "-I" + _to_w(f"{proj}/src"),
        "-I" + _to_w(f"{proj}/include"),
        "-DX=1",
        "-c",
        "-o" + _to_w(f"{proj}/build/CMakeFiles/t.dir/src/a.c.obj"),
        _to_w(str(source)),
    ]


def test_borland_link_writes_a_tlink32_response_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """TLINK32 reads one field per response-file line, objects joined by ``+``."""
    proj = _borland_project(tmp_path, monkeypatch)
    seen: list[tuple[list[str], str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        response = cmd[-1]
        assert response.startswith("@Z:")
        path = Path(response[3:].replace("\\", "/"))
        seen.append((cmd, path.read_bytes().decode("ascii")))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    args = [
        "/Tpe",
        "/aa",
        "c0w32.obj",
        "CMakeFiles/t.dir/a.c.obj",
        "CMakeFiles/t.dir/b.c.obj",
        "/OUT:game.exe",
        "import32.lib",
        "cw32i.lib",
    ]
    assert _docker_run(TOOLCHAINS["borland-5.0"], "link", args) == 0
    ((cmd, text),) = seen
    assert cmd[cmd.index("--entrypoint") + 4] == "/opt/bcc50/BIN/TLINK32.EXE"
    build = f"{proj}/build"
    assert text.split("\r\n") == [
        r"/Tpe /aa /LZ:\opt\bcc50\LIB c0w32.obj +",
        _to_w(f"{build}/CMakeFiles/t.dir/a.c.obj") + " +",
        _to_w(f"{build}/CMakeFiles/t.dir/b.c.obj"),
        _to_w(f"{build}/game.exe"),
        _to_w(f"{build}/game.map"),
        "import32.lib cw32i.lib",
        "",
        "",
        "",
    ]


def test_borland_link_response_file_is_windows1252(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A non-ASCII object name reaches TLINK32 in ANSI bytes, not a codec crash.

    ``café.obj`` (one Unicode name) and a raw 0xE9 filename byte
    (surrogateescape) both write cp1252 ``caf\xe9.obj``; a CJK name
    TLINK32 cannot name at all is a ConfigError, not UnicodeEncodeError.
    """
    _borland_project(tmp_path, monkeypatch)
    seen: list[bytes] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        path = Path(cmd[-1][3:].replace("\\", "/"))
        seen.append(path.read_bytes())
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    raw_name = os.fsdecode(b"caf\xe9.obj")
    for name in ("café.obj", raw_name):
        seen.clear()
        assert _docker_run(TOOLCHAINS["borland-5.0"], "link", [name, "/OUT:game.exe"]) == 0
        assert b"caf\xe9.obj" in seen[0]
    from rebrew.errors import ConfigError

    with pytest.raises(ConfigError, match="Windows-1252"):
        _docker_run(TOOLCHAINS["borland-5.0"], "link", ["名前.obj", "/OUT:game.exe"])


def test_response_file_inside_project_under_nfd_spelling(tmp_path: Path) -> None:
    """A decomposing volume's NFD root matches CMake's NFC response path.

    The file is inside the project either way; only the spelling differs.
    A sibling directory sharing the NFC prefix is still refused.
    """
    import unicodedata

    from rebrew.buildsys.cmake_tc import _response_source

    nfc_root = tmp_path / unicodedata.normalize("NFC", "caféproj")
    nfd_bytes = (
        os.fsencode(str(tmp_path)) + b"/" + unicodedata.normalize("NFD", "caféproj").encode()
    )
    nfd_root = Path(os.fsdecode(nfd_bytes))
    nfd_root.mkdir(parents=True)
    response = nfd_root / unicodedata.normalize("NFC", "café.rsp")
    response.write_text("/MACHINE:I386\n", encoding="utf-8")
    _response_source(str(response), nfc_root)
    sibling = tmp_path / (unicodedata.normalize("NFC", "caféproj") + "-evil")
    sibling.mkdir()
    outside = sibling / "x.rsp"
    outside.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="escapes the project"):
        _response_source(str(outside), nfc_root)


@pytest.mark.parametrize(
    ("mode", "args", "message"),
    [
        ("lib", ["/OUT:x.lib", "a.obj"], "no lib tool"),
        ("link", ["a.obj"], "/OUT:"),
        ("link", ["a.obj", "/OUT:x.exe", "stray"], "unrecognized TLINK32 argument"),
    ],
)
def test_borland_driver_refuses_what_it_cannot_bridge(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str, args: list[str], message: str
) -> None:
    from rebrew.errors import ConfigError

    _borland_project(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "rebrew.buildsys.cmake_tc.run_process_group",
        lambda *a, **k: pytest.fail("no container may start"),
    )
    with pytest.raises(ConfigError, match=message):
        _docker_run(TOOLCHAINS["borland-5.0"], mode, args)


def test_borland_link_expands_cmakes_object_response_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Ninja passes a long object list as ``@<rsp>``; its objects join TLINK32's object field."""
    proj = _borland_project(tmp_path, monkeypatch)
    (proj / "build/CMakeFiles").mkdir(parents=True, exist_ok=True)
    (proj / "build/CMakeFiles/t.rsp").write_text(
        "CMakeFiles/t.dir/a.c.obj CMakeFiles/t.dir/b.c.obj\n", encoding="ascii"
    )
    seen: list[str] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        seen.append(Path(cmd[-1][3:].replace("\\", "/")).read_bytes().decode("ascii"))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    args = ["/Tpe", "c0w32.obj", "@CMakeFiles/t.rsp", "/OUT:game.exe", "import32.lib"]
    assert _docker_run(TOOLCHAINS["borland-5.0"], "link", args) == 0
    build = f"{proj}/build"
    assert seen[0].split("\r\n")[:3] == [
        r"/Tpe /LZ:\opt\bcc50\LIB c0w32.obj +",
        _to_w(f"{build}/CMakeFiles/t.dir/a.c.obj") + " +",
        _to_w(f"{build}/CMakeFiles/t.dir/b.c.obj"),
    ]


def test_borland_link_response_file_keeps_windows_backslashes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    proj = _borland_project(tmp_path, monkeypatch)
    (proj / "build/CMakeFiles").mkdir(parents=True, exist_ok=True)
    (proj / "build/CMakeFiles/t.rsp").write_text(
        "CMakeFiles\\t.dir\\a.c.obj CMakeFiles\\t.dir\\b.c.obj\r\n", encoding="ascii", newline=""
    )
    seen: list[str] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        seen.append(Path(cmd[-1][3:].replace("\\", "/")).read_bytes().decode("ascii"))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    assert (
        _docker_run(TOOLCHAINS["borland-5.0"], "link", ["@CMakeFiles/t.rsp", "/OUT:game.exe"]) == 0
    )
    build = f"{proj}/build"
    assert seen[0].split("\r\n")[:3] == [
        r"/LZ:\opt\bcc50\LIB CMakeFiles\t.dir\a.c.obj +",
        r"CMakeFiles\t.dir\b.c.obj",
        _to_w(f"{build}/game.exe"),
    ]


def test_borland_link_refuses_a_response_file_outside_the_project(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _borland_project(tmp_path, monkeypatch)
    outside = tmp_path / "outside.rsp"
    outside.write_text("x.obj\n", encoding="ascii")
    with pytest.raises(ValueError, match="escapes the project"):
        _docker_run(TOOLCHAINS["borland-5.0"], "link", [f"@{outside}", "/OUT:game.exe"])


def test_borland_toolchain_drives_compile_and_link(tmp_path: Path) -> None:
    """A real CMake configure and build runs each rule through the driver."""
    cmake = shutil.which("cmake")
    if cmake is None:
        pytest.skip("cmake not installed")
    generate_toolchain_file(TOOLCHAINS["borland-5.0"], tmp_path / "cmake")
    log = tmp_path / "driver.log"
    stub = tmp_path / "rebrew"
    # Records each driver call and creates the object or image it names.
    stub.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{log}"\n'
        'for a; do case $a in -o*) : > "${a#-o}";; /OUT:*) : > "${a#/OUT:}";; esac; done\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    (src / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\nproject(t C)\n"
        "add_executable(game a.c)\n"
        "target_link_options(game PRIVATE /Tpe c0w32.obj)\n"
        "target_link_libraries(game PRIVATE import32.lib cw32i.lib)\n",
        encoding="utf-8",
    )
    env = {**os.environ, "REBREW_EXECUTABLE": str(stub)}
    build = tmp_path / "build"
    toolchain = tmp_path / "cmake" / "toolchain-borland-5.0-docker.cmake"
    result = subprocess.run(
        [cmake, "-S", str(src), "-B", str(build), f"-DCMAKE_TOOLCHAIN_FILE={toolchain}"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    log.unlink(missing_ok=True)  # Configure may run compiler probes.
    result = subprocess.run([cmake, "--build", str(build)], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    compile_line, link_line = log.read_text(encoding="utf-8").splitlines()
    assert compile_line.startswith("build driver cl -- /REBREW_TOOLCHAIN:borland-5.0 ")
    assert " -c -o" in compile_line and compile_line.endswith(f"{src}/a.c")
    assert link_line.startswith("build driver link -- /REBREW_TOOLCHAIN:borland-5.0 ")
    words = link_line.split()
    assert words.index("c0w32.obj") < words.index("/OUT:game.exe")
    assert words[-2:] == ["import32.lib", "cw32i.lib"]


def test_response_dir_is_made_only_for_response_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A compile without ``@file`` stages nothing; a staged response file lives
    under ``.rebrew/`` and is removed after the run."""
    proj = _borland_project(tmp_path, monkeypatch)
    staged: list[Path] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        if cmd[-1].startswith("@Z:"):
            staged.append(Path(cmd[-1][3:].replace("\\", "/")))
            assert staged[-1].is_file()
        assert not list(proj.glob("rebrew-rsp-*"))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("rebrew.buildsys.cmake_tc.run_process_group", fake_run)
    spec = TOOLCHAINS["borland-5.0"]
    assert _docker_run(spec, "cl", ["-c", "-oa.c.obj", str(proj / "a.c")]) == 0
    assert not (proj / ".rebrew").exists()
    assert _docker_run(spec, "link", ["a.c.obj", "/OUT:game.exe"]) == 0
    (response,) = staged
    assert response.parent.parent == proj / ".rebrew"
    assert not response.parent.exists()


def test_wineprefix_thread_lock_aliases_resolved_paths(tmp_path: Path) -> None:
    """Distinct spellings of the same prefix must share one in-process lock."""
    prefix = tmp_path / "wineprefix"
    prefix.mkdir()
    aliased = tmp_path / "other" / ".." / "wineprefix"
    with cmake_tc._wineprefix_thread_lock(prefix):
        held = next(iter(cmake_tc._WINEPREFIX_THREAD_LOCKS.values())).lock
        alias_key = str(aliased.resolve())
        assert alias_key in cmake_tc._WINEPREFIX_THREAD_LOCKS
        assert cmake_tc._WINEPREFIX_THREAD_LOCKS[alias_key].lock is held
    assert not cmake_tc._WINEPREFIX_THREAD_LOCKS


def test_response_file_error_does_not_poison_later_args(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A failing nested rewrite must not leave its source marked active, or a
    later legitimate reference to the same file reads as recursive."""
    from rebrew.buildsys.cmake_tc import _rewrite_response_files

    (tmp_path / "rebrew-project.toml").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    inner = tmp_path / "inner.rsp"
    inner.write_text("/MACHINE:I386\n", encoding="utf-8")
    outer = tmp_path / "outer.rsp"
    outer.write_text("@" + str(inner) + " /BADTOKEN\n", encoding="utf-8")
    output = tmp_path / "copies"
    output.mkdir()
    # First call fails inside the nested rewrite; the retry against the same
    # file (now valid) must succeed instead of reporting recursion.
    outer.write_text("@" + str(tmp_path / "missing.rsp") + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        _rewrite_response_files("link", ["@" + str(outer)], output)
    outer.write_text("@" + str(inner) + "\n", encoding="utf-8")
    rewritten = _rewrite_response_files("link", ["@" + str(outer)], output)
    assert len(rewritten) == 1 and rewritten[0].startswith("@")
