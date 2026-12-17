"""Container-less ``host`` execution backend: cache, runners and refusals."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import tarfile
import threading
from pathlib import Path
from typing import Any

import pytest

from rebrew.compiler import host
from rebrew.compiler import toolchain as tc
from rebrew.compiler.toolchain import ToolchainError, run_toolchain
from rebrew.compiler.toolchain_spec import ToolchainSpec
from rebrew.utils import COMPILER_EXECUTION_BACKENDS

_TAG = "rebrew/msvc:6.0-win32"


def _spec(**overrides: Any) -> ToolchainSpec:
    fields: dict[str, Any] = {
        "name": "msvc-host",
        "image": _TAG,
        "binary": "cl",
        "runtime": "wine",
        "tool_root": "/opt/msvc6.0/VC98/Bin",
        "image_entrypoint": "/usr/local/bin/cl",
    }
    fields.update(overrides)
    return ToolchainSpec(**fields)


def _tar_bytes(members: list[tuple[str, bytes | None, str]]) -> bytes:
    """(name, payload, kind) where kind is file, dir, sym:<target> or whiteout."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            elif kind.startswith("sym:"):
                info.type = tarfile.SYMTYPE
                info.linkname = kind[4:]
                archive.addfile(info)
            else:
                data = payload or b""
                info.size = len(data)
                info.mode = 0o755
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _docker_archive(path: Path, layers: list[bytes], env: list[str] | None = None) -> str:
    config = json.dumps({"config": {"Env": env or [], "User": "rebrew"}}).encode()
    digest = hashlib.sha256(config).hexdigest()
    names = [f"layer{i}.tar" for i in range(len(layers))]
    manifest = json.dumps([{"Config": f"{digest}.json", "RepoTags": [_TAG], "Layers": names}])
    members: list[tuple[str, bytes | None, str]] = [
        ("manifest.json", manifest.encode(), "file"),
        (f"{digest}.json", config, "file"),
    ]
    members += [(n, data, "file") for n, data in zip(names, layers, strict=True)]
    path.write_bytes(_tar_bytes(members))
    return f"sha256:{digest}"


def _imported(tmp_path: Path, env: list[str] | None = None) -> str:
    layer = _tar_bytes(
        [
            ("opt/msvc6.0/VC98/Bin/CL.EXE", b"MZcl", "file"),
            ("opt/msvc6.0/VC98/Bin/msvcrt.dll", b"MZcrt", "file"),
            ("usr/bin/wine", b"elf", "file"),
        ]
    )
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, [layer], env)
    image_id, cached = host.import_host_image(_TAG, archive=archive)
    assert (image_id, cached) == (expected, False)
    return image_id


@pytest.fixture
def fake_wine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    wine = tmp_path / "bin" / "wine"
    wine.parent.mkdir()
    wine.write_text("#!/bin/sh\necho 'wine-test-1.0'\n")
    wine.chmod(0o755)
    monkeypatch.setenv("REBREW_HOST_WINE", str(wine))
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    monkeypatch.delenv(host.UNPINNED_CLOCK_ENV, raising=False)
    host._wine_version.cache_clear()
    return wine


class TestBackendValidation:
    def test_host_is_an_execution_backend(self) -> None:
        assert "host" in COMPILER_EXECUTION_BACKENDS

    def test_environment_override_accepts_host(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "t"\n[targets.t]\nbinary = "t.exe"\n', encoding="utf-8"
        )
        (tmp_path / "t.exe").write_bytes(b"MZ")
        monkeypatch.setenv("REBREW_EXECUTION_BACKEND", "host")
        cfg = load_config(tmp_path)
        assert cfg.execution_backend == "host"

    def test_unsupported_runtime_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ToolchainError, match="runtime 'dosbox' is not supported") as exc:
            run_toolchain(_spec(runtime="dosbox"), [], workdir=tmp_path, execution_backend="host")
        assert exc.value.kind == "validation"

    def test_native_runtime_reuses_the_native_runner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen: list[str] = []

        def native(run: Any) -> tc.RunResult:
            seen.append(run.spec.name)
            return tc.RunResult(0, "", "", backend="native")

        monkeypatch.setitem(tc._HOST_RUNNERS, "native", native)
        result = run_toolchain(
            _spec(runtime="native", image=None), [], workdir=tmp_path, execution_backend="host"
        )
        assert result.backend == "native" and seen == ["msvc-host"]


class TestImageCache:
    def test_layers_whiteouts_and_opt_filter(self, tmp_path: Path) -> None:
        first = _tar_bytes(
            [
                ("opt/t/old.txt", b"old", "file"),
                ("opt/t/keep.txt", b"v1", "file"),
                ("etc/passwd", b"root", "file"),
            ]
        )
        second = _tar_bytes(
            [("opt/t/.wh.old.txt", None, "file"), ("opt/t/keep.txt", b"v2", "file")]
        )
        archive = tmp_path / "image.tar"
        image_id = _docker_archive(archive, [first, second])
        assert host.import_host_image(_TAG, archive=archive) == (image_id, False)
        rootfs = host.host_rootfs(image_id)
        assert (rootfs / "opt/t/keep.txt").read_bytes() == b"v2"
        assert not (rootfs / "opt/t/old.txt").exists()
        assert not (rootfs / "etc").exists()
        assert host.host_image_id(_TAG) == image_id
        # Content addressed: a second import of the same config is a cache hit.
        assert host.import_host_image(_TAG, archive=archive) == (image_id, True)

    def test_symlink_escape_is_refused(self, tmp_path: Path) -> None:
        layer = _tar_bytes([("opt/link", None, f"sym:{tmp_path}"), ("opt/link/evil", b"x", "file")])
        archive = tmp_path / "image.tar"
        _docker_archive(archive, [layer])
        with pytest.raises(host.HostError, match="escapes"):
            host.import_host_image(_TAG, archive=archive)
        assert not (tmp_path / "evil").exists()

    def test_repinned_image_uses_a_new_directory(self, tmp_path: Path) -> None:
        archive = tmp_path / "image.tar"
        first = _docker_archive(archive, [_tar_bytes([("opt/a", b"1", "file")])], ["A=1"])
        host.import_host_image(_TAG, archive=archive)
        second = _docker_archive(archive, [_tar_bytes([("opt/a", b"2", "file")])], ["A=2"])
        host.import_host_image(_TAG, archive=archive)
        assert first != second
        assert host.host_image_id(_TAG) == second
        assert (host.host_rootfs(first) / "opt/a").read_bytes() == b"1"
        assert (host.host_rootfs(second) / "opt/a").read_bytes() == b"2"

    def test_one_source_required(self) -> None:
        with pytest.raises(host.HostError, match="exactly one"):
            host.import_host_image(_TAG)

    def test_unimported_image_names_the_import_command(
        self, tmp_path: Path, fake_wine: Path
    ) -> None:
        with pytest.raises(ToolchainError, match="rebrew toolchain host-import msvc-host") as exc:
            run_toolchain(_spec(), ["/c", "t.c"], workdir=tmp_path, execution_backend="host")
        assert exc.value.kind == "missing"


class TestWineRunner:
    def test_resolve_wine_requires_absolute_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        with pytest.raises(host.HostError, match="absolute"):
            host.resolve_wine({"REBREW_HOST_WINE": "wine"})
        with pytest.raises(host.HostError, match="REBREW_HOST_WINE"):
            host.resolve_wine({"PATH": ""})

    def test_remap_image_paths(self) -> None:
        root = Path("/cache/rootfs")
        assert host.remap_image_path("Z:\\opt\\msvc\\VC98\\Lib", root) == (
            "Z:\\cache\\rootfs\\opt\\msvc\\VC98\\Lib"
        )
        assert host.remap_image_path("Z:\\opt\\a;Z:\\opt\\b", root) == (
            "Z:\\cache\\rootfs\\opt\\a;Z:\\cache\\rootfs\\opt\\b"
        )
        assert host.remap_image_path("/opt/x/CL.EXE", root) == "/cache/rootfs/opt/x/CL.EXE"
        assert host.remap_image_path("/O2", root) == "/O2"
        assert host.remap_image_path("Z:\\optional", root) == "Z:\\optional"

    def test_compile_runs_image_tool_with_pinned_env(
        self, tmp_path: Path, fake_wine: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        image_id = _imported(tmp_path, ["WINEDLLOVERRIDES=msvcrt=n,b"])
        rootfs = host.host_rootfs(image_id)
        calls: list[tuple[list[str], dict[str, Any]]] = []

        def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, "t.c\n", "")

        monkeypatch.setattr(host, "run_process_group", fake_run)
        workdir = tmp_path / "work"
        result = run_toolchain(
            _spec(), ["/c", "/Fot.obj", "t.c"], workdir=workdir, execution_backend="host"
        )
        assert result.ok and result.backend == "host" and result.image_id == image_id
        argv, kwargs = calls[-1]
        assert sum(c[0][1:] == ["wineboot", "-i"] for c in calls) == 1
        assert argv == [str(fake_wine), str(rootfs / "opt/msvc6.0/VC98/Bin/CL.EXE"), "/c",
                        "/Fot.obj", "t.c"]  # fmt: skip
        env = kwargs["env"]
        assert kwargs["cwd"] == str(workdir)
        assert env["INCLUDE"] == "Z:" + str(rootfs / "opt/msvc6.0/VC98/Include").replace("/", "\\")
        assert env["WINEDEBUG"] == "-all" and env["TZ"] == "UTC0" and env["LC_ALL"] == "C"
        assert env["WINEDLLOVERRIDES"].endswith(";msvcrt=n,b")
        prefix = Path(env["WINEPREFIX"])
        assert prefix.is_relative_to(host.cache_root())
        # The native-first DLL is installed where KnownDLL loading looks.
        assert (prefix / "drive_c/windows/system32/msvcrt.dll").read_bytes() == b"MZcrt"

    def test_wine_entrypoint_takes_tool_from_args(
        self, tmp_path: Path, fake_wine: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        image_id = _imported(tmp_path)
        seen: list[list[str]] = []
        monkeypatch.setattr(
            host,
            "run_process_group",
            lambda argv, **_: seen.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""),
        )
        run_toolchain(
            _spec(image_entrypoint="/usr/bin/wine"),
            ["/opt/msvc6.0/VC98/Bin/CL.EXE", "/c"],
            workdir=tmp_path,
            execution_backend="host",
            image_id=image_id,
        )
        assert seen[-1][1].endswith("opt/msvc6.0/VC98/Bin/CL.EXE") and seen[-1][2:] == ["/c"]

    def test_source_date_epoch_is_refused(
        self, tmp_path: Path, fake_wine: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _imported(tmp_path)
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        with pytest.raises(ToolchainError, match="cannot pin the guest clock") as exc:
            run_toolchain(_spec(), ["/c"], workdir=tmp_path, execution_backend="host")
        assert exc.value.kind == "validation"
        monkeypatch.setenv(host.UNPINNED_CLOCK_ENV, "1")
        assert host.clock_refusal() == ""

    def test_prefix_is_created_once_under_concurrency(
        self, tmp_path: Path, fake_wine: Path
    ) -> None:
        boots: list[list[str]] = []
        gate = threading.Barrier(4)

        def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
            if argv[1:] == ["wineboot", "-i"]:
                boots.append(argv)
                Path(kwargs["env"]["WINEPREFIX"], "system.reg").write_text(
                    "seeded", encoding="utf-8"
                )
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        image_id = "sha256:" + "b" * 64
        found: list[Path] = []

        def worker() -> None:
            gate.wait()
            found.append(host.wineprefix(fake_wine, image_id, runner=runner))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(boots) == 1 and len(set(found)) == 1
        assert (found[0] / "system.reg").read_text() == "seeded"

    def test_failed_wineboot_leaves_no_ready_prefix(self, tmp_path: Path, fake_wine: Path) -> None:
        def runner(argv: list[str], **_: Any) -> subprocess.CompletedProcess[Any]:
            return subprocess.CompletedProcess(argv, 1, b"", b"")

        with pytest.raises(host.HostError, match="wineboot failed"):
            host.wineprefix(fake_wine, "sha256:" + "c" * 64, runner=runner)


class TestCacheIdentity:
    def test_host_identity_differs_from_containers(self, fake_wine: Path) -> None:
        identity = tc.compiler_backend_identity("host")
        assert identity.startswith(f"host-{host.HOST_CACHE_ABI}:")
        assert str(fake_wine.resolve()) in identity and "wine-test-1.0" in identity
        assert identity not in {tc.compiler_backend_identity(""), "docker", "podman"}

    def test_host_identity_tracks_the_wine(
        self, tmp_path: Path, fake_wine: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        first = tc.compiler_backend_identity("host")
        other = tmp_path / "other-wine"
        other.write_text("#!/bin/sh\necho 'wine-test-2.0'\n")
        other.chmod(0o755)
        monkeypatch.setenv("REBREW_HOST_WINE", str(other))
        assert tc.compiler_backend_identity("host") != first


@pytest.mark.skipif(
    not os.environ.get("REBREW_HOST_WINE") or not os.environ.get("REBREW_HOST_TEST_ARCHIVE"),
    reason="set REBREW_HOST_WINE and REBREW_HOST_TEST_ARCHIVE (an msvc image save archive)",
)
def test_real_wine_compiles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Opt-in: compile with a real host Wine from a saved MSVC image archive."""
    archive = Path(os.environ["REBREW_HOST_TEST_ARCHIVE"])
    tool_root = os.environ.get("REBREW_HOST_TEST_TOOL_ROOT", "/opt/msvc6.0-sp5-pp/VC98/Bin")
    spec = _spec(tool_root=tool_root)
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    image_id, _ = host.import_host_image(_TAG, archive=archive)
    (tmp_path / "t.c").write_text("int f(int x) { return x * 3; }\n")
    result = run_toolchain(
        spec, ["/nologo", "/c", "/O2", "/Fot.obj", "t.c"], workdir=tmp_path,
        execution_backend="host", image_id=image_id, timeout=300,
    )  # fmt: skip
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / "t.obj").read_bytes()[:2] == b"\x4c\x01"
