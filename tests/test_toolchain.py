"""Tests for rebrew.compiler.toolchain — standardized toolchain invocation."""

from __future__ import annotations

import contextlib
import logging
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, ClassVar, Self
lazy from collections.abc import Callable, Generator, Iterator

import pytest
from cli_json import cli_command_section, cli_payload, undocumented_members

from rebrew.compiler.toolchain import (
    TOOLCHAINS,
    RunResult,
    ToolchainError,
    ToolchainSpec,
    bind_mount,
    get_toolchain,
    image_msvc_env,
    run_toolchain,
)
from rebrew.toolchain_cli.smoke import DOCKER_BUILD_TIMEOUT_S

#: Dockerfile ENTRYPOINT wrapper; image-entrypoint gate scans every toolchain.
_DOCKERFILE_ENTRYPOINT_RE = re.compile(r'^ENTRYPOINT \["([^"]+)"\]', re.MULTILINE)


def _kvm_stat_result(path: Path) -> Any:
    """Stat stand-in: ``/dev/kvm`` is a character device, everything else missing."""
    if str(path) == "/dev/kvm":
        return _FakeKvmStat()
    raise OSError("missing")


class _FakeKvmStat:
    """Minimal ``os.stat_result`` stand-in carrying a character-device mode."""

    st_mode = stat.S_IFCHR | 0o600


class _FakeProc:
    def __init__(self, rc: int = 0, out: str = "", err: str = "") -> None:
        self.returncode = rc
        self.stdout = out
        self.stderr = err


class _DownloadResponse:
    """httpx.stream() stand-in for the pinned-download retry tests."""

    headers: ClassVar[dict[str, str]] = {}
    status_code = 200

    def __init__(
        self,
        *chunks: bytes,
        status_code: int = 200,
        location: str | None = None,
        error: Exception | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = {"location": location} if location else {}
        self._chunks = chunks or (b"payload",)
        self._error = error

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def raise_for_status(self) -> None:
        return None

    def iter_bytes(self) -> Iterator[bytes]:
        yield from self._chunks
        if self._error is not None:
            raise self._error


def _git_tracked_files(repo: Path) -> set[str] | None:
    """Repo-relative paths git tracks, or None when git cannot answer.

    Only the git index records what a fresh clone receives; a Dockerfile on
    disk proves nothing about reproducibility.
    """
    import subprocess

    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return {p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p}


DOCKER_FAKE_IMAGE_ID = "sha256:" + "d" * 64


def _monkey_docker(monkeypatch, *, available: bool = True, image: bool = True) -> list[list[str]]:
    """Fake docker availability + image presence + capture invocations."""
    calls: list[list[str]] = []

    def _run(cmd, **kwargs):
        calls.append(cmd)
        return _FakeProc(0, "compiled ok", "")

    monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: available)
    monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: available and image)
    monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
    # Dispatch admits the digest now; without a stub the fake would need a
    # real `docker image inspect` and fall back to the mutable tag.
    monkeypatch.setattr(
        "rebrew.compiler.toolchain.cached_image_digest",
        lambda *a, **k: DOCKER_FAKE_IMAGE_ID,
    )
    return calls


class TestRegistry:
    def test_list_toolchains_pairs_one_registry_generation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A row's profile and its origin come from the same snapshot.

        ``list_toolchains`` pairs the two tables; reading the globals
        separately let a mid-listing ``refresh_all()`` straddle two
        generations. The snapshot's origin disagrees with the ambient
        ``TOOLCHAIN_ORIGINS`` so a globals reader fails here.
        """
        import rebrew.compiler.toolchain as tc

        spec = ToolchainSpec(name="probe-1.0", image="rebrew/probe:1.0")
        monkeypatch.setattr(
            tc, "registry_snapshot", lambda: ({"probe-1.0": spec}, {"probe-1.0": "entry-point"})
        )
        monkeypatch.setattr(tc, "docker_available", lambda: False)

        rows = {row["name"]: row for row in tc.list_toolchains()}
        assert set(rows) == {"probe-1.0"}
        assert rows["probe-1.0"]["origin"] == "entry-point"
        assert rows["probe-1.0"]["image"] == "rebrew/probe:1.0"

    def test_get_unknown_raises(self) -> None:
        with pytest.raises(ToolchainError, match="unknown toolchain") as ei:
            get_toolchain("nope")
        assert ei.value.kind == "unknown"
        assert ei.value.name == "nope"
        assert ei.value.retryable is False

    def test_bare_error_kind_is_unknown_not_invocation(self) -> None:
        """A bare ToolchainError must not claim an invocation happened."""
        err = ToolchainError("boom")
        assert err.kind == "unknown"
        assert err.retryable is False

    def test_unknown_kind_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="ToolchainError kind"):
            ToolchainError("boom", kind="bogus")  # type: ignore[arg-type]

    def test_every_kind_is_constructible(self) -> None:
        from typing import get_args

        from rebrew.compiler.toolchain import TOOLCHAIN_ERROR_KINDS, ToolchainErrorKind

        assert frozenset(get_args(ToolchainErrorKind)) == TOOLCHAIN_ERROR_KINDS
        for kind in TOOLCHAIN_ERROR_KINDS:
            assert ToolchainError("boom", kind=kind).kind == kind  # type: ignore[arg-type]

    def test_ido_specs(self) -> None:
        """IDO reimplementations: native-Linux docker images, POSIX flags,
        ELF MIPS objects."""
        for name in ("ido-5.3", "ido-7.1"):
            spec = TOOLCHAINS[name]
            assert spec.image is not None and spec.image.startswith("rebrew/ido:")
            assert spec.image == f"rebrew/ido:{name.removeprefix('ido-')}-n64"
            assert spec.binary == "cc"
            assert spec.flags_style == "posix"
            assert spec.obj_ext == ".o"
            assert spec.runtime == "native"
        assert TOOLCHAINS["ido-7.1"].family == "ido"

    def test_delphi_1_0_host_binary_name(self) -> None:
        # Host executable DCC.EXE (uppercase on disk); the image ENTRYPOINT is
        # the dcc wrapper, published for consumers overriding the entrypoint.
        spec = TOOLCHAINS["delphi-1.0"]
        assert spec.binary == "DCC.EXE"
        assert spec.image_entrypoint == "/usr/local/bin/dcc"

    def test_image_backed_native_specs(self) -> None:
        """Formerly native PATH profiles are image-backed: the ENTRYPOINT is
        the wrapper, nothing runs from a host tree, defaults point at the
        newest version."""
        expected = {
            "gcc-16.2.0": "rebrew/gcc:16.2.0-linux-x64",
            "clang-23.1.4": "rebrew/clang:23.1.4-linux-x64",
            "mwcc-4.1-51213p1": "rebrew/mwcc:4.1-51213p1-gc",
            "saturn-cygnus-2.7-96Q3-native": "rebrew/saturn:cygnus-2.7-96Q3-native-saturn",
            "shc-5.0r32-sh2": "rebrew/shc:5.0r32-saturn",
            "gcc-14.2.0": "rebrew/gcc:14.2.0-linux-x64",
            "gcc-12.3.0": "rebrew/gcc:12.3.0-linux-x64",
            "clang-18.1.8": "rebrew/clang:18.1.8-linux-x64",
            "clang-16.0.4": "rebrew/clang:16.0.4-linux-x64",
            "mingw-16.2.0": "rebrew/mingw:16.2.0-win32",
            "mingw-14.2.0": "rebrew/mingw:14.2.0-win32",
            "watcom-2.0-win16": "rebrew/watcom:2.0-win16",
        }
        for name, image in expected.items():
            spec = TOOLCHAINS[name]
            assert spec.image == image, name
            assert spec.image_entrypoint is not None, name  # the ENTRYPOINT is published
            assert spec.image_entrypoint.startswith("/"), name
            assert spec.flags_style == "posix", name
            assert spec.host_path is None, name  # no host fallback tree
        assert TOOLCHAINS["gcc-14.2.0"].obj_ext == ".o"
        assert TOOLCHAINS["clang-16.0.4"].obj_ext == ".o"
        assert TOOLCHAINS["mingw-16.2.0"].obj_ext == ".obj"
        assert TOOLCHAINS["watcom-2.0-win16"].obj_ext == ".obj"
        assert TOOLCHAINS["watcom-2.0-win16"].bits == 16

    def test_canonical_catalog_is_available_with_matching_images(self) -> None:
        import hashlib
        import json

        from rebrew.compiler.toolchain_data import TOOLCHAINS_MANIFEST_SHA256, TOOLCHAINS_RELEASE
        from rebrew.compiler.toolchain_paths import toolchains_repo
        from rebrew.toolchain_cli.smoke import SMOKE_GOLDEN

        manifest = toolchains_repo() / "sources.json"
        if not manifest.exists():
            pytest.skip("recompile-toolchains checkout not present")
        generated = (toolchains_repo() / "toolchains.json").read_bytes()
        if hashlib.sha256(generated).hexdigest() != TOOLCHAINS_MANIFEST_SHA256:
            pytest.skip(f"checkout is not at the vendored release {TOOLCHAINS_RELEASE}")
        for name, entry in json.loads(manifest.read_text()).items():
            spec = TOOLCHAINS[name]
            assert spec.image == "rebrew/" + entry["host_dir"].replace("/", ":", 1), name
            assert spec.image_entrypoint == "/usr/local/bin/" + entry["recipe"]["entrypoint"], name
            assert name in SMOKE_GOLDEN, name

    def test_every_image_spec_publishes_entrypoint(self) -> None:
        """Every image-backed spec names its ENTRYPOINT wrapper as an absolute
        path, for consumers overriding the entrypoint."""
        for name, spec in TOOLCHAINS.items():
            if spec.image is None:
                continue
            assert spec.image_entrypoint is not None, name
            assert spec.image_entrypoint.startswith("/"), name

    def test_image_backed_native_sources_pinned(self) -> None:
        """Each image-backed native profile pins its image build source; no
        unpinned host-tree dependency."""
        from rebrew.compiler.toolchain_data import pinned_sources

        for name in (
            "gcc-16.2.0",
            "clang-23.1.4",
            "gcc-14.2.0",
            "gcc-12.3.0",
            "clang-18.1.8",
            "clang-16.0.4",
            "mingw-16.2.0",
            "mingw-14.2.0",
            "watcom-2.0-win16",
        ):
            src = pinned_sources()[name]
            assert src.url.startswith("https://"), name
            assert len(src.sha256) == 64, name
            assert "/" in src.host_dir, name

    def test_sixteen_bit_sources_are_url_pinned(self) -> None:
        """The six 16-bit toolchain images download a pinned
        archaic-toolchains codeload tarball, so `rebrew toolchain vendor
        <name>` reproduces that tree from the URL (requiring an unshipped
        media tarball made vendor unusable for them)."""
        from rebrew.compiler.toolchain_data import pinned_sources

        for name in (
            "msvc-1.0",
            "msvc-1.5",
            "msvc-1.52",
            "borland-2.0",
            "borland-3.1",
            "delphi-1.0",
        ):
            src = pinned_sources()[name]
            assert src.url.startswith("https://codeload.github.com/"), name
            assert len(src.sha256) == 64, name
            assert src.layout == "tar-strip1", name
            assert "/" in src.host_dir, name

    def test_family_derived_from_image_tag(self) -> None:
        """The toolchain-images/ top-level dir is the unversioned family
        (Godbolt-style) from the image repository, never the versioned
        profile id (msvc-1.52 -> msvc/, delphi-1.0 -> delphi/)."""
        assert TOOLCHAINS["msvc-6.0"].family == "msvc"
        assert TOOLCHAINS["msvc-1.52"].family == "msvc"
        assert TOOLCHAINS["delphi-1.0"].family == "delphi"
        assert TOOLCHAINS["watcom-2.0-win32"].family == "watcom"
        # the MinGW family is derived from the image repository (rebrew/mingw)
        assert TOOLCHAINS["mingw-16.2.0"].family == "mingw"
        assert TOOLCHAINS["clang-16.0.4"].family == "clang"


class TestImageMsvcEnv:
    """Every MSVC 6.0 image needs INCLUDE/LIB from its own tree.

    Not every service-pack ``cl`` wrapper exports them; a missing export is
    a C1083 the flag sweep reports as a compile failure (five of seven MSVC
    6.0 builds failed so before the runner supplied the env).
    """

    def test_every_msvc_6_0_profile_declares_the_container_root(self) -> None:
        for name in (
            "msvc-6.0",
            "msvc-6.0-sp1",
            "msvc-6.0-sp2",
            "msvc-6.0-sp3",
            "msvc-6.0-sp4",
            "msvc-6.0-sp5",
            "msvc-6.0-sp5-pp",
            "msvc-6.0-sp6",
        ):
            spec = TOOLCHAINS[name]
            assert spec.tool_root, f"{name} has no tool_root"
            env = image_msvc_env(spec)
            assert env["INCLUDE"].startswith("Z:\\opt\\")
            assert env["LIB"].startswith("Z:\\opt\\")

    def test_tool_root_matches_the_image_install_tree(self) -> None:
        """``tool_root`` must be the dir the image's ``CL.EXE`` lives in.

        A stale root points INCLUDE/LIB at a missing tree: C1083. Every
        msvc-6.0 image but the win9x repack unpacks to ``<install>/VC98/Bin``
        (an older 6.0-sp3 build's flat ``<install>/Bin`` is gone since the
        image is rebuilt from its Dockerfile).  The win9x repack is flat (its Dockerfile checks
        ``/opt/msvc6.0-win9x/Bin/CL.EXE`` and its wrapper sets ``INCLUDE`` to
        ``Z:\\opt\\msvc6.0-win9x\\Include``).
        """
        checked: list[str] = []
        for name, spec in TOOLCHAINS.items():
            if not (
                spec.image and spec.image.startswith("rebrew/msvc:") and spec.runtime == "wine"
            ):
                continue
            tag = spec.image.split(":", 1)[1]
            if not tag.endswith("-win32"):
                continue
            checked.append(name)
            install_root = "/opt/msvc" + tag[: -len("-win32")]
            assert spec.tool_root, f"{name} has no tool_root"
            assert spec.tool_root.startswith(install_root + "/"), (
                f"{name}: tool_root {spec.tool_root!r} is outside the image's "
                f"install tree {install_root!r}"
            )
            if install_root == "/opt/msvc6.0-win9x":
                assert spec.tool_root == f"{install_root}/Bin", name
            elif install_root.startswith("/opt/msvc6.0"):
                assert spec.tool_root.lower() == f"{install_root.lower()}/vc98/bin", (
                    f"{name}: tool_root {spec.tool_root!r} is not the image's VC98/Bin dir"
                )
        # A renamed tag or runtime must not make the loop a no-op.
        assert "msvc-6.0" in checked, checked

    def test_dirs_are_derived_from_tool_root(self) -> None:
        spec = ToolchainSpec(
            name="t",
            image="rebrew/msvc:6.0-win32",
            binary="cl",
            runtime="wine",
            tool_root="/opt/msvc6.0/VC98/Bin",
        )
        assert image_msvc_env(spec) == {
            "INCLUDE": "Z:\\opt\\msvc6.0\\VC98\\Include",
            "LIB": "Z:\\opt\\msvc6.0\\VC98\\Lib",
        }

    def test_tool_root_parsed_as_posix_on_a_windows_host(self) -> None:
        """``tool_root`` is a container path: host ``Path`` would backslash it."""
        from pathlib import PureWindowsPath

        spec = ToolchainSpec(
            name="t",
            image="rebrew/msvc:6.0-win32",
            binary="cl",
            runtime="wine",
            tool_root="/opt/msvc6.0/VC98/Bin",
        )
        # What the old host-Path derivation produced on Windows.
        assert str(PureWindowsPath(spec.tool_root).parent / "Include") != (
            "/opt/msvc6.0/VC98/Include"
        )
        assert image_msvc_env(spec) == {
            "INCLUDE": "Z:\\opt\\msvc6.0\\VC98\\Include",
            "LIB": "Z:\\opt\\msvc6.0\\VC98\\Lib",
        }

    def test_non_msvc_runtimes_get_no_env(self) -> None:
        assert (
            image_msvc_env(
                ToolchainSpec(
                    name="t",
                    image="rebrew/x:1",
                    binary="cc",
                    runtime="native",
                    tool_root="/opt/x/Bin",
                )
            )
            == {}
        )
        assert image_msvc_env(TOOLCHAINS["mingw-16.2.0"]) == {}


class TestContainerHardeningCoverage:
    def test_every_container_run_site_uses_docker_hardening_args(self) -> None:
        """A bare container argv would ship without the shared bounds.

        ``docker_hardening_args`` is the one place the cap drop,
        ``--pull=never`` ban, and resource limits live; its docstring
        promises every ``docker run`` uses it. Scan the source tree so
        a new run site that forgets the helper fails here instead of
        silently compiling without those bounds.
        """
        src = Path(__file__).resolve().parents[1] / "src" / "rebrew"
        offenders: list[str] = []
        for path in sorted(src.rglob("*.py")):
            lines = path.read_text(encoding="utf-8").splitlines()
            for index, line in enumerate(lines):
                stripped = line.strip()
                if stripped not in {'"run",', '"create",'}:
                    continue
                # Container argv sites pair the verb with ``--rm`` or
                # a container name; CLI command names (``@app.command(
                # "run"``) and in-process rebrew argv (``"match", "run"``)
                # do not.
                window = "\n".join(lines[max(0, index - 6) : index + 12])
                if "container_runtime(" not in window and "--name" not in window:
                    continue
                if "docker_hardening_args(" not in window:
                    offenders.append(f"{path.relative_to(src)}:{index + 1}: {stripped}")
        assert offenders == []


class TestBindMount:
    def test_host_path_is_absolute_and_resolved(self, tmp_path: Path) -> None:
        # docker resolves a relative -v source against the daemon's cwd; call
        # sites use this helper, not f-strings.
        assert bind_mount(tmp_path, "/work") == f"{tmp_path.resolve()}:/work"

    def test_relative_host_path_resolves_against_cwd(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "sub").mkdir()
        assert bind_mount("sub", "/out") == f"{(tmp_path / 'sub').resolve()}:/out"

    def test_readonly_appends_the_ro_suffix(self, tmp_path: Path) -> None:
        assert bind_mount(tmp_path, "/work", readonly=True) == f"{tmp_path.resolve()}:/work:ro"

    def test_windows_drive_host_uses_forward_slashes(self, tmp_path: Path, monkeypatch) -> None:
        # utils.Path on POSIX cannot spell C:\...; exercise the pure path.
        from rebrew.compiler.toolchain import bind_mount as bm

        monkeypatch.setattr(
            "rebrew.compiler.toolchain.Path.resolve", lambda self: self, raising=False
        )
        got = bm(r"C:\Users\a\proj", "/work")
        assert got == "C:/Users/a/proj:/work"

    def test_container_path_is_left_verbatim(self, tmp_path: Path) -> None:
        # The container-side path is what the toolchain sees; the host resolve
        # must not rewrite it.
        assert bind_mount(tmp_path, str(tmp_path)) == f"{tmp_path.resolve()}:{tmp_path}"


class TestRunToolchain:
    def test_dash_leading_image_tag_is_refused(self) -> None:
        with pytest.raises(ValueError, match="must not start with"):
            ToolchainSpec(name="t", image="--privileged", binary="cl")

    @pytest.mark.parametrize("runner", ["wine", "wibo", "zine"])
    def test_pe_runner_reaches_only_pe_images(self, tmp_path: Path, monkeypatch, runner) -> None:
        monkeypatch.setenv("REBREW_RUNNER", runner)
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        calls = _monkey_docker(monkeypatch)
        run_toolchain(TOOLCHAINS["msvc-6.0"], ["/c", "f.c"], workdir=tmp_path)
        run_toolchain(TOOLCHAINS["gcc-14.2.0"], ["-c", "f.c"], workdir=tmp_path)
        assert f"REBREW_RUNNER={runner}" in calls[0]
        assert not any(arg.startswith("REBREW_RUNNER=") for arg in calls[1])

    @pytest.mark.parametrize("runtime,kvm", [("dosemu2", True), ("daze", False), ("native", False)])
    def test_kvm_device_only_for_dosemu(self, tmp_path: Path, monkeypatch, runtime, kvm) -> None:
        calls = _monkey_docker(monkeypatch)
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.Path.stat",
            lambda self: _kvm_stat_result(self),
        )
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.os.access",
            lambda path, mode: str(path) == "/dev/kvm",
        )
        spec = ToolchainSpec(name="dos", image="rebrew/dos:1", runtime=runtime)
        assert run_toolchain(spec, ["-c", "f.c"], workdir=tmp_path).ok
        assert ("/dev/kvm" in calls[0]) is kvm
        if kvm:
            index = calls[0].index("--device")
            assert calls[0][index + 1] == "/dev/kvm"
            assert index < calls[0].index(DOCKER_FAKE_IMAGE_ID)

    def test_kvm_device_omitted_without_host_device(self, tmp_path: Path, monkeypatch) -> None:
        """Without /dev/kvm a dosemu2 compile passes no --device: docker fails
        outright on a missing device node."""
        calls = _monkey_docker(monkeypatch)
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.Path.stat",
            lambda self: (_ for _ in ()).throw(OSError("missing")),
        )
        spec = ToolchainSpec(name="dos", image="rebrew/dos:1", runtime="dosemu2")
        assert run_toolchain(spec, ["-c", "f.c"], workdir=tmp_path).ok
        assert "/dev/kvm" not in calls[0]
        assert "--device" not in calls[0]

    def test_source_date_epoch_reaches_image(self, tmp_path: Path, monkeypatch) -> None:
        """The regular compile backend forwards the same epoch as CMake."""
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1071482016")
        calls = _monkey_docker(monkeypatch)
        spec = TOOLCHAINS["msvc-6.0"]
        assert run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path).ok
        assert calls[0].index("SOURCE_DATE_EPOCH=1071482016") < calls[0].index(DOCKER_FAKE_IMAGE_ID)

    def test_gcc_compile_maps_workdir_out_of_objects(self, tmp_path: Path, monkeypatch) -> None:
        """A gcc/clang compile carries the workdir prefix maps; BUILD_PATH_PREFIX_MAP
        alone is unread by upstream gcc/clang, so without them the random temp
        workdir leaks into -g/__FILE__ bytes under one cache key."""
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        calls = _monkey_docker(monkeypatch)
        spec = TOOLCHAINS["gcc-14.2.0"]
        assert run_toolchain(spec, ["-c", "f.c"], workdir=tmp_path).ok
        call = calls[0]
        for flag in ("-ffile-prefix-map=", "-fdebug-prefix-map=", "-fmacro-prefix-map="):
            assert any(arg.startswith(flag) and str(tmp_path) in arg for arg in call), call
        # A link through the same spec gets no remap a linker would reject.
        calls.clear()
        assert run_toolchain(spec, ["f.o", "-o", "a.out"], workdir=tmp_path).ok
        assert not any(arg.startswith("-ffile-prefix-map=") for arg in calls[0]), calls[0]

    def test_msvc6_compile_gets_no_brepro_it_would_reject(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """MSVC 6.0 predates /Brepro (19.26+); passing it would fail the compile
        with D8003. The remap is a no-op for every shipped profile today."""
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        calls = _monkey_docker(monkeypatch)
        spec = TOOLCHAINS["msvc-6.0"]
        assert run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path).ok
        assert "/Brepro" not in calls[0], calls[0]

    def test_source_date_epoch_pins_tz_to_utc(self, tmp_path: Path, monkeypatch) -> None:
        """__DATE__/__TIME__ expand in local time but the cache key hashes only
        the epoch, so the container clock is UTC with or without an epoch."""
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1071482016")
        monkeypatch.setenv("TZ", "Pacific/Kiritimati")
        calls = _monkey_docker(monkeypatch)
        spec = TOOLCHAINS["msvc-6.0"]
        assert run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path).ok
        assert calls[0].index("TZ=UTC0") < calls[0].index(DOCKER_FAKE_IMAGE_ID)

    def test_image_compile_pins_tz_without_epoch(self, tmp_path: Path, monkeypatch) -> None:
        """Without an epoch the ambient zone must not reach the compile: the
        key hashes no clock, so a zone would change __DATE__/__TIME__ bytes
        under the same key."""
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        monkeypatch.setenv("TZ", "Pacific/Kiritimati")
        calls = _monkey_docker(monkeypatch)
        spec = ToolchainSpec(
            name="t", image="rebrew/t:latest", binary="cl", image_entrypoint="/usr/local/bin/cl"
        )
        assert run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path).ok
        assert "TZ=UTC0" in calls[0]
        assert "SOURCE_DATE_EPOCH=" not in " ".join(calls[0])

    @pytest.mark.parametrize(
        ("epoch", "expected_tz"),
        [(None, "UTC0"), ("1071482016", "UTC0")],
        ids=["without-epoch", "with-epoch"],
    )
    def test_native_runtime_uses_cache_consistent_timezone(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        epoch: str | None,
        expected_tz: str | None,
    ) -> None:
        """Native compiles pin TZ=UTC0 with or without an epoch, keeping the
        ambient zone out of __DATE__/__TIME__."""
        if epoch is None:
            monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        else:
            monkeypatch.setenv("SOURCE_DATE_EPOCH", epoch)
        monkeypatch.setenv("TZ", "Pacific/Kiritimati")
        cl = tmp_path / "vc" / "bin" / "cl.exe"
        cl.parent.mkdir(parents=True)
        cl.write_bytes(b"MZ")
        spec = ToolchainSpec(
            name="t",
            image=None,
            binary="cl",
            runtime="native",
            host_path=tmp_path / "vc",
            host_bin="Bin",
        )
        seen: list[dict[str, str] | None] = []

        def _run(cmd, **kwargs):
            seen.append(kwargs.get("env"))
            return _FakeProc(0, "", "")

        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        assert run_toolchain(spec, ["/c", "t.c"], workdir=tmp_path).ok
        assert seen[0] is not None
        assert seen[0].get("TZ") == expected_tz
        assert seen[0].get("SOURCE_DATE_EPOCH") == epoch

    def test_native_runtime_drops_unkeyed_host_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CPATH, CL and INCLUDE change what a host compiler emits but are not in the cache key."""
        for name in ("CPATH", "C_INCLUDE_PATH", "CL", "_CL_", "INCLUDE", "GCC_EXEC_PREFIX"):
            monkeypatch.setenv(name, str(tmp_path / "elsewhere"))
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        monkeypatch.setenv("PATH", "/usr/bin")
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("TMPDIR", str(tmp_path))
        cc = tmp_path / "bin" / "cc"
        cc.parent.mkdir()
        cc.write_bytes(b"\x7fELF")
        spec = ToolchainSpec(
            name="t", image=None, binary="cc", runtime="native", host_path=tmp_path, host_bin="bin"
        )
        seen: list[dict[str, str]] = []

        def _run(cmd: list[str], **kwargs: Any) -> _FakeProc:
            seen.append(kwargs["env"])
            return _FakeProc(0, "", "")

        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        assert run_toolchain(spec, ["-c", "t.c"], workdir=tmp_path).ok
        assert seen[0] == {
            "PATH": "/usr/bin",
            "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path),
            "LC_ALL": "C",
            "TZ": "UTC0",
            "ZERO_AR_DATE": "1",
            "CCACHE_DISABLE": "1",
            "SCCACHE_DISABLE": "1",
            "BUILD_PATH_PREFIX_MAP": f"{tmp_path}=.",
        }

    def test_docker_compile_runs_as_the_image_user(self, tmp_path: Path, monkeypatch) -> None:
        # Images run as user rebrew (uid 1000), owner of the baked /opt/wineprefix; Wine refuses another
        # uid's prefix ("'/opt/wineprefix' is not owned by you"), so --user <host uid> breaks every compile
        # on a host whose uid is not 1000 (a CI runner is 1001).
        spec = ToolchainSpec(
            name="t", image="rebrew/t:latest", binary="cl", image_entrypoint="/usr/local/bin/cl"
        )
        calls = _monkey_docker(monkeypatch)
        run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path)
        assert "--user" not in calls[0]

    @pytest.mark.parametrize("runtime", ["docker", "/usr/bin/docker"])
    def test_docker_native_posix_compile_runs_as_host_user(
        self, tmp_path: Path, monkeypatch, runtime: str
    ) -> None:
        # Native POSIX containers (e.g. xt-xcc) have no Wine prefix; running as
        # the host uid:gid lets them read/write 0700 mkdtemp workdirs on hosts
        # whose uid differs from the image's default user.
        spec = ToolchainSpec(
            name="xcc",
            image="rebrew/xtensa-xcc:latest",
            binary="xt-xcc",
            runtime="native",
            flags_style="posix",
        )
        import os

        calls = _monkey_docker(monkeypatch)
        monkeypatch.setattr("rebrew.compiler.toolchain.container_runtime", lambda: runtime)
        run_toolchain(spec, ["-c", "f.c"], workdir=tmp_path)
        if hasattr(os, "getuid") and hasattr(os, "getgid"):
            expected = f"{os.getuid()}:{os.getgid()}"
            idx = calls[0].index("--user")
            assert calls[0][idx + 1] == expected

    def test_docker_backend_uses_image_and_mount(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        spec = ToolchainSpec(
            name="t", image="rebrew/t:latest", binary="cl", image_entrypoint="/usr/local/bin/cl"
        )
        calls = _monkey_docker(monkeypatch)
        r = run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path)
        assert r.backend == "docker"
        assert r.ok
        from rebrew.compiler.toolchain import docker_hardening_args

        assert calls[0][:3] == ["docker", "run", "--rm"]
        assert calls[0][3 : 3 + len(docker_hardening_args())] == docker_hardening_args()
        # Named so the timeout path can kill it (killing the docker CLI leaves
        # the container running under dockerd).
        name_at = 3 + len(docker_hardening_args())
        assert calls[0][name_at] == "--name"
        assert calls[0][name_at + 1].startswith("rebrew-")
        assert calls[0][name_at + 2 : name_at + 6] == [
            "-v",
            f"{tmp_path.resolve()}:/work",
            "-w",
            "/work",
        ]
        # image_compile_env always pins LC_ALL=C, TZ=UTC0, ZERO_AR_DATE=1;
        # without an epoch those are the only -e pairs before --entrypoint.
        # No BUILD_PATH_PREFIX_MAP: /work is already stable.
        assert calls[0][name_at + 6 : name_at + 15] == [
            "-e",
            "LC_ALL=C",
            "-e",
            "TZ=UTC0",
            "-e",
            "ZERO_AR_DATE=1",
            "--entrypoint",
            "/usr/local/bin/cl",
            "--",
        ]
        assert calls[0][name_at + 15] == DOCKER_FAKE_IMAGE_ID
        assert calls[0][name_at + 16 :] == ["/c", "f.c"]

    def test_docker_extra_mounts_are_read_only(self, tmp_path: Path, monkeypatch) -> None:
        """Include trees (project root included) mount read-only so the
        compiler cannot rewrite the host tree."""
        spec = ToolchainSpec(name="t", image="rebrew/t:latest", binary="cl")
        inc = tmp_path / "inc"
        inc.mkdir()
        calls = _monkey_docker(monkeypatch)
        run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path, mounts=[(str(inc), str(inc))])
        cmd = calls[0]
        assert cmd[cmd.index("-w") + 2 : cmd.index("-w") + 4] == [
            "-v",
            f"{inc.resolve()}:{inc}:ro",
        ]

    def test_docker_msvc_image_exports_include_and_lib(self, tmp_path: Path, monkeypatch) -> None:
        """An image-backed MSVC spec carries its own INCLUDE/LIB (SP wrappers
        that do not export them fail with C1083)."""
        spec = ToolchainSpec(
            name="t",
            image="rebrew/msvc:6.0-sp1-win32",
            binary="cl",
            runtime="wine",
            tool_root="/opt/msvc6.0-sp1/VC98/bin",
        )
        calls = _monkey_docker(monkeypatch)
        run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path)
        cmd = calls[0]
        include = "INCLUDE=Z:\\opt\\msvc6.0-sp1\\VC98\\Include"
        assert include in cmd
        assert "LIB=Z:\\opt\\msvc6.0-sp1\\VC98\\Lib" in cmd
        # env must precede the image tag, or docker reads it as a command.
        assert cmd.index(include) < cmd.index(DOCKER_FAKE_IMAGE_ID)

    def test_docker_without_entrypoint_passes_no_command(self, tmp_path: Path, monkeypatch) -> None:
        """Without image_entrypoint nothing follows the image tag: the image
        ENTRYPOINT runs as-is (Godbolt convention)."""
        spec = ToolchainSpec(name="t", image="rebrew/t:latest", binary="wcc386")
        calls = _monkey_docker(monkeypatch)
        run_toolchain(spec, ["-zq", "f.c"], workdir=tmp_path)
        assert "--pull=never" in calls[0]
        assert calls[0][calls[0].index(DOCKER_FAKE_IMAGE_ID) + 1 :] == ["-zq", "f.c"]

    def test_docker_passes_entrypoint_wrapper(self, tmp_path: Path, monkeypatch) -> None:
        """An explicit image_entrypoint is passed as ``--entrypoint`` right
        before the image, so an overriding consumer names the same wrapper."""
        spec = ToolchainSpec(
            name="t",
            image="rebrew/t:latest",
            binary="DCC.EXE",
            image_entrypoint="/usr/local/bin/dcc",
        )
        calls = _monkey_docker(monkeypatch)
        run_toolchain(spec, ["hello.dpr"], workdir=tmp_path)
        image_at = calls[0].index(DOCKER_FAKE_IMAGE_ID)
        assert calls[0][image_at - 3 : image_at] == ["--entrypoint", "/usr/local/bin/dcc", "--"]
        assert calls[0][image_at + 1 :] == ["hello.dpr"]

    @pytest.mark.parametrize("oci_runtime", ["", "runc", "crun", "youki"])
    def test_image_id_pins_the_run_and_skips_tag_presence(
        self, tmp_path: Path, monkeypatch, oci_runtime: str
    ) -> None:
        spec = ToolchainSpec(
            name="t", image="rebrew/t:latest", binary="cl", image_entrypoint="/usr/local/bin/cl"
        )
        calls = _monkey_docker(monkeypatch, image=False)
        monkeypatch.setenv("REBREW_OCI_RUNTIME", oci_runtime)
        seen = {"n": 0}

        def _present(tag: str) -> bool:
            del tag
            seen["n"] += 1
            return False

        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", _present)
        image_id = "sha256:" + "cd" * 32
        result = run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path, image_id=image_id)
        assert result.ok
        assert seen["n"] == 0
        assert "--pull=never" in calls[0]
        assert "--network=none" in calls[0]
        assert [arg for arg in calls[0] if arg.startswith("--runtime=")] == (
            [f"--runtime={oci_runtime}"] if oci_runtime else []
        )
        assert image_id in calls[0]
        assert spec.image not in calls[0]

    def test_malformed_image_id_is_a_validation_error(self, tmp_path: Path, monkeypatch) -> None:
        spec = ToolchainSpec(name="t", image="rebrew/t:latest", binary="cl")
        _monkey_docker(monkeypatch)
        with pytest.raises(ToolchainError, match="not a full sha256 digest") as ei:
            run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path, image_id="sha256:abcd")
        assert ei.value.kind == "validation"

    @pytest.mark.parametrize("oci_runtime", ["/tmp/runc", "--network=host", "runc --privileged"])
    def test_oci_runtime_requires_a_frontend_name(
        self, monkeypatch: pytest.MonkeyPatch, oci_runtime: str
    ) -> None:
        from rebrew.compiler.toolchain import docker_hardening_args
        from rebrew.errors import ConfigError

        monkeypatch.setenv("REBREW_OCI_RUNTIME", oci_runtime)
        with pytest.raises(ConfigError, match="REBREW_OCI_RUNTIME"):
            docker_hardening_args()

    def test_vm_seccomp_preserves_32_bit_file_io_and_limits_sockets(self) -> None:
        import json

        from rebrew.compiler.toolchain import docker_hardening_args

        prefix = "--security-opt=seccomp="
        option = next(arg for arg in docker_hardening_args(backend="sbx") if arg.startswith(prefix))
        profile = json.loads(Path(option.removeprefix(prefix)).read_text(encoding="utf-8"))
        rules = {
            name: rule
            for rule in profile["syscalls"]
            if rule["action"] == "SCMP_ACT_ALLOW"
            for name in rule["names"]
        }
        assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
        assert {"_llseek", "_newselect", "read", "write"} <= rules.keys()
        assert not {"socketcall", "io_uring_setup", "mount"} & rules.keys()
        for name in ("socket", "socketpair"):
            assert rules[name]["args"] == [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]

    @pytest.mark.parametrize(
        ("backend", "shim", "snapshotter"),
        [
            ("edera", "io.containerd.edera.v2", []),
            ("sbx", "io.containerd.nerdbox.v1", ["--snapshotter=erofs"]),
        ],
    )
    @pytest.mark.parametrize("configured", [True, False])
    @pytest.mark.parametrize("has_image", [True, False])
    def test_containerd_backend_runs_only_admitted_local_images(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        backend: str,
        shim: str,
        snapshotter: list[str],
        configured: bool,
        has_image: bool,
    ) -> None:
        import rebrew.compiler.toolchain as tc

        spec = TOOLCHAINS["msvc-6.0"]
        image_id = "sha256:" + "b" * 64
        container_id = "c" * 64
        commands: list[list[str]] = []
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "docker" if configured else backend)
        monkeypatch.setenv("REBREW_OCI_RUNTIME", "runc")
        monkeypatch.setattr(tc, "_toolchain_digest_cache", {})
        monkeypatch.setattr(tc, "docker_available", lambda **kwargs: True)

        def run(cmd: list[str], **kwargs: Any) -> _FakeProc:
            commands.append(cmd)
            if cmd[1] == "image":
                return _FakeProc(0, f"rebrew/msvc@{image_id}\n" if has_image else "", "")
            if cmd[1] == "run":
                Path(cmd[cmd.index("--cidfile") + 1]).write_text(container_id, encoding="utf-8")
            return _FakeProc(0, "", "")

        monkeypatch.setattr(tc, "run_process_group", run)
        options = {"execution_backend": backend} if configured else {}
        if not has_image:
            with pytest.raises(ToolchainError, match="no immutable local containerd image"):
                run_toolchain(spec, [], workdir=tmp_path, **options)
            assert len(commands) == 1
        else:
            result = run_toolchain(
                spec, ["/c", "f.c"], workdir=tmp_path, capture_image=True, **options
            )
            assert result.backend == backend
            assert result.image_id == image_id
            cmd = commands[1]
            assert cmd[:3] == ["nerdctl", "run", "--cidfile"]
            assert {"--network=none", "--pull=never", f"--runtime={shim}", *snapshotter} <= set(cmd)
            assert "--rm" not in cmd
            profile_opt = next(arg for arg in cmd if arg.startswith("--security-opt=seccomp="))
            assert Path(profile_opt.split("=", 2)[2]).is_file()
            assert "--runtime=runc" not in cmd
            assert cmd[-3:] == [image_id, "/c", "f.c"]
            assert commands[2:] == [["nerdctl", "rm", "-f", container_id]]
        assert commands[0] == [
            "nerdctl",
            "image",
            "inspect",
            "--format",
            "{{index .RepoDigests 0}}",
            spec.image,
        ]

    @pytest.mark.parametrize("task_state", [None, "created 0", "exited 1"])
    def test_nerdctl_distinguishes_compiler_exit_from_runtime_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, task_state: str | None
    ) -> None:
        import rebrew.compiler.toolchain as tc

        container_id = "c" * 64
        calls: list[list[str]] = []
        monkeypatch.setattr(tc, "docker_available", lambda **kwargs: True)

        def run(cmd: list[str], **kwargs: Any) -> _FakeProc:
            calls.append(cmd)
            if cmd[1] == "run":
                if task_state is not None:
                    Path(cmd[cmd.index("--cidfile") + 1]).write_text(container_id, encoding="utf-8")
                return _FakeProc(1, "", "compiler or shim diagnostic")
            return _FakeProc(0, task_state or "", "")

        monkeypatch.setattr(tc, "run_process_group", run)
        spec = TOOLCHAINS["msvc-6.0"]
        if task_state == "exited 1":
            result = run_toolchain(
                spec,
                [],
                workdir=tmp_path,
                image_id="sha256:" + "a" * 64,
                execution_backend="sbx",
            )
            assert result.returncode == 1
        else:
            with pytest.raises(ToolchainError, match=r"did not run the compiler \(exit 1\)"):
                run_toolchain(
                    spec,
                    [],
                    workdir=tmp_path,
                    image_id="sha256:" + "a" * 64,
                    execution_backend="sbx",
                )
        assert [cmd[1] for cmd in calls] == (
            ["run"] if task_state is None else ["run", "container", "rm"]
        )

    def test_wine_runtime_without_image_raises(self, tmp_path: Path, monkeypatch) -> None:
        """A wine-runtime spec without an image is not runnable: every Windows
        toolchain is docker-only (no host wine path)."""
        spec = ToolchainSpec(
            name="t",
            image=None,
            binary="cl",
            runtime="wine",
            host_path=tmp_path / "vc",
            host_bin="Bin",
        )
        calls: list[list[str]] = []

        def _run(cmd, **kwargs):
            calls.append(cmd)
            return _FakeProc(0, "", "")

        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        with pytest.raises(ToolchainError, match="no docker image"):
            run_toolchain(spec, ["/c", "t.c"], workdir=tmp_path)
        assert calls == [], "no subprocess may run for a wine spec without an image"

    @pytest.mark.parametrize("run_outcome", ["done", "timed-out", "failed-before-create"])
    def test_compile_receipt_comes_from_the_owned_container(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_outcome: str
    ) -> None:
        import subprocess

        cid = "c" * 64
        admitted = "sha256:" + "a" * 64
        measured = "sha256:" + "b" * 64
        spec = ToolchainSpec(name="t", image="rebrew/t:latest", binary="cl")
        calls: list[list[str]] = []

        def run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[1] == "run":
                assert "--rm" not in cmd and admitted in cmd
                if run_outcome == "failed-before-create":
                    raise FileNotFoundError("runtime unavailable")
                receipt = Path(cmd[cmd.index("--cidfile") + 1])
                receipt.write_text(cid, encoding="utf-8")
                if run_outcome == "timed-out":
                    raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
            if cmd[1:3] == ["container", "inspect"]:
                return _FakeProc(0, measured + "\n", "")
            return _FakeProc(0, "", "")

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", run)

        def compile_with_receipt() -> RunResult:
            return run_toolchain(
                spec, ["/c", "f.c"], workdir=tmp_path, image_id=admitted, capture_image=True
            )

        if run_outcome == "done":
            assert compile_with_receipt().image_id == measured
            assert calls[1][1:] == ["container", "inspect", "--format", "{{.Image}}", cid]
        else:
            with pytest.raises(ToolchainError, match="docker invocation failed"):
                compile_with_receipt()
        if run_outcome == "failed-before-create":
            assert len(calls) == 1
        else:
            assert calls[-1][1:] == ["rm", "-f", cid]

    def test_docker_timeout_kills_named_container(self, tmp_path: Path, monkeypatch) -> None:
        """A timed-out compile kills its container by name: the docker CLI's
        death leaves it under dockerd, and a GA sweep would pile up one hung
        wine process per timeout."""
        import subprocess as sp

        spec = ToolchainSpec(
            name="t", image="rebrew/t:latest", binary="cl", image_entrypoint="/usr/local/bin/cl"
        )
        calls: list[list[str]] = []

        def _run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[1] == "run":
                raise sp.TimeoutExpired(cmd, 300)
            return _FakeProc(0, "", "")

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.cached_image_digest", lambda *a, **k: "")
        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)

        with pytest.raises(ToolchainError, match="docker invocation failed") as error:
            run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path, timeout=1)

        assert error.value.retryable
        name = calls[0][calls[0].index("--name") + 1]
        assert calls[1:] == [[calls[0][0], "kill", name]]

    @pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit(143)])
    def test_docker_interrupt_kills_named_container(
        self, tmp_path: Path, monkeypatch, interrupt
    ) -> None:
        """Ctrl+C / SIGTERM (SystemExit) mid-compile kills only the docker
        CLI; the container is also killed by name and the interrupt
        propagates."""
        spec = ToolchainSpec(
            name="t", image="rebrew/t:latest", binary="cl", image_entrypoint="/usr/local/bin/cl"
        )
        calls: list[list[str]] = []

        exc: BaseException = (
            KeyboardInterrupt() if interrupt is KeyboardInterrupt else SystemExit(143)
        )

        def _run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[1] == "run":
                raise exc
            return _FakeProc(0, "", "")

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.cached_image_digest", lambda *a, **k: "")
        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)

        with pytest.raises(type(exc)):
            run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path, timeout=1)

        name = calls[0][calls[0].index("--name") + 1]
        assert calls[1:] == [[calls[0][0], "kill", name]]

    def test_docker_os_error_skips_kill(self, tmp_path: Path, monkeypatch) -> None:
        """If docker cannot be exec'd no container exists: no kill fires."""
        spec = ToolchainSpec(
            name="t", image="rebrew/t:latest", binary="cl", image_entrypoint="/usr/local/bin/cl"
        )
        calls: list[list[str]] = []

        def _run(cmd, **kwargs):
            calls.append(list(cmd))
            raise OSError("docker not found")

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.cached_image_digest", lambda *a, **k: "")
        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)

        with pytest.raises(ToolchainError, match="docker invocation failed"):
            run_toolchain(spec, ["/c", "f.c"], workdir=tmp_path)

        assert len(calls) == 1

    def test_native_runtime_without_image_uses_vendored_path(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """An image-less (plugin) spec execs its vendored/PATH binary directly,
        without wine glue."""
        cl = tmp_path / "vc" / "bin" / "cl.exe"
        cl.parent.mkdir(parents=True)
        cl.write_bytes(b"MZ")
        spec = ToolchainSpec(
            name="t",
            image=None,
            binary="cl",
            runtime="native",
            host_path=tmp_path / "vc",
            host_bin="Bin",
        )
        calls: list[list[str]] = []

        def _run(cmd, **kwargs):
            calls.append(cmd)
            return _FakeProc(0, "", "")

        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        r = run_toolchain(spec, ["/c", "t.c"], workdir=tmp_path)
        assert r.backend == "native"
        assert calls[0] == [str(cl), "/c", "t.c"]

    def test_missing_image_raises_with_build_hint(self, tmp_path: Path, monkeypatch) -> None:
        """An unbuilt image is a hard error telling the user to build it; no
        host fallback."""
        spec = ToolchainSpec(name="t", image="rebrew/t:latest", binary="cl")
        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.cached_image_digest", lambda *a, **k: "")
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        with pytest.raises(ToolchainError, match="not built") as ei:
            run_toolchain(spec, ["/c", "t.c"], workdir=tmp_path)
        assert ei.value.kind == "missing"
        assert ei.value.name == "t"
        assert ei.value.retryable is False

    def test_docker_unavailable_raises(self, tmp_path: Path, monkeypatch) -> None:
        """No docker daemon -> clear error before any invocation attempt."""
        spec = ToolchainSpec(name="t", image="rebrew/t:latest", binary="cl")
        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: False)
        with pytest.raises(ToolchainError, match="docker is not available") as ei:
            run_toolchain(spec, ["/c", "t.c"], workdir=tmp_path)
        assert ei.value.kind == "docker"
        assert ei.value.name == "t"
        assert ei.value.retryable is True


class TestCli:
    def test_list_registered_in_umbrella(self) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        result = CliRunner().invoke(umbrella, ["toolchain", "list", "--json"])
        assert result.exit_code == 0, result.output

        data = cli_payload(result)
        assert {t["name"] for t in data["toolchains"]} >= {
            "msvc-5.0",
            "msvc-4.2",
            "msvc-6.0",
            "delphi-1.0",
        }

    def test_unknown_status_errors(self) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        result = CliRunner().invoke(umbrella, ["toolchain", "status", "nope"])
        assert result.exit_code != 0
        assert "unknown toolchain 'nope'" in result.output

    def test_pull_host_only_errors(self, monkeypatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.compiler.toolchain_spec import ToolchainSpec

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: False)
        monkeypatch.setattr(
            toolchain_mod,
            "TOOLCHAINS",
            {**TOOLCHAINS, "hostcc": ToolchainSpec(name="hostcc", image=None, binary="hostcc")},
        )
        result = CliRunner().invoke(umbrella, ["toolchain", "pull", "hostcc"])
        assert result.exit_code == 2
        assert "host-only" in result.output

    def test_pull_unknown_errors(self) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        result = CliRunner().invoke(umbrella, ["toolchain", "pull", "nope"])
        assert result.exit_code == 2
        assert "unknown toolchain" in result.output

    def test_detect_json_standalone(self, tmp_path: Path, monkeypatch) -> None:
        """`toolchain detect` works without a project; no profile keys in JSON."""

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.toolchain_detect import ToolchainInfo

        bin_path = tmp_path / "x.exe"
        bin_path.write_bytes(b"MZ\x90\x00")
        monkeypatch.chdir(tmp_path)  # no rebrew-project.toml here — standalone mode
        info = ToolchainInfo(
            family="msvc",
            version_hint="MSVC 6.0",
            confidence="high",
            detected_by="die",
            evidence=["Compiler: Microsoft Visual C/C++"],
        )
        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", lambda p, **k: info)
        result = CliRunner().invoke(umbrella, ["toolchain", "detect", str(bin_path), "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["family"] == "msvc"
        assert data["version_hint"] == "MSVC 6.0"
        assert data["confidence"] == "high"
        assert undocumented_members(data, "toolchain detect") == []
        assert "msvc-6.0" in data["compatible_profiles"]
        assert "profile" not in data and "aligned" not in data

    def test_detect_alignment_mismatch(self, tmp_path: Path, monkeypatch) -> None:
        """A project profile that cannot byte-match the detection is flagged."""

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.toolchain_detect import ToolchainInfo

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\nname = "t"\ndefault_target = "main"\n'
            '[targets."main"]\nbinary = "original/x.exe"\n'
            '[compiler]\nprofile = "msvc-6.0"\n'
        )
        bin_path = tmp_path / "x.exe"
        bin_path.write_bytes(b"MZ\x90\x00")
        monkeypatch.chdir(tmp_path)
        info = ToolchainInfo(
            family="msvc",
            version_hint="16-bit MSVC-style NE",
            confidence="medium",
            detected_by="heuristics",
            arch="x86_16",
        )
        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", lambda p, **k: info)
        result = CliRunner().invoke(umbrella, ["toolchain", "detect", "x.exe", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["profile"] == "msvc-6.0"
        assert data["aligned"] is False
        assert "msvc-1.52" in data["explanation"]

    def test_detect_prints_an_unidentified_compiler(self, tmp_path: Path, monkeypatch) -> None:
        """Without a compiler family there are no profiles to list or to compare."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.toolchain_detect import ToolchainInfo

        bin_path = tmp_path / "x.exe"
        bin_path.write_bytes(b"MZ\x90\x00")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\nname = "t"\ndefault_target = "main"\n'
            '[targets."main"]\nbinary = "x.exe"\n[compiler]\nprofile = "msvc-6.0"\n'
        )
        monkeypatch.chdir(tmp_path)
        info = ToolchainInfo(family="unknown", arch="x86_32")
        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", lambda p, **k: info)
        result = CliRunner().invoke(umbrella, ["toolchain", "detect", str(bin_path)])
        assert result.exit_code == 0, result.output
        assert "Compiler not identified" in result.output
        assert "Architecture  x86_32" in result.output
        assert "Compatible" not in result.output
        assert "profile" not in result.output

    def test_detect_gcc_for_another_architecture(self, tmp_path: Path, monkeypatch) -> None:
        """Outside a project nothing warns about a missing configuration."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.toolchain_detect import ToolchainInfo

        bin_path = tmp_path / "sensor"
        bin_path.write_bytes(b"\x7fELF")
        monkeypatch.chdir(tmp_path)
        info = ToolchainInfo(family="gcc", arch="arm32", confidence="high")
        monkeypatch.setattr("rebrew.toolchain_detect.detect_toolchain", lambda p, **k: info)
        result = CliRunner().invoke(umbrella, ["toolchain", "detect", str(bin_path)])
        assert result.exit_code == 0, result.output
        text = " ".join(result.output.split())
        assert "warning: rebrew suggests no profile for GCC on arm32." in text
        assert "Compatible" not in text
        assert "not loaded" not in text

    def test_detect_missing_binary_errors(self, tmp_path: Path, monkeypatch) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(umbrella, ["toolchain", "detect", "nope.exe", "--json"])
        assert result.exit_code == 2
        data = cli_payload(result)
        assert data["error"] and data["code"] == 2

    def test_build_host_only_errors(self, monkeypatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.compiler.toolchain_spec import ToolchainSpec

        monkeypatch.setattr(
            toolchain_mod,
            "TOOLCHAINS",
            {**TOOLCHAINS, "hostcc": ToolchainSpec(name="hostcc", image=None, binary="hostcc")},
        )
        result = CliRunner().invoke(umbrella, ["toolchain", "build", "hostcc"])
        assert result.exit_code == 2
        assert "host-only" in result.output

    def test_build_missing_dockerfile_errors(self, monkeypatch, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        # An empty build-source dir reaches the Dockerfile check without a checkout.
        monkeypatch.setattr("rebrew.compiler.toolchain.require_toolchains_repo", lambda: tmp_path)
        result = CliRunner().invoke(umbrella, ["toolchain", "build", "watcom-2.0-win32"])
        assert result.exit_code == 2
        assert "Dockerfile" in result.output

    def test_update_reports_the_new_pin_and_edits_nothing(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The pins are recompile-toolchains': ``update`` only reports one.

        ``--apply`` rewrote rebrew's pin table and the first 64-hex string of
        the Dockerfile, which recompile-toolchains generates from ``sources.json``.
        """
        import hashlib

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        dockerfile = tmp_path / "msvc" / "6.0-win32" / "Dockerfile"
        dockerfile.parent.mkdir(parents=True)
        dockerfile.write_text("# generated by generate.py\n" + "a" * 64 + "\n")
        before = dockerfile.read_bytes()
        monkeypatch.setattr("rebrew.compiler.toolchain_paths.toolchains_repo", lambda: tmp_path)
        monkeypatch.setattr("rebrew.compiler.toolchain.require_toolchains_repo", lambda: tmp_path)
        archive = b"a newer upstream tarball"
        fetched: list[str] = []
        asked: list[tuple[str, ...]] = []

        def download(url: str, dest: Path, **_k: object) -> None:
            fetched.append(url)
            dest.write_bytes(archive)

        def live(*args: str) -> str:
            asked.append(args)
            return "c" * 40

        monkeypatch.setattr("rebrew.toolchain_cli.vendor.download_pinned_url", download)
        monkeypatch.setattr("rebrew.toolchain_cli.updates.live_commit_sha", live)
        result = CliRunner().invoke(umbrella, ["toolchain", "update", "msvc-6.0", "--json"])
        assert result.exit_code == 0, result.output
        # The pin names a commit: the new one is the default branch head's archive.
        assert asked == [("archaic-msvc", "msvc600", "HEAD")]
        assert fetched == ["https://codeload.github.com/archaic-msvc/msvc600/tar.gz/" + "c" * 40]
        report = cli_payload(result)
        assert report["status"] == "drifted"
        assert report["new"] == {"sha256": hashlib.sha256(archive).hexdigest(), "commit": "c" * 40}
        assert dockerfile.read_bytes() == before
        result = CliRunner().invoke(umbrella, ["toolchain", "update", "msvc-6.0", "--apply"])
        assert result.exit_code == 2


class TestPullToolchain:
    """pull_toolchain is a successful no-op for local images (built via
    `toolchain build`, not pulled)."""

    def test_already_present_skips_docker_pull(self, monkeypatch) -> None:
        from rebrew.compiler.toolchain import pull_toolchain

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        called: list[str] = []
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.run_process_group",
            lambda *a, **k: called.append(a) or type("R", (), {"returncode": 0})(),
        )
        tag, was_present = pull_toolchain("msvc-6.0")
        assert tag == "rebrew/msvc:6.0-win32"
        assert was_present is True
        assert not called  # no docker pull subprocess for a local image

    def test_absent_image_does_pull(self, monkeypatch) -> None:
        from rebrew.compiler.toolchain import pull_toolchain

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        # Swap inspects: backup absent, pull succeeds, verify sees a new id.
        calls = {"n": 0}

        def _run(cmd, **kwargs):
            if cmd[:2] == ["docker", "image"]:
                calls["n"] += 1
                if calls["n"] == 1:
                    return type("R", (), {"returncode": 1, "stdout": "", "stderr": ""})()
                return type("R", (), {"returncode": 0, "stdout": "sha256:NEW\n", "stderr": ""})()
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        tag, was_present = pull_toolchain("msvc-6.0")
        assert tag == "rebrew/msvc:6.0-win32"
        assert was_present is False

    def test_pull_uses_configured_runtime(self, monkeypatch) -> None:
        """pull routes through container_runtime(), not a hardcoded docker."""
        from rebrew.compiler.toolchain import pull_toolchain

        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podman")
        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        seen: list[list[str]] = []

        def _run(cmd, **kwargs):
            seen.append(cmd)
            if cmd[1] == "image":
                return type("R", (), {"returncode": 0, "stdout": "sha256:NEW\n", "stderr": ""})()
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        pull_toolchain("msvc-6.0")
        pulls = [c for c in seen if c[1] == "pull"]
        assert pulls and all(c[0] == "podman" for c in pulls)

    def test_pull_timeout_wraps_as_toolchain_error(self, monkeypatch) -> None:
        import subprocess

        from rebrew.compiler.toolchain import ToolchainError, pull_toolchain

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)

        def _run(cmd, **kwargs):
            if cmd[1] == "pull":
                raise subprocess.TimeoutExpired(cmd, timeout=1200)
            return type("R", (), {"returncode": 1, "stdout": "", "stderr": ""})()

        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        with pytest.raises(ToolchainError) as exc_info:
            pull_toolchain("msvc-6.0")
        assert exc_info.value.kind == "docker"
        assert exc_info.value.retryable is True
        assert "pull" in str(exc_info.value)

    def test_every_wine_image_spec_declares_tool_root(self) -> None:
        """Every image-backed MSVC wine spec carries tool_root for the CMake
        bridge and INCLUDE/LIB derivation. (mingw-16.2.0 is wine-driven but
        holds only gcc, no CL/LINK/LIB, so it has no tool_root and the bridge
        refuses it; see tests/test_cmake_tc.py)."""
        from rebrew.compiler.toolchain import TOOLCHAINS

        missing = [
            name
            for name, spec in TOOLCHAINS.items()
            if spec.image is not None
            and spec.runtime == "wine"
            and spec.family == "msvc"
            and not spec.tool_root
        ]
        assert missing == []
        assert TOOLCHAINS["mingw-16.2.0"].tool_root is None

    def test_cli_reports_already_present(self, monkeypatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: True)
        result = CliRunner().invoke(umbrella, ["toolchain", "pull", "msvc-6.0", "--json"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["already_present"] is True
        assert payload["pulled"] == "rebrew/msvc:6.0-win32"


class TestSwapToolchainImage:
    """swap_toolchain_image: backup→swap→rollback for toolchain images.

    A failed build/pull leaves (or, if the tag dangles, restores) the
    previous image under the tag; never a half-registered state.
    """

    TAG = "rebrew/msvc:6.0-win32"

    def _fake_docker(self, monkeypatch, initial_id: str | None):
        """Fake docker with a mutable tag→id mapping; returns (state, calls)."""
        from types import SimpleNamespace

        state: dict[str, str | None] = {"id": initial_id}
        calls: list[list[str]] = []

        def _run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[:2] == ["docker", "image"]:
                if state["id"] is None:
                    return SimpleNamespace(returncode=1, stdout="", stderr="")
                return SimpleNamespace(returncode=0, stdout=state["id"] + "\n", stderr="")
            if cmd[:2] == ["docker", "tag"]:
                state["id"] = cmd[2]
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _run)
        return state, calls

    def test_failed_op_leaves_previous_image(self, monkeypatch) -> None:
        """A normal failure (docker keeps the old tag) needs no restore."""
        from rebrew.compiler.toolchain import ToolchainError, swap_toolchain_image

        state, calls = self._fake_docker(monkeypatch, "sha256:OLD")

        def _failing_op() -> None:
            raise ToolchainError("build exploded")

        with pytest.raises(ToolchainError, match="build exploded"):
            swap_toolchain_image(self.TAG, _failing_op)
        assert state["id"] == "sha256:OLD"
        assert not any(c[:2] == ["docker", "tag"] for c in calls)

    def test_failed_op_rolls_back_dangling_tag(self, monkeypatch) -> None:
        """A failure that left the tag dangling restores the backup image."""
        from rebrew.compiler.toolchain import ToolchainError, swap_toolchain_image

        state, calls = self._fake_docker(monkeypatch, "sha256:OLD")

        def _bad_pull() -> None:
            state["id"] = None  # the failed pull left the tag dangling
            raise ToolchainError("pull died mid-way")

        with pytest.raises(ToolchainError, match="pull died mid-way"):
            swap_toolchain_image(self.TAG, _bad_pull)
        assert state["id"] == "sha256:OLD"  # rollback re-tagged the backup
        assert any(c[:2] == ["docker", "tag"] for c in calls)

    def test_success_returns_new_id(self, monkeypatch) -> None:
        from rebrew.compiler.toolchain import swap_toolchain_image

        state, calls = self._fake_docker(monkeypatch, "sha256:OLD")

        def _ok_op() -> None:
            state["id"] = "sha256:NEW"  # docker's tag-on-success is the swap

        new_id = swap_toolchain_image(self.TAG, _ok_op)
        assert new_id == "sha256:NEW"
        assert not any(c[:2] == ["docker", "tag"] for c in calls)

    def test_success_but_tag_unresolvable_raises_and_restores(self, monkeypatch) -> None:
        from rebrew.compiler.toolchain import ToolchainError, swap_toolchain_image

        state, calls = self._fake_docker(monkeypatch, "sha256:OLD")

        def _ok_but_dangling() -> None:
            state["id"] = None

        with pytest.raises(ToolchainError, match="does not resolve"):
            swap_toolchain_image(self.TAG, _ok_but_dangling)
        assert state["id"] == "sha256:OLD"
        assert any(c[:2] == ["docker", "tag"] for c in calls)

    def test_concurrent_swaps_serialize(self, monkeypatch) -> None:
        """A failing swap must not restore its stale backup over a peer's success."""
        import threading

        from rebrew.compiler.toolchain import ToolchainError, swap_toolchain_image

        state, _calls = self._fake_docker(monkeypatch, "sha256:OLD")
        entered = threading.Event()
        peer_entered = threading.Event()
        release = threading.Event()

        def _slow_fail() -> None:
            entered.set()
            assert release.wait(timeout=10)
            state["id"] = None
            raise ToolchainError("slow build died")

        def _ok_op() -> None:
            peer_entered.set()
            state["id"] = "sha256:NEW"

        outcomes: dict[str, str] = {}

        def _run(name: str, op) -> None:
            try:
                swap_toolchain_image(self.TAG, op)
                outcomes[name] = "ok"
            except ToolchainError:
                outcomes[name] = "failed"

        failing = threading.Thread(target=_run, args=("fail", _slow_fail))
        succeeding = threading.Thread(target=_run, args=("new", _ok_op))
        failing.start()
        assert entered.wait(timeout=10)
        succeeding.start()
        # Bounded wait: without serialization the peer reaches its op at
        # once; with it the peer parks on the swap lock and this wait times
        # out, after which releasing the failing swap still serializes them.
        peer_entered.wait(timeout=0.5)
        release.set()
        failing.join(timeout=10)
        succeeding.join(timeout=10)
        assert outcomes == {"fail": "failed", "new": "ok"}
        assert state["id"] == "sha256:NEW"

    def test_no_backup_failure_propagates_without_retag(self, monkeypatch) -> None:
        from rebrew.compiler.toolchain import ToolchainError, swap_toolchain_image

        state, calls = self._fake_docker(monkeypatch, None)

        def _failing_op() -> None:
            raise ToolchainError("nope")

        with pytest.raises(ToolchainError, match="nope"):
            swap_toolchain_image(self.TAG, _failing_op)
        assert state["id"] is None
        assert not any(c[:2] == ["docker", "tag"] for c in calls)

    def test_unresolvable_tag_reports_a_failed_rollback(self, monkeypatch) -> None:
        """A rollback that could not land must not be reported as restored."""
        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.compiler.toolchain import ToolchainError, swap_toolchain_image

        state, _calls = self._fake_docker(monkeypatch, "sha256:OLD")

        def _retag(src: str, dst: str) -> None:
            raise ToolchainError("docker tag sha256:OLD -> msvc-6.0 failed: daemon gone")

        monkeypatch.setattr(toolchain_mod, "_retag_image", _retag)

        def _ok_but_dangling() -> None:
            state["id"] = None

        with pytest.raises(ToolchainError, match="previous image not restored") as excinfo:
            swap_toolchain_image(self.TAG, _ok_but_dangling)
        assert "daemon gone" in str(excinfo.value)
        assert "restored" not in str(excinfo.value).replace("not restored", "")

    def test_failed_op_reports_a_failed_rollback(self, monkeypatch) -> None:
        """A restore that fails after the op raised must not be dropped."""
        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.compiler.toolchain import ToolchainError, swap_toolchain_image

        state, _calls = self._fake_docker(monkeypatch, "sha256:OLD")

        def _retag(src: str, dst: str) -> None:
            raise ToolchainError("docker tag sha256:OLD -> msvc-6.0 failed: daemon gone")

        monkeypatch.setattr(toolchain_mod, "_retag_image", _retag)

        def _bad_pull() -> None:
            state["id"] = None
            raise ToolchainError("pull died mid-way")

        with pytest.raises(ToolchainError, match="previous image not restored") as excinfo:
            swap_toolchain_image(self.TAG, _bad_pull)
        assert "pull died mid-way" in str(excinfo.value)
        assert "daemon gone" in str(excinfo.value)
        assert "retag sha256:OLD manually" in str(excinfo.value)
        assert excinfo.value.__cause__ is not None

    def test_no_backup_success_returns_id(self, monkeypatch) -> None:
        from rebrew.compiler.toolchain import swap_toolchain_image

        state, _calls = self._fake_docker(monkeypatch, None)

        def _ok_op() -> None:
            state["id"] = "sha256:FRESH"

        assert swap_toolchain_image(self.TAG, _ok_op) == "sha256:FRESH"

    @pytest.mark.parametrize("op_fails", [True, False])
    def test_rollback_inspect_keeps_swap_diagnostics(self, monkeypatch, op_fails: bool) -> None:
        from rebrew.compiler import toolchain as tc

        key = (tc.container_runtime(), self.TAG)
        checks = 0
        retagged = False

        def inspect(tag: str) -> str | None:
            nonlocal checks
            if retagged:
                raise ToolchainError("verification inspect timed out")
            checks += 1
            return "sha256:OLD" if checks == 1 else None

        def retag(source: str, dest: str) -> None:
            nonlocal retagged
            retagged = True
            if op_fails:
                raise ToolchainError("rollback tag operation failed")

        def replace_image() -> None:
            tc._image_presence[key] = 0.0
            tc._toolchain_digest_cache[key] = "sha256:OLD"
            if op_fails:
                raise ToolchainError("original image update failed", retryable=True)

        monkeypatch.setattr(tc, "_image_id", inspect)
        monkeypatch.setattr(tc, "_retag_image", retag)
        primary = "original image update failed" if op_fails else "does not resolve after the swap"
        with pytest.raises(ToolchainError, match=primary) as error:
            tc.swap_toolchain_image(self.TAG, replace_image)
        assert "rollback status indeterminate" in str(error.value)
        assert "verification inspect timed out" in str(error.value)
        if op_fails:
            assert "rollback tag operation failed" in str(error.value)
            assert error.value.retryable
        assert key not in tc._image_presence
        assert key not in tc._toolchain_digest_cache

    def test_clears_presence_and_digest_memos(self, monkeypatch) -> None:
        """A successful swap must not leave stale presence/digest memos."""
        from rebrew.compiler import toolchain as toolchain_mod
        from rebrew.compiler.toolchain import swap_toolchain_image

        state, _calls = self._fake_docker(monkeypatch, "sha256:OLD")
        toolchain_mod._image_presence[(toolchain_mod.container_runtime(), self.TAG)] = 0.0
        toolchain_mod._toolchain_digest_cache[(toolchain_mod.container_runtime(), self.TAG)] = (
            "deadbeef0000"
        )

        def _ok_op() -> None:
            state["id"] = "sha256:NEW"

        assert swap_toolchain_image(self.TAG, _ok_op) == "sha256:NEW"
        assert (toolchain_mod.container_runtime(), self.TAG) not in toolchain_mod._image_presence
        assert (
            toolchain_mod.container_runtime(),
            self.TAG,
        ) not in toolchain_mod._toolchain_digest_cache


class TestResolveBinaryCaseInsensitive:
    """DOS-era vendored trees use uppercase subdirs (BIN): host_bin matches
    case-insensitively (MSVC 1.52 regression)."""

    def test_uppercase_bin_resolves(self, tmp_path: Path) -> None:
        from rebrew.compiler.toolchain import ToolchainSpec, _resolve_binary

        (tmp_path / "BIN").mkdir()
        (tmp_path / "BIN" / "CL.EXE").write_bytes(b"")
        spec = ToolchainSpec(
            name="msvc-1.52",
            image=None,
            binary="CL.EXE",
            host_bin="Bin",  # spec says Bin, disk says BIN
            host_path=str(tmp_path),
        )
        resolved = _resolve_binary(spec)
        assert resolved == str(tmp_path / "BIN" / "CL.EXE")

    def test_exact_case_still_works(self, tmp_path: Path) -> None:
        from rebrew.compiler.toolchain import ToolchainSpec, _resolve_binary

        (tmp_path / "Bin").mkdir()
        (tmp_path / "Bin" / "cl").write_bytes(b"")
        spec = ToolchainSpec(
            name="watcom-2.0-win32",
            image=None,
            binary="cl",
            host_bin="Bin",
            host_path=str(tmp_path),
        )
        assert _resolve_binary(spec) == str(tmp_path / "Bin" / "cl")

    def test_exe_suffix_tolerated_in_subdir(self, tmp_path: Path) -> None:
        """binary="cl" resolves CL.EXE in host_bin (vendored trees store the
        .exe; specs name the bare binary)."""
        from rebrew.compiler.toolchain import ToolchainSpec, _resolve_binary

        (tmp_path / "Bin").mkdir()
        (tmp_path / "Bin" / "CL.EXE").write_bytes(b"")
        spec = ToolchainSpec(
            name="msvc-5.0",
            image=None,
            binary="cl",
            host_bin="Bin",
            host_path=str(tmp_path),
        )
        assert _resolve_binary(spec) == str(tmp_path / "Bin" / "CL.EXE")

    def test_exe_suffix_tolerated_at_root(self, tmp_path: Path) -> None:
        """binary="cl" must also resolve cl.exe directly in host_path."""
        from rebrew.compiler.toolchain import ToolchainSpec, _resolve_binary

        (tmp_path / "cl.exe").write_bytes(b"")
        spec = ToolchainSpec(
            name="msvc-5.0",
            image=None,
            binary="cl",
            host_path=str(tmp_path),
        )
        assert _resolve_binary(spec) == str(tmp_path / "cl.exe")

    def test_status_uses_shared_resolver(self, monkeypatch, tmp_path: Path) -> None:
        """toolchain status agrees with _resolve_binary (case-insensitive
        host_bin), not its own case-sensitive check."""

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        (tmp_path / "BIN").mkdir()
        (tmp_path / "BIN" / "CL.EXE").write_bytes(b"")
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.TOOLCHAINS",
            {
                "msvc-1.52": __import__(
                    "rebrew.compiler.toolchain", fromlist=["ToolchainSpec"]
                ).ToolchainSpec(
                    name="msvc-1.52",
                    image=None,
                    binary="CL.EXE",
                    host_bin="Bin",
                    host_path=str(tmp_path),
                )
            },
        )
        result = CliRunner().invoke(umbrella, ["toolchain", "status", "msvc-1.52", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["host_binary_present"] is True
        assert undocumented_members(data, "toolchain status") == []


class TestDockerOnlyGuard:
    """run_toolchain is docker-only: a wine/dosbox toolchain with no image
    fails with a build hint, never execs the vendored binary (EACCES / Exec
    format error). An image-less plugin spec (not a shipped profile) keeps
    the direct vendored-host path."""

    def test_msvc152_image_missing_raises(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.toolchain import TOOLCHAINS, ToolchainError, run_toolchain

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        monkeypatch.setattr("rebrew.compiler.toolchain.cached_image_digest", lambda *_a, **_k: "")
        with pytest.raises(ToolchainError, match="not built"):
            run_toolchain(TOOLCHAINS["msvc-1.52"], ["t.c", "/O1"], workdir=tmp_path)

    def test_delphi_1_0_image_missing_raises(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.toolchain import TOOLCHAINS, ToolchainError, run_toolchain

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        monkeypatch.setattr("rebrew.compiler.toolchain.cached_image_digest", lambda *_a, **_k: "")
        with pytest.raises(ToolchainError, match="not built"):
            run_toolchain(TOOLCHAINS["delphi-1.0"], ["hello.dpr"], workdir=tmp_path)

    def test_watcom_2_0_win16_image_backed(self, tmp_path: Path, monkeypatch) -> None:
        """watcom-2.0-win16 runs through its own image (16-bit wcc); a missing
        image is a hard error, never a direct vendored-binary exec."""
        from rebrew.compiler.toolchain import TOOLCHAINS, ToolchainError, run_toolchain

        spec = TOOLCHAINS["watcom-2.0-win16"]
        assert spec.image == "rebrew/watcom:2.0-win16"
        assert spec.image_entrypoint == "/usr/local/bin/wcc"
        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        with pytest.raises(ToolchainError, match="not built"):
            run_toolchain(spec, ["-zq", "f.c"], workdir=tmp_path)


class TestToolchainSources:
    """Packaged toolchain sources stay pinned to a reproducible archive."""

    def test_every_manifest_source_is_sha256_pinned(self) -> None:
        """Every vendored profile's source URL is https with a full sha256 pin.

        ``pinned_sources()`` covers only the host-vendored subset; image
        downloads are gated by this manifest's pin alone, so a dropped or
        truncated pin would ship unverified unnoticed.
        """
        from rebrew.compiler.toolchain_data import toolchains_manifest

        for entry in toolchains_manifest()["toolchains"]:
            pin = entry["source"]
            assert pin["url"].startswith("https://"), entry["id"]
            assert len(pin["sha256"]) == 64, entry["id"]
            assert all(char in "0123456789abcdef" for char in pin["sha256"]), entry["id"]

    def test_sources_are_the_image_pins_of_the_vendored_release(self) -> None:
        """Every pin comes from the vendored recompile-toolchains ``toolchains.json``.

        rebrew's own pin copy had five profiles naming an archive, commit or
        directory other than the image's (v1.15.0 ``sources.json``), so
        ``vendor`` assembled the wrong tree (ido into another profile's
        directory). No sibling checkout is read.
        """
        from rebrew.compiler.toolchain_data import pinned_sources, toolchains_manifest

        published = {entry["id"]: entry for entry in toolchains_manifest()["toolchains"]}
        sources = pinned_sources()
        assert sources
        for name, src in sources.items():
            entry = published[name]
            pin = entry["source"]
            assert (src.url, src.sha256, src.commit) == (
                pin["url"],
                pin["sha256"],
                pin.get("commit") or "",
            ), name
            tag = entry["image"]["tag"].removeprefix("rebrew/")
            assert src.host_dir == tag.replace(":", "/", 1), name
        borland = sources["borland-5.5"]
        # recompile-toolchains 1.18.0 names each codeload archive by its commit.
        assert borland.url == (
            "https://codeload.github.com/archaic-toolchains/borlandc55/tar.gz/"
            "fcdcaf5bc41fc166ef632329c72baf6d487b50d2"
        )
        assert borland.commit == "fcdcaf5bc41fc166ef632329c72baf6d487b50d2"
        assert borland.sha256.startswith("647c93fb2513255d") and borland.layout == "tar-strip1"
        assert sources["msvc-4.0"].sha256.startswith("158af9a3303f90ab")
        assert sources["msvc-4.0"].commit.startswith("17122292d394")
        assert sources["msvc-6.0-sp3"].sha256.startswith("d59b3460cc3ec125")
        assert sources["msvc-6.0-sp3"].layout == "tar-strip1"
        assert (sources["ido-5.3"].host_dir, sources["ido-7.1"].host_dir) == (
            "ido/5.3-n64",
            "ido/7.1-n64",
        )

    def test_manifest_entry_returns_an_isolated_copy(self) -> None:
        """A caller mutating a returned row must not poison the shared manifest.

        ``manifest_entry`` hands out a row of the process-cached manifest
        that peer threads read concurrently; an in-place write (top-level
        or nested) would corrupt every later lookup, the hazard
        ``toolchains_manifest`` already copies against.
        """
        from rebrew.compiler.toolchain_data import manifest_entry, toolchains_manifest

        profile_id = toolchains_manifest()["toolchains"][0]["id"]
        row = manifest_entry(profile_id)
        assert row is not None
        pristine = manifest_entry(profile_id)
        row["arch"] = "poisoned"
        row.setdefault("image", {})["tag"] = "poisoned:1"
        assert manifest_entry(profile_id) == pristine
        assert manifest_entry("no-such-profile") is None

    def test_a_changed_vendored_manifest_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The vendored file is pinned by its sha256; any other bytes fail loud."""
        from rebrew.compiler import toolchain_data
        from rebrew.compiler.toolchain import ToolchainError

        changed = tmp_path / "toolchains.json"
        changed.write_bytes(toolchain_data.TOOLCHAINS_MANIFEST.read_bytes() + b"\n")
        monkeypatch.setattr(toolchain_data, "TOOLCHAINS_MANIFEST", changed)
        with pytest.raises(ToolchainError, match="sha256") as caught:
            toolchain_data.toolchains_manifest()
        assert caught.value.kind == "validation"

    def test_old_msvc_sources_pinned(self) -> None:
        """msvc-4.0/msvc-4.2/msvc-5.0 have pinned sha256 sources: their
        smoke-gated host trees must be reproducible on a fresh clone via
        `rebrew toolchain vendor` (formerly vendored but unpinnable)."""
        from rebrew.compiler.toolchain_data import pinned_sources

        for name, expected_dir in (
            ("msvc-4.0", "msvc/4.0-win32"),
            ("msvc-4.2", "msvc/4.2-win32"),
            ("msvc-5.0", "msvc/5.0-win32"),
        ):
            src = pinned_sources()[name]
            assert src.host_dir == expected_dir, name
            assert src.url.startswith("https://") and src.sha256, name
            assert len(src.sha256) == 64, name
            assert src.layout == "tar-strip1", name

    def test_versionless_release_tags_are_moving(self) -> None:
        """Tags without a version number can be republished in place.

        ``release`` (pret/agbcc), ``cp`` (agbccpp), ``initial``
        (powerpc-darwin-cross) and ``n64`` (pcsx-redux) name no immutable
        version, so check-updates re-hashes them. Versioned tags (``0.17``,
        ``fe8j-v1``) stay static."""
        from rebrew.toolchain_cli.updates import is_moving_release_url

        for url in (
            "https://github.com/pret/agbcc/releases/download/release/agbcc.tar.gz",
            "https://github.com/notyourav/agbcc/releases/download/cp/agbcc.tar.gz",
            "https://github.com/ChrisNonyminus/powerpc-darwin-cross/releases/download/initial/gcc.tar.gz",
            "https://github.com/Mr-Wiseguy/pcsx-redux/releases/download/n64/cc1n64.exe",
        ):
            assert is_moving_release_url(url), url
        for url in (
            "https://github.com/decompals/old-gcc/releases/download/0.17/gcc-2.5.7.tar.gz",
            "https://github.com/laqieer/agbcc/releases/download/fe8j-v1/agbcc.tar.gz",
        ):
            assert not is_moving_release_url(url), url
        # The rule is "tag names no version", so stable/nightly/beta move too.
        for url in (
            "https://github.com/x/y/releases/download/stable/tool.tar.gz",
            "https://github.com/x/y/releases/download/nightly/tool.tar.gz",
            "https://github.com/x/y/releases/download/beta/tool.tar.gz",
            "https://github.com/x/y/releases/download/Last-CI-build/tool.tar.gz",
        ):
            assert is_moving_release_url(url), url
        for url in (
            "https://github.com/foo/bar/releases/download/2026-11-10/x.tar.gz",
            "https://github.com/foo/bar/releases/download/0.7/x.tar.gz",
        ):
            assert not is_moving_release_url(url), url
        # A `-latest` asset under a versioned tag can be re-cut in place (ps2dev/pspdev).
        for url in (
            "https://github.com/ps2dev/ps2dev/releases/download/v2.0.0/ps2dev-ubuntu-latest.tar.gz",
            "https://github.com/pspdev/pspdev/releases/download/v20261001/pspdev-debian-latest.tar.gz",
        ):
            assert is_moving_release_url(url), url
        assert not is_moving_release_url(
            "https://github.com/ps2dev/ps2dev/releases/download/v2.0.0/ps2dev-ubuntu-2.0.0.tar.gz"
        )
        # A `-snapshot` asset under a dated tag is rolling like `-latest`:
        # upstream rebuilds `ow-snapshot.tar.xz` in place, so the tag's
        # date promises nothing the pinned sha can be checked against
        # without a re-download.
        for url in (
            "https://github.com/open-watcom/open-watcom-v2/releases/download/2026-10-01-Build/ow-snapshot.tar.xz",
            "https://github.com/open-watcom/open-watcom-v2/releases/download/2026-09-01-Build/ow-snapshot.tar.xz",
        ):
            assert is_moving_release_url(url), url
        assert not is_moving_release_url(
            "https://github.com/open-watcom/open-watcom-v2/releases/download/2026-10-01-Build/ow-2.0-20261001.tar.xz"
        )
        # A codeload tag ref (cc65-2.19-c64) is mutable like a branch:
        # check-updates must resolve the tag head, not report it static.
        assert is_moving_release_url("https://codeload.github.com/cc65/cc65/tar.gz/refs/tags/V2.19")

    def test_manifest_sources_cover_every_profile(self) -> None:
        """``manifest_sources()`` spans the whole vendored manifest: drift
        checks must see image-only pins (``gcc-egcs-1.1.2-4`` etc.).
        Host-dir/layout stay empty; image builds unpack in-container."""
        from rebrew.compiler.toolchain_data import manifest_sources, toolchains_manifest

        sources = manifest_sources()
        assert set(sources) == {e["id"] for e in toolchains_manifest()["toolchains"]}
        for name, src in sources.items():
            assert len(src.sha256) == 64, name
        egcs = sources["gcc-egcs-1.1.2-4"]
        assert "/releases/download/latest/" in egcs.url
        assert egcs.host_dir == "" and egcs.layout == "tar"

    def test_check_updates_rehashes_image_only_moving_pins(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A ``download/latest/`` pin outside ``pinned_sources()`` is re-hashed
        (drift reported); two profiles sharing a pin cost one download."""
        import hashlib

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler import toolchain_data
        from rebrew.compiler.toolchain_spec import ToolchainSource

        payload = b"moved upstream"
        pin = ToolchainSource(
            url="https://github.com/x/y/releases/download/latest/y.tar.gz",
            sha256="0" * 64,
        )
        monkeypatch.setattr(
            toolchain_data,
            "manifest_sources",
            lambda: {"gcc-egcs-1.1.2-4": pin, "agbcc": pin},
        )
        downloads: list[str] = []

        def download(url: str, dest: Path, **_k: object) -> None:
            downloads.append(url)
            dest.write_bytes(payload)

        monkeypatch.setattr("rebrew.toolchain_cli.vendor.download_pinned_url", download)
        result = CliRunner().invoke(umbrella, ["toolchain", "check-updates", "--json"])
        # Drift exits 1 after the report, so shells gate without parsing JSON.
        assert result.exit_code == 1, result.output
        actual = hashlib.sha256(payload).hexdigest()[:12]
        assert cli_payload(result) == {
            "toolchains": {
                "agbcc": f"DRIFTED sha256 {'0' * 12} -> {actual}",
                "gcc-egcs-1.1.2-4": f"DRIFTED sha256 {'0' * 12} -> {actual}",
            },
            "drifted": ["agbcc", "gcc-egcs-1.1.2-4"],
        }
        assert len(downloads) == 1

    def test_check_updates_rehashes_codeload_tag_pin(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A codeload ``refs/tags/`` pin (cc65-2.19-c64) names no commit, so
        the live-head compare always read ``unpinned`` and failed the
        nightly gate forever. It must re-hash like a moving release:
        matching bytes read ``current``, not ``unpinned``."""
        import hashlib

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler import toolchain_data
        from rebrew.compiler.toolchain_spec import ToolchainSource

        payload = b"cc65 bytes"
        pin = ToolchainSource(
            url="https://codeload.github.com/cc65/cc65/tar.gz/refs/tags/V2.19",
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        monkeypatch.setattr(toolchain_data, "manifest_sources", lambda: {"cc65-2.19-c64": pin})
        monkeypatch.setattr(
            "rebrew.toolchain_cli.vendor.download_pinned_url",
            lambda _url, dest, **_k: Path(dest).write_bytes(payload),
        )

        def _no_live(*_args: object, **_kwargs: object) -> str:
            raise AssertionError("tag pin must re-hash, not resolve a live head")

        monkeypatch.setattr("rebrew.toolchain_cli.updates.live_commit_sha", _no_live)
        result = CliRunner().invoke(umbrella, ["toolchain", "check-updates", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {
            "toolchains": {"cc65-2.19-c64": "current"},
            "drifted": [],
        }

    def test_check_updates_does_not_drift_a_snapshot_named_by_its_commit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``ack-6.2-7afa32a-linux386`` cannot be re-pinned under its name, so
        upstream moving on is no drift; a profile that pins the same commit
        without naming it still drifts."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler import toolchain_data
        from rebrew.compiler.toolchain_spec import ToolchainSource

        commit = "7afa32a0a0f13e865fa2e8104e442689005cd627"
        pin = ToolchainSource(
            url=f"https://codeload.github.com/davidgiven/ack/tar.gz/{commit}",
            sha256="0" * 64,
            commit=commit,
        )
        monkeypatch.setattr(
            toolchain_data,
            "manifest_sources",
            lambda: {
                "ack-6.2-7afa32a-linux386": pin,
                "ack-6.2-linux386": pin,
                "ack-6.2-7afa32b-linux386": pin,
            },
        )
        monkeypatch.setattr(
            "rebrew.toolchain_cli.updates.live_commit_sha", lambda *_a, **_k: "f" * 40
        )
        result = CliRunner().invoke(umbrella, ["toolchain", "check-updates", "--json"])
        assert result.exit_code == 1, result.output
        drift = f"DRIFTED {commit[:12]} -> {'f' * 12}"
        assert cli_payload(result) == {
            "toolchains": {
                "ack-6.2-7afa32a-linux386": "static (snapshot named by its commit)",
                "ack-6.2-7afa32b-linux386": drift,
                "ack-6.2-linux386": drift,
            },
            "drifted": ["ack-6.2-7afa32b-linux386", "ack-6.2-linux386"],
        }

    def test_cli_reference_names_check_updates_exit_codes_and_fields(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A `set -e` caller reading the JSON learns from docs/CLI.md that a
        drifted run exits 1 and which fields it prints."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler import toolchain_data
        from rebrew.compiler.toolchain_spec import ToolchainSource

        pin = ToolchainSource(
            url="https://github.com/x/y/releases/download/latest/y.tar.gz",
            sha256="0" * 64,
        )
        monkeypatch.setattr(toolchain_data, "manifest_sources", lambda: {"agbcc": pin})
        monkeypatch.setattr(
            "rebrew.toolchain_cli.vendor.download_pinned_url",
            lambda _url, dest, **_k: Path(dest).write_bytes(b"moved upstream"),
        )
        result = CliRunner().invoke(umbrella, ["toolchain", "check-updates", "--json"])
        assert result.exit_code == 1, result.output
        section = " ".join(cli_command_section("toolchain check-updates").split())
        for field in cli_payload(result):
            assert f"`{field}`" in section, field
        assert "Exits 0 when" in section
        assert "exits 1 after printing the report, `--json` included" in section
        assert "a network error included" in section

    def test_check_updates_help_names_full_exit_code_map(self) -> None:
        """Help names 2/130/141 like every other command, not only 0/1."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        result = CliRunner().invoke(umbrella, ["toolchain", "check-updates", "--help"])
        assert result.exit_code == 0, result.output
        rendered = " ".join(result.stdout.split())
        assert "130 interrupted" in rendered
        assert "141 output pipe closed" in rendered


class TestCompatLinksRemoved:
    """The legacy `tools/<name> → toolchain/<dir>` symlinks are gone (trees
    live in the recompile-toolchains checkout); vendor must not recreate them."""

    def test_toolchain_dir_is_gitignored(self) -> None:
        """A stray repo `toolchain/` never stages (the build source is the
        recompile-toolchains checkout). Bind-mount tests may recreate the
        empty dir; git ignores it."""
        import subprocess

        repo = Path(__file__).resolve().parents[1]
        r = subprocess.run(
            ["git", "check-ignore", "toolchain/"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=repo,
        )
        if r.returncode == 128:
            pytest.skip("not a git checkout (source archive)")
        assert r.returncode == 0, (
            "toolchain/ must be gitignored — rebrew no longer vendors "
            "toolchain build source in-repo"
        )


class TestToolchainsRepoResolver:
    """toolchains_repo() resolves the toolchains build source: the
    sibling checkout by default, REBREW_TOOLCHAINS_DIR otherwise."""

    def test_default_is_sibling(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler.toolchain_paths import toolchains_repo

        monkeypatch.delenv("REBREW_TOOLCHAINS_DIR", raising=False)
        repo = Path(__file__).resolve().parents[1]
        assert toolchains_repo() == repo.parent / "recompile-toolchains"

    def test_env_override(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.toolchain_paths import toolchains_repo

        override = tmp_path / "my-toolchains"
        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", str(override))
        assert toolchains_repo() == override

    def test_require_missing_raises_actionable(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.toolchain import ToolchainError, require_toolchains_repo

        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", str(tmp_path / "nope"))
        with pytest.raises(ToolchainError, match="recompile-toolchains"):
            require_toolchains_repo()

    def _git_checkout(self, tmp_path: Path, *, at_release: bool) -> Path:
        """A minimal git checkout of the toolchains tree at HEAD."""
        from rebrew.compiler.toolchain_data import TOOLCHAINS_RELEASE

        repo = tmp_path / "recompile-toolchains"
        repo.mkdir()
        env = {
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
        }

        def git(*args: str) -> None:
            subprocess.run(
                ["git", "-C", str(repo), *args], check=True, env={**env, "PATH": "/usr/bin:/bin"}
            )

        git("init", "-q")
        (repo / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        git("add", ".")
        git("commit", "-qm", "tree")
        if at_release:
            git("tag", "-a", f"v{TOOLCHAINS_RELEASE}", "-m", "release")
        return repo

    def test_require_git_checkout_off_release_raises(self, tmp_path: Path, monkeypatch) -> None:
        """A checkout at another commit is refused: its Dockerfiles would
        stamp different bytes under the same tag."""
        from rebrew.compiler.toolchain import ToolchainError, require_toolchains_repo

        monkeypatch.setenv(
            "REBREW_TOOLCHAINS_DIR", str(self._git_checkout(tmp_path, at_release=False))
        )
        with pytest.raises(ToolchainError, match="not at release"):
            require_toolchains_repo()

    def test_require_git_checkout_at_release_passes(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.toolchain import require_toolchains_repo

        repo = self._git_checkout(tmp_path, at_release=True)
        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", str(repo))
        assert require_toolchains_repo() == repo

    def test_require_plain_dir_passes(self, tmp_path: Path, monkeypatch) -> None:
        """A non-git directory (release tarball unpack) has no commit; the
        directory check alone passes it."""
        from rebrew.compiler.toolchain import require_toolchains_repo

        repo = tmp_path / "recompile-toolchains"
        repo.mkdir()
        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", str(repo))
        assert require_toolchains_repo() == repo


class TestDockerfileSanity:
    """Toolchain Dockerfiles stay parseable: adding OCI labels to
    toolchain/base/Dockerfile once dropped `RUN dpkg --add-architecture
    i386`, leaving a lone `&& apt-get update` that broke `rebrew toolchain
    build` for EVERY image (build_cmd rebuilds base first). Static checks
    (no docker) pin the structure of the Dockerfiles in the sibling
    recompile-toolchains checkout."""

    _REPO: Path | None = None

    @pytest.fixture(autouse=True)
    def _require_checkout(self) -> None:
        """Skip without the sibling checkout: these read its Dockerfiles."""
        if not (self._repo() / "base" / "Dockerfile").is_file():
            pytest.skip("recompile-toolchains checkout not present (base/Dockerfile)")

    @classmethod
    def _repo(cls) -> Path:
        if cls._REPO is None:
            from rebrew.compiler.toolchain_paths import toolchains_repo

            cls._REPO = toolchains_repo()
        return cls._REPO

    def _read(self, rel: str) -> str:
        return (self._repo() / rel).read_text(encoding="utf-8")

    def test_base_apt_block_has_run(self) -> None:
        text = self._read("base/Dockerfile")
        # One RUN continuation; a lone `&& apt-get` is a parse error.
        block = re.search(
            r"^RUN dpkg --add-architecture i386 \\\n(?:.*\\\n)*.*$", text, re.MULTILINE
        )
        assert block, "base Dockerfile lost its `RUN dpkg --add-architecture i386` block"
        assert re.search(r"&& apt-get (?:-o \S+ )*update\b", block[0]), (
            "base Dockerfile i386 apt update is not in the RUN block"
        )

    def test_no_lone_continuation_after_label_blocks(self) -> None:
        """In every tracked Dockerfile an `&& ` line follows a `RUN ` line in
        its block (OCI-label insertion dropped RUN prefixes)."""
        dockerfiles = sorted((self._repo()).rglob("Dockerfile"))
        assert dockerfiles, "no Dockerfiles found in the recompile-toolchains checkout"
        for f in dockerfiles:
            lines = f.read_text(encoding="utf-8").splitlines()
            in_run = False
            for ln in lines:
                if ln.startswith("RUN "):
                    in_run = True
                    continue
                if ln.strip().startswith("&& ") and not in_run:
                    raise AssertionError(f"{f.relative_to(self._repo())}: '&&' without RUN: {ln!r}")
                if ln.strip() and not ln.startswith((" ", "\t")) and not ln.startswith("#"):
                    in_run = False  # new instruction (RUN/LABEL/ENV/COPY/...)

    def test_every_image_spec_has_dockerfile_in_checkout(self) -> None:
        """Every image-backed toolchain's Dockerfile is in the
        recompile-toolchains checkout so a fresh clone can rebuild it
        (borland-3.1/borland-2.0 were built from UNTRACKED Dockerfiles)."""
        import hashlib

        from rebrew.compiler.toolchain import TOOLCHAINS
        from rebrew.compiler.toolchain_data import TOOLCHAINS_MANIFEST_SHA256, TOOLCHAINS_RELEASE

        repo = self._repo()
        generated = repo / "toolchains.json"
        if (
            not generated.is_file()
            or hashlib.sha256(generated.read_bytes()).hexdigest() != TOOLCHAINS_MANIFEST_SHA256
        ):
            pytest.skip(f"checkout is not at the vendored release {TOOLCHAINS_RELEASE}")
        tracked = _git_tracked_files(repo)
        missing = []
        for name, spec in TOOLCHAINS.items():
            if spec.image is None:
                continue
            tag, verarch = spec.image.rsplit(":", 1)
            df = repo / spec.family / verarch / "Dockerfile"
            if not df.is_file():
                missing.append(f"{name} ({df.relative_to(repo)}: absent)")
            elif tracked is not None and df.relative_to(repo).as_posix() not in tracked:
                missing.append(f"{name} ({df.relative_to(repo)}: untracked)")
        assert not missing, (
            "image-backed toolchains without a git-tracked Dockerfile in the "
            "recompile-toolchains checkout (a fresh clone cannot rebuild "
            "them): " + ", ".join(missing)
        )

    def test_image_entrypoint_matches_dockerfile(self) -> None:
        """ToolchainSpec.image_entrypoint equals its Dockerfile's ENTRYPOINT
        wrapper, so the two cannot drift."""
        from rebrew.compiler.toolchain import TOOLCHAINS

        repo = self._repo()
        for name, spec in TOOLCHAINS.items():
            if spec.image is None:
                continue
            _, verarch = spec.image.rsplit(":", 1)
            dockerfile = repo / spec.family / verarch / "Dockerfile"
            if not dockerfile.is_file():
                continue
            match = _DOCKERFILE_ENTRYPOINT_RE.search(dockerfile.read_text(encoding="utf-8"))
            assert match is not None, f"{dockerfile.relative_to(repo)}: no ENTRYPOINT line"
            assert spec.image_entrypoint == match.group(1), name


class TestEffectiveArgStyle:
    """The argument dialect comes from the spec (``arg_style``, else
    ``flags_style``), never a profile-name list."""

    def test_derived_from_flags_style(self) -> None:
        assert ToolchainSpec(name="a", image=None, flags_style="msvc").effective_arg_style == "msvc"
        assert (
            ToolchainSpec(name="b", image=None, flags_style="posix").effective_arg_style == "posix"
        )

    def test_explicit_overrides_derivation(self) -> None:
        spec = ToolchainSpec(name="c", image=None, flags_style="posix", arg_style="dos")
        assert spec.effective_arg_style == "dos"

    def test_shipped_dialects(self) -> None:
        assert TOOLCHAINS["msvc-6.0"].effective_arg_style == "msvc"
        assert TOOLCHAINS["gcc-14.2.0"].effective_arg_style == "posix"
        assert TOOLCHAINS["msvc-1.52"].effective_arg_style == "dos"
        assert TOOLCHAINS["borland-3.1"].effective_arg_style == "dos"
        assert TOOLCHAINS["borland-5.5"].effective_arg_style == "borland"
        assert TOOLCHAINS["watcom-2.0-win32"].effective_arg_style == "watcom"
        assert TOOLCHAINS["watcom-2.0-win16"].effective_arg_style == "watcom"


class TestToolchainRuntime:
    """``runtime`` gates match the exact string (PE-runner override, KVM,
    wine); a typo fails at declaration, not skipped."""

    def test_toml_rejects_unknown_runtime(self) -> None:
        from rebrew.compiler.toolchain import toolchain_from_toml
        from rebrew.registry import RegistryError

        for bad in ("win", "bogus-runner", ""):
            with pytest.raises(RegistryError, match="runtime must be one of"):
                toolchain_from_toml("probe-1.0", {"runtime": bad}, "test.toml")
        # Case/whitespace is spelling, not a different runtime: the gates
        # switch on the exact string, so normalize at declaration.
        assert toolchain_from_toml("probe-1.0", {"runtime": "WINE"}, "test.toml").runtime == "wine"
        assert (
            toolchain_from_toml("probe-1.0", {"runtime": " exec "}, "test.toml").runtime == "native"
        )

    def test_toml_normalizes_manifest_exec_spelling(self) -> None:
        from rebrew.compiler.toolchain import toolchain_from_toml

        spec = toolchain_from_toml("probe-1.0", {"runtime": "exec"}, "test.toml")
        assert spec.runtime == "native"
        assert toolchain_from_toml("probe-1.0", {}, "test.toml").runtime == "native"

    def test_direct_construction_rejects_unknown_runtime(self) -> None:
        with pytest.raises(ValueError, match="runtime must be one of"):
            ToolchainSpec(name="probe-1.0", image=None, runtime="win")  # type: ignore[arg-type]
        # The recompile-toolchains manifest spelling normalizes, never stores.
        assert ToolchainSpec(name="probe-1.0", image=None, runtime="exec").runtime == "native"  # type: ignore[arg-type]

    def test_direct_construction_rejects_unknown_styles(self) -> None:
        # Entry-point providers bypass toolchain_from_toml's validators, so
        # the spec itself refuses bad axes.
        with pytest.raises(ValueError, match="flags_style must be"):
            ToolchainSpec(name="probe-1.0", image=None, flags_style="posixx")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="arg_style must be one of"):
            ToolchainSpec(name="probe-1.0", image=None, arg_style="bogus")  # type: ignore[arg-type]
        spec = ToolchainSpec(name="probe-1.0", image=None, flags_style="posix", arg_style="dos")
        assert spec.effective_arg_style == "dos"

    def test_arg_style_from_str_rejects_non_strings(self) -> None:
        """``arg_style_from_str`` stringifies before checking membership.

        ``None`` / ``True`` / ``5`` stringify to ``"None"`` / ``"True"`` /
        ``"5"`` and must raise ``ValueError`` naming the stringified value —
        a regression accepting them would silently mis-dialect every
        compile. Case/whitespace normalize: ``"MSVC"`` is ``"msvc"``.
        """
        from rebrew.compiler.toolchain_spec import (
            arg_style_from_str,
            flags_style_from_str,
            source_layout_from_str,
        )

        for bad in (None, True, 5, ["msvc"], ""):
            with pytest.raises(ValueError, match="arg_style must be one of"):
                arg_style_from_str(bad)  # type: ignore[arg-type]
        for good in ("msvc", "posix", "dos", "borland", "watcom", "pipeline"):
            assert arg_style_from_str(good) == good
        assert arg_style_from_str("MSVC") == "msvc"
        assert arg_style_from_str(" msvc ") == "msvc"
        assert flags_style_from_str("POSIX") == "posix"
        assert flags_style_from_str(" msvc ") == "msvc"
        with pytest.raises(ValueError, match="flags_style must be"):
            flags_style_from_str("")
        assert source_layout_from_str("TAR-STRIP1") == "tar-strip1"

    def test_direct_construction_rejects_unknown_bits(self) -> None:
        for bad in (0, 7, 61, -1):
            with pytest.raises(ValueError, match="bits must be 8, 16, 32, or 64"):
                ToolchainSpec(name="probe-1.0", image=None, bits=bad)
        for good in (8, 16, 32, 64, None):
            assert ToolchainSpec(name="probe-1.0", image=None, bits=good).bits == good

    def test_shipped_runtimes_are_recognized(self) -> None:
        from rebrew.compiler.toolchain_spec import TOOLCHAIN_RUNTIMES

        assert {spec.runtime for spec in TOOLCHAINS.values()} <= TOOLCHAIN_RUNTIMES
        assert "zine" in TOOLCHAIN_RUNTIMES  # PE_RUNNERS member with no packaged spec yet

    def test_source_layout_rejects_unknown(self) -> None:
        # The extractor falls back to plain tar for unknown layouts; a typo
        # fails at construction, before download.
        from rebrew.compiler.toolchain_data import pinned_sources
        from rebrew.compiler.toolchain_spec import SOURCE_LAYOUTS_KNOWN, ToolchainSource

        for bad in ("tar_strip1", "7z", "zip", ""):
            with pytest.raises(ValueError, match="layout must be one of"):
                ToolchainSource(layout=bad)  # type: ignore[arg-type]
        assert ToolchainSource().layout == "tar"
        assert {src.layout for src in pinned_sources().values()} <= SOURCE_LAYOUTS_KNOWN


class TestProfileFamily:
    """Callers branch on the registry family, not on a profile-name match."""

    def test_registered_and_unknown(self) -> None:
        from rebrew.compiler.toolchain import profile_family

        assert profile_family("gcc-14.2.0") == "gcc"
        assert profile_family("borland-3.1") == "borland"
        assert profile_family("watcom-2.0-win16") == "watcom"
        assert profile_family("not-a-toolchain") == ""


class TestSmokeGoldenCoverage:
    """Hand-maintained `SMOKE_GOLDEN` covers exactly the packaged
    image-backed set; a toolchain without a golden would escape `toolchain smoke`."""

    def test_covers_every_packaged_image_backed_toolchain(self) -> None:
        from rebrew.compiler.toolchain_data import BUILTIN_TOOLCHAINS
        from rebrew.toolchain_cli.smoke import SMOKE_GOLDEN

        packaged = {n for n, s in BUILTIN_TOOLCHAINS.items() if s.image is not None}
        assert set(SMOKE_GOLDEN) == packaged, (
            "smoke golden table drifted from the packaged registry: no golden for "
            f"{sorted(packaged - set(SMOKE_GOLDEN))}, stale golden for "
            f"{sorted(set(SMOKE_GOLDEN) - packaged)}"
        )


class TestSmokePrintGoldens:
    """`toolchain smoke --print-goldens` recomputes masked hashes without
    comparing (regenerates SMOKE_GOLDEN after a source change)."""

    @pytest.mark.parametrize(
        ("fixture", "print_goldens", "expected_exit", "expected_runs"),
        [
            ("msvc-6.0-sp5", True, 0, 1),
            (None, True, 2, 0),
            ("missing-fixture", True, 2, 0),
            ("msvc-6.0-sp5", False, 2, 0),
        ],
    )
    def test_overlay_fixture_bootstraps_only_measured_hashes(
        self, monkeypatch, fixture, print_goldens, expected_exit, expected_runs
    ) -> None:
        import hashlib
        from dataclasses import replace
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler.toolchain import get_toolchain
        from rebrew.toolchain_cli.smoke import SMOKE_GOLDEN

        name = "overlay-msvc-6.0-sp5"
        spec = replace(
            get_toolchain("msvc-6.0-sp5"), name=name, image="rebrew/msvc:6.0-sp5-crt-win32"
        )
        monkeypatch.setattr("rebrew.compiler.toolchain.get_toolchain", lambda tool: spec)
        calls = []
        obj = b"OBJ" + b"\x01\x02\x03\x04" + b"TAIL"
        before = dict(SMOKE_GOLDEN)

        def compile_image(image, prefix, workdir, flags, *, kvm=False, runner=""):
            assert not kvm
            calls.append((image, flags))
            assert (workdir / "t.c").read_text() == "int add(int a, int b) { return a + b; }\n"
            (workdir / "t.obj").write_bytes(obj)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.run_smoke_container", compile_image)
        args = ["toolchain", "smoke", name, "--json"]
        if fixture:
            args.extend(["--fixture", fixture])
        if print_goldens:
            args.append("--print-goldens")
        result = CliRunner().invoke(umbrella, args)
        assert result.exit_code == expected_exit, result.output
        assert len(calls) == expected_runs
        payload = cli_payload(result)
        if expected_runs:
            assert calls == [(spec.image, ["/c", "t.c"])]
            masked = bytearray(obj)
            masked[4:8] = b"\x00" * 4
            assert payload == {"goldens": {name: hashlib.sha256(masked).hexdigest()}}
        elif fixture is not None and not print_goldens:
            # --fixture without --print-goldens is a usage error: pin the
            # exact envelope (`"error" in payload or "FAIL" ...` passed any
            # error). cli_payload maps the clispec envelope to its legacy view.
            assert payload == {
                "error": "--fixture requires a named toolchain and --print-goldens",
                "code": 2,
            }, payload
        else:
            # --print-goldens without fixture: the overlay has no golden, so
            # smoke FAILs naming it (no silent skip or hash).
            recipe = fixture or name
            assert payload == {
                "goldens": {
                    name: (
                        f"FAIL (no smoke fixture for {recipe!r}; "
                        "use --fixture with --print-goldens)"
                    )
                }
            }, payload
        assert before == SMOKE_GOLDEN

    @pytest.mark.parametrize("missing_runner", [False, True])
    def test_failed_compile_cannot_pass_with_a_matching_object(
        self, monkeypatch, missing_runner
    ) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        def compile_image(image, prefix, workdir, flags, *, kvm=False, runner=""):
            assert not kvm
            (workdir / "t.obj").write_bytes(b"incomplete object")
            if missing_runner:
                raise FileNotFoundError("container runner missing")
            return SimpleNamespace(returncode=1, stdout="", stderr="compiler failed")

        def unexpected_hash(*args):
            pytest.fail("failed compile output must not be compared or accepted")

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.run_smoke_container", compile_image)
        monkeypatch.setattr("rebrew.toolchain_cli.smoke.masked_obj_sha256", unexpected_hash)
        result = CliRunner().invoke(umbrella, ["toolchain", "smoke", "msvc-6.0", "--json"])
        assert result.exit_code == 2, result.output
        payload = cli_payload(result)
        assert payload["passed"] is False
        message = "could not run" if missing_runner else "compile exited 1"
        assert message in payload["results"]["msvc-6.0"]

    def test_turbo_c_timestamp_mask_preserves_omf_header(self, tmp_path: Path) -> None:
        from rebrew.toolchain_cli.smoke import SMOKE_GOLDEN, masked_obj_sha256

        # A real E9 COMENT record: timestamp at 47:51, checksum at 57.
        obj = bytearray(bytes(range(80)))
        path = tmp_path / "t.OBJ"
        path.write_bytes(obj)
        mask = SMOKE_GOLDEN["borland-2.0"][4]
        expected = masked_obj_sha256(path, mask)
        obj[47:51] = b"date"
        obj[57] ^= 1
        path.write_bytes(obj)
        assert masked_obj_sha256(path, mask) == expected
        obj[44] ^= 1
        path.write_bytes(obj)
        assert masked_obj_sha256(path, mask) != expected

    def test_print_goldens_emits_masked_hash(self, tmp_path: Path, monkeypatch, capsys) -> None:
        import hashlib
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        obj = b"OBJ" + b"\x01\x02\x03\x04" + b"TAIL"

        def _fake_run(cmd, **kwargs):
            # docker run ... -v <host>:/work ... image /c t.c writes the
            # object into the mounted host workdir.
            from pathlib import Path

            v = cmd[cmd.index("-v") + 1]
            (Path(v.split(":")[0]) / "t.obj").write_bytes(obj)
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.run_process_group", _fake_run)
        result = CliRunner().invoke(
            umbrella, ["toolchain", "smoke", "msvc-6.0", "--print-goldens", "--json"]
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert set(payload) == {"goldens"}
        # msvc-6.0 mask is (4,8): the TimeDateStamp is zeroed before hashing.
        masked = bytearray(obj)
        masked[4:8] = b"\x00" * 4
        assert payload["goldens"]["msvc-6.0"] == hashlib.sha256(bytes(masked)).hexdigest()

    def test_docker_timeout_kills_named_container(self, monkeypatch) -> None:
        import subprocess

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        names: list[str] = []
        killed: list[str] = []

        def _fake_run(cmd, **kwargs):
            names.append(cmd[cmd.index("--name") + 1])
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.run_process_group", _fake_run)
        monkeypatch.setattr("rebrew.utils.kill_process_group", lambda proc: killed.append("group"))
        result = CliRunner().invoke(umbrella, ["toolchain", "smoke", "msvc-6.0", "--json"])
        payload = cli_payload(result)
        assert payload["results"] == {"msvc-6.0": "FAIL (docker run timed out after 300 s)"}
        assert payload["passed"] is False
        assert killed == []  # group-kill is inside run_process_group; no docker-kill wrapper
        assert names[0].startswith("rebrew-smoke-msvc-6.0-")

    def test_golden_drift_exits_mismatch_not_error(self, monkeypatch) -> None:
        """A reproducible but different object is the gate's finding (exit 1),
        not a broken toolchain (exit 2)."""
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        def _fake_run(cmd, **kwargs):
            from pathlib import Path

            v = cmd[cmd.index("-v") + 1]
            (Path(v.split(":")[0]) / "t.obj").write_bytes(b"OBJ" + b"\xff" * 4 + b"TAIL")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.run_process_group", _fake_run)
        result = CliRunner().invoke(umbrella, ["toolchain", "smoke", "msvc-6.0", "--json"])
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert payload["passed"] is False
        assert payload["results"]["msvc-6.0"].startswith("MISMATCH (")

    def test_docker_timeout_exits_error(self, monkeypatch) -> None:
        """A toolchain that could not run at all stays infrastructure (2)."""
        import subprocess

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        def _fake_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.run_process_group", _fake_run)
        result = CliRunner().invoke(umbrella, ["toolchain", "smoke", "msvc-6.0", "--json"])
        assert result.exit_code == 2, result.output
        payload = cli_payload(result)
        assert payload["results"] == {"msvc-6.0": "FAIL (docker run timed out after 300 s)"}
        assert payload["passed"] is False


class TestPullToolchainHint:
    """pull on an absent image points at `toolchain build`: images come from
    pinned sources, not a registry."""

    def test_pull_failure_suggests_build(self, monkeypatch) -> None:
        from types import SimpleNamespace

        from rebrew.compiler.toolchain import ToolchainError, pull_toolchain

        def _fake_run(cmd, **kwargs):
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"pull access denied")

        monkeypatch.setattr("rebrew.compiler.toolchain.docker_available", lambda: True)
        monkeypatch.setattr("rebrew.compiler.toolchain.image_present", lambda tag: False)
        monkeypatch.setattr("rebrew.compiler.toolchain.run_process_group", _fake_run)
        with pytest.raises(ToolchainError, match="toolchain build msvc-4.2"):
            pull_toolchain("msvc-4.2")


class TestVendorFlatten:
    """A 7z payload under one wrapper dir (7z-strip1; mingw-builds carry
    ``mingw32/``) is flattened to match every other vendored tree."""

    def test_unwraps_the_single_top_level_dir(self, tmp_path: Path) -> None:
        from rebrew.toolchain_cli.vendor import flatten_wrapper_dir

        payload = tmp_path / "payload"
        (payload / "mingw32" / "bin").mkdir(parents=True)
        (payload / "mingw32" / "bin" / "gcc.exe").write_bytes(b"MZ")
        dest = tmp_path / "dest"
        dest.mkdir()

        flatten_wrapper_dir(payload, dest)

        assert (dest / "bin" / "gcc.exe").read_bytes() == b"MZ"
        assert not (dest / "mingw32").exists()

    def test_flat_payload_moves_its_children(self, tmp_path: Path) -> None:
        from rebrew.toolchain_cli.vendor import flatten_wrapper_dir

        payload = tmp_path / "payload"
        (payload / "bin").mkdir(parents=True)
        (payload / "bin" / "gcc.exe").write_bytes(b"MZ")
        (payload / "README").write_text("x", encoding="utf-8")
        dest = tmp_path / "dest"
        dest.mkdir()

        flatten_wrapper_dir(payload, dest)

        # Contents, not just entries: an emptied dir would pass an is_dir check.
        assert (dest / "bin" / "gcc.exe").read_bytes() == b"MZ"
        assert (dest / "README").read_text(encoding="utf-8") == "x"
        assert {p.name for p in dest.iterdir()} == {"bin", "README"}

    def test_moves_across_filesystems(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Payload staged in the system temp dir (often tmpfs), *dest* on disk:
        a plain rename raises EXDEV."""
        import errno
        import os

        from rebrew.toolchain_cli.vendor import flatten_wrapper_dir

        payload = tmp_path / "payload"
        (payload / "TC" / "BIN").mkdir(parents=True)
        (payload / "TC" / "BIN" / "TCC.EXE").write_bytes(b"MZ")
        dest = tmp_path / "dest"
        dest.mkdir()

        def _exdev(src: Any, dst: Any) -> None:
            raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), str(src))

        monkeypatch.setattr(os, "rename", _exdev)

        flatten_wrapper_dir(payload, dest)

        assert (dest / "BIN" / "TCC.EXE").read_bytes() == b"MZ"
        assert not (payload / "TC" / "BIN").exists()

    def test_moves_children_in_name_order(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Move order follows the sorted names, not the payload's readdir order."""
        import shutil

        from rebrew.toolchain_cli.vendor import flatten_wrapper_dir

        payload = tmp_path / "payload"
        payload.mkdir()
        names = ["zeta", "alpha", "mid"]
        for name in names:
            (payload / name).write_text(name, encoding="utf-8")
        dest = tmp_path / "dest"
        dest.mkdir()
        moved: list[str] = []
        real_move = shutil.move

        def _record(src: Any, dst: Any) -> Any:
            moved.append(Path(src).name)
            return real_move(src, dst)

        monkeypatch.setattr(shutil, "move", _record)
        flatten_wrapper_dir(payload, dest)

        assert moved == sorted(names)
        assert {p.name for p in dest.iterdir()} == set(names)

    def test_refuses_symlink_members(self, tmp_path: Path) -> None:
        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import flatten_wrapper_dir

        payload = tmp_path / "payload"
        payload.mkdir()
        (payload / "real").write_text("x", encoding="utf-8")
        (payload / "link").symlink_to("/etc/passwd")
        dest = tmp_path / "dest"
        dest.mkdir()

        with pytest.raises(ToolchainError, match="unsafe path"):
            flatten_wrapper_dir(payload, dest)


class TestSafeArchiveExtract:
    """Pinned-media extract must refuse zip-slip members (defense past sha256)."""

    def test_tar_rejects_dotdot_member(self, tmp_path: Path) -> None:
        import io
        import tarfile

        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import safe_extract_tar

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name="../evil.txt")
            data = b"pwned"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        archive = tmp_path / "bad.tar"
        archive.write_bytes(buf.getvalue())
        dest = tmp_path / "out"
        dest.mkdir()
        with pytest.raises((ToolchainError, tarfile.OutsideDestinationError)):
            safe_extract_tar(archive, dest)
        assert not (tmp_path / "evil.txt").exists()

    @pytest.mark.parametrize("strip_components", [0, 1])
    def test_tar_hardlinks_follow_stripped_member_paths(
        self, tmp_path: Path, strip_components: int
    ) -> None:
        import io
        import tarfile

        from rebrew.toolchain_cli.vendor import safe_extract_tar

        archive = tmp_path / "hardlinks.tar"
        with tarfile.open(archive, "w") as tf:
            info = tarfile.TarInfo("package/bin/compiler")
            info.size = 2
            tf.addfile(info, io.BytesIO(b"mz"))
            link = tarfile.TarInfo("package/bin/compiler-alias")
            link.type = tarfile.LNKTYPE
            link.linkname = info.name
            tf.addfile(link)
        dest = tmp_path / "out"
        safe_extract_tar(archive, dest, strip_components=strip_components)
        output = dest if strip_components else dest / "package"
        assert (output / "bin/compiler").read_bytes() == b"mz"
        assert (output / "bin/compiler-alias").read_bytes() == b"mz"
        assert (output / "bin/compiler").samefile(output / "bin/compiler-alias")

    @pytest.mark.parametrize("strip_components", [0, 1])
    @pytest.mark.parametrize(
        ("name", "target"), [("package/bin", "package/bin/compiler"), ("package/x", "package/bin")]
    )
    def test_tar_hardlink_to_or_over_a_directory_is_refused(
        self, tmp_path: Path, strip_components: int, name: str, target: str
    ) -> None:
        """tarfile gave the directory the link's 0644, so nothing in it could be opened."""
        import io
        import tarfile

        from rebrew.toolchain_cli.vendor import safe_extract_tar

        archive = tmp_path / "hardlinks.tar"
        with tarfile.open(archive, "w") as tf:
            directory = tarfile.TarInfo("package/bin")
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            tf.addfile(directory)
            info = tarfile.TarInfo("package/bin/compiler")
            info.size = 2
            tf.addfile(info, io.BytesIO(b"mz"))
            link = tarfile.TarInfo(name)
            link.type = tarfile.LNKTYPE
            link.linkname = target
            tf.addfile(link)
        with pytest.raises(ToolchainError, match="hard link to or over a directory"):
            safe_extract_tar(archive, tmp_path / "out", strip_components=strip_components)

    @pytest.mark.parametrize("linkname", ["../outside", "/outside", "package"])
    def test_stripped_tar_rejects_unsafe_hardlink_target(
        self, tmp_path: Path, linkname: str
    ) -> None:
        import tarfile

        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import safe_extract_tar

        archive = tmp_path / "bad-link.tar"
        with tarfile.open(archive, "w") as tf:
            link = tarfile.TarInfo("package/link")
            link.type = tarfile.LNKTYPE
            link.linkname = linkname
            tf.addfile(link)
        dest = tmp_path / "out"
        with pytest.raises(ToolchainError, match="unsafe tar hard link"):
            safe_extract_tar(archive, dest, strip_components=1)
        assert not (dest / "link").exists()
        assert not (tmp_path / "outside").exists()

    def test_tar_extracts_safe_member(self, tmp_path: Path) -> None:
        import io
        import tarfile

        from rebrew.toolchain_cli.vendor import safe_extract_tar

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name="Bin/CL.EXE")
            data = b"mz"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        archive = tmp_path / "ok.tar"
        archive.write_bytes(buf.getvalue())
        dest = tmp_path / "out"
        safe_extract_tar(archive, dest)
        assert (dest / "Bin" / "CL.EXE").read_bytes() == b"mz"

    @pytest.mark.parametrize(
        "listing",
        [
            "Path = mingw64/../../evil\nAttributes = A\n",
            "Path = mingw64\\..\\..\\evil\nAttributes = A\n",
            "Path = /etc/passwd\nAttributes = A\n",
            "Path = C:/evil\nAttributes = A\n",
            "Path = mingw64/link\nAttributes = l\n",
            # A newline in a member name lands on its own listing line: the
            # pair after it must not desync the check from what 7z extracts.
            "Path = mingw64/a\n../evil\nAttributes = A\n",
            "Path = mingw64/a\nb\nAttributes = l\n",
            "Path = mingw64/a\r\n../evil\r\nAttributes = A\r\n",
            # Two Attributes lines for one Path: the second must not win.
            "Path = mingw64/a\nAttributes = A\nAttributes = l\n",
            "Path = mingw64/a\nAttributes = l\nAttributes = A\n",
            "Path = mingw64/a\x01b\nAttributes = A\n",
        ],
    )
    def test_7z_listing_rejects_escapes_and_links(self, tmp_path: Path, listing: str) -> None:
        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import validate_7z_listing

        with pytest.raises(ToolchainError):
            validate_7z_listing(listing, tmp_path.resolve())

    def test_7z_listing_allows_safe_entries(self, tmp_path: Path) -> None:
        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import validate_7z_listing

        dest = tmp_path.resolve()
        # File + directory pass; the named archive's absolute header (`7z l`
        # first line) is skipped.
        archive = dest / "toolchain.7z"
        listing = (
            f"Path = {archive}\nAttributes = A\n\n"
            "Path = mingw64/bin/gcc.exe\nAttributes = A\n\nPath = mingw64/bin\nAttributes = D\n"
        )
        assert validate_7z_listing(listing, dest, archive) is None
        # Same listing without the archive name refuses the absolute header.
        with pytest.raises(ToolchainError, match="refusing absolute 7z member"):
            validate_7z_listing(listing, dest)
        # A symlink after a safe prefix still refuses the whole listing.
        with pytest.raises(ToolchainError, match="refusing 7z symlink member"):
            validate_7z_listing(
                "Path = mingw64/bin/gcc.exe\nAttributes = A\n\n"
                "Path = mingw64/bin/link\nAttributes = l\n",
                dest,
            )


class TestTrustedToolchainDownload:
    """Pinned media downloads must not follow redirects off the allow-list."""

    def test_rejects_http_and_offlist_hosts(self) -> None:
        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import trusted_toolchain_download_url

        with pytest.raises(ToolchainError, match="trusted https"):
            trusted_toolchain_download_url("http://github.com/x/y/z")
        with pytest.raises(ToolchainError, match="trusted https"):
            trusted_toolchain_download_url("https://evil.example/payload")
        with pytest.raises(ToolchainError, match="trusted https"):
            trusted_toolchain_download_url("https://169.254.169.254/latest/meta-data")

    def test_accepts_pinned_publisher_hosts(self) -> None:
        from rebrew.toolchain_cli.vendor import trusted_toolchain_download_url

        gh = trusted_toolchain_download_url(
            "https://codeload.github.com/archaic-msvc/msvc600/tar.gz/refs/heads/master"
        )
        assert gh.endswith("/master")
        gnu = trusted_toolchain_download_url(
            "https://ftp.gnu.org/gnu/gcc/gcc-14.2.0/gcc-14.2.0.tar.xz"
        )
        assert gnu.startswith("https://ftp.gnu.org/")

    def test_every_manifest_source_host_is_trusted(self) -> None:
        """A published pin its own downloader rejects can never be vendored.

        ``toolchains.json`` has non-GitHub publishers (LLVM, GNU,
        SourceForge, devkitPro, Bootlin, archive.org, a Launchpad PPA, WinWorld,
        tho-otto.de); an allow-list of only github/gnu made ``toolchain
        vendor`` refuse those 18 sources. Every manifest host must pass the
        download's first check.
        """
        from urllib.parse import urlparse

        from rebrew.compiler.toolchain_data import toolchains_manifest
        from rebrew.toolchain_cli.vendor import trusted_toolchain_download_url

        for entry in toolchains_manifest()["toolchains"]:
            url = entry["source"]["url"]
            trusted_toolchain_download_url(url)  # raises when off-list
            assert urlparse(url).scheme == "https", entry["id"]

    def test_host_folding_accepts_trailing_dot_and_case_variants(self) -> None:
        """``fold_host`` (NFC + casefold + IDNA), not ``lower()``: trailing-dot
        and upper-case spellings name the same allow-listed host."""
        from rebrew.toolchain_cli.vendor import (
            trusted_toolchain_download_host,
            trusted_toolchain_download_url,
        )

        assert trusted_toolchain_download_host("GITHUB.COM.")
        assert trusted_toolchain_download_host("straße.GitHub.com")
        assert trusted_toolchain_download_host("STRASSE.github.com")
        assert trusted_toolchain_download_url("https://GITHUB.COM./x/y").startswith("https://")
        assert not trusted_toolchain_download_host("github.com.evil.example")
        assert not trusted_toolchain_download_host("evilgithub.com")

    def test_redirect_off_list_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import httpx

        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import download_pinned_url

        def _stream(method: str, url: str, **kwargs: object) -> _DownloadResponse:
            assert method == "GET"
            if "github.com" in url:
                return _DownloadResponse(
                    status_code=302, location="http://169.254.169.254/latest/meta-data"
                )
            return _DownloadResponse()

        monkeypatch.setattr(httpx, "stream", _stream)
        dest = tmp_path / "out.bin"
        with pytest.raises(ToolchainError, match="trusted https"):
            download_pinned_url(
                "https://github.com/niXman/mingw-builds-binaries/releases/download/x/y.7z",
                dest,
            )
        assert not dest.exists()

    def test_mid_stream_failure_unlinks_partial_download(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A mid-body transport failure leaves no short archive at *dest*
        (a later sha256 check would misreport it as a complete download)."""
        import httpx

        from rebrew.compiler.toolchain import ToolchainError
        from rebrew.toolchain_cli.vendor import download_pinned_url

        response = _DownloadResponse(b"partial", error=httpx.ReadError("connection reset"))
        monkeypatch.setattr(httpx, "stream", lambda *a, **kw: response)
        monkeypatch.setattr("rebrew.toolchain_cli.time.sleep", lambda _s: None)
        dest = tmp_path / "out.bin"
        with pytest.raises(ToolchainError, match="toolchain download failed"):
            download_pinned_url("https://github.com/o/r/releases/download/v1/m.7z", dest)
        assert not dest.exists()

    def test_transient_transport_failure_is_retried(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import httpx

        from rebrew.toolchain_cli.vendor import download_pinned_url

        calls = 0

        def _stream(*args: object, **kwargs: object) -> _DownloadResponse:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.ConnectError("connection refused")
            return _DownloadResponse()

        monkeypatch.setattr(httpx, "stream", _stream)
        monkeypatch.setattr("rebrew.toolchain_cli.time.sleep", lambda _s: None)
        dest = tmp_path / "out.bin"
        download_pinned_url("https://github.com/o/r/releases/download/v1/m.7z", dest)
        assert calls == 2
        assert dest.read_bytes() == b"payload"

    def test_retry_backoff_uses_sleep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A flaky fetch records its backoff without waiting on the wall clock."""
        import httpx

        from rebrew.toolchain_cli.vendor import HTTP_RETRY_BACKOFF_S, download_pinned_url

        calls = 0

        def _stream(*args: object, **kwargs: object) -> _DownloadResponse:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.ConnectError("connection refused")
            return _DownloadResponse()

        monkeypatch.setattr(httpx, "stream", _stream)
        naps: list[float] = []
        monkeypatch.setattr("rebrew.toolchain_cli.time.sleep", naps.append)
        dest = tmp_path / "out.bin"
        download_pinned_url("https://github.com/o/r/releases/download/v1/m.7z", dest)
        assert naps == [HTTP_RETRY_BACKOFF_S]


def _streamed(get: Callable[..., Any]) -> Callable[..., Any]:
    """An ``httpx.stream`` stand-in serving what the ``httpx.get``-shaped *get* answers."""

    @contextlib.contextmanager
    def stream(method: str, url: str, **kwargs: Any) -> Generator[Any]:
        assert method == "GET", method
        yield get(url, **kwargs)

    return stream


class TestLiveCommitShaRetry:
    """`check-updates` calls `live_commit_sha` per codeload source and the
    nightly gate fails on a `check failed` row; one 502 or reset must not
    read as a moved pin."""

    def test_github_token_is_stripped_and_validated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A file-read token loses its trailing newline; an embedded control
        character is refused, not sent."""
        from rebrew.toolchain_cli import ToolchainError
        from rebrew.toolchain_cli.updates import github_auth_headers

        monkeypatch.setenv("GH_TOKEN", "  glpat-example\n")
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        assert github_auth_headers()["Authorization"] == "Bearer glpat-example"
        monkeypatch.setenv("GH_TOKEN", "abc\ndef")
        with pytest.raises(ToolchainError, match="GH_TOKEN"):
            github_auth_headers()
        monkeypatch.setenv("GH_TOKEN", "")
        monkeypatch.setenv("GITHUB_TOKEN", "fallback-token")
        assert github_auth_headers()["Authorization"] == "Bearer fallback-token"

    @staticmethod
    def _resp(status: int, sha: str = "a" * 40) -> object:
        import httpx

        return httpx.Response(
            status, content=sha.encode(), request=httpx.Request("GET", "https://api.github.com/")
        )

    def test_retryable_status_is_retried(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.toolchain_cli.updates import live_commit_sha

        calls = 0

        def _get(*args: object, **kwargs: object) -> object:
            nonlocal calls
            calls += 1
            if calls == 1:
                return self._resp(502)
            return self._resp(200)

        monkeypatch.setattr(httpx, "stream", _streamed(_get))
        monkeypatch.setattr("rebrew.toolchain_cli.time.sleep", lambda _s: None)
        assert live_commit_sha("o", "r", "master") == "a" * 40
        assert calls == 2

    def test_transport_failure_is_retried(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.toolchain_cli.updates import live_commit_sha

        calls = 0

        def _get(*args: object, **kwargs: object) -> object:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise httpx.ConnectError("connection reset")
            return self._resp(200, sha="b" * 40)

        monkeypatch.setattr(httpx, "stream", _streamed(_get))
        monkeypatch.setattr("rebrew.toolchain_cli.time.sleep", lambda _s: None)
        assert live_commit_sha("o", "r", "master") == "b" * 40
        assert calls == 3

    def test_missing_repo_is_not_retried(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A 404 is an answer, not a blip: retrying only delays the report."""
        import httpx

        from rebrew.toolchain_cli.updates import live_commit_sha

        calls = 0

        def _get(*args: object, **kwargs: object) -> object:
            nonlocal calls
            calls += 1
            return self._resp(404)

        monkeypatch.setattr(httpx, "stream", _streamed(_get))
        monkeypatch.setattr("rebrew.toolchain_cli.time.sleep", lambda _s: None)
        with pytest.raises(httpx.HTTPStatusError):
            live_commit_sha("o", "r", "master")
        assert calls == 1

    def test_budget_is_spent_then_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Every attempt failing still raises, so the row reads `check failed`."""
        import httpx

        from rebrew.toolchain_cli.updates import live_commit_sha
        from rebrew.toolchain_cli.vendor import HTTP_ATTEMPTS

        calls = 0

        def _get(*args: object, **kwargs: object) -> object:
            nonlocal calls
            calls += 1
            raise httpx.ReadTimeout("timed out")

        monkeypatch.setattr(httpx, "stream", _streamed(_get))
        monkeypatch.setattr("rebrew.toolchain_cli.time.sleep", lambda _s: None)
        with pytest.raises(httpx.ReadTimeout):
            live_commit_sha("o", "r", "master")
        assert calls == HTTP_ATTEMPTS


class TestLiveCommitShaReply:
    """GitHub's commit JSON includes file patches: 1,184,601 bytes for the
    archaic-msvc/msvc710_sp1 import, past `MAX_LIVE_SHA_BYTES`, so the
    nightly gate read `check failed (ToolchainError)` for an unmoved pin."""

    def test_a_large_commit_reads_current(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella
        from rebrew.compiler import toolchain_data
        from rebrew.toolchain_cli.updates import MAX_LIVE_SHA_BYTES

        src = toolchain_data.pinned_sources()["msvc-7.1-sp1"]
        monkeypatch.setattr(toolchain_data, "manifest_sources", lambda: {"msvc-7.1-sp1": src})

        def _github(url: str, *, headers: dict[str, str], **_kw: object) -> httpx.Response:
            request = httpx.Request("GET", url, headers=headers)
            if headers.get("Accept") == "application/vnd.github.sha":
                return httpx.Response(200, content=src.commit.encode(), request=request)
            files = "x" * (MAX_LIVE_SHA_BYTES + 1)
            return httpx.Response(200, json={"sha": src.commit, "files": files}, request=request)

        def _github_stream(_self: object, method: str, url: str, **kwargs: Any) -> Any:
            return _streamed(_github)(method, url, **kwargs)

        monkeypatch.setattr(httpx.Client, "stream", _github_stream)
        result = CliRunner().invoke(umbrella, ["toolchain", "check-updates", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {"toolchains": {"msvc-7.1-sp1": "current"}, "drifted": []}

    def test_a_reply_that_is_not_a_sha_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import httpx

        from rebrew.toolchain_cli.updates import live_commit_sha

        def _proxy_page(url: str, **_kw: object) -> httpx.Response:
            return httpx.Response(200, text="<html>", request=httpx.Request("GET", url))

        monkeypatch.setattr(httpx, "stream", _streamed(_proxy_page))
        with pytest.raises(ToolchainError, match="not a commit sha"):
            live_commit_sha("o", "r", "master")

    def test_an_oversized_reply_stops_being_read_at_the_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A Content-Length-less reply four times the cap is refused once reads
        pass `MAX_LIVE_SHA_BYTES`, not buffered whole. The finite body makes a
        broken cap fail, not hang."""
        import httpx

        from rebrew.toolchain_cli.updates import MAX_LIVE_SHA_BYTES, live_commit_sha

        chunk = 64 * 1024
        pulled = 0

        class _Oversized(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                nonlocal pulled
                for _ in range(4 * (MAX_LIVE_SHA_BYTES // chunk)):
                    pulled += 1
                    yield b"0" * chunk

        def _github(url: str, **_kw: object) -> httpx.Response:
            return httpx.Response(200, stream=_Oversized(), request=httpx.Request("GET", url))

        monkeypatch.setattr(httpx, "stream", _streamed(_github))
        with pytest.raises(ToolchainError, match="exceeds"):
            live_commit_sha("o", "r", "master")
        assert pulled == MAX_LIVE_SHA_BYTES // chunk + 1

    def test_traversal_ref_is_refused_before_any_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``..`` branch/owner would otherwise normalize out of
        ``/repos/<owner>/<repo>/commits/`` and carry GH_TOKEN to a different
        api.github.com endpoint; the request must never be made."""
        import httpx

        from rebrew.toolchain_cli.updates import ToolchainError, live_commit_sha

        calls = 0

        def _get(*args: object, **kwargs: object) -> object:
            nonlocal calls
            calls += 1
            return httpx.Response(
                200, content=b"a" * 40, request=httpx.Request("GET", "https://api.github.com/")
            )

        monkeypatch.setattr(httpx, "stream", _streamed(_get))
        for owner, repo, branch in (
            ("o", "r", "../../user/repos/evil"),
            ("o/../evil", "r", "master"),
            ("o", "r", "master\ninjected"),
        ):
            with pytest.raises(ToolchainError, match="not a safe path segment"):
                live_commit_sha(owner, repo, branch)
        assert calls == 0

    def test_query_chars_in_ref_are_quoted_not_injected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``?``/``#`` in a ref is percent-encoded into the one path segment,
        never a query/fragment splice, while a ``feat/x`` branch keeps its
        slash GitHub reads as the remainder."""
        import httpx

        from rebrew.toolchain_cli.updates import live_commit_sha

        seen: list[str] = []

        def _get(url: str, **_kw: object) -> object:
            seen.append(url)
            return httpx.Response(200, content=b"a" * 40, request=httpx.Request("GET", url))

        monkeypatch.setattr(httpx, "stream", _streamed(_get))
        assert live_commit_sha("o", "r", "feat/x?y=1#z") == "a" * 40
        assert seen == ["https://api.github.com/repos/o/r/commits/feat/x%3Fy%3D1%23z"]


class TestVendorRetryAfterPartialFailure:
    """A failed ``vendor`` leaves the tree retryable: an empty or binary-less
    ``source/`` is wiped so ``already has files`` does not block the next run."""

    def test_empty_source_is_incomplete(self, tmp_path: Path) -> None:
        from rebrew.toolchain_cli.vendor import vendor_tree_complete

        host = tmp_path / "msvc" / "6.0-win32"
        (host / "source").mkdir(parents=True)
        assert vendor_tree_complete(host, "msvc-6.0") is False

    def test_partial_source_without_binary_is_incomplete(self, tmp_path: Path) -> None:
        from rebrew.toolchain_cli.vendor import vendor_tree_complete

        host = tmp_path / "msvc" / "6.0-win32"
        junk = host / "source" / "VC98" / "Include"
        junk.mkdir(parents=True)
        (junk / "stdio.h").write_text("/* partial */\n", encoding="utf-8")
        assert vendor_tree_complete(host, "msvc-6.0") is False

    def test_source_with_cl_is_complete(self, tmp_path: Path) -> None:
        from rebrew.toolchain_cli.vendor import vendor_tree_complete

        host = tmp_path / "msvc" / "6.0-win32"
        bin_dir = host / "source" / "VC98" / "Bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "CL.EXE").write_bytes(b"MZ")
        assert vendor_tree_complete(host, "msvc-6.0") is True

    def test_vendor_retries_after_empty_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Empty source/ from a prior mkdir-then-fail must be wiped so extract runs."""
        import hashlib
        import io
        import tarfile
        from dataclasses import replace as dc_replace

        from typer.testing import CliRunner

        from rebrew.compiler.toolchain import get_toolchain
        from rebrew.compiler.toolchain_spec import ToolchainSource
        from rebrew.toolchain_cli import app

        host = tmp_path / "fake" / "1.0-win32"
        (host / "source").mkdir(parents=True)
        (host / "Dockerfile").write_text("# meta\n", encoding="utf-8")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name="Bin/CL.EXE")
            data = b"MZ"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        archive = buf.getvalue()

        def download(url: str, dest: Path, **_k: object) -> None:
            dest.write_bytes(archive)

        monkeypatch.setattr("rebrew.toolchain_cli.vendor.download_pinned_url", download)
        src = ToolchainSource(
            url="https://example.invalid/fake.tar",
            sha256=hashlib.sha256(archive).hexdigest(),
            host_dir="fake/1.0-win32",
        )
        base = get_toolchain("msvc-6.0")
        fake_spec = dc_replace(base, name="fake-1.0")
        orig_gt = get_toolchain

        monkeypatch.setattr("rebrew.compiler.toolchain.require_toolchains_repo", lambda: tmp_path)
        monkeypatch.setattr(
            "rebrew.compiler.toolchain_data.pinned_sources", lambda: {"fake-1.0": src}
        )
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.get_toolchain",
            lambda name: fake_spec if name == "fake-1.0" else orig_gt(name),
        )

        runner = CliRunner()
        result = runner.invoke(app, ["vendor", "fake-1.0"])
        assert result.exit_code == 0, result.output
        assert (host / "source" / "Bin" / "CL.EXE").is_file()
        # The install lock lives in the user cache: the checkout is a git
        # tree, where a lock file beside the host tree is untracked residue.
        assert list((tmp_path / "fake").iterdir()) == [host]
        # Second run on a complete tree is an idempotent success.
        result2 = runner.invoke(app, ["vendor", "fake-1.0", "--json"])
        assert result2.exit_code == 0, result2.output
        assert cli_payload(result2)["already_present"] is True

    def test_vendor_runs_serialize(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A concurrent vendor run waits, then sees the finished tree.

        Without the install lock the second run wipes the first's partial
        tree mid-extract and both extract into one host dir. The first run is
        released only once the lock has refused the second (or, lockless, the
        second has reached the extract), so the single-extract check cannot
        pass by timing.
        """
        import hashlib
        import io
        import tarfile
        import threading
        from dataclasses import replace as dc_replace

        import rebrew.toolchain_cli as tc_mod
        from rebrew.compiler.toolchain import get_toolchain
        from rebrew.compiler.toolchain_spec import ToolchainSource
        from rebrew.toolchain_cli.vendor import safe_extract_tar

        host = tmp_path / "fake" / "1.0-win32"
        (host / "source").mkdir(parents=True)
        (host / "Dockerfile").write_text("# meta\n", encoding="utf-8")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name="Bin/CL.EXE")
            info.size = 2
            tf.addfile(info, io.BytesIO(b"MZ"))
        archive = buf.getvalue()

        extracting = threading.Event()
        release = threading.Event()
        # Set once the second run reaches a lock or, with no lock, the extract.
        second_arrived = threading.Event()
        extracts: list[Path] = []

        def slow_extract(archive_path: Path, dest: Path, **_k: object) -> None:
            extracts.append(dest)
            if extracting.is_set():
                second_arrived.set()
            extracting.set()
            assert release.wait(timeout=30)
            safe_extract_tar(archive_path, dest)

        monkeypatch.setattr(
            "rebrew.toolchain_cli.vendor.download_pinned_url",
            lambda url, dest, **_k: Path(dest).write_bytes(archive),
        )
        monkeypatch.setattr("rebrew.toolchain_cli.vendor.safe_extract_tar", slow_extract)
        src = ToolchainSource(
            url="https://example.invalid/fake.tar",
            sha256=hashlib.sha256(archive).hexdigest(),
            host_dir="fake/1.0-win32",
        )
        base = get_toolchain("msvc-6.0")
        fake_spec = dc_replace(base, name="fake-1.0")
        orig_gt = get_toolchain
        monkeypatch.setattr("rebrew.compiler.toolchain.require_toolchains_repo", lambda: tmp_path)
        monkeypatch.setattr(
            "rebrew.compiler.toolchain_data.pinned_sources", lambda: {"fake-1.0": src}
        )
        monkeypatch.setattr(
            "rebrew.compiler.toolchain.get_toolchain",
            lambda name: fake_spec if name == "fake-1.0" else orig_gt(name),
        )

        real_lock = tc_mod._VENDOR_INSTALL_LOCK
        real_file_lock = tc_mod.file_lock

        class BlockSignallingLock:
            """The real lock; the second run signals only once it is refused."""

            def __enter__(self) -> bool:
                # A lock that admits the second run while the first holds it lets that
                # run reach the extract, which signals there instead.
                if not real_lock.acquire(blocking=False):
                    if extracting.is_set():
                        second_arrived.set()
                    real_lock.acquire()
                return True

            def __exit__(self, *exc: object) -> None:
                real_lock.release()

        file_locks: list[Path] = []

        @contextlib.contextmanager
        def recording_file_lock(path: Path, **kwargs: Any) -> Generator[Any]:
            file_locks.append(path)
            with real_file_lock(path, **kwargs) as held:
                yield held

        monkeypatch.setattr(tc_mod, "_VENDOR_INSTALL_LOCK", BlockSignallingLock())
        monkeypatch.setattr(tc_mod, "file_lock", recording_file_lock)
        outcomes: dict[str, int] = {}

        def run(tag: str) -> None:
            try:
                tc_mod.vendor_cmd("fake-1.0", json_output=True)
                outcomes[tag] = 0
            except SystemExit as exc:
                outcomes[tag] = int(exc.code or 0)

        first = threading.Thread(target=run, args=("first",))
        second = threading.Thread(target=run, args=("second",))
        first.start()
        assert extracting.wait(timeout=10)
        second.start()
        assert second_arrived.wait(timeout=10)
        release.set()
        first.join(timeout=10)
        second.join(timeout=10)
        assert not first.is_alive() and not second.is_alive()
        assert outcomes == {"first": 0, "second": 0}
        # Without the lock the second run extracts too, into the same host dir.
        assert len(extracts) == 1, extracts
        assert (host / "source" / "Bin" / "CL.EXE").is_file()
        # Both runs take the per-host file lock that serializes separate processes.
        assert len(file_locks) == 2 and file_locks[0] == file_locks[1], file_locks


class TestDockerAvailableCache:
    def test_miss_is_not_frozen(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A transient docker-info failure must not pin unavailable forever."""
        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "_runtime_availability", {})
        calls = {"n": 0}

        def _run(cmd, **kwargs):  # type: ignore[no-untyped-def]
            calls["n"] += 1
            # First call: daemon down; second: recovered.
            return _FakeProc(1 if calls["n"] == 1 else 0)

        monkeypatch.setattr(tc, "run_process_group", _run)
        assert tc.docker_available() is False
        assert tc.docker_available() is True
        assert calls["n"] == 2
        # Positive hit is memoized: no third inspect.
        assert tc.docker_available() is True
        assert calls["n"] == 2

    def test_positive_answer_expires_after_ttl(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A daemon stopped after a positive probe must not stay available forever."""
        import time

        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "_runtime_availability", {})
        calls = {"n": 0}

        def _run(cmd, **kwargs):  # type: ignore[no-untyped-def]
            calls["n"] += 1
            return _FakeProc(0 if calls["n"] == 1 else 1)

        monkeypatch.setattr(tc, "run_process_group", _run)
        assert tc.docker_available() is True
        assert tc.docker_available() is True
        assert calls["n"] == 1
        runtime = tc.container_runtime()
        tc._runtime_availability[runtime] = time.monotonic() - tc._RUNTIME_PROBE_TTL_S - 1
        assert tc.docker_available() is False
        assert calls["n"] == 2

    def test_positive_answer_is_keyed_by_runtime(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A successful docker probe must not answer a later podman probe."""
        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "_runtime_availability", {})
        calls: list[str] = []

        def _run(cmd, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(cmd[0])
            return _FakeProc(0 if cmd[0] == "docker" else 1)

        monkeypatch.setattr(tc, "run_process_group", _run)
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "docker")
        assert tc.docker_available() is True
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podman")
        assert tc.docker_available() is False
        assert calls == ["docker", "podman"]

    def test_path_memo_is_keyed_by_runtime(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Finding docker on one runtime/PATH says nothing about the next."""
        import os

        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "_runtime_on_path_cache", {})
        looked_up: list[tuple[str, str]] = []

        def _which(name: str) -> str | None:
            path = os.environ.get("PATH", "")
            looked_up.append((name, path))
            return "/bin/docker" if name == "docker" and path == "/first" else None

        monkeypatch.setattr(tc.shutil, "which", _which)
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "docker")
        monkeypatch.setenv("PATH", "/first")
        assert tc.runtime_on_path() is True
        monkeypatch.setenv("PATH", "/second")
        assert tc.runtime_on_path() is False
        monkeypatch.setenv("PATH", "/first")
        assert tc.runtime_on_path() is True
        assert looked_up == [("docker", "/first"), ("docker", "/second")]
        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "podman")
        assert tc.runtime_on_path() is False
        assert looked_up[-1] == ("podman", "/first")


class TestKillContainerReporting:
    """A non-zero kill exit is logged: the caller announces only the timeout,
    so an orphan would run on unnoticed."""

    def test_daemon_failure_is_warned(self, monkeypatch: pytest.MonkeyPatch, caplog) -> None:
        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "container_runtime", lambda: "docker")
        monkeypatch.setattr(
            tc,
            "run_process_group",
            lambda cmd, **kw: _FakeProc(1, "", "Cannot connect to the Docker daemon"),
        )
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.toolchain"):
            tc.kill_container("rebrew-msvc-run-1")
        assert "may still be running" in caplog.text
        assert "Cannot connect to the Docker daemon" in caplog.text

    def test_already_gone_is_not_warned(self, monkeypatch: pytest.MonkeyPatch, caplog) -> None:
        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "container_runtime", lambda: "docker")
        monkeypatch.setattr(
            tc,
            "run_process_group",
            lambda cmd, **kw: _FakeProc(1, "", "Error: No such container: gone"),
        )
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.toolchain"):
            tc.kill_container("gone")
        assert caplog.text == ""

    def test_successful_kill_is_silent(self, monkeypatch: pytest.MonkeyPatch, caplog) -> None:
        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "container_runtime", lambda: "docker")
        monkeypatch.setattr(tc, "run_process_group", lambda cmd, **kw: _FakeProc(0, "gone", ""))
        with caplog.at_level(logging.WARNING, logger="rebrew.compiler.toolchain"):
            tc.kill_container("done")
        assert caplog.text == ""


class TestDockerBuildProcessGroup:
    """`rebrew toolchain build` runs `docker build` in its own process group:
    a `subprocess.run` timeout or Ctrl+C kills only the CLI, leaving the
    daemon-side build holding a slot."""

    def test_build_uses_run_process_group(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.toolchain_cli import smoke

        calls: list[dict[str, Any]] = []

        def _run(argv, **kwargs):  # type: ignore[no-untyped-def]
            calls.append({"argv": argv, "kwargs": kwargs})
            return _FakeProc(0, "log line", "err line")

        monkeypatch.setattr(smoke, "run_process_group", _run)
        monkeypatch.setattr(smoke, "container_runtime", lambda: "docker")
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
        rc, log = smoke.docker_build("rebrew/msvc-6.0:6.0", tmp_path, stream=False, pull=True)
        assert rc == 0
        assert log == "log lineerr line"
        assert calls[0]["argv"] == [
            "docker",
            "build",
            "--provenance=false",
            "--sbom=false",
            "--build-arg",
            "SOURCE_DATE_EPOCH=1767225600",
            "--build-arg",
            "TZ=UTC",
            "--build-arg",
            "LC_ALL=C",
            "-t",
            "rebrew/msvc-6.0:6.0",
            str(tmp_path),
        ]
        assert calls[0]["kwargs"]["timeout"] == DOCKER_BUILD_TIMEOUT_S

    def test_streaming_build_passes_no_timeout_kwarg_conflict(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from rebrew.toolchain_cli import smoke

        calls: list[dict[str, Any]] = []

        def _run(argv, **kwargs):  # type: ignore[no-untyped-def]
            calls.append({"argv": argv, "kwargs": kwargs})
            return _FakeProc(1, "", "")

        monkeypatch.setattr(smoke, "run_process_group", _run)
        monkeypatch.setattr(smoke, "container_runtime", lambda: "docker")
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        rc, log = smoke.docker_build("rebrew/base:latest", tmp_path, stream=True, pull=True)
        assert (rc, log) == (1, "")
        assert "capture_output" not in calls[0]["kwargs"]
        # No caller epoch: pin 0 instead of stamping the build wall clock.
        assert "SOURCE_DATE_EPOCH=0" in calls[0]["argv"]
        # Locale/timezone pinned as build args, like the epoch above.
        assert "TZ=UTC" in calls[0]["argv"]
        assert "LC_ALL=C" in calls[0]["argv"]
        assert "--provenance=false" in calls[0]["argv"]
        assert "--sbom=false" in calls[0]["argv"]

    @pytest.mark.parametrize(
        ("runtime", "attestation_flags"),
        [
            ("docker", True),
            ("/usr/local/bin/docker", True),
            ("podman", False),
            ("/usr/bin/podman", False),
            ("nerdctl", False),
        ],
    )
    def test_attestation_flags_reach_only_docker(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        runtime: str,
        attestation_flags: bool,
    ) -> None:
        """`--provenance`/`--sbom` are buildx flags: `podman build` refuses
        `--provenance` and reads `--sbom` as a preset name."""
        from rebrew.toolchain_cli import smoke

        calls: list[list[str]] = []

        def _run(argv: list[str], **_kwargs: Any) -> _FakeProc:
            calls.append(argv)
            return _FakeProc(0)

        monkeypatch.setattr(smoke, "run_process_group", _run)
        rc, _log = smoke.docker_build(
            "rebrew/base:latest", tmp_path, stream=True, pull=True, runtime_fn=lambda: runtime
        )
        assert rc == 0
        assert calls[0][:2] == [runtime, "build"]
        assert ("--provenance=false" in calls[0]) is attestation_flags
        assert ("--sbom=false" in calls[0]) is attestation_flags

    @pytest.mark.parametrize("runtime", ["docker", "podman", "nerdctl"])
    def test_pull_false_reaches_every_runtime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runtime: str
    ) -> None:
        """`pull=False` is the local-chain build: `--pull=false` on every
        runtime (podman's bare `--pull` means ``always``), never a bare
        `--pull`, while explicit `pull=True` keeps the pull-on-missing
        path the digest-pinned distribution base needs."""
        from rebrew.toolchain_cli import smoke

        calls: list[list[str]] = []

        def _run(argv: list[str], **_kwargs: Any) -> _FakeProc:
            calls.append(argv)
            return _FakeProc(0)

        monkeypatch.setattr(smoke, "run_process_group", _run)
        smoke.docker_build(
            "rebrew/base:1.0", tmp_path, stream=True, pull=False, runtime_fn=lambda: runtime
        )
        assert calls[0][:2] == [runtime, "build"]
        assert "--pull=false" in calls[0]
        assert "--pull" not in calls[0]
        smoke.docker_build(
            "rebrew/base:1.0", tmp_path, stream=True, pull=True, runtime_fn=lambda: runtime
        )
        assert "--pull=false" not in calls[1]
        assert "--pull" not in calls[1]

    def test_pull_policy_is_required(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Omitting `pull=` must fail at the call site, not silently fetch.

        `stream` is likewise required; `pull` having a default let a new
        caller inherit pull-on-missing (an unpinned registry fetch of a
        ``rebrew/`` base) without ever stating the policy.
        """
        import inspect

        from rebrew.toolchain_cli import smoke

        param = inspect.signature(smoke.docker_build).parameters["pull"]
        assert param.default is inspect.Parameter.empty
        monkeypatch.setattr(smoke, "run_process_group", lambda argv, **_kw: _FakeProc(0))
        with pytest.raises(TypeError):
            smoke.docker_build("rebrew/base:1.0", tmp_path, stream=True)  # type: ignore[call-arg]


class TestGeneratedBaseDependency:
    @pytest.mark.parametrize("base", ["base", "base-noble", "base-dosemu"])
    def test_arg_base_builds_matching_directory_first(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, base: str
    ) -> None:
        import rebrew.compiler.toolchain as tc
        import rebrew.toolchain_cli as cli

        spec = ToolchainSpec(name="clock", image="rebrew/msvc:clock-win32")
        directory = tmp_path / "msvc/clock-win32"
        directory.mkdir(parents=True)
        (directory / "Dockerfile").write_text(
            "ARG BASE_IMAGE=rebrew/" + base + ":1.0\nFROM ${BASE_IMAGE}\n"
        )
        chain = ["base", "base-noble", "base-dosemu"]
        chain = chain[: chain.index(base) + 1]
        for index, item in enumerate(chain):
            base_dir = tmp_path / item
            base_dir.mkdir()
            parent = "debian:bookworm-slim" if index == 0 else f"rebrew/{chain[index - 1]}:1.0"
            (base_dir / "Dockerfile").write_text(f"FROM {parent}\n")
        calls = []
        monkeypatch.setattr(tc, "get_toolchain", lambda name: spec)
        monkeypatch.setattr(tc, "require_toolchains_repo", lambda: tmp_path)
        monkeypatch.setattr(tc, "swap_toolchain_image", lambda image, build: build())

        def build(tag: str, path: Path, *, stream: bool, pull: bool) -> tuple[int, str]:
            calls.append((tag, path, pull))
            return 0, ""

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.docker_build", build)
        cli.build_cmd("clock", json_output=True)
        # Every build in the local chain — bases and target alike — is
        # pull=False: no same-tag image is ever fetched from a registry.
        assert calls == [(f"rebrew/{item}:1.0", tmp_path / item, False) for item in chain] + [
            (spec.image, directory, False)
        ]


class TestBuildPullPolicy:
    """`rebrew toolchain build` never fetches a `rebrew/` base from a registry.

    `docker build --pull` is boolean ("always pull"); Docker's parser refuses
    `--pull=never`, so the command passes `--pull=false` (podman's bare
    `--pull` means ``always``; the explicit ``=false`` is the only spelling
    all three runtimes read as never-pull) and checks that a `rebrew/`
    base it does not build is present locally.
    """

    @staticmethod
    def _invoke(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runtime: str, *, present: bool
    ) -> tuple[Any, list[list[str]], list[str]]:
        from typer.testing import CliRunner

        import rebrew.compiler.toolchain as tc
        from rebrew.app.main import app as umbrella
        from rebrew.toolchain_cli import smoke

        spec = ToolchainSpec(name="clock", image="rebrew/msvc:clock-win32")
        directory = tmp_path / "msvc/clock-win32"
        directory.mkdir(parents=True)
        (directory / "Dockerfile").write_text("FROM rebrew/base:1.0\n")
        argvs: list[list[str]] = []
        inspected: list[str] = []

        def run(argv: list[str], **_kwargs: object) -> _FakeProc:
            argvs.append(argv)
            return _FakeProc(0, "", "")

        def image_present(tag: str, use_cache: bool = True, *, runtime: str | None = None) -> bool:
            inspected.append(tag)
            return present

        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", runtime)
        monkeypatch.setattr(tc, "get_toolchain", lambda name: spec)
        monkeypatch.setattr(tc, "require_toolchains_repo", lambda: tmp_path)
        monkeypatch.setattr(tc, "swap_toolchain_image", lambda image, build: build())
        monkeypatch.setattr(tc, "image_present", image_present)
        monkeypatch.setattr(smoke, "run_process_group", run)
        result = CliRunner().invoke(umbrella, ["toolchain", "build", "clock", "--json"])
        return result, argvs, inspected

    @pytest.mark.parametrize("runtime", ["docker", "podman"])
    def test_build_passes_pull_false(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runtime: str
    ) -> None:
        result, argvs, inspected = self._invoke(tmp_path, monkeypatch, runtime, present=True)
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {"built": "rebrew/msvc:clock-win32"}
        (argv,) = argvs
        assert argv[:2] == [runtime, "build"]
        # The explicit ``=false`` spelling: bare ``--pull`` is boolean
        # ``always`` on docker and podman alike, and ``--pull=never`` is
        # refused by docker build's parser.
        assert "--pull=false" in argv
        assert "--pull" not in argv
        assert inspected == ["rebrew/base:1.0"]

    def test_missing_unbuilt_base_is_refused_before_building(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result, argvs, inspected = self._invoke(tmp_path, monkeypatch, "docker", present=False)
        assert result.exit_code == 2, result.output
        assert argvs == []
        assert inspected == ["rebrew/base:1.0"]
        assert "rebrew/base:1.0" in result.output
        assert "not present locally" in result.output


@pytest.mark.parametrize(
    "interrupt",
    [subprocess.TimeoutExpired(["docker"], 1), KeyboardInterrupt(), SystemExit(143)],
)
def test_smoke_container_is_killed_by_name_when_interrupted(
    interrupt: BaseException, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Killing the docker CLI leaves the named container running under dockerd."""
    from rebrew.toolchain_cli.smoke import run_smoke_container

    started: list[list[str]] = []
    killed: list[tuple[str, str | None]] = []

    def run(cmd: list[str], **_k: object) -> subprocess.CompletedProcess[str]:
        started.append(cmd)
        raise interrupt

    monkeypatch.setattr(
        "rebrew.compiler.toolchain.kill_container",
        lambda name, **k: killed.append((name, k.get("runtime"))),
    )
    with pytest.raises(type(interrupt)):
        run_smoke_container(
            "img", "rebrew-smoke-x", tmp_path, ["cl"], run_fn=run, runtime_fn=lambda: "podman"
        )
    (cmd,) = started
    assert killed == [(cmd[cmd.index("--name") + 1], "podman")]


class TestSmokeObjectTarget:
    """A smoke object for another machine than the profile declares fails the smoke test."""

    @staticmethod
    def _smoke(monkeypatch: pytest.MonkeyPatch, name: str, obj: bytes, out: str) -> Any:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        def compile_image(image, prefix, workdir, flags, *, kvm=False, runner=""):
            (workdir / out).write_bytes(obj)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr("rebrew.toolchain_cli.smoke.run_smoke_container", compile_image)
        return CliRunner().invoke(umbrella, ["toolchain", "smoke", name, "--json"])

    def test_an_itanium_object_under_an_x86_profile_fails(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """msvc-9.0's golden would not save an image that writes IA-64 objects."""
        from bin_util import make_coff_obj

        ia64 = bytearray(make_coff_obj(b"\xc3", func_symbol="_add"))
        ia64[0:2] = (0x0200).to_bytes(2, "little")
        result = self._smoke(monkeypatch, "msvc-9.0", bytes(ia64), "t.obj")
        assert result.exit_code == 1, result.output
        assert cli_payload(result)["results"]["msvc-9.0"] == (
            "MISMATCH (writes ia64/64, declared x86/32)"
        )

    def test_a_switch_clang_declares_aarch64_elf64(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The Switch clang images write AArch64 ELF64; an x86 object is another machine."""
        from bin_util import make_elf

        result = self._smoke(monkeypatch, "clang-8.0.0", make_elf(b"\xc3"), "t.o")
        assert result.exit_code == 1, result.output
        assert cli_payload(result)["results"]["clang-8.0.0"] == (
            "MISMATCH (writes x86/32, declared aarch64/64)"
        )


class TestRegistryFollowsTheCatalogue:
    """Compare every packaged profile with its vendored manifest entry.

    The comparison covers the image, withdrawal, runtime, invocation and word size.
    """

    def test_every_profile_agrees_with_its_catalogue_row(self) -> None:
        from rebrew.compiler.toolchain import BUILTIN_TOOLCHAINS
        from rebrew.compiler.toolchain_data import toolchains_manifest

        rows = {row["id"]: row for row in toolchains_manifest()["toolchains"]}
        assert set(rows) == set(BUILTIN_TOOLCHAINS)
        disagree = []
        for name, spec in BUILTIN_TOOLCHAINS.items():
            row = rows[name]
            consumer = row["consumer"]
            # The manifest names a native compiler's runtime `exec`.
            runtime = "native" if row["runtime"] == "exec" else row["runtime"]
            shared = {
                "image": (spec.image, row["image"]["tag"]),
                "withdrawn": (spec.withdrawn, row.get("withdrawn", "")),
                "runtime": (spec.runtime, runtime),
                "flags_style": (spec.flags_style, consumer["flags_style"]),
                "arg_style": (spec.effective_arg_style, consumer["arg_style"]),
                "obj_ext": (spec.obj_ext, consumer["obj_ext"]),
                "tool_root": (spec.tool_root, consumer["tool_root"]),
            }
            if spec.image_entrypoint is not None:
                shared["image_entrypoint"] = (spec.image_entrypoint, row["image_entrypoint"])
            if spec.bits is not None and row.get("bits") is not None:
                shared["bits"] = (spec.bits, row["bits"])
            disagree += [
                (name, member, ours, theirs)
                for member, (ours, theirs) in shared.items()
                if ours != theirs
            ]
        assert disagree == []
        # Specs without bits (e.g. msvc-6.0) are covered by the manifest: arch
        # determines word size across rows, so a row's bits drift breaks it.
        arch_bits: dict[str, set[int]] = {}
        for row in rows.values():
            if row.get("bits") is not None:
                arch_bits.setdefault(str(row.get("arch")), set()).add(row["bits"])
        assert arch_bits["x86"] == {32}, arch_bits["x86"]
        assert arch_bits["x86_64"] == {64}, arch_bits["x86_64"]
        assert all(len(values) == 1 for values in arch_bits.values()), arch_bits
