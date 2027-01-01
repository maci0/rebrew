"""Opt-in namespace runner, immutable inputs and failure/cleanup contracts."""

from __future__ import annotations

import contextlib
import functools
import io
import json
import os
import platform
import shutil
import socket
import subprocess
import tarfile
from dataclasses import asdict, replace
from pathlib import Path, PurePosixPath
from typing import Any, Self

import pytest
from session_cache import build_once
from typer.testing import CliRunner

from rebrew.compiler import unshare
from rebrew.compiler.toolchain import (
    TOOLCHAINS,
    ToolchainError,
    run_toolchain,
)
from rebrew.compiler.toolchain_spec import ToolchainSpec
from rebrew.config import ProjectConfig

_IMAGE_ID = "sha256:" + "a" * 64
# Seconds a real namespace run may take: namespace exit can wait for host RCU
# grace periods while the parallel suite runs.
_NATIVE_RUN_TIMEOUT = 20


def _info() -> dict[str, Any]:
    return {
        "Id": _IMAGE_ID,
        "Config": {
            "User": "rebrew",
            "Entrypoint": ["/bin/probe"],
            "Env": ["HOME=/home/rebrew", "WINEPREFIX=/opt/wineprefix", "PATH=/bin"],
        },
    }


def _fake_execution(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[dict[str, Any]]:
    rootfs = tmp_path / "image"
    rootfs.mkdir()
    monkeypatch.setattr(unshare, "prepare_backend", lambda: tmp_path / "helper")
    monkeypatch.setattr(unshare, "_cache_root", lambda: tmp_path / "cache")
    monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, _info()))
    calls: list[dict[str, Any]] = []

    def command(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        profile = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
        calls.append(profile)
        return subprocess.CompletedProcess(args, 0, "compiled", "")

    monkeypatch.setattr(unshare, "_command", command)
    return calls


class TestUnshareRouting:
    def test_default_still_runs_container_cli(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import rebrew.compiler.toolchain as tc

        commands = []
        monkeypatch.setattr(tc, "docker_available", lambda: True)
        monkeypatch.setattr(tc, "container_runtime", lambda: "docker")

        def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            commands.append(args)
            return subprocess.CompletedProcess(args, 0, "ok", "")

        monkeypatch.setattr(tc, "run_process_group", run)
        result = run_toolchain(
            TOOLCHAINS["msvc-6.0-sp5"], ["f.c"], workdir=tmp_path, image_id=_IMAGE_ID
        )
        assert result.backend == "docker"
        assert commands[0][:3] == ["docker", "run", "--rm"]

    def test_experimental_keeps_pinned_identity_and_argv(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        calls = []

        def direct(image: str, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append((image, args, kwargs))
            return subprocess.CompletedProcess(args, 2, "compiler diagnostic", "")

        monkeypatch.setattr(unshare, "run_unshare", direct)
        result = run_toolchain(
            TOOLCHAINS["msvc-6.0-sp5"],
            ["/DVALUE=a b", "f.c"],
            workdir=tmp_path,
            image_id=_IMAGE_ID,
            execution_backend="unshare",
        )
        assert result.returncode == 2 and result.backend == "unshare"
        assert calls[0][0] == _IMAGE_ID
        assert calls[0][1] == ["/DVALUE=a b", "f.c"]
        assert calls[0][2]["entrypoint"] == "/usr/local/bin/cl"

    @pytest.mark.parametrize(("status", "retryable"), [(126, False), (127, False), (137, True)])
    def test_a_compiler_the_namespace_could_not_run_is_a_tooling_failure(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: int, retryable: bool
    ) -> None:
        def direct(image: str, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args, status, "", "exec: cl: not found\n")

        monkeypatch.setattr(unshare, "run_unshare", direct)
        with pytest.raises(ToolchainError, match=f"exit {status}") as caught:
            run_toolchain(
                TOOLCHAINS["msvc-6.0-sp5"],
                ["f.c"],
                workdir=tmp_path,
                image_id=_IMAGE_ID,
                execution_backend="unshare",
            )
        assert (caught.value.kind, caught.value.retryable) == ("invocation", retryable)
        assert "exec: cl: not found" in str(caught.value)

    @pytest.mark.parametrize("image_id", [None, "sha256:short", "mutable:tag"])
    def test_missing_pin_is_not_a_docker_fallback(
        self, tmp_path: Path, image_id: str | None
    ) -> None:
        with pytest.raises(ToolchainError, match="admitted immutable"):
            run_toolchain(
                TOOLCHAINS["msvc-6.0-sp5"],
                [],
                workdir=tmp_path,
                image_id=image_id,
                execution_backend="unshare",
            )

    def test_borland_wine_profile_runs_in_the_namespace(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        images = []

        def direct(image: str, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            images.append(image)
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(unshare, "run_unshare", direct)
        result = run_toolchain(
            TOOLCHAINS["borland-5.0"],
            ["-c", "f.c"],
            workdir=tmp_path,
            image_id=_IMAGE_ID,
            execution_backend="unshare",
        )
        assert result.image_id == _IMAGE_ID
        assert (result.returncode, result.backend, images) == (0, "unshare", [_IMAGE_ID])

    def test_native_posix_profile_runs_in_the_namespace(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        images = []

        def direct(image: str, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            images.append((image, kwargs.get("entrypoint")))
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(unshare, "run_unshare", direct)
        spec = ToolchainSpec(
            name="xtensa-xcc",
            image="reforge/xtensa-xcc:14.04-ri2020.4-aw_axi_cfg0",
            binary="xt-xcc",
            image_entrypoint="xt-xcc",
            runtime="native",
            flags_style="posix",
            bits=32,
        )
        result = run_toolchain(
            spec,
            ["-c", "f.c"],
            workdir=tmp_path,
            image_id=_IMAGE_ID,
            execution_backend="unshare",
        )
        assert (result.returncode, result.backend, images) == (
            0,
            "unshare",
            [(_IMAGE_ID, "xt-xcc")],
        )

    def test_unsupported_profile_rejected(self, tmp_path: Path) -> None:
        unsupported = ToolchainSpec(
            name="msvc-x64",
            image="rebrew/msvc:14.0-win64",
            binary="cl",
            runtime="wine",
            bits=64,
        )
        with pytest.raises(ToolchainError, match="32-bit MSVC"):
            run_toolchain(
                unsupported,
                [],
                workdir=tmp_path,
                image_id=_IMAGE_ID,
                execution_backend="unshare",
            )

    def test_bare_entrypoint_resolved_on_path(self, tmp_path: Path) -> None:
        rootfs = tmp_path / "rootfs"
        bin_dir = rootfs / "opt/RI-2020.4-linux/XtensaTools/bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "xt-ld").write_text("#!/bin/sh\n")
        info = {
            "Config": {
                "Env": [
                    "HOME=/home/rebrew",
                    "PATH=/opt/RI-2020.4-linux/XtensaTools/bin:/usr/bin",
                ],
                "Entrypoint": ["/usr/local/bin/xt-xcc"],
            }
        }
        assert unshare._process_args(info, "xt-ld", ["-v"], rootfs=rootfs) == [
            "/opt/RI-2020.4-linux/XtensaTools/bin/xt-ld",
            "-v",
        ]
        with pytest.raises(unshare.UnshareError, match="absolute entrypoint"):
            unshare._process_args(info, "../bin/xt-ld", [], rootfs=rootfs)
        with pytest.raises(unshare.UnshareError, match="not found on PATH"):
            unshare._process_args(info, "nonexistent-tool", [], rootfs=rootfs)

    def test_native_posix_profile_without_wineprefix(self, tmp_path: Path) -> None:
        rootfs = tmp_path / "rootfs"
        (rootfs / "usr/local/bin").mkdir(parents=True)
        (rootfs / "usr/local/bin/gcc").write_text("#!/bin/sh\n")
        bundle = tmp_path / "bundle"
        bundle.mkdir()
        workdir = tmp_path / "work"
        workdir.mkdir()
        info = {
            "Config": {
                "Env": ["HOME=/home/rebrew", "PATH=/usr/local/bin:/usr/bin"],
                "Entrypoint": ["/usr/local/bin/gcc"],
            }
        }
        profile = unshare._profile(rootfs, info, bundle, ["-c", "f.c"], None, workdir, [], {})
        assert profile["process"]["args"] == ["/usr/local/bin/gcc", "-c", "f.c"]
        mount_dests = {m["destination"] for m in profile["mounts"]}
        assert {"/home/rebrew", "/opt/wineprefix"} <= mount_dests

    def test_namespace_error_is_not_a_docker_fallback(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def fail(*args: Any, **kwargs: Any) -> None:
            raise unshare.UnshareError("user namespaces blocked")

        monkeypatch.setattr(unshare, "run_unshare", fail)
        with pytest.raises(ToolchainError, match="namespaces blocked"):
            run_toolchain(
                TOOLCHAINS["msvc-6.0-sp5"],
                [],
                workdir=tmp_path,
                image_id=_IMAGE_ID,
                execution_backend="unshare",
            )


class TestUnshareProfile:
    def test_private_profile_and_cleanup(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        calls = _fake_execution(monkeypatch, tmp_path)
        result = unshare.run_unshare(
            _IMAGE_ID,
            ["/c", "file name.c"],
            entrypoint=None,
            workdir=tmp_path,
            mounts=[(str(tmp_path), "/sdk/include")],
            env={"SOURCE_DATE_EPOCH": "123"},
            timeout=5,
        )
        assert result.returncode == 0
        profile = calls[0]
        assert profile["process"]["args"] == ["/bin/probe", "/c", "file name.c"]
        assert "SOURCE_DATE_EPOCH=123" in profile["process"]["env"]
        assert "XDG_CACHE_HOME=/tmp" in profile["process"]["env"]
        assert profile["root"]["readonly"]
        assert profile["process"]["noNewPrivileges"]
        assert all(value == [] for value in profile["process"]["capabilities"].values())
        assert next(m for m in profile["mounts"] if m["destination"] == "/sdk/include")[
            "options"
        ] == ["rbind", "ro", "nosuid", "nodev"]
        assert {n["type"] for n in profile["linux"]["namespaces"]} == {
            "user",
            "pid",
            "mount",
            "network",
            "uts",
            "ipc",
            "cgroup",
        }
        state_source = next(
            m["source"] for m in profile["mounts"] if m["destination"] == "/home/rebrew"
        )
        assert not Path(state_source).parents[1].exists()

    def test_setup_failure_is_not_compiler_diagnostic(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _fake_execution(monkeypatch, tmp_path)
        monkeypatch.setattr(
            unshare,
            "_command",
            lambda args, **kw: subprocess.CompletedProcess(
                args, 125, "", "rebrew-unshare: unshare: denied"
            ),
        )
        with pytest.raises(unshare.UnshareError, match="unshare: denied"):
            unshare.run_unshare(
                _IMAGE_ID, [], entrypoint=None, workdir=tmp_path, mounts=[], env={}, timeout=5
            )

    def test_compiler_exit_125_preserved(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _fake_execution(monkeypatch, tmp_path)
        monkeypatch.setattr(
            unshare,
            "_command",
            lambda args, **kw: subprocess.CompletedProcess(args, 125, "compiler failed", ""),
        )
        result = unshare.run_unshare(
            _IMAGE_ID, [], entrypoint=None, workdir=tmp_path, mounts=[], env={}, timeout=5
        )
        # Exit 125 alone is also the helper's setup-failure code; the
        # compiler's own stdout must survive untouched to prove this 125
        # came from the compiler, not from a setup error reclassified.
        assert result.returncode == 125
        assert result.stdout == "compiler failed"
        assert result.stderr == ""

    def test_invalid_pin_precedes_preparation(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def unexpected() -> None:
            pytest.fail("must validate before preparation")

        monkeypatch.setattr(unshare, "prepare_backend", unexpected)
        with pytest.raises(unshare.UnshareError, match="immutable"):
            unshare.run_unshare(
                "tag", [], entrypoint=None, workdir=Path(), mounts=[], env={}, timeout=5
            )

    def test_unsupported_host_has_no_build_side_effect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(unshare.platform, "system", lambda: "Windows")
        with pytest.raises(unshare.UnshareError, match="Linux x86_64"):
            unshare.prepare_backend()

    def test_timeout_becomes_actionable_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def timeout(*args: Any, **kwargs: Any) -> None:
            raise subprocess.TimeoutExpired("runner", 1)

        monkeypatch.setattr(unshare, "run_process_group", timeout)
        with pytest.raises(unshare.UnshareError, match="timed out"):
            unshare._command(["runner"], timeout=1)


class TestUnshareArchive:
    def test_link_parent_does_not_create_directories_outside_rootfs(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        archive = tmp_path / "image.tar"
        with tarfile.open(archive, "w") as out:
            for name, target in (("link", str(outside)), ("link/new/nested", "target")):
                link = tarfile.TarInfo(name)
                link.type = tarfile.SYMTYPE
                link.linkname = target
                out.addfile(link)
        rootfs = tmp_path / "rootfs"
        rootfs.mkdir()
        with pytest.raises(unshare.UnshareError, match="escapes rootfs"):
            unshare._unpack(archive, rootfs)
        assert not (outside / "new").exists()

    @pytest.mark.parametrize("member_name", ["../escape", "/absolute", "dir/../../escape"])
    def test_refuses_traversal(self, tmp_path: Path, member_name: str) -> None:
        archive = tmp_path / "image.tar"
        with tarfile.open(archive, "w") as out:
            member = tarfile.TarInfo(member_name)
            member.size = 1
            out.addfile(member, io.BytesIO(b"x"))
        rootfs = tmp_path / "rootfs"
        rootfs.mkdir()
        with pytest.raises(unshare.UnshareError, match="unsafe"):
            unshare._unpack(archive, rootfs)
        assert not (tmp_path / "escape").exists()

    def test_does_not_extract_through_absolute_symlink(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        archive = tmp_path / "image.tar"
        with tarfile.open(archive, "w") as out:
            link = tarfile.TarInfo("link")
            link.type = tarfile.SYMTYPE
            link.linkname = str(outside)
            out.addfile(link)
            member = tarfile.TarInfo("link/payload")
            member.size = 1
            out.addfile(member, io.BytesIO(b"x"))
        rootfs = tmp_path / "rootfs"
        rootfs.mkdir()
        with pytest.raises(FileExistsError):
            unshare._unpack(archive, rootfs)
        assert not (outside / "payload").exists()

    def test_refuses_file_write_through_preexisting_symlink(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        victim = outside / "victim"
        victim.write_bytes(b"ORIGINAL")
        rootfs = tmp_path / "rootfs"
        rootfs.mkdir()
        (rootfs / "payload").symlink_to(victim)
        archive = tmp_path / "image.tar"
        with tarfile.open(archive, "w") as out:
            member = tarfile.TarInfo("payload")
            member.size = 1
            out.addfile(member, io.BytesIO(b"x"))
        with pytest.raises(unshare.UnshareError, match="unsafe"):
            unshare._unpack(archive, rootfs)
        assert victim.read_bytes() == b"ORIGINAL"

    def test_absolute_links_installed_after_regular_bytes(self, tmp_path: Path) -> None:
        archive = tmp_path / "image.tar"
        with tarfile.open(archive, "w") as out:
            member = tarfile.TarInfo("bin/tool")
            member.size = 1
            member.mode = 0o755
            out.addfile(member, io.BytesIO(b"x"))
            link = tarfile.TarInfo("tool")
            link.type = tarfile.SYMTYPE
            link.linkname = "/bin/tool"
            out.addfile(link)
        rootfs = tmp_path / "rootfs"
        rootfs.mkdir()
        unshare._unpack(archive, rootfs)
        assert (rootfs / "bin/tool").read_bytes() == b"x"
        assert (rootfs / "tool").readlink() == Path("/bin/tool")


class TestHelperCacheProvenance:
    """`_helper` records cc/epoch/json-c flags; a mismatch in any rebuilds.

    The manifest also records the resolved compiler binary's digest: an
    in-place compiler rebuild keeping the same `--version` first line
    changes the helper bytes, so path+version alone would reuse them.
    """

    def _fake_toolchain(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, flags: list[str]
    ) -> list[list[str]]:
        builds: list[list[str]] = []
        # A real file at the fake gcc path: `_helper` hashes the resolved
        # compiler binary into its manifest, so the digest must be readable.
        fake_bin = tmp_path / "fake-bin"
        fake_bin.mkdir(exist_ok=True)
        (fake_bin / "gcc").write_bytes(b"fake-gcc-v1")
        (fake_bin / "cc").write_bytes(b"fake-gcc-v1")
        (fake_bin / "pkg-config").write_bytes(b"fake-pkg-config")

        def command(args: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if args[1:2] == ["--version"]:
                return subprocess.CompletedProcess(args, 0, "cc 1.0\n", "")
            if args[1:] == ["--cflags", "--libs", "json-c"]:
                return subprocess.CompletedProcess(args, 0, flags[0] + "\n", "")
            builds.append(args)
            out = Path(args[args.index("-o") + 1])
            out.write_bytes(b"runner-bytes")
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(shutil, "which", lambda name: str(fake_bin / name))
        monkeypatch.setattr(unshare, "_command", command)
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        monkeypatch.setattr(unshare, "backend_identity", lambda: "test-identity")
        return builds

    def test_manifest_records_pkg_flags_and_stale_flags_rebuild(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import hashlib

        flags = ["-I/usr/include/json-c -ljson-c"]
        builds = self._fake_toolchain(monkeypatch, tmp_path, flags)
        helper = unshare._helper(tmp_path)
        manifest = helper.parent / "sha256"
        digest = hashlib.sha256(b"runner-bytes").hexdigest()
        gcc_path = tmp_path / "fake-bin" / "gcc"
        cc_digest = hashlib.sha256(gcc_path.read_bytes()).hexdigest()
        assert manifest.read_text(encoding="utf-8") == (
            f"{digest}\ncc=cc 1.0\nepoch=0\npkg={flags[0]}\npath={gcc_path}\nccsha256={cc_digest}\n"
        )
        # Same provenance: cache hit, no rebuild.
        assert unshare._helper(tmp_path) == helper
        assert len(builds) == 1
        # Changed json-c flags: stale helper is rebuilt, manifest rewritten.
        flags[0] = "-I/other/json-c -ljson-c"
        assert unshare._helper(tmp_path) == helper
        assert len(builds) == 2
        assert manifest.read_text(encoding="utf-8").endswith(
            f"path={gcc_path}\nccsha256={cc_digest}\n"
        )
        # Compiler binary replaced in place (same path, same --version
        # line): the digest mismatch alone must rebuild.
        gcc_path.write_bytes(b"fake-gcc-v2")
        assert unshare._helper(tmp_path) == helper
        assert len(builds) == 3
        cc_digest = hashlib.sha256(b"fake-gcc-v2").hexdigest()
        assert manifest.read_text(encoding="utf-8").endswith(f"ccsha256={cc_digest}\n")

    def test_shipped_build_warns_but_does_not_fail_on_warnings(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A warning the CI gate never saw (json-c reached by `-I` under
        `-Wpadded`, a newer gcc) must not fail the user's helper build; the
        Makefile C gates keep `-Werror`."""
        builds = self._fake_toolchain(monkeypatch, tmp_path, ["-I/opt/json-c -ljson-c"])
        unshare._helper(tmp_path)
        assert "-Wpadded" in builds[0]
        assert "-std=c11" in builds[0]
        assert not [flag for flag in builds[0] if flag.startswith("-Werror")]

    @pytest.mark.parametrize(
        "legacy_manifest",
        [
            "{digest}\ncc=cc 1.0\nepoch=0\n",
            "{digest}\nlegacy\n",  # pre-provenance form: must not short-circuit
            # Full pre-digest provenance: path+version match, but with no
            # ccsha256 line the hit check must still rebuild once.
            "{digest}\ncc=cc 1.0\nepoch=0\npkg={flags}\npath={gcc_path}\n",
        ],
    )
    def test_legacy_manifest_without_pkg_rebuilds(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, legacy_manifest: str
    ) -> None:
        import hashlib

        flags = ["-I/usr/include/json-c -ljson-c"]
        builds = self._fake_toolchain(monkeypatch, tmp_path, flags)
        helper = unshare._helper(tmp_path)
        manifest = helper.parent / "sha256"
        digest = hashlib.sha256(b"runner-bytes").hexdigest()
        gcc_path = tmp_path / "fake-bin" / "gcc"
        manifest.write_text(
            legacy_manifest.format(digest=digest, flags=flags[0], gcc_path=gcc_path),
            encoding="utf-8",
        )
        assert unshare._helper(tmp_path) == helper
        assert len(builds) == 2
        cc_digest = hashlib.sha256(gcc_path.read_bytes()).hexdigest()
        assert manifest.read_text(encoding="utf-8").endswith(
            f"path={gcc_path}\nccsha256={cc_digest}\n"
        )


class TestUnshareWirePins:
    def test_session_request_max_matches_c_pin(self) -> None:
        source = Path(unshare.__file__).with_name("unshare_runner.c").read_text(encoding="utf-8")
        assert "REQUEST_MAX ==" in source
        assert "128 * 1024" in source
        assert unshare._SESSION_REQUEST_MAX == 128 * 1024

    def test_child_context_size_pin_present(self) -> None:
        source = Path(unshare.__file__).with_name("unshare_runner.c").read_text(encoding="utf-8")
        assert "_Static_assert(sizeof(struct child_context)" in source


class TestUnshareCacheIdentity:
    def test_oci_runtime_separates_container_cache_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.compile import _cache_key_for
        from rebrew.verify.hash import compiler_config_hash

        cfg = ProjectConfig(root=tmp_path)
        args = (
            TOOLCHAINS["msvc-6.0-sp5"],
            "int f(void){return 1;}",
            "f.c",
            [],
            tmp_path,
            None,
            ".c",
        )
        monkeypatch.setenv("REBREW_OCI_RUNTIME", "runc")
        runc_key = _cache_key_for(cfg, *args, image_id=_IMAGE_ID)
        runc_hash = compiler_config_hash(cfg)
        monkeypatch.setenv("REBREW_OCI_RUNTIME", "crun")
        assert runc_key and runc_key != _cache_key_for(cfg, *args, image_id=_IMAGE_ID)
        assert runc_hash != compiler_config_hash(cfg)

    def test_verify_identity_separates_default_and_experiment(self, tmp_path: Path) -> None:
        from rebrew.verify.hash import compiler_config_hash

        cfg = ProjectConfig(root=tmp_path)
        normal = compiler_config_hash(cfg)
        experimental = compiler_config_hash(replace(cfg, execution_backend="unshare"))
        assert normal != experimental
        assert compiler_config_hash(cfg) == normal

    def test_object_identity_separates_default_and_experiment(self, tmp_path: Path) -> None:
        import rebrew.compiler.compile as compiler

        cfg = ProjectConfig(root=tmp_path)
        spec = TOOLCHAINS["msvc-6.0-sp5"]
        args = (spec, "int f(void){return 1;}", "f.c", ["/O2"], tmp_path, None, ".c")
        normal = compiler._cache_key_for(cfg, *args, image_id=_IMAGE_ID)
        experimental = compiler._cache_key_for(
            replace(cfg, execution_backend="unshare"), *args, image_id=_IMAGE_ID
        )
        assert normal and experimental and normal != experimental

    def test_host_plugin_cache_cannot_bypass_image_requirement(self, tmp_path: Path) -> None:
        import sys

        import rebrew.compiler.compile as compiler
        from rebrew.compiler.toolchain import ToolchainSpec

        cfg = ProjectConfig(root=tmp_path)
        spec = ToolchainSpec(name="host-probe", image=None, binary=sys.executable)
        args = (spec, "int f(void){return 1;}", "f.c", [], tmp_path, None, ".c")
        assert compiler._cache_key_for(cfg, *args) is not None
        assert compiler._cache_key_for(replace(cfg, execution_backend="unshare"), *args) is None

    def test_experiment_does_not_enter_multi_source_batch(self, tmp_path: Path) -> None:
        from rebrew.compiler.compile import precompile_batch

        cfg = ProjectConfig(root=tmp_path, execution_backend="unshare")
        assert precompile_batch(cfg, [object(), object()]) == {}


class TestUnshareCli:
    def test_remote_conflict_before_probe(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import rebrew.verify.cli as verify

        cfg = ProjectConfig(root=tmp_path, recompile_url="http://127.0.0.1:1234")
        monkeypatch.setattr(verify, "require_config", lambda **kw: cfg)
        result = CliRunner().invoke(verify.app, ["--experimental-unshare", "--json"])
        assert result.exit_code == 2
        assert "remote recompile" in result.output
        assert not cfg.execution_backend

    def test_preflight_failure_writes_no_metadata(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import rebrew.compiler.toolchain as tc
        import rebrew.verify.cli as verify

        cfg = ProjectConfig(root=tmp_path)
        monkeypatch.setattr(verify, "require_config", lambda **kw: cfg)

        def denied(spec: Any) -> None:
            raise ToolchainError("user namespaces blocked")

        monkeypatch.setattr(tc, "check_experimental_unshare", denied)
        result = CliRunner().invoke(verify.app, ["--experimental-unshare", "--json"])
        assert result.exit_code == 2 and "namespaces blocked" in result.output
        assert not cfg.execution_backend
        assert list(tmp_path.iterdir()) == []


def _has_native_prereqs() -> bool:
    """Whether cc + pkg-config + json-c are present (same predicate as _build_native_rootfs)."""
    cc = shutil.which("cc")
    pkg = shutil.which("pkg-config")
    return bool(cc and pkg and subprocess.run([pkg, "--exists", "json-c"]).returncode == 0)


def _build_helper(directory: Path) -> None:
    """Prepare the unshare helper under *directory* as an XDG cache home."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("XDG_CACHE_HOME", str(directory))
        unshare.prepare_backend()


def _native_cache(tmp_path_factory: pytest.TempPathFactory, cache: Path) -> Path:
    """*cache*, an XDG cache home holding a copy of the session's prepared helper.

    ``prepare_backend`` reuses a helper whose digest, compiler and epoch match,
    so each test runs the reuse path on its own copy.
    """
    if not _has_native_prereqs():
        pytest.skip("requires cc and json-c development files")
    directory, _ = build_once(tmp_path_factory, "unshare-helper", _build_helper)
    shutil.copytree(directory, cache, symlinks=True)
    return cache


def _native_rootfs(tmp_path_factory: pytest.TempPathFactory, tmp_path: Path) -> Path:
    """A private copy of the session's probe image filesystem."""
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.geteuid() == 0:
        pytest.skip("requires unprivileged Linux x86_64")
    directory, _ = build_once(tmp_path_factory, "unshare-probe-rootfs", _build_native_rootfs)
    rootfs = tmp_path / "rootfs"
    shutil.copytree(directory / "rootfs", rootfs, symlinks=True)
    return rootfs


def _build_native_rootfs(directory: Path) -> None:
    if not _has_native_prereqs():
        pytest.skip("requires cc and json-c development files")
    source = directory / "probe.c"
    source.write_text(r"""
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/statvfs.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc > 3 && !strcmp(argv[1], "cmake")) {
        char cwd[4096]; if (!getcwd(cwd,sizeof(cwd)) || strcmp(cwd,argv[2])) return 30;
        FILE *f=fopen(argv[3], "r"); if (!f) return 31; fclose(f);
        f=fopen("output", "w"); if (!f) return 32; fputs("CMAKE",f); fclose(f); return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "overlay-capacity")) {
        struct statvfs fs;
        if (statvfs("/opt/wineprefix", &fs)) return 46;
        printf("%llu\n", (unsigned long long)fs.f_blocks * fs.f_frsize / (1024 * 1024));
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "fail")) return 7;
    if (argc > 1 && !strcmp(argv[1], "exit125")) { fputs("compiler exit 125\n", stderr); return 125; }
    /* Warm sessions: "session" leaves a daemon appending to ./heartbeat, as
     * `wineserver -p` stays; "count" numbers the runs one sandbox has served
     * (its /tmp lives as long as the sandbox); "pair" first waits until two
     * runs have arrived in the cwd; "hang" never ends, nor its detached child. */
    if (argc > 1 && (!strcmp(argv[1], "session") || !strcmp(argv[1], "hang"))) {
        pid_t child=fork(); if (child < 0) return 40;
        if (child && !strcmp(argv[1], "session")) return 0;
        if (!child) setsid();
        for (;;) {
            FILE *f=fopen("heartbeat", "a"); if (!f) return 41;
            fputs("x", f); fclose(f); usleep(20000);
        }
    }
    if (argc > 1 && !strcmp(argv[1], "pair")) {
        char name[]="arrived-XXXXXX"; int fd=mkstemp(name); if (fd<0) return 42; close(fd);
        for (int i=0;; ++i) {
            DIR *d=opendir("."); if (!d) return 43;
            int seen=0; struct dirent *e;
            while ((e=readdir(d))) seen += !strncmp(e->d_name, "arrived-", 8);
            closedir(d);
            if (seen >= 2) break;
            if (i > 1000) return 44;
            usleep(10000);
        }
    }
    if (argc > 1 && (!strcmp(argv[1], "count") || !strcmp(argv[1], "pair"))) {
        int n=0; FILE *f=fopen("/tmp/count", "r");
        if (f) { if (fscanf(f, "%d", &n) != 1) n=0; fclose(f); }
        f=fopen("/tmp/count", "w"); if (!f) return 45; fprintf(f, "%d\n", ++n); fclose(f);
        printf("%d\n", n); fprintf(stderr, "run %d\r\n", n); return 0;
    }
    if (getuid() != 1000 || getgid() != 1000 || prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0) != 1) return 10;
    for (int c=0; c<=CAP_LAST_CAP; ++c) if (prctl(PR_CAPBSET_READ,c,0,0,0) != 0) return 11;
    FILE *mounts=fopen("/proc/self/mountinfo", "r"); if(!mounts)return 33;
    char mountline[8192]; int volatile_root=0;
    while (fgets(mountline,sizeof(mountline),mounts))
        if (strstr(mountline," / / ") && strstr(mountline," - overlay ") && (strstr(mountline,",volatile") || strstr(mountline,",fsync=volatile"))) volatile_root=1;
    fclose(mounts); if(!volatile_root)return 34;
    if (argc > 1 && !strcmp(argv[1], "sleep")) {
        if (!fork()) setsid();
        for (;;) {
            FILE *f=fopen("/work/heartbeat", "a"); if (!f) return 12;
            fputs("x", f); fclose(f); usleep(20000);
        }
    }
    char ns[128]; ssize_t n=readlink("/proc/self/ns/net",ns,sizeof(ns)-1); if(n<0)return 13; ns[n]=0;
    if (!strcmp(ns,getenv("HOST_NET"))) return 14;
    FILE *header=fopen("/sdk/include/value.h", "r"); if(!header)return 15;
    char text[32]; if(!fgets(text,sizeof(text),header)||strcmp(text,"SEVEN\n"))return 16; fclose(header);
    if (fopen("/sdk/include/should-not-write", "w")) return 17;
    if (fopen("/etc/should-not-write", "w")) return 18;
    if (fopen("/opt/wineprefix/written", "r")) return 19;
    FILE *f=fopen("/opt/wineprefix/written", "w"); if(!f)return 20; fclose(f);
    f=fopen("/home/rebrew/written", "w"); if(!f)return 21; fclose(f);
    f=fopen("/work/output", "w"); if(!f)return 22; fputs("MATCH",f); fclose(f);
    puts("OK"); return 0;
}
""")
    rootfs = directory / "rootfs"
    for path in (
        "bin",
        "dev",
        "proc",
        "sys",
        "tmp",
        "work",
        "etc",
        "home/rebrew",
        "opt/wineprefix",
    ):
        (rootfs / path).mkdir(parents=True, exist_ok=True)
    compiled = subprocess.run(
        [str(shutil.which("cc")), "-static", "-O2", str(source), "-o", str(rootfs / "bin/probe")],
        capture_output=True,
        text=True,
    )
    if compiled.returncode and any(
        word in compiled.stderr
        for word in ("cannot find -lc", "cannot find crt", "cannot find -lgcc")
    ):
        pytest.skip("static C runtime not installed")
    assert compiled.returncode == 0, compiled.stderr


class TestUnshareNative:
    def test_overlay_includes_concurrency_and_timeout(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        from concurrent.futures import ThreadPoolExecutor

        rootfs = _native_rootfs(tmp_path_factory, tmp_path)
        cache = _native_cache(tmp_path_factory, tmp_path / "cache")
        monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
        monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, _info()))
        sdk = tmp_path / "sdk"
        sdk.mkdir()
        (sdk / "value.h").write_text("SEVEN\n")
        env = {"HOST_NET": str(Path("/proc/self/ns/net").readlink())}

        def invoke(
            work: Path, args: list[str], timeout: int = _NATIVE_RUN_TIMEOUT
        ) -> subprocess.CompletedProcess[str]:
            work.mkdir(exist_ok=True)
            return unshare.run_unshare(
                _IMAGE_ID,
                args,
                entrypoint=None,
                workdir=work,
                mounts=[(str(sdk), "/sdk/include")],
                env=env,
                timeout=timeout,
            )

        first = tmp_path / "work-one"
        try:
            result = invoke(first, [])
        except unshare.UnshareError as exc:
            if any(
                s in str(exc)
                for s in (
                    "clone user/pid: Operation not permitted",
                    "unshare: Operation not permitted",
                    "rootless overlay mount (requires user-namespace overlayfs): Operation not permitted",
                    "Function not implemented",
                    "Permission denied",
                )
            ):
                pytest.skip(f"host disables rootless namespace/overlay support: {exc}")
            raise
        assert result.stdout == "OK\n" and result.returncode == 0
        assert (first / "output").read_text() == "MATCH"
        assert not (sdk / "should-not-write").exists()
        assert not (rootfs / "home/rebrew/written").exists()
        assert not (rootfs / "sdk").exists()
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(invoke, tmp_path / f"parallel-{i}", []) for i in range(2)]
            assert [job.result().returncode for job in jobs] == [0, 0]
        assert invoke(first, ["fail"]).returncode == 7
        assert invoke(first, ["exit125"]).returncode == 125
        with pytest.raises(unshare.UnshareError, match="timed out"):
            invoke(first, ["sleep"], timeout=1)
        # A setsid child must also stop: PID-namespace teardown, not the
        # caller's process-group kill, owns its lifetime. One 0.1s sleep
        # flakes both ways (too short to prove the 20ms writer dead; the
        # heartbeat may not exist yet), so poll for stability over several
        # intervals; the 1s sleep invoke above already allowed growth.
        heartbeat = first / "heartbeat"
        assert heartbeat.exists()
        import time

        size = heartbeat.stat().st_size
        stable_checks = 0
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            time.sleep(0.2)
            current = heartbeat.stat().st_size
            if current == size:
                stable_checks += 1
                if stable_checks >= 3:
                    break
            else:
                stable_checks = 0
                size = current
        assert stable_checks >= 3, (
            f"heartbeat still growing after timeout kill: {heartbeat.stat().st_size}"
        )
        assert list((cache / "rebrew/tmp").iterdir()) == []


class TestExecutionBackendConfig:
    @pytest.mark.parametrize("backend", ["docker", "podman", "unshare", "edera", "sbx"])
    def test_project_and_target_override(self, tmp_path: Path, backend: str) -> None:
        from rebrew.config import load_config

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n'
            '[compiler]\nexecution_backend = "docker"\n'
            '[targets.game]\nbinary = "game.exe"\n'
            f'[targets.game.compiler]\nexecution_backend = "{backend}"\n'
        )
        cfg = load_config(root=tmp_path)
        assert cfg.execution_backend == backend
        assert cfg.as_dict()["execution_backend"] == backend

    @pytest.mark.parametrize("backend", ["edera", "sbx"])
    def test_worker_startup_refuses_a_vm_shim_runtime_with_a_recompile_url(
        self, monkeypatch: pytest.MonkeyPatch, backend: str
    ) -> None:
        """`rebrew ops serve` names both variables before it serves a request."""
        from rebrew.ops.core import OpsError
        from rebrew.ops.supervise import check_container_runtime_conflict

        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", backend)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:1234")
        with pytest.raises(OpsError, match="REBREW_CONTAINER_RUNTIME.*REBREW_RECOMPILE_URL"):
            check_container_runtime_conflict()
        monkeypatch.delenv("REBREW_RECOMPILE_URL")
        check_container_runtime_conflict()

    @pytest.mark.parametrize("backend", ["edera", "sbx"])
    def test_containerd_environment_refuses_remote(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
    ) -> None:
        from rebrew.config import ConfigError, load_config

        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", backend)
        monkeypatch.setenv("REBREW_RECOMPILE_URL", "http://127.0.0.1:1234")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n[targets.game]\nbinary = "game.exe"\n'
        )
        with pytest.raises(
            ConfigError,
            match=rf"REBREW_CONTAINER_RUNTIME = {backend} conflicts with remote recompile "
            r"\(REBREW_RECOMPILE_URL\)",
        ):
            load_config(root=tmp_path)

    @pytest.mark.parametrize(
        "value", ['"container"', '"experimental-unshare"', '"runc"', "true", "7"]
    )
    def test_invalid_backend_rejected(self, tmp_path: Path, value: str) -> None:
        from rebrew.config import ConfigError, load_config

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n'
            f"[compiler]\nexecution_backend = {value}\n"
            '[targets.game]\nbinary = "game.exe"\n'
        )
        with pytest.raises(ConfigError, match="execution_backend must be"):
            load_config(root=tmp_path)

    def test_configured_unshare_preflights_without_flag(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import rebrew.compiler.toolchain as tc
        import rebrew.verify.cli as verify

        cfg = ProjectConfig(root=tmp_path, execution_backend="unshare")
        monkeypatch.setattr(verify, "require_config", lambda **kw: cfg)

        def denied(spec: Any) -> None:
            raise ToolchainError("namespace preflight denied")

        monkeypatch.setattr(tc, "check_experimental_unshare", denied)
        result = CliRunner().invoke(verify.app, ["--json"])
        assert result.exit_code == 2 and "namespace preflight denied" in result.output
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.parametrize("backend", ["docker", "podman", "edera", "sbx"])
    def test_explicit_backend_controls_image_run_and_kill(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, backend: str
    ) -> None:
        import rebrew.compiler.toolchain as tc

        commands: list[list[str]] = []
        monkeypatch.setenv(
            "REBREW_CONTAINER_RUNTIME", "podman" if backend == "docker" else "docker"
        )
        monkeypatch.setattr(tc, "docker_available", lambda runtime=None: True)
        monkeypatch.setattr(tc, "image_present", lambda *a, **kw: True)
        monkeypatch.setattr(tc, "cached_image_digest", lambda *a, **kw: "sha256:" + "b" * 64)

        def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            commands.append(args)
            if "run" in args:
                if "--cidfile" in args:
                    Path(args[args.index("--cidfile") + 1]).write_text("c" * 64, encoding="utf-8")
                raise subprocess.TimeoutExpired(args, 1)
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(tc, "run_process_group", run)
        with pytest.raises(ToolchainError, match="invocation failed"):
            tc.run_toolchain(
                TOOLCHAINS["msvc-6.0-sp5"], [], workdir=tmp_path, execution_backend=backend
            )
        frontend = "nerdctl" if backend in {"edera", "sbx"} else backend
        assert commands[0][:2] == [frontend, "run"]
        name = commands[0][commands[0].index("--name") + 1]
        action = ["rm", "-f"] if frontend == "nerdctl" else ["kill"]
        identity = "c" * 64 if frontend == "nerdctl" else name
        assert commands[1:] == [[frontend, *action, identity]]

    def test_daemon_image_memos_are_separate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.toolchain as tc

        monkeypatch.setattr(tc, "_toolchain_digest_cache", {})

        def inspect(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args, 0, "sha256:" + ("a" if args[0] == "docker" else "b") * 64, ""
            )

        monkeypatch.setattr(tc, "run_process_group", inspect)
        assert tc.cached_image_digest("same:tag", runtime="docker") == "sha256:" + "a" * 64
        assert tc.cached_image_digest("same:tag", runtime="podman") == "sha256:" + "b" * 64
        tc.invalidate_toolchain_digest("same:tag")
        assert not tc._toolchain_digest_cache

    def test_runtime_like_image_name_cannot_collide(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.toolchain as tc

        monkeypatch.setenv("REBREW_CONTAINER_RUNTIME", "docker")
        monkeypatch.setattr(tc, "_toolchain_digest_cache", {})
        monkeypatch.setattr(tc, "_image_presence", {})
        monkeypatch.setattr(tc, "docker_available", lambda runtime=None: True)

        def inspect(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            named = args[-1] == "docker:tag"
            digest = "sha256:" + ("a" if named else "b") * 64
            return subprocess.CompletedProcess(
                args, 0 if "--format" in args or named else 1, digest, ""
            )

        monkeypatch.setattr(tc, "run_process_group", inspect)
        assert tc.cached_image_digest("docker:tag") == "sha256:" + "a" * 64
        assert tc.cached_image_digest("tag", runtime="docker") == "sha256:" + "b" * 64
        assert tc.image_present("docker:tag")
        assert not tc.image_present("tag", runtime="docker")
        tc.invalidate_toolchain_digest("tag")
        assert tc.cached_image_digest("docker:tag") == "sha256:" + "a" * 64


class TestUnshareCleanup:
    def test_interruption_removes_private_bundle(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _fake_execution(monkeypatch, tmp_path)
        bundle = tmp_path / "rebrew_unshare_interrupted"
        bundle.mkdir()
        monkeypatch.setattr(unshare, "writable_temp_dir", lambda *_: bundle)

        def interrupt(*a: Any, **kw: Any) -> None:
            restricted = bundle / "upper" / "work"
            restricted.mkdir()
            restricted.chmod(0)
            raise KeyboardInterrupt

        monkeypatch.setattr(unshare, "_command", interrupt)
        with pytest.raises(KeyboardInterrupt):
            unshare.run_unshare(
                _IMAGE_ID, [], entrypoint=None, workdir=tmp_path, mounts=[], env={}, timeout=1
            )
        assert not bundle.exists()

    def test_abandoned_mode_zero_overlay_is_swept(self, tmp_path: Path) -> None:
        from rebrew.compiler.temp_dirs import sweep_stale_temp_dirs

        bundle = tmp_path / "rebrew_unshare_abandoned"
        restricted = bundle / "overlay-work" / "work"
        restricted.mkdir(parents=True)
        restricted.chmod(0)
        outside = tmp_path / "unrelated"
        outside.mkdir()
        outside.chmod(0o500)
        (bundle / "external-link").symlink_to(outside, target_is_directory=True)
        import os as _os
        from pathlib import Path as _P

        _stale = bundle.stat().st_mtime - 7200
        for _p in (_P(str(bundle)), _P(str(bundle / "overlay-work")), _P(str(restricted))):
            with contextlib.suppress(OSError):
                _os.utime(_p, (_stale, _stale))
        assert sweep_stale_temp_dirs(tmp_path, age_s=1) == [bundle]
        assert outside.stat().st_mode & 0o777 == 0o500
        outside.chmod(0o700)


class TestUnshareParentDeath:
    @pytest.mark.parametrize("victim", ["launcher", "caller", "interrupt"])
    def test_sigkill_stops_detached_descendants(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
        victim: str,
    ) -> None:
        import signal
        import sys
        import time

        rootfs = _native_rootfs(tmp_path_factory, tmp_path)
        monkeypatch.setenv(
            "XDG_CACHE_HOME", str(_native_cache(tmp_path_factory, tmp_path / "cache"))
        )
        helper = unshare.prepare_backend()
        bundle = tmp_path / "bundle"
        work = tmp_path / "work"
        work.mkdir()
        for name in ("rootfs", "upper", "overlay-work"):
            (bundle / name).mkdir(parents=True)
        profile = unshare._profile(rootfs, _info(), bundle, ["sleep"], None, work, [], {})
        config = bundle / "config.json"
        config.write_text(json.dumps(profile))
        # A real caller lets the kernel deliver PDEATHSIG after caller SIGKILL.
        script = (
            "import subprocess,sys; "
            "p=subprocess.Popen(sys.argv[1:]); "
            "print(p.pid,flush=True); p.wait()"
        )
        with (tmp_path / "diagnostic").open("w+") as diagnostic:
            caller = subprocess.Popen(
                [sys.executable, "-c", script, str(helper), str(config)],
                stdout=subprocess.PIPE,
                stderr=diagnostic,
                text=True,
            )
            assert caller.stdout is not None
            launcher = int(caller.stdout.readline())
            heartbeat = work / "heartbeat"
            try:
                deadline = time.monotonic() + _NATIVE_RUN_TIMEOUT
                while (
                    not heartbeat.exists() and caller.poll() is None and time.monotonic() < deadline
                ):
                    time.sleep(0.02)
                if not heartbeat.exists():
                    diagnostic.seek(0)
                    detail = diagnostic.read()
                    if any(
                        text in detail
                        for text in (
                            "Operation not permitted",
                            "Function not implemented",
                            "Permission denied",
                        )
                    ):
                        pytest.skip(f"host disables namespace/overlay support: {detail}")
                    pytest.fail(f"native fixture did not start: {detail}")
                os.kill(
                    caller.pid if victim == "caller" else launcher,
                    signal.SIGINT if victim == "interrupt" else signal.SIGKILL,
                )
                caller.wait(timeout=_NATIVE_RUN_TIMEOUT)
                # Detached descendants would keep appending after either
                # parent died. Fixed sleeps flake on a loaded runner, so poll
                # until the size holds across three 0.2s intervals (a live
                # writer appends every 20ms), with a bounded deadline.
                size = heartbeat.stat().st_size
                stable_checks = 0
                deadline = time.monotonic() + _NATIVE_RUN_TIMEOUT
                while time.monotonic() < deadline:
                    time.sleep(0.2)
                    current = heartbeat.stat().st_size
                    if current == size:
                        stable_checks += 1
                        if stable_checks >= 3:
                            break
                    else:
                        stable_checks = 0
                        size = current
                assert stable_checks >= 3, (
                    f"detached descendant still appending after parent death: {heartbeat.stat().st_size}"
                )
            finally:
                if caller.poll() is None:
                    caller.kill()
                    caller.wait(timeout=_NATIVE_RUN_TIMEOUT)
                caller.stdout.close()
                for parent, directories, _ in os.walk(bundle, followlinks=False):
                    for name in directories:
                        directory = Path(parent) / name
                        if not directory.is_symlink():
                            directory.chmod(directory.stat().st_mode | 0o700)
                shutil.rmtree(bundle)


class TestUnshareImagePreparation:
    @pytest.mark.parametrize(
        "payload",
        [[], {}, [None], [{"Id": _IMAGE_ID, "Config": None}], [{"Id": _IMAGE_ID, "Config": []}]],
    )
    def test_malformed_inspect_metadata_is_an_unshare_error(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, payload: Any
    ) -> None:
        commands: list[list[str]] = []

        def command(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            commands.append(args)
            return subprocess.CompletedProcess(args, 0, json.dumps(payload), "")

        monkeypatch.setattr(unshare, "_command", command)
        with pytest.raises(unshare.UnshareError):
            unshare._image(tmp_path, _IMAGE_ID)
        assert len(commands) == 1
        assert commands[0][1:3] == ["image", "inspect"]
        assert not (tmp_path / "images-v2").exists()

    @pytest.mark.parametrize(
        "payload", [[], {"Id": _IMAGE_ID, "Config": None}, {"Id": _IMAGE_ID, "Config": []}]
    )
    def test_malformed_cached_metadata_is_an_unshare_error(
        self, tmp_path: Path, payload: Any
    ) -> None:
        directory = tmp_path / "images-v2" / _IMAGE_ID.removeprefix("sha256:")
        (directory / "rootfs").mkdir(parents=True)
        manifest = directory / "image.json"
        manifest.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(unshare.UnshareError):
            unshare._image(tmp_path, _IMAGE_ID)
        assert json.loads(manifest.read_text(encoding="utf-8")) == payload

    @pytest.mark.parametrize("fail_export", [False, True])
    def test_stopped_export_container_and_staging_are_removed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fail_export: bool
    ) -> None:
        commands: list[list[str]] = []

        def command(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            commands.append(args)
            if args[1:3] == ["image", "inspect"]:
                return subprocess.CompletedProcess(args, 0, json.dumps([_info()]), "")
            if args[1] == "export":
                if fail_export:
                    return subprocess.CompletedProcess(args, 1, "", "export failed")
                with tarfile.open(args[args.index("--output") + 1], "w") as archive:
                    entry = tarfile.TarInfo("probe")
                    entry.size = 1
                    archive.addfile(entry, io.BytesIO(b"x"))
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(unshare, "_command", command)
        monkeypatch.setattr(unshare, "_helper", lambda *_: tmp_path / "helper")
        monkeypatch.setattr(unshare, "_initialize_wineprefix", lambda *_: None)
        if fail_export:
            with pytest.raises(unshare.UnshareError, match="export failed"):
                unshare._image(tmp_path, _IMAGE_ID)
        else:
            filesystem, info = unshare._image(tmp_path, _IMAGE_ID)
            assert (filesystem / "probe").read_bytes() == b"x" and info == _info()
            before = len(commands)
            assert unshare._image(tmp_path, _IMAGE_ID) == (filesystem, info)
            assert len(commands) == before
        assert commands[-1][1:3] == ["rm", "--force"]
        assert not list((tmp_path / "images-v2").glob("prepare-*"))
        # The export container is created, never started, but it must carry
        # the same hardening as every `run` site: a created container stays
        # startable, and a hand-listed subset drifts from docker_hardening_args.
        create = next(c for c in commands if c[1] == "create")
        for flag in (
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=256",
            "--memory=2g",
            "--cpus=2",
            "--pull=never",
        ):
            assert flag in create, flag


class TestUnshareCMakePaths:
    def test_same_path_project_and_nested_cwd(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        calls = _fake_execution(monkeypatch, tmp_path)
        build = tmp_path / "build space"
        build.mkdir()
        unshare.run_unshare(
            _IMAGE_ID,
            [],
            entrypoint=None,
            workdir=tmp_path,
            mounts=[],
            env={},
            timeout=5,
            project_cwd=build,
        )
        profile = calls[0]
        assert profile["process"]["cwd"] == str(build)
        mount = profile["mounts"][5]
        assert mount["destination"] == mount["source"] == str(tmp_path)
        assert mount["options"] == ["rbind", "rw", "nosuid", "nodev"]

    def test_cwd_outside_project_rejected(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _fake_execution(monkeypatch, tmp_path)
        with pytest.raises(unshare.UnshareError, match="inside the mounted project"):
            unshare.run_unshare(
                _IMAGE_ID,
                [],
                entrypoint=None,
                workdir=tmp_path,
                mounts=[],
                env={},
                timeout=5,
                project_cwd=tmp_path.parent,
            )

    @pytest.mark.parametrize(
        "destination", ["/", "/proc/x", "/dev/x", "/opt/wineprefix/x", "/home/rebrew", "/home"]
    )
    def test_native_rejects_runtime_overlap(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
        destination: str,
    ) -> None:
        monkeypatch.setenv(
            "XDG_CACHE_HOME", str(_native_cache(tmp_path_factory, tmp_path / "cache"))
        )
        helper = unshare.prepare_backend()
        profile = unshare._profile(tmp_path, _info(), tmp_path, [], None, tmp_path, [], {})
        profile["mounts"][5]["destination"] = destination
        profile["mounts"][5]["source"] = destination
        path = tmp_path / "invalid.json"
        path.write_text(json.dumps(profile))
        result = subprocess.run([str(helper), str(path)], capture_output=True, text=True)
        assert result.returncode == 125
        assert "project mount overlaps runtime mount" in result.stderr

    def test_native_same_path_project_under_tmp(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        rootfs = _native_rootfs(tmp_path_factory, tmp_path)
        monkeypatch.setenv(
            "XDG_CACHE_HOME", str(_native_cache(tmp_path_factory, tmp_path / "cache"))
        )
        monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, _info()))
        project = tmp_path / "project space"
        build = project / "nested" / "build"
        build.mkdir(parents=True)
        source = project / "input.c"
        source.write_text("input")
        try:
            result = unshare.run_unshare(
                _IMAGE_ID,
                ["cmake", str(build), str(source)],
                entrypoint=None,
                workdir=project,
                mounts=[],
                env={},
                timeout=_NATIVE_RUN_TIMEOUT,
                project_cwd=build,
            )
        except unshare.UnshareError as exc:
            if any(
                text in str(exc)
                for text in (
                    "Operation not permitted",
                    "Function not implemented",
                    "Permission denied",
                )
            ):
                pytest.skip(f"host disables rootless namespace/overlay support: {exc}")
            raise
        assert result.returncode == 0, result.stderr
        assert (build / "output").read_text() == "CMAKE"

    def test_native_staged_project(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        """A private directory appears at a guest path the host does not have."""
        rootfs = _native_rootfs(tmp_path_factory, tmp_path)
        monkeypatch.setenv(
            "XDG_CACHE_HOME", str(_native_cache(tmp_path_factory, tmp_path / "cache"))
        )
        monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, _info()))
        staged = tmp_path / "staged"
        staged.mkdir(mode=0o700)
        (staged / "build").mkdir()
        (staged / "input.c").write_text("input")
        guest = PurePosixPath("/rebrew-client/project")
        try:
            result = unshare.run_unshare(
                _IMAGE_ID,
                ["cmake", f"{guest}/build", f"{guest}/input.c"],
                entrypoint=None,
                workdir=staged,
                mounts=[],
                env={},
                timeout=_NATIVE_RUN_TIMEOUT,
                project_cwd=Path(guest / "build"),
                guest_root=guest,
            )
        except unshare.UnshareError as exc:
            if any(
                text in str(exc)
                for text in (
                    "Operation not permitted",
                    "Function not implemented",
                    "Permission denied",
                )
            ):
                pytest.skip(f"host disables rootless namespace/overlay support: {exc}")
            raise
        assert result.returncode == 0, result.stderr
        assert (staged / "build/output").read_text() == "CMAKE"
        assert not os.path.lexists("/rebrew-client")

    @pytest.mark.parametrize(
        ("flags", "destination", "mode", "link", "message"),
        [
            ([], "/client/p", 0o700, False, "project mount must retain its host path"),
            (["--staged-project"], "/client/p", 0o755, False, "requires a private directory"),
            (["--staged-project"], "/client/p", 0o700, True, "requires a private directory"),
            (["--staged-project"], "/work", 0o700, False, "staged project destination"),
            (["--staged-project"], "/tmp", 0o700, False, "overlaps runtime mount"),
            (["--staged-project"], "/dev/p", 0o700, False, "overlaps runtime mount"),
            (["--staged-project"], "/client/../p", 0o700, False, "parent traversal"),
        ],
    )
    def test_native_staged_project_admission(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
        flags: list[str],
        destination: str,
        mode: int,
        link: bool,
        message: str,
    ) -> None:
        monkeypatch.setenv(
            "XDG_CACHE_HOME", str(_native_cache(tmp_path_factory, tmp_path / "cache"))
        )
        helper = unshare.prepare_backend()
        source = tmp_path / "staged"
        source.mkdir()
        source.chmod(mode)
        if link:
            (tmp_path / "link").symlink_to(source)
            source = tmp_path / "link"
        profile = unshare._profile(tmp_path, _info(), tmp_path, [], None, tmp_path, [], {})
        profile["mounts"][5]["destination"] = destination
        profile["mounts"][5]["source"] = str(source)
        path = tmp_path / "profile.json"
        path.write_text(json.dumps(profile))
        result = subprocess.run([str(helper), *flags, str(path)], capture_output=True, text=True)
        assert result.returncode == 125
        assert message in result.stderr

    def test_native_staged_project_is_never_served(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        monkeypatch.setenv(
            "XDG_CACHE_HOME", str(_native_cache(tmp_path_factory, tmp_path / "cache"))
        )
        helper = unshare.prepare_backend()
        ours, theirs = socket.socketpair()
        with ours, theirs:
            fd = theirs.fileno()
            result = subprocess.run(
                [str(helper), "--serve", str(fd), "--staged-project", "profile.json"],
                capture_output=True,
                text=True,
                pass_fds=(fd,),
            )
        assert result.returncode == 125
        assert result.stderr.startswith("usage:")

    def test_staged_project_uses_guest_paths_and_a_fresh_sandbox(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        calls = _fake_execution(monkeypatch, tmp_path)
        monkeypatch.setattr(
            unshare, "_try_run_in_warm_pool", lambda *_a, **_k: pytest.fail("used a warm sandbox")
        )
        run = functools.partial(
            unshare.run_unshare,
            _IMAGE_ID,
            [],
            entrypoint=None,
            workdir=tmp_path,
            mounts=[],
            env={},
            timeout=5,
            guest_root=PurePosixPath("/client/p"),
        )
        token = unshare._WARM_SESSION_POOL.set(object())  # ty: ignore[invalid-argument-type]
        try:
            run(project_cwd=Path("/client/p/build"))
        finally:
            unshare._WARM_SESSION_POOL.reset(token)
        assert calls[0]["process"]["cwd"] == "/client/p/build"
        assert calls[0]["mounts"][5]["destination"] == "/client/p"
        assert calls[0]["mounts"][5]["source"] == str(tmp_path)
        for cwd in (None, Path("/client/other")):
            with pytest.raises(unshare.UnshareError, match="inside its guest root"):
                run(project_cwd=cwd)
        with pytest.raises(unshare.UnshareError, match="warm session"):
            run(project_cwd=Path("/client/p"), session=["/bin/true"])


_SESSION = ["/bin/probe", "session"]

#: The build command the warm-session tests run under ``rebrew build
#: warm-sessions``: probe runs through ``run_unshare``, as ``rebrew build
#: driver`` makes them, with the results written to a JSON file.
_SESSION_CLIENT = """
import json
import os
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rebrew.compiler import unshare

project, sdk, out = (Path(arg) for arg in sys.argv[1:4])
image = "sha256:" + "a" * 64


def settles(heartbeat):
    # Appended every 20 ms while its writer lives.
    size = heartbeat.stat().st_size
    for _ in range(100):
        time.sleep(0.2)
        if heartbeat.stat().st_size == size:
            return True
        size = heartbeat.stat().st_size
    return False


def run(args, mounts=(), timeout=20):
    try:
        result = unshare.run_unshare(
            image, args, entrypoint=None, workdir=project, mounts=list(mounts), env={},
            timeout=timeout, project_cwd=project / "build", session=["/bin/probe", "session"],
        )
    except unshare.UnshareError as exc:
        return ["error", str(exc)]
    return [result.returncode, result.stdout, result.stderr]


def raw(message, fds):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
        with unshare._short_path(os.environ[unshare.SESSIONS_ENV]) as path:
            connection.connect(path)
        socket.send_fds(connection, [message], fds)
        return json.loads(connection.recv(65536))


runs = {"first": run(["count"])}
if runs["first"][0] == "error":
    out.write_text(json.dumps(runs))
    sys.exit(0)
if sys.argv[4] == "hold":
    # A run still in flight when the server dies: its sandbox must end too.
    threading.Thread(target=run, args=(["hang"], (), 600), daemon=True).start()
    while not (project / "build" / "heartbeat").exists():
        time.sleep(0.02)
    out.write_text(json.dumps(runs))
    time.sleep(600)
runs["reused"] = run(["count"])
runs["other_mounts"] = run(["count"], [(str(sdk), "/sdk/include")])
runs["failed"] = run(["fail"])
runs["after_failure"] = run(["count"])
with ThreadPoolExecutor(2) as pool:
    runs["parallel"] = sorted(r[1] for r in pool.map(run, [["pair"], ["pair"]]))
runs["timeout"] = run(["hang"], timeout=1)
runs["hang_stopped"] = settles(project / "build" / "heartbeat")
runs["after_timeout"] = run(["count"])[0]
with open(project / "rebrew-project.toml", "rb") as handle:
    runs["no_descriptors"] = raw(b"{}", [])
    runs["not_json"] = raw(b"not json", [handle.fileno(), handle.fileno()])
out.write_text(json.dumps(runs))
"""


class TestSessionPoolReleaseRace:
    def test_release_and_close_do_not_stop_twice_or_resurrect(self, tmp_path: Path) -> None:
        import threading

        pool = unshare._SessionPool(1)
        worker = unshare._SessionWorker.__new__(unshare._SessionWorker)
        worker._in_use = contextlib.ExitStack()
        worker._stopped = False
        lock = threading.Lock()
        calls = [0]

        def stop() -> None:
            with lock:
                calls[0] += 1
                if worker._stopped:
                    raise RuntimeError("double stop")
                worker._stopped = True

        worker.stop = stop  # type: ignore[method-assign]
        worker.interrupt = lambda: None  # type: ignore[method-assign]
        worker.key = object()  # type: ignore[assignment]
        with pool._changed:
            pool._busy.add(worker)
        barrier = threading.Barrier(2, timeout=30)

        def release() -> None:
            barrier.wait()
            pool.release(worker, reusable=True)

        def close() -> None:
            barrier.wait()
            pool.close()

        threads = [threading.Thread(target=release), threading.Thread(target=close)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert not any(thread.is_alive() for thread in threads)
        assert calls[0] == 1
        with pool._changed:
            assert worker not in pool._idle

    def test_concurrent_stop_closes_channel_and_waits_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        worker = unshare._SessionWorker.__new__(unshare._SessionWorker)
        worker._in_use = contextlib.ExitStack()
        worker._stopped = False
        worker._stop_lock = threading.Lock()
        lock = threading.Lock()
        counts = {"close": 0, "wait": 0}

        class _Channel:
            def shutdown(self, *args: Any) -> None:
                return

            def close(self) -> None:
                with lock:
                    counts["close"] += 1

        class _Process:
            def wait(self, timeout: float | None = None) -> int:
                with lock:
                    counts["wait"] += 1
                return 0

            def kill(self) -> None:
                return

        worker._channel = _Channel()  # type: ignore[assignment]
        worker._process = _Process()  # type: ignore[assignment]
        worker._bundle = Path("unused")
        monkeypatch.setattr(unshare, "_remove_bundle", lambda _p: None)
        barrier = threading.Barrier(8, timeout=30)

        def _stop() -> None:
            barrier.wait()
            worker.stop()

        threads = [threading.Thread(target=_stop) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert not any(thread.is_alive() for thread in threads)
        assert counts == {"close": 1, "wait": 1}

    def test_stop_removes_bundle_when_process_never_exits(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import threading

        worker = unshare._SessionWorker.__new__(unshare._SessionWorker)
        worker._in_use = contextlib.ExitStack()
        worker._stopped = False
        worker._stop_lock = threading.Lock()
        waits = [0]
        removed: list[Path] = []

        class _Channel:
            def shutdown(self, *args: Any) -> None:
                return

            def close(self) -> None:
                return

        class _Process:
            def wait(self, timeout: float | None = None) -> int:
                waits[0] += 1
                raise subprocess.TimeoutExpired("helper", timeout or 0)

            def kill(self) -> None:
                return

        worker._channel = _Channel()  # type: ignore[assignment]
        worker._process = _Process()  # type: ignore[assignment]
        worker._bundle = tmp_path / "bundle"
        monkeypatch.setattr(unshare, "_remove_bundle", removed.append)
        # An unkillable helper must not escape stop(): pool close/eviction
        # loop over workers, and one survivor would strand the rest.
        worker.stop()
        assert waits[0] == 2
        assert removed == [worker._bundle]

    def test_acquire_interrupt_during_eviction_still_stops_evicted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import time

        pool = unshare._SessionPool(1)
        stopped: list[str] = []
        evicted = unshare._SessionWorker.__new__(unshare._SessionWorker)
        evicted.key = object()  # type: ignore[assignment]

        def _stop() -> None:
            stopped.append("stop")
            raise KeyboardInterrupt

        evicted.stop = _stop  # type: ignore[method-assign]
        with pool._changed:
            pool._idle.append(evicted)
        monkeypatch.setattr(
            unshare, "_SessionWorker", lambda _key: (_ for _ in ()).throw(KeyboardInterrupt)
        )
        with pytest.raises(KeyboardInterrupt):
            pool.acquire(object(), time.monotonic() + 5)  # type: ignore[arg-type]
        # The interrupted first stop is retried by the BaseException path.
        assert stopped == ["stop", "stop"]
        with pool._changed:
            assert evicted not in pool._idle
            assert evicted not in pool._busy

    def test_interrupt_while_stopping_a_refused_worker_propagates(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """close() lands while a worker is built; a Ctrl-C during the refused
        worker's stop is not replaced by the shutdown error."""
        import time

        pool = unshare._SessionPool(1)
        stops: list[str] = []
        worker = unshare._SessionWorker.__new__(unshare._SessionWorker)
        worker.key = object()  # type: ignore[assignment]

        def _stop() -> None:
            stops.append("stop")
            raise KeyboardInterrupt

        worker.stop = _stop  # type: ignore[method-assign]

        def _construct(_key: object) -> unshare._SessionWorker:
            with pool._changed:
                pool._closed = True
            return worker

        monkeypatch.setattr(unshare, "_SessionWorker", _construct)
        with pytest.raises(KeyboardInterrupt):
            pool.acquire(object(), time.monotonic() + 5)  # type: ignore[arg-type]
        assert stops == ["stop"]
        with pool._changed:
            assert worker not in pool._busy
            assert pool._starting == 0

    def test_close_during_start_stops_the_started_worker(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading
        import time

        pool = unshare._SessionPool(1)
        stopped: list[str] = []
        started = threading.Event()
        finish = threading.Event()
        worker = unshare._SessionWorker.__new__(unshare._SessionWorker)
        worker._in_use = contextlib.ExitStack()
        worker.key = object()  # type: ignore[assignment]
        worker.stop = lambda: stopped.append("stop")  # type: ignore[method-assign]

        def _construct(_key: object) -> unshare._SessionWorker:
            started.set()
            assert finish.wait(timeout=5)
            return worker

        monkeypatch.setattr(unshare, "_SessionWorker", _construct)
        outcome: dict[str, Any] = {}

        def _acquire() -> None:
            try:
                pool.acquire(object(), time.monotonic() + 30)  # type: ignore[arg-type]
            except BaseException as exc:
                outcome["error"] = exc

        thread = threading.Thread(target=_acquire)
        thread.start()
        assert started.wait(timeout=5)
        # close() runs while the worker is still being constructed: it must
        # not return leaving that worker registered busy but never stopped
        # (its helper process and bundle would outlive the pool).
        close_done = threading.Event()

        def _close() -> None:
            pool.close()
            close_done.set()

        closer = threading.Thread(target=_close)
        closer.start()
        # close() waits out the in-flight start, so it cannot finish first.
        assert not close_done.wait(timeout=0.2)
        finish.set()
        thread.join(timeout=5)
        closer.join(timeout=5)
        assert not thread.is_alive()
        assert not closer.is_alive()
        assert isinstance(outcome.get("error"), unshare.UnshareError)
        assert stopped == ["stop"]
        with pool._changed:
            assert worker not in pool._busy
            assert worker not in pool._idle


class TestDecodeRequestTimeout:
    """A warm-session peer must not pin a worker with an unbounded timeout."""

    @staticmethod
    def _message(timeout: int) -> bytes:
        import msgspec

        return msgspec.json.encode(
            {
                "key": {
                    "image_id": "sha256:" + "a" * 64,
                    "session": ["x"],
                    "workdir": "/tmp",
                    "mounts": [],
                    "env": [],
                },
                "entrypoint": None,
                "args": [],
                "cwd": "/tmp",
                "timeout": timeout,
            }
        )

    def test_accepts_the_compile_timeout_bound(self) -> None:
        assert unshare._decode_request(self._message(86_400)).timeout == 86_400

    @pytest.mark.parametrize("timeout", [0, -1, 86_401, 10**9])
    def test_refuses_timeout_past_the_compile_bound(self, timeout: int) -> None:
        with pytest.raises(unshare.UnshareError, match="malformed warm session request"):
            unshare._decode_request(self._message(timeout))


class TestWarmSessions:
    @staticmethod
    def _project(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tmp_path_factory: pytest.TempPathFactory
    ) -> Path:
        """An unshare project whose image, the probe filesystem, is already exported."""
        rootfs = _native_rootfs(tmp_path_factory, tmp_path)
        cache = _native_cache(tmp_path_factory, tmp_path / "cache")
        monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
        image = cache / "rebrew/experimental-unshare/images-v2" / _IMAGE_ID.removeprefix("sha256:")
        image.mkdir(parents=True)
        rootfs.rename(image / "rootfs")
        (image / "image.json").write_text(json.dumps(_info()))
        project = tmp_path / "project"
        (project / "build").mkdir(parents=True)
        (project / "rebrew-project.toml").write_text('[compiler]\nexecution_backend = "unshare"\n')
        (tmp_path / "client.py").write_text(_SESSION_CLIENT)
        return project

    @staticmethod
    def _argv(tmp_path: Path, project: Path, mode: str) -> list[str]:
        import sys

        return [
            sys.executable,
            "-m",
            "rebrew.app.main",
            "build",
            "warm-sessions",
            "--workers",
            "2",
            "--",
            sys.executable,
            str(tmp_path / "client.py"),
            str(project),
            str(tmp_path / "sdk"),
            str(tmp_path / "runs.json"),
            mode,
        ]

    @staticmethod
    def _skip_without_namespaces(first: list[Any]) -> None:
        if first[0] == "error" and any(
            text in first[1]
            for text in ("Operation not permitted", "Function not implemented", "Permission denied")
        ):
            pytest.skip(f"host disables rootless namespace/overlay support: {first[1]}")

    @staticmethod
    def _growing(heartbeat: Path) -> bool:
        """True when *heartbeat*'s writer (every 20 ms) is alive."""
        import time

        size = heartbeat.stat().st_size
        time.sleep(0.2)
        return heartbeat.stat().st_size != size

    @staticmethod
    def _settles(heartbeat: Path) -> bool:
        """True once *heartbeat* stops growing within the native run timeout."""
        import time

        deadline = time.monotonic() + _NATIVE_RUN_TIMEOUT
        size = heartbeat.stat().st_size
        while time.monotonic() < deadline:
            time.sleep(0.2)
            if heartbeat.stat().st_size == size:
                return True
            size = heartbeat.stat().st_size
        return False

    def test_runs_share_a_sandbox_only_with_identical_inputs(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        project = self._project(monkeypatch, tmp_path, tmp_path_factory)
        (tmp_path / "sdk").mkdir()
        done = subprocess.run(
            self._argv(tmp_path, project, "all"),
            cwd=project,
            capture_output=True,
            text=True,
            timeout=_NATIVE_RUN_TIMEOUT * 6,
        )
        assert done.returncode == 0, done.stderr
        runs = json.loads((tmp_path / "runs.json").read_text())
        self._skip_without_namespaces(runs["first"])
        # One sandbox serves runs with the same inputs; its /tmp outlives each run.
        assert runs["first"] == [0, "1\n", "run 1\n"]
        assert runs["reused"] == [0, "2\n", "run 2\n"]
        # Another mount set is another sandbox, and a failed run keeps its sandbox.
        assert runs["other_mounts"][:2] == [0, "1\n"]
        assert runs["failed"][0] == 7
        assert runs["after_failure"][:2] == [0, "3\n"]
        # Concurrent runs get separate sandboxes; at the limit the idle one makes room.
        assert runs["parallel"] == ["1\n", "4\n"]
        # A run past its timeout is reported and its sandbox, detached children included, dies.
        assert runs["timeout"] == ["error", "warm session run timed out after 1 seconds"]
        assert runs["hang_stopped"]
        assert runs["after_timeout"] == 0
        assert runs["no_descriptors"] == {"error": "malformed warm session request"}
        assert runs["not_json"]["error"].startswith("malformed warm session request: ")
        # Every session ends with the command; nothing is left in the cache.
        assert self._settles(project / "heartbeat")
        assert list((tmp_path / "cache/rebrew/tmp").iterdir()) == []

    def test_killed_server_ends_its_sandboxes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        import signal
        import time

        project = self._project(monkeypatch, tmp_path, tmp_path_factory)
        server = subprocess.Popen(
            self._argv(tmp_path, project, "hold"),
            cwd=project,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + _NATIVE_RUN_TIMEOUT
            while not (tmp_path / "runs.json").exists() and server.poll() is None:
                assert time.monotonic() < deadline, "the session client never ran"
                time.sleep(0.02)
            assert (tmp_path / "runs.json").exists(), server.communicate()[1]
            runs = json.loads((tmp_path / "runs.json").read_text())
            self._skip_without_namespaces(runs["first"])
            assert runs["first"][:2] == [0, "1\n"]
            # An idle sandbox's session daemon, and a run in flight in another.
            heartbeats = [project / "heartbeat", project / "build" / "heartbeat"]
            assert all(self._growing(heartbeat) for heartbeat in heartbeats)
            server.kill()
            server.wait(timeout=_NATIVE_RUN_TIMEOUT)
            assert all(self._settles(heartbeat) for heartbeat in heartbeats)
        finally:
            # The client sleeps in the server's session; end it with its server.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(server.pid, signal.SIGKILL)
            server.wait(timeout=_NATIVE_RUN_TIMEOUT)
            assert server.stderr is not None
            server.stderr.close()
            for leftover in (tmp_path / "cache/rebrew/tmp").iterdir():
                unshare._remove_bundle(leftover)

    def test_unanswered_server_runs_a_fresh_sandbox(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        calls = _fake_execution(monkeypatch, tmp_path)
        monkeypatch.setenv(unshare.SESSIONS_ENV, str(tmp_path / "ended" / "control"))
        result = unshare.run_unshare(
            _IMAGE_ID,
            ["f.c"],
            entrypoint=None,
            workdir=tmp_path,
            mounts=[],
            env={},
            timeout=5,
            project_cwd=tmp_path,
            session=_SESSION,
        )
        assert (result.returncode, result.stdout) == (0, "compiled")
        assert calls[0]["process"]["args"] == ["/bin/probe", "f.c"]
        assert "does not answer; running in a fresh sandbox" in caplog.text

    def test_session_needs_a_project_mount(self, tmp_path: Path) -> None:
        with pytest.raises(ToolchainError, match="session requires project_cwd"):
            run_toolchain(
                TOOLCHAINS["msvc-6.0-sp5"],
                [],
                workdir=tmp_path,
                image_id=_IMAGE_ID,
                execution_backend="unshare",
                session=_SESSION,
            )

    def test_command_exit_status_is_the_wrappers(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from rebrew.app.main import app

        (tmp_path / "rebrew-project.toml").write_text('[compiler]\nexecution_backend = "unshare"\n')
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(
            app,
            [
                "build",
                "warm-sessions",
                "--",
                "sh",
                "-c",
                'test -S "$REBREW_UNSHARE_SESSIONS" && exit 3',
            ],
        )
        assert result.exit_code == 3, result.output
        scratch = Path(os.environ["XDG_CACHE_HOME"]) / "rebrew" / "tmp"
        assert list(scratch.glob("rebrew_sessions_*")) == []

    def test_default_workers_reads_process_cpu_count_not_host_cpu_count(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Unset ``--workers`` sizes from CPUs the process may run on.

        ``os.cpu_count()`` ignores affinity (taskset/cgroup cpuset): a process
        pinned to fewer CPUs would mint warm sandboxes it can never run
        concurrently.  ``utils.available_cpus`` reads
        ``os.process_cpu_count()`` first, then ``sched_getaffinity``, falling
        back to ``cpu_count`` only when both report nothing.
        """
        from rebrew.utils import available_cpus

        monkeypatch.setattr(os, "cpu_count", lambda: 16)
        monkeypatch.setattr(os, "process_cpu_count", lambda: 2)
        assert available_cpus() == 2
        monkeypatch.setattr(os, "process_cpu_count", lambda: None)
        monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {0, 1})
        assert available_cpus() == 2
        monkeypatch.delattr(os, "sched_getaffinity", raising=False)
        assert available_cpus() == 16
        monkeypatch.setattr(os, "cpu_count", lambda: None)
        assert available_cpus() == 1

    @pytest.mark.parametrize("compiler", ["", 'execution_backend = "docker"\n'])
    def test_refused_outside_an_unshare_project(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, compiler: str
    ) -> None:
        from rebrew.app.main import app

        (tmp_path / "rebrew-project.toml").write_text(f"[compiler]\n{compiler}")
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["build", "warm-sessions", "--", "true"])
        assert result.exit_code == 2
        assert 'execution_backend = "unshare"' in result.output

    def test_default_workers_follow_affinity_not_machine_cpus(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A pinned process must not warm a full-machine set of sandboxes.

        ``os.cpu_count()`` ignores affinity, so ``taskset -c 0-1`` still
        defaulted to every CPU on the box. The default must come from the
        CPUs this process may run on.
        """
        from rebrew.app.main import app

        (tmp_path / "rebrew-project.toml").write_text('[compiler]\nexecution_backend = "unshare"\n')
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(os, "cpu_count", lambda: 32)
        monkeypatch.delattr(os, "process_cpu_count", raising=False)
        monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {0, 1})
        seen: list[int] = []

        def _serve(command: list[str], *, workers: int) -> int:
            seen.append(workers)
            return 0

        monkeypatch.setattr("rebrew.compiler.unshare.serve_sessions", _serve)
        result = CliRunner().invoke(app, ["build", "warm-sessions", "--", "true"])
        assert result.exit_code == 0, result.output
        assert seen == [2]

    def test_explicit_workers_override_affinity(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from rebrew.app.main import app

        (tmp_path / "rebrew-project.toml").write_text('[compiler]\nexecution_backend = "unshare"\n')
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {0, 1})
        seen: list[int] = []

        def _serve(command: list[str], *, workers: int) -> int:
            seen.append(workers)
            return 0

        monkeypatch.setattr("rebrew.compiler.unshare.serve_sessions", _serve)
        result = CliRunner().invoke(app, ["build", "warm-sessions", "--workers", "3", "--", "true"])
        assert result.exit_code == 0, result.output
        assert seen == [3]


@pytest.mark.parametrize("mode", [0o755, 0o555], ids=["writable", "readonly"])
def test_unpack_preserves_image_timestamps(tmp_path: Path, mode: int) -> None:
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as out:
        directory = tarfile.TarInfo("bin")
        directory.type = tarfile.DIRTYPE
        directory.mtime = 1200
        directory.mode = mode
        out.addfile(directory)
        member = tarfile.TarInfo("bin/tool")
        member.size = 1
        member.mtime = 1300
        out.addfile(member, io.BytesIO(b"x"))
        link = tarfile.TarInfo("tool")
        link.type = tarfile.SYMTYPE
        link.linkname = "/bin/tool"
        link.mtime = 1400
        out.addfile(link)
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    try:
        unshare._unpack(archive, rootfs)
        assert (rootfs / "bin").stat().st_mtime == 1200
        assert (rootfs / "bin/tool").stat().st_mtime == 1300
        assert (rootfs / "tool").lstat().st_mtime == 1400
        assert (rootfs / "bin").stat().st_mode & 0o777 == mode
    finally:
        if (rootfs / "bin").is_dir():
            (rootfs / "bin").chmod(0o755)
        shutil.rmtree(rootfs)
    assert not rootfs.exists()


def test_wineprefix_seed_uses_native_runner_and_waits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    rootfs = tmp_path / "image"
    rootfs.mkdir()
    helper = tmp_path / "runner"
    calls = []

    def command(args, **kwargs):
        profile = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
        calls.append(profile)
        assert profile["process"]["args"] == [
            "/bin/sh",
            "-c",
            "WINEPREFIX=/work /usr/bin/wine wineboot -u && WINEPREFIX=/work /usr/bin/wineserver -w",
        ]
        prefix = next(m for m in profile["mounts"] if m["destination"] == "/work")
        assert prefix["source"] == str(rootfs / "opt/wineprefix")
        (Path(prefix["source"]) / ".update-timestamp").write_text("seed")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(unshare, "_command", command)
    unshare._initialize_wineprefix(rootfs, _info(), helper)
    assert (rootfs / "opt/wineprefix/.update-timestamp").read_text() == "seed"
    assert len(calls) == 1
    private = next(m for m in calls[0]["mounts"] if m["destination"] == "/home/rebrew")
    assert not Path(private["source"]).parents[2].exists()


def test_seed_rejects_prefix_link_outside_image(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    rootfs = tmp_path / "image"
    rootfs.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (rootfs / "opt").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(
        unshare, "_command", lambda *_args, **_kwargs: pytest.fail("must not execute")
    )
    with pytest.raises(unshare.UnshareError, match="escapes the prepared image"):
        unshare._initialize_wineprefix(rootfs, _info(), tmp_path / "runner")
    assert not (outside / "wineprefix").exists()


def test_failed_seed_cleans_private_bundle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    rootfs = tmp_path / "image"
    rootfs.mkdir()
    configs = []

    def fail(args, **kwargs):
        configs.append(Path(args[1]))
        return subprocess.CompletedProcess(args, 1, "", "wineboot failed")

    monkeypatch.setattr(unshare, "_command", fail)
    with pytest.raises(unshare.UnshareError, match="wineboot failed"):
        unshare._initialize_wineprefix(rootfs, _info(), tmp_path / "runner")
    assert len(configs) == 1 and not configs[0].parent.exists()


class TestRecordedImageTag:
    """An exported admission is reused without asking the container runtime."""

    TAG = "rebrew/msvc:6.0-win32"

    def _export(self, cache: Path, tags: list[str]) -> None:
        directory = cache / "images-v2" / _IMAGE_ID.removeprefix("sha256:")
        (directory / "rootfs").mkdir(parents=True)
        (directory / "image.json").write_text(json.dumps(_info() | {"RepoTags": tags}))

    def _setup(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[str]:
        from rebrew.compiler import toolchain

        cache = tmp_path / "cache"
        cache.mkdir()
        monkeypatch.setattr(unshare, "_cache_root", lambda: cache)
        asked: list[str] = []

        def runtime(image: str, **_: Any) -> str:
            asked.append(image)
            return _IMAGE_ID

        monkeypatch.setattr(toolchain, "cached_image_digest", runtime)
        return asked

    def test_exported_tag_needs_no_runtime(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from rebrew.compiler import toolchain
        from rebrew.compiler.toolchain import unshare_image_id

        self._setup(monkeypatch, tmp_path)
        self._export(tmp_path / "cache", [self.TAG])
        unshare.record_image_tag(self.TAG, _IMAGE_ID)
        monkeypatch.setattr(toolchain, "cached_image_digest", lambda image, **_: "")
        assert unshare_image_id(self.TAG) == _IMAGE_ID

    def test_tag_rebuilt_outside_rebrew_is_followed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A local ``docker build -t`` over the tag must reach the next compile."""
        from rebrew.compiler import toolchain
        from rebrew.compiler.toolchain import unshare_image_id

        self._setup(monkeypatch, tmp_path)
        self._export(tmp_path / "cache", [self.TAG])
        unshare.record_image_tag(self.TAG, _IMAGE_ID)
        rebuilt = "sha256:" + "b" * 64
        monkeypatch.setattr(toolchain, "cached_image_digest", lambda image, **_: rebuilt)
        assert unshare_image_id(self.TAG) == rebuilt
        assert unshare._tags(tmp_path / "cache")[self.TAG] == rebuilt

    def test_record_without_export_asks_the_runtime(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from rebrew.compiler.toolchain import unshare_image_id

        asked = self._setup(monkeypatch, tmp_path)
        unshare.record_image_tag(self.TAG, _IMAGE_ID)
        assert unshare_image_id(self.TAG) == _IMAGE_ID
        assert asked == [self.TAG]

    def test_export_of_another_tag_is_not_reused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        asked = self._setup(monkeypatch, tmp_path)
        self._export(tmp_path / "cache", ["rebrew/msvc:other-win32"])
        unshare.record_image_tag(self.TAG, _IMAGE_ID)
        assert unshare.recorded_image_id(self.TAG) == ""
        assert asked == []

    def test_retag_through_rebrew_forgets_the_record(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from rebrew.compiler.toolchain import invalidate_toolchain_digest, unshare_image_id

        asked = self._setup(monkeypatch, tmp_path)
        self._export(tmp_path / "cache", [self.TAG])
        unshare_image_id(self.TAG)
        invalidate_toolchain_digest(self.TAG)
        assert unshare.recorded_image_id(self.TAG) == ""
        unshare_image_id(self.TAG)
        assert asked == [self.TAG, self.TAG]


class TestAcceptConnectionCap:
    def test_over_cap_connections_close_without_spawning(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Idle control sockets must not spawn one answer thread each forever."""
        import threading
        import time

        release = threading.Event()
        spawned: list[Any] = []
        closed: list[Any] = []

        class _HeldConnection:
            def close(self) -> None:
                closed.append(self)  # type: ignore[arg-type]

        held = [_HeldConnection() for _index in range(3)]
        held_iter = iter(held)

        class _Listener:
            def accept(self) -> tuple[Any, Any]:
                try:
                    return next(held_iter), None
                except StopIteration as exc:
                    raise OSError("shut down") from exc

        def answer(connection: Any, _pool: Any) -> None:
            spawned.append(connection)
            release.wait(timeout=5)

        monkeypatch.setattr(unshare, "_SESSION_MAX_CONNECTIONS", 1)
        monkeypatch.setattr(unshare, "_answer", answer)
        unshare._accept(_Listener(), object())  # type: ignore[arg-type]
        try:
            deadline = time.monotonic() + 5
            while len(spawned) < 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert len(spawned) == 1
            assert closed == held[1:]
        finally:
            release.set()


class TestServeSessionsChildGroupCleanup:
    def test_successful_child_exit_kills_its_session_group(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A descendant left in the child's session must not outlive serve.

        The child is its own session leader; when it exits promptly its
        group survives it.  Only the timeout/interrupt branches killed the
        group, so a helper the wrapped command left behind (ignoring
        SIGHUP) kept running after ``serve_sessions`` returned.
        """
        killed: list[Any] = []

        class _FakePool:
            def close(self) -> None:
                pass

        class _FakeProcess:
            pid = 4242

            def wait(self, timeout: float | None = None) -> int:
                return 0

        monkeypatch.setattr(unshare, "_SessionPool", lambda _limit: _FakePool())
        monkeypatch.setattr(unshare, "kill_process_group", killed.append)
        monkeypatch.setattr(unshare.subprocess, "Popen", lambda *_a, **_k: _FakeProcess())
        assert unshare.serve_sessions(["wrapped"], workers=1) == 0
        assert killed and getattr(killed[0], "pid", None) == 4242

    def test_stop_never_exits_helper_does_not_block_pool_close(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """An unkillable helper's second TimeoutExpired must not escape stop().

        Pool close and eviction loop over workers calling ``stop()``; the
        second bounded wait propagating stranded every later worker.
        """
        import threading

        worker = unshare._SessionWorker.__new__(unshare._SessionWorker)
        worker._in_use = contextlib.ExitStack()
        worker._stopped = False
        worker._stop_lock = threading.Lock()

        class _Channel:
            def shutdown(self, *_a: Any) -> None:
                pass

            def close(self) -> None:
                pass

        class _NeverExits:
            def wait(self, timeout: float | None = None) -> int:
                raise subprocess.TimeoutExpired("helper", timeout or 0)

            def kill(self) -> None:
                pass

        worker._channel = _Channel()  # type: ignore[attr-defined]
        worker._process = _NeverExits()  # type: ignore[attr-defined]
        worker._bundle = tmp_path / "bundle"  # type: ignore[attr-defined]
        removed: list[Path] = []
        monkeypatch.setattr(unshare, "_remove_bundle", removed.append)
        worker.stop()  # must not raise
        assert removed == [tmp_path / "bundle"]


class TestServeSessionsAcceptThread:
    def test_command_failure_joins_accept_thread_and_closes_pool(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A child that cannot start must not leave the accept thread running."""
        import threading

        joined: list[int] = []
        closed: list[bool] = []

        class _FakePool:
            def close(self) -> None:
                closed.append(True)

        real_thread = threading.Thread

        class _RecordingThread(real_thread):  # type: ignore[type-arg]
            def join(self, timeout: float | None = None) -> None:
                joined.append(timeout or 0)
                return super().join(timeout)

        monkeypatch.setattr(unshare, "_SessionPool", lambda _limit: _FakePool())
        monkeypatch.setattr(threading, "Thread", _RecordingThread)
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda *args, **kwargs: (_ for _ in ()).throw(OSError("cannot exec")),
        )
        with pytest.raises(OSError, match="cannot exec"):
            unshare.serve_sessions([str(Path("no-such-command"))], workers=1)
        assert joined, "accept thread was never joined"
        assert closed == [True]
        # The shutdown ends the accept loop; it used to retry until the join timed out.
        assert "accept failed" not in caplog.text

    def test_failed_accept_start_still_closes_pool_and_tempdir(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed accept-thread ``start()`` must not skip pool/temp cleanup.

        ``join`` on a never-started thread raises RuntimeError; the finally
        must skip the join, not propagate it over ``pool.close()`` and the
        session temp dir removal (leaked sandboxes on that path).
        """
        import threading

        closed: list[bool] = []
        removed: list[Path] = []

        class _FakePool:
            def close(self) -> None:
                closed.append(True)

        real_thread = threading.Thread

        class _UnstartableThread(real_thread):  # type: ignore[type-arg]
            def start(self) -> None:
                raise RuntimeError("cannot start thread")

        monkeypatch.setattr(unshare, "_SessionPool", lambda _limit: _FakePool())
        monkeypatch.setattr(threading, "Thread", _UnstartableThread)
        monkeypatch.setattr(unshare, "remove_temp_dir", removed.append)
        with pytest.raises(RuntimeError, match="cannot start thread"):
            unshare.serve_sessions(["wrapped"], workers=1)
        assert closed == [True]
        assert removed, "session temp dir was never removed"

    def test_interrupt_bounds_the_wrapped_command_wait(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        waits: list[float | None] = []
        killed: list[bool] = []

        class _FakePool:
            def close(self) -> None:
                pass

        class _FakeChild:
            def __init__(self) -> None:
                self.calls = 0

            def wait(self, timeout: float | None = None) -> int:
                waits.append(timeout)
                self.calls += 1
                if self.calls == 1:
                    raise KeyboardInterrupt
                raise subprocess.TimeoutExpired(["wrapped"], timeout)

            def kill(self) -> None:
                killed.append(True)

        monkeypatch.setattr(unshare, "_SessionPool", lambda _limit: _FakePool())
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: _FakeChild())
        monkeypatch.setattr(unshare, "_SESSION_STOP_TIMEOUT_S", 7)
        with pytest.raises(KeyboardInterrupt):
            unshare.serve_sessions([str(Path("wrapped"))], workers=1)
        assert waits == [7, 7, 7]
        assert killed == [True]

    def test_control_socket_is_owner_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The bind must not leave the sandbox control channel umask-wide."""
        modes: list[int] = []

        class _FakePool:
            def close(self) -> None:
                pass

        class _FakeChild:
            def __init__(self, address: str) -> None:
                self._address = address

            def wait(self, timeout: float | None = None) -> int:
                modes.append(Path(self._address).stat().st_mode & 0o777)
                return 0

            def kill(self) -> None:
                pass

        def _record(*args: Any, **kwargs: Any) -> _FakeChild:
            return _FakeChild(str(kwargs.get("env", {}).get(unshare.SESSIONS_ENV, "")))

        monkeypatch.setattr(unshare, "_SessionPool", lambda _limit: _FakePool())
        monkeypatch.setattr(subprocess, "Popen", _record)
        monkeypatch.setenv(unshare.SESSIONS_ENV, "placeholder")
        rc = unshare.serve_sessions(["wrapped"], workers=1)
        assert rc == 0
        assert modes == [0o600]


class TestAnswerReceiveTimeout:
    def test_idle_client_times_out_instead_of_pinning_thread(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A client that connects and sends nothing must not hold the answer slot."""
        import socket as _socket
        import threading

        monkeypatch.setattr(unshare, "_SESSION_RECEIVE_TIMEOUT_S", 0.3)
        client, server = _socket.socketpair(_socket.AF_UNIX, _socket.SOCK_SEQPACKET)
        done: list[bool] = []

        def _run() -> None:
            with contextlib.suppress(Exception):
                unshare._answer(server, object())  # type: ignore[arg-type]
            done.append(True)

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        thread.join(timeout=5)
        client.close()
        assert not thread.is_alive()
        assert done == [True]

    def test_wedged_acquire_is_bounded_by_the_answer_deadline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An acquire wedged past the request deadline must not pin the thread.

        The receive timeout bounds only the first recv; preparation inside
        ``acquire`` (eviction stop, worker build) runs on this thread, so
        the socket timeout is re-armed to the request deadline plus grace
        and a client that stops reading cannot pin the reply send either.
        """
        import socket as _socket
        import threading

        import msgspec

        monkeypatch.setattr(unshare, "_SESSION_ANSWER_DEADLINE_GRACE_S", 0.3)

        class _WedgedPool:
            def acquire(self, key: Any, deadline: float) -> Any:
                raise TimeoutError("pool wedged past deadline")

        client, server = _socket.socketpair(_socket.AF_UNIX, _socket.SOCK_SEQPACKET)
        request = unshare._SessionRequest(
            unshare._SessionKey("sha256:" + "0" * 64, ("session",), "/tmp", (), ()),
            None,
            (),
            "/tmp",
            1,
        )
        read_fd, write_fd = os.pipe()

        def _run() -> None:
            with contextlib.suppress(Exception):
                unshare._answer(server, _WedgedPool())  # type: ignore[arg-type]

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()
        _socket.send_fds(client, [msgspec.json.encode(asdict(request))], [write_fd, write_fd])
        client.settimeout(5)
        answer = client.recv(4096)
        thread.join(timeout=5)
        client.close()
        os.close(read_fd)
        os.close(write_fd)
        assert not thread.is_alive()
        assert b"wedged" in answer

    def test_connect_timeout_is_bounded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A wedged connect must fail fast with context, not hang or fall back."""
        import socket as _socket

        calls: list[float | None] = []

        class _WedgedSocket:
            def __enter__(self) -> Self:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def settimeout(self, value: float | None) -> None:
                calls.append(value)

            def connect(self, _path: Any) -> None:
                raise TimeoutError("listener backlog wedged")

            def sendall(self, _data: bytes) -> None:
                raise AssertionError("unreachable")

        monkeypatch.setattr(_socket, "socket", lambda *a, **k: _WedgedSocket())
        request = unshare._SessionRequest(
            unshare._SessionKey("sha256:" + "0" * 64, ("session",), "/tmp", (), ()),
            None,
            (),
            "/tmp",
            7,
        )
        with pytest.raises(unshare.UnshareError, match="did not accept"):
            unshare._run_in_session("/tmp/fake.sock", request)
        # settimeout ran before connect, so the connect itself is bounded.
        assert calls == [7 + unshare._SESSION_ANSWER_GRACE_S]


class TestMemfdFile:
    @pytest.mark.skipif(not hasattr(os, "memfd_create"), reason="memfd_create unavailable")
    def test_a_failed_open_closes_the_memfd(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """open(memfd) owns the fd only on success; a failed wrap must close it."""
        import builtins

        real_open = builtins.open
        closed: list[int] = []
        real_close = os.close

        def failing_open(file: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(file, int):
                raise OSError("simulated fdopen failure")
            return real_open(file, *args, **kwargs)

        def recording_close(fd: int) -> None:
            closed.append(fd)
            real_close(fd)

        monkeypatch.setattr(builtins, "open", failing_open)
        monkeypatch.setattr(os, "close", recording_close)
        with (
            pytest.raises(OSError, match="simulated fdopen failure"),
            unshare._memfd_file("rebrew-stdout"),
        ):
            pass
        assert len(closed) == 1


class TestExportRemoval:
    """Recording a tag's new image removes exports nothing names or uses."""

    OLD = "sha256:" + "c" * 64
    NEW = "sha256:" + "d" * 64

    def _export(self, cache: Path, image_id: str) -> Path:
        directory = cache / "images-v2" / image_id.removeprefix("sha256:")
        (directory / "rootfs" / "bin").mkdir(parents=True)
        (directory / "rootfs" / "bin" / "tool").write_text("x")
        (directory / "rootfs" / "bin").chmod(0o555)
        return directory

    def test_superseded_export_is_removed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        cache = tmp_path / "cache"
        monkeypatch.setattr(unshare, "_cache_root", lambda: cache)
        # A tag is recorded before its first compile exports the image.
        unshare.record_image_tag("rebrew/msvc:6.0-win32", self.OLD)
        unshare.record_image_tag("rebrew/msvc:other-win32", _IMAGE_ID)
        old = self._export(cache, self.OLD)
        other = self._export(cache, _IMAGE_ID)
        new = self._export(cache, self.NEW)
        unshare.record_image_tag("rebrew/msvc:6.0-win32", self.NEW)
        assert not old.exists()
        assert other.is_dir() and new.is_dir()
        assert sorted(p.name for p in (cache / "images-v2").iterdir()) == sorted(
            [other.name, new.name]
        )

    def test_export_in_use_is_kept(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        cache = tmp_path / "cache"
        monkeypatch.setattr(unshare, "_cache_root", lambda: cache)
        old = self._export(cache, self.OLD)
        unshare.record_image_tag("rebrew/msvc:6.0-win32", self.OLD)
        with unshare._using_export(old):
            unshare.record_image_tag("rebrew/msvc:6.0-win32", self.NEW)
            assert old.is_dir()
        unshare.record_image_tag("rebrew/msvc:6.0-win32", self.NEW)
        assert not old.exists()

    def test_fresh_run_holds_its_export(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import fcntl

        rootfs = tmp_path / "image" / "rootfs"
        rootfs.mkdir(parents=True)
        monkeypatch.setattr(unshare, "prepare_backend", lambda: tmp_path / "helper")
        monkeypatch.setattr(unshare, "_cache_root", lambda: tmp_path / "cache")
        monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, _info()))
        held: list[bool] = []

        def command(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            with (rootfs.parent / "in-use.lock").open("a") as fh:
                try:
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    held.append(True)
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(unshare, "_command", command)
        unshare.run_unshare(
            _IMAGE_ID, ["cl"], entrypoint=None, workdir=tmp_path, mounts=[], env={}, timeout=5
        )
        assert held == [True]


class TestPrepareBackendAndImageMemo:
    def test_prepare_backend_memoizes_and_invalidates_on_env_or_stat_change(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        cache = tmp_path / "cache"
        helper = tmp_path / "runner"
        helper.write_bytes(b"runner-v1")
        calls: list[Path] = []

        def fake_helper(root: Path) -> Path:
            calls.append(root)
            return helper

        monkeypatch.setattr(unshare, "_cache_root", lambda: cache)
        monkeypatch.setattr(unshare, "_helper", fake_helper)
        unshare._invalidate_helper_memo()
        try:
            assert unshare.prepare_backend() == helper
            assert unshare.prepare_backend() == helper
            assert len(calls) == 1

            # Changing PKG_CONFIG_PATH invalidates the memo.
            monkeypatch.setenv("PKG_CONFIG_PATH", "/custom/pkgconfig")
            assert unshare.prepare_backend() == helper
            assert len(calls) == 2

            # Replacing the helper binary invalidates via stat check.
            helper.write_bytes(b"runner-v2-longer")
            assert unshare.prepare_backend() == helper
            assert len(calls) == 3

            # Explicit invalidation forces re-verification.
            unshare._invalidate_helper_memo()
            assert unshare.prepare_backend() == helper
            assert len(calls) == 4
        finally:
            unshare._invalidate_helper_memo()

    def test_image_memo_reuses_parsed_manifest_until_changed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        export = tmp_path / "images-v2" / _IMAGE_ID.removeprefix("sha256:")
        (export / "rootfs").mkdir(parents=True)
        manifest = export / "image.json"
        manifest.write_text(json.dumps(_info()), encoding="utf-8")

        decodes = 0
        orig_decode = unshare.msgspec.json.decode

        def counting_decode(data: Any) -> Any:
            nonlocal decodes
            decodes += 1
            return orig_decode(data)

        monkeypatch.setattr(unshare.msgspec.json, "decode", counting_decode)
        unshare._IMAGE_META_CACHE.clear()
        try:
            rootfs1, info1 = unshare._image(tmp_path, _IMAGE_ID)
            rootfs2, info2 = unshare._image(tmp_path, _IMAGE_ID)
            assert rootfs1 == rootfs2 == export / "rootfs"
            assert info1 == info2
            assert decodes == 1

            # Updating manifest bytes changes stat signature and re-decodes.
            updated = _info()
            updated["Config"]["Env"].append("EXTRA=1")
            manifest.write_text(json.dumps(updated), encoding="utf-8")
            _, info3 = unshare._image(tmp_path, _IMAGE_ID)
            assert "EXTRA=1" in info3["Config"]["Env"]
            assert decodes == 2
        finally:
            unshare._IMAGE_META_CACHE.clear()


class TestWarmSessionScope:
    def test_scope_tracks_nesting_and_closes_pool_on_exit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        closed: list[int] = []
        orig_close = unshare._SessionPool.close

        def spy_close(self: unshare._SessionPool) -> None:
            closed.append(self._limit)
            orig_close(self)

        monkeypatch.setattr(unshare._SessionPool, "close", spy_close)
        assert not unshare.in_warm_session_scope()
        with unshare.warm_session_scope(workers=3):
            assert unshare.in_warm_session_scope()
            outer_pool = unshare._WARM_SESSION_POOL.get()
            assert outer_pool is not None and outer_pool._limit == 3
            with unshare.warm_session_scope(workers=1):
                assert unshare._WARM_SESSION_POOL.get() is outer_pool
            # Inner exit must not close the outer pool.
            assert closed == []
        assert not unshare.in_warm_session_scope()
        assert closed == [3]

    def test_warm_session_scope_reuses_worker_across_workdirs_and_discards_on_signal(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        rootfs = tmp_path / "rootfs"
        (rootfs / "bin").mkdir(parents=True)
        (rootfs / "bin/true").write_bytes(b"")
        cache = tmp_path / "cache"
        monkeypatch.setattr(unshare, "_cache_root", lambda: cache)
        monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, _info()))

        started: list[unshare._SessionKey] = []
        stopped: list[unshare._SessionKey] = []
        runs: list[tuple[str, tuple[str, ...]]] = []
        next_rc = [0, 0, 137, 0]

        class _FakeWorker:
            def __init__(self, key: unshare._SessionKey) -> None:
                self.key = key
                started.append(key)

            def run(self, request: unshare._SessionRequest, fds: list[int], deadline: float) -> int:
                runs.append((request.cwd, request.args))
                os.write(fds[0], f"cwd={request.cwd}\n".encode())
                return next_rc.pop(0)

            def interrupt(self) -> None:
                pass

            def stop(self) -> None:
                stopped.append(self.key)

        monkeypatch.setattr(unshare, "_SessionWorker", _FakeWorker)
        w1 = tmp_path / "runs" / "w1"
        w2 = tmp_path / "runs" / "w2"
        w3 = tmp_path / "runs" / "w3"
        w4 = tmp_path / "runs" / "w4"
        for d in (w1, w2, w3, w4):
            d.mkdir(parents=True)

        with unshare.warm_session_scope(workers=2):
            r1 = unshare.run_unshare(
                _IMAGE_ID,
                ["a.c"],
                entrypoint=None,
                workdir=w1,
                mounts=[],
                env={"REBREW_RUNNER": "wibo"},
                timeout=10,
            )
            r2 = unshare.run_unshare(
                _IMAGE_ID,
                ["b.c"],
                entrypoint=None,
                workdir=w2,
                mounts=[],
                env={"REBREW_RUNNER": "wibo"},
                timeout=10,
            )
            # Both calls share one warm worker with session=("/bin/true",) mounted at runs/.
            assert r1.returncode == 0 and f"cwd={w1.resolve()}" in r1.stdout
            assert r2.returncode == 0 and f"cwd={w2.resolve()}" in r2.stdout
            assert len(started) == 1
            assert started[0].session == ("/bin/true",)
            assert started[0].workdir == str((tmp_path / "runs").resolve())

            # Signalled status (>= 128) discards the worker; next call spawns a fresh one.
            r3 = unshare.run_unshare(
                _IMAGE_ID,
                ["crash.c"],
                entrypoint=None,
                workdir=w3,
                mounts=[],
                env={"REBREW_RUNNER": "wibo"},
                timeout=10,
            )
            assert r3.returncode == 137
            assert len(stopped) == 1

            r4 = unshare.run_unshare(
                _IMAGE_ID,
                ["c.c"],
                entrypoint=None,
                workdir=w4,
                mounts=[],
                env={"REBREW_RUNNER": "wibo"},
                timeout=10,
            )
            assert r4.returncode == 0
            assert len(started) == 2

        # Exiting warm_session_scope stops the remaining worker.
        assert len(stopped) == 2


class TestWiboWarmSessionCmake:
    def test_outer_mounts_show_everything_the_dropped_ones_do(self, tmp_path: Path) -> None:
        project, other = tmp_path / "project", tmp_path / "other"
        inner = project / "src/units"
        inner.mkdir(parents=True)
        other.mkdir()

        def same(*paths: Path) -> list[tuple[str, str]]:
            return [(str(path), str(path)) for path in paths]

        assert unshare._outer_mounts(same(project, inner, other)) == tuple(same(project, other))
        assert unshare._outer_mounts(same(inner, project)) == tuple(same(project))
        # A mount from elsewhere hides a part of the project: all stay, in their order.
        hidden = [*same(project), (str(other), str(project / "src")), *same(inner)]
        assert unshare._outer_mounts(hidden) == tuple(hidden)

    @pytest.mark.parametrize(
        ("args", "warm"),
        [
            (["/I{project}/src", "/Fo{work}/a.obj", "{work}/a.c"], True),
            (["/I/work/include", "{work}/a.c"], False),
            (["/work/a.c"], False),
        ],
    )
    def test_warm_pool_takes_a_project_below_a_folder_named_work(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, args: list[str], warm: bool
    ) -> None:
        project = tmp_path / "work" / "project"
        workdir = tmp_path / "work" / "runs" / "one"
        workdir.mkdir(parents=True)
        done = subprocess.CompletedProcess(["warm-session"], 0, "", "")
        monkeypatch.setattr(unshare, "_default_session_argv", lambda *_: ("/bin/true",))
        monkeypatch.setattr(unshare, "_run_on_pool", lambda *_: done)
        result = unshare._try_run_in_warm_pool(
            unshare._SessionPool(1),
            _IMAGE_ID,
            [arg.format(project=project, work=workdir) for arg in args],
            entrypoint=None,
            workdir=workdir,
            mounts=[(str(project), str(project))],
            env={},
            timeout=5,
            project_cwd=None,
            session=None,
        )
        assert result == (done if warm else None)

    def test_cmake_unshare_passes_true_session_for_wibo_when_warm(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from types import SimpleNamespace

        from rebrew.buildsys import cmake_tc
        from rebrew.compiler import toolchain

        (tmp_path / "rebrew-project.toml").touch()
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("REBREW_RUNNER", "wibo")
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        spec = TOOLCHAINS["msvc-6.0"]

        seen_sessions: list[list[str] | None] = []

        def fake_run(spec_arg: Any, argv: Any, **kwargs: Any) -> SimpleNamespace:
            seen_sessions.append(kwargs.get("session"))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(toolchain, "run_toolchain", fake_run)

        # Under REBREW_UNSHARE_SESSIONS -> ["/bin/true"]
        monkeypatch.setenv(unshare.SESSIONS_ENV, str(tmp_path / "control"))
        assert cmake_tc._unshare_run(spec, "cl", [], image_id=_IMAGE_ID) == 0

        # Under in-process warm_session_scope -> ["/bin/true"]
        monkeypatch.delenv(unshare.SESSIONS_ENV, raising=False)
        with unshare.warm_session_scope(workers=1):
            assert cmake_tc._unshare_run(spec, "cl", [], image_id=_IMAGE_ID) == 0

        assert seen_sessions == [["/bin/true"], ["/bin/true"]]


class TestPrivateTmpfsOverlay:
    @pytest.mark.parametrize(
        ("environment", "size_mib"),
        [
            ((), 512),
            (("WINEPREFIX=/opt/wineprefix",), 2048),
            (("WINEPREFIX=/opt/wineprefix", "REBREW_RUNNER=wibo"), 512),
        ],
    )
    def test_overlay_capacity_matches_image(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
        environment: tuple[str, ...],
        size_mib: int,
    ) -> None:
        rootfs = _native_rootfs(tmp_path_factory, tmp_path)
        monkeypatch.setenv(
            "XDG_CACHE_HOME", str(_native_cache(tmp_path_factory, tmp_path / "cache"))
        )
        info = _info()
        info["Config"]["Env"].remove("WINEPREFIX=/opt/wineprefix")
        info["Config"]["Env"].extend(environment)
        monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, info))
        work = tmp_path / "work"
        work.mkdir()

        result = unshare.run_unshare(
            _IMAGE_ID,
            ["overlay-capacity"],
            entrypoint=None,
            workdir=work,
            mounts=[],
            env={},
            timeout=_NATIVE_RUN_TIMEOUT,
        )

        assert result.returncode == 0, result.stderr
        assert result.stdout == f"{size_mib}\n"

    def test_live_tmpfs_overlay_and_warm_session_scope(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tmp_path_factory: pytest.TempPathFactory,
    ) -> None:
        rootfs = _native_rootfs(tmp_path_factory, tmp_path)
        cache = _native_cache(tmp_path_factory, tmp_path / "cache")
        # Copy /bin/probe to /bin/true-like init? No, build a tiny /bin/true in rootfs
        # or reuse /bin/probe with empty args if /bin/true absent.
        true_src = tmp_path / "true.c"
        true_src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        cc = shutil.which("gcc") or shutil.which("cc")
        if not cc:
            pytest.skip("no C compiler available")
        compiled = subprocess.run(
            [cc, "-O2", "-static", str(true_src), "-o", str(rootfs / "bin/true")],
            capture_output=True,
            text=True,
        )
        if compiled.returncode != 0:
            pytest.skip("static C runtime not installed")
        (rootfs / "bin/true").chmod(0o755)

        monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
        monkeypatch.setattr(unshare, "_image", lambda *_: (rootfs, _info()))
        sdk = tmp_path / "sdk"
        sdk.mkdir()
        (sdk / "value.h").write_text("SEVEN\n", encoding="utf-8")
        env = {
            "HOST_NET": str(Path("/proc/self/ns/net").readlink()),
            "REBREW_RUNNER": "wibo",
        }
        runs_dir = tmp_path / "warm_runs"
        w1 = runs_dir / "w1"
        w2 = runs_dir / "w2"
        w1.mkdir(parents=True)
        w2.mkdir(parents=True)

        try:
            with unshare.warm_session_scope(workers=1):
                r1 = unshare.run_unshare(
                    _IMAGE_ID,
                    ["count"],
                    entrypoint=None,
                    workdir=w1,
                    mounts=[(str(sdk), "/sdk/include")],
                    env=env,
                    timeout=_NATIVE_RUN_TIMEOUT,
                )
                r2 = unshare.run_unshare(
                    _IMAGE_ID,
                    ["count"],
                    entrypoint=None,
                    workdir=w2,
                    mounts=[(str(sdk), "/sdk/include")],
                    env=env,
                    timeout=_NATIVE_RUN_TIMEOUT,
                )
            # Fresh run outside warm_session_scope also succeeds on overlayfs hosts
            # using the private tmpfs upper/work mount.
            r_fresh = unshare.run_unshare(
                _IMAGE_ID,
                [],
                entrypoint=None,
                workdir=w1,
                mounts=[(str(sdk), "/sdk/include")],
                env=env,
                timeout=_NATIVE_RUN_TIMEOUT,
            )
        except unshare.UnshareError as exc:
            if any(
                s in str(exc)
                for s in (
                    "clone user/pid: Operation not permitted",
                    "unshare: Operation not permitted",
                    "rootless overlay mount (requires user-namespace overlayfs): Operation not permitted",
                    "Function not implemented",
                    "Permission denied",
                )
            ):
                pytest.skip(f"host disables rootless namespace/overlay support: {exc}")
            raise
        # Counter incremented 1 -> 2 proves w1 and w2 shared one live warm sandbox.
        assert r1.returncode == 0 and r1.stdout == "1\n"
        assert r2.returncode == 0 and r2.stdout == "2\n"
        assert r_fresh.returncode == 0 and r_fresh.stdout == "OK\n"
        assert (w1 / "output").read_text(encoding="utf-8") == "MATCH"
        # Rootfs remains untouched (overlay mutations stayed in private tmpfs).
        assert not (rootfs / "home/rebrew/written").exists()
        assert list((cache / "rebrew/tmp").iterdir()) == []


def test_registry_import_caches_flattened_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(unshare, "_cache_root", lambda: tmp_path)
    reference = f"ghcr.io/example/msvc@{_IMAGE_ID}"
    calls: list[list[str]] = []

    def crane(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[3] == "config":
            metadata = {"os": "linux", "architecture": "amd64", "config": _info()["Config"]}
            return subprocess.CompletedProcess(args, 0, json.dumps(metadata), "")
        assert args[3] == "export"
        with tarfile.open(args[-1], "w") as archive:
            payload = b"compiler"
            entry = tarfile.TarInfo("opt/compiler")
            entry.size = len(payload)
            entry.mtime = 123
            archive.addfile(entry, io.BytesIO(payload))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(unshare, "_command", crane)
    with pytest.raises(unshare.UnshareError, match="pinned"):
        unshare.import_registry_image("rebrew/msvc", "ghcr.io/example/msvc:latest", timeout=30)
    assert not unshare.import_registry_image("rebrew/msvc", reference, timeout=30)
    assert unshare.import_registry_image("rebrew/msvc", reference, timeout=30)
    assert unshare.recorded_image_id("rebrew/msvc") == _IMAGE_ID
    compiler = tmp_path / "images-v2" / _IMAGE_ID[7:] / "rootfs/opt/compiler"
    assert compiler.read_bytes() == b"compiler"
    assert compiler.stat().st_mtime == 123
    assert [call[:5] for call in calls] == [
        ["crane", "--platform", "linux/amd64", "config", reference],
        ["crane", "--platform", "linux/amd64", "export", reference],
    ]
