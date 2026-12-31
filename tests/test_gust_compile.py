"""Exercise the cooperative compile boundary without a shipped Windows runner."""

from __future__ import annotations

import base64
import json
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any
lazy from pathlib import Path

import pytest

from rebrew.compiler import gust, unshare
from rebrew.compiler.compile import compile_batch_objs
from rebrew.compiler.toolchain import TOOLCHAINS, run_toolchain

_IMAGE = "sha256:" + "a" * 64
_SPEC = TOOLCHAINS["msvc-6.0-sp5"]


class TestGustCompile:
    def test_single_and_partial_batch(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        work = tmp_path / "staging"
        work.mkdir()
        (work / "a.c").write_bytes(b"int a;")
        monkeypatch.setenv("GUST_REBREW_SOCKET", str(tmp_path / "gust.sock"))
        monkeypatch.setenv("REBREW_RUNNER", "wine")

        def fail_local(*args: Any, **kwargs: Any) -> None:
            pytest.fail("compiled actions must not call the local runner")

        monkeypatch.setattr(unshare, "run_unshare", fail_local)

        def reply(listener: socket.socket) -> dict[str, Any]:
            conn, _ = listener.accept()
            with conn, conn.makefile("rb") as stream:
                action = gust.decode_frame(stream.readline(gust.MAX_FRAME + 1))
                gust.validate_action(action)
                conn.sendall(
                    gust.frame(
                        {
                            "decision": "compiled",
                            "image": _IMAGE,
                            "exit_code": 2,
                            "stdout": "compiler stdout",
                            "stderr": "compiler stderr",
                            "outputs": {"a.obj": gust.output_record(b"fixture object")},
                        }
                    )
                )
            return action

        with (
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener,
            ThreadPoolExecutor() as pool,
        ):
            listener.bind(str(tmp_path / "gust.sock"))
            listener.listen()
            listener.settimeout(5)
            single = pool.submit(reply, listener)
            result = run_toolchain(
                _SPEC,
                ["/c", "/Foa.obj", "a.c"],
                workdir=work,
                timeout=5,
                image_id=_IMAGE,
                execution_backend="unshare",
                gust_files=(("a.c",), ("a.obj",)),
            )
            assert result.returncode == 2
            assert (result.stdout, result.stderr, result.image_id) == (
                "compiler stdout",
                "compiler stderr",
                _IMAGE,
            )
            assert single.result(timeout=5)["runner"] == "wine"
            assert (work / "a.obj").read_bytes() == b"fixture object"
            (work / "a.obj").unlink()
            (work / "b.c").write_bytes(b"int b;")
            batch = pool.submit(reply, listener)
            receipts: list[str] = []
            objects, error = compile_batch_objs(
                _SPEC,
                ["a.c", "b.c"],
                ["/nologo"],
                work,
                [],
                5,
                image_id=_IMAGE,
                execution_backend="unshare",
                image_receipts=receipts,
            )
            assert set(objects) == {"a.c"}
            assert "compiler stderr" in error
            assert receipts == [_IMAGE]
            assert set(batch.result(timeout=5)["outputs"]) == {"a.obj", "b.obj"}

    @pytest.mark.parametrize("failure", ["empty", "bad_digest", "mount", "extra_file"])
    def test_decline_uses_original_local_runner(
        self, failure: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "a.c").write_bytes(b"int a;")
        monkeypatch.setenv("GUST_REBREW_SOCKET", "/nonexistent/rebrew-fixture.sock")
        argv = ["/c", "a.c"]
        mounts = [(str(tmp_path), "/host")] if failure == "mount" else []
        if failure == "extra_file":
            (tmp_path / "secret.toml").write_bytes(b"do not read")

        def exchange(address: str, action: dict[str, Any]) -> Any:
            assert failure in ("empty", "bad_digest")
            if failure == "empty":
                return gust.decode_frame(b"")
            return {
                "decision": "compiled",
                "image": _IMAGE,
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "outputs": {"a.obj": {"data": "YQ==", "sha256": "0"}},
            }

        def local(image: str, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            assert (image, args, kwargs["mounts"]) == (_IMAGE, argv, mounts)
            assert not (tmp_path / "a.obj").exists()
            return subprocess.CompletedProcess(args, 0, "local", "")

        monkeypatch.setattr(gust, "_exchange", exchange)
        monkeypatch.setattr(unshare, "run_unshare", local)
        result = run_toolchain(
            _SPEC,
            argv,
            workdir=tmp_path,
            mounts=mounts,
            image_id=_IMAGE,
            execution_backend="unshare",
            gust_files=(("a.c",), ("a.obj",)),
        )
        assert result.stdout == "local"

    @pytest.mark.parametrize(
        "argv",
        [
            ["/c", "../private.c"],
            ["/c", "a.c", "/link"],
            ["/c", "a.c", "@unknown.rsp"],
            ["/c", "a.c"],
        ],
    )
    def test_worker_rejects_unsafe_or_uninstalled_action(
        self, argv: list[str], tmp_path: Path
    ) -> None:
        action = {
            "version": 1,
            "profile": _SPEC.name,
            "image": _IMAGE,
            "runner": "wine",
            "argv": argv,
            "timeout_ms": 5000,
            "inputs": {"a.c": base64.b64encode(b"int a;").decode()},
            "outputs": ["a.obj"],
        }
        result = subprocess.run(
            [sys.executable, "-m", "rebrew.compiler.gust_worker"],
            input=gust.frame(action),
            capture_output=True,
            check=True,
            timeout=10,
            env={"XDG_CACHE_HOME": str(tmp_path)},
        )
        assert json.loads(result.stdout) == {"decision": "local"}

    @pytest.mark.parametrize("failure", ["none", "mutated", "new_header", "external", "undeclared"])
    def test_reserved_project_closure(
        self, failure: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        work, project, sdk = (tmp_path / name for name in ("work", "project", "sdk"))
        for directory in (work, project / "src/sub", sdk):
            directory.mkdir(parents=True)
        monkeypatch.setattr(gust, "PROJECT_ROOT", str(project))
        monkeypatch.setenv("GUST_REBREW_SOCKET", str(tmp_path / "gust.sock"))
        (work / "a.c").write_bytes(b'#include "a.h"\n#include <sdk.h>\nint a;')
        header = project / "src/sub/a.h"
        header.write_bytes(b'#include "../b.h"\n#if 0\n#include "optional.h"\n#endif\n')
        (project / "src/b.h").write_bytes(b"/* transitive */")
        (project / "src/unread.h").write_bytes(b"/* not a dependency */")
        (sdk / "sdk.h").write_bytes(b"/* image input */")
        (project / "rebrew-functions.toml").write_bytes(b"private")
        (project / "src/sub/forced.h").write_bytes(b"/* forced */")
        argv = ["/c", f"/I{project}/src/sub", "/FIforced.h", "a.c"]
        if failure == "external":
            (tmp_path / "private.h").write_bytes(b"private")
            (project / "src/b.h").unlink()
            (project / "src/b.h").symlink_to(tmp_path / "private.h")
        elif failure == "undeclared":
            argv.insert(1, "/I/absolute/elsewhere")

        def exchange(address: str, action: dict[str, Any]) -> Any:
            assert failure in ("none", "mutated", "new_header")
            files, headers = gust.validate_action(action)
            assert action["version"] == 2
            assert action["argv"] == argv
            assert set(files) == {"a.c"}
            assert set(headers) == {"src/sub/a.h", "src/b.h", "src/sub/forced.h"}
            if failure == "mutated":
                header.write_bytes(b"/* changed while running */")
            if failure == "new_header":
                (project / "src/sub/optional.h").write_bytes(b"/* new search winner */")
            return {
                "decision": "compiled",
                "image": _IMAGE,
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "outputs": {"a.obj": gust.output_record(b"obj")},
            }

        monkeypatch.setattr(gust, "_exchange", exchange)
        result = gust.try_compile(
            profile=_SPEC.name,
            image=_IMAGE,
            runner="wine",
            argv=argv,
            timeout=5,
            workdir=work,
            sources=("a.c",),
            outputs=("a.obj",),
            epoch=None,
            sdk=sdk,
        )
        assert (result is not None) == (failure == "none")
        assert (work / "a.obj").exists() == (failure == "none")

    def test_opted_in_batch_has_same_argv_on_local_fallback_and_worker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "ordinary-checkout"
        src = root / "src"
        src.mkdir(parents=True)
        (src / "needed.h").write_text("#define N 7\n")
        (src / "unrelated.h").write_text("#define SECRET 0\n")
        (root / "original").mkdir()
        (root / "original" / "reference.exe").write_bytes(b"private fixture")
        (root / "rebrew-functions.toml").write_text("# private fixture metadata\n")
        image_root = tmp_path / "image"
        sdk = image_root / "opt/msvc6.0-sp5/VC98/Include"
        sdk.mkdir(parents=True)
        monkeypatch.setattr(unshare, "prepared_rootfs", lambda _tag, _image: image_root)
        monkeypatch.setenv("REBREW_RUNNER", "wine")
        flags = ["/nologo", "/I", str(src), "/D", "FLAG=1"]
        mounts = [(str(root), str(root)), (str(src), str(src))]
        argv = ["/nologo", "/I", f"{gust.PROJECT_ROOT}/src", "/D", "FLAG=1", "/c", "a.c", "b.c"]
        seen: list[list[str]] = []

        def local(image: str, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            assert image == _IMAGE
            assert kwargs["mounts"] == [(str(root), gust.PROJECT_ROOT)]
            assert kwargs["private_work"] is True
            seen.append(args)
            for name in ("a.obj", "b.obj"):
                (kwargs["workdir"] / name).write_bytes(b"same object")
            return subprocess.CompletedProcess(args, 0, "", "")

        def compile_batch(label: str) -> dict[str, bytes]:
            work = tmp_path / label
            work.mkdir()
            for name in ("a.c", "b.c"):
                (work / name).write_text('#include "needed.h"\nint v;\n')
            objs, err = compile_batch_objs(
                _SPEC,
                ["a.c", "b.c"],
                flags,
                work,
                mounts,
                5,
                image_id=_IMAGE,
                execution_backend="unshare",
                gust_project_root=root,
            )
            assert err == ""
            return {name: Path(path).read_bytes() for name, path in objs.items()}

        monkeypatch.setattr(unshare, "run_unshare", local)
        monkeypatch.delenv("GUST_REBREW_SOCKET", raising=False)
        plain = compile_batch("plain")
        monkeypatch.setenv("GUST_REBREW_SOCKET", "/unused.sock")

        def exchange(_address: str, action: dict[str, Any]) -> Any:
            assert action["version"] == 2
            assert action["argv"] == argv
            assert str(root).encode() not in gust.frame(action)
            assert set(action["project_inputs"]) == {"src/needed.h"}
            assert set(action["inputs"]) == {"a.c", "b.c"}
            if len(seen) == 1:
                return {"decision": "local"}
            return {
                "decision": "compiled",
                "image": _IMAGE,
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "outputs": {
                    name: gust.output_record(b"same object") for name in ("a.obj", "b.obj")
                },
            }

        monkeypatch.setattr(gust, "_exchange", exchange)
        assert plain == compile_batch("decline") == compile_batch("remote")
        assert len(plain) == 2
        assert seen == [argv, argv]

    @pytest.mark.parametrize("case", ["external", "alias", "unsupported"])
    def test_guest_mapping_refuses_unknown_paths(self, tmp_path: Path, case: str) -> None:
        root = tmp_path / "checkout"
        root.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        flags = ["/nologo", "/I" + str(root)]
        mounts = [(str(root), str(root))]
        if case == "external":
            flags.append("/I" + str(outside))
            mounts.append((str(outside), str(outside)))
        elif case == "alias":
            alias = root / "alias"
            alias.symlink_to(outside, target_is_directory=True)
            flags.append("/I" + str(alias))
        else:
            flags.append("/Faout.asm")
        assert gust.map_project_mounts(root, flags, mounts) is None

    def test_host_path_in_staged_input_stays_local(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root, work, sdk = (tmp_path / name for name in ("checkout", "work", "sdk"))
        for directory in (root, work, sdk):
            directory.mkdir()
        (work / "a.c").write_text(f'const char *name = "{root}";')
        monkeypatch.setenv("GUST_REBREW_SOCKET", "/unused.sock")
        monkeypatch.setattr(gust, "_exchange", lambda *_: pytest.fail("host path must stay local"))
        assert (
            gust.try_compile(
                profile=_SPEC.name,
                image=_IMAGE,
                runner="wine",
                argv=["/c", "a.c"],
                timeout=5,
                workdir=work,
                sources=("a.c",),
                outputs=("a.obj",),
                epoch=None,
                sdk=sdk,
                project_root=root,
            )
            is None
        )

    def test_project_config_opt_in_changes_verification_identity(self, tmp_path: Path) -> None:
        from rebrew.config import load_config
        from rebrew.verify.hash import compiler_config_hash

        config = tmp_path / "rebrew-project.toml"
        base = (
            '[targets.fixture]\nbinary = "fixture.exe"\n[compiler]\nexecution_backend = "unshare"\n'
        )
        config.write_text(base)
        plain = load_config(tmp_path, target="fixture")
        config.write_text(base + "gust_guest_root = true\n")
        opted_in = load_config(tmp_path, target="fixture")
        assert not plain.gust_guest_root
        assert opted_in.gust_guest_root
        assert compiler_config_hash(plain) != compiler_config_hash(opted_in)

    @pytest.mark.parametrize("opt_in", [False, True])
    def test_single_compile_preserves_opt_in_and_default_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, opt_in: bool
    ) -> None:
        from rebrew.compiler import compile as compiler
        from rebrew.config import load_config

        root = tmp_path / "ordinary-checkout"
        src = root / "src"
        src.mkdir(parents=True)
        unit = src / "unit.c"
        unit.write_text("int unit;\n")
        (root / "rebrew-project.toml").write_text(
            '[targets.fixture]\nbinary = "fixture.exe"\nreversed_dir = "src"\n'
            '[compiler]\nexecution_backend = "unshare"\nprofile = "msvc-6.0-sp5"\nincludes = "src"\n'
            f"gust_guest_root = {str(opt_in).lower()}\n"
        )
        cfg = load_config(root, target="fixture")
        work = tmp_path / "stage"
        work.mkdir()

        def local(image: str, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            assert image == _IMAGE
            expected = f"{gust.PROJECT_ROOT}/src" if opt_in else str(src)
            assert f"/I{expected}" in args
            if opt_in:
                assert kwargs["mounts"] == [(str(root), gust.PROJECT_ROOT)]
                assert kwargs["private_work"]
            else:
                assert (str(root), str(root)) in kwargs["mounts"]
                assert "private_work" not in kwargs
            (work / "unit.obj").write_bytes(b"fixture")
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(compiler, "unshare_image_id", lambda _tag: _IMAGE)
        monkeypatch.setattr(unshare, "run_unshare", local)
        monkeypatch.delenv("GUST_REBREW_SOCKET", raising=False)
        obj, error = compiler.compile_to_obj(cfg, unit, "/O2", work, use_cache=False)
        assert not error and obj is not None
        assert Path(obj).read_bytes() == b"fixture"
