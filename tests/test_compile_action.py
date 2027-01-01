"""Compile actions offered to an outer accelerator (``rebrew.compiler.action``).

A synthetic accelerator listens on a Unix socket and a synthetic native runner
stands in for the sandbox: no image, compiler or network is used.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import subprocess
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from rebrew.app import main as app_main
from rebrew.buildsys import cmake_tc
from rebrew.compiler import action, unshare
from rebrew.compiler.compile import compile_batch_objs
from rebrew.compiler.toolchain import TOOLCHAINS, run_toolchain
from rebrew.config.env import env_knob_errors

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED"), reason="the unshare backend is Linux-only"
)

_IMAGE = "sha256:" + "a" * 64
_SPEC = TOOLCHAINS["msvc-6.0"]
_Reply = Callable[[dict[str, Any]], Any]


def _executed(request: dict[str, Any], **changes: Any) -> dict[str, Any]:
    data = b"remote object"
    record = {
        "data": base64.b64encode(data).decode("ascii"),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    return {
        "version": 1,
        "decision": "executed",
        "image": request["image"],
        "exit_code": 0,
        "stdout": "a.c\r\nremote warning\r\n",
        "stderr": "",
        "outputs": dict.fromkeys(request["outputs"], record),
        **changes,
    }


class _Accelerator:
    """Answers each connection with *reply*; ``bytes`` are sent as they are."""

    def __init__(self, address: Path) -> None:
        self.reply: _Reply = _executed
        self.requests: list[dict[str, Any]] = []
        self.connections = 0
        self.closed = threading.Event()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(address))
        self._listener.listen()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            self.connections += 1
            with connection, connection.makefile("rb") as stream:
                line = stream.readline()
                if not line:
                    continue
                request = json.loads(line)
                self.requests.append(request)
                answer = self.reply(request)
                if answer is None:  # hold the connection until the client leaves
                    if not stream.read():
                        self.closed.set()
                    continue
                if not isinstance(answer, bytes):
                    answer = json.dumps(answer).encode() + b"\n"
                connection.sendall(answer)

    def close(self) -> None:
        # shutdown wakes the blocked accept; close alone does not.
        self._listener.shutdown(socket.SHUT_RDWR)
        self._listener.close()
        self._thread.join(timeout=30)
        assert not self._thread.is_alive()


class _Project:
    """A project, a synthetic image export and a recording native runner."""

    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root = root / "proj"
        self.build = self.root / "build"
        (self.build / "obj").mkdir(parents=True)
        (self.root / "include").mkdir()
        (self.root / "rebrew-project.toml").write_text(
            '[compiler]\nprofile = "msvc-6.0"\nexecution_backend = "unshare"\n', encoding="utf-8"
        )
        self.source = self.root / "a.c"
        self.source.write_text('#include <sdk.h>\n#include "p.h"\n', encoding="utf-8")
        self.header = self.root / "include" / "p.h"
        self.header.write_text("#define P 1\n", encoding="utf-8")
        self.sdk = root / "rootfs/opt/msvc6.0/VC98/Include"
        self.sdk.mkdir(parents=True)
        (self.sdk / "sdk.h").write_text("int sdk;\n", encoding="utf-8")
        self.native: list[list[str]] = []
        self.image_env: dict[str, str] = {}
        action._image_headers.cache_clear()
        monkeypatch.chdir(self.build)
        monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
        monkeypatch.delenv("REBREW_RUNNER", raising=False)
        monkeypatch.setattr(
            action,
            "prepared_image",
            lambda _image, env: (root / "rootfs", {**self.image_env, **env}),
        )
        monkeypatch.setattr(unshare, "run_unshare", self._run_native)

    def _run_native(
        self, _image: str, args: list[str], *, workdir: Path, **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        self.native.append(args)
        self.objfile.write_bytes(b"native object")
        return subprocess.CompletedProcess(args, 0, "native\n", "")

    @property
    def objfile(self) -> Path:
        return self.build / "obj" / "a.obj"

    def drive(self, *flags: str, mode: str = "cl") -> int:
        include = f"/I{self.root / 'include'}"
        args = ["/nologo", "/c", include, "/Foobj/a.obj", "/Fdobj/", *flags, str(self.source)]
        return cmake_tc._unshare_run(_SPEC, mode, args, image_id=_IMAGE)


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Project:
    return _Project(tmp_path, monkeypatch)


@pytest.fixture
def accelerator(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Accelerator]:
    # A pytest temp path can pass the 107-byte socket limit; a relative one cannot be configured.
    link = Path("/tmp") / f"rebrew-act-{os.getpid()}"
    link.unlink(missing_ok=True)
    link.symlink_to(tmp_path)
    server = _Accelerator(link / "s")
    monkeypatch.setenv(action.ACTION_ENV, str(link / "s"))
    try:
        yield server
    finally:
        server.close()
        link.unlink()


class TestCmakeDriver:
    def test_accepted_action_replaces_the_native_run(
        self, project: _Project, accelerator: _Accelerator, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert project.drive("/Z7") == 0
        assert project.native == []
        assert project.objfile.read_bytes() == b"remote object"
        assert capsys.readouterr().out == "a.c\nremote warning\n"
        (request,) = accelerator.requests
        root = str(project.root)
        assert request["protocol"] == "rebrew-compile-action"
        assert request["version"] == 1
        assert request["toolchain"] == "msvc-6.0"
        assert request["image"] == _IMAGE
        assert request["runner"] == "wine"
        assert request["argv"][:2] == ["/usr/bin/wine", "/opt/msvc6.0/VC98/Bin/CL.EXE"]
        assert request["argv"][-1] == "Z:" + str(project.source).replace("/", "\\")
        assert request["env"]["INCLUDE"] == r"Z:\opt\msvc6.0\VC98\Include"
        assert request["cwd"] == f"{root}/build"
        assert request["project_root"] == str(root)
        assert request["timeout_ms"] == 3_600_000
        assert request["outputs"] == [f"{root}/build/obj/a.obj"]
        assert request["directories"] == [f"{root}/build", f"{root}/build/obj", f"{root}/include"]
        assert request["inputs"] == {
            str(path): {
                "host": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "size": path.stat().st_size,
            }
            for path in (project.source, project.header)
        }

    @pytest.mark.parametrize(
        "reply",
        [
            lambda _: {"version": 1, "decision": "local", "reason": "no worker"},
            lambda r: _executed(r, version=2),
            lambda r: _executed(r, image="sha256:" + "b" * 64),
            lambda r: _executed(r, exit_code=2),
            lambda r: _executed(r, exit_code=True),
            lambda r: _executed(r, outputs={}),
            lambda r: _executed(r, outputs={**_executed(r)["outputs"], "/etc/x": {}}),
            lambda r: _executed(
                r, outputs={name: {"data": "QQ==", "sha256": "0" * 64} for name in r["outputs"]}
            ),
            lambda r: _executed(r, stdout=None),
            lambda _: b"",
            lambda _: b'{"version": 1, "decis',
            lambda _: b"not json\n",
            lambda _: b"[]\n",
        ],
    )
    def test_any_other_answer_runs_natively(
        self,
        project: _Project,
        accelerator: _Accelerator,
        capsys: pytest.CaptureFixture[str],
        reply: _Reply,
    ) -> None:
        accelerator.reply = reply
        assert project.drive() == 0
        assert len(accelerator.requests) == 1
        assert len(project.native) == 1
        assert project.objfile.read_bytes() == b"native object"
        assert capsys.readouterr().out == "native\n"

    def test_unavailable_accelerator_runs_natively(
        self, project: _Project, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(action.ACTION_ENV, str(tmp_path / "absent"))
        assert project.drive() == 0
        assert len(project.native) == 1

    def test_socket_of_another_user_is_not_used(
        self, project: _Project, accelerator: _Accelerator, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(action, "_same_user", lambda _connection: False)
        assert project.drive() == 0
        assert accelerator.requests == []
        assert len(project.native) == 1

    def test_unset_socket_offers_nothing(
        self, project: _Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv(action.ACTION_ENV, raising=False)
        monkeypatch.setattr(action, "prepared_image", lambda *_: pytest.fail("offered"))
        assert project.drive() == 0
        assert len(project.native) == 1

    @pytest.mark.parametrize("name", ["source", "header"])
    def test_input_changed_during_the_action_runs_natively(
        self, project: _Project, accelerator: _Accelerator, name: str
    ) -> None:
        def reply(request: dict[str, Any]) -> dict[str, Any]:
            getattr(project, name).write_text("int changed;\n", encoding="utf-8")
            return _executed(request)

        accelerator.reply = reply
        assert project.drive() == 0
        assert project.objfile.read_bytes() == b"native object"

    def test_expired_action_closes_the_connection_and_runs_natively(
        self, project: _Project, accelerator: _Accelerator
    ) -> None:
        accelerator.reply = lambda _: None
        args = ["/c", str(project.source), f"/I{project.root / 'include'}", "/Foobj/a.obj"]
        result = run_toolchain(
            _SPEC,
            args,
            workdir=project.root,
            project_cwd=project.build,
            image_id=_IMAGE,
            execution_backend="unshare",
            timeout=1,
            compile_args=args,
        )
        assert result.stdout == "native\n"
        assert accelerator.closed.wait(timeout=30)

    def test_interrupt_closes_the_connection(
        self, project: _Project, accelerator: _Accelerator, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def interrupted(connection: socket.socket, request: bytes, _timeout: float) -> None:
            connection.sendall(request)
            raise KeyboardInterrupt

        accelerator.reply = lambda _: None
        monkeypatch.setattr(action, "_exchange", interrupted)
        with pytest.raises(KeyboardInterrupt):
            project.drive()
        assert accelerator.closed.wait(timeout=30)
        assert project.native == []

    def test_stock_cmake_release_flags_are_offered(
        self, project: _Project, accelerator: _Accelerator
    ) -> None:
        flags = ("/DWIN32", "/D_WINDOWS", "/Zm1000", "/O2", "/Ob2", "/DNDEBUG", "-MD")
        assert project.drive(*flags) == 0
        assert len(accelerator.requests) == 1

    @pytest.mark.parametrize(
        "flag",
        ["/Zi", "/ZI", "/Gm", "/Gi", "/Ycp.h", "/Yup.h", "/FAs", "/E", "/P", "/link", "/new"],
    )
    def test_unaccounted_flag_is_not_offered(
        self, project: _Project, accelerator: _Accelerator, flag: str
    ) -> None:
        assert project.drive(flag) == 0
        assert accelerator.connections == 0
        assert len(project.native) == 1

    def test_response_file_and_other_tools_are_not_offered(
        self, project: _Project, accelerator: _Accelerator
    ) -> None:
        (project.build / "f.rsp").write_text("/O2\n", encoding="utf-8")
        assert project.drive("@f.rsp") == 0
        assert cmake_tc._unshare_run(_SPEC, "link", ["a.obj"], image_id=_IMAGE) == 0
        assert accelerator.connections == 0

    def test_image_with_implicit_arguments_is_not_offered(
        self, project: _Project, accelerator: _Accelerator
    ) -> None:
        project.image_env = {"_CL_": "/FIhidden.h"}
        assert project.drive() == 0
        assert accelerator.requests == []

    def test_fast_driver_path_leaves_offers_to_the_full_driver(
        self, project: _Project, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(app_main, "_import_mod", lambda _name: pytest.fail("fast path taken"))
        monkeypatch.setenv(action.ACTION_ENV, "/run/a.sock")
        assert app_main._fast_build_driver("cl", ["/c", str(project.source)]) is False


class TestInputs:
    def test_project_header_shadowing_an_image_include_is_declared(
        self, project: _Project, accelerator: _Accelerator
    ) -> None:
        (project.sdk / "sdk.h").write_text("#include <inner.h>\n", encoding="utf-8")
        (project.sdk / "inner.h").write_text("", encoding="utf-8")
        shadow = project.root / "include" / "inner.h"
        shadow.write_text("int shadow;\n", encoding="utf-8")
        assert project.drive() == 0
        assert str(shadow) in accelerator.requests[0]["inputs"]

    def test_both_branches_of_a_conditional_are_declared(
        self, project: _Project, accelerator: _Accelerator
    ) -> None:
        project.source.write_text('#if 0\n#include "p.h"\n#endif\n', encoding="utf-8")
        assert project.drive() == 0
        assert str(project.header) in accelerator.requests[0]["inputs"]

    @pytest.mark.parametrize(
        "text",
        [
            "#define H <sdk.h>\n#include H\n",
            '#import "x.tlb"\n',
            '#pragma include_alias("a.h", "p.h")\n',
            '??=include "p.h"\n',
            "#include <afx.h>\n",
        ],
    )
    def test_uncertain_input_is_not_offered(
        self, project: _Project, accelerator: _Accelerator, text: str
    ) -> None:
        mfc = project.sdk.parent / "MFC"
        mfc.mkdir()
        (mfc / "afx.h").write_text("", encoding="utf-8")
        project.source.write_text(text, encoding="utf-8")
        assert project.drive() == 0
        assert accelerator.requests == []
        assert len(project.native) == 1

    def test_symlinked_header_is_not_offered(
        self, project: _Project, accelerator: _Accelerator
    ) -> None:
        project.header.rename(project.root / "real.h")
        project.header.symlink_to(project.root / "real.h")
        assert project.drive() == 0
        assert accelerator.requests == []


class TestVerify:
    def _batch(self, project: _Project, workdir: Path) -> tuple[dict[str, str], str]:
        include = project.root / "include"
        return compile_batch_objs(
            _SPEC,
            ["a.c", "b.c"],
            ["/nologo", "/O2", f"/I{include}"],
            workdir,
            [(str(project.root), str(project.root))],
            60,
            image_id=_IMAGE,
            execution_backend="unshare",
        )

    def test_batch_offers_guest_paths_of_the_private_workdir(
        self, project: _Project, accelerator: _Accelerator, tmp_path: Path
    ) -> None:
        workdir = tmp_path / "staged"
        workdir.mkdir()
        for name in ("a.c", "b.c"):
            (workdir / name).write_text('#include "p.h"\n', encoding="utf-8")
        objects, error = self._batch(project, workdir)
        assert error == ""
        assert {n: Path(p).read_bytes() for n, p in objects.items()} == {
            "a.c": b"remote object",
            "b.c": b"remote object",
        }
        assert project.native == []
        (request,) = accelerator.requests
        assert request["cwd"] == "/work"
        assert "project_root" not in request
        assert request["argv"][0] == "/usr/local/bin/cl"
        assert request["outputs"] == ["/work/a.obj", "/work/b.obj"]
        assert set(request["inputs"]) == {"/work/a.c", "/work/b.c", str(project.header)}
        assert request["inputs"]["/work/a.c"]["host"] == str(workdir / "a.c")

    def test_declined_batch_runs_natively(
        self, project: _Project, accelerator: _Accelerator, tmp_path: Path
    ) -> None:
        accelerator.reply = lambda _: {"version": 1, "decision": "local"}
        workdir = tmp_path / "staged"
        workdir.mkdir()
        for name in ("a.c", "b.c"):
            (workdir / name).write_text("", encoding="utf-8")
        self._batch(project, workdir)
        assert len(project.native) == 1

    def test_missing_mount_keeps_the_native_error(
        self, project: _Project, accelerator: _Accelerator, tmp_path: Path
    ) -> None:
        (project.root / "a.c").write_text("", encoding="utf-8")
        args = ["/c", "/Foa.obj", "a.c"]
        run_toolchain(
            _SPEC,
            args,
            workdir=project.root,
            mounts=[(str(tmp_path / "gone"), "/gone")],
            image_id=_IMAGE,
            execution_backend="unshare",
            compile_args=args,
        )
        assert accelerator.requests == []
        assert len(project.native) == 1


def test_socket_path_must_be_absolute() -> None:
    assert env_knob_errors({action.ACTION_ENV: "relative.sock"})
    assert not env_knob_errors({action.ACTION_ENV: "/run/a.sock"})
