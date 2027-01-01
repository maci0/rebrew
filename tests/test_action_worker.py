"""Worker side of compile actions (``rebrew toolchain execute-action``).

The image export and the sandbox are synthetic: no image, compiler or network.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from rebrew.compiler import action_worker, unshare
from rebrew.compiler.toolchain import TOOLCHAINS, image_compile_env, image_tool_command

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the unshare backend is Linux-only")

_IMAGE = "sha256:" + "a" * 64
_SPEC = TOOLCHAINS["msvc-6.0"]
_HEADER = "/home/dev/proj/include/p.h"


def _input(data: bytes) -> dict[str, Any]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "data": base64.b64encode(data).decode("ascii"),
    }


class _Worker:
    """A prepared synthetic image and a sandbox that records what it was given."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.rootfs = tmp_path / "rootfs"
        (self.rootfs / "opt/msvc6.0").mkdir(parents=True)
        (self.rootfs / "home").mkdir()
        (self.rootfs / "usr/bin").mkdir(parents=True)
        (self.rootfs / "bin").symlink_to("usr/bin")
        self.scratch = tmp_path / "scratch"
        self.scratch.mkdir()
        self.runs: list[dict[str, Any]] = []
        self.seen: dict[str, bytes] = {}
        self.returncode = 0
        self.link: str | None = None
        self.link_parent: Path | None = None
        # execute() edits these; setenv makes monkeypatch restore them.
        for name in ("REBREW_RUNNER", "SOURCE_DATE_EPOCH", "REBREW_CONTAINER_RUNTIME"):
            monkeypatch.setenv(name, "")
            monkeypatch.delenv(name)
        self.request: dict[str, Any] = {
            "protocol": "rebrew-compile-action",
            "version": 1,
            "toolchain": "msvc-6.0",
            "image": _IMAGE,
            "runner": "wine",
            "argv": ["/usr/local/bin/cl", "/nologo", "/c", "/I/home/dev/proj/include", "a.c"],
            "env": {"HOME": "/home/rebrew", **image_compile_env(_SPEC)},
            "cwd": "/work",
            "timeout_ms": 60_000,
            "inputs": {"/work/a.c": _input(b'#include "p.h"\n'), _HEADER: _input(b"int p;\n")},
            "directories": ["/home/dev/proj", "/home/dev/proj/include", "/work"],
            "outputs": ["/work/a.obj"],
        }

        def scratch_dir(prefix: str) -> Path:
            path = self.scratch / f"{prefix}{len(self.runs)}"
            path.mkdir()
            return path

        monkeypatch.setattr(action_worker, "recorded_image_id", lambda _tag: _IMAGE)
        monkeypatch.setattr(
            action_worker,
            "prepared_image",
            lambda _image, env: (self.rootfs, {"HOME": "/home/rebrew", **env}),
        )
        monkeypatch.setattr(action_worker, "writable_temp_dir", scratch_dir)
        monkeypatch.setattr(action_worker, "run_unshare", self._run)

    def _run(
        self,
        image: str,
        args: list[str],
        *,
        workdir: Path,
        mounts: list[tuple[str, str]],
        **kw: Any,
    ) -> subprocess.CompletedProcess[str]:
        self.runs.append({"image": image, "args": args, "mounts": mounts, **kw})
        root = str(kw.get("guest_root") or "/work")
        for host, guest in [(str(workdir), root), *mounts]:
            for path in Path(host).rglob("*"):
                if path.is_file():
                    self.seen[f"{guest}/{path.relative_to(host)}"] = path.read_bytes()
        output = workdir / Path(self.request["outputs"][0]).relative_to(root)
        if self.link is not None:
            output.symlink_to(self.link)
        elif self.link_parent is not None:
            output.parent.rmdir()
            output.parent.symlink_to(self.link_parent)
        elif self.returncode == 0:
            output.write_bytes(b"object")
        return subprocess.CompletedProcess(args, self.returncode, "a.c\n", "note\n")

    def execute(self) -> dict[str, Any]:
        return action_worker.execute(json.dumps(self.request).encode() + b"\n")

    def declined(self) -> str:
        response = self.execute()
        assert response["decision"] == "local", response
        assert self.runs == []
        assert list(self.scratch.iterdir()) == []
        return response["reason"]


@pytest.fixture
def worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Worker:
    return _Worker(tmp_path, monkeypatch)


class TestExecute:
    def test_runs_declared_inputs_at_their_guest_paths(self, worker: _Worker) -> None:
        response = worker.execute()
        assert response == {
            "version": 1,
            "decision": "executed",
            "image": _IMAGE,
            "exit_code": 0,
            "stdout": "a.c\n",
            "stderr": "note\n",
            "outputs": {
                "/work/a.obj": {
                    "data": base64.b64encode(b"object").decode("ascii"),
                    "sha256": hashlib.sha256(b"object").hexdigest(),
                }
            },
        }
        (run,) = worker.runs
        assert run["image"] == _IMAGE
        assert run["entrypoint"] == "/usr/local/bin/cl"
        assert run["args"] == worker.request["argv"][1:]
        assert run["timeout"] == 60
        # One read-only mount for the project; its host side is not the client's path.
        ((host, guest),) = run["mounts"]
        assert guest == "/home/dev/proj"
        assert Path(host).parent.parent == worker.scratch
        assert worker.seen == {"/work/a.c": b'#include "p.h"\n', _HEADER: b"int p;\n"}
        assert list(worker.scratch.iterdir()) == []

    def test_failed_compile_is_returned_without_objects(self, worker: _Worker) -> None:
        worker.returncode = 2
        response = worker.execute()
        assert (response["decision"], response["exit_code"]) == ("executed", 2)
        assert response["outputs"] == {}

    def test_batch_response_file(self, worker: _Worker) -> None:
        worker.request["argv"] = ["/usr/local/bin/cl", "/c", "a.c", "@rebrew-batch.rsp"]
        worker.request["inputs"]["/work/b.c"] = _input(b"")
        worker.request["inputs"]["/work/rebrew-batch.rsp"] = _input(b"b.c\n")
        worker.request["outputs"] = ["/work/a.obj", "/work/b.obj"]
        assert worker.execute()["decision"] == "executed"

    def test_wibo_command(self, worker: _Worker, monkeypatch: pytest.MonkeyPatch) -> None:
        worker.request["runner"] = "wibo"
        worker.request["env"]["REBREW_RUNNER"] = "wibo"
        assert "argv" in worker.declined()
        compiler = "/opt/msvc6.0/VC98/Bin/CL.EXE"
        worker.request["argv"][:1] = ["/usr/local/bin/wibo", compiler]
        assert worker.execute()["decision"] == "executed"

    def test_epoch_comes_from_the_request(
        self, worker: _Worker, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "5")
        worker.request["env"]["SOURCE_DATE_EPOCH"] = "1071482016"
        assert worker.execute()["decision"] == "executed"
        assert worker.runs[0]["env"]["SOURCE_DATE_EPOCH"] == "1071482016"

    def test_output_link_is_not_followed(self, worker: _Worker, tmp_path: Path) -> None:
        (tmp_path / "secret").write_text("x", encoding="utf-8")
        worker.link = str(tmp_path / "secret")
        assert worker.execute()["decision"] == "local"
        assert list(worker.scratch.iterdir()) == []

    def test_sandbox_failure_is_a_decline(
        self, worker: _Worker, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(*_args: object, **_kwargs: object) -> None:
            raise unshare.UnshareError("no user namespaces")

        monkeypatch.setattr(action_worker, "run_unshare", fail)
        assert worker.declined() == "no user namespaces"


class TestDeclined:
    @pytest.mark.parametrize(
        ("changes", "reason"),
        [
            ({"version": 2}, "protocol version"),
            ({"protocol": "other"}, "protocol version"),
            ({"cwd": "/home/dev/proj/build"}, "project_root"),
            ({"toolchain": "borland-5.0"}, "not supported"),
            ({"toolchain": "nope"}, "not supported"),
            ({"image": "sha256:" + "b" * 64}, "not prepared"),
            ({"image": "rebrew/msvc:6.0-win32"}, "image"),
            ({"runner": "zine"}, "environment"),
            ({"timeout_ms": 3_600_001}, "timeout_ms"),
            ({"timeout_ms": 0}, "timeout_ms"),
            ({"outputs": ["/work/b.obj"]}, "outputs"),
            ({"outputs": []}, "outputs"),
            ({"inputs": {}}, "inputs"),
            ({"directories": ["/etc"]}, "exists in the image"),
            ({"directories": ["/usr/bin/x"]}, None),
            ({"directories": ["/bin/x"]}, "exists in the image"),
            ({"directories": ["/home"]}, "overlaps"),
            ({"directories": ["/opt/wineprefix/x"]}, "overlaps"),
            ({"directories": ["/home/dev/../../etc"]}, "guest path"),
            ({"directories": ["relative"]}, "guest path"),
            ({"directories": [f"/d{i}" for i in range(65)]}, "separate directories"),
        ],
    )
    def test_request_field(
        self, worker: _Worker, changes: dict[str, Any], reason: str | None
    ) -> None:
        (worker.rootfs / "etc").mkdir()
        worker.request.update(changes)
        if reason is None:  # an absent path below an image directory is only a guest mount
            assert worker.execute()["decision"] == "executed"
        else:
            assert reason in worker.declined()

    @pytest.mark.parametrize("name", ["PATH", "WINEDLLOVERRIDES", "_CL_"])
    def test_environment_must_equal_the_hosts(self, worker: _Worker, name: str) -> None:
        worker.request["env"][name] = "x"
        assert "environment" in worker.declined()

    @pytest.mark.parametrize(
        "argv",
        [
            ["/bin/sh", "-c", "id"],
            ["/usr/local/bin/cl", "a.c"],
            ["/usr/local/bin/cl", "/c", "/Zi", "a.c"],
            ["/usr/local/bin/cl", "/c", "/Fo/home/dev/proj/a.obj", "a.c"],
            ["/usr/local/bin/cl", "/c", "a.c", "@missing.rsp"],
            ["/usr/local/bin/cl", "/c", "/work/sub/a.c"],
        ],
    )
    def test_command(self, worker: _Worker, argv: list[str]) -> None:
        worker.request["argv"] = argv
        worker.declined()

    @pytest.mark.parametrize("change", [{"sha256": "0" * 64}, {"size": 1}, {"data": "!"}])
    def test_input_digest(self, worker: _Worker, change: dict[str, Any]) -> None:
        worker.request["inputs"]["/work/a.c"].update(change)
        worker.declined()

    def test_input_path_cannot_leave_its_mount(self, worker: _Worker) -> None:
        worker.request["inputs"]["/work/../x"] = _input(b"")
        assert "guest path" in worker.declined()

    @pytest.mark.parametrize("line", [b"", b"{}\n", b"[]\n", b"not json\n", b'{"version": 1'])
    def test_malformed_line(self, worker: _Worker, line: bytes) -> None:
        assert action_worker.execute(line)["decision"] == "local"

    def test_oversize_line(self, worker: _Worker, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(action_worker, "MAX_REQUEST", 100)
        assert "oversize" in worker.declined()


_ROOT = "/home/dev/proj"
_WINE_CL = ["/usr/bin/wine", "/opt/msvc6.0/VC98/Bin/CL.EXE"]


@pytest.fixture
def project(worker: _Worker) -> _Worker:
    """A CMake driver action, with the ``Z:`` paths the driver writes."""
    worker.request.update(
        project_root=_ROOT,
        cwd=f"{_ROOT}/build",
        argv=[
            *_WINE_CL,
            "/nologo",
            "/c",
            r"/IZ:\home\dev\proj\include",
            r"/FoZ:\home\dev\proj\build\obj\a.obj",
            "/Fdobj/",
            r"Z:\home\dev\proj\a.c",
        ],
        inputs={f"{_ROOT}/a.c": _input(b'#include "p.h"\n'), _HEADER: _input(b"int p;\n")},
        directories=[f"{_ROOT}/build", f"{_ROOT}/build/obj", f"{_ROOT}/include"],
        outputs=[f"{_ROOT}/build/obj/a.obj"],
    )
    return worker


class TestProject:
    def test_staged_at_the_declared_root(self, project: _Worker) -> None:
        response = project.execute()
        assert response["decision"] == "executed", response
        assert list(response["outputs"]) == [f"{_ROOT}/build/obj/a.obj"]
        (run,) = project.runs
        assert str(run["guest_root"]) == _ROOT
        assert str(run["project_cwd"]) == f"{_ROOT}/build"
        assert run["mounts"] == []
        assert "session" not in run
        assert [run["entrypoint"], *run["args"]] == project.request["argv"]
        assert project.seen == {f"{_ROOT}/a.c": b'#include "p.h"\n', _HEADER: b"int p;\n"}
        assert not os.path.lexists(_ROOT)
        assert list(project.scratch.iterdir()) == []

    def test_clock_command(self, project: _Worker) -> None:
        project.request["env"]["SOURCE_DATE_EPOCH"] = "1071482016"
        assert "argv" in project.declined()
        project.request["argv"].insert(0, "/usr/local/bin/rebrew-clock")
        assert project.execute()["decision"] == "executed"

    def test_wibo_command(self, project: _Worker) -> None:
        project.request["runner"] = "wibo"
        project.request["env"]["REBREW_RUNNER"] = "wibo"
        assert "argv" in project.declined()
        entrypoint, prefix = image_tool_command(_WINE_CL[1], wine=False, fixed_clock=False)
        project.request["argv"][:2] = [entrypoint, *prefix]
        project.request["env"]["SOURCE_DATE_EPOCH"] = "1071482016"
        assert "clock" in project.declined()
        del project.request["env"]["SOURCE_DATE_EPOCH"]
        assert project.execute()["decision"] == "executed"

    def test_output_directory_link_is_not_followed(self, project: _Worker, tmp_path: Path) -> None:
        (tmp_path / "a.obj").write_text("secret", encoding="utf-8")
        project.link_parent = tmp_path
        response = project.execute()
        assert response["decision"] == "local"
        assert "through a link" in response["reason"]

    @pytest.mark.parametrize(
        ("changes", "reason"),
        [
            ({"project_root": None}, "project_root"),
            ({"project_root": "/home/dev/proj/build"}, "outside the project root"),
            ({"project_root": "/home/dev/../dev/proj"}, "guest path"),
            ({"project_root": "home"}, "guest path"),
            ({"project_root": "/home"}, "overlaps"),
            ({"cwd": "/home/dev"}, "outside the project root"),
            ({"cwd": "/work"}, "outside the project root"),
            ({"cwd": "/home/dev/proj/other"}, "declared directory"),
            ({"outputs": ["/home/dev/a.obj"]}, "outside the project root"),
            ({"outputs": ["/home/dev/proj/a.obj"]}, "outputs do not match"),
        ],
    )
    def test_declined_field(self, project: _Worker, changes: dict[str, Any], reason: str) -> None:
        project.request.update(changes)
        assert reason in project.declined()

    def test_root_in_the_image(self, project: _Worker) -> None:
        (project.rootfs / "home/dev/proj").mkdir(parents=True)
        assert "exists in the image" in project.declined()

    @pytest.mark.parametrize("kind", ["inputs", "directories"])
    def test_path_outside_the_root(self, project: _Worker, kind: str) -> None:
        if kind == "inputs":
            project.request["inputs"]["/home/dev/other.h"] = _input(b"")
        else:
            project.request["directories"].append("/home/dev/projother")
        assert "outside the project root" in project.declined()

    @pytest.mark.parametrize(
        "argv",
        [
            ["/usr/local/bin/cl", "/c", "a.c"],
            ["/usr/bin/wine", "/opt/msvc6.0/VC98/Bin/LINK.EXE", "/c", "a.c"],
            [*_WINE_CL, "/c", "@args.rsp"],
            [*_WINE_CL, r"Z:\home\dev\proj\a.c"],
            [*_WINE_CL, "/c", r"/FoZ:\home\dev\a.obj", r"Z:\home\dev\proj\a.c"],
        ],
    )
    def test_declined_command(self, project: _Worker, argv: list[str]) -> None:
        project.request["argv"] = argv
        project.declined()


#: Serves one action whose "sandbox" is a child that outlives any test, and
#: names that child and the scratch directory in the file argv[1].
_BLOCKED = """
import sys
from pathlib import Path
from rebrew.compiler import action_worker
from rebrew.utils import run_process_group

def execute(line):
    root = Path(sys.argv[1] + ".scratch")
    root.mkdir()
    try:
        script = 'echo $$ > "$0.new"; mv "$0.new" "$0"; exec sleep 600'
        run_process_group(["/bin/sh", "-c", script, sys.argv[1]], timeout=600)
    finally:
        root.rmdir()

action_worker.execute = execute
action_worker.serve_one()
"""


@pytest.mark.parametrize("how", ["reader leaves", "SIGTERM", "SIGHUP"])
def test_cancellation_stops_the_run_and_cleans_up(tmp_path: Path, how: str) -> None:
    marker = tmp_path / "pid"
    process = subprocess.Popen(
        [sys.executable, "-c", _BLOCKED, str(marker)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    try:
        process.stdin.write(b"{}\n")
        process.stdin.close()  # a client may close its side right after the request
        deadline = time.monotonic() + 60
        while not marker.exists():
            assert process.poll() is None
            assert time.monotonic() < deadline
            time.sleep(0.01)
        child = int(marker.read_text(encoding="utf-8"))
        if how == "reader leaves":
            process.stdout.close()
            expected = signal.SIGTERM
        else:
            expected = getattr(signal, how)
            process.send_signal(expected)
        assert process.wait(timeout=60) == 128 + expected
    finally:
        process.kill()
        process.wait(timeout=60)
        process.stdout.close()
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)
    assert not Path(f"{marker}.scratch").exists()
