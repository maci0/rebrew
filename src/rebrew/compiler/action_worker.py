"""Execute one compile action on a worker (``rebrew toolchain execute-action``).

The request comes from a trusted build launcher. It is still checked against
this host's own profile, image and environment, so a request that this Rebrew
would not have produced is declined rather than run. ``docs/COMPILE_ACTIONS.md``
specifies the messages and limits.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Annotated, Any
lazy import base64
lazy import hashlib
lazy import json
lazy import os
lazy import select
lazy import signal
lazy import stat
lazy import sys
lazy import threading

import msgspec
from msgspec import Meta

lazy from rebrew.compiler.action import (
    PROTOCOL,
    VERSION,
    KeepLocal,
    object_names,
    parse_command,
)
lazy from rebrew.compiler.temp_dirs import writable_temp_dir
lazy from rebrew.compiler.toolchain import (
    TOOLCHAINS,
    ToolchainSpec,
    image_compile_env,
    image_pe_runner,
    image_tool_command,
    unshare_command,
)
lazy from rebrew.compiler.unshare import (
    UnshareError,
    prepared_image,
    recorded_image_id,
    run_unshare,
)
lazy from rebrew.config import ConfigError
lazy from rebrew.utils import exit_for_signal, remove_tree

__all__ = ["execute", "serve_one"]

MAX_REQUEST = 32 * 1024 * 1024
MAX_INPUT = 8 * 1024 * 1024
MAX_OUTPUT_TOTAL = 40 * 1024 * 1024
_MAX_MOUNTS = 64

_GuestPath = Annotated[str, Meta(min_length=2, max_length=4096)]
_Text = Annotated[str, Meta(max_length=32768)]
_WINE_PATH = re.compile(r"(/I|/Fo|/Fd|)Z:(\\.*)", re.DOTALL)
#: Guest trees the sandbox mounts itself.
_RESERVED = ("/work", "/proc", "/dev", "/sys", "/opt/wineprefix", "/home/rebrew")


class _Input(msgspec.Struct):
    sha256: Annotated[str, Meta(pattern="^[0-9a-f]{64}$")]
    size: Annotated[int, Meta(ge=0, le=MAX_INPUT)]
    data: bytes  # base64 on the wire


class _Request(msgspec.Struct):
    protocol: str
    version: int
    toolchain: Annotated[str, Meta(max_length=128)]
    image: Annotated[str, Meta(pattern="^sha256:[0-9a-f]{64}$")]
    runner: str
    argv: Annotated[list[_Text], Meta(min_length=2, max_length=4096)]
    env: Annotated[dict[str, _Text], Meta(max_length=64)]
    cwd: str
    timeout_ms: Annotated[int, Meta(ge=1, le=3_600_000)]
    inputs: Annotated[dict[_GuestPath, _Input], Meta(min_length=1, max_length=4096)]
    directories: Annotated[list[_GuestPath], Meta(max_length=4096)]
    outputs: Annotated[list[_GuestPath], Meta(min_length=1, max_length=64)]
    project_root: _GuestPath | None = None

    @property
    def root(self) -> str:
        """The guest path of the writable mount."""
        return self.project_root or "/work"


def _guest_path(raw: str) -> PurePosixPath:
    """*raw* if it is an absolute canonical guest path."""
    if (
        not raw.startswith("/")
        or raw.startswith("//")
        or os.path.normpath(raw) != raw
        or not raw.isprintable()
        or any(c in raw for c in "\\:,")
        or any(len(part.encode()) > 255 for part in raw.split("/"))
    ):
        raise KeepLocal(f"unsupported guest path {raw!r}")
    return PurePosixPath(raw)


def _profile(request: _Request) -> tuple[ToolchainSpec, dict[str, str], Path]:
    """The local profile, run environment and image root, if all equal the request's."""
    spec = TOOLCHAINS.get(request.toolchain)
    if (
        spec is None
        or spec.withdrawn
        or spec.family != "msvc"
        or spec.runtime != "wine"
        or spec.bits not in (None, 32)
        or not (spec.image and spec.image.endswith("-win32"))
    ):
        raise KeepLocal(f"profile {request.toolchain!r} is not supported here")
    if recorded_image_id(spec.image) != request.image:
        raise KeepLocal(f"image {request.image} is not prepared for {spec.name}")
    # One action per process: these select what image_compile_env resolves.
    for name, value in (
        ("REBREW_RUNNER", request.env.get("REBREW_RUNNER")),
        ("SOURCE_DATE_EPOCH", request.env.get("SOURCE_DATE_EPOCH")),
        # The export exists; if it vanishes now, fail instead of fetching it.
        ("REBREW_CONTAINER_RUNTIME", "/bin/false"),
    ):
        os.environ.pop(name, None)
        if value is not None:
            os.environ[name] = value
    env = image_compile_env(spec)
    rootfs, complete = prepared_image(request.image, env)
    if complete != request.env or image_pe_runner(spec) != request.runner:
        raise KeepLocal("the environment differs from this host's for the profile")
    return spec, env, rootfs


def _expanded(argv: list[str], inputs: dict[str, _Input]) -> list[str]:
    """*argv* with Rebrew's response files (one argument per line) in place."""
    out: list[str] = []
    for arg in argv:
        if not arg.startswith("@"):
            out.append(arg)
            continue
        record = inputs.get(f"/work/{arg[1:]}")
        if record is None:
            raise KeepLocal(f"response file {arg[1:]!r} is not an input")
        lines = record.data.decode("utf-8").splitlines()
        if any(not line or line.startswith("@") or set(line) & set(' \t"') for line in lines):
            raise KeepLocal("unsupported response file")
        out.extend(lines)
    return out


def _check_project(request: _Request, rootfs: Path) -> None:
    """Refuse a project action whose paths are not all below its guest root."""
    root = _guest_path(request.root)
    if any(
        not _guest_path(name).is_relative_to(root)
        for name in (request.cwd, *request.directories, *request.inputs, *request.outputs)
    ):
        raise KeepLocal("a path outside the project root")
    if request.cwd not in request.directories:
        raise KeepLocal("cwd is not a declared directory")
    _check_absent(root, rootfs)


def _posix(arg: str) -> str:
    """*arg* with the ``Z:`` path the CMake driver wrote for Wine as a guest path."""
    match = _WINE_PATH.fullmatch(arg)
    return arg if match is None else match[1] + match[2].replace("\\", "/")


def _check_command(request: _Request, spec: ToolchainSpec, env: dict[str, str]) -> None:
    """Refuse an argv that is not this profile's compile-only command for the outputs."""
    if request.project_root is None:
        entrypoint, prefix = unshare_command(spec, [], env)
    else:
        if request.runner == "wibo" and "SOURCE_DATE_EPOCH" in env:
            raise KeepLocal("SOURCE_DATE_EPOCH clock requires the wine runner")
        entrypoint, prefix = image_tool_command(
            f"{spec.tool_root}/CL.EXE",
            wine=request.runner == "wine",
            fixed_clock="SOURCE_DATE_EPOCH" in env,
        )
    command = [entrypoint, *prefix]
    if request.argv[: len(command)] != command:
        raise KeepLocal("argv does not start with the profile's compiler")
    args = request.argv[len(command) :]
    if request.project_root is None:
        args = _expanded(args, request.inputs)
    else:
        args = [_posix(arg) for arg in args]
    parsed = parse_command(args)

    def absolute(raw: str) -> str:
        return os.path.normpath(raw if raw.startswith("/") else f"{request.cwd}/{raw}")

    if sorted(object_names(parsed, absolute)) != sorted(request.outputs):
        raise KeepLocal("outputs do not match the command")
    if request.project_root is None and any(
        str(_guest_path(name).parent) != "/work" for name in request.outputs
    ):
        raise KeepLocal("outputs outside /work")
    if any(absolute(source) not in request.inputs for source in parsed.sources):
        raise KeepLocal("a source is not an input")


def _check_absent(point: PurePosixPath, rootfs: Path) -> None:
    """Refuse a mount point that the sandbox or the image already has."""
    if any(point.is_relative_to(r) or PurePosixPath(r).is_relative_to(point) for r in _RESERVED):
        raise KeepLocal(f"{point} overlaps a sandbox directory")
    inside = rootfs / point.relative_to("/")
    if os.path.lexists(inside) or any(
        parent.is_symlink() for parent in inside.parents if parent.is_relative_to(rootfs)
    ):
        raise KeepLocal(f"{point} exists in the image")


def _mount_points(request: _Request, rootfs: Path) -> list[PurePosixPath]:
    """The outermost guest directories outside ``/work``; none may touch the image."""
    wanted = {_guest_path(name) for name in request.directories}
    wanted |= {_guest_path(name).parent for name in request.inputs}
    wanted = {path for path in wanted if not path.is_relative_to("/work")}
    points = sorted(p for p in wanted if not any(parent in wanted for parent in p.parents))
    if len(points) > _MAX_MOUNTS:
        raise KeepLocal(f"more than {_MAX_MOUNTS} separate directories")
    for point in points:
        _check_absent(point, rootfs)
    return points


def _stage(request: _Request, root: Path, points: list[PurePosixPath]) -> list[tuple[str, str]]:
    """Write the inputs below *root* and return the read-only mounts."""
    places = {PurePosixPath(request.root): root / "work"}
    places |= {point: root / f"mount{index}" for index, point in enumerate(points)}

    def local(raw: str) -> Path:
        path = PurePosixPath(raw)
        point = next(p for p in (path, *path.parents) if p in places)
        return places[point] / path.relative_to(point)

    for place in places.values():
        place.mkdir(mode=0o700)
    for name in request.directories:
        local(name).mkdir(parents=True, exist_ok=True)
    for name, record in request.inputs.items():
        _guest_path(name)
        if (
            len(record.data) != record.size
            or hashlib.sha256(record.data).hexdigest() != record.sha256
        ):
            raise KeepLocal(f"input {name} does not match its digest")
        path = local(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as handle:
            handle.write(record.data)
    return [(str(places[point]), str(point)) for point in points]


def _collect(request: _Request, workdir: Path) -> dict[str, dict[str, str]]:
    """The declared objects that exist, read without following a link."""
    outputs: dict[str, dict[str, str]] = {}
    budget = MAX_OUTPUT_TOTAL
    for name in request.outputs:
        path = workdir / PurePosixPath(name).relative_to(request.root)
        if path.parent.resolve() != path.parent:
            raise KeepLocal(f"output {name} is reached through a link")
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            continue
        with os.fdopen(descriptor, "rb") as handle:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise KeepLocal(f"output {name} is not a file")
            data = handle.read(budget + 1)
        budget -= len(data)
        if budget < 0:
            raise KeepLocal("the outputs are too large")
        outputs[name] = {
            "data": base64.b64encode(data).decode("ascii"),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    return outputs


def execute(line: bytes) -> dict[str, Any]:
    """Run the request in *line* and return the response; never raises for a bad request.

    Changes ``os.environ``, so a process runs one action.
    """
    try:
        if len(line) > MAX_REQUEST or not line.endswith(b"\n"):
            raise KeepLocal("oversize or incomplete request")
        request = msgspec.json.decode(line, type=_Request)
        if request.protocol != PROTOCOL or request.version != VERSION:
            raise KeepLocal("unknown protocol version")
        if request.project_root is None and request.cwd != "/work":
            raise KeepLocal("an action outside /work needs a project_root")
        spec, env, rootfs = _profile(request)
        points: list[PurePosixPath] = []
        if request.project_root is not None:
            _check_project(request, rootfs)
        else:
            points = _mount_points(request, rootfs)
        _check_command(request, spec, env)
        root = writable_temp_dir("rebrew_action_").resolve()
        try:
            mounts = _stage(request, root, points)
            project: dict[str, Any] = {}
            if request.project_root is not None:
                project = {
                    "guest_root": PurePosixPath(request.project_root),
                    "project_cwd": Path(request.cwd),
                }
            result = run_unshare(
                request.image,
                request.argv[1:],
                entrypoint=request.argv[0],
                workdir=root / "work",
                mounts=mounts,
                env=env,
                timeout=max(1, request.timeout_ms // 1000),
                **project,
            )
            outputs = _collect(request, root / "work")
        finally:
            remove_tree(root)
    except (ConfigError, OSError, RecursionError, UnshareError, ValueError) as exc:
        return {"version": VERSION, "decision": "local", "reason": str(exc)[:500]}
    return {
        "version": VERSION,
        "decision": "executed",
        "image": request.image,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "outputs": outputs,
    }


def _exit_when_reader_leaves(descriptor: int, answered: threading.Event) -> None:
    """End this process once nobody can read its answer (a dropped connection)."""
    poller = select.poll()
    poller.register(descriptor, 0)  # POLLERR and POLLHUP are always reported
    poller.poll()
    if not answered.is_set():
        os.kill(os.getpid(), signal.SIGTERM)


def serve_one() -> None:
    """Answer the request on standard input on standard output."""
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda received, _frame: exit_for_signal(128 + received))
    answered = threading.Event()
    threading.Thread(
        target=_exit_when_reader_leaves, args=(sys.stdout.fileno(), answered), daemon=True
    ).start()
    response = execute(sys.stdin.buffer.readline(MAX_REQUEST + 1))
    answered.set()
    sys.stdout.buffer.write(json.dumps(response).encode("ascii") + b"\n")
    sys.stdout.buffer.flush()
