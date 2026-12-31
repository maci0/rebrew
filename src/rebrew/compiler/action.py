"""Offer resolved compile-only actions to an outer build accelerator.

A launcher that wraps a Rebrew command sets :data:`ACTION_ENV` to its private
Unix socket. Each eligible compile on the ``unshare`` backend is then described
exactly (image, argv, environment, guest paths, input digests, outputs) and
offered there. The native path runs whenever the offer is not answered with a
complete successful result, so failures and their diagnostics are always its
own. ``docs/COMPILE_ACTIONS.md`` specifies the messages.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
lazy import base64
lazy import hashlib
lazy import json
lazy import logging
lazy import os
lazy import re
lazy import socket
lazy import struct
lazy import subprocess
lazy import time
lazy from collections.abc import Callable
lazy from typing import Any

from rebrew.errors import RebrewError
lazy from rebrew.compiler.cache import scan_include_closure
lazy from rebrew.compiler.unshare import UnshareError, prepared_image
lazy from rebrew.utils import atomic_write_bytes, fold_ident

__all__ = [
    "ACTION_ENV",
    "PROTOCOL",
    "VERSION",
    "CommandLine",
    "KeepLocal",
    "ResolvedCompile",
    "action_socket",
    "object_names",
    "offer_compile",
    "parse_command",
]

#: Names the accelerator's socket. Set by the launcher for its own child
#: process tree, never by a project.
ACTION_ENV = "REBREW_ACTION_SOCKET"
PROTOCOL = "rebrew-compile-action"
VERSION = 1
_MAX_REQUEST = 4 * 1024 * 1024
_MAX_RESPONSE = 64 * 1024 * 1024
_CONNECT_TIMEOUT_S = 1.0

#: Flags that name no file and cannot make CL read or write one that the action
#: does not declare. ``/Zi``, ``/Gm``, ``/Gi`` and ``/Y*`` share databases
#: between compiles and stay out; an unknown flag keeps the compile local.
_PLAIN_FLAG = re.compile(
    r"[/-](?:c|nologo|showIncludes|w|W[0-4X]|wd[0-9]+|O[012abdgipstwxy]+[012]?-?|Op-?|Ob[012]|"
    r"G[3-7dfryzFhXZ]|G[ezs]|G[FRXSy]-?|Gs[0-9]+|EH[acs]+-?|M[DLT]d?|J|Za|Ze|Zl|Zd|Z7|"
    r"Zm[0-9]+|Zp(?:[1248]|16)?|T[CP]|Q[A-Za-z0-9_]+-?|arch:[A-Za-z0-9]+)\Z"
)
_SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx")
#: Directives that read files, or rename includes, outside ``#include`` lookup.
_UNSCANNED = re.compile(
    rb"^[ \t]*(?:#|\?\?=|%:)[ \t]*(?:import|using)\b|\binclude_alias\b", re.MULTILINE
)
_ALTERNATE_HASH = re.compile(rb"^[ \t]*(?:\?\?=|%:)", re.MULTILINE)
_HEADER_SUFFIXES = (".h", ".hpp", ".hxx", ".inl", ".inc", "")


class KeepLocal(RebrewError, ValueError):
    """Why a compile is not offered, or its answer not used."""


@dataclass(frozen=True, slots=True)
class ResolvedCompile:
    """One compile after image, runner, argv and mounts are fixed.

    *command* is the exact guest argv. *args* is the CL command line inside it,
    with POSIX paths and response files expanded; it is only analyzed.
    """

    toolchain: str
    image_id: str
    runner: str
    command: list[str]
    args: list[str]
    env: dict[str, str]
    workdir: Path
    mounts: list[tuple[str, str]]
    project_cwd: Path | None
    timeout: float


@dataclass(frozen=True, slots=True)
class _Plan:
    """What the compile reads and writes, by guest path."""

    inputs: dict[str, tuple[str, str, int]]  # guest -> host path, sha256, size
    directories: list[str]
    outputs: dict[str, Path]


def action_socket() -> str:
    """The accelerator's socket path, or ``""`` when none is configured."""
    return os.environ.get(ACTION_ENV, "").strip()


class _GuestPaths:
    """Path mapping of the fresh ``unshare`` sandbox this compile would get."""

    def __init__(self, compile_: ResolvedCompile, rootfs: Path) -> None:
        workdir = compile_.workdir.resolve()
        self.rootfs = rootfs.resolve()
        if compile_.project_cwd is None:
            self.cwd = "/work"
            self.writable = (workdir, "/work")
        else:
            self.cwd = str(compile_.project_cwd.resolve())
            self.writable = (workdir, str(workdir))
        self.binds = [
            self.writable,
            *((Path(host).resolve(), guest) for host, guest in compile_.mounts),
        ]
        # The native sandbox fails to start here; that error is its to report.
        if not all(host.is_dir() for host, _guest in self.binds):
            raise KeepLocal("a mounted directory is missing")

    def absolute(self, raw: str) -> str:
        """The normalized guest path an argument names from the guest cwd."""
        if not raw or any(c in raw for c in '\\:"*?\n\r'):
            raise KeepLocal(f"unsupported path argument {raw!r}")
        return os.path.normpath(f"{self.cwd}/{raw}" if not raw.startswith("/") else raw)

    def host(self, guest: str) -> Path:
        """Where *guest* lives on the host; image paths map into the export."""
        path = PurePosixPath(guest)
        found = [(host, dest) for host, dest in self.binds if path.is_relative_to(dest)]
        if found:
            host, dest = max(found, key=lambda bind: len(bind[1]))
            return host / path.relative_to(dest)
        if any(path.is_relative_to(p) for p in ("/tmp", "/proc", "/dev", "/home/rebrew")):  # ruff: ignore[hardcoded-temp-file]
            raise KeepLocal(f"{guest} is private to the sandbox")
        return self.rootfs / path.relative_to("/")

    def guests(self, host: Path) -> list[str]:
        """Every guest spelling of *host*; empty when the sandbox lacks it."""
        return list(
            dict.fromkeys(
                (PurePosixPath(dest) / host.relative_to(base).as_posix()).as_posix()
                for base, dest in self.binds
                if host.is_relative_to(base)
            )
        )


@dataclass(slots=True)
class CommandLine:
    sources: list[str]
    includes: list[str]
    forced: list[str]
    object_arg: str | None = None
    image_includes: bool = True


def parse_command(args: list[str]) -> CommandLine:
    """Read a compile-only CL command line; refuse what it cannot account for."""
    parsed = CommandLine([], [], [])
    compile_only = False
    tokens = iter(args)
    for arg in tokens:
        option = arg[1:] if arg.startswith(("/", "-")) else ""
        if option.startswith(("FI", "Fo", "Fd")):
            name, value = option[:2], option[2:]
            if name == "FI":
                parsed.forced.append(value or next(tokens, ""))
            elif name == "Fo":
                if parsed.object_arg is not None or not value:
                    raise KeepLocal("ambiguous /Fo")
                parsed.object_arg = value
        elif option.startswith("I"):
            parsed.includes.append(option[1:] or next(tokens, ""))
        elif option[:1] in ("D", "U"):
            if not (option[1:] or next(tokens, "")):
                raise KeepLocal("empty macro argument")
        elif option == "X":
            parsed.image_includes = False
        elif _PLAIN_FLAG.fullmatch(arg):
            compile_only |= option == "c"
        elif arg.lower().endswith(_SOURCE_SUFFIXES) and not arg.startswith(("-", "@")):
            parsed.sources.append(arg)
        else:
            raise KeepLocal(f"argument {arg!r} is outside the offered subset")
    if not compile_only or not parsed.sources:
        raise KeepLocal("not a compile-only command")
    return parsed


def object_names(parsed: CommandLine, absolute: Callable[[str], str]) -> list[str]:
    """The guest paths of the objects *parsed* writes; *absolute* resolves an argument."""
    raw = parsed.object_arg
    if raw is not None and not raw.endswith("/"):
        if len(parsed.sources) != 1 or not raw.lower().endswith(".obj"):
            raise KeepLocal("/Fo does not name one object")
        names = [absolute(raw)]
    else:
        base = absolute(raw or ".")
        names = [f"{base}/{PurePosixPath(source).stem}.obj" for source in parsed.sources]
    if len({fold_ident(name) for name in names}) != len(names):
        raise KeepLocal("two sources write one object")
    return names


def _outputs(parsed: CommandLine, paths: _GuestPaths) -> dict[str, Path]:
    names = object_names(parsed, paths.absolute)
    outputs = {name: paths.host(name) for name in names}
    for name, dest in outputs.items():
        if (
            not PurePosixPath(name).is_relative_to(paths.writable[1])
            or not dest.parent.is_dir()
            or dest.parent.resolve() != dest.parent
            or dest.is_symlink()
            or (dest.exists() and not dest.is_file())
        ):
            raise KeepLocal(f"unsupported output {name}")
    return outputs


def _folded_directory(path: Path) -> Path:
    """*path* with each missing component matched case-insensitively, as Wine does."""
    if path.is_dir():
        return path
    parent = _folded_directory(path.parent) if path.parent != path else path
    wanted = fold_ident(path.name)
    for child in parent.iterdir():
        if fold_ident(child.name) == wanted and child.is_dir():
            return child
    raise KeepLocal(f"image include directory {path.name} not found")


def _image_includes(environment: dict[str, str], paths: _GuestPaths) -> list[Path]:
    found = []
    for entry in filter(None, environment.get("INCLUDE", "").split(";")):
        if entry[:3].upper() != "Z:\\":
            raise KeepLocal("INCLUDE outside the image")
        found.append(_folded_directory(paths.rootfs / entry[3:].replace("\\", "/")))
    if not found:
        raise KeepLocal("INCLUDE is not set")
    return found


@functools.lru_cache(maxsize=8)
def _image_headers(rootfs: Path) -> frozenset[str]:
    """Folded names of all headers in the image's toolchain trees."""
    return frozenset(
        fold_ident(name)
        for _parent, _dirs, files in os.walk(rootfs / "opt")
        for name in files
        if PurePosixPath(name).suffix.lower() in _HEADER_SUFFIXES
    )


def _plan(compile_: ResolvedCompile, environment: dict[str, str], rootfs: Path) -> _Plan:
    """Account for every file the compile can read from the host.

    The include scan takes both branches of each conditional and enters the
    image's headers, so a project header that shadows one of theirs is found.
    """
    paths = _GuestPaths(compile_, rootfs)
    parsed = parse_command(compile_.args)
    outputs = _outputs(parsed, paths)
    inputs: dict[str, tuple[str, str, int]] = {}
    directories = {paths.cwd, *(str(PurePosixPath(name).parent) for name in outputs)}

    def declare(host: Path, data: bytes) -> None:
        guests = paths.guests(host)
        if not guests:
            raise KeepLocal(f"{host.name} is outside the sandbox")
        record = (str(host), hashlib.sha256(data).hexdigest(), len(data))
        for guest in guests:
            if inputs.setdefault(guest, record) != record:
                raise KeepLocal(f"{host.name} changed while it was read")

    search: list[Path] = []
    for raw in parsed.includes:
        guest = paths.absolute(raw)
        host = paths.host(guest)
        search.append(host)
        if host.is_dir() and not host.is_relative_to(paths.rootfs):
            directories.add(guest)
    if parsed.image_includes:
        search.extend(_image_includes(environment, paths))

    for arg in compile_.command:
        if arg.startswith("@"):
            host = paths.host(paths.absolute(arg[1:]))
            declare(host.resolve(), host.read_bytes())

    for raw in parsed.sources:
        guest = paths.absolute(raw)
        source = paths.host(guest)
        if source.resolve() != source:
            raise KeepLocal("source reached through a symlink")
        # CL looks for a forced include from its cwd; the scan starts at the source.
        if parsed.forced and str(PurePosixPath(guest).parent) != paths.cwd:
            raise KeepLocal("/FI with a source outside the working directory")
        raw_source = source.read_bytes()
        declare(source, raw_source)
        text = "".join(f'#include "{name}"\n' for name in parsed.forced)
        contents: dict[str, bytes] = {}
        lexical: list[tuple[Path, Path]] = []
        missing: list[tuple[str, tuple[str, ...]]] = []
        _, uncertain, _, consistent = scan_include_closure(
            text + raw_source.decode("utf-8", errors="surrogateescape"),
            str(source.parent),
            tuple(str(directory) for directory in search),
            unresolved=missing,
            contents=contents,
            lexical=lexical,
            msvc_include_parents=True,
        )
        if uncertain or not consistent:
            raise KeepLocal("the include closure is not certain")
        for data in (raw_source, *contents.values()):
            if _UNSCANNED.search(data) or _ALTERNATE_HASH.search(data):
                raise KeepLocal("a file uses a directive the include scan does not follow")
        # A name the scan missed but the image has: its headers were not scanned.
        image_names = _image_headers(paths.rootfs)
        for name, _searched in missing:
            if fold_ident(PurePosixPath(name.replace("\\", "/")).name) in image_names:
                raise KeepLocal(f"include {name!r} was not resolved")
        for spelled, resolved in lexical:
            if resolved.is_relative_to(paths.rootfs):
                continue
            if Path(os.path.normpath(spelled)) != resolved:
                raise KeepLocal(f"{spelled.name} is reached through an alias")
            declare(resolved, contents[str(resolved)])
            for parent in spelled.parents:
                normal = Path(os.path.normpath(parent))
                if parent != normal and normal.is_dir():
                    directories.update(paths.guests(normal))
    if outputs.keys() & inputs.keys():
        raise KeepLocal("an output is also an input")
    return _Plan(inputs, sorted(directories), outputs)


def _exchange(connection: socket.socket, request: bytes, timeout: float) -> Any:
    """Send one request line and read one response line within *timeout*."""
    deadline = time.monotonic() + timeout
    connection.settimeout(timeout)
    connection.sendall(request)
    data = bytearray()
    while not data.endswith(b"\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("no answer in time")
        connection.settimeout(remaining)
        chunk = connection.recv(1 << 20)
        if not chunk:
            raise KeepLocal("the accelerator closed the connection")
        data += chunk
        if len(data) > _MAX_RESPONSE:
            raise KeepLocal("oversize response")
    return json.loads(data)


def _same_user(connection: socket.socket) -> bool:
    size = struct.calcsize("3i")
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
    return struct.unpack("3i", credentials)[1] == os.getuid()


def _accepted(
    reply: Any, compile_: ResolvedCompile, plan: _Plan
) -> tuple[dict[str, bytes], str, str]:
    """The objects and output text of a usable response."""
    if not isinstance(reply, dict) or reply.get("version") != VERSION:
        raise KeepLocal("unknown response version")
    if reply.get("decision") != "executed":
        raise KeepLocal(f"declined: {str(reply.get('reason', ''))[:200]}")
    stdout, stderr, outputs = (reply.get(k) for k in ("stdout", "stderr", "outputs"))
    code = reply.get("exit_code")
    if type(code) is not int or not isinstance(stdout, str) or not isinstance(stderr, str):
        raise KeepLocal("malformed response")
    if code != 0:
        raise KeepLocal(f"exit code {code}; the native run reports the failure")
    if reply.get("image") != compile_.image_id:
        raise KeepLocal("the action ran in another image")
    if not isinstance(outputs, dict) or outputs.keys() != plan.outputs.keys():
        raise KeepLocal("the response does not hold the declared outputs")
    objects: dict[str, bytes] = {}
    for name, record in outputs.items():
        if not isinstance(record, dict) or not isinstance(record.get("data"), str):
            raise KeepLocal("malformed output")
        data = base64.b64decode(record["data"], validate=True)
        if not data or hashlib.sha256(data).hexdigest() != record.get("sha256"):
            raise KeepLocal(f"output {name} does not match its digest")
        objects[name] = data
    return objects, _newlines(stdout), _newlines(stderr)


def _newlines(text: str) -> str:
    """The newline translation the native runner applies to tool output."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def offer_compile(compile_: ResolvedCompile) -> subprocess.CompletedProcess[str] | None:
    """Run *compile_* through the accelerator, or return ``None`` to run it natively.

    Objects are written only from a complete successful response, and only if
    the inputs still match what was offered.
    """
    address = action_socket()
    if not address:
        return None
    log = logging.getLogger(__name__)
    try:
        parse_command(compile_.args)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(_CONNECT_TIMEOUT_S)
            connection.connect(address)
            if not _same_user(connection):
                raise KeepLocal("the socket belongs to another user")
            rootfs, environment = prepared_image(compile_.image_id, compile_.env)
            if any(value for name, value in environment.items() if name.upper() in {"CL", "_CL_"}):
                raise KeepLocal("the image sets implicit CL arguments")
            if compile_.project_cwd is not None and compile_.mounts:
                raise KeepLocal("a project compile with further mounts")
            plan = _plan(compile_, environment, rootfs)
            request = {
                "protocol": PROTOCOL,
                "version": VERSION,
                "toolchain": compile_.toolchain,
                "image": compile_.image_id,
                "runner": compile_.runner,
                "argv": compile_.command,
                "env": environment,
                "cwd": "/work"
                if compile_.project_cwd is None
                else str(compile_.project_cwd.resolve()),
                "timeout_ms": int(compile_.timeout * 1000),
                "inputs": {
                    guest: {"host": host, "sha256": digest, "size": size}
                    for guest, (host, digest, size) in sorted(plan.inputs.items())
                },
                "directories": plan.directories,
                "outputs": list(plan.outputs),
            }
            if compile_.project_cwd is not None:
                request["project_root"] = str(compile_.workdir.resolve())
            line = json.dumps(request, ensure_ascii=False).encode("utf-8") + b"\n"
            if len(line) > _MAX_REQUEST:
                raise KeepLocal("oversize request")
            reply = _exchange(connection, line, compile_.timeout)
        objects, stdout, stderr = _accepted(reply, compile_, plan)
        if _plan(compile_, environment, rootfs) != plan:
            raise KeepLocal("an input changed during the compile")
        for name, data in objects.items():
            atomic_write_bytes(plan.outputs[name], data)
    except (OSError, ValueError, RecursionError, UnshareError) as exc:
        log.debug("compile action stays local: %s", exc)
        return None
    log.debug("compile action accepted: %s", ", ".join(plan.outputs))
    return subprocess.CompletedProcess(compile_.command, 0, stdout, stderr)
