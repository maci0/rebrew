"""Version 1 of the private Gust compiler action protocol."""

from typing import Any
lazy import base64
lazy import hashlib
lazy import json
lazy import os
lazy import re
lazy import socket
lazy import stat
lazy import tempfile
lazy import time
lazy from pathlib import Path

MAX_FRAME = 32 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_FILES = 256
RESPONSE_FILES = ("rebrew-batch.rsp", "rebrew-batch-flags.rsp")


def profile_supported(spec: Any) -> bool:
    """Limit v1 to the packaged 32-bit MSVC compiler entry point."""
    return (
        not spec.withdrawn
        and spec.family == "msvc"
        and spec.runtime == "wine"
        and spec.bits in (None, 32)
        and spec.effective_arg_style == "msvc"
        and bool(spec.image and spec.image.endswith("-win32"))
        and spec.image_entrypoint == "/usr/local/bin/cl"
    )


def _filename(value: Any) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}", value) is not None
    )


def read_regular(path: Path) -> bytes:
    """Read a bounded regular file without following its final symlink."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            raise ValueError("expected a bounded regular staged file")
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("staged file grew past the limit")
    return data


def _expanded_args(argv: list[str], files: dict[str, bytes]) -> list[str]:
    expanded: list[str] = []
    for arg in argv:
        if not arg.startswith("@"):
            expanded.append(arg)
            continue
        name = arg[1:]
        if name not in RESPONSE_FILES or name not in files:
            raise ValueError("unknown response file")
        lines = files[name].decode("ascii").splitlines()
        # Rebrew's response writer emits one argument per line. Decline quoted
        # or nested forms rather than approximating the MSVC parser.
        if any(not line or any(c.isspace() or c in '"\\@' for c in line) for line in lines):
            raise ValueError("unsupported response argument")
        expanded.extend(lines)
    return expanded


def validate_action(action: Any) -> dict[str, bytes]:
    """Validate the v1 action and return its decoded private staged files."""
    required = {"version", "profile", "image", "runner", "argv", "timeout_ms", "inputs", "outputs"}
    if not isinstance(action, dict) or action.keys() - {"source_date_epoch"} != required:
        raise ValueError("invalid action fields")
    if type(action["version"]) is not int or action["version"] != 1:
        raise ValueError("unsupported action version")
    profile, image, runner = (action[k] for k in ("profile", "image", "runner"))
    if (
        not _filename(profile)
        or not isinstance(image, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
        or runner not in ("wine", "wibo", "zine")
    ):
        raise ValueError("invalid toolchain identity")
    timeout = action["timeout_ms"]
    if type(timeout) is not int or not 1 <= timeout <= 3_600_000:
        raise ValueError("invalid timeout")
    if "source_date_epoch" in action:
        epoch = action["source_date_epoch"]
        if (
            not isinstance(epoch, str)
            or not re.fullmatch(r"[0-9]{1,12}", epoch)
            or int(epoch) > 253402300799
        ):
            raise ValueError("invalid source date epoch")
    inputs, outputs, argv = (action[k] for k in ("inputs", "outputs", "argv"))
    if (
        not isinstance(inputs, dict)
        or not 1 <= len(inputs) <= MAX_FILES
        or not isinstance(outputs, list)
        or not 1 <= len(outputs) <= MAX_FILES
        or not isinstance(argv, list)
        or not 1 <= len(argv) <= 4096
        or not all(isinstance(arg, str) and 0 < len(arg) <= 1024 for arg in argv)
        or not all(_filename(name) for name in [*inputs, *outputs])
        or len({name.lower() for name in [*inputs, *outputs]}) != len(inputs) + len(outputs)
    ):
        raise ValueError("invalid staged paths or arguments")
    files = {name: base64.b64decode(data, validate=True) for name, data in inputs.items()}
    if any(len(data) > MAX_FILE for data in files.values()):
        raise ValueError("oversize staged input")
    expanded = _expanded_args(argv, files)
    sources: list[str] = []
    object_name = None
    for arg in expanded:
        if arg in files and arg.lower().endswith((".c", ".cpp")):
            sources.append(arg)
        elif arg.startswith("/Fo") and _filename(arg[3:]) and object_name is None:
            object_name = arg[3:]
        elif not re.fullmatch(
            r"/(?:c|nologo|w|W[0-4X]|O[012adgistwxy]|Ob[012]|G[3-7dfryFsZ]|Gs[0-9]+|"
            r"M[DLT]d?|J|Za|Ze|Zp[124816]+|TC|TP|X|D[A-Za-z_][A-Za-z0-9_]*(?:=[A-Za-z0-9_+-]+)?|"
            r"U[A-Za-z_][A-Za-z0-9_]*)",
            arg,
        ):
            raise ValueError("argument outside the compile-only subset")
    named_responses = {arg[1:] for arg in argv if arg.startswith("@")}
    if (
        "/c" not in expanded
        or not sources
        or len(set(sources)) != len(sources)
        or set(files) != set(sources) | named_responses
    ):
        raise ValueError("inputs do not match the compile command")
    if object_name is not None and len(sources) != 1:
        raise ValueError("multiple sources with one explicit output")
    expected = {object_name} if object_name else {Path(name).stem + ".obj" for name in sources}
    if set(outputs) != expected or any(not name.lower().endswith(".obj") for name in outputs):
        raise ValueError("outputs do not match the compile command")
    return files


def frame(value: Any) -> bytes:
    """Encode a bounded newline-terminated JSON message."""
    data = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode() + b"\n"
    if len(data) > MAX_FRAME:
        raise ValueError("oversize Gust frame")
    return data


def decode_frame(data: bytes) -> Any:
    """Decode one complete frame; absent or truncated replies are unusable."""
    if not data.endswith(b"\n") or len(data) > MAX_FRAME:
        raise ValueError("incomplete or oversize Gust frame")
    return json.loads(data)


def _exchange(address: str, action: dict[str, Any]) -> Any:
    deadline = time.monotonic() + action["timeout_ms"] / 1000
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(min(1.0, deadline - time.monotonic()))
        conn.connect(address)
        conn.sendall(frame(action))
        data = bytearray()
        while len(data) <= MAX_FRAME:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            conn.settimeout(remaining)
            chunk = conn.recv(min(65536, MAX_FRAME + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if b"\n" in chunk:
                break
    return decode_frame(bytes(data))


def output_record(data: bytes) -> dict[str, str]:
    """Encode an object and its content digest."""
    return {
        "data": base64.b64encode(data).decode("ascii"),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _accept(action: dict[str, Any], reply: Any, workdir: Path) -> tuple[int, str, str] | None:
    if not isinstance(reply, dict) or reply.get("decision") != "compiled":
        return None
    code, stdout, stderr, outputs = (
        reply.get(k) for k in ("exit_code", "stdout", "stderr", "outputs")
    )
    if (
        reply.get("image") != action["image"]
        or type(code) is not int
        or not -127 <= code <= 255
        or not isinstance(stdout, str)
        or not isinstance(stderr, str)
        or not isinstance(outputs, dict)
        or not outputs.keys() <= set(action["outputs"])
    ):
        return None
    restored: list[Path] = []
    try:
        with tempfile.TemporaryDirectory(dir=workdir) as temp:
            for name, record in outputs.items():
                if not isinstance(record, dict) or not isinstance(record.get("data"), str):
                    return None
                data = base64.b64decode(record["data"], validate=True)
                if len(data) > MAX_FILE or hashlib.sha256(data).hexdigest() != record.get("sha256"):
                    return None
                (Path(temp) / name).write_bytes(data)
            for name in outputs:
                dest = workdir / name
                os.link(Path(temp) / name, dest)
                restored.append(dest)
    except OSError:
        for dest in restored:
            dest.unlink(missing_ok=True)
        raise
    return code, stdout, stderr


def try_compile(
    *,
    profile: str,
    image: str,
    runner: str,
    argv: list[str],
    timeout: float,
    workdir: Path,
    sources: tuple[str, ...],
    outputs: tuple[str, ...],
    epoch: str | None,
) -> tuple[int, str, str] | None:
    """Offer an eligible private staging directory to the local coordinator."""
    address = os.environ.get("GUST_REBREW_SOCKET", "")
    if not address:
        return None
    names = set(sources) | {arg[1:] for arg in argv if arg.startswith("@")}
    try:
        if (
            not all(_filename(name) for name in names)
            or {path.name for path in workdir.iterdir()} != names
        ):
            return None
        inputs: dict[str, str] = {}
        total = 0
        for name in sorted(names):
            data = read_regular(workdir / name)
            total += len(data)
            if total > MAX_FRAME * 3 // 4:
                return None
            inputs[name] = base64.b64encode(data).decode("ascii")
        action: dict[str, Any] = {
            "version": 1,
            "profile": profile,
            "image": image,
            "runner": runner,
            "argv": argv,
            "timeout_ms": int(timeout * 1000),
            "inputs": inputs,
            "outputs": list(outputs),
        }
        if epoch is not None:
            action["source_date_epoch"] = epoch
        snapshot = validate_action(action)
        reply = _exchange(address, action)
        if not isinstance(reply, dict) or reply.get("decision") != "compiled":
            return None
        if {path.name for path in workdir.iterdir()} != names or any(
            read_regular(workdir / name) != data for name, data in snapshot.items()
        ):
            return None
        return _accept(action, reply, workdir)
    except OSError, TypeError, ValueError, RecursionError:
        return None
