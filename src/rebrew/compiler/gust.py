"""Version 1 of the private Gust compiler action protocol."""

from typing import Any
lazy import base64
lazy import hashlib
lazy import json
lazy import logging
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
# A common guest path preserves the original argv and __FILE__ spelling.
# ruff: ignore[hardcoded-temp-file] -- fixed sandbox path, not host temporary allocation
PROJECT_ROOT = "/var/tmp/gust-rebrew-project"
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
            raise GustDecline("expected a bounded regular staged file")
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise GustDecline("staged file grew past the limit")
    return data


def _expanded_args(argv: list[str], files: dict[str, bytes]) -> list[str]:
    expanded: list[str] = []
    for arg in argv:
        if not arg.startswith("@"):
            expanded.append(arg)
            continue
        name = arg[1:]
        if name not in RESPONSE_FILES or name not in files:
            raise GustDecline("unknown response file")
        lines = files[name].decode("ascii").splitlines()
        # Rebrew's response writer emits one argument per line. Decline quoted
        # or nested forms rather than approximating the MSVC parser.
        if any(not line or any(c.isspace() or c in '"\\@' for c in line) for line in lines):
            raise GustDecline("unsupported response argument")
        expanded.extend(lines)
    return expanded


def _project_path(value: str) -> bool:
    return all(_filename(part) and not part.endswith(".") for part in value.split("/"))


def _header_path(value: str) -> bool:
    return (
        _project_path(value)
        and value.split("/", 1)[0] in {"src", "references"}
        and Path(value).suffix.lower() in {".h", ".hpp", ".hxx", ".inl", ".inc"}
    )


def _normalized_args(argv: list[str]) -> list[str]:
    tokens = iter(argv)
    return [
        arg + next(tokens, "") if arg in ("/I", "-I", "/D", "-D", "/U", "-U", "/FI") else arg
        for arg in tokens
    ]


def _include_dir(arg: str) -> str | None:
    if not arg.startswith(("/I", "-I")):
        return None
    directory = arg[2:]
    if directory == PROJECT_ROOT:
        return directory
    if directory.startswith(PROJECT_ROOT + "/"):
        if _project_path(directory.removeprefix(PROJECT_ROOT + "/")):
            return directory
    elif directory == "." or _project_path(directory):
        return directory
    raise GustDecline("include directory outside the reserved project and work roots")


class GustDecline(ValueError):
    """A safe-to-report reason for keeping an action local."""


def _forced_header(arg: str) -> str | None:
    if not arg.startswith("/FI"):
        return None
    name = arg[3:]
    if not _project_path(name):
        raise GustDecline("forced include outside admitted path syntax")
    return name


def _plain_flag(arg: str) -> bool:
    return (
        re.fullmatch(
            r"/(?:c|nologo|w|W[0-4X]|O[012adgistwxy]|Ob[012]|G[3-7dfryFsZ]|Gs[0-9]+|"
            r"M[DLT]d?|J|Za|Ze|Zp[124816]+|TC|TP|X|D[A-Za-z_][A-Za-z0-9_]*(?:=[A-Za-z0-9_+-]+)?|"
            r"U[A-Za-z_][A-Za-z0-9_]*)",
            arg,
        )
        is not None
    )


def validate_action(action: Any) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Validate the action and decode private work and project files."""
    required = {"version", "profile", "image", "runner", "argv", "timeout_ms", "inputs", "outputs"}
    if not isinstance(action, dict):
        raise GustDecline("invalid action fields")
    version = action.get("version")
    if type(version) is not int or version not in (1, 2):
        raise GustDecline("unsupported action version")
    if version == 2:
        required.add("project_inputs")
    if action.keys() - {"source_date_epoch"} != required:
        raise GustDecline("invalid action fields")
    project_inputs = action.get("project_inputs", {})
    if (
        not isinstance(project_inputs, dict)
        or len(project_inputs) > MAX_FILES
        or not all(_header_path(name) for name in project_inputs)
        or len({name.lower() for name in project_inputs}) != len(project_inputs)
    ):
        raise GustDecline("invalid project header paths")
    headers = {name: base64.b64decode(data, validate=True) for name, data in project_inputs.items()}
    if any(len(data) > MAX_FILE or b"\0" in data for data in headers.values()):
        raise GustDecline("invalid project header contents")
    profile, image, runner = (action[k] for k in ("profile", "image", "runner"))
    if (
        not _filename(profile)
        or not isinstance(image, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
        or runner not in ("wine", "wibo", "zine")
    ):
        raise GustDecline("invalid toolchain identity")
    timeout = action["timeout_ms"]
    if type(timeout) is not int or not 1 <= timeout <= 3_600_000:
        raise GustDecline("invalid timeout")
    if "source_date_epoch" in action:
        epoch = action["source_date_epoch"]
        if (
            not isinstance(epoch, str)
            or not re.fullmatch(r"[0-9]{1,12}", epoch)
            or int(epoch) > 253402300799
        ):
            raise GustDecline("invalid source date epoch")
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
        raise GustDecline("invalid staged paths or arguments")
    files = {name: base64.b64decode(data, validate=True) for name, data in inputs.items()}
    if any(len(data) > MAX_FILE for data in files.values()):
        raise GustDecline("oversize staged input")
    expanded = _normalized_args(_expanded_args(argv, files))
    sources: list[str] = []
    object_name = None
    for arg in expanded:
        if arg in files and arg.lower().endswith((".c", ".cpp")):
            sources.append(arg)
        elif arg.startswith("/Fo") and _filename(arg[3:]) and object_name is None:
            object_name = arg[3:]
        elif version == 2 and (_include_dir(arg) is not None or _forced_header(arg) is not None):
            continue
        elif not _plain_flag(arg):
            raise GustDecline("argument outside the compile-only subset")
    named_responses = {arg[1:] for arg in argv if arg.startswith("@")}
    if (
        "/c" not in expanded
        or not sources
        or len(set(sources)) != len(sources)
        or set(files) != set(sources) | named_responses
    ):
        raise GustDecline("inputs do not match the compile command")
    if object_name is not None and len(sources) != 1:
        raise GustDecline("multiple sources with one explicit output")
    expected = {object_name} if object_name else {Path(name).stem + ".obj" for name in sources}
    if set(outputs) != expected or any(not name.lower().endswith(".obj") for name in outputs):
        raise GustDecline("outputs do not match the compile command")
    return files, headers


def frame(value: Any) -> bytes:
    """Encode a bounded newline-terminated JSON message."""
    data = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode() + b"\n"
    if len(data) > MAX_FRAME:
        raise GustDecline("oversize Gust frame")
    return data


def decode_frame(data: bytes) -> Any:
    """Decode one complete frame; absent or truncated replies are unusable."""
    if not data.endswith(b"\n") or len(data) > MAX_FRAME:
        raise GustDecline("incomplete or oversize Gust frame")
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


def _project_directory(path: Path, root: Path) -> bool:
    if not path.is_relative_to(root) or path.resolve() != path or not path.is_dir():
        return False
    return path == root or _project_path(path.relative_to(root).as_posix())


def map_project_mounts(
    root: Path, flags: list[str], mounts: list[tuple[str, str]]
) -> tuple[list[str], list[tuple[str, str]]] | None:
    """Map a canonical project tree and its include argv to the fixed guest root."""
    try:
        if (str(root), str(root)) not in mounts or not _project_directory(root, root):
            return None
        if any(host != guest or not _project_directory(Path(host), root) for host, guest in mounts):
            return None
        mapped: list[str] = []
        args = iter(flags)
        for arg in args:
            prefix = next((option for option in ("/FI", "/I", "-I") if arg.startswith(option)), "")
            if not prefix:
                if arg in ("/D", "/U"):
                    operand = next(args, "")
                    if not _plain_flag(arg + operand):
                        return None
                    mapped.extend((arg, operand))
                elif _plain_flag(arg):
                    mapped.append(arg)
                else:
                    return None
                continue
            split = arg == prefix
            operand = next(args, "") if split else arg[len(prefix) :]
            if not operand:
                return None
            if Path(operand).is_absolute():
                path = Path(operand)
                if prefix == "/FI" or not _project_directory(path, root):
                    return None
                suffix = path.relative_to(root).as_posix()
                if suffix != "." and not _project_path(suffix):
                    return None
                operand = PROJECT_ROOT if suffix == "." else f"{PROJECT_ROOT}/{suffix}"
            elif operand != "." and not _project_path(operand):
                return None
            if split:
                mapped.extend((prefix, operand))
            else:
                mapped.append(prefix + operand)
        return mapped, [(str(root), PROJECT_ROOT)]
    except OSError, ValueError, RuntimeError:
        return None


def project_sdk(
    mounts: list[tuple[str, str]],
    include: str,
    image_root: Path | None,
    project_root: Path | None = None,
) -> Path | None:
    """Admit the opted-in mapping or the legacy private scratch root."""
    root = project_root or Path(PROJECT_ROOT)
    if image_root is None:
        return None
    try:
        if project_root is not None:
            if mounts != [(str(root), PROJECT_ROOT)] or not _project_directory(root, root):
                return None
        else:
            info = root.stat()
            if (
                (PROJECT_ROOT, PROJECT_ROOT) not in mounts
                or root.resolve() != root
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or any(
                    host != guest or not _project_directory(Path(host), root)
                    for host, guest in mounts
                )
            ):
                return None
        if not include.startswith("Z:\\") or ";" in include:
            return None
        sdk = image_root / include[3:].replace("\\", "/")
        if sdk.resolve() != sdk or not sdk.is_dir() or not sdk.is_relative_to(image_root):
            return None
        return sdk
    except OSError, RuntimeError:
        return None


def project_include_dirs(argv: list[str], files: dict[str, bytes]) -> tuple[str, ...]:
    """Return the fixed-root include directory spellings from a validated action."""
    return tuple(
        directory.removeprefix(PROJECT_ROOT).lstrip("/")
        for arg in _normalized_args(_expanded_args(argv, files))
        if (directory := _include_dir(arg)) is not None and directory.startswith("/")
    )


def _project_closure(
    work: Path, argv: list[str], files: dict[str, bytes], sdk: Path, root: Path
) -> dict[str, bytes]:
    from rebrew.compiler.cache import scan_include_closure

    args = _normalized_args(_expanded_args(argv, files))
    forced = [f'#include "{name}"\n' for arg in args if (name := _forced_header(arg)) is not None]
    dirs = [
        str(
            root / Path(directory).relative_to(PROJECT_ROOT)
            if directory.startswith("/")
            else work / directory
        )
        for arg in args
        if (directory := _include_dir(arg)) is not None
    ]
    dirs.append(str(sdk))
    headers: dict[str, bytes] = {}
    traversed: set[Path] = set()
    for name, source in files.items():
        if name in RESPONSE_FILES:
            continue
        contents: dict[str, bytes] = {}
        lexical: list[tuple[Path, Path]] = []
        missing: list[tuple[str, tuple[str, ...]]] = []
        _, uncertain, _, consistent = scan_include_closure(
            "".join(forced) + source.decode("utf-8-sig"),
            str(work),
            tuple(dirs),
            contents=contents,
            lexical=lexical,
            unresolved=missing,
            msvc_include_parents=True,
        )
        if uncertain or not consistent:
            raise GustDecline("ambiguous or unstable compiler header closure")
        # The private copy also lacks a literal header that was absent in
        # every admitted search root. This includes inactive SDK branches.
        # Re-scan before publishing so a new local winner invalidates the reply.
        roots = (work, root, sdk)
        if any(
            not _project_path(name)
            or not all(
                any(Path(directory).resolve().is_relative_to(base) for base in roots)
                for directory in searched
            )
            for name, searched in missing
        ):
            raise GustDecline("unproven missing header search")

        for spelling, resolved in lexical:
            if spelling.is_relative_to(sdk) and resolved.is_relative_to(sdk):
                continue
            if not spelling.is_relative_to(root) or not resolved.is_relative_to(root):
                raise GustDecline("header outside the reserved project root")
            if spelling != resolved:
                if Path(os.path.normpath(spelling)) != resolved:
                    raise GustDecline("header reached through an alias")
                for parent in spelling.parents:
                    if parent == root:
                        break
                    canonical = Path(os.path.normpath(parent))
                    if (
                        not canonical.is_relative_to(root)
                        or parent.is_symlink()
                        or parent.resolve() != canonical
                    ):
                        raise GustDecline("header reached through an alias")
                    traversed.add(canonical)
            relative = resolved.relative_to(root).as_posix()
            if not _header_path(relative):
                raise GustDecline("unsupported project header path")
            data = contents[str(resolved)]
            if relative in headers and headers[relative] != data:
                raise GustDecline("project header changed during scanning")
            headers[relative] = data
    staged_dirs = {root}
    for path in [*(root / name for name in headers), *(Path(d) / "entry" for d in dirs)]:
        if path.is_relative_to(root):
            staged_dirs.update(path.parents)
    if not traversed <= staged_dirs:
        raise GustDecline("header traverses an unstaged directory")
    return headers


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
    sdk: Path | None = None,
    project_root: Path | None = None,
) -> tuple[int, str, str] | None:
    """Offer an eligible private staging directory to the local coordinator."""
    address = os.environ.get("GUST_REBREW_SOCKET", "")
    if not address:
        return None
    log = logging.getLogger(__name__)
    names = set(sources) | {arg[1:] for arg in argv if arg.startswith("@")}
    try:
        if (
            not all(_filename(name) for name in names)
            or {path.name for path in workdir.iterdir()} != names
        ):
            raise GustDecline("work directory contains undeclared files")
        inputs: dict[str, str] = {}
        total = 0
        files: dict[str, bytes] = {}
        for name in sorted(names):
            data = read_regular(workdir / name)
            files[name] = data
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
        if sdk is not None:
            root = project_root or Path(PROJECT_ROOT)
            headers = _project_closure(workdir, argv, files, sdk, root)
            if project_root is not None:
                native = os.fsencode(root).lower()
                windows = native.replace(b"/", b"\\")
                if any(
                    native in data.lower() or windows in data.lower()
                    for data in (*files.values(), *headers.values())
                ):
                    raise GustDecline("input contains the host project path")
            if total + sum(map(len, headers.values())) > MAX_FRAME * 3 // 4:
                return None
            action["version"] = 2
            action["project_inputs"] = {
                name: base64.b64encode(data).decode("ascii")
                for name, data in sorted(headers.items())
            }
        snapshot, header_snapshot = validate_action(action)
        reply = _exchange(address, action)
        if not isinstance(reply, dict) or reply.get("decision") != "compiled":
            raise GustDecline("coordinator declined")
        if {path.name for path in workdir.iterdir()} != names or any(
            read_regular(workdir / name) != data for name, data in snapshot.items()
        ):
            raise GustDecline("staged source changed")
        if (
            sdk is not None
            and _project_closure(workdir, argv, files, sdk, project_root or Path(PROJECT_ROOT))
            != header_snapshot
        ):
            raise GustDecline("project closure changed")
        result = _accept(action, reply, workdir)
        if result is None:
            raise GustDecline("invalid coordinator result")
        log.debug("Gust compile accepted (v%d)", action["version"])
        return result
    except GustDecline as exc:
        log.debug("Gust compile remains local: %s", exc)
    except (OSError, TypeError, ValueError, KeyError, RecursionError) as exc:
        log.debug("Gust compile remains local: %s", type(exc).__name__)
    return None
