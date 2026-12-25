"""Container-less ``host`` execution backend.

The pinned toolchain image stays the source of truth: its ``/opt`` tree is
unpacked once into a cache directory named by the image digest, and a host
runner executes the image's own tools from there.  Wine-runtime profiles run
their PE entry with a host Wine in a private persistent prefix; native
profiles keep the vendored-binary path.  Other runtimes are refused.

Only the ``opt/`` part of the image is unpacked: every shipped Wine profile
installs its tool tree there, and skipping the Linux userland avoids device
nodes, absolute links and case collisions on case-insensitive host volumes.
"""

from __future__ import annotations

import hashlib
import re
import threading
from functools import lru_cache
from pathlib import Path, PurePosixPath
lazy import os
lazy import shutil
lazy import subprocess
lazy import tarfile
lazy import tempfile
lazy from collections.abc import Callable, Mapping
lazy from typing import IO, Any

lazy import msgspec

from rebrew.errors import RebrewError
lazy from rebrew.compiler.temp_dirs import xdg_cache_home
lazy from rebrew.utils import (
    atomic_write_bytes,
    atomic_write_text,
    file_lock,
    process_env_snapshot,
    run_process_group,
)

__all__ = [
    "HOST_CACHE_ABI",
    "UNPINNED_CLOCK_ENV",
    "HostError",
    "apply_layer",
    "backend_identity",
    "cache_root",
    "clock_refusal",
    "host_image_id",
    "host_rootfs",
    "image_config_env",
    "import_host_image",
    "install_native_dlls",
    "native_override_dlls",
    "remap_image_path",
    "resolve_wine",
    "run_wine",
    "wine_env",
    "wine_identity",
    "wineprefix",
]

#: Bump when the unpacked layout or prefix seeding changes.
HOST_CACHE_ABI = "1"
#: Image top-level directories unpacked for host runners.
_TREE_PREFIXES = ("opt",)
_TREE_REMAP_PATTERNS = tuple(
    (prefix, f"/{prefix}/", re.compile(r"(?i)Z:\\" + prefix + r"(?=\\|;|$)"))
    for prefix in _TREE_PREFIXES
)
_TAGS_FILE = "image-tags.json"
_READY = ".rebrew-ready"
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_HEX_RE = re.compile(r"[0-9a-f]{64}")
_PREFIX_LOCK = threading.Lock()
#: Host variables a Wine process needs besides the pinned build environment.
_PASS_ENV = ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "DISPLAY", "XAUTHORITY")


class HostError(RebrewError, RuntimeError):
    """The host backend could not prepare or run a toolchain."""


def cache_root() -> Path:
    """Owned ``<xdg-cache>/rebrew/host`` directory."""
    root = xdg_cache_home() / "rebrew" / "host"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or (hasattr(os, "getuid") and root.stat().st_uid != os.getuid()):
        raise HostError(f"host cache must be an owned directory: {root}")
    return root


def _image_dir(root: Path, image_id: str) -> Path:
    return root / f"images-v{HOST_CACHE_ABI}" / image_id.removeprefix("sha256:")


def _tags(root: Path) -> dict[str, str]:
    path = root / _TAGS_FILE
    try:
        data = msgspec.json.decode(path.read_bytes())
    except OSError, ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items() if _DIGEST_RE.fullmatch(str(v))}


def _record_tag(root: Path, tag: str, image_id: str) -> None:
    with file_lock(root / "tags.lock"):
        tags = _tags(root)
        tags[tag] = image_id
        atomic_write_text(root / _TAGS_FILE, msgspec.json.encode(tags).decode() + "\n")


def host_rootfs(image_id: str) -> Path:
    """Unpacked tree for *image_id*; raise :class:`HostError` when absent."""
    if not _DIGEST_RE.fullmatch(image_id):
        raise HostError(f"host image id must be sha256:<64 hex>, got {image_id!r}")
    directory = _image_dir(cache_root(), image_id)
    try:
        info = msgspec.json.decode((directory / "image.json").read_bytes())
    except (OSError, ValueError) as exc:
        raise HostError(f"image {image_id} is not imported for the host backend") from exc
    if not isinstance(info, dict) or info.get("Id") != image_id:
        raise HostError(f"host image cache identity mismatch: {directory}")
    rootfs = directory / "rootfs"
    if not rootfs.is_dir():
        raise HostError(f"host image cache has no rootfs: {directory}")
    return rootfs


#: Image ``Config.Env`` entries that change how Wine loads the image's tools.
_IMAGE_ENV_KEYS = ("WINEDLLOVERRIDES",)


def image_config_env(image_id: str) -> dict[str, str]:
    """Loader-relevant ``Config.Env`` entries recorded for *image_id*.

    The crt image, for one, sets ``WINEDLLOVERRIDES=msvcrt=n,b`` so LINK.EXE
    uses the tree's native ``msvcrt.dll``; builtin msvcrt changes link order.
    """
    directory = _image_dir(cache_root(), image_id)
    try:
        info = msgspec.json.decode((directory / "image.json").read_bytes())
    except (OSError, ValueError) as exc:
        raise HostError(f"image {image_id} is not imported for the host backend") from exc
    entries = (info.get("Config") or {}).get("Env") or [] if isinstance(info, dict) else []
    pairs = (str(item).partition("=") for item in entries)
    return {key: value for key, sep, value in pairs if sep and key in _IMAGE_ENV_KEYS}


def host_image_id(tag: str) -> str:
    """Digest *tag* was imported as, or ``""`` when it has no usable cache."""
    try:
        root = cache_root()
    except OSError, HostError:
        return ""
    image_id = _tags(root).get(tag, "")
    if not image_id:
        return ""
    try:
        host_rootfs(image_id)
    except HostError:
        return ""
    return image_id


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------


def _parts(name: str) -> tuple[str, ...]:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise HostError(f"unsafe image archive path: {name}")
    return tuple(part for part in path.parts if part not in ("", "."))


def _inside(path: Path, root: Path) -> bool:
    return path.resolve().is_relative_to(root.resolve())


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def apply_layer(stream: tarfile.TarFile, destination: Path) -> None:
    """Apply one OCI/Docker layer's ``opt/`` members, honouring whiteouts.

    Every write target's parent must resolve inside *destination*, so an
    image symlink cannot redirect extraction onto the host.
    """
    for member in stream:
        parts = _parts(member.name)
        if not parts or parts[0] not in _TREE_PREFIXES:
            continue
        parent = destination.joinpath(*parts[:-1])
        name = parts[-1]
        if parent.exists() and not _inside(parent, destination):
            raise HostError(f"image layer path escapes the cache: {member.name}")
        if name == ".wh..wh..opq":
            if parent.is_dir():
                for child in parent.iterdir():
                    _remove(child)
            continue
        if name.startswith(".wh."):
            _remove(parent / name[4:])
            continue
        target = parent / name
        if member.isdir():
            if target.is_symlink() or (target.exists() and not target.is_dir()):
                _remove(target)
            target.mkdir(parents=True, exist_ok=True)
            target.chmod((member.mode & 0o777) | 0o700)
            continue
        parent.mkdir(parents=True, exist_ok=True)
        if not _inside(parent, destination):
            raise HostError(f"image layer path escapes the cache: {member.name}")
        if target.exists() or target.is_symlink():
            _remove(target)
        if member.isfile():
            source = stream.extractfile(member)
            if source is None:
                raise HostError(f"image layer has no bytes for {member.name}")
            with source, target.open("xb") as output:
                shutil.copyfileobj(source, output)
            target.chmod((member.mode & 0o777) | 0o600)
            os.utime(target, (member.mtime, member.mtime))
        elif member.issym():
            target.symlink_to(member.linkname)
        elif member.islnk():
            original = destination.joinpath(*_parts(member.linkname))
            if not original.is_file() or not _inside(original, destination):
                raise HostError(f"unsafe image hard link: {member.name}")
            os.link(original, target)
        else:
            raise HostError(f"unsupported image layer entry under opt/: {member.name}")


def _tag_matches(wanted: str, tags: list[str]) -> bool:
    return any(t in (wanted, f"localhost/{wanted}") for t in tags)


def _apply_docker_archive(archive: Path, tag: str, rootfs: Path) -> tuple[str, dict[str, Any]]:
    """Unpack a ``docker save`` archive into *rootfs*; return (digest, config)."""
    with tarfile.open(archive) as outer:

        def read(name: str) -> IO[bytes]:
            handle = outer.extractfile("/".join(_parts(name)))
            if handle is None:
                raise HostError(f"image archive has no member {name}")
            return handle

        manifest = msgspec.json.decode(read("manifest.json").read())
        if not isinstance(manifest, list) or not manifest:
            raise HostError("image archive has no manifest.json entries")
        entries = [e for e in manifest if isinstance(e, dict)]
        chosen = (
            entries[0]
            if len(entries) == 1
            else next((e for e in entries if _tag_matches(tag, e.get("RepoTags") or [])), None)
        )
        if chosen is None:
            raise HostError(f"image archive holds several images and none is tagged {tag}")
        config_name = str(chosen.get("Config", ""))
        config_bytes = read(config_name).read()
        digest = hashlib.sha256(config_bytes).hexdigest()
        stem = PurePosixPath(config_name).name.removesuffix(".json")
        if _HEX_RE.fullmatch(stem) and stem != digest:
            raise HostError(f"image archive config {config_name} does not match its digest")
        config = msgspec.json.decode(config_bytes)
        if not isinstance(config, dict):
            raise HostError("image archive config is not an object")
        for layer in chosen.get("Layers") or []:
            with read(str(layer)) as blob, tarfile.open(fileobj=blob, mode="r|*") as stream:
                apply_layer(stream, rootfs)
    return f"sha256:{digest}", config


def _run(args: list[str], timeout: int, what: str) -> subprocess.CompletedProcess[bytes]:
    try:
        result = run_process_group(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HostError(f"{what}: {args[0]}: {exc}") from exc
    if result.returncode:
        detail = (result.stderr or result.stdout or b"").decode("utf-8", "replace").strip()
        raise HostError(f"{what}: {detail[-2000:]}")
    return result


def import_host_image(
    tag: str,
    *,
    archive: Path | None = None,
    runtime: str | None = None,
    registry_image: str | None = None,
    timeout: int = 1800,
) -> tuple[str, bool]:
    """Unpack image *tag* for the host backend from exactly one source.

    *archive* is a ``docker save`` / ``podman save`` archive, *runtime* saves
    *tag* from that local container runtime, and *registry_image* is a
    ``repo@sha256:`` reference read with ``crane``.  The cache directory is
    the image config digest, so a re-pinned image never reuses stale files.
    Returns ``(image_id, already_cached)``.
    """
    if sum(x is not None for x in (archive, runtime, registry_image)) != 1:
        raise HostError("choose exactly one image source: archive, runtime or registry image")
    root = cache_root()
    images = root / f"images-v{HOST_CACHE_ABI}"
    images.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="import-", dir=images))
    try:
        rootfs = staging / "rootfs"
        rootfs.mkdir()
        if registry_image is not None:
            _, sep, pinned = registry_image.rpartition("@")
            if not sep or not _DIGEST_RE.fullmatch(pinned) or registry_image.startswith("-"):
                raise HostError("registry image must be pinned as <repository>@sha256:<digest>")
            crane = shutil.which("crane")
            if crane is None:
                raise HostError("crane is not on PATH; use --archive or --runtime instead")
            base = [crane, "--platform", "linux/amd64"]
            config_bytes = _run([*base, "config", registry_image], timeout, "crane config").stdout
            image_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
            config = msgspec.json.decode(config_bytes)
            flat = staging / "rootfs.tar"
            _run([*base, "export", registry_image, str(flat)], timeout, "crane export")
            with tarfile.open(flat) as stream:
                apply_layer(stream, rootfs)
            flat.unlink()
        else:
            if runtime is not None:
                archive = staging / "image.tar"
                _run([runtime, "image", "save", "-o", str(archive), tag], timeout, "image save")
            assert archive is not None
            try:
                image_id, config = _apply_docker_archive(archive, tag, rootfs)
            except (tarfile.TarError, EOFError, ValueError, KeyError) as exc:
                raise HostError(f"unreadable image archive {archive}: {exc}") from exc
            if runtime is not None:
                archive.unlink()
        directory = _image_dir(root, image_id)
        with file_lock(root / "import.lock"):
            cached = (directory / "image.json").is_file()
            if not cached:
                info = {"Id": image_id, "Config": config.get("config") or {}, "RepoTags": [tag]}
                (staging / "image.json").write_text(
                    msgspec.json.encode(info).decode() + "\n", encoding="utf-8"
                )
                staging.replace(directory)
            _record_tag(root, tag, image_id)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return image_id, cached


# ---------------------------------------------------------------------------
# Wine runner
# ---------------------------------------------------------------------------


#: Explicit opt-in to run with an epoch the host cannot pin (real clock).
UNPINNED_CLOCK_ENV = "REBREW_HOST_UNPINNED_CLOCK"


def clock_refusal(environ: Mapping[str, str] | None = None) -> str:
    """Why this run must be refused for ``SOURCE_DATE_EPOCH``, or ``""``.

    Host runners cannot pin the guest clock, so a set epoch is refused unless
    ``REBREW_HOST_UNPINNED_CLOCK=1`` accepts real-time timestamps.
    """
    from rebrew.config.env import source_date_epoch

    env = os.environ if environ is None else environ
    if source_date_epoch() is None or env.get(UNPINNED_CLOCK_ENV, "").strip() == "1":
        return ""
    return (
        "execution_backend = host cannot pin the guest clock; unset SOURCE_DATE_EPOCH, "
        f"set {UNPINNED_CLOCK_ENV}=1 to accept real-time timestamps, or use a container backend"
    )


def resolve_wine(environ: Mapping[str, str] | None = None) -> Path:
    """``REBREW_HOST_WINE`` (absolute path) or ``wine`` on PATH."""
    env = os.environ if environ is None else environ
    raw = env.get("REBREW_HOST_WINE", "").strip()
    if raw:
        path = Path(raw)
        if not path.is_absolute():
            raise HostError(f"REBREW_HOST_WINE must be an absolute path, got {raw!r}")
        if not path.is_file() or not os.access(path, os.X_OK):
            raise HostError(f"REBREW_HOST_WINE is not an executable file: {raw}")
        return path
    found = shutil.which("wine", path=env.get("PATH"))
    if found is None:
        raise HostError(
            "the host backend needs Wine: set REBREW_HOST_WINE to the absolute path "
            "of a wine executable, or put wine on PATH"
        )
    return Path(found)


@lru_cache(maxsize=8)
def _wine_version(wine: str) -> str:
    try:
        result = run_process_group(
            [wine, "--version"],
            capture_output=True,
            text=True,
            timeout=60,
            env={"PATH": os.environ.get("PATH", ""), "WINEDEBUG": "-all"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HostError(f"cannot run host Wine {wine}: {exc}") from exc
    return (result.stdout or "").strip() or f"exit-{result.returncode}"


def wine_identity(wine: Path) -> str:
    """Resolved Wine path plus its ``--version`` line."""
    real = str(wine.resolve())
    return f"{real}:{_wine_version(real)}"


def backend_identity(environ: Mapping[str, str] | None = None) -> str:
    """Cache identity: host backend ABI plus the selected Wine, when any."""
    try:
        wine = wine_identity(resolve_wine(environ))
    except HostError:
        wine = "no-wine"
    return f"host-{HOST_CACHE_ABI}:{wine}"


def remap_image_path(value: str, rootfs: Path) -> str:
    """Point image ``/opt/...`` and ``Z:\\opt\\...`` spellings at *rootfs*."""
    host_w = "Z:" + str(rootfs).replace("/", "\\")
    for prefix, slash_prefix, pattern in _TREE_REMAP_PATTERNS:
        value = pattern.sub(lambda _m, p=prefix: host_w + "\\" + p, value)
        if value.startswith(slash_prefix):
            value = str(rootfs) + value
    return value


def _wine_base_env(prefix: Path) -> dict[str, str]:
    source = process_env_snapshot()
    env = {name: source[name] for name in _PASS_ENV if name in source}
    env.update(
        WINEPREFIX=str(prefix),
        WINEDEBUG="-all",
        WINEDLLOVERRIDES="mscoree,mshtml=",
        TZ="UTC0",
        LC_ALL="C",
    )
    return env


def wineprefix(
    wine: Path,
    image_id: str,
    *,
    runner: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> Path:
    """Private persistent prefix for (*wine*, *image_id*), created once under a lock."""
    key = hashlib.sha256(f"{wine_identity(wine)}\n{image_id}".encode()).hexdigest()[:24]
    root = cache_root() / "wineprefixes"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    prefix = root / key
    if (prefix / _READY).is_file():
        return prefix
    run = runner or run_process_group
    with _PREFIX_LOCK, file_lock(root / f"{key}.lock"):
        if (prefix / _READY).is_file():
            return prefix
        if prefix.exists():
            shutil.rmtree(prefix)  # an interrupted seed
        prefix.mkdir(mode=0o700)
        env = _wine_base_env(prefix)
        try:
            result = run([str(wine), "wineboot", "-i"], capture_output=True, timeout=600, env=env)
            server = wine.with_name("wineserver")
            if server.is_file():
                run([str(server), "-w"], capture_output=True, timeout=600, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise HostError(f"cannot initialize host Wine prefix {prefix}: {exc}") from exc
        if result.returncode:
            raise HostError(f"wineboot failed for {prefix} (exit {result.returncode})")
        (prefix / _READY).write_text(f"{wine_identity(wine)}\n{image_id}\n", encoding="utf-8")
    return prefix


def wine_env(
    prefix: Path,
    image_env: Mapping[str, str],
    rootfs: Path,
    config_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Pinned Wine environment with the image's INCLUDE/LIB remapped to *rootfs*.

    *config_env* carries the image's own loader settings
    (:func:`image_config_env`); its DLL overrides follow the host defaults.
    """
    env = _wine_base_env(prefix)
    overrides = (config_env or {}).get("WINEDLLOVERRIDES", "")
    if overrides:
        env["WINEDLLOVERRIDES"] = f"{env['WINEDLLOVERRIDES']};{overrides}"
    env.update({k: remap_image_path(v, rootfs) for k, v in image_env.items()})
    return env


def native_override_dlls(overrides: str) -> list[str]:
    """DLL names a ``WINEDLLOVERRIDES`` value loads native-first."""
    names: list[str] = []
    for entry in overrides.split(";"):
        dlls, sep, mode = entry.partition("=")
        if sep and mode.strip().startswith("n"):
            names += [d.strip() for d in dlls.split(",") if d.strip()]
    return names


def install_native_dlls(prefix: Path, tool_dir: Path, config_env: Mapping[str, str]) -> None:
    """Copy the image's native-first DLLs from *tool_dir* into the prefix system dir.

    Recent Wine treats DLLs such as ``msvcrt`` as KnownDLLs and loads them
    from the system directory only, ignoring a copy beside the tool, so an
    image's ``msvcrt=n,b`` would otherwise still get builtin msvcrt.
    """
    names = native_override_dlls(config_env.get("WINEDLLOVERRIDES", ""))
    if not names:
        return
    present = {p.name.casefold(): p for p in tool_dir.iterdir() if p.is_file()}
    windows = prefix / "drive_c" / "windows"
    system = windows / "syswow64" if (windows / "syswow64").is_dir() else windows / "system32"
    with file_lock(prefix / ".native-dlls.lock"):
        for name in names:
            source = present.get(f"{name}.dll".casefold())
            if source is None:
                continue
            target = system / f"{name.lower()}.dll"
            data = source.read_bytes()
            if not target.is_file() or target.read_bytes() != data:
                atomic_write_bytes(target, data)


def run_wine(
    pe_tool: str,
    args: list[str],
    *,
    image_id: str,
    image_env: Mapping[str, str],
    cwd: Path,
    timeout: float,
) -> subprocess.CompletedProcess[str]:
    """Run image tool *pe_tool* (an image path) with host Wine in *cwd*."""
    rootfs = host_rootfs(image_id)
    remapped = remap_image_path(pe_tool, rootfs)
    if remapped.upper().startswith("Z:"):
        remapped = remapped[2:].replace("\\", "/")
    tool = Path(remapped)
    if not tool.is_file() or not tool.resolve().is_relative_to(rootfs.resolve()):
        raise HostError(f"image tool {pe_tool} is not in the host image cache")
    wine = resolve_wine()
    prefix = wineprefix(wine, image_id)
    config_env = image_config_env(image_id)
    install_native_dlls(prefix, tool.parent, config_env)
    env = wine_env(prefix, image_env, rootfs, config_env)
    argv = [str(wine), str(tool), *(remap_image_path(a, rootfs) for a in args)]
    try:
        return run_process_group(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            cwd=str(cwd),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HostError(f"host Wine invocation failed: {exc}") from exc
