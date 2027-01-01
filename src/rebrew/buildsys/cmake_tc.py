"""cmake_tc.py — CMake toolchain bridge for image-backed toolchains.

The rebrew toolchain images (e.g. ``rebrew/msvc:6.0-win32``) encapsulate the
command-line tools, but CMake needs three tool commands —
``CMAKE_C_COMPILER`` / ``CMAKE_LINKER`` / ``CMAKE_AR`` — invoked with plain
argv. ``rebrew build driver <cl|link|lib|rc> -- <arguments>`` translates
CMake's invocations into image-backed calls. The driver has no Rebrew target
identity and reads ``[compiler].execution_backend`` from the top-level config.

- the project root (found by walking up from the cwd for
  ``rebrew-project.toml``) is same-path mounted, so absolute paths in the
  arguments resolve identically inside the container;
- Wine maps absolute POSIX paths through its ``Z:`` drive;
- Docker/Podman initialize one wineprefix per toolchain (``.init.lock``) and run
  each tool on a private copy leased from the pool in ``<prefix>/.jobs``:
  concurrent wineservers, or a wineboot against a live prefix, corrupt a prefix
  (MSVC6 dies with C1900/C1083). Compiles that share no debug database run
  concurrently; other tool runs hold ``.run.lock`` and run one at a time.
  Windows hosts run every tool on the initialized prefix, one at a time.
  unshare uses a private image overlay;
- ``INCLUDE``/``LIB`` point at the image's own toolchain tree, so the image
  is self-contained.

``rebrew build cmake-toolchain --toolchain msvc-6.0`` writes the CMake toolchain file
that points ``CMAKE_C_COMPILER/LINKER/AR`` at the single rebrew executable.
``rebrew build warm-sessions`` runs a build with reusable Wine sessions
when the backend is ``unshare``.
"""

from __future__ import annotations

import contextlib
import logging
import threading
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
lazy import itertools
lazy import os
lazy import re
lazy import shutil
lazy import stat
lazy import subprocess
lazy import sys
lazy import tempfile
lazy import unicodedata
lazy import uuid
lazy from collections.abc import Generator
lazy from contextlib import AbstractContextManager, nullcontext
lazy from dataclasses import replace
lazy from typing import Any

import typer

lazy from rebrew.cli import console, error_exit, json_print, option_default, require_config
lazy from rebrew.compiler.action import action_socket
lazy from rebrew.compiler.temp_dirs import xdg_cache_home
lazy from rebrew.compiler.toolchain import (
    IMAGE_CLOCK,
    IMAGE_WINE,
    ToolchainSpec,
    bind_mount,
    containerd_image_id,
    docker_hardening_args,
    image_compile_env,
    image_pe_runner,
    image_tool_command,
    image_uses_wine,
    kill_container,
)
lazy from rebrew.config import (
    ConfigError,
    check_env_wineprefix,
    read_project_toml,
    source_date_epoch,
)
lazy from rebrew.source.discovery import fold_suffix, is_folded_suffix
lazy from rebrew.utils import (
    COMPILER_EXECUTION_BACKENDS,
    CONTAINERD_SHIMS,
    EXECUTION_BACKEND_ERROR,
    atomic_write_text,
    available_cpus,
    container_backend,
    container_runtime,
    file_lock,
    remove_tree,
    run_process_group,
    safe_shlex_split,
    tail_text,
    try_file_handle_lock,
)
lazy from rebrew.workspace import walk_up_to_root

log = logging.getLogger(__name__)


#: Per-prefix thread locks paired with the sidecar ``flock``. On Windows
#: ``msvcrt.locking`` raises after a short retry instead of waiting for another
#: thread of this process, so :func:`file_lock`'s contract requires a companion
#: thread lock (same pairing as BinSync sync baselines). Keyed by prefix path so
#: unrelated toolchains still compile in parallel. Refcounted: the entry
#: is discarded when the last holder releases, so a long-lived process
#: touching many prefixes does not pin one lock per prefix forever.
class _WineprefixLock:
    __slots__ = ("count", "lock")

    def __init__(self, lock: threading.Lock, count: int = 0) -> None:
        self.lock = lock
        self.count = count

    def acquire_ref(self) -> int:
        self.count += 1
        return self.count


_WINEPREFIX_THREAD_LOCKS: dict[str, _WineprefixLock] = {}
_WINEPREFIX_THREAD_LOCKS_GUARD = threading.Lock()


@contextlib.contextmanager
def _wineprefix_thread_lock(prefix: Path) -> Generator[None]:
    """Hold the in-process lock pairing with *prefix*'s sidecar flocks.

    Keyed by the resolved path so ``/cache/p`` and ``/cache/./p`` (or a
    pre-create relative spelling) share one lock; distinct strings for the
    same directory otherwise let two threads wineboot the same prefix.
    """
    try:
        key = str(prefix.resolve())
    except OSError:
        key = str(prefix)
    with _WINEPREFIX_THREAD_LOCKS_GUARD:
        entry = _WINEPREFIX_THREAD_LOCKS.get(key)
        if entry is None:
            entry = _WineprefixLock(threading.Lock())
            _WINEPREFIX_THREAD_LOCKS[key] = entry
        entry.count += 1
        lock = entry.lock
    try:
        with lock:
            yield
    finally:
        with _WINEPREFIX_THREAD_LOCKS_GUARD:
            entry.count -= 1
            if entry.count == 0:
                del _WINEPREFIX_THREAD_LOCKS[key]


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Write cmake/toolchain-msvc-6.0-docker.cmake\n"
    "  rebrew build cmake-toolchain --toolchain msvc-6.0\n\n"
    "  # Choose the output directory\n"
    "  rebrew build cmake-toolchain --toolchain msvc-6.0-sp5 --output cmake/\n\n"
    "  cmake -B build -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-msvc-6.0-sp5-docker.cmake -DCMAKE_BUILD_TYPE=Release\n\n"
    "Supports image-backed Wine profiles with Docker, Podman, or experimental unshare.\n\n"
    "[dim]Then configure and build as usual; the file routes cl/link/lib through rebrew build driver cl/link/lib.[/dim]\n"
)


_RSP_TOKEN_RE = re.compile(r'"[^"\r\n]*"|[^\s"]+')

app = typer.Typer(
    help="Write a CMake toolchain file that drives a docker toolchain via rebrew.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


class ToolMode(StrEnum):
    """Compiler, linker, archiver, or resource compiler selection for the CMake bridge."""

    CL = "cl"
    LINK = "link"
    LIB = "lib"
    RC = "rc"


_TOOL_EXES: dict[ToolMode, str] = {
    ToolMode.CL: "CL.EXE",
    ToolMode.LINK: "LINK.EXE",
    ToolMode.LIB: "LIB.EXE",
}
#: Borland C++ 5.0 compiles with BCC32 and links with TLINK32; archives
#: (TLIB) are not bridged, so ``lib`` is refused for Borland in ``_tool_command``.
_BORLAND_TOOL_EXES: dict[ToolMode, str] = {ToolMode.CL: "BCC32.EXE", ToolMode.LINK: "TLINK32.EXE"}

#: CMake's if(MSVC_VERSION) needs a version string; per-toolchain, derived
#: from the detection tables (linker era + Rich-header compiler build) so
#: every MSVC profile stamps its own compiler version instead of msvc-6.0's.
#: Unknown (non-MSVC) profiles stamp "0.0.0": the generated file already
#: hardcodes CMAKE_C_COMPILER_ID MSVC, and the bridge rejects non-wine
#: profiles before generation (see _resolve_spec).
_CMAKE_C_COMPILER_VERSION_FALLBACK = "0.0.0"


def _cmake_c_compiler_versions() -> dict[str, str]:
    """Per-toolchain ``CMAKE_C_COMPILER_VERSION`` from the version tables.

    ``{M}.{mm:02d}.{build}`` (the CL file-version shape, e.g. msvc-6.0's
    ``12.00.8168``); era-only when no Rich build is known for the profile
    (e.g. msvc-2.0 → ``9.00``).
    """
    from rebrew.toolchain_detect import detection_tables

    # One snapshot: a profile must not be era-only to this reader and
    # build-pinned to the next line.
    tables = detection_tables()
    era_of: dict[str, tuple[int, int]] = {}
    for mm, profiles in tables.linker_era_profiles.items():
        for p in profiles:
            era_of.setdefault(p, mm)
    build_of: dict[str, int] = {}
    for build, profiles in tables.rich_build_profiles.items():
        for p in profiles:
            build_of.setdefault(p, build)
    out: dict[str, str] = {}
    for profile, mm in era_of.items():
        base = f"{mm[0]}.{mm[1]:02d}"
        out[profile] = f"{base}.{build_of[profile]}" if profile in build_of else base
    return out


_WINESERVER = "/usr/bin/wineserver"


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


def _docker_user_args() -> list[str]:
    """``--user uid:gid`` on hosts that expose unix ids (POSIX).

    Capability probe rather than an OS-name check: docker desktop hosts
    without unix uid/gid just omit the flag and use the daemon default.
    """
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        return ["--user", f"{os.getuid()}:{os.getgid()}"]
    return []


def _project_document(root: Path) -> dict[str, Any]:
    """*root*'s ``rebrew-project.toml`` checked by ``read_project_toml``, or an error exit."""
    path = root / "rebrew-project.toml"
    try:
        return read_project_toml(path)
    except ConfigError as exc:
        error_exit(f"Config error: {exc}")
    except OSError as exc:
        error_exit(f"cannot read {path}: {exc}")


def _load_profile(cfg: dict[str, Any]) -> str:
    """The compiler profile CMake builds with, from a checked project document."""
    # A target may override the project compiler profile.  CMake fixes one
    # compiler for the whole tree and has no Rebrew target identity, so fall
    # back to the project's default target: building with the project-level
    # profile there emits the wrong code generator for any target that
    # overrides it (a Processor-Pack target compiled as plain SP5 produces the
    # non-PP x87 compare idiom).
    # read_project_toml has held [project], [targets], each target and
    # [compiler] to tables; a target's own compiler table is not checked.
    default_target = cfg.get("project", {}).get("default_target")
    if isinstance(default_target, str) and default_target in cfg.get("targets", {}):
        target_compiler = cfg["targets"][default_target].get("compiler")
        if isinstance(target_compiler, dict) and target_compiler.get("profile"):
            return str(target_compiler["profile"])
    return str(cfg.get("compiler", {}).get("profile", "msvc-6.0"))


def _resolve_spec(name: str, *, json_mode: bool = False) -> ToolchainSpec:
    from rebrew.compiler import toolchain

    registry, _origins = toolchain.registry_snapshot()
    spec = registry.get(name)
    if spec is None:
        error_exit(toolchain.unknown_toolchain(name, registry), json_mode=json_mode)
    if spec.image is None:
        error_exit(
            f"toolchain {name!r} has no docker image, nothing to bridge", json_mode=json_mode
        )
    if spec.runtime != "wine":
        error_exit(
            f"toolchain {name!r} runs through a {spec.runtime} image ({spec.image}); "
            "CMake needs an MSVC toolchain that runs under Wine, "
            "for example --toolchain msvc-6.0",
            json_mode=json_mode,
        )
    if spec.tool_root is None:
        error_exit(
            f"toolchain {name!r} has no tool_root in its spec; the CMake "
            "bridge needs the container dir that holds the tools "
            f"(image {spec.image}). Plugin toolchains must declare tool_root",
            json_mode=json_mode,
        )
    return spec


# ---------------------------------------------------------------------------
# Path translation and argument rewriting
# ---------------------------------------------------------------------------


def _to_w(p: str) -> str:
    """Absolute unix path -> wine ``Z:\\`` form; relative paths pass through."""
    if p.startswith("/"):
        return "Z:" + p.replace("/", "\\")
    return p


def _is_host_path(arg: str) -> bool:
    """True when *arg* is an absolute POSIX path wine must see as ``Z:\\``.

    Capability probe rather than a hardcoded directory list (/home, /tmp,
    ...): any second slash after the leading one marks a multi-segment path,
    while MSVC option flags (``/O2``, ``/Gd``, ``/nologo``) are a single
    slash plus one flag word and never contain another.  A root-level
    ``/name`` counts only when it exists on the host.
    """
    if not arg.startswith("/") or len(arg) < 2:
        return False
    rest = arg[1:]
    return "/" in rest or Path(arg).exists()


def _is_globbed_host_path(arg: str, suffixes: tuple[str, ...]) -> bool:
    """True when *arg* is a root-level glob (``/*.obj``) with a folded suffix.

    CMake/Ninja may spell the extension in any case (``.OBJ``, ``.C``) on a
    case-insensitive Windows filesystem; a case-sensitive ``startswith``
    left those untranslated, so wine resolved them against its own cwd.
    """
    if not arg.startswith("/*."):
        return False
    return is_folded_suffix(PurePosixPath(arg), *suffixes)


def _rewrite_args(mode: str, args: list[str]) -> list[str]:
    if mode not in ("cl", "link", "lib"):
        raise ConfigError(f"unknown tool mode {mode!r}; expected 'cl', 'link' or 'lib'")
    out: list[str] = []
    # One cwd snapshot per rewrite: ``Path.cwd()`` (a getcwd syscall) is
    # invariant across the arg list, but ``/Fo``/``/Fd`` relative outputs
    # each paid one. The string form is built lazily on first use.
    cwd_str: str | None = None

    def _cwd() -> str:
        nonlocal cwd_str
        if cwd_str is None:
            cwd_str = str(Path.cwd())
        return cwd_str

    for arg in args:
        if mode == "cl":
            if arg.startswith("/I") and len(arg) > 2:
                d = arg[2:]
                out.append("/I" + _to_w(d) if d.startswith("/") else arg)
                continue
            if arg.startswith("/Fo"):
                p = arg[3:]
                # MSVC/CMake spellings vary by case (``.OBJ``), so the
                # extension test folds case like the link-flag ladder below.
                if ".obj" in p.lower():
                    if p.startswith("/"):
                        p = _to_w(p)
                    elif p.lower().endswith(".obj"):
                        p = _to_w(f"{_cwd()}/{p}")
                out.append("/Fo" + p)
                continue
            if arg.startswith("/Fd"):
                p = arg[3:]
                if p.startswith("/"):
                    p = _to_w(p)
                elif p and p != "-":
                    p = _to_w(f"{_cwd()}/{p}")
                out.append("/Fd" + p)
                continue
            if arg.startswith("/Fe"):
                p = arg[3:]
                out.append("/Fe" + _to_w(p) if p.startswith("/") else arg)
                continue
            if arg.startswith("/Fp"):
                p = arg[3:]
                out.append("/Fp" + _to_w(p) if p.startswith("/") else arg)
                continue
            if _is_globbed_host_path(arg, (".c", ".cpp", ".cc", ".cxx")):
                out.append(_to_w(arg))
                continue
            out.append(_to_w(arg) if _is_host_path(arg) else arg)
        elif mode == "link":
            # One upper() per arg: the flag ladder below re-uppercased the
            # same string once per candidate (7 allocs + scans per arg).
            upper = arg.upper()
            if upper.startswith("/ORDER:@"):
                out.append("/ORDER:@" + _to_w(arg[len("/ORDER:@") :]))
                continue
            for flag, name in (
                ("/OUT:", "OUT"),
                ("/DEF:", "DEF"),
                ("/STUB:", "STUB"),
                ("/LIBPATH:", "LIBPATH"),
                ("/IMPLIB:", "IMPLIB"),
                ("/PDB:", "PDB"),
                ("/MAP:", "MAP"),
            ):
                if upper.startswith(flag) and ":" in arg:
                    out.append(f"/{name}:" + _to_w(arg.split(":", 1)[1]))
                    break
            else:
                if _is_host_path(arg) or _is_globbed_host_path(arg, (".obj", ".lib")):
                    out.append(_to_w(arg))
                else:
                    out.append(arg)
        else:  # lib
            # ``/EXTRACT:`` and ``/REMOVE:`` name an archive member
            # (``..\build\intel\mt_obj\strrchr.obj``), not a host path; a
            # member name reaches the container as a Z: path otherwise.
            upper = arg.upper()
            for flag in ("/EXTRACT:", "/REMOVE:"):
                if upper.startswith(flag):
                    out.append(flag + arg[len(flag) :])
                    break
            else:
                for flag in ("/OUT:", "/DEF:", "/LIST:", "/LIBPATH:"):
                    if upper.startswith(flag):
                        out.append(flag + _to_w(arg[len(flag) :]))
                        break
                else:
                    host_path = _is_host_path(arg) or _is_globbed_host_path(arg, (".obj", ".lib"))
                    out.append(_to_w(arg) if host_path else arg)
    return out


# ---------------------------------------------------------------------------
# Wine prefixes and container execution
# ---------------------------------------------------------------------------


def _wineprefix(spec: ToolchainSpec) -> Path:
    """``REBREW_WINEPREFIX`` (must be absolute), else the per-toolchain XDG cache dir.

    A relative prefix would resolve against CMake's per-target build dir and
    reach ``docker -v`` as a named volume instead of a bind mount. Always
    returns a resolved path so the thread lock, sidecar flocks, and bind
    mounts name one directory.
    """
    env = os.environ.get("REBREW_WINEPREFIX", "").strip()
    if env:
        try:
            check_env_wineprefix(env)
        except ConfigError as exc:
            error_exit(str(exc))
        prefix = Path(env).expanduser()
    else:
        prefix = xdg_cache_home() / f"rebrew-{spec.name}-wineprefix"
    try:
        return prefix.resolve()
    except OSError:
        return prefix


def _container_run_prefix(name: str, runtime: str | None) -> list[str]:
    return [
        container_runtime(runtime) if runtime else container_runtime(),
        "run",
        "--rm",
        *docker_hardening_args(backend=runtime),
        "--name",
        name,
        *_docker_user_args(),
    ]


def _ensure_wineprefix(prefix: Path, spec: ToolchainSpec, *, runtime: str | None = None) -> None:
    """Initialize the shared prefix exactly once (parallel builds race)."""
    stamp = prefix / ".update-timestamp"
    if stamp.exists():
        return
    prefix.mkdir(parents=True, exist_ok=True)
    assert spec.image is not None  # _resolve_spec validated it
    lock_path = prefix / ".init.lock"
    with _wineprefix_thread_lock(prefix), file_lock(lock_path):
        if stamp.exists():
            return
        name = f"rebrew-{spec.name}-wineboot-{uuid.uuid4().hex[:12]}"
        try:
            r = run_process_group(
                [
                    *_container_run_prefix(name, runtime),
                    "-e",
                    f"WINEPREFIX={prefix}",
                    "-v",
                    bind_mount(prefix, prefix),
                    "--entrypoint",
                    "/bin/sh",
                    "--",
                    spec.image,
                    "-c",
                    # Wait for wineserver: it writes the registry only when it
                    # exits, and the container's end kills it.
                    f'{IMAGE_WINE} "$@" && exec {_WINESERVER} -w',
                    "sh",
                    "wineboot",
                    "-u",
                ],
                capture_output=True,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            kill_container(name, runtime=runtime)
            stamp.unlink(missing_ok=True)
            error_exit(f"wineprefix init timed out after 300 s: {prefix}")
        except KeyboardInterrupt, SystemExit:
            # SystemExit is the SIGTERM/SIGHUP path (exit_for_signal);
            # without the kill the wineboot container outlives this process.
            kill_container(name, runtime=runtime)
            stamp.unlink(missing_ok=True)
            raise
        if r.returncode != 0:
            # Wine stamps the prefix before it fills it; a stamp left here
            # would pass the half-initialized prefix off as ready.
            stamp.unlink(missing_ok=True)
            # A half-initialized prefix makes every later compile fail with
            # confusing wine errors; fail here where the cause is visible.
            stderr = tail_text(r.stderr.decode("utf-8", errors="replace"), 400).strip()
            if "No such image" in stderr:
                error_exit(
                    f"image {spec.image} is not built; run 'rebrew toolchain build {spec.name}'"
                )
            error_exit(
                f"cannot set up the Wine prefix {prefix} (exit code {r.returncode}): {stderr}"
            )
        # Stamp the prefix while the lock is held if Wine did not. Wine's own
        # stamp holds the image's wine.inf time: blanking it makes the first
        # run on every copy update the prefix again and print a notice.
        if not stamp.exists():
            stamp.write_text("", encoding="utf-8", newline="")


#: Entries of an initialized prefix that belong to the driver, not to Wine.
_PREFIX_STATE = frozenset({".init.lock", ".run.lock", ".jobs"})


@dataclass(slots=True)
class _PrefixLease:
    """A Wine prefix held by one tool run; *clean* returns it to the pool."""

    path: Path
    clean: bool = False


def _discard_prefix(path: Path) -> None:
    """Remove a leased copy; a survivor is retried by the slot's next lease."""
    try:
        remove_tree(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.warning("could not remove Wine prefix copy %s: %s", path, exc)


def _seed_prefix(template: Path, dest: Path) -> None:
    """Copy the initialized *template* to *dest*, sharing blocks where supported."""

    def ignore(directory: str, names: list[str]) -> set[str]:
        return set(names) & _PREFIX_STATE if directory == str(template) else set()

    # The lock keeps out a wineboot, and an older rebrew running a tool in place.
    with file_lock(template / ".init.lock"):
        if not (template / ".update-timestamp").exists():
            error_exit(f"the Wine prefix {template} is not initialized; run the build again")
        try:
            shutil.copytree(template, dest, symlinks=True, ignore=ignore)
        except OSError as exc:
            _discard_prefix(dest)
            error_exit(f"cannot copy the Wine prefix {template}: {tail_text(str(exc), 400)}")


@contextlib.contextmanager
def _lease_prefix(template: Path, *, serial: bool) -> Generator[_PrefixLease]:
    """Hold a Wine prefix no other tool run can use, seeded from *template*.

    A free slot ``.jobs/<n>`` is renamed to a unique name for the run and back
    after a clean one, so the copy of an interrupted run is never reused, even
    while its orphaned container still writes to it. Slots grow to the peak
    number of concurrent runs. *serial* runs also exclude each other.

    Windows has neither ``flock`` probing nor Wine's symlinks, so runs there
    hold the template itself, one at a time.
    """
    if os.name == "nt":
        # Thread lock first: a second thread's sidecar lock raises on Windows
        # instead of waiting. ``.init.lock`` keeps out a concurrent wineboot.
        with (
            _wineprefix_thread_lock(template),
            file_lock(template / ".init.lock"),
            file_lock(template / ".run.lock"),
        ):
            yield _PrefixLease(template)
        return
    jobs = template / ".jobs"
    with file_lock(template / ".run.lock") if serial else nullcontext():
        jobs.mkdir(exist_ok=True)
        for index in itertools.count():
            with (
                (jobs / f"{index}.lock").open("a", encoding="utf-8") as handle,
                try_file_handle_lock(handle) as taken,
            ):
                if not taken:
                    continue
                for stale in jobs.glob(f"{index}.run-*"):
                    _discard_prefix(stale)
                ready = jobs / str(index)
                lease = _PrefixLease(jobs / f"{index}.run-{uuid.uuid4().hex[:12]}")
                try:
                    ready.rename(lease.path)
                except FileNotFoundError:
                    _seed_prefix(template, lease.path)
                try:
                    yield lease
                finally:
                    if lease.clean:
                        lease.path.rename(ready)
                    else:
                        _discard_prefix(lease.path)
                return


def _independent_compile(spec: ToolchainSpec, mode: str, args: list[str]) -> bool:
    """Whether a run only compiles, and writes no file another compile also writes.

    ``/Zi``, ``/ZI``, ``/Gm`` and ``/Gi`` update a program or incremental
    database that a target's compiles share, and BCC32 ``-H`` a precompiled
    header file. A response file can hold any of them, so it does not qualify.
    """
    if mode != "cl" or not any(arg in {"/c", "-c"} for arg in args):
        return False
    shared = ("H",) if spec.family == "borland" else ("Zi", "ZI", "Gm", "Gi")
    return not any(
        arg.startswith("@") or (arg.startswith(("/", "-")) and arg[1:].startswith(shared))
        for arg in args
    )


#: CL/LINK response files are argument lists, not source.  8 MiB is far past
#: any real CMake response file and stops a project file that names
#: ``@/dev/zero`` (or another unbounded path) from copying it into the
#: project tree and into the container command.
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024


def _inside_root_nfc(source: Path, root: Path) -> bool:
    """Whether *source* sits under *root* once both are NFC-normalized.

    The byte-level ``is_relative_to`` misses the same directory spelled
    NFD by the volume and NFC by CMake; normalizing only for this
    membership question keeps non-UTF-8 bytes (surrogateescape) intact.
    """
    src = str(source)
    dst = str(root)
    if src.isascii() and dst.isascii():
        return False
    src_nfc = src if src.isascii() else unicodedata.normalize("NFC", src)
    dst_nfc = dst if dst.isascii() else unicodedata.normalize("NFC", dst)
    return PurePosixPath(src_nfc).is_relative_to(PurePosixPath(dst_nfc))


def _response_source(raw: str, root: Path) -> Path:
    """The response file *raw* names, when it is a regular file inside *root*.

    CMake's ``@file`` arguments are the project's own response files.  A path
    that is absolute outside the project, climbs out with ``..``, or is a
    symlink to either would be read here and copied into the project tree
    with the analyst's privileges, so both the path and its target have to
    land inside *root*.  A directory, device, or fifo is not a response file.
    """
    spelling = raw.strip().strip('"')
    if not spelling:
        raise ValueError("empty response file path")
    root_resolved = root.resolve()
    candidate = Path(spelling)
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    try:
        # lstat, not stat: a symlink to a regular file outside the project
        # would pass is_file() and then resolve() would follow it.
        info = candidate.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"response file is not a regular file: {candidate}")
        source = candidate.resolve()
    except OSError as exc:
        raise ValueError(f"cannot read response file: {candidate}") from exc
    # Byte-level containment under NFC: a decomposing volume hands back
    # NFD spellings of the same directory CMake recorded in NFC (and a
    # normalizing filesystem resolves both to one file), so a plain
    # ``is_relative_to`` refuses an inside-project file.  Compare NFC
    # forms; a surrogateescape byte survives NFC untouched, and a
    # surrogate in ``root_resolved`` bytes cannot match a path without
    # it, so the escape check keeps its teeth.
    inside = source.is_relative_to(root_resolved) or _inside_root_nfc(source, root_resolved)
    if not inside:
        raise ValueError(f"response file escapes the project: {source}")
    if info.st_size > _MAX_RESPONSE_BYTES:
        raise ValueError(f"response file exceeds {_MAX_RESPONSE_BYTES:,} bytes: {source}")
    return source


def _rewrite_response_files(
    mode: str, args: list[str], directory: Path, *, root: Path | None = None
) -> list[str]:
    """Copy response files with POSIX paths translated for Wine; keep originals.

    *root* is the project directory every response file must resolve inside.
    Callers that already found it pass it; a direct call falls back to the
    walk from the cwd.
    """
    if root is None:
        root = walk_up_to_root(Path.cwd())
    if root is None:
        raise ValueError("no rebrew-project.toml found above the cwd")
    active: set[Path] = set()

    def copy_arg(arg: str) -> str:
        if not arg.startswith("@"):
            return arg
        source = _response_source(arg[1:], root)
        if source in active:
            raise ValueError(f"Recursive response file: {source}")
        active.add(source)
        # Read cap + 1 because replacement can race lstat. CMake response
        # files use host encoding, so surrogateescape preserves every byte.
        try:
            with source.open("rb") as handle:
                raw = handle.read(_MAX_RESPONSE_BYTES + 1)
        except OSError as exc:
            raise ValueError(f"cannot read response file: {source}") from exc
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise ValueError(f"response file exceeds {_MAX_RESPONSE_BYTES:,} bytes: {source}")
        content = raw.decode("utf-8", errors="surrogateescape")

        # Rewrite whole quoted/unquoted tokens, retaining response-file quoting.
        def rewrite(match: re.Match[str]) -> str:
            token = match.group(0)
            quoted = token.startswith('"')
            value = token[1:-1] if quoted else token
            value = copy_arg(value) if value.startswith("@") else _rewrite_args(mode, [value])[0]
            return '"' + value + '"' if quoted else value

        try:
            content = _RSP_TOKEN_RE.sub(rewrite, content)
        finally:
            active.discard(source)
        dest = directory / (uuid.uuid4().hex + ".rsp")
        dest.write_text(content, encoding="utf-8", errors="surrogateescape", newline="")
        return "@" + _to_w(str(dest))

    return [copy_arg(arg) for arg in args]


def _borland_args(
    spec: ToolchainSpec, mode: str, args: list[str], directory: Path | None, root: Path
) -> list[str]:
    """BCC32 or TLINK32 arguments with host paths in Wine form.

    The image's TLINK32.CFG names a ``D:\\BC5`` install, so the install's own
    INCLUDE and LIB directories are passed explicitly. TLINK32 takes
    ``objects, exe, map, libraries, def, resources``; CMake's flat list is
    sorted into those fields and written as a response file, one field per
    line with ``+`` continuing the object list. A ``@file`` argument (Ninja's
    object list for a long link) is expanded into that flat list first.
    """
    assert spec.tool_root is not None  # _resolve_spec validated it
    if mode not in ("cl", "link"):
        raise ConfigError(f"Borland CMake bridge has no {mode!r} tool; expected 'cl' or 'link'")
    install = PurePosixPath(spec.tool_root).parent
    cwd = Path.cwd()
    if mode == "cl":
        out = [f"-I{_to_w(str(install / 'INCLUDE'))}"]
        # BCC32 resolves quoted includes from the cwd (CMake's build dir), not
        # the source's directory; rebrew test passes that directory next.
        sources = [a for a in args if is_folded_suffix(PurePosixPath(a), ".c", ".cpp")]
        out += [f"-I{_to_w(str((cwd / s).parent))}" for s in sources[-1:]]
        for arg in args:
            if arg.startswith("-o") and len(arg) > 2:
                out.append("-o" + _to_w(str(cwd / arg[2:])))
            elif arg.startswith(("-I", "-L", "-n")) and arg[2:].startswith("/"):
                out.append(arg[:2] + _to_w(arg[2:]))
            else:
                out.append(_to_w(arg) if _is_host_path(arg) else arg)
        return out
    flat: list[str] = []
    for arg in args:
        if arg.startswith("@"):
            source = _response_source(arg[1:], root)
            # safe_shlex_split, not POSIX shlex.split: response paths may
            # carry Windows backslashes a POSIX split eats as escapes.
            flat += safe_shlex_split(
                source.read_text(encoding="utf-8", errors="surrogateescape", newline="")
            )
        else:
            flat.append(arg)
    flags: list[str] = []
    fields: dict[str, list[str]] = {".obj": [], ".lib": [], ".def": [], ".res": []}
    target = ""
    for arg in flat:
        if arg.upper().startswith("/OUT:"):
            target = _to_w(str(cwd / arg[len("/OUT:") :]))
            continue
        suffix = fold_suffix(PurePosixPath(arg).suffix)
        if suffix in fields:
            # A bare name (c0w32.obj, import32.lib) is searched on the LIB path.
            fields[suffix].append(_to_w(str(cwd / arg)) if "/" in arg else arg)
        elif arg.startswith(("/L", "-L")) and arg[2:].startswith("/"):
            flags.append(arg[:2] + _to_w(arg[2:]))
        elif arg.startswith(("/", "-")) and not _is_host_path(arg):
            flags.append(arg)
        else:
            raise ConfigError(f"unrecognized TLINK32 argument {arg!r}")
    if not target:
        raise ConfigError("TLINK32 needs the image as /OUT:<file>")
    if not fields[".obj"] or len(fields[".def"]) > 1:
        raise ConfigError("TLINK32 needs at least one object and at most one .def file")
    head = " ".join([*flags, f"/L{_to_w(str(install / 'LIB'))}"])
    lines = [
        head + " " + " +\r\n".join(fields[".obj"]),
        target,
        target.rsplit(".", 1)[0] + ".map",
        " ".join(fields[".lib"]),
        " ".join(fields[".def"]),
        " ".join(fields[".res"]),
    ]
    assert directory is not None  # _response_dir stages one for every Borland link
    # TLINK32 reads the response file in the ANSI code page (its sibling
    # ``_response_source`` path already round-trips raw bytes via
    # surrogateescape), so write Windows-1252, not ASCII: a ``café.obj``
    # or a raw 0xE9 byte from disk must reach the linker, not raise
    # ``UnicodeEncodeError``.  A character outside Windows-1252 (CJK)
    # cannot be named to TLINK at all; name it in a ConfigError rather
    # than crashing with a codec error.
    try:
        payload = ("\r\n".join(lines) + "\r\n").encode("cp1252", errors="surrogateescape")
    except UnicodeEncodeError as exc:
        bad = exc.object[exc.start]
        raise ConfigError(
            f"TLINK32 response file cannot name {bad!r} in Windows-1252: "
            "the Borland linker takes ANSI paths only"
        ) from exc
    response = directory / (uuid.uuid4().hex + ".rsp")
    response.write_bytes(payload)
    return ["@" + _to_w(str(response))]


def _response_dir(
    spec: ToolchainSpec, mode: str, args: list[str], root: Path
) -> AbstractContextManager[str | None]:
    """A staging directory under ``<root>/.rebrew`` when this run writes a response file.

    Containers see only the project root, so staged copies live inside it.
    """
    if mode == "rc":
        return nullcontext(None)
    if not any(a.startswith("@") for a in args) and not (
        spec.family == "borland" and mode == "link"
    ):
        return nullcontext(None)
    state = root / ".rebrew"
    state.mkdir(exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="rsp-", dir=state)


def _container_args(
    spec: ToolchainSpec, mode: str, args: list[str], directory: Path | None, root: Path
) -> list[str]:
    if spec.family == "borland":
        return _borland_args(spec, mode, args, directory, root)
    if mode == "rc":
        return [_to_w(arg) if _is_host_path(arg) else arg for arg in args]
    if directory is None:  # no @file argument to restage
        return _rewrite_args(mode, args)
    return _rewrite_args(mode, _rewrite_response_files(mode, args, directory, root=root))


def _docker_run(
    spec: ToolchainSpec, mode: str, args: list[str], *, runtime: str | None = None
) -> int:
    root = walk_up_to_root(Path.cwd())
    if root is None:
        error_exit(
            "rebrew build driver: no rebrew-project.toml found above the cwd; run "
            "CMake from inside the project (build dir under the project root)"
        )
    backend = container_backend(runtime)
    # Same-path mount: map the project root out of __FILE__/debug bytes.
    env = image_compile_env(spec, workdir=root)
    wine = image_uses_wine(spec)
    entrypoint, command = _tool_command(spec, ToolMode(mode), wine, "SOURCE_DATE_EPOCH" in env)
    if backend in CONTAINERD_SHIMS:
        spec = replace(spec, image=containerd_image_id(spec, backend))
    assert spec.image is not None  # _resolve_spec validated it
    prefix = None
    if wine:
        prefix = _wineprefix(spec)
        _ensure_wineprefix(prefix, spec, runtime=runtime)
        env.update(WINEPREFIX=str(prefix), XDG_CACHE_HOME=str(prefix / "xdg-cache"))

    name = f"rebrew-{spec.name}-{mode}-{uuid.uuid4().hex[:12]}"
    cmd = _container_run_prefix(name, runtime)
    for key, value in env.items():
        cmd += ["-e", f"{key}={value}"]
    cmd += ["-v", bind_mount(root, root)]
    tail = [
        "-w",
        str(Path.cwd()),
        "--entrypoint",
        entrypoint,
        "--",
        spec.image,
        *command,
    ]

    with _response_dir(spec, mode, args, root) as rsp_dir:
        tail.extend(_container_args(spec, mode, args, Path(rsp_dir) if rsp_dir else None, root))
        with (
            nullcontext()
            if prefix is None
            else _lease_prefix(prefix, serial=not _independent_compile(spec, mode, args))
        ) as lease:
            if lease is not None and prefix is not None:
                # Mounted where the template is, so the tool sees the same paths.
                cmd += ["-v", bind_mount(lease.path, prefix)]
            cmd += tail
            try:
                r = run_process_group(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3600,
                )
            except subprocess.TimeoutExpired, KeyboardInterrupt, SystemExit:
                # SystemExit is the SIGTERM/SIGHUP path (exit_for_signal):
                # killing only the docker CLI orphans the named container.
                kill_container(name, runtime=runtime)
                raise
            if lease is not None:
                # 125 and up: the runtime failed or something killed the container.
                lease.clean = 0 <= r.returncode < 125
    sys.stdout.write((r.stdout + r.stderr).replace("\r", ""))
    sys.stdout.flush()
    return r.returncode


def _tool_command(
    spec: ToolchainSpec, mode: ToolMode, wine: bool, fixed_clock: bool
) -> tuple[str, list[str]]:
    assert spec.tool_root is not None
    if fixed_clock and image_pe_runner(spec) == "wibo":
        raise ConfigError("SOURCE_DATE_EPOCH clock requires the wine runner")
    exes = _BORLAND_TOOL_EXES if spec.family == "borland" else _TOOL_EXES
    root = PurePosixPath(spec.tool_root)
    if mode == "rc" and spec.family == "msvc" and root.parent.name == "VC98":
        tool = (root.parents[1] / "Common/MSDev98/Bin/RC.EXE").as_posix()
    elif mode in exes:
        tool = (root / exes[mode]).as_posix()
    else:
        raise ConfigError(f"toolchain {spec.name!r} has no {mode} tool in the CMake bridge")
    if wine and mode == "rc":
        tool = _to_w(tool)
    return image_tool_command(tool, wine=wine, fixed_clock=fixed_clock)


def _unshare_run(
    spec: ToolchainSpec, mode: str, args: list[str], *, image_id: str | None = None
) -> int:
    """Run CMake tools in a private image overlay, retaining host project paths.

    Under ``rebrew build warm-sessions`` the overlay is a warm sandbox whose
    persistent wineserver was started under the same clock.
    """
    from rebrew.compiler.toolchain import run_toolchain, unshare_image_id

    root = walk_up_to_root(Path.cwd())
    assert root is not None  # driver_main validated the project root
    assert spec.image is not None
    assert spec.tool_root is not None
    from rebrew.compiler.unshare import SESSIONS_ENV, in_warm_session_scope

    epoch = source_date_epoch()
    wine = image_uses_wine(spec)
    entrypoint, command = _tool_command(spec, ToolMode(mode), wine, epoch is not None)
    if wine:
        session: list[str] | None = ([IMAGE_CLOCK] if epoch is not None else []) + [
            _WINESERVER,
            "-p",
        ]
    elif os.environ.get(SESSIONS_ENV) or in_warm_session_scope():
        session = ["/bin/true"]
    else:
        session = None
    with _response_dir(spec, mode, args, root) as rsp_dir:
        command.extend(_container_args(spec, mode, args, Path(rsp_dir) if rsp_dir else None, root))
        # A response file's quoting is not parsed; such a compile stays local.
        offered = mode == "cl" and rsp_dir is None and action_socket()
        options: dict[str, Any] = {"compile_args": args} if offered else {}
        result = run_toolchain(
            replace(spec, image_entrypoint=entrypoint),
            command,
            workdir=root,
            project_cwd=Path.cwd(),
            image_id=image_id or unshare_image_id(spec.image),
            execution_backend="unshare",
            timeout=3600,
            session=session,
            **options,
        )
    sys.stdout.write((result.stdout + result.stderr).replace("\r", ""))
    sys.stdout.flush()
    return result.returncode


def _host_run(spec: ToolchainSpec, mode: str, args: list[str]) -> int:
    """Run a CMake tool from the host image cache with host Wine (``host`` backend).

    Paths stay host paths: Wine's ``Z:`` drive is the host root, so the same
    argument rewrite as the same-path container mount applies.
    """
    from rebrew.compiler.host import HostError, clock_refusal, host_image_id, run_wine
    from rebrew.compiler.toolchain import ToolchainError, host_import_hint, image_msvc_env

    root = walk_up_to_root(Path.cwd())
    assert root is not None  # driver_main validated the project root
    assert spec.image is not None and spec.tool_root is not None
    # REBREW_RUNNER/REBREW_PE_RUNNER pick a loader inside images; host uses host Wine.
    if spec.runtime != "wine":
        raise ToolchainError(
            f"toolchain {spec.name!r}: execution_backend = host runs only Wine profiles "
            "in the CMake bridge",
            kind="validation",
            name=spec.name,
        )
    if refusal := clock_refusal():
        raise ConfigError(refusal)
    image_id = host_image_id(spec.image)
    if not image_id:
        raise ToolchainError(
            f"toolchain {spec.name!r}: image {spec.image} is not imported for the host "
            f"backend; {host_import_hint(spec)}",
            kind="missing",
            name=spec.name,
        )
    _entrypoint, command = _tool_command(spec, ToolMode(mode), True, False)
    tool = command[-1]
    with _response_dir(spec, mode, args, root) as rsp_dir:
        tool_args = _container_args(spec, mode, args, Path(rsp_dir) if rsp_dir else None, root)
        try:
            result = run_wine(
                tool,
                tool_args,
                image_id=image_id,
                image_env=image_msvc_env(spec),
                cwd=Path.cwd(),
                timeout=3600,
            )
        except HostError as exc:
            raise ToolchainError(str(exc), kind="invocation", name=spec.name) from exc
    sys.stdout.write((result.stdout + result.stderr).replace("\r", ""))
    sys.stdout.flush()
    return result.returncode


def driver_main(
    mode: ToolMode = typer.Argument(
        ..., metavar="mode", help="Tool to invoke: cl, link, lib, or rc"
    ),
    args: list[str] = typer.Argument(None, help="Tool arguments (place flags after --)"),
) -> None:
    """Run a CMake tool: rebrew build driver <cl|link|lib|rc> -- <arguments>."""
    root = walk_up_to_root(Path.cwd())
    if root is None:
        error_exit(
            "rebrew build driver: no rebrew-project.toml found above the cwd; run "
            "CMake from inside the project (build dir under the project root)"
        )
    # Per-file compiler selection.  CMake fixes one compiler for the whole
    # target through the toolchain file, and COMPILE_FLAGS is the only per-file
    # lever it has -- so accept the toolchain as a pseudo-flag and strip it
    # before the real command line is built.  Without this a per-function
    # toolchain pin could only ever affect `rebrew test`, never the linked
    # bytes (guild-rebrew measured a real +11 byte gain that was unreachable
    # for exactly this reason).
    argv = []
    pinned: str | None = None
    # The generated default comes first; a later per-file pin overrides it.
    for a in args or []:
        if a.startswith(("/REBREW_TOOLCHAIN:", "-REBREW_TOOLCHAIN:")):
            pinned = a.split(":", 1)[1]
        else:
            argv.append(a)
    project = _project_document(root)
    name = pinned or os.environ.get("REBREW_TOOLCHAIN", "").strip() or _load_profile(project)
    spec = _resolve_spec(name)
    from rebrew.compiler.toolchain import ToolchainError

    # CMake has a profile pin, but no Rebrew target identity: use the project backend.
    # REBREW_EXECUTION_BACKEND overrides it per machine, as for project loads.
    backend = os.environ.get("REBREW_EXECUTION_BACKEND", "").strip() or project.get(
        "compiler", {}
    ).get("execution_backend", "")
    if backend not in ("", *COMPILER_EXECUTION_BACKENDS):
        error_exit(EXECUTION_BACKEND_ERROR)
    try:
        if backend == "host":
            rc = _host_run(spec, mode.value, argv)
        elif backend == "unshare":
            if mode == ToolMode.CL and image_uses_wine(spec):
                from rebrew.buildsys.cmake_cache import run_cached_cl

                rc = run_cached_cl(
                    root,
                    spec,
                    argv,
                    lambda image: _unshare_run(
                        spec, mode.value, argv, **({"image_id": image} if image else {})
                    ),
                )
            else:
                rc = _unshare_run(spec, mode.value, argv)
        else:
            rc = _docker_run(spec, mode.value, argv, **({"runtime": backend} if backend else {}))
    except (ConfigError, ToolchainError) as exc:
        error_exit(str(exc))
    except OSError as exc:
        # A missing container runtime surfaces as FileNotFoundError from
        # the spawn; name it instead of leaking the raw errno text.
        if exc.filename is not None and shutil.which(str(exc.filename)) is None:
            error_exit(
                f"{exc.filename} is not available to run toolchain images",
                hint="Install docker (or set REBREW_CONTAINER_RUNTIME) and retry.",
            )
        raise
    except subprocess.TimeoutExpired:
        # A hung wine build must exit with a clean message, not a raw
        # traceback polluting CMake's error output.
        error_exit(f"rebrew build driver {mode.value}: toolchain command timed out after 3,600 s")
    sys.exit(rc)


def warm_sessions_main(
    command: list[str] = typer.Argument(
        ..., metavar="command", help="Build command to run (place it after --)"
    ),
    workers: int | None = typer.Option(
        None,
        "--workers",
        min=1,
        help="Most warm sandboxes at once (default: CPUs this process may run on)",
    ),
) -> None:
    """Run a build command with warm Wine sessions for its unshare tool runs."""
    root = walk_up_to_root(Path.cwd())
    if root is None:
        error_exit("rebrew build warm-sessions: no rebrew-project.toml found above the cwd")
    backend = _project_document(root).get("compiler", {}).get("execution_backend", "")
    if backend != "unshare":
        error_exit(
            "rebrew build warm-sessions serves [compiler] execution_backend = "
            f'"unshare" builds; this project uses {backend or "docker"!r}'
        )
    from rebrew.compiler.unshare import UnshareError, serve_sessions

    if workers is None:
        # Size the default pool from the CPUs this process may run on, not
        # every CPU on the machine (``utils.available_cpus``). An explicit
        # ``--workers`` is honoured as given.
        workers = available_cpus()

    try:
        rc = serve_sessions(command, workers=workers or available_cpus())
    except (UnshareError, OSError) as exc:
        error_exit(f"rebrew build warm-sessions: {exc}")
    # A command killed by a signal exits the way a shell reports it.
    sys.exit(128 - rc if rc < 0 else rc)


# ---------------------------------------------------------------------------
# `rebrew build cmake-toolchain`: generate the CMake toolchain file
# ---------------------------------------------------------------------------


def generate_toolchain_file(spec: ToolchainSpec, out_dir: Path) -> Path:
    """Write a profile entry point and the shared CMake driver rules."""
    version = _cmake_c_compiler_versions().get(spec.name, _CMAKE_C_COMPILER_VERSION_FALLBACK)
    name = spec.name
    dialect = "borland" if spec.family == "borland" else "msvc"
    text = f"""# CMake toolchain file for {name} using the pinned toolchain image.
# Generated by `rebrew build cmake-toolchain --toolchain {name}`. Do not edit it by hand.
#
# rebrew build driver cl/link/lib runs CMake invocations through
# the configured execution backend using {spec.image}.
# Build the image first:  rebrew toolchain build {name}
#
# Usage:
#   cmake -B build -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-{name}-docker.cmake -DCMAKE_BUILD_TYPE=Release
#   cmake --build build -j8

set(_rebrew_cmake_profile "{name}")
set(CMAKE_C_COMPILER_VERSION "{version}" CACHE STRING "" FORCE)
include("${{CMAKE_CURRENT_LIST_DIR}}/toolchain-rebrew-{dialect}.cmake")
"""
    prelude = """# Generated by rebrew build cmake-toolchain.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86)

# Re-resolve on configure; a previous uv environment may no longer exist.
unset(_REBREW_EXECUTABLE CACHE)
unset(_REBREW_EXECUTABLE)
if(DEFINED ENV{REBREW_EXECUTABLE} AND NOT "$ENV{REBREW_EXECUTABLE}" STREQUAL "")
  set(_REBREW_EXECUTABLE "$ENV{REBREW_EXECUTABLE}")
  if(NOT IS_ABSOLUTE "${_REBREW_EXECUTABLE}" OR NOT EXISTS "${_REBREW_EXECUTABLE}" OR IS_DIRECTORY "${_REBREW_EXECUTABLE}")
    message(FATAL_ERROR "REBREW_EXECUTABLE must name an existing absolute executable path; activate the Rebrew environment and reconfigure")
  endif()
else()
  find_program(_REBREW_EXECUTABLE NAMES rebrew)
endif()
if(NOT _REBREW_EXECUTABLE)
  message(FATAL_ERROR "REBREW_EXECUTABLE is not set and no rebrew was found on PATH; set REBREW_EXECUTABLE to an existing absolute executable path (the venv-managed rebrew) and reconfigure")
endif()
if(NOT IS_ABSOLUTE "${_REBREW_EXECUTABLE}" OR NOT EXISTS "${_REBREW_EXECUTABLE}" OR IS_DIRECTORY "${_REBREW_EXECUTABLE}")
  message(FATAL_ERROR "resolved rebrew at ${_REBREW_EXECUTABLE} is not an existing absolute executable file; activate the Rebrew environment and reconfigure")
endif()
set(CMAKE_C_COMPILER "${_REBREW_EXECUTABLE}")
set(CMAKE_C_COMPILER_ARG1 "build driver cl -- /REBREW_TOOLCHAIN:${_rebrew_cmake_profile}")
set(CMAKE_LINKER "${_REBREW_EXECUTABLE}")
"""
    tail = """
# Shipped mode is Release: an omitted CMAKE_BUILD_TYPE leaves CMake's
# default (no optimization flags), which rebrew then compares against
# native bytes built optimized. Default here; an explicit
# -DCMAKE_BUILD_TYPE=... on the command line or in the project still wins.
if(NOT DEFINED CMAKE_BUILD_TYPE OR CMAKE_BUILD_TYPE STREQUAL "")
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
"""
    msvc = """set(CMAKE_AR "${_REBREW_EXECUTABLE}")
set(REBREW_CMAKE_AR_COMMAND "${_REBREW_EXECUTABLE}" build driver lib -- /REBREW_TOOLCHAIN:${_rebrew_cmake_profile})
set(CMAKE_USER_MAKE_RULES_OVERRIDE_C "${CMAKE_CURRENT_LIST_DIR}/rules-rebrew-msvc.cmake")

set(CMAKE_C_COMPILER_ID "MSVC" CACHE STRING "" FORCE)
set(CMAKE_C_COMPILER_FORCED TRUE)
set(CMAKE_C_COMPILER_WORKS TRUE CACHE BOOL "" FORCE)

set(CMAKE_SIZEOF_VOID_P 4 CACHE STRING "" FORCE)

set(CMAKE_C_OUTPUT_EXTENSION ".obj")
set(CMAKE_STATIC_LIBRARY_PREFIX "")
set(CMAKE_STATIC_LIBRARY_SUFFIX ".lib")
set(CMAKE_SHARED_LIBRARY_PREFIX "")
set(CMAKE_SHARED_LIBRARY_SUFFIX ".dll")
set(CMAKE_IMPORT_LIBRARY_PREFIX "")
set(CMAKE_IMPORT_LIBRARY_SUFFIX ".lib")
set(CMAKE_EXECUTABLE_SUFFIX ".exe")
"""
    # CMake's own Borland module drives the 5.5+ ilink32 command line; these
    # rules call BCC32 and TLINK32 through the driver with no compiler ID, so
    # CMake's identification probes are skipped explicitly.
    borland = """set(CMAKE_USER_MAKE_RULES_OVERRIDE_C "${CMAKE_CURRENT_LIST_DIR}/rules-rebrew-borland.cmake")
set(CMAKE_C_COMPILER_ID_RUN TRUE)
set(CMAKE_LINKER_PUSHPOP_STATE_SUPPORTED FALSE)
set(CMAKE_C_COMPILER_FORCED TRUE)
set(CMAKE_C_COMPILER_WORKS TRUE CACHE BOOL "" FORCE)
set(CMAKE_SIZEOF_VOID_P 4 CACHE STRING "" FORCE)
set(CMAKE_C_OUTPUT_EXTENSION ".obj")
set(CMAKE_EXECUTABLE_SUFFIX ".exe")
"""
    out_dir.mkdir(parents=True, exist_ok=True)
    if dialect == "borland":
        atomic_write_text(
            out_dir / "toolchain-rebrew-borland.cmake", prelude + borland + tail, encoding="utf-8"
        )
        atomic_write_text(
            out_dir / "rules-rebrew-borland.cmake",
            """# Generated by rebrew build cmake-toolchain. BCC32 compiles; TLINK32 links.
set(CMAKE_C_FLAGS_INIT "")
foreach(config DEBUG RELEASE MINSIZEREL RELWITHDEBINFO)
  set(CMAKE_C_FLAGS_${config}_INIT "")
endforeach()
# Reproducibility: CMake MSVC Debug defaults inject /Zi (PDB path in
# every object); pin embedded debug info to /Z7 so objects stay
# path-free and byte-comparable across checkouts. RelWithDebInfo gets
# the same pin (the MSVC pre-19.26 rules cover DEBUG+RELWITHDEBINFO):
# otherwise a RelWithDebInfo configure silently drops the pin and
# CMake's Borland defaults decide the debug-info form.
set(CMAKE_C_FLAGS_DEBUG_INIT "/Z7")
set(CMAKE_C_FLAGS_RELWITHDEBINFO_INIT "/Z7")
set(CMAKE_INCLUDE_FLAG_C "-I")
set(CMAKE_LINK_LIBRARY_FLAG "")
set(CMAKE_C_COMPILE_OBJECT "<CMAKE_C_COMPILER> <DEFINES> <INCLUDES> <FLAGS> -c -o<OBJECT> <SOURCE>")
set(CMAKE_C_LINK_EXECUTABLE
  "<CMAKE_LINKER> build driver link -- /REBREW_TOOLCHAIN:${_rebrew_cmake_profile} <LINK_FLAGS> <OBJECTS> /OUT:<TARGET> <LINK_LIBRARIES>")
""",
            encoding="utf-8",
        )
    else:
        atomic_write_text(
            out_dir / "toolchain-rebrew-msvc.cmake", prelude + msvc + tail, encoding="utf-8"
        )
        atomic_write_text(
            out_dir / "rules-rebrew-msvc.cmake",
            """# Generated by rebrew build cmake-toolchain. Preserve CMake's MSVC rules.
# Reproducibility: /Brepro strips absolute paths and timestamps from
# objects/PDBs that CMake's MSVC defaults (/Zi, /INCREMENTAL) embed;
# without it a Debug build from another directory changes the bytes.
# /Brepro exists only on MSVC 19.26+; every shipped profile is older
# (msvc-6.0 is the default) and rejects it with D8003, so gate on the
# stamped CMAKE_C_COMPILER_VERSION like run_toolchain does. All five
# configs, for C and CXX: an explicit MinSizeRel/RelWithDebInfo build
# otherwise lost the remap Debug/Release kept. Pre-19.26 gets the
# Borland rules' equivalent instead: /Z7 embeds debug info in the
# object (no PDB path) and /INCREMENTAL:NO drops the timestamped
# incremental link, in the two configs CMake defaults them on. The
# leading-space anchor misses a leading /Zi (every CMake-stamped
# config flag set starts with it), leaking that config's absolute
# paths, so prepend a space before replacing.
if(CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL "19.26")
  foreach(_rebrew_lang C CXX)
    # Append, never assign: the *_INIT values CMake stamped (/O2 in
    # Release, /Od in Debug) are the build mode; overwriting them with
    # /Brepro alone silently unoptimizes a Release configure.
    set(CMAKE_${_rebrew_lang}_FLAGS_INIT "${CMAKE_${_rebrew_lang}_FLAGS_INIT} /Brepro")
    foreach(_rebrew_config DEBUG RELEASE MINSIZEREL RELWITHDEBINFO)
      set(CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT "${CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT} /Brepro")
    endforeach()
  endforeach()
else()
  foreach(_rebrew_config DEBUG RELWITHDEBINFO)
    foreach(_rebrew_lang C CXX)
      string(REPLACE " /Zi" " /Z7" CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT " ${CMAKE_${_rebrew_lang}_FLAGS_${_rebrew_config}_INIT}")
    endforeach()
    foreach(_rebrew_linker EXE SHARED MODULE)
      string(REPLACE ":YES" ":NO" CMAKE_${_rebrew_linker}_LINKER_FLAGS_${_rebrew_config}_INIT "${CMAKE_${_rebrew_linker}_LINKER_FLAGS_${_rebrew_config}_INIT}")
      string(REGEX REPLACE " /INCREMENTAL " " /INCREMENTAL:NO " CMAKE_${_rebrew_linker}_LINKER_FLAGS_${_rebrew_config}_INIT "${CMAKE_${_rebrew_linker}_LINKER_FLAGS_${_rebrew_config}_INIT}")
      string(REGEX REPLACE " /INCREMENTAL$" " /INCREMENTAL:NO" CMAKE_${_rebrew_linker}_LINKER_FLAGS_${_rebrew_config}_INIT "${CMAKE_${_rebrew_linker}_LINKER_FLAGS_${_rebrew_config}_INIT}")
    endforeach()
  endforeach()
endif()
foreach(rule CREATE_SHARED_LIBRARY CREATE_SHARED_MODULE LINK_EXECUTABLE)
  string(REPLACE "<CMAKE_LINKER>" "<CMAKE_LINKER> build driver link -- /REBREW_TOOLCHAIN:${_rebrew_cmake_profile}"
    CMAKE_C_${rule} "${CMAKE_C_${rule}}")
endforeach()
foreach(rule CREATE_STATIC_LIBRARY CREATE_STATIC_LIBRARY_IPO)
  string(REPLACE "<CMAKE_AR>" "<CMAKE_AR> build driver lib -- /REBREW_TOOLCHAIN:${_rebrew_cmake_profile}"
    CMAKE_C_${rule} "${CMAKE_C_${rule}}")
endforeach()
""",
            encoding="utf-8",
        )
    out = out_dir / f"toolchain-{name}-docker.cmake"
    atomic_write_text(out, text, encoding="utf-8")
    return out


@app.callback(invoke_without_command=True)
def main(
    toolchain: str | None = typer.Option(
        None,
        "--toolchain",
        help="Toolchain profile (default: project profile, or msvc-6.0 outside a project)",
    ),
    output: Path = typer.Option(
        Path("cmake"), "--output", "-o", help="Output dir for the toolchain file"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Write a CMake toolchain file for an image-backed Wine profile.

    The generated file invokes ``rebrew build driver`` for the compiler,
    linker and archiver. The driver uses the top-level ``[compiler]`` backend.
    """
    toolchain = option_default(toolchain, None)
    if toolchain is None:
        project_root = walk_up_to_root(Path.cwd())
        toolchain = (
            require_config(root=project_root, json_mode=json_output).compiler_profile
            if project_root is not None
            else "msvc-6.0"
        )
    spec = _resolve_spec(toolchain, json_mode=json_output)
    planned = output / f"toolchain-{spec.name}-docker.cmake"
    if dry_run:
        if json_output:
            json_print({"toolchain": toolchain, "output": str(planned), "dry_run": True})
        else:
            console.print(f"Dry run: would write the {toolchain} toolchain file to {planned}")
        return
    written = generate_toolchain_file(spec, output)
    if json_output:
        json_print({"toolchain": toolchain, "output": str(written), "dry_run": False})
    else:
        console.print(f"Wrote {written}")
        console.print(
            f"Use it with: cmake -B build -DCMAKE_TOOLCHAIN_FILE={written.resolve()} -DCMAKE_BUILD_TYPE=Release"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
