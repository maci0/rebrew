"""Experimental rootless image runner, used when ``execution_backend = "unshare"``.

Docker prepares an immutable local image once. Compiler invocations use the
packaged native namespace helper and a disposable rootless overlay. This is a
limited MSVC and Borland Wine backend, not a general OCI runtime or a Docker security peer.

Under :func:`serve_sessions` (``rebrew build warm-sessions``), runs that pass a
``session`` reuse a long-lived sandbox built from identical inputs instead, so
Wine's session boot is paid once per sandbox rather than once per run.
"""

from __future__ import annotations

import contextlib
import threading
from contextvars import ContextVar
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePosixPath
lazy import errno
lazy import hashlib
lazy import logging
lazy import os
lazy import platform
lazy import shlex
lazy import shutil
lazy import socket
lazy import subprocess
lazy import tarfile
lazy import tempfile
lazy import time
lazy from collections.abc import Generator
lazy from typing import Any

lazy import msgspec

from rebrew.errors import RebrewError
lazy from rebrew.compiler.temp_dirs import remove_temp_dir, writable_temp_dir, xdg_cache_home
lazy from rebrew.config.constants import MAX_COMPILE_TIMEOUT
lazy from rebrew.utils import (
    atomic_write_text,
    container_runtime,
    file_handle_lock,
    file_lock,
    kill_process_group,
    process_env_snapshot,
    run_process_group,
    sha256_file,
    tail_text,
    try_file_handle_lock,
)

__all__ = [
    "SESSIONS_ENV",
    "UnshareError",
    "admit_image_in_session",
    "backend_identity",
    "exported_rootfs",
    "forget_image_tag",
    "import_registry_image",
    "in_warm_session_scope",
    "prepare_backend",
    "prepared_image",
    "record_image_tag",
    "recorded_image_id",
    "run_unshare",
    "serve_sessions",
    "warm_session_scope",
]

_PREPARE_LOCK = threading.RLock()
_SOURCE = Path(__file__).with_name("unshare_runner.c")
_CACHE_ABI = "3"

#: In-process TTL for :func:`prepare_backend` provenance checks (matches
#: ``toolchain._RUNTIME_PROBE_TTL_S``). Within the window a stat-verified helper
#: avoids spawning ``gcc --version`` and ``pkg-config`` on every compile.
_HELPER_MEMO_TTL_S = 30.0
_HELPER_MEMO_LOCK = threading.Lock()
_helper_memo: tuple[Path, str, str, str, str, Path, tuple[int, int, int], float] | None = None

_IMAGE_META_LOCK = threading.Lock()
_IMAGE_META_CACHE_MAX = 32
_IMAGE_META_CACHE: dict[tuple[Path, str], tuple[tuple[int, int, int], Path, dict[str, Any]]] = {}


class UnshareError(RebrewError, RuntimeError):
    """The experimental runner could not prepare or execute a compile."""


@lru_cache(maxsize=1)
def backend_identity() -> str:
    """Identify the native setup code and Python profile builder in cache keys."""
    hasher = hashlib.sha256()
    for path in (_SOURCE, Path(__file__)):
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                hasher.update(chunk)
    return f"experimental-unshare-{_CACHE_ABI}-{hasher.hexdigest()}"


def _cache_root() -> Path:
    root = xdg_cache_home() / "rebrew" / "experimental-unshare"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or (hasattr(os, "getuid") and root.stat().st_uid != os.getuid()):
        raise UnshareError(f"experimental cache must be an owned directory: {root}")
    root.chmod(0o700)
    if any(c in str(root.resolve()) for c in ",:\\\n\r"):
        raise UnshareError(
            "experimental cache path cannot contain comma, colon, backslash or newline"
        )
    return root


#: Tag -> image id each tag was last admitted as, so a compile can reuse its
#: exported image without asking the container runtime again.
_TAGS_FILE = "image-tags.json"


def _tags(root: Path) -> dict[str, str]:
    try:
        data = msgspec.json.decode((root / _TAGS_FILE).read_bytes())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise UnshareError(
            f"invalid experimental image tag record: {root / _TAGS_FILE}: {exc}"
        ) from exc
    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in data.items()
    ):
        raise UnshareError(f"invalid experimental image tag record: {root / _TAGS_FILE}")
    return data


def _write_tags(root: Path, change: dict[str, str | None]) -> dict[str, str]:
    """Apply *change* to the tag record and return it; the caller holds ``prepare.lock``."""
    tags = _tags(root)
    for tag, image_id in change.items():
        if image_id is None:
            tags.pop(tag, None)
        else:
            tags[tag] = image_id
    atomic_write_text(
        root / _TAGS_FILE,
        msgspec.json.format(msgspec.json.encode(tags, order="sorted"), indent=2).decode("utf-8")
        + "\n",
    )
    return tags


def _update_tags(change: dict[str, str | None]) -> None:
    root = _cache_root()
    with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
        _write_tags(root, change)


#: Every run overlaying an export holds this file in it shared; removal takes it
#: exclusively. Both happen under ``prepare.lock``, so no run starts on an export
#: being removed.
_IN_USE = "in-use.lock"
#: Prefix of an export moved aside for removal; one left by a crash is removed next time.
_REMOVING = ".removing-"


@contextlib.contextmanager
def _using_export(directory: Path) -> Generator[None]:
    """Keep the export *directory* from removal; enter under ``prepare.lock``."""
    with (directory / _IN_USE).open("a", encoding="utf-8") as fh, file_handle_lock(fh, shared=True):
        yield


def _detach_unused_exports(root: Path, keep: set[str]) -> list[Path]:
    """Move aside each export no id in *keep* names and no run holds; the caller holds ``prepare.lock``."""
    images = root / "images-v2"
    if not images.is_dir():
        return []
    detached: list[Path] = []
    for directory in sorted(images.iterdir()):
        if directory.name.startswith(_REMOVING):
            detached.append(directory)
            continue
        if (
            not directory.is_dir()
            or directory.name.startswith("prepare-")
            or f"sha256:{directory.name}" in keep
        ):
            continue
        with (
            (directory / _IN_USE).open("a", encoding="utf-8") as fh,
            try_file_handle_lock(fh) as locked,
        ):
            if not locked:
                continue
            target = images / f"{_REMOVING}{directory.name}"
            directory.rename(target)
        detached.append(target)
    return detached


def record_image_tag(tag: str, image_id: str) -> None:
    """Remember that *tag* was admitted as *image_id*, and remove exports nothing uses.

    An export no recorded tag names (an earlier build of a rebuilt tag) is
    removed unless a run still holds it; a later recording retries it.
    """
    root = _cache_root()
    with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
        tags = _write_tags(root, {tag: image_id})
        detached = _detach_unused_exports(root, set(tags.values()))
    for directory in detached:
        try:
            _make_removable(directory)
            shutil.rmtree(directory)
        except OSError as exc:
            logging.getLogger(__name__).warning(
                "cannot remove unused image export %s: %s", directory, exc
            )


def forget_image_tag(tag: str | None = None) -> None:
    """Drop the admission record of *tag* (every tag when ``None``) after a retag."""
    if tag is not None:
        _update_tags({tag: None})
        return
    root = _cache_root()
    with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
        (root / _TAGS_FILE).unlink(missing_ok=True)


def recorded_image_id(tag: str) -> str:
    """The id *tag* was last admitted as, when that image is already exported; else ``""``.

    The exported manifest must name the same id and still list *tag*, so a record
    whose export was removed or belongs to another tag falls back to admission.
    """
    root = _cache_root()
    image_id = _tags(root).get(tag, "")
    if not image_id.startswith("sha256:"):
        return ""
    directory = root / "images-v2" / image_id.removeprefix("sha256:")
    try:
        info = msgspec.json.decode((directory / "image.json").read_bytes())
    except OSError, ValueError:
        return ""
    if (
        isinstance(info, dict)
        and info.get("Id") == image_id
        and tag in (info.get("RepoTags") or [])
        and (directory / "rootfs").is_dir()
    ):
        return image_id
    return ""


def _command(
    args: list[str],
    *,
    timeout: int = 120,
    env: dict[str, str] | None = None,
    pass_fds: tuple[int, ...] = (),
) -> subprocess.CompletedProcess[str]:
    try:
        return run_process_group(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            pass_fds=pass_fds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UnshareError(f"experimental runner command failed: {args[0]}: {exc}") from exc


_DEFAULT_COMMAND = _command


def _stage_dir(root: Path) -> Path:
    """Persistent empty mountpoint for private per-namespace tmpfs overlays."""
    (root.parent / "tmp").mkdir(parents=True, exist_ok=True)
    stage = root / "stage"
    stage.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved = stage.resolve()
    if any(c in str(resolved) for c in ",:\\\n\r"):
        raise UnshareError("experimental runtime path contains an unsupported overlay separator")
    return resolved


def _require_success(result: subprocess.CompletedProcess[str], what: str) -> None:
    if result.returncode:
        raise UnshareError(f"{what}: {tail_text((result.stderr or result.stdout).strip(), 2000)}")


def _helper(root: Path) -> Path:
    directory = root / "helpers" / backend_identity()
    helper = directory / "runner"
    manifest = directory / "sha256"
    # Read the current toolchain provenance up front: the cached helper is
    # only reusable when both the compiler identity and the epoch it was
    # built with still match.  Comparing the recorded values in the hit
    # path (instead of merely recording them) makes a toolchain
    # upgrade rebuild instead of reusing a stale helper.
    from rebrew.config import source_date_epoch

    epoch = source_date_epoch() or "0"
    # Pin the helper compiler like ``make c-sanitizer-check`` does: ``cc``
    # is a system-default symlink whose target (gcc here, clang elsewhere)
    # produces different bytes for the same source, so the cached helper
    # would silently depend on host layout.  Prefer ``gcc``, fall back to
    # ``cc`` only where gcc is absent, and record the resolved path below
    # so a repointed symlink rebuilds instead of reusing stale bytes.
    cc = shutil.which("gcc") or shutil.which("cc")
    pkg = shutil.which("pkg-config")
    if not cc or not pkg:
        raise UnshareError(
            "--experimental-unshare needs gcc (or cc), pkg-config and json-c development files"
        )
    cc_ver = _command([cc, "--version"])
    cc_version = (
        (cc_ver.stdout or "").splitlines()[0]
        if cc_ver.returncode == 0 and cc_ver.stdout
        else "unknown"
    )
    # The resolved binary's digest, not just its path and --version line: an
    # in-place compiler upgrade that keeps the same first --version line
    # (a distro rebuild of the same release) changes the helper bytes while
    # both recorded lines stay put, so the hit check below would reuse a
    # stale helper.  An unreadable binary records no digest, which never
    # matches on the hit path and so always rebuilds (and fails there).
    try:
        cc_digest = sha256_file(Path(cc).resolve())
    except OSError:
        cc_digest = ""
    # The json-c flags are build inputs on par with cc/epoch: a PKG_CONFIG_PATH
    # switch (or a json-c upgrade changing --cflags) changes the helper bytes
    # without changing either recorded line, so recompute them before the
    # cache-hit check instead of after it and record them in the manifest.
    flags = _command([pkg, "--cflags", "--libs", "json-c"])
    _require_success(flags, "json-c development files missing (install libjson-c-dev/json-c)")
    pkg_flags = (flags.stdout or "").strip()
    if helper.is_file() and manifest.is_file():
        recorded = manifest.read_text(encoding="utf-8").strip().splitlines()
        if recorded and sha256_file(helper) == recorded[0]:
            # A manifest written before the cc-version line existed has no
            # provenance; rebuild once to record it.  A manifest whose cc,
            # epoch or pkg flags no longer match the current toolchain is
            # likewise stale: fall through to rebuild rather than reuse it.
            if (
                len(recorded) >= 4
                and recorded[1] == f"cc={cc_version}"
                and recorded[2] == f"epoch={epoch}"
                and recorded[3] == f"pkg={pkg_flags}"
                and len(recorded) >= 5
                and recorded[4] == f"path={cc}"
                and len(recorded) >= 6
                and recorded[5] == f"ccsha256={cc_digest}"
                and bool(cc_digest)
            ):
                return helper
            # A 2-line manifest predates the provenance lines: it proves
            # only the helper digest, not cc/epoch/pkg/path, so reuse
            # would let a flags/toolchain change ride a stale helper.
            # Fall through to rebuild (rewrites a full manifest).
        else:
            raise UnshareError(f"experimental helper failed its digest check; remove {directory}")
    # Reproducible helper build: honor SOURCE_DATE_EPOCH (gcc uses it for
    # __DATE__/__TIME__ when -Wdate-time is on), map the full source path
    # and the build directory out of DWARF/__FILE__, strip the compiler
    # ident, and pin locale/TZ so the cached binary does not depend on the
    # caller's environment. The cache identity (backend_identity) already
    # hashes the source; the cc/epoch comparison in the hit path above
    # rebuilds when the toolchain or epoch changed since the cached build.
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    partial = directory / "runner.partial"
    try:
        # Cut to the native-compiler allowlist (PATH/HOME/TMPDIR) plus the
        # pinned build clock: ambient CPATH/C_INCLUDE_PATH/CPATH-family vars
        # (and a caller CFLAGS-free env) would change the helper bytes
        # without changing the manifest's cc=/epoch= provenance.  Reuse
        # native_compiler_env so direct and unshare builds share one rule;
        # epoch already validated above via source_date_epoch().
        from rebrew.compiler.toolchain import native_compiler_env

        build_env = native_compiler_env(process_env_snapshot(), workdir=Path.cwd())
        # native_compiler_env already pins TZ=UTC0 and LC_ALL=C; only the
        # validated epoch must replace whatever the caller exported (or the
        # empty case when none was set). Overwriting TZ with UTC here used
        # to diverge the helper from every other native compile that shares
        # this rule.
        build_env["SOURCE_DATE_EPOCH"] = epoch
        # ``-D_FORTIFY_SOURCE=2`` needs ``-O``: without optimization glibc
        # warns and drops fortify (features.h), so keep the two coupled
        # (measured: 0.21 s at -O2 here).
        # Warning set mirrors c-unoptimized-check, which verifies each flag
        # clean (gcc and clang cc) on the shipped source. No ``-Werror`` here:
        # the gates own it, and a user's newer gcc or a json-c header reached
        # by ``-I`` (``-Wpadded`` fires on its structs) must not fail the build.
        build = _command(
            [
                cc,
                "-O2",
                "-Wall",
                "-Wextra",
                "-Wshadow",
                "-Wformat=2",
                "-Wpedantic",
                "-Wdouble-promotion",
                "-Wstrict-prototypes",
                "-Wold-style-definition",
                "-Wnull-dereference",
                "-Wcast-align",
                "-Wstrict-overflow=5",
                "-Wvla",
                "-Wwrite-strings",
                "-Wfloat-equal",
                "-Wredundant-decls",
                "-Wunused-macros",
                "-Wmissing-declarations",
                "-Wmissing-prototypes",
                "-Wimplicit-fallthrough",
                "-Wunreachable-code",
                "-Waggregate-return",
                "-Wpadded",
                "-Wpacked",
                "-Wnested-externs",
                "-Woverlength-strings",
                "-Wconversion",
                "-Wsign-conversion",
                "-Wstrict-aliasing=2",
                "-Wtautological-compare",
                "-Wtype-limits",
                "-Wsign-compare",
                "-Wfloat-conversion",
                "-Wmissing-field-initializers",
                "-Wswitch-enum",
                "-Wformat-nonliteral",
                "-Wformat-security",
                "-Wnonnull",
                "-Wsequence-point",
                "-Wduplicate-decl-specifier",
                "-Wempty-body",
                "-Wenum-compare",
                "-Winit-self",
                "-Wmissing-braces",
                "-Wuninitialized",
                "-Wreturn-local-addr",
                "-Wformat-overflow",
                "-Wformat-truncation",
                "-Wswitch",
                "-Wswitch-default",
                "-Wbad-function-cast",
                "-Wmain",
                "-Wpointer-arith",
                "-Wsizeof-pointer-memaccess",
                "-Wshift-negative-value",
                "-Wmissing-format-attribute",
                "-Warray-bounds",
                "-Wshift-overflow",
                "-Wfree-nonheap-object",
                "-Wmisleading-indentation",
                "-Woverride-init",
                "-Wunused-parameter",
                "-Wunused-variable",
                "-Wunused-function",
                "-Wunused-but-set-variable",
                "-Wunused-but-set-parameter",
                "-Walloca",
                "-Wstack-protector",
                "-fstack-protector-strong",
                "-D_FORTIFY_SOURCE=2",
                "-fPIE",
                "-pie",
                "-Wl,-z,relro,-z,now",
                "-Wl,-z,noexecstack",
                # CET (IBT/SHSTK shadow-stack) property note: the helper
                # only builds on Linux x86_64 (prepare_backend gates on
                # it), where gcc/clang accept -fcf-protection.
                "-fcf-protection",
                "-ffile-prefix-map=" + str(_SOURCE.parent) + "=.",
                "-ffile-prefix-map=" + str(Path.cwd()) + "=.",
                "-fdebug-prefix-map=" + str(_SOURCE.parent) + "=.",
                "-fdebug-prefix-map=" + str(Path.cwd()) + "=.",
                "-fmacro-prefix-map=" + str(_SOURCE.parent) + "=.",
                "-fmacro-prefix-map=" + str(Path.cwd()) + "=.",
                "-fno-ident",
                "-Wdate-time",
                # The binary carries no build-id: a GNU build-id is a hash of
                # the ELF contents, which differ between machines only when a
                # prefix map or a toolchain revision differs, and the digest
                # recorded below already identifies this exact output.  A
                # build-id thus only varies the binary it indexes.
                "-Wl,--build-id=none",
                # -s strips the symbol table and DWARF from the cached
                # helper: crashes then carry no file/line, and profiles
                # carry no function names. Kept for a smaller,
                # reproducible cache binary; c-sanitizer-check builds
                # with -g instead when diagnosis matters.
                "-s",
                # Pin the language dialect: without -std=c11 the host
                # cc default (gnu11, gnu17, …) changes the helper bytes
                # across toolchains that otherwise share the same
                # provenance. Makefile C gates and c_compile_cost.py
                # already pass this; keep the shipped build in step.
                "-std=c11",
                str(_SOURCE),
                "-o",
                str(partial),
                *shlex.split(flags.stdout),
            ],
            env=build_env,
        )
        _require_success(build, "could not build experimental namespace helper")
        partial.chmod(0o700)
        digest = sha256_file(partial)
        partial.replace(helper)
        # Atomic replace: a crash mid-write left a torn manifest whose first
        # line no longer matched the helper digest, so the next prepare raised
        # UnshareError instead of rebuilding. ``atomic_write_text`` encodes
        # without newline translation, so LF manifest bytes stay LF on every
        # platform (CRLF would make the on-disk digest record diverge).
        atomic_write_text(
            manifest,
            f"{digest}\ncc={cc_version}\nepoch={epoch}\npkg={pkg_flags}\npath={cc}\n"
            f"ccsha256={cc_digest}\n",
            encoding="utf-8",
            durable=False,
        )
    finally:
        partial.unlink(missing_ok=True)
    return helper


def _unpack(archive: Path, destination: Path) -> None:
    """Extract local image contents before links; never write through a link."""
    try:
        _unpack_archive(archive, destination)
    except (tarfile.TarError, EOFError, ValueError) as exc:
        raise UnshareError(f"unreadable image archive {archive.name}: {exc}") from exc


def _unpack_archive(archive: Path, destination: Path) -> None:
    resolved_destination = destination.resolve()
    links: list[tarfile.TarInfo] = []
    directories: list[tuple[Path, int, float]] = []
    with tarfile.open(archive) as stream:
        for member in stream:
            relative = PurePosixPath(member.name)
            if relative.is_absolute() or ".." in relative.parts:
                raise UnshareError(f"unsafe image archive path: {member.name}")
            target = destination.joinpath(*relative.parts)
            if member.issym() or member.islnk():
                links.append(member)
            elif member.isdir():
                if target.exists() and target.is_symlink():
                    raise UnshareError(f"unsafe image archive path: {member.name}")
                target.mkdir(parents=True, exist_ok=True)
                if not target.is_relative_to(resolved_destination):
                    raise UnshareError(f"unsafe image archive path: {member.name}")
                directories.append((target, member.mode & 0o1777, member.mtime))
            elif member.isfile():
                if target.exists() and target.is_symlink():
                    raise UnshareError(f"unsafe image archive path: {member.name}")
                if target.parent.exists() and target.parent.is_symlink():
                    raise UnshareError(f"unsafe image archive path: {member.name}")
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.parent.resolve().is_relative_to(resolved_destination):
                    raise UnshareError(f"unsafe image archive path: {member.name}")
                source = stream.extractfile(member)
                if source is None:
                    raise UnshareError(f"image archive has no bytes for {member.name}")
                with source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)
                target.chmod(member.mode & 0o1777)
                os.utime(target, (member.mtime, member.mtime))
            elif member.ischr() or member.isblk() or member.isfifo():
                # Device/FIFO nodes carry no payload and would only
                # materialize host device handles inside the staged rootfs;
                # refuse them outright rather than silently skipping, so a
                # compromised image fails closed.
                raise UnshareError(f"unsafe image archive entry: {member.name}")
            else:
                raise UnshareError(f"unsupported image archive entry: {member.name}")
        # Absolute symlinks refer to container paths. Install them only after all
        # writes, so an image cannot redirect extraction onto the host.
        for member in sorted(links, key=lambda row: row.issym()):
            target = destination / member.name
            if target.exists() and target.is_symlink():
                raise UnshareError(f"unsafe image archive path: {member.name}")
            if not target.parent.resolve().is_relative_to(resolved_destination):
                raise UnshareError(f"image link parent escapes rootfs: {member.name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.issym():
                target.symlink_to(member.linkname)
                os.utime(target, (member.mtime, member.mtime), follow_symlinks=False)
            else:
                hardlink = PurePosixPath(member.linkname)
                if hardlink.is_absolute() or ".." in hardlink.parts or not hardlink.parts:
                    raise UnshareError(f"unsafe image hard link: {member.name}")
                original = destination.joinpath(*hardlink.parts)
                if (
                    not original.resolve().is_relative_to(resolved_destination)
                    or not original.is_file()
                ):
                    raise UnshareError(f"unsafe image hard link: {member.name}")
                os.link(original, target)
    for directory, mode, mtime in reversed(directories):
        directory.chmod(mode)
        os.utime(directory, (mtime, mtime), follow_symlinks=False)


def _prepare_export(root: Path, staging: Path, info: dict[str, Any]) -> None:
    filesystem = staging / "rootfs"
    filesystem.mkdir()
    _unpack(staging / "rootfs.tar", filesystem)
    (staging / "rootfs.tar").unlink()
    for relative in ("opt/wineprefix", "home/rebrew"):
        target = filesystem / relative
        if target.is_symlink() or target.parent.is_symlink():
            raise UnshareError(f"image runtime directory is a symlink: {relative}")
        target.mkdir(parents=True, exist_ok=True)
    env_map = dict(item.split("=", 1) for item in info["Config"].get("Env", []) if "=" in item)
    if env_map.get("WINEPREFIX") == "/opt/wineprefix" and (filesystem / "usr/bin/wine").exists():
        _initialize_wineprefix(filesystem, info, _helper(root))
    (staging / "image.json").write_text(
        msgspec.json.encode(info).decode("utf-8") + "\n", encoding="utf-8", newline=""
    )


def import_registry_image(tag: str, reference: str, *, timeout: int) -> bool:
    """Admit a digest-pinned linux/amd64 image with crane. Return whether cached."""
    repository, separator, digest = reference.rpartition("@")
    if not separator or not repository or repository.startswith("-") or not _admitted(digest):
        raise UnshareError("registry image must be a repository pinned with @sha256:<digest>")
    root = _cache_root()
    directory = root / "images-v2" / digest.removeprefix("sha256:")
    manifest = directory / "image.json"
    with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
        cached = manifest.is_file() and (directory / "rootfs").is_dir()
        if cached:
            _, info = _image(root, digest)
            tags = info.get("RepoTags") or []
            if tag not in tags:
                info["RepoTags"] = [*tags, tag]
                atomic_write_text(manifest, msgspec.json.encode(info).decode() + "\n")
        else:
            crane = ["crane", "--platform", "linux/amd64"]
            config = _command([*crane, "config", reference], timeout=timeout)
            _require_success(config, "cannot fetch registry image config")
            try:
                metadata = msgspec.json.decode(config.stdout)
            except ValueError as exc:
                raise UnshareError("invalid registry image config") from exc
            if not isinstance(metadata, dict):
                raise UnshareError("invalid registry image config")
            runtime_config = metadata.get("config")
            if (
                metadata.get("os") != "linux"
                or metadata.get("architecture") != "amd64"
                or not isinstance(runtime_config, dict)
                or runtime_config.get("User") not in ("rebrew", "1000", "1000:1000")
            ):
                raise UnshareError("registry image must target linux/amd64 and use UID/GID 1000")
            info = {"Id": digest, "Config": runtime_config, "RepoTags": [tag]}
            directory.parent.mkdir(parents=True, exist_ok=True)
            staging = Path(tempfile.mkdtemp(prefix="prepare-", dir=directory.parent))
            try:
                exported = _command(
                    [*crane, "export", reference, str(staging / "rootfs.tar")], timeout=timeout
                )
                _require_success(exported, "cannot export registry image")
                _prepare_export(root, staging, info)
                staging.replace(directory)
            finally:
                if staging.exists():
                    _remove_bundle(staging)
        _write_tags(root, {tag: digest})
    return cached


def _image(root: Path, image_id: str) -> tuple[Path, dict[str, Any]]:
    directory = root / "images-v2" / image_id.removeprefix("sha256:")
    manifest = directory / "image.json"
    rootfs_dir = directory / "rootfs"
    if manifest.is_file() and rootfs_dir.is_dir():
        try:
            st = manifest.stat()
            sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            sig = None
        cache_key = (directory, image_id)
        if sig is not None:
            with _IMAGE_META_LOCK:
                cached = _IMAGE_META_CACHE.get(cache_key)
                if cached is not None and cached[0] == sig:
                    return cached[1], cached[2]
        info = msgspec.json.decode(manifest.read_bytes())
        if not isinstance(info, dict) or not isinstance(info.get("Config"), dict):
            raise UnshareError(f"invalid experimental image cache metadata: {directory}")
        if info.get("Id") != image_id:
            raise UnshareError(f"experimental image cache identity mismatch: {directory}")
        if sig is not None:
            with _IMAGE_META_LOCK:
                if (
                    cache_key not in _IMAGE_META_CACHE
                    and len(_IMAGE_META_CACHE) >= _IMAGE_META_CACHE_MAX
                ):
                    _IMAGE_META_CACHE.pop(next(iter(_IMAGE_META_CACHE)), None)
                _IMAGE_META_CACHE[cache_key] = (sig, rootfs_dir, info)
        return rootfs_dir, info
    runtime = container_runtime()
    inspected = _command([runtime, "image", "inspect", image_id])
    _require_success(inspected, f"cannot inspect admitted image {image_id}")
    records = msgspec.json.decode(inspected.stdout)
    if (
        not isinstance(records, list)
        or len(records) != 1
        or not isinstance(records[0], dict)
        or not isinstance(records[0].get("Config"), dict)
    ):
        raise UnshareError("invalid experimental image inspection metadata")
    info = records[0]
    if info.get("Id") != image_id or info.get("Config", {}).get("User") not in (
        "rebrew",
        "1000",
        "1000:1000",
    ):
        raise UnshareError("experimental image must retain the admitted id and use UID/GID 1000")
    directory.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="prepare-", dir=directory.parent))
    name = "rebrew-unshare-export-" + os.urandom(6).hex()
    try:
        # Same hardening as every `run` site: the container is never started
        # (export reads its rootfs directly), but a created container that
        # someone later starts must not silently lose the cap drop, network
        # ban, and resource bounds. Lazy import: toolchain imports this
        # module lazily, so a module-level import here would cycle.
        from rebrew.compiler.toolchain import docker_hardening_args

        created = _command(
            [
                runtime,
                "create",
                *docker_hardening_args(),
                "--name",
                name,
                "--entrypoint",
                "/bin/true",
                image_id,
            ]
        )
        _require_success(created, "cannot create image-export container")
        archive = staging / "rootfs.tar"
        exported = _command([runtime, "export", "--output", str(archive), name], timeout=600)
        _require_success(exported, "cannot export admitted image")
        _prepare_export(root, staging, info)
        staging.replace(directory)
    finally:
        try:
            removed = _command([runtime, "rm", "--force", name])
            _require_success(removed, "cannot remove image-export container")
        except UnshareError as exc:
            logging.getLogger(__name__).warning("image-export cleanup failed for %s: %s", name, exc)
        if staging.exists():
            shutil.rmtree(staging)
    return directory / "rootfs", info


def exported_rootfs(image_id: str) -> Path:
    """Root filesystem the runner compiles from for *image_id*, exported on first use."""
    return _image(_cache_root(), image_id)[0]


def prepared_image(image_id: str, env: dict[str, str]) -> tuple[Path, dict[str, str]]:
    """The exported root of *image_id* and the full environment of a run with *env*."""
    root = _cache_root()
    with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
        rootfs, info = _image(root, image_id)
    return rootfs, _environment(info, env)


def _make_removable(tree: Path) -> None:
    """Give the owner full access to every directory under *tree* (overlayfs mode-000 work dirs, read-only image dirs)."""
    for parent, directories, _ in os.walk(tree, topdown=True, followlinks=False):
        for name in directories:
            directory = Path(parent) / name
            if not directory.is_symlink():
                directory.chmod(directory.stat().st_mode | 0o700)


def _remove_bundle(bundle: Path) -> None:
    """Remove private overlay work, including overlayfs mode-000 directories."""
    _make_removable(bundle)
    remove_temp_dir(bundle)


def _initialize_wineprefix(rootfs: Path, info: dict[str, Any], helper: Path) -> None:
    """Seed Wine once before publishing the image cache; compiles keep private overlays."""
    bundle = writable_temp_dir("rebrew_unshare_")
    try:
        for child in ("rootfs", "upper", "overlay-work", "work"):
            (bundle / child).mkdir()
        prefix = rootfs / "opt/wineprefix"
        if not prefix.resolve().is_relative_to(rootfs.resolve()):
            raise UnshareError("cached Wine prefix escapes the prepared image")
        prefix.mkdir(parents=True, exist_ok=True)
        profile = _profile(
            rootfs,
            info,
            bundle,
            [
                "-c",
                "WINEPREFIX=/work /usr/bin/wine wineboot -u && WINEPREFIX=/work /usr/bin/wineserver -w",
            ],
            "/bin/sh",
            prefix,
            [],
            {},
        )
        path = bundle / "config.json"
        path.write_text(
            msgspec.json.encode(profile).decode("utf-8") + "\n", encoding="utf-8", newline=""
        )
        result = _command([str(helper), str(path)], timeout=120)
        _require_success(result, "cannot initialize cached Wine prefix")
    finally:
        _remove_bundle(bundle)


def _invalidate_helper_memo() -> None:
    """Drop the in-process helper provenance memo so the next call re-verifies."""
    global _helper_memo
    with _HELPER_MEMO_LOCK:
        _helper_memo = None


def prepare_backend() -> Path:
    """Check prerequisites and build the opt-in native helper once, under a lock."""
    global _helper_memo
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise UnshareError("--experimental-unshare currently requires Linux x86_64")
    # os.geteuid is POSIX-only; this backend is Linux-only by the check above,
    # but a capability probe keeps the intent explicit and avoids AttributeError
    # if platform detection ever changes.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise UnshareError("--experimental-unshare must run as an unprivileged user")
    root = _cache_root()
    from rebrew.config import source_date_epoch

    ident = backend_identity()
    path_env = os.environ.get("PATH", "")
    pkg_env = os.environ.get("PKG_CONFIG_PATH", "")
    epoch = source_date_epoch() or "0"
    now = time.monotonic()
    with _HELPER_MEMO_LOCK:
        memo = _helper_memo
    if (
        memo is not None
        and memo[0] == root
        and memo[1] == ident
        and memo[2] == path_env
        and memo[3] == pkg_env
        and memo[4] == epoch
        and now - memo[7] < _HELPER_MEMO_TTL_S
    ):
        try:
            st = memo[5].stat()
            if (st.st_mtime_ns, st.st_size, st.st_ino) == memo[6]:
                return memo[5]
        except OSError:
            pass
    with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
        helper = _helper(root)
    try:
        st = helper.stat()
        stat_sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        stat_sig = None
    if stat_sig is not None:
        with _HELPER_MEMO_LOCK:
            _helper_memo = (
                root,
                ident,
                path_env,
                pkg_env,
                epoch,
                helper,
                stat_sig,
                time.monotonic(),
            )
    return helper


def _process_args(
    info: dict[str, Any],
    entrypoint: str | None,
    args: list[str],
    *,
    rootfs: Path | None = None,
) -> list[str]:
    """The argv one run executes: *entrypoint* (default: the image's) then *args*."""
    command = [entrypoint] if entrypoint else info["Config"].get("Entrypoint")
    if not command or len(command) != 1 or not isinstance(command[0], str) or not command[0]:
        raise UnshareError("experimental image requires one absolute entrypoint")
    exe = command[0]
    if not exe.startswith("/"):
        if "/" in exe or rootfs is None:
            raise UnshareError("experimental image requires one absolute entrypoint")
        env_map = dict(item.split("=", 1) for item in info["Config"].get("Env", []) if "=" in item)
        resolved = None
        for entry in env_map.get("PATH", "").split(":"):
            if not entry.startswith("/"):
                continue
            candidate = rootfs / entry.lstrip("/") / exe
            if candidate.is_file() or candidate.is_symlink():
                resolved = str(PurePosixPath(entry) / exe)
                break
        if resolved is None:
            raise UnshareError(f"experimental image entrypoint not found on PATH: {exe}")
        exe = resolved
    return [exe, *args]


def _environment(info: dict[str, Any], env: dict[str, str]) -> dict[str, str]:
    """The environment of one run: the image's, then *env*."""
    environment = dict(item.split("=", 1) for item in info["Config"].get("Env", []) if "=" in item)
    environment.update(env)
    # ruff: ignore[hardcoded-temp-file] -- sandbox cache fallback, not a created temp file
    environment.setdefault("XDG_CACHE_HOME", "/tmp")
    return environment


def _profile(
    rootfs: Path,
    info: dict[str, Any],
    bundle: Path,
    args: list[str],
    entrypoint: str | None,
    workdir: Path,
    mounts: list[tuple[str, str]],
    env: dict[str, str],
    project_cwd: Path | None = None,
    *,
    rootfs_mount: Path | None = None,
    guest_root: PurePosixPath | None = None,
) -> dict[str, Any]:
    destination = "/work"
    cwd = "/work"
    resolved_workdir = workdir.resolve()
    if guest_root is not None:
        # Guest paths: resolving them here would follow this host's links.
        if project_cwd is None or not PurePosixPath(project_cwd).is_relative_to(guest_root):
            raise UnshareError("a staged project needs a cwd inside its guest root")
        destination, cwd = str(guest_root), str(project_cwd)
    elif project_cwd is not None:
        destination = str(resolved_workdir)
        resolved_cwd = project_cwd.resolve()
        if not resolved_cwd.is_relative_to(resolved_workdir):
            raise UnshareError("CMake cwd must be inside the mounted project root")
        cwd = str(resolved_cwd)
    process_args = _process_args(info, entrypoint, args, rootfs=rootfs)
    environment = _environment(info, env)
    has_wineprefix = "WINEPREFIX" in environment
    if environment.get("HOME") != "/home/rebrew" or (
        has_wineprefix and environment.get("WINEPREFIX") != "/opt/wineprefix"
    ):
        raise UnshareError(
            "experimental image requires HOME=/home/rebrew and WINEPREFIX=/opt/wineprefix"
        )

    def _mount(src: str, mtype: str, dest: str, options: list[str] | None = None) -> dict[str, Any]:
        entry: dict[str, Any] = {"destination": dest, "type": mtype, "source": src}
        if options is not None:
            entry["options"] = list(options)
        return entry

    rw_bind = ["rbind", "rw", "nosuid", "nodev"]
    ro_bind = ["rbind", "ro", "nosuid", "nodev"]
    rootfs_prefix = str(rootfs_mount if rootfs_mount is not None else (bundle / "rootfs"))
    profile_mounts: list[dict[str, Any]] = [
        _mount("proc", "proc", "/proc"),
        _mount("tmpfs", "tmpfs", "/dev", ["nosuid", "strictatime", "mode=755", "size=65536k"]),
        _mount(
            "devpts",
            "devpts",
            "/dev/pts",
            ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"],
        ),
        _mount(
            "shm",
            "tmpfs",
            # ruff: ignore[hardcoded-temp-file] -- OCI mount target, not a created temp file
            "/dev/shm",
            ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
        ),
        # A same-path project under /tmp must not be hidden by this mount.
        # ruff: ignore[hardcoded-temp-file] -- OCI mount target, not a created temp file
        _mount("tmpfs", "tmpfs", "/tmp", ["nosuid", "nodev", "mode=1777"]),
        _mount(str(resolved_workdir), "bind", destination, rw_bind),
        *(
            _mount(rootfs_prefix + d, "bind", d, rw_bind)
            for d in ("/opt/wineprefix", "/home/rebrew")
        ),
        *(_mount(str(Path(s).resolve()), "bind", d, ro_bind) for s, d in mounts),
    ]
    return {
        "ociVersion": "1.0.0",
        "process": {
            "terminal": False,
            "user": {"uid": 1000, "gid": 1000},
            "args": process_args,
            "env": [f"{k}={v}" for k, v in environment.items()],
            "cwd": cwd,
            "capabilities": {
                k: [] for k in ("bounding", "effective", "inheritable", "permitted", "ambient")
            },
            "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024}],
            "noNewPrivileges": True,
        },
        "root": {"path": str(rootfs), "readonly": True},
        "hostname": "rebrew",
        "mounts": profile_mounts,
        "linux": {
            "namespaces": [
                {"type": k} for k in ("pid", "network", "ipc", "uts", "user", "cgroup", "mount")
            ],
            "maskedPaths": [
                "/proc/acpi",
                "/proc/asound",
                "/proc/kcore",
                "/proc/keys",
                "/proc/latency_stats",
                "/proc/timer_list",
                "/proc/timer_stats",
                "/proc/sched_debug",
                "/sys/firmware",
                "/proc/scsi",
            ],
            "readonlyPaths": [
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger",
            ],
            # getuid/getgid are POSIX-only; prepare_backend() already gated
            # this to Linux, so the probe is unreachable on Windows but keeps
            # the mapping honest if the gate ever widens.
            "uidMappings": [
                {
                    "containerID": 1000,
                    "hostID": os.getuid() if hasattr(os, "getuid") else 1000,
                    "size": 1,
                }
            ],
            "gidMappings": [
                {
                    "containerID": 1000,
                    "hostID": os.getgid() if hasattr(os, "getgid") else 1000,
                    "size": 1,
                }
            ],
        },
    }


def _admitted(image_id: str) -> bool:
    return (
        len(image_id) == 71
        and image_id.startswith("sha256:")
        and all(c in "0123456789abcdef" for c in image_id[7:])
    )


def run_unshare(
    image_id: str,
    args: list[str],
    *,
    entrypoint: str | None,
    workdir: Path,
    mounts: list[tuple[str, str]],
    env: dict[str, str],
    timeout: int,
    project_cwd: Path | None = None,
    session: list[str] | None = None,
    guest_root: PurePosixPath | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one compiler in disposable namespaces; never fall back to Docker.

    *session*, with *project_cwd*, is the argv that starts state later runs may
    share (Wine's persistent ``wineserver -p``, or ``/bin/true`` for wibo and
    native POSIX profiles). When :data:`SESSIONS_ENV` names a running
    :func:`serve_sessions`, the run goes to a warm sandbox built from the same
    image, session, project root, mounts and environment; with no server
    answering it runs in a fresh sandbox, as without *session*. Inside
    :func:`warm_session_scope`, compatible runs transparently reuse an
    in-process warm sandbox pool.

    *guest_root* mounts *workdir*, a mode-0700 directory of this user, at that
    path inside a fresh sandbox; *project_cwd* is then a guest path below it.
    Nothing is created or read at either path on the host.
    """
    if not _admitted(image_id):
        raise UnshareError("experimental runner requires an admitted immutable image id")
    if session is not None and project_cwd is None:
        raise UnshareError("a warm session needs a same-path project mount (project_cwd)")
    if guest_root is not None and session is not None:
        raise UnshareError("a staged project cannot use a warm session")
    address = os.environ.get(SESSIONS_ENV, "")
    result = None
    if session is not None and project_cwd is not None and address:
        key = _SessionKey(
            image_id,
            tuple(session),
            str(workdir.resolve()),
            tuple((str(Path(source).resolve()), target) for source, target in mounts),
            tuple(sorted(env.items())),
        )
        request = _SessionRequest(key, entrypoint, tuple(args), str(project_cwd.resolve()), timeout)
        result = _run_in_session(address, request)
    if result is None and guest_root is None and (pool := _WARM_SESSION_POOL.get()) is not None:
        result = _try_run_in_warm_pool(
            pool,
            image_id,
            args,
            entrypoint=entrypoint,
            workdir=workdir,
            mounts=mounts,
            env=env,
            timeout=timeout,
            project_cwd=project_cwd,
            session=session,
        )
    if result is None:
        result = _run_fresh(
            image_id, args, entrypoint, workdir, mounts, env, timeout, project_cwd, guest_root
        )
    if result.returncode == 125 and result.stderr.startswith("rebrew-unshare:"):
        _invalidate_helper_memo()
        raise UnshareError(result.stderr.strip() or "experimental namespace setup failed")
    return result


def _run_fresh(
    image_id: str,
    args: list[str],
    entrypoint: str | None,
    workdir: Path,
    mounts: list[tuple[str, str]],
    env: dict[str, str],
    timeout: int,
    project_cwd: Path | None,
    guest_root: PurePosixPath | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run once in a sandbox of its own, removed afterwards."""
    flags = ["--staged-project"] if guest_root is not None else []
    helper = prepare_backend()
    root = _cache_root()
    in_use = contextlib.ExitStack()
    use_config_fd = _command is _DEFAULT_COMMAND and hasattr(os, "memfd_create")
    bundle: Path | None = None
    try:
        with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
            rootfs, info = _image(root, image_id)
            in_use.enter_context(_using_export(rootfs.parent))
        if use_config_fd:
            stage = _stage_dir(root)
            profile = _profile(
                rootfs,
                info,
                stage,
                args,
                entrypoint,
                workdir,
                mounts,
                env,
                project_cwd,
                rootfs_mount=stage / "r",
                guest_root=guest_root,
            )
            with _memfd_file("rebrew-config") as cfg_stream:
                cfg_stream.write(msgspec.json.encode(profile))
                cfg_stream.flush()
                cfg_stream.seek(0)
                cfg_fd = cfg_stream.fileno()
                return _command(
                    [str(helper), *flags, "--config-fd", str(cfg_fd), "--stage", str(stage)],
                    timeout=timeout,
                    pass_fds=(cfg_fd,),
                )
        bundle = writable_temp_dir("rebrew_unshare_")
        if any(c in str(bundle) for c in ",:\\\n\r"):
            raise UnshareError(
                "experimental runtime path contains an unsupported overlay separator"
            )
        for child in ("rootfs", "upper", "overlay-work"):
            (bundle / child).mkdir()
        profile = _profile(
            rootfs,
            info,
            bundle,
            args,
            entrypoint,
            workdir,
            mounts,
            env,
            project_cwd,
            guest_root=guest_root,
        )
        path = bundle / "config.json"
        path.write_text(
            msgspec.json.encode(profile).decode("utf-8") + "\n", encoding="utf-8", newline=""
        )
        return _command([str(helper), *flags, str(path)], timeout=timeout)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        raise UnshareError(f"experimental runner preparation failed: {exc}") from exc
    finally:
        in_use.close()
        if bundle is not None:
            _remove_bundle(bundle)


# ---------------------------------------------------------------------------
# Warm sessions: long-lived sandboxes shared by runs with identical inputs
# ---------------------------------------------------------------------------

#: Names the control socket of a running :func:`serve_sessions`; the build
#: command it runs inherits it.
SESSIONS_ENV = "REBREW_UNSHARE_SESSIONS"
#: Largest request in bytes, and REQUEST_MAX in unshare_runner.c. It stays
#: below the default socket send buffer, which bounds one SOCK_SEQPACKET packet.
_SESSION_REQUEST_MAX = 128 * 1024
#: Largest server answer in bytes: a JSON status or error message.
_SESSION_ANSWER_MAX = 64 * 1024
#: A worker answers each run with its exit status as one little-endian
#: signed int32 (``htole32`` in unshare_runner.c's serve()), never host order.
_STATUS_BYTES = 4
#: Statuses from here up are a signal death (128 + signal); that sandbox is not reused.
_SIGNALLED_STATUS = 128
#: Seconds past the run's own timeout a client waits for the server to answer.
_SESSION_ANSWER_GRACE_S = 30
#: Seconds a stopped sandbox gets to exit after its channel closes.
_SESSION_STOP_TIMEOUT_S = 10
#: Connections the warm-session accept loop answers at once. The pool admits
#: only *workers* runs, but a client holding its control socket open must not
#: spawn an answer thread (and hold its two passed descriptors) per connection
#: without bound; past the cap the socket is closed unanswered, like the
#: dashboard and ops servers refuse over-cap connections.
_SESSION_MAX_CONNECTIONS = 64
#: Seconds the server waits for a client's request packet before giving up.
#: A client that connects and sends nothing must not pin an answer thread
#: (and its slot under the connection cap) forever; the client side already
#: bounds its answer wait by its run timeout plus grace. The receive is
#: bounded by the same grace scale so a slow-but-legit sender (local socket,
#: 128KiB packet) is never cut off in practice.
_SESSION_RECEIVE_TIMEOUT_S = _SESSION_ANSWER_GRACE_S
#: Seconds past a request's deadline the server may still take to answer it
#: (acquire + run + reply send), mirroring the client's answer grace. The
#: receive timeout above bounds only the first recv; without this bound a
#: wedged ``pool.acquire`` (eviction stop, worker preparation) past the
#: deadline pins the answer thread and its connection-cap slot indefinitely,
#: and the unbounded reply ``send`` pins it the same way if the client
#: stopped reading. Both run under this remaining-deadline timeout.
_SESSION_ANSWER_DEADLINE_GRACE_S = _SESSION_ANSWER_GRACE_S
#: Characters of a stopped sandbox's log kept in an error message.
_LOG_TAIL_CHARS = 2000


@dataclass(frozen=True, slots=True)
class _SessionKey:
    """Every input a warm sandbox is built from; runs share one only when all are equal."""

    image_id: str
    session: tuple[str, ...]
    workdir: str
    mounts: tuple[tuple[str, str], ...]
    env: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class _SessionRequest:
    """One run for a warm sandbox: its key and what may differ per run."""

    key: _SessionKey
    entrypoint: str | None
    args: tuple[str, ...]
    cwd: str
    timeout: int


@contextlib.contextmanager
def _short_path(address: str) -> Generator[str]:
    """*address* spelled through a descriptor of its directory, so a deep cache
    home stays under the 108-byte AF_UNIX path limit."""
    path = Path(address)
    directory = os.open(path.parent, os.O_PATH | os.O_CLOEXEC)
    try:
        yield f"/proc/self/fd/{directory}/{path.name}"
    finally:
        os.close(directory)


@contextlib.contextmanager
def _memfd_file(name: str) -> Generator[Any]:
    """A writable memfd as a file object; a failed ``open`` still closes the fd."""
    fd = os.memfd_create(name, os.MFD_CLOEXEC)
    try:
        # ruff: ignore[open-file-without-context-manager,builtin-open] -- int fd: closed on the failure path below; Path(fd) raises TypeError
        stream = open(fd, "w+b")
    except BaseException:
        os.close(fd)
        raise
    with stream:
        yield stream


def _universal_newlines(data: bytes) -> str:
    """*data* decoded as UTF-8 with replacement, newlines universalized."""
    return data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def admit_image_in_session(address: str, image: str) -> str | None:
    """Ask a running :func:`serve_sessions` daemon for *image*'s admitted id.

    The daemon runs ``unshare_image_id(image)`` once per tag and caches the
    admitted ``sha256:...`` digest for the session lifetime, eliminating a
    ~45 ms ``docker image inspect`` subprocess on every CMake/Ninja compile.
    Returns ``None`` when no server answers or *image* cannot be admitted.
    """
    if not address or not image:
        return None
    message = msgspec.json.encode({"admit_image": image})
    if len(message) > _SESSION_REQUEST_MAX:
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
            connection.settimeout(_SESSION_RECEIVE_TIMEOUT_S)
            with _short_path(address) as path:
                connection.connect(path)
            connection.send(message)
            answer = connection.recv(_SESSION_ANSWER_MAX)
    except OSError, TimeoutError:
        return None
    try:
        reply = msgspec.json.decode(answer) if answer else {}
    except ValueError:
        return None
    if isinstance(reply, dict):
        digest = reply.get("image_id")
        if isinstance(digest, str) and _admitted(digest):
            return digest
    return None


def _run_in_session(
    address: str, request: _SessionRequest
) -> subprocess.CompletedProcess[str] | None:
    """Run *request* in a warm sandbox; ``None`` when no server listens at *address*."""
    log = logging.getLogger(__name__)
    key = request.key
    message = msgspec.json.encode(
        {
            "key": {
                "image_id": key.image_id,
                "session": key.session,
                "workdir": key.workdir,
                "mounts": key.mounts,
                "env": key.env,
            },
            "entrypoint": request.entrypoint,
            "args": request.args,
            "cwd": request.cwd,
            "timeout": request.timeout,
        }
    )
    if len(message) > _SESSION_REQUEST_MAX:
        log.warning("warm session request is %d bytes; running in a fresh sandbox", len(message))
        return None
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
        # Bound the connect itself: settimeout() below only covers the
        # answer wait, so a wedged backlog on a live-but-stalled listener
        # would otherwise hang the compile indefinitely before any timeout.
        connection.settimeout(request.timeout + _SESSION_ANSWER_GRACE_S)
        try:
            with _short_path(address) as path:
                connection.connect(path)
        except FileNotFoundError, ConnectionRefusedError:
            log.warning("%s=%s does not answer; running in a fresh sandbox", SESSIONS_ENV, address)
            return None
        except TimeoutError as exc:
            raise UnshareError(
                f"warm session server {address} did not accept a connection within "
                f"{request.timeout + _SESSION_ANSWER_GRACE_S} s"
            ) from exc
        except OSError as exc:
            raise UnshareError(f"warm session server {address} failed: {exc}") from exc
        out_fd = os.memfd_create("rebrew-stdout", os.MFD_CLOEXEC)
        err_fd = -1
        try:
            err_fd = os.memfd_create("rebrew-stderr", os.MFD_CLOEXEC)
            try:
                socket.send_fds(connection, [message], [out_fd, err_fd])
                answer = connection.recv(_SESSION_ANSWER_MAX)
            except TimeoutError as exc:
                raise UnshareError(
                    f"warm session server {address} gave no answer within "
                    f"{request.timeout + _SESSION_ANSWER_GRACE_S} s"
                ) from exc
            except OSError as exc:
                raise UnshareError(f"warm session server {address} failed: {exc}") from exc
            try:
                reply = msgspec.json.decode(answer) if answer else {}
            except ValueError:
                reply = {}
            if isinstance(reply, dict) and isinstance(reply.get("error"), str):
                raise UnshareError(reply["error"])
            if not isinstance(reply, dict) or type(reply.get("returncode")) is not int:
                raise UnshareError(f"warm session server {address} closed without an answer")
            stdout = _universal_newlines(_read_all_fd(out_fd))
            stderr = _universal_newlines(_read_all_fd(err_fd))
        finally:
            os.close(out_fd)
            if err_fd >= 0:
                os.close(err_fd)
    return subprocess.CompletedProcess([address], reply["returncode"], stdout, stderr)


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError(f"expected a string, got {type(value).__name__}")
    return value


def _pair(value: Any) -> tuple[str, str]:
    if not isinstance(value, list) or len(value) != 2:
        raise TypeError("expected a pair of strings")
    return _text(value[0]), _text(value[1])


def _decode_request(message: bytes) -> _SessionRequest:
    """The request in *message*; the control socket is a trust boundary."""
    try:
        raw = msgspec.json.decode(message)
        key = raw["key"]
        request = _SessionRequest(
            _SessionKey(
                _text(key["image_id"]),
                tuple(_text(arg) for arg in key["session"]),
                _text(key["workdir"]),
                tuple(_pair(mount) for mount in key["mounts"]),
                tuple(_pair(item) for item in key["env"]),
            ),
            None if raw["entrypoint"] is None else _text(raw["entrypoint"]),
            tuple(_text(arg) for arg in raw["args"]),
            _text(raw["cwd"]),
            raw["timeout"],
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise UnshareError(f"malformed warm session request: {exc}") from exc
    workdir = Path(request.key.workdir)
    if (
        not _admitted(request.key.image_id)
        or not request.key.session
        or type(request.timeout) is not int
        or not 1 <= request.timeout <= MAX_COMPILE_TIMEOUT
        or not workdir.is_absolute()
    ):
        raise UnshareError("malformed warm session request")
    if not Path(request.cwd).resolve().is_relative_to(workdir.resolve()):
        raise UnshareError("CMake cwd must be inside the mounted project root")
    return request


class _SessionWorker:
    """One warm sandbox: a serving helper and the private bundle it overlays."""

    def __init__(self, key: _SessionKey) -> None:
        helper = prepare_backend()
        root = _cache_root()
        self._in_use = contextlib.ExitStack()
        with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
            rootfs, self._info = _image(root, key.image_id)
            self._in_use.enter_context(_using_export(rootfs.parent))
        self._rootfs = rootfs
        self.key = key
        self._stopped = False
        self._stop_lock = threading.Lock()
        try:
            self._bundle = writable_temp_dir("rebrew_unshare_")
        except BaseException:
            self._in_use.close()
            raise
        try:
            if any(c in str(self._bundle) for c in ",:\\\n\r"):
                raise UnshareError(
                    "experimental runtime path contains an unsupported overlay separator"
                )
            for child in ("rootfs", "upper", "overlay-work"):
                (self._bundle / child).mkdir()
            workdir = Path(key.workdir)
            profile = _profile(
                rootfs,
                self._info,
                self._bundle,
                list(key.session[1:]),
                key.session[0],
                workdir,
                list(key.mounts),
                dict(key.env),
                workdir,
            )
            config = self._bundle / "config.json"
            config.write_text(
                msgspec.json.encode(profile).decode("utf-8") + "\n", encoding="utf-8", newline=""
            )
            self._channel, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                with theirs, (self._bundle / "session.log").open("wb") as log:
                    self._process = subprocess.Popen(
                        [str(helper), "--serve", str(theirs.fileno()), str(config)],
                        stdin=subprocess.DEVNULL,
                        stdout=log,
                        stderr=log,
                        pass_fds=(theirs.fileno(),),
                        # POSIX setsid only; Windows raises ValueError (see
                        # utils.run_process_group). stop() kills the process.
                        start_new_session=os.name == "posix",
                    )
            except BaseException:
                self._channel.close()
                proc = getattr(self, "_process", None)
                if proc is not None and proc.poll() is None:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=5)
                raise
        except BaseException:
            self._in_use.close()
            _remove_bundle(self._bundle)
            raise

    def _log_tail(self) -> str:
        try:
            text = (self._bundle / "session.log").read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logging.getLogger(__name__).warning(
                "warm session log %s unreadable (%s: %s)",
                self._bundle / "session.log",
                type(exc).__name__,
                exc,
            )
            return ""
        return f": {text.strip()[-_LOG_TAIL_CHARS:]}" if text.strip() else ""

    def run(self, request: _SessionRequest, fds: list[int], deadline: float) -> int:
        """Run *request* with *fds* as its stdout and stderr; return its exit status."""
        argv = _process_args(
            self._info, request.entrypoint, list(request.args), rootfs=self._rootfs
        )
        message = msgspec.json.encode({"args": argv, "cwd": request.cwd})
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            self._channel.settimeout(remaining)
            socket.send_fds(self._channel, [message], fds)
            status = self._channel.recv(_STATUS_BYTES)
        except TimeoutError as exc:
            raise UnshareError(
                f"warm session run timed out after {request.timeout} seconds"
            ) from exc
        except OSError as exc:
            raise UnshareError(f"warm session failed: {exc}{self._log_tail()}") from exc
        if len(status) != _STATUS_BYTES:
            raise UnshareError(f"warm session exited{self._log_tail()}")
        return int.from_bytes(status, "little", signed=True)

    def interrupt(self) -> None:
        """Close the channel: the helper kills its namespace, and a run in flight fails."""
        with contextlib.suppress(OSError):  # already shut down by an earlier stop
            self._channel.shutdown(socket.SHUT_RDWR)

    def stop(self) -> None:
        """End the session, wait for the sandbox to exit and remove its bundle."""
        # ``close`` and ``release`` can both reach here for one worker when a
        # run finishes as the command exits; a second stop would close an
        # already-closed channel and wait on an exited process again.  The
        # claim is under a lock: the check-then-set alone is a race (two
        # threads can both pass it before either sets the flag), and the
        # teardown runs outside the lock so a peer waits on the flag, not
        # on the process exit.
        with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True
        channel_closed = False
        try:
            self.interrupt()
            self._channel.close()
            channel_closed = True
            try:
                self._process.wait(timeout=_SESSION_STOP_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                # Group kill, not leader-only: a helper that spawned
                # grandchildren (compilers in the sandbox) in its session
                # would otherwise orphan them holding the bundle files.
                kill_process_group(self._process)
                # Bounded re-wait: an unkillable helper must not hang stop()
                # (and pool close) forever after the first timeout already fired.
                # Suppressed, not propagated: stop() is a teardown contract
                # its callers loop over (pool close, eviction), and one
                # helper that survives SIGKILL (D-state) escaping as
                # TimeoutExpired would strand every later worker's process
                # and bundle tree — the leak this bound exists to prevent.
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self._process.wait(timeout=_SESSION_STOP_TIMEOUT_S)
        finally:
            # A second interrupt (or a still-unkillable helper) must not skip
            # the bundle removal: the stopped claim above makes a retry a
            # no-op, so this finally is the only release left for the tree.
            # The channel close runs here too because an interrupt in
            # ``interrupt()`` itself lands before the close above; the flag
            # keeps the success path to a single close.
            if not channel_closed:
                with contextlib.suppress(OSError):
                    self._channel.close()
            self._in_use.close()
            try:
                _remove_bundle(self._bundle)
            except OSError as exc:
                # Teardown must not raise (pool close loops over workers),
                # but a leaked bundle tree holding Wine prefixes/overlays
                # must not vanish silently either.
                logging.getLogger(__name__).warning(
                    "could not remove warm session bundle %s (leaving for stale sweep): %s",
                    self._bundle,
                    exc,
                )


def _admit_tag_locally(image: str) -> str:
    """Resolve *image* once against the container runtime, falling back to recorded export."""
    runtime = container_runtime()
    try:
        inspected = _command(
            [runtime, "image", "inspect", "--format", "{{.Id}}", image], timeout=15
        )
        digest = inspected.stdout.strip() if inspected.returncode == 0 else ""
    except UnshareError:
        digest = ""
    if not _admitted(digest):
        return recorded_image_id(image)
    if recorded_image_id(image) != digest:
        record_image_tag(image, digest)
    return digest


class _SessionPool:
    """At most *limit* warm sandboxes, each running one request at a time."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._idle: list[_SessionWorker] = []  # least recently used first
        self._busy: set[_SessionWorker] = set()
        self._starting = 0
        self._closed = False
        self._changed = threading.Condition()
        self._admitted_images: dict[str, str] = {}

    def admit_image(self, image: str) -> str:
        """Admit *image* once per warm-session daemon and reuse the digest."""
        with self._changed:
            if self._closed:
                raise UnshareError("warm sessions are shutting down")
            cached = self._admitted_images.get(image)
            if cached:
                return cached
        digest = _admit_tag_locally(image)
        if _admitted(digest):
            with self._changed:
                if not self._closed:
                    self._admitted_images.setdefault(image, digest)
        return digest

    def acquire(self, key: _SessionKey, deadline: float) -> _SessionWorker:
        """An idle sandbox for *key*, else a new one; at the limit, the least recently used idle one makes room."""
        evicted: _SessionWorker | None = None
        with self._changed:
            while True:
                if self._closed:
                    raise UnshareError("warm sessions are shutting down")
                for worker in reversed(self._idle):
                    if worker.key == key:
                        self._idle.remove(worker)
                        self._busy.add(worker)
                        return worker
                if len(self._idle) + len(self._busy) + self._starting < self._limit:
                    break
                if self._idle:
                    evicted = self._idle.pop(0)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise UnshareError(
                        f"all {self._limit} warm sessions stayed busy past the run's timeout"
                    )
                self._changed.wait(remaining)
            self._starting += 1
        started: _SessionWorker | None = None
        try:
            if evicted is not None:
                evicted.stop()
            started = _SessionWorker(key)
        except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
            raise UnshareError(f"warm session preparation failed: {exc}") from exc
        except BaseException:
            # An interrupt between popping *evicted* from ``_idle`` and its
            # stop completing would strand it in no registry: retry the stop
            # (idempotent via its claim) so its helper and bundle are released,
            # then let the interrupt propagate.
            if evicted is not None:
                with contextlib.suppress(BaseException):
                    evicted.stop()
            raise
        finally:
            with self._changed:
                self._starting -= 1
                if started is not None and self._closed:
                    # close() ran while this worker was being built: it is
                    # past its interrupt sweep, so handing the worker out
                    # would strand it busy forever (close() already returned,
                    # or waits out _starting and never sees it). Stop it
                    # outside the lock and refuse the acquire instead.
                    refused = started
                    started = None
                else:
                    refused = None
                    if started is not None:
                        self._busy.add(started)
                self._changed.notify_all()
        if refused is not None:
            # Exception, not BaseException: a Ctrl-C or exit during the stop propagates.
            with contextlib.suppress(Exception):
                refused.stop()
            raise UnshareError("warm sessions are shutting down")
        return started

    def release(self, worker: _SessionWorker, *, reusable: bool) -> None:
        """Return *worker* after a run; a sandbox that failed or was signalled is stopped."""
        with self._changed:
            was_busy = worker in self._busy
            self._busy.discard(worker)
            self._changed.notify_all()
            if was_busy and reusable and not self._closed:
                self._idle.append(worker)
                return
        # Double release (or release after ``close`` took the worker idle)
        # must not resurrect a stopped sandbox into ``_idle`` above.
        if was_busy:
            worker.stop()

    def close(self) -> None:
        """Stop every sandbox; runs still in flight end with an error."""
        with self._changed:
            self._closed = True
            idle, self._idle = self._idle, []
            for worker in self._busy:
                worker.interrupt()
        for worker in idle:
            worker.stop()
        with self._changed:
            self._changed.wait_for(
                lambda: not self._busy and not self._starting, _SESSION_STOP_TIMEOUT_S
            )
            # A stuck run can outlive the wait: claim leftovers here so
            # ``serve_sessions`` cannot ``remove_temp_dir`` the session root
            # while those helpers still hold bundle files under it. A peer
            # ``release`` that lost the race finds ``was_busy`` false and
            # skips a second stop.
            leftover = list(self._busy)
            self._busy.clear()
        for worker in leftover:
            with contextlib.suppress(Exception):
                worker.stop()


def _answer(connection: socket.socket, pool: _SessionPool) -> None:
    """Run one client's request in a warm sandbox and send its exit status or error."""
    fds: list[int] = []
    answer: dict[str, int | str] = {"error": "warm session request failed"}
    with connection:
        try:
            connection.settimeout(_SESSION_RECEIVE_TIMEOUT_S)
            message, fds, flags, _ = socket.recv_fds(
                connection, _SESSION_REQUEST_MAX, 2, socket.MSG_CMSG_CLOEXEC
            )
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise UnshareError("malformed warm session request")
            if len(fds) == 0:
                try:
                    raw = msgspec.json.decode(message) if message else None
                except ValueError:
                    raw = None
                if (
                    isinstance(raw, dict)
                    and len(raw) == 1
                    and isinstance(raw.get("admit_image"), str)
                    and raw["admit_image"]
                ):
                    answer = {"image_id": pool.admit_image(raw["admit_image"])}
                else:
                    raise UnshareError("malformed warm session request")
            elif len(fds) != 2:
                raise UnshareError("malformed warm session request")
            else:
                request = _decode_request(message)
                deadline = time.monotonic() + request.timeout
                # Bound the whole answer path (acquire may evict/stop or prepare
                # a sandbox with no deadline check) by the client's own answer
                # window, not just the receive above: the socket stays timed
                # (never reset to None), and the reply send below inherits the
                # remaining budget. A client that already gave up is answered
                # into a closed socket and the send fails fast instead of
                # pinning this thread.
                connection.settimeout(
                    max(deadline - time.monotonic(), 0.0) + _SESSION_ANSWER_DEADLINE_GRACE_S
                )
                worker = pool.acquire(request.key, deadline)
                status = _SIGNALLED_STATUS
                try:
                    status = worker.run(request, fds, deadline)
                finally:
                    pool.release(worker, reusable=status < _SIGNALLED_STATUS)
                answer = {"returncode": status}
        except UnshareError as exc:
            answer = {"error": str(exc)}
        except Exception as exc:
            # A non-UnshareError (pool/worker bug, OSError) must still answer
            # the client and close the passed fds; otherwise the thread dies
            # silently, the client sees an empty reply read as a dead server,
            # and the two stdout/stderr fds leak for the process lifetime.
            log = logging.getLogger(__name__)
            log.warning("warm session request failed", exc_info=True)
            answer = {"error": str(exc) or exc.__class__.__name__}
        finally:
            for fd in fds:
                with contextlib.suppress(OSError):
                    os.close(fd)
        # A client that timed out or was interrupted has gone; nobody is left to tell.
        # The socket timeout set above bounds this send too (a client that
        # stopped reading must not pin the thread); before any request was
        # decoded it is still the receive timeout, which bounds it equally.
        with contextlib.suppress(OSError):
            connection.sendall(msgspec.json.encode(answer))


def _accept(listener: socket.socket, pool: _SessionPool) -> None:
    """Answer each connection on its own thread until *listener* shuts down.

    At most :data:`_SESSION_MAX_CONNECTIONS` answer threads run at once: a
    client that opens control sockets and sends nothing would otherwise hold
    one thread (and, once it sends descriptors, two fds) per connection
    forever. Past the cap the new socket is closed unanswered; its client
    reads that as a dead server and runs in a fresh sandbox, as it already
    does when no server answers."""
    active = [0]
    lock = threading.Lock()

    def answer(connection: socket.socket) -> None:
        try:
            _answer(connection, pool)
        finally:
            with lock:
                active[0] -= 1

    while True:
        try:
            connection, _ = listener.accept()
        except OSError as exc:
            # Only a shutdown/close of our own listener ends the loop.
            # Linux reports a shut-down listener as EINVAL; its descriptor
            # stays open until the caller has joined this thread.
            # Any other accept failure (e.g. EMFILE under fd pressure)
            # must be logged and retried, not mistaken for shutdown:
            # the thread would exit silently while serve_sessions still
            # runs the wrapped command, whose clients then each pay a
            # fresh sandbox boot with no warm server at all.
            fileno = getattr(listener, "fileno", None)
            if fileno is None:
                # Not a real socket (test double with no fd to check):
                # an accept OSError is its shutdown signal.
                return
            try:
                closed = fileno() < 0
            except OSError, ValueError:
                closed = True
            if closed or exc.errno == errno.EINVAL:
                return  # shut down: the build command has finished
            logging.getLogger(__name__).warning(
                "warm session server accept failed; retrying", exc_info=True
            )
            continue
        with lock:
            admitted = active[0] < _SESSION_MAX_CONNECTIONS
            if admitted:
                active[0] += 1
            in_flight = active[0]
        if not admitted:
            logging.getLogger(__name__).warning(
                "warm session server refusing connection: %d already in flight (cap %d)",
                in_flight,
                _SESSION_MAX_CONNECTIONS,
            )
            with contextlib.suppress(OSError):
                connection.close()
            continue
        try:
            threading.Thread(target=answer, args=(connection,), daemon=True).start()
        except BaseException as exc:
            with lock:
                active[0] -= 1
            with contextlib.suppress(OSError):
                connection.close()
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            # A failed thread start must not kill the accept loop: it would
            # exit silently while serve_sessions still believes a warm
            # server is listening. Refuse this one connection (its client
            # falls back to a fresh sandbox) and keep accepting.
            logging.getLogger(__name__).warning(
                "warm session server could not start an answer thread; refusing connection",
                exc_info=True,
            )


def serve_sessions(command: list[str], *, workers: int) -> int:
    """Run *command* with warm sandboxes for its unshare runs; return its exit status.

    The command inherits :data:`SESSIONS_ENV`. Each run that passes a session
    goes to an idle sandbox built from the same inputs, or a new one; at most
    *workers* exist at once, and each runs one request at a time with its own
    Wine prefix overlay. A run past its timeout kills its sandbox. Every sandbox
    stops when the command exits, or when this process dies.
    """
    directory = writable_temp_dir("rebrew_sessions_")
    address = str(directory / "control")
    pool = _SessionPool(workers)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with _short_path(address) as path:
            listener.bind(path)
        # The socket inherits the umask (often 0755); the 0700 session
        # directory is the only barrier today. Pin the socket itself
        # owner-only so a widened or relocated directory cannot expose
        # the control channel that starts sandboxes.
        Path(address).chmod(0o600)
        listener.listen()
        accept_thread = threading.Thread(target=_accept, args=(listener, pool), daemon=True)
        accept_thread.start()
        try:
            # The wrapped command compiles untrusted source in a sandbox; it
            # must not inherit the operator bearer token just because serve
            # ran inside the ops worker.
            child_env = {
                k: v for k, v in process_env_snapshot().items() if not k.startswith("REBREW_OPS_")
            }
            child_env[SESSIONS_ENV] = address
            # Own session so the timeout paths below can kill the child's
            # whole group, not only its leader: a bare ``child.kill()``
            # orphaned the wrapped command's grandchildren.
            child = subprocess.Popen(command, env=child_env, start_new_session=os.name == "posix")
        except BaseException:
            # No child to reap: stop accepting before the finally closes the
            # pool, so an in-flight connection cannot start a sandbox under
            # teardown and the accept thread does not outlive its listener.
            with contextlib.suppress(OSError):
                listener.shutdown(socket.SHUT_RDWR)
            accept_thread.join(timeout=5)
            raise
        try:
            # Poll so a SIGTERM/SystemExit from ``exit_for_signal`` (which
            # Python only delivers to this thread) is not deferred until the
            # wrapped command exits on its own: an unbounded ``wait()``
            # would park teardown past any supervisor kill grace, leaving
            # the child and its warm sandboxes running after the parent is
            # gone. Polling keeps Ctrl+C responsive too; both interrupt
            # branches below then bound the reap the same way.
            while True:
                try:
                    rc = child.wait(timeout=_SESSION_STOP_TIMEOUT_S)
                    break
                except subprocess.TimeoutExpired:
                    continue
        except KeyboardInterrupt:
            # The terminal interrupted the command too; let it finish exiting,
            # but bound the wait: a wedged wrapped command must not park
            # teardown (and its temp-dir removal) forever after Ctrl+C.
            try:
                child.wait(timeout=_SESSION_STOP_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                kill_process_group(child)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=_SESSION_STOP_TIMEOUT_S)
            else:
                # Exited promptly, but its session survives it: see the
                # success path below.
                kill_process_group(child)
            raise
        except BaseException:
            # wait()/setup interrupted: reap the child instead of leaving
            # it orphaned while the finally tears down the pool under it.
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                kill_process_group(child)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=5)
            else:
                kill_process_group(child)
            raise
        # The command exited on its own: its session survives it, and any
        # descendant still in that session (a compiler's helper, a daemonized
        # build step) would outlive the warm pool that spawned it, holding
        # the session dir and its ports while ``serve_sessions`` has already
        # returned.  The interrupt paths above kill the group for the same
        # reason when the wait times out; this is the exit where the leader
        # reaped promptly and every branch used to skip the group kill.
        # ``kill_process_group`` suppresses a group that no longer exists,
        # and a group id is only reused after pid_max wraps, so a reaped
        # leader's pgid reused within this window is not a plausible risk.
        kill_process_group(child)
        return rc
    finally:
        with contextlib.suppress(OSError):  # never bound, or already shut down
            listener.shutdown(socket.SHUT_RDWR)
        listener.close()
        # Join the accept thread before closing the pool: it wakes on the
        # shutdown above, and joining proves no connection is mid-answer
        # starting a sandbox while pool.close() tears workers down. It may
        # never have started (a failed ``start()`` above): joining then
        # raises RuntimeError, which must not skip the pool/temp cleanup.
        if "accept_thread" in locals() and accept_thread.is_alive():
            accept_thread.join(timeout=5)
        pool.close()
        remove_temp_dir(directory)


# ---------------------------------------------------------------------------
# In-process warm session scope (verify, match, GA, flag sweep)
# ---------------------------------------------------------------------------

_WARM_SESSION_POOL: ContextVar[_SessionPool | None] = ContextVar(
    "rebrew_unshare_warm_session_pool", default=None
)
_RUNTIME_MOUNT_PREFIXES: tuple[Path, ...] = (
    Path("/proc"),
    Path("/dev"),
    Path("/opt/wineprefix"),
    Path("/home/rebrew"),
)


def in_warm_session_scope() -> bool:
    """True when an in-process :func:`warm_session_scope` pool is active."""
    return _WARM_SESSION_POOL.get() is not None


@contextlib.contextmanager
def warm_session_scope(*, workers: int = 1) -> Generator[None]:
    """Reuse warm ``unshare_runner --serve`` sandboxes across in-process compiles.

    Nested scopes inherit the outer pool. Every worker is stopped and its
    bundle removed when the outermost scope exits.
    """
    if _WARM_SESSION_POOL.get() is not None:
        yield
        return
    pool = _SessionPool(max(1, workers))
    token = _WARM_SESSION_POOL.set(pool)
    try:
        yield
    finally:
        _WARM_SESSION_POOL.reset(token)
        pool.close()


def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def _valid_pool_mount_root(candidate: Path, mount_dests: tuple[Path, ...]) -> bool:
    text = str(candidate)
    if candidate in (Path("/"), Path("/", "tmp")) or any(c in text for c in ",:\\\n\r"):
        return False
    if any(_paths_overlap(candidate, prefix) for prefix in _RUNTIME_MOUNT_PREFIXES):
        return False
    return not any(_paths_overlap(candidate, dest) for dest in mount_dests)


def _pool_mount_root(workdir: Path, mounts: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Return ``(mount_root, cwd)`` for a same-path warm sandbox, or ``None``."""
    resolved_wd = workdir.resolve()
    mount_dests = tuple(Path(dest) for _, dest in mounts)
    candidates: list[Path] = []
    try:
        tmp_base = (xdg_cache_home() / "rebrew" / "tmp").resolve()
        if resolved_wd.is_relative_to(tmp_base):
            candidates.append(tmp_base)
    except OSError:
        pass
    if resolved_wd.parent != resolved_wd:
        candidates.append(resolved_wd.parent)
    candidates.append(resolved_wd)
    for cand in candidates:
        if _valid_pool_mount_root(cand, mount_dests):
            return str(cand), str(resolved_wd)
    return None


def _default_session_argv(image_id: str, env: dict[str, str]) -> tuple[str, ...] | None:
    """Select the warm-sandbox init command for *image_id* and *env*."""
    root = _cache_root()
    with _PREPARE_LOCK, file_lock(root / "prepare.lock"):
        rootfs, info = _image(root, image_id)
    runner = env.get("REBREW_RUNNER", "")
    if runner not in ("wibo", "zine"):
        env_map = dict(item.split("=", 1) for item in info["Config"].get("Env", []) if "=" in item)
        if (
            env_map.get("WINEPREFIX") == "/opt/wineprefix"
            and (rootfs / "usr/bin/wineserver").exists()
        ):
            if "SOURCE_DATE_EPOCH" in env and (rootfs / "usr/local/bin/rebrew-clock").exists():
                return ("/usr/local/bin/rebrew-clock", "/usr/bin/wineserver", "-p")
            return ("/usr/bin/wineserver", "-p")
    for candidate in ("/bin/true", "/usr/bin/true"):
        if (rootfs / candidate.lstrip("/")).exists():
            return (candidate,)
    return None


def _read_all_fd(fd: int) -> bytes:
    """Seek *fd* to 0 and read all bytes."""
    os.lseek(fd, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks) if len(chunks) > 1 else (chunks[0] if chunks else b"")


def _run_on_pool(pool: _SessionPool, request: _SessionRequest) -> subprocess.CompletedProcess[str]:
    """Execute *request* directly against an in-process :class:`_SessionPool`."""
    deadline = time.monotonic() + request.timeout
    out_fd = os.memfd_create("rebrew-stdout", os.MFD_CLOEXEC)
    err_fd = -1
    try:
        err_fd = os.memfd_create("rebrew-stderr", os.MFD_CLOEXEC)
        try:
            worker = pool.acquire(request.key, deadline)
        except UnshareError:
            _invalidate_helper_memo()
            raise
        status = _SIGNALLED_STATUS
        try:
            status = worker.run(request, [out_fd, err_fd], deadline)
        finally:
            pool.release(worker, reusable=status < _SIGNALLED_STATUS and status != 125)
        stdout = _universal_newlines(_read_all_fd(out_fd))
        stderr = _universal_newlines(_read_all_fd(err_fd))
    finally:
        os.close(out_fd)
        if err_fd >= 0:
            os.close(err_fd)
    return subprocess.CompletedProcess(["warm-session"], status, stdout, stderr)


def _outer_mounts(mounts: list[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """The mounts without folders another one shows at the same path already.

    Binds are recursive, so a source folder below the mounted project adds nothing; without it
    the files of all folders share one sandbox.
    """
    resolved = dict.fromkeys((str(Path(source).resolve()), dest) for source, dest in mounts)
    same = [Path(dest) for source, dest in resolved if source == dest]
    moved = [Path(dest) for source, dest in resolved if source != dest]
    outer = [
        path
        for path in same
        if not any(path != other and path.is_relative_to(other) for other in same)
        and not any(dest.is_relative_to(path) for dest in moved)
    ]
    return tuple(
        (source, dest)
        for source, dest in resolved
        if source != dest
        or not any(Path(dest) != path and Path(dest).is_relative_to(path) for path in outer)
    )


def _names_container_work(args: list[str], workdir: Path, mounts: list[tuple[str, str]]) -> bool:
    """Whether an argument means the container's ``/work``, not a host folder of that name."""
    known = {str(workdir), str(workdir.resolve()), *(dest for _source, dest in mounts)}
    folders = sorted((p for p in known if not f"{p}/".startswith("/work/")), key=len, reverse=True)
    for arg in args:
        for folder in folders:
            arg = arg.replace(folder, "")
        if arg == "/work" or "/work/" in arg:
            return True
    return False


def _try_run_in_warm_pool(
    pool: _SessionPool,
    image_id: str,
    args: list[str],
    *,
    entrypoint: str | None,
    workdir: Path,
    mounts: list[tuple[str, str]],
    env: dict[str, str],
    timeout: int,
    project_cwd: Path | None,
    session: list[str] | None,
) -> subprocess.CompletedProcess[str] | None:
    """Run in *pool* when the request is compatible with a same-path warm sandbox."""
    if project_cwd is not None:
        mount_root = str(workdir.resolve())
        req_cwd = str(project_cwd.resolve())
    else:
        if _names_container_work(args, workdir, mounts):
            return None
        pair = _pool_mount_root(workdir, mounts)
        if pair is None:
            return None
        mount_root, req_cwd = pair
    session_argv = tuple(session) if session is not None else _default_session_argv(image_id, env)
    if not session_argv:
        return None
    key = _SessionKey(
        image_id,
        session_argv,
        mount_root,
        _outer_mounts(mounts),
        tuple(sorted(env.items())),
    )
    request = _SessionRequest(key, entrypoint, tuple(args), req_cwd, timeout)
    return _run_on_pool(pool, request)
