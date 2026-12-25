"""Fresh image-bound MSVC header trees for read-only include reviews."""

from __future__ import annotations

import logging
import threading
lazy import hashlib
lazy import io
lazy import os
lazy import subprocess
lazy import tarfile
lazy import tempfile
lazy import uuid
lazy from collections import Counter
lazy from pathlib import Path, PurePosixPath
lazy from types import TracebackType
lazy from typing import Any, Self

lazy from rebrew.compiler.toolchain import (
    cached_image_digest,
    docker_hardening_args,
    get_toolchain,
    image_msvc_env,
    kill_container,
    unshare_image_id,
)
lazy from rebrew.utils import container_backend, container_runtime, remove_tree, run_process_group

logger = logging.getLogger(__name__)


def _remove_tree_quietly(path: Path) -> None:
    """Best-effort wipe of a rejected header tree (cleanup must not mask the refusal)."""
    try:
        remove_tree(path)
    except OSError as exc:
        logger.warning("could not remove rejected header tree %s: %s", path, exc)


class ImageHeaders:
    """Extract headers directly from admitted images; never trust a host cache.

    The ``unshare`` backend compiles from its own export of the image, so its
    headers come from that export and need no container runtime.
    """

    def __init__(self, runtime: str | None = None) -> None:
        self.backend = container_backend(runtime)
        self.temp = tempfile.TemporaryDirectory(prefix="rebrew-image-headers-")
        self.trees: dict[tuple[str, str], dict[str, Any]] = {}
        #: Serializes :meth:`get`'s check-then-extract-then-store: concurrent
        #: callers sharing one instance (a multi-target audit) must not both
        #: pass the miss and write the same slot, or double-fill ``trees``.
        self._lock = threading.Lock()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            self.temp.cleanup()
        except OSError as exc:
            # A failed wipe must not mask an in-flight refusal with a
            # cleanup error, nor vanish silently: log it and let any
            # body exception stand.
            logger.warning("could not remove image header temp dir %s: %s", self.temp.name, exc)

    @staticmethod
    def _image_id(image: str, backend: str) -> str:
        if backend == "unshare":
            identity = unshare_image_id(image, record=False)
        else:
            identity = cached_image_digest(image, runtime=backend, refresh=True)
        if not identity:
            raise ValueError(f"cannot inspect compiler image {image}: no immutable id")
        return identity

    def get(self, profile: str, *, runtime: str | None = None) -> Path:
        """Return the image's INCLUDE directory, extracted from its content ID."""
        if runtime == "unshare":
            backend = runtime
        else:
            backend = container_backend(runtime) if runtime else self.backend
        tree_key = (backend, profile)
        with self._lock:
            hit = self.trees.get(tree_key)
            if hit is not None:
                return Path(hit["root"])
        entry = self._extract(profile, backend)
        try:
            # Verify before publish: the hit path returns a cached tree
            # without re-checking, and a raised verify after insert used to
            # leave the bad entry in ``trees`` forever. Concurrent getters
            # could also observe an unverified tree between insert and
            # verify.
            self._verify_tree(backend, entry)
        except BaseException:
            _remove_tree_quietly(entry["root"])
            raise
        with self._lock:
            existing = self.trees.get(tree_key)
            if existing is not None:
                # A peer published first; drop our orphan tree.
                _remove_tree_quietly(entry["root"])
                return Path(existing["root"])
            self.trees[tree_key] = entry
        return Path(entry["root"])

    @staticmethod
    def _export_archive(image_id: str, include: str) -> bytes:
        """Tar the INCLUDE directory of the unshare backend's image export."""
        from rebrew.compiler.unshare import UnshareError, exported_rootfs

        output = io.BytesIO()
        try:
            rootfs = exported_rootfs(image_id).resolve()
            tree = (rootfs / include.lstrip("/")).resolve(strict=True)
            if not tree.is_relative_to(rootfs):
                raise ValueError("unsafe image header path")

            def plain_file(entry: tarfile.TarInfo) -> tarfile.TarInfo:
                # Equal headers may share an inode; tar stores the second as a link.
                if entry.islnk():
                    entry.type, entry.linkname = tarfile.REGTYPE, ""
                    entry.size = (tree / entry.name).stat().st_size
                return entry

            with tarfile.open(fileobj=output, mode="w") as archive:
                archive.add(tree, arcname=".", filter=plain_file)
        except (OSError, tarfile.TarError, UnshareError) as exc:
            raise ValueError(f"cannot extract headers from compiler image {image_id}") from exc
        return output.getvalue()

    @staticmethod
    def _container_archive(image_id: str, include: str, backend: str) -> bytes:
        """Tar the INCLUDE directory inside a container of the image."""
        name = "rebrew-headers-" + uuid.uuid4().hex[:12]
        try:
            result = run_process_group(
                [
                    container_runtime(backend),
                    "run",
                    "--rm",
                    *docker_hardening_args(backend=backend),
                    "--name",
                    name,
                    "--entrypoint",
                    "tar",
                    "--",
                    image_id,
                    "-C",
                    include,
                    "-cf",
                    "-",
                    ".",
                ],
                capture_output=True,
                timeout=120,
            )
            result.check_returncode()
        except subprocess.TimeoutExpired as exc:
            kill_container(name, runtime=container_runtime(backend))
            raise ValueError(f"cannot extract headers from compiler image {image_id}") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError(f"cannot extract headers from compiler image {image_id}") from exc
        except BaseException:
            kill_container(name, runtime=container_runtime(backend))
            raise
        return bytes(result.stdout)

    def _extract(self, profile: str, backend: str) -> dict[str, Any]:
        """Build one profile's INCLUDE tree off the map lock (image I/O)."""
        spec = get_toolchain(profile)
        if not spec.image or not spec.tool_root or not image_msvc_env(spec):
            raise ValueError(f"unsupported image header profile: {profile}")
        image_id = self._image_id(spec.image, backend)
        include = (PurePosixPath(spec.tool_root).parent / "Include").as_posix()
        if backend == "unshare":
            archive_bytes = self._export_archive(image_id, include)
        else:
            archive_bytes = self._container_archive(image_id, include, backend)
        # Unique slot per attempt (not ``len(trees)``): concurrent extractors
        # must not share a path, and a failed attempt must not leave files a
        # later publish reuses under the same name.
        slot = uuid.uuid4().hex[:12]
        root = (
            Path(self.temp.name)
            / image_id.removeprefix("sha256:")
            / slot
            / hashlib.sha256(include.encode("utf-8", errors="surrogateescape")).hexdigest()
        )
        if root.exists():
            # remove_tree: a stale tree may hold read-only entries Windows
            # refuses to unlink under a bare rmtree.
            remove_tree(root)
        root.mkdir(parents=True, exist_ok=True)
        # Resolved once outside the tar loop: root is fresh under temp.name,
        # so its spelling cannot gain a symlink mid-extraction (entries are
        # refused when a parent is a symlink). The per-entry checks below
        # still resolve each destination parent against this fixed base.
        resolved_root = root.resolve()
        root_str = str(root)
        manifest: dict[str, str] = {}
        directories: set[str] = set()
        verified_parents: set[str] = set()
        os_islink = os.path.islink
        os_path_join = os.path.join
        os_makedirs = os.makedirs
        try:
            with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
                for entry in archive:
                    entry_name = entry.name
                    path = PurePosixPath(entry_name)
                    if path.is_absolute() or ".." in path.parts or "\\" in entry_name:
                        raise ValueError("unsafe image header path")
                    parts = path.parts
                    if parts:
                        key = path.as_posix()
                        slash = key.rfind("/")
                        while slash > 0:
                            parent_key = key[:slash]
                            if parent_key in directories:
                                break
                            directories.add(parent_key)
                            slash = parent_key.rfind("/")
                    else:
                        key = ""
                    if entry.isdir():
                        if parts:
                            directories.add(key)
                            dir_str = os_path_join(root_str, *parts)
                            if os_islink(dir_str):
                                raise ValueError("unsafe image header path")
                            if dir_str not in verified_parents:
                                os_makedirs(dir_str, exist_ok=True)
                                if not Path(dir_str).resolve().is_relative_to(resolved_root):
                                    raise ValueError("unsafe image header path")
                                verified_parents.add(dir_str)
                        continue
                    if not entry.isfile() or not parts or entry.size > 100_000_000:
                        raise ValueError("unsupported image header entry")
                    if key in manifest:
                        raise ValueError("duplicate image header entry")
                    stream = archive.extractfile(entry)
                    if stream is None:
                        raise ValueError("unreadable image header entry")
                    with stream:
                        data = stream.read()
                    manifest[key] = hashlib.sha256(data).hexdigest()
                    dest_str = os_path_join(root_str, *parts)
                    if os_islink(dest_str):
                        raise ValueError("unsafe image header path")
                    parent_str = os_path_join(root_str, *parts[:-1]) if len(parts) > 1 else root_str
                    if parent_str not in verified_parents:
                        if os_islink(parent_str):
                            raise ValueError("unsafe image header path")
                        os_makedirs(parent_str, exist_ok=True)
                        # A hostile image can plant a symlink as a parent via a
                        # directory member's later alias; resolve before writing
                        # so the bytes cannot land outside the fresh tree.
                        if not Path(parent_str).resolve().is_relative_to(resolved_root):
                            raise ValueError("unsafe image header path")
                        verified_parents.add(parent_str)
                    Path(dest_str).write_bytes(data)
        except (OSError, tarfile.TarError) as exc:
            _remove_tree_quietly(root)
            raise ValueError("invalid compiler image header archive") from exc
        except BaseException:
            _remove_tree_quietly(root)
            raise
        if not manifest:
            _remove_tree_quietly(root)
            raise ValueError("compiler image header archive is empty")
        names = [*manifest, *directories]
        if len({name.casefold() for name in names}) != len(names):
            _remove_tree_quietly(root)
            raise ValueError("ambiguous case-insensitive image header path")
        return {
            "image": spec.image,
            "id": image_id,
            "root": root,
            "manifest": manifest,
            "directories": directories,
            "include": include,
        }

    def image_ids(self) -> dict[str, str]:
        """Image digests keyed by profile, with backend names for shared profiles."""
        with self._lock:
            items = list(self.trees.items())
        counts = Counter(profile for (_backend, profile), _tree in items)
        return {
            (profile if counts[profile] == 1 else f"{profile}@{backend}"): tree["id"]
            for (backend, profile), tree in items
        }

    def _verify_tree(self, backend: str, tree: dict[str, Any]) -> None:
        """Reject a changed image tag or mutated extraction for one tree."""
        if self._image_id(tree["image"], backend) != tree["id"]:
            raise ValueError("compiler image changed during header review")
        root = str(tree["root"])
        actual: dict[str, str] = {}
        directories: set[str] = set()
        # scandir entry types come from the directory listing (no per-entry
        # stat chain: is_symlink/is_file/is_dir each re-stat), and the digest
        # streams so a large header is never pinned whole only to be hashed.
        file_digest = hashlib.file_digest
        stack: list[tuple[str, str]] = [(root, "")]
        while stack:
            cur_dir, prefix = stack.pop()
            with os.scandir(cur_dir) as it:
                for entry in it:
                    if entry.is_symlink():
                        raise ValueError("image header extraction changed")
                    rel = f"{prefix}{entry.name}"
                    if entry.is_dir(follow_symlinks=False):
                        directories.add(rel)
                        stack.append((entry.path, f"{rel}/"))
                    elif entry.is_file(follow_symlinks=False):
                        with Path(entry.path).open("rb") as stream:
                            digest = file_digest(stream, "sha256").hexdigest()
                        actual[rel] = digest
                    else:
                        raise ValueError("image header extraction changed")
        if actual != tree["manifest"] or directories != tree["directories"]:
            raise ValueError("image header extraction changed")

    def verify(self) -> None:
        """Reject changed image tags, extracted files, symlinks or discovery sets."""
        with self._lock:
            items = list(self.trees.items())
        for (backend, _profile), tree in items:
            self._verify_tree(backend, tree)

    def normalize(self, value: Any) -> Any:
        """Replace temporary paths with stable image identities in a report."""
        # One snapshot for the whole walk: taking the lock and copying the
        # tree list per string leaf made a multi-thousand-string report pay
        # thousands of lock acquisitions for a map that cannot change while
        # this owner holds its published trees.
        with self._lock:
            replacements = tuple(
                (str(tree["root"]), "image://" + tree["id"] + tree["include"])
                for tree in self.trees.values()
            )
        if not replacements:
            return value
        single = len(replacements) == 1
        r0, id0 = replacements[0]

        def walk(item: Any) -> Any:
            t = type(item)
            if t is str:
                if single:
                    return item.replace(r0, id0)
                text = item
                for root, identity in replacements:
                    text = text.replace(root, identity)
                return text
            if t is list:
                return [walk(child) for child in item]
            if t is dict:
                return {walk(key): walk(child) for key, child in item.items()}
            if t is tuple:
                return tuple(walk(child) for child in item)
            if isinstance(item, str):
                text = item
                for root, identity in replacements:
                    text = text.replace(root, identity)
                return text
            if isinstance(item, list):
                return [walk(child) for child in item]
            if isinstance(item, dict):
                return {walk(key): walk(child) for key, child in item.items()}
            if isinstance(item, tuple):
                return tuple(walk(child) for child in item)
            return item

        return walk(value)
