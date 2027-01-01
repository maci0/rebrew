"""compiler/toolchain.py: standardized toolchain invocation (container-only for Windows/DOS).

Modeled on Godbolt / Compiler Explorer's convention: **one container image
per toolchain-version**, with the compiler behind a wrapper inside the image
so the host invocation is uniform: ``<runtime> run <image> <compiler> <args>``.
The image encapsulates the runtime quirks (MSVC under wine, DCC/TCC under
DOSBox), so the host-side code never needs per-toolchain runner glue.

Execution is **container-only for every Windows/DOS toolchain** (all wine- and
dosbox-runtime specs, via the configured docker/podman backend or the
experimental unshare backend): the host never calls CL.EXE / DCC.EXE / TCC.EXE /
bcc32.exe directly, and there is no wine/wibo host fallback.  The docker
build source (Dockerfiles, wrapper scripts, the shared ``base``) lives in
the sibling **recompile-toolchains** checkout, overridable via
``REBREW_TOOLCHAINS_DIR``. The ``build`` and ``vendor`` commands read it,
and the smoke gate checks image output for byte reproducibility.
A toolchain registered without an image (a plugin/overlay spec) execs its
vendored binary directly; every shipped profile compiles through its
docker image, so no host wine/dosbox glue is involved.

A :class:`ToolchainSpec` describes how to invoke one compiler version:
its image tag, the compiler executable (and any wrapper), and the flag
style/object-format conventions the rest of rebrew needs to drive it.
"""

from __future__ import annotations

import contextlib
import re
import threading
from contextvars import ContextVar
from typing import Any, Literal, cast, get_args, override
lazy import json
lazy import logging
lazy import math
lazy import os
lazy import shutil
lazy import stat
lazy import subprocess
lazy import tempfile
lazy import time
lazy import tomllib
lazy import uuid
lazy from collections.abc import Callable, Generator, Iterable, Mapping
lazy from dataclasses import replace
lazy from pathlib import Path, PurePosixPath, PureWindowsPath
lazy from types import MappingProxyType

from rebrew.errors import RebrewError
lazy from rebrew.compiler.toolchain_data import (
    BUILTIN_TOOLCHAINS,
    IMAGE_ENTRYPOINTS,
    TOOLCHAINS_RELEASE,
)
lazy from rebrew.compiler.toolchain_paths import TOOLCHAINS_REPO_URL, toolchains_repo
lazy from rebrew.compiler.toolchain_spec import (
    ToolchainSpec,
    arg_style_from_str,
    flags_style_from_str,
    toolchain_runtime_from_str,
)
lazy from rebrew.config import (
    MAX_COMPILE_TIMEOUT,
    PE_RUNNERS,
    SHA256_HEX_RE,
    TOOLCHAIN_OVERLAY_ENV,
    ConfigError,
    env_dir_path,
    pe_runner_override,
    source_date_epoch,
)
lazy from rebrew.registry import RegistryError, merge_provider_dict
lazy from rebrew.utils import (
    CONTAINERD_SHIMS,
    container_backend,
    container_oci_runtime,
    container_runtime,
    file_lock,
    find_install_tool,
    fold_ident,
    process_env_snapshot,
    run_process_group,
    tail_text,
)

_RUN_TIMEOUT = 300


def finite_compile_timeout(timeout: Any, *, default: int = _RUN_TIMEOUT) -> int:
    """Seconds for a local compile subprocess: finite int in ``1..MAX_COMPILE_TIMEOUT``.

    A hand-mutated or overlay ``compile_timeout`` of NaN/inf is truthy, so
    ``timeout or default`` used to pass it straight to ``subprocess``: inf
    never expires, and NaN raises ``ValueError`` mid-run. Bool is refused
    (``True is 1``). Non-integral floats floor into the allowed range.
    """
    if isinstance(default, bool) or not isinstance(default, int) or default < 1:
        fallback = _RUN_TIMEOUT
    else:
        fallback = min(default, MAX_COMPILE_TIMEOUT)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return fallback
    if isinstance(timeout, float) and not math.isfinite(timeout):
        return fallback
    try:
        if timeout < 1:
            return fallback
        if timeout > MAX_COMPILE_TIMEOUT:
            return MAX_COMPILE_TIMEOUT
        seconds = int(timeout) if isinstance(timeout, int) else math.floor(timeout)
    except OverflowError:
        return MAX_COMPILE_TIMEOUT
    return seconds if seconds >= 1 else fallback


# Guards the docker presence / digest memos below.  ``rebrew verify --jobs N``,
# flag sweeps, and the GA compile workers all call ``cached_image_digest`` /
# ``image_present`` concurrently; the compound check-then-evict-then-store on
# a plain dict is not atomic under the GIL and can raise
# ``RuntimeError: dictionary changed size during iteration`` or drop an entry.
_DOCKER_MEMO_LOCK = threading.Lock()

#: Positive-only runtime capability memos, keyed by the validated executable
#: name or path.  The configured runtime can change in a long-lived process;
#: one boolean for "docker" must not answer a later "podman" (or custom path)
#: probe.  Values are insertion-ordered so the bound evicts the oldest runtime.
_RUNTIME_CACHE_MAX = 64
#: Seconds a positive runtime/presence probe is trusted before re-inspect:
#: an image deleted or a daemon stopped outside rebrew must become visible
#: within one window, not never (the digest cache already refreshes at every
#: admission boundary).  Matches the other 30s service windows in this repo.
_RUNTIME_PROBE_TTL_S = 30.0
_runtime_availability: dict[str, float] = {}
#: Positive-only memo for the ``PATH`` lookup of each container runtime.
_runtime_on_path_cache: dict[tuple[str, str], float] = {}

#: How a :class:`ToolchainError` arose; callers branch on this instead of
#: matching message substrings.
ToolchainErrorKind = Literal[
    "unknown",
    "missing",
    "docker",
    "validation",
    "invocation",
]

TOOLCHAIN_ERROR_KINDS: frozenset[str] = frozenset(get_args(ToolchainErrorKind))


class ToolchainError(RebrewError, RuntimeError):
    """The toolchain cannot be invoked (missing image/path/binary).

    Structured fields let callers recover without string-matching ``str(exc)``:

    - ``kind``: ``"unknown"`` / ``"missing"`` / ``"docker"`` /
      ``"validation"`` / ``"invocation"``
    - ``name``: toolchain profile id when known, else ``""``
    - ``retryable``: ``True`` for transient docker/daemon blips
    """

    def __init__(
        self,
        message: str,
        *,
        kind: ToolchainErrorKind = "unknown",
        name: str = "",
        retryable: bool = False,
    ) -> None:
        if kind not in TOOLCHAIN_ERROR_KINDS:
            raise ValueError(
                f"ToolchainError kind must be one of {', '.join(sorted(TOOLCHAIN_ERROR_KINDS))}, got {kind!r}"
            )
        super().__init__(message)
        self.kind = kind
        self.name = name
        self.retryable = retryable


#: ``error_code`` of a compile refused because its compiler is withdrawn from the registry.
COMPILER_WITHDRAWN = "compiler_withdrawn"


class CompilerNotOffered(RebrewError, RuntimeError):
    """A compile names a compiler that is not offered, refused before anything is sent.

    ``error_code`` says why: :data:`COMPILER_WITHDRAWN` (the registry withdrew the
    profile; the message carries its :attr:`ToolchainSpec.withdrawn` reason) or
    ``compiler_not_installed`` (the remote compile service's deployment has not
    installed it).  Final either way: nothing was compiled or billed, and a
    retry is refused the same; choose another compiler.
    """

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "error_code")

    def __init__(self, message: str, *, error_code: str, name: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.name = name
        self.kind = "validation"


def withdrawn_refusal(spec: ToolchainSpec) -> CompilerNotOffered | None:
    """The refusal of a compile with *spec*, when the registry withdrew it."""
    if not spec.withdrawn:
        return None
    return CompilerNotOffered(
        f"compiler {spec.name!r} is withdrawn: {spec.withdrawn}",
        error_code=COMPILER_WITHDRAWN,
        name=spec.name,
    )


class RunResult:
    """Outcome of a toolchain invocation."""

    __hash__ = None  # mutable result object, matches @dataclass(slots=True)
    returncode: int
    stdout: str
    stderr: str
    backend: str
    image_id: str = ""

    def __init__(
        self,
        returncode: int,
        stdout: str,
        stderr: str,
        backend: str,
        image_id: str = "",
    ) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.backend = backend
        self.image_id = image_id

    @property
    def ok(self) -> bool:
        """True when the run exited 0."""
        return self.returncode == 0

    @override
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RunResult):
            return NotImplemented
        return (
            self.returncode == other.returncode
            and self.stdout == other.stdout
            and self.stderr == other.stderr
            and self.backend == other.backend
            and self.image_id == other.image_id
        )

    @override
    def __repr__(self) -> str:
        return (
            f"RunResult(returncode={self.returncode!r}, stdout={self.stdout!r}, "
            f"stderr={self.stderr!r}, backend={self.backend!r}, image_id={self.image_id!r})"
        )


def require_toolchains_repo() -> Path:
    """The toolchains checkout, at the vendored release, or an actionable error.

    Only commands that actually consume the build source (``rebrew
    toolchain build``/``vendor``/``update``) call this; plain
    registry/status commands never touch the checkout.

    A checkout that is a git repository must sit at ``v<TOOLCHAINS_RELEASE>``:
    the Dockerfiles and wrappers under it are part of the image build, so
    building from whatever commit happens to be checked out would stamp
    different bytes under the same image tag, while the vendored manifest's
    source pins are verified against :data:`TOOLCHAINS_RELEASE`'s manifest
    hash. A directory with no ``.git`` (a release tarball unpack) carries no
    commit to check and passes on the directory check alone."""
    repo = toolchains_repo()
    if not repo.is_dir():
        raise ToolchainError(
            f"recompile-toolchains checkout not found at {repo}; the docker "
            f"build source lives there now (clone {TOOLCHAINS_REPO_URL} "
            "into ../recompile-toolchains, or set REBREW_TOOLCHAINS_DIR=<path>)",
            kind="missing",
        )
    if (repo / ".git").exists():
        # Plain `git` argv, never a shell, and the caller's GIT_* scrub is
        # irrelevant here: `git -C <repo>` names the tree explicitly, so an
        # exported GIT_DIR from a hook cannot retarget the probe.
        tag = f"v{TOOLCHAINS_RELEASE}"
        try:
            result = run_process_group(
                [
                    "git",
                    "-C",
                    str(repo),
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    f"refs/tags/{tag}^{{commit}}",
                ],
                timeout=30,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            pinned = result.stdout.strip() if result.returncode == 0 else ""
            head = ""
            if pinned:
                head_result = run_process_group(
                    ["git", "-C", str(repo), "rev-parse", "HEAD"],
                    timeout=30,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                head = head_result.stdout.strip() if head_result.returncode == 0 else ""
        except OSError, subprocess.SubprocessError:
            pinned, head = "", ""
        if not pinned or pinned != head:
            raise ToolchainError(
                f"recompile-toolchains checkout at {repo} is not at release v{TOOLCHAINS_RELEASE} "
                f"(HEAD {head or 'unreadable'}, tag {tag} resolves to {pinned or 'unreadable'}): "
                f"check out {tag} (git -C {repo} checkout {tag}) or point "
                "REBREW_TOOLCHAINS_DIR at a checkout of it",
                kind="validation",
            )
    return repo


# ---------------------------------------------------------------------------
# Registry assembly: built-ins + entry points + project-level overlay
# ---------------------------------------------------------------------------

#: setuptools entry-point group whose providers yield toolchain specs.  A
#: provider is a zero-arg callable returning ``dict[str, ToolchainSpec]``.
TOOLCHAIN_ENTRY_POINT_GROUP = "rebrew.toolchains"


def toolchain_from_toml(name: str, table: dict[str, Any], source: str) -> ToolchainSpec:
    """Build a :class:`ToolchainSpec` from a declarative TOML table.

    Only known spec fields are accepted (a typo'd key is a declaration
    error rather than a silent fallback to the field default), and each
    must have its type: ``bits`` an integer, every other field a string."""
    known = set(ToolchainSpec.__dataclass_fields__) - {"name"}
    unknown = set(table) - known
    if unknown:
        raise RegistryError(
            f"bad toolchain {name!r} in {source}: unknown fields {', '.join(sorted(unknown))}",
            group="rebrew.toolchains",
            name=name,
            origin=source,
        )
    for key, value in table.items():
        kind = int if key == "bits" else str
        # TOML booleans are Python bool, an int subclass.
        if isinstance(value, bool) or not isinstance(value, kind):
            raise RegistryError(
                f"bad toolchain {name!r} in {source}: {key} must be "
                f"{'an integer' if kind is int else 'a string'}",
                group="rebrew.toolchains",
                name=name,
                origin=source,
            )
    host_path = table.get("host_path")
    bits_raw = table.get("bits")
    try:
        flags_style = flags_style_from_str(table.get("flags_style"))
        raw_arg_style = table.get("arg_style")
        arg_style = arg_style_from_str(raw_arg_style) if raw_arg_style is not None else None
        runtime = toolchain_runtime_from_str(table.get("runtime"))
    except ValueError as exc:
        raise RegistryError(
            f"bad toolchain {name!r} in {source}: {exc}",
            group="rebrew.toolchains",
            name=name,
            origin=source,
        ) from None
    # ``bits = 0`` is falsy: ``if bits_raw else None`` used to drop it to
    # unspecified and skip ``ToolchainSpec``'s 8/16/32/64 gate, so an overlay
    # typo read as "unknown width" instead of a declaration error.
    try:
        return ToolchainSpec(
            name=name,
            image=table.get("image"),
            binary=str(table.get("binary") or ""),
            image_entrypoint=table.get("image_entrypoint"),
            runtime=runtime,
            flags_style=flags_style,
            arg_style=arg_style,
            obj_ext=str(table.get("obj_ext") or ".obj"),
            host_path=Path(host_path) if host_path else None,
            host_bin=str(table.get("host_bin") or "Bin"),
            tool_root=table.get("tool_root"),
            bits=None if bits_raw is None else int(bits_raw),
            description=str(table.get("description") or ""),
            withdrawn=str(table.get("withdrawn") or ""),
        )
    except ValueError as exc:
        raise RegistryError(
            f"bad toolchain {name!r} in {source}: {exc}",
            group="rebrew.toolchains",
            name=name,
            origin=source,
        ) from None


def _merge_entry_point_toolchains(
    registry: dict[str, ToolchainSpec], origins: dict[str, str]
) -> None:
    """Merge every ``rebrew.toolchains`` entry-point provider into *registry*."""
    from rebrew.registry import entry_point_registrations, import_registration

    for reg in entry_point_registrations(TOOLCHAIN_ENTRY_POINT_GROUP):
        before = set(registry)
        merge_provider_dict(registry, import_registration(reg), reg.origin, group=reg.group)
        for name in set(registry) - before:
            origins[name] = f"entry-point:{reg.module}"


def _toolchain_overlay_dir() -> Path | None:
    """The project-level toolchain overlay dir, or None when unset."""
    env = os.environ.get(TOOLCHAIN_OVERLAY_ENV, "").strip()
    if not env:
        return None
    try:
        return env_dir_path(TOOLCHAIN_OVERLAY_ENV, env)
    except ConfigError as exc:
        raise ToolchainError(str(exc), kind="validation") from exc


def _merge_toolchain_overlay(registry: dict[str, ToolchainSpec], origins: dict[str, str]) -> None:
    """Merge project-level ``*.toml`` toolchain files into *registry*."""
    from rebrew.registry import merge_into

    overlay = _toolchain_overlay_dir()
    if overlay is None:
        return
    for path in sorted(overlay.glob("*.toml")):
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ToolchainError(
                f"bad toolchain overlay {path}: {exc}",
                kind="validation",
            ) from exc
        if not isinstance(raw, dict):
            raise ToolchainError(
                f"bad toolchain overlay {path}: must be a TOML table",
                kind="validation",
            )
        for name, table in raw.items():
            if not isinstance(table, dict):
                raise ToolchainError(
                    f"bad toolchain overlay {path}: {name!r} must be a table",
                    kind="validation",
                )
            spec = toolchain_from_toml(name, table, str(path))
            merge_into(registry, name, spec, f"data-file {path}", group="toolchains")
            origins[name] = f"data-file {path}"


def _fill_image_entrypoints(registry: dict[str, ToolchainSpec]) -> None:
    """Publish each image's ENTRYPOINT wrapper for specs that omit one.

    Packaged specs can declare their entrypoint directly; older specs use
    the pinned Dockerfile map (:data:`IMAGE_ENTRYPOINTS`). An entry-point/overlay spec
    that declares ``image_entrypoint`` keeps it, so a consumer that must
    override the image entrypoint still names the same wrapper."""
    for name, spec in registry.items():
        if spec.image is not None and spec.image_entrypoint is None:
            registry[name] = replace(spec, image_entrypoint=IMAGE_ENTRYPOINTS.get(spec.image))


#: Provenance of each registered toolchain name (built alongside
#: :func:`build_toolchain_registry`): "packaged", "entry-point:<module>",
#: or "data-file <path>".  A name not present is packaged (defensive default).
TOOLCHAIN_ORIGINS: Mapping[str, str] = {}

#: Serializes republication of :data:`TOOLCHAINS` / :data:`TOOLCHAIN_ORIGINS`.
#: Readers (verify -j N / GA / cmake) do not take this lock: they iterate the
#: registry unlocked (``TOOLCHAINS.items()`` in ``init-profiles``,
#: ``sorted(TOOLCHAINS)`` on the unknown-toolchain error path).  Mutating the
#: published dict under them lets a single read span two generations: a
#: retired name still visible while its replacement is not, and a profile
#: enumerated with no matching origin.  So the writer never mutates a
#: published map: it builds a fresh one and rebinds both names.  A reader
#: resolves one generation and keeps it, frozen, for the whole operation.
_TOOLCHAIN_REGISTRY_LOCK = threading.Lock()


def _assemble_toolchain_registry() -> tuple[dict[str, ToolchainSpec], dict[str, str]]:
    """Build registry + origins maps without mutating process globals.

    Callers publish under :data:`_TOOLCHAIN_REGISTRY_LOCK` so concurrent
    ``refresh_toolchain_registry`` / ``build_toolchain_registry`` cannot
    leave :data:`TOOLCHAIN_ORIGINS` half-filled while workers read it.
    """
    registry = dict(BUILTIN_TOOLCHAINS)
    origins: dict[str, str] = dict.fromkeys(registry, "packaged")
    _merge_entry_point_toolchains(registry, origins)
    _merge_toolchain_overlay(registry, origins)
    _fill_image_entrypoints(registry)
    for name in registry:
        # A name becomes path components downstream: the wine prefix under
        # XDG_CACHE_HOME, the generated `toolchain-<name>-docker.cmake`, and
        # (with the family derived from it) the docker build context inside
        # the toolchains repo.  A separator or a dot segment from a plugin or
        # an overlay file would place those outside the tree.
        if not name or "/" in name or "\\" in name or "\x00" in name or name.startswith("."):
            raise RegistryError(
                f"bad toolchain {name!r} from {origins.get(name, 'packaged')}: "
                "a toolchain name must be a plain file name",
                group="toolchains",
                name=name,
                origin=origins.get(name, "packaged"),
            )
    return registry, origins


class _LazyRegistryProxy[V]:
    """Defer :func:`build_toolchain_registry` until the first registry read.

    Once materialized, :func:`_publish_registry` rebinds the module globals
    ``TOOLCHAINS`` / ``TOOLCHAIN_ORIGINS`` directly to the frozen
    ``MappingProxyType`` and populates ``_backing`` so callers that captured a
    reference before initialization also hit the published map.
    """

    __slots__ = ("_attr", "_backing")
    __hash__ = None  # mapping proxy, unhashable like MappingProxyType

    def __init__(self, attr: str) -> None:
        self._attr = attr
        self._backing: Mapping[str, V] | None = None

    def _resolve(self) -> Mapping[str, V]:
        backing = self._backing
        if backing is not None:
            return backing
        _ensure_registry_loaded()
        resolved = cast("Mapping[str, V]", globals()[self._attr])
        self._backing = resolved
        return resolved

    def __getitem__(self, key: str) -> V:
        return self._resolve()[key]

    def __iter__(self) -> Any:
        return iter(self._resolve())

    def __len__(self) -> int:
        return len(self._resolve())

    def __contains__(self, key: object) -> bool:
        return key in self._resolve()

    def __bool__(self) -> bool:
        return bool(self._resolve())

    @override
    def __eq__(self, other: object) -> bool:
        return self._resolve() == other

    @override
    def __repr__(self) -> str:
        return repr(self._resolve())

    def get(self, key: str, default: Any = None) -> Any:
        return self._resolve().get(key, default)

    def keys(self) -> Any:
        return self._resolve().keys()

    def values(self) -> Any:
        return self._resolve().values()

    def items(self) -> Any:
        return self._resolve().items()


_LAZY_TOOLCHAINS_PROXY: _LazyRegistryProxy[ToolchainSpec] = _LazyRegistryProxy("TOOLCHAINS")
_LAZY_ORIGINS_PROXY: _LazyRegistryProxy[str] = _LazyRegistryProxy("TOOLCHAIN_ORIGINS")
_REGISTRY_INITIALIZED = False


def _publish_registry(registry: dict[str, ToolchainSpec], origins: dict[str, str]) -> None:
    """Rebind :data:`TOOLCHAINS` and :data:`TOOLCHAIN_ORIGINS` to a new generation.

    Both names are rebound rather than mutated, so a reader that resolved one
    keeps a self-consistent view for the rest of its operation instead of
    straddling the update.  The published maps are
    :class:`~types.MappingProxyType` so a reference taken before a refresh is a
    frozen snapshot that later refreshes cannot write through.

    Callers must hold :data:`_TOOLCHAIN_REGISTRY_LOCK`.
    """
    global TOOLCHAINS, TOOLCHAIN_ORIGINS, _REGISTRY_INITIALIZED
    frozen_tc = MappingProxyType(registry)
    frozen_orig = MappingProxyType(origins)
    TOOLCHAINS = frozen_tc
    TOOLCHAIN_ORIGINS = frozen_orig
    _LAZY_TOOLCHAINS_PROXY._backing = frozen_tc
    _LAZY_ORIGINS_PROXY._backing = frozen_orig
    _REGISTRY_INITIALIZED = True


def _ensure_registry_loaded() -> None:
    """Materialize :data:`TOOLCHAINS` and :data:`TOOLCHAIN_ORIGINS` once on demand."""
    if _REGISTRY_INITIALIZED:
        return
    registry, origins = _assemble_toolchain_registry()
    with _TOOLCHAIN_REGISTRY_LOCK:
        if not _REGISTRY_INITIALIZED:
            _publish_registry(registry, origins)


def registry_snapshot() -> tuple[Mapping[str, ToolchainSpec], Mapping[str, str]]:
    """The registry and its origins, read as one consistent generation.

    A caller that pairs a profile with its provenance (an error message, a
    ``toolchain list`` row) must not read the two names separately: a refresh
    landing between the reads would mix generations.
    """
    _ensure_registry_loaded()
    with _TOOLCHAIN_REGISTRY_LOCK:
        return TOOLCHAINS, TOOLCHAIN_ORIGINS


def build_toolchain_registry() -> Mapping[str, ToolchainSpec]:
    """The full registry: packaged built-ins + entry points + TOML overlay.

    Merging order: built-ins first, then ``rebrew.toolchains`` entry-point
    providers, then the ``REBREW_TOOLCHAIN_OVERLAY_DIR`` TOML files.  A
    duplicate name between any two sources raises :class:`RegistryError`
    (single-source discipline: a compiler must never be ambiguous).

    Also repopulates :data:`TOOLCHAIN_ORIGINS` with each name's provenance
    (``"packaged"`` / ``"entry-point"`` / ``"data-file <path>"``), so
    ``rebrew toolchain list`` can show where a toolchain came from."""
    registry, origins = _assemble_toolchain_registry()
    with _TOOLCHAIN_REGISTRY_LOCK:
        _publish_registry(registry, origins)
    return TOOLCHAINS


#: The canonical toolchain registry.  Profiles in rebrew.config map to these by
#: name; ``rebrew toolchain list`` shows them.  Built lazily on first access via
#: :func:`build_toolchain_registry` so entry-point providers and the
#: project-level TOML overlay extend it without touching host source.
#: Read it through the module (``toolchain.TOOLCHAINS``) or
#: :func:`registry_snapshot`, never a module-level ``from ... import``, which
#: would pin one generation for the life of the importing module.
TOOLCHAINS: Mapping[str, ToolchainSpec] = cast(
    "Mapping[str, ToolchainSpec]", _LAZY_TOOLCHAINS_PROXY
)
globals()["TOOLCHAIN_ORIGINS"] = _LAZY_ORIGINS_PROXY


def refresh_toolchain_registry() -> Mapping[str, ToolchainSpec]:
    """Re-run discovery and republish the :data:`TOOLCHAINS` snapshot.

    Long-lived processes (a dashboard, an agent harness) can pick up
    toolchains installed after startup without a restart.  Refreshes
    :data:`TOOLCHAIN_ORIGINS` alongside the registry (built in the same pass).

    A reader that resolved ``rebrew.compiler.toolchain.TOOLCHAINS`` at call time sees
    the new registrations immediately.  Writers must not mutate the published
    map: concurrent workers read it unlocked and iterate it, and an in-place
    ``update()``/``del`` lets one read straddle two generations.
    """
    registry, origins = _assemble_toolchain_registry()
    with _TOOLCHAIN_REGISTRY_LOCK:
        _publish_registry(registry, origins)
        return TOOLCHAINS


def unknown_toolchain(name: str, known: Iterable[str] | None = None) -> str:
    """The message for a toolchain *name* that is not registered: the closest names, then the list."""
    import difflib

    names = sorted(TOOLCHAINS if known is None else known)
    # Compare families first: "nope-1.0" and "delphi-1.0" share only the version.
    families = {known_name.partition("-")[0] for known_name in names}
    family = difflib.get_close_matches(name.partition("-")[0], families, n=1, cutoff=0.7)
    close = difflib.get_close_matches(
        name, [n for n in names if n.partition("-")[0] in family], n=3, cutoff=0.5
    )
    nearest = f" Closest: {', '.join(close)}." if close else ""
    return f"unknown toolchain {name!r}.{nearest} Run 'rebrew toolchain list' to see all."


def get_toolchain(name: str) -> ToolchainSpec:
    """Look up a toolchain by name (profile id)."""
    try:
        return TOOLCHAINS[name]
    except KeyError:
        raise ToolchainError(
            unknown_toolchain(name),
            kind="unknown",
            name=name,
        ) from None


def profile_family(profile: str) -> str:
    """Registry family for *profile* (``""`` when unregistered).

    The family is derived from the image repository, so callers branch on a
    compiler family instead of matching profile-name substrings, so a plugin
    toolchain takes the right branch with no host-source edit.
    """
    spec = TOOLCHAINS.get(profile)
    return spec.family if spec is not None else ""


_CPP_SOURCE_SUFFIXES = frozenset({".cc", ".cpp", ".cxx"})


def resolve_tu_toolchain(
    profile: str,
    suffix: str,
    toolchain: str | None = None,
) -> str | None:
    """Resolve toolchain profile for a translation unit *suffix*.

    Returns *toolchain* when explicitly specified, otherwise prefers a sibling
    ``-g++`` profile when *suffix* is a C++ source extension and *profile*
    ends with ``-gcc``.
    """
    if toolchain:
        return toolchain
    if suffix.lower() in _CPP_SOURCE_SUFFIXES and profile.endswith("-gcc"):
        candidate = profile[:-4] + "-g++"
        if candidate in TOOLCHAINS:
            return candidate
    return None


#: Candidate MSVC toolchain layouts per profile, best first: the full master
#: (Bin+Include+Lib) then the vendored compile-only mirrors (newer codegen
#: first; docs/TOOLCHAIN.md notes SP3 codegen differs from SP6).  The mirror
#: dirs carry version suffixes (msvc-6.0-sp3-win32/6.6) while the master keeps the
#: classic names (msvc-6.0-win32/VC98), so a machine with only the mirrors
#: must not be handed a broken master path.
_MSVC_LAYOUTS: dict[str, tuple[tuple[str, str, str], ...]] = {
    "msvc-6.0": (
        (
            "toolchain/msvc/6.0-win32/source/VC98/Bin/CL.EXE",
            "toolchain/msvc/6.0-win32/source/VC98/Include",
            "toolchain/msvc/6.0-win32/source/VC98/Lib",
        ),
        (
            "toolchain/msvc/6.0-sp6-win32/source/Bin/CL.EXE",
            "toolchain/msvc/6.0-sp6-win32/source/Include",
            "",
        ),
        (
            "toolchain/msvc/6.0-sp3-win32/source/Bin/CL.EXE",
            "toolchain/msvc/6.0-sp3-win32/source/Include",
            "",
        ),
    ),
    # The tree `rebrew toolchain vendor msvc-7.0` assembles from msvc700 (cl
    # 13.00.9466).  The decomp.me `msvc7.0` mirror (Bin/cl.exe) carries the 7.1
    # compiler (13.10.3077), so it is no layout of this profile.
    "msvc-7.0": (
        (
            "toolchain/msvc/7.0-win32/source/Vc7/bin/cl.exe",
            "toolchain/msvc/7.0-win32/source/Vc7/include",
            "toolchain/msvc/7.0-win32/source/Vc7/lib",
        ),
    ),
    "msvc-7.0-rtm": (
        (
            "toolchain/msvc/7.0-rtm-win32/source/Vc7/bin/cl.exe",
            "toolchain/msvc/7.0-rtm-win32/source/Vc7/include",
            "toolchain/msvc/7.0-rtm-win32/source/Vc7/lib",
        ),
    ),
    "msvc-7.0-sp1": (
        (
            "toolchain/msvc/7.0-sp1-win32/source/Vc7/bin/cl.exe",
            "toolchain/msvc/7.0-sp1-win32/source/Vc7/include",
            "toolchain/msvc/7.0-sp1-win32/source/Vc7/lib",
        ),
    ),
    "msvc-7.1": (
        (
            "toolchain/msvc/7.1-win32/source/Vc7/bin/cl.exe",
            "toolchain/msvc/7.1-win32/source/Vc7/include",
            "toolchain/msvc/7.1-win32/source/Vc7/lib",
        ),
    ),
    "msvc-7.1-sp1": (
        (
            "toolchain/msvc/7.1-sp1-win32/source/Vc7/bin/cl.exe",
            "toolchain/msvc/7.1-sp1-win32/source/Vc7/include",
            "toolchain/msvc/7.1-sp1-win32/source/Vc7/lib",
        ),
    ),
    "msvc-8.0": (
        (
            "toolchain/msvc/8.0-win32/source/VC/bin/cl.exe",
            "toolchain/msvc/8.0-win32/source/VC/include",
            "toolchain/msvc/8.0-win32/source/VC/lib",
        ),
    ),
    "msvc-8.0-sp1": (
        (
            "toolchain/msvc/8.0-sp1-win32/source/VC/bin/cl.exe",
            "toolchain/msvc/8.0-sp1-win32/source/VC/include",
            "toolchain/msvc/8.0-sp1-win32/source/VC/lib",
        ),
    ),
    "msvc-9.0": (
        (
            "toolchain/msvc/9.0-win32/source/VC/bin/cl.exe",
            "toolchain/msvc/9.0-win32/source/VC/include",
            "toolchain/msvc/9.0-win32/source/VC/lib",
        ),
    ),
    "msvc-10.0": (
        (
            "toolchain/msvc/10.0-win32/source/VC/bin/cl.exe",
            "toolchain/msvc/10.0-win32/source/VC/include",
            "toolchain/msvc/10.0-win32/source/VC/lib",
        ),
    ),
    "msvc-10.0-sp1": (
        (
            "toolchain/msvc/10.0-sp1-win32/source/VC/bin/cl.exe",
            "toolchain/msvc/10.0-sp1-win32/source/VC/include",
            "toolchain/msvc/10.0-sp1-win32/source/VC/lib",
        ),
    ),
    "msvc-2.0": (
        (
            "toolchain/msvc/2.0-win32/source/bin/cl.exe",
            "toolchain/msvc/2.0-win32/source/include",
            "toolchain/msvc/2.0-win32/source/lib",
        ),
    ),
    "msvc-2.1": (
        (
            "toolchain/msvc/2.1-win32/source/bin/cl.exe",
            "toolchain/msvc/2.1-win32/source/include",
            "toolchain/msvc/2.1-win32/source/lib",
        ),
    ),
    "msvc-4.1": (
        (
            "toolchain/msvc/4.1-win32/source/bin/CL.EXE",
            "toolchain/msvc/4.1-win32/source/include",
            "toolchain/msvc/4.1-win32/source/lib",
        ),
    ),
    "msvc-5.0-sp1": (
        (
            "toolchain/msvc/5.0-sp1-win32/source/bin/cl.exe",
            "toolchain/msvc/5.0-sp1-win32/source/include",
            "toolchain/msvc/5.0-sp1-win32/source/lib",
        ),
    ),
    "msvc-5.0-sp2": (
        (
            "toolchain/msvc/5.0-sp2-win32/source/bin/cl.exe",
            "toolchain/msvc/5.0-sp2-win32/source/include",
            "toolchain/msvc/5.0-sp2-win32/source/lib",
        ),
    ),
    "msvc-5.0-sp3": (
        (
            "toolchain/msvc/5.0-sp3-win32/source/bin/cl.exe",
            "toolchain/msvc/5.0-sp3-win32/source/include",
            "toolchain/msvc/5.0-sp3-win32/source/lib",
        ),
    ),
    "msvc-6.0-sp1": (
        (
            "toolchain/msvc/6.0-sp1-win32/source/VC98/bin/CL.EXE",
            "toolchain/msvc/6.0-sp1-win32/source/VC98/include",
            "toolchain/msvc/6.0-sp1-win32/source/VC98/lib",
        ),
    ),
    "msvc-6.0-sp2": (
        (
            "toolchain/msvc/6.0-sp2-win32/source/VC98/bin/CL.EXE",
            "toolchain/msvc/6.0-sp2-win32/source/VC98/include",
            "toolchain/msvc/6.0-sp2-win32/source/VC98/lib",
        ),
    ),
    "msvc-6.0-sp3": (
        (
            "toolchain/msvc/6.0-sp3-win32/source/Bin/CL.EXE",
            "toolchain/msvc/6.0-sp3-win32/source/Include",
            "",
        ),
    ),
    "msvc-6.0-sp4": (
        (
            "toolchain/msvc/6.0-sp4-win32/source/VC98/bin/CL.EXE",
            "toolchain/msvc/6.0-sp4-win32/source/VC98/include",
            "toolchain/msvc/6.0-sp4-win32/source/VC98/lib",
        ),
    ),
    "msvc-6.0-sp5": (
        (
            "toolchain/msvc/6.0-sp5-win32/source/VC98/Bin/CL.EXE",
            "toolchain/msvc/6.0-sp5-win32/source/VC98/Include",
            "toolchain/msvc/6.0-sp5-win32/source/VC98/Lib",
        ),
    ),
    "msvc-6.0-sp5-pp": (
        (
            "toolchain/msvc/6.0-sp5-pp-win32/source/VC98/Bin/CL.EXE",
            "toolchain/msvc/6.0-sp5-pp-win32/source/VC98/Include",
            "toolchain/msvc/6.0-sp5-pp-win32/source/VC98/Lib",
        ),
    ),
    "msvc-6.0-sp6": (
        (
            "toolchain/msvc/6.0-sp6-win32/source/Bin/CL.EXE",
            "toolchain/msvc/6.0-sp6-win32/source/Include",
            "",
        ),
    ),
    "msvc-9.0-sp1": (
        (
            "toolchain/msvc/9.0-sp1-win32/source/VC/bin/cl.exe",
            "toolchain/msvc/9.0-sp1-win32/source/VC/include",
            "toolchain/msvc/9.0-sp1-win32/source/VC/lib",
        ),
    ),
    "msvc-11.0": (
        (
            "toolchain/msvc/11.0-win32/source/VC/bin/cl.exe",
            "toolchain/msvc/11.0-win32/source/VC/include",
            "toolchain/msvc/11.0-win32/source/VC/lib",
        ),
    ),
    "msvc-1.52": (
        (
            "toolchain/msvc/1.52-win16/source/BIN/CL.EXE",
            "toolchain/msvc/1.52-win16/source/INCLUDE",
            "toolchain/msvc/1.52-win16/source/LIB",
        ),
    ),
    "msvc-1.5": (
        (
            "toolchain/msvc/1.5-win16/source/BIN/CL.EXE",
            "toolchain/msvc/1.5-win16/source/INCLUDE",
            "toolchain/msvc/1.5-win16/source/LIB",
        ),
    ),
    "msvc-1.0": (
        (
            "toolchain/msvc/1.0-win16/source/BIN/CL.EXE",
            "toolchain/msvc/1.0-win16/source/INCLUDE",
            "toolchain/msvc/1.0-win16/source/LIB",
        ),
    ),
}


def resolve_msvc_toolchain(root: Path, profile: str) -> tuple[str, str, str] | None:
    """Resolve the best available layout for an MSVC *profile* in a project
    rooted at *root*: ``(command, includes, libs)`` as project-relative
    ``toolchain/...`` strings, or None when no layout exists.

    The command keeps the ``wine`` prefix; libs is empty for the
    compile-only mirrors.

    Project-provisioned layouts win over the rebrew install's own vendored
    tree: a project that linked only ``toolchain/msvc/6.0-sp6-win32`` from a
    master dir (``--link-tools-from``) must be handed the SP6 mirror even
    when the install happens to vendor the full 6.0 master; the command has
    to reference a layout the project itself provisioned.  The generated
    config then resolves the actual compiler through the same fallback if the
    linked dir is not yet populated.
    """
    layouts = _MSVC_LAYOUTS.get(profile, ())
    candidates = toolchain_link_candidates(profile)
    # Pass 1: project-provisioned layouts only: a compile-ready CL.EXE path
    # or a linked toolchain dir (symlink to a master, possibly empty).
    for i, (cl, inc, lib) in enumerate(layouts):
        if (root / cl).exists():
            return f"wine {cl}", inc, lib
        if i < len(candidates) and (root / "toolchain" / candidates[i]).exists():
            return f"wine {cl}", inc, lib
    # Pass 2: fall back to the rebrew install's own vendored tree.
    for cl, inc, lib in layouts:
        if find_install_tool(cl) is not None:
            return f"wine {cl}", inc, lib
    return None


def toolchain_link_candidates(profile: str) -> list[str]:
    """``toolchain/<family>/<version>-<arch>`` subpaths to try when linking
    *profile* from a master directory, best first (master then mirrors);
    derived from the same layout table as :func:`resolve_msvc_toolchain` so
    the two cannot drift."""
    return ["/".join(cl.split("/")[1:3]) for cl, _, _ in _MSVC_LAYOUTS.get(profile, ())]


def _remember_runtime(cache: dict[Any, float], key: Any) -> None:
    """Retain one positive runtime probe, evicting the oldest past the cap."""
    import time

    cache.pop(key, None)
    cache[key] = time.monotonic()
    while len(cache) > _RUNTIME_CACHE_MAX:
        cache.pop(next(iter(cache)))


def _runtime_probe_fresh(cache: dict[Any, float], key: Any) -> bool:
    """True when a positive probe for *key* is inside :data:`_RUNTIME_PROBE_TTL_S`."""
    import time

    checked = cache.get(key)
    if checked is None:
        return False
    if time.monotonic() - checked < _RUNTIME_PROBE_TTL_S:
        return True
    cache.pop(key, None)
    return False


def docker_available(runtime: str | None = None) -> bool:
    """True when the selected container frontend is installed and responds.

    The frontend is *runtime* or ``REBREW_CONTAINER_RUNTIME`` (default
    ``docker``; podman and the containerd shims name their own frontend).
    Despite the name, this does not probe docker specifically.

    Only a positive result is memoized, per validated runtime.  A miss /
    daemon blip is rechecked on the next call so a briefly-down daemon is
    not frozen as unavailable for the process lifetime (same discipline as
    :func:`image_present`).
    """
    selected_runtime = container_runtime(runtime)
    with _DOCKER_MEMO_LOCK:
        if _runtime_probe_fresh(_runtime_availability, selected_runtime):
            return True
    try:
        r = run_process_group(
            [selected_runtime, "info"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        ok = r.returncode == 0
    except OSError, subprocess.TimeoutExpired:
        ok = False
    if ok:
        with _DOCKER_MEMO_LOCK:
            _remember_runtime(_runtime_availability, selected_runtime)
    return ok


#: Positive-only presence memo ((runtime, tag) → checked-at).  Misses and
#: inspect failures are never stored: caching ``False`` after a transient
#: daemon blip / external ``docker pull`` would keep reporting absent until
#: process exit.  A positive expires after :data:`_RUNTIME_PROBE_TTL_S` so an
#: image removed outside rebrew is not served as present for the process life.
#: Mutated under :data:`_DOCKER_MEMO_LOCK` (verify/GA workers share it).
_image_presence: dict[tuple[str, str], float] = {}
_IMAGE_PRESENCE_MAX = 64

#: Cached full docker image ids (``sha256:`` plus 64 hex) for compile-cache
#: keys and pinned ``docker run`` ((runtime, image tag) → id).  Cleared by
#: :func:`invalidate_toolchain_digest` after a tag swap/rebuild so objects
#: compiled against the previous image are never served under the new one.
#: Empty and malformed inspect results are never stored: a transient docker
#: outage is not an identity.
#: Mutated under :data:`_DOCKER_MEMO_LOCK` (verify/GA workers share it).
_toolchain_digest_cache: dict[tuple[str, str], str] = {}
_TOOLCHAIN_DIGEST_CACHE_MAX = 64
#: One live inspection per image. Parallel compile boundaries share the fresh
#: admission instead of all sending `docker image inspect` at once.
_toolchain_digest_inflight: dict[tuple[str, str], threading.Event] = {}
#: Bumped by :func:`invalidate_toolchain_digest`.  An inspect that started
#: before an invalidation must not store its (pre-swap) digest afterwards.
_toolchain_digest_generation = 0
#: Bounded wait for one leader inspect (15s run timeout plus slack); a leader
#: that dies before ``event.set()`` must not park waiters forever.  Mirrors
#: ``rebrew.coverage.toml._ALL_WAIT_TIMEOUT_S`` / recompile-client waits.
_TOOLCHAIN_DIGEST_WAIT_TIMEOUT_S = 30.0
#: Overall bound on waiting for successive leaders in ``cached_image_digest``;
#: past it the waiter fails closed (``""``, like a failed inspect).
_TOOLCHAIN_DIGEST_WAIT_DEADLINE_S = 3 * _TOOLCHAIN_DIGEST_WAIT_TIMEOUT_S
_IMAGE_ID_HEX_LEN = 64
_IMAGE_ID_RE = re.compile(rf"^sha256:[0-9a-f]{{{_IMAGE_ID_HEX_LEN}}}$")
#: Optional per-batch admitted image-digest map set by :func:`batch_image_admission`.
#: When active, ``cached_image_digest(..., refresh=True)`` inspects each
#: ``(backend_or_runtime, image)`` pair once and reuses that admitted digest
#: across subsequent compiles in the same batch scope.
_BATCH_ADMITTED_DIGESTS: ContextVar[dict[tuple[str, str], str] | None] = ContextVar(
    "_BATCH_ADMITTED_DIGESTS", default=None
)


@contextlib.contextmanager
def batch_image_admission() -> Generator[dict[tuple[str, str], str]]:
    """Reuse each image's first refreshed digest across compiles in this scope.

    Inside ``with batch_image_admission():``, ``compile_to_obj`` /
    :func:`cached_image_digest` (even with ``refresh=True``) and
    :func:`unshare_image_id` inspect each ``(runtime_or_backend, image)`` once
    and reuse that admitted digest for subsequent compiles in the same scope,
    avoiding a ``docker image inspect`` subprocess on every warm compile-cache
    hit.  Nested scopes share the outer admission map.  Outside any scope,
    single-call ``refresh=True`` behavior is unchanged.
    """
    existing = _BATCH_ADMITTED_DIGESTS.get()
    if existing is not None:
        yield existing
        return
    admitted: dict[tuple[str, str], str] = {}
    token = _BATCH_ADMITTED_DIGESTS.set(admitted)
    try:
        yield admitted
    finally:
        _BATCH_ADMITTED_DIGESTS.reset(token)


@contextlib.contextmanager
def warm_session_scope(*, workers: int = 1) -> Generator[None]:
    """Delegate to :func:`rebrew.compiler.unshare.warm_session_scope` for layering-clean callers."""
    from rebrew.compiler.unshare import warm_session_scope as _unshare_warm_session_scope

    with _unshare_warm_session_scope(workers=workers):
        yield


@contextlib.contextmanager
def include_cache_scope() -> Generator[None]:
    """Delegate to :func:`rebrew.compiler.cache.include_cache_scope` for layering-clean callers."""
    from rebrew.compiler.cache import include_cache_scope as _cache_include_cache_scope

    with _cache_include_cache_scope():
        yield


def invalidate_toolchain_digest(image: str | None = None) -> None:
    """Drop cached docker content ids used in compile-cache keys.

    Call after a tag is rebuilt or retagged (``swap_toolchain_image`` /
    ``pull_toolchain``) so the next compile inspects the live image id
    instead of serving objects keyed under the pre-swap digest.
    """
    global _toolchain_digest_generation
    from rebrew.compiler.unshare import forget_image_tag

    batch_map = _BATCH_ADMITTED_DIGESTS.get()
    with _DOCKER_MEMO_LOCK:
        _toolchain_digest_generation += 1
        if image is None:
            _toolchain_digest_cache.clear()
            _image_presence.clear()
            _runtime_availability.clear()
            _runtime_on_path_cache.clear()
            if batch_map is not None:
                batch_map.clear()
        else:
            for key in list(_toolchain_digest_cache):
                if key[1] == image:
                    _toolchain_digest_cache.pop(key, None)
            for key in list(_image_presence):
                if key[1] == image:
                    _image_presence.pop(key, None)
            if batch_map is not None:
                for key in list(batch_map):
                    if key[1] == image:
                        batch_map.pop(key, None)
    forget_image_tag(image)


def unshare_image_id(image: str, *, record: bool = True) -> str:
    """Image id for an unshare compile of tag *image*, or ``""`` when it cannot be admitted.

    The container runtime answers first, so a tag rebuilt outside rebrew
    reaches the next compile, and its answer is recorded. When the runtime
    cannot answer (Docker stopped or absent), a tag whose admitted image is
    already exported to the unshare cache is answered from that record.
    Inside :func:`batch_image_admission` or a live :data:`SESSIONS_ENV`
    session, each tag is admitted once and reused without per-file
    ``docker image inspect`` subprocesses.
    """
    from rebrew.compiler.unshare import (
        SESSIONS_ENV,
        admit_image_in_session,
        record_image_tag,
        recorded_image_id,
    )

    batch_map = _BATCH_ADMITTED_DIGESTS.get()
    batch_key = ("unshare", image)
    if batch_map is not None:
        with _DOCKER_MEMO_LOCK:
            batch_hit = batch_map.get(batch_key)
        if batch_hit:
            valid = image_content_id(batch_hit)
            if valid:
                return valid

    address = os.environ.get(SESSIONS_ENV, "")
    if address:
        session_digest = admit_image_in_session(address, image)
        if session_digest:
            valid = image_content_id(session_digest)
            if valid:
                if batch_map is not None:
                    with _DOCKER_MEMO_LOCK:
                        batch_map.setdefault(batch_key, valid)
                return valid

    digest = cached_image_digest(image, refresh=True)
    if not digest:
        return recorded_image_id(image)
    if record and recorded_image_id(image) != digest:
        record_image_tag(image, digest)
    if batch_map is not None:
        with _DOCKER_MEMO_LOCK:
            batch_map.setdefault(batch_key, digest)
    return digest


def runtime_on_path() -> bool:
    """True when the configured container runtime resolves on ``PATH``.

    ``shutil.which`` walks every ``PATH`` entry.  Cache only positive answers,
    keyed by the validated runtime and PATH, so installing one mid-process is
    picked up and a runtime or PATH change cannot reuse another lookup.
    """
    name = container_runtime()
    key = (name, os.environ.get("PATH", ""))
    with _DOCKER_MEMO_LOCK:
        if _runtime_probe_fresh(_runtime_on_path_cache, key):
            return True
    ok = shutil.which(name) is not None
    if ok:
        with _DOCKER_MEMO_LOCK:
            _remember_runtime(_runtime_on_path_cache, key)
    return ok


def _drop_image_presence(tag: str) -> None:
    """Drop a positive presence memo for *tag* (locked)."""
    with _DOCKER_MEMO_LOCK:
        for key in list(_image_presence):
            if key[1] == tag:
                _image_presence.pop(key, None)


def image_content_id(raw: str) -> str:
    """Full docker image id, or ``""`` when *raw* is not one.

    A content id is ``sha256:`` plus 64 lowercase hex, the form
    ``docker image inspect --format {{.Id}}`` prints.  Short, uppercase,
    unprefixed, and multi-line values are rejected.  Surrounding whitespace
    is ignored.
    """
    candidate = raw.strip()
    if _IMAGE_ID_RE.fullmatch(candidate):
        return candidate
    return ""


def cached_image_digest(image: str, *, runtime: str | None = None, refresh: bool = False) -> str:
    """Full local image id for *image*, or ``""`` when it cannot be admitted.

    The id is ``sha256:`` plus 64 lowercase hex (:func:`image_content_id`).
    Empty means docker is unavailable, inspect failed, or the reported id
    is not a full content digest.  The image tag is not a substitute.
    Failures and malformed ids are not memoized: the next call retries.

    Independent compile boundaries pass ``refresh=True`` so an external
    retag cannot leave them running the previous image for the process
    lifetime.  A batch admits once and reuses that id for every compile.
    """
    selected_runtime = container_runtime() if runtime is None else container_runtime(runtime)
    backend = container_backend(runtime)
    nerdctl = Path(selected_runtime).stem == "nerdctl"
    # nerdctl's Docker-compatible Id is the config digest. Runs resolve the
    # manifest or index digest, which nerdctl exposes in RepoDigests.
    inspect_format = "{{index .RepoDigests 0}}" if nerdctl else "{{.Id}}"
    key = (backend if backend in CONTAINERD_SHIMS else selected_runtime, image)
    batch_map = _BATCH_ADMITTED_DIGESTS.get()
    if batch_map is not None:
        with _DOCKER_MEMO_LOCK:
            batch_hit = batch_map.get(key)
        if batch_hit:
            valid = image_content_id(batch_hit)
            if valid:
                return valid
    generation = 0
    wait_deadline = time.monotonic() + _TOOLCHAIN_DIGEST_WAIT_DEADLINE_S
    while True:
        with _DOCKER_MEMO_LOCK:
            if not refresh:
                cached = _toolchain_digest_cache.get(key)
                if cached is not None:
                    valid = image_content_id(cached)
                    if valid:
                        if batch_map is not None:
                            batch_map.setdefault(key, valid)
                        return valid
                    _toolchain_digest_cache.pop(key, None)
            event = _toolchain_digest_inflight.get(key)
            if event is None:
                event = threading.Event()
                _toolchain_digest_inflight[key] = event
                generation = _toolchain_digest_generation
                break
        remaining_wait_s = wait_deadline - time.monotonic()
        if remaining_wait_s <= 0:
            return ""
        event.wait(timeout=min(_TOOLCHAIN_DIGEST_WAIT_TIMEOUT_S, remaining_wait_s))
        with _DOCKER_MEMO_LOCK:
            cached = image_content_id(_toolchain_digest_cache.get(key, ""))
            if cached and batch_map is not None:
                batch_map.setdefault(key, cached)
        if cached:
            return cached
        # The leader failed, was invalidated, or its wait timed out. One
        # waiter retries as the next leader; the others share that too.
    try:
        digest = ""
        try:
            r = run_process_group(
                [
                    selected_runtime,
                    "image",
                    "inspect",
                    "--format",
                    inspect_format,
                    image,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            if r.returncode == 0:
                digest = image_content_id(r.stdout.rpartition("@")[2] if nerdctl else r.stdout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            # "" is the caller's fail-closed signal (no admitted id, no pin);
            # without this line a hung/unavailable daemon reads as a malformed
            # id and the compile proceeds unattributed.
            logging.getLogger(__name__).warning(
                "docker image inspect %s failed (%s); no image id admitted", image, exc
            )
            digest = ""
        if digest:
            with _DOCKER_MEMO_LOCK:
                if generation != _toolchain_digest_generation:
                    # Invalidated mid-inspect: this id predates the swap. Do not
                    # store it and do not return it. A worker that re-inspected
                    # after the swap may already have refilled the cache; prefer
                    # that when it is a full id, and otherwise return empty.
                    refilled = image_content_id(_toolchain_digest_cache.get(key, ""))
                    if not refilled:
                        _toolchain_digest_cache.pop(key, None)
                    return refilled
                # A refreshed inspect is authoritative: an entry filled while it
                # ran may describe the tag before an external retag. Ordinary
                # cached callers still share the first successful inspection.
                if refresh or key not in _toolchain_digest_cache:
                    if (
                        key not in _toolchain_digest_cache
                        and len(_toolchain_digest_cache) >= _TOOLCHAIN_DIGEST_CACHE_MAX
                    ):
                        oldest = next(iter(_toolchain_digest_cache))
                        _toolchain_digest_cache.pop(oldest, None)
                    _toolchain_digest_cache[key] = digest
                else:
                    stored = image_content_id(_toolchain_digest_cache[key])
                    if stored:
                        digest = stored
                    else:
                        _toolchain_digest_cache[key] = digest
                if batch_map is not None:
                    batch_map.setdefault(key, digest)
        return digest
    finally:
        with _DOCKER_MEMO_LOCK:
            if _toolchain_digest_inflight.get(key) is event:
                del _toolchain_digest_inflight[key]
        event.set()


#: ``docker kill`` reports an already-gone container this way.  Losing that
#: race is the expected outcome, not a failure worth a warning.
_ALREADY_GONE_RE = re.compile(r"no such (?:container|object)", re.IGNORECASE)


def kill_container(name: str, timeout: int = 30, *, runtime: str | None = None) -> None:
    """Best-effort cleanup of a timed-out run container.

    The container was started with ``--rm``, so killing it also removes it.
    Failures are logged but not raised: this is cleanup on an error path;
    losing the kill race must not mask the original timeout with a secondary
    failure, but a silent skip leaves an orphan under dockerd.

    A non-zero exit is reported too.  ``check=False`` with the return code
    discarded made a daemon error indistinguishable from a successful kill,
    and the caller (which only announces the timeout) is the last thing the
    operator sees, so an orphan would run to completion unnoticed.

    ``ValueError`` is caught with the transport errors because
    :func:`container_runtime` rejects a malformed ``REBREW_CONTAINER_RUNTIME``
    by raising one, and this function promises never to raise over the
    timeout it is cleaning up after.
    """
    log = logging.getLogger(__name__)
    try:
        runtime = container_runtime() if runtime is None else container_runtime(runtime)
        # nerdctl runs its auto-remove handler in the client we just killed.
        action = ["rm", "-f"] if Path(runtime).stem == "nerdctl" else ["kill"]
        r = run_process_group(
            [runtime, *action, name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        log.warning("failed to kill container %s after timeout: %s", name, exc)
        return
    if r.returncode == 0:
        return
    detail = (r.stderr or r.stdout or "").strip() or f"exit code {r.returncode}"
    if _ALREADY_GONE_RE.search(detail):
        log.debug("container %s was already gone: %s", name, detail)
        return
    log.warning(
        "%s %s failed for container %s (%s); the container may still be running",
        runtime,
        " ".join(action),
        name,
        detail,
    )


def image_environment(image_id: str) -> dict[str, str] | None:
    """Inspect an admitted immutable image's environment, or fail closed.

    CL and _CL_ can inject implicit flags and input files. A driver cache must
    reject those instead of assuming its visible argv is the complete command.
    """
    if not image_content_id(image_id):
        return None
    try:
        result = run_process_group(
            [container_runtime(), "image", "inspect", "--format", "{{json .Config.Env}}", image_id],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        if result.returncode != 0:
            return None
        values = json.loads(result.stdout)
        if not isinstance(values, list) or any(
            not isinstance(v, str) or "=" not in v for v in values
        ):
            return None
        return dict(v.split("=", 1) for v in values)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        # Fail closed (None rejects the driver cache), but name the inspect:
        # a daemon timeout must not read as "image has no environment".
        logging.getLogger(__name__).warning(
            "docker image inspect (environment) %s failed (%s); failing closed", image_id, exc
        )
        return None


def image_present(tag: str, use_cache: bool = True, *, runtime: str | None = None) -> bool:
    """True when a docker image for *tag* is present locally (cached).

    Only positive hits are memoized.  A miss / inspect failure is rechecked
    on the next call so an external ``docker pull`` (or a daemon that was
    briefly down) is not frozen as absent for the process lifetime.
    """
    selected_runtime = container_runtime() if runtime is None else container_runtime(runtime)
    key = (selected_runtime, tag)
    if use_cache:
        with _DOCKER_MEMO_LOCK:
            if _runtime_probe_fresh(_image_presence, key):
                return True
    if not docker_available(selected_runtime):
        return False
    r = _inspect_image(selected_runtime, tag)
    present = r.returncode == 0
    with _DOCKER_MEMO_LOCK:
        if present:
            import time

            if len(_image_presence) >= _IMAGE_PRESENCE_MAX and key not in _image_presence:
                oldest = next(iter(_image_presence))
                _image_presence.pop(oldest, None)
            _image_presence[key] = time.monotonic()
        else:
            # Drop a stale positive if the image vanished under us.
            _image_presence.pop(key, None)
    return present


def _inspect_image(runtime: str, tag: str, *extra: str) -> subprocess.CompletedProcess[str]:
    """Run ``<runtime> image inspect [*extra] <tag>`` and wrap failures in ToolchainError."""
    try:
        return run_process_group(
            [runtime, "image", "inspect", *extra, tag],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        # A hung daemon must surface as ToolchainError (callers catch that),
        # not a raw TimeoutExpired escaping into the compile/GA path, and
        # not a silent False, which would misreport a present image as
        # "not built".  Same recovery fields as a failed ``docker run``.
        raise ToolchainError(
            f"docker image inspect {tag} failed: {exc}",
            kind="docker",
            retryable=True,
        ) from exc


def _image_id(tag: str) -> str | None:
    """Full docker image id for *tag* (``sha256:...``), or ``None`` when the
    tag does not resolve or docker is unavailable.  Uncached: the swap
    primitive calls it around image changes where freshness matters."""
    if not docker_available():
        return None
    r = _inspect_image(container_runtime(), tag, "--format", "{{.Id}}")
    if r.returncode != 0 or not r.stdout.strip():
        return None
    return r.stdout.strip()


def _retag_image(src: str, dst: str) -> None:
    """Point the *dst* tag at *src* (an image id or tag)."""
    try:
        r = run_process_group(
            [container_runtime(), "tag", src, dst],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        # A raw timeout or OSError here would escape the rollback path as an
        # unrelated type, so the swap cannot report what the restore did.
        raise ToolchainError(
            f"docker tag {src} -> {dst} failed: {exc}",
            kind="docker",
            retryable=True,
        ) from exc
    if r.returncode != 0:
        raise ToolchainError(
            f"docker tag {src} -> {dst} failed: {tail_text(r.stderr, 300)}",
            kind="docker",
        )


def _restore_image(tag: str, backup: str) -> str:
    """Return the rollback diagnostic to attach to the original failure."""
    try:
        if _image_id(tag) == backup:
            return ""
    except ToolchainError:
        # The tag could not be read, but the known backup can still be restored.
        pass

    rollback_error: ToolchainError | None = None
    try:
        _retag_image(backup, tag)
    except ToolchainError as exc:
        rollback_error = exc

    detail = f" ({rollback_error})" if rollback_error is not None else ""
    try:
        restored = _image_id(tag) == backup
    except ToolchainError as exc:
        return f"; rollback status indeterminate{detail}; could not verify tag ({exc})"
    if restored:
        return f"; previous image restored{detail}"
    return f"; previous image not restored{detail}; retag {backup} manually"


#: Per-tag thread locks pairing with the swap ``flock``. Two concurrent
#: swaps of one tag (threads or processes) would otherwise interleave
#: backup→swap→rollback: a failing swap restoring its stale backup over a
#: peer's successful replacement. Keyed by tag so unrelated images still
#: swap in parallel. On Windows ``msvcrt.locking`` raises after a short
#: retry instead of waiting for a peer thread, so the thread lock carries
#: same-process waiters (see :func:`rebrew.utils.file_lock`).
class _SwapLock:
    __slots__ = ("count", "lock")

    def __init__(self, lock: threading.Lock, count: int = 0) -> None:
        self.lock = lock
        self.count = count

    def acquire_ref(self) -> int:
        self.count += 1
        return self.count


_SWAP_LOCKS: dict[str, _SwapLock] = {}
_SWAP_LOCKS_GUARD = threading.Lock()


@contextlib.contextmanager
def _swap_lock(tag: str) -> Generator[None]:
    """Hold the in-process lock serializing swaps of one tag.

    Refcounted like the coverage write lock: the entry is discarded when
    the last holder releases, so a long-lived process swapping many tags
    does not pin one lock per tag forever.
    """
    with _SWAP_LOCKS_GUARD:
        entry = _SWAP_LOCKS.get(tag)
        if entry is None:
            entry = _SwapLock(threading.Lock())
            _SWAP_LOCKS[tag] = entry
        entry.count += 1
        lock = entry.lock
    try:
        with lock:
            yield
    finally:
        with _SWAP_LOCKS_GUARD:
            entry.count -= 1
            if entry.count == 0:
                del _SWAP_LOCKS[tag]


def _swap_lock_path(tag: str) -> Path:
    """Cross-process ``flock`` path for *tag* swaps (digest avoids ``/``/``:``)."""
    import hashlib

    return (
        Path(tempfile.gettempdir())
        / f"rebrew-image-swap-{hashlib.sha256(tag.encode()).hexdigest()}.lock"
    )


def swap_toolchain_image(tag: str, op: Callable[[], None]) -> str:
    """Transactionally replace the docker image under *tag* (backup→swap→rollback).

    Records the current image id under *tag* (the backup), runs *op* (which
    must build or pull the replacement; docker's tag-on-success is the swap),
    then verifies *tag* still resolves.  If *op* raises, or the tag ends up
    unresolvable, the previous image is re-tagged under *tag* (rollback), so a
    failed build/pull never leaves the toolchain half-registered (a pin or
    cache entry pointing at a dangling tag).

    Returns the image id *tag* resolves to after a successful swap.

    Always drops the in-process presence and compile-cache digest memos for
    *tag* so a subsequent ``image_present`` / compile-cache key reflects the
    post-swap image (a build after a cached miss must not keep reporting
    absent, and objects must not stay keyed under the pre-swap content id).

    Serialized per tag across threads and processes: concurrent swaps would
    interleave backup→swap→rollback, letting a failing peer restore its
    stale backup over a successful replacement.
    """
    with _swap_lock(tag), file_lock(_swap_lock_path(tag)):
        return _swap_toolchain_image_locked(tag, op)


def _swap_toolchain_image_locked(tag: str, op: Callable[[], None]) -> str:
    """Body of :func:`swap_toolchain_image`, run under the per-tag swap locks."""
    # Presence + digest before the swap: callers may have memoized a miss
    # (or an old content id) that must not outlive the tag mutation.
    _drop_image_presence(tag)
    invalidate_toolchain_digest(tag)
    backup = _image_id(tag)
    try:
        op()
        current = _image_id(tag)
        if current is None:
            raise ToolchainError(
                f"image tag {tag!r} does not resolve after the swap", kind="docker"
            )
    except Exception as exc:
        rollback_note = _restore_image(tag, backup) if backup is not None else ""
        if not rollback_note:
            raise
        if isinstance(exc, ToolchainError):
            kind = cast("ToolchainErrorKind", exc.kind or "unknown")
            raise ToolchainError(
                f"{exc}{rollback_note}",
                kind=kind,
                name=exc.name or "",
                retryable=exc.retryable,
            ) from exc
        raise ToolchainError(f"{exc}{rollback_note}", kind="invocation") from exc
    finally:
        # Other callers may have seen the tag while the swap was in flight.
        _drop_image_presence(tag)
        invalidate_toolchain_digest(tag)
    return current


def _match_binary(directory: Path, binary: str) -> Path | None:
    """Case-insensitive match of *binary* in *directory*, tolerating a ``.exe``
    suffix (vendored Windows trees store ``CL.EXE`` / ``cl.exe`` while specs
    name the binary ``cl``)."""
    # fold_ident skips NFC on ASCII names (the common ``cl`` / ``CL.EXE`` path).
    norm_bin = fold_ident(binary)
    want = {norm_bin, norm_bin + ".exe"}
    try:
        # Sorted: two entries can fold to one name (cl.exe / CL.EXE) on a
        # case-sensitive tree; readdir order must not pick the compiler.
        for entry in sorted(directory.iterdir()):
            if entry.is_file() and fold_ident(entry.name) in want:
                return entry
    except OSError as exc:
        # An unreadable tree is not "no compiler here": the caller falls
        # through to a PATH lookup and reports a missing toolchain.
        logging.getLogger(__name__).warning(
            "cannot scan vendored toolchain dir %s: %s", directory, exc
        )
    return None


def vendored_binary(spec: ToolchainSpec, *, project_root: str | Path | None = None) -> Path | None:
    """Locate the spec's compiler inside its vendored host tree.

    Case-insensitive on both the ``host_bin`` subdir (``Bin`` vs ``BIN``:
    MSVC400's tree is all-caps, MSVC 4.2/5.0's is lowercase) and the binary
    name (``cl`` matches ``CL.EXE``). Returns ``None`` when the spec has
    no ``host_path`` or nothing matches. The native runner requires a match.
    Relative ``host_path`` values resolve against *project_root* when given.
    """
    if spec.host_path is None:
        return None
    host = Path(spec.host_path)
    if not host.is_absolute() and project_root is not None:
        host = (Path(project_root) / host).resolve()
    # Canonical layout: the actual toolchain lives one level deep under
    # ``source/`` (<family>/<ver>-<arch>/source/..., vendored into the
    # recompile-toolchains checkout) so every vendored tree has the same shape.
    if (host / "source").is_dir():
        host /= "source"
    hit = _match_binary(host, spec.binary)
    if hit is not None:
        return hit
    # The compiler usually lives in a subdir (Bin for MSVC, binl for
    # Watcom); DOS-era vendored trees are uppercase (BIN, not Bin);
    # match the host_bin subdir case-insensitively before giving up
    # (MSVC 1.52's toolchain/msvc/1.52-win16/BIN/CL.EXE would otherwise never
    # resolve).
    if spec.host_bin:
        norm_host_bin = fold_ident(spec.host_bin)
        try:
            # Direct child first, then product trees nested one level
            # deeper (VC98/Bin for MSVC 6 master and SP5, Vc7/bin for 7.0/7.1,
            # VC/bin for 8.0+): look for <top>/<wrapper>/<host_bin>/<binary>.
            parents = [host] + [w for w in sorted(host.iterdir()) if w.is_dir()]
            for parent in parents:
                for entry in sorted(parent.iterdir()):
                    if entry.is_dir() and fold_ident(entry.name) == norm_host_bin:
                        hit = _match_binary(entry, spec.binary)
                        if hit is not None:
                            return hit
        except OSError as exc:
            # Same as _match_binary: an unreadable tree would otherwise read
            # as "this profile is host-path only".
            logging.getLogger(__name__).warning(
                "cannot scan vendored toolchain dir %s: %s", host, exc
            )
    return None


#: Host variables an image-less compiler receives.  Anything else (CPATH,
#: CL, _CL_, INCLUDE, GCC_EXEC_PREFIX, ...) can change the object without
#: reaching the compile-cache key.
_NATIVE_COMPILER_ENV = frozenset({"PATH", "HOME", "TMPDIR", "TEMP", "TMP"})

#: Windows-only host variables an image-less compiler needs to run at all:
#: ``SystemRoot`` loads side-by-side assemblies, ``USERPROFILE``/``LOCALAPPDATA``
#: anchor ``Path.home()``/cache lookups (a Windows host has no ``HOME``), and
#: ``ComSpec``/``PATHEXT`` resolve .bat/.cmd tool shims.  Windows environment
#: lookup is case-insensitive, so each name is matched case-folded below
#: rather than by one canonical spelling (``SYSTEMROOT`` vs ``SystemRoot``).
_WINDOWS_COMPILER_ENV = frozenset(
    name.casefold()
    for name in ("SystemRoot", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ComSpec", "PATHEXT")
)


def native_compiler_env(
    source: Mapping[str, str],
    keep: Iterable[str] = (),
    *,
    workdir: str | Path | None = None,
) -> dict[str, str]:
    """*source* cut to ``_NATIVE_COMPILER_ENV`` and *keep*, plus the build clock.

    TZ and ``LC_ALL`` are pinned unconditionally beside the allow-list:
    ``__DATE__``/``__TIME__`` expand in the ambient zone and compiler
    diagnostic and message-catalog language reaches object bytes
    (ordering, embedded strings) without reaching the cache key, which
    hashes only ``SOURCE_DATE_EPOCH``, so no epoch must not mean either
    one leaks in.  With an epoch the epoch rides along too.  Raises
    :class:`ConfigError` for an invalid epoch.

    *workdir*, when given, is mapped to ``.`` via
    ``BUILD_PATH_PREFIX_MAP`` for a compiler that reads it.  Upstream gcc
    and clang do not, so with them an absolute include path or ``-g``
    still embeds the random temp/workdir path (the native compile's cwd)
    in the object, varying by checkout.  The map is
    host-side only and never reaches the compile-cache key (the staged
    source name is already relative), so it changes no key.
    ``ZERO_AR_DATE=1`` is pinned alongside: ``ar`` otherwise stamps
    members with the current time, so two runs at different seconds
    archive-test differently under the same cache key.
    ``CCACHE_DISABLE=1`` / ``SCCACHE_DISABLE=1`` are forced on too: the
    allow-list drops ambient cache knobs, and without the force a
    ``cc``/``gcc`` wrapper on ``PATH`` would still serve hits under one
    compile-cache key (same hole ``tools/c_compile_cost.py`` closes).
    """
    names = _NATIVE_COMPILER_ENV.union(keep)
    env = {name: value for name, value in source.items() if name in names}
    if os.name == "nt":
        # Case-folded match: Windows stores the same variable under any
        # spelling, and a snapshot keyed ``SystemRoot`` must not miss a
        # ``SYSTEMROOT`` allow-list entry (and vice versa).
        env.update(
            {
                name: value
                for name, value in source.items()
                if name not in env and name.casefold() in _WINDOWS_COMPILER_ENV
            }
        )
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC0"
    env["ZERO_AR_DATE"] = "1"
    env["CCACHE_DISABLE"] = "1"
    env["SCCACHE_DISABLE"] = "1"
    if workdir is not None:
        env["BUILD_PATH_PREFIX_MAP"] = f"{Path(workdir)}=."
    epoch = source_date_epoch()
    if epoch is not None:
        env |= {"SOURCE_DATE_EPOCH": epoch}
    return env


def image_msvc_env(spec: ToolchainSpec) -> dict[str, str]:
    """INCLUDE/LIB for an image-backed MSVC run, derived from ``tool_root``.

    The images' ``cl`` wrapper is not the only place the include/lib trees
    come from: several MSVC 6.0 service-pack images ship a wrapper that
    exports neither, so a compile fails with C1083 unless the runner supplies
    them.  Both paths are the toolchain's own tree, seen through wine's ``Z:``
    drive (the container's root filesystem), matching the CMake bridge.

    Returns an empty mapping for specs that are not image-backed wine MSVC
    toolchains, so native and non-MSVC runtimes are untouched.
    """
    if not (spec.image and spec.runtime == "wine" and spec.family == "msvc" and spec.tool_root):
        return {}
    # ``tool_root`` is the container's POSIX install tree, not a host path:
    # ``Path`` on a Windows host would glue it onto the host drive/root and
    # backslash the separators, so parse it as POSIX (as ``linked`` does).
    root = PurePosixPath(spec.tool_root).parent
    return {
        "INCLUDE": "Z:" + (root / "Include").as_posix().replace("/", "\\"),
        "LIB": "Z:" + (root / "Lib").as_posix().replace("/", "\\"),
    }


def _resolve_binary(spec: ToolchainSpec, *, project_root: str | Path | None = None) -> str:
    """The host-side compiler path for a native-runtime spec (no image):
    vendored dir only.  Raises ToolchainError when nothing resolvable
    exists.  Only an image-less spec (a plugin/overlay toolchain)
    reaches this; every shipped profile is image-backed.

    Security: PATH lookup is not used.  ``shutil.which`` on a bare
    ``spec.binary`` would execute a same-named executable from any
    directory on ``PATH`` (including the project cwd) even when a
    vendored compiler is configured.  A hostile project could plant
    ``cl`` there and gain host code execution when a native toolchain
    is invoked.  Vendor lookup is confined to ``host_path`` under the
    recompile-toolchains checkout; a spec with no vendored hit fails
    closed.  A binary name containing a path separator or NUL is
    rejected outright.
    """
    if not spec.binary or "/" in spec.binary or "\\" in spec.binary or "\x00" in spec.binary:
        raise ToolchainError(
            f"toolchain {spec.name!r}: bad binary name {spec.binary!r}",
            kind="validation",
            name=spec.name,
        )
    hit = vendored_binary(spec, project_root=project_root)
    if hit is not None:
        return str(hit)
    # No vendored hit: fail closed.  Do not fall back to PATH.
    raise ToolchainError(
        f"toolchain {spec.name!r}: no native binary ({spec.binary}) found; "
        "run 'rebrew toolchain vendor <name>' into the recompile-toolchains "
        "checkout",
        kind="missing",
        name=spec.name,
    )


def bind_mount(host: str | Path, container: str | Path, *, readonly: bool = False) -> str:
    """A ``-v`` argument binding *host* at *container* inside a container.

    The single place a host path becomes a mount argument, so every call site
    resolves it the same way.  ``-v`` splits on the first ``:``, so a host
    path that is relative is taken against the *daemon's* cwd rather than
    rebrew's: under podman (daemonless, supported via
    ``REBREW_CONTAINER_RUNTIME``) that is a different directory, and the
    compiler sees an empty tree.  Resolving also collapses the symlinked
    prefixes a temp dir or a project checkout behind, so the path docker
    reports back matches the one rebrew wrote.

    *container* is always POSIX and absolute, so it never needs converting,
    except a same-path bind (``bind_mount(root, root)``) where the container
    side is the host path itself: on Windows both sides carry a drive colon
    (``C:\\src:C:\\src``), which docker/podman parse by drive letter only
    when the host side uses forward slashes.
    """
    resolved = Path(host).resolve()
    host_text = str(resolved)
    # Drive-letter paths only (``C:/...``): UNC spellings have no colon to
    # split on and docker accepts them verbatim, so leave those alone.
    if len(PureWindowsPath(host_text).drive) == 2 and PureWindowsPath(host_text).is_absolute():
        host_text = PureWindowsPath(host_text).as_posix()
    container_text = str(container)
    if (
        len(PureWindowsPath(container_text).drive) == 2
        and len(PureWindowsPath(host_text).drive) == 2
    ):
        # Same-path bind: keep both sides in the one drive-letter form.
        container_text = PureWindowsPath(container_text).as_posix()
    return f"{host_text}:{container_text}{':ro' if readonly else ''}"


def docker_hardening_args(
    *,
    kvm: bool = False,
    kvm_available: bool | None = None,
    backend: str | None = None,
) -> list[str]:
    """Shared ``docker run`` isolation flags for every compile-only container.

    One place so a new ``docker run`` call cannot ship without the cap drop,
    the ``--pull=never`` ban, and resource bounds.  ``--read-only`` is
    deliberately absent: toolchain images write a wineprefix under
    ``/opt/wineprefix`` and ``$HOME`` on every compile, and a read-only rootfs
    would need a per-image tmpfs exception for each. The container root and work
    directory are writable. Additional include mounts are read-only. The
    capability drop and ``no-new-privileges`` limit privilege escalation.  No
    ``--user``: the images run as their own unprivileged user, which owns the
    baked wineprefix, and Wine refuses a prefix another uid owns.

    *kvm* passes ``/dev/kvm`` through, but only when the host actually has
    it: without the device node ``docker run --device /dev/kvm`` fails
    outright, so a dosemu2 profile on a host without KVM would error
    instead of compiling.  A readable character device at ``/dev/kvm`` is
    the capability probe; *kvm_available* overrides it for tests.
    """
    args: list[str] = [
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=2g",
        "--cpus=2",
    ]
    if kvm:
        if kvm_available is None:
            # Capability probe the docstring states: a readable character
            # device. A regular file at that path (or, on Windows, a stray
            # ``\dev\kvm`` entry) must not pass ``--device`` to docker, which
            # would then fail the dosemu2 compile outright.
            kvm_path = Path("/dev/kvm")
            try:
                kvm_stat = kvm_path.stat()
            except OSError:
                available = False
            else:
                available = stat.S_ISCHR(kvm_stat.st_mode) and os.access(kvm_path, os.R_OK)
        else:
            available = kvm_available
        if available:
            args += ["--device", "/dev/kvm"]
    shim = CONTAINERD_SHIMS.get(container_backend(backend))
    # Compile-only runs never pull: Docker/nerdctl default to pull-on-missing,
    # which would fetch an unadmitted tag instead of failing locally. Build
    # and pull stay explicit (`rebrew toolchain build` / `pull`).
    args.append("--pull=never")
    if shim:
        runtime, snapshotter = shim
        args.append(f"--runtime={runtime}")
        # VM shims can proxy sockets independently of the OCI network namespace.
        profile = Path(__file__).with_name("offline-vm-seccomp.json")
        args.append(f"--security-opt=seccomp={profile}")
        if snapshotter:
            args.append(f"--snapshotter={snapshotter}")
    elif runtime := container_oci_runtime():
        args.append(f"--runtime={runtime}")
    return args


#: Exit statuses that say the compiler never ran or did not finish, with whether a retry
#: can help.  ``docker run`` and ``podman run`` answer 125 when the runtime cannot create
#: or start the container, 126 when the image's command cannot be invoked and 127 when it
#: is not found; a shell wrapper inside the image answers 126 and 127 for its compiler the
#: same way.  137 (and -9 from a process run directly) is a SIGKILL: the OOM killer or an
#: operator.  None of them is the source's fault; a compiler that ran and rejected the
#: source answers its own status with diagnostics.
_COMPILER_NOT_RUN_STATUSES: dict[int, bool] = {
    125: True,
    126: False,
    127: False,
    137: True,
    -9: True,
}

#: A stderr line of the toolchain image's wrapper saying it did not run the compiler, or
#: could not put the object it compiled in place (recompile-toolchains
#: ``base/wrapper-common.sh``, its ``rebrew_die`` lines: staging, invocation, KVM, and
#: copying the object back to ``/work`` when the disk is full).  None is the compiler's
#: verdict on the source.  The wrapper's other ``rebrew:`` lines can carry one ("compiler
#: pipeline produced no ELF object", a DOS compiler's log), so they are not here.
WRAPPER_NOT_RUN = re.compile(
    r"rebrew: (?:"
    r"compiler produced \S+ but (?:copying it to|putting it in place at) /work/"
    r"|mktemp failed"
    r"|cannot stage (?:toolchain tree|source) "
    r"|cannot create a temporary directory"
    r"|unknown REBREW_RUNNER "
    r"|SOURCE_DATE_EPOCH clock requires the wine runner"
    r"|usage: <source>"
    r"|no readable source file in: "
    r"|argument with control characters rejected: "
    r"|this image runs 16-bit DOS compilers under dosemu2, which needs KVM"
    r")"
)

#: The longest runtime stderr line a not-run error quotes.
_NOT_RUN_LINE_CHARS = 300


def _refuse_compiler_not_run(
    who: str, returncode: int, stderr: str, name: str, *, start_failure: bool = False
) -> None:
    """Raise a ``ToolchainError`` for a *returncode* in :data:`_COMPILER_NOT_RUN_STATUSES`.

    The message quotes *who* (the runtime, or the compiler run directly) and the first
    non-empty line of *stderr*.
    """
    retryable = True if start_failure else _COMPILER_NOT_RUN_STATUSES.get(returncode)
    if retryable is None:
        return
    line = next((text.strip() for text in stderr.splitlines() if text.strip()), "no output")
    raise ToolchainError(
        f"{who} did not run the compiler (exit {returncode}): {line[:_NOT_RUN_LINE_CHARS]}",
        kind="invocation",
        name=name,
        retryable=retryable,
    )


def _container_compile(
    cmd: list[str],
    container_name: str,
    timeout: int,
    spec: ToolchainSpec,
    cidfile: Path | None = None,
) -> RunResult:
    runtime = cmd[0]
    container_id = ""
    image_id = ""
    log = logging.getLogger(__name__)
    timeout = finite_compile_timeout(timeout)
    try:
        r = run_process_group(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        if cidfile is not None:
            container_id = _compile_container_id(cidfile)
        nerdctl = Path(runtime).stem == "nerdctl"
        # nerdctl also exits 1 for frontend and shim failures. Verify a task exit.
        start_failure = (
            nerdctl and r.returncode == 1 and not _nerdctl_task_exited(runtime, container_id, 1)
        )
        _refuse_compiler_not_run(
            runtime, r.returncode, r.stderr, spec.name, start_failure=start_failure
        )
        if container_id and not nerdctl:
            try:
                inspected = run_process_group(
                    [runtime, "container", "inspect", "--format", "{{.Image}}", container_id],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                if inspected.returncode == 0:
                    image_id = image_content_id(inspected.stdout or "")
            except (OSError, subprocess.SubprocessError) as exc:
                log.debug("could not read image for compile container %s: %s", container_id, exc)
        return RunResult(r.returncode, r.stdout, r.stderr, backend=runtime, image_id=image_id)
    except subprocess.TimeoutExpired as exc:
        if cidfile is None:
            kill_container(container_name, runtime=runtime)
        raise ToolchainError(
            f"docker invocation failed: {exc}",
            kind="invocation",
            name=spec.name,
            retryable=True,
        ) from exc
    except KeyboardInterrupt, SystemExit:
        # SystemExit is the SIGTERM/SIGHUP path (exit_for_signal): killing
        # only the docker CLI leaves the named container running under
        # dockerd, the same orphan the Ctrl+C branch exists to prevent.
        if cidfile is None:
            kill_container(container_name, runtime=runtime)
        raise
    except OSError as exc:
        raise ToolchainError(
            f"docker invocation failed: {exc}",
            kind="invocation",
            name=spec.name,
            retryable=True,
        ) from exc
    finally:
        if cidfile is not None:
            # A run can fail before it owns a container. Only remove the ID the
            # runtime recorded for this invocation, even on timeout.
            container_id = container_id or _compile_container_id(cidfile)
            if container_id:
                try:
                    removed = run_process_group(
                        [runtime, "rm", "-f", container_id],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=10,
                    )
                    if removed.returncode and not _ALREADY_GONE_RE.search(removed.stderr or ""):
                        log.warning(
                            "could not remove compile container %s: %s",
                            container_id,
                            (removed.stderr or "").strip(),
                        )
                except (OSError, subprocess.SubprocessError) as exc:
                    log.warning("could not remove compile container %s: %s", container_id, exc)


def _compile_container_id(cidfile: Path) -> str:
    try:
        value = cidfile.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    return value if SHA256_HEX_RE.fullmatch(value) else ""


def _nerdctl_task_exited(runtime: str, container_id: str, exit_code: int) -> bool:
    if not container_id:
        return False
    try:
        result = run_process_group(
            [
                runtime,
                "container",
                "inspect",
                "--mode=dockercompat",
                "--format",
                "{{.State.Status}} {{.State.ExitCode}}",
                container_id,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logging.getLogger(__name__).debug(
            "nerdctl inspect for task-exit check failed (%s); treating as not exited", exc
        )
        return False
    return result.returncode == 0 and result.stdout.strip() == f"exited {exit_code}"


def run_compiler_container(
    cmd: list[str],
    container_name: str,
    timeout: int,
    spec: ToolchainSpec,
    *,
    capture_image: bool = False,
) -> RunResult:
    """Execute a named compiler container command and collect its outcome."""
    runtime = Path(cmd[0]).stem
    if runtime != "nerdctl" and (not capture_image or runtime not in {"docker", "podman"}):
        return _container_compile(cmd, container_name, timeout, spec)
    # Auto-removal discards image receipts and nerdctl's task exit status.
    with tempfile.TemporaryDirectory(prefix="rebrew-compile-receipt-") as receipt_dir:
        cidfile = Path(receipt_dir) / "cid"
        assert cmd[2] == "--rm"
        return _container_compile(
            [*cmd[:2], "--cidfile", str(cidfile), *cmd[3:]],
            container_name,
            timeout,
            spec,
            cidfile,
        )


class _ToolchainRun:
    """Prepared inputs shared by the compiler execution adapters."""

    __slots__ = (
        "args",
        "capture_image",
        "compile_args",
        "execution_backend",
        "image_id",
        "mounts",
        "project_cwd",
        "project_root",
        "session",
        "spec",
        "timeout",
        "workdir",
    )

    def __init__(
        self,
        spec: ToolchainSpec,
        args: list[str],
        workdir: Path,
        timeout: int,
        mounts: list[tuple[str, str]],
        image_id: str | None,
        execution_backend: str | None,
        project_cwd: Path | None,
        capture_image: bool,
        session: list[str] | None,
        project_root: Path | None = None,
        compile_args: list[str] | None = None,
    ) -> None:
        self.spec = spec
        self.args = args
        self.workdir = workdir
        self.timeout = timeout
        self.mounts = mounts
        self.image_id = image_id
        self.execution_backend = execution_backend
        self.project_cwd = project_cwd
        self.capture_image = capture_image
        self.session = session
        self.project_root = project_root
        self.compile_args = compile_args

    @override
    def __repr__(self) -> str:
        return f"_ToolchainRun(spec={self.spec.name!r}, workdir={self.workdir!r})"


def image_runner_override(spec: ToolchainSpec) -> str:
    """Return the override for an image that loads Windows PE tools."""
    if spec.image and getattr(spec, "runtime", "") in PE_RUNNERS:
        return pe_runner_override()
    return ""


def image_pe_runner(spec: ToolchainSpec) -> str:
    """Effective PE loader for an image spec: override, else its runtime."""
    return image_runner_override(spec) or spec.runtime


#: Binary names that accept the gcc/clang path-remap flags. Everything else
#: (ancient gcc variants behind pipeline wrappers, MSVC, Watcom, SDCC's
#: ``cc`` shim, ...) would reject or misparse them, so the remap stays off
#: those profiles. A ``*-gcc`` multi-target driver (mingw) is gcc too.
_PATH_REMAP_BINARIES = frozenset({"gcc", "clang"})


def _path_remap_args(spec: ToolchainSpec, workdir: Path) -> list[str]:
    """Prefix-map flags pinning the absolute *workdir* out of object bytes.

    ``BUILD_PATH_PREFIX_MAP`` (see :func:`native_compiler_env`) is unread
    by upstream gcc/clang, so the random temp workdir and the host checkout
    path leak into ``-g``/``__FILE__`` output and two builds of the same
    source differ. The unshare-helper build already maps its paths this
    way; a compile through :func:`run_toolchain` must do the same. Only
    gcc-family posix compiles get the flags: a pipeline wrapper, a linker
    or assembler invocation, or an MSVC-style driver would reject them.
    The map is added after dispatch builds its argv, so it never reaches
    the compile-cache key — the staged source name is already relative.
    """
    if spec.flags_style != "posix" or spec.effective_arg_style != "posix":
        return []
    binary_name = Path(spec.binary).name
    if binary_name not in _PATH_REMAP_BINARIES and not binary_name.endswith("-gcc"):
        return []
    mapped = str(workdir)
    return [
        f"-ffile-prefix-map={mapped}=.",
        f"-fdebug-prefix-map={mapped}=.",
        f"-fmacro-prefix-map={mapped}=.",
    ]


def _with_path_remap(spec: ToolchainSpec, args: list[str], workdir: Path) -> list[str]:
    """*args* with the workdir prefix maps prepended, unless already remapped.

    A caller that already maps the workdir (or ``.``) keeps its spelling:
    prepending a second map for the same prefix would shadow it.
    """
    remap = _path_remap_args(spec, workdir)
    if not remap:
        return args
    if any(arg.startswith(("-ffile-prefix-map=", "-fdebug-prefix-map=")) for arg in args):
        return args
    return [*remap, *args]


#: Compile verbs an MSVC-style driver accepts ``/Brepro`` on. Linker and
#: librarian invocations take their own switch spelling, so they stay out.
_BREPRO_VERBS = frozenset({"cl", "cl.exe"})


def _path_remap_args_msvc(spec: ToolchainSpec, args: list[str]) -> list[str]:
    """``/Brepro`` for an MSVC compile, else nothing.

    ``/Brepro`` (MSVC 19.26+) strips absolute paths and timestamps from
    objects/PDBs; the CMake rules file already pins it, but a direct
    ``rebrew test`` compile of the *same* source through
    :func:`run_toolchain` did not, so the two paths produced different
    bytes. Only a compile verb gets it: link/lib drivers take different
    switches, and an old MSVC (1.52–8.0) does not know ``/Brepro`` at all
    — it would fail with D8003. The newest MSVC the manifest carries is
    9.0 (VS2008), also too old, so today this returns ``[]`` for every
    shipped profile and fires only when a modern ``cl`` registers.
    """
    if spec.flags_style != "msvc" or spec.effective_arg_style != "msvc":
        return []
    binary_name = Path(spec.binary).name.lower()
    if binary_name not in _BREPRO_VERBS:
        return []
    version = spec.name
    # Only MSVC 19.26+ (VS2019 16.6+) understands /Brepro.
    major = version.split("-", 1)[-1].split(".", 1)[0]
    try:
        major_num = int(major)
    except ValueError:
        return []
    if major_num < 19:
        return []
    if any(arg.lower() == "/brepro" for arg in args):
        return []
    return ["/Brepro"]


def _with_repro_args(spec: ToolchainSpec, args: list[str], workdir: Path) -> list[str]:
    """*args* with the reproducible-build flags for *spec* prepended.

    Only a compile gets the flags: a link or archive invocation (no
    ``-c``/``/c``, or an ``ld``/``ar``-style binary) would reject them.
    A probe with no source at all (``["--version"]``) likewise stays
    untouched.
    """
    is_compile = any(arg in ("-c", "/c") for arg in args)
    if not is_compile:
        return args
    with_msvc = [*_path_remap_args_msvc(spec, args), *args]
    return _with_path_remap(spec, with_msvc, workdir)


def image_uses_wine(spec: ToolchainSpec) -> bool:
    """Whether the selected image loader uses Wine."""
    return image_pe_runner(spec) == "wine"


IMAGE_WINE = "/usr/bin/wine"  # the rebrew base image installs wine here
#: The images' wrapper that runs a native tool under the SOURCE_DATE_EPOCH clock.
IMAGE_CLOCK = "/usr/local/bin/rebrew-clock"
_PE_WRAPPER = (
    '. /usr/local/lib/rebrew/wrapper-common.sh && REBREW_RUNNER_TIMEOUT=3600 rebrew_run "$@"'
)


def image_tool_command(tool: str, *, wine: bool, fixed_clock: bool) -> tuple[str, list[str]]:
    """The entrypoint and leading arguments that run the image's PE *tool* for a build driver."""
    if wine:
        return (IMAGE_CLOCK, [IMAGE_WINE, tool]) if fixed_clock else (IMAGE_WINE, [tool])
    return "/bin/sh", ["-c", _PE_WRAPPER, "sh", tool]


def select_host_pe_runner(runner: str) -> str:
    """Apply a loader override while retaining a configured path for that loader."""
    from rebrew.config.env import pe_runner_name

    name = pe_runner_name(runner)
    if not name:
        return runner
    selected = pe_runner_override()
    return selected if selected and selected != name else runner


def image_compile_env(spec: ToolchainSpec, *, workdir: str | Path | None = None) -> dict[str, str]:
    """Environment shared by image-backed compiler and linker wrappers.

    ``LC_ALL=C`` and ``TZ=UTC0`` are pinned unconditionally, as in
    :func:`native_compiler_env`: the image's own locale and zone reach
    object bytes via diagnostic / message-catalog language and
    ``__DATE__``/``__TIME__`` expansion without reaching the
    compile-cache key, so the container build must not let either leak in.
    ``TZ`` must not ride only with an epoch: with none set the key hashes
    no clock at all, so an image defaulting to a non-UTC zone would emit
    different bytes than a host compile of the same source.
    """
    env = image_msvc_env(spec)
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC0"
    env["ZERO_AR_DATE"] = "1"
    if workdir is not None:
        # Same-path mounts (cmake driver binds the project root at its
        # host path) leak that path via ``__FILE__``/debug info; the map
        # removes it only for a compiler that reads the variable (upstream
        # gcc and clang do not).  ``/work`` container runs pass no workdir.
        env["BUILD_PATH_PREFIX_MAP"] = f"{Path(workdir)}=."
    runner = image_runner_override(spec)
    if runner:
        env["REBREW_RUNNER"] = runner
    epoch = source_date_epoch()
    if epoch is not None:
        if (runner or spec.runtime) == "wibo":
            raise ConfigError("SOURCE_DATE_EPOCH clock requires the wine runner")
        env["SOURCE_DATE_EPOCH"] = epoch
    return env


def compiler_backend_identity(execution_backend: str) -> str:
    """Extra cache identity for an explicitly selected execution runtime."""
    if execution_backend == "host":
        from rebrew.compiler.host import backend_identity as host_identity

        return host_identity()
    if execution_backend == "unshare":
        from rebrew.compiler.unshare import backend_identity

        return backend_identity()
    backend = container_backend(execution_backend or None)
    if shim := CONTAINERD_SHIMS.get(backend):
        return ":".join((backend, *shim))
    runtime = container_oci_runtime()
    return f"oci:{runtime}" if runtime else ""


def containerd_image_id(spec: ToolchainSpec, backend: str) -> str:
    """Require an admitted local image for a containerd VM runner."""
    assert spec.image is not None
    digest = image_content_id(cached_image_digest(spec.image, runtime=backend, refresh=True))
    if not digest:
        raise ToolchainError(
            f"toolchain {spec.name!r}: no immutable local containerd image for {spec.image}",
            kind="missing",
            name=spec.name,
        )
    return digest


def _prepare_workdir(run: _ToolchainRun) -> None:
    workdir = run.workdir
    try:
        workdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # An un-creatable workdir must surface as a ToolchainError (callers
        # catch that), not a raw OSError escaping into the GA/flag-sweep path.
        raise ToolchainError(
            f"cannot create workdir {workdir}: {exc}",
            kind="validation",
            name=run.spec.name,
        ) from exc


def unshare_command(
    spec: ToolchainSpec, args: list[str], env: dict[str, str]
) -> tuple[str | None, list[str]]:
    """The entrypoint and arguments an unshare compile of *args* runs under *env*."""
    if (
        env.get("REBREW_RUNNER") == "wibo"
        and spec.family in ("msvc", "borland")
        and spec.tool_root
        and spec.image_entrypoint
        in ("/usr/local/bin/cl", "/usr/local/bin/bcc", "/usr/local/bin/bcc32")
    ):
        tool_exe = "BCC32.EXE" if spec.family == "borland" else "CL.EXE"
        return "/usr/local/bin/wibo", [(PurePosixPath(spec.tool_root) / tool_exe).as_posix(), *args]
    return spec.image_entrypoint, args


def _run_unshare_compiler(run: _ToolchainRun) -> RunResult:
    from rebrew.compiler.unshare import UnshareError, run_unshare

    spec = run.spec
    is_wine_32 = (
        spec.family in ("msvc", "borland")
        and spec.runtime == "wine"
        and spec.bits in (None, 32)
        and bool(spec.image and spec.image.endswith("-win32"))
    )
    is_native_posix = spec.runtime == "native" and spec.flags_style == "posix"
    if not (spec.image and (is_wine_32 or is_native_posix)):
        raise ToolchainError(
            "--experimental-unshare supports image-backed 32-bit MSVC/Borland Wine or native POSIX profiles only",
            kind="validation",
            name=spec.name,
        )
    admitted = image_content_id(run.image_id or "")
    if not admitted:
        raise ToolchainError(
            "--experimental-unshare requires an admitted immutable image id",
            kind="validation",
            name=spec.name,
        )
    try:
        env = image_compile_env(spec)
        run.workdir.mkdir(parents=True, exist_ok=True)
        entrypoint, args = unshare_command(spec, run.args, env)
        if run.compile_args is not None and is_wine_32 and spec.family == "msvc" and entrypoint:
            from rebrew.compiler.action import ResolvedCompile, offer_compile

            done = offer_compile(
                ResolvedCompile(
                    toolchain=spec.name,
                    image_id=admitted,
                    runner=image_pe_runner(spec),
                    command=[entrypoint, *args],
                    args=run.compile_args,
                    env=env,
                    workdir=run.workdir,
                    mounts=run.mounts,
                    project_cwd=run.project_cwd,
                    timeout=run.timeout,
                )
            )
            if done is not None:
                return RunResult(
                    done.returncode, done.stdout, done.stderr, backend="unshare", image_id=admitted
                )
        result = run_unshare(
            admitted,
            args,
            entrypoint=entrypoint,
            workdir=run.workdir,
            mounts=run.mounts,
            env=env,
            timeout=run.timeout,
            project_cwd=run.project_cwd,
            session=run.session,
        )
    except (UnshareError, ConfigError, OSError) as exc:
        raise ToolchainError(str(exc), kind="invocation", name=spec.name) from exc
    if result.returncode != 125:
        # 125 is the container runtimes' own code; the namespace helper has no such status.
        _refuse_compiler_not_run("unshare", result.returncode, result.stderr, spec.name)
    return RunResult(
        result.returncode, result.stdout, result.stderr, backend="unshare", image_id=admitted
    )


def _run_container_compiler(run: _ToolchainRun) -> RunResult:
    spec = run.spec
    backend = container_backend(run.execution_backend)
    runtime = (
        container_runtime()
        if run.execution_backend is None
        else container_runtime(run.execution_backend)
    )
    runtime_options: dict[str, Any] = (
        {"runtime": run.execution_backend} if run.execution_backend else {}
    )
    _prepare_workdir(run)
    assert spec.image is not None
    target = spec.image
    if run.image_id is not None:
        pinned = image_content_id(run.image_id)
        if not pinned:
            raise ToolchainError(
                f"toolchain {spec.name!r}: image id {run.image_id!r} is not a full sha256 digest",
                kind="validation",
                name=spec.name,
            )
        target = pinned
    if not docker_available(**runtime_options):
        message = (
            f"{backend} requires nerdctl and a reachable containerd service"
            if backend in CONTAINERD_SHIMS
            else "docker is not available to run toolchain images"
        )
        raise ToolchainError(
            message,
            kind="docker",
            name=spec.name,
            retryable=True,
        )
    if run.image_id is None and backend in CONTAINERD_SHIMS:
        target = containerd_image_id(spec, backend)
    elif run.image_id is None:
        # Pin to the digest admitted at dispatch: a retagged tag must not
        # silently swap the bytes a batch compiled against.
        admitted = image_content_id(
            cached_image_digest(spec.image, runtime=runtime_options.get("runtime"))
        )
        if admitted:
            target = admitted
        elif not image_present(spec.image, **runtime_options):
            raise ToolchainError(
                f"toolchain {spec.name!r}: docker image {spec.image} is not built. "
                f"Run 'rebrew toolchain build {spec.name}'",
                kind="missing",
                name=spec.name,
            )
    container_name = f"rebrew-{uuid.uuid4().hex[:12]}"
    cmd = [
        runtime,
        "run",
        "--rm",
        # Docker's default is --pull=missing.  An admitted id skips the
        # tag presence check, so a vanished image would otherwise be
        # fetched.  Never pull on this path; build and pull stay explicit.
        *docker_hardening_args(kvm=spec.runtime == "dosemu2", backend=backend),
        # A stable name lets the timeout path kill the container: when the
        # docker CLI is killed, dockerd keeps the (attached) container
        # running, so a hung compile would linger forever and accumulate
        # one orphan per timed-out invocation.
        "--name",
        container_name,
        *(
            ["--user", f"{os.getuid()}:{os.getgid()}"]
            if spec.runtime == "native"
            and spec.flags_style == "posix"
            and Path(runtime).name == "docker"
            and hasattr(os, "getuid")
            and hasattr(os, "getgid")
            else []
        ),
        "-v",
        bind_mount(run.workdir, "/work"),
        "-w",
        "/work",
    ]
    for host_dir, container_dir in run.mounts:
        # Read-only: include trees are only read, and the compiler
        # must not be able to rewrite the project tree (e.g. .git/hooks).
        cmd += ["-v", bind_mount(host_dir, container_dir, readonly=True)]
    try:
        for key, value in image_compile_env(spec).items():
            cmd += ["-e", f"{key}={value}"]
    except ConfigError as exc:
        raise ToolchainError(str(exc), kind="validation", name=spec.name) from exc
    if spec.image_entrypoint is not None:
        cmd += ["--entrypoint", spec.image_entrypoint]
    cmd += ["--", target]
    cmd.extend(run.args)
    result = run_compiler_container(
        cmd, container_name, run.timeout, spec, capture_image=run.capture_image
    )
    if backend in CONTAINERD_SHIMS:
        result.backend = backend
        if run.capture_image:
            result.image_id = target
    return result


def backend_image_id(image: str, execution_backend: str | None) -> str:
    """Admitted image id for *image* on *execution_backend*, or ``""``."""
    if execution_backend == "unshare":
        return unshare_image_id(image)
    if execution_backend == "host":
        from rebrew.compiler.host import host_image_id

        return host_image_id(image)
    options = {"runtime": execution_backend} if execution_backend else {}
    return cached_image_digest(image, **options, refresh=True)


def host_import_hint(spec: ToolchainSpec) -> str:
    """The command that unpacks *spec*'s image for the host backend."""
    return (
        f"run 'rebrew toolchain host-import {spec.name} --runtime podman' "
        "(or --runtime docker, --archive FILE, --registry-image REPO@sha256:...)"
    )


def _run_host_wine_compiler(run: _ToolchainRun) -> RunResult:
    from rebrew.compiler.host import HostError, clock_refusal, host_image_id, run_wine

    spec = run.spec
    if not (spec.image and spec.tool_root):
        raise ToolchainError(
            f"toolchain {spec.name!r}: the host Wine runner needs an image-backed profile "
            "with tool_root",
            kind="validation",
            name=spec.name,
        )
    if refusal := clock_refusal():
        raise ToolchainError(refusal, kind="validation", name=spec.name)
    image_id = image_content_id(run.image_id or "") or host_image_id(spec.image)
    if not image_id:
        raise ToolchainError(
            f"toolchain {spec.name!r}: image {spec.image} is not imported for the host "
            f"backend; {host_import_hint(spec)}",
            kind="missing",
            name=spec.name,
        )
    args = run.args
    entrypoint = spec.image_entrypoint or ""
    if PurePosixPath(entrypoint).name == "wine" and args:
        tool, args = args[0], args[1:]
    else:
        exe = "BCC32.EXE" if spec.family == "borland" else "CL.EXE"
        tool = (PurePosixPath(spec.tool_root) / exe).as_posix()
    try:
        result = run_wine(
            tool,
            args,
            image_id=image_id,
            image_env=image_msvc_env(spec),
            cwd=run.workdir,
            timeout=run.timeout,
        )
    except HostError as exc:
        raise ToolchainError(str(exc), kind="invocation", name=spec.name) from exc
    if result.returncode == -9:
        _refuse_compiler_not_run(spec.name, result.returncode, result.stderr, spec.name)
    return RunResult(
        result.returncode, result.stdout, result.stderr, backend="host", image_id=image_id
    )


def _run_host_compiler(run: _ToolchainRun) -> RunResult:
    """Dispatch a ``host`` run to the runner for the profile's runtime."""
    runner = _HOST_RUNNERS.get(run.spec.runtime)
    if runner is None:
        raise ToolchainError(
            f"toolchain {run.spec.name!r}: runtime {run.spec.runtime!r} is not supported by "
            f"execution_backend = host (supported: {', '.join(sorted(_HOST_RUNNERS))})",
            kind="validation",
            name=run.spec.name,
        )
    _prepare_workdir(run)
    return runner(run)


def _run_native_compiler(run: _ToolchainRun) -> RunResult:
    spec = run.spec
    # An image-less compiler uses the vendored binary
    # executed directly.  No wine glue is involved.
    binary = _resolve_binary(spec, project_root=run.project_root)
    try:
        env = native_compiler_env(process_env_snapshot(), workdir=run.workdir)
    except ConfigError as exc:
        raise ToolchainError(str(exc), kind="validation", name=spec.name) from exc
    try:
        r = run_process_group(
            [binary, *run.args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=run.timeout,
            env=env,
            cwd=str(run.workdir),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolchainError(
            f"toolchain invocation failed: {exc}",
            kind="invocation",
            name=spec.name,
            retryable=True,
        ) from exc
    if r.returncode == -9:
        # Killed (the OOM killer, an operator): the compiler did not finish.
        _refuse_compiler_not_run(spec.name, r.returncode, r.stderr, spec.name)
    return RunResult(r.returncode, r.stdout, r.stderr, backend="native")


def run_toolchain(
    spec: ToolchainSpec,
    args: list[str],
    *,
    workdir: str | Path | None = None,
    timeout: float = _RUN_TIMEOUT,
    mounts: list[tuple[str, str]] | None = None,
    image_id: str | None = None,
    execution_backend: str | None = None,
    project_cwd: str | Path | None = None,
    capture_image: bool = False,
    session: list[str] | None = None,
    project_root: str | Path | None = None,
    compile_args: list[str] | None = None,
) -> RunResult:
    """Invoke a toolchain's compiler on the local backend.

    This is the local entry point only: the remote recompile service
    (``[compiler] recompile_url`` / ``REBREW_RECOMPILE_URL``) is selected
    higher up, in :func:`rebrew.compiler.compile.compile_to_obj`, and never
    reaches this function.  A withdrawn spec is refused before dispatch.

    The container backends (docker, podman, edera, sbx, experimental
    unshare) run every image-backed toolchain inside its image: the image
    encapsulates the runtime (MSVC under wine, DCC/TCC under DOSBox).  A
    missing image is a hard error (run `rebrew toolchain build <name>`).

    ``execution_backend = "host"`` is the explicit container-less backend.
    It runs the same digest-pinned image's tools from an unpacked cache
    (``rebrew toolchain host-import``) with a host runner chosen per
    ``spec.runtime``: ``wine`` runs the PE entry with ``REBREW_HOST_WINE``
    (or ``wine`` on PATH) in a private prefix, ``native`` runs the vendored
    binary, and any other runtime is refused.  It refuses
    ``SOURCE_DATE_EPOCH`` because it cannot pin the guest clock.  No other
    backend falls back to the host.

    Image-less specs (a plugin toolchain with no image) and native-runtime
    specs exec the vendored binary directly on the host; no wine glue is
    involved.

    The container runs with ``--network=none`` and ``--pull=never``.
    Compilation is strictly local (source in, object out). A missing image
    is an error: the daemon must not fetch a replacement. That matters when
    an admitted image id disappears after inspect, because that path does
    not recheck the tag. ``rebrew toolchain build`` and ``pull`` are
    unchanged.

    Args:
        spec: The toolchain to run.
        args: Compiler arguments (flags, source, output).
        workdir: Host directory mounted into the container (docker) or the
            process cwd (native).  Defaults to the current working directory.
        timeout: Subprocess timeout.
        mounts: Extra ``(host_dir, container_dir)`` bind mounts, used to
            expose project include trees to the container (each host dir is
            mounted read-only at the container path).
        image_id: When set, ``docker run`` executes this image id instead of
            ``spec.image``.  It must be ``sha256:`` plus 64 lowercase hex.
            Tag presence is not checked.  When omitted, the run uses the tag
            chosen by :func:`image_present`.  Both paths pass ``--pull=never``.
            The tag remains the name in errors on the unpinned path.
        execution_backend: docker, podman, unshare, edera, sbx, or host. None
            uses the runtime environment. Unsupported setup never falls back.
        project_cwd: CMake cwd inside workdir; requires the unshare backend,
            which mounts that project at its host path.
        capture_image: Read the actual container's image ID before removing it.
        session: With project_cwd under unshare, the argv that starts state
            later runs may share; ``rebrew build warm-sessions`` then runs this
            in a warm sandbox (:func:`rebrew.compiler.unshare.run_unshare`).
        project_root: Project root used to resolve relative ``host_path``
            entries in native toolchain overlays.
        compile_args: The CL command line in *args* with POSIX paths and
            response files expanded. Set by a compile-only caller, it lets an
            unshare run be offered to an outer accelerator
            (:mod:`rebrew.compiler.action`).

    Raises:
        ToolchainError: withdrawn profile (``kind="validation"``), bad
            ``project_cwd``/``session`` pairing, no docker daemon/image for a
            docker toolchain, or no native binary for a native-runtime
            toolchain.

    """
    refused = withdrawn_refusal(spec)
    if refused is not None:
        raise ToolchainError(str(refused), kind="validation", name=spec.name)
    if project_cwd is not None and execution_backend != "unshare":
        raise ToolchainError("project_cwd requires unshare", kind="validation", name=spec.name)
    if session is not None and project_cwd is None:
        raise ToolchainError("session requires project_cwd", kind="validation", name=spec.name)
    timeout = finite_compile_timeout(timeout)
    resolved_workdir = Path(workdir) if workdir is not None else Path.cwd()
    run = _ToolchainRun(
        spec=spec,
        args=_with_repro_args(spec, args, resolved_workdir),
        workdir=resolved_workdir,
        timeout=timeout,
        mounts=mounts or [],
        image_id=image_id,
        execution_backend=execution_backend,
        project_cwd=Path(project_cwd) if project_cwd is not None else None,
        capture_image=capture_image,
        session=session,
        project_root=Path(project_root) if project_root is not None else None,
        compile_args=compile_args,
    )
    if execution_backend == "host":
        return _run_host_compiler(run)
    if execution_backend == "unshare":
        return _run_unshare_compiler(run)
    if spec.image is not None:
        return _run_container_compiler(run)
    backend = container_backend(execution_backend)
    if backend in CONTAINERD_SHIMS:
        raise ToolchainError(
            f"toolchain {spec.name!r}: {backend} requires a local container image",
            kind="validation",
            name=spec.name,
        )
    # Validate the configured frontend and prepare the directory before using a native spec.
    _prepare_workdir(run)
    if spec.runtime == "native":
        return _run_native_compiler(run)

    raise ToolchainError(
        f"toolchain {spec.name!r} ({spec.runtime}) has no docker image; every "
        "Windows/DOS toolchain runs only through its docker image; "
        f"run 'rebrew toolchain build {spec.name}'",
        kind="missing",
        name=spec.name,
    )


#: ``host`` runners by ``spec.runtime``; a runtime absent here is refused.
_HOST_RUNNERS: dict[str, Callable[[_ToolchainRun], RunResult]] = {
    "native": _run_native_compiler,
    "wine": _run_host_wine_compiler,
}


def list_toolchains() -> list[dict[str, Any]]:
    """Registry view for `rebrew toolchain list --json`.

    Probe runtime availability once for the table. A failed probe is uncached
    and can take up to the 15-second ``docker info`` timeout.

    The registry and the origins come from one :func:`registry_snapshot` read
    because a row pairs a profile with its provenance.  Reading the two
    module-level names directly let a ``refresh_all()`` landing between the
    comprehension's ``TOOLCHAINS.values()`` and its per-row
    ``TOOLCHAIN_ORIGINS.get`` attribute a retired generation's spec with the
    new generation's origin, or report ``"packaged"`` for a plugin profile
    whose origin the new registry already knows.
    """
    docker = docker_available()
    registry, origins = registry_snapshot()
    return [
        {
            "name": s.name,
            "image": s.image,
            "binary": s.binary,
            "runtime": s.runtime,
            "flags_style": s.flags_style,
            "obj_ext": s.obj_ext,
            "host_path": str(s.host_path) if s.host_path else None,
            "description": s.description,
            "withdrawn": s.withdrawn or None,
            "origin": origins.get(s.name, "packaged"),
            "docker": docker,
        }
        for s in registry.values()
    ]


def pull_toolchain(
    name: str, timeout: int = 1200, *, registry_image: str | None = None
) -> tuple[str, bool]:
    """Pull a toolchain image or import a pinned registry image for unshare.

    Locally-built images (via ``rebrew toolchain build``) are already
    present and have no registry to pull from; treat that as a successful
    no-op instead of a confusing "pull access denied" failure.

    The pull runs through :func:`swap_toolchain_image` (backup→swap→rollback):
    a failed pull leaves the previously registered image under the tag.

    Returns ``(image_tag, was_already_present)``.
    """
    spec = get_toolchain(name)
    if spec.image is None:
        raise ToolchainError(
            f"toolchain {name!r} has no docker image (host-only)",
            kind="missing",
            name=name,
        )
    image = spec.image  # narrowed local: the type checker does not narrow into the closure
    if registry_image is not None:
        from rebrew.compiler.unshare import UnshareError, import_registry_image

        try:
            return image, import_registry_image(image, registry_image, timeout=timeout)
        except (OSError, UnshareError) as exc:
            raise ToolchainError(str(exc), kind="invocation", name=name) from exc
    if not docker_available():
        raise ToolchainError(
            "docker is not available; cannot pull images",
            kind="docker",
            name=name,
            retryable=True,
        )
    _drop_image_presence(image)
    if image_present(image):
        return image, True

    def _pull() -> None:
        try:
            r = run_process_group(
                [container_runtime(), "pull", image],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            # Same wrap as the docker inspect/tag paths: a raw timeout or
            # OSError here would escape the swap's rollback as an unrelated
            # type, losing the operation, image and retryability context.
            raise ToolchainError(
                f"{container_runtime()} pull {spec.image} failed: {exc}",
                kind="docker",
                name=name,
                retryable=True,
            ) from exc
        if r.returncode != 0:
            raise ToolchainError(
                f"{container_runtime()} pull {spec.image} failed: {tail_text(r.stderr, 400)}. "
                f"rebrew images are BUILT from pinned sources, not pushed to a "
                f"registry; run 'rebrew toolchain build {name}' instead",
                kind="invocation",
                name=name,
                retryable=True,
            )

    swap_toolchain_image(image, _pull)
    return image, False


def check_experimental_unshare(spec: ToolchainSpec) -> None:
    """Admit the image and probe namespaces before verify can write verdicts."""
    from rebrew.compiler.temp_dirs import remove_temp_dir, writable_temp_dir

    image_id = unshare_image_id(spec.image) if spec.image else None
    workdir = writable_temp_dir("rebrew_unshare_probe_")
    try:
        result = run_toolchain(
            replace(spec, image_entrypoint="/bin/true"),
            [],
            workdir=workdir,
            image_id=image_id,
            execution_backend="unshare",
        )
        if not result.ok:
            raise ToolchainError(
                result.stderr or "experimental namespace probe failed", name=spec.name
            )
    finally:
        remove_temp_dir(workdir)


__all__ = [
    "COMPILER_WITHDRAWN",
    "IMAGE_CLOCK",
    "IMAGE_WINE",
    "TOOLCHAINS",
    "TOOLCHAIN_ERROR_KINDS",
    "CompilerNotOffered",
    "RunResult",
    "ToolchainError",
    "ToolchainErrorKind",
    "ToolchainSpec",
    "backend_image_id",
    "batch_image_admission",
    "bind_mount",
    "build_toolchain_registry",
    "cached_image_digest",
    "check_experimental_unshare",
    "compiler_backend_identity",
    "container_runtime",
    "containerd_image_id",
    "docker_available",
    "docker_hardening_args",
    "finite_compile_timeout",
    "get_toolchain",
    "host_import_hint",
    "image_compile_env",
    "image_content_id",
    "image_environment",
    "image_msvc_env",
    "image_pe_runner",
    "image_present",
    "image_runner_override",
    "image_tool_command",
    "image_uses_wine",
    "include_cache_scope",
    "invalidate_toolchain_digest",
    "kill_container",
    "list_toolchains",
    "native_compiler_env",
    "profile_family",
    "pull_toolchain",
    "refresh_toolchain_registry",
    "registry_snapshot",
    "require_toolchains_repo",
    "resolve_msvc_toolchain",
    "resolve_tu_toolchain",
    "run_compiler_container",
    "run_toolchain",
    "runtime_on_path",
    "select_host_pe_runner",
    "swap_toolchain_image",
    "toolchain_from_toml",
    "toolchain_link_candidates",
    "unknown_toolchain",
    "unshare_command",
    "unshare_image_id",
    "vendored_binary",
    "warm_session_scope",
    "withdrawn_refusal",
]
